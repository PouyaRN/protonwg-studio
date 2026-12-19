"""Verification suite for ProtonWG Studio upgrades (Ed25519 PGP, OS Keyring, .proton-job.json, Offline UI)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.jobs import (
    clear_job,
    load_job,
    new_job,
    options_from_job_dict,
    save_job,
    server_from_job_dict,
    summarize_job,
)
from core.ratelimit import AdaptiveCooldown, COOLDOWN_GIVE_UP_AFTER, COOLDOWN_RECOVER_AFTER, parse_cooldown_seconds, retry_after_seconds
from core.scanner import icmp_ping, load_factor, ping_ips, score_server
from core.service import ProtonWGService, ServerRecord
from proton.keyring.os_keyring import KeyringBackendOS
from proton.session.api import SRP_MODULUS_KEY, SRP_MODULUS_KEY_FINGERPRINT, Session
from proton.session.exceptions import ProtonAPIError, ProtonCryptoError
from proton.session.pgp_verify import extract_ed25519_public_key, verify_armored_ed25519_message
from server import app, service


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def _running_test_server():
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    with (
        patch.object(service, "restore_saved_session_sync", return_value=service.get_status()),
        patch.object(service, "refresh_restored_session", new=AsyncMock(return_value=service.get_status())),
    ):
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 8.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{base_url}/api/status", timeout=1.0) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.05)
        if not ready:
            server.should_exit = True
            thread.join(timeout=2.0)
            raise RuntimeError("Test uvicorn server did not become ready in time")
        try:
            yield base_url
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def _http_request(url: str, method: str = "GET") -> tuple[int, str]:
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


def _find_test_gpg() -> str | None:
    found = shutil.which("gpg")
    if found:
        return found
    for cand in (
        r"C:\Program Files\Git\usr\bin\gpg.exe",
        r"C:\Program Files (x86)\GnuPG\bin\gpg.exe",
        r"C:\Program Files\GnuPG\bin\gpg.exe",
    ):
        if Path(cand).is_file():
            return cand
    return None


def _gpg_homedir_arg(gpg_bin: str, home: Path) -> str:
    if "git\\usr\\bin" in gpg_bin.lower() and home.drive:
        return "/" + home.drive[0].lower() + home.as_posix()[2:]
    return str(home)


class TestPgpVerify(unittest.TestCase):
    def test_extract_proton_modulus_key(self) -> None:
        pub, fp = extract_ed25519_public_key(SRP_MODULUS_KEY, SRP_MODULUS_KEY_FINGERPRINT)
        self.assertEqual(fp.hex(), SRP_MODULUS_KEY_FINGERPRINT)
        self.assertIsNotNone(pub)

        with self.assertRaises(ValueError):
            extract_ed25519_public_key(SRP_MODULUS_KEY, "0" * 40)

    def test_clearsigned_and_binary_with_gpg_oracle_and_zero_gpg_runtime(self) -> None:
        gpg_bin = _find_test_gpg()
        if not gpg_bin:
            self.skipTest("gpg binary not available for test oracle generation")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "gpghome"
            home.mkdir()
            homedir = _gpg_homedir_arg(gpg_bin, home)

            batch = (
                "%no-protection\n"
                "Key-Type: eddsa\n"
                "Key-Curve: ed25519\n"
                "Name-Real: ProtonWG Test\n"
                "Name-Email: test@example.com\n"
                "%commit\n"
            )
            subprocess.run(
                [gpg_bin, "--homedir", homedir, "--batch", "--gen-key"],
                input=batch.encode("utf-8"),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            colons = subprocess.run(
                [gpg_bin, "--homedir", homedir, "--list-keys", "--with-colons"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout.decode("utf-8")
            fp_match = re.search(r"^fpr:::::::::([0-9A-Fa-f]{40}):", colons, re.MULTILINE)
            self.assertIsNotNone(fp_match)
            fpr = fp_match.group(1).lower()

            armored_pub = subprocess.run(
                [gpg_bin, "--homedir", homedir, "--armor", "--export", fpr],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout.decode("utf-8")

            modulus_raw = os.urandom(256)
            modulus_b64 = base64.b64encode(modulus_raw).decode("ascii")
            wrapped_b64 = "\n".join(modulus_b64[i : i + 64] for i in range(0, len(modulus_b64), 64))

            # 1) Clearsigned test with dash-escaped line + trailing spaces + SHA256 & SHA512
            clear_payload = f"- dash line\ntrailing spaces   \n{wrapped_b64}\n".encode("utf-8")
            for digest_algo in ("SHA256", "SHA512"):
                clearsigned = subprocess.run(
                    [
                        gpg_bin,
                        "--homedir",
                        homedir,
                        "--batch",
                        "--yes",
                        "--digest-algo",
                        digest_algo,
                        "--clearsign",
                    ],
                    input=clear_payload,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ).stdout.decode("utf-8")

                verified = verify_armored_ed25519_message(clearsigned, armored_pub, fpr)
                self.assertIn(b"- dash line", verified)
                self.assertIn(wrapped_b64.encode("ascii"), verified)

                # Tamper body
                tampered_body = clearsigned.replace("- dash line", "- tampered")
                with self.assertRaises(ValueError):
                    verify_armored_ed25519_message(tampered_body, armored_pub, fpr)

                # Wrong fingerprint
                with self.assertRaises(ValueError):
                    verify_armored_ed25519_message(clearsigned, armored_pub, "f" * 40)

                # Bad CRC24
                bad_crc = re.sub(r"^=[A-Za-z0-9+/]{4}", "=AAAA", clearsigned, flags=re.MULTILINE)
                if bad_crc != clearsigned:
                    with self.assertRaises(ValueError):
                        verify_armored_ed25519_message(bad_crc, armored_pub, fpr)

            # 2) Binary signed armored PGP MESSAGE
            binary_signed = subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    homedir,
                    "--batch",
                    "--yes",
                    "--armor",
                    "--sign",
                ],
                input=modulus_b64.encode("ascii"),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout.decode("utf-8")

            verified_bin = verify_armored_ed25519_message(binary_signed, armored_pub, fpr)
            self.assertEqual(verified_bin, modulus_b64.encode("ascii"))

            # 3) Session._verify_modulus works with gnupg blocked and empty PATH
            clearsigned_mod = subprocess.run(
                [gpg_bin, "--homedir", homedir, "--batch", "--yes", "--clearsign"],
                input=(wrapped_b64 + "\n").encode("utf-8"),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout.decode("utf-8")

            sess = Session()
            with (
                patch.dict(sys.modules, {"gnupg": None}),
                patch.dict(os.environ, {"PATH": ""}),
                patch("proton.session.api.SRP_MODULUS_KEY", armored_pub),
                patch("proton.session.api.SRP_MODULUS_KEY_FINGERPRINT", fpr),
            ):
                decoded = sess._verify_modulus(clearsigned_mod)
                self.assertEqual(decoded, modulus_raw)

                with self.assertRaises(ProtonCryptoError):
                    sess._verify_modulus(clearsigned_mod.replace("A", "B", 1))


class _MockWindowsKeyring:
    """In-memory keyring enforcing Windows Credential Manager's ~1280-char limit."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}
        self.priority = 10

    def get_password(self, service: str, username: str) -> str | None:
        return self.store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        if len(password) > 1280:
            raise ValueError(f"Blob too large for Windows Credential Manager ({len(password)} chars)")
        self.store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if (service, username) not in self.store:
            from keyring.errors import PasswordDeleteError

            raise PasswordDeleteError("Not found")
        del self.store[(service, username)]


class TestOSKeyring(unittest.TestCase):
    def test_chunking_and_stale_chunk_cleanup(self) -> None:
        import keyring

        mock_kr = _MockWindowsKeyring()
        with (
            patch.object(keyring, "get_keyring", return_value=mock_kr),
            patch.object(keyring, "get_password", side_effect=mock_kr.get_password),
            patch.object(keyring, "set_password", side_effect=mock_kr.set_password),
            patch.object(keyring, "delete_password", side_effect=mock_kr.delete_password),
        ):
            self.assertTrue(KeyringBackendOS._validate())
            kr = KeyringBackendOS()

            small = {"token": "abc"}
            kr["small-key"] = small
            self.assertEqual(kr["small-key"], small)

            # High-entropy 3500-byte payload forces chunking even after zlib compression
            large = {"blob": base64.b64encode(os.urandom(2600)).decode("ascii")}
            kr["large-key"] = large
            self.assertEqual(kr["large-key"], large)
            self.assertTrue(any("#0" in k[1] for k in mock_kr.store))

            # Overwrite chunked entry with small entry -> stale chunks must be removed
            kr["large-key"] = small
            self.assertEqual(kr["large-key"], small)
            self.assertFalse(any("#" in k[1] for k in mock_kr.store if k[1].startswith("large-key")))

            # Delete entry and verify KeyError on subsequent read
            kr["large-key"] = large
            del kr["large-key"]
            with self.assertRaises(KeyError):
                _ = kr["large-key"]
            self.assertFalse(any(k[1].startswith("large-key") for k in mock_kr.store))

            with self.assertRaises(KeyError):
                _ = kr["missing-key"]

    def test_live_os_keyring_smoke(self) -> None:
        if not KeyringBackendOS._validate():
            self.skipTest("No live OS keyring backend available on this host")

        kr = KeyringBackendOS()
        test_key = "protonwg-selftest-tmp"
        payload = {"uid": "test-uid", "random": base64.b64encode(os.urandom(2600)).decode("ascii")}
        try:
            kr[test_key] = payload
            self.assertEqual(kr[test_key], payload)
        finally:
            try:
                del kr[test_key]
            except KeyError:
                pass


class TestJobPersistence(unittest.TestCase):
    def test_cli_schema_and_job_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            cli_job = {
                "version": 1,
                "created": "2026-12-10 18:18 UTC",
                "updated": "2026-12-10 18:19 UTC",
                "serversMode": "all",
                "options": {
                    "session": "False",
                    "safemode": "True",
                    "netshieldlevel": "2",
                    "moderatenat": "True",
                    "portforwarding": "False",
                    "accelerator": "True",
                    "expirehours": "720",
                    "portfiles": "True",
                },
                "pending": [
                    {
                        "name": "FI#70",
                        "deviceName": "FI-70",
                        "tier": 2,
                        "entryIp": "66.234.150.2",
                        "exitIp": "66.234.150.2",
                        "publicKey": "+DYe5KRSpKDk9k2SYvM4C2iGKaYgZn9daWitYwm02BI=",
                        "load": 66,
                        "ping": 62.0,
                        "openPorts": {"443": 94.0, "7770": 62.0},
                        "portsTested": 0,
                        "icmpOk": True,
                        "icmpRtt": 66.0,
                        "score": 19,
                        "udpPorts": None,
                        "endpointPorts": [443],
                        "portSource": "tcp",
                    },
                    {
                        "name": "DE#438",
                        "deviceName": "DE-438",
                        "tier": 2,
                        "entryIp": "194.126.177.14",
                        "exitIp": "194.126.177.14",
                        "publicKey": "9+CorlxrTsQR7qjIOVKsEkk8Z7UUS5WT3R1ccF7a0ic=",
                        "load": 66,
                        "ping": 76.0,
                        "openPorts": {"443": 78.0},
                        "portsTested": 0,
                        "icmpOk": True,
                        "icmpRtt": 76.0,
                        "score": 19,
                        "udpPorts": None,
                        "endpointPorts": [443],
                        "portSource": "tcp",
                    },
                ],
                "done": ["FI#70|66.234.150.2|+DYe5KRSpKDk9k2SYvM4C2iGKaYgZn9daWitYwm02BI="],
                "lastRequestAt": 1796926789.21,
            }
            (out_dir / ".proton-job.json").write_text(json.dumps(cli_job), encoding="utf-8")

            summary = summarize_job(out_dir)
            self.assertIsNotNone(summary)
            self.assertEqual(summary["total"], 2)
            self.assertEqual(summary["doneCount"], 1)
            self.assertEqual(summary["remainingCount"], 1)
            self.assertEqual(summary["remainingServers"], ["DE#438"])

            parsed_opts = options_from_job_dict(cli_job["options"])
            self.assertFalse(parsed_opts["sessionOnly"])
            self.assertTrue(parsed_opts["safeMode"])
            self.assertEqual(parsed_opts["netshieldLevel"], 2)
            self.assertEqual(parsed_opts["expireHours"], 720)
            self.assertTrue(parsed_opts["portFiles"])

            srv = server_from_job_dict(cli_job["pending"][1], ServerRecord)
            self.assertEqual(srv.entry_country, "DE")
            self.assertEqual(srv.open_ports, {443: 78.0})

            with _running_test_server() as base_url:
                q_dir = urllib.parse.quote(str(out_dir))
                st, body = _http_request(f"{base_url}/api/generate/job?outputDir={q_dir}")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body)["job"]["remainingCount"], 1)

                st_del, body_del = _http_request(f"{base_url}/api/generate/job?outputDir={q_dir}", method="DELETE")
                self.assertEqual(st_del, 200)
                self.assertTrue(json.loads(body_del)["discarded"])
                self.assertIsNone(load_job(out_dir))

            created = new_job(out_dir, [srv], {"netshieldLevel": 2, "prefix": "test-"})
            self.assertEqual(len(created["pending"]), 1)
            save_job(out_dir, created)
            self.assertIsNotNone(load_job(out_dir))
            self.assertTrue(clear_job(out_dir))
            self.assertIsNone(load_job(out_dir))


class TestServerAndUI(unittest.TestCase):
    def test_endpoints_and_offline_ui_assets(self) -> None:
        with _running_test_server() as base_url:
            st_index, _ = _http_request(f"{base_url}/")
            self.assertEqual(st_index, 200)

            st_css, css_body = _http_request(f"{base_url}/ui/assets/styles.css")
            self.assertEqual(st_css, 200)
            self.assertIn("#6d4aff", css_body.lower())
            self.assertIn("#choiceList", css_body)
            self.assertIn("#titlebar", css_body)
            self.assertIn("pwg-slider", css_body)

            for asset in ("app.js", "controls.js"):
                st_js, body = _http_request(f"{base_url}/ui/{asset}")
                self.assertEqual(st_js, 200)
                self.assertIn("studioControls", body)

            st_status, status_body = _http_request(f"{base_url}/api/status")
            self.assertEqual(st_status, 200)
            status, body = _http_request(f"{base_url}/api/servers/cancel", "POST")
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(body)["scanning"])
            data = json.loads(status_body)
            for key in ("keyringBackend", "keyringSecure", "pendingJob", "sessionSource"):
                self.assertIn(key, data)

        html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        css = (ROOT / "ui" / "assets" / "styles.css").read_text(encoding="utf-8")

        allowed_urls = {
            "http://www.w3.org/2000/svg",
            "http://127.0.0.1:7890",
            "https://tailwindcss.com",
        }
        found_urls = set(re.findall(r"https?://[^\s\"'<>)*]+", html + "\n" + css))
        self.assertTrue(
            found_urls <= allowed_urls,
            f"Unexpected external URLs in offline UI assets: {found_urls - allowed_urls}",
        )
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertNotIn("cdn.tailwindcss.com", html)
        self.assertNotIn('class="composer"', html)
        self.assertGreaterEqual(html.count('"/ui/assets/icon.png"'), 3)

        for element_id in (
            "titlebar",
            "scanSetup",
            "resultsPanel",
            "filterExitCountry",
            "filterThreshold",
            "filterPingPorts",
            "filterPingTimeout",
            "optExpireDays",
            "optDefaultPort",
            "optPrefix",
            "optCooldown",
            "resumeJobBanner",
            "resumeJobBtn",
            "discardJobBtn",
            "keyringBadge",
            "restoreSessionBtn",
        ):
            self.assertIn(f'id="{element_id}"', html, f"Missing UI control #{element_id}")

    def test_consoleless_app_main_check(self) -> None:
        import app as app_mod

        orig_out, orig_err = sys.stdout, sys.stderr
        try:
            sys.stdout = None
            sys.stderr = None
            with (
                patch.object(sys, "argv", ["app.py", "--check"]),
                patch.object(service, "restore_saved_session_sync", return_value=service.get_status()),
                patch.object(service, "refresh_restored_session", new=AsyncMock(return_value=service.get_status())),
            ):
                rc = app_mod.main()
            self.assertEqual(rc, 0)
        finally:
            for s in (sys.stdout, sys.stderr):
                if s is not None and s not in (orig_out, orig_err):
                    s.close()
            sys.stdout = orig_out
            sys.stderr = orig_err


class TestWindowsPingNoConsole(unittest.TestCase):
    def test_cancel_reaps_ping_subprocess(self) -> None:
        proc = Mock(communicate=AsyncMock(side_effect=asyncio.CancelledError), wait=AsyncMock())
        with (patch("core.scanner._IPHLPAPI", None),
              patch("asyncio.create_subprocess_exec", return_value=proc)):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(icmp_ping("127.0.0.1", 1.5))
        proc.kill.assert_called_once()
        proc.wait.assert_awaited_once()

    @unittest.skipUnless(sys.platform.startswith("win"), "Windows-specific ICMP and console-window tests")
    def test_native_windows_icmp_spawns_no_subprocess(self) -> None:
        with patch("asyncio.create_subprocess_exec", side_effect=AssertionError("ping.exe must not be spawned")):
            rtt = asyncio.run(icmp_ping("127.0.0.1", 1.5))
            self.assertIsInstance(rtt, float)
            self.assertGreater(rtt, 0.0)

            miss = asyncio.run(icmp_ping("192.0.2.1", 0.25))
            self.assertIsNone(miss)

            summary = asyncio.run(ping_ips(["127.0.0.1"], "icmp", 1.5, []))
            self.assertTrue(summary["127.0.0.1"]["icmp"])

    @unittest.skipUnless(sys.platform.startswith("win"), "Windows-specific CREATE_NO_WINDOW fallback check")
    def test_subprocess_fallback_uses_create_no_window(self) -> None:
        fake_proc = AsyncMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"Reply from 127.0.0.1: bytes=32 time=2ms TTL=128\n", b""))

        with (
            patch("core.scanner._IPHLPAPI", None),
            patch("shutil.which", return_value="ping"),
            patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=fake_proc)) as mock_exec,
        ):
            rtt = asyncio.run(icmp_ping("127.0.0.1", 1.5))
            self.assertEqual(rtt, 2.0)
            self.assertEqual(mock_exec.call_count, 1)
            kwargs = mock_exec.call_args.kwargs
            self.assertEqual(kwargs.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
            self.assertEqual(kwargs.get("stdin"), asyncio.subprocess.DEVNULL)


class TestAdaptiveCooldownAndScoring(unittest.TestCase):
    def test_cooldown_parsing_and_backoff_lifecycle(self) -> None:
        self.assertEqual(parse_cooldown_seconds("auto"), 5.0)
        self.assertEqual(parse_cooldown_seconds("AUTO"), 5.0)
        self.assertEqual(parse_cooldown_seconds(0), 0.0)
        self.assertEqual(parse_cooldown_seconds("1.5"), 90.0)
        with self.assertRaises(ValueError):
            parse_cooldown_seconds("-1")
        with self.assertRaises(ValueError):
            parse_cooldown_seconds("invalid")

        cd = AdaptiveCooldown(5.0)
        self.assertEqual(cd.seconds, 5.0)
        self.assertTrue(cd.rate_limited(retry_after=0.0))
        self.assertEqual(cd.seconds, 10.0)

        err = ProtonAPIError(429, {"Retry-After": "45"}, {"Code": 429, "Error": "Too many requests"})
        self.assertEqual(retry_after_seconds(err), 45.0)
        self.assertTrue(cd.rate_limited(retry_after=retry_after_seconds(err)))
        self.assertGreaterEqual(cd.next_wait_seconds, 45.0)

        # Consecutive successes recover one level after COOLDOWN_RECOVER_AFTER
        prev = cd.seconds
        for _ in range(COOLDOWN_RECOVER_AFTER - 1):
            self.assertFalse(cd.succeeded())
        self.assertTrue(cd.succeeded())
        self.assertLess(cd.seconds, prev)

        # Max retries at top level return False
        while cd.level < len(cd.steps) - 1:
            self.assertTrue(cd.rate_limited())
        results = [cd.rate_limited() for _ in range(COOLDOWN_GIVE_UP_AFTER)]
        self.assertEqual(results, [True] * (COOLDOWN_GIVE_UP_AFTER - 1) + [False])

    def test_load_aware_scoring_and_job_cooldown_roundtrip(self) -> None:
        self.assertEqual(load_factor(None), 1.0)
        self.assertEqual(load_factor(0), 1.0)
        self.assertAlmostEqual(load_factor(50), 0.85, places=6)
        self.assertAlmostEqual(load_factor(100), 0.4, places=6)

        idle_score = score_server(udp_ports={443: 20}, tcp_ports={443: 20}, icmp_rtt=20.0, load=5)
        busy_score = score_server(udp_ports={443: 20}, tcp_ports={443: 20}, icmp_rtt=20.0, load=95)
        self.assertGreater(idle_score, busy_score)

        opts = options_from_job_dict({"cooldown": "auto"})
        self.assertEqual(opts["cooldown"], "auto")
        opts_num = options_from_job_dict({"cooldown": "0.5"})
        self.assertEqual(opts_num["cooldown"], 0.5)

    def test_generate_retries_on_http_429_and_persists_cooldown(self) -> None:
        srv = ServerRecord(
            id="s1",
            name="NL#10",
            device_name="NL-10",
            entry_country="NL",
            exit_country="NL",
            tier=2,
            entry_ip="198.51.100.10",
            exit_ip="198.51.100.10",
            public_key="c2VydmVyLXB1YmxpYy1rZXktMzItYnl0ZXMtdGVzdA==",
            load=25,
            features=[],
        )
        svc = ProtonWGService()
        svc.session = SimpleNamespace(authenticated=True)  # type: ignore[assignment]
        calls = {"reg": 0}

        async def fake_key_pair(_session):
            return ("client-pub", "Y2xpZW50LXByaXZhdGUta2V5LTMyLWJ5dGVzLXRlc3Q=")

        async def fake_register(_session, _srv, _keys, _opts):
            calls["reg"] += 1
            if calls["reg"] == 1:
                raise ProtonAPIError(429, {"Retry-After": "12"}, {"Code": 429, "Error": "Rate limited"})
            return "SERIAL-123"

        with tempfile.TemporaryDirectory() as tmp:
            wg_opts = {
                "cooldown": "auto",
                "udpPing": False,
                "portFiles": False,
                "prefix": "",
                "outputDir": tmp,
            }
            svc.gen_state = {
                "generating": True,
                "paused": False,
                "currentServer": None,
                "done": 0,
                "total": 1,
                "cooldownRemaining": 0,
                "logs": [],
                "createdFiles": [],
                "error": None,
                "cancelRequested": False,
                "pendingJob": None,
            }
            job = new_job(tmp, [srv], wg_opts, servers_mode="all")
            with (
                patch.object(svc, "_get_key_pair", side_effect=fake_key_pair),
                patch.object(svc, "_register_certificate", side_effect=fake_register),
                patch.object(svc, "_wait_cooldown", new=AsyncMock(return_value=True)) as mock_wait,
            ):
                asyncio.run(svc._run_generate([srv], wg_opts, job=job, already_done=0, resuming=False))

            self.assertEqual(calls["reg"], 2)
            self.assertGreaterEqual(mock_wait.await_count, 1)
            self.assertEqual(svc.gen_state["done"], 1)
            self.assertEqual(svc.gen_state["createdFiles"], ["NL-10.conf"])
            self.assertIsNone(svc.gen_state["error"])

    def test_revoke_all_retries_on_http_429(self) -> None:
        svc = ProtonWGService()
        svc.session = SimpleNamespace(authenticated=True)  # type: ignore[assignment]
        list_calls = {"n": 0}
        revoke_calls = {"n": 0}

        async def fake_list():
            list_calls["n"] += 1
            if list_calls["n"] == 1:
                return [{"serialNumber": "SER-1", "deviceName": "NL-1", "expiresAt": "2027-01-01", "mode": "persistent"}]
            return []

        async def fake_revoke(_serial: str):
            revoke_calls["n"] += 1
            if revoke_calls["n"] == 1:
                raise ProtonAPIError(429, {"Retry-After": "15"}, {"Code": 429, "Error": "Rate limited"})
            return 1

        with (
            patch.object(svc, "list_certificates", side_effect=fake_list),
            patch.object(svc, "revoke_certificate", side_effect=fake_revoke),
            patch("asyncio.sleep", new=AsyncMock(return_value=None)) as mock_sleep,
        ):
            res = asyncio.run(svc.revoke_all_certificates())

        self.assertEqual(res, {"revoked": 1, "total": 1})
        self.assertEqual(revoke_calls["n"], 2)
        self.assertGreaterEqual(mock_sleep.await_count, 1)
        self.assertGreater(svc._carried_revoke_cooldown, 0.0)


if __name__ == "__main__":
    unittest.main()
