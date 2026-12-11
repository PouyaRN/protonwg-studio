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
from unittest.mock import AsyncMock, patch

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
from core.scanner import icmp_ping, ping_ips
from core.service import ServerRecord
from proton.keyring.os_keyring import KeyringBackendOS
from proton.session.api import SRP_MODULUS_KEY, SRP_MODULUS_KEY_FINGERPRINT, Session
from proton.session.exceptions import ProtonCryptoError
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
            self.assertIn("bg-proton-500", css_body)
            self.assertIn("pwg-slider", css_body)

            st_js, _ = _http_request(f"{base_url}/ui/app.js")
            self.assertEqual(st_js, 200)

            st_status, status_body = _http_request(f"{base_url}/api/status")
            self.assertEqual(st_status, 200)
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

        for element_id in (
            "filterExitCountry",
            "filterThreshold",
            "filterPingPorts",
            "filterPingTimeout",
            "optExpireDays",
            "optDefaultPort",
            "optPrefix",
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


if __name__ == "__main__":
    unittest.main()
