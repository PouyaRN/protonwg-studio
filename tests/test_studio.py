"""Offline regression tests for the 1.1 UI, CLI, selection and queue paths."""

import asyncio
import base64
import importlib.util
import io
import json
import logging
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from pydantic import ValidationError

from core import __version__
from core.configs import expiry_comment, expiry_state, expiry_timestamp
from core.jobs import job_id, job_path, load_job, new_job, save_job
from core.proxy import proton_wg_proxy, redact_proxy, set_proxy, test_proton_api as probe_api
from core.ratelimit import AdaptiveCooldown, parse_cooldown_seconds
from core.selection import FEATURES, country_codes, matches_types
from core.service import ProtonWGService
from proton.session.exceptions import ProtonAPIError, ProtonAPINotReachable
from proton.session.transports.aiohttp import AiohttpTransport
from proton.vpn.session.servers.types import LogicalServer
from server import ConfigOptions, Preferences, ResumePayload, ScanPayload, app, save_preferences
from test_upgrades import ROOT, _running_test_server

spec = importlib.util.spec_from_file_location("cli", ROOT / "proton-vpn-wireguard-downloader.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


def logical(number, load=30, tier=0, features=0):
    return LogicalServer({
        "Name": f"NL#{number}", "Load": load, "Tier": tier, "Status": 1,
        "EntryCountry": "NL", "ExitCountry": "NL", "Features": features,
        "Servers": [
            {"EntryIP": f"192.0.2.{number}", "ExitIP": f"192.0.2.{number}",
             "Status": 1, "X25519PublicKey": base64.b64encode(bytes([number]) * 32).decode()},
            {"EntryIP": "192.0.2.200", "Status": 0, "X25519PublicKey": "offline"},
        ],
    })


class InputTests(unittest.TestCase):
    def test_country_and_type_filters(self):
        self.assertEqual(country_codes(["nl, SE", "de;nl"]), ["NL", "SE", "DE"])
        for invalid in ("USA", "N1", "ÑL"):
            with self.assertRaises(ValueError):
                country_codes([invalid])
        self.assertTrue(matches_types({FEATURES["p2p"]}, ["normal"]))
        self.assertFalse(matches_types({FEATURES["tor"]}, ["normal"]))
        self.assertTrue(matches_types({FEATURES["tor"]}, ["normal", "tor"]))

    def test_bad_inputs_rejected_before_start(self):
        for opt in ({"serverTypes":["bogus"]}, {"threshold":0}, {"features":["normal"]},
                    {"pingPorts":"-1,443"}, {"pingPorts":"65536"}, {"entryCountries":["nl1"]}):
            with self.assertRaises(ValidationError):
                ScanPayload(**opt)
        for opt in ({"prefix":"../"}, {"prefix":"a\\b"}, {"prefix":"line\n"}, {"defaultPort":0},
                    {"expireHours":-1}, {"cooldown":"inf"}, {"netshieldLevel":4}):
            with self.assertRaises(ValidationError):
                ConfigOptions(**opt)
        with self.assertRaises(ValueError):
            parse_cooldown_seconds("nan")

    def test_expiry_utc_and_boundary(self):
        with patch("core.configs.time.time", return_value=100):
            self.assertEqual(expiry_state(100), "expired")
            self.assertEqual(expiry_state(100 + 7*86400), "expiring")
            self.assertEqual(expiry_state(101 + 7*86400), "current")
            self.assertEqual(expiry_state(None), "unknown")
        self.assertEqual(expiry_timestamp(expiry_comment(1893456000)), 1893456000)
        self.assertIsNone(expiry_timestamp("# Expires = not-a-date"))
        self.assertEqual(expiry_comment(None), "")

    def test_cli_rejects_invalid_delays_before_sign_in(self):
        tool = cli.ProtonVpnConfigDownloader()
        for flag, value in (("--cooldown", "inf"), ("--pingtimeout", "nan"), ("--revokecooldown", "-2")):
            with (self.subTest(flag=flag), patch.object(sys, "argv", ["cli", flag, value]),
                  patch.object(sys, "stderr", io.StringIO()), patch.object(tool, "login") as login,
                  self.assertRaises(SystemExit) as error):
                tool.main()
            self.assertEqual(error.exception.code, 2)
            login.assert_not_called()

    def test_preferences_whitelist_and_roundtrip(self):
        data = Preferences.model_validate({
            "scan": {"entryCountries":["nl"], "serverTypes":["normal"]},
            "config": {"skipExisting":True, "proxy":"secret", "serverIds":["x"]},
            "password":"secret", "theme":"light",
        })
        store = {}
        with (patch("server.set_app_setting", side_effect=store.__setitem__),
              patch("server.get_app_setting", side_effect=store.get)):
            asyncio.run(save_preferences(data))
        self.assertNotIn("secret", json.dumps(store))
        self.assertNotIn("serverIds", store["preferences"]["config"])
        self.assertEqual(store["preferences"]["scan"]["entryCountries"], ["NL"])
        self.assertTrue(store["preferences"]["config"]["skipExisting"])

    def test_local_api_origin_and_private_responses(self):
        self.assertEqual(app.version, __version__)
        with _running_test_server() as base:
            with urllib.request.urlopen(base + "/api/status") as response:
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
                self.assertNotIn("unsafe-eval", response.headers["Content-Security-Policy"])
            for key, value in (("Origin","https://example.org"), ("Host","example.org"),
                               ("Sec-Fetch-Site","cross-site"), ("Origin","null")):
                request = urllib.request.Request(base + "/api/status", headers={key:value})
                with self.assertRaises(urllib.error.HTTPError) as result:
                    urllib.request.urlopen(request)
                self.assertIn(result.exception.code, [400,403])
                result.exception.close()

    def test_cli_flags_and_no_secrets_in_debug_logs(self):
        tool = cli.ProtonVpnConfigDownloader()
        args = ["cli", "--country", "nl,se", "--type", "normal,p2p", "--renew-days", "7",
                "-u", "fake", "-p", "fake", "-v", "2"]
        with patch.object(sys, "argv", args), patch.object(tool, "run", new=AsyncMock(return_value=0)) as run:
            self.assertEqual(tool.main(), 0)
        parsed = run.await_args.args[0]
        self.assertEqual(parsed.exitcountrycode, ["NL","SE"])
        self.assertEqual(parsed.server_types, ["normal","p2p"])
        key = base64.b64encode(b"X" * 32).decode()
        tool.logger = Mock(spec=logging.Logger)
        request = AsyncMock(side_effect=[
            {"PrivateKey":"--\n" + key + "\n--", "PublicKey":"--\nPUBLIC\n--"},
            {"SerialNumber":"S1", "ExpirationTime":1893456000},
        ])
        session = SimpleNamespace(async_api_request=request)
        keys = asyncio.run(tool.getKeyPair(session))
        server = cli.InternalServerItem()
        server.name, server.deviceName, server.entryIp = "NL#1", "NL-1", "192.0.2.1"
        server.publicKey = "peer"
        parsed.netshieldlevel = 2
        serial = asyncio.run(tool.registerConfig(session, server, keys, parsed))
        sent = request.await_args.kwargs["jsondata"]["Features"]
        self.assertIs(sent["SafeMode"], False)
        self.assertEqual(sent["NetShieldLevel"], 2)
        with tempfile.TemporaryDirectory() as tmp:
            parsed.dir, parsed.port = tmp, 51820
            asyncio.run(tool.generateConfig(server, keys, serial, parsed))
            text = (Path(tmp) / "NL-1.conf").read_text()
            self.assertEqual(expiry_timestamp(text), 1893456000)
            with patch("core.configs.time.time", return_value=1893456000 - 3600):
                self.assertTrue(tool.readExistingConfigs(Path(tmp)))
                self.assertFalse(tool.readExistingConfigs(Path(tmp), renew_days=7))
        self.assertNotIn(key, str(tool.logger.mock_calls))
        self.assertNotIn(keys[1], str(tool.logger.mock_calls))


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(directory.name)
        self.config = self.home / "xdg" / "proton-wg" / "config.json"
        self.config.parent.mkdir(parents=True)
        self.proxy = "http://account:example-password@[::1]:8080"
        self.config.write_text(json.dumps({"proxy": self.proxy, "unrelated": "ignored"}))
        self.stack.enter_context(patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / "xdg")}))
        self.stack.enter_context(patch("core.proxy.sys.platform", "linux"))
        self.stack.enter_context(patch.object(AiohttpTransport, "api_proxy", None))
        self.stack.enter_context(patch.object(ProtonWGService, "_active_keyring_info", return_value=("test", True)))

    def test_linux_config_locations_and_platform(self):
        self.assertEqual(proton_wg_proxy(), self.proxy)
        with patch("core.proxy.sys.platform", "darwin"):
            self.assertIsNone(proton_wg_proxy())
        with patch.object(Path, "home", return_value=self.home):
            os.environ.pop("XDG_CONFIG_HOME")
            self.assertIsNone(proton_wg_proxy())
            target = self.home / ".config" / "proton-wg" / "config.json"
            target.parent.mkdir(parents=True)
            target.write_text('{"proxy":"https://localhost"}')
            self.assertEqual(proton_wg_proxy(), "https://localhost")
            os.environ["XDG_CONFIG_HOME"] = "relative"
            self.assertEqual(proton_wg_proxy(), "https://localhost")
            target.write_text('{"proxy":""}')
            self.assertIsNone(proton_wg_proxy())

    def test_studio_proxy_precedence_and_direct_persist(self):
        saved = {}
        self.stack.enter_context(patch("core.service.get_app_setting", side_effect=saved.get))
        self.stack.enter_context(patch("core.service.set_app_setting", side_effect=saved.__setitem__))
        svc = ProtonWGService(str(self.home))
        original = self.config.read_bytes()
        svc._restore_proxy()
        self.assertEqual(AiohttpTransport.api_proxy, self.proxy)
        self.assertFalse(saved)
        status = svc.get_status()
        self.assertEqual(status["proxySource"], "proton-wg")
        self.assertEqual(status["proxy"], "http://***@[::1]:8080")
        self.assertNotIn("example-password", str(status))
        svc.apply_proxy("http://localhost:3128")
        svc._restore_proxy()
        self.assertEqual(svc.proxy_source, "studio")
        self.assertEqual(svc.proxy_url, "http://localhost:3128")
        svc.apply_proxy(None)
        self.assertIs(saved["proxy"], False)
        svc._restore_proxy()
        self.assertIsNone(AiohttpTransport.api_proxy)
        self.assertTrue(svc.config_proxy_available)
        svc.apply_proxy(None, from_config=True)
        self.assertIsNone(saved["proxy"])
        self.assertEqual(self.config.read_bytes(), original)
        self.config.write_text('{"proxy":"http://localhost:7890"}')
        svc._restore_proxy()
        self.assertEqual(svc.proxy_url, "http://localhost:7890")
        self.config.unlink()
        with self.assertRaises(ValueError):
            svc.apply_proxy(None, from_config=True)
        self.assertEqual(svc.proxy_url, "http://localhost:7890")

    def test_invalid_proxy_is_safe_to_display(self):
        self.stack.enter_context(patch("core.service.get_app_setting", return_value=None))
        svc = ProtonWGService(str(self.home))
        for content in ['{"proxy":', '[]', '{"proxy":false}', '{"proxy":"socks5://secret@host:8888"}',
                        '{"proxy":"http://secret@host:99999"}', " " * 65537]:
            with self.subTest(content=content[:40]):
                self.config.write_text(content)
                svc._restore_proxy()
                self.assertIsNone(svc.proxy_url)
                self.assertIn("config.json", svc.proxy_warning)
                self.assertNotIn("secret", str(svc.get_status()))
        self.assertEqual(redact_proxy("http://secret@host:broken"), "***")

    def test_cli_proxy_precedence(self):
        self.stack.enter_context(patch.object(cli, "DEFAULT_PROXY", ""))
        os.environ.pop("PROTON_PROXY", None)
        os.environ["HTTPS_PROXY"] = "http://localhost:8000"
        self.assertEqual(cli.resolve_cli_proxy(None), self.proxy)
        os.environ["PROTON_PROXY"] = "http://localhost:8001"
        self.assertEqual(cli.resolve_cli_proxy(None), "http://localhost:8001")
        self.assertEqual(cli.resolve_cli_proxy("http://localhost:8002"), "http://localhost:8002")
        os.environ.pop("PROTON_PROXY")
        self.config.unlink()
        self.assertEqual(cli.resolve_cli_proxy(None), "http://localhost:8000")

    async def test_bad_config_never_silently_signs_in_directly(self):
        saved = {}
        self.enterContext(patch("core.service.get_app_setting", side_effect=saved.get))
        self.enterContext(patch("core.service.set_app_setting", side_effect=saved.__setitem__))
        self.config.write_text('{"proxy":"socks5://localhost:1080"}')
        svc = ProtonWGService(str(self.home))
        with patch("core.service.ProtonSSO") as sso, patch("core.service.test_proton_api") as probe:
            status = svc.restore_saved_session_sync()
            self.assertIn("Reconnect", status["restoreWarning"])
            self.assertTrue(status["configProxyAvailable"])
            with self.assertRaisesRegex(ValueError, "Use direct"):
                await svc.login("demo", "unused")
            self.assertFalse((await svc.test_api())["ok"])
            sso.assert_not_called()
            probe.assert_not_called()
            svc.apply_proxy(None)
            svc._restore_proxy()
            self.assertIsNone(svc.proxy_warning)

    async def test_only_proton_transport_uses_current_proxy(self):
        session = Mock(authenticated=False, appversion="1", user_agent="test")
        session.environment = SimpleNamespace(tls_pinning_hashes=None, http_extra_headers={},
                                              http_base_url="https://example.invalid")
        transport = AiohttpTransport(session)
        env_before = dict(os.environ)
        with patch("aiohttp.ClientSession") as client:
            get = MagicMock()
            client.return_value.__aenter__.return_value.get = get
            response = get.return_value.__aenter__.return_value
            response.headers = {"content-type": "application/json"}
            response.json = AsyncMock(return_value={"Code": 1000})
            for proxy in (self.proxy, None):
                set_proxy(proxy)
                await transport.async_api_request("/tests/ping")
                self.assertEqual(get.call_args.kwargs["proxy"], proxy)
                self.assertEqual(dict(os.environ), env_before)
            get.side_effect = OSError(self.proxy)
            result = await probe_api(self.proxy)
            self.assertFalse(result["ok"])
            self.assertNotIn("example-password", str(result))

    async def test_imported_proxy_receives_connect_on_loopback(self):
        requests = []

        async def local_proxy(reader, writer):
            requests.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async with await asyncio.start_server(local_proxy, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            self.config.write_text(json.dumps({"proxy": f"http://demo:password@127.0.0.1:{port}"}))
            with patch("core.service.get_app_setting", return_value=None):
                ProtonWGService(str(self.home))._restore_proxy()
            session = Mock(authenticated=False, appversion="1", user_agent="test")
            session.environment = SimpleNamespace(tls_pinning_hashes=None, http_extra_headers={},
                                                  http_base_url="https://127.0.0.1:1")
            transport = AiohttpTransport(session)
            with self.assertRaises(ProtonAPINotReachable):
                await asyncio.wait_for(transport.async_api_request("/tests/ping"), 5)
        self.assertTrue(requests[0].startswith(b"CONNECT 127.0.0.1:1 HTTP/"))
        self.assertIn(b"Proxy-Authorization: Basic ", requests[0])


class WorkflowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        self.svc = svc = ProtonWGService(str(self.out))
        svc.session = SimpleNamespace(
            authenticated=True, loaded=True, vpn_account=SimpleNamespace(max_tier=0),
            server_list=SimpleNamespace(logicals=[
                logical(1, 70), logical(2, 15, features=4), logical(3, 25, 2, features=3)
            ]),
            async_api_request=AsyncMock(), logout=AsyncMock(),
        )
        svc._read_session_metadata(svc.session)
        self.opts = {"outputDir":str(self.out), "udpPing":False, "cooldown":0}
        await self.scan()

    async def scan(self, **options):
        self.svc.start_scan({"pingEnabled":False, **options})
        await self.svc._scan_task
        self.assertIsNone(self.svc.scan_state["error"])
        self.rows = list(self.svc._servers_by_id.values())

    async def test_stop_before_scan_starts(self):
        self.assertEqual(self.svc.cancel_scan()["phase"], "done")
        state = self.svc.start_scan({})
        task = self.svc._scan_task
        self.assertEqual(self.svc.cancel_scan()["phase"], "stopping")
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertFalse(state["scanning"])
        self.assertEqual(state["phase"], "cancelled")
        await self.scan()
        self.assertEqual(len(self.rows), 2)

    async def test_stop_while_fetching_servers(self):
        started = asyncio.Event()

        async def fetch():
            started.set()
            await asyncio.Event().wait()

        self.svc.session.fetch_session_data = fetch
        state = self.svc.start_scan({"refresh": True})
        await asyncio.wait_for(started.wait(), 2)
        self.svc.cancel_scan()
        with self.assertRaises(asyncio.CancelledError):
            await self.svc._scan_task
        self.assertEqual(state["phase"], "cancelled")
        self.assertIsNone(state["error"])
        self.assertFalse(state["scanning"])

    async def test_stop_cancels_active_and_queued_checks_then_rescans(self):
        started = asyncio.Event()
        stopped = asyncio.Event()

        async def check(*args):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                stopped.set()

        with (patch("core.scanner.PING_CONCURRENCY", 1),
              patch("core.scanner.tcp_ping", side_effect=check) as probe):
            state = self.svc.start_scan({"pingMethod": "tcp"})
            await asyncio.wait_for(started.wait(), 2)
            self.assertEqual(state["phase"], "pinging")
            self.svc.cancel_scan()
            self.svc.cancel_scan()
            self.assertIs(self.svc.start_scan({}), state)
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(self.svc._scan_task, 2)
            self.assertTrue(stopped.is_set())
            probe.assert_awaited_once()
        self.assertFalse(state["scanning"])
        self.assertEqual(state["phase"], "cancelled")
        self.assertFalse(state["servers"])
        self.assertFalse(self.svc._servers_by_id)
        self.assertIsNone(state["error"])
        with patch("core.scanner.tcp_ping", return_value=25):
            await self.scan(pingEnabled=True, pingMethod="tcp")
        self.assertEqual(self.svc.scan_state["reachableCount"], 2)
        self.assertEqual(self.svc.cancel_scan()["phase"], "done")

    async def test_sort_plan_and_feature_explanations(self):
        self.assertEqual([s.load for s in self.rows], [15,70])
        await self.scan(serverTypes=["tor","normal"], features=["p2p"])
        self.assertEqual([s.name for s in self.rows], ["NL#2"])
        await self.scan(serverTypes=["tor"])
        self.assertFalse(self.rows)
        self.assertIn("higher plan", self.svc.scan_state["hint"])
        await self.scan(threshold=10)
        self.assertIn("load limit", self.svc.scan_state["hint"])
        self.svc.max_tier = 2
        await self.scan(serverTypes=["tor"])
        self.assertEqual([s.name for s in self.rows], ["NL#3"])

    async def test_covered_skip_requires_matching_account_and_peer(self):
        srv = self.rows[0]
        config = (f"# Serial Number = serial-1\nPrivateKey = private\nPublicKey = {srv.public_key}\n"
                  f"Endpoint = {srv.entry_ip}:51820\n")
        (self.out / "old.conf").write_text(config)
        self.opts["skipExisting"] = True
        with (patch.object(self.svc,"_get_key_pair", return_value=("public","private")) as keys,
              patch.object(self.svc,"_register_certificate", return_value="S2")):
            for state, serial, expected in (("current","serial-1",0), ("expiring","serial-1",1), ("current","other",1)):
                keys.reset_mock()
                with patch.object(self.svc, "list_certificates", return_value=[
                    {"serialNumber":serial, "expiryState":state}
                ]):
                    self.svc.start_generate([srv.id], self.opts)
                    await self.svc._gen_task
                self.assertEqual(keys.await_count, expected)
                self.assertIsNone(self.svc.gen_state["error"])
                self.assertEqual(self.svc.gen_state["done"],1)
                self.assertIsNone(load_job(self.out))
        self.assertEqual((self.out/"old.conf").read_text(),config)

    async def test_new_file_expiry_no_overwrite_and_no_duplicate_ids(self):
        srv = self.rows[0]
        (self.out / "NL-2-FREE.conf").write_text("old")
        self.svc.session.async_api_request.return_value = {"SerialNumber":"new", "ExpirationTime":1893456000}
        with patch.object(self.svc,"_get_key_pair", return_value=("public","private")):
            self.svc.start_generate([srv.id,srv.id], self.opts)
            await self.svc._gen_task
        self.assertEqual(self.svc.gen_state["createdFiles"], ["NL-2-FREE-2.conf"])
        files = self.svc.list_configs()
        generated = next(c for c in files if c["serialNumber"] == "new")
        self.assertEqual(generated["expiresAt"], 1893456000)
        self.assertNotIn("private", json.dumps(files))
        self.assertEqual((self.out/"NL-2-FREE.conf").read_text(),"old")

    async def test_protect_queue_and_recheck_on_resume(self):
        job = new_job(self.out,self.rows,dict(self.opts,skipExisting=True))
        self.assertTrue(job["options"]["skipExisting"])
        with self.assertRaisesRegex(ValueError,"unfinished"):
            self.svc.start_generate([self.rows[0].id],self.opts)
        self.assertEqual(load_job(self.out),job)
        job["options"]["prefix"] = "../bad"
        save_job(self.out,job)
        with self.assertRaisesRegex(ValueError,"prefix"):
            self.svc.start_resume()
        self.assertTrue(self.svc.discard_pending_job())
        with self.assertRaisesRegex(ValueError,"latest"):
            self.svc.start_generate(["bad"],self.opts)

    async def test_pause_on_rate_limit_preserves_wait(self):
        with (patch.object(self.svc, "_get_key_pair", side_effect=ProtonAPIError(
                  429,{"Retry-After":"650"},{"Code":429,"Error":"Slow down"})),
              patch.object(self.svc, "_wait_cooldown",return_value=False)):
            self.svc.start_generate([self.rows[0].id],self.opts)
            with self.assertRaises(ValueError):
                self.svc.discard_pending_job()
            await self.svc._gen_task
        job = load_job(self.out)
        self.assertEqual(job["cooldownSeconds"],650)
        delay = AdaptiveCooldown()
        delay.raise_to(job["cooldownSeconds"])
        self.assertEqual(delay.next_wait_seconds,650)
        self.assertEqual(job["done"],[])

    async def test_malformed_queue_rejected_by_both_clients_before_registration(self):
        tool = cli.ProtonVpnConfigDownloader()
        args = SimpleNamespace(dir=str(self.out))
        job = new_job(self.out, self.rows, self.opts)
        for key, bad in (
            ("deviceName", "../other"), ("deviceName", "bad\nname"),
            ("endpointPorts", ["443\nextra"]), ("endpointPorts", [0]),
            ("endpointPorts", [True]), ("openPorts", {"65536": 1}),
            ("udpPorts", {"443": float("nan")}), ("score", "22\ntext"),
            ("ping", float("inf")), ("tier", []), ("publicKey", ""),
        ):
            with self.subTest(field=key, bad=bad):
                invalid = dict(job, pending=[job["pending"][0], {**job["pending"][1], key:bad}])
                path = save_job(self.out, invalid)
                before = path.read_bytes()
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    tool.loadJob(args)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    self.svc.start_resume()
                self.assertIsNone(self.svc.get_status()["pendingJob"])
                self.assertEqual(path.read_bytes(), before)
        self.svc.session.async_api_request.assert_not_called()

    async def test_bad_saved_options_and_timing_do_not_break_status(self):
        job = new_job(self.out, self.rows, self.opts)
        for bad in ({"lastRequestAt": []}, {"cooldownSeconds": float("inf")},
                    {"options": {"defaultPort": -1}}, {"options": {"cooldown": "NaN"}},
                    {"options": {"pingTimeout": "inf"}}, {"options": {"expirehours": "X"}}):
            save_job(self.out, {**job, **bad})
            self.assertIsNone(self.svc.get_status()["pendingJob"])
            with self.assertRaisesRegex(ValueError, "Cannot read"):
                self.svc.start_generate([self.rows[0].id], self.opts)
        with self.assertRaises(ValidationError):
            ResumePayload(useCurrentOptions=True, wgOptions={"defaultPort": 99999})

    async def test_inaccessible_server_preserves_entire_queue(self):
        job = new_job(self.out, self.rows, self.opts)
        before = job_path(self.out).read_bytes()
        self.svc.session.server_list.logicals = [logical(2)]
        self.svc.session.client_config = SimpleNamespace(wireguard_ports=SimpleNamespace(udp=[51820]))
        tool = cli.ProtonVpnConfigDownloader()
        tool.freeOnly = True
        with self.assertRaisesRegex(ValueError, "Queue unchanged"):
            tool.serversFromJob(self.svc.session, job, SimpleNamespace(port=51820))
        with patch.object(self.svc, "_get_key_pair") as keys:
            self.svc.start_resume()
            await self.svc._gen_task
            keys.assert_not_called()
        self.assertIn("Queue unchanged", self.svc.gen_state["error"])
        self.assertEqual(self.svc.get_pending_job()["remainingCount"], 2)
        self.assertEqual(job_path(self.out).read_bytes(), before)

    async def test_legacy_resume_and_read_only_summary(self):
        job = new_job(self.out, self.rows[:1], self.opts)
        item = job["pending"][0]
        item.pop("deviceName")
        item["endpointPorts"] = None
        save_job(self.out, job)
        tool = cli.ProtonVpnConfigDownloader()
        tool.freeOnly = True
        self.svc.session.client_config = SimpleNamespace(wireguard_ports=SimpleNamespace(udp=[51820]))
        servers = tool.serversFromJob(self.svc.session, load_job(self.out), SimpleNamespace(prefix="",port=51820))
        self.assertEqual(servers[0].deviceName, "NL-2-FREE")
        self.assertEqual(servers[0].endpointPorts, [51820])
        job["done"] = [job_id(item["name"], item["entryIp"], item["publicKey"])]
        path = save_job(self.out, job)
        self.assertIsNone(self.svc.get_pending_job())
        self.assertTrue(path.is_file())

    async def test_resume_rechecks_ports_and_honors_explicit_overrides(self):
        self.svc.allowed_udp_ports = [443, 51820]
        with self.assertRaisesRegex(ValueError, "port"):
            self.svc.start_generate([self.rows[0].id], dict(self.opts, defaultPort=7))
        self.assertFalse(job_path(self.out).exists())
        job = new_job(self.out, self.rows[:1], dict(self.opts, defaultPort=51820))
        self.svc.allowed_udp_ports = [443]
        with (patch.object(self.svc, "_get_key_pair", return_value=("public", "private")) as keys,
              patch.object(self.svc, "_register_certificate", return_value="S1")):
            self.svc.start_resume()
            await self.svc._gen_task
            self.assertIn("Queue unchanged", self.svc.gen_state["error"])
            keys.assert_not_called()
            self.assertEqual(load_job(self.out), job)
            self.svc.start_resume(override_options={"defaultPort":443})
            await self.svc._gen_task
        self.assertIsNone(self.svc.gen_state["error"])
        config = self.out / self.svc.gen_state["createdFiles"][0]
        self.assertIn("Endpoint = " + self.rows[0].entry_ip + ":443", config.read_text())

    async def test_revoke_blocks_account_and_generation_until_cancelled(self):
        waiting = asyncio.Event()
        async def delayed_list():
            waiting.set()
            await asyncio.Event().wait()

        with patch.object(self.svc, "list_certificates", side_effect=delayed_list):
            task = asyncio.create_task(self.svc.revoke_all_certificates())
            await asyncio.wait_for(waiting.wait(), timeout=2)
            try:
                self.assertTrue(self.svc.get_status()["revoking"])
                with self.assertRaisesRegex(ValueError, "revocation"):
                    await self.svc.logout()
                with self.assertRaisesRegex(ValueError, "revocation"):
                    self.svc.start_generate([self.rows[0].id], self.opts)
                with self.assertRaisesRegex(ValueError, "revocation"):
                    await self.svc.revoke_certificate("S1")
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        self.assertFalse(self.svc.get_status()["revoking"])
        self.svc.session.async_api_request.assert_not_called()

    async def test_revocation_stops_if_session_changes_between_requests(self):
        async def change_session(_):
            self.svc.session = SimpleNamespace(authenticated=True, async_api_request=AsyncMock())
        initial = self.svc.session
        initial.async_api_request.return_value = {"Count":1}
        certs = [{"serialNumber":"first"}, {"serialNumber":"second"}]
        with (patch.object(self.svc, "list_certificates", return_value=certs),
              patch("core.service.asyncio.sleep", side_effect=change_session),
              self.assertRaisesRegex(ValueError, "account changed")):
            await self.svc.revoke_all_certificates()
        initial.async_api_request.assert_awaited_once()
        self.svc.session.async_api_request.assert_not_called()
        self.assertFalse(self.svc.get_status()["revoking"])

    async def test_logout_invalidates_scan(self):
        session = self.svc.session
        status = await self.svc.logout()
        session.logout.assert_awaited_once()
        self.assertFalse(status["authenticated"])
        self.assertFalse(status["username"])
        self.assertIsNone(self.svc.session)
        self.assertFalse(self.svc._servers_by_id)
        self.assertFalse(self.svc.scan_state["servers"])

    async def test_symlinks_not_exported_or_read(self):
        target = self.out / "other.txt"
        target.write_text("unrelated")
        link = self.out / "link.conf"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("Creating a symlink requires OS permission")
        self.assertEqual(self.svc.list_configs(),[])
        with self.assertRaises(ValueError):
            self.svc.get_config_detail(link.name)
        with zipfile.ZipFile(io.BytesIO(self.svc.export_configs_zip())) as archive:
            self.assertEqual(archive.namelist(),[])
