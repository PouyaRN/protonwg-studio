"""Offline regression tests for the 1.1 UI, CLI, selection and queue paths."""

import asyncio
import base64
import importlib.util
import io
import json
import logging
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from pydantic import ValidationError

from core import __version__
from core.configs import expiry_comment, expiry_state, expiry_timestamp
from core.jobs import load_job, new_job, save_job
from core.ratelimit import AdaptiveCooldown, parse_cooldown_seconds
from core.selection import FEATURES, country_codes, matches_types
from core.service import ProtonWGService
from proton.session.exceptions import ProtonAPIError
from proton.vpn.session.servers.types import LogicalServer
from server import ConfigOptions, Preferences, ScanPayload, app, save_preferences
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

    async def test_logout_invalidates_scan(self):
        await self.svc.logout()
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
