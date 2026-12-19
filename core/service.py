"""High-level application service powering ProtonWG Studio."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import os
import re
import time
import zipfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, cast

import segno

from proton.keyring import Keyring
from proton.keyring.os_keyring import KeyringBackendOS, get_app_setting, set_app_setting
from proton.keyring.textfile import KeyringBackendJsonFiles
from proton.loader import Loader
from proton.session.environments import ProdEnvironment
from proton.session.exceptions import ProtonAPIAuthenticationNeeded, ProtonAPIError
from proton.session.transports.aiohttp import AiohttpTransport
from proton.sso import ProtonSSO
from proton.vpn.session.session import VPNSession

from .configs import config_files, expiry_comment, expiry_state, expiry_timestamp, local_peers, validate_stem
from .selection import FEATURES, matches_types
from .jobs import (
    clear_job,
    job_id,
    job_path,
    load_job,
    new_job,
    options_from_job_dict,
    save_job,
    server_from_job_dict,
    summarize_job,
)
from .proxy import detect_local_proxies, proton_wg_proxy, redact_proxy, set_proxy, test_proton_api
from .ratelimit import (
    AdaptiveCooldown,
    COOLDOWN_REVOKE_START,
    parse_cooldown_seconds,
    retry_after_seconds,
)
from .scanner import (
    UDP_SETTLE_SECONDS,
    make_device_name,
    ping_ips,
    score_server,
    udp_ping_ports,
)

PROTONVPN_VERSION = "6.1.2"
PROTONVPN_APP_VERSION = f"LinuxVPN_{PROTONVPN_VERSION}"
USER_AGENT = f"ProtonVPN/{PROTONVPN_VERSION} (Linux)"

def _configure_proton_loaders() -> None:
    Loader.set_all("transport", {"AiohttpTransport": AiohttpTransport})
    Loader.set_all(
        "keyring",
        {
            "KeyringBackendOS": KeyringBackendOS,
            "KeyringBackendJsonFiles": KeyringBackendJsonFiles,
        },
    )
    Loader.set_all("environment", {"prod": ProdEnvironment})


@dataclass
class ServerRecord:
    id: str
    name: str
    device_name: str
    entry_country: str
    exit_country: str
    tier: int
    entry_ip: str
    exit_ip: str
    public_key: str
    load: int
    features: list[str]
    ping: Optional[float] = None
    icmp_ok: Optional[bool] = None
    icmp_rtt: Optional[float] = None
    open_ports: dict[int, float] = field(default_factory=dict)
    score: Optional[int] = None
    udp_ports: dict[int, float] = field(default_factory=dict)
    endpoint_ports: list[int] = field(default_factory=list)
    port_source: str = "default"
    expires_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "deviceName": self.device_name,
            "entryCountry": self.entry_country,
            "exitCountry": self.exit_country,
            "tier": self.tier,
            "entryIp": self.entry_ip,
            "exitIp": self.exit_ip,
            "publicKey": self.public_key,
            "load": self.load,
            "features": self.features,
            "ping": round(self.ping, 1) if self.ping is not None else None,
            "icmpOk": self.icmp_ok,
            "icmpRtt": round(self.icmp_rtt, 1) if self.icmp_rtt is not None else None,
            "openPorts": {str(k): round(v, 1) for k, v in self.open_ports.items()},
            "score": self.score,
            "udpPorts": {str(k): round(v, 1) for k, v in self.udp_ports.items()},
            "endpointPorts": self.endpoint_ports,
            "portSource": self.port_source,
        }


class ProtonWGService:
    """Stateful orchestrator for authentication, scanning, config generation, and certificates."""

    def __init__(self, default_output_dir: str = "./configs") -> None:
        _configure_proton_loaders()
        self.session: Optional[VPNSession] = None
        self.pending_2fa_session: Optional[VPNSession] = None
        self._pending_sso: Optional[ProtonSSO] = None
        self.username: str = ""
        self.plan_label: str = "Not Signed In"
        self.max_tier: int = 0
        self.proxy_url: Optional[str] = None
        self.proxy_source = "direct"
        self.proxy_warning: str | None = None
        self.config_proxy_available = False
        self.output_dir: str = default_output_dir
        self.session_source: Optional[str] = None
        self.restoring_session: bool = False
        self.restore_error: Optional[str] = None
        self.restore_warning: Optional[str] = None
        self._last_servers_mode: str = "auto"
        self._carried_revoke_cooldown: float = 0.0
        self._countries: dict[str, list[str]] = {}

        self.allowed_udp_ports: list[int] = [443, 88, 1224, 51820, 500, 4500]
        self.allowed_tcp_ports: list[int] = [443, 7770, 8443]

        self.scan_state: dict[str, Any] = {
            "scanning": False,
            "phase": "idle",
            "progress": 0,
            "total": 0,
            "reachableCount": 0,
            "unreachableCount": 0,
            "servers": [],
            "countries": [],
            "exitCountries": [],
            "error": None,
        }
        self._servers_by_id: dict[str, ServerRecord] = {}
        self._scan_task: Optional[asyncio.Task] = None

        self.gen_state: dict[str, Any] = {
            "generating": False,
            "paused": False,
            "currentServer": None,
            "done": 0,
            "total": 0,
            "cooldownRemaining": 0,
            "logs": [],
            "createdFiles": [],
            "error": None,
            "cancelRequested": False,
            "pendingJob": None,
        }
        self._gen_task: Optional[asyncio.Task] = None
        self._revocation_task: Optional[asyncio.Task] = None

    def _require_no_revocation(self) -> None:
        if self._revocation_task:
            raise ValueError("Wait for certificate revocation to finish first.")

    def _add_gen_log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.gen_state["logs"].append(f"[{ts}] {msg}")
        if len(self.gen_state["logs"]) > 200:
            self.gen_state["logs"] = self.gen_state["logs"][-200:]

    def _active_keyring_info(self) -> tuple[str, bool]:
        try:
            cls = Loader.get("keyring")
            if cls is KeyringBackendOS:
                return f"OS Keyring ({KeyringBackendOS.backend_display_name()})", True
            return "JSON File Fallback", False
        except Exception:
            return "Unavailable", False

    def get_status(self) -> dict[str, Any]:
        keyring_label, keyring_secure = self._active_keyring_info()
        return {
            "authenticated": bool(self.session and self.session.authenticated),
            "twofaRequired": self.pending_2fa_session is not None,
            "username": self.username,
            "plan": self.plan_label,
            "maxTier": self.max_tier,
            "countries": self._countries.get("entry", []),
            "exitCountries": self._countries.get("exit", []),
            "proxy": redact_proxy(self.proxy_url or ""),
            "proxyConfigured": bool(self.proxy_url),
            "proxySource": self.proxy_source,
            "proxyWarning": self.proxy_warning,
            "configProxyAvailable": self.config_proxy_available,
            "outputDir": self.output_dir,
            "allowedUdpPorts": self.allowed_udp_ports,
            "allowedTcpPorts": self.allowed_tcp_ports,
            "scanning": self.scan_state["scanning"],
            "generating": self.gen_state["generating"],
            "revoking": self._revocation_task is not None,
            "keyringBackend": keyring_label,
            "keyringSecure": keyring_secure,
            "sessionSource": self.session_source,
            "restoringSession": self.restoring_session,
            "restoreError": self.restore_error,
            "restoreWarning": self.restore_warning,
            "pendingJob": self.get_pending_job(),
        }

    # --- Proxy ---

    async def detect_proxies(self) -> list[dict]:
        return await detect_local_proxies()

    async def test_api(self, proxy: str | None = None) -> dict:
        if not proxy and self.proxy_warning:
            return {"ok": False, "status": None, "latency_ms": None, "error": self.proxy_warning}
        target = proxy if proxy is not None else self.proxy_url
        return await test_proton_api(target)

    def _restore_proxy(self) -> None:
        saved = get_app_setting("proxy")
        self.proxy_warning = None
        try:
            configured = proton_wg_proxy()
            self.config_proxy_available = bool(configured)
        except ValueError as exc:
            configured = None
            self.config_proxy_available = True  # Allow retry after the file is corrected.
            if saved is None:
                self.proxy_warning = str(exc)
        # False explicitly means direct. An absent key follows the Linux config.
        source = "proton-wg"
        if saved is False:
            configured = None
        elif isinstance(saved, str) and saved.strip():
            configured, source = saved, "studio"
        try:
            self.proxy_url = set_proxy(configured)
        except ValueError as exc:
            self.proxy_url = set_proxy(None)
            self.proxy_warning = str(exc)
        self.proxy_source = source if self.proxy_url else "direct"
        if self.proxy_warning:
            self.proxy_warning += " Check the proxy or choose Use direct."

    def apply_proxy(self, proxy: str | None, *, from_config: bool = False) -> dict[str, Any]:
        if from_config:
            proxy = proton_wg_proxy()
            if not proxy:
                raise ValueError("No proxy is set in proton-wg/config.json.")
        self.proxy_url = set_proxy(proxy)
        self.proxy_source = "proton-wg" if from_config else "studio" if self.proxy_url else "direct"
        self.proxy_warning = None
        # Following proton-wg must never copy its credentials into Studio's store.
        set_app_setting("proxy", None if from_config else self.proxy_url or False)
        return {"proxy": redact_proxy(self.proxy_url or ""), "proxyConfigured": bool(self.proxy_url)}

    # --- Auth ---

    @staticmethod
    def _sso_account_key(account_name: str) -> str:
        encoded = base64.b32encode(account_name.encode("utf8")).decode("ascii").rstrip("=").lower()
        return f"proton-sso-account-{encoded}"

    def _migrate_legacy_json_keyring(self) -> None:
        try:
            if Loader.get("keyring") is not KeyringBackendOS:
                return
        except Exception:
            return

        os_kr = KeyringBackendOS()
        json_kr = KeyringBackendJsonFiles()
        try:
            existing = os_kr["proton-sso-accounts"]
            if existing:
                return
        except KeyError:
            pass
        except Exception:
            return

        try:
            legacy_accounts = json_kr["proton-sso-accounts"]
        except KeyError:
            return
        except Exception:
            return

        if not isinstance(legacy_accounts, list) or not legacy_accounts:
            return

        migrated_accounts: list[str] = []
        try:
            for account_name in legacy_accounts:
                if not isinstance(account_name, str) or not account_name:
                    continue
                acct_key = self._sso_account_key(account_name)
                try:
                    data = json_kr[acct_key]
                except KeyError:
                    continue
                if isinstance(data, dict) and data.get("AccountName") == account_name:
                    os_kr[acct_key] = data
                    if os_kr[acct_key] == data:
                        migrated_accounts.append(account_name)

            if migrated_accounts:
                os_kr["proton-sso-accounts"] = migrated_accounts
                if os_kr["proton-sso-accounts"] == migrated_accounts:
                    for account_name in migrated_accounts:
                        try:
                            del json_kr[self._sso_account_key(account_name)]
                        except KeyError:
                            pass
                    try:
                        del json_kr["proton-sso-accounts"]
                    except KeyError:
                        pass
        except Exception:
            # Never remove legacy JSON entries if OS Keyring migration did not fully verify.
            return

    def restore_saved_session_sync(self) -> dict[str, Any]:
        self._require_no_revocation()
        self._restore_proxy()
        # A broken proxy preference must not cause a silent direct sign-in.
        if self.proxy_warning:
            self.restore_warning = "Automatic sign-in paused. Check the proxy and choose Reconnect."
            return self.get_status()

        self.restore_warning = None
        self._migrate_legacy_json_keyring()

        try:
            sso = ProtonSSO(user_agent=USER_AGENT, appversion=PROTONVPN_APP_VERSION)
            session = cast(VPNSession, sso.get_default_session(override_class=VPNSession))
        except Exception:
            return self.get_status()

        if session.logged_in:
            self.session = session
            self.username = session.AccountName or ""
            self.session_source = "keyring"
            self.restore_error = None
            self.restore_warning = None
            self._read_session_metadata(session)
        return self.get_status()

    async def refresh_restored_session(self) -> dict[str, Any]:
        if not self.session or not self.session.authenticated:
            return self.get_status()
        if self.session.loaded:
            return self.get_status()

        self.restoring_session = True
        self.restore_error = None
        self.restore_warning = None
        try:
            await self.session.fetch_session_data()
            self._read_session_metadata(self.session)
        except ProtonAPIAuthenticationNeeded:
            try:
                self.session._clear_local_data()
                self.session._requests_unlock(account_name=self.username)
            except Exception:
                pass
            self.session = None
            self.username = ""
            self.plan_label = "Not Signed In"
            self.max_tier = 0
            self.session_source = None
            self.restore_error = "Saved session expired; please sign in again."
        except Exception as exc:
            # Keep the restored session so user can configure/fix proxy and retry.
            self.restore_warning = f"Could not refresh saved session ({exc}). Configure proxy if needed and reconnect."
        finally:
            self.restoring_session = False
        return self.get_status()

    def _read_session_metadata(self, session: VPNSession) -> None:
        try:
            self.max_tier = int(session.vpn_account.max_tier)
        except Exception:
            self.max_tier = 0

        try:
            plan_name = getattr(session.vpn_account, "plan_title", None) or getattr(
                session.vpn_account, "plan_name", None
            )
        except Exception:
            plan_name = None

        if plan_name:
            self.plan_label = str(plan_name)
        elif self.max_tier >= 2:
            self.plan_label = "Proton Plus"
        elif self.max_tier == 1:
            self.plan_label = "Proton Basic"
        else:
            self.plan_label = "Proton Free"

        try:
            self.allowed_udp_ports = sorted(int(p) for p in session.client_config.wireguard_ports.udp)
        except Exception:
            self.allowed_udp_ports = [443, 88, 1224, 51820, 500, 4500]

        tcp_ports: set[int] = set()
        for attr in ("wireguard_ports", "openvpn_ports"):
            try:
                tcp_ports.update(int(p) for p in getattr(session.client_config, attr).tcp)
            except Exception:
                pass
        self.allowed_tcp_ports = sorted(tcp_ports) or [443]
        logicals = getattr(getattr(session, "server_list", None), "logicals", ())
        allowed = [s for s in logicals if s.enabled and int(s.tier) <= self.max_tier]
        self._countries = {
            "entry": sorted({s.entry_country for s in allowed if s.entry_country}),
            "exit": sorted({s.exit_country for s in allowed if s.exit_country}),
        }

    async def login(self, username: str, password: str, proxy: str | None = None) -> dict[str, Any]:
        self._require_no_revocation()
        if self.session and self.session.authenticated:
            raise ValueError("Sign out before switching accounts.")
        if proxy is not None:
            self.apply_proxy(proxy)
        if self.proxy_warning:
            raise ValueError(self.proxy_warning)

        clean_user = username.strip()
        sso = ProtonSSO(user_agent=USER_AGENT, appversion=PROTONVPN_APP_VERSION)
        session = cast(VPNSession, sso.get_session(clean_user, override_class=VPNSession))

        result = await session.login(clean_user, password)
        if not result.authenticated:
            raise ValueError("Invalid Proton username or password.")

        if result.twofa_required:
            self.pending_2fa_session = session
            self._pending_sso = sso
            self.username = clean_user
            return {"authenticated": False, "twofaRequired": True, "username": self.username}

        if not result.success:
            raise ValueError("Unable to authenticate with ProtonVPN.")

        try:
            await session.fetch_session_data()
        except ProtonAPIAuthenticationNeeded:
            try:
                await session.logout()
            except Exception:
                session._clear_local_data()
            result = await session.login(clean_user, password)
            if not result.authenticated:
                raise ValueError("Invalid Proton username or password.")
            if result.twofa_required:
                self.pending_2fa_session = session
                self._pending_sso = sso
                self.username = clean_user
                return {"authenticated": False, "twofaRequired": True, "username": self.username}
            if not result.success:
                raise ValueError("Unable to authenticate with ProtonVPN.")
            await session.fetch_session_data()

        try:
            sso.set_default_account(clean_user)
        except KeyError:
            pass

        self.session = session
        self.pending_2fa_session = None
        self._pending_sso = None
        self.username = clean_user
        self.session_source = "login"
        self.restore_error = None
        self.restore_warning = None
        self._read_session_metadata(session)
        return self.get_status()

    async def submit_2fa(self, code: str) -> dict[str, Any]:
        self._require_no_revocation()
        if not self.pending_2fa_session:
            raise ValueError("No pending 2FA session.")
        session = self.pending_2fa_session
        result = await session.provide_2fa(code.strip())
        if result.twofa_required or not result.success:
            raise ValueError("Invalid 2FA code.")
        await session.fetch_session_data()
        sso = self._pending_sso or ProtonSSO(user_agent=USER_AGENT, appversion=PROTONVPN_APP_VERSION)
        try:
            sso.set_default_account(self.username)
        except KeyError:
            pass
        self.session = session
        self.pending_2fa_session = None
        self._pending_sso = None
        self.session_source = "login"
        self.restore_error = None
        self.restore_warning = None
        self._read_session_metadata(session)
        return self.get_status()

    async def logout(self) -> dict[str, Any]:
        self._require_no_revocation()
        if self.gen_state["generating"] or self.scan_state["scanning"]:
            raise ValueError("Stop the scan or pause generation before signing out.")
        prev_username = self.username
        if self.session and self.session.authenticated:
            try:
                await self.session.logout()
            except Exception:
                try:
                    self.session._clear_local_data()
                    self.session._requests_unlock(account_name=prev_username)
                except Exception:
                    pass
        self.session = None
        self.pending_2fa_session = None
        self._pending_sso = None
        self.username = ""
        self.plan_label = "Not Signed In"
        self.max_tier = 0
        self._countries.clear()
        self._servers_by_id.clear()
        self.scan_state.update(phase="idle", servers=[], countries=[], exitCountries=[], error=None,
                               reachableCount=0, unreachableCount=0, progress=0, total=0)
        self.gen_state.update(logs=[], createdFiles=[], done=0, total=0, error=None)
        self.session_source = None
        self.restore_error = None
        self.restore_warning = None
        return self.get_status()

    # --- Server Scan ---

    def _require_session(self) -> VPNSession:
        if not self.session or not self.session.authenticated:
            raise ValueError("Please sign in to your Proton account first.")
        return self.session

    def start_scan(self, options: dict[str, Any]) -> dict[str, Any]:
        self._require_session()
        if self.scan_state["scanning"]:
            return self.scan_state
        if self.gen_state["generating"]:
            raise ValueError("Pause generation before starting a new scan.")
        self._servers_by_id.clear()
        self.scan_state = {
            "scanning": True,
            "phase": "fetching",
            "progress": 0,
            "total": 0,
            "reachableCount": 0,
            "unreachableCount": 0,
            "servers": [],
            "countries": self.scan_state.get("countries", []),
            "exitCountries": self.scan_state.get("exitCountries", []),
            "error": None,
        }
        self._scan_task = asyncio.create_task(self._run_scan(options))
        self._scan_task.add_done_callback(self._scan_finished)
        return self.scan_state

    def cancel_scan(self) -> dict[str, Any]:
        task = self._scan_task
        if task and self.scan_state["phase"] != "stopping" and task.cancel():
            self.scan_state["phase"] = "stopping"
        return self.scan_state

    def _scan_finished(self, task: asyncio.Task) -> None:
        # Cancellation can happen before _run_scan enters its try block.
        if task.cancelled():
            self.scan_state["phase"] = "cancelled"
        self.scan_state["scanning"] = False
        self._scan_task = None

    async def _run_scan(self, options: dict[str, Any]) -> None:
        try:
            session = self._require_session()
            if not getattr(session, "server_list", None) or options.get("refresh", False):
                await session.fetch_session_data()
                self._read_session_metadata(session)

            servers_mode = options.get("serversMode", "auto")
            self._last_servers_mode = servers_mode
            free_only = servers_mode == "free" or self.max_tier == 0

            entry_countries = {c.upper() for c in options.get("entryCountries", []) if c}
            exit_countries = {c.upper() for c in options.get("exitCountries", []) if c}
            req_features = {FEATURES[f] for f in options.get("features", [])}
            types = options.get("serverTypes", [])
            threshold = int(options.get("threshold", 100))
            unique_entry_ips = bool(options.get("uniqueEntryIps", True))
            ping_enabled = bool(options.get("pingEnabled", True))
            ping_method = options.get("pingMethod", "either")
            ping_timeout = float(options.get("pingTimeout", 2.0))
            sort_by = options.get("sortBy", "bestscore")
            prefix = str(options.get("prefix", ""))

            raw_ports = str(options.get("pingPorts", "auto")).strip()
            if raw_ports.lower() == "auto" or not raw_ports:
                tcp_ports = list(self.allowed_tcp_ports)
            else:
                tcp_ports = sorted({int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit()})
                if not tcp_ports:
                    tcp_ports = list(self.allowed_tcp_ports)

            all_countries: set[str] = set()
            all_exit_countries: set[str] = set()
            candidates: list[ServerRecord] = []
            seen_identities: set[tuple[str, str, str, str]] = set()
            blocked_by_plan = above_threshold = False

            for logical in session.server_list.logicals:
                if not logical.enabled:
                    continue
                tier = int(logical.tier)
                allowed = tier <= self.max_tier and (not free_only or tier == 0)
                if tier <= self.max_tier:
                    all_countries.add(str(logical.entry_country))
                    all_exit_countries.add(str(logical.exit_country))
                if entry_countries and logical.entry_country not in entry_countries:
                    continue
                if exit_countries and logical.exit_country not in exit_countries:
                    continue

                logical_feats = set(logical.features)
                if not req_features <= logical_feats or not matches_types(logical_feats, types):
                    continue
                if not allowed:
                    blocked_by_plan = True
                    continue
                if logical.load > threshold:
                    above_threshold = True
                    continue

                feat_names = sorted(name for name, flag in FEATURES.items() if flag in logical_feats)
                for phys in logical.physical_servers:
                    if not getattr(phys, "enabled", True) or not phys.x25519_pk or not phys.entry_ip:
                        continue
                    ident = (logical.name, phys.entry_ip, phys.exit_ip, phys.x25519_pk)
                    if ident in seen_identities:
                        continue
                    seen_identities.add(ident)
                    sid = f"{logical.name}|{phys.entry_ip}|{phys.x25519_pk[:12]}"
                    candidates.append(
                        ServerRecord(
                            id=sid,
                            name=logical.name,
                            device_name=make_device_name(logical.name, prefix, tier == 0),
                            entry_country=str(logical.entry_country),
                            exit_country=str(logical.exit_country),
                            tier=tier,
                            entry_ip=phys.entry_ip,
                            exit_ip=phys.exit_ip,
                            public_key=phys.x25519_pk,
                            load=int(logical.load),
                            features=feat_names,
                        )
                    )

            self.scan_state["countries"] = sorted(all_countries)
            self.scan_state["exitCountries"] = sorted(all_exit_countries)

            if unique_entry_ips:
                seen_ips: set[str] = set()
                deduped: list[ServerRecord] = []
                for srv in candidates:
                    if srv.entry_ip not in seen_ips:
                        seen_ips.add(srv.entry_ip)
                        deduped.append(srv)
                candidates = deduped

            reachable: list[ServerRecord] = []
            unreachable_count = 0

            if ping_enabled and candidates:
                unique_ips = sorted({s.entry_ip for s in candidates})
                self.scan_state["phase"] = "pinging"
                self.scan_state["total"] = len(unique_ips)
                self.scan_state["progress"] = 0

                def _on_progress(done: int, total: int) -> None:
                    self.scan_state["progress"] = done
                    self.scan_state["total"] = total

                results = await ping_ips(unique_ips, ping_method, ping_timeout, tcp_ports, progress_cb=_on_progress)

                for srv in candidates:
                    res = results.get(srv.entry_ip)
                    if not res or res["rtt"] is None:
                        unreachable_count += 1
                        continue
                    srv.ping = res["rtt"]
                    srv.icmp_ok = res["icmp"]
                    srv.icmp_rtt = res["icmpRtt"]
                    srv.open_ports = res["tcp"] if ping_method in ("tcp", "either") else {}
                    srv.score = score_server(
                        None,
                        srv.open_ports,
                        srv.icmp_rtt if srv.icmp_ok else None,
                        load=srv.load,
                    )
                    answered = sorted(srv.open_ports.items(), key=lambda item: item[1])
                    confirmed = [p for p, _ in answered if p in self.allowed_udp_ports]
                    srv.endpoint_ports = confirmed or [51820 if 51820 in self.allowed_udp_ports else self.allowed_udp_ports[0]]
                    srv.port_source = "tcp" if confirmed else "default"
                    reachable.append(srv)
            else:
                reachable = candidates
                for srv in reachable:
                    srv.endpoint_ports = [51820 if 51820 in self.allowed_udp_ports else self.allowed_udp_ports[0]]

            if not ping_enabled:
                reachable.sort(key=lambda x: x.load)
            elif sort_by == "lowping":
                reachable.sort(key=lambda x: (x.ping is None, x.ping if x.ping is not None else float("inf")))
            elif sort_by == "lowload":
                reachable.sort(key=lambda x: (x.load, x.ping if x.ping is not None else float("inf")))
            else:
                reachable.sort(key=lambda x: (x.score is None, -(x.score or 0), x.ping if x.ping is not None else float("inf")))

            self._servers_by_id = {srv.id: srv for srv in reachable}
            if not reachable:
                if unreachable_count:
                    hint = "No servers answered. Try a different ping method or turn off reachability checks."
                elif above_threshold:
                    hint = "Matching servers exceed the load limit. Raise maximum load and scan again."
                elif blocked_by_plan:
                    hint = ("Switch from Free only to All plan servers." if free_only and self.max_tier
                            else "Matching servers require a higher plan. Try other countries or server types.")
                else:
                    hint = "No matching servers. Try clearing a country or feature filter."
                self.scan_state["hint"] = hint
            self.scan_state["phase"] = "done"
            self.scan_state["reachableCount"] = len(reachable)
            self.scan_state["unreachableCount"] = unreachable_count
            self.scan_state["servers"] = [srv.to_dict() for srv in reachable]
        except Exception as exc:
            self.scan_state["phase"] = "error"
            self.scan_state["error"] = str(exc)

    # --- Config Generation ---

    @staticmethod
    def _derive_x25519_private(ec_private_b64: str) -> str:
        digest = hashlib.sha512(base64.b64decode(ec_private_b64)[-32:]).digest()
        raw = list(digest)[:32]
        raw[0] &= 0xF8
        raw[31] &= 0x7F
        raw[31] |= 0x40
        return base64.b64encode(bytes(raw)).decode()

    async def _get_key_pair(self, session: VPNSession) -> tuple[str, str]:
        resp = await session.async_api_request("/api/vpn/v1/certificate/key/EC")
        if "PrivateKey" not in resp or "PublicKey" not in resp:
            raise RuntimeError("Proton API did not return a certificate key pair.")
        priv_pem_body = resp["PrivateKey"].split("\n")[1]
        pub_pem_body = resp["PublicKey"].split("\n")[1]
        return pub_pem_body, self._derive_x25519_private(priv_pem_body)

    async def _register_certificate(
        self,
        session: VPNSession,
        server: ServerRecord,
        keys: tuple[str, str],
        wg_options: dict[str, Any],
    ) -> str:
        netshield = int(wg_options.get("netshieldLevel", 0))
        accelerator = bool(wg_options.get("accelerator", True))
        port_forwarding = bool(wg_options.get("portForwarding", False))
        moderate_nat = bool(wg_options.get("moderateNat", False))
        safe_mode = bool(wg_options.get("safeMode", False))
        session_only = bool(wg_options.get("sessionOnly", False))
        expire_hours = int(wg_options.get("expireHours", 8760))

        body: dict[str, Any] = {
            "ClientPublicKey": keys[0],
            "DeviceName": server.device_name,
            "Features": {
                "peerName": server.name,
                "peerIp": server.entry_ip,
                "peerPublicKey": server.public_key,
                "platform": "Linux",
                "SafeMode": safe_mode,
                "SplitTCP": accelerator,
                "PortForwarding": port_forwarding,
                "RandomNAT": not moderate_nat,
                "NetShieldLevel": netshield,
            },
        }
        if session_only:
            body["Mode"] = "session"
        else:
            body["Mode"] = "persistent"
            body["ExpirationTime"] = round(datetime.now(timezone.utc).timestamp()) + (expire_hours * 3600)

        resp = await session.async_api_request("/api/vpn/v1/certificate", jsondata=body)
        expiration = resp.get("ExpirationTime") or body.get("ExpirationTime")
        server.expires_at = int(expiration) if not session_only and expiration else None
        return str(resp.get("SerialNumber") or "")

    @staticmethod
    def _write_new_config_file(directory: Path, name: str, text: str) -> Path:
        validate_stem(name)
        directory.mkdir(parents=True, exist_ok=True)
        num = 1
        while True:
            path = directory / (f"{name}.conf" if num == 1 else f"{name}-{num}.conf")
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                num += 1
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            return path

    def get_pending_job(self, output_dir: str | None = None) -> dict[str, Any] | None:
        return summarize_job(Path(output_dir or self.output_dir))

    def discard_pending_job(self, output_dir: str | None = None) -> bool:
        if self.gen_state["generating"]:
            raise ValueError("Pause generation before discarding the queue.")
        removed = clear_job(Path(output_dir or self.output_dir))
        if not self.gen_state["generating"]:
            self.gen_state["pendingJob"] = self.get_pending_job(output_dir)
        return removed

    def start_generate(self, server_ids: list[str], wg_options: dict[str, Any]) -> dict[str, Any]:
        self._require_no_revocation()
        self._require_session()
        if self.gen_state["generating"]:
            return self.gen_state

        if self.scan_state["scanning"] or not server_ids or not all(s in self._servers_by_id for s in server_ids):
            raise ValueError("Select servers from the latest completed scan.")
        selected = [replace(self._servers_by_id[sid]) for sid in dict.fromkeys(server_ids)]
        validate_stem(wg_options.get("prefix", ""))
        parse_cooldown_seconds(wg_options.get("cooldown"))
        if wg_options.get("defaultPort") is not None and wg_options["defaultPort"] not in self.allowed_udp_ports:
            raise ValueError("Choose a WireGuard port available for this account.")

        out_dir = str(wg_options.get("outputDir") or self.output_dir).strip() or "./configs"
        if job_path(out_dir).exists() and load_job(out_dir) is None:
            raise ValueError("Cannot read the saved queue. Move it aside before generating.")
        if self.get_pending_job(out_dir):
            raise ValueError("Resume or discard the unfinished queue in this folder first.")
        wg_options["outputDir"] = out_dir
        self.output_dir = out_dir

        job = new_job(
            Path(out_dir),
            selected,
            wg_options,
            servers_mode=self._last_servers_mode,
        )

        self.gen_state = {
            "generating": True,
            "paused": False,
            "currentServer": None,
            "done": 0,
            "total": len(selected),
            "cooldownRemaining": 0,
            "logs": [],
            "createdFiles": [],
            "error": None,
            "cancelRequested": False,
            "pendingJob": None,
        }
        self._gen_task = asyncio.create_task(
            self._run_generate(selected, wg_options, job=job, already_done=0, resuming=False)
        )
        return self.gen_state

    def start_resume(
        self,
        output_dir: str | None = None,
        override_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_no_revocation()
        self._require_session()
        if self.gen_state["generating"]:
            return self.gen_state

        if self.scan_state["scanning"]:
            raise ValueError("Wait for the scan to finish before resuming.")
        out_dir = str(output_dir or self.output_dir).strip() or "./configs"
        job = load_job(Path(out_dir))
        if job is None:
            if job_path(out_dir).exists():
                raise ValueError("Cannot read the saved queue. Check the file before resuming.")
            raise ValueError("No unfinished job found in the output folder.")

        done_ids = set(job["done"])
        remaining_items = [
            item
            for item in job["pending"]
            if job_id(str(item.get("name", "")), str(item.get("entryIp", "")), str(item.get("publicKey", "")))
            not in done_ids
        ]
        if not remaining_items:
            clear_job(Path(out_dir))
            raise ValueError("All servers in this job are already completed.")

        servers = [server_from_job_dict(item, ServerRecord) for item in remaining_items]
        wg_options = options_from_job_dict(job.get("options", {}))
        if override_options:
            wg_options.update(override_options)
        validate_stem(wg_options["prefix"])
        wg_options["outputDir"] = out_dir
        self.output_dir = out_dir
        already_done = len(job["pending"]) - len(servers)

        self.gen_state = {
            "generating": True,
            "paused": False,
            "currentServer": None,
            "done": already_done,
            "total": len(job["pending"]),
            "cooldownRemaining": 0,
            "logs": [],
            "createdFiles": [],
            "error": None,
            "cancelRequested": False,
            "pendingJob": None,
        }
        self._add_gen_log(f"Resuming saved job ({len(servers)} remaining, {already_done} already done)...")
        self._gen_task = asyncio.create_task(
            self._run_generate(servers, wg_options, job=job, already_done=already_done, resuming=True)
        )
        return self.gen_state

    def cancel_generate(self) -> dict[str, Any]:
        if self.gen_state["generating"]:
            self.gen_state["cancelRequested"] = True
            self.gen_state["paused"] = True
            self._add_gen_log("Pause requested — stopping after current step; progress is saved in .proton-job.json...")
        return self.gen_state

    async def _run_generate(
        self,
        servers: list[ServerRecord],
        wg_options: dict[str, Any],
        job: Optional[dict[str, Any]] = None,
        already_done: int = 0,
        resuming: bool = False,
    ) -> None:
        out_dir = Path(str(wg_options.get("outputDir") or self.output_dir))
        try:
            session = self._require_session()
            if resuming and job is not None:
                if not getattr(session, "server_list", None):
                    await session.fetch_session_data()
                    self._read_session_metadata(session)
                live = {
                    (logical.name, phys.entry_ip, phys.x25519_pk)
                    for logical in session.server_list.logicals
                    if logical.enabled and int(logical.tier) <= self.max_tier
                    for phys in logical.physical_servers
                    if getattr(phys, "enabled", True)
                }
                for srv in servers:
                    if (srv.name, srv.entry_ip, srv.public_key) not in live:
                        raise ValueError(f"{srv.name} is unavailable on this account. Queue unchanged. "
                                         "Check your plan or try again later.")
                    if srv.port_source != "default" and not set(srv.endpoint_ports).issubset(self.allowed_udp_ports):
                        raise ValueError(f"Saved ports for {srv.name} are no longer available. Queue unchanged.")

                if wg_options.get("defaultPort") is not None and wg_options["defaultPort"] not in self.allowed_udp_ports:
                    raise ValueError("The saved default port is no longer available. Queue unchanged.")

            base_cooldown = parse_cooldown_seconds(wg_options.get("cooldown", "auto"))
            cooldown = AdaptiveCooldown(base_cooldown)
            cooldown.raise_to(self._carried_revoke_cooldown)
            self._carried_revoke_cooldown = 0.0
            if job is not None:
                cooldown.raise_to(job.get("cooldownSeconds"))

            udp_ping_enabled = bool(wg_options.get("udpPing", True))
            port_files = bool(wg_options.get("portFiles", False))
            default_port = int(wg_options.get("defaultPort") or (51820 if 51820 in self.allowed_udp_ports else self.allowed_udp_ports[0]))
            prefix = str(wg_options.get("prefix", ""))
            ping_timeout = float(wg_options.get("pingTimeout", 2.0))
            covered = set()
            if wg_options.get("skipExisting") and not wg_options.get("sessionOnly"):
                peers = await asyncio.to_thread(local_peers, out_dir)
                if peers:
                    for cert in await self.list_certificates():
                        if cert["expiryState"] == "current":
                            covered.update(peers.get(cert["serialNumber"], ()))

            if len(servers) > 1:
                self._add_gen_log(
                    f"Adaptive cooldown active: starting at {cooldown.seconds:g}s between requests (auto-scales on HTTP 429)."
                )

            last_req: Optional[float] = None
            if job is not None and job.get("lastRequestAt"):
                elapsed = max(0.0, time.time() - float(job["lastRequestAt"]))
                last_req = time.monotonic() - elapsed

            for idx, srv in enumerate(servers):
                if self.gen_state["cancelRequested"]:
                    self._add_gen_log("Generation paused — remaining servers saved in .proton-job.json.")
                    break
                if (srv.entry_ip, srv.public_key) in covered:
                    self.gen_state["done"] += 1
                    self.gen_state["skipped"] = self.gen_state.get("skipped", 0) + 1
                    self._add_gen_log(f"Skipped {srv.name}: local config with a current account certificate.")
                    if job is not None:
                        job["done"].append(job_id(srv.name, srv.entry_ip, srv.public_key))
                        save_job(out_dir, job)
                    continue

                if last_req is not None and cooldown.next_wait_seconds > 0:
                    if not await self._wait_cooldown(cooldown.next_wait_seconds, last_req):
                        self._add_gen_log("Generation paused during cooldown — progress saved in .proton-job.json.")
                        break

                self.gen_state["currentServer"] = srv.name
                self.gen_state["cooldownRemaining"] = 0
                srv.device_name = make_device_name(srv.name, prefix, srv.tier == 0)

                keys: tuple[str, str] | None = None
                serial = ""
                rate_limit_stopped = False
                while True:
                    last_req = time.monotonic()
                    if job is not None:
                        job["lastRequestAt"] = time.time()
                        job["cooldownSeconds"] = cooldown.seconds
                        save_job(out_dir, job)

                    try:
                        self._add_gen_log(
                            f"[{already_done + idx + 1}/{self.gen_state['total']}] Requesting key pair for {srv.name} ({srv.entry_ip})..."
                        )
                        keys = await self._get_key_pair(session)

                        self._add_gen_log(f"Registering certificate for {srv.device_name}...")
                        serial = await self._register_certificate(session, srv, keys, wg_options)
                        if cooldown.succeeded():
                            self._add_gen_log(
                                f"Rate limits clear — lowered cooldown to {cooldown.seconds:g}s."
                            )
                        break
                    except ProtonAPIError as exc:
                        if getattr(exc, "http_code", None) != 429:
                            raise
                        last_req = time.monotonic()
                        retry_after = retry_after_seconds(exc)
                        before = cooldown.seconds
                        retry = cooldown.rate_limited(retry_after)
                        if job is not None:
                            job["lastRequestAt"] = time.time()
                            job["cooldownSeconds"] = cooldown.next_wait_seconds
                            save_job(out_dir, job)
                        if not retry:
                            self.gen_state["paused"] = True
                            self.gen_state["error"] = (
                                f"Proton API rate limit persists (HTTP 429) on {srv.name}; progress saved for resume."
                            )
                            self._add_gen_log(self.gen_state["error"])
                            rate_limit_stopped = True
                            break

                        wait_s = cooldown.next_wait_seconds
                        self._add_gen_log(
                            f"Rate limit (HTTP 429) on {srv.name} — backing off from {before:g}s to {wait_s:g}s and retrying..."
                        )
                        if not await self._wait_cooldown(wait_s, last_req):
                            self._add_gen_log("Generation paused during rate-limit backoff — progress saved.")
                            rate_limit_stopped = True
                            break

                if rate_limit_stopped:
                    break
                if not keys or not serial:
                    raise ValueError(f"Proton did not return a certificate serial for {srv.name}. Resume the saved queue later.")

                if udp_ping_enabled:
                    self._add_gen_log(f"Probing WireGuard UDP handshake on ports {self.allowed_udp_ports}...")
                    await asyncio.sleep(UDP_SETTLE_SECONDS)
                    answered = await udp_ping_ports(
                        srv.entry_ip,
                        self.allowed_udp_ports,
                        base64.b64decode(keys[1]),
                        base64.b64decode(srv.public_key),
                        ping_timeout,
                    )
                    srv.udp_ports = answered
                    if answered:
                        srv.endpoint_ports = [p for p, _ in sorted(answered.items(), key=lambda item: item[1])]
                        srv.port_source = "udp"
                        srv.score = score_server(
                            answered,
                            srv.open_ports,
                            srv.icmp_rtt if srv.icmp_ok else None,
                            load=srv.load,
                        )
                        self._add_gen_log(
                            "UDP verified: " + ", ".join(f"{p} ({ms:.0f}ms)" for p, ms in sorted(answered.items(), key=lambda x: x[1]))
                        )
                    else:
                        self._add_gen_log("UDP handshake did not answer; falling back to TCP/default port.")

                ports = [default_port] if (srv.port_source == "default" or not srv.endpoint_ports) else srv.endpoint_ports
                if srv.port_source == "udp":
                    port_desc = "WireGuard handshake answered over UDP on " + ", ".join(
                        f"{p} ({srv.udp_ports[p]:.0f}ms)" for p in ports if p in srv.udp_ports
                    )
                elif srv.port_source == "tcp":
                    port_desc = "TCP ping answered on " + ", ".join(
                        f"{p} ({srv.open_ports[p]:.0f}ms)" for p in ports if p in srv.open_ports
                    )
                else:
                    port_desc = "default port used"

                ports_checked = ""
                if srv.udp_ports:
                    ports_checked = "# Ports checked = " + " ".join(str(p) for p in self.allowed_udp_ports) + "\n"

                def _render(endpoints_block: str) -> str:
                    return (
                        "[Interface]\n"
                        f"# Key for {srv.device_name}\n"
                        f"# Session only = {bool(wg_options.get('sessionOnly', False))}\n"
                        f"# Serial Number = {serial}\n"
                        f"{expiry_comment(srv.expires_at)}"
                        f"# Non-standard ports = {bool(wg_options.get('safeMode', False))}\n"
                        f"# NetShield = {int(wg_options.get('netshieldLevel', 0))}\n"
                        f"# Moderate NAT = {bool(wg_options.get('moderateNat', False))}\n"
                        f"# NAT-PMP (Port Forwarding) = {bool(wg_options.get('portForwarding', False))}\n"
                        f"# VPN Accelerator = {bool(wg_options.get('accelerator', True))}\n"
                        f"PrivateKey = {keys[1]}\n"
                        "Address = 10.2.0.2/32\n"
                        "DNS = 10.2.0.1\n"
                        "[Peer]\n"
                        f"# {srv.name}\n"
                        f"# Score = {srv.score if srv.score is not None else 'n/a'}\n"
                        f"# Endpoint port source = {port_desc}\n"
                        f"{ports_checked}"
                        f"PublicKey = {srv.public_key}\n"
                        "AllowedIPs = 0.0.0.0/0\n"
                        f"{endpoints_block}"
                    )

                if port_files:
                    for port in ports:
                        path = self._write_new_config_file(
                            out_dir, f"{srv.device_name}-{port}", _render(f"Endpoint = {srv.entry_ip}:{port}\n")
                        )
                        self.gen_state["createdFiles"].append(path.name)
                        self._add_gen_log(f"Created {path.name}")
                else:
                    ep_block = f"Endpoint = {srv.entry_ip}:{ports[0]}\n"
                    if len(ports) > 1:
                        ep_block += "# Other answering/alternative ports:\n"
                        ep_block += "".join(f"# Endpoint = {srv.entry_ip}:{p}\n" for p in ports[1:])
                    path = self._write_new_config_file(out_dir, srv.device_name, _render(ep_block))
                    self.gen_state["createdFiles"].append(path.name)
                    self._add_gen_log(f"Created {path.name}")

                self.gen_state["done"] += 1
                if job is not None:
                    jid = job_id(srv.name, srv.entry_ip, srv.public_key)
                    if jid not in job["done"]:
                        job["done"].append(jid)
                    job["cooldownSeconds"] = cooldown.seconds
                    save_job(out_dir, job)

            if job is not None and not self.gen_state["cancelRequested"]:
                done_ids = set(job["done"])
                left = [
                    item
                    for item in job["pending"]
                    if job_id(
                        str(item.get("name", "")),
                        str(item.get("entryIp", "")),
                        str(item.get("publicKey", "")),
                    )
                    not in done_ids
                ]
                if not left:
                    clear_job(out_dir)
                else:
                    self._add_gen_log(
                        f"{len(left)} server(s) could not be completed and remain saved in .proton-job.json for resume."
                    )
        except ProtonAPIError as exc:
            self.gen_state["error"] = f"Proton API error (HTTP {getattr(exc, 'http_code', '?')}): {exc}"
            self._add_gen_log(self.gen_state["error"])
            if job is not None:
                self._add_gen_log("Progress saved in .proton-job.json; you can resume later.")
        except Exception as exc:
            self.gen_state["error"] = str(exc)
            self._add_gen_log(f"Error: {exc}")
            if job is not None:
                self._add_gen_log("Progress saved in .proton-job.json; you can resume later.")
        finally:
            self.gen_state["generating"] = False
            self.gen_state["currentServer"] = None
            self.gen_state["cooldownRemaining"] = 0
            self.gen_state["pendingJob"] = self.get_pending_job(str(out_dir))

    # --- Config Files & QR ---

    @staticmethod
    def _safe_conf_path(directory: Path, filename: str) -> Path:
        validate_stem(filename)
        if (not filename or Path(filename).name != filename or not filename.endswith(".conf")
                or (directory / filename).is_symlink()):
            raise ValueError("Invalid configuration filename.")
        return directory / filename

    @staticmethod
    def _parse_conf_summary(path: Path) -> dict[str, Any]:
        text = path.read_text(encoding="utf-8", errors="ignore")
        endpoint_m = re.search(r"^\s*Endpoint\s*=\s*(\S+):(\d+)", text, re.MULTILINE)
        alt_ports = [int(p) for _, p in re.findall(r"^\s*#\s*Endpoint\s*=\s*(\S+):(\d+)", text, re.MULTILINE)]
        score_m = re.search(r"^\s*#\s*Score\s*=\s*(.+)$", text, re.MULTILINE)
        serial_m = re.search(r"^\s*#\s*Serial Number\s*=\s*(.+)$", text, re.MULTILINE)
        source_m = re.search(r"^\s*#\s*Endpoint port source\s*=\s*(.+)$", text, re.MULTILINE)
        netshield_m = re.search(r"^\s*#\s*NetShield\s*=\s*(\d+)", text, re.MULTILINE)
        stat = path.stat()
        expires = expiry_timestamp(text)
        return {
            "expiresAt": expires,
            "expiryState": "session" if "# Session only = True" in text else expiry_state(expires),
            "filename": path.name,
            "endpointIp": endpoint_m.group(1) if endpoint_m else "",
            "endpointPort": int(endpoint_m.group(2)) if endpoint_m else None,
            "altPorts": alt_ports,
            "score": score_m.group(1).strip() if score_m else "n/a",
            "serialNumber": serial_m.group(1).strip() if serial_m else "",
            "portSource": source_m.group(1).strip() if source_m else "",
            "netshield": int(netshield_m.group(1)) if netshield_m else 0,
            "updatedAt": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
            "sizeBytes": stat.st_size,
        }

    def list_configs(self, output_dir: str | None = None) -> list[dict[str, Any]]:
        directory = Path(output_dir or self.output_dir)
        if not directory.is_dir():
            return []
        files = sorted(config_files(directory), key=lambda p: p.stat().st_mtime, reverse=True)
        return [self._parse_conf_summary(p) for p in files]

    def get_config_detail(self, filename: str, output_dir: str | None = None) -> dict[str, Any]:
        directory = Path(output_dir or self.output_dir)
        path = self._safe_conf_path(directory, filename)
        if not path.is_file():
            raise FileNotFoundError(f"{filename} not found.")
        text = path.read_text(encoding="utf-8")
        qr = segno.make(text, error="l")
        svg_buf = io.BytesIO()
        qr.save(svg_buf, kind="svg", scale=5, border=2, xmldecl=False, dark="#111318", light="#ffffff")
        return {
            "summary": self._parse_conf_summary(path),
            "content": text,
            "qrSvg": svg_buf.getvalue().decode("utf-8"),
        }

    def delete_config(self, filename: str, output_dir: str | None = None) -> None:
        directory = Path(output_dir or self.output_dir)
        path = self._safe_conf_path(directory, filename)
        if not path.is_file():
            raise FileNotFoundError(f"{filename} not found.")
        path.unlink()

    def export_configs_zip(self, output_dir: str | None = None) -> bytes:
        directory = Path(output_dir or self.output_dir)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if directory.is_dir():
                for conf in sorted(config_files(directory)):
                    zf.write(conf, arcname=conf.name)
        return buf.getvalue()

    async def retest_config_udp(self, filename: str, output_dir: str | None = None, timeout: float = 2.0) -> dict[str, Any]:
        directory = Path(output_dir or self.output_dir)
        path = self._safe_conf_path(directory, filename)
        if not path.is_file():
            raise FileNotFoundError(f"{filename} not found.")

        text = path.read_text(encoding="utf-8")
        priv_m = re.search(r"^\s*PrivateKey\s*=\s*(\S+)", text, re.MULTILINE)
        pub_m = re.search(r"^\s*PublicKey\s*=\s*(\S+)", text, re.MULTILINE)
        endpoints = re.findall(r"^\s*#?\s*Endpoint\s*=\s*(\S+):(\d+)", text, re.MULTILINE)
        if not priv_m or not pub_m or not endpoints:
            raise ValueError("Missing PrivateKey, PublicKey, or Endpoint in config.")

        ip = endpoints[0][0]
        ports = list(dict.fromkeys(int(p) for _, p in endpoints))
        answered = await udp_ping_ports(
            ip,
            ports,
            base64.b64decode(priv_m.group(1)),
            base64.b64decode(pub_m.group(1)),
            timeout,
        )
        return {
            "filename": filename,
            "ip": ip,
            "testedPorts": ports,
            "answeredPorts": {str(k): round(v, 1) for k, v in answered.items()},
            "healthy": len(answered) > 0,
        }

    # --- Certificates ---

    @staticmethod
    def _find_certs(response: Any) -> list[dict[str, Any]]:
        if isinstance(response, dict):
            for val in response.values():
                if isinstance(val, list) and val and all(isinstance(i, dict) and "SerialNumber" in i for i in val):
                    return val
        return []

    async def list_certificates(self) -> list[dict[str, Any]]:
        session = self._require_session()
        resp = await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent")
        certs = self._find_certs(resp)
        items: list[dict[str, Any]] = []
        for cert in certs:
            exp = cert.get("ExpirationTime")
            exp_str = (
                datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                if isinstance(exp, (int, float))
                else "Unknown"
            )
            items.append(
                {
                    "serialNumber": str(cert.get("SerialNumber", "")),
                    "deviceName": cert.get("DeviceName") or "(unnamed)",
                    "expiresAt": exp_str,
                    "expiryState": expiry_state(exp if isinstance(exp, (int, float)) else None),
                    "mode": cert.get("Mode", "persistent"),
                }
            )
        return items

    async def revoke_certificate(self, serial_number: str) -> int:
        if self._revocation_task is asyncio.current_task():
            return await self._delete_certificate(serial_number)
        self._begin_revocation()
        try:
            return await self._delete_certificate(serial_number)
        finally:
            self._revocation_task = None

    def _begin_revocation(self) -> None:
        self._require_no_revocation()
        if self.gen_state["generating"] or self.restoring_session:
            raise ValueError("Wait for session restoration or generation to finish first.")
        self._revocation_task = asyncio.current_task()

    async def _delete_certificate(self, serial_number: str) -> int:
        session = self._require_session()
        try:
            resp = await session.async_api_request(
                "/api/vpn/v1/certificate", jsondata={"SerialNumber": serial_number}, method="DELETE"
            )
        except ProtonAPIError as exc:
            if getattr(exc, "http_code", None) not in (404, 405):
                raise
            resp = await session.async_api_request(f"/api/vpn/v1/certificate/{serial_number}", method="DELETE")
        count = resp.get("Count") if isinstance(resp, dict) else None
        return count if isinstance(count, int) else 1

    async def _wait_cooldown(self, target_seconds: float, last_req: float) -> bool:
        """Sleep until ``target_seconds`` elapsed since ``last_req``. Returns False if paused/cancelled."""
        while True:
            if self.gen_state["cancelRequested"]:
                self.gen_state["cooldownRemaining"] = 0
                return False
            rem = target_seconds - (time.monotonic() - last_req)
            if rem <= 0:
                self.gen_state["cooldownRemaining"] = 0
                return True
            self.gen_state["cooldownRemaining"] = int(rem) + 1
            await asyncio.sleep(min(0.5, rem))

    async def revoke_all_certificates(self) -> dict[str, Any]:
        """Revoke all persistent certificates across Proton API batches with 429 backoff."""
        self._begin_revocation()
        try:
            return await self._revoke_batches(self._require_session())
        finally:
            self._revocation_task = None

    async def _revoke_batches(self, account: VPNSession) -> dict[str, Any]:
        def check_account() -> None:
            if self.session is not account or not account.authenticated:
                raise ValueError("The account changed. Certificate revocation stopped.")

        cooldown = AdaptiveCooldown(COOLDOWN_REVOKE_START)
        revoked = 0
        total_seen = 0
        requests = 0

        for _ in range(50):
            while True:
                try:
                    check_account()
                    certs = await self.list_certificates()
                    break
                except ProtonAPIError as exc:
                    if getattr(exc, "http_code", None) == 429 and cooldown.rate_limited(retry_after_seconds(exc)):
                        await asyncio.sleep(cooldown.next_wait_seconds)
                        continue
                    raise

            if not certs:
                break

            total_seen += len(certs)
            revoked_in_batch = 0
            for cert in certs:
                serial = cert["serialNumber"]
                while True:
                    if requests > 0 and cooldown.next_wait_seconds > 0:
                        await asyncio.sleep(cooldown.next_wait_seconds)
                    requests += 1
                    try:
                        check_account()
                        count = await self.revoke_certificate(serial)
                        cooldown.succeeded()
                        if count > 0:
                            revoked += count
                            revoked_in_batch += count
                        break
                    except ProtonAPIError as exc:
                        if getattr(exc, "http_code", None) == 429 and cooldown.rate_limited(retry_after_seconds(exc)):
                            continue
                        raise
            if revoked_in_batch == 0:
                break

        self._carried_revoke_cooldown = cooldown.seconds if cooldown.level > 0 else 0.0
        return {"revoked": revoked, "total": total_seen}
