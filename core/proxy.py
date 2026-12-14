"""HTTP proxy configuration, local proxy detection, and Proton API connectivity testing."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp

from proton.session.environments import ProdEnvironment
from proton.session.transports.aiohttp import AiohttpCertkeyFingerprint, AiohttpTransport

COMMON_PROXY_PORTS: list[tuple[int, str]] = [
    (7890, "Clash / FlClash / Mihomo"),
    (7891, "Clash SOCKS/Mixed"),
    (10808, "v2rayN / Xray"),
    (10809, "v2rayN HTTP"),
    (2080, "Nekoray / Nekobox"),
    (2081, "Nekoray HTTP"),
    (12334, "Hiddify"),
    (58725, "Local Proxy"),
    (58760, "Local Proxy"),
    (8080, "HTTP Proxy"),
    (8888, "HTTP Proxy"),
]


def redact_proxy(proxy: str) -> str:
    """Display only the endpoint, even if the input is malformed."""
    if not proxy:
        return ""
    try:
        parts = urlsplit(proxy)
        if not parts.hostname or parts.scheme not in ("http", "https"):
            return "***"
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        port = f":{parts.port}" if parts.port else ""
        auth = "***@" if "@" in parts.netloc else ""
        return f"{parts.scheme}://{auth}{host}{port}"
    except ValueError:
        return "***"


def validate_proxy_url(proxy: str) -> str:
    """Validate and normalize an HTTP/HTTPS proxy URL."""
    cleaned = proxy.strip()
    try:
        parts = urlsplit(cleaned)
        valid = (
            parts.scheme in ("http", "https") and parts.hostname
            and parts.port != 0 and not parts.netloc.endswith(":")
            and parts.path in ("", "/") and not parts.query and not parts.fragment
            and not any(c.isspace() or ord(c) < 32 for c in cleaned)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Use an HTTP or HTTPS proxy URL such as http://127.0.0.1:7890.")
    return cleaned


def proton_wg_proxy() -> str | None:
    """Read just the Linux proton-wg preference. Never import its account or modify the file."""
    if not sys.platform.startswith("linux"):
        return None
    base = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    if not base.is_absolute():
        base = Path.home() / ".config"
    path = base / "proton-wg" / "config.json"
    try:
        if not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError
        settings = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(settings, dict):
            raise ValueError
        proxy = settings.get("proxy", "")
        if not isinstance(proxy, str):
            raise ValueError
        return validate_proxy_url(proxy) if proxy.strip() else None
    except (ValueError, OSError, RecursionError):
        raise ValueError("Could not read a valid HTTP or HTTPS proxy from proton-wg/config.json.") from None


def set_proxy(proxy: str | None) -> str | None:
    """Keep the proxy on the Proton transport, away from loopback requests and child processes."""
    AiohttpTransport.api_proxy = validate_proxy_url(proxy) if proxy and proxy.strip() else None
    return AiohttpTransport.api_proxy


def _get_windows_system_proxy() -> list[tuple[int, str, str]]:
    """Read Windows Internet Settings proxy if configured (even if ProxyEnable is 0)."""
    if not sys.platform.startswith("win"):
        return []
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
    except OSError:
        return []

    if not server or not isinstance(server, str):
        return []

    # ProxyServer can be "127.0.0.1:7890" or "http=127.0.0.1:7890;https=..."
    candidates: list[str] = []
    if "=" in server:
        for item in server.split(";"):
            _, _, val = item.partition("=")
            if val.strip():
                candidates.append(val.strip())
    else:
        candidates.append(server.strip())

    results: list[tuple[int, str, str]] = []
    for cand in candidates:
        host_port = cand.replace("http://", "").replace("https://", "")
        host, _, port_str = host_port.rpartition(":")
        if host in ("127.0.0.1", "localhost") and port_str.isdigit():
            label = "Windows System Proxy (Active)" if enabled else "Windows System Proxy (Saved)"
            results.append((int(port_str), f"http://127.0.0.1:{port_str}", label))
    return results


async def _probe_tcp_port(host: str, port: int, timeout: float = 0.3) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def detect_local_proxies() -> list[dict]:
    """Probe common local proxy ports and OS proxy settings concurrently."""
    port_sources: dict[int, tuple[str, str]] = {}
    for port, label in COMMON_PROXY_PORTS:
        port_sources[port] = (f"http://127.0.0.1:{port}", label)

    for port, url, label in _get_windows_system_proxy():
        port_sources[port] = (url, label)

    ports = list(port_sources.keys())
    checks = await asyncio.gather(*(_probe_tcp_port("127.0.0.1", port) for port in ports))

    detected: list[dict] = []
    for port, is_open in zip(ports, checks):
        if is_open:
            url, label = port_sources[port]
            detected.append({"url": url, "port": port, "source": label})
    return detected


async def test_proton_api(proxy: str | None = None, timeout: float = 6.0) -> dict:
    """Test reachability of Proton's API endpoint using Proton's pinned TLS fingerprints."""
    cleaned_proxy: str | None = None
    if proxy and proxy.strip():
        try:
            cleaned_proxy = validate_proxy_url(proxy)
        except ValueError as exc:
            return {"ok": False, "status": None, "latency_ms": None, "error": str(exc)}

    env = ProdEnvironment()
    ssl_ctx = AiohttpCertkeyFingerprint(env.tls_pinning_hashes)
    url = f"{env.http_base_url}/tests/ping"
    start = time.monotonic()

    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.get(url, ssl=ssl_ctx, proxy=cleaned_proxy) as resp:
                await resp.text()
                latency_ms = round((time.monotonic() - start) * 1000, 1)
                return {
                    "ok": resp.status == 200,
                    "status": resp.status,
                    "latency_ms": latency_ms,
                    "error": None if resp.status == 200 else f"HTTP {resp.status}",
                }
    except Exception as exc:
        return {
            "ok": False,
            "status": None,
            "latency_ms": None,
            # Connection errors can include the complete proxy address.
            "error": type(exc).__name__ if cleaned_proxy else str(exc) or type(exc).__name__,
        }
