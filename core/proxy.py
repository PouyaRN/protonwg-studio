"""HTTP proxy configuration, local proxy detection, and Proton API connectivity testing."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from urllib.parse import urlsplit

import aiohttp

from proton.session.environments import ProdEnvironment
from proton.session.transports.aiohttp import AiohttpCertkeyFingerprint

# Capture the original ClientSession once so toggling proxy never stacks wrappers.
_ORIGINAL_CLIENT_SESSION = aiohttp.ClientSession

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

_PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
_CLEAR_ENV_KEYS = ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy")


def redact_proxy(proxy: str) -> str:
    """Mask any user:password@ credentials inside a proxy URL before logging."""
    if not proxy:
        return ""
    parts = urlsplit(proxy)
    if parts.username or parts.password:
        port_part = f":{parts.port}" if parts.port else ""
        return proxy.replace(parts.netloc, f"***@{parts.hostname}{port_part}", 1)
    return proxy


def validate_proxy_url(proxy: str) -> str:
    """Validate and normalize an HTTP/HTTPS proxy URL."""
    cleaned = proxy.strip()
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Proxy URL must look like http://127.0.0.1:7890 or http://user:pass@host:port")
    if parts.port is None:
        raise ValueError("Proxy URL must include a numeric port (e.g. :7890)")
    return cleaned


def set_proxy(proxy: str | None) -> str | None:
    """Enable or disable HTTP proxy routing for all Proton API aiohttp sessions."""
    if not proxy or not proxy.strip():
        for name in _PROXY_ENV_KEYS:
            os.environ.pop(name, None)
        aiohttp.ClientSession = _ORIGINAL_CLIENT_SESSION
        return None

    cleaned = validate_proxy_url(proxy)
    for name in _PROXY_ENV_KEYS:
        os.environ[name] = cleaned
    for name in _CLEAR_ENV_KEYS:
        os.environ.pop(name, None)

    def _proxied_session(*args, **kwargs):
        kwargs = {**kwargs, "trust_env": True}
        return _ORIGINAL_CLIENT_SESSION(*args, **kwargs)

    aiohttp.ClientSession = _proxied_session
    return cleaned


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
        async with _ORIGINAL_CLIENT_SESSION(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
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
            "error": str(exc) or type(exc).__name__,
        }
