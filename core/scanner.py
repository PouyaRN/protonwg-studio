"""Cross-platform ICMP, TCP, and WireGuard UDP handshake probing + server scoring."""

from __future__ import annotations

import asyncio
import ctypes
import hashlib
import hmac
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from typing import Callable, Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PING_CONCURRENCY = 64
_ICMP_EXECUTOR_WORKERS = 32
_ICMP_ECHO_PAYLOAD = b"protonwg-icmp-probe-0123456789ab"

_ICMP_EXECUTOR: ThreadPoolExecutor | None = None
_ICMP_EXECUTOR_LOCK = threading.Lock()


class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_uint32),
        ("Status", ctypes.c_uint32),
        ("RoundTripTime", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint16),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION),
    ]


def _load_win_icmp():
    """Load iphlpapi.dll ICMP echo API on Windows so pinging spawns zero console windows."""
    if not sys.platform.startswith("win"):
        return None
    try:
        dll = ctypes.WinDLL("iphlpapi")
        dll.IcmpCreateFile.argtypes = []
        dll.IcmpCreateFile.restype = ctypes.c_void_p
        dll.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        dll.IcmpCloseHandle.restype = ctypes.c_bool
        dll.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        dll.IcmpSendEcho.restype = ctypes.c_uint32
        return dll
    except OSError:
        return None


_IPHLPAPI = _load_win_icmp()


def _get_icmp_executor() -> ThreadPoolExecutor:
    """Return a lazy dedicated thread pool for synchronous native Windows ICMP probes."""
    global _ICMP_EXECUTOR
    with _ICMP_EXECUTOR_LOCK:
        if _ICMP_EXECUTOR is None:
            _ICMP_EXECUTOR = ThreadPoolExecutor(
                max_workers=_ICMP_EXECUTOR_WORKERS,
                thread_name_prefix="icmp",
            )
        return _ICMP_EXECUTOR


def _win_icmp_ping_sync(ip: str, timeout: float) -> float | None:
    """Send a single IPv4 ICMP echo via Windows IcmpSendEcho without spawning a child process."""
    if _IPHLPAPI is None:
        raise OSError("iphlpapi.dll is not available")
    addr = struct.unpack("<I", socket.inet_aton(ip))[0]
    handle = _IPHLPAPI.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise OSError("IcmpCreateFile failed")
    try:
        buf = ctypes.create_string_buffer(ctypes.sizeof(_ICMP_ECHO_REPLY) + len(_ICMP_ECHO_PAYLOAD) + 32)
        timeout_ms = max(1, int(timeout * 1000))
        start = time.monotonic()
        replies = _IPHLPAPI.IcmpSendEcho(
            handle,
            addr,
            _ICMP_ECHO_PAYLOAD,
            len(_ICMP_ECHO_PAYLOAD),
            None,
            buf,
            len(buf),
            timeout_ms,
        )
        if replies == 0:
            return None
        reply = _ICMP_ECHO_REPLY.from_buffer(buf)
        if reply.Status != 0:
            return None
        rtt_ms = float(reply.RoundTripTime)
        if rtt_ms > 0:
            return rtt_ms
        return max(0.1, round((time.monotonic() - start) * 1000.0, 2))
    finally:
        _IPHLPAPI.IcmpCloseHandle(handle)

SCORE_UDP_PORT = 20
SCORE_TCP_PORT = 10
SCORE_ICMP = 5
SCORE_HALF_LATENCY = 250.0
SCORE_LOAD_PENALTY = 0.6

WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_LABEL_MAC1 = b"mac1----"
UDP_TRIES = 2
UDP_SETTLE_SECONDS = 1.0


def latency_factor(ms: float) -> float:
    return 1.0 / (1.0 + ms / SCORE_HALF_LATENCY)


def load_factor(load: float | int | None) -> float:
    """Scale server score smoothly from 1.0 (0% load) down to 0.4 (100% load)."""
    if load is None:
        return 1.0
    share = min(1.0, max(0.0, float(load) / 100.0))
    return 1.0 - SCORE_LOAD_PENALTY * share * share


def score_server(
    udp_ports: dict | None = None,
    tcp_ports: dict | None = None,
    icmp_rtt: float | None = None,
    load: float | int | None = None,
) -> int:
    """Compute connectivity score from answering UDP/TCP ports, ICMP RTT, and server load."""
    total = sum(SCORE_UDP_PORT * latency_factor(ms) for ms in (udp_ports or {}).values())
    total += sum(SCORE_TCP_PORT * latency_factor(ms) for ms in (tcp_ports or {}).values())
    if icmp_rtt is not None:
        total += SCORE_ICMP * latency_factor(icmp_rtt)
    return round(total * load_factor(load))


async def icmp_ping(ip: str, timeout: float) -> float | None:
    """Run a single ICMP echo probe. Uses native IcmpSendEcho on Windows IPv4."""
    if sys.platform.startswith("win") and _IPHLPAPI is not None:
        try:
            socket.inet_aton(ip)
            is_ipv4 = True
        except OSError:
            is_ipv4 = False
        if is_ipv4:
            try:
                loop = asyncio.get_running_loop()
                return await loop.run_in_executor(_get_icmp_executor(), _win_icmp_ping_sync, ip, timeout)
            except OSError:
                pass

    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]

    start = time.monotonic()
    kwargs: dict = {
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.DEVNULL,
    }
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        with suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        if isinstance(exc, asyncio.CancelledError):
            raise
        return None

    if proc.returncode != 0:
        return None

    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out.decode(errors="ignore"))
    return float(match.group(1)) if match else (time.monotonic() - start) * 1000


async def tcp_ping(ip: str, port: int, timeout: float) -> float | None:
    """Measure TCP handshake latency in ms, or None on failure/timeout."""
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    rtt = (time.monotonic() - start) * 1000
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return rtt


async def ping_ips(
    ips: list[str],
    method: str,
    timeout: float,
    ports: list[int],
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> dict[str, dict]:
    """Probe a list of unique IPs concurrently using ICMP and/or TCP."""
    use_icmp = method in ("icmp", "either")
    use_tcp = method in ("tcp", "either")

    has_native_win_icmp = sys.platform.startswith("win") and _IPHLPAPI is not None
    if use_icmp and not has_native_win_icmp and shutil.which("ping") is None:
        if method == "icmp":
            raise RuntimeError("The 'ping' command was not found on this system.")
        use_icmp = False

    semaphore = asyncio.Semaphore(PING_CONCURRENCY)
    total = len(ips)
    completed = 0

    async def limited(check, *args):
        async with semaphore:
            return await check(*args)

    async def probe(ip: str):
        nonlocal completed
        icmp_rtt = None
        tcp_rtts: dict[int, float] = {}

        jobs = []
        if use_icmp:
            jobs.append(("icmp", limited(icmp_ping, ip, timeout)))
        if use_tcp:
            jobs.extend((port, limited(tcp_ping, ip, port, timeout)) for port in ports)

        outcomes = await asyncio.gather(*(job for _, job in jobs))
        for (kind, _), rtt in zip(jobs, outcomes):
            if kind == "icmp":
                icmp_rtt = rtt
            elif rtt is not None:
                tcp_rtts[int(kind)] = rtt

        rtts = ([icmp_rtt] if icmp_rtt is not None else []) + list(tcp_rtts.values())
        completed += 1
        if progress_cb:
            progress_cb(completed, total)

        return ip, {
            "rtt": min(rtts) if rtts else None,
            "icmp": (icmp_rtt is not None) if use_icmp else None,
            "icmpRtt": icmp_rtt,
            "tcp": dict(sorted(tcp_rtts.items())),
            "tested": len(ports) if use_tcp else 0,
        }

    return dict(await asyncio.gather(*(probe(ip) for ip in ips)))


def _wg_hash(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def _wg_hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def _wg_kdf1(key: bytes, data: bytes) -> bytes:
    return _wg_hmac(_wg_hmac(key, data), b"\x01")


def _wg_kdf2(key: bytes, data: bytes) -> tuple[bytes, bytes]:
    temp = _wg_hmac(key, data)
    first = _wg_hmac(temp, b"\x01")
    return first, _wg_hmac(temp, first + b"\x02")


def build_handshake_initiation(client_private: bytes, server_public: bytes) -> tuple[bytes, bytes]:
    """Build a 148-byte WireGuard Noise_IKpsk2 handshake initiation packet."""
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    static = X25519PrivateKey.from_private_bytes(client_private)
    static_public = static.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    server_key = X25519PublicKey.from_public_bytes(server_public)

    chain = _wg_hash(WG_CONSTRUCTION)
    digest = _wg_hash(_wg_hash(chain + WG_IDENTIFIER) + server_public)

    chain = _wg_kdf1(chain, ephemeral_public)
    digest = _wg_hash(digest + ephemeral_public)

    chain, key = _wg_kdf2(chain, ephemeral.exchange(server_key))
    encrypted_static = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, static_public, digest)
    digest = _wg_hash(digest + encrypted_static)

    chain, key = _wg_kdf2(chain, static.exchange(server_key))
    seconds, nanoseconds = divmod(time.time_ns(), 1_000_000_000)
    timestamp = struct.pack(">QI", seconds + 0x400000000000000A, nanoseconds)
    encrypted_timestamp = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, timestamp, digest)

    sender_index = os.urandom(4)
    packet = b"\x01\x00\x00\x00" + sender_index + ephemeral_public + encrypted_static + encrypted_timestamp
    mac1_key = _wg_hash(WG_LABEL_MAC1 + server_public)
    packet += hashlib.blake2s(packet, key=mac1_key, digest_size=16).digest() + b"\x00" * 16
    return packet, sender_index


def is_handshake_reply(data: bytes, sender_index: bytes) -> bool:
    """Return True if packet is a WireGuard handshake response (type 2) or cookie reply (type 3)."""
    if len(data) == 92 and data[0] == 2 and data[8:12] == sender_index:
        return True
    return len(data) == 64 and data[0] == 3 and data[4:8] == sender_index


async def udp_ping(
    ip: str,
    port: int,
    client_private: bytes,
    server_public: bytes,
    timeout: float,
) -> float | None:
    """Probe one WireGuard UDP port with a real handshake initiation."""
    packet, sender_index = build_handshake_initiation(client_private, server_public)
    loop = asyncio.get_running_loop()
    answer = loop.create_future()

    class Probe(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not answer.done() and is_handshake_reply(data, sender_index):
                answer.set_result(True)

        def error_received(self, exc):
            if not answer.done():
                answer.set_result(False)

    try:
        transport, _ = await loop.create_datagram_endpoint(Probe, remote_addr=(ip, port))
    except OSError:
        return None

    start = time.monotonic()
    try:
        transport.sendto(packet)
        answered = await asyncio.wait_for(answer, timeout)
    except (asyncio.TimeoutError, OSError):
        answered = False
    finally:
        transport.close()
    return (time.monotonic() - start) * 1000 if answered else None


async def udp_ping_ports(
    ip: str,
    ports: list[int],
    client_private: bytes,
    server_public: bytes,
    timeout: float,
) -> dict[int, float]:
    """Probe WireGuard UDP ports sequentially to respect server handshake rate limits."""
    answered: dict[int, float] = {}
    for port in ports:
        for _ in range(UDP_TRIES):
            rtt = await udp_ping(ip, port, client_private, server_public, timeout)
            if rtt is not None:
                answered[port] = rtt
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.05)
    return answered


def make_device_name(logical_name: str, prefix: str = "", free: bool = True) -> str:
    """Format a logical server name into a clean WireGuard config filename stem."""
    if free:
        match = re.match(r"^([A-Za-z]+)\D*?(\d+)\s*$", logical_name.strip())
        if match:
            return f"{prefix}{match.group(1).upper()}-{match.group(2)}-FREE"
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}-FREE"

    match = re.match(r"^(.+?)\s*#\s*(\d+)\s*$", logical_name.strip())
    if match:
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', match.group(1)).strip('-').upper()}-{match.group(2)}"
    return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logical_name).strip('-').upper()}"
