"""
Download WireGuard configs for ProtonVPN servers: all servers your plan can use (paid plans, the default
for them) or the free servers only (free accounts, the default for them). See --servers.

Setup (Linux):
    python3 -m venv proton-vpn-wireguard-downloader
    cd proton-vpn-wireguard-downloader && source bin/activate
    # copy this script here, then fetch Proton's libraries:
    wget "https://github.com/ProtonVPN/python-proton-core/archive/refs/tags/v0.2.0.zip" -O core.zip
    wget "https://github.com/ProtonVPN/python-proton-vpn-logger/archive/refs/tags/v0.2.1.zip" -O logger.zip
    wget "https://github.com/ProtonVPN/python-proton-vpn-api-core/archive/refs/tags/v0.32.2.zip" -O apicore.zip
    unzip core.zip && unzip logger.zip && unzip apicore.zip
    cp -a python-proton-core-0.2.0/proton .
    cp -a python-proton-vpn-logger-0.2.1/proton .
    cp -a python-proton-vpn-api-core-0.32.2/proton .
    pip install bcrypt pynacl cryptography distro jinja2 aiohttp pyopenssl python-gnupg requests

Run with --help for all options and a typical workflow.
"""

import argparse
import asyncio
import os
import time
import math
import shutil
import getpass
import aiohttp
from urllib.parse import urlsplit
import logging
import re
import base64
import hashlib
import hmac
import json
import struct
import subprocess
import random
import distro
import sys
import traceback
from typing import cast
from pathlib import Path
from datetime import datetime, timezone

from proton.vpn.session.servers.types import ServerFeatureEnum
from proton.loader import Loader
from proton.session.transports.aiohttp import AiohttpTransport
from proton.keyring.textfile import KeyringBackendJsonFiles
from proton.session.environments import ProdEnvironment
from proton.vpn.session.session import VPNSession
from proton.sso import ProtonSSO
from proton.session.exceptions import ProtonAPIError

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    UDP_PING_AVAILABLE = True
except ImportError:  # the UDP test needs it, everything else works without
    UDP_PING_AVAILABLE = False


HELP_EPILOG = """\
typical workflow:
  1. find servers you can reach and save them to proton-servers.txt (ping is on by default):
       %(prog)s -y http://proxyhost:8080 --bestscore -i 8 -l -d ./configs
  2. (optional) edit ./configs/proton-servers.txt and delete the servers you do not want
  3. generate configs for ONLY the servers in that file (waits 1 minute between certificate requests by default):
       %(prog)s -y http://proxyhost:8080 -d ./configs

credentials and proxy (so they stay out of your shell history), highest priority first:
  command line flag > environment variable > constant at the top of this script > prompt
  PROTON_USERNAME, PROTON_PASSWORD, PROTON_PROXY (HTTPS_PROXY is also read)

notes:
  * --servers all|free picks which servers are used. Default: 'all' (every server your plan can use) for paid
    plans, 'free' for free accounts (detected from your account). Config files are named COUNTRY-SERVERNUMBER,
    with -FREE added for free servers, ie NL-55-FREE.conf (free) or NL-961.conf (paid)
  * a generation run that did not finish (Ctrl+C, rate limit, error, crash) is remembered in .proton-job.json
    inside --dir. The next run offers to continue it where it stopped, without selecting servers or testing
    pings again. Use --resume to continue without being asked, --no-resume to discard it and start over
  * the list file written by -l is sorted by score, best first (unless --lowload or --lowping is given), and
    generation follows the order of the list file
  * three kinds of ping: ICMP and TCP are tested up front (and saved by -l). UDP, the one WireGuard really
    uses, can only be tested AFTER a key is registered, because a WireGuard server ignores everything except
    a handshake from a key it knows. So during generation, each new key is used to send a real WireGuard
    handshake to every WireGuard UDP port (443, 88, 1224, 51820, 500, 4500) of its server. Ports that answer
    are verified end to end. Turn it off with --no-udpping
  * each config has ONE active Endpoint (WireGuard allows only one per peer): the UDP port with the lowest
    latency. The other answering ports are written into the same file as commented '# Endpoint =' lines (same
    key, no extra certificates). Use --portfiles for one file per port instead. If no UDP port answers, the
    ports that answered the TCP test are used as a fallback (only a hint), else the --port default
  * score adds up every answering port, scaled down by its latency (UDP port 20 points, TCP port 10, ICMP 5;
    a port at 100 ms keeps about 70 percent of its points, at 250 ms half). --bestscore sorts by it. Scores in the list
    file have no UDP part yet, the score in each generated config does
  * a new config is only created when its entry IP + server key + ports are not already covered by a .conf
    file in --dir. Use --force to skip that check (ie when an old certificate has expired)
  * --revokeall revokes ALL persistent certificates on the account first (asks for confirmation in a terminal).
    Proton may refuse this for scripts: then nothing is generated, and you can delete them on the website
  * a leftover proton-servers.txt in --dir restricts later runs; use --ignorelist to bypass it. The ping results
    saved in it by -l are reused (no second test); use --reping to test again
  * old list files without saved ping results are tested live as before
  * each config registers a certificate with your account (valid 365 days by default)
"""

# Optional: fill these in to avoid typing them. LEAVING THEM EMPTY IS SAFER.
# If you do fill them in, run: chmod 600 this_script.py  (and never share the file)
# Order of precedence: command line > environment variable > value below > interactive prompt
DEFAULT_USERNAME = ""   # env: PROTON_USERNAME
DEFAULT_PASSWORD = ""   # env: PROTON_PASSWORD
DEFAULT_PROXY = ""      # env: PROTON_PROXY, ie "http://host:8080"

PROTONVPN_VERSION = "6.1.2"
PROTONVPN_APP_VERSION = f"LinuxVPN_{PROTONVPN_VERSION}"
USER_AGENT = (f"ProtonVPN/{PROTONVPN_VERSION} (Linux; {distro.name()}/{distro.version()})")


def redactProxy(proxy: str) -> str:
    # hide any user:password@ part of a proxy url before logging it
    parts = urlsplit(proxy)
    if (parts.username or parts.password):
        return proxy.replace(parts.netloc, f"***@{parts.hostname}" + (f":{parts.port}" if parts.port else ""), 1)
    return proxy


def configureProxy(proxy: str) -> None:
    """
    Route all Proton API traffic through an HTTP proxy (CONNECT tunnel).
    The TLS session (including Proton's certificate pinning) is still end-to-end
    with Proton, so the proxy only sees which host you connect to, not the content.
    The proxy also does the DNS lookup, which helps where DNS is blocked.
    """
    parts = urlsplit(proxy)
    if (parts.scheme not in ("http", "https") or not parts.hostname):
        raise ValueError("Proxy must look like http://host:port or http://user:pass@host:port")

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        os.environ[name] = proxy
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        os.environ.pop(name, None)

    # proton-core creates its own aiohttp.ClientSession for every request without
    # a proxy option, so make every session honour the proxy environment variables
    originalClientSession = aiohttp.ClientSession
    aiohttp.ClientSession = lambda *a, **kw: originalClientSession(*a, **{**kw, "trust_env": True})


PING_CONCURRENCY = 64


async def icmpPing(ip: str, timeout: float):
    """ICMP echo using the system 'ping' command. Returns round trip in ms, or None if no reply."""
    if (sys.platform.startswith("win")):
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif (sys.platform == "darwin"):
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]

    start = time.monotonic()
    kwargs = {
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.DEVNULL,
    }
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return None

    if (proc.returncode != 0):
        return None

    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out.decode(errors = "ignore"))
    return float(match.group(1)) if match else (time.monotonic() - start) * 1000


async def tcpPing(ip: str, port: int, timeout: float):
    """TCP connect test. Returns connect time in ms, or None. A refused/reset connection counts as a failure."""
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


def getTcpPorts(spec: str, clientConfig=None) -> list:
    """
    'auto' = every TCP port Proton advertises for its servers (WireGuard TCP + OpenVPN TCP ports
    from the client config). Otherwise a comma separated list such as 443,8443.
    """
    if (spec.strip().lower() == "auto"):
        ports = set()
        for attr in ("wireguard_ports", "openvpn_ports"):
            try:
                ports.update(int(port) for port in getattr(clientConfig, attr).tcp)
            except (AttributeError, TypeError, ValueError):
                pass
        return sorted(ports) or [443]

    try:
        ports = sorted({int(part) for part in spec.split(",") if part.strip()})
    except ValueError as e:
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,8443") from e
    if (not ports or any(port < 1 or port > 65535 for port in ports)):
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,8443")
    return ports


SCORE_UDP_PORT = 20        # points for a WireGuard UDP port that answered (what WireGuard really uses)
SCORE_TCP_PORT = 10        # points for a TCP port that answered
SCORE_ICMP = 5             # points if ICMP echo answered
SCORE_HALF_LATENCY = 250.0  # a port answering in this many ms counts for half its points

SCORE_EXPLAIN = (f"score = every answering port adds points, scaled down by its latency: UDP port {SCORE_UDP_PORT}, "
                 f"TCP port {SCORE_TCP_PORT}, ICMP {SCORE_ICMP} (100 ms keeps ~70%, {SCORE_HALF_LATENCY:.0f} ms keeps 50%, 500 ms keeps ~33%)")


def latencyFactor(ms: float) -> float:
    return 1.0 / (1.0 + ms / SCORE_HALF_LATENCY)


def scoreServer(udpPorts=None, tcpPorts=None, icmpRtt=None) -> int:
    """
    Connectivity score from ALL ping types: {port: ms} for UDP and TCP, ms for ICMP (None = no answer / not tested).
    More answering ports and lower latencies = higher score. UDP is only known after a key was registered.
    """
    total = sum(SCORE_UDP_PORT * latencyFactor(ms) for ms in (udpPorts or {}).values())
    total += sum(SCORE_TCP_PORT * latencyFactor(ms) for ms in (tcpPorts or {}).values())
    if (icmpRtt is not None):
        total += SCORE_ICMP * latencyFactor(icmpRtt)
    return round(total)


# --- UDP ping -------------------------------------------------------------------------------------------------
# A WireGuard server never answers random UDP packets: it only answers a valid handshake from a key it knows.
# So the UDP "ping" sends a real WireGuard handshake initiation (Noise_IKpsk2) signed with the key that was
# just registered for the server, and waits for the handshake response. A reply proves that exact ip:port works
# over UDP and gives the real round trip time. It is only possible AFTER the key is registered.

WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_LABEL_MAC1 = b"mac1----"
UDP_TRIES = 2             # attempts per port (the first one can be lost while the new key is still spreading)
UDP_SETTLE_SECONDS = 1.0  # short wait after registering a key before probing


def _wgHash(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def _wgHmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def _wgKdf1(key: bytes, data: bytes) -> bytes:
    return _wgHmac(_wgHmac(key, data), b"\x01")


def _wgKdf2(key: bytes, data: bytes):
    temp = _wgHmac(key, data)
    first = _wgHmac(temp, b"\x01")
    return first, _wgHmac(temp, first + b"\x02")


def buildHandshakeInitiation(clientPrivate: bytes, serverPublic: bytes):
    """Returns (148 byte WireGuard handshake initiation packet, our sender index)."""
    ephemeral = X25519PrivateKey.generate()
    ephemeralPublic = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    static = X25519PrivateKey.from_private_bytes(clientPrivate)
    staticPublic = static.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    serverKey = X25519PublicKey.from_public_bytes(serverPublic)

    chain = _wgHash(WG_CONSTRUCTION)
    digest = _wgHash(_wgHash(chain + WG_IDENTIFIER) + serverPublic)

    chain = _wgKdf1(chain, ephemeralPublic)
    digest = _wgHash(digest + ephemeralPublic)

    chain, key = _wgKdf2(chain, ephemeral.exchange(serverKey))
    encryptedStatic = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, staticPublic, digest)
    digest = _wgHash(digest + encryptedStatic)

    chain, key = _wgKdf2(chain, static.exchange(serverKey))
    seconds, nanoseconds = divmod(time.time_ns(), 1_000_000_000)
    timestamp = struct.pack(">QI", seconds + 0x400000000000000a, nanoseconds)  # TAI64N
    encryptedTimestamp = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, timestamp, digest)

    senderIndex = os.urandom(4)
    packet = b"\x01\x00\x00\x00" + senderIndex + ephemeralPublic + encryptedStatic + encryptedTimestamp
    mac1Key = _wgHash(WG_LABEL_MAC1 + serverPublic)
    packet += hashlib.blake2s(packet, key = mac1Key, digest_size = 16).digest() + b"\x00" * 16
    return packet, senderIndex


def isHandshakeReply(data: bytes, senderIndex: bytes) -> bool:
    """A handshake response (type 2, 92 bytes) or a cookie reply (type 3, 64 bytes) addressed to us."""
    if (len(data) == 92 and data[0] == 2 and data[8:12] == senderIndex):
        return True
    return len(data) == 64 and data[0] == 3 and data[4:8] == senderIndex


async def udpPing(ip: str, port: int, clientPrivate: bytes, serverPublic: bytes, timeout: float):
    """One WireGuard handshake probe. Returns the round trip in ms, or None (no reply / port closed)."""
    packet, senderIndex = buildHandshakeInitiation(clientPrivate, serverPublic)
    loop = asyncio.get_running_loop()
    answer = loop.create_future()

    class Probe(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if (not answer.done() and isHandshakeReply(data, senderIndex)):
                answer.set_result(True)

        def error_received(self, exc):  # ICMP port unreachable and similar: nothing listens there
            if (not answer.done()):
                answer.set_result(False)

    try:
        transport, _ = await loop.create_datagram_endpoint(Probe, remote_addr = (ip, port))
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


async def udpPingPorts(ip: str, ports: list, clientPrivate: bytes, serverPublic: bytes, timeout: float) -> dict:
    """
    Test every UDP port of one server, one after the other: a WireGuard server rate limits handshakes
    from the same key (about 50 per second) and rejects old timestamps, so parallel probes would get dropped.
    Returns {port: ms} for the ports that answered.
    """
    answered = {}
    for port in ports:
        for _ in range(UDP_TRIES):
            rtt = await udpPing(ip, port, clientPrivate, serverPublic, timeout)
            if (rtt is not None):
                answered[port] = rtt
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.05)
    return answered


def makeDeviceName(logicalName: str, prefix: str = "", free: bool = True) -> str:
    """Free: 'NL-FREE#55' -> 'NL-55-FREE'. Paid: 'NL#961' -> 'NL-961', 'SE-NL#1' -> 'SE-NL-1'."""
    if (free):
        match = re.match(r"^([A-Za-z]+)\D*?(\d+)\s*$", logicalName.strip())
        if (match):
            return f"{prefix}{match.group(1).upper()}-{match.group(2)}-FREE"
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logicalName).strip('-').upper()}-FREE"

    match = re.match(r"^(.+?)\s*#\s*(\d+)\s*$", logicalName.strip())
    if (match):
        return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', match.group(1)).strip('-').upper()}-{match.group(2)}"
    return f"{prefix}{re.sub(r'[^A-Za-z0-9]+', '-', logicalName).strip('-').upper()}"


def parseEndpointPorts(spec: str) -> list:
    """Ordered, de-duplicated port list such as '443,51820' (the first one becomes the active Endpoint)."""
    try:
        ports = list(dict.fromkeys(int(part) for part in spec.split(",") if part.strip()))
    except ValueError as e:
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,51820") from e
    if (not ports or any(port < 1 or port > 65535 for port in ports)):
        raise ValueError(f"'{spec}' is not a valid port list. Use 'auto' or ie 443,51820")
    return ports


async def pingIps(ips, method: str, timeout: float, ports: list) -> dict:
    """
    Test many IPs in parallel. Returns {ip: {"rtt": best ms or None, "icmp": True/False/None (None = not tested),
    "icmpRtt": ms or None, "tcp": {open port: ms}, "tested": number of TCP ports tested}}.
    Every TCP port in 'ports' is tested for every IP. Pings go DIRECTLY, never through the proxy.
    """
    useIcmp = method in ("icmp", "either")
    useTcp = method in ("tcp", "either")

    if (useIcmp and shutil.which("ping") is None):
        if (method == "icmp"):
            raise RuntimeError("The 'ping' command was not found. Install it or use --pingmethod tcp")
        print("ping: 'ping' command not found, using TCP connect tests only")
        useIcmp = False

    semaphore = asyncio.Semaphore(PING_CONCURRENCY)

    async def limited(coroutine):
        async with semaphore:
            return await coroutine

    async def probe(ip):
        icmpRtt = None
        tcpRtts = {}

        jobs = []
        if (useIcmp):
            jobs.append(("icmp", limited(icmpPing(ip, timeout))))
        if (useTcp):
            jobs.extend((port, limited(tcpPing(ip, port, timeout))) for port in ports)

        outcomes = await asyncio.gather(*(job for _, job in jobs))
        for (kind, _), rtt in zip(jobs, outcomes):
            if (kind == "icmp"):
                icmpRtt = rtt
            elif (rtt is not None):
                tcpRtts[kind] = rtt

        rtts = ([icmpRtt] if icmpRtt is not None else []) + list(tcpRtts.values())
        return ip, {
            "rtt": min(rtts) if rtts else None,
            "icmp": (icmpRtt is not None) if useIcmp else None,
            "icmpRtt": icmpRtt,
            "tcp": dict(sorted(tcpRtts.items())),
            "tested": len(ports) if useTcp else 0,
        }

    return dict(await asyncio.gather(*(probe(ip) for ip in ips)))


class InternalServerItem:
    name: str
    deviceName: str
    tier: int = 0  # 0 = free server, 2 = plus server, and so on
    entryIp: str
    exitIp: str
    publicKey: str
    load: int
    ping: float = None  # ms, only set when --ping is used
    openPorts: dict = None  # {reachable TCP port: ms}, only set when --ping is used with tcp
    portsTested: int = 0  # how many TCP ports were tested
    icmpOk: bool = None  # True/False if ICMP was tested, None if not
    icmpRtt: float = None  # ICMP round trip in ms
    score: int = None  # connectivity score, only set when --ping is used
    udpPorts: dict = None  # {WireGuard UDP port that answered a handshake: ms}, only known during generation
    endpointPorts: list = None  # WireGuard UDP ports for the config, lowest latency first = the active Endpoint
    portSource: str = None  # why those ports: udp (handshake answered), tcp (TCP ping answered), default (no evidence), explicit (--endpointports)


class ProtonVpnConfigDownloader:
    async def login(self, username: str, password: str) -> VPNSession:
        self.logger.info(f"Logging in to ProtonVPN with username {username}...")

        sso = ProtonSSO(user_agent = USER_AGENT, appversion = PROTONVPN_APP_VERSION)

        session = cast(VPNSession, sso.get_session(username, override_class = VPNSession))

        self.logger.info("Authenticating credentials with ProtonVPN")

        login_result = await session.login(username, password)
        if (not login_result.authenticated):
            raise Exception("Authentication credentials are invalid")

        if (login_result.twofa_required):
            twofa_code = input("Enter 2FA code for account: ")
            self.logger.info("Verifying 2FA code...")
            login_result = await session.provide_2fa(twofa_code)
            if login_result.twofa_required:
                raise Exception("Invalid 2FA code")

        if (not login_result.success):
            raise Exception("Unable to authenticate to ProtonVPN")

        self.logger.info("Fetching client session data")

        await session.fetch_session_data()

        self.logger.info("Logged in to ProtonVPN")

        return session

    async def logout(self, session: VPNSession) -> None:
        if (session.authenticated):
            self.logger.info("Logging out...")
            await session.async_logout()

        self.logger.info("Logged out from ProtonVPN")

    def getPrivateX25519(self, privateKey):
        hash__ = hashlib.sha512(base64.b64decode(privateKey)[-32:]).digest()
        hash_ = list(hash__)[:32]
        hash_[0] &= 0xf8
        hash_[31] &= 0x7f
        hash_[31] |= 0x40
        newKey = base64.b64encode(bytes(hash_)).decode()
        return newKey

    async def getKeyPair(self, session: VPNSession):
        self.logger.info("Getting key-pair...")

        response = await session.async_api_request("/api/vpn/v1/certificate/key/EC")

        self.logger.debug(f"key pair response: {response}")

        if ((not "PrivateKey" in response) or (not "PublicKey" in response)):
            return []

        privateKey = response["PrivateKey"].split("\n")[1]
        publicKey = response["PublicKey"].split("\n")[1]
        privateKeyWireguard = self.getPrivateX25519(privateKey)

        self.logger.debug(f"got private key: {privateKey} to wireguard format: {privateKeyWireguard}")
        self.logger.debug(f"got public key: {publicKey}")

        return [ publicKey,  privateKeyWireguard ]

    def writeNewConfigFile(self, directory: Path, name: str, text: str) -> Path:
        """
        Write a config to a NEW file and never overwrite an existing one: NAME.conf, then NAME-2.conf,
        NAME-3.conf and so on. Every registered certificate therefore keeps its own config. (One logical
        server can have several physical servers, and re-runs create new certificates, so the same
        name does come up more than once.) Note: wg-quick uses the file name as the interface name, which
        Linux limits to 15 characters, so long names (ie with a port or number suffix) need renaming there.
        """
        directory.mkdir(parents = True, exist_ok = True)

        number = 1
        while True:
            path = directory / (f"{name}.conf" if number == 1 else f"{name}-{number}.conf")
            try:
                # O_EXCL fails if the file exists, and 0o600 keeps the private key owner-only from the start
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                number += 1
                continue

            with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
                file.write(text)
            return path

    def describePortSource(self, server, ports) -> str:
        """Short human readable reason for the chosen ports, with latencies, for the config comments."""
        def withLatency(source: dict):
            return ", ".join(f"{port} ({source[port]:.0f}ms)" for port in ports if port in source)

        if (server.portSource == "udp"):
            return "WireGuard handshake answered over UDP on " + withLatency(server.udpPorts or {})
        if (server.portSource == "tcp"):
            return "TCP ping answered on " + withLatency(server.openPorts or {}) + " (UDP was not verified)"
        if (server.portSource == "explicit"):
            return "set with --endpointports"
        return "no ping evidence, default port used"

    async def generateConfig(self, server, keys, serialNumber, args):
        ports = server.endpointPorts or [args.port]  # lowest latency first
        portSource = self.describePortSource(server, ports)

        # the ports we already tested (and that did not answer) count as covered, so later runs do not
        # create the same config again. Only written when the UDP test really got answers.
        portsChecked = ""
        if (server.udpPorts):
            portsChecked = "# Ports checked = " + " ".join(str(port) for port in self.allowedUdpPorts) + "\n"

        template = """[Interface]
# Key for {serverDeviceName}
# Session only = {session}
# Serial Number = {serialnumber}
# Non-standard ports = {safemode}
# NetShield = {netshieldlevel}
# Moderate NAT = {moderatenat}
# NAT-PMP (Port Forwarding) = {portforwarding}
# VPN Accelerator = {accelerator}
PrivateKey = {clientPrivateKey}
Address = 10.2.0.2/32
DNS = 10.2.0.1
[Peer]
# {servername}
# Score = {score}
# Endpoint port source = {portsource}
{portschecked}PublicKey = {serverPublicKey}
AllowedIPs = 0.0.0.0/0
{endpoints}"""

        def render(endpoints: str) -> str:
            return template.format(
                serverDeviceName = server.deviceName,
                session = args.session,
                serialnumber = serialNumber,
                safemode = args.safemode,
                netshieldlevel = args.netshieldlevel,
                moderatenat = args.moderatenat,
                portforwarding = args.portforwarding,
                accelerator = args.accelerator,
                clientPrivateKey = keys[1],
                servername = server.name,
                serverPublicKey = server.publicKey,
                score = server.score if (server.score is not None) else "n/a",
                portsource = portSource,
                portschecked = portsChecked,
                endpoints = endpoints,
            )

        if (args.portfiles):
            # one file per port: same key, a single Endpoint each
            for port in ports:
                configText = render(f"Endpoint = {server.entryIp}:{port}\n")
                path = self.writeNewConfigFile(Path(args.dir), f"{server.deviceName}-{port}", configText)
                print(f"file: {path}")
            return

        # one file: the lowest latency port is the active Endpoint, the rest are commented alternatives
        endpoints = f"Endpoint = {server.entryIp}:{ports[0]}\n"
        if (len(ports) > 1):
            endpoints += ("# Other ports for this same server and key (lowest latency first). A peer can only have one\n"
                          "# Endpoint, so to switch comment out the Endpoint line above and uncomment one of these:\n")
            endpoints += "".join(f"# Endpoint = {server.entryIp}:{port}\n" for port in ports[1:])

        configText = render(endpoints)
        self.logger.debug(f"Config file contents: {configText}")
        path = self.writeNewConfigFile(Path(args.dir), server.deviceName, configText)
        print(f"file: {path}")

    async def registerConfig(self, session: VPNSession, server, keys, args):
        body = {
            "ClientPublicKey": keys[0],
            "DeviceName": server.deviceName,
            "Features": {
                "peerName": server.name,
                "peerIp": server.entryIp,
                "peerPublicKey": server.publicKey,
                "platform": "Linux",
                "SafeMode": args.netshieldlevel,
                "SplitTCP": args.accelerator,
                "PortForwarding": args.portforwarding,
                "RandomNAT": not args.moderatenat,
                "NetShieldLevel": args.netshieldlevel
            }
        }

        if (args.session):
            body["Mode"] = "session"
        else:
            body["Mode"] = "persistent"
            body["ExpirationTime"] = (round(datetime.now(timezone.utc).timestamp()) + (args.expirehours * 60 * 60))

        self.logger.debug(f"Registration request: {body}")

        response = await session.async_api_request("/api/vpn/v1/certificate", jsondata = body)

        self.logger.debug(f"Registration response: {response}")

        if ("SerialNumber" in response):
            return response["SerialNumber"]

        return ""

    def getPingText(self, server: InternalServerItem):
        if (server.ping is None):
            return ""
        text = f" ping={server.ping:.0f}ms"
        if (server.score is not None):
            text += f" score={server.score}"
        if (server.icmpOk is not None):
            text += (f" icmp={server.icmpRtt:.0f}ms" if server.icmpOk else " icmp=no")
        if (server.openPorts is not None):
            text += " tcp=" + (",".join(f"{port}:{rtt:.0f}ms" for port, rtt in sorted(server.openPorts.items())) if server.openPorts else "none")
        return text

    def getPortText(self, server: InternalServerItem):
        """The WireGuard UDP port(s) the generated config will use, first one is the active Endpoint."""
        if (not server.endpointPorts):
            return ""
        text = ",".join(str(port) for port in server.endpointPorts)
        if (server.portSource == "default"):
            text += "(untested)"
        return f" wgports={text}"

    def getInternalServerListItem(self, server: InternalServerItem):
        pingText = self.getPingText(server) + self.getPortText(server)
        return f"{server.deviceName} {server.name} {server.load} {server.entryIp} {server.exitIp} {server.publicKey}{pingText}"

    async def pingFilter(self, servers, args, clientConfig):
        ips = sorted({server.entryIp for server in servers})
        ports = getTcpPorts(args.pingport, clientConfig)
        portText = ",".join(str(port) for port in ports)
        print(f"ping: testing {len(ips)} unique entry IPs (method={args.pingmethod}, timeout={args.pingtimeout}s, tcp ports={portText})...")

        results = await pingIps(ips, args.pingmethod, args.pingtimeout, ports)

        reachable = []
        for server in servers:
            result = results.get(server.entryIp) or {"rtt": None, "icmp": False, "icmpRtt": None, "tcp": {}, "tested": 0}
            server.ping = result["rtt"]
            server.openPorts = result["tcp"] if args.pingmethod in ("tcp", "either") else None
            server.portsTested = result["tested"]
            server.icmpOk = result["icmp"]
            server.icmpRtt = result["icmpRtt"]
            server.score = scoreServer(None, server.openPorts, server.icmpRtt if server.icmpOk else None)
            if (server.ping is None):
                checked = (["icmp"] if args.pingmethod in ("icmp", "either") else []) + ([f"tcp {portText}"] if args.pingmethod in ("tcp", "either") else [])
                print(f"ping: FAIL {server.deviceName} {server.entryIp} (no reply on {' / '.join(checked)})")
            else:
                details = []
                if (result["icmp"]):
                    details.append(f"icmp {result['icmpRtt']:.0f}ms")
                if (result["tcp"]):
                    details.append("tcp " + ",".join(f"{port}:{rtt:.0f}ms" for port, rtt in result["tcp"].items()))
                print(f"ping: OK   {server.deviceName} {server.entryIp} {server.ping:.0f} ms score={server.score} [{', '.join(details)}]")
                reachable.append(server)

        print(f"ping: {len(reachable)} reachable, {len(servers) - len(reachable)} unreachable (unreachable servers are skipped)")

        if (args.bestscore):
            reachable.sort(key = lambda x: (-x.score, x.ping))
        elif (args.lowping):
            reachable.sort(key = lambda x: x.ping)

        return reachable

    # ---- server list file (written by -l, used when generating) ----

    def parseSavedPing(self, tokens):
        """Reads the ping results that -l saved on a list line (ping=, icmp=, tcp=). None if the line has none."""
        fields = {}
        for token in tokens:
            if ("=" in token):
                key, _, value = token.partition("=")
                fields[key] = value

        def ms(text):
            match = re.fullmatch(r"(\d+(?:\.\d+)?)ms", text)
            return float(match.group(1)) if match else None

        ping = ms(fields.get("ping", ""))
        if (ping is None):
            return None

        info = {"ping": ping, "icmpOk": None, "icmpRtt": None, "tcp": None}
        if ("icmp" in fields):
            if (fields["icmp"] == "no"):
                info["icmpOk"] = False
            else:  # 'icmp=113ms', or 'icmp=yes' from older list files
                info["icmpOk"] = True
                info["icmpRtt"] = ms(fields["icmp"]) if (ms(fields["icmp"]) is not None) else ping
        if ("tcp" in fields):
            tcp = {}
            if (fields["tcp"] != "none"):
                for part in fields["tcp"].split(","):
                    port, _, rtt = part.partition(":")  # older list files have just 'tcp=443,7770'
                    if (port.isdigit()):
                        tcp[int(port)] = ms(rtt) if (ms(rtt) is not None) else ping
            info["tcp"] = tcp
        return info

    def readServerList(self, path: Path):
        """Returns a list of (server name, entry ip or None, saved ping results or None) from the list file."""
        entries = []
        for line in path.read_text(encoding = "utf-8").splitlines():
            line = line.strip()
            if (not line or line.startswith("#")):
                continue
            tokens = line.split()
            entryIp = tokens[1] if (len(tokens) > 1 and "=" not in tokens[1]) else None
            entries.append((tokens[0], entryIp, self.parseSavedPing(tokens[2:] if entryIp else tokens[1:])))
        return entries

    def readListSavedTime(self, path: Path) -> str:
        match = re.search(r"saved by -l on (.+)", path.read_text(encoding = "utf-8")[:500])
        return match.group(1).strip() if match else ""

    def writeServerList(self, path: Path, servers, sortNote: str = ""):
        label = "free servers" if self.freeOnly else "servers (all your plan can use)"
        lines = [
            f"# Proton {label}, saved by -l on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            "# Format: <server name> <entry ip> then extra info that is ignored.",
            "# Delete lines to exclude servers. Running WITHOUT -l generates configs ONLY for the servers listed here",
            "# (use --ignorelist to bypass this file, or --listfile to use a different one).",
            f"# {SCORE_EXPLAIN}.",
            f"# {sortNote}" if sortNote else "# Order = the order configs are generated in.",
            "# tcp=<port>:<ms> lists every TCP port that answered. UDP cannot be tested while listing (see --help), it is tested during generation.",
            "# wgports = WireGuard UDP port(s) the generated config will use (first = active Endpoint, '(untested)' = no TCP evidence, default port).",
        ]
        for server in servers:
            lines.append(f"{server.name} {server.entryIp} load={server.load}{self.getPingText(server)}{self.getPortText(server)} exit={server.exitIp}")

        path.parent.mkdir(parents = True, exist_ok = True)
        path.write_text("\n".join(lines) + "\n", encoding = "utf-8")

    def matchServerList(self, servers, entries, path: Path):
        wanted = {(name, ip) for name, ip, _ in entries}
        wantedNames = {name for name, ip, _ in entries if ip is None}
        saved = {(name, ip): info for name, ip, info in entries if ip is not None and info is not None}

        matched = [x for x in servers if (x.name, x.entryIp) in wanted or x.name in wantedNames]

        # keep the order of the list file (-l writes it best score first), so the best servers are generated first
        position = {}
        for index, (name, ip, _) in enumerate(entries):
            position.setdefault((name, ip), index)
        last = len(entries)
        matched.sort(key = lambda x: min(position.get((x.name, x.entryIp), last), position.get((x.name, None), last)))

        found = {(x.name, x.entryIp) for x in matched} | {(x.name, None) for x in matched}
        missing = [(name, ip) for name, ip, _ in entries if (name, ip) not in found]
        for name, ip in missing:
            label = f"{name} {ip}" if ip else name
            print(f"list file: WARNING '{label}' is not in the current server list (renamed, moved or removed?), skipping")

        # attach the ping results that were saved in the file
        for server in matched:
            info = saved.get((server.name, server.entryIp))
            if (info is not None):
                server.ping = info["ping"]
                server.icmpOk = info["icmpOk"]
                server.icmpRtt = info["icmpRtt"]
                server.openPorts = info["tcp"]
                server.score = scoreServer(None, server.openPorts, server.icmpRtt if server.icmpOk else None)

        print(f"list file: using {path} ({len(entries)} entries): {len(matched)} server(s) will be generated")
        return matched

    def assignEndpointPorts(self, servers, clientConfig, args):
        """
        Decide which WireGuard UDP port(s) each config uses. Only ports Proton allows for WireGuard qualify.
        auto: first guess = allowed ports that also answered the TCP test (fastest first), else the --port default
        (flagged untested). When generating, the UDP test replaces this guess with the ports that really answer.
        explicit list (--endpointports 443,51820): exactly those ports, in that order.
        """
        allowed = sorted(int(port) for port in clientConfig.wireguard_ports.udp)
        self.allowedUdpPorts = allowed

        explicit = None
        if (args.endpointports.strip().lower() != "auto"):
            explicit = parseEndpointPorts(args.endpointports)
            bad = [port for port in explicit if port not in allowed]
            if (bad):
                raise ValueError(f"--endpointports {bad} not allowed for WireGuard by Proton. Allowed: {allowed}")

        for server in servers:
            if (explicit is not None):
                server.endpointPorts = list(explicit)
                server.portSource = "explicit"
            else:
                # first guess from the TCP test: allowed WireGuard ports that also answered TCP. The UDP test
                # during generation replaces this with the ports that really answer over UDP
                answered = sorted((server.openPorts or {}).items(), key = lambda item: item[1])
                confirmed = [port for port, _ in answered if port in allowed]
                server.endpointPorts = confirmed or [args.port]
                server.portSource = "tcp" if confirmed else "default"

    def readExistingConfigs(self, directory: Path) -> dict:
        """
        Scan the .conf files in directory. Returns {(entry ip, server public key): {ports}}, counting both the
        active Endpoint, the commented '# Endpoint =' alternatives and the '# Ports checked =' line as covered.
        """
        known = {}
        if (not directory.is_dir()):
            return known

        for path in directory.glob("*.conf"):
            try:
                text = path.read_text(encoding = "utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            keyMatch = re.search(r"^\s*PublicKey\s*=\s*(\S+)", text, re.MULTILINE)
            if (not keyMatch):
                continue
            endpoints = re.findall(r"^\s*#?\s*Endpoint\s*=\s*(\S+):(\d+)[ \t\r]*$", text, re.MULTILINE)
            for ip, port in endpoints:
                known.setdefault((ip, keyMatch.group(1)), set()).add(int(port))

            # '# Ports checked = 443 88 ...' is written when the UDP test ran: those ports were already tested
            # for this server, including the ones that did not answer
            checked = re.search(r"^\s*#\s*Ports checked\s*=\s*([\d ,]+)", text, re.MULTILINE)
            if (checked):
                for ip in {ip for ip, _ in endpoints}:
                    known.setdefault((ip, keyMatch.group(1)), set()).update(int(port) for port in re.findall(r"\d+", checked.group(1)))
        return known

    async def getServers(self, session: VPNSession, args):
        self.logger.info("Fetching available VPN servers for client...")

        client_config = session.client_config
        server_features = args.features or set()

        # when a list file is in use it IS the selection: skip the threshold, country and feature filters
        listEntries = None
        listPath = Path(args.listpath)
        if (not args.list and not args.ignorelist):
            if (listPath.is_file()):
                listEntries = self.readServerList(listPath)
            elif (args.listfile is not None):
                raise FileNotFoundError(f"List file {listPath} does not exist. Create it with -l first")
        useList = listEntries is not None

        logicalServers = (
            server
            for server in session.server_list.logicals
            if server.enabled
            and self.tierAllowed(server.tier)  # --servers free: tier 0 only, all: every tier the plan can use
            and (useList or (
                (server.load <= args.threshold)
                and ((args.entrycountrycode is None or len(args.entrycountrycode) == 0) or
                     (server.entry_country in args.entrycountrycode))
                and ((args.exitcountrycode is None or len(args.exitcountrycode) == 0) or
                     (server.exit_country in args.exitcountrycode))
                and (len(server_features) <= len(server.features))
                and (len(server_features & set(server.features)) == len(server_features))
            ))
        )

        servers = list()
        seenServers = set()
        for logicalServer in logicalServers:
            self.logger.debug(f"logical server: {vars(logicalServer)}")

            for physicalServer in logicalServer.physical_servers:
                self.logger.debug(f"physical server: {vars(physicalServer)}")

                newServer = InternalServerItem()
                newServer.name = logicalServer.name
                newServer.load = logicalServer.load
                newServer.tier = int(logicalServer.tier)
                newServer.deviceName = makeDeviceName(newServer.name, args.prefix, newServer.tier == 0)
                newServer.entryIp = physicalServer.entry_ip
                newServer.exitIp = physicalServer.exit_ip
                newServer.publicKey = physicalServer.x25519_pk

                self.logger.debug(f"internal server info: {vars(newServer)}")

                # Proton can list the same physical server more than once under one logical server
                identity = (newServer.name, newServer.entryIp, newServer.exitIp, newServer.publicKey)
                if (identity in seenServers):
                    self.logger.debug(f"duplicate server entry skipped: {identity[:3]}")
                    continue
                seenServers.add(identity)

                servers.append(newServer)

        self.logger.info(f"Got matching servers: {len(servers)}")

        if (useList):
            print(f"list file mode: {listPath} exists, so ONLY the servers listed in it are used.")
            print("  To pick servers with the filter options instead, delete the file or add --ignorelist.")
            ignored = []
            if (args.entrycountrycode): ignored.append("-e")
            if (args.exitcountrycode): ignored.append("-x")
            if (args.feature): ignored.append("-f")
            if (args.threshold != 100): ignored.append("--threshold")
            if (args.uniqueentryips): ignored.append("--uniqueentryips")
            if (args.lowload): ignored.append("--lowload")
            if (args.limit != -1): ignored.append("--limit")
            if (args.random != -1): ignored.append("--random")
            if (ignored):
                print(f"  WARNING: you gave {', '.join(ignored)}, which have no effect while the list file is used.")

            servers = self.matchServerList(servers, listEntries, listPath)

            if (args.reping):
                for server in servers:
                    server.ping = server.icmpOk = server.icmpRtt = server.openPorts = server.score = None

            fromFile = [x for x in servers if x.ping is not None]
            toPing = [x for x in servers if x.ping is None] if args.ping else []

            if (fromFile):
                savedOn = self.readListSavedTime(listPath)
                print(f"list file: NOT testing {len(fromFile)} server(s) again, using the ping results saved in the file"
                      + (f" on {savedOn}" if savedOn else "") + " (add --reping to test them again):")
                for server in fromFile:
                    details = []
                    if (server.icmpOk):
                        details.append(f"icmp {server.icmpRtt:.0f}ms")
                    if (server.openPorts):
                        details.append("tcp " + ",".join(f"{port}:{rtt:.0f}ms" for port, rtt in sorted(server.openPorts.items())))
                    print(f"  from file: {server.deviceName} {server.entryIp} {server.ping:.0f} ms score={server.score} [{', '.join(details)}]")

            if (toPing):
                reachable = await self.pingFilter(toPing, args, client_config)
                servers = [x for x in servers if x.ping is not None or x in reachable]
            elif (args.bestscore or args.lowping):
                if (all(x.ping is not None for x in servers)):
                    servers.sort(key = (lambda x: (-x.score, x.ping)) if args.bestscore else (lambda x: x.ping))

            self.assignEndpointPorts(servers, client_config, args)
            return servers

        # the order of the result filter and transform functions below is important
        # ie. given cmdline params "--limit 10 --uniqueentryips --random 2 --lowload" performs the following;
        # 1. filter results to unique entry ips
        # 2. sort remaining results by lowest loaded servers
        # 3. then truncate remaining results to 10 server configs
        # 4. then sort remaining results in random order and take the first 2
        # which results in creating 2 random configs from the 10 lowest loaded server configs based on unique entry ips

        # filter servers by unique entry ip
        if (args.uniqueentryips):
            self.logger.info("Server list filter to unique entry ips")
            seen = set()
            servers[:] = [x for x in servers if x.entryIp not in seen and not seen.add(x.entryIp)]
            self.logger.debug(f"Server list length {len(servers)}")
            for server in servers:
                self.logger.debug(self.getInternalServerListItem(server))

        # drop servers we cannot reach (optionally sorted by lowest ping first)
        # note: --lowload below is a stable sort, so it takes priority and keeps ping order for equal loads
        if (args.ping):
            servers = await self.pingFilter(servers, args, client_config)

        # sort by lowest loaded servers first
        if (args.lowload):
            self.logger.info("Server list sorted ascending by load")
            servers.sort(key = lambda x: x.load)
            self.logger.debug(f"Server list length {len(servers)}")
            for server in servers:
                self.logger.debug(self.getInternalServerListItem(server))

        # truncate to, at least, limit
        if (args.limit != -1):
            self.logger.info("Server list limit")
            servers = servers[:args.limit]
            self.logger.debug(f"Server list length {len(servers)}")
            for server in servers:
                self.logger.debug(self.getInternalServerListItem(server))

        # random list order and truncate
        if (args.random > 0):
            self.logger.info("Server list to random order")
            random.shuffle(servers)
            self.logger.info("Server list truncate")
            servers = servers[:args.random]
            self.logger.debug(f"Server list length {len(servers)}")
            for server in servers:
                self.logger.debug(self.getInternalServerListItem(server))

        self.assignEndpointPorts(servers, client_config, args)
        return servers

    def listServers(self, servers, args):
        # best score first, ties go to the lower ping. Servers without a score (--no-ping) keep their order at the end.
        # --lowload / --lowping are explicit other sort orders, so they are left alone
        sortNote = ""
        if (args.lowload or args.lowping):
            sortNote = "Sorted as requested (--lowload / --lowping), not by score."
        else:
            servers = sorted(servers, key = lambda x: (x.score is None, -(x.score or 0), x.ping if x.ping is not None else float("inf")))
            sortNote = "Sorted by score, best first (ties: lower ping). Configs are generated in this order."

        for server in servers:
            print(f"config: {self.getInternalServerListItem(server)}")

        if (servers):
            self.writeServerList(Path(args.listpath), servers, sortNote)
            print(f"list file: saved {len(servers)} server(s) to {args.listpath}. Edit it if you like, then run again without -l to generate configs for only these servers")
        else:
            print(f"list file: no servers matched, {args.listpath} was not changed")

    # ---- free / all servers ----

    def resolveServerMode(self, session: VPNSession, args) -> None:
        """--servers all|free. Not given: 'all' for paid plans, 'free' for free accounts (read from the account)."""
        try:
            self.maxTier = int(session.vpn_account.max_tier)
        except (AttributeError, TypeError, ValueError):
            self.maxTier = 0
            print("servers: could not read your plan from the account, assuming a free account (use --servers all to override)")
            if (args.servers == "all"):
                self.maxTier = 2  # the user asked for it explicitly, Proton still refuses servers the plan cannot use

        if (args.servers is None):
            args.servers = "all" if self.maxTier > 0 else "free"
            source = "detected from your plan"
        else:
            source = "from --servers"
        if (args.servers == "all" and self.maxTier == 0):
            print("servers: your account is a free account, so only the free servers can be used. Using free servers.")
            args.servers = "free"

        self.freeOnly = (args.servers == "free")
        print(f"servers: using {'FREE servers only' if self.freeOnly else 'ALL servers your plan can use'} ({source}, account max tier {self.maxTier})")

    def resolveDefaultPort(self, client_config, args) -> None:
        """Checks --port against the WireGuard UDP ports Proton lists for this account. Not given: 51820 if allowed, else the first allowed port."""
        try:
            allowed = sorted({int(port) for port in client_config.wireguard_ports.udp})
        except (AttributeError, TypeError, ValueError):
            allowed = []
        if (not allowed):
            raise ValueError("Proton's client config lists no WireGuard UDP ports for this account")

        if (args.port is None):
            args.port = 51820 if 51820 in allowed else (443 if 443 in allowed else allowed[0])
            if (args.port != 51820):
                print(f"port: 51820 is not in Proton's list for this account, using {args.port} as the default port")
        elif (args.port not in allowed):
            raise ValueError(f"Port {args.port} is not allowed for WireGuard by Proton. Allowed: {allowed}")
        self.logger.info(f"WireGuard UDP ports allowed by Proton: {allowed}")

    def tierAllowed(self, tier) -> bool:
        return int(tier) == 0 if self.freeOnly else int(tier) <= self.maxTier

    # ---- unfinished job (resume) ----

    JOB_FILE_NAME = ".proton-job.json"
    JOB_VERSION = 1
    JOB_SERVER_FIELDS = ("name", "deviceName", "tier", "entryIp", "exitIp", "publicKey", "load", "ping", "openPorts",
                         "portsTested", "icmpOk", "icmpRtt", "score", "udpPorts", "endpointPorts", "portSource")

    def jobPath(self, args) -> Path:
        return Path(args.dir) / self.JOB_FILE_NAME

    @staticmethod
    def jobId(name, entryIp, publicKey) -> str:
        return f"{name}|{entryIp}|{publicKey}"

    def serverToDict(self, server) -> dict:
        return {field: getattr(server, field, None) for field in self.JOB_SERVER_FIELDS}

    def serverFromDict(self, data: dict) -> InternalServerItem:
        server = InternalServerItem()
        for field in self.JOB_SERVER_FIELDS:
            value = data.get(field)
            if (field in ("openPorts", "udpPorts") and isinstance(value, dict)):
                value = {int(port): float(ms) for port, ms in value.items()}  # JSON keys are strings
            setattr(server, field, value)
        server.tier = int(server.tier or 0)
        server.portsTested = server.portsTested or 0
        return server

    def jobOptions(self, args) -> dict:
        return {name: str(getattr(args, name, None)) for name in
                ("session", "safemode", "netshieldlevel", "moderatenat", "portforwarding", "accelerator", "expirehours", "portfiles")}

    def newJob(self, args, pending) -> dict:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        job = {
            "version": self.JOB_VERSION,
            "created": now,
            "updated": now,
            "serversMode": args.servers,
            "options": self.jobOptions(args),
            "pending": [self.serverToDict(server) for server in pending],  # everything the job has to do, in order
            "done": [],  # ids of the servers whose config was written
            "lastRequestAt": None,  # time of the last certificate request, so the cooldown carries over
        }
        self.saveJob(args, job)
        return job

    def saveJob(self, args, job: dict) -> None:
        """Written after every server (to a temp file first), so an interruption at any moment loses nothing."""
        job["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        path = self.jobPath(args)
        path.parent.mkdir(parents = True, exist_ok = True)
        temp = path.with_name(path.name + ".tmp")
        descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding = "utf-8") as file:
            json.dump(job, file, indent = 1)
        os.replace(temp, path)

    def loadJob(self, args):
        path = self.jobPath(args)
        if (not path.is_file()):
            return None
        try:
            job = json.loads(path.read_text(encoding = "utf-8"))
            if (job.get("version") != self.JOB_VERSION or not isinstance(job.get("pending"), list) or not isinstance(job.get("done"), list)):
                raise ValueError("unknown format")
            return job
        except (OSError, ValueError, AttributeError) as e:
            print(f"job: ignoring the unreadable job file {path} ({e}), it will be replaced")
            return None

    def clearJob(self, args) -> None:
        try:
            self.jobPath(args).unlink()
        except FileNotFoundError:
            pass

    def offerResume(self, args):
        """If an unfinished job is stored in --dir, ask whether to continue it. Returns the job, or None to start fresh."""
        job = self.loadJob(args)
        if (job is None):
            return None

        done = set(job["done"])
        remaining = [item for item in job["pending"] if self.jobId(item.get("name"), item.get("entryIp"), item.get("publicKey")) not in done]
        if (not remaining):
            self.clearJob(args)
            return None

        print(f"job: an unfinished job from {job.get('created', '?')} was found ({self.jobPath(args)}):")
        print(f"  {len(job['pending']) - len(remaining)} of {len(job['pending'])} server(s) done, {len(remaining)} left (servers: {job.get('serversMode', '?')}, last update {job.get('updated', '?')})")

        if (args.resume is True):
            choice = True
        elif (args.resume is False):
            choice = False
        elif (sys.stdin.isatty()):
            choice = input("Continue the previous job? [Y/n]: ").strip().lower() in ("", "y", "yes")
        else:
            print("job: not running in a terminal, so not asking: starting a NEW job (add --resume to continue the old one).")
            return None

        if (not choice):
            self.clearJob(args)
            print("job: previous job discarded, starting a new one.")
            return None
        return job

    def serversFromJob(self, session: VPNSession, job: dict, args) -> list:
        """The servers an unfinished job still has to do. Servers that no longer exist (or changed key) are dropped."""
        client_config = session.client_config
        self.allowedUdpPorts = sorted(int(port) for port in client_config.wireguard_ports.udp)

        live = {(logical.name, physical.entry_ip, physical.x25519_pk)
                for logical in session.server_list.logicals for physical in logical.physical_servers}
        done = set(job["done"])
        servers = []
        kept = []
        for item in job["pending"]:
            server = self.serverFromDict(item)
            if (self.jobId(server.name, server.entryIp, server.publicKey) in done):
                kept.append(item)
                continue
            if ((server.name, server.entryIp, server.publicKey) not in live):
                print(f"resume: WARNING {server.name} {server.entryIp} is no longer in Proton's server list (or its key changed), removed from the job")
                continue
            kept.append(item)
            servers.append(server)
        job["pending"] = kept
        return servers

    def warnChangedOptions(self, job: dict, args) -> None:
        changed = [f"{name} ({old} -> {new})" for name, new in self.jobOptions(args).items()
                   if (old := job.get("options", {}).get(name)) is not None and old != new]
        if (changed):
            print(f"resume: WARNING these options differ from the earlier run, the NEW values are used for the remaining servers: {', '.join(changed)}")

    def findCertificates(self, response) -> list:
        """Finds the list of certificate dicts (they have a SerialNumber) in an API response, whatever key it is under."""
        if (isinstance(response, dict)):
            for value in response.values():
                if (isinstance(value, list) and value and all(isinstance(item, dict) and "SerialNumber" in item for item in value)):
                    return value
        return []

    def describeApiError(self, e: Exception) -> str:
        code = getattr(e, "code", None) or getattr(e, "error_code", None)
        return f"HTTP {getattr(e, 'http_code', '?')}" + (f", code {code}" if code else "") + f": {e}"

    async def revokeCertificate(self, session: VPNSession, serialNumber: str) -> int:
        """Revokes one certificate. Returns how many Proton revoked (0 = no certificate with that serial)."""
        try:
            response = await session.async_api_request("/api/vpn/v1/certificate", jsondata = { "SerialNumber": serialNumber }, method = "DELETE")
        except ProtonAPIError as e:
            if (getattr(e, "http_code", None) not in (404, 405)):
                raise
            # some API versions take the serial in the path instead of the body
            response = await session.async_api_request(f"/api/vpn/v1/certificate/{serialNumber}", method = "DELETE")
        self.logger.debug(f"revoke response: {response}")
        count = response.get("Count") if isinstance(response, dict) else None
        return count if isinstance(count, int) else 1

    async def revokeAllCertificates(self, session: VPNSession, args) -> bool:
        """
        Revokes every PERSISTENT certificate on the account (= the WireGuard configs/keys, from this script or
        the Proton website). Session certificates of Proton's own apps are not touched.
        Returns True when none are left, False when it could not (generation is then cancelled).
        """
        wait = args.revokecooldown if (args.revokecooldown is not None) else (args.cooldown * 60 / 6)
        helpText = ("  Proton may not allow this login to delete certificates. You can delete them in the browser instead:\n"
                    "  https://account.proton.me/u/0/vpn/WireGuard , then run again WITHOUT --revokeall. No configs were generated.")

        print("revoke: asking Proton for the persistent certificates (WireGuard configs) on the account...")
        try:
            response = await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent")
            certificates = self.findCertificates(response)
        except ProtonAPIError as e:
            print(f"revoke: FAILED to list the certificates ({self.describeApiError(e)})\n{helpText}")
            return False

        if (not certificates):
            print("revoke: no persistent certificates on the account, nothing to revoke.")
            return True

        print(f"revoke: {len(certificates)} persistent certificate(s) found:")
        for certificate in certificates:
            expires = certificate.get("ExpirationTime")
            expiresText = datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%d") if isinstance(expires, (int, float)) else "?"
            print(f"  {certificate.get('SerialNumber')}  {certificate.get('DeviceName') or '(no name)'}  expires {expiresText}")
        print("  Revoking stops EVERY device that uses one of these WireGuard configs, not only the ones this script made.")

        if (sys.stdin.isatty()):
            if (input("Type 'yes' to revoke them all: ").strip().lower() != "yes"):
                print("revoke: cancelled. Nothing was revoked and no configs were generated.")
                return False

        requests = 0
        revokedTotal = 0
        for _ in range(5):  # list again after each round: the API may return its list in pages
            revokedNow = 0
            for certificate in certificates:
                if (requests > 0 and wait > 0):
                    print(f"revoke: waiting {wait:g} s before the next request...")
                    await asyncio.sleep(wait)
                requests += 1
                serialNumber = str(certificate.get("SerialNumber"))
                try:
                    count = await self.revokeCertificate(session, serialNumber)
                except ProtonAPIError as e:
                    print(f"revoke: FAILED for {serialNumber} ({self.describeApiError(e)}). {revokedTotal} revoked so far.\n{helpText}")
                    return False
                if (count > 0):
                    revokedNow += 1
                    revokedTotal += 1
                    print(f"revoke: revoked {serialNumber} ({revokedTotal})")
                else:
                    print(f"revoke: {serialNumber} was not found (already revoked?)")

            try:
                certificates = self.findCertificates(await session.async_api_request("/api/vpn/v1/certificate/all?Mode=persistent"))
            except ProtonAPIError:
                break
            if (not certificates):
                break
            if (revokedNow == 0):
                print(f"revoke: {len(certificates)} certificate(s) are still listed and could not be revoked.\n{helpText}")
                return False

        localConfigs = len(list(Path(args.dir).glob("*.conf"))) if Path(args.dir).is_dir() else 0
        print(f"revoke: done, {revokedTotal} certificate(s) revoked.")
        if (localConfigs):
            print(f"revoke: NOTE the {localConfigs} .conf file(s) already in {args.dir} belong to revoked keys and no longer work. "
                  f"Move or delete them: new files with the same name get a -2 suffix.")
        return True

    async def verifyUdpPorts(self, server, keys, args):
        """
        Real UDP ping: after the key is registered, send a WireGuard handshake to every WireGuard port of the server.
        The ports that answer become the config's endpoints, lowest latency first.
        """
        if (not args.udpping or server.portSource == "explicit"):
            return

        try:
            clientPrivate = base64.b64decode(keys[1])
            serverPublic = base64.b64decode(server.publicKey)
            if (len(clientPrivate) != 32 or len(serverPublic) != 32):
                raise ValueError("unexpected key length")
        except Exception as e:
            print(f"udp: skipped for {server.deviceName}, cannot read the keys ({e})")
            return

        ports = self.allowedUdpPorts
        print(f"udp: testing WireGuard port(s) {', '.join(str(port) for port in ports)} on {server.entryIp} with the new key...")
        await asyncio.sleep(UDP_SETTLE_SECONDS)
        try:
            answered = await udpPingPorts(server.entryIp, ports, clientPrivate, serverPublic, args.pingtimeout)
        except Exception as e:
            self.logger.debug(traceback.format_exc())
            print(f"udp: test failed for {server.deviceName} ({e}), keeping the ports from the TCP test")
            return

        server.udpPorts = answered
        if (answered):
            server.endpointPorts = [port for port, _ in sorted(answered.items(), key = lambda item: item[1])]
            server.portSource = "udp"
            server.score = scoreServer(answered, server.openPorts, server.icmpRtt if server.icmpOk else None)
            print(f"udp: OK    {server.deviceName} {server.entryIp} " + ", ".join(f"{port}:{ms:.0f}ms" for port, ms in sorted(answered.items(), key = lambda item: item[1])) + f" score={server.score}")
        else:
            print(f"udp: no answer on any of the {len(ports)} port(s) for {server.deviceName} {server.entryIp}: keeping the port(s) from the TCP test "
                  f"({','.join(str(port) for port in server.endpointPorts)}). UDP may be blocked on your network, or the new key was not active yet")

    async def provisionConfigs(self, session: VPNSession, servers, args, job = None) -> int:
        if (args.udpping and not UDP_PING_AVAILABLE):
            print("udp: the 'cryptography' package is not installed, so the UDP test is skipped (pip install cryptography)")
            args.udpping = False

        skipped = 0
        alreadyDone = 0
        pending = []

        if (job is not None):
            # continuing an unfinished job: 'servers' is what was still left to do. The revoke and the "already
            # covered" check were done when that job started, so they are not repeated
            pending = servers
            alreadyDone = len(job["done"])
            if (args.revokeall):
                print("resume: --revokeall is ignored, the earlier run already handled it")
            print(f"resume: continuing the previous job, {len(pending)} server(s) left, {alreadyDone} already done")
            self.warnChangedOptions(job, args)
        else:
            revoked = False
            if (args.revokeall):
                if (not await self.revokeAllCertificates(session, args)):
                    return 4
                revoked = True

            # only create a config when it adds connectivity: a different entry ip, server key or port
            # that no .conf in --dir (or earlier in this run) already covers. After --revokeall nothing counts as
            # covered, because the old configs no longer work
            known = {} if (args.force or revoked) else self.readExistingConfigs(Path(args.dir))
            for server in servers:
                ports = server.endpointPorts or [args.port]
                key = (server.entryIp, server.publicKey)
                if (not args.force and not revoked and set(ports) <= known.get(key, set())):
                    print(f"skip: {server.name} {server.entryIp} port(s) {','.join(str(port) for port in ports)} already covered by an existing config")
                    continue
                pending.append(server)
                known.setdefault(key, set()).update(ports)

            skipped = len(servers) - len(pending)
            if (skipped):
                print(f"skip: {skipped} server(s) without any connectivity change (use --force to create them anyway)")

            if (pending):
                job = self.newJob(args, pending)  # from here on an interruption can be continued

        if (args.cooldown > 0 and len(pending) > 1):
            print(f"cooldown: {args.cooldown:g} min between certificate requests, about {(len(pending) - 1) * args.cooldown:g} min in total for {len(pending)} servers")
        if (args.udpping and pending):
            print("udp: after each key is registered, every WireGuard UDP port is tested with a real handshake (during the cooldown)")

        created = 0
        lastRequest = None
        if (job is not None and job.get("lastRequestAt")):
            # carry the cooldown over from the interrupted run
            lastRequest = time.monotonic() - max(0.0, time.time() - float(job["lastRequestAt"]))

        for server in pending:
            # the cooldown counts from the previous certificate request, so the UDP test time is not added to it
            if (lastRequest is not None and args.cooldown > 0):
                remaining = args.cooldown * 60 - (time.monotonic() - lastRequest)
                if (remaining > 0):
                    print(f"cooldown: waiting {remaining:.0f} s before the next request...")
                    await asyncio.sleep(remaining)

            try:
                lastRequest = time.monotonic()
                if (job is not None):
                    job["lastRequestAt"] = time.time()
                    self.saveJob(args, job)

                # get unique keys for each server
                keys = await self.getKeyPair(session)
                if (len(keys) < 2):
                    self.logger.error("failed getting key pair")
                    continue

                serialNumber = await self.registerConfig(session, server, keys, args)
                if (serialNumber == ""):
                    self.logger.error(f"failed to register server {server.name}")
                    continue

                await self.verifyUdpPorts(server, keys, args)
                await self.generateConfig(server, keys, serialNumber, args)
                created += 1
                if (job is not None):
                    job["done"].append(self.jobId(server.name, server.entryIp, server.publicKey))
                    self.saveJob(args, job)
            except ProtonAPIError as e:
                if (e.http_code == 429):
                    # the proton library already retried a few times, so stop instead of making it worse
                    print(f"rate limited by Proton (HTTP 429) while processing {server.name}: stopping. "
                          f"{created} config(s) created so far. Try again later, with a larger --cooldown or a smaller --limit. "
                          f"The job is saved: run again and answer yes to continue it")
                    return 3
                raise

        left = [item for item in (job["pending"] if job is not None else []) if self.jobId(item.get("name"), item.get("entryIp"), item.get("publicKey")) not in set(job["done"])]
        if (job is not None and not left):
            self.clearJob(args)
        elif (left):
            print(f"job: {len(left)} server(s) could not be done (key or registration failed) and stay in {self.jobPath(args)}: run again to retry them")

        print(f"done: {created} server(s) configured" + (f" (plus {alreadyDone} in earlier run(s))" if alreadyDone else "") + (f", {skipped} skipped (no connectivity change)" if skipped else ""))
        return 0

    async def run(self, args):
        retVal = 0

        # session-scoped configs only stay active while the session does, so do not log out
        if (args.session):
            args.nologout = True

        # an unfinished job? ask before logging in
        job = None
        if (args.limit != 0 and not args.list):
            job = self.offerResume(args)

        session = await self.login(args.username, args.password)
        try:
            # --limit 0 means do not create any configs: just log in and out (unless --nologout is set)
            if (args.limit != 0):
                self.logger.info("Provision configs")
                self.resolveServerMode(session, args)
                self.resolveDefaultPort(session.client_config, args)

                if (job is not None):
                    servers = self.serversFromJob(session, job, args)
                    retVal = await self.provisionConfigs(session, servers, args, job)
                else:
                    servers = await self.getServers(session, args)

                    if (args.list):
                        self.listServers(servers, args)
                    else:
                        retVal = await self.provisionConfigs(session, servers, args)
        except Exception as e:
            self.logger.error(f"exception: {e}")
            self.logger.error(traceback.format_exc())
            if (self.jobPath(args).is_file()):
                print(f"job: stopped before finishing. Run again to continue it ({self.jobPath(args)})")
            retVal = 2
        finally:
            if (not args.nologout):
                await self.logout(session)

        return retVal

    def parseFeatures(self, features: list[str]) -> set[ServerFeatureEnum]:
        if (features is None):
            return set()

        features_map = {
            "secure-core": ServerFeatureEnum.SECURE_CORE,
            "tor": ServerFeatureEnum.TOR,
            "p2p": ServerFeatureEnum.P2P,
            "streaming": ServerFeatureEnum.STREAMING,
            "ipv6": ServerFeatureEnum.IPV6,
        }

        try:
            return {
                features_map[feature.strip().lower()]
                for feature in features
            }
        except KeyError as e:
            raise ValueError(f"{e.args[0]} is not a supported feature.") from e

    def parseThreshold(self, threshold: str) -> int:
        try:
            score = int(threshold)
        except ValueError as e:
            raise TypeError(f"{e.args[0]} is not a valid number") from e

        if (score > 100):
            raise ValueError("threshold cannot be greater than 100")

        return score

    def main(self):
        retVal = 0

        try:
            parser = argparse.ArgumentParser(
                description = "Download WireGuard configs for ProtonVPN servers (all servers your plan can use, or the free servers only). "
                              "Logs in to your Proton account, optionally checks which servers you can reach, "
                              "and registers one certificate per server.",
                epilog = HELP_EPILOG,
                formatter_class = argparse.RawDescriptionHelpFormatter)

            account = parser.add_argument_group("account and connection")
            account.add_argument("-u", "--username", metavar = "USER", help = "Username for proton vpn account. If omitted: PROTON_USERNAME env var, then script constant, then prompt", default = None)
            account.add_argument("-p", "--password", metavar = "PASSWORD", help = "Password for proton vpn account (visible in shell history and ps! prefer the prompt or PROTON_PASSWORD env var)", default = None)
            account.add_argument("-y", "--proxy", metavar = "URL", help = "HTTP proxy for all requests to Proton, ie http://host:8080 or http://user:pass@host:8080. If omitted: PROTON_PROXY or HTTPS_PROXY env var, then script constant", default = None)
            account.add_argument("-v", "--verbose", metavar = "LEVEL", help = "Verbosity level. 0 = no info or debug (default), 1 = info, 2 = debug (debug prints your private key)", default = 0, type = int)
            account.add_argument("-b", "--session", help = "Create session-scoped configs. Implies --nologout so session-scoped configs stay active", action = "store_true")
            account.add_argument("-g", "--nologout", help = "Do not log out of session. ie keep existing session-scoped configs active", action = "store_true")

            output = parser.add_argument_group("output and server list file")
            output.add_argument("-l", "--list", help = "List only (no certificates are created). Results are sorted by score, best first (unless --lowload or --lowping is used). The listed servers are also saved to the list file, and later runs without -l generate configs only for the servers in that file", action = "store_true")
            output.add_argument("-d", "--dir", metavar = "DIR", help = "Directory to create config files in (created if missing). Default is '.'", default = ".")
            output.add_argument("-r", "--prefix", metavar = "PREFIX", help = "Text to put in front of the config file names, which are COUNTRY-SERVERNUMBER, with -FREE added for free servers (ie NL-55-FREE.conf). Default: none", default = "")
            output.add_argument("--portfiles", help = "Write one config file per WireGuard port (ie NL-55-FREE-443.conf, NL-55-FREE-51820.conf) instead of one file with the other ports as commented '# Endpoint' lines. Same key in all of them. Note: Linux wg-quick limits the file name to 15 characters, long names need renaming there", action = "store_true")
            output.add_argument("--listfile", metavar = "FILE", help = "Server list file written by -l and read when generating. Default: proton-servers.txt inside --dir", default = None)
            output.add_argument("--ignorelist", help = "Do not use the list file when generating; select servers with the normal filters instead", action = "store_true")

            tiers = parser.add_argument_group("server type and interrupted jobs")
            tiers.add_argument("--servers", choices = ["all", "free"], default = None, help = "Which servers to use: 'all' = every server your plan can use (default for paid plans), 'free' = free servers only (default for free accounts). Not given: detected from your account")
            tiers.add_argument("--resume", help = "An unfinished generation run is stored in .proton-job.json inside --dir. By default you are asked whether to continue it. --resume continues without asking, --no-resume discards it and starts a new job", action = argparse.BooleanOptionalAction, default = None)

            selection = parser.add_argument_group("server selection (ignored while a list file is in use, except --ping)")
            selection.add_argument("-e", "--entrycountrycode", metavar = "CODE", help = "Country code for entry server. Can specify multiple", action = "append")
            selection.add_argument("-x", "--exitcountrycode", metavar = "CODE", help = "Country code for exit server. Can specify multiple", action = "append")
            selection.add_argument("-f", "--feature", metavar = "FEATURE", help = "Require a server feature. Secure-core, Tor, P2P, Ipv6 or Streaming. Can specify multiple", action = "append")
            selection.add_argument("-j", "--threshold", help = "Select servers where load is below the score (1-100)", type = self.parseThreshold, default = 100, metavar = "SCORE")
            selection.add_argument("-1", "--uniqueentryips", help = "Filter to include only a single instance of each entry ip address", action = "store_true")
            selection.add_argument("-w", "--lowload", help = "Sort configs by lowest load. Use with --limit to create configs for lowest loaded servers", action = "store_true")
            selection.add_argument("-i", "--limit", metavar = "N", help = "Maximum number of configs to consider after --uniqueentryips, --ping and --lowload applied (0 = create nothing)", default = -1, type = int)
            selection.add_argument("-m", "--random", metavar = "N", help = "Create N RANDOM configs from results after --uniqueentryips, --ping, --lowload and --limit applied", default = -1, type = int)

            ping = parser.add_argument_group("reachability check (pings go direct, not through --proxy)")
            ping.add_argument("--ping", help = "Test whether each server's entry IP is reachable from this machine and only use the reachable ones. ON by default, use --no-ping to turn it off. When a list file is used, the ping results saved in it by -l are reused instead of testing again (see --reping)", action = argparse.BooleanOptionalAction, default = True)
            ping.add_argument("--reping", help = "When a list file is used, ignore the ping results saved in it and test every server again (implies --ping)", action = "store_true")
            ping.add_argument("--pingmethod", help = "How to test: icmp (system ping), tcp (connect to --pingport) or either (default: runs BOTH, ICMP and every TCP port, and keeps a server if at least one of them answers)", choices = ["icmp", "tcp", "either"], default = "either")
            ping.add_argument("--pingport", metavar = "PORTS", help = "TCP ports for the tcp test: 'auto' (default) tests every TCP port Proton advertises, or give a list like 443,8443. A server counts as reachable if any port answers", default = "auto")
            ping.add_argument("--pingtimeout", metavar = "SECONDS", help = "Seconds to wait for each ping test. Default 2", type = float, default = 2.0)
            ping.add_argument("--udpping", help = "During config generation, test every WireGuard UDP port with a real WireGuard handshake right after the key is registered, and use the ports that answer as endpoints (lowest latency first). ON by default, use --no-udpping to turn it off. Not possible while listing (-l): a WireGuard server only answers a key it knows", action = argparse.BooleanOptionalAction, default = True)
            ping.add_argument("--lowping", help = "Sort reachable servers by lowest ping first (implies --ping). Use with --limit", action = "store_true")
            ping.add_argument("--bestscore", help = "Sort reachable servers by highest score first (implies --ping); ties go to the lower ping. Use with --limit. " + SCORE_EXPLAIN.replace("%", "%%"), action = "store_true")

            limits = parser.add_argument_group("rate limiting and expiry")
            limits.add_argument("--cooldown", metavar = "MINUTES", help = "Minutes to wait between each certificate request, ie 5 or 0.5. Default 1, use 0 for no waiting. Helps avoid HTTP 429 'Too many certificates'", type = float, default = 1)
            limits.add_argument("--revokeall", help = "BEFORE generating, revoke ALL persistent certificates (WireGuard keys/configs) on the account, also ones made on the Proton website. Asks for confirmation when run in a terminal. Config files already on disk stop working, and nothing counts as 'already covered' afterwards. If Proton refuses, nothing is generated", action = "store_true")
            limits.add_argument("--revokecooldown", metavar = "SECONDS", help = "Seconds to wait between revoke requests. Default: one sixth of --cooldown (10 seconds with the default 1 minute)", type = float, default = None)
            limits.add_argument("--force", help = "Create a config for every selected server even when an existing .conf in --dir already covers the same entry ip, server key and ports", action = "store_true")
            limits.add_argument("-z", "--expirehours", metavar = "HOURS", help = "Config expiry in hours. Default 8760 (365 x 24 hours)", default = (24 * 365), type = int)

            wireguard = parser.add_argument_group("WireGuard config options")
            wireguard.add_argument("-t", "--port", metavar = "PORT", help = "Default WireGuard UDP port, checked against the list Proton returns for your account (normally 443, 88, 1224, 51820, 500, 4500). Default: 51820 if allowed, else 443, else the first allowed port. Used for the Endpoint when no TCP-confirmed port is available", default = None, type = int)
            wireguard.add_argument("--endpointports", metavar = "PORTS", help = "WireGuard UDP ports to write into each config: 'auto' (default) uses the allowed WireGuard ports that also answered the TCP test, or give a list like 443,51820 (first = active Endpoint, the rest are commented alternatives)", default = "auto")
            wireguard.add_argument("-s", "--netshieldlevel", metavar = "LEVEL", help = "Enable NetShield. 0 = No (default), 1 = Block malware, 2 = Block malware, ads and trackers", default = 0)
            wireguard.add_argument("-a", "--safemode", help = "Enable safe mode / non-standard ports", action = "store_true")
            wireguard.add_argument("-n", "--moderatenat", help = "Enable moderate NAT", action = "store_true")
            wireguard.add_argument("-o", "--portforwarding", help = "Enable natpmp port forwarding", action = "store_true")
            wireguard.add_argument("-c", "--accelerator", help = "Disable vpn accelerator", action = "store_false")

            args = parser.parse_args()

            # validate options first so a typo does not cost you a password prompt
            try:
                args.features = self.parseFeatures(args.feature)
                getTcpPorts(args.pingport)  # 'auto' is resolved later, once Proton's port list is known
                if (args.endpointports.strip().lower() != "auto"):
                    parseEndpointPorts(args.endpointports)
            except ValueError as e:
                parser.error(str(e))
            if (args.pingtimeout <= 0):
                parser.error("--pingtimeout must be greater than 0")
            if (args.cooldown < 0):
                parser.error("--cooldown cannot be negative")

            if (args.lowping or args.bestscore or args.reping):
                args.ping = True
            args.listpath = args.listfile or str(Path(args.dir) / "proton-servers.txt")

            # resolve credentials without needing them on the command line
            args.username = args.username or os.environ.get("PROTON_USERNAME") or DEFAULT_USERNAME
            if (not args.username):
                args.username = input("Proton username: ").strip()
            args.password = args.password or os.environ.get("PROTON_PASSWORD") or DEFAULT_PASSWORD
            if (not args.password):
                args.password = getpass.getpass("Proton password (hidden): ")
            if (not args.username or not args.password):
                parser.error("username and password are required")

            self.logger = logging.getLogger("proton-vpn-wireguard-downloader")

            if (args.verbose == 0):
                self.logger.setLevel(logging.ERROR)
            elif (args.verbose == 1):
                self.logger.setLevel(logging.INFO)
            else:
                self.logger.setLevel(logging.DEBUG)

            if not self.logger.hasHandlers():
                handler = logging.StreamHandler()
                handler.setFormatter(logging.Formatter("[%(asctime)s: %(levelname)s] %(message)s"))
                self.logger.addHandler(handler)

            # never log the password or proxy credentials
            safeArgs = vars(args).copy()
            safeArgs["password"] = "***"
            if (safeArgs.get("proxy")):
                safeArgs["proxy"] = redactProxy(safeArgs["proxy"])
            self.logger.debug(f"args: {safeArgs}")

            proxy = (args.proxy or os.environ.get("PROTON_PROXY") or DEFAULT_PROXY
                     or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))
            if (proxy):
                configureProxy(proxy)
                self.logger.info(f"Routing all Proton requests through proxy {redactProxy(proxy)}")

            Loader.set_all("transport", { "AiohttpTransport": AiohttpTransport })
            self.logger.debug("configured aiohttp as transport")
            Loader.set_all("keyring", { "KeyringBackendJsonFiles": KeyringBackendJsonFiles })
            self.logger.debug("configured keyringbackendjsonfiles as keyring")
            Loader.set_all("environment", { "prod": ProdEnvironment })
            self.logger.debug("configured prodenvironment as environment")

            retVal = asyncio.run(self.run(args))
        except KeyboardInterrupt:
            print("\ninterrupted. If configs were being generated, run again to continue where it stopped.")
            retVal = 130
        except Exception as e:
            print(f"exception: {e}")
            print(traceback.format_exc())
            retVal = 1

        return retVal


if __name__ == "__main__":
    sys.exit(ProtonVpnConfigDownloader().main())
