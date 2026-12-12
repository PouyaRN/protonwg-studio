"""Metadata shared by CLI and GUI WireGuard configurations."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path


def validate_stem(value: str) -> str:
    if re.search(r'[\\/:*?"<>|\x00-\x1f]', value) or value in (".", ".."):
        raise ValueError("Use a filename prefix without path separators or reserved characters.")
    return value


def config_files(directory: Path):
    for path in directory.glob("*.conf"):
        if not path.is_symlink() and path.is_file():
            yield path


def expiry_comment(timestamp: int | None) -> str:
    if not timestamp:
        return ""
    return f"# Expires = {datetime.fromtimestamp(timestamp, timezone.utc):%Y-%m-%dT%H:%M:%SZ}\n"


def expiry_timestamp(text: str) -> int | None:
    match = re.search(r"^#\s*Expires\s*=\s*(\S+)", text, re.MULTILINE)
    if match:
        try:
            dt = datetime.fromisoformat(match[1].replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return int(dt.timestamp())
        except (ValueError, OSError, OverflowError):
            pass
    return None


def expiry_state(timestamp: int | float | None, days: int = 7) -> str:
    if timestamp is None:
        return "unknown"
    remaining = timestamp - time.time()
    if remaining <= 0:
        return "expired"
    return "expiring" if remaining <= days * 86400 else "current"


def local_peers(directory: Path) -> dict[str, set[tuple[str, str]]]:
    """Index generated files by serial. Never export or retain private keys."""
    peers: dict[str, set[tuple[str, str]]] = {}
    for path in config_files(directory):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        serial = re.search(r"^#\s*Serial Number\s*=\s*(\S+)", text, re.MULTILINE)
        ip = re.search(r"^Endpoint\s*=\s*(\S+):\d+", text, re.MULTILINE)
        key = re.search(r"^PublicKey\s*=\s*(\S+)", text, re.MULTILINE)
        if serial and ip and key and re.search(r"^PrivateKey\s*=\s*\S+", text, re.MULTILINE):
            peers.setdefault(serial[1], set()).add((ip[1], key[1]))
    return peers
