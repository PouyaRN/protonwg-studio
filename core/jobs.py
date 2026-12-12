"""Resumable .proton-job.json persistence compatible with both GUI and CLI."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

JOB_FILE_NAME = ".proton-job.json"
JOB_VERSION = 1

JOB_SERVER_FIELDS = (
    "name",
    "deviceName",
    "tier",
    "entryIp",
    "exitIp",
    "publicKey",
    "load",
    "ping",
    "openPorts",
    "portsTested",
    "icmpOk",
    "icmpRtt",
    "score",
    "udpPorts",
    "endpointPorts",
    "portSource",
)


def job_path(output_dir: str | Path) -> Path:
    return Path(output_dir) / JOB_FILE_NAME


def job_id(name: str, entry_ip: str, public_key: str) -> str:
    return f"{name}|{entry_ip}|{public_key}"


def _parse_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off", "none", ""):
            return False
    return default


def _parse_int(value: Any, default: Optional[int]) -> Optional[int]:
    if value is None or value == "" or str(value).strip().lower() == "none":
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _parse_float(value: Any, default: float) -> float:
    if value is None or value == "" or str(value).strip().lower() == "none":
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def server_to_job_dict(srv: Any) -> dict[str, Any]:
    """Serialize a ServerRecord into the CLI-compatible .proton-job.json server dict."""
    return {
        "name": srv.name,
        "deviceName": srv.device_name,
        "tier": int(srv.tier),
        "entryIp": srv.entry_ip,
        "exitIp": srv.exit_ip,
        "publicKey": srv.public_key,
        "load": int(srv.load),
        "ping": srv.ping,
        "openPorts": {str(k): v for k, v in (srv.open_ports or {}).items()},
        "portsTested": len(srv.open_ports or {}),
        "icmpOk": srv.icmp_ok,
        "icmpRtt": srv.icmp_rtt,
        "score": srv.score,
        "udpPorts": {str(k): v for k, v in (srv.udp_ports or {}).items()} if srv.udp_ports else None,
        "endpointPorts": list(srv.endpoint_ports or []),
        "portSource": srv.port_source or "default",
        "entryCountry": srv.entry_country,
        "exitCountry": srv.exit_country,
        "features": list(srv.features or []),
    }


def server_from_job_dict(data: dict[str, Any], server_record_cls: type) -> Any:
    """Reconstruct a ServerRecord from a GUI or CLI .proton-job.json item."""
    name = str(data.get("name", ""))
    entry_ip = str(data.get("entryIp", ""))
    exit_ip = str(data.get("exitIp") or entry_ip)
    public_key = str(data.get("publicKey", ""))

    fallback_country = name.split("#")[0].split("-")[0].upper() if name else ""
    entry_country = str(data.get("entryCountry") or fallback_country)
    exit_country = str(data.get("exitCountry") or entry_country)

    raw_open = data.get("openPorts")
    open_ports = (
        {int(k): float(v) for k, v in raw_open.items()}
        if isinstance(raw_open, dict)
        else {}
    )
    raw_udp = data.get("udpPorts")
    udp_ports = (
        {int(k): float(v) for k, v in raw_udp.items()}
        if isinstance(raw_udp, dict)
        else {}
    )
    raw_ep = data.get("endpointPorts")
    endpoint_ports = [int(p) for p in raw_ep] if isinstance(raw_ep, list) else []

    return server_record_cls(
        id=f"{name}|{entry_ip}|{public_key[:12]}",
        name=name,
        device_name=str(data.get("deviceName") or name),
        entry_country=entry_country,
        exit_country=exit_country,
        tier=int(data.get("tier") or 0),
        entry_ip=entry_ip,
        exit_ip=exit_ip,
        public_key=public_key,
        load=int(data.get("load") or 0),
        features=list(data.get("features") or []),
        ping=float(data["ping"]) if data.get("ping") is not None else None,
        icmp_ok=data.get("icmpOk"),
        icmp_rtt=float(data["icmpRtt"]) if data.get("icmpRtt") is not None else None,
        open_ports=open_ports,
        score=int(data["score"]) if data.get("score") is not None else None,
        udp_ports=udp_ports,
        endpoint_ports=endpoint_ports,
        port_source=str(data.get("portSource") or "default"),
    )


def _parse_cooldown_opt(value: Any, fallback: Any = "auto") -> Any:
    if isinstance(value, str) and value.strip().lower() == "auto":
        return "auto"
    if value is None or value == "" or str(value).strip().lower() == "none":
        return fallback
    try:
        return float(value)
    except (TypeError, ValueError):
        return fallback


def options_to_job_dict(wg_options: dict[str, Any]) -> dict[str, Any]:
    """Serialize WireGuard generation options in CLI-compatible format plus GUI fields."""
    raw_cooldown = wg_options.get("cooldown", "auto")
    cooldown_val: Any = "auto" if (isinstance(raw_cooldown, str) and raw_cooldown.strip().lower() == "auto") else _parse_cooldown_opt(raw_cooldown, "auto")
    return {
        "session": str(bool(wg_options.get("sessionOnly", False))),
        "safemode": str(bool(wg_options.get("safeMode", False))),
        "netshieldlevel": str(int(wg_options.get("netshieldLevel", 0))),
        "moderatenat": str(bool(wg_options.get("moderateNat", False))),
        "portforwarding": str(bool(wg_options.get("portForwarding", False))),
        "accelerator": str(bool(wg_options.get("accelerator", True))),
        "expirehours": str(int(wg_options.get("expireHours", 8760))),
        "portfiles": str(bool(wg_options.get("portFiles", False))),
        "udpPing": bool(wg_options.get("udpPing", True)),
        "skipExisting": bool(wg_options.get("skipExisting", False)),
        "defaultPort": wg_options.get("defaultPort"),
        "prefix": str(wg_options.get("prefix", "")),
        "cooldown": cooldown_val,
        "pingTimeout": float(wg_options.get("pingTimeout", 2.0)),
    }


def options_from_job_dict(
    job_options: dict[str, Any],
    fallback: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Restore GUI wg_options from a saved .proton-job.json options dict."""
    base = dict(fallback or {})
    opts = job_options or {}
    return {
        "sessionOnly": _parse_bool(opts.get("session"), bool(base.get("sessionOnly", False))),
        "safeMode": _parse_bool(opts.get("safemode"), bool(base.get("safeMode", False))),
        "netshieldLevel": _parse_int(opts.get("netshieldlevel"), int(base.get("netshieldLevel", 0))) or 0,
        "moderateNat": _parse_bool(opts.get("moderatenat"), bool(base.get("moderateNat", False))),
        "portForwarding": _parse_bool(opts.get("portforwarding"), bool(base.get("portForwarding", False))),
        "accelerator": _parse_bool(opts.get("accelerator"), bool(base.get("accelerator", True))),
        "expireHours": _parse_int(opts.get("expirehours"), int(base.get("expireHours", 8760))) or 8760,
        "portFiles": _parse_bool(opts.get("portfiles"), bool(base.get("portFiles", False))),
        "udpPing": _parse_bool(opts.get("udpPing"), bool(base.get("udpPing", True))),
        "skipExisting": _parse_bool(opts.get("skipExisting"), bool(base.get("skipExisting", False))),
        "defaultPort": _parse_int(opts.get("defaultPort"), base.get("defaultPort")),
        "prefix": str(opts.get("prefix") if opts.get("prefix") is not None else base.get("prefix", "")),
        "cooldown": _parse_cooldown_opt(opts.get("cooldown"), base.get("cooldown", "auto")),
        "pingTimeout": _parse_float(opts.get("pingTimeout"), float(base.get("pingTimeout", 2.0))),
    }


def save_job(output_dir: str | Path, job: dict[str, Any]) -> Path:
    """Atomically write .proton-job.json inside output_dir."""
    job["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    path = job_path(output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".proton-job-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(job, fh, indent=1)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)
    return path


def new_job(
    output_dir: str | Path,
    servers: list[Any],
    wg_options: dict[str, Any],
    servers_mode: str = "auto",
) -> dict[str, Any]:
    """Create and persist a new .proton-job.json queue."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    job: dict[str, Any] = {
        "version": JOB_VERSION,
        "created": now,
        "updated": now,
        "serversMode": servers_mode,
        "options": options_to_job_dict(wg_options),
        "pending": [server_to_job_dict(srv) for srv in servers],
        "done": [],
        "lastRequestAt": None,
        "cooldownSeconds": None,
    }
    save_job(output_dir, job)
    return job


def load_job(output_dir: str | Path) -> Optional[dict[str, Any]]:
    """Load and validate .proton-job.json from output_dir if present."""
    path = job_path(output_dir)
    if path.is_symlink() or not path.is_file():
        return None
    try:
        job = json.loads(path.read_text(encoding="utf-8"))
        if (
            not isinstance(job, dict)
            or job.get("version") != JOB_VERSION
            or not isinstance(job.get("pending"), list)
            or not isinstance(job.get("done"), list)
            or not isinstance(job.get("options", {}), dict)
            or not all(isinstance(key, str) for key in job["done"])
            or not all(isinstance(item, dict) and all(isinstance(item.get(k), str)
                       for k in ("entryIp", "name", "publicKey")) for item in job["pending"])
        ):
            return None
        return job
    except (OSError, ValueError, TypeError):
        return None


def clear_job(output_dir: str | Path) -> bool:
    """Delete .proton-job.json if it exists. Returns True if a file was removed."""
    try:
        job_path(output_dir).unlink()
        return True
    except FileNotFoundError:
        return False


def summarize_job(output_dir: str | Path) -> Optional[dict[str, Any]]:
    """Return a UI-friendly summary of an unfinished job, clearing completed jobs."""
    job = load_job(output_dir)
    if job is None:
        return None

    done_ids = set(job["done"])
    remaining = [
        item
        for item in job["pending"]
        if job_id(str(item.get("name", "")), str(item.get("entryIp", "")), str(item.get("publicKey", "")))
        not in done_ids
    ]
    if not remaining:
        clear_job(output_dir)
        return None

    total = len(job["pending"])
    done_count = total - len(remaining)
    return {
        "exists": True,
        "path": str(job_path(output_dir)),
        "outputDir": str(output_dir),
        "created": job.get("created", ""),
        "updated": job.get("updated", ""),
        "total": total,
        "doneCount": done_count,
        "remainingCount": len(remaining),
        "remainingServers": [str(item.get("name", "")) for item in remaining[:8]],
        "serversMode": job.get("serversMode", "auto"),
        "options": options_from_job_dict(job.get("options", {})),
        "lastRequestAt": job.get("lastRequestAt"),
    }
