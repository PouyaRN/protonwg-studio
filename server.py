"""FastAPI backend serving the ProtonWG Studio web UI and REST API."""

from __future__ import annotations

import asyncio
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Optional, Union

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError, field_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from core import __version__
from core.configs import validate_stem
from core.ratelimit import parse_cooldown_seconds
from core.selection import FEATURES, SERVER_TYPES, country_codes
from core.service import ProtonWGService
from proton.keyring.os_keyring import get_app_setting, set_app_setting


def _resource_root() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


UI_DIR = _resource_root() / "ui"

service = ProtonWGService()


@asynccontextmanager
async def _lifespan(application: FastAPI):
    if getattr(application.state, "self_check", False):
        yield
        return
    service.restore_saved_session_sync()
    refresh_task = None
    if service.session and not service.session.loaded:
        refresh_task = asyncio.create_task(service.refresh_restored_session())
    try:
        yield
    finally:
        if refresh_task and not refresh_task.done():
            refresh_task.cancel()


app = FastAPI(title="ProtonWG Studio API", version=__version__, lifespan=_lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@app.middleware("http")
async def local_ui(request: Request, call_next):
    origin = request.headers.get("origin")
    if (origin and origin != f"{request.url.scheme}://{request.headers.get('host')}") or (
        request.url.path.startswith("/api/") and request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}
    ):
        return JSONResponse({"detail": "Open Studio from its local address."}, status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    )
    return response


class ProxyPayload(BaseModel):
    proxy: Optional[str] = None


class SetProxyPayload(ProxyPayload):
    fromConfig: bool = False


class LoginPayload(BaseModel):
    username: str
    password: str
    proxy: Optional[str] = None


class TwoFAPayload(BaseModel):
    code: str


class ScanPayload(BaseModel):
    serversMode: Literal["auto", "all", "free"] = "auto"
    serverTypes: list[str] = Field(default_factory=list)
    entryCountries: list[str] = Field(default_factory=list)
    exitCountries: list[str] = Field(default_factory=list)
    features: list[str] = Field(default_factory=list)
    threshold: int = Field(100, ge=1, le=100)
    uniqueEntryIps: bool = True
    pingEnabled: bool = True
    pingMethod: Literal["either", "icmp", "tcp"] = "either"
    pingPorts: str = "auto"
    pingTimeout: float = Field(2.0, ge=0.5, le=15)
    sortBy: Literal["bestscore", "lowload", "lowping"] = "bestscore"
    prefix: str = Field("", max_length=20)
    refresh: bool = False

    _prefix = field_validator("prefix")(validate_stem)
    _countries = field_validator("entryCountries", "exitCountries")(country_codes)

    @field_validator("features", "serverTypes")
    @classmethod
    def check_filters(cls, values, info):
        if set(values).difference(FEATURES if info.field_name == "features" else SERVER_TYPES):
            raise ValueError("Choose an available server type or feature.")
        return values

    @field_validator("pingPorts")
    @classmethod
    def check_ports(cls, value):
        ports = value.strip().lower() or "auto"
        if ports != "auto" and not all(
            p.strip().isdecimal() and 1 <= int(p) <= 65535 for p in ports.split(",")
        ):
            raise ValueError("Use auto or comma-separated TCP ports from 1 to 65535.")
        return ports


class ConfigOptions(BaseModel):
    netshieldLevel: int = Field(0, ge=0, le=2)
    portForwarding: bool = False
    moderateNat: bool = False
    accelerator: bool = True
    safeMode: bool = False
    sessionOnly: bool = False
    expireHours: int = Field(8760, gt=0, le=87600)
    skipExisting: bool = False
    udpPing: bool = True
    portFiles: bool = False
    defaultPort: Optional[int] = Field(None, ge=1, le=65535)
    prefix: str = Field("", max_length=20)
    outputDir: str = "./configs"
    cooldown: Union[float, str] = "auto"
    pingTimeout: float = Field(2.0, ge=0.5, le=15)

    _prefix = field_validator("prefix")(validate_stem)

    @field_validator("cooldown")
    @classmethod
    def check_delay(cls, value):
        parse_cooldown_seconds(value)
        return value


class GeneratePayload(ConfigOptions):
    serverIds: list[str]


class Preferences(BaseModel):
    scan: ScanPayload
    config: ConfigOptions
    topCount: int = Field(15, ge=1, le=10000)
    theme: Literal["dark", "light"] = "dark"


class ResumePayload(BaseModel):
    outputDir: Optional[str] = None
    useCurrentOptions: bool = False
    wgOptions: Optional[ConfigOptions] = None


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    return {**service.get_status(), "version": __version__}


@app.get("/api/preferences")
async def get_preferences():
    try:
        return Preferences.model_validate(get_app_setting("preferences")).model_dump()
    except ValidationError:
        return None


@app.put("/api/preferences")
async def save_preferences(payload: Preferences):
    # Never persist the account, proxy, selected servers or any config contents here.
    data = payload.model_dump()
    set_app_setting("preferences", data)
    if get_app_setting("preferences") != data:
        raise HTTPException(503, "Could not save preferences in the local store.")
    return {"saved": True}


@app.delete("/api/preferences")
async def reset_preferences():
    set_app_setting("preferences", None)
    if get_app_setting("preferences") is not None:
        raise HTTPException(503, "Could not clear preferences.")
    return {"saved": False}


@app.get("/api/proxy/detect")
async def api_proxy_detect() -> dict[str, Any]:
    return {"proxies": await service.detect_proxies()}


@app.post("/api/proxy/test")
async def api_proxy_test(payload: ProxyPayload) -> dict[str, Any]:
    return await service.test_api(payload.proxy)


@app.post("/api/proxy/set")
async def api_proxy_set(payload: SetProxyPayload) -> dict[str, Any]:
    try:
        return service.apply_proxy(payload.proxy, from_config=payload.fromConfig)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/auth/login")
async def api_auth_login(payload: LoginPayload) -> dict[str, Any]:
    try:
        return await service.login(payload.username, payload.password, payload.proxy)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/auth/2fa")
async def api_auth_2fa(payload: TwoFAPayload) -> dict[str, Any]:
    try:
        return await service.submit_2fa(payload.code)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/auth/logout")
async def api_auth_logout() -> dict[str, Any]:
    try:
        return await service.logout()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/auth/restore")
async def api_auth_restore() -> dict[str, Any]:
    try:
        service.restore_saved_session_sync()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return await service.refresh_restored_session()


@app.post("/api/servers/scan")
async def api_servers_scan(payload: ScanPayload) -> dict[str, Any]:
    try:
        return service.start_scan(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@app.post("/api/servers/cancel")
async def api_servers_cancel() -> dict[str, Any]:
    return service.cancel_scan()


@app.get("/api/servers/state")
async def api_servers_state() -> dict[str, Any]:
    return service.scan_state


@app.post("/api/generate/start")
async def api_generate_start(payload: GeneratePayload) -> dict[str, Any]:
    try:
        opts = payload.model_dump()
        server_ids = opts.pop("serverIds")
        return service.start_generate(server_ids, opts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/generate/cancel")
async def api_generate_cancel() -> dict[str, Any]:
    return service.cancel_generate()


@app.get("/api/generate/state")
async def api_generate_state() -> dict[str, Any]:
    if not service.gen_state["generating"]:
        service.gen_state["pendingJob"] = service.get_pending_job()
    return service.gen_state


@app.get("/api/generate/job")
async def api_generate_job(outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    return {"job": service.get_pending_job(outputDir)}


@app.post("/api/generate/resume")
async def api_generate_resume(payload: ResumePayload) -> dict[str, Any]:
    try:
        opts = (payload.wgOptions.model_dump(exclude_unset=True, exclude={"outputDir"})
                if payload.useCurrentOptions and payload.wgOptions else None)
        return service.start_resume(payload.outputDir, opts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/generate/job")
async def api_generate_job_delete(outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    try:
        return {"discarded": service.discard_pending_job(outputDir)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/configs")
async def api_configs(outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    return {"configs": service.list_configs(outputDir), "outputDir": outputDir or service.output_dir}


@app.get("/api/configs/{filename}")
async def api_config_detail(filename: str, outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    try:
        return service.get_config_detail(filename, outputDir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/configs/{filename}/retest")
async def api_config_retest(filename: str, outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    try:
        return await service.retest_config_udp(filename, outputDir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/configs/{filename}")
async def api_config_delete(filename: str, outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    try:
        service.delete_config(filename, outputDir)
        return {"deleted": filename}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/configs-zip")
async def api_configs_zip(outputDir: Optional[str] = Query(default=None)) -> Response:
    data = service.export_configs_zip(outputDir)
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="proton-wireguard-configs.zip"'},
    )


@app.get("/api/certificates")
async def api_certificates() -> dict[str, Any]:
    try:
        return {"certificates": await service.list_certificates()}
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.delete("/api/certificates/{serial}")
async def api_certificate_revoke(serial: str) -> dict[str, Any]:
    try:
        count = await service.revoke_certificate(serial)
        return {"revoked": count, "serialNumber": serial}
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/certificates/revoke-all")
async def api_certificates_revoke_all() -> dict[str, Any]:
    try:
        return await service.revoke_all_certificates()
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(UI_DIR / "index.html")


if UI_DIR.is_dir():
    app.mount("/ui", StaticFiles(directory=str(UI_DIR)), name="ui")
