"""FastAPI backend serving the ProtonWG Studio web UI and REST API."""

from __future__ import annotations

import asyncio
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional, Union

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.service import ProtonWGService


def _resource_root() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


UI_DIR = _resource_root() / "ui"

service = ProtonWGService()


@asynccontextmanager
async def _lifespan(_: FastAPI):
    service.restore_saved_session_sync()
    refresh_task = None
    if service.session and not service.session.loaded:
        refresh_task = asyncio.create_task(service.refresh_restored_session())
    try:
        yield
    finally:
        if refresh_task and not refresh_task.done():
            refresh_task.cancel()


app = FastAPI(title="ProtonWG Studio API", version="1.0.0", lifespan=_lifespan)


class ProxyPayload(BaseModel):
    proxy: Optional[str] = None


class LoginPayload(BaseModel):
    username: str
    password: str
    proxy: Optional[str] = None


class TwoFAPayload(BaseModel):
    code: str


class ScanPayload(BaseModel):
    serversMode: str = "auto"
    entryCountries: list[str] = Field(default_factory=list)
    exitCountries: list[str] = Field(default_factory=list)
    features: list[str] = Field(default_factory=list)
    threshold: int = 100
    uniqueEntryIps: bool = True
    pingEnabled: bool = True
    pingMethod: str = "either"
    pingPorts: str = "auto"
    pingTimeout: float = 2.0
    sortBy: str = "bestscore"
    prefix: str = ""
    refresh: bool = False


class GeneratePayload(BaseModel):
    serverIds: list[str]
    netshieldLevel: int = 0
    portForwarding: bool = False
    moderateNat: bool = False
    accelerator: bool = True
    safeMode: bool = False
    sessionOnly: bool = False
    expireHours: int = 8760
    udpPing: bool = True
    portFiles: bool = False
    defaultPort: Optional[int] = None
    prefix: str = ""
    outputDir: str = "./configs"
    cooldown: Union[float, str] = "auto"
    pingTimeout: float = 2.0


class ResumePayload(BaseModel):
    outputDir: Optional[str] = None
    useCurrentOptions: bool = False
    wgOptions: Optional[dict[str, Any]] = None


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    return service.get_status()


@app.get("/api/proxy/detect")
async def api_proxy_detect() -> dict[str, Any]:
    return {"proxies": await service.detect_proxies()}


@app.post("/api/proxy/test")
async def api_proxy_test(payload: ProxyPayload) -> dict[str, Any]:
    return await service.test_api(payload.proxy)


@app.post("/api/proxy/set")
async def api_proxy_set(payload: ProxyPayload) -> dict[str, Any]:
    try:
        return service.apply_proxy(payload.proxy)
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
    return await service.logout()


@app.post("/api/auth/restore")
async def api_auth_restore() -> dict[str, Any]:
    service.restore_saved_session_sync()
    return await service.refresh_restored_session()


@app.post("/api/servers/scan")
async def api_servers_scan(payload: ScanPayload) -> dict[str, Any]:
    try:
        return service.start_scan(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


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
        opts = payload.wgOptions if payload.useCurrentOptions else None
        return service.start_resume(payload.outputDir, opts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/generate/job")
async def api_generate_job_delete(outputDir: Optional[str] = Query(default=None)) -> dict[str, Any]:
    return {"discarded": service.discard_pending_job(outputDir)}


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
