"""Telemetry and demo control API routes: scenarios listing and replay lifecycle."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from triagelattice.auth.deps import require_role
from triagelattice.auth.models import Role
from triagelattice.pipeline import DemoModeDisabled
from triagelattice.schemas import DemoStartRequest
from triagelattice.telemetry.replay import list_scenarios

router = APIRouter(tags=["demo"])


def _pipeline(request: Request):
    return request.app.state.pipeline


def _settings(request: Request):
    return request.app.state.settings


@router.get("/api/scenarios", dependencies=[Depends(require_role(Role.VIEWER))])
async def scenarios(request: Request):
    """The replay datasets on disk, and whether replays are available at all."""
    pipeline = _pipeline(request)
    settings = _settings(request)
    enabled = pipeline.demo_enabled
    return {
        "demo_enabled": enabled,
        "telemetry_mode": pipeline.source_info().get("mode"),
        "scenarios": list_scenarios(settings.root / "data" / "replay") if enabled else [],
    }


@router.post(
    "/api/demo/start",
    dependencies=[Depends(require_role(Role.ANALYST))],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        404: {"description": "Not Found"},
        409: {"description": "Conflict"},
        422: {"description": "Validation Error"},
    },
)
async def demo_start(request: Request, payload: DemoStartRequest | dict = Body(default={})):
    """Start the active telemetry source; 409 while demo mode is disabled."""
    pipeline = _pipeline(request)
    settings = _settings(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else (payload or {})
    scenario = payload_dict.get("scenario") or settings.get("demo.default_scenario")
    speed = payload_dict.get("speed", settings.get("demo.default_speed"))
    loop = bool(payload_dict.get("loop", False))
    try:
        info = await pipeline.start_replay(scenario, speed, loop)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc
    except DemoModeDisabled as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    return {
        "started": True,
        "mode": info.get("mode"),
        "scenario": scenario if info.get("mode") == "replay" else None,
        "source": info,
    }


@router.post("/api/demo/stop", dependencies=[Depends(require_role(Role.ANALYST))])
async def demo_stop(request: Request):
    pipeline = _pipeline(request)
    await pipeline.stop_telemetry()
    return {"stopped": True}


@router.post("/api/demo/pause", dependencies=[Depends(require_role(Role.ANALYST))])
async def demo_pause(request: Request):
    pipeline = _pipeline(request)
    pipeline.pause()
    return {"paused": True}


@router.post("/api/demo/resume", dependencies=[Depends(require_role(Role.ANALYST))])
async def demo_resume(request: Request):
    pipeline = _pipeline(request)
    pipeline.resume()
    return {"paused": False}


@router.post("/api/demo/reset", dependencies=[Depends(require_role(Role.ANALYST))])
async def demo_reset(request: Request):
    """Clear detector state between scenarios (keeps the audit log)."""
    pipeline = _pipeline(request)
    await pipeline.stop_telemetry()
    pipeline.engine.reset()
    return {"reset": True}


__all__ = ["router"]
