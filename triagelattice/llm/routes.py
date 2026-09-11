"""LLM subsystem API routes: health, provider switching, settings, and connection probing."""

from __future__ import annotations

import asyncio
import copy
import os
import time
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from triagelattice.auth.deps import require_role
from triagelattice.auth.models import Role, User
from triagelattice.llm.router import CLOUD_PROVIDERS, PROVIDER_MODELS, build_provider
from triagelattice.schemas import (
    LLMProviderRequest,
    LLMSettingsRequest,
    LLMTestConnectionRequest,
    iso,
)

router = APIRouter(tags=["llm"])

PROBE_TIMEOUT_SECONDS = float(os.environ.get("SF_LLM_PROBE_TIMEOUT", "8"))


def _pipeline(request: Request):
    return request.app.state.pipeline


def _credentials(request: Request):
    return request.app.state.credentials


def _settings(request: Request):
    return request.app.state.settings


@router.get("/api/llm/health", dependencies=[Depends(require_role(Role.VIEWER))])
async def llm_health(request: Request):
    """Provider health, budget, and the roster the Settings tab renders."""
    pipeline = _pipeline(request)
    return {
        "info": pipeline.router.info(),
        "providers": await pipeline.router.health(),
        "catalogue": pipeline.router.catalogue(),
        "budget": pipeline.router.budget.to_dict(),
        "credentials": pipeline.router.credential_stats(),
    }


@router.post(
    "/api/llm/provider",
    dependencies=[Depends(require_role(Role.ADMIN))],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        422: {"description": "Validation Error"},
    },
)
async def llm_set_provider(request: Request, payload: LLMProviderRequest | dict = Body(...)):
    """Switch provider at runtime — the portability demonstration."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else (payload or {})
    name = str(payload_dict.get("provider") or "").strip().lower()
    if not name:
        raise HTTPException(422, "provider is required")
    try:
        info = pipeline.router.set_provider(name, payload_dict.get("model"))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    pipeline.publish_system_event("provider_switched", f"LLM provider → {name}", info)
    return info


@router.post(
    "/api/llm/settings",
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        422: {"description": "Validation Error"},
    },
)
async def llm_save_settings(
    request: Request,
    payload: LLMSettingsRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Persist the Settings tab's form: provider, model, and a live credential."""
    pipeline = _pipeline(request)
    router_inst = pipeline.router
    store = _credentials(request)

    payload_dict = (
        payload.model_dump(exclude_unset=True)
        if hasattr(payload, "model_dump")
        else (payload or {})
    )

    if not any(key in payload_dict for key in ("provider", "model", "api_key", "forget_key")):
        raise HTTPException(422, "nothing to change: send provider, model, api_key or forget_key")

    known = {entry["name"]: entry for entry in router_inst.catalogue()}
    name = str(payload_dict.get("provider") or "").strip().lower() or None
    if name is not None and name not in known:
        raise HTTPException(400, f"unknown LLM provider {name!r}; known: {sorted(known)}")

    model = payload_dict.get("model")
    if model is not None:
        model = str(model).strip()
        if not model or len(model) > 160 or any(ch.isspace() and ch != " " for ch in model):
            raise HTTPException(422, "model must be a non-empty name of at most 160 characters")

    target = name or router_inst.provider_name
    if model is not None and target == "offline":
        raise HTTPException(422, "the offline reasoner has no model to configure")

    key_updated = False
    discarded = False
    if payload_dict.get("forget_key") is True:
        discarded = store.forget(target)
    elif "api_key" in payload_dict:
        supplied = str(payload_dict.get("api_key") or "").strip()
        if supplied:
            if len(supplied) > 4096:
                raise HTTPException(422, "api_key is implausibly long")
            key_updated = store.put(target, supplied)
        else:
            discarded = store.forget(target)
    if key_updated or discarded:
        router_inst.invalidate(target)

    info = router_inst.info()
    if name is not None or model is not None:
        try:
            info = router_inst.set_provider(target, model)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        pipeline.publish_system_event("provider_switched", f"LLM provider → {info['provider']}", info)
    elif key_updated or discarded:
        pipeline.publish_system_event(
            "provider_credentials", f"credential for {target} {'stored' if key_updated else 'cleared'}", {"provider": target}
        )

    entry = next((e for e in router_inst.catalogue() if e["name"] == info["provider"]), {})
    roster = list(entry.get("models") or PROVIDER_MODELS.get(info["provider"], ()))
    pipeline.audit.append(
        "llm_settings_changed",
        {
            "provider": info["provider"],
            "model": info["model"],
            "provider_changed": name is not None,
            "model_changed": model is not None,
            "credential_stored": bool(key_updated),
            "credential_cleared": bool(discarded),
            "key_source": entry.get("key_source"),
        },
        actor=f"{user.username} ({user.role.value})",
    )
    return {
        **info,
        "key_present": entry.get("key_present"),
        "key_source": entry.get("key_source"),
        "credential_stored": bool(key_updated),
        "credential_cleared": bool(discarded),
        "model_custom": bool(model) and model not in (PROVIDER_MODELS.get(info["provider"], ())),
        "models": roster,
        "restart_note": (
            "session credential — it disappears when this process exits"
            if entry.get("key_source") == "session"
            else None
        ),
    }


@router.post(
    "/api/llm/test",
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        422: {"description": "Validation Error"},
    },
)
async def llm_test_connection(
    request: Request,
    payload: LLMTestConnectionRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Ping one provider and report what actually happened, latency included."""
    pipeline = _pipeline(request)
    settings = _settings(request)
    payload_dict = (
        payload.model_dump(exclude_unset=True)
        if hasattr(payload, "model_dump")
        else (payload or {})
    )
    name = str(payload_dict.get("provider") or "").strip().lower()
    if not name:
        raise HTTPException(422, "provider is required")
    cfg = copy.deepcopy(pipeline.router.cfg)
    if name not in {entry["name"] for entry in pipeline.router.catalogue()}:
        raise HTTPException(400, f"unknown LLM provider {name!r}")

    model = payload_dict.get("model")
    if model:
        model = str(model).strip()
        if len(model) > 160:
            raise HTTPException(422, "model name is too long")
        cfg.setdefault("providers", {}).setdefault(name, {})["model"] = model
    cfg["timeout_seconds"] = min(float(cfg.get("timeout_seconds", 40)), PROBE_TIMEOUT_SECONDS)

    try:
        provider = build_provider(name, cfg, settings)
    except (ValueError, ImportError) as exc:
        raise HTTPException(400, str(exc)) from exc

    entry = next((e for e in pipeline.router.catalogue() if e["name"] == name), {})

    blocked = bool(entry.get("key_required")) and not entry.get("key_present")
    latency_ms: float | None = None
    ok = False
    error: str | None = None
    if blocked:
        error = (
            "no credential configured — set "
            f"{entry.get('env', ['the provider key'])[0]} or paste a key, then test again"
        )
    else:
        started = time.perf_counter()
        detail: dict[str, Any] = {}
        try:
            detail = await asyncio.wait_for(provider.health(), timeout=PROBE_TIMEOUT_SECONDS + 2)
            ok = bool(detail.get("ok"))
            if not ok:
                error = str(
                    detail.get("error")
                    or (
                        f"HTTP {detail['status']}"
                        if detail.get("status")
                        else "the provider reported unhealthy"
                    )
                )[:200]
        except asyncio.TimeoutError:
            error = f"no response within {PROBE_TIMEOUT_SECONDS:.0f}s"
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"[:200]
        latency_ms = round((time.perf_counter() - started) * 1000, 1)

    outbound = (not blocked) and name in CLOUD_PROVIDERS and entry.get("kind") == "cloud"
    pipeline.audit.append(
        "llm_probe",
        {
            "provider": name,
            "model": provider.model,
            "ok": ok,
            "latency_ms": latency_ms,
            "error": error,
            "outbound": outbound,
            "endpoint": entry.get("base_url"),
        },
        actor=f"{user.username} ({user.role.value})",
    )
    return {
        "ok": ok,
        "provider": name,
        "model": provider.model,
        "kind": entry.get("kind", "unknown"),
        "endpoint": entry.get("base_url"),
        "outbound": outbound,
        "latency_ms": latency_ms,
        "checked_at": iso(),
        "key_present": entry.get("key_present"),
        "key_source": entry.get("key_source"),
        "error": error,
        "note": (
            "deterministic engine — answered in-process, no network call was made"
            if name == "offline"
            else "not probed: nothing was sent"
            if blocked
            else None
        ),
    }


__all__ = ["router"]
