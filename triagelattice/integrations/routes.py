"""External integrations API routes: status, probe pinging, settings, and webhook delivery test."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from triagelattice.auth.deps import require_role
from triagelattice.auth.models import Role, User
from triagelattice.schemas import IntegrationPingRequest, IntegrationSettingsRequest

router = APIRouter(tags=["integrations"])

WEBHOOK_TEST_PAYLOAD = {
    "title": "TriageLattice test notification",
    "incident_id": "test-webhook",
    "run_id": "run-test",
    "rule_evaluated": "R-012",
    "action": "ISOLATE",
    "severity": "HIGH",
    "reason": (
        "Delivery test from the Settings tab. No incident is pending, nothing was "
        "executed, and this message was requested by an operator."
    ),
    "test": True,
}


def _webhook_test_payload() -> dict:
    return dict(WEBHOOK_TEST_PAYLOAD)


def _pipeline(request: Request):
    return request.app.state.pipeline


@router.get("/api/integrations/status", dependencies=[Depends(require_role(Role.VIEWER))])
async def integrations_status(request: Request):
    """Configuration plus the most recent probe reading. Never dials."""
    service = _pipeline(request).integrations
    return {
        "status": service.cached_status(),
        "settings": service.settings_snapshot(),
        "stats": service.stats_snapshot(),
    }


@router.post(
    "/api/integrations/ping",
    responses={
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
    },
)
async def integrations_ping(
    request: Request,
    payload: IntegrationPingRequest | dict = Body(default={}),
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Measure the integrations: ip-api, the KEV catalogue, both vendors."""
    pipeline = _pipeline(request)
    service = pipeline.integrations
    status = await service.ping(force=True)
    pipeline.audit.append(
        "integrations_pinged",
        {
            "checked_at": status.get("checked_at"),
            "rows": [
                {
                    "name": row.get("name"),
                    "ok": row.get("ok"),
                    "latency_ms": row.get("latency_ms"),
                }
                for row in status.get("rows", [])
            ],
        },
        actor=f"{user.username} ({user.role.value})",
    )
    return status


@router.post(
    "/api/integrations/settings",
    responses={
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        422: {"description": "Validation Error"},
    },
)
async def integrations_settings(
    request: Request,
    payload: IntegrationSettingsRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Save the Settings-tab panel: webhook URL, reputation keys, geo toggle."""
    pipeline = _pipeline(request)
    service = pipeline.integrations
    payload_dict = (
        payload.model_dump(exclude_unset=True)
        if hasattr(payload, "model_dump")
        else (payload or {})
    )
    try:
        result = service.apply_settings(payload_dict or {})
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    pipeline.audit.append(
        "integrations_settings_changed",
        {
            "changed": result.get("changed"),
            "webhook": result.get("webhook"),
            "geolocation_enabled": (result.get("geolocation") or {}).get("enabled"),
            "reputation": result.get("reputation"),
        },
        actor=f"{user.username} ({user.role.value})",
    )
    pipeline.publish_system_event(
        "integrations_changed",
        "external integration settings changed",
        {"changed": result.get("changed")},
    )
    return result


@router.post("/api/integrations/test-webhook")
async def integrations_test_webhook(request: Request, user: User = Depends(require_role(Role.ADMIN))):
    """Deliver one clearly-labelled test message. Refuses when unconfigured."""
    pipeline = _pipeline(request)
    service = pipeline.integrations
    if not service.webhook_url():
        raise HTTPException(409, "no webhook URL configured — save one first")
    record = await service.webhook.send(_webhook_test_payload(), test=True)
    pipeline.audit.append(
        "webhook_tested",
        {
            "kind": record.get("kind"),
            "ok": record.get("ok"),
            "status": record.get("status"),
            "latency_ms": record.get("latency_ms"),
            "error": record.get("error"),
        },
        actor=f"{user.username} ({user.role.value})",
    )
    return record


__all__ = ["router", "_webhook_test_payload"]
