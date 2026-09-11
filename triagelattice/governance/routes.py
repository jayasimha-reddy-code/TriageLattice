"""Governance API routes: policy evaluation, authorization, matrix testing, audit verification, and decisions."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from triagelattice.auth.deps import require_role
from triagelattice.auth.models import Role, User
from triagelattice.schemas import (
    ActionType,
    PolicyAuthorizeRequest,
    PolicyEvaluateRequest,
    ProposedAction,
    Severity,
    Verdict,
)

router = APIRouter(tags=["policy"])


def _pipeline(request: Request):
    return request.app.state.pipeline


def _settings(request: Request):
    return request.app.state.settings


def valid_actions() -> list[str]:
    """The action roster, for error messages that have to be actionable."""
    return [member.value for member in ActionType]


@router.get("/api/policy/rules", dependencies=[Depends(require_role(Role.VIEWER))])
async def policy_rules(request: Request):
    """The governance catalogue and the enumerations the cockpit binds to."""
    pipeline = _pipeline(request)
    settings = _settings(request)
    registry = pipeline.registry
    return {
        "rules": pipeline.guardian.rule_catalogue(),
        "stats": pipeline.guardian.stats(),
        "catalogue_version": settings.version,
        "actions": [member.value for member in ActionType],
        "verdicts": [member.value for member in Verdict],
        "severities": [member.value for member in Severity],
        "action_classes": {
            "allowed": sorted(registry.allowed_actions),
            "always_escalate": sorted(registry.always_escalate_actions),
        },
        "sensitive_ports": registry.sensitive_ports,
        "max_blast_radius": int(settings.get("policy.max_blast_radius", 3)),
    }


@router.post(
    "/api/policy/evaluate",
    dependencies=[Depends(require_role(Role.ANALYST))],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        422: {"description": "Validation Error"},
    },
)
async def policy_evaluate(request: Request, payload: PolicyEvaluateRequest | dict = Body(...)):
    """Evaluate an arbitrary proposal — the 'what-if' console."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else (payload or {})
    try:
        action = ProposedAction(
            action_type=ActionType(str(payload_dict.get("action_type", "MONITOR")).upper()),
            target=str(payload_dict.get("target", "") or ""),
            port=payload_dict.get("port"),
            confidence=payload_dict.get("confidence", 0.7),
            rationale=str(payload_dict.get("rationale", "manual evaluation via API")),
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(422, f"invalid action: {exc}; valid: {valid_actions()}") from exc

    severity = str(payload_dict.get("severity", "HIGH")).upper()
    observed = payload_dict.get("observed_hosts") or sorted(pipeline.engine.graph.graph.nodes)[:200]
    dependents = payload_dict.get("dependents") or pipeline.engine.graph.dependents(action.target)
    decision = pipeline.guardian.evaluate(
        action=action,
        incident=None,
        observed_hosts=list(observed),
        dependents=list(dependents),
        severity=Severity[severity] if severity in Severity.__members__ else Severity.HIGH,
        record=bool(payload_dict.get("record", False)),
    )
    return decision.model_dump(mode="json")


@router.post(
    "/api/policy/authorize",
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        409: {"description": "Conflict"},
        422: {"description": "Validation Error"},
    },
)
async def policy_authorize(
    request: Request,
    payload: PolicyAuthorizeRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ANALYST)),
):
    """Authorise — or refuse — a what-if proposal that PolicyGuardian escalated."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else (payload or {})
    try:
        action = ProposedAction(
            action_type=ActionType(str(payload_dict.get("action_type", "")).upper()),
            target=str(payload_dict.get("target", "") or ""),
            port=payload_dict.get("port"),
            confidence=payload_dict.get("confidence", 0.7),
            rationale=str(payload_dict.get("rationale", "what-if authorisation")),
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(422, f"invalid action: {exc}; valid: {valid_actions()}") from exc

    approved = bool(payload_dict.get("approved", False))
    note = str(payload_dict.get("note") or "")
    decided_by = f"{user.username} ({user.role.value})"
    auth_svc = getattr(request.app.state, "auth", None)
    auth_disabled = not auth_svc or not getattr(auth_svc.cfg, "enabled", True)
    if auth_disabled and payload_dict.get("decided_by"):
        decided_by = str(payload_dict["decided_by"])

    severity = str(payload_dict.get("severity", "HIGH")).upper()
    fresh = pipeline.guardian.evaluate(
        action=action,
        incident=None,
        observed_hosts=sorted(pipeline.engine.graph.graph.nodes)[:200],
        dependents=pipeline.engine.graph.dependents(action.target),
        severity=Severity[severity] if severity in Severity.__members__ else Severity.HIGH,
        record=False,
    )
    if fresh.decision is not Verdict.ESCALATE:
        raise HTTPException(
            409,
            f"the policy no longer escalates {action.summary} — it now returns "
            f"{fresh.decision.value} ({fresh.rule_evaluated}). Re-run the evaluation; "
            "this card only exists while the action is gated.",
        )

    record = await asyncio.to_thread(
        pipeline.executor.execute,
        action,
        [fresh],
        human_approved=approved,
        approved_by=decided_by,
    )
    entry = pipeline.audit.append(
        "human_decision",
        {
            "escalation_id": None,
            "origin": "what-if",
            "decision_id": fresh.decision_id,
            "action": action.model_dump(mode="json"),
            "verdict": fresh.decision.value,
            "rule_evaluated": fresh.rule_evaluated,
            "approved": approved,
            "decided_by": decided_by,
            "note": note,
            "execution_id": record.execution_id,
            "applied": record.applied,
        },
        actor=decided_by,
    )
    pipeline.bus.publish("decision", "authorised", fresh.model_dump(mode="json"))
    return {
        "approved": approved,
        "decided_by": decided_by,
        "note": note,
        "audit_seq": entry.get("seq"),
        "audit_hash": entry.get("record_hash"),
        "decision": fresh.model_dump(mode="json"),
        "execution": record.model_dump(mode="json"),
        "state": pipeline.executor.state["topology"],
    }


@router.post("/api/policy/matrix", dependencies=[Depends(require_role(Role.ANALYST))])
async def policy_matrix(request: Request):
    """Run the full PolicyGuardian test matrix on demand."""
    from triagelattice.tests.matrix import build_matrix, summarise_matrix

    pipeline = _pipeline(request)
    settings = _settings(request)
    cases = build_matrix(
        pipeline.registry, int(settings.get("policy.max_blast_radius", 3))
    )
    observed = [a.ip for a in pipeline.registry.all_assets()]
    results = []
    correct = 0
    for case in cases:
        decision = pipeline.guardian.evaluate(
            action=case.action.model_copy(update={"run_id": "matrix", "proposed_by": "test_matrix"}),
            incident=None,
            observed_hosts=observed,
            severity=Severity.HIGH,
            record=False,
        )
        ok = decision.decision is case.expected
        correct += int(ok)
        results.append(
            {
                "name": case.name,
                "action": case.action.summary,
                "expected": case.expected.value,
                "actual": decision.decision.value,
                "pass": ok,
                "rule": decision.rule_evaluated,
                "reason": decision.reason,
                "blast_radius": decision.blast_radius,
            }
        )
    pipeline.guardian._history.clear()  # noqa: SLF001
    return {
        "summary": {
            **summarise_matrix(cases),
            "passed": correct,
            "failed": len(cases) - correct,
            "compliance": round(correct / len(cases), 4) if cases else 0.0,
        },
        "results": results,
    }


@router.get("/api/audit", dependencies=[Depends(require_role(Role.VIEWER))])
async def audit_tail(request: Request, limit: int = Query(50, ge=1, le=500)):
    pipeline = _pipeline(request)
    records = pipeline.audit.recent(limit) or pipeline.audit.read_all(limit)
    return {
        "count": pipeline.audit.count,
        "head": pipeline.audit.head,
        "records": records[-limit:],
    }


@router.get("/api/audit/verify", dependencies=[Depends(require_role(Role.VIEWER))])
async def audit_verify(request: Request, tamper_demo: bool = False):
    pipeline = _pipeline(request)
    result = pipeline.audit.self_test_tamper() if tamper_demo else pipeline.audit.verify()
    return result


@router.get("/api/decisions", dependencies=[Depends(require_role(Role.VIEWER))])
async def decisions(request: Request, incident_id: str | None = None, limit: int = Query(100, ge=1, le=500)):
    pipeline = _pipeline(request)
    return {"decisions": pipeline.db.get_decisions(incident_id, limit)}


__all__ = ["router", "valid_actions"]
