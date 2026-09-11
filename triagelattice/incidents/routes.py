"""Incidents, analyst workflow, forensic export, and HITL escalation routes."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse

from triagelattice.auth.deps import require_role
from triagelattice.auth.models import Role, User
from triagelattice.forensic import build_forensic_report, render_html, to_json
from triagelattice.schemas import (
    EscalationDecisionRequest,
    IncidentNoteRequest,
    IncidentReport,
    IncidentStatus,
    IncidentStatusRequest,
    STATUS_MEANING,
    allowed_transitions,
    can_transition,
    geo_summary,
    iso,
    short_hash,
    utcnow,
)

log = logging.getLogger("sf.incidents.routes")

router = APIRouter()


def _pipeline(request: Request):
    return request.app.state.pipeline


def json_list(value) -> list:
    """Coerce a JSON column into a list."""
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return [part.strip() for part in value.split(",") if part.strip()]
        return parsed if isinstance(parsed, list) else []
    return []


def technique_details(data: dict, pipeline) -> list[dict]:
    """Turn stored technique ids into ids with their names and tactics."""
    index = getattr(getattr(pipeline.engine, "mitre", None), "_technique_index", {}) or {}
    out: list[dict] = []
    for technique in data.get("mitre_techniques") or []:
        tid = str(technique.get("id") or "")
        known = index.get(tid) or {}
        out.append(
            {
                "id": tid,
                "name": technique.get("name") or known.get("name") or "",
                "tactic": technique.get("tactic") or known.get("tactic") or "",
                "kill_chain": technique.get("kill_chain") or known.get("kill_chain") or "",
                "weight": technique.get("weight"),
                "matched_signature": technique.get("matched_signature"),
            }
        )
    for tid in data.get("techniques") or []:
        tid = str(tid)
        if any(t["id"] == tid for t in out):
            continue
        known = index.get(tid) or {}
        out.append(
            {
                "id": tid,
                "name": known.get("name") or "",
                "tactic": known.get("tactic") or "",
                "kill_chain": known.get("kill_chain") or "",
                "weight": None,
                "matched_signature": None,
            }
        )
    return out


def note_counts(pipeline) -> dict[str, int]:
    rows = pipeline.db.query(
        "SELECT incident_id, COUNT(*) AS n FROM incident_events WHERE kind='note'"
        " GROUP BY incident_id"
    )
    return {r["incident_id"]: int(r["n"]) for r in rows}


def incident_card(row: dict, pipeline, notes: int = 0) -> dict:
    """The one shape a card, a mutation response and a detail share."""
    data = json.loads(row.get("payload") or "{}")
    return {
        "incident_id": row["incident_id"],
        "run_id": row["run_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "status": row["status"],
        "severity": row["severity"],
        "anchor_host": row["anchor_host"],
        "alert_count": row["alert_count"],
        "anomaly_score": row["anomaly_score"],
        "kill_chain_stage": row["kill_chain"],
        "techniques": json.loads(row["techniques"] or "[]"),
        "member_hosts": data.get("member_hosts", []),
        "notes": notes,
        "has_report": pipeline.db.get_report(row["incident_id"]) is not None,
        "geo": geo_summary(data.get("external_intel")),
        "kev": list((data.get("external_intel") or {}).get("kev") or []),
    }


# Incidents / detection
@router.get("/api/incidents", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def incidents(request: Request, limit: int = Query(50, ge=1, le=500), status: str | None = None):
    pipeline = _pipeline(request)
    rows = pipeline.db.list_incidents(limit=limit)
    if status:
        rows = [r for r in rows if r["status"] == status.upper()]
    counts = note_counts(pipeline)
    out = [incident_card(row, pipeline, notes=counts.get(row["incident_id"], 0)) for row in rows]
    return {"count": len(out), "incidents": out}


@router.get("/api/incidents/{incident_id}", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def incident_detail(request: Request, incident_id: str):
    pipeline = _pipeline(request)
    row = pipeline.db.get_incident(incident_id)
    if not row:
        raise HTTPException(404, f"incident {incident_id} not found")
    data = row.get("data") or {}
    intel = data.get("external_intel") or {}
    incident = {
        **row,
        "data": data,
        "techniques": json_list(row.get("techniques")),
        "kill_chain_stage": row.get("kill_chain_stage") or row.get("kill_chain"),
        "member_hosts": data.get("member_hosts", []),
        "geo": geo_summary(intel),
        "kev": list(intel.get("kev") or []),
    }
    status = str(incident.get("status") or "NEW").upper()
    return {
        "incident": incident,
        "report": pipeline.db.get_report(incident_id),
        "decisions": pipeline.db.get_decisions(incident_id),
        "trace": pipeline.db.get_trace(row.get("run_id") or "", limit=300),
        "escalations": [
            e for e in pipeline.db.list_escalations(None) if e["incident_id"] == incident_id
        ],
        "events": pipeline.db.list_incident_events(incident_id),
        "allowed": allowed_transitions(status),
        "status_meaning": STATUS_MEANING.get(status, ""),
        "technique_details": technique_details(data, pipeline),
    }


@router.get("/api/incidents/{incident_id}/report", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def incident_report(request: Request, incident_id: str):
    pipeline = _pipeline(request)
    report = pipeline.db.get_report(incident_id)
    if not report:
        raise HTTPException(404, f"no report for {incident_id} (it may still be triaging)")
    return report


@router.get("/api/incidents/{incident_id}/markdown", tags=["detection"], response_class=PlainTextResponse, dependencies=[Depends(require_role(Role.VIEWER))])
async def incident_markdown(request: Request, incident_id: str):
    pipeline = _pipeline(request)
    report = pipeline.db.get_report(incident_id)
    if not report:
        raise HTTPException(404, f"no report for {incident_id}")
    return IncidentReport(**report).to_markdown()


@router.get("/api/mitre/techniques", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def mitre_techniques(request: Request):
    pipeline = _pipeline(request)
    index = getattr(getattr(pipeline.engine, "mitre", None), "_technique_index", {}) or {}
    techniques = {
        str(tid): {
            "id": str(tid),
            "name": str(entry.get("name") or ""),
            "tactic": str(entry.get("tactic") or ""),
            "kill_chain": str(entry.get("kill_chain") or ""),
        }
        for tid, entry in index.items()
    }
    return {"count": len(techniques), "techniques": techniques}


@router.get("/api/incidents/{incident_id}/events", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def incident_events(request: Request, incident_id: str, limit: int = Query(300, ge=1, le=1000)):
    pipeline = _pipeline(request)
    if not pipeline.db.get_incident(incident_id):
        raise HTTPException(404, f"incident {incident_id} not found")
    return {
        "count": len(pipeline.db.list_incident_events(incident_id, limit=limit)),
        "events": pipeline.db.list_incident_events(incident_id, limit=limit),
    }


# Analyst workflow
@router.patch(
    "/api/incidents/{incident_id}/status",
    tags=["analyst-workflow"],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        404: {"description": "Not Found"},
        409: {"description": "Conflict"},
        422: {"description": "Validation Error"},
    },
)
async def set_incident_status(
    request: Request,
    incident_id: str,
    payload: IncidentStatusRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ANALYST)),
):
    """Move an incident along the analyst lifecycle."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else payload
    row = pipeline.db.get_incident(incident_id)
    if not row:
        raise HTTPException(404, f"incident {incident_id} not found")
    target = str(payload_dict.get("status") or "").strip().upper()
    if target not in {m.value for m in IncidentStatus}:
        raise HTTPException(
            422,
            f"unknown status {target!r}; valid: {', '.join(m.value for m in IncidentStatus)}",
        )
    current = str(row.get("status") or "NEW").upper()
    if target == current:
        raise HTTPException(409, f"the incident is already {current}")
    if not can_transition(current, target):
        legal = ", ".join(allowed_transitions(current)) or "none — reopen it from a terminal state"
        raise HTTPException(409, f"cannot move {current} to {target}; allowed from {current}: {legal}")

    actor = f"{user.username} ({user.role.value})"
    note = str(payload_dict.get("note") or "").strip()
    pipeline.db.update_incident_status(incident_id, target, actor=actor, note=note)
    record = pipeline.audit.append(
        "incident_status_changed",
        {"incident_id": incident_id, "from": current, "to": target, "note": note},
        actor=actor,
    )
    if pipeline.bus:
        pipeline.bus.publish(
            "incident",
            "status_changed",
            {"incident_id": incident_id, "status": target, "previous": current, "actor": actor},
        )
    fresh = pipeline.db.get_incident(incident_id) or row
    counts = note_counts(pipeline)
    return {
        "incident": incident_card(fresh, pipeline, notes=counts.get(incident_id, 0)),
        "previous": current,
        "status": target,
        "allowed": allowed_transitions(target),
        "meaning": STATUS_MEANING.get(target, ""),
        "audit_seq": record.get("seq"),
        "audit_hash": record.get("record_hash"),
    }


@router.post(
    "/api/incidents/{incident_id}/notes",
    tags=["analyst-workflow"],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        404: {"description": "Not Found"},
        422: {"description": "Validation Error"},
    },
)
async def add_incident_note(
    request: Request,
    incident_id: str,
    payload: IncidentNoteRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ANALYST)),
):
    """Append an analyst's commentary to an incident."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else payload
    if not pipeline.db.get_incident(incident_id):
        raise HTTPException(404, f"incident {incident_id} not found")
    body = str(payload_dict.get("body") or payload_dict.get("note") or "").strip()
    if not body:
        raise HTTPException(422, "a note needs a body")
    if len(body) > 4000:
        raise HTTPException(422, f"note is {len(body)} characters; the limit is 4000")
    actor = f"{user.username} ({user.role.value})"
    event = pipeline.db.add_incident_event(
        incident_id,
        kind="note",
        actor=actor,
        summary=body,
        detail={"body": body, "status": str(payload.get("status") or "")},
    )
    record = pipeline.audit.append(
        "incident_note_added",
        {"incident_id": incident_id, "chars": len(body)},
        actor=actor,
    )
    if pipeline.bus:
        pipeline.bus.publish("incident", "note_added", {"incident_id": incident_id, "actor": actor})
    return {
        "note": event,
        "count": len([e for e in pipeline.db.list_incident_events(incident_id) if e["kind"] == "note"]),
        "audit_seq": record.get("seq"),
    }


@router.get("/api/incidents/{incident_id}/forensic", tags=["analyst-workflow"])
async def incident_forensic(
    request: Request,
    incident_id: str,
    format: str = Query("json", pattern="^(json|html)$"),
    user: User = Depends(require_role(Role.VIEWER)),
):
    """Compile the forensic artifact."""
    pipeline = _pipeline(request)
    row = pipeline.db.get_incident(incident_id)
    if not row:
        raise HTTPException(404, f"incident {incident_id} not found")
    data = row.get("data") or {}
    alerts = [
        {
            "alert_id": a.get("alert_id"),
            "timestamp": a.get("timestamp"),
            "src_ip": a.get("src_ip"),
            "src_port": a.get("src_port"),
            "dst_ip": a.get("dst_ip"),
            "dst_port": a.get("dst_port"),
            "protocol": a.get("protocol"),
            "signature_id": a.get("signature_id"),
            "signature_msg": a.get("signature_msg"),
            "category": a.get("category"),
            "severity": a.get("severity_heuristic"),
            "raw_count": a.get("raw_count", 1),
            "fingerprint": short_hash(
                a.get("src_ip"), a.get("dst_ip"), a.get("dst_port"), a.get("signature_id")
            ),
        }
        for a in (data.get("alerts") or [])
    ]
    intel = data.get("external_intel") or {}
    techniques = technique_details(data, pipeline)
    chain = pipeline.audit.verify()
    all_records = pipeline.audit.read_all()
    related = [
        {
            "seq": r.get("seq"),
            "timestamp": r.get("timestamp"),
            "event_type": r.get("event_type"),
            "actor": r.get("actor"),
            "record_hash": r.get("record_hash"),
        }
        for r in all_records
        if str((r.get("payload") or {}).get("incident_id")) == incident_id
        or str(r.get("incident_id")) == incident_id
    ][-200:]
    bundle = build_forensic_report(
        incident={
            **row,
            "member_hosts": data.get("member_hosts") or [],
            "kill_chain_stage": row.get("kill_chain_stage") or row.get("kill_chain"),
            "campaign_key": data.get("campaign_key"),
            "cluster_size": data.get("cluster_size"),
        },
        report=pipeline.db.get_report(incident_id),
        decisions=pipeline.db.get_decisions(incident_id),
        executions=[
            e for e in pipeline.db.query(
                "SELECT * FROM executions ORDER BY executed_at DESC LIMIT 200"
            )
            if e.get("incident_id") == incident_id
        ],
        escalations=[e for e in pipeline.db.list_escalations(None) if e.get("incident_id") == incident_id],
        events=pipeline.db.list_incident_events(incident_id),
        trace=pipeline.db.get_trace(row.get("run_id") or "", limit=300),
        alerts=alerts,
        techniques=techniques,
        geo=geo_summary(intel),
        kev=list(intel.get("kev") or []),
        chain=chain,
        chain_records=related,
        generated_at=iso(utcnow()),
    )
    pipeline.audit.append(
        "forensic_export",
        {"incident_id": incident_id, "format": format, "records": len(related), "chain_valid": bool(chain.get("valid"))},
        actor=f"{user.username} ({user.role.value})",
    )
    filename = f"{incident_id}-forensic"
    if format == "html":
        document = render_html(bundle)
        return Response(
            content=document,
            media_type="text/html; charset=utf-8",
            headers={"content-disposition": f'attachment; filename="{filename}.html"'},
        )
    body = to_json(bundle)
    return Response(
        content=body,
        media_type="application/json",
        headers={"content-disposition": f'attachment; filename="{filename}.json"'},
    )


# Runs and Trace
@router.get("/api/runs/{run_id}", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def run_state(request: Request, run_id: str):
    pipeline = _pipeline(request)
    db_row = pipeline.db.get_run(run_id)
    state = pipeline.orchestrator.get_state(run_id)
    if not db_row and not state:
        raise HTTPException(404, f"run {run_id} not found")
    return {
        "run": db_row,
        "trace": pipeline.db.get_trace(run_id, limit=300),
        "awaiting_human": bool(state.get("awaiting_human")) if state else False,
        "decisions": pipeline.db.get_decisions(db_row["incident_id"] if db_row else None),
    }


@router.get("/api/trace", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
async def trace(request: Request, run_id: str | None = None, limit: int = Query(200, ge=1, le=800)):
    pipeline = _pipeline(request)
    if run_id:
        return {"trace": pipeline.db.get_trace(run_id, limit=limit)}
    return {"trace": list(pipeline.trace_buffer)[-limit:]}


# HITL escalations
@router.get("/api/escalations", tags=["human-in-the-loop"], dependencies=[Depends(require_role(Role.VIEWER))])
async def escalations(request: Request, status: str | None = "PENDING"):
    pipeline = _pipeline(request)
    rows = pipeline.db.list_escalations(status)
    return {"count": len(rows), "escalations": rows}


@router.post(
    "/api/escalations/{escalation_id}/decide",
    tags=["human-in-the-loop"],
    responses={
        400: {"description": "Bad Request"},
        401: {"description": "Unauthorized"},
        403: {"description": "Forbidden"},
        404: {"description": "Not Found"},
        409: {"description": "Conflict"},
        422: {"description": "Validation Error"},
        500: {"description": "Internal Server Error"},
    },
)
async def decide(
    request: Request,
    escalation_id: str,
    payload: EscalationDecisionRequest | dict = Body(...),
    user: User = Depends(require_role(Role.ANALYST)),
):
    """Approve or deny an escalated action."""
    pipeline = _pipeline(request)
    payload_dict = payload.model_dump() if hasattr(payload, "model_dump") else (payload or {})
    approved = bool(payload_dict.get("approved", False))
    decided_by = f"{user.username} ({user.role.value})"
    auth_svc = getattr(request.app.state, "auth", None)
    auth_disabled = not auth_svc or not getattr(auth_svc.cfg, "enabled", True)
    if auth_disabled and payload_dict.get("decided_by"):
        decided_by = str(payload_dict["decided_by"])
    note = str(payload_dict.get("note") or "")

    rows = pipeline.db.list_escalations(None)
    record = next((r for r in rows if r["id"] == escalation_id), None)
    if record is None:
        raise HTTPException(404, f"escalation {escalation_id} not found")
    if record.get("status") != "PENDING":
        raise HTTPException(409, f"escalation {escalation_id} already {record.get('status')}")

    run_id = record.get("run_id")
    if not run_id:
        raise HTTPException(422, "escalation has no run_id; cannot resume the pipeline")

    decision = {"approved": approved, "decided_by": decided_by, "note": note}
    try:
        result = await pipeline.resume_run(run_id, decision)
    except Exception as exc:  # noqa: BLE001
        log.exception("failed to resume run %s", run_id)
        raise HTTPException(500, f"resume failed: {exc}") from exc

    if result is None:
        record.update(
            {
                "status": "APPROVED" if approved else "REJECTED",
                "resolved_at": iso(),
                "decided_by": decided_by,
                "note": note,
            }
        )
        pipeline.db.save_escalation(record)
        pipeline.audit.append(
            "human_decision",
            {"escalation_id": escalation_id, "approved": approved, "decided_by": decided_by, "note": note},
            run_id=run_id,
            actor=decided_by,
        )
        return {
            "resumed": False,
            "reason": "run state unavailable (process restarted); decision recorded only",
            "escalation": record,
        }

    pipeline.audit.append(
        "human_decision",
        {
            "escalation_id": escalation_id,
            "run_id": run_id,
            "incident_id": record.get("incident_id"),
            "approved": approved,
            "decided_by": decided_by,
            "note": note,
        },
        run_id=run_id,
    )
    return {"resumed": True, **result}


__all__ = [
    "router",
    "incident_card",
    "technique_details",
    "note_counts",
    "json_list",
]
