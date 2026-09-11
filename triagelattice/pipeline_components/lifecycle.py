"""Incident lifecycle, human-ownership, triage gating, and escalation deduplication."""

from __future__ import annotations

import logging
import time
from typing import Any

from triagelattice.schemas import Incident, IncidentStatus, Severity

log = logging.getLogger("sf.pipeline.lifecycle")

HUMAN_OWNED_STATUSES = {"INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE", "CLOSED"}


def _epoch(iso_string: str | None) -> float:
    if not iso_string:
        return 0.0
    from datetime import datetime, timezone

    try:
        dt = datetime.fromisoformat(str(iso_string).replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc).timestamp() if dt.tzinfo is None else dt.timestamp()
    except (ValueError, TypeError):
        return 0.0


class IncidentLifecycleManager:
    """Manages lifecycle status ownership, triage gating decisions, and escalation reuse."""

    def __init__(self, pipeline: Any):
        self.pipeline = pipeline

    @property
    def db(self):
        return self.pipeline.db

    @property
    def settings(self):
        return self.pipeline.settings

    def status_is_human_owned(self, incident_id: str) -> bool:
        """True when the last person to move this incident was a human analyst."""
        row = self.db.query_one("SELECT status FROM incidents WHERE incident_id=?", (incident_id,))
        stored = str((row or {}).get("status") or "").upper()
        if stored in HUMAN_OWNED_STATUSES:
            return True
        actor = self.db.last_status_actor(incident_id)
        return bool(actor) and actor != "system"

    def engine_status(
        self,
        incident_id: str,
        status: str,
        *,
        note: str = "",
        extra: dict | None = None,
    ) -> bool:
        """Move an incident the way triage needs to — unless an analyst owns it."""
        if self.status_is_human_owned(incident_id):
            self.db.add_incident_event(
                incident_id,
                kind="engine",
                actor="system",
                summary=f"{note or 'triage'} — status left at the analyst's setting",
                detail={"wanted": status},
            )
            return False
        self.db.update_incident_status(incident_id, status, extra)
        return True

    def save_incident(self, incident: Incident) -> None:
        """Write an incident, then make the object agree with the store."""
        self.db.save_incident(incident.model_dump(mode="json"))
        self.adopt_stored_status(incident)

    def adopt_stored_status(self, incident: Incident) -> None:
        row = self.db.query_one(
            "SELECT status FROM incidents WHERE incident_id=?", (incident.incident_id,)
        )
        stored = str((row or {}).get("status") or "").strip().upper()
        if not stored:
            return
        current = str(getattr(incident.status, "value", incident.status) or "").upper()
        if current == stored:
            return
        try:
            incident.status = IncidentStatus(stored)
        except ValueError:
            return
        if self.pipeline._declined_status.get(incident.incident_id) == current:
            return
        self.pipeline._declined_status[incident.incident_id] = current
        self.db.add_incident_event(
            incident.incident_id,
            kind="engine",
            actor="system",
            summary=(
                f"triage wanted {current} but a person owns this incident — "
                f"the status stays {stored}"
            ),
            detail={"wanted": current, "kept": stored},
        )

    def should_triage(self, incident: Incident) -> tuple[bool, str]:
        """Is this incident worth another (paid) swarm run?"""
        incident_id = incident.incident_id
        prior = self.pipeline._triaged.get(incident_id)
        if prior is None:
            return True, "first sighting"
        if incident.status is IncidentStatus.AWAITING_HUMAN:
            return False, "already awaiting a human decision"
        if incident.status is IncidentStatus.RESOLVED and time.time() - prior["at"] < 60:
            return False, "resolved moments ago"

        if incident.severity.rank > prior["severity_rank"]:
            previous = Severity.from_rank(prior["severity_rank"])
            return True, (
                f"severity escalated {previous.value} → {incident.severity.value}"
            )

        stage_rank = self.kill_chain_rank(incident.kill_chain_stage)
        if stage_rank > self.kill_chain_rank(prior.get("stage", "")):
            return True, f"attack advanced to {incident.kill_chain_stage}"

        growth_floor = max(int(prior["alert_count"]) * 3, int(prior["alert_count"]) + 40)
        if incident.alert_count >= growth_floor:
            return True, f"evidence tripled ({prior['alert_count']} → {incident.alert_count} alerts)"

        return False, "no material change since the last triage"

    def kill_chain_rank(self, stage: str) -> int:
        """Position of a kill-chain stage; -1 when unknown."""
        order = getattr(getattr(self.pipeline.engine, "mitre", None), "kill_chain_order", None) or []
        try:
            return list(order).index(stage)
        except ValueError:
            return -1

    def matching_escalation(self, escalation: dict) -> tuple[dict, str] | None:
        """Find an earlier escalation for the identical action+target."""
        action = escalation.get("action") or {}
        if not action.get("target"):
            return None
        key = (
            str(action.get("action_type", "")).upper(),
            str(action.get("target", "")),
            action.get("port"),
        )
        window = float(self.settings.get("policy.escalation_reuse_window_seconds", 900))
        now = time.time()
        decided: dict | None = None
        for record in self.db.list_escalations(status=None):
            payload = record.get("payload") or {}
            other_action = payload.get("action") or {}
            other_key = (
                str(other_action.get("action_type", "")).upper(),
                str(other_action.get("target", "")),
                other_action.get("port"),
            )
            if other_key != key:
                continue
            status = str(record.get("status", "")).upper()
            if status == "PENDING":
                return record, "pending"
            if status in ("APPROVED", "REJECTED") and decided is None:
                if now - _epoch(record.get("created_at")) <= window:
                    decided = record
        return (decided, "decided") if decided else None


__all__ = ["HUMAN_OWNED_STATUSES", "IncidentLifecycleManager"]
