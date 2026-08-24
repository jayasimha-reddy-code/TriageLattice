"""Typed domain models.

These mirror the JSON schemas in the report (§4.5) exactly, so the same
payloads can be persisted, streamed over the WebSocket and inspected in the
dashboard without a translation layer.

Every model is a Pydantic v2 model, which gives us free validation at the
subsystem boundaries — the seam where the LLM's structured output re-enters
deterministic code.  A malformed LLM response is therefore rejected at the
boundary rather than propagating into the PolicyGuardian.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
import json
from typing import Any

from pydantic import BaseModel, Field, field_validator

from triagelattice.schemas_core import (
    ANALYST_TRANSITIONS,
    ActionType,
    Asset,
    HUMAN_OWNED_STATUSES,
    IncidentStatus,
    NormalizedAlert,
    STATUS_MEANING,
    Severity,
    TriageCategory,
    Verdict,
    allowed_transitions,
    can_transition,
    coerce_confidence,
    coerce_float,
    coerce_int,
    coerce_str,
    coerce_str_list,
    iso,
    json_dumps,
    new_id,
    short_hash,
    utcnow,
)
from triagelattice.governance.schemas import (
    ExecutionRecord,
    PolicyDecision,
    PolicyTestCase,
    ProposedAction,
    RuleEvaluation,
)
from triagelattice.predictive.schemas import (
    GraphSnapshot,
    MitreTechnique,
    ThreatGraphEdge,
    ThreatGraphNode,
)
from triagelattice.swarm.schemas import (
    AgentRunResult,
    BudgetStatus,
    LLMResponse,
    LLMUsage,
    SystemEvent,
    TraceEvent,
)


# Incident
def geo_summary(external_intel: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Country/ISP per external indicator, in the chip-sized form.

    Free function rather than a method only: the incident *list* route builds its
    rows from database columns plus the stored payload, so it needs this shape
    without instantiating a model — and two implementations of "what a country
    chip is" would eventually disagree.
    """
    out: dict[str, dict[str, Any]] = {}
    for ip, record in ((external_intel or {}).get("indicators") or {}).items():
        geo = (record or {}).get("geo") or {}
        if not geo.get("available"):
            continue
        out[ip] = {
            "country_code": geo.get("country_code"),
            "country": geo.get("country"),
            "city": geo.get("city"),
            "isp": geo.get("isp"),
            "asn": geo.get("asn"),
        }
    return out


class Incident(BaseModel):
    """A correlated campaign: its alerts, hosts, techniques and lifecycle status."""
    incident_id: str
    run_id: str = Field(default_factory=lambda: new_id("run-"))
    created_at: datetime = Field(default_factory=utcnow)
    status: IncidentStatus = IncidentStatus.NEW
    severity: Severity = Severity.MEDIUM
    anchor_host: str = ""
    member_hosts: list[str] = Field(default_factory=list)
    alert_count: int = 0
    max_anomaly_score: float = 0.0
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    kill_chain_stage: str = "Reconnaissance"
    alerts: list[NormalizedAlert] = Field(default_factory=list)
    graph_context: dict[str, Any] = Field(default_factory=dict)
    campaign_key: str = ""
    cluster_size: int = 1
    is_noise: bool = False
    #: External-integration evidence: geolocation, reputation and any CISA KEV
    #: match, as returned by `ExternalIntelService.enrich_incident`.  Empty when
    #: integrations are off or the incident is internal-only — the dashboard
    #: renders badges from this and from nothing else.
    external_intel: dict[str, Any] = Field(default_factory=dict)

    @property
    def primary_technique(self) -> MitreTechnique | None:
        return max(self.mitre_techniques, key=lambda t: t.weight) if self.mitre_techniques else None

    def to_summary(self) -> dict:
        """Compact form used by the dashboard incident list."""
        return {
            "incident_id": self.incident_id,
            "run_id": self.run_id,
            "created_at": iso(self.created_at),
            "status": self.status.value,
            "severity": self.severity.value,
            "anchor_host": self.anchor_host,
            "member_hosts": self.member_hosts,
            "alert_count": self.alert_count,
            "max_anomaly_score": round(self.max_anomaly_score, 4),
            "kill_chain_stage": self.kill_chain_stage,
            "techniques": [t.id for t in self.mitre_techniques],
            "technique_names": [f"{t.id} — {t.name}" for t in self.mitre_techniques],
            # Compact enrichment for the stream: country/ISP per external
            # address and the KEV verdict.  The stream repaints on every event,
            # so it gets the chip-sized form, not the whole record.
            "geo": self.geo_summary(),
            "kev": list(self.external_intel.get("kev") or []),
        }

    def geo_summary(self) -> dict[str, dict[str, Any]]:
        """Country/ISP per external indicator, for a badge next to an address."""
        return geo_summary(self.external_intel)

    @property
    def kev_exploited(self) -> bool:
        """True when a signature in this incident names a KEV-listed vulnerability."""
        return bool(self.external_intel.get("kev"))


# Schema 5 — Incident Report (report §4.5.5)
class IncidentReport(BaseModel):
    """The swarm's final report for an incident."""
    incident_id: str
    run_id: str | None = None
    generated_at: str = Field(default_factory=iso)
    severity: Severity = Severity.MEDIUM
    title: str = ""
    summary: str = ""
    attack_narrative: str = ""
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    kill_chain_stage: str = ""
    action_taken: str = "None"
    action_status: str = "PENDING"
    policy_verdict: str = ""
    human_approved: bool = False
    approved_by: str | None = None
    impact: str = ""
    recommended_followups: list[str] = Field(default_factory=list)
    executive_summary: str = ""
    confidence: float = 0.0
    provider: str = "offline"
    latency_seconds: float = 0.0

    @field_validator("confidence", mode="before")
    @classmethod
    def _coerce_confidence(cls, v: Any) -> float:
        return coerce_confidence(v, 0.0)

    @field_validator("impact", "executive_summary", mode="before")
    @classmethod
    def _coerce_str_fields(cls, v: Any) -> str:
        return coerce_str(v)

    @field_validator("evidence_gaps", "recommended_followups", "mitre_tactics", mode="before")
    @classmethod
    def _coerce_list_fields(cls, v: Any) -> list[str]:
        return coerce_str_list(v)

    def to_markdown(self) -> str:
        """Render the incident report as formatted Markdown."""
        lines = [
            f"# Incident Report: {self.title or self.incident_id}",
            f"**Incident ID:** `{self.incident_id}` | **Severity:** `{self.severity.value}` | **Generated:** `{self.generated_at}`",
            "",
            "## Executive Summary",
            self.executive_summary or self.summary or "No summary available.",
            "",
            "## Attack Narrative",
            self.attack_narrative or "No narrative available.",
            "",
            "## Impact Assessment",
            self.impact or "None stated.",
            "",
        ]
        if self.mitre_tactics:
            lines.extend(["## MITRE ATT&CK Tactics", ", ".join(self.mitre_tactics), ""])
        if self.hypotheses:
            lines.extend(["## Working Hypotheses"])
            for h in self.hypotheses:
                lines.append(f"- {h.get('hypothesis') or h}")
            lines.append("")
        if self.evidence_gaps:
            lines.extend(["## Evidence Gaps"])
            for g in self.evidence_gaps:
                lines.append(f"- {g}")
            lines.append("")
        if self.recommended_followups:
            lines.extend(["## Recommended Followups"])
            for f in self.recommended_followups:
                lines.append(f"- {f}")
            lines.append("")
        lines.extend([
            "## Policy & Containment Status",
            f"- **Policy Verdict:** `{self.policy_verdict}`",
            f"- **Action Taken:** `{self.action_taken}`",
            f"- **Action Status:** `{self.action_status}`",
            f"- **Human Approved:** `{self.human_approved}`" + (f" by `{self.approved_by}`" if self.approved_by else ""),
        ])
        return "\n".join(lines)


# Request schemas for HTTP API boundaries
class IncidentStatusRequest(BaseModel):
    """Payload for updating an incident's triage status."""
    status: str
    note: str = ""


class IncidentNoteRequest(BaseModel):
    """Payload for adding an analyst note to an incident."""
    note: str


class PolicyEvaluateRequest(BaseModel):
    """Payload for evaluating a proposed action against deterministic policy rules."""
    action_type: str
    target: str = ""
    port: int | None = None
    confidence: float = 0.7
    rationale: str = "evaluation"
    severity: str | None = None


class PolicyAuthorizeRequest(BaseModel):
    """Payload for authorizing or refusing an escalated proposed action."""
    action_type: str
    target: str = ""
    port: int | None = None
    confidence: float = 0.7
    rationale: str = "what-if authorisation"
    approved: bool = True
    note: str = ""
    decided_by: str | None = None


class LLMProviderRequest(BaseModel):
    """Payload for switching active LLM provider."""
    provider: str


class LLMTestConnectionRequest(BaseModel):
    """Payload for testing an LLM provider connection."""
    provider: str
    model: str | None = None


class EscalationDecisionRequest(BaseModel):
    """Payload for approving or denying an escalated action."""
    approved: bool = False
    note: str = ""
    decided_by: str | None = None


class DemoStartRequest(BaseModel):
    """Payload for starting a scenario replay."""
    scenario: str | None = None
    speed: float | None = None
    loop: bool = False


class LLMSettingsRequest(BaseModel):
    """Payload for saving LLM provider, model, and credentials."""
    provider: str | None = None
    model: str | None = None
    api_key: str | None = None
    forget_key: bool = False


class IntegrationPingRequest(BaseModel):
    """Payload for triggering an integrations probe."""
    force: bool = True


class IntegrationSettingsRequest(BaseModel):
    """Payload for saving integrations configuration."""
    webhook_url: str | None = None
    geolocation_enabled: bool | None = None
    reputation_key: str | None = None
    virustotal_key: str | None = None
    alienvault_key: str | None = None


__all__ = [
    "ANALYST_TRANSITIONS",
    "ActionType",
    "AgentRunResult",
    "Asset",
    "BudgetStatus",
    "DemoStartRequest",
    "EscalationDecisionRequest",
    "ExecutionRecord",
    "GraphSnapshot",
    "HUMAN_OWNED_STATUSES",
    "Incident",
    "IncidentNoteRequest",
    "IncidentReport",
    "IncidentStatus",
    "IncidentStatusRequest",
    "IntegrationPingRequest",
    "IntegrationSettingsRequest",
    "LLMProviderRequest",
    "LLMResponse",
    "LLMSettingsRequest",
    "LLMTestConnectionRequest",
    "LLMUsage",
    "MitreTechnique",
    "NormalizedAlert",
    "PolicyAuthorizeRequest",
    "PolicyDecision",
    "PolicyEvaluateRequest",
    "PolicyTestCase",
    "ProposedAction",
    "RuleEvaluation",
    "STATUS_MEANING",
    "Severity",
    "SystemEvent",
    "ThreatGraphEdge",
    "ThreatGraphNode",
    "TraceEvent",
    "TriageCategory",
    "Verdict",
    "allowed_transitions",
    "can_transition",
    "coerce_confidence",
    "coerce_float",
    "coerce_int",
    "coerce_str",
    "coerce_str_list",
    "geo_summary",
    "iso",
    "json_dumps",
    "new_id",
    "short_hash",
    "utcnow",
]
