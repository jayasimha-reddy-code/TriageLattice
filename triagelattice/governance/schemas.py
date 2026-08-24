"""Domain schemas for PolicyGuardian, policy evaluation, and action execution."""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, Field, field_validator

from triagelattice.schemas_core import (
    ActionType,
    Asset,
    Verdict,
    iso,
    new_id,
)


class ProposedAction(BaseModel):
    """An action the swarm proposes, before PolicyGuardian evaluates it."""
    action_type: ActionType = ActionType.MONITOR
    target: str = ""
    port: int | None = None
    duration_minutes: int | None = 60
    rationale: str = ""
    confidence: float = 0.5
    run_id: str | None = None
    proposed_by: str = "verdict_agent"
    retry_index: int = 0

    @field_validator("target", mode="before")
    @classmethod
    def _clean_target(cls, v: Any) -> str:
        return str(v).strip() if v is not None else ""

    @field_validator("port", mode="before")
    @classmethod
    def _clean_port(cls, v: Any) -> int | None:
        if v in (None, "", "null", "None"):
            return None
        try:
            port = int(v)
            return port if 0 < port < 65536 else None
        except (TypeError, ValueError):
            return None

    @field_validator("confidence", mode="before")
    @classmethod
    def _clean_confidence(cls, v: Any) -> float:
        if v is None:
            return 0.5
        try:
            value = float(v)
        except (TypeError, ValueError):
            return 0.5
        if not math.isfinite(value):
            return 0.0
        return max(0.0, min(1.0, value))

    @property
    def summary(self) -> str:
        bits = [self.action_type.value, self.target or "<no-target>"]
        if self.port:
            bits.append(f"port={self.port}")
        return " ".join(bits)


class RuleEvaluation(BaseModel):
    """One policy rule's verdict on one proposed action."""
    rule_id: str
    rule_name: str
    verdict: Verdict
    reason: str
    detail: dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0


class PolicyDecision(BaseModel):
    """A complete policy decision: the action, every rule evaluation and the composed outcome."""
    decision_id: str = Field(default_factory=lambda: new_id("pol-"))
    timestamp: str = Field(default_factory=iso)
    run_id: str | None = None
    incident_id: str | None = None
    proposed_action: ProposedAction
    rule_evaluated: str
    decision: Verdict
    reason: str
    blast_radius: int = 0
    target_asset: Asset | None = None
    evaluations: list[RuleEvaluation] = Field(default_factory=list)
    fail_closed_triggered: bool = False
    latency_ms: float = 0.0

    def to_audit_record(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "incident_id": self.incident_id,
            "proposed_action": self.proposed_action.summary,
            "rule_evaluated": self.rule_evaluated,
            "decision": self.decision.value,
            "reason": self.reason,
            "blast_radius": self.blast_radius,
            "target": self.proposed_action.target,
            "retry_index": self.proposed_action.retry_index,
            "confidence": self.proposed_action.confidence,
        }


class PolicyTestCase(BaseModel):
    """One row of the adversarial policy matrix: an action, a target and the verdict it must produce."""
    name: str
    action: ProposedAction
    expected: Verdict
    target_asset_hint: str | None = None


class ExecutionRecord(BaseModel):
    """Result of the Safe Action Executor applying an approved action."""
    execution_id: str = Field(default_factory=lambda: new_id("ex-"))
    run_id: str | None = None
    incident_id: str | None = None
    action: ProposedAction
    applied: bool = False
    mode: str = "simulated"
    before_state: dict[str, Any] = Field(default_factory=dict)
    after_state: dict[str, Any] = Field(default_factory=dict)
    diff: list[str] = Field(default_factory=list)
    reversible: bool = True
    executed_at: str = Field(default_factory=iso)
    detail: str = ""


__all__ = [
    "ExecutionRecord",
    "PolicyDecision",
    "PolicyTestCase",
    "ProposedAction",
    "RuleEvaluation",
]
