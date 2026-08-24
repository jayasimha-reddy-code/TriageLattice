"""Domain schemas for agent execution trace, LLM responses, and swarm state."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from triagelattice.schemas_core import (
    IncidentStatus,
    TriageCategory,
    iso,
    new_id,
)

if TYPE_CHECKING:
    from triagelattice.governance.schemas import PolicyDecision
    from triagelattice.schemas import IncidentReport


class TraceEvent(BaseModel):
    """One entry in the Decision Trace panel (report §5.3.3)."""
    id: str = Field(default_factory=lambda: new_id("tr-"))
    run_id: str | None = None
    incident_id: str | None = None
    node: str
    agent: str
    kind: Literal["start", "progress", "output", "decision", "error", "llm"] = "output"
    title: str = ""
    detail: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    started_at: str = Field(default_factory=iso)
    duration_ms: float = 0.0
    llm_used: bool = False
    provider: str | None = None
    tokens: int = 0
    cost_usd: float = 0.0


class AgentRunResult(BaseModel):
    """One swarm run: verdict, report, decisions, retries, latency and token cost."""
    incident_id: str
    run_id: str
    status: IncidentStatus
    final_verdict: TriageCategory | None = None
    report: Any | None = None
    decisions: list[Any] = Field(default_factory=list)
    retries: int = 0
    total_latency_s: float = 0.0
    tokens_used: int = 0
    cost_usd: float = 0.0
    error: str | None = None
    awaiting_human: bool = False
    interrupt_payload: dict[str, Any] | None = None


class LLMUsage(BaseModel):
    """Token counts, cost and latency of one provider call."""
    provider: str = "offline"
    model: str = "n/a"
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    cached: bool = False
    retries: int = 0
    simulated: bool = True

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class LLMResponse(BaseModel):
    """One provider response: its text, the parsed object when JSON was requested, and usage."""
    text: str = ""
    parsed: dict[str, Any] | list[Any] | None = None
    usage: LLMUsage = Field(default_factory=LLMUsage)
    raw: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return bool(self.text or self.parsed)


class BudgetStatus(BaseModel):
    """The LLM budget's state: limits, spend, remaining and the per-provider breakdown."""
    enabled: bool = True
    limit_usd: float = 0.0
    spent_usd: float = 0.0
    remaining_usd: float = 0.0
    calls: int = 0
    tokens: int = 0
    exceeded: bool = False
    warn: bool = False
    by_provider: dict[str, float] = Field(default_factory=dict)

    @property
    def pct(self) -> float:
        return (self.spent_usd / self.limit_usd * 100) if self.limit_usd else 0.0


class SystemEvent(BaseModel):
    """Envelope for everything pushed over the WebSocket."""
    channel: Literal[
        "graph",
        "trace",
        "incident",
        "escalation",
        "decision",
        "audit",
        "metrics",
        "system",
        "executor",
        "intel",
        "llm",
    ]
    type: str = "update"
    timestamp: str = Field(default_factory=iso)
    payload: dict[str, Any] = Field(default_factory=dict)

    def to_json(self) -> str:
        return self.model_dump_json()


__all__ = [
    "AgentRunResult",
    "BudgetStatus",
    "LLMResponse",
    "LLMUsage",
    "SystemEvent",
    "TraceEvent",
]
