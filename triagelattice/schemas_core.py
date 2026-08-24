"""Core primitive types, enums, validation helpers, and foundational models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import math
import uuid
from typing import Any

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    """Format a datetime as an ISO-8601 string.

    Args:
        dt: The datetime to format; ``None`` defaults to ``utcnow()``.

    Returns:
        ``...Z`` with milliseconds, ending with UTC designator."""
    return (dt or utcnow()).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_id(prefix: str = "") -> str:
    """Return a pseudo-unique hex identifier with an optional prefix.

    Args:
        prefix: Short subsystem tag such as ``INC-``; may be empty.

    Returns:
        The 12-character hex identifier string."""
    raw = uuid.uuid4().hex[:12]
    return f"{prefix}{raw}" if prefix else raw


def short_hash(*parts: Any) -> str:
    """Return the first 16 hex characters of the SHA-256 of the joined parts.

    Args:
        *parts: Values to hash; each is stringified in order.

    Returns:
        A 16-character hex digest, stable across processes."""
    joined = "|".join(str(p) for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def coerce_str(v: Any) -> str:
    """Safely coerce any value (string, nested dict, list) into clean readable text.

    LLMs frequently return nested dicts for freeform text fields like 'impact'
    or 'executive_summary' (e.g. {'description': '...', 'severity': 'Moderate'} or
    {'confirmed': {'host': '...'}}). This flattens them into human-readable prose.
    """
    if v is None:
        return ""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        parts = []
        for key, val in v.items():
            readable_key = str(key).replace("_", " ").title()
            if isinstance(val, dict):
                inner = ", ".join(f"{k}: {v2}" for k, v2 in val.items() if v2 is not None)
                parts.append(f"{readable_key}: {inner}")
            elif isinstance(val, list):
                inner = ", ".join(str(x) for x in val if x is not None)
                parts.append(f"{readable_key}: [{inner}]")
            elif val is not None and str(val).strip():
                parts.append(f"{readable_key}: {val}")
        return "; ".join(parts) if parts else str(v)
    if isinstance(v, (list, tuple)):
        items = [coerce_str(item) for item in v if item is not None]
        return ", ".join(item for item in items if item)
    return str(v).strip()


def coerce_float(v: Any, default: float = 0.0) -> float:
    """Safely coerce values to float, handling strings with '%' or invalid types."""
    if v is None:
        return default
    if isinstance(v, (int, float)):
        val = float(v)
        return default if not math.isfinite(val) else val
    if isinstance(v, str):
        cleaned = v.strip().rstrip("%")
        try:
            val = float(cleaned)
            if not math.isfinite(val):
                return default
            return val / 100.0 if "%" in v else val
        except (ValueError, TypeError):
            return default
    return default


def coerce_int(v: Any, default: int = 0) -> int:
    """Safely coerce values to int, handling float strings and invalid types."""
    if v is None:
        return default
    if isinstance(v, float) and not math.isfinite(v):
        return default
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v)
    if isinstance(v, str):
        try:
            val = float(v.strip())
            return default if not math.isfinite(val) else int(val)
        except (ValueError, TypeError):
            return default
    return default


def coerce_confidence(v: Any, default: float = 0.5) -> float:
    """Coerce confidence to float in [0.0, 1.0], mapping string labels if returned."""
    if v is None:
        return default
    if isinstance(v, (int, float)):
        val = float(v)
        if not math.isfinite(val):
            return 0.0
        return max(0.0, min(1.0, val))
    if isinstance(v, str):
        label = v.strip().lower()
        if label in ("nan", "inf", "-inf"):
            return 0.0
        mapping = {
            "very high": 0.95,
            "high": 0.85,
            "medium": 0.65,
            "moderate": 0.60,
            "low": 0.35,
            "very low": 0.15,
            "unknown": 0.50,
        }
        if label in mapping:
            return mapping[label]
        try:
            val = float(label.rstrip("%"))
            if not math.isfinite(val):
                return 0.0
            if "%" in label or val > 1.0:
                val = val / 100.0
            return max(0.0, min(1.0, val))
        except ValueError:
            return default
    return default


def coerce_str_list(v: Any) -> list[str]:
    """Coerce any value into a clean list of strings."""
    if v is None:
        return []
    if isinstance(v, str):
        text = v.strip()
        if not text:
            return []
        if "\n" in text:
            return [line.strip().lstrip("-*•").strip() for line in text.split("\n") if line.strip()]
        return [text]
    if isinstance(v, (list, tuple)):
        result = []
        for item in v:
            if item is None:
                continue
            if isinstance(item, str):
                cleaned = item.strip()
                if cleaned:
                    result.append(cleaned)
            elif isinstance(item, dict):
                if "action" in item:
                    action = str(item.get("action") or "").strip()
                    priority = str(item.get("priority") or "").strip()
                    if priority and action:
                        result.append(f"[{priority}] {action}")
                    elif action:
                        result.append(action)
                elif "gap" in item:
                    gap = str(item.get("gap") or "").strip()
                    if gap:
                        result.append(gap)
                elif "description" in item:
                    desc = str(item.get("description") or "").strip()
                    if desc:
                        result.append(desc)
                else:
                    joined = ", ".join(f"{k}: {val}" for k, val in item.items() if val is not None)
                    if joined:
                        result.append(joined)
            else:
                result.append(str(item))
        return result
    if isinstance(v, dict):
        return [f"{k}: {val}" for k, val in v.items() if val is not None]
    return [str(v)]


# Core Enums
class Severity(str, Enum):
    """Incident and alert severity, ordered from LOW to CRITICAL."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}[self.value]

    @classmethod
    def max_of(cls, values: list["Severity"]) -> "Severity":
        return max(values, key=lambda s: s.rank) if values else cls.LOW

    @classmethod
    def from_rank(cls, rank: "Severity | int | str") -> "Severity":
        if isinstance(rank, Severity):
            return rank
        if isinstance(rank, str) and not rank.strip().lstrip("-").isdigit():
            try:
                return cls(rank.strip().upper())
            except ValueError:
                return cls.MEDIUM
        try:
            index = int(rank)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return cls.MEDIUM
        members = sorted(cls, key=lambda s: s.rank)
        return members[max(0, min(index, len(members) - 1))]


class IncidentStatus(str, Enum):
    """Where an incident stands."""
    NEW = "NEW"
    TRIAGING = "TRIAGING"
    AWAITING_HUMAN = "AWAITING_HUMAN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"
    FAILED = "FAILED"


ANALYST_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "NEW": ("INVESTIGATING", "FALSE_POSITIVE"),
    "TRIAGING": ("INVESTIGATING", "FALSE_POSITIVE"),
    "AWAITING_HUMAN": ("INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"),
    "INVESTIGATING": ("CONTAINED", "RESOLVED", "FALSE_POSITIVE"),
    "CONTAINED": ("RESOLVED", "FALSE_POSITIVE", "INVESTIGATING"),
    "RESOLVED": ("INVESTIGATING",),
    "FALSE_POSITIVE": ("INVESTIGATING",),
    "DISMISSED": ("INVESTIGATING",),
    "FAILED": ("INVESTIGATING",),
}

HUMAN_OWNED_STATUSES: frozenset[str] = frozenset(
    {"INVESTIGATING", "CONTAINED", "FALSE_POSITIVE"}
)

STATUS_MEANING: dict[str, str] = {
    "NEW": "Correlated, not yet triaged.",
    "TRIAGING": "The swarm is reasoning about it right now.",
    "AWAITING_HUMAN": "PolicyGuardian refused to decide alone; a person must.",
    "INVESTIGATING": "An analyst has picked it up.",
    "CONTAINED": "Containment was applied and verified in simulation.",
    "RESOLVED": "Closed with a conclusion.",
    "FALSE_POSITIVE": "A person determined there was nothing here.",
    "DISMISSED": "The swarm found nothing material.",
    "FAILED": "Triage failed — the evidence is still on the chain.",
}


def allowed_transitions(status: str) -> list[str]:
    """Legal next statuses for an operator, or an empty list for nonsense."""
    return list(ANALYST_TRANSITIONS.get(str(status or "").strip().upper(), ()))


def can_transition(current: str, target: str) -> bool:
    """True when an operator may move ``current`` to ``target``."""
    return str(target or "").strip().upper() in allowed_transitions(current)


class TriageCategory(str, Enum):
    """How the swarm classifies a campaign once it has been triaged."""
    ESCALATE = "ESCALATE"
    CONTAIN = "CONTAIN"
    MONITOR = "MONITOR"
    DISMISS = "DISMISS"


class ActionType(str, Enum):
    """The actions the executor can be asked to perform, all simulated."""
    MONITOR = "MONITOR"
    DISMISS = "DISMISS"
    ALERT_HUMAN = "ALERT_HUMAN"
    RATE_LIMIT = "RATE_LIMIT"
    BLOCK_PORT = "BLOCK_PORT"
    ISOLATE_PORT = "ISOLATE_PORT"
    BLOCK_IP = "BLOCK_IP"
    ISOLATE = "ISOLATE"
    CONTAIN_SUBNET = "CONTAIN_SUBNET"


class Verdict(str, Enum):
    """PolicyGuardian's outcome for a proposed action."""
    APPROVE = "APPROVE"
    DENY = "DENY"
    ESCALATE = "ESCALATE"


# Core Models
class Asset(BaseModel):
    """One host in the asset registry, with the tags and services the policy rules read."""
    ip: str
    hostname: str = "unknown"
    role: str = "unknown_client"
    is_critical: bool = False
    tags: list[str] = Field(default_factory=list)
    subnet: str = "unknown"
    services: list[str] = Field(default_factory=list)

    @property
    def label(self) -> str:
        return self.hostname if self.hostname and self.hostname != "unknown" else self.ip


class NormalizedAlert(BaseModel):
    """A single IDS alert after normalisation: typed fields and masked addresses, no raw payload."""
    alert_id: str = Field(default_factory=lambda: new_id("al-"))
    timestamp: datetime = Field(default_factory=utcnow)
    src_ip: str
    src_port: int | None = None
    dst_ip: str
    dst_port: int | None = None
    protocol: str = "TCP"
    signature_id: int = 0
    signature_msg: str = ""
    category: str = ""
    severity_heuristic: Severity = Severity.LOW
    raw_count: int = 1
    src_masked: str | None = None
    dst_masked: str | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def _parse_ts(cls, v: Any) -> Any:
        if isinstance(v, str):
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v

    @property
    def fingerprint(self) -> str:
        """Identity used for deduplication — deliberately excludes the timestamp."""
        return short_hash(self.src_ip, self.dst_ip, self.dst_port, self.signature_id)

    def to_ng(self) -> dict:
        """Compact, LLM-safe projection (no internal IPs, no raw metadata)."""
        return {
            "t": iso(self.timestamp),
            "src": self.src_masked or self.src_ip,
            "dst": self.dst_masked or self.dst_ip,
            "dport": self.dst_port,
            "proto": self.protocol,
            "sig": self.signature_msg,
            "sev": self.severity_heuristic.value,
            "n": self.raw_count,
        }


def json_dumps(obj: Any) -> str:
    """Canonical JSON used for hashing — stable key order, no whitespace drift."""

    def default(o: Any) -> Any:
        if isinstance(o, BaseModel):
            return o.model_dump(mode="json")
        if isinstance(o, datetime):
            return iso(o)
        if isinstance(o, Enum):
            return o.value
        if hasattr(o, "value") and isinstance(getattr(o, "value"), str):
            return o.value
        return str(o)

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=default)


__all__ = [
    "ANALYST_TRANSITIONS",
    "ActionType",
    "Asset",
    "HUMAN_OWNED_STATUSES",
    "IncidentStatus",
    "NormalizedAlert",
    "STATUS_MEANING",
    "Severity",
    "TriageCategory",
    "Verdict",
    "allowed_transitions",
    "can_transition",
    "coerce_confidence",
    "coerce_float",
    "coerce_int",
    "coerce_str",
    "coerce_str_list",
    "iso",
    "json_dumps",
    "new_id",
    "short_hash",
    "utcnow",
]
