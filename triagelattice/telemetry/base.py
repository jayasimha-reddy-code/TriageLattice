"""Telemetry source abstraction + Suricata EVE JSON parsing."""

from __future__ import annotations

import json
import logging
from abc import ABC
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from triagelattice.schemas import NormalizedAlert, Severity, iso, utcnow

log = logging.getLogger("sf.telemetry")

# Suricata numeric alert severity -> TriageLattice heuristic
SURICATA_SEVERITY = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW, 4: Severity.LOW}


@dataclass
class TelemetryBatch:
    """A group of raw events handed to the predictive engine together.

    Batches (rather than per-event delivery) are what keeps the graph
    consistent: DBSCAN clustering and Isolation Forest scoring both need a
    coherent window, and the LLM swarm must never be invoked per packet.
    """

    source: str
    events: list[dict] = field(default_factory=list)
    received_at: datetime = field(default_factory=utcnow)
    sequence: int = 0
    replay_progress: float = 0.0
    scenario: str | None = None

    def __len__(self) -> int:
        return len(self.events)

    def alert_events(self) -> list[dict]:
        return [e for e in self.events if e.get("event_type") == "alert"]


@dataclass
class TelemetryStats:
    """Counters describing what a telemetry source has delivered."""
    source: str
    events: int = 0
    alerts: int = 0
    parse_errors: int = 0
    events_ignored: int = 0
    batches: int = 0
    started_at: str = field(default_factory=lambda: iso())
    finished_at: str | None = None
    scenario: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.__dict__,
            "alert_ratio": round(self.alerts / self.events, 3) if self.events else 0.0,
            "error_rate": round(self.parse_errors / self.events, 4) if self.events else 0.0,
        }


class SuricataEveParser:
    """Parses EVE JSON records into :class:`NormalizedAlert`.

    Noise reduction happens here, at the boundary: only ``event_type == alert``
    records become alerts.  ``flow``, ``dns``, ``http`` and ``tls`` records are
    counted but not promoted, which is the first and cheapest of the pipeline's
    four noise-reduction stages (§5.1.1).
    """

    @staticmethod
    def parse(raw: dict[str, Any]) -> NormalizedAlert | None:
        if raw.get("event_type") != "alert":
            return None
        alert = raw.get("alert") or {}
        src = raw.get("src_ip")
        dst = raw.get("dest_ip") or raw.get("dst_ip")
        if not src or not dst:
            return None

        ts = utcnow()
        raw_ts = raw.get("timestamp") or raw.get("@timestamp")
        if raw_ts:
            try:
                ts = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except ValueError:
                ts = utcnow()

        suri_sev = int(alert.get("severity", 3) or 3)
        severity = SURICATA_SEVERITY.get(suri_sev, Severity.LOW)
        category = str(alert.get("category", "") or "")
        # A signature that Suricata itself rates severity 1 is a genuine
        # detection; everything else is capped at MEDIUM until MITRE mapping
        # and the anomaly model can raise it.
        if suri_sev >= 3 and "exploit" not in category.lower():
            severity = Severity.LOW

        return NormalizedAlert(
            timestamp=ts,
            src_ip=str(src),
            src_port=_int_or_none(raw.get("src_port")),
            dst_ip=str(dst),
            dst_port=_int_or_none(raw.get("dest_port")),
            protocol=str(raw.get("proto", "TCP") or "TCP").upper(),
            signature_id=int(alert.get("signature_id", 0) or 0),
            signature_msg=str(alert.get("signature", "") or ""),
            category=category,
            severity_heuristic=severity,
            raw_count=1,
        )

    @classmethod
    def parse_line(cls, line: str) -> dict[str, Any] | None:
        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return None
        return obj if isinstance(obj, dict) else None


def _int_or_none(value: Any) -> int | None:
    try:
        if value in (None, ""):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


class TelemetrySource(ABC):
    """Common interface for replay / file / live sources."""

    kind = "abstract"

    def __init__(self, name: str = "source"):
        self.name = name
        self.stats = TelemetryStats(source=name)
        self._sequence = 0
        self._started = False

    # Lifecycle
    def start(self) -> None:
        self._started = True

    def stop(self) -> None:
        self._started = False
        self.stats.finished_at = iso()

    @property
    def running(self) -> bool:
        return self._started

    @property
    def progress(self) -> float:
        """0.0–1.0 through the underlying dataset (replay only)."""
        return 0.0

    # Batching
    def next_batch(self, batch_size: int = 50, timeout_s: float = 1.0) -> TelemetryBatch | None:
        """Return the next batch, or ``None`` if the source is exhausted/idle."""
        raise NotImplementedError


    def _make_batch(self, events: list[dict]) -> TelemetryBatch:
        self._sequence += 1
        return TelemetryBatch(
            source=self.name,
            events=events,
            sequence=self._sequence,
            replay_progress=self.progress,
        )

    def iter_batches(self, batch_size: int = 50, limit: int | None = None) -> Iterator[TelemetryBatch]:
        produced = 0
        while True:
            batch = self.next_batch(batch_size=batch_size)
            if batch is None:
                break
            produced += 1
            yield batch
            if limit and produced >= limit:
                break


def summarize_events(events: list[dict], limit: int = 80) -> dict[str, Any]:
    """Compact telemetry summary used in the LLM prompt (never raw logs)."""
    out: dict[str, Any] = {"count": len(events), "by_type": {}, "top_src": {}, "top_dst": {}}
    for event in events[:limit]:
        et = str(event.get("event_type", "unknown"))
        out["by_type"][et] = out["by_type"].get(et, 0) + 1
        if et == "alert":
            src = str(event.get("src_ip", "?"))
            dst = str(event.get("dest_ip", "?"))
            out["top_src"][src] = out["top_src"].get(src, 0) + 1
            out["top_dst"][dst] = out["top_dst"].get(dst, 0) + 1
    out["top_src"] = dict(sorted(out["top_src"].items(), key=lambda kv: -kv[1])[:8])
    out["top_dst"] = dict(sorted(out["top_dst"].items(), key=lambda kv: -kv[1])[:8])
    return out


from triagelattice.telemetry.factory import build_source


__all__ = [
    "TelemetrySource",
    "TelemetryBatch",
    "TelemetryStats",
    "SuricataEveParser",
    "build_source",
    "summarize_events",
    "SURICATA_SEVERITY",
]
