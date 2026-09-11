"""Replay source — the Fallback Mode telemetry path (report §7.7).

Reads a pre-recorded EVE JSON file and replays it at an accelerated
wall-clock rate.  Two properties matter:

* **Fidelity.**  The replayed events are byte-identical to what Suricata would
  emit, so §7.7's requirement that the ML engine and swarm "cannot distinguish
  between live Docker traffic and the replayed JSON" holds by construction.
* **Time compression.**  A scenario recorded over 6 minutes replays in ~15
  seconds at 25× so the end-to-end demo fits the 15-minute window (NFR4),
  while preserving inter-event *relative* timing — which DBSCAN depends on.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from triagelattice.schemas import iso
from triagelattice.telemetry.base import SuricataEveParser, TelemetryBatch, TelemetrySource

log = logging.getLogger("sf.telemetry.replay")


class ReplaySource(TelemetrySource):
    """Replays a recorded EVE file at a configurable multiple of wall-clock time."""
    kind = "replay"

    def __init__(self, path: Path, speed: float = 25.0, loop: bool = False, name: str = "replay"):
        super().__init__(name=name)
        self.path = Path(path)
        self.speed = max(1.0, float(speed))
        self.loop = loop
        self._events: list[dict] = []
        self._index = 0
        self._scenario_start: datetime | None = None
        self._wall_start: float | None = None
        self.stats.scenario = self.path.stem
        self._load()

    # Loading
    def _load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"scenario not found: {self.path}")
        events: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                obj = SuricataEveParser.parse_line(line)
                if obj is None:
                    self.stats.parse_errors += 1
                    continue
                events.append(obj)
        self._events = events
        self.stats.events = len(events)
        self.stats.alerts = sum(1 for e in events if e.get("event_type") == "alert")
        for event in events:
            ts = event.get("timestamp")
            if ts:
                try:
                    self._scenario_start = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                    break
                except ValueError:
                    continue
        log.info(
            "replay loaded %s: %d events (%d alerts), %d unparsed lines",
            self.path.name,
            self.stats.events,
            self.stats.alerts,
            self.stats.parse_errors,
        )

    # Lifecycle
    def start(self) -> None:
        super().start()
        self._index = 0
        self._wall_start = time.monotonic()
        self.stats.started_at = iso()

    def restart(self) -> None:
        self._index = 0
        self._wall_start = time.monotonic()

    @property
    def progress(self) -> float:
        total = len(self._events) or 1
        return min(1.0, self._index / total)

    @property
    def exhausted(self) -> bool:
        return self._index >= len(self._events)

    @property
    def alert_count(self) -> int:
        return self.stats.alerts

    @property
    def event_count(self) -> int:
        return self.stats.events

    # Batching
    def next_batch(self, batch_size: int = 50, timeout_s: float = 1.0) -> TelemetryBatch | None:
        if not self._started:
            return None
        if self.exhausted:
            if not self.loop:
                self.stop()
                return None
            self.restart()

        batch: list[dict] = []
        while len(batch) < batch_size and not self.exhausted:
            event = self._events[self._index]
            # Respect relative timing, compressed by `speed`.
            if self._scenario_start and batch:
                try:
                    ts = datetime.fromisoformat(str(event.get("timestamp", "")).replace("Z", "+00:00"))
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    elapsed = (ts - self._scenario_start).total_seconds() / self.speed
                    target = (self._wall_start or time.monotonic()) + elapsed
                    sleep_for = target - time.monotonic()
                    if sleep_for > 0:
                        time.sleep(min(sleep_for, 0.5))
                except (ValueError, TypeError):
                    pass
            batch.append(event)
            self._index += 1

        if not batch:
            return None
        self.stats.batches += 1
        return self._make_batch(batch)

    def peek_remaining(self) -> int:
        return max(0, len(self._events) - self._index)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "scenario": self.stats.scenario,
            "path": str(self.path),
            "speed": self.speed,
            "events": self.stats.events,
            "alerts": self.stats.alerts,
            "progress": round(self.progress, 3),
            "remaining": self.peek_remaining(),
            "stats": self.stats.to_dict(),
            "loop": self.loop,
        }


def list_scenarios(directory: Path) -> list[dict]:
    """Scenario catalogue surfaced in the dashboard's demo controls."""
    out: list[dict] = []
    if not directory.exists():
        return out
    for path in sorted(directory.glob("*.eve.json")):
        alerts = 0
        events = 0
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    events += 1
                    if '"event_type": "alert"' in line or '"event_type":"alert"' in line:
                        alerts += 1
        except OSError:
            continue
        out.append(
            {
                "name": path.stem.replace(".eve", ""),
                "path": str(path),
                "bytes": path.stat().st_size,
                "events": events,
                "alerts": alerts,
            }
        )
    return out


__all__ = ["ReplaySource", "list_scenarios"]
