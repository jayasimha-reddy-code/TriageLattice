"""File tailing source — live Suricata on the same host.

Follows a growing ``eve.json`` the way ``tail -F`` does, tolerating log
rotation (Suricata rotates to ``eve.json.<timestamp>`` and starts a new file).
Used by the STANDARD profile when Suricata runs natively, and by FULL when the
container writes into a bind-mounted directory.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

from triagelattice.telemetry.base import SuricataEveParser, TelemetryBatch, TelemetrySource

log = logging.getLogger("sf.telemetry.tailer")


class FileTailSource(TelemetrySource):
    """Follows a growing EVE file and survives log rotation."""
    kind = "file"

    def __init__(
        self,
        path: Path,
        poll_interval: float = 0.4,
        from_start: bool = False,
        name: str = "file",
    ):
        super().__init__(name=name)
        self.path = Path(path)
        self.poll_interval = poll_interval
        self._handle = None
        self._inode: int | None = None
        self._from_start = from_start
        self._pending: list[dict] = []
        self._last_read = 0.0

    # Lifecycle
    def start(self) -> None:
        super().start()
        self._open()

    def stop(self) -> None:
        super().stop()
        if self._handle:
            self._handle.close()
            self._handle = None

    def _open(self) -> None:
        if self._handle is not None:
            return
        if not self.path.exists():
            log.warning("eve.json not present yet at %s — waiting", self.path)
            return
        self._handle = self.path.open("r", encoding="utf-8", errors="replace")
        self._inode = self.path.stat().st_ino
        if not self._from_start:
            self._handle.seek(0, 2)  # tail from the end
        log.info("tailing %s", self.path)

    def _check_rotation(self) -> None:
        """Reopen the file if it was rotated or truncated underneath us."""
        try:
            stat = self.path.stat()
        except OSError:
            return
        rotated = self._inode is not None and stat.st_ino != self._inode
        truncated = self._handle is not None and self._handle.tell() > stat.st_size
        if rotated or truncated:
            log.info("eve.json rotated/truncated — reopening %s", self.path)
            if self._handle:
                self._handle.close()
            self._handle = None
            self._open()

    # Batching
    def next_batch(self, batch_size: int = 50, timeout_s: float = 1.0) -> TelemetryBatch | None:
        if not self._started:
            return None
        if self._handle is None:
            self._open()
            if self._handle is None:
                time.sleep(min(timeout_s, self.poll_interval))
                return None

        events: list[dict] = []
        deadline = time.monotonic() + timeout_s
        while len(events) < batch_size and time.monotonic() < deadline:
            line = self._handle.readline()
            if not line:
                self._check_rotation()
                if self._handle is None:
                    break
                time.sleep(self.poll_interval)
                if time.monotonic() >= deadline:
                    break
                continue
            obj = SuricataEveParser.parse_line(line)
            if obj is None:
                self.stats.parse_errors += 1
                continue
            events.append(obj)
            self.stats.events += 1
            if obj.get("event_type") == "alert":
                self.stats.alerts += 1
            else:
                self.stats.events_ignored += 1

        if not events:
            return None
        self.stats.batches += 1
        return self._make_batch(events)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "path": str(self.path),
            "running": self.running,
            "stats": self.stats.to_dict(),
        }


__all__ = ["FileTailSource"]
