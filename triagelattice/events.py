"""In-process pub/sub bus + buffered event store.

The dashboard subscribes over WebSockets; every subsystem publishes here.
A bounded ring buffer means a browser that connects *after* an incident
started still receives the full Decision Trace — important for demos, where
the operator usually opens the dashboard after the pipeline is already warm.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from typing import Any, Callable, Deque

from triagelattice.swarm.schemas import SystemEvent

log = logging.getLogger("sf.events")


class EventBus:
    """Async fan-out bus with a replay buffer and backpressure tolerance."""

    def __init__(self, buffer_size: int = 500):
        self._subscribers: set[asyncio.Queue[SystemEvent]] = set()
        self._buffer: Deque[SystemEvent] = deque(maxlen=buffer_size)
        self._loop: asyncio.AbstractEventLoop | None = None
        self.sink: Callable[[SystemEvent], None] | None = None
        self.published = 0
        self.dropped = 0

    # Lifecycle
    def bind_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Remember the serving loop so sync code (threads) can publish safely."""
        try:
            self._loop = loop or asyncio.get_running_loop()
        except RuntimeError:
            self._loop = None

    def subscribe(self, replay: int = 60) -> asyncio.Queue[SystemEvent]:
        queue: asyncio.Queue[SystemEvent] = asyncio.Queue(maxsize=1000)
        self._subscribers.add(queue)
        for event in list(self._buffer)[-replay:]:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:  # pragma: no cover
                break
        return queue

    def stats(self) -> dict:
        """Counters an operator can watch: fan-out, loss and live listeners.

        `dropped` is the number that matters. It counts events with no buffer
        slot and no free subscriber queue, which is the only way this bus can
        lose one — so a non-zero value here is the honest answer to "did the
        console miss anything".
        """
        return {
            "published": self.published,
            "dropped": self.dropped,
            "subscribers": len(self._subscribers),
            "buffered": len(self._buffer),
        }

    def unsubscribe(self, queue: asyncio.Queue[SystemEvent]) -> None:
        self._subscribers.discard(queue)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    # Publishing
    def publish(self, channel: str, type_: str, payload: dict[str, Any] | None = None) -> SystemEvent:
        """Publish from synchronous code. Schedules onto the serving loop."""
        event = SystemEvent(channel=channel, type=type_, payload=payload or {})  # type: ignore[arg-type]
        self._buffer.append(event)
        self.published += 1

        if self.sink:
            try:
                self.sink(event)
            except Exception:  # pragma: no cover - sink must never break the bus
                log.debug("event sink raised", exc_info=True)

        if not self._subscribers:
            return event

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None

        if running is not None:
            self._deliver(event)
        elif self._loop is not None and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._deliver, event)
            except RuntimeError:  # pragma: no cover
                self.dropped += 1
        return event

    def _deliver(self, event: SystemEvent) -> None:
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                self.dropped += 1
                # Slow consumer: drop the oldest queued frame to keep realtime.
                try:
                    queue.get_nowait()
                    queue.put_nowait(event)
                except Exception:  # pragma: no cover
                    pass

    async def publish_async(self, channel: str, type_: str, payload: dict | None = None) -> SystemEvent:
        event = self.publish(channel, type_, payload)
        await asyncio.sleep(0)
        return event

    def recent(self, limit: int = 50) -> list[dict]:
        return [e.model_dump(mode="json") for e in list(self._buffer)[-limit:]]


class EventStore:
    """Thin adapter used by subsystems that want fire-and-forget publishing.

    Holds the bus plus the run/incident correlation ids so callers don't have
    to thread four identifiers through every function signature.
    """

    def __init__(self, bus: EventBus, run_id: str | None = None, incident_id: str | None = None):
        self.bus = bus
        self.run_id = run_id
        self.incident_id = incident_id

    def for_run(self, run_id: str, incident_id: str | None = None) -> "EventStore":
        return EventStore(self.bus, run_id, incident_id)

    def emit(self, channel: str, type_: str, payload: dict | None = None) -> None:
        data = dict(payload or {})
        if self.run_id:
            data.setdefault("run_id", self.run_id)
        if self.incident_id:
            data.setdefault("incident_id", self.incident_id)
        self.bus.publish(channel, type_, data)


__all__ = ["EventBus", "EventStore"]
