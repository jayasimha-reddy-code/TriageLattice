"""In-memory TTL cache for external integration responses."""

from __future__ import annotations

import time
from typing import Any

from triagelattice.integrations.common import DEFAULT_TTL_SECONDS


class TTLCache:
    """A small, dependency-free TTL cache with a hard entry ceiling.

    ``cachetools`` would be four lines shorter and one dependency longer, and
    this project's Windows sync is a manual file copy: a new import that has to
    be pip-installed on the target machine is a real cost.  The ceiling matters
    as much as the TTL — a billion-address scan must not turn the cache into the
    leak.
    """

    def __init__(self, ttl_seconds: float = DEFAULT_TTL_SECONDS, max_entries: int = 1024):
        self.ttl = float(ttl_seconds)
        self.max_entries = max(1, int(max_entries))
        self._items: dict[str, tuple[float, Any]] = {}
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: str) -> Any | None:
        entry = self._items.get(key)
        if entry is None:
            self.misses += 1
            return None
        expires_at, value = entry
        if expires_at < time.monotonic():
            self._items.pop(key, None)
            self.misses += 1
            return None
        self.hits += 1
        return value

    def peek(self, key: str) -> Any | None:
        """Read without recording a hit or a miss.

        For *diagnostic* reads — the write path asking "did I already learn
        this?" — where counting a miss would charge the cache for a question
        nobody asked it.
        """
        entry = self._items.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if expires_at < time.monotonic():
            self._items.pop(key, None)
            return None
        return value

    def put(self, key: str, value: Any, ttl: float | None = None) -> None:
        """Store a value.  ``ttl`` overrides the default for this entry only."""
        if len(self._items) >= self.max_entries and key not in self._items:
            # Drop the entry closest to expiry; a FIFO would evict a fresh
            # record while an ancient one idles.
            oldest = min(self._items, key=lambda k: self._items[k][0])
            self._items.pop(oldest, None)
            self.evictions += 1
        self._items[key] = (
            time.monotonic() + (self.ttl if ttl is None else float(ttl)),
            value,
        )

    def clear(self) -> None:
        self._items.clear()

    @property
    def size(self) -> int:
        return len(self._items)

    def stats(self) -> dict[str, Any]:
        total = self.hits + self.misses
        return {
            "entries": len(self._items),
            "max_entries": self.max_entries,
            "ttl_seconds": self.ttl,
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "hit_rate": round(self.hits / total, 3) if total else 0.0,
        }


__all__ = ["TTLCache"]
