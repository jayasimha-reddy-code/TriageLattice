"""Threat-intelligence cache (SQLite-backed, TTL-aware with fast in-memory tier).

Free tiers of VirusTotal / AbuseIPDB are rate-limited to a handful of calls
per minute.  Without a cache, a single Nmap campaign that touches 40 external
addresses would burn the entire daily quota and then *fail the pipeline*.

The cache therefore sits in front of every provider call and is consulted
first, exactly as the report specifies.  It also means a demo replay is
byte-for-byte reproducible: the second run of the same scenario makes zero
external calls.
"""

from __future__ import annotations

from datetime import timedelta
import time
from typing import Any

from triagelattice.schemas import iso, utcnow
from triagelattice.storage import Database


class IntelCache:
    """TTL cache for threat-intel lookups, keyed by indicator with in-memory fast tier."""

    def __init__(self, db: Database, ttl_hours: float = 24.0, max_memory_entries: int = 1024):
        self.db = db
        self.ttl_hours = ttl_hours
        self.max_memory_entries = max(1, int(max_memory_entries))
        self._memory_tier: dict[str, tuple[float, dict[str, Any]]] = {}
        self.hits = 0
        self.misses = 0

    def _put_memory(self, indicator: str, record: dict[str, Any], ttl_seconds: float) -> None:
        if len(self._memory_tier) >= self.max_memory_entries and indicator not in self._memory_tier:
            oldest = min(self._memory_tier, key=lambda k: self._memory_tier[k][0])
            self._memory_tier.pop(oldest, None)
        self._memory_tier[indicator] = (
            time.monotonic() + ttl_seconds,
            dict(record),
        )

    def get(self, indicator: str) -> dict[str, Any] | None:
        entry = self._memory_tier.get(indicator)
        if entry is not None:
            expires_at, val = entry
            if expires_at >= time.monotonic():
                self.hits += 1
                payload = dict(val)
                payload.setdefault("indicator", indicator)
                payload["cached"] = True
                return payload
            self._memory_tier.pop(indicator, None)

        row = self.db.get_intel(indicator)
        if row is None:
            self.misses += 1
            return None
        self.hits += 1
        payload = row.get("payload") or {}
        payload.setdefault("indicator", indicator)
        payload["cached"] = True
        payload["fetched_at"] = row.get("fetched_at")
        self._put_memory(indicator, payload, ttl_seconds=self.ttl_hours * 3600)
        return payload

    def peek(self, indicator: str) -> dict[str, Any] | None:
        """Diagnostic read without incrementing hit/miss counters."""
        entry = self._memory_tier.get(indicator)
        if entry is not None:
            expires_at, val = entry
            if expires_at >= time.monotonic():
                payload = dict(val)
                payload.setdefault("indicator", indicator)
                return payload
            self._memory_tier.pop(indicator, None)
        row = self.db.get_intel(indicator)
        if row is None:
            return None
        payload = row.get("payload") or {}
        payload.setdefault("indicator", indicator)
        payload["fetched_at"] = row.get("fetched_at")
        return payload

    def put(self, indicator: str, record: dict[str, Any]) -> dict[str, Any]:
        expires = utcnow() + timedelta(hours=self.ttl_hours)
        self._put_memory(indicator, record, ttl_seconds=self.ttl_hours * 3600)
        self.db.put_intel(
            {
                "indicator": indicator,
                "kind": record.get("kind", "ip"),
                "fetched_at": iso(),
                "expires_at": iso(expires),
                "provider": record.get("provider", ""),
                "malicious": record.get("malicious", False),
                "score": record.get("score", 0.0),
                "payload": record,
            }
        )
        return record

    def clear_memory(self) -> None:
        self._memory_tier.clear()

    @property
    def stats(self) -> dict[str, Any]:
        total = self.hits + self.misses
        try:
            entries = (self.db.query_one("SELECT COUNT(*) c FROM intel_cache") or {"c": 0})["c"]
        except Exception:
            entries = len(self._memory_tier)
        return {
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 3) if total else 0.0,
            "entries": entries,
            "memory_entries": len(self._memory_tier),
            "ttl_hours": self.ttl_hours,
        }


__all__ = ["IntelCache"]
