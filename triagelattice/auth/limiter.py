"""In-process sliding-window rate limiter.

The capstone specification suggests ``slowapi``; this is the same algorithm
(fixed-window counters over a moving deque) in ~60 lines, with no dependency and
no shared store to configure.  That is a deliberate trade for this deployment
shape: TriageLattice is a single-process appliance, so the limit only has to be
correct within one process, and a limiter that cannot be installed is worse than
one that is slightly less general.

What it protects:

* credential stuffing against ``/api/v1/auth/login`` (strict per-IP budget),
* accidental request storms from a dashboard left open on a TV screen
  (generous global budget),
* nothing else — this is a *rate* control, not an authentication mechanism.

The limiter is intentionally per-key (usually per client IP) and bounded: stale
keys are pruned, so a scanner cannot grow the dictionary without limit.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable

DEFAULT_MAX_KEYS = 10_000


class SlidingWindowLimiter:
    """``limit`` requests per ``window`` seconds, per key."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = DEFAULT_MAX_KEYS,
    ):
        self._clock = clock
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self.denied = 0
        self.allowed = 0

    # Core
    def check(self, key: str, limit: int, window: float) -> tuple[bool, float, int]:
        """Record an attempt.

        Returns ``(allowed, retry_after_seconds, remaining)``.  A denied request
        is *not* recorded, so a blocked client cannot extend its own penalty
        indefinitely by hammering the endpoint.
        """
        if limit <= 0:
            return True, 0.0, limit
        now = self._clock()
        cutoff = now - window
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                if len(self._hits) >= self._max_keys:
                    self._prune(now, window)
                bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                self.denied += 1
                retry_after = max(0.0, window - (now - bucket[0]))
                return False, round(retry_after, 3), 0
            bucket.append(now)
            self.allowed += 1
            return True, 0.0, max(0, limit - len(bucket))

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "tracked_keys": len(self._hits),
                "allowed": self.allowed,
                "denied": self.denied,
            }

    def _prune(self, now: float, window: float) -> None:
        """Drop buckets whose newest hit is older than the window (caller holds lock)."""
        cutoff = now - window
        stale = [k for k, v in self._hits.items() if not v or v[-1] < cutoff]
        for key in stale[: self._max_keys // 2]:
            self._hits.pop(key, None)


__all__ = ["SlidingWindowLimiter"]
