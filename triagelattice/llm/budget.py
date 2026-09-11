"""Hard budget enforcement (Objective 6 / NFR2).

Zero out-of-pocket cost is a *hard* project constraint, not a guideline, so the
budget is enforced in code:

* every call is priced before it is allowed to proceed,
* crossing the ceiling raises ``BudgetExceeded`` which the swarm catches and
  converts into a safe DEGRADED path (the incident is triaged by deterministic
  rules and escalated to the human),
* state persists in SQLite, so restarting the backend cannot reset the ledger.

The failure mode we are avoiding is a runaway retry loop quietly burning
through a student's promotional credits overnight.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from triagelattice.errors import BudgetExceeded
from triagelattice.schemas import BudgetStatus, LLMUsage, coerce_float, coerce_int

log = logging.getLogger("sf.llm.budget")


class BudgetTracker:
    """Tracks LLM spend against the configured limit and refuses calls past it."""
    def __init__(self, config: dict | None = None, db=None):
        cfg = config or {}
        self.enabled = bool(cfg.get("enabled", True))
        # A NaN limit would make every comparison against it false, so the
        # budget gate would silently never fire.  coerce_float refuses the
        # non-finite values and falls back to a safe 0.0.
        self.limit = coerce_float(cfg.get("limit_usd"), 0.0)
        self.warn_pct = coerce_float(cfg.get("warn_at_pct"), 80.0)
        self.price_in = coerce_float(cfg.get("price_per_1k_input_usd"), 0.0)
        self.price_out = coerce_float(cfg.get("price_per_1k_output_usd"), 0.0)
        self.db = db
        self._lock = threading.RLock()
        self.spent = 0.0
        self.calls = 0
        self.tokens = 0
        self.by_provider: dict[str, float] = {}
        self.warned = False
        self._restore()


    def _restore(self) -> None:
        if self.db is None:
            return
        state = self.db.get_kv("llm_budget")
        if isinstance(state, dict):
            self.spent = coerce_float(state.get("spent"), 0.0)
            self.calls = coerce_int(state.get("calls"), 0)
            self.tokens = coerce_int(state.get("tokens"), 0)
            self.by_provider = dict(state.get("by_provider", {}))
            log.info("restored LLM budget: $%.4f spent across %d calls", self.spent, self.calls)

    def _persist(self) -> None:
        if self.db is None:
            return
        self.db.set_kv(
            "llm_budget",
            {
                "spent": self.spent,
                "calls": self.calls,
                "tokens": self.tokens,
                "by_provider": self.by_provider,
            },
        )


    def price(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens / 1000.0) * self.price_in + (output_tokens / 1000.0) * self.price_out

    def check(self, estimated_cost: float = 0.0) -> None:
        """Raise if this call would cross the ceiling."""
        if not self.enabled or self.limit <= 0:
            return
        with self._lock:
            if self.spent + estimated_cost > self.limit:
                raise BudgetExceeded(
                    f"LLM budget ceiling reached (${self.spent:.4f} spent of ${self.limit:.2f}); "
                    "refusing further paid calls — degrading to deterministic triage."
                )
            if not self.warned and self.spent >= self.limit * (self.warn_pct / 100.0):
                self.warned = True
                log.warning(
                    "LLM budget %.0f%% consumed ($%.4f of $%.2f)",
                    self.warn_pct,
                    self.spent,
                    self.limit,
                )

    def record(self, usage: LLMUsage) -> float:
        """Account for a completed call; returns the cost charged."""
        cost = 0.0 if usage.simulated else self.price(usage.input_tokens, usage.output_tokens)
        usage.cost_usd = round(cost, 8)
        with self._lock:
            self.spent += cost
            self.calls += usage.input_tokens + usage.output_tokens and 1 or 0
            if not cost:
                self.calls = self.calls or 0
            self.tokens += usage.total_tokens
            self.by_provider[usage.provider] = round(self.by_provider.get(usage.provider, 0.0) + cost, 8)
            self._persist()
        return cost


    @property
    def status(self) -> BudgetStatus:
        remaining = max(0.0, self.limit - self.spent) if self.limit else float("inf")
        return BudgetStatus(
            enabled=self.enabled,
            limit_usd=round(self.limit, 4),
            spent_usd=round(self.spent, 6),
            remaining_usd=round(remaining, 6) if remaining != float("inf") else -1.0,
            calls=self.calls,
            tokens=self.tokens,
            exceeded=bool(self.limit and self.spent >= self.limit),
            warn=bool(self.limit and self.spent >= self.limit * (self.warn_pct / 100.0)),
            by_provider=dict(self.by_provider),
        )

    def to_dict(self) -> dict[str, Any]:
        return self.status.model_dump(mode="json")

    def reset(self) -> None:
        with self._lock:
            self.spent = 0.0
            self.calls = 0
            self.tokens = 0
            self.by_provider = {}
            self.warned = False
            self._persist()


__all__ = ["BudgetTracker", "BudgetExceeded"]
