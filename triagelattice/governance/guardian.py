"""PolicyGuardian — the deterministic, fail-closed authorisation gate.

Responsibilities (report §5.2.7):

1. Take a proposed action from the swarm and a snapshot of incident context.
2. Evaluate it against every rule in :mod:`triagelattice.governance.rules`.
3. Aggregate with fail-closed semantics: DENY > ESCALATE > APPROVE.
4. Emit a signed record to the hash-chained audit log — *including DENYs*,
   which are the most interesting records in the entire system.
5. Never be bypassable by the component it is judging.

The class deliberately has **no** reference to an LLM client.  It cannot be
talked into a decision because there is nothing in it that can be talked to.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from triagelattice.audit import AuditLog
from triagelattice.governance.assets import AssetRegistry
from triagelattice.governance.rules import RULES, EvalContext, Rule, Verdict, strictest
from triagelattice.schemas import (
    Incident,
    PolicyDecision,
    ProposedAction,
    RuleEvaluation,
    Severity,
)

log = logging.getLogger("sf.policy")


@dataclass
class PolicyEvalRequest:
    """Encapsulates parameters for a deterministic policy evaluation request."""

    action: ProposedAction
    incident: Incident | None = None
    observed_hosts: list[str] | None = None
    dependents: list[str] | None = None
    severity: Severity | str | None = None
    record: bool = True


class PolicyGuardian:
    """The non-LLM authoriser: evaluates every rule and composes the strictest verdict."""
    name = "PolicyGuardian"
    is_llm = False  # asserted in tests: the guardian must never call a model

    def __init__(
        self,
        registry: AssetRegistry,
        policy: dict[str, Any] | None = None,
        audit: AuditLog | None = None,
        event_sink=None,
        rules: list[Rule] | None = None,
    ):
        self.registry = registry
        self.policy = dict(policy or {})
        self.audit = audit
        self.event_sink = event_sink
        self.rules = rules or RULES
        self.registry.configure_policy(self.policy)
        self.fail_closed = bool(self.policy.get("fail_closed", True))
        self.max_retries = int(self.policy.get("max_retries", 3))
        self._history: dict[str, list[dict[str, Any]]] = {}
        self.counters = {"APPROVE": 0, "DENY": 0, "ESCALATE": 0, "fail_closed": 0}

    # Evaluation
    def evaluate(
        self,
        action: ProposedAction | None = None,
        incident: Incident | None = None,
        observed_hosts: list[str] | None = None,
        dependents: list[str] | None = None,
        severity: Severity | str | None = None,
        record: bool = True,
        *,
        request: PolicyEvalRequest | None = None,
    ) -> PolicyDecision:
        """Return the deterministic verdict for ``action`` or ``request``.

        ``record=False`` is used by the offline test matrix so that evaluating
        hundreds of hypothetical actions does not pollute the production audit
        trail.  Everything else records.
        """
        if request is not None:
            action = request.action
            incident = request.incident
            observed_hosts = request.observed_hosts
            dependents = request.dependents
            severity = request.severity
            record = request.record
        if action is None:
            raise ValueError("action is required for PolicyGuardian.evaluate")
        started = time.perf_counter()
        incident_id = incident.incident_id if incident else None

        # The action's own run_id wins (it is threaded through the swarm state).
        run_id = action.run_id or (incident.run_id if incident else None)

        try:
            asset = self.registry.lookup(action.target) if action.target else self.registry.lookup("0.0.0.0")
            ctx = EvalContext(
                action=action,
                asset=asset,
                registry=self.registry,
                policy={
                    **self.policy,
                    "_incident_severity": (severity.value if isinstance(severity, Severity) else severity)
                    or (incident.severity.value if incident else ""),
                    "_incident_anchor": incident.anchor_host if incident else "",
                },
                observed_hosts=list(observed_hosts or []),
                dependents=list(dependents or []),
                history=self._history.get(incident_id or run_id or "", []),
            )
            evaluations: list[RuleEvaluation] = []
            for rule in self.rules:
                t0 = time.perf_counter()
                try:
                    result = rule.evaluate(ctx)
                except Exception as exc:  # noqa: BLE001 — a broken rule must not fail open
                    log.exception("rule %s raised; denying (fail-closed)", rule.id)
                    result = RuleEvaluation(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        verdict=Verdict.DENY,
                        reason=f"Rule raised {type(exc).__name__}; denied by fail-closed policy.",
                        detail={"exception": str(exc)},
                    )
                result.duration_ms = round((time.perf_counter() - t0) * 1000, 3)
                evaluations.append(result)

            verdict = strictest(e.verdict for e in evaluations)
            decider = self._deciding_rule(verdict, evaluations)
            reason = self._compose_reason(verdict, decider, evaluations)
            blast = ctx.blast_radius
            fail_closed = False

        except Exception as exc:  # noqa: BLE001 — anything unexpected = DENY
            log.exception("guardian failed to evaluate action; denying")
            verdict = Verdict.DENY
            evaluations = []
            decider = RuleEvaluation(
                rule_id="R-000",
                rule_name="FailClosed",
                verdict=Verdict.DENY,
                reason=f"Guardian internal error ({type(exc).__name__}); denied by fail-closed policy.",
            )
            reason = decider.reason
            blast = 0
            asset = None
            fail_closed = True
            self.counters["fail_closed"] += 1

        latency = round((time.perf_counter() - started) * 1000, 3)
        decision = PolicyDecision(
            run_id=run_id,
            incident_id=incident_id,
            proposed_action=action,
            rule_evaluated=f"{decider.rule_id} {decider.rule_name}",
            decision=verdict,
            reason=reason,
            blast_radius=blast,
            target_asset=asset,
            evaluations=evaluations,
            fail_closed_triggered=fail_closed,
            latency_ms=latency,
        )

        self.counters[verdict.value] += 1

        if record:
            self._record(decision, incident_id, run_id)

        if self.event_sink:
            try:
                self.event_sink("decision", "policy_verdict", decision.model_dump(mode="json"))
            except Exception:  # pragma: no cover
                log.debug("decision event sink failed", exc_info=True)

        return decision

    # Aggregation helpers
    @staticmethod
    def _deciding_rule(verdict: Verdict, evaluations: list[RuleEvaluation]) -> RuleEvaluation:
        """The rule that actually determined the outcome.

        * DENY / ESCALATE — the *earliest* matching rule is reported, because
          rules are ordered cheapest-and-most-fundamental first (allowlist,
          malformed target, control plane, …).  That yields the most
          actionable explanation for the operator.
        * APPROVE — there is no single deciding rule (every rule passed), so we
          report the aggregate.  Naming one arbitrary rule would understate the
          fact that the action cleared the *entire* policy set.
        """
        if not evaluations:
            return RuleEvaluation(rule_id="R-000", rule_name="FailClosed", verdict=Verdict.DENY, reason="no rules ran")
        matching = [e for e in evaluations if e.verdict is verdict]
        if verdict is Verdict.APPROVE:
            return RuleEvaluation(
                rule_id="R-000",
                rule_name=f"AllRulesPassed({len(evaluations)})",
                verdict=Verdict.APPROVE,
                reason=f"All {len(evaluations)} policy rules returned APPROVE.",
            )
        return matching[0] if matching else evaluations[0]

    @staticmethod
    def _compose_reason(verdict: Verdict, decider: RuleEvaluation, evaluations: list[RuleEvaluation]) -> str:
        others = [
            f"{e.rule_id}:{e.verdict.value}"
            for e in evaluations
            if e.verdict is not Verdict.APPROVE and e is not decider
        ]
        prefix = {Verdict.APPROVE: "APPROVED", Verdict.DENY: "DENIED", Verdict.ESCALATE: "ESCALATE"}[verdict]
        text = f"{prefix} by {decider.rule_id} ({decider.rule_name}): {decider.reason}"
        if others:
            text += f" [also flagged: {', '.join(others[:4])}]"
        return text

    # History / retry bookkeeping
    def _history_key(self, incident_id: str | None, run_id: str | None) -> str:
        return incident_id or run_id or "global"

    def remember(self, decision: PolicyDecision) -> None:
        """Record a decision in the per-incident history used by R-008."""
        key = self._history_key(decision.incident_id, decision.run_id)
        bucket = self._history.setdefault(key, [])
        bucket.append(
            {
                "action_key": f"{decision.proposed_action.action_type.value}|"
                f"{decision.proposed_action.target}|{decision.proposed_action.port or '-'}",
                "decision": decision.decision.value,
                "retry_index": decision.proposed_action.retry_index,
                "ts": time.time(),
                "rule": decision.rule_evaluated,
                "reason": decision.reason,
            }
        )
        # Bound memory: only the tail matters for loop detection.
        if len(bucket) > 40:
            del bucket[:-40]

    def history_for(self, incident_id: str | None, run_id: str | None = None) -> list[dict]:
        return list(self._history.get(self._history_key(incident_id, run_id), []))

    @property
    def retries_exhausted(self) -> int:
        return self.max_retries

    # Recording
    def _record(self, decision: PolicyDecision, incident_id: str | None, run_id: str | None) -> None:
        self.remember(decision)
        if self.audit is not None:
            self.audit.decision(
                decision.to_audit_record(),
                run_id=run_id,
                incident_id=incident_id,
                decision_id=decision.decision_id,
                decision=decision.decision.value,
            )

    # Introspection (used by the dashboard and the evaluation chapter)
    def rule_catalogue(self) -> list[dict]:
        return [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "llm_free": True,
            }
            for r in self.rules
        ]

    def stats(self) -> dict:
        total = sum(self.counters.values())
        return {
            "evaluations": total,
            "approve": self.counters["APPROVE"],
            "deny": self.counters["DENY"],
            "escalate": self.counters["ESCALATE"],
            "fail_closed_events": self.counters["fail_closed"],
            "deny_rate": round(self.counters["DENY"] / total, 3) if total else 0.0,
            "rules": len(self.rules),
            "fail_closed": self.fail_closed,
        }


__all__ = ["PolicyGuardian"]
