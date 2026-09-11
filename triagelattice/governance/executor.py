"""Safe Action Executor — simulation-only enforcement point (report §1.5).

This is the *only* component permitted to change network state, and in this
prototype it changes the state of an in-memory **simulated topology**.  There
is no code path from here to a real device: no SSH, no iptables, no cloud API.
That is a scope limitation, but it is also a safety property — the executor
cannot be repurposed by a compromised agent into touching production.

Every execution is:

* gated on an APPROVE or a resolved ESCALATE (``authorised()``),
* recorded with a before/after diff so the dashboard can show exactly what
  changed,
* reversible, with the inverse operation stored on the record.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from triagelattice.schemas import ActionType, ExecutionRecord, PolicyDecision, ProposedAction, Verdict

log = logging.getLogger("sf.executor")


class SimulatedTopology:
    """In-memory stand-in for the SME network.

    Holds, per host: whether it is isolated, which ports are blocked, which
    external addresses are blackholed, and a traffic-rate multiplier.  The
    dashboard renders this state, which is what makes the demo's effect
    visible *without* touching a real network.
    """

    def __init__(self, hosts: list[str] | None = None):
        self.hosts: dict[str, dict[str, Any]] = {}
        for host in hosts or []:
            self._ensure(host)
        self.blocked_ips: set[str] = set()
        self.blocked_ports: dict[str, set[int]] = {}
        self.rate_limits: dict[str, float] = {}
        self.isolated: set[str] = set()
        self.blocked_subnets: set[str] = set()
        self.history: list[ExecutionRecord] = []

    def _ensure(self, host: str) -> dict[str, Any]:
        return self.hosts.setdefault(
            host,
            {"isolated": False, "blocked_ports": [], "rate_limit": 1.0, "state": "normal"},
        )

    def observe_hosts(self, hosts: list[str]) -> None:
        for host in hosts:
            self._ensure(host)

    # Application
    def apply(self, action: ProposedAction) -> tuple[dict[str, Any], dict[str, Any], list[str], bool]:
        """Apply the action; return (before, after, diff, reversible)."""
        before = self.snapshot()
        host = action.target
        diff: list[str] = []
        reversible = True

        if action.action_type is ActionType.MONITOR:
            diff.append(f"monitor-only: raised telemetry retention for {host or 'incident scope'}")
            reversible = True

        elif action.action_type is ActionType.DISMISS:
            diff.append("dismissed: incident closed as benign, no topology change")

        elif action.action_type is ActionType.ALERT_HUMAN:
            diff.append("human paged via dashboard escalation queue")

        elif action.action_type is ActionType.RATE_LIMIT:
            self._ensure(host)
            self.rate_limits[host] = 0.25
            self.hosts[host]["rate_limit"] = 0.25
            diff.append(f"rate limit 25% applied to {host}")

        elif action.action_type in (ActionType.BLOCK_PORT, ActionType.ISOLATE_PORT):
            self._ensure(host)
            ports = self.blocked_ports.setdefault(host, set())
            ports.add(int(action.port or 0))
            self.hosts[host]["blocked_ports"] = sorted(ports)
            verb = "isolated (inbound+outbound)" if action.action_type is ActionType.ISOLATE_PORT else "blocked"
            diff.append(f"port {action.port} {verb} on {host}")

        elif action.action_type is ActionType.BLOCK_IP:
            self.blocked_ips.add(action.target)
            diff.append(f"null-routed {action.target} at the network edge (all hosts)")

        elif action.action_type is ActionType.ISOLATE:
            self._ensure(host)
            self.isolated.add(host)
            self.hosts[host]["isolated"] = True
            self.hosts[host]["state"] = "isolated"
            diff.append(f"host {host} isolated from the corporate network (simulated VLAN quarantine)")

        elif action.action_type is ActionType.CONTAIN_SUBNET:
            self.blocked_subnets.add(action.target)
            diff.append(f"subnet {action.target} quarantined (upstream ACL, simulated)")

        else:  # pragma: no cover - allowlist prevents this
            diff.append(f"unhandled action {action.action_type.value}; no change applied")
            reversible = False

        after = self.snapshot()
        return before, after, diff, reversible

    def revert(self, action: ProposedAction) -> list[str]:
        """Inverse operation, used by the dashboard's 'Revert' control."""
        diff: list[str] = []
        host = action.target
        if action.action_type in (ActionType.BLOCK_PORT, ActionType.ISOLATE_PORT):
            if host in self.blocked_ports:
                self.blocked_ports[host].discard(int(action.port or 0))
                self.hosts.get(host, {})["blocked_ports"] = sorted(self.blocked_ports[host])
            diff.append(f"port {action.port} unblocked on {host}")
        elif action.action_type is ActionType.BLOCK_IP:
            self.blocked_ips.discard(action.target)
            diff.append(f"{action.target} removed from null-route list")
        elif action.action_type is ActionType.ISOLATE:
            self.isolated.discard(host)
            if host in self.hosts:
                self.hosts[host]["isolated"] = False
                self.hosts[host]["state"] = "normal"
            diff.append(f"host {host} rejoined the network")
        elif action.action_type is ActionType.CONTAIN_SUBNET:
            self.blocked_subnets.discard(action.target)
            diff.append(f"subnet {action.target} quarantine lifted")
        elif action.action_type is ActionType.RATE_LIMIT:
            self.rate_limits.pop(host, None)
            if host in self.hosts:
                self.hosts[host]["rate_limit"] = 1.0
            diff.append(f"rate limit removed from {host}")
        return diff

    def snapshot(self) -> dict[str, Any]:
        return {
            "isolated": sorted(self.isolated),
            "blocked_ips": sorted(self.blocked_ips),
            "blocked_ports": {k: sorted(v) for k, v in self.blocked_ports.items() if v},
            "blocked_subnets": sorted(self.blocked_subnets),
            "rate_limits": dict(self.rate_limits),
            "host_count": len(self.hosts),
        }


class SafeActionExecutor:
    """Applies authorised actions to the simulated topology."""

    def __init__(self, config: dict | None = None, event_sink=None, db=None, topology: SimulatedTopology | None = None):
        cfg = config or {}
        self.mode = str(cfg.get("mode", "simulated"))
        self.latency_ms = int(cfg.get("simulate_latency_ms", 120))
        self.event_sink = event_sink
        self.db = db
        self.topology = topology or SimulatedTopology()
        self.executions: list[ExecutionRecord] = []
        self.counters = {"attempted": 0, "applied": 0, "refused": 0}


    def authorised(self, decisions: list[PolicyDecision], human_approved: bool) -> tuple[bool, str]:
        """Gate: only an APPROVE or a human-resolved ESCALATE may execute."""
        if not decisions:
            return False, "no policy decision on record — refusing to execute (fail-closed)"
        last = decisions[-1]
        if last.decision is Verdict.DENY:
            return False, f"last verdict was DENY ({last.rule_evaluated}); executor refuses"
        if last.decision is Verdict.ESCALATE and not human_approved:
            return False, "verdict ESCALATE without recorded human approval; executor refuses"
        if last.decision is Verdict.APPROVE:
            return True, f"policy APPROVE ({last.rule_evaluated})"
        return True, f"human-approved escalation ({last.rule_evaluated})"

    def execute(
        self,
        action: ProposedAction,
        decisions: list[PolicyDecision],
        human_approved: bool = False,
        approved_by: str | None = None,
        run_id: str | None = None,
        incident_id: str | None = None,
    ) -> ExecutionRecord:
        self.counters["attempted"] += 1
        ok, reason = self.authorised(decisions, human_approved)
        if not ok:
            self.counters["refused"] += 1
            record = ExecutionRecord(
                run_id=run_id,
                incident_id=incident_id,
                action=action,
                applied=False,
                mode=self.mode,
                detail=f"REFUSED: {reason}",
            )
            log.warning("executor refused %s: %s", action.summary, reason)
            self._emit(record)
            return record

        if self.latency_ms:
            time.sleep(min(self.latency_ms, 1500) / 1000.0)

        before, after, diff, reversible = self.topology.apply(action)
        record = ExecutionRecord(
            run_id=run_id,
            incident_id=incident_id,
            action=action,
            applied=True,
            mode=self.mode,
            before_state=before,
            after_state=after,
            diff=diff,
            reversible=reversible,
            detail=f"Applied in {self.mode} mode. Authorisation: {reason}"
            + (f" (human: {approved_by})" if human_approved else ""),
        )
        self.counters["applied"] += 1
        self.executions.append(record)
        if self.db is not None:
            self.db.save_execution(record.model_dump(mode="json"))
        self._emit(record)
        log.info("executed %s -> %s", action.summary, diff)
        return record

    def revert(self, record: ExecutionRecord) -> ExecutionRecord:
        diff = self.topology.revert(record.action)
        inverse = ExecutionRecord(
            run_id=record.run_id,
            incident_id=record.incident_id,
            action=record.action,
            applied=True,
            mode=self.mode,
            diff=diff,
            detail=f"Reverted execution {record.execution_id}",
        )
        self.executions.append(inverse)
        if self.db is not None:
            self.db.save_execution(inverse.model_dump(mode="json"))
        self._emit(inverse)
        return inverse

    def _emit(self, record: ExecutionRecord) -> None:
        if self.event_sink:
            try:
                self.event_sink("executor", "execution", {**record.model_dump(mode="json"), "state": self.topology.snapshot()})
            except Exception:  # pragma: no cover
                log.debug("executor event sink failed", exc_info=True)

    @property
    def state(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "counters": self.counters,
            "topology": self.topology.snapshot(),
            "last_execution": self.executions[-1].model_dump(mode="json") if self.executions else None,
        }


__all__ = ["SafeActionExecutor", "SimulatedTopology"]
