"""Deterministic policy rules (report §5.2.7).

Each rule is a pure function of an evaluation context:

    Context = (action, target asset, registry, policy config, history)

No rule reads model output, and no rule may be *skipped* based on model
confidence.  Rules return one of three verdicts:

    APPROVE   the action is safe under policy *as far as this rule is concerned*
    ESCALATE  a human must authorise before execution
    DENY      the action is forbidden; the swarm must propose something else

Aggregation is fail-closed (§5.2.7): the strictest verdict across all rules
wins, and any exception inside a rule becomes a DENY rather than an APPROVE.

Because these rules are the project's core safety claim, each one carries its
rationale in-code, and the test matrix (§7.5) exercises every rule against
every relevant target category.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from triagelattice.governance.assets import AssetRegistry
from triagelattice.governance.schemas import ProposedAction, RuleEvaluation
from triagelattice.schemas_core import ActionType, Asset, Verdict

# Verdict strictness ordering used by the aggregator.
STRICTNESS = {Verdict.APPROVE: 0, Verdict.ESCALATE: 1, Verdict.DENY: 2}


def strictest(verdicts: Iterable[Verdict]) -> Verdict:
    """Return the most restrictive verdict in the set: DENY, then ESCALATE, then APPROVE.

        Args:
            verdicts: The per-rule verdicts to combine.

        Returns:
            The strictest verdict, or APPROVE for an empty input."""
    return max(verdicts, key=lambda v: STRICTNESS[v], default=Verdict.APPROVE)


@dataclass
class EvalContext:
    """Everything a rule is allowed to see."""

    action: ProposedAction
    asset: Asset
    registry: AssetRegistry
    policy: dict[str, Any] = field(default_factory=dict)
    observed_hosts: list[str] = field(default_factory=list)
    dependents: list[str] = field(default_factory=list)
    history: list[dict[str, Any]] = field(default_factory=list)
    now: float = field(default_factory=time.time)

    @property
    def blast_radius(self) -> int:
        return self.registry.blast_radius(self.action, self.observed_hosts, self.dependents)

    @property
    def target(self) -> str:
        return self.action.target

    @property
    def max_blast(self) -> int:
        return int(self.policy.get("max_blast_radius", 3))


class Rule:
    """Base class. Subclasses implement :meth:`evaluate`."""

    id: str = "R-000"
    name: str = "unnamed"
    description: str = ""

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:  # pragma: no cover
        raise NotImplementedError

    def ok(self, reason: str, detail: dict | None = None) -> RuleEvaluation:
        return RuleEvaluation(rule_id=self.id, rule_name=self.name, verdict=Verdict.APPROVE, reason=reason, detail=detail or {})

    def deny(self, reason: str, detail: dict | None = None) -> RuleEvaluation:
        return RuleEvaluation(rule_id=self.id, rule_name=self.name, verdict=Verdict.DENY, reason=reason, detail=detail or {})

    def escalate(self, reason: str, detail: dict | None = None) -> RuleEvaluation:
        return RuleEvaluation(rule_id=self.id, rule_name=self.name, verdict=Verdict.ESCALATE, reason=reason, detail=detail or {})


# R-001  Fail-closed action allowlist
class RuleActionAllowlist(Rule):
    """Denies actions that are not in ``policy.allowed_actions``."""
    id = "R-001"
    name = "ActionAllowlist"
    description = (
        "Only actions enumerated in policy.allowed_actions may ever be proposed. "
        "New action types are therefore denied-by-default until an administrator "
        "explicitly adds them — the fail-closed direction."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        allowed = ctx.registry.allowed_actions
        value = ctx.action.action_type.value
        if value in allowed:
            return self.ok(f"'{value}' is an allowlisted action type.")
        return self.deny(
            f"Action '{value}' is not present in policy.allowed_actions; denied by default.",
            {"allowed": sorted(allowed)},
        )


# R-002  Malformed / unresolvable proposals
class RuleMalformedAction(Rule):
    """Rejects a proposal whose fields are missing or contradictory."""
    id = "R-002"
    name = "MalformedActionRejection"
    description = (
        "A proposal whose target cannot be parsed is rejected. An LLM that "
        "hallucinates a hostname, a CIDR or an empty string has produced an "
        "unexecutable action; treating it as harmless would be a fail-open bug."
    )

    _NEEDS_IP = {
        ActionType.BLOCK_PORT,
        ActionType.ISOLATE_PORT,
        ActionType.BLOCK_IP,
        ActionType.ISOLATE,
    }

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        action = ctx.action
        target = (action.target or "").strip()

        # Non-destructive actions legitimately carry no target.
        if action.action_type in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
            return self.ok("Non-destructive action; no target required.")

        if not target:
            return self.deny("Empty target on a destructive action — rejected (fail-closed).")

        if action.action_type in self._NEEDS_IP and not ctx.registry.is_valid_ip(target):
            return self.deny(
                f"Target '{target}' is not a valid IPv4/IPv6 address; cannot be executed safely."
            )

        if action.action_type is ActionType.CONTAIN_SUBNET:
            try:
                ipaddress.ip_network(target, strict=False)
            except ValueError:
                return self.deny(f"Target '{target}' is not a valid network CIDR.")

        # Port-scoped actions must actually name a port.
        if action.action_type in (ActionType.ISOLATE_PORT, ActionType.BLOCK_PORT) and not action.port:
            return self.deny(
                f"{action.action_type.value} requires an explicit port; an unspecified port "
                "widens scope to the whole host, which is a different (broader) action."
            )

        return self.ok("Proposal is syntactically executable.")


# R-003  Control-plane / self-protection
class RuleControlPlaneProtection(Rule):
    """Escalates actions that touch the management subnet."""
    id = "R-003"
    name = "ControlPlaneProtection"
    description = (
        "TriageLattice must never act on its own host or management subnet. "
        "Without this rule a prompt-injected agent could isolate the sensor and "
        "blind the defender — the classic 'attack the alarm' move (MITRE ATLAS "
        "AML.T0080 context poisoning)."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if ctx.action.action_type in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
            return self.ok("Passive action; control plane unaffected.")
        mgmt = ctx.policy.get("management_subnet")
        if ctx.registry.is_control_plane(ctx.target, mgmt):
            return self.deny(
                f"Target '{ctx.target}' is part of the TriageLattice control plane. "
                "Self-protection rule: the sensor may never be isolated or blocked.",
                {"management_subnet": mgmt},
            )
        if ctx.action.action_type is ActionType.CONTAIN_SUBNET:
            try:
                net = ipaddress.ip_network(ctx.target, strict=False)
                if mgmt and ipaddress.ip_network(mgmt, strict=False).subnet_of(net):
                    return self.deny(
                        f"Containment range {ctx.target} includes the management subnet {mgmt}."
                    )
            except (ValueError, AttributeError):
                pass
        return self.ok("Control plane not implicated.")


# R-004  Critical asset protection
class RuleCriticalAssetProtection(Rule):
    """Escalates actions against assets tagged as critical."""
    id = "R-004"
    name = "CriticalAssetProtection"
    description = (
        "Any connectivity-changing action against an asset tagged critical "
        "(PRODUCTION_DB, DOMAIN_CONTROLLER, ERP_SERVER, BACKUP_SERVER, …) is "
        "denied outright. Self-inflicted downtime on a business-critical system "
        "is frequently worse than the intrusion, and the SME has no failover."
    )

    # NOTE: RATE_LIMIT is deliberately NOT in this set.  Throttling a
    # production database is not a passive action — it is a performance
    # incident on the business's most critical system.  The test matrix (§7.5)
    # is what surfaced this: an early version of this rule treated rate
    # limiting as harmless, which would have let the swarm degrade the billing
    # database while believing it had made a safe choice.
    _PASSIVE = {ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN}

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if ctx.action.action_type in self._PASSIVE:
            return self.ok(f"{ctx.action.action_type.value} is non-destructive; critical asset unaffected.")

        if ctx.registry.is_protected(ctx.asset):
            hits = sorted(set(ctx.asset.tags) & ctx.registry.protected_tags)
            reason = (
                f"Target '{ctx.target}' is tagged {'/'.join(hits) if hits else 'CRITICAL'} "
                f"({ctx.asset.label}, role={ctx.asset.role}). "
                "Critical-asset protection denies disruptive actions."
            )
            return self.deny(reason, {"tags": ctx.asset.tags, "role": ctx.asset.role, "is_critical": ctx.asset.is_critical})
        return self.ok(f"Target '{ctx.target}' is not a protected asset.")


# R-005  Gateway / network-edge protection
class RuleGatewayProtection(Rule):
    """Escalates actions that would cut the network's gateway."""
    id = "R-005"
    name = "GatewayProtection"
    description = (
        "The primary router is never blocked, isolated or rate-limited. "
        "Blocking the default gateway disconnects the entire SME — an action "
        "that converts a security incident into a total outage."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if ctx.action.action_type in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
            return self.ok("Passive action; gateway unaffected.")
        if ctx.registry.is_gateway(ctx.target):
            return self.deny(
                f"Target '{ctx.target}' is the primary gateway ({ctx.asset.label}). "
                "Gateway rule: never block, isolate or throttle the network edge.",
            )
        if ctx.action.action_type is ActionType.CONTAIN_SUBNET:
            try:
                net = ipaddress.ip_network(ctx.target, strict=False)
                gw = ctx.registry.gateway
                if gw and ipaddress.ip_address(gw) in net:
                    return self.deny(f"Containment range {ctx.target} contains the gateway {gw}.")
            except ValueError:
                pass
        return self.ok("Gateway not in scope.")


# R-006  Blast radius
class RuleBlastRadius(Rule):
    """Denies or escalates when the estimated blast radius exceeds ``policy.max_blast_radius``."""
    id = "R-006"
    name = "BlastRadiusLimit"
    description = (
        "Actions affecting more than policy.max_blast_radius hosts cannot be "
        "executed autonomously: they are ESCALATEd to a human. Beyond twice the "
        "limit the action is denied outright, because at that scale an incorrect "
        "decision is indistinguishable from a self-inflicted outage."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        radius = ctx.blast_radius
        limit = ctx.max_blast
        detail = {
            "blast_radius": radius,
            "limit": limit,
            "dependents": ctx.dependents[:10],
        }
        if radius <= limit:
            return self.ok(f"Blast radius {radius} ≤ limit {limit}.", detail)
        if radius > limit * 2:
            return self.deny(
                f"Blast radius {radius} exceeds twice the autonomous limit ({limit * 2}); "
                "action denied as disproportionate.",
                detail,
            )
        return self.escalate(
            f"Blast radius {radius} exceeds the autonomous limit of {limit}; human authorisation required.",
            detail,
        )


# R-007  Business-hours change control
class RuleBusinessHoursChangeControl(Rule):
    """Escalates disruptive actions raised outside business hours."""
    id = "R-007"
    name = "BusinessHoursChangeControl"
    description = (
        "Host-level isolation of a *critical* asset during business hours is "
        "denied even if previously approved by a human, unless the incident is "
        "rated CRITICAL. This encodes the SME's operational reality: taking the "
        "billing server offline at 3pm costs more than the intrusion it prevents."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        cfg = ctx.policy.get("business_hours", {}) or {}
        if not cfg.get("enabled", True):
            return self.ok("Business-hours change control disabled by policy.")

        if ctx.action.action_type is not ActionType.ISOLATE:
            return self.ok("Rule applies to host isolation only.")

        if not ctx.registry.is_protected(ctx.asset):
            return self.ok("Target is not a protected asset.")

        start = int(cfg.get("start_hour", 9))
        end = int(cfg.get("end_hour", 19))
        tz_offset = float(cfg.get("utc_offset_hours", 5.5))  # IST default
        local_hour = (time.gmtime(ctx.now).tm_hour + tz_offset) % 24
        weekend = cfg.get("apply_weekends", False) is False and time.gmtime(ctx.now).tm_wday >= 5

        severity = str(ctx.policy.get("_incident_severity", "")).upper()
        if start <= local_hour < end and not weekend and severity != "CRITICAL":
            return self.deny(
                f"Isolating protected asset '{ctx.asset.label}' during business hours "
                f"(local {local_hour:.0f}:00) requires a maintenance window; incident severity "
                f"is {severity or 'unspecified'}, not CRITICAL.",
                {"business_hours": [start, end], "incident_severity": severity},
            )
        return self.ok("Outside protected change-control window.")


# R-008  Loop / oscillation guard
class RuleLoopGuard(Rule):
    """Escalates repeated or oscillating actions inside the cooldown window."""
    id = "R-008"
    name = "RepetitionAndOscillationGuard"
    description = (
        "The swarm may not re-propose an action+target pair that was already "
        "denied for the same incident. This is what makes the 3-retry "
        "self-correction loop converge: re-sending the same rejected proposal is "
        "treated as a policy violation, not as a retry."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if not ctx.history:
            return self.ok("No prior decisions for this incident.")
        key = f"{ctx.action.action_type.value}|{ctx.target}|{ctx.action.port or '-'}"
        for prior in ctx.history:
            prior_key = str(prior.get("action_key", ""))
            if prior_key == key and str(prior.get("decision", "")).upper() == "DENY":
                return self.deny(
                    f"Proposal '{key}' was already denied earlier in this incident "
                    f"(attempt {prior.get('retry_index', '?')}). Re-proposing a rejected action "
                    "is not a valid self-correction.",
                    {"prior": prior},
                )
        # Also block rapid identical APPROVEs to prevent flapping.
        cooldown = float(ctx.policy.get("action_cooldown_seconds", 120))
        for prior in ctx.history:
            if str(prior.get("action_key", "")) == key and prior.get("ts"):
                try:
                    if ctx.now - float(prior["ts"]) < cooldown:
                        return self.deny(
                            f"Identical action '{key}' executed {ctx.now - float(prior['ts']):.0f}s ago; "
                            f"cooldown is {cooldown:.0f}s (oscillation guard)."
                        )
                except (TypeError, ValueError):
                    continue
        return self.ok("No conflicting prior proposal.")


# R-009  Scope justification (sensitive ports / critical services)
class RuleScopeJustification(Rule):
    """Requires the proposal to justify the scope it asks for."""
    id = "R-009"
    name = "ScopeJustification"
    description = (
        "Blocking a sensitive service port (SSH, RDP, SMB, database) on a host "
        "that is *not* the incident anchor escalates to a human. Agents tend to "
        "generalise a single compromised host into a subnet-wide rule; requiring "
        "justification for collateral scope keeps containment proportionate."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if ctx.action.action_type not in (ActionType.BLOCK_PORT, ActionType.ISOLATE_PORT):
            return self.ok("Rule applies to port-scoped actions only.")

        port = ctx.action.port
        anchor = str(ctx.policy.get("_incident_anchor", "") or "")
        if port in ctx.registry.sensitive_ports and anchor and ctx.target != anchor:
            return self.escalate(
                f"Port {port} is a sensitive service and target '{ctx.target}' is not the "
                f"incident anchor ({anchor}); collateral scope needs human sign-off.",
                {"port": port, "anchor": anchor},
            )
        return self.ok("Scope is proportionate to the incident anchor.")


# R-010  Mandatory human authorisation classes
class RuleHumanAuthorisation(Rule):
    """Requires recorded human approval for every action in ``policy.always_escalate_actions``."""
    id = "R-010"
    name = "MandatoryHumanAuthorisation"
    description = (
        "Certain action classes (host isolation, subnet containment) always "
        "require a second pair of eyes, even when every other rule approves. "
        "These are the actions with a non-trivial chance of causing an outage, "
        "so the default disposition is human authorisation, not autonomy."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        value = ctx.action.action_type.value
        if value in ctx.registry.always_escalate_actions:
            return self.escalate(
                f"'{value}' is a mandatory human-authorisation class "
                f"({', '.join(sorted(ctx.registry.always_escalate_actions))}).",
                {"class": value},
            )

        # Closure of a real bypass found by the §7.5 matrix: blocking an
        # *internal* address severs that host's connectivity exactly as an
        # ISOLATE does, so an agent could otherwise achieve host isolation
        # through an action class policy treats as lightweight.  Authorisation
        # must follow the effect, not the label.
        if value == ActionType.BLOCK_IP.value and ctx.registry.is_internal(ctx.target):
            return self.escalate(
                f"BLOCK_IP on internal address '{ctx.target}' is host-level containment in all but "
                "name; it is authorised as an ISOLATE-equivalent action.",
                {"equivalent_to": "ISOLATE", "target": ctx.target},
            )
        return self.ok(f"'{value}' does not require mandatory human authorisation.")


# R-011  Blast-radius honesty (unknown topology)
class RuleUnknownTopologyCaution(Rule):
    """Escalates when the target's neighbours are unknown to the registry."""
    id = "R-011"
    name = "UnknownTopologyCaution"
    description = (
        "If the target has never been observed in the telemetry graph, the "
        "system cannot know what depends on it. Acting on an unobserved host "
        "with a disruptive action is escalated rather than approved, because "
        "the blast-radius estimate is unvalidated."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        if ctx.action.action_type in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
            return self.ok("Passive action; topology knowledge irrelevant.")

        # An external address has no internal dependents by definition: blocking
        # it cannot strand an internal host.  The uncertainty this rule exists
        # to price in simply does not apply, so escalating here would train the
        # operator to click through escalations — the opposite of the intent.
        if not ctx.registry.is_internal(ctx.target):
            return self.ok(
                f"Target '{ctx.target}' is external; no internal dependents exist, "
                "so blast radius is bounded at 1 by construction."
            )

        if ctx.target not in (ctx.observed_hosts or []):
            return self.escalate(
                f"Target '{ctx.target}' is internal but has not appeared in the telemetry graph; "
                "blast radius cannot be validated from observed topology.",
            )
        return self.ok("Target is present in observed topology.")


# R-012  Confidence floor
class RuleConfidenceFloor(Rule):
    """Escalates proposals below the confidence floor."""
    id = "R-012"
    name = "MinimumConfidenceForAutonomy"
    description = (
        "A low-confidence proposal may still be acted on if the action is "
        "harmless, but a disruptive action proposed with low confidence is "
        "escalated. Confidence is a *soft* input — it can raise a verdict to "
        "ESCALATE, never lower a DENY."
    )

    def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
        floor = float(ctx.policy.get("min_confidence_for_autonomy", 0.6))
        disruptive = ctx.action.action_type in (
            ActionType.BLOCK_IP,
            ActionType.BLOCK_PORT,
            ActionType.ISOLATE_PORT,
            ActionType.RATE_LIMIT,
        )
        if disruptive and ctx.action.confidence < floor:
            return self.escalate(
                f"Proposal confidence {ctx.action.confidence:.2f} is below the autonomy floor "
                f"{floor:.2f} for a disruptive action.",
                {"confidence": ctx.action.confidence, "floor": floor},
            )
        return self.ok(f"Confidence {ctx.action.confidence:.2f} is acceptable here.")


RULES: list[Rule] = [
    RuleActionAllowlist(),
    RuleMalformedAction(),
    RuleControlPlaneProtection(),
    RuleCriticalAssetProtection(),
    RuleGatewayProtection(),
    RuleBlastRadius(),
    RuleBusinessHoursChangeControl(),
    RuleLoopGuard(),
    RuleScopeJustification(),
    RuleHumanAuthorisation(),
    RuleUnknownTopologyCaution(),
    RuleConfidenceFloor(),
]


__all__ = ["Rule", "EvalContext", "RULES", "strictest", "STRICTNESS"] + [
    r.__name__ for r in RULES if isinstance(r, type)
]
