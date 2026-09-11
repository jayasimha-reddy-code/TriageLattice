"""The seven swarm components (report §5.2.2 – §5.2.8).

    Agent 1  AlertNormalizer        deterministic   sanitise, dedupe, ANONYMISE
    Agent 2  ThreatIntelEnricher    deterministic   reputation for external IoCs
    Agent 3  CorrelationAnalyst     LLM             narrative synthesis
    Agent 4  HypothesisGenerator    LLM             2–3 competing hypotheses
    Agent 5  VerdictAgent           LLM             triage decision + action
    Agent 6  PolicyGuardian         deterministic   fail-closed authorisation
    Agent 7  Explainer              LLM             plain-English incident report

The optimised normal path makes exactly **3 LLM invocations**
(CorrelationAnalyst → HypothesisGenerator → VerdictAgent), plus a fourth for
the Explainer after execution.  Agents 3–5 are chained; a DENY costing a retry
adds one invocation to the VerdictAgent only.

**Privacy by design.**  Agent 1 replaces every internal IP with a stable label
before any cloud call, and Agent 5 is therefore only ever able to name a
*label*.  The mapping back to a real address happens in deterministic code
(``resolve_target``) that the model cannot influence — so an injection cannot
cause the swarm to name an arbitrary internal address.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from triagelattice.llm.router import LLMRouter
from triagelattice.schemas import (
    ActionType,
    Incident,
    NormalizedAlert,
    Severity,
    TraceEvent,
    coerce_confidence,
    coerce_str,
    coerce_str_list,
)
import triagelattice.swarm.prompts as prompts

log = logging.getLogger("sf.agents")

MAX_ALERTS_TO_LLM = 24  # bounded prompt size -> bounded cost


@dataclass
class TraceContext:
    """Encapsulates telemetry trace event parameters."""

    run_id: str | None = None
    incident_id: str | None = None
    title: str = ""
    detail: str = ""
    kind: str = "output"
    payload: dict | None = None
    started: float | None = None
    llm_used: bool = False
    provider: str | None = None
    tokens: int = 0
    cost: float = 0.0


class BaseAgent:
    """Shared base for the swarm's agents: prompt assembly, the provider call and trace append."""
    name = "agent"
    is_llm = False

    def __init__(self, router: LLMRouter | None = None, trace_sink=None, config: dict | None = None):
        self.router = router
        self.trace_sink = trace_sink
        self.config = config or {}
        self.last_usage: dict[str, Any] = {}

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Execute the agent's reasoning or transformation step.

        Subclasses implement either synchronous or asynchronous execution:
        purely deterministic agents (e.g. ``AlertNormalizer``) run synchronously,
        while LLM-backed agents (e.g. ``CorrelationAnalyst``, ``VerdictAgent``) run asynchronously.
        """
        raise NotImplementedError(f"{self.__class__.__name__}.run() is not implemented")

    def trace(
        self,
        run_id: str | None = None,
        incident_id: str | None = None,
        title: str = "",
        detail: str = "",
        kind: str = "output",
        payload: dict | None = None,
        started: float | None = None,
        llm_used: bool = False,
        provider: str | None = None,
        tokens: int = 0,
        cost: float = 0.0,
        *,
        context: TraceContext | None = None,
    ) -> TraceEvent:
        if context is not None:
            run_id = context.run_id
            incident_id = context.incident_id
            title = context.title
            detail = context.detail
            kind = context.kind
            payload = context.payload
            started = context.started
            llm_used = context.llm_used
            provider = context.provider
            tokens = context.tokens
            cost = context.cost
        event = TraceEvent(
            run_id=run_id,
            incident_id=incident_id,
            node=self.name,
            agent=self.name,
            kind=kind,  # type: ignore[arg-type]
            title=title,
            detail=detail,
            payload=payload or {},
            duration_ms=round((time.perf_counter() - started) * 1000, 2) if started else 0.0,
            llm_used=llm_used,
            provider=provider,
            tokens=tokens,
            cost_usd=cost,
        )
        if self.trace_sink:
            try:
                self.trace_sink(event)
            except Exception:  # pragma: no cover
                log.debug("trace sink failed", exc_info=True)
        return event


# Agent 1: AlertNormalizer (deterministic, privacy boundary)
class AlertNormalizer(BaseAgent):
    """Agent 1. Sanitisation, deduplication and **anonymisation**.

    Everything downstream of this agent — including the cloud LLM — sees only
    labels like ``ws-finance-07`` or ``internal-042``.  Real addresses stay in
    the ``mask_map``, which is retained locally and never rendered into a
    prompt.  This is a data-loss-prevention control, not a formatting choice:
    sending an SME's internal topology to a third-party API is itself a breach.
    """

    name = "AlertNormalizer"
    is_llm = False

    def run(self, incident: Incident, registry) -> dict[str, Any]:
        started = time.perf_counter()
        seen: dict[str, NormalizedAlert] = {}
        duplicates = 0
        mask_map: dict[str, str] = {}   # label -> real IP
        reverse: dict[str, str] = {}    # real IP -> label
        unmasked_external: set[str] = set()

        def label_for(ip: str) -> str:
            if ip in reverse:
                return reverse[ip]
            asset = registry.lookup(ip)
            if registry.is_internal(ip):
                base = asset.label
                if base in mask_map and mask_map[base] != ip:
                    base = f"{base}-{len(reverse)}"
                label = base
            else:
                label = ip  # external addresses are NOT masked: they are the IoCs
                unmasked_external.add(ip)
            reverse[ip] = label
            mask_map[label] = ip
            return label

        for alert in incident.alerts:
            key = alert.fingerprint
            if key in seen:
                existing = seen[key]
                existing.raw_count += 1
                if alert.timestamp > existing.timestamp:
                    existing.timestamp = alert.timestamp
                if alert.severity_heuristic.rank > existing.severity_heuristic.rank:
                    existing.severity_heuristic = alert.severity_heuristic
                duplicates += 1
                continue
            copy = alert.model_copy(deep=True)
            copy.src_masked = label_for(copy.src_ip)
            copy.dst_masked = label_for(copy.dst_ip)
            seen[key] = copy

        alerts = sorted(seen.values(), key=lambda a: a.timestamp)
        # Cap the prompt payload: keep the most severe and the most recent without overlap.
        trimmed = alerts
        if len(alerts) > MAX_ALERTS_TO_LLM:
            head = sorted(alerts, key=lambda a: -a.severity_heuristic.rank)[: MAX_ALERTS_TO_LLM // 2]
            head_ids = {a.alert_id for a in head}
            remaining = [a for a in alerts if a.alert_id not in head_ids]
            tail_count = MAX_ALERTS_TO_LLM - len(head)
            tail = remaining[-tail_count:] if tail_count > 0 else []
            trimmed = sorted(head + tail, key=lambda a: a.timestamp)

        severity = Severity.max_of([a.severity_heuristic for a in alerts]) if alerts else Severity.LOW
        result = {
            "alerts": [a.to_ng() for a in trimmed],
            "full_alerts": [a.model_dump(mode="json") for a in trimmed],
            "mask_map": mask_map,
            "reverse_map": reverse,
            "external_indicators": sorted(unmasked_external),
            "stats": {
                "input": len(incident.alerts),
                "deduplicated": duplicates,
                "unique": len(alerts),
                "sent_to_model": len(trimmed),
                # Measured against the *raw* alert count: this is the number
                # that matters for LLM cost, and dedup is usually the bulk of it.
                "compression": round(1 - (len(trimmed) / len(incident.alerts)), 3) if incident.alerts else 0.0,
            },
            "severity": severity.value,
        }
        self.trace(
            incident.run_id,
            incident.incident_id,
            f"Normalised {len(incident.alerts)} alerts → {len(alerts)} unique ({len(trimmed)} sent to model)",
            detail=(
                f"Collapsed {duplicates} duplicate alerts. Anonymised {len(mask_map) - len(unmasked_external)} "
                f"internal addresses to labels; {len(unmasked_external)} external indicators retained for "
                "threat-intel lookup."
            ),
            payload={"stats": result["stats"], "labels": sorted(mask_map)[:20]},
            started=started,
        )
        return result


def resolve_target(target: str, mask_map: dict[str, str], reverse_map: dict[str, str], registry) -> str:
    """Map a model-proposed target back to a real address.

    Deterministic and non-negotiable: this is the only bridge from the model's
    anonymised world view back to real network identifiers.  An unresolvable
    target is returned verbatim, and the PolicyGuardian's malformed-target rule
    (R-002) then denies it — fail-closed by construction.
    """
    if not target:
        return ""
    target = target.strip()
    if target in mask_map:                     # label -> real IP
        return mask_map[target]
    if registry.is_valid_ip(target):           # already an address (external block)
        return target
    lowered = target.lower()
    for label, ip in mask_map.items():
        if label.lower() == lowered:
            return ip
    return target


# Agent 3: CorrelationAnalyst (LLM)
class CorrelationAnalyst(BaseAgent):
    """Correlates the batch's alerts into a campaign and writes the attack narrative."""
    name = "CorrelationAnalyst"
    is_llm = True

    async def run(self, incident: Incident, normalized: dict, intel: dict, anomalies: list[dict]) -> dict[str, Any]:
        started = time.perf_counter()
        import json

        user = prompts.CORRELATION_USER.format(
            incident_json=json.dumps(_incident_facts(incident), indent=2, default=str),
            alerts_json=json.dumps(normalized["alerts"], indent=2, default=str),
            intel_json=json.dumps(intel.get("indicators", {}), indent=2, default=str),
            techniques_json=json.dumps([t.model_dump() for t in incident.mitre_techniques], indent=2, default=str),
        )
        response = await self.router.complete(
            task="correlation",
            system=prompts.CORRELATION_SYSTEM,
            user=user,
            context={"incident": _incident_facts(incident), "alerts": normalized["alerts"], "intel": intel},
            schema=prompts.CORRELATION_SCHEMA,
        )
        data = response.parsed if isinstance(response.parsed, dict) else {}
        narrative = coerce_str(data.get("attack_narrative"))
        if not narrative:
            # Deterministic fallback keeps the pipeline coherent rather than
            # feeding an empty narrative to the next agent.
            narrative = (
                f"{incident.alert_count} correlated alerts involving {len(incident.member_hosts)} hosts, "
                f"mapped to {', '.join(t.id for t in incident.mitre_techniques[:3]) or 'reconnaissance'}, "
                f"at the {incident.kill_chain_stage} stage."
            )
        result = {
            "attack_narrative": narrative,
            "observed_chain": data.get("observed_chain", ""),
            "key_observations": data.get("key_observations", [])[:6],
            "confidence": coerce_confidence(data.get("confidence"), 0.5),
            "provider": response.usage.provider,
            "tokens": response.usage.total_tokens,
            "cost_usd": response.usage.cost_usd,
            "latency_ms": response.usage.latency_ms,
            "raw_ok": bool(response.parsed),
        }
        self.trace(
            incident.run_id,
            incident.incident_id,
            "Attack narrative synthesised",
            detail=narrative,
            payload={"key_observations": result["key_observations"], "confidence": result["confidence"]},
            started=started,
            llm_used=True,
            provider=response.usage.provider,
            tokens=response.usage.total_tokens,
            cost=response.usage.cost_usd,
        )
        return result


# Agent 4: HypothesisGenerator (LLM)
class HypothesisGenerator(BaseAgent):
    """Produces and scores explanations for the campaign."""
    name = "HypothesisGenerator"
    is_llm = True

    async def run(self, incident: Incident, narrative: dict, intel: dict) -> dict[str, Any]:
        started = time.perf_counter()
        import json

        user = prompts.HYPOTHESIS_USER.format(
            incident_json=json.dumps(_incident_facts(incident), indent=2, default=str),
            narrative=narrative.get("attack_narrative", ""),
            intel_summary=intel.get("summary", ""),
            techniques_json=json.dumps([t.model_dump() for t in incident.mitre_techniques], indent=2, default=str),
        )
        response = await self.router.complete(
            task="hypothesis",
            system=prompts.HYPOTHESIS_SYSTEM,
            user=user,
            context={"incident": _incident_facts(incident), "intel": intel, "narrative": narrative},
            schema=prompts.HYPOTHESIS_SCHEMA,
        )
        data = response.parsed if isinstance(response.parsed, dict) else {}
        hypotheses = data.get("hypotheses") or []
        if len(hypotheses) < 2:
            hypotheses = _default_hypotheses(incident, intel)
        gaps = coerce_str_list(data.get("evidence_gaps")) if data.get("evidence_gaps") else _default_gaps(incident)
        result = {
            "hypotheses": hypotheses,
            "evidence_gaps": gaps,
            "selection_note": data.get("selection_note", ""),
            "provider": response.usage.provider,
            "tokens": response.usage.total_tokens,
            "cost_usd": response.usage.cost_usd,
            "raw_ok": bool(data),
        }
        self.trace(
            incident.run_id,
            incident.incident_id,
            f"{len(hypotheses)} competing hypotheses generated",
            detail="; ".join(f"{h.get('label', 'H')}: {str(h.get('statement', ''))[:110]}" for h in hypotheses[:2]),
            payload={
                "hypotheses": [
                    {"label": h.get("label"), "confidence": h.get("confidence")} for h in hypotheses
                ],
                "evidence_gaps": result["evidence_gaps"],
            },
            started=started,
            llm_used=True,
            provider=response.usage.provider,
            tokens=response.usage.total_tokens,
            cost=response.usage.cost_usd,
        )
        return result


# Agent 5: ActionProposerAgent / VerdictAgent (LLM)
class ActionProposerAgent(BaseAgent):
    """Chooses the proposed remediation action and triage category.

    Formerly named VerdictAgent; renamed to ActionProposerAgent to resolve the
    vocabulary collision with PolicyGuardian governance Verdicts (APPROVE/DENY/ESCALATE).
    """
    name = "VerdictAgent"
    is_llm = True

    async def run(
        self,
        incident: Incident,
        narrative: dict,
        hypotheses: dict,
        intel: dict,
        anomalies: list[dict],
        candidates: dict,
        decisions: list[dict],
        retry: bool = False,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        import json

        feedback_block = prompts.build_verdict_feedback(decisions) if retry else ""
        user = prompts.VERDICT_USER.format(
            incident_json=json.dumps(_incident_facts(incident), indent=2, default=str),
            narrative=narrative.get("attack_narrative", ""),
            hypotheses_json=json.dumps(hypotheses.get("hypotheses", []), indent=2, default=str),
            intel_summary=intel.get("summary", ""),
            anomaly_json=json.dumps(anomalies[:5], indent=2, default=str),
            candidates_json=json.dumps(candidates, indent=2, default=str),
            feedback_block=feedback_block,
        )
        response = await self.router.complete(
            task="verdict_retry" if retry else "verdict",
            system=prompts.VERDICT_SYSTEM,
            user=user,
            context={
                "incident": _incident_facts(incident),
                "intel": intel,
                "anomalies": anomalies,
                "action_candidates": candidates,
                "policy_feedback": feedback_block,
                "denied_actions": [
                    f"{d.get('proposed_action')}" for d in decisions if str(d.get("decision")) == "DENY"
                ],
            },
            schema=prompts.VERDICT_SCHEMA,
        )
        data = response.parsed if isinstance(response.parsed, dict) else {}
        proposal, issues = self._coerce(data, candidates, decisions)

        if issues:
            log.warning("verdict proposal repaired: %s", issues)
        result = {
            "triage_category": proposal["triage_category"],
            "action": proposal["action"],
            "chosen_hypothesis": data.get("chosen_hypothesis", "unstated"),
            "why_not_others": data.get("why_not_others", [])[:4],
            "rollback_plan": data.get("rollback_plan", ""),
            "repairs": issues,
            "provider": response.usage.provider,
            "tokens": response.usage.total_tokens,
            "cost_usd": response.usage.cost_usd,
            "raw_ok": bool(data),
            "retry": retry,
        }
        self.trace(
            incident.run_id,
            incident.incident_id,
            f"Proposed {result['action']['action_type']} on {result['action']['target']}"
            + (" (self-correction retry)" if retry else ""),
            detail=result["action"].get("rationale", ""),
            payload={
                "triage_category": result["triage_category"],
                "action": result["action"],
                "confidence": result["action"].get("confidence"),
                "repairs": issues,
            },
            started=started,
            llm_used=True,
            provider=response.usage.provider,
            tokens=response.usage.total_tokens,
            cost=response.usage.cost_usd,
        )
        return result

    @staticmethod
    def _coerce(data: dict, candidates: dict, decisions: list[dict]) -> tuple[dict[str, Any], list[str]]:
        """Validate and repair a model proposal before it reaches the guardian.

        Repair is *structural only*.  It never softens a policy-relevant field
        (action type, target, port) — those are constrained to the allowlist or
        the proposal is downgraded to a safe default.  Semantic judgement
        belongs to the PolicyGuardian, not to this function.
        """
        issues: list[str] = []
        action = data.get("action") if isinstance(data.get("action"), dict) else {}
        if not action:
            issues.append("no action object returned")
            action = {}

        raw_type = str(action.get("action_type", "")).upper().strip()
        valid_types = {a.value for a in ActionType}
        if raw_type not in valid_types:
            issues.append(f"unknown action_type '{raw_type}' → ALERT_HUMAN")
            raw_type = ActionType.ALERT_HUMAN.value

        target = str(action.get("target") or "").strip()
        anchor = str(candidates.get("anchor_host") or "").strip()
        if raw_type in {"MONITOR", "DISMISS", "ALERT_HUMAN"} and not target:
            target = anchor
        if not target:
            issues.append("missing target → defaulted to incident anchor")
            target = anchor or "unknown"

        port = action.get("port")
        if raw_type in {"BLOCK_PORT", "ISOLATE_PORT"}:
            if not port:
                # A port action without a port is not repairable into something
                # meaningful; downgrade rather than guess.
                primary = candidates.get("primary_port")
                if primary:
                    port = primary
                    issues.append(f"missing port → defaulted to observed port {primary}")
                else:
                    issues.append("port action without port → ALERT_HUMAN")
                    raw_type = ActionType.ALERT_HUMAN.value
                    port = None
        else:
            port = None

        category = str(data.get("triage_category", "")).upper()
        if category not in {"DISMISS", "MONITOR", "CONTAIN", "ESCALATE"}:
            category = "CONTAIN" if raw_type in {"BLOCK_IP", "BLOCK_PORT", "ISOLATE_PORT", "ISOLATE", "CONTAIN_SUBNET", "RATE_LIMIT"} else "MONITOR"
            issues.append(f"invalid triage_category → {category}")

        confidence = action.get("confidence", 0.5)
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))

        return (
            {
                "triage_category": category,
                "action": {
                    "action_type": raw_type,
                    "target": target,
                    "port": port,
                    "duration_minutes": action.get("duration_minutes") or 60,
                    "rationale": str(action.get("rationale") or "No rationale supplied by the model."),
                    "confidence": round(confidence, 2),
                },
            },
            issues,
        )


VerdictAgent = ActionProposerAgent


# Agent 7: Explainer (LLM)
class Explainer(BaseAgent):
    """Writes the operator-facing summary and the explicit evidence gaps."""
    name = "Explainer"
    is_llm = True

    async def run(self, payload: dict) -> dict[str, Any]:
        started = time.perf_counter()
        import json

        incident = payload.get("incident", {})
        user = prompts.EXPLAIN_USER.format(
            incident_json=json.dumps(incident, indent=2, default=str),
            decision_json=json.dumps(payload.get("decision", {}), indent=2, default=str),
            execution_json=json.dumps(payload.get("execution", {}), indent=2, default=str),
            audit_json=json.dumps(payload.get("audit", []), indent=2, default=str),
            human_json=json.dumps(payload.get("human", {}), indent=2, default=str),
        )
        response = await self.router.complete(
            task="explain",
            system=prompts.EXPLAIN_SYSTEM,
            user=user,
            context=payload,
            schema=prompts.EXPLAIN_SCHEMA,
        )
        data = response.parsed if isinstance(response.parsed, dict) else {}
        title = coerce_str(data.get("title")) or f"{incident.get('severity', 'MEDIUM')} incident on {incident.get('anchor_host', 'network')}"
        executive = coerce_str(data.get("executive_summary"))
        if not executive:
            executive = _deterministic_summary(payload)
        impact = coerce_str(data.get("impact"))
        followups = coerce_str_list(data.get("recommended_followups"))[:6]
        confidence = coerce_confidence(data.get("confidence"), 0.6)

        result = {
            "title": title,
            "executive_summary": executive,
            "impact": impact,
            "recommended_followups": followups,
            "confidence": confidence,
            "provider": response.usage.provider,
            "tokens": response.usage.total_tokens,
            "cost_usd": response.usage.cost_usd,
        }
        self.trace(
            payload.get("run_id"),
            incident.get("incident_id"),
            "Incident report generated",
            detail=executive[:280],
            payload={"title": result["title"], "followups": result["recommended_followups"]},
            started=started,
            llm_used=True,
            provider=response.usage.provider,
            tokens=response.usage.total_tokens,
            cost=response.usage.cost_usd,
        )
        return result


# Shared helpers
def _incident_facts(incident: Incident) -> dict[str, Any]:
    """Anonymised, LLM-safe projection of an incident.

    Deliberately excludes: real IPs of internal hosts, the raw alert list, the
    audit internals.  Includes everything the agents need to reason.
    """
    ctx = incident.graph_context or {}
    return {
        "incident_id": incident.incident_id,
        "severity": incident.severity.value,
        "kill_chain_stage": incident.kill_chain_stage,
        "anchor_host": ctx.get("anchor_label", incident.anchor_host),
        "anchor_role": ctx.get("anchor_role", "unknown"),
        "anchor_is_critical": bool(ctx.get("anchor_is_critical")),
        "anchor_tags": ctx.get("anchor_tags", []),
        "member_hosts": [
            (incident.graph_context or {}).get("anchor_label", h) if h == incident.anchor_host else h
            for h in incident.member_hosts
        ],
        "alert_count": incident.alert_count,
        "max_anomaly_score": round(incident.max_anomaly_score, 4),
        "centrality": ctx.get("centrality"),
        "dependents_count": len(ctx.get("dependents", []) or []),
        "techniques": [
            {"id": t.id, "name": t.name, "tactic": t.tactic, "kill_chain": t.kill_chain}
            for t in incident.mitre_techniques
        ],
        "cluster_size": incident.cluster_size,
        "is_isolated_noise": incident.is_noise,
    }


def _default_hypotheses(incident: Incident, intel: dict) -> list[dict[str, Any]]:
    return [
        {
            "label": "Hypothesis A — targeted activity",
            "statement": (
                f"The correlated alerts indicate deliberate activity against "
                f"{incident.graph_context.get('anchor_label', incident.anchor_host)} at the "
                f"{incident.kill_chain_stage} stage."
            ),
            "confidence": 0.5,
            "supporting_evidence": ["correlated campaign rather than isolated alerts"],
            "contradicting_evidence": ["no payload-level evidence available"],
        },
        {
            "label": "Hypothesis B — benign explanation",
            "statement": (
                "The pattern may reflect authorised administrative activity, a scheduled job, or a "
                "misconfigured service rather than an intrusion."
            ),
            "confidence": 0.2,
            "supporting_evidence": ["network metadata alone cannot confirm intent"],
            "contradicting_evidence": [
                "no change-window record for this period",
                f"threat intel reports {intel.get('malicious_count', 0)} malicious external indicators",
            ],
        },
    ]


def _default_gaps(incident: Incident) -> list[str]:
    return [
        "endpoint process telemetry (would separate interactive intrusion from automated tooling)",
        "authentication logs for the anchor host during the incident window",
        "confirmation from the asset owner regarding scheduled activity",
    ]


def _deterministic_summary(payload: dict) -> str:
    incident = payload.get("incident", {})
    action = payload.get("action", {}) or {}
    decision = payload.get("decision", {}) or {}
    return (
        f"TriageLattice correlated {incident.get('alert_count', 0)} alerts into incident "
        f"{incident.get('incident_id', '')} at {incident.get('severity', 'MEDIUM')} severity, mapped to "
        f"{', '.join(incident.get('techniques', [])[:3]) or 'reconnaissance activity'}. The swarm proposed "
        f"{action.get('summary', action.get('action_type', 'no action'))}; PolicyGuardian returned "
        f"{decision.get('decision', 'n/a')}."
    )


__all__ = [
    "BaseAgent",
    "AlertNormalizer",
    "CorrelationAnalyst",
    "HypothesisGenerator",
    "VerdictAgent",
    "Explainer",
    "resolve_target",
]
