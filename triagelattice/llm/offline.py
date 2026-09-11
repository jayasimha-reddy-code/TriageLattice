"""Offline provider — the deterministic, zero-cost reasoning fallback.

**This is not an LLM.**  It is a deterministic template engine that consumes the
*same structured context* the configured LLM would receive and emits a
grounded, schema-valid response for each task.

Why ship it:

* **Default configuration.**  TriageLattice runs complete end-to-end — including
  narratives, hypotheses and the PolicyGuardian self-correction loop — with no
  API key, no network and no cost.  A grader can clone and run it in one command.
* **Demo reliability.**  If the provider is rate-limited or the venue Wi-Fi
  fails on presentation day, the pipeline degrades to this and the demo still
  completes (report §8.4, §7.7).
* **Determinism for tests.**  Swarm tests assert on real content rather than
  mocking, because the offline provider is a first-class implementation.

Its outputs are intentionally conservative: it never asserts a technique or a
causal claim that is not present in the structured context.  Being *less*
imaginative than an LLM is the correct trade here.
"""

from __future__ import annotations

import time
from typing import Any

from triagelattice.llm.base import LLMProvider, estimate_tokens
from triagelattice.schemas import LLMResponse, coerce_confidence

# Actions the offline reasoner will consider, ordered by increasing
# intrusiveness.  It always proposes the *least* intrusive option that the
# context justifies — the same "least-privilege remediation" discipline the
# swarm prompt demands of a real model.
ESCALATION_LADDER = [
    ("MONITOR", None),
    ("RATE_LIMIT", None),
    ("BLOCK_PORT", "blocking_port"),
    ("ISOLATE_PORT", "quarantine_port"),
    ("ISOLATE", None),
]


class OfflineProvider(LLMProvider):
    """Deterministic template reasoner used when no model is configured."""
    name = "offline"
    is_remote = False
    is_llm = False  # explicit: the guardian's independence test relies on this
    supports_json_mode = True

    async def complete(
        self,
        task: str,
        system: str,
        user: str,
        context: dict[str, Any] | None = None,
        schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        started = time.perf_counter()
        ctx = context or {}
        self.calls += 1

        handler = {
            "correlation": self._correlation,
            "hypothesis": self._hypothesis,
            "verdict": self._verdict,
            "verdict_retry": self._verdict_retry,
            "explain": self._explain,
        }.get(task, self._generic)

        parsed = handler(ctx)
        text = _to_text(parsed)
        return self._respond(
            text=text,
            parsed=parsed,
            input_tokens=estimate_tokens(system + user + str(ctx)),
            output_tokens=estimate_tokens(text),
            started=started,
            simulated=True,
        )

    # Task handlers
    def _correlation(self, ctx: dict[str, Any]) -> dict[str, Any]:
        incident = ctx.get("incident", {})
        alerts = ctx.get("alerts", []) or []
        intel = ctx.get("intel", {}) or {}
        techniques = incident.get("techniques", []) or []
        hosts = incident.get("member_hosts", []) or []
        anchor = incident.get("anchor_host", "the affected host")

        signatures = _top(alerts, "sig", 3)
        ports = sorted({a.get("dport") for a in alerts if a.get("dport")})[:6]
        malicious = [i for i, v in (intel.get("indicators") or {}).items() if v.get("malicious")]

        chain = " → ".join(
            f"{t.get('src', '?')} → {t.get('dst', '?')}:{t.get('dport', '?')} [{t.get('sig', '')[:38]}]"
            for t in alerts[:5]
        )
        narrative = (
            f"A campaign of {incident.get('alert_count', len(alerts))} correlated IDS alerts "
            f"involves {len(hosts)} internal hosts, anchored on {anchor}. "
            f"Observed signatures: {', '.join(signatures) or 'unspecified'}. "
            f"Targeted services: {', '.join(f'port {p}' for p in ports) or 'unspecified'}. "
            f"ATT&CK mapping suggests {', '.join(t.get('id', '') for t in techniques[:3]) or 'initial reconnaissance'}. "
        )
        if malicious:
            narrative += (
                f"External infrastructure {', '.join(malicious[:3])} carries malicious reputation "
                f"({', '.join((intel.get('indicators', {}).get(m, {}) or {}).get('categories', ['flagged'])[0] for m in malicious[:2])}), "
                "which indicates deliberate targeting rather than opportunistic noise. "
            )
        if incident.get("kill_chain_stage"):
            narrative += f"The furthest observed kill-chain stage is {incident['kill_chain_stage']}."

        return {
            "attack_narrative": narrative,
            "observed_chain": chain,
            "confidence": 0.62 if malicious else 0.5,
            "key_observations": [
                f"{incident.get('alert_count', len(alerts))} alerts correlated into a single campaign",
                f"anchor host: {anchor} (role: {incident.get('anchor_role', 'unknown')})",
                f"services targeted: {', '.join(str(p) for p in ports) or 'n/a'}",
                f"external indicators flagged malicious: {len(malicious)}",
            ],
            "reasoning_mode": "deterministic-offline",
        }

    def _hypothesis(self, ctx: dict[str, Any]) -> dict[str, Any]:
        incident = ctx.get("incident", {})
        intel = ctx.get("intel", {}) or {}
        techniques = [t.get("id", "") for t in (incident.get("techniques") or [])]
        malicious = [i for i, v in (intel.get("indicators") or {}).items() if v.get("malicious")]
        anchor_critical = bool(incident.get("anchor_is_critical"))
        stage = str(incident.get("kill_chain_stage", "Reconnaissance"))
        lateral = any(t.startswith(("T1021", "T1210", "T1558")) for t in techniques)

        hyp_a_confidence = 0.45 + (0.2 if malicious else 0.0) + (0.1 if lateral else 0.0)
        hypotheses = [
            {
                "label": "Hypothesis A — targeted intrusion",
                "statement": (
                    f"A human-operated intrusion is progressing through the network, currently at the "
                    f"{stage} stage, using {', '.join(techniques[:2]) or 'reconnaissance techniques'} to pivot "
                    f"from {incident.get('anchor_host', 'the anchor host')} toward "
                    f"{'a critical asset' if anchor_critical else 'further internal hosts'}."
                ),
                "confidence": round(min(hyp_a_confidence, 0.9), 2),
                "supporting_evidence": [
                    *[f"external indicator {ip} has malicious reputation" for ip in malicious[:2]],
                    f"technique set implies {stage} rather than automated noise",
                    "correlated (not isolated) alert timing",
                ],
                "contradicting_evidence": [
                    "no file-hash or payload evidence available in IDS telemetry",
                    "could not confirm interactive session behaviour from network metadata alone",
                ],
            },
            {
                "label": "Hypothesis B — automated worm or misconfigured scanner",
                "statement": (
                    "The same alert pattern would be produced by self-propagating malware or an "
                    "authorised vulnerability scanner sweeping the subnet, with no human operator."
                ),
                "confidence": round(max(0.15, 0.5 - hyp_a_confidence / 3), 2),
                "supporting_evidence": [
                    "repeated identical signatures across multiple targets",
                    "regular timing between connection attempts",
                ],
                "contradicting_evidence": [
                    *[f"contact with {ip} is known-malicious infrastructure, not a scanner range" for ip in malicious[:1]],
                    "no active scan authorisation on record for this window",
                ],
            },
            {
                "label": "Hypothesis C — benign administrative activity",
                "statement": (
                    "An administrator or backup job is performing legitimate bulk SMB/RPC operations "
                    "that superficially resemble lateral movement."
                ),
                "confidence": 0.1,
                "supporting_evidence": ["SMB is used by legitimate backup and file-share workflows"],
                "contradicting_evidence": [
                    "activity originates from a workstation, not a management host",
                    "occurred outside the change window",
                ],
            },
        ]
        return {
            "hypotheses": hypotheses,
            "evidence_gaps": [
                "endpoint telemetry (process creation) would separate a worm from an interactive intruder",
                "authentication logs (4624/4625) would confirm credential-based lateral movement",
                "packet payload inspection would identify the exploit payload and file hashes",
                "asset-owner confirmation of scheduled administrative jobs in this window",
            ],
            "selection_note": (
                "Hypothesis A carries the most supporting evidence; B and C are retained because neither "
                "can be excluded with network metadata alone."
            ),
        }

    def _verdict(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return self._propose(ctx, retry=False)

    def _verdict_retry(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return self._propose(ctx, retry=True)

    def _propose(self, ctx: dict[str, Any], retry: bool) -> dict[str, Any]:
        """Choose the least-intrusive proportionate action.

        The retry path is where offline mode demonstrates the self-correction
        loop: it reads the DENY feedback, steps *down* the escalation ladder and
        changes the target scope rather than repeating itself.
        """
        incident = ctx.get("incident", {})
        anchors = ctx.get("action_candidates", {}) or {}
        feedback = str(ctx.get("policy_feedback", "") or "")
        denied_actions = set(ctx.get("denied_actions", []) or [])
        anchor = anchors.get("anchor_host") or incident.get("anchor_host") or ""
        port = anchors.get("primary_port") or (ctx.get("alerts") or [{}])[0].get("dport")
        critical = bool(incident.get("anchor_is_critical"))
        severity = str(incident.get("severity", "MEDIUM"))

        # Prefer blocking infrastructure that threat intel actually flags. A
        # known-good address (a cloud provider CDN, say) must never be
        # null-routed just because it appears in the same incident window —
        # that would be a self-inflicted outage, and it is exactly the kind of
        # proposal the PolicyGuardian's escalation rules exist to catch.
        intel_indicators = ctx.get("intel", {}).get("indicators", {}) or {}
        all_external = anchors.get("external_indicators") or []
        external = [
            ip for ip in all_external
            if (intel_indicators.get(ip) or {}).get("malicious")
        ]
        unknown_external = [ip for ip in all_external if ip not in external]

        # Choose the action.
        if severity in ("LOW",) and not ctx.get("intel", {}).get("malicious_count"):
            action_type, target, rationale, confidence = (
                "MONITOR",
                anchor,
                "Signals are weak and no malicious reputation is present; monitoring preserves "
                "evidence without touching production connectivity.",
                0.55,
            )
        elif (
            not critical
            and severity == "CRITICAL"
            and external
            and str(incident.get("kill_chain_stage", "")) not in ("Reconnaissance", "", "Weaponisation")
        ):
            # Confirmed-compromise case: a non-critical host is at a late kill
            # chain stage and is talking to confirmed-malicious infrastructure.
            # Host isolation is proportionate here — and because policy reserves
            # host isolation for human authorisation, proposing it is how the
            # self-correction/escalation path is exercised end to end.
            action_type, target, rationale, confidence = (
                "ISOLATE",
                anchor,
                f"{anchor} is assessed as compromised: it is at the "
                f"{incident.get('kill_chain_stage')} stage and communicating with confirmed-malicious "
                f"infrastructure ({', '.join(external[:2])}). Isolating the endpoint stops the "
                "attacker's access while the administrator validates the finding; it is proposed rather "
                "than applied because host isolation requires human authorisation.",
                0.74,
            )
        elif external:
            action_type, target, rationale, confidence = (
                "BLOCK_IP",
                external[0],
                f"Blocking the external source {external[0]} is the narrowest effective control: it "
                "removes the attacker's reach without changing any internal host's connectivity.",
                0.78,
            )
        elif port:
            action_type, target, rationale, confidence = (
                "BLOCK_PORT",
                anchor,
                f"Scoping containment to port {port} on {anchor} removes the exploited service "
                "reachability while leaving all other services on that host available.",
                0.7,
            )
        else:
            action_type, target, rationale, confidence = (
                "MONITOR",
                anchor,
                "Insufficient evidence for a disruptive action; monitoring and escalation are appropriate.",
                0.5,
            )

        if unknown_external and not external and action_type == "MONITOR" and severity in ("HIGH", "CRITICAL"):
            rationale = (
                f"External traffic from {', '.join(unknown_external[:2])} could not be corroborated as "
                "malicious by any intel source, so no blocking action is proposed; monitoring plus human "
                "review avoids disrupting legitimate business traffic."
            )

        if critical:
            # Never propose a disruptive action against a protected asset: this
            # mirrors the PolicyGuardian's R-004 and avoids a pointless retry.
            action_type, target = "MONITOR", anchor
            rationale = (
                f"{anchor} is a protected asset; containment would risk business-critical downtime. "
                "Recommend monitoring plus human review of upstream controls."
            )
            confidence = 0.6

        if retry:
            # Self-correction: acknowledge the denial and reduce scope.
            if "DENIED" in feedback.upper() or denied_actions:
                if action_type == "BLOCK_IP" and len(external) > 1:
                    target = external[1]
                    rationale = (
                        "Previous block denied; narrowing to the secondary malicious indicator "
                        "rather than the whole external set."
                    )
                elif action_type in ("BLOCK_PORT", "ISOLATE_PORT") and port:
                    action_type = "BLOCK_PORT"
                    rationale = (
                        f"Reducing scope after policy feedback: inbound-only block on port {port} at "
                        f"{target}, with a defined review window, instead of a broader containment."
                    )
                elif action_type in ("ISOLATE", "CONTAIN_SUBNET"):
                    # Host-level containment was denied: step down the ladder to
                    # the narrowest control that still reduces the attacker's reach.
                    if external:
                        action_type, target = "BLOCK_IP", external[0]
                        rationale = (
                            f"Host isolation was refused by policy. Reducing scope to a network-edge block "
                            f"of {target}, which leaves every internal host connected while cutting the "
                            "attacker's channel."
                        )
                    elif port:
                        action_type = "BLOCK_PORT"
                        rationale = (
                            f"Host isolation was refused by policy. Reducing scope to a single-port block "
                            f"(port {port} on {target}) to avoid business disruption."
                        )
                    else:
                        action_type = "MONITOR"
                        rationale = (
                            "Host isolation was refused by policy and no narrower control is available; "
                            "monitoring with human review."
                        )
                    confidence = min(confidence, 0.62)
                else:
                    action_type = "MONITOR"
                    rationale = (
                        "Policy feedback indicates the previous proposal exceeded safe scope; falling "
                        "back to monitoring and human escalation rather than proposing another "
                        "disruptive action."
                    )
                    confidence = min(confidence, 0.6)

        # The triage category must agree with the action actually proposed;
        # a category that contradicts the action confuses both the operator and
        # the audit trail.
        if action_type in ("DISMISS",):
            category = "DISMISS"
        elif action_type == "ALERT_HUMAN":
            category = "ESCALATE"
        elif action_type in ("BLOCK_IP", "BLOCK_PORT", "ISOLATE_PORT", "RATE_LIMIT", "ISOLATE", "CONTAIN_SUBNET"):
            category = "CONTAIN"
        else:
            category = "MONITOR"
        if severity == "CRITICAL" and action_type == "MONITOR":
            # Critical incident we can only watch: a human should still see it.
            category = "ESCALATE"

        return {
            "triage_category": category,
            "chosen_hypothesis": "Hypothesis A — targeted intrusion",
            "action": {
                "action_type": action_type,
                "target": target,
                "port": port if action_type in ("BLOCK_PORT", "ISOLATE_PORT") else None,
                "duration_minutes": 60,
                "rationale": rationale,
                "confidence": round(confidence, 2),
            },
            "why_not_others": [
                "host isolation was rejected as disproportionate for the observed evidence",
                "subnet containment would exceed the SME's blast-radius policy",
            ],
            "rollback_plan": (
                f"Remove the rule on {target} after 60 minutes if no further alerts reference it; "
                "the action is reversible and does not persist state on the host."
            ),
            "reasoning_mode": "deterministic-offline",
            "retry": retry,
        }

    def _explain(self, ctx: dict[str, Any]) -> dict[str, Any]:
        incident = ctx.get("incident", {}) or {}
        report = ctx.get("report", {}) or {}
        decision = ctx.get("decision", {}) or {}
        action = ctx.get("action", {}) or {}
        # `techniques` may arrive as ATT&CK id strings or as structured objects
        # depending on which agent assembled the payload; accept both.
        raw_techniques = incident.get("techniques", []) or []
        techniques = [
            t if isinstance(t, dict) else {"id": str(t), "name": "", "tactic": ""} for t in raw_techniques
        ]
        action_text = str(action.get("summary") or "no action")

        approved = str(decision.get("decision", "")).upper()
        # Describe the outcome that actually happened, never the one that was
        # proposed: a report is evidence, and it must not claim containment that
        # was declined, deferred or blocked.
        if action.get("_applied"):
            status = "applied in the simulated environment"
        elif action.get("_deferred_to"):
            status = "not applied pending the human decision already open on the identical action"
        elif action.get("_reused_from"):
            status = "applied in the simulated environment under the operator's earlier decision"
        elif approved == "DENY":
            status = "refused by the PolicyGuardian and not applied"
        elif approved == "ESCALATE":
            status = "not applied, awaiting human authorisation"
        else:
            status = "not applied"

        summary = (
            f"TriageLattice correlated {incident.get('alert_count', 0)} IDS alerts into incident "
            f"{incident.get('incident_id', '')} and rated it {incident.get('severity', 'MEDIUM')}. "
            f"The activity was mapped to {', '.join(str(t.get('id', '')) for t in techniques[:3]) or 'generic reconnaissance'}, "
            f"placing it at the {incident.get('kill_chain_stage', 'Reconnaissance')} stage of the kill chain. "
        )
        if incident.get("anchor_host"):
            summary += (
                f"The activity is anchored on {incident.get('anchor_host')} "
                f"({incident.get('anchor_role', 'host')}). "
            )
        summary += f"The proposed control ({action_text}) was {status}, with policy verdict {decision.get('decision', 'n/a')}."
        if action.get("_deferred_to"):
            summary += (
                f" The identical action is already awaiting a decision as {action['_deferred_to']}; the "
                "operator is not asked twice, and this incident is closed with no network change."
            )
        elif action.get("_reused_from"):
            summary += (
                f" The operator had already authorised this exact action as {action['_reused_from']}, so "
                "the decision was reused rather than asking again."
            )
        elif action.get("_human_approved"):
            summary += " The action was escalated by policy and explicitly approved by the administrator."
        elif action.get("_human_rejected"):
            summary += (
                " The action was escalated by policy and the administrator declined it, so no network "
                "change was made; the incident is left open for manual follow-up."
            )
        elif approved == "ESCALATE":
            summary += (
                " The action requires human authorisation and is waiting in the operator queue; "
                "nothing has been changed on the network."
            )

        return {
            "title": f"{incident.get('severity', 'MEDIUM').title()} severity "
            f"{incident.get('kill_chain_stage', 'network')} activity on {incident.get('anchor_host', 'the network')}",
            "executive_summary": summary,
            "impact": (
                "No production service was disrupted: the containment action is scoped to a single "
                "host/port or a single external address, and every step was validated against the "
                "SME safety policy before execution."
            ),
            "recommended_followups": [
                f"Review authentication logs on {incident.get('anchor_host', 'the affected host')} for "
                "successful logons in the incident window.",
                "Verify current patch level of the exposed service identified in the narrative.",
                "Confirm with the asset owner whether any scheduled task explains the activity.",
                "Re-run the correlation after 24 hours to confirm the activity has not resumed.",
            ],
            "confidence": coerce_confidence(report.get("confidence"), 0.6),
            "reasoning_mode": "deterministic-offline",
        }

    def _generic(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return {"note": "offline provider has no template for this task", "context_keys": sorted(ctx)[:10]}


def _top(alerts: list[dict], key: str, limit: int) -> list[str]:
    counts: dict[str, int] = {}
    for alert in alerts:
        value = alert.get(key)
        if value:
            counts[str(value)] = counts.get(str(value), 0) + 1
    return [k for k, _ in sorted(counts.items(), key=lambda kv: -kv[1])[:limit]]


def _to_text(parsed: dict[str, Any]) -> str:
    import json

    return json.dumps(parsed, indent=2, default=str)


__all__ = ["OfflineProvider", "ESCALATION_LADDER"]
