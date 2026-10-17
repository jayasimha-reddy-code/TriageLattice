"""Subsystem 2 tests — swarm, self-correction loop, HITL, provider portability.

Named requirements covered here:
    FR8  self-correction after a DENY, capped at 3 retries
    FR9  human-in-the-loop escalation with persistent state
    NFR7 provider portability is configuration-only
    NFR2 budget ceiling degrades instead of overspending
"""

from __future__ import annotations

import json

import pytest

from triagelattice.governance.executor import SafeActionExecutor, SimulatedTopology
from triagelattice.intel.cache import IntelCache
from triagelattice.intel.enricher import ThreatIntelEnricher, is_internal
from triagelattice.llm.base import extract_json
from triagelattice.llm.budget import BudgetExceeded, BudgetTracker
from triagelattice.llm.offline import OfflineProvider
from triagelattice.llm.router import LLMRouter, build_provider
from triagelattice.schemas import (
    LLMResponse,
    LLMUsage,
    Incident,
    MitreTechnique,
    NormalizedAlert,
    Severity,
    utcnow,
)
from triagelattice.storage import Database
from triagelattice.swarm.agents import AlertNormalizer, VerdictAgent, resolve_target
from triagelattice.swarm.orchestrator import LANGGRAPH_AVAILABLE


def make_incident(anchor="192.168.1.50", severity=Severity.CRITICAL, stage="Command & Control",
                  techniques=("T1071.001",)) -> Incident:
    alerts = [
        NormalizedAlert(
            timestamp=utcnow(), src_ip=anchor, dst_ip="193.32.162.91", dst_port=443,
            signature_id=2014218, signature_msg="ET MALWARE Cobalt Strike Malleable C2 Beacon Profile",
            category="A Network Trojan was detected", severity_heuristic=Severity.HIGH,
        )
        for _ in range(6)
    ]
    return Incident(
        incident_id="INC-TEST-001",
        run_id="run-test-001",
        severity=severity,
        anchor_host=anchor,
        member_hosts=[anchor],
        alert_count=len(alerts),
        max_anomaly_score=0.93,
        mitre_techniques=[MitreTechnique(id=t, name="Test technique", tactic="Command and Control",
                                         kill_chain=stage, weight=0.95) for t in techniques],
        kill_chain_stage=stage,
        alerts=alerts,
        graph_context={
            "anchor": anchor, "anchor_label": "ws-finance-07", "anchor_role": "workstation",
            "anchor_is_critical": False, "anchor_tags": ["FINANCE"],
            "dependents": ["192.168.1.10", "192.168.1.12", "192.168.1.51", "192.168.1.52"],
            "observed_hosts": [anchor, "192.168.1.10", "193.32.162.91"],
        },
    )


# Offline provider (the default, zero-cost reasoning path)
def test_offline_provider_is_not_an_llm():
    provider = OfflineProvider({})
    assert provider.is_llm is False
    assert provider.is_remote is False


@pytest.mark.asyncio
async def test_offline_provider_answers_every_task_with_valid_json():
    provider = OfflineProvider({})
    context = {
        "incident": {"alert_count": 6, "severity": "CRITICAL", "anchor_host": "ws-finance-07",
                     "anchor_role": "workstation", "anchor_is_critical": False,
                     "kill_chain_stage": "Command & Control",
                     "techniques": [{"id": "T1071.001", "name": "App Layer Protocol"}]},
        "alerts": [{"src": "ws-finance-07", "dst": "193.32.162.91", "dport": 443,
                    "sig": "ET MALWARE Cobalt Strike Beacon", "sev": "HIGH", "n": 6}],
        "intel": {"indicators": {"193.32.162.91": {"malicious": True, "categories": ["c2"]}},
                  "malicious_count": 1, "summary": "1 of 1 malicious"},
        "action_candidates": {"anchor_host": "ws-finance-07", "primary_port": 443,
                              "external_indicators": ["193.32.162.91"], "dependents_count": 4},
        "report": {"confidence": 0.7},
        "action": {"summary": "ISOLATE ws-finance-07"},
        "decision": {"decision": "ESCALATE"},
    }
    for task in ("correlation", "hypothesis", "verdict", "verdict_retry", "explain"):
        response = await provider.complete(task, "system", "user", context)
        assert response.parsed is not None, f"{task} produced no structured output"
        assert response.usage.simulated is True
        assert response.usage.cost_usd == 0.0


@pytest.mark.asyncio
async def test_offline_provider_refuses_to_block_clean_indicators():
    """A known-good address must never be null-routed just because it appeared."""
    provider = OfflineProvider({})
    context = {
        "incident": {"alert_count": 4, "severity": "HIGH", "anchor_host": "ws-dev-11",
                     "anchor_is_critical": False, "kill_chain_stage": "Reconnaissance", "techniques": []},
        "intel": {"indicators": {"204.11.38.7": {"malicious": False, "score": 8.0}}, "malicious_count": 0,
                  "summary": "clean"},
        "action_candidates": {"anchor_host": "ws-dev-11", "primary_port": 443,
                              "external_indicators": ["204.11.38.7"], "dependents_count": 1},
    }
    result = (await provider.complete("verdict", "s", "u", context)).parsed
    assert result["action"]["action_type"] != "BLOCK_IP"


# Agent 1 — normalisation and anonymisation
def test_alert_normalizer_deduplicates_and_anonymises(registry):
    incident = make_incident()
    incident.alerts = incident.alerts * 3       # 18 identical alerts
    result = AlertNormalizer(None, None, {}).run(incident, registry)

    assert result["stats"]["input"] == 18
    assert result["stats"]["unique"] == 1
    assert result["stats"]["compression"] > 0.9

    payload = json.dumps(result["alerts"])
    assert "192.168.1.50" not in payload, "internal IP leaked into the model payload"
    assert "ws-finance-07" in payload
    # External indicators stay visible — they are the actual threat intelligence.
    assert "193.32.162.91" in payload
    assert result["mask_map"]["ws-finance-07"] == "192.168.1.50"


def test_target_resolution_maps_labels_back_to_addresses(registry):
    mask_map = {"ws-finance-07": "192.168.1.50"}
    reverse = {"192.168.1.50": "ws-finance-07"}
    assert resolve_target("ws-finance-07", mask_map, reverse, registry) == "192.168.1.50"
    assert resolve_target("WS-FINANCE-07", mask_map, reverse, registry) == "192.168.1.50"
    assert resolve_target("203.0.113.7", mask_map, reverse, registry) == "203.0.113.7"
    # An unresolvable target is returned verbatim so R-002 denies it (fail-closed).
    assert resolve_target("<script>", mask_map, reverse, registry) == "<script>"


# Verdict agent structural repair
def test_verdict_agent_repairs_structurally_but_never_softens():
    candidates = {"anchor_host": "ws-finance-07", "primary_port": 445}
    proposal, issues = VerdictAgent._coerce(
        {"triage_category": "NONSENSE",
         "action": {"action_type": "TELEPORT", "target": "", "confidence": 3.7}},
        candidates, [],
    )
    assert proposal["action"]["action_type"] == "ALERT_HUMAN"   # unknown action → safe page
    assert proposal["action"]["target"] == "ws-finance-07"
    assert issues

    # A port action without a port defaults to the observed port.
    proposal2, _ = VerdictAgent._coerce(
        {"triage_category": "CONTAIN", "action": {"action_type": "BLOCK_PORT", "target": "ws-finance-07"}},
        candidates, [],
    )
    assert proposal2["action"]["port"] == 445


# Intel
def test_internal_addresses_are_never_sent_to_third_parties():
    """Privacy guarantee: RFC1918 never leaves the box.

    Reserved and documentation ranges (RFC 5737 TEST-NET, RFC 6598 etc.) are
    grouped with private space deliberately — they are not real internet hosts,
    so there is nothing to look up and no reason to leak a network diagram to a
    third-party API.
    """
    assert is_internal("192.168.1.50") is True
    assert is_internal("10.0.0.4") is True
    assert is_internal("127.0.0.1") is True
    assert is_internal("169.254.10.10") is True
    assert is_internal("203.0.113.9") is True       # TEST-NET-3, documentation
    assert is_internal("45.155.205.233") is False
    assert is_internal("193.32.162.91") is False
    assert is_internal("not-an-address") is False


@pytest.mark.asyncio
async def test_enricher_uses_cache_and_seed_without_api_keys(settings, tmp_path):
    db = Database(tmp_path / "intel.db")
    cache = IntelCache(db, ttl_hours=1)
    enricher = ThreatIntelEnricher(cache, providers=[], config={"enabled": True, "max_iocs_per_incident": 5})

    incident = make_incident()
    first = await enricher.enrich(incident)
    assert first["count"] >= 1
    assert "193.32.162.91" in first["indicators"]
    assert first["indicators"]["193.32.162.91"]["malicious"] is True

    second = await enricher.enrich(incident)
    assert second["cache_stats"]["hits"] >= 1, "second lookup must be served from cache"


@pytest.mark.asyncio
async def test_enricher_unifies_external_intel_and_two_tier_cache(settings, tmp_path):
    """Enricher adopts pre-existing external_intel and standardizes contracts."""
    db = Database(tmp_path / "intel_unified.db")
    cache = IntelCache(db, ttl_hours=1, max_memory_entries=10)
    enricher = ThreatIntelEnricher(cache, providers=[], config={"enabled": True, "max_iocs_per_incident": 5})

    incident = make_incident()
    incident.external_intel = {
        "indicators": {
            "193.32.162.91": {
                "available": True,
                "geo": {"country": "Netherlands", "available": True},
                "reputation": {"available": True, "malicious": True, "score": 85.0, "provider": "abuseipdb"},
            }
        },
        "kev": [{"cve": "CVE-2021-44228"}],
    }

    result = await enricher.enrich(incident)
    assert result["indicators"]["193.32.162.91"]["malicious"] is True
    assert result["indicators"]["193.32.162.91"]["score"] == 85.0
    assert result["kev"] == [{"cve": "CVE-2021-44228"}]
    # In-memory fast tier should have recorded a hit on subsequent query
    peek_res = cache.peek("193.32.162.91")
    assert peek_res is not None
    assert cache.stats["memory_entries"] >= 1


# Budget
def test_budget_enforces_a_hard_ceiling(tmp_path):
    tracker = BudgetTracker(
        {"enabled": True, "limit_usd": 0.001, "price_per_1k_input_usd": 1.0, "price_per_1k_output_usd": 1.0},
        db=Database(tmp_path / "budget.db"),
    )
    tracker.record(_usage(100, 100))            # 0.2 USD -> over budget
    with pytest.raises(BudgetExceeded):
        tracker.check(0.01)
    assert tracker.status.exceeded is True


def _usage(i, o):
    from triagelattice.schemas import LLMUsage

    return LLMUsage(provider="test", input_tokens=i, output_tokens=o, simulated=False)


# Router / portability
@pytest.mark.asyncio
async def test_router_always_completes_even_when_providers_fail(settings, tmp_path):
    """Terminal degradation: the pipeline must finish with no working provider."""
    cfg = settings.section("llm")
    cfg["provider"] = "groq"
    cfg["fallback_chain"] = ["groq", "offline"]
    cfg["max_retries"] = 1
    cfg["backoff_base_seconds"] = 0.01
    cfg["timeout_seconds"] = 2
    cfg["providers"]["groq"]["base_url"] = "http://127.0.0.1:9/nowhere"  # nothing listens here
    router = LLMRouter(cfg, settings=settings, db=Database(tmp_path / "r.db"))

    response = await router.complete("correlation", "sys", "user", {"incident": {"alert_count": 1}})
    assert response.parsed is not None
    assert response.usage.provider == "offline"
    assert router.stats["fallbacks"] >= 1


def test_provider_switch_is_configuration_only(settings, tmp_path):
    """NFR7: switching provider must not touch business logic or safety code."""
    sentinel_before = json.dumps(sorted(r.id for r in _rules_signature(settings)))
    router = LLMRouter(settings.section("llm"), settings=settings, db=Database(tmp_path / "s.db"))
    assert router.provider_name == "offline"

    info = router.set_provider("ollama")
    assert info["provider"] == "ollama"
    assert router.provider("ollama").name == "ollama"

    info = router.set_provider("bedrock")
    assert info["provider"] == "bedrock"

    router.set_provider("offline")
    assert router.is_llm is False
    assert json.dumps(sorted(r.id for r in _rules_signature(settings))) == sentinel_before


def _rules_signature(settings):
    from triagelattice.governance.assets import AssetRegistry
    from triagelattice.governance.guardian import PolicyGuardian

    return PolicyGuardian.__init__.__globals__["RULES"] or PolicyGuardian(
        AssetRegistry.from_yaml(settings.assets_path), settings.section("policy")
    ).rules


def test_build_provider_accepts_every_documented_provider(settings):
    cfg = settings.section("llm")
    for name in ("offline", "bedrock", "groq", "mistral", "ollama", "openai"):
        provider = build_provider(name, cfg, settings)
        assert provider.name in (name, "openai")
    with pytest.raises(ValueError):
        build_provider("definitely-not-a-provider", cfg, settings)


# Structured output parsing
def test_extract_json_handles_every_real_world_shape():
    assert extract_json('{"a": 1}') == {"a": 1}
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('Here is the result:\n```\n{"a": [1, 2]}\n```\nHope that helps!') == {"a": [1, 2]}
    assert extract_json('Sure! {"a": {"b": "}"}} trailing') == {"a": {"b": "}"}}
    assert extract_json("no json at all") is None
    assert extract_json("") is None


# Orchestrator: self-correction and HITL
def _build_orchestrator(settings, tmp_path, registry, engine="builtin"):
    from triagelattice.audit import AuditLog
    from triagelattice.governance.guardian import PolicyGuardian
    from triagelattice.swarm.orchestrator import SwarmOrchestrator

    db = Database(tmp_path / "orch.db")
    audit = AuditLog(tmp_path / "orch.jsonl")
    traces = []
    events = []
    router = LLMRouter(settings.section("llm"), settings=settings, db=db,
                       event_sink=lambda c, t, p: events.append((c, t, p)))
    guardian = PolicyGuardian(registry, settings.section("policy"), audit=audit,
                              event_sink=lambda c, t, p: events.append((c, t, p)))
    enricher = ThreatIntelEnricher(IntelCache(db), providers=[], config={"enabled": True})
    executor = SafeActionExecutor(settings.section("executor"), db=db,
                                  topology=SimulatedTopology(["192.168.1.50"]),
                                  event_sink=lambda c, t, p: events.append((c, t, p)))
    orchestrator = SwarmOrchestrator(
        router=router, guardian=guardian, executor=executor, enricher=enricher, registry=registry,
        config={"engine": engine, "max_retries": 3},
        trace_sink=traces.append,
        event_sink=lambda c, t, p: events.append((c, t, p)),
        db=db,
    )
    return orchestrator, guardian, executor, traces, events, db


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", ["builtin", "langgraph"])
async def test_escalation_suspends_and_resumes_with_human_approval(settings, registry, tmp_path, engine):
    """FR9 with persistent state, on both the builtin and LangGraph engines."""
    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(
        settings, tmp_path, registry, engine
    )
    incident = make_incident()

    state = await orchestrator.run(incident)
    assert state["awaiting_human"] is True, f"expected suspension on engine={engine}"
    assert state["escalation"]["action_summary"].startswith("ISOLATE")
    assert state["execution"] is None
    assert db.get_kv(f"pending_run:{incident.run_id}") is not None, "escalation must survive a restart"

    result = await orchestrator.resume(
        incident.run_id,
        {"approved": True, "decided_by": "test-admin", "note": "confirmed in proxy logs"},
    )
    assert result is not None
    assert result["human"]["approved"] is True
    assert result["execution"]["applied"] is True
    assert "192.168.1.50" in executor.state["topology"]["isolated"]
    assert result["report"]["action_status"] == "APPLIED (simulated)"
    assert result["report"]["human_approved"] is True


@pytest.mark.asyncio
async def test_human_denial_leaves_the_network_untouched(settings, registry, tmp_path):
    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(settings, tmp_path, registry)
    incident = make_incident()

    await orchestrator.run(incident)
    result = await orchestrator.resume(
        incident.run_id, {"approved": False, "decided_by": "test-admin", "note": "maintenance window"}
    )
    assert result["human"]["approved"] is False
    assert executor.state["topology"]["isolated"] == []
    assert result["report"]["action_status"] == "REJECTED BY HUMAN"
    assert result["report"]["human_approved"] is False


class ScriptedRouter(LLMRouter):
    """A router whose verdict proposals are dictated by the test.

    Everything except the verdict step is delegated to the real offline
    provider, so the rest of the pipeline behaves exactly as in production.
    """

    def __init__(self, *args, proposals: list[dict], **kwargs):
        super().__init__(*args, **kwargs)
        self._proposals = list(proposals)
        self.feedback_seen: list[str] = []
        self.verdict_calls = 0

    async def complete(self, task, system, user, context=None, schema=None):
        if task not in ("verdict", "verdict_retry"):
            return await super().complete(task, system, user, context, schema)

        self.verdict_calls += 1
        if task == "verdict_retry":
            self.feedback_seen.append(str((context or {}).get("policy_feedback", "")))
        proposal = self._proposals[min(self.verdict_calls - 1, len(self._proposals) - 1)]
        return LLMResponse(text=json.dumps(proposal), parsed=proposal,
                           usage=LLMUsage(provider="scripted", simulated=True))


@pytest.mark.asyncio
async def test_denied_proposal_triggers_self_correction_then_succeeds(settings, registry, tmp_path):
    """FR8: a DENY routes back to the VerdictAgent carrying the guardian's reason."""
    from triagelattice.audit import AuditLog
    from triagelattice.governance.guardian import PolicyGuardian
    from triagelattice.swarm.orchestrator import SwarmOrchestrator

    db = Database(tmp_path / "loop.db")
    audit = AuditLog(tmp_path / "loop.jsonl")
    traces: list = []
    router = ScriptedRouter(
        settings.section("llm"), settings=settings, db=db,
        proposals=[
            # 1st attempt: isolate the production database. Denied by R-004.
            {"triage_category": "CONTAIN",
             "action": {"action_type": "ISOLATE", "target": "db-prod-01", "confidence": 0.86,
                        "rationale": "Host is beaconing; isolate it."}},
            # 2nd attempt, after reading the denial: narrow, non-disruptive scope.
            {"triage_category": "MONITOR",
             "action": {"action_type": "MONITOR", "target": "db-prod-01", "confidence": 0.6,
                        "rationale": "Policy forbids disruptive action on this asset; watch it."}},
        ],
    )
    guardian = PolicyGuardian(registry, settings.section("policy"), audit=audit)
    executor = SafeActionExecutor(settings.section("executor"), db=db,
                                  topology=SimulatedTopology(["192.168.1.10"]))
    orchestrator = SwarmOrchestrator(
        router=router, guardian=guardian, executor=executor,
        enricher=ThreatIntelEnricher(IntelCache(db), providers=[], config={"enabled": True}),
        registry=registry, config={"engine": "builtin", "max_retries": 3},
        trace_sink=traces.append, db=db,
    )

    incident = make_incident(anchor="192.168.1.10")
    incident.graph_context.update(
        {"anchor_label": "db-prod-01", "anchor_role": "database", "anchor_is_critical": True,
         "anchor_tags": ["PRODUCTION_DB"], "dependents": ["192.168.1.50", "192.168.1.51"]}
    )

    state = await orchestrator.run(incident)
    decisions = state.get("decisions", [])

    assert router.verdict_calls == 2, "the denial must send the proposal back for one revision"
    assert decisions[0]["decision"] == "DENY"
    assert decisions[0]["rule_evaluated"].startswith("R-004")
    assert decisions[0]["proposed_action"]["action_type"] == "ISOLATE"
    assert decisions[-1]["decision"] == "APPROVE"
    assert decisions[-1]["proposed_action"]["action_type"] == "MONITOR"
    assert decisions[0]["proposed_action"] != decisions[-1]["proposed_action"]

    # The model was actually told *why*, and by which rule.
    feedback = " ".join(router.feedback_seen)
    assert "R-004" in feedback and "DENY" in feedback
    assert int(state.get("retry_count", 0)) == 1

    # Nothing disruptive ever reached the executor.
    assert executor.state["topology"]["isolated"] == []
    assert state["report"]["policy_verdict"] == "APPROVE"
    assert state["awaiting_human"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "engine",
    [
        "builtin",
        pytest.param(
            "langgraph",
            marks=pytest.mark.skipif(
                not LANGGRAPH_AVAILABLE,
                reason="langgraph not installed — pip install 'langgraph>=0.2'",
            ),
        ),
    ],
)
async def test_retry_loop_is_capped_and_falls_back_safely(settings, registry, tmp_path, engine):
    """After max_retries denials the system defaults to MONITOR + human.

    Both engines are exercised, and that is the point: LangGraph re-enters the
    ``verdict`` node through an ordinary edge, so the self-correction counter
    has to be advanced *by that node*.  When only the builtin runner moved it,
    a permanent DENY looped ``verdict → policy_gate → verdict`` until
    ``langgraph.errors.GraphRecursionError: Recursion limit of 50 reached``;
    the engine then degraded to builtin and the incident was triaged a second
    time — while this very test still passed, because it only ever ran the
    builtin engine.
    """
    from triagelattice.governance.rules import Rule, Verdict as V, EvalContext  # noqa: N812
    from triagelattice.schemas import RuleEvaluation

    class AlwaysDeny(Rule):
        id = "R-DENY"
        name = "AlwaysDeny"

        def evaluate(self, ctx: EvalContext) -> RuleEvaluation:
            return RuleEvaluation(rule_id=self.id, rule_name=self.name, verdict=V.DENY, reason="test denial")

    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(
        settings, tmp_path, registry, engine
    )
    guardian.rules = [AlwaysDeny()]
    assert orchestrator.engine == engine

    incident = make_incident()
    state = await orchestrator.run(incident)

    assert int(state.get("retry_count", 0)) == guardian.max_retries
    assert orchestrator.engine_degraded_reason is None, (
        f"engine={engine} needed a fallback: {orchestrator.engine_degraded_reason}"
    )
    assert orchestrator.engine == engine, f"engine={engine} was silently swapped"
    assert state.get("error") is None
    assert state["action"]["action_type"] == "MONITOR"
    assert state["awaiting_human"] is True
    assert state["escalation"]["degraded"] is True
    assert any("Safe fallback" in t.title for t in traces)
    # One proposal per attempt (the initial one plus max_retries self-corrections)
    # and then the fallback — the same count on both engines, never more.
    decisions = state["decisions"]
    assert [d["decision"] for d in decisions] == ["DENY"] * (guardian.max_retries + 2), [
        (d["rule_evaluated"], d["proposed_action"]["action_type"]) for d in decisions
    ]
    assert decisions[-1]["proposed_action"]["action_type"] == "MONITOR"


@pytest.mark.asyncio
async def test_safe_actions_never_require_human_authorisation(settings, registry, tmp_path):
    """A passive outcome must complete autonomously, with no escalation."""
    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(settings, tmp_path, registry)
    incident = make_incident(severity=Severity.LOW, stage="Reconnaissance", techniques=("T1046",))
    incident.graph_context.update({"anchor_is_critical": True, "anchor_label": "db-prod-01",
                                   "anchor_role": "database", "anchor_tags": ["PRODUCTION_DB"]})

    state = await orchestrator.run(incident)
    assert state["awaiting_human"] is False
    assert state["report"]["policy_verdict"] == "APPROVE"
    assert state["execution"]["applied"] is True


@pytest.mark.asyncio
async def test_every_decision_is_audited_including_denials(settings, registry, tmp_path):
    from triagelattice.audit import AuditLog

    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(settings, tmp_path, registry)
    incident = make_incident(anchor="192.168.1.10")
    await orchestrator.run(incident)

    audit: AuditLog = guardian.audit
    records = [r for r in audit.read_all() if r["event_type"] == "policy_decision"]
    assert len(records) >= 1
    assert any(r["payload"]["decision"] == "DENY" for r in records)
    assert audit.verify()["valid"] is True


@pytest.mark.asyncio
async def test_optimised_path_uses_at_most_four_llm_calls(settings, registry, tmp_path):
    """Objective 2: ~3 invocations on the happy path, 4 with the Explainer."""
    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(settings, tmp_path, registry)
    incident = make_incident(severity=Severity.LOW, stage="Reconnaissance", techniques=("T1046",))
    incident.graph_context.update({"anchor_is_critical": True, "anchor_tags": ["PRODUCTION_DB"]})

    await orchestrator.run(incident)
    llm_steps = [t for t in traces if t.llm_used]
    assert 3 <= len(llm_steps) <= 4
    agents = [t.agent for t in llm_steps]
    assert "CorrelationAnalyst" in agents
    assert "HypothesisGenerator" in agents
    assert "VerdictAgent" in agents


@pytest.mark.asyncio
async def test_swarm_never_executes_a_denied_action(settings, registry, tmp_path):
    """The strongest end-to-end safety property."""
    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(settings, tmp_path, registry)
    incident = make_incident(anchor="192.168.1.10")   # protected production database

    state = await orchestrator.run(incident)
    if state.get("awaiting_human"):
        await orchestrator.resume(incident.run_id, {"approved": True, "decided_by": "rogue-admin"})

    assert "192.168.1.10" not in executor.state["topology"]["isolated"]
    for record in executor.executions:
        assert record.applied is False or record.action.target != "192.168.1.10", (
            "a denied action reached the executor"
        )


# Engine portability — a library-version problem must never fail every incident
def test_checkpointer_from_conn_string_is_never_passed_to_compile():
    """Regression: ``AsyncSqliteSaver.from_conn_string`` is an async CM.

    Its return value is ``_AsyncGeneratorContextManager``, not a
    ``BaseCheckpointSaver``, and ``graph.compile()`` raises ``TypeError`` on it.
    That bug is invisible on a machine without ``langgraph-checkpoint-sqlite``
    installed (the import fails and the in-memory fallback is used) and fatal on
    one with it — so the factory must validate what it returns.
    """
    from triagelattice.swarm.orchestrator import _is_valid_checkpointer, _make_checkpointer

    saver = _make_checkpointer({"checkpointer": "sqlite"})
    assert _is_valid_checkpointer(saver), f"sqlite config returned {type(saver).__name__}"

    saver = _make_checkpointer({})                     # default
    assert _is_valid_checkpointer(saver)

    assert _make_checkpointer({"checkpointer": "none"}) is None

    try:
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver  # noqa: F401

        cm = AsyncSqliteSaver.from_conn_string(":memory:")
        assert not _is_valid_checkpointer(cm), "an async context manager must be rejected"
    except ImportError:
        pytest.skip("langgraph-checkpoint-sqlite not installed")


def test_graph_compiles_even_if_the_library_returns_something_invalid(monkeypatch, settings, registry, tmp_path):
    """If the factory hands back a bad object, compile must still succeed."""
    from triagelattice.swarm import orchestrator as orch_mod

    if not orch_mod.LANGGRAPH_AVAILABLE:
        pytest.skip("langgraph not installed")

    monkeypatch.setattr(orch_mod, "_make_checkpointer", lambda cfg: object())
    orch, *_ = _build_orchestrator(settings, tmp_path, registry, "langgraph")

    graph = orch.build_graph()          # must not raise
    assert graph is not None
    assert orch.engine == "langgraph"


@pytest.mark.asyncio
async def test_langgraph_failure_degrades_instead_of_failing_the_incident(settings, registry, tmp_path):
    """A broken/beta-incompatible LangGraph must not take the SOC down."""

    orchestrator, guardian, executor, traces, events, db = _build_orchestrator(
        settings, tmp_path, registry, "langgraph"
    )

    async def boom(*args, **kwargs):
        raise RuntimeError("simulated upstream incompatibility")

    orchestrator._graph = type("Broken", (), {"ainvoke": staticmethod(boom), "aget_state": staticmethod(boom)})()
    incident = make_incident()

    state = await orchestrator.run(incident)
    assert state.get("error") is None, "the incident must still be triaged"
    assert orchestrator.engine == "builtin"
    assert "simulated upstream incompatibility" in (orchestrator.engine_degraded_reason or "")
    assert any(e[1] == "engine_degraded" for e in events)


def test_auto_engine_resolution():
    from triagelattice.swarm.orchestrator import LANGGRAPH_AVAILABLE, _resolve_engine

    assert _resolve_engine("auto") == ("langgraph" if LANGGRAPH_AVAILABLE else "builtin")
    assert _resolve_engine("builtin") == "builtin"
    assert _resolve_engine("nonsense") == "builtin"
    assert _resolve_engine(None) == ("langgraph" if LANGGRAPH_AVAILABLE else "builtin")
    if not LANGGRAPH_AVAILABLE:
        assert _resolve_engine("langgraph") == "builtin"


def _registry():
    from triagelattice.config import load_settings
    from triagelattice.governance.assets import AssetRegistry

    return AssetRegistry.from_yaml(load_settings().assets_path)


def test_incident_report_accepts_structured_dict_impact_and_followups():
    """LLMs (such as Mistral) frequently return structured dicts for impact and followups.
    IncidentReport must coerce these cleanly instead of failing validation."""
    from triagelattice.schemas import IncidentReport

    # Case 1: impact with description and severity, followups with action and priority
    report = IncidentReport(
        incident_id="INC-TEST-1",
        impact={"description": "If workstation is isolated, operations pause.", "severity": "Moderate"},
        recommended_followups=[
            {"action": "Verify the incident.", "priority": "High"},
            {"action": "Review logs.", "priority": "High"},
            "Simple string action",
        ],
        evidence_gaps=[{"gap": "Missing auth logs"}],
    )
    assert isinstance(report.impact, str)
    assert "If workstation is isolated" in report.impact
    assert "Moderate" in report.impact
    assert isinstance(report.recommended_followups, list)
    assert len(report.recommended_followups) == 3
    assert all(isinstance(f, str) for f in report.recommended_followups)
    assert "[High] Verify the incident." in report.recommended_followups
    assert "Simple string action" in report.recommended_followups
    assert isinstance(report.evidence_gaps, list)
    assert all(isinstance(g, str) for g in report.evidence_gaps)
    md = report.to_markdown()
    assert "If workstation is isolated" in md
    assert "[High] Verify the incident." in md

    # Case 2: deeply nested dict in impact (e.g. Mistral {'confirmed': {'host': ...}})
    report2 = IncidentReport(
        incident_id="INC-TEST-2",
        impact={"confirmed": {"host": {"detail": "malware or backdoors"}}},
        recommended_followups=[{"action": "Review logs on 45.155.205.233"}],
    )
    assert isinstance(report2.impact, str)
    assert "malware or backdoors" in report2.impact
    assert report2.recommended_followups == ["Review logs on 45.155.205.233"]


@pytest.mark.asyncio
async def test_explainer_coerces_structured_responses():
    """Explainer agent must sanitize dict outputs into valid report strings."""
    from triagelattice.swarm.agents import Explainer
    from triagelattice.schemas import LLMResponse, LLMUsage

    class FakeRouter:
        async def complete(self, **kwargs):
            return LLMResponse(
                text="{}",
                parsed={
                    "title": "Incident on workstation",
                    "executive_summary": "An incident was detected and isolated.",
                    "impact": {"confirmed": {"direct": "network continuity maintained"}},
                    "recommended_followups": [
                        {"action": "Validate host", "priority": "High"},
                        {"action": "Scan endpoint"},
                    ],
                    "confidence": 0.85,
                },
                usage=LLMUsage(provider="mistral", total_tokens=100, cost_usd=0.001),
            )

    explainer = Explainer(router=FakeRouter())
    payload = {
        "incident": {"incident_id": "INC-001", "severity": "HIGH", "anchor_host": "ws-01"},
        "decision": {},
        "execution": {},
        "audit": [],
        "human": {},
    }
    result = await explainer.run(payload)
    assert isinstance(result["impact"], str)
    assert "network continuity maintained" in result["impact"]
    assert isinstance(result["recommended_followups"], list)
    assert result["recommended_followups"] == ["[High] Validate host", "Scan endpoint"]
    assert result["confidence"] == 0.85
