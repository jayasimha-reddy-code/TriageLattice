"""LangGraph orchestrator — state machine, self-correction loop, HITL gate.

Graph topology::

                                  ┌──────────────┐
    normalize → enrich → correlate → hypothesize → verdict → policy_gate
                        ▲                                        │
                        │ DENY (retry < max)                     │
                        └────────────────────────────────────────┤
                                                                 │ DENY (exhausted)
                                                                 ▼
                                                        safe_fallback → human_gate
                                                                 │
                                            ESCALATE ────────────┤
                                                                 │
                              APPROVE ──► execute ◄──────────────┘ (human approved)
                                            │                    │ (human denied)
                                            ▼                    ▼
                                          explain ◄──────────────┘
                                            │
                                           END

Two properties this module is responsible for:

**Self-correction (FR8).**  A DENY routes *back* to the VerdictAgent with the
guardian's reason appended.  The loop is hard-capped, and R-008 (the
repetition guard) makes re-proposing the identical action a policy violation —
so the loop converges on either a narrower action or the safe fallback.

**Human-in-the-loop (FR9).**  ESCALATE suspends the state machine.  The
escalation is persisted to SQLite *before* suspension, so it survives a backend
restart; the administrator's decision is injected via LangGraph's ``Command``
resume (or, if that thread is gone, via a cold resume from the persisted
snapshot — see :meth:`SwarmOrchestrator.resume`).

An identical control flow is available as a built-in state machine
(``swarm.engine: builtin``) so the HITL path remains testable and operable even
if the LangGraph dependency is unavailable.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any, Callable, TypedDict

from triagelattice.governance.assets import AssetRegistry
from triagelattice.governance.executor import SafeActionExecutor
from triagelattice.governance.guardian import PolicyGuardian
from triagelattice.intel.enricher import ThreatIntelEnricher
from triagelattice.llm.router import LLMRouter
from triagelattice.schemas import (
    ActionType,
    Incident,
    IncidentReport,
    PolicyDecision,
    ProposedAction,
    TriageCategory,
    Verdict,
    coerce_confidence,
    coerce_float,
    coerce_int,
    coerce_str,
    coerce_str_list,
    iso,
    new_id,
)
from triagelattice.swarm.agents import (
    AlertNormalizer,
    CorrelationAnalyst,
    Explainer,
    HypothesisGenerator,
    VerdictAgent,
    resolve_target,
)

log = logging.getLogger("sf.swarm")

try:  # LangGraph is the intended engine; the builtin runner is the fallback
    from langchain_core.runnables import RunnableConfig
    from langchain_core.runnables.config import var_child_runnable_config
    from langgraph.graph import END, StateGraph
    from langgraph.types import Command, interrupt

    LANGGRAPH_AVAILABLE = True
except Exception:  # pragma: no cover
    END = "__end__"  # type: ignore[assignment]
    StateGraph = None  # type: ignore[assignment]
    Command = None  # type: ignore[assignment]
    interrupt = None  # type: ignore[assignment]
    LANGGRAPH_AVAILABLE = False


class SwarmState(TypedDict, total=False):
    """The accumulating Agent State dictionary (report §4.5.3)."""

    run_id: str
    incident_id: str
    incident: Incident | dict[str, Any]
    incident_model: Incident | None
    alerts: list[dict]
    mask_map: dict[str, str]
    reverse_map: dict[str, str]
    external_indicators: list[str]
    candidates: dict[str, Any]
    anomalies: list[dict]
    intel: dict[str, Any]
    narrative: dict[str, Any]
    hypotheses: dict[str, Any]
    action: ProposedAction | dict[str, Any]
    action_model: ProposedAction | None
    triage_category: str
    policy_feedback: str
    retry_count: int
    decisions: list[dict]
    decision_models: list[PolicyDecision]
    execution: dict[str, Any] | None
    human: dict[str, Any] | None
    awaiting_human: bool
    escalation: dict[str, Any] | None
    report: IncidentReport | dict[str, Any]
    report_model: IncidentReport | None
    final_verdict: str
    error: str | None
    started_at: float
    metrics: dict[str, Any]


# Node implementations
class SwarmNodes:
    """The seven agents wired to their dependencies, one method per graph node."""

    def __init__(
        self,
        router: LLMRouter,
        guardian: PolicyGuardian,
        executor: SafeActionExecutor,
        enricher: ThreatIntelEnricher,
        registry: AssetRegistry,
        trace_sink: Callable | None = None,
        event_sink: Callable | None = None,
        config: dict | None = None,
    ):
        cfg = config or {}
        self.router = router
        self.guardian = guardian
        self.executor = executor
        self.enricher = enricher
        self.registry = registry
        self.trace_sink = trace_sink
        self.event_sink = event_sink
        self.max_retries = int(cfg.get("max_retries", guardian.max_retries))
        self.normalizer = AlertNormalizer(router, trace_sink, cfg)
        self.correlator = CorrelationAnalyst(router, trace_sink, cfg)
        self.hypothesizer = HypothesisGenerator(router, trace_sink, cfg)
        self.verdict_agent = VerdictAgent(router, trace_sink, cfg)
        self.explainer = Explainer(router, trace_sink, cfg)

    # -- Agent 1 ------------------------------------------------------------ #
    async def normalize(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        result = self.normalizer.run(incident, self.registry)
        return {
            "alerts": result["alerts"],
            "mask_map": result["mask_map"],
            "reverse_map": result["reverse_map"],
            "external_indicators": result["external_indicators"],
            "candidates": _action_candidates(incident, result, self.registry),
            "anomalies": _anomaly_evidence(incident, result),
        }

    # -- Agent 2 ------------------------------------------------------------ #
    async def enrich(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        intel = await self.enricher.enrich(incident)
        return {"intel": intel}

    # -- Agent 3 ------------------------------------------------------------ #
    async def correlate(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        result = await self.correlator.run(
            incident, {"alerts": state.get("alerts", [])}, state.get("intel", {}), state.get("anomalies", [])
        )
        return {"narrative": result}

    # -- Agent 4 ------------------------------------------------------------ #
    async def hypothesize(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        result = await self.hypothesizer.run(incident, state.get("narrative", {}), state.get("intel", {}))
        return {"hypotheses": result}

    # -- Agent 5 ------------------------------------------------------------ #
    async def verdict(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        # Self-correction accounting (FR8) lives *here*, in the node, and only
        # here: ``route_after_policy`` sends a DENY back to this node while
        # ``retry_count`` is below ``max_retries``, and LangGraph re-enters it
        # through an ordinary edge, so a counter advanced anywhere else is
        # invisible to that engine.  With the increment living outside the node
        # the loop ran ``verdict → policy_gate → verdict`` forever, ending in
        # ``langgraph.errors.GraphRecursionError: Recursion limit of 50 reached``
        # and a full, duplicate replay of the incident on the builtin engine.
        #
        # Re-entry is detected as "policy has already ruled on a proposal in
        # this run" (``decisions`` is only ever appended to by ``policy_gate``):
        # pass 1 -> attempts 0, retry=False; pass n>=2 -> retry=True with the
        # guardian's denial carried into the prompt, and the run reaches
        # ``safe_fallback`` when attempts == max_retries.  The builtin runner
        # performs no accounting of its own, so both engines stay identical.
        attempts = int(state.get("retry_count", 0))
        if state.get("decisions"):
            attempts += 1
        retry = attempts > 0
        result = await self.verdict_agent.run(
            incident=incident,
            narrative=state.get("narrative", {}),
            hypotheses=state.get("hypotheses", {}),
            intel=state.get("intel", {}),
            anomalies=state.get("anomalies", []),
            candidates=state.get("candidates", {}),
            decisions=state.get("decisions", []),
            retry=retry,
        )
        return {
            "action": result["action"],
            "triage_category": result["triage_category"],
            "policy_feedback": "",
            "retry_count": attempts,
        }

    # -- Agent 6 — the PolicyGuardian gate ---------------------------------- #
    async def policy_gate(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        raw_action = dict(state.get("action") or {})

        # Resolve the model's anonymised target back to a real address. This is
        # the single, deterministic bridge between the model's world view and
        # real network identifiers.
        raw_action["target"] = resolve_target(
            str(raw_action.get("target", "")),
            state.get("mask_map", {}),
            state.get("reverse_map", {}),
            self.registry,
        )
        retry_index = int(state.get("retry_count", 0))
        try:
            action = ProposedAction(
                action_type=ActionType(str(raw_action.get("action_type", "MONITOR"))),
                target=raw_action.get("target", ""),
                port=raw_action.get("port"),
                duration_minutes=raw_action.get("duration_minutes", 60),
                rationale=raw_action.get("rationale", ""),
                # Not `float(raw.get("confidence") or 0.5)`: that expression
                # turned a *modelled* confidence of 0.0 into 0.5, so the
                # model saying "I am certain and I am wrong" was read as
                # "moderately sure" and sailed past the 0.6 autonomy floor
                # on the very proposals the rule exists to catch.  The
                # schema's own validator clamps and range-checks it.
                confidence=raw_action.get("confidence", 0.5),
                run_id=state.get("run_id"),
                retry_index=retry_index,
            )
        except Exception as exc:  # unparseable model output -> fail closed
            log.warning("could not construct ProposedAction: %s", exc)
            action = ProposedAction(
                action_type=ActionType.ALERT_HUMAN,
                target="",
                rationale=f"Unparseable proposal ({exc}); escalating to a human.",
                confidence=0.3,
                run_id=state.get("run_id"),
                retry_index=retry_index,
            )

        ctx = _incident_from_state(state).graph_context or {}
        decision = self.guardian.evaluate(
            action=action,
            incident=incident,
            observed_hosts=ctx.get("observed_hosts", []),
            dependents=ctx.get("dependents", []),
            severity=incident.severity,
            record=True,
        )

        decisions = list(state.get("decisions", [])) + [decision.model_dump(mode="json")]
        feedback = decision.reason if decision.decision is not Verdict.APPROVE else ""

        update: SwarmState = {
            "action": action.model_dump(mode="json"),
            "decisions": decisions,
            "policy_feedback": feedback,
        }

        if decision.decision is Verdict.APPROVE:
            update["final_verdict"] = TriageCategory.CONTAIN.value if action.action_type not in (
                ActionType.MONITOR,
                ActionType.DISMISS,
                ActionType.ALERT_HUMAN,
            ) else TriageCategory.MONITOR.value

        elif decision.decision is Verdict.ESCALATE:
            escalation = _build_escalation(state, decision, incident)
            update["escalation"] = escalation
            update["awaiting_human"] = True
            if self.event_sink:
                self.event_sink("escalation", "raised", escalation)

        return update

    def route_after_policy(self, state: SwarmState) -> str:
        decisions = state.get("decisions", [])
        if not decisions:
            return "explain"
        last = decisions[-1]
        verdict = str(last.get("decision", "")).upper()
        retries = int(state.get("retry_count", 0))

        if verdict == "APPROVE":
            return "execute"
        if verdict == "ESCALATE":
            return "human_gate"
        # DENY
        if retries < self.max_retries:
            return "verdict"
        return "safe_fallback"

    # -- safe fallback after retries are exhausted -------------------------- #
    async def safe_fallback(self, state: SwarmState) -> SwarmState:
        """Default to MONITOR + human alert after exhausting retries (FR8)."""
        incident = _incident_from_state(state)
        action = ProposedAction(
            action_type=ActionType.MONITOR,
            target=incident.anchor_host or "",
            rationale=(
                f"Self-correction exhausted after {int(state.get('retry_count', 0))} denied proposals. "
                "Falling back to monitoring with mandatory human review rather than continuing to "
                "propose disruptive actions."
            ),
            confidence=0.4,
            run_id=state.get("run_id"),
            retry_index=int(state.get("retry_count", 0)),
        )
        decision = self.guardian.evaluate(action, incident, severity=incident.severity, record=True)
        decisions = list(state.get("decisions", [])) + [decision.model_dump(mode="json")]
        escalation = _build_escalation(state, decision, incident, degraded=True)
        if self.event_sink:
            self.event_sink("escalation", "raised", {**escalation, "degraded": True})
        if self.trace_sink:
            self.trace_sink(
                _trace(
                    state,
                    "safe_fallback",
                    "Safe fallback engaged",
                    f"Retry limit reached; defaulting to MONITOR and escalating. {decision.reason}",
                    kind="decision",
                )
            )
        return {
            "action": action.model_dump(mode="json"),
            "decisions": decisions,
            "policy_feedback": decision.reason,
            "escalation": escalation,
            "awaiting_human": True,
            "final_verdict": TriageCategory.MONITOR.value,
        }

    # -- HITL gate ----------------------------------------------------------- #
    async def human_gate(self, state: SwarmState, config: RunnableConfig) -> SwarmState:
        """Suspend for human authorisation.

        NOTE: nothing with a side effect may happen before ``interrupt()`` — the
        node re-executes from the top when resumed.  Persisting the escalation
        is therefore done by the caller (pipeline) when it observes
        ``awaiting_human``, not here.
        """
        payload = {
            "incident_id": state.get("incident_id"),
            "run_id": state.get("run_id"),
            "action": state.get("action"),
            "reason": state.get("policy_feedback") or (state.get("escalation") or {}).get("reason", ""),
            "blast_radius": (state.get("escalation") or {}).get("blast_radius", 0),
            "question": (
                "Approve this simulated remediation action? It was escalated because policy requires "
                "human authorisation for this action class or blast radius."
            ),
        }
        if interrupt is not None:
            # Python 3.10 does not propagate the runnable context to this async node.
            context_token = var_child_runnable_config.set(config)
            try:
                decision = interrupt(payload)
            finally:
                var_child_runnable_config.reset(context_token)
        else:  # pragma: no cover - builtin engine never reaches here
            decision = {"approved": False, "note": "no human decision available"}

        approved = bool((decision or {}).get("approved"))
        human = {
            "approved": approved,
            "decided_by": (decision or {}).get("decided_by", "administrator"),
            "note": (decision or {}).get("note", ""),
            "decided_at": iso(),
        }
        # LangGraph re-executes this node from the top when the run resumes, and
        # it does so against its own checkpointed state — so bookkeeping the
        # caller attached to `state["human"]` (a folded or reused escalation
        # reference) is invisible here.  The decision payload itself *is*
        # delivered to interrupt(), so carry the markers through it; otherwise
        # the report loses the reason the decision was made.
        for key in ("deferred_to", "reused_from"):
            if (decision or {}).get(key):
                human[key] = str(decision[key])
            elif (state.get("human") or {}).get(key):
                human[key] = state["human"][key]
        if self.trace_sink:
            self.trace_sink(
                _trace(
                    state,
                    "human_gate",
                    f"Human {'APPROVED' if approved else 'REJECTED'} the escalated action",
                    human.get("note", ""),
                    kind="decision",
                    payload=human,
                )
            )
        return {"human": human, "awaiting_human": False}

    def route_after_human(self, state: SwarmState) -> str:
        human = state.get("human") or {}
        return "execute" if human.get("approved") else "explain"

    # -- execution ----------------------------------------------------------- #
    async def execute(self, state: SwarmState) -> SwarmState:
        raw_action = state.get("action_model") or state.get("action")
        if isinstance(raw_action, ProposedAction):
            action = raw_action
        else:
            action = ProposedAction(**{k: v for k, v in (raw_action or {}).items() if k in ProposedAction.model_fields})
        decisions = state.get("decision_models") or [PolicyDecision(**d) for d in state.get("decisions", [])]
        human = state.get("human") or {}

        record = await asyncio.to_thread(
            self.executor.execute,
            action=action,
            decisions=decisions,
            human_approved=bool(human.get("approved")),
            approved_by=human.get("decided_by"),
            run_id=state.get("run_id"),
            incident_id=state.get("incident_id"),
        )
        if self.trace_sink:
            self.trace_sink(
                _trace(
                    state,
                    "execute",
                    f"Executor {'applied' if record.applied else 'refused'} {action.summary}",
                    record.detail,
                    kind="decision",
                    payload=record.model_dump(mode="json"),
                )
            )
        update: SwarmState = {"execution": record.model_dump(mode="json")}
        if record.applied:
            # The final verdict describes what the SYSTEM did, not what the
            # agent wanted: a passive action that was applied is a MONITOR
            # outcome even if the agent labelled the incident ESCALATE.
            if action.action_type is ActionType.DISMISS:
                update["final_verdict"] = TriageCategory.DISMISS.value
            elif action.action_type in (ActionType.MONITOR, ActionType.ALERT_HUMAN):
                update["final_verdict"] = TriageCategory.MONITOR.value
            else:
                update["final_verdict"] = TriageCategory.CONTAIN.value
        return update

    # -- Agent 7 ------------------------------------------------------------- #
    async def explain(self, state: SwarmState) -> SwarmState:
        incident = _incident_from_state(state)
        decisions = state.get("decisions", [])
        last = decisions[-1] if decisions else {}
        human = state.get("human") or {}
        execution = state.get("execution") or {}

        action = dict(state.get("action") or {})
        if human:
            # Tell the Explainer which way the human ruled, so the report cannot
            # claim an action was applied when it was declined — or when the
            # question was folded into another escalation and never answered.
            action["_human_approved"] = bool(human.get("approved"))
            action["_human_rejected"] = not bool(human.get("approved"))
            if human.get("deferred_to"):
                action["_deferred_to"] = human["deferred_to"]
            if human.get("reused_from"):
                action["_reused_from"] = human["reused_from"]
        # An action that was executed in the simulation is the only case that
        # may be described as applied.
        if execution.get("applied"):
            action["_applied"] = True
        # Add a rendered summary: the Explainer writes it verbatim into the
        # report, and "ISOLATE ws-finance-07" reads far better than a dict.
        if action and "summary" not in action:
            action["summary"] = " ".join(
                str(part)
                for part in (
                    action.get("action_type", ""),
                    action.get("target", ""),
                    f"port {action['port']}" if action.get("port") else "",
                )
                if part
            )

        payload = {
            "run_id": state.get("run_id"),
            "incident": {
                "incident_id": incident.incident_id,
                "severity": incident.severity.value,
                "kill_chain_stage": incident.kill_chain_stage,
                "anchor_host": incident.graph_context.get("anchor_label", incident.anchor_host),
                "alert_count": incident.alert_count,
                "techniques": [f"{t.id} — {t.name}" for t in incident.mitre_techniques],
                # Anonymised: the Explainer's prompt is rendered into the report
                # narrative, so it must not carry raw internal addresses any
                # more than the earlier agents' prompts did.
                "member_hosts": [
                    self.registry.lookup(host).label for host in incident.member_hosts[:10]
                ],
            },
            "narrative": state.get("narrative", {}),
            "hypotheses": state.get("hypotheses", {}),
            "action": action,
            "decision": last,
            "execution": execution,
            "audit": [
                {
                    "decision": d.get("decision"),
                    "rule": d.get("rule_evaluated"),
                    "reason": d.get("reason"),
                    "action": d.get("proposed_action"),
                }
                for d in decisions
            ],
            "human": human,
            "report": {"confidence": (state.get("narrative") or {}).get("confidence", 0.6)},
        }
        result = await self.explainer.run(payload)

        report = _assemble_report(state, incident, result, decisions, human, execution)
        return {"report": report.model_dump(mode="json")}


# Orchestrator
class SwarmOrchestrator:
    """Runs the swarm for one incident; supports suspend/resume for HITL."""

    def __init__(
        self,
        router: LLMRouter,
        guardian: PolicyGuardian,
        executor: SafeActionExecutor,
        enricher: ThreatIntelEnricher,
        registry: AssetRegistry,
        config: dict | None = None,
        trace_sink: Callable | None = None,
        event_sink: Callable | None = None,
        db=None,
    ):
        self.cfg = config or {}
        self.router = router
        self.guardian = guardian
        self.executor = executor
        self.enricher = enricher
        self.registry = registry
        self.trace_sink = trace_sink
        self.event_sink = event_sink
        self.db = db
        self.engine = _resolve_engine(self.cfg.get("engine", "auto"))
        self.nodes = SwarmNodes(router, guardian, executor, enricher, registry, trace_sink, event_sink, self.cfg)
        self.max_retries = int(self.cfg.get("max_retries", guardian.max_retries))
        self._runs: dict[str, SwarmState] = {}
        self._graph = None
        self._checkpointer = None
        self._checkpointer_cm = None
        self._async_started = False
        self.engine_degraded_reason: str | None = None
        self.completed_runs = 0
        self.failed_runs = 0


    def build_graph(self):
        """Compile the LangGraph state machine (with checkpointer for HITL)."""
        if not LANGGRAPH_AVAILABLE:
            return None
        graph = StateGraph(SwarmState)
        graph.add_node("normalize", self.nodes.normalize)
        graph.add_node("enrich", self.nodes.enrich)
        graph.add_node("correlate", self.nodes.correlate)
        graph.add_node("hypothesize", self.nodes.hypothesize)
        graph.add_node("verdict", self.nodes.verdict)
        graph.add_node("policy_gate", self.nodes.policy_gate)
        graph.add_node("safe_fallback", self.nodes.safe_fallback)
        graph.add_node("human_gate", self.nodes.human_gate)
        graph.add_node("execute", self.nodes.execute)
        graph.add_node("explain", self.nodes.explain)

        graph.set_entry_point("normalize")
        graph.add_edge("normalize", "enrich")
        graph.add_edge("enrich", "correlate")
        graph.add_edge("correlate", "hypothesize")
        graph.add_edge("hypothesize", "verdict")
        graph.add_edge("verdict", "policy_gate")
        graph.add_conditional_edges(
            "policy_gate",
            self.nodes.route_after_policy,
            {"verdict": "verdict", "execute": "execute", "human_gate": "human_gate", "safe_fallback": "safe_fallback", "explain": "explain"},
        )
        graph.add_edge("safe_fallback", "human_gate")
        graph.add_conditional_edges(
            "human_gate",
            self.nodes.route_after_human,
            {"execute": "execute", "explain": "explain"},
        )
        graph.add_edge("execute", "explain")
        graph.add_edge("explain", END)

        if self._checkpointer is None:
            self._checkpointer = _make_checkpointer(self.cfg)
        checkpointer = self._checkpointer if _is_valid_checkpointer(self._checkpointer) else None

        try:
            return graph.compile(checkpointer=checkpointer)
        except Exception:  # noqa: BLE001 - never let a library version fail every incident
            log.warning(
                "langgraph compile failed with checkpointer=%s; retrying without one",
                type(checkpointer).__name__, exc_info=True,
            )
        try:
            return graph.compile()
        except Exception:  # noqa: BLE001
            log.warning(
                "langgraph could not compile this graph in this environment; "
                "falling back to the built-in deterministic engine",
                exc_info=True,
            )
            self._degrade_to_builtin("graph compilation failed")
            return None

    @property
    def graph(self):
        if self._graph is None:
            self._graph = self.build_graph()
        return self._graph


    async def astart(self) -> None:
        """Enter an optional async checkpointer (called from the app's startup).

        Only the SQLite saver needs this, because it is an async context
        manager rather than a plain object.  Called by the pipeline before the
        first run; harmless when the in-memory saver is in use.
        """
        if self._checkpointer is not None:
            return
        kind = str(self.cfg.get("checkpointer", "memory")).lower()
        if kind == "sqlite" and LANGGRAPH_AVAILABLE:
            try:
                from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver  # type: ignore

                Path(str(self.cfg.get("checkpoint_db", "data/checkpoints.sqlite"))).parent.mkdir(
                    parents=True, exist_ok=True
                )
                cm = AsyncSqliteSaver.from_conn_string(str(self.cfg.get("checkpoint_db")))
                saver = await cm.__aenter__()
                if not _is_valid_checkpointer(saver):
                    raise TypeError(f"unexpected saver type {type(saver).__name__}")
                self._checkpointer_cm = cm
                self._checkpointer = saver
                self._graph = None  # rebuild against the durable saver
                log.info("HITL checkpoints persisted to %s", self.cfg.get("checkpoint_db"))
            except Exception:  # noqa: BLE001
                log.warning("sqlite checkpointer unavailable; using in-memory", exc_info=True)
        if self._checkpointer is None:
            self._checkpointer = _make_checkpointer(self.cfg)

    async def _ensure_checkpointer(self) -> None:
        """Idempotent: guarantee the checkpointer exists before the graph is built.

        Called at the top of :meth:`run`, so callers that never call
        ``astart()`` (the CLI, batch evaluation) still get identical behaviour.
        """
        if self._async_started:
            return
        self._async_started = True
        try:
            await self.astart()
        except Exception:  # noqa: BLE001 - never block a run on checkpointer setup
            log.warning("checkpointer setup failed; continuing with the default", exc_info=True)

    async def aclose(self) -> None:
        """Release the async checkpointer, if one was opened."""
        cm, self._checkpointer_cm = getattr(self, "_checkpointer_cm", None), None
        if cm is not None:
            try:
                await cm.__aexit__(None, None, None)
            except Exception:  # pragma: no cover
                log.debug("error closing checkpointer", exc_info=True)

    def _degrade_to_builtin(self, reason: str) -> None:
        """Switch to the deterministic engine after a LangGraph failure.

        A single library incompatibility must not leave the network
        unsupervised, so the swarm keeps working (the node functions are the
        same objects) and the dashboard is told what happened.
        """
        if self.engine != "builtin":
            log.warning("swarm engine degraded to builtin: %s", reason)
            self.engine = "builtin"
            self.engine_degraded_reason = reason
            self._graph = None
            if self.event_sink:
                self.event_sink("system", "engine_degraded", {"reason": reason, "engine": "builtin"})


    async def run(self, incident: Incident) -> SwarmState:
        """Execute the swarm until completion or human suspension."""
        await self._ensure_checkpointer()
        started = time.perf_counter()
        initial = self._initial_state(incident)
        self._runs[incident.run_id] = initial

        if self.trace_sink:
            self.trace_sink(
                _trace(
                    initial,
                    "pipeline",
                    f"Triage started for {incident.incident_id}",
                    f"{incident.alert_count} alerts · {incident.severity.value} · "
                    f"{incident.kill_chain_stage} · anchor {incident.graph_context.get('anchor_label', incident.anchor_host)}",
                    kind="start",
                )
            )

        try:
            state: SwarmState | None = None
            if self.engine == "langgraph":
                graph = self.graph
                if graph is not None:
                    try:
                        state = await self._run_langgraph(initial, incident)
                    except Exception as exc:  # noqa: BLE001
                        # A LangGraph failure is a library/environment problem,
                        # not an incident problem.  Degrade once and re-run the
                        # same incident on the deterministic engine rather than
                        # reporting FAILED and leaving the network unsupervised.
                        self._degrade_to_builtin(f"{type(exc).__name__}: {exc}")
                        log.warning(
                            "langgraph run failed for %s; retrying on the builtin engine",
                            incident.incident_id, exc_info=True,
                        )
                        state = None
            if state is None:
                state = await self._run_builtin(initial, incident)
        except Exception as exc:  # noqa: BLE001
            self.failed_runs += 1
            log.exception("swarm run failed for %s", incident.incident_id)
            state = {**initial, "error": f"{type(exc).__name__}: {exc}", "final_verdict": "FAILED"}

        state["metrics"] = {
            **(state.get("metrics") or {}),
            "latency_s": round(time.perf_counter() - started, 3),
        }
        self._runs[incident.run_id] = state
        if not state.get("error"):
            self.completed_runs += 1
        if self.event_sink:
            self.event_sink(
                "incident",
                "run_finished" if not state.get("error") else "run_failed",
                {
                    "incident_id": incident.incident_id,
                    "run_id": incident.run_id,
                    "status": "AWAITING_HUMAN" if state.get("awaiting_human") else (
                        "FAILED" if state.get("error") else "RESOLVED"
                    ),
                    "final_verdict": state.get("final_verdict"),
                    "latency_s": state["metrics"]["latency_s"],
                    "retries": int(state.get("retry_count", 0)),
                    "error": state.get("error"),
                    "awaiting_human": bool(state.get("awaiting_human")),
                },
            )
        return state


    def _graph_config(self, thread_id: str) -> dict:
        """Invocation config shared by run() and resume().

        The recursion limit is *derived* from the retry budget rather than
        hard-coded so that a raised ``swarm.max_retries`` cannot silently
        exceed it and degrade the engine again.  Raising it is not the fix for
        a non-converging loop — the verdict node's ``retry_count`` accounting
        is — it is just headroom (every DAG hop of one attempt costs 2 steps:
        verdict -> policy_gate).
        """
        per_attempt = 2
        fixed_hops = 12  # normalize..hypothesize + safe_fallback/human_gate/explain
        limit = fixed_hops + per_attempt * (max(0, self.max_retries) + 1)
        return {
            "configurable": {"thread_id": thread_id},
            "recursion_limit": max(50, limit),
        }

    async def _run_langgraph(self, initial: SwarmState, incident: Incident) -> SwarmState:
        config = self._graph_config(incident.run_id)
        graph = self.graph
        if graph is None:  # pragma: no cover - guarded by the caller
            raise RuntimeError("langgraph engine selected but no graph is available")
        result = await graph.ainvoke(initial, config=config)
        state: SwarmState = {**initial, **{k: v for k, v in result.items() if v is not None}}

        # LangGraph reports a suspension through the checkpoint state, not the
        # returned dict: check `.next` to see whether the human gate is pending.
        try:
            snapshot = await graph.aget_state(config)
            if snapshot and snapshot.next:
                state["awaiting_human"] = True
                # Same persistence contract as the builtin runner: a suspended
                # run must survive a process restart, otherwise an escalation
                # raised before a redeploy could never be answered.
                self._persist_pending(state)
                if self.trace_sink:
                    self.trace_sink(
                        _trace(
                            state,
                            "human_gate",
                            "Awaiting human authorisation",
                            (state.get("escalation") or {}).get("reason", ""),
                            kind="decision",
                        )
                    )
        except Exception:  # pragma: no cover
            log.debug("could not read graph state", exc_info=True)
        return state

    async def _run_builtin(self, initial: SwarmState, incident: Incident) -> SwarmState:
        """Identical control flow without LangGraph (deterministic, restart-safe)."""
        state: SwarmState = dict(initial)
        node = "normalize"
        guard = 0
        while node != "end" and guard < 50:
            guard += 1
            if node == "normalize":
                state.update(await self.nodes.normalize(state))
                node = "enrich"
            elif node == "enrich":
                state.update(await self.nodes.enrich(state))
                node = "correlate"
            elif node == "correlate":
                state.update(await self.nodes.correlate(state))
                node = "hypothesize"
            elif node == "hypothesize":
                state.update(await self.nodes.hypothesize(state))
                node = "verdict"
            elif node == "verdict":
                state.update(await self.nodes.verdict(state))
                node = "policy_gate"
            elif node == "policy_gate":
                state.update(await self.nodes.policy_gate(state))
                if state.get("awaiting_human"):
                    # Persist the full state so a human decision can be applied
                    # even after a process restart.
                    self._persist_pending(state)
                    if self.trace_sink:
                        self.trace_sink(
                            _trace(
                                state,
                                "human_gate",
                                "Awaiting human authorisation",
                                (state.get("escalation") or {}).get("reason", ""),
                                kind="decision",
                            )
                        )
                    return {**state, "awaiting_human": True}
                route = self.nodes.route_after_policy(state)
                if route == "verdict":
                    # NB: ``retry_count`` is advanced by the verdict node itself
                    # (see SwarmNodes.verdict) so that this runner and the
                    # LangGraph graph share exactly one accounting site.
                    node = "verdict"
                elif route == "safe_fallback":
                    state.update(await self.nodes.safe_fallback(state))
                    self._persist_pending(state)
                    return {**state, "awaiting_human": True}
                else:
                    node = route
            elif node == "execute":
                state.update(await self.nodes.execute(state))
                node = "explain"
            elif node == "explain":
                state.update(await self.nodes.explain(state))
                node = "end"
            else:  # pragma: no cover
                log.error("builtin runner reached unknown node %s", node)
                break
        return state


    async def resume(self, run_id: str, decision: dict[str, Any]) -> SwarmState | None:
        """Apply a human decision and continue the run.

        Two paths, tried in order:

        1. **Live thread.**  The LangGraph checkpoint still exists in this
           process: resume with ``Command(resume=...)``.
        2. **Cold resume.**  The process restarted, or the builtin engine is in
           use: replay from the persisted state snapshot, skipping the agents
           that already ran (the LLM calls are *not* repeated — important for
           both cost and determinism).
        """
        state = self._runs.get(run_id)
        if state is None:
            state = self._load_pending(run_id)
        if state is None:
            log.warning("no run found for resume: %s", run_id)
            return None

        state["human"] = {
            "approved": bool(decision.get("approved")),
            "decided_by": decision.get("decided_by", "administrator"),
            "note": decision.get("note", ""),
            "decided_at": iso(),
        }
        # System-initiated resolutions carry a pointer to the escalation that
        # already holds the human's attention (duplicate suppression or reuse).
        for key in ("deferred_to", "reused_from"):
            if decision.get(key):
                state["human"][key] = str(decision[key])
        state["awaiting_human"] = False

        # Prefer the live thread (LangGraph's own checkpoint still holds the
        # interrupt); fall back to the persisted snapshot if it is gone.
        langgraph_graph = self.graph if self.engine == "langgraph" else None
        if langgraph_graph is not None and Command is not None:
            try:
                config = self._graph_config(run_id)
                snapshot = await langgraph_graph.aget_state(config)
                if snapshot and snapshot.next:
                    result = await langgraph_graph.ainvoke(Command(resume=decision), config=config)
                    merged: SwarmState = {**state, **{k: v for k, v in result.items() if v is not None}}
                    if self.trace_sink and merged.get("human"):
                        self.trace_sink(
                            _trace(
                                merged,
                                "human_gate",
                                f"Human {'APPROVED' if decision.get('approved') else 'REJECTED'} the escalated action",
                                decision.get("note", ""),
                                kind="decision",
                                payload=merged["human"],
                            )
                        )
                    self._runs[run_id] = merged
                    return merged
            except Exception:  # noqa: BLE001 - fall through to cold resume
                log.warning("live resume failed for %s; using cold resume", run_id, exc_info=True)

        # Cold resume.
        if self.trace_sink:
            self.trace_sink(
                _trace(
                    state,
                    "human_gate",
                    f"Human {'APPROVED' if decision.get('approved') else 'REJECTED'} the escalated action",
                    decision.get("note", ""),
                    kind="decision",
                    payload=state["human"],
                )
            )
        if state["human"]["approved"]:
            state.update(await self.nodes.execute(state))
        state.update(await self.nodes.explain(state))
        self._runs[run_id] = state
        return state


    def _initial_state(self, incident: Incident) -> SwarmState:
        return {
            "run_id": incident.run_id,
            "incident_id": incident.incident_id,
            "incident": incident.model_dump(mode="json"),
            "retry_count": 0,
            "decisions": [],
            "alerts": [],
            "mask_map": {},
            "reverse_map": {},
            "intel": {},
            "narrative": {},
            "hypotheses": {},
            "action": {},
            "execution": None,
            "human": None,
            "awaiting_human": False,
            "escalation": None,
            "report": {},
            "final_verdict": "",
            "error": None,
            "started_at": time.time(),
            "metrics": {},
        }

    # -- pending-run persistence (HITL across restarts) --------------------- #
    def _persist_pending(self, state: SwarmState) -> None:
        if self.db is None:
            return
        payload = {k: v for k, v in state.items() if k != "incident"}
        payload["incident"] = state.get("incident", {})
        self.db.set_kv(f"pending_run:{state.get('run_id')}", payload)

    def _load_pending(self, run_id: str) -> SwarmState | None:
        if self.db is None:
            return None
        data = self.db.get_kv(f"pending_run:{run_id}")
        if not isinstance(data, dict):
            return None
        return dict(data)  # type: ignore[return-value]

    def get_state(self, run_id: str) -> SwarmState | None:
        return self._runs.get(run_id) or self._load_pending(run_id)

    def stats(self) -> dict:
        return {
            "engine": self.engine if (self.engine == "builtin" or LANGGRAPH_AVAILABLE) else "builtin",
            "langgraph_available": LANGGRAPH_AVAILABLE,
            "engine_degraded": bool(self.engine_degraded_reason),
            "engine_degraded_reason": self.engine_degraded_reason,
            "checkpointer": type(self._checkpointer).__name__ if self._checkpointer else None,
            "active_runs": len(self._runs),
            "completed_runs": self.completed_runs,
            "failed_runs": self.failed_runs,
            "max_retries": self.max_retries,
        }


def _resolve_engine(requested: Any) -> str:
    """Map the configured engine onto what this environment can actually run.

    ``auto`` (the default) means "LangGraph when it is installed and importable,
    otherwise the built-in deterministic runner" — so the system boots on a
    machine where the optional dependency is missing instead of failing at the
    first incident.
    """
    name = str(requested or "auto").lower()
    if name in ("auto", ""):
        return "langgraph" if LANGGRAPH_AVAILABLE else "builtin"
    if name == "langgraph" and not LANGGRAPH_AVAILABLE:
        log.warning("swarm.engine=langgraph requested but langgraph is not installed; using builtin")
        return "builtin"
    if name not in ("langgraph", "builtin"):
        log.warning("unknown swarm engine %r; using builtin", requested)
        return "builtin"
    return name


def _is_valid_checkpointer(obj: Any) -> bool:
    """True only for something ``graph.compile()`` will actually accept.

    ``ensure_valid_checkpointer`` (langgraph/types.py) accepts a
    ``BaseCheckpointSaver``, or ``True``/``False``/``None``.  Anything else
    raises ``TypeError`` at compile time — which, if it happens inside a run,
    fails *every* incident, so the value is validated here instead of trusted.
    """
    if obj is None or isinstance(obj, bool):
        return True
    try:
        from langgraph.checkpoint.base import BaseCheckpointSaver
    except Exception:  # pragma: no cover - langgraph not installed at all
        return False
    return isinstance(obj, BaseCheckpointSaver)


def _memory_saver():
    """The durable-enough default: valid, synchronous, and always available."""
    try:
        from langgraph.checkpoint.memory import InMemorySaver

        return InMemorySaver()
    except Exception:  # pragma: no cover - langgraph absent
        return None


def _make_checkpointer(cfg: dict):
    """Build a checkpointer that ``graph.compile()`` will accept.

    A trap worth documenting, because it is silent on a machine without
    ``langgraph-checkpoint-sqlite`` installed and fatal on one with it:
    ``AsyncSqliteSaver.from_conn_string()`` is decorated with
    ``@asynccontextmanager``, so it returns an *async context manager*, not a
    saver.  Passing that return value to ``compile()`` raises::

        TypeError: Invalid checkpointer provided.
            Received _AsyncGeneratorContextManager.

    The SQLite saver is therefore entered explicitly from async code in
    :meth:`SwarmOrchestrator.astart`; this function only ever returns a real
    saver or ``None``.  Cross-restart durability of a suspended run does not
    depend on it either way — that is carried by the pipeline's own
    ``pending_run:<run_id>`` snapshot and cold resume path.
    """
    kind = str(cfg.get("checkpointer", "memory")).lower()
    if kind in ("none", "off", "false"):
        return None
    return _memory_saver()


def _incident_from_state(state: SwarmState) -> Incident:
    cached = state.get("incident_model")
    if isinstance(cached, Incident):
        return cached
    data = state.get("incident")
    if isinstance(data, Incident):
        state["incident_model"] = data
        return data
    if isinstance(data, dict):
        model = Incident(**data)
        state["incident_model"] = model
        return model
    return Incident()


def _action_candidates(incident: Incident, normalized: dict, registry) -> dict[str, Any]:
    """Concrete, anonymised targets the VerdictAgent may reference."""
    ctx = incident.graph_context or {}
    label = ctx.get("anchor_label") or incident.anchor_host
    ports: dict[int, int] = {}
    for ng in normalized.get("alerts", []):
        port = ng.get("dport")
        if port:
            ports[int(port)] = ports.get(int(port), 0) + int(ng.get("n", 1))

    member_labels = []
    for host in incident.member_hosts[:8]:
        asset = registry.lookup(host)
        member_labels.append(
            {"label": asset.label, "role": asset.role, "critical": asset.is_critical, "tags": asset.tags}
        )

    return {
        "anchor_host": label,
        "anchor_role": ctx.get("anchor_role", "unknown"),
        "anchor_is_critical": bool(ctx.get("anchor_is_critical")),
        "primary_port": max(ports, key=ports.get) if ports else None,
        "observed_ports": sorted(ports, key=lambda p: -ports[p])[:6],
        "member_hosts": member_labels,
        "external_indicators": normalized.get("external_indicators", []),
        "dependents_count": len(ctx.get("dependents", []) or []),
    }


def _anomaly_evidence(incident: Incident, normalized: dict) -> list[dict[str, Any]]:
    """ML evidence, attached per host but described in plain language."""
    ctx = incident.graph_context or {}
    evidence = [
        {
            "host": ctx.get("anchor_label", incident.anchor_host),
            "anomaly_score": round(incident.max_anomaly_score, 4),
            "interpretation": "graph-feature anomaly score from the Isolation Forest",
        }
    ]
    for host, score in list((incident.graph_context or {}).get("member_scores", {}).items())[:4]:
        evidence.append({"host": host, "anomaly_score": round(float(score), 4), "interpretation": "peer host score"})
    return evidence


def _build_escalation(state: SwarmState, decision: PolicyDecision, incident: Incident, degraded: bool = False) -> dict[str, Any]:
    """Payload persisted for the HITL queue and pushed to the dashboard."""
    return {
        "id": new_id("esc-"),
        "run_id": state.get("run_id"),
        "incident_id": incident.incident_id,
        "created_at": iso(),
        "status": "PENDING",
        "severity": incident.severity.value,
        "action": (state.get("action") or {}),
        "action_summary": decision.proposed_action.summary,
        "reason": decision.reason,
        "rule_evaluated": decision.rule_evaluated,
        "blast_radius": decision.blast_radius,
        "decision_id": decision.decision_id,
        "narrative": (state.get("narrative") or {}).get("attack_narrative", "")[:600],
        "anchor": incident.anchor_host,
        "anchor_label": (incident.graph_context or {}).get("anchor_label", incident.anchor_host),
        "degraded": degraded,
        "question": (
            "Self-correction exhausted — approve monitoring and human follow-up?"
            if degraded
            else "Approve this simulated remediation action?"
        ),
    }


def _assemble_report(
    state: SwarmState,
    incident: Incident,
    explainer: dict,
    decisions: list[dict],
    human: dict,
    execution: dict,
) -> IncidentReport:
    """Merge agent outputs into the final Incident Report (schema 5)."""
    narrative = state.get("narrative") or {}
    hypotheses = state.get("hypotheses") or {}
    action = state.get("action") or {}
    last = decisions[-1] if decisions else {}

    applied = bool(execution.get("applied"))
    if applied and human.get("reused_from"):
        action_status = f"APPLIED (simulated) — reusing the decision on {human['reused_from']}"
    elif applied:
        action_status = "APPLIED (simulated)"
    elif human.get("deferred_to"):
        action_status = f"DEFERRED — identical action already awaiting decision ({human['deferred_to']})"
    elif human and not human.get("approved"):
        action_status = "REJECTED BY HUMAN"
    elif last.get("decision") == "DENY":
        action_status = "REFUSED BY POLICYGUARDIAN"
    else:
        action_status = "NOT APPLIED"

    return IncidentReport(
        incident_id=incident.incident_id,
        run_id=state.get("run_id"),
        severity=incident.severity,
        title=explainer.get("title", ""),
        summary=explainer.get("executive_summary", ""),
        attack_narrative=narrative.get("attack_narrative", ""),
        hypotheses=hypotheses.get("hypotheses", []),
        evidence_gaps=hypotheses.get("evidence_gaps", []),
        mitre_tactics=[f"{t.id} — {t.name} ({t.tactic})" for t in incident.mitre_techniques],
        kill_chain_stage=incident.kill_chain_stage,
        action_taken=action.get("summary") or f"{action.get('action_type', 'NONE')} {action.get('target', '')}".strip(),
        action_status=action_status,
        policy_verdict=str(last.get("decision", "")),
        human_approved=bool(human.get("approved")),
        approved_by=human.get("decided_by") if human else None,
        impact=coerce_str(explainer.get("impact", "")),
        recommended_followups=coerce_str_list(explainer.get("recommended_followups", [])),
        executive_summary=coerce_str(explainer.get("executive_summary", "")),
        # Not the hand-rolled `isdigit()` test this used to carry: that
        # accepted "0.75" only by accident of `replace(".", "", 1)`, refused
        # "1e-1", and — through the `or 0.6` — turned a reported confidence of
        # 0.0 into 0.6.  The shared helper clamps, rejects non-finite values
        # and keeps a real zero.
        confidence=coerce_confidence(explainer.get("confidence"), 0.6),
        provider=explainer.get("provider", "offline"),
        latency_seconds=coerce_float((state.get("metrics") or {}).get("latency_s"), 0.0),
        tokens_used=coerce_int((state.get("metrics") or {}).get("tokens"), 0),
        cost_usd=coerce_float((state.get("metrics") or {}).get("cost_usd"), 0.0),
    )


def _trace(state: SwarmState, node: str, title: str, detail: str = "", kind: str = "output", payload: dict | None = None):
    from triagelattice.schemas import TraceEvent

    return TraceEvent(
        run_id=state.get("run_id"),
        incident_id=state.get("incident_id"),
        node=node,
        agent=node,
        kind=kind,  # type: ignore[arg-type]
        title=title,
        detail=detail,
        payload=payload or {},
    )


__all__ = ["SwarmOrchestrator", "SwarmState", "SwarmNodes", "LANGGRAPH_AVAILABLE"]
