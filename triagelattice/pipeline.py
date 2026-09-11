"""End-to-end pipeline: telemetry → predictive engine → swarm → persistence.

Owns the runtime wiring and the two background workers:

* **Ingestion worker** — pulls telemetry batches from the active source and
  feeds the predictive engine.  Batch processing runs in a thread so the
  CPU-bound graph/ML work never blocks the WebSocket event loop.
* **Swarm worker** — consumes incidents from an asyncio queue **concurrently at
  1** .  Strict sequencing is what keeps the pipeline inside both the provider
  rate limit and the 60-second latency objective (NFR3): incidents triage in
  arrival order, and a burst of ten incidents queues rather than stampedes.

Persistence happens at every hand-off, so the dashboard is never showing state
that only exists in memory.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from pathlib import Path
from datetime import datetime
from collections import deque
from typing import Any

from triagelattice.audit import AuditLog
from triagelattice.config import Settings
from triagelattice.events import EventBus, EventStore
from triagelattice.governance.assets import AssetRegistry
from triagelattice.governance.executor import SafeActionExecutor, SimulatedTopology
from triagelattice.governance.guardian import PolicyGuardian
from triagelattice.hardware import HardwareProfiler
from triagelattice.intel.cache import IntelCache
from triagelattice.intel.enricher import ThreatIntelEnricher
from triagelattice.intel.offline_source import load_seed_file
from triagelattice.intel.providers import build_providers
from triagelattice.integrations import ExternalIntelService
from triagelattice.llm.router import LLMRouter
from triagelattice.pipeline_components import (
    DemoModeDisabled,
    EnrichmentCoordinator,
    IncidentLifecycleManager,
    ReplayCoordinator,
)
from triagelattice.predictive.engine import PredictiveEngine
from triagelattice.schemas import (
    HUMAN_OWNED_STATUSES,
    AgentRunResult,
    Incident,
    IncidentReport,
    IncidentStatus,
    Severity,
    TraceEvent,
    iso,
    utcnow,
)
from triagelattice.storage import Database
from triagelattice.swarm.orchestrator import SwarmOrchestrator
from triagelattice.telemetry.base import TelemetryBatch, TelemetrySource, build_source

#: Upper bound on the replay acceleration factor.  A replay is a *demo*
#: control, so the ceiling is generous — but it is a ceiling: without one, a
#: caller can ask for a speed of 1e300, the source's internal timing maths
#: collapses to zero, and the replay silently finishes before the operator
#: sees anything.  Tests legitimately replay at 1200x-2000x, so the bound
#: sits well above any human-chosen value.
MAX_REPLAY_SPEED = 10_000.0

log = logging.getLogger("sf.pipeline")


def _epoch(stamp: str | None) -> float:
    """Parse an ISO timestamp into epoch seconds (0.0 when unavailable)."""
    if not stamp:
        return 0.0
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


class SentinelPipeline:
    """The composed application. One instance per process."""

    def __init__(self, settings: Settings, bus: EventBus | None = None):
        self.settings = settings
        self.bus = bus or EventBus(buffer_size=int(settings.get("api.event_buffer_size", 500)))
        self.started_at = time.time()

        # Infrastructure
        self.db = Database(settings.db_path)
        self.audit = AuditLog(settings.audit_path)
        self.hardware = HardwareProfiler(
            settings.get("profile.thresholds_gb", {}),
            settings.get("profile.override", "auto"),
        )
        self.hw = self.hardware.apply_override(self.hardware.detect())

        # Governance
        self.registry = AssetRegistry.from_yaml(settings.assets_path)
        self.guardian = PolicyGuardian(
            registry=self.registry,
            policy=settings.section("policy"),
            audit=self.audit,
            event_sink=self.bus.publish,
        )
        self.topology = SimulatedTopology([a.ip for a in self.registry.all_assets()])
        self.executor = SafeActionExecutor(
            config=settings.section("executor"),
            event_sink=self.bus.publish,
            db=self.db,
            topology=self.topology,
        )
        self.db.save_assets([a.model_dump(mode="json") for a in self.registry.all_assets()])

        # Reasoning
        self.router = LLMRouter(
            config=settings.section("llm"), settings=settings, db=self.db, event_sink=self.bus.publish
        )
        self.intel_cache = IntelCache(self.db, ttl_hours=float(settings.get("intel.cache_ttl_hours", 24)))
        # Operator-editable indicator table.  The bundled scenarios work without
        # it, but an SME needs somewhere to record its own trusted SaaS endpoints
        # and its own confirmed-bad addresses without editing Python.
        self.intel_seed_entries = load_seed_file(
            settings.path("intel.offline_seed_path", "data/intel_seed.json")
        )
        self.enricher = ThreatIntelEnricher(
            cache=self.intel_cache,
            providers=build_providers(settings.section("intel"), settings),
            config=settings.section("intel"),
            event_sink=self.bus.publish,
        )
        # external integrations
        # Geolocation, reputation, the CISA KEV catalogue and the escalation
        # webhook.  Everything it does is bounded by `integrations.timeout_seconds`
        # and cached in memory, and every method it exposes returns a labelled
        # fallback rather than raising: an enrichment is an improvement on an
        # incident, never a dependency of triage.
        self.integrations = ExternalIntelService(
            settings,
            settings.section("integrations"),
            intel_cache=self.intel_cache,
            enricher=self.enricher,
        )
        self.orchestrator = SwarmOrchestrator(
            router=self.router,
            guardian=self.guardian,
            executor=self.executor,
            enricher=self.enricher,
            registry=self.registry,
            config=settings.section("swarm"),
            trace_sink=self._on_trace,
            event_sink=self._on_event,
            db=self.db,
        )

        # Detection
        self.engine = PredictiveEngine(
            registry=self.registry,
            config=settings.section("predictive"),
            mitre_path=str(settings.mitre_map_path),
            bus=self.bus,
        )
        self.engine.on_incident = self._on_incident

        # Runtime state
        self.source: TelemetrySource | None = None
        self.ingestion_task: asyncio.Task | None = None
        self.swarm_task: asyncio.Task | None = None
        self.incident_queue: asyncio.PriorityQueue[Any] = asyncio.PriorityQueue(maxsize=200)
        self._queue_counter: int = 0
        #: External enrichment that is *not* on the triage path.  Bounded twice:
        #: by a semaphore (concurrency) and by an in-flight set (one job per
        #: incident), so a replay cannot turn the dashboard into an outbound
        #: flood.  See :meth:`_schedule_enrichment`.
        self._enrich_tasks: set[str] = set()
        self._enrich_semaphore: asyncio.Semaphore | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self._kev_task: asyncio.Task | None = None
        self.paused = asyncio.Event()
        self.paused.set()
        self.stop_flag = False
        self.active_runs: dict[str, dict[str, Any]] = {}
        # incident_id → the evidence snapshot at its last triage
        self._triaged: dict[str, dict[str, Any]] = {}
        # Remember a declined status change so replay batches don't repeat the same note.
        self._declined_status: dict[str, str] = {}
        self.completed_runs: deque[dict[str, Any]] = deque(maxlen=200)
        self.trace_buffer: deque[dict] = deque(maxlen=600)
        self.event_sink = EventStore(self.bus)
        self.counters = {
            "batches": 0,
            "alerts": 0,
            "incidents": 0,
            "runs_completed": 0,
            "runs_failed": 0,
            "runs_awaiting_human": 0,
            "escalations": 0,
            "executions": 0,
            "kev_elevations": 0,
        }
        # Modular coordinators
        self.replay_coord = ReplayCoordinator(self)
        self.enrichment_coord = EnrichmentCoordinator(self)
        self.lifecycle_mgr = IncidentLifecycleManager(self)

    # Startup
    def start(self) -> None:
        """Kick off the background workers.  Safe to call once from startup."""
        loop = None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        self._loop = loop
        self.loop = loop
        if loop is not None:
            self.bus.bind_loop(loop)
            if self._enrich_semaphore is None:
                self._enrich_semaphore = asyncio.Semaphore(2)
            if self._kev_task is None:
                self._kev_task = self._start_kev_refresh()
            if self.swarm_task is None or self.swarm_task.done():
                self.swarm_task = asyncio.create_task(self._swarm_worker(), name="sf-swarm")
        self.publish_system_event("startup", "pipeline started")

    async def shutdown(self) -> None:
        self.stop_flag = True
        self.paused.set()
        if self.source is not None:
            self.source.stop()
        for task in (self.ingestion_task, self.swarm_task, self._kev_task):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
        await self.orchestrator.aclose()
        self.db.close()

    # Telemetry control
    async def astart(self) -> None:
        """Async startup: initializes loop handles, orchestrator, and background tasks."""
        self.start()
        await self.orchestrator.astart()

    def _start_kev_refresh(self):
        """Load the CISA catalogue in the background, once, at startup.

        Background on purpose: it is a 1.7 MB document on a 20 s leash, and the
        server must be answering requests while it arrives.  The mirror on disk
        covers the case where the fetch never succeeds at all.  Failures are
        logged at info level — a deployment with no internet is a supported
        deployment, not an error condition.
        """
        service = getattr(self, "integrations", None)
        if service is None or not service.enabled:
            return None

        async def refresh():
            try:
                state = await service.kev.refresh()
                log.info(
                    "CISA KEV catalogue: %s entries (source=%s, version=%s)",
                    state.get("entries"),
                    state.get("source"),
                    state.get("catalog_version"),
                )
            except Exception:  # noqa: BLE001
                log.info("CISA KEV refresh failed; the mirror will be used if present", exc_info=True)

        return asyncio.create_task(refresh(), name="sf-kev-refresh")

    @property
    def demo_enabled(self) -> bool:
        """Whether the demonstration surface (replays, scenarios) is available."""
        return bool(self.settings.get("demo.enabled", True))

    async def start_replay(self, scenario: str | None = None, speed: float | None = None, loop: bool = False) -> dict:
        return await self.replay_coord.start_replay(scenario, speed, loop)

    async def stop_telemetry(self) -> None:
        await self.replay_coord.stop_telemetry()

    def pause(self) -> None:
        self.replay_coord.pause()

    def resume(self) -> None:
        self.replay_coord.resume()

    def _scenario_path(self, name: str):
        return self.replay_coord.scenario_path(name)

    def _telemetry_mode(self) -> str:
        return self.replay_coord.telemetry_mode()

    async def _ingestion_worker(self) -> None:
        await self.replay_coord.ingestion_worker()

    async def _swarm_worker(self) -> None:
        """Sequential swarm runner — one incident at a time, by design."""
        log.info("swarm worker started (max_retries=%s, provider=%s)", self.orchestrator.max_retries, self.router.provider_name)
        try:
            while not self.stop_flag:
                item = await self.incident_queue.get()
                incident = item[2] if isinstance(item, tuple) and len(item) == 3 else item
                try:
                    await self._triage(incident)
                except Exception:  # noqa: BLE001
                    log.exception("triage failed for %s", incident.incident_id)
                    self.counters["runs_failed"] += 1
                    self.db.update_incident_status(incident.incident_id, IncidentStatus.FAILED.value)
                finally:
                    self.incident_queue.task_done()
        except asyncio.CancelledError:
            log.info("swarm worker cancelled")
            raise

    # Modular collaborator delegations (enrichment & lifecycle)
    def _restore_enrichment(self, incident: Incident) -> bool:
        return self.enrichment_coord.restore_enrichment(incident)

    def _schedule_enrichment(self, incident: Incident) -> bool:
        return self.enrichment_coord.schedule_enrichment(incident)

    def _status_is_human_owned(self, incident_id: str) -> bool:
        return self.lifecycle_mgr.status_is_human_owned(incident_id)

    def _engine_status(
        self,
        incident_id: str,
        status: str,
        *,
        note: str = "",
        extra: dict | None = None,
    ) -> bool:
        return self.lifecycle_mgr.engine_status(incident_id, status, note=note, extra=extra)

    def _save_incident(self, incident: Incident) -> None:
        self.lifecycle_mgr.save_incident(incident)

    def _adopt_stored_status(self, incident: Incident) -> None:
        self.lifecycle_mgr.adopt_stored_status(incident)

    def _merge_enrichment(self, incident_id: str, payload: dict) -> None:
        self.enrichment_coord.merge_enrichment(incident_id, payload)

    def _apply_kev_elevation(self, incident: Incident) -> list[dict]:
        return self.enrichment_coord.apply_kev_elevation(incident)

    async def _enrich_with_integrations(self, incident: Incident) -> dict:
        return await self.enrichment_coord.enrich_with_integrations(incident)

    async def _triage(self, incident: Incident) -> None:
        started = time.perf_counter()
        self._save_incident(incident)
        self._engine_status(incident.incident_id, IncidentStatus.TRIAGING.value, note="triaging")
        self.bus.publish(
            "incident",
            "triaging",
            {"incident_id": incident.incident_id, "run_id": incident.run_id, "status": IncidentStatus.TRIAGING.value},
        )
        self.active_runs[incident.run_id] = {
            "incident_id": incident.incident_id,
            "started_at": iso(utcnow()),
            "status": "TRIAGING",
        }
        # Enrichment runs before the swarm, not inside it: the reasoner should
        # see the same evidence the operator will see on the card, and a bounded
        # two-second lookup is cheaper than a hypothesis built without it.
        await self._enrich_with_integrations(incident)

        run_record = {
            "run_id": incident.run_id,
            "incident_id": incident.incident_id,
            "started_at": iso(utcnow()),
            "provider": self.router.provider_name,
        }
        self.db.save_run(run_record)

        state = await self.orchestrator.run(incident)
        latency = time.perf_counter() - started

        decisions = state.get("decisions", [])
        tokens = self._token_total(state)
        cost = self._cost_total(state)

        for decision in decisions:
            self.db.save_policy_decision(decision)

        awaiting = bool(state.get("awaiting_human"))
        error = state.get("error")

        # human-task deduplication
        # A campaign that spans several incidents (a sweep, then a beacon, then
        # lateral movement) proposes the *same* containment on the *same* host
        # more than once.  Asking the analyst three times is exactly the alert
        # fatigue this system exists to remove, so an identical action that is
        # already awaiting a decision is folded: no second task, and this run
        # closes with a report that points at the escalation under review.
        if awaiting and self.settings.get("policy.dedupe_pending_escalations", True):
            escalation = state.get("escalation") or {}
            match = self._matching_escalation(escalation)
            if match:
                twin, kind = match
                escalation["status"] = "FOLDED"
                escalation["run_id"] = incident.run_id
                escalation["folded_into"] = twin["id"]
                self.db.save_escalation(escalation)
                if self.bus:
                    self.bus.publish("escalation", "folded", escalation)

                reused = kind == "decided"
                approved = bool(reused and str(twin["status"]).upper() == "APPROVED")
                operator = twin.get("decided_by") or "operator"
                if reused:
                    title = f"Reused {twin['status'].lower()} decision from {twin['id']}"
                    detail = (
                        f"'{escalation.get('action_summary')}' was already decided by {operator} "
                        f"for the identical action+target; the operator is not asked again."
                    )
                else:
                    title = f"Duplicate escalation folded into {twin['id']}"
                    detail = (
                        f"'{escalation.get('action_summary')}' is already awaiting a human "
                        "decision; not re-queued."
                    )
                self.trace_buffer.append(
                    {
                        "run_id": incident.run_id,
                        "incident_id": incident.incident_id,
                        "agent": "HumanGate",
                        "title": title,
                        "detail": detail,
                    }
                )
                decision = {
                    "approved": approved,
                    "decided_by": (
                        f"{operator} (reused)" if reused else "TriageLattice (duplicate suppression)"
                    ),
                    "note": detail,
                }
                if reused:
                    decision["reused_from"] = twin["id"]
                else:
                    decision["deferred_to"] = twin["id"]
                resumed = await self.orchestrator.resume(incident.run_id, decision)
                if resumed is not None:
                    state = resumed
                    decisions = state.get("decisions", decisions)
                    awaiting = bool(state.get("awaiting_human"))
                    error = state.get("error")

        if awaiting:
            self.counters["runs_awaiting_human"] += 1
            self.counters["escalations"] += 1
            self._engine_status(
                incident.incident_id,
                IncidentStatus.AWAITING_HUMAN.value,
                note="escalated to a human",
            )
            escalation = state.get("escalation") or {}
            if escalation:
                escalation["status"] = "PENDING"
                escalation["run_id"] = incident.run_id
                self.db.save_escalation(escalation)
                # The human being paged is told the four facts they need: which
                # incident, what address, how far it reaches, which rule stopped
                # it.  Fire-and-forget inside the same await as the escalation
                # save, so the pipeline cannot outrun its own notification.
                await self._notify_escalation(escalation, incident)
        elif error:
            self.counters["runs_failed"] += 1
            self._engine_status(
                incident.incident_id,
                IncidentStatus.FAILED.value,
                note="triage failed",
                extra={"error": error},
            )
        else:
            self.counters["runs_completed"] += 1
            report = state.get("report") or {}
            if report:
                self.db.save_report(incident.incident_id, report)
                self.bus.publish("incident", "report", report)
            execution = state.get("execution") or {}
            if execution.get("applied"):
                self.counters["executions"] += 1
            verdict = str(state.get("final_verdict", ""))
            status = (
                IncidentStatus.DISMISSED.value
                if verdict == "DISMISS"
                else IncidentStatus.RESOLVED.value
            )
            self._engine_status(incident.incident_id, status, note="triage complete")

        self.db.save_run(
            {
                **run_record,
                "finished_at": iso(utcnow()),
                "status": "AWAITING_HUMAN" if awaiting else ("FAILED" if error else "RESOLVED"),
                "latency_s": round(latency, 3),
                "retries": int(state.get("retry_count", 0)),
                "tokens": tokens,
                "cost_usd": cost,
                "verdict": state.get("final_verdict"),
            }
        )

        result = self._build_run_result(
            incident, state, awaiting=awaiting, error=error, latency=latency,
            tokens=tokens, cost=cost,
        )
        payload = result.model_dump(mode="json")
        self.completed_runs.append(payload)
        self.active_runs.pop(incident.run_id, None)

        self.bus.publish("metrics", "run_completed", payload)
        self.bus.publish("system", "metrics", self.metrics())
        log.info(
            "run %s finished in %.2fs (verdict=%s, retries=%s, tokens=%s)",
            incident.run_id,
            latency,
            state.get("final_verdict"),
            state.get("retry_count", 0),
            tokens,
        )

    def _should_triage(self, incident: Incident) -> tuple[bool, str]:
        """Is this incident worth another (paid) swarm run?"""
        return self.lifecycle_mgr.should_triage(incident)

    def _kill_chain_rank(self, stage: str) -> int:
        """Position of a kill-chain stage; -1 when unknown."""
        return self.lifecycle_mgr.kill_chain_rank(stage)

    def _matching_escalation(self, escalation: dict) -> tuple[dict, str] | None:
        """Find an earlier escalation for the identical action+target."""
        return self.lifecycle_mgr.matching_escalation(escalation)

    async def resume_run(self, run_id: str, decision: dict[str, Any]) -> dict | None:
        """Apply a human decision and finalise the run."""
        state = await self.orchestrator.resume(run_id, decision)
        if state is None:
            return None
        incident_id = state.get("incident_id") or ""
        escalation = state.get("escalation") or {}

        # Resolve the escalation record.  Note we re-save the *unwrapped*
        # escalation, not the database row: the row already carries a `payload`
        # column, and writing it back verbatim would nest the payload and drop
        # the action it describes.
        for row in self.db.list_escalations("PENDING"):
            if row.get("run_id") != run_id:
                continue
            record = dict(row.get("payload") or {}) or {
                k: v for k, v in row.items() if k != "payload"
            }
            record["id"] = row["id"]
            record["status"] = "APPROVED" if decision.get("approved") else "REJECTED"
            record["resolved_at"] = iso()
            record["decided_by"] = decision.get("decided_by", "administrator")
            self.db.save_escalation(record)
            self.bus.publish("escalation", "resolved", record)

        decisions = state.get("decisions", [])
        for item in decisions:
            self.db.save_policy_decision(item)

        report = state.get("report") or {}
        execution = state.get("execution") or {}
        if execution.get("applied"):
            self.counters["executions"] += 1
        if report:
            self.db.save_report(incident_id, report)
            self.bus.publish("incident", "report", report)

        # A decision that came from a person, on an incident a person owns,
        # produces a person's word: an approved containment leaves the incident
        # CONTAINED, not RESOLVED.  Only the engine's own incidences fall
        # through to RESOLVED / DISMISSED as before.
        owned = self._status_is_human_owned(incident_id)
        if decision.get("approved"):
            self._engine_status(
                incident_id,
                IncidentStatus.CONTAINED.value if owned else IncidentStatus.RESOLVED.value,
                note="containment approved by a human",
            )
        elif not owned:
            self._engine_status(incident_id, IncidentStatus.DISMISSED.value, note="containment rejected")
        else:
            self.db.add_incident_event(
                incident_id,
                kind="engine",
                actor="system",
                summary="containment rejected by a human — status left at the analyst's setting",
                detail={"wanted": IncidentStatus.DISMISSED.value},
            )
        tokens = self._token_total(state)
        cost = self._cost_total(state)
        self.db.save_run(
            {
                "run_id": run_id,
                "incident_id": incident_id,
                "started_at": iso(utcnow()),
                "finished_at": iso(utcnow()),
                "status": "RESOLVED",
                "latency_s": float((state.get("metrics") or {}).get("latency_s", 0.0)),
                "retries": int(state.get("retry_count", 0)),
                "tokens": tokens,
                "cost_usd": cost,
                "provider": self.router.provider_name,
                "verdict": state.get("final_verdict"),
            }
        )
        if self.incident_queue.empty():
            self.bus.publish("system", "metrics", self.metrics())
        return {
            "run_id": run_id,
            "incident_id": incident_id,
            "approved": bool(decision.get("approved")),
            "report": report,
            "execution": execution,
            "final_verdict": state.get("final_verdict"),
            "decisions": decisions,
            "escalation": escalation,
        }

    # Callbacks from subsystems
    def _on_incident(self, incident: Incident) -> None:
        """Predictive engine → swarm queue (called from the ingestion thread).

        The engine re-publishes a campaign every batch that adds evidence to it
        ("updated").  Re-running the whole swarm each time would multiply the
        LLM bill for no new decision, so an update only earns a fresh triage
        when it *materially* changed the picture — see :meth:`_should_triage`.
        """
        self.counters["incidents"] += 1
        # The engine re-publishes a campaign as a *fresh* object every time it
        # gains evidence, and only some of those updates earn a re-triage (see
        # `_should_triage`).  A fresh object carries an empty `external_intel`,
        # so without this the country chip and the abuse score on a card would
        # blink out on the next batch — and an operator who watches enrichment
        # vanish has correctly concluded that it cannot be trusted.
        self._restore_enrichment(incident)
        self._schedule_enrichment(incident)
        # CISA KEV first, and synchronously: the catalogue is already in memory,
        # so this costs a dictionary lookup and can therefore happen *before* the
        # triage decision rather than after it.  A signature naming a
        # vulnerability that is being exploited in the wild today is the single
        # strongest severity signal this system has, and it must be able to
        # promote an incident on the same tick it is created.
        self._apply_kev_elevation(incident)
        self._save_incident(incident)

        should, reason = self._should_triage(incident)
        if not should:
            log.debug("incident %s updated without re-triage (%s)", incident.incident_id, reason)
            self.trace_buffer.append(
                {
                    "run_id": incident.run_id,
                    "incident_id": incident.incident_id,
                    "agent": "Pipeline",
                    "title": f"Evidence attached to {incident.incident_id} — no re-triage",
                    "detail": f"{reason}; alert count now {incident.alert_count}.",
                }
            )
            if self.bus:
                self.bus.publish("incident", "updated", incident.to_summary())
            return

        entry = {
            "severity_rank": incident.severity.rank,
            "stage": incident.kill_chain_stage,
            "alert_count": incident.alert_count,
            "at": time.time(),
            "reason": reason,
        }
        loop = getattr(self, "loop", None)
        if loop is not None and loop.is_running():
            # Cross-thread hand-off into the asyncio queue owned by the loop.
            loop.call_soon_threadsafe(self._enqueue_incident, incident, entry)
        else:  # pragma: no cover - no running loop (CLI batch mode)
            try:
                self._queue_counter += 1
                self.incident_queue.put_nowait((-incident.severity.rank, self._queue_counter, incident))
                self._triaged[incident.incident_id] = entry
            except asyncio.QueueFull:
                self._triaged.pop(incident.incident_id, None)
                log.error("incident queue full; dropping %s", incident.incident_id)

    async def _notify_escalation(self, escalation: dict, incident: Incident) -> dict:
        """Page a human about a pending decision, and record whether it landed."""
        service = getattr(self, "integrations", None)
        if service is None or not service.enabled:
            return {}
        payload = {
            **escalation,
            "incident_id": escalation.get("incident_id") or incident.incident_id,
            "target": escalation.get("target") or incident.anchor_host,
            "severity": escalation.get("severity") or incident.severity.value,
        }
        try:
            delivery = await service.notify_escalation(payload, incident=incident)
        except Exception:  # noqa: BLE001
            log.info("escalation webhook failed", exc_info=True)
            return {}
        if delivery.get("configured"):
            self.audit.append(
                "escalation_notified",
                {
                    "incident_id": payload["incident_id"],
                    "run_id": incident.run_id,
                    "channel": delivery.get("kind"),
                    "ok": delivery.get("ok"),
                    "status": delivery.get("status"),
                    "latency_ms": delivery.get("latency_ms"),
                    "error": delivery.get("error"),
                },
                actor="system (external-intel)",
            )
        if self.bus:
            self.bus.publish(
                "escalation",
                "notified",
                {"incident_id": payload["incident_id"], **delivery},
            )
        return delivery

    def _enqueue_incident(self, incident: Incident, entry: dict[str, Any] | None = None) -> None:
        try:
            self._queue_counter += 1
            self.incident_queue.put_nowait((-incident.severity.rank, self._queue_counter, incident))
            if entry is not None:
                self._triaged[incident.incident_id] = entry
        except asyncio.QueueFull:  # pragma: no cover
            self._triaged.pop(incident.incident_id, None)
            log.error("incident queue full; dropping %s", incident.incident_id)

    def _on_trace(self, event: TraceEvent) -> None:
        record = event.model_dump(mode="json")
        self.trace_buffer.append(record)
        self.db.save_trace(record)
        self.bus.publish("trace", event.kind, record)

    def _on_event(self, channel: str, type_: str, payload: dict) -> None:
        self.bus.publish(channel, type_, payload)

    def publish_system_event(self, type_: str, message: str, extra: dict | None = None) -> None:
        self.bus.publish("system", type_, {"message": message, "at": iso(), **(extra or {})})

    # Read models
    @staticmethod
    def _build_run_result(
        incident: Incident,
        state: dict,
        awaiting: bool,
        error: str | None,
        latency: float,
        tokens: int,
        cost: float,
    ) -> AgentRunResult:
        """Construct the run result defensively.

        A malformed intermediate value must never cost us the run *record* —
        reporting is how the operator learns what happened, so this coerces
        rather than validates-and-throws.
        """
        from triagelattice.schemas import TriageCategory

        raw_verdict = state.get("final_verdict")
        verdict = raw_verdict if raw_verdict in {c.value for c in TriageCategory} else None
        report = state.get("report") or None
        if report is not None:
            try:
                report = IncidentReport(**report)
            except Exception:  # noqa: BLE001
                log.warning("report for %s failed validation; storing subset", incident.incident_id)
                report = None
        status = (
            IncidentStatus.AWAITING_HUMAN
            if awaiting
            else (IncidentStatus.FAILED if error else IncidentStatus.RESOLVED)
        )
        return AgentRunResult(
            incident_id=incident.incident_id,
            run_id=incident.run_id,
            status=status,
            final_verdict=verdict,
            report=report,
            retries=int(state.get("retry_count", 0)),
            total_latency_s=round(latency, 3),
            tokens_used=tokens,
            cost_usd=cost,
            error=error,
            awaiting_human=awaiting,
            interrupt_payload=state.get("escalation"),
        )

    @staticmethod
    def _token_total(state: dict) -> int:
        total = 0
        for key in ("narrative", "hypotheses", "report"):
            total += int((state.get(key) or {}).get("tokens", 0) or 0)
        for decision in state.get("decisions", []):
            total += int(decision.get("tokens", 0) or 0)
        return total

    @staticmethod
    def _cost_total(state: dict) -> float:
        total = 0.0
        for key in ("narrative", "hypotheses", "report"):
            total += float((state.get(key) or {}).get("cost_usd", 0.0) or 0.0)
        return round(total, 8)

    def source_info(self) -> dict:
        """Describe the active telemetry source, including the resolved mode."""
        if self.source is None:
            return {
                "running": False,
                "kind": None,
                "mode": self._telemetry_mode(),
                "demo_enabled": self.demo_enabled,
                "allowed_modes": list(self.hw.telemetry_modes),
            }
        info = self.source.to_dict() if hasattr(self.source, "to_dict") else {"kind": self.source.kind}
        return {
            "running": self.source.running,
            "mode": self._telemetry_mode(),
            "demo_enabled": self.demo_enabled,
            "allowed_modes": list(self.hw.telemetry_modes),
            **info,
        }

    def metrics(self) -> dict:
        db_metrics = self.db.metrics()
        return {
            "uptime_s": round(time.time() - self.started_at, 1),
            "profile": self.hw.profile.value,
            "hardware": self.hw.to_dict(),
            "telemetry": self.source_info(),
            "pipeline": {
                **self.counters,
                "queue_depth": self.incident_queue.qsize(),
                "paused": not self.paused.is_set(),
                "active_runs": len(self.active_runs),
            },
            "predictive": self.engine.stats(),
            "swarm": self.orchestrator.stats(),
            "events": self.bus.stats(),
            "agents": self.agent_stats(),
            "policy": {**self.guardian.stats(), "audit_head": self.audit.head[:16], "audit_records": self.audit.count},
            "executor": self.executor.state,
            "llm": {
                **self.router.info(),
                "intel_cache": self.intel_cache.stats,
                "integrations": self.integrations.stats_snapshot(),
                "enricher": self.intel_enricher_stats(),
            },
            "db": db_metrics,
        }

    def agent_stats(self) -> dict:
        """What the background workers are doing, as one frame.

        The console renders this as the agent inspector: which source is feeding
        the pipeline, whether the workers are draining or back-pressured,
        whether anything has been dropped, and where the retries stand.

        **Where the queue lives.** Ingestion pulls from the source
        (`source.next_batch`) rather than being pushed into a queue, so there is
        no ingestion backlog to report — the backlog is the *incident* queue that
        feeds the swarm, and it is reported under `swarm`, where it is consumed.
        `queue_capacity` is that queue's bound; a depth approaching it means
        triage is behind detection. Everything here is a counter the pipeline
        already keeps — nothing is sampled or estimated.
        """
        swarm = self.orchestrator.stats()
        return {
            "source": {
                "kind": self.source.kind if self.source else None,
                "running": bool(self.source and self.source.running),
                "mode": self._telemetry_mode(),
                "demo_enabled": self.demo_enabled,
            },
            "ingestion": {
                "running": bool(self.ingestion_task and not self.ingestion_task.done()),
                "paused": not self.paused.is_set(),
                "batches": self.counters.get("batches", 0),
                "alerts": self.counters.get("alerts", 0),
                # The parse counters belong to the source, which is the component
                # that reads lines; the pipeline's own counters never carry them.
                "events": getattr(self.source, "stats", None).events if self.source else 0,
                "parse_errors": getattr(self.source, "stats", None).parse_errors if self.source else 0,
                "events_ignored": getattr(self.source, "stats", None).events_ignored if self.source else 0,
            },
            "swarm": {
                "active_runs": len(self.active_runs),
                "queue_depth": self.incident_queue.qsize(),
                "queue_capacity": self.incident_queue.maxsize,
                "retries": swarm.get("retries", 0),
                "runs": swarm.get("runs", 0),
                "engine": swarm.get("engine"),
                "degraded": swarm.get("engine_degraded", False),
            },
            "bus": self.bus.stats(),
            "provider": {
                "name": self.router.active_provider_name,
                "is_llm": self.router.is_llm,
            },
        }

    def snapshot(self, **kwargs) -> dict:
        """Topology + detection state for the dashboard's D3 graph.

        Thin delegate to :meth:`PredictiveEngine.snapshot`, exposed on the
        pipeline because that is what the API layer holds — the graph endpoint
        used to call a method that only existed two levels down.
        """
        snapshot = self.engine.snapshot(**kwargs)
        return self._decorate_graph(snapshot)

    def _decorate_graph(self, snapshot: dict) -> dict:
        """Attach cached geolocation to external nodes.

        The graph endpoint is polled; it may read the integration cache and it
        may never dial.  `geo_cached()` is that promise, and a node without a
        cached answer simply has no `geo` key rather than a spinner.
        """
        service = getattr(self, "integrations", None)
        if service is None or not service.enabled or not service.geo_enabled:
            return snapshot
        nodes = snapshot.get("nodes") or []
        for node in nodes:
            if node.get("type") != "external_host":
                continue
            record = service.geo_cached(str(node.get("id") or ""))
            if record:
                node["geo"] = {
                    "country_code": record.get("country_code"),
                    "country": record.get("country"),
                    "isp": record.get("isp"),
                    "asn": record.get("asn"),
                    "city": record.get("city"),
                }
        return snapshot

    def intel_enricher_stats(self) -> dict:
        return {
            **dict(getattr(self.enricher, "stats", {})),
            "seed_file_entries": self.intel_seed_entries,
        }

    def health(self) -> dict:
        return {
            "status": "ok" if not self.stop_flag else "stopping",
            "version": self.settings.version,
            "profile": self.hw.profile.value,
            "audit_valid": self.audit.verify()["valid"],
            "provider": self.router.provider_name,
            "llm_is_real_model": self.router.is_llm,
        }


__all__ = ["SentinelPipeline"]
