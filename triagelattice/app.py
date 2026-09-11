"""Subsystem 3 — FastAPI integration layer (report §5.3.4).

Serves three things from one process:

* the **static dashboard** (zero build step — plain HTML/CSS/JS + D3 from a
  vendored copy, so the demo works with no internet),
* the **REST API** used by the dashboard and by the evaluation harness,
* the **WebSocket stream** that pushes every graph update, agent trace step,
  policy decision and escalation to connected browsers in real time.

Endpoint map::

    GET  /                          dashboard (login gate enforced in the browser)
    POST /api/v1/auth/login         OAuth2 password flow -> JWT + refresh cookie
    POST /api/v1/auth/refresh       silent renewal (rotating refresh token)
    POST /api/v1/auth/logout        revoke the session, clear the cookie
    GET  /api/v1/auth/me            current identity, role and permissions
    POST /api/v1/auth/me/password   self-service password change
    GET  /api/v1/auth/users         admin: list accounts
    POST /api/v1/auth/users         admin: create an account
    PATCH /api/v1/auth/users/{name} admin: role / disable / password reset
    GET  /api/health                liveness + audit-chain validity (public)
    GET  /api/system                hardware profile, config, subsystem stats
    GET  /api/metrics               pipeline metrics (also pushed on `system`)
    GET  /api/graph                 current topology snapshot (D3 payload)
    GET  /api/incidents             incident list
    GET  /api/incidents/{id}        full incident detail incl. report + audit
    GET  /api/incidents/{id}/report incident report as JSON
    GET  /api/incidents/{id}/markdown  report as Markdown
    GET  /api/runs/{run_id}         run state + decision trace
    GET  /api/escalations           HITL queue
    POST /api/escalations/{id}/decide  approve / deny an escalated action
    POST /api/demo/start            start a replay scenario
    POST /api/demo/stop | pause | resume
    GET  /api/scenarios             available replay datasets
    POST /api/policy/evaluate       evaluate an arbitrary action (what-if)
    POST /api/policy/matrix         run the full PolicyGuardian test matrix
    GET  /api/policy/rules          rule catalogue
    GET  /api/audit                 audit log tail
    GET  /api/audit/verify          verify the hash chain (optionally tamper)
    POST /api/llm/provider          switch provider at runtime (NFR7 demo)
    POST /api/llm/settings          save provider + model + session credential
    POST /api/llm/test              probe one provider, report latency (no switch)
    GET  /api/llm/health            provider health + budget
    GET  /api/integrations/status   external integrations: config + last ping
    POST /api/integrations/ping     probe geolocation / CISA KEV / reputation
    POST /api/integrations/settings save webhook URL, reputation keys, geo toggle
    POST /api/integrations/test-webhook  put one message in the operator's channel
    GET  /api/executor              simulated network state
    POST /api/executor/revert/{id}  undo an applied action
    WS   /ws                        live event stream
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import logging
import time
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from triagelattice.auth.deps import authenticate_ws, require_role
from triagelattice.auth.limiter import SlidingWindowLimiter
from triagelattice.auth.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from triagelattice.auth.models import Role, User
from triagelattice.auth.service import AuthService
from triagelattice.config import Settings, load_settings
from triagelattice.governance.routes import valid_actions
from triagelattice.incidents.routes import json_list
from triagelattice.integrations.routes import WEBHOOK_TEST_PAYLOAD, _webhook_test_payload
from triagelattice.llm.credentials import CredentialVault
from triagelattice.pipeline import DemoModeDisabled, SentinelPipeline
from triagelattice.routes import (
    auth_router,
    demo_router,
    governance_router,
    incidents_router,
    integrations_router,
    llm_router,
)
from triagelattice.schemas import ActionType, iso

log = logging.getLogger("sf.api")

STATIC_DIR = Path(__file__).resolve().parent / "static"

#: Hard ceiling on the Settings tab's connection probe.  A TCP connection that is
#: accepted and then never answered is exactly the failure an operator clicks Test
#: to find, and it is also the one that would otherwise hold a request open until
#: the transport gave up.  The provider's own timeout is clamped to this.
PROBE_TIMEOUT_SECONDS = float(os.environ.get("SF_LLM_PROBE_TIMEOUT", "8"))


# Application factory
def create_app(settings: Settings | None = None, pipeline: "SentinelPipeline | None" = None) -> FastAPI:
    """Build the FastAPI application: session credentials, the pipeline, the auth surface and every route.

        Args:
            settings: Loaded configuration; the shipped defaults are used when omitted.
            pipeline: A ready pipeline, for tests that drive the app without a server.

        Returns:
            The application, with the pipeline and credential vault attached to its state."""
    settings = settings or load_settings()
    # Session credentials are kept in memory on settings and never persisted.
    if getattr(settings, "credentials", None) is None:
        settings.credentials = CredentialVault()
    # Injectable pipeline allows tests to reuse a pre-configured pipeline instance.
    pipeline = pipeline or SentinelPipeline(settings)

    app = FastAPI(
        title="TriageLattice",
        version=settings.version,
        description=(
            "Policy-governed autonomous micro-SOC for SME networks. "
            "Detection is deterministic and ML-driven, reasoning is probabilistic, "
            "authorization is deterministic, execution is controlled."
        ),
    )
    # Identity
    # The auth service owns the signing key, the user store and the audit hooks.
    app.state.settings = settings
    app.state.pipeline = pipeline
    app.state.credentials = settings.credentials
    app.state.auth = AuthService(pipeline.db, settings, audit=pipeline.audit)
    app.state.rate_limiter = None  # populated by the middleware below; exposed for metrics

    # Transport hardening
    # add_middleware() prepends, so the last one added is the outermost layer:
    #   SecurityHeaders -> RateLimit -> CORS -> routes
    # Security headers sit outermost on purpose so that a 429 or an error
    # response carries them too.
    security_cfg = settings.section("security")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(security_cfg.get("cors_origins") or ["*"]),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    limiter = SlidingWindowLimiter()
    app.add_middleware(RateLimitMiddleware, settings=settings, limiter=limiter)
    app.state.rate_limiter = limiter
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)

    # Domain routers
    app.include_router(auth_router)
    app.include_router(incidents_router)
    app.include_router(governance_router)
    app.include_router(demo_router)
    app.include_router(llm_router)
    app.include_router(integrations_router)

    # Static dashboard
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index():
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            return JSONResponse({"message": "TriageLattice API is running; dashboard assets missing."})
        return FileResponse(index_file)

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        icon = STATIC_DIR / "favicon.svg"
        return FileResponse(icon) if icon.exists() else JSONResponse({}, status_code=204)

    # Lifecycle
    @app.on_event("startup")
    async def on_startup():
        pipeline.start()
        # Enter an optional durable checkpointer for the LangGraph interrupt.
        # Failure here is non-fatal: the swarm falls back to memory (and, if it
        # must, to the built-in engine) rather than the system refusing to boot.
        try:
            await pipeline.astart()
        except Exception:  # noqa: BLE001
            log.warning("swarm async startup failed; continuing", exc_info=True)
        # Seed the built-in accounts (idempotent) and state the security posture
        # in the log, because "is authentication on?" must never be a guess.
        for note in app.state.auth.ensure_bootstrap():
            log.warning("auth bootstrap: %s", note)
        if app.state.auth.cfg.enabled:
            log.info(
                "auth ENABLED — jwt=%s key=%s fingerprint=%s users=%d access_ttl=%smin refresh_ttl=%sdays",
                app.state.auth.cfg.algorithm,
                app.state.auth.key_source.split(":")[0],
                app.state.auth.key_fingerprint,
                app.state.auth.store.count_users(),
                app.state.auth.cfg.access_minutes,
                app.state.auth.cfg.refresh_days,
            )
        else:
            log.warning(
                "authentication is DISABLED (auth.enabled=false) — every request runs as "
                "'system'. Use this only for headless evaluation or an air-gapped demo."
            )
        log.info(
            "TriageLattice %s ready — profile=%s provider=%s engine=%s checkpointer=%s "
            "policy_rules=%d audit_records=%d",
            settings.version,
            pipeline.hw.profile.value,
            pipeline.router.provider_name,
            pipeline.orchestrator.engine,
            type(pipeline.orchestrator._checkpointer).__name__ if pipeline.orchestrator._checkpointer else "lazy",
            len(pipeline.guardian.rules),
            pipeline.audit.count,
        )
        # Boot-time ingestion.  `telemetry.autostart` starts whatever source is
        # configured — a replay on a laptop, a tailed eve.json on a monitored
        # host — and `demo.autostart` remains the replay-specific spelling the
        # CLI's `--autostart` sets.  A refusal (replays with demo mode off) is a
        # configuration answer, not a crash, so it is logged without a traceback.
        if settings.get("telemetry.autostart", False) or settings.get("demo.autostart", False):
            try:
                await pipeline.start_replay(
                    settings.get("demo.default_scenario"), settings.get("demo.default_speed")
                )
            except DemoModeDisabled as exc:
                log.warning("telemetry autostart declined: %s", exc)
            except FileNotFoundError as exc:
                log.error("telemetry autostart failed: %s", exc)
            except Exception:  # noqa: BLE001
                log.exception("telemetry autostart failed")

    @app.on_event("shutdown")
    async def on_shutdown():
        await pipeline.shutdown()

    # Health / system
    @app.get("/api/health", tags=["system"])
    async def health():
        """Public liveness probe.

        Stays unauthenticated so an orchestrator can check the process without
        holding a credential.  It therefore reports *state*, never secrets: no
        configuration values, no user list, no key material.
        """
        payload = pipeline.health()
        payload["auth"] = {
            "enabled": app.state.auth.cfg.enabled,
            "login_required": app.state.auth.cfg.enabled,
            "algorithm": app.state.auth.cfg.algorithm,
            "access_token_minutes": app.state.auth.cfg.access_minutes,
        }
        return payload

    @app.get("/api/system", tags=["system"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def system():
        return {
            "app": {"name": settings.app_name, "version": settings.version},
            "hardware": pipeline.hw.to_dict(),
            "provider": pipeline.router.info(),
            "policy": {
                "rules": pipeline.guardian.rule_catalogue(),
                "max_blast_radius": settings.get("policy.max_blast_radius", 3),
                "max_retries": settings.get("policy.max_retries", 3),
                "fail_closed": settings.get("policy.fail_closed", True),
                "protected_tags": sorted(pipeline.registry.protected_tags),
                "always_escalate_actions": sorted(pipeline.registry.always_escalate_actions),
            },
            "assets": pipeline.registry.to_dict(),
            "executor": pipeline.executor.state,
            "auth": app.state.auth.info(),
            "demo": {
                "enabled": pipeline.demo_enabled,
                "default_scenario": settings.get("demo.default_scenario"),
                "default_speed": settings.get("demo.default_speed"),
            },
            "telemetry": pipeline.source_info(),
            "config_sources": settings.source_files,
        }

    @app.get("/api/metrics", tags=["system"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def metrics():
        payload = pipeline.metrics()
        limiter = app.state.rate_limiter
        payload["api"] = {
            "rate_limit": limiter.snapshot() if limiter else {},
            "auth": {
                "enabled": app.state.auth.cfg.enabled,
                "users": app.state.auth.store.count_users(),
                "key_fingerprint": app.state.auth.key_fingerprint,
            },
        }
        # The analyst worklist: how many incidents sit in each state, straight
        # from SQLite.  The stream's filter chips and the tab counter read this
        # rather than counting the rows they happen to be holding.
        payload["incidents_by_status"] = pipeline.db.incident_status_counts()
        payload["analyst"] = {
            "notes": pipeline.db.query_one("SELECT COUNT(*) AS n FROM incident_events WHERE kind='note'")["n"],
            "transitions": pipeline.db.query_one(
                "SELECT COUNT(*) AS n FROM incident_events WHERE kind='status' AND actor != 'system'"
            )["n"],
        }
        return payload

    @app.get("/api/config", tags=["system"], dependencies=[Depends(require_role(Role.ADMIN))])
    async def config_view():
        return pipeline.settings.describe()

    # Graph / incidents
    @app.get("/api/graph", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def graph(
        limit: int = Query(150, ge=10, le=800),
        include_external: bool = True,
        only_flagged: bool = False,
    ):
        return pipeline.snapshot(
            limit_nodes=limit, include_external=include_external, only_flagged=only_flagged
        )

    # Executor
    @app.get("/api/executor", tags=["executor"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def executor_state():
        return pipeline.executor.state

    @app.post("/api/executor/revert/{execution_id}", tags=["executor"], dependencies=[Depends(require_role(Role.ANALYST))])
    async def executor_revert(execution_id: str):
        record = next(
            (r for r in pipeline.executor.executions if r.execution_id == execution_id), None
        )
        if record is None:
            raise HTTPException(404, f"execution {execution_id} not found")
        if not record.applied:
            raise HTTPException(409, "that execution was refused; nothing to revert")
        inverse = pipeline.executor.revert(record)
        pipeline.audit.append(
            "execution_reverted",
            {"execution_id": execution_id, "diff": inverse.diff},
            incident_id=record.incident_id,
        )
        return {"reverted": True, "diff": inverse.diff, "state": pipeline.executor.state["topology"]}

    @app.get("/api/executor/executions", tags=["executor"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def executor_executions(limit: int = Query(50, ge=1, le=500)):
        rows = pipeline.db.query(
            "SELECT * FROM executions ORDER BY executed_at DESC LIMIT ?", (limit,)
        )
        for row in rows:
            row["payload"] = json.loads(row["payload"] or "{}")
        return {"executions": rows}

    # Evaluation (Chapter 7 helpers)
    @app.get("/api/evaluation/summary", tags=["evaluation"], dependencies=[Depends(require_role(Role.VIEWER))])
    async def evaluation_summary():
        """Aggregate the metrics Chapter 7 asks for, computed from real rows."""
        metrics = pipeline.db.metrics()
        runs = pipeline.db.query("SELECT latency_s, retries, tokens, cost_usd FROM runs")
        latencies = sorted(r["latency_s"] for r in runs if r["latency_s"])
        denials = pipeline.db.query_one(
            "SELECT COUNT(*) c FROM policy_decisions WHERE decision='DENY'"
        ) or {"c": 0}
        retried = [r for r in runs if (r["retries"] or 0) > 0]
        recovered = sum(
            1
            for r in runs
            if (r["retries"] or 0) > 0 and r.get("status") == "RESOLVED"
        )
        return {
            "objectives": {
                "NFR3_latency_under_60s": {
                    "target_s": 60,
                    "measured_p50_s": _percentile(latencies, 50),
                    "measured_p95_s": _percentile(latencies, 95),
                    "max_s": round(max(latencies), 3) if latencies else 0,
                    "runs": len(latencies),
                    "met": bool(latencies) and _percentile(latencies, 95) < 60,
                },
                "FR8_self_correction": {
                    "runs_with_retries": len(retried),
                    "policy_denials": denials["c"],
                    "recovered_after_retry": recovered,
                },
                "NFR2_cost": {
                    "budget_limit_usd": pipeline.router.budget.limit,
                    "spent_usd": pipeline.router.budget.spent,
                    "provider": pipeline.router.provider_name,
                },
                "NFR8_audit": {
                    "records": pipeline.audit.count,
                    "chain_valid": pipeline.audit.verify()["valid"],
                },
                "mitre_mapping": pipeline.engine.mitre.coverage(),
                "detector": pipeline.engine.detector.info(),
                "clustering": pipeline.engine.clusterer.stats(),
                "compression": {
                    "alerts_ingested": pipeline.engine.alerts_seen,
                    "incidents": len(pipeline.engine.incidents),
                    "alerts_per_incident": round(
                        pipeline.engine.alerts_seen / max(1, len(pipeline.engine.incidents)), 2
                    ),
                },
                "db": metrics,
            }
        }

    # WebSocket
    @app.websocket("/ws")
    async def websocket_endpoint(ws: WebSocket):
        """Authenticated event stream.

        The token arrives as ``/ws?token=…``, as a ``bearer.<jwt>`` subprotocol,
        or — for clients that can do neither — in an initial
        ``{"type": "auth", "token": …}`` envelope inside the grace window.
        A socket that never authenticates is closed with code **4401**, and the
        refusal is recorded in the audit trail.
        """
        user, reason = await authenticate_ws(ws)
        await ws.accept()
        if user is None and reason == "missing_token":
            try:
                raw = await asyncio.wait_for(
                    ws.receive_text(), timeout=float(app.state.auth.cfg.ws_auth_timeout_seconds)
                )
                envelope = json.loads(raw)
                if isinstance(envelope, dict) and envelope.get("type") in ("auth", "authenticate"):
                    user, reason = await authenticate_ws(ws, token=str(envelope.get("token") or ""))
            except (asyncio.TimeoutError, json.JSONDecodeError):
                user = None
        if user is None:
            await ws.send_text(
                json.dumps(
                    {
                        "channel": "system",
                        "type": "unauthorized",
                        "timestamp": iso(),
                        "payload": {
                            "reason": reason,
                            "message": "authentication required: send the access token in the first WebSocket message",
                        },
                    }
                )
            )
            await ws.close(code=4401, reason="authentication required")
            return

        queue = pipeline.bus.subscribe(replay=80)
        await ws.send_text(
            json.dumps(
                {
                    "channel": "system",
                    "type": "hello",
                    "timestamp": iso(),
                    "payload": {
                        "version": settings.version,
                        "profile": pipeline.hw.profile.value,
                        "provider": pipeline.router.provider_name,
                        "username": user.username,
                        "role": user.role.value,
                        "message": "connected to TriageLattice event stream",
                    },
                }
            )
        )
        try:
            while True:
                send_task = asyncio.create_task(queue.get())
                recv_task = asyncio.create_task(ws.receive_text())
                done, pending = await asyncio.wait(
                    {send_task, recv_task}, return_when=asyncio.FIRST_COMPLETED
                )
                for task in pending:
                    task.cancel()
                if recv_task in done:
                    message = recv_task.result()
                    try:
                        parsed = json.loads(message)
                    except json.JSONDecodeError:
                        parsed = {}
                    if parsed.get("type") == "ping":
                        await ws.send_text(json.dumps({"channel": "system", "type": "pong", "payload": {}}))
                    continue
                if send_task in done:
                    event = send_task.result()
                    await ws.send_text(event.to_json())
        except WebSocketDisconnect:
            pass
        except Exception:  # noqa: BLE001
            log.debug("websocket closed", exc_info=True)
        finally:
            pipeline.bus.unsubscribe(queue)

    # Error handlers
    @app.exception_handler(500)
    async def internal_error(request: Request, exc: Exception):  # pragma: no cover
        log.exception("unhandled API error on %s", request.url.path)
        return JSONResponse({"error": "internal server error", "detail": str(exc)}, status_code=500)

    return app


#: The four facts an escalation payload carries, in a form that is obviously a
#: test rather than an incident.  Module-level so the same body is used by the
#: route, by the audit record and by `tests/test_integrations.py`.
WEBHOOK_TEST_PAYLOAD: dict[str, object] = {
    "incident_id": "INC-TEST",
    "target": "203.0.113.10",  # RFC 5737 documentation range
    "blast_radius": 3,
    "rule_evaluated": "R-012",
    "action": "ISOLATE",
    "severity": "HIGH",
    "reason": (
        "Delivery test from the Settings tab. No incident is pending, nothing was "
        "executed, and this message was requested by an operator."
    ),
    "test": True,
}


def _webhook_test_payload() -> dict:
    return dict(WEBHOOK_TEST_PAYLOAD)


def valid_actions() -> list[str]:
    """The action roster, for error messages that have to be actionable."""
    return [member.value for member in ActionType]


def json_list(value) -> list:
    """Coerce a JSON column into a list.

    `techniques` is stored as a JSON-encoded string, so the detail route used to
    hand the dashboard the *string* `"[]"`.  The card in the stream gets a parsed
    list because the list route parses it; the incident drawer read
    `incident.techniques.map` and threw, which took the whole drawer — report,
    external context and all — down with it.
    """
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return [part.strip() for part in value.split(",") if part.strip()]
        return parsed if isinstance(parsed, list) else []
    return []


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return round(values[0], 3)
    import math

    k = (len(values) - 1) * (pct / 100.0)
    lower = math.floor(k)
    upper = math.ceil(k)
    if lower == upper:
        return round(values[int(k)], 3)
    return round(values[lower] + (values[upper] - values[lower]) * (k - lower), 3)


__all__ = ["create_app"]
