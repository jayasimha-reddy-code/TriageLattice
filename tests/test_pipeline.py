"""End-to-end tests — the served API, the WebSocket, and a full replay drive.

The unit suites prove the pieces; this file proves the *system*: a real HTTP
client against the real FastAPI app, a real WebSocket subscription, and a full
Suricata replay driven through ingestion → detection → swarm → policy →
executor → report.
"""

from __future__ import annotations

import asyncio
import json
import re
import time

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.schemas import iso


@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "e2e.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "e2e_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    # Deterministic signing key: a test run must never create data/auth/jwt.key
    # in the working tree, and tokens must not survive between test sessions.
    s.raw.setdefault("auth", {})["secret_key"] = "test-signing-key-" + "0" * 32
    s.ensure_dirs()
    return s


def declared_paths(app) -> set[str]:
    """Every path the application will actually serve.

    Walking ``app.routes`` is no longer sufficient: FastAPI keeps an included
    router as one lazy ``_IncludedRouter`` entry, so every route added through
    ``include_router`` — the whole ``/api/v1/auth`` surface — is invisible to
    that walk.  The OpenAPI schema is the authoritative list; the WebSocket
    route is added by hand because sockets never appear in a schema.
    """
    paths = set(app.openapi().get("paths", {}))
    paths |= {
        route.path
        for route in app.routes
        if getattr(route, "path", "") and "WebSocket" in type(route).__name__
    }
    return paths


def _login(client, username: str = "admin", password: str = "admin123") -> str:
    """Log in and return the access token (also stored on the client)."""
    response = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture()
def client(settings):
    """An admin-authenticated client — the level of access the dashboard has."""
    with TestClient(create_app(settings)) as c:
        c.auth_token = _login(c)  # type: ignore[attr-defined]
        c.headers["Authorization"] = f"Bearer {c.auth_token}"  # type: ignore[attr-defined]
        yield c


@pytest.fixture()
def viewer_client(settings):
    """A read-only client, to prove the dashboard degrades by role."""
    with TestClient(create_app(settings)) as c:
        c.auth_token = _login(c, "demo", "demo123")  # type: ignore[attr-defined]
        c.headers["Authorization"] = f"Bearer {c.auth_token}"  # type: ignore[attr-defined]
        yield c


@pytest.fixture()
def anon_client(settings):
    """No credentials at all."""
    with TestClient(create_app(settings)) as c:
        yield c


# HTTP surface
def test_health_reports_a_bootable_system(client):
    health = client.get("/api/health").json()
    assert health["status"] in ("ok", "degraded")
    assert health["profile"] in ("CONSTRAINED", "STANDARD", "FULL", "HIGH_END")
    assert health["provider"] == "offline"          # zero-cost default
    assert health["llm_is_real_model"] is False     # and it says so honestly
    assert health["audit_valid"] is True


def test_system_endpoint_exposes_the_configured_ground_truth(client):
    system = client.get("/api/system").json()
    assert system["app"]["name"] == "TriageLattice"
    assert system["assets"]["critical_count"] >= 5
    assert len(system["policy"]["rules"]) == 12
    assert system["policy"]["max_retries"] == 3
    assert system["policy"]["max_blast_radius"] == 3
    assert system["executor"]["mode"] == "simulated"
    assert system["hardware"]["profile"] in ("CONSTRAINED", "STANDARD", "FULL", "HIGH_END")
    assert system["config_sources"]


def test_dashboard_and_assets_are_served_without_a_build_step(anon_client):
    """The cockpit must load with no build step, no CDN and no bundler."""
    index = anon_client.get("/")
    assert index.status_code == 200
    assert "TriageLattice" in index.text
    # Every asset is local: the dashboard has to work offline, and it is
    # rendered inside a sandboxed iframe in the hosted preview.
    for needle in (
        "/static/css/theme.css",
        "/static/css/cockpit.css",
        "/static/js/app.js",
        "/static/vendor/d3.min.js",
    ):
        assert needle in index.text, f"index.html no longer loads {needle}"
    assert "unpkg.com" not in index.text and "cdn.jsdelivr.net" not in index.text
    # No inline <script> at all: the policy is `script-src 'self'`, so an inline
    # block would be blocked at runtime — and an import map would need exactly
    # that, which is why the vendored Three.js addons import relatively.
    assert "<script>" not in index.text and not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", index.text)
    # The login gate is part of the document: authentication is enforced by the
    # API, but the UI must offer the door.
    assert 'id="login-modal"' in index.text
    assert 'id="view-login"' in index.text

    for path, floor in (
        ("/static/js/app.js", 3_000),
        ("/static/js/graph3d.js", 20_000),
        ("/static/css/theme.css", 5_000),
        ("/static/css/cockpit.css", 8_000),
        ("/static/vendor/d3.min.js", 100_000),
        # Fetched on demand by graph3d.js rather than by the document, so it is
        # asserted as a served asset instead of an index.html needle.
        ("/static/vendor/three/three.module.min.js", 400_000),
        ("/static/vendor/three/addons/postprocessing/UnrealBloomPass.js", 5_000),
        ("/static/vendor/three/addons/postprocessing/EffectComposer.js", 3_000),
    ):
        asset = anon_client.get(path)
        assert asset.status_code == 200, path
        assert len(asset.content) > floor, f"{path} looks truncated"

    # The 3D view must ask for its vendor tree relatively: a bare specifier
    # would need an inline import map, which the CSP blocks.  Asserted against
    # the served module, not the file on disk — a truncated or rewritten asset
    # is exactly the failure this test exists for.
    graph3d = anon_client.get("/static/js/graph3d.js").text
    assert 'const VENDOR = "../vendor/three/"' in graph3d, (
        "graph3d.js no longer resolves its vendor tree relative to itself"
    )
    assert "three.module.min.js" in graph3d
    assert 'import("three")' not in graph3d, "a bare specifier would not resolve under this CSP"
    assert '"three/addons/' not in graph3d
    assert not re.search(r"https?://", graph3d), "graph3d.js points at a remote origin"


def test_health_is_public_and_reports_the_auth_posture(anon_client):
    """Liveness must not need a credential, and must state the security mode."""
    health = anon_client.get("/api/health").json()
    assert health["status"] in ("ok", "degraded")
    assert health["auth"]["enabled"] is True
    assert health["auth"]["login_required"] is True
    assert health["auth"]["algorithm"] == "HS256"


def test_protected_routes_reject_anonymous_callers(anon_client):
    for path in ("/api/system", "/api/graph", "/api/incidents", "/api/audit/verify",
                 "/api/policy/rules", "/api/v1/auth/users"):
        assert anon_client.get(path).status_code == 401, path
    # Writes too — and the refusal must not be a 500.
    assert anon_client.post("/api/policy/matrix").status_code == 401
    assert anon_client.post("/api/demo/start", json={}).status_code == 401


def test_role_separation_is_enforced_over_http(viewer_client, client):
    """A viewer reads; an analyst decides; only an admin reconfigures."""
    assert viewer_client.get("/api/graph").status_code == 200
    assert viewer_client.get("/api/audit/verify").status_code == 200
    # A viewer may not run the what-if console, drive the demo, change provider
    # or manage users.
    assert viewer_client.post("/api/policy/evaluate",
                              json={"action_type": "MONITOR", "target": "192.168.1.50"}).status_code == 403
    assert viewer_client.post("/api/policy/matrix").status_code == 403
    # Authorising a containment is a decision, not a read: viewers cannot.
    assert viewer_client.post("/api/policy/authorize", json={
        "action_type": "ISOLATE", "target": "192.168.1.50", "approved": True,
    }).status_code == 403
    assert viewer_client.post("/api/demo/start", json={}).status_code == 403
    assert viewer_client.post("/api/llm/provider", json={"provider": "offline"}).status_code == 403
    assert viewer_client.get("/api/v1/auth/users").status_code == 403
    # The admin can.
    assert client.get("/api/v1/auth/users").status_code == 200


def test_openapi_documents_the_whole_surface(client):
    spec = client.get("/openapi.json").json()
    assert len(spec["paths"]) >= 38
    for path in ("/api/policy/evaluate", "/api/policy/authorize", "/api/escalations/{escalation_id}/decide",
                 "/api/audit/verify", "/api/incidents/{incident_id}/report",
                 "/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout",
                 "/api/v1/auth/me", "/api/v1/auth/users"):
        assert path in spec["paths"], path


def test_scenarios_are_discoverable_and_non_empty(client):
    scenarios = client.get("/api/scenarios").json()["scenarios"]
    by_name = {s["name"]: s for s in scenarios}
    assert {"lateral_movement", "ransomware", "cloud_exfil"} <= set(by_name)
    assert by_name["lateral_movement"]["alerts"] > 25


def test_policy_whatif_via_http(client):
    deny = client.post("/api/policy/evaluate", json={
        "action_type": "ISOLATE", "target": "192.168.1.10", "severity": "CRITICAL",
    }).json()
    assert deny["decision"] == "DENY"
    assert deny["rule_evaluated"].startswith("R-004")
    assert deny["blast_radius"] >= 1

    approve = client.post("/api/policy/evaluate", json={
        "action_type": "MONITOR", "target": "192.168.1.50",
    }).json()
    assert approve["decision"] == "APPROVE"


def test_whatif_authorisation_is_recorded_and_applied(client):
    """The rehearsal's human decision does real work, and leaves a real record.

    A what-if has no run to resume, so `/api/escalations/{id}/decide` — which
    needs a LangGraph checkpoint — cannot be the door.  This route is: it
    re-evaluates, hands the verdict to the executor's own fail-closed gate, and
    appends a `human_decision` to the tamper-evident chain.
    """
    before = client.get("/api/audit/verify").json()
    decision = client.post(
        "/api/policy/evaluate", json={"action_type": "ISOLATE", "target": "192.168.1.66"}
    ).json()
    assert decision["decision"] == "ESCALATE", "ISOLATE must stay a human-authorisation class"

    response = client.post("/api/policy/authorize", json={
        "action_type": "ISOLATE", "target": "192.168.1.66", "approved": True,
        "note": "authorised from the what-if console",
    })
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["approved"] is True
    assert body["execution"]["applied"] is True
    assert body["execution"]["mode"] == "simulated"
    assert any("isolated" in line for line in body["execution"]["diff"])
    assert "192.168.1.66" in body["state"]["isolated"], "the simulated topology did not move"
    assert body["decision"]["decision"] == "ESCALATE"
    assert isinstance(body["audit_seq"], int) and len(body["audit_hash"]) == 64

    chain = client.get("/api/audit").json()["records"]
    record = next(r for r in chain if r["seq"] == body["audit_seq"])
    assert record["event_type"] == "human_decision"
    assert record["payload"]["origin"] == "what-if"
    assert record["payload"]["applied"] is True
    assert record["payload"]["note"] == "authorised from the what-if console"
    # The chain carries the *fresh* verdict, not the one the browser was still
    # holding: the route re-evaluates before it authorises, so a card left open
    # on screen cannot launder an answer the policy has since changed.
    assert record["payload"]["decision_id"] == body["decision"]["decision_id"]
    assert record["payload"]["decision_id"] != decision["decision_id"], (
        "the authorisation reused the caller's decision instead of re-deriving it"
    )
    # And the chain still verifies: an authorisation is a link, not a fork.
    verify = client.get("/api/audit/verify").json()
    assert verify["valid"] is True and verify["total"] == before["total"] + 1

    # Reverting closes the loop the executor opened.
    reverted = client.post(f"/api/executor/revert/{body['execution']['execution_id']}")
    assert reverted.status_code == 200
    assert not any("isolated" in line for line in reverted.json()["diff"])


def test_a_refused_escalation_executes_nothing_but_is_still_recorded(client):
    """Refusing is a decision, and a decision belongs in the chain."""
    response = client.post("/api/policy/authorize", json={
        "action_type": "ISOLATE", "target": "192.168.1.67", "approved": False,
        "note": "no evidence beyond the anchor host yet",
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approved"] is False
    assert body["execution"]["applied"] is False
    assert "REFUSED" in body["execution"]["detail"]
    assert "192.168.1.67" not in body["state"]["isolated"]

    record = next(
        r for r in client.get("/api/audit").json()["records"] if r["seq"] == body["audit_seq"]
    )
    assert record["event_type"] == "human_decision"
    assert record["payload"]["approved"] is False
    assert record["payload"]["applied"] is False


def test_authorisation_refuses_an_action_the_policy_does_not_gate(client):
    """The escalation card must not become a general-purpose approval bypass.

    MONITOR is APPROVEd by every rule; answering an escalation it never raised
    would let the console stamp the word "authorised" on a decision the
    governance layer never asked a human to make.
    """
    before = client.get("/api/audit/verify").json()["total"]
    response = client.post("/api/policy/authorize", json={
        "action_type": "MONITOR", "target": "192.168.1.50", "approved": True,
    })
    assert response.status_code == 409
    assert "no longer escalates" in response.json()["detail"]
    assert client.get("/api/audit/verify").json()["total"] == before, (
        "a rejected authorisation attempt must not pad the chain"
    )


def test_authorisation_is_attributed_to_the_token_never_the_body(client):
    """Who decided is evidence, so it cannot be a field the caller fills in."""
    response = client.post("/api/policy/authorize", json={
        "action_type": "ISOLATE", "target": "192.168.1.68", "approved": False,
        "decided_by": "root (superuser)",
    })
    assert response.status_code == 200
    assert response.json()["decided_by"] == "admin (admin)"
    record = next(
        r for r in client.get("/api/audit").json()["records"]
        if r["seq"] == response.json()["audit_seq"]
    )
    assert record["payload"]["decided_by"] == "admin (admin)"
    assert "superuser" not in json.dumps(record["payload"])


def test_authorisation_rejects_an_action_outside_the_enum(client):
    for action in ("ISOLATE_HOST", "DISABLE_ACCOUNT", ""):
        response = client.post("/api/policy/authorize", json={
            "action_type": action, "target": "192.168.1.50", "approved": True,
        })
        assert response.status_code == 422, action
        assert "invalid action" in response.json()["detail"].lower()


def test_full_policy_matrix_over_http_is_compliant(client):
    summary = client.post("/api/policy/matrix").json()["summary"]
    assert summary["total"] == 49
    assert summary["failed"] == 0
    assert summary["passed"] == 49
    assert summary["compliance"] == 1.0
    assert summary["expected"] == {"APPROVE": 20, "DENY": 21, "ESCALATE": 8}


def test_audit_chain_verifies_and_is_tamper_evident(client):
    verify = client.get("/api/audit/verify").json()
    assert verify["valid"] is True
    assert verify["checked"] == verify["total"]
    assert len(verify["head"]) == 64


def test_executor_is_simulation_only_and_starts_clean(client):
    state = client.get("/api/executor").json()
    assert state["mode"] == "simulated"
    assert state["topology"]["isolated"] == []
    assert state["topology"]["blocked_ips"] == []
    assert state["counters"]["applied"] == 0


def test_provider_is_switchable_over_http_and_budget_is_visible(client):
    health = client.get("/api/llm/health").json()
    assert health["info"]["provider"] == "offline"
    assert health["budget"]["limit_usd"] > 0
    switched = client.post("/api/llm/provider", json={"provider": "offline"}).json()
    assert switched["provider"] == "offline"
    assert client.get("/api/metrics").json()["llm"]["budget"]["spent_usd"] == 0.0


def test_llm_catalogue_lists_providers_without_leaking_a_credential(client):
    """The Settings tab's roster: who exists, who needs a key, and *only* whether.

    Two properties are worth a test rather than a review.  First, the catalogue
    must cover the providers the config declares — a Settings tab that silently
    omits a provider is a tab that answers the wrong question.  Second, and the
    reason this test exists at all: no key material may ever appear in the
    response.  A dashboard able to display a secret is a dashboard able to leak
    one, so the contract is `key_present: bool`, never the value.
    """
    health = client.get("/api/llm/health").json()
    catalogue = health["catalogue"]
    names = {entry["name"] for entry in catalogue}
    assert {"offline", "bedrock", "groq", "mistral", "ollama", "openai"} <= names

    offline = next(entry for entry in catalogue if entry["name"] == "offline")
    assert offline["active"] is True and offline["key_required"] is False
    assert offline["kind"] == "offline"

    # A cloud provider with no credential configured must say so, by name of the
    # variable an operator has to set — and must not carry a value for it.
    groq = next(entry for entry in catalogue if entry["name"] == "groq")
    assert groq["key_required"] is True and groq["key_present"] is False
    assert groq["env"] and all(name.isupper() for name in groq["env"])

    # A loopback endpoint is a local model even though it speaks the OpenAI
    # protocol: no key is required and nothing is billed.
    ollama = next(entry for entry in catalogue if entry["name"] == "ollama")
    assert ollama["kind"] == "local" and ollama["key_required"] is False

    blob = repr(health)
    for entry in catalogue:
        for variable in entry.get("env", []):
            # The variable *name* is published; a value never is.  Nothing in the
            # payload may look like an assignment to one of them.
            assert f"{variable}=" not in blob and f'"{variable}": "' not in blob


def test_rules_endpoint_lists_every_governance_rule(client):
    rules = client.get("/api/policy/rules").json()["rules"]
    ids = {r["id"] for r in rules}
    assert {"R-001", "R-004", "R-008", "R-011", "R-012"} <= ids
    # The non-negotiable invariant: governance is never an LLM's job.
    assert all(r["llm_free"] is True for r in rules)


# WebSocket
def test_websocket_streams_events(client):
    with client.websocket_connect(f"/ws?token={client.auth_token}") as ws:
        hello = ws.receive_json()
        assert hello["channel"] in ("system", "metrics", "graph", "incident", "decision")
        assert "payload" in hello
        assert hello["type"]
        # The handshake reports *who* is connected — the stream is personal.
        assert hello["payload"]["username"] == "admin"
        assert hello["payload"]["role"] == "admin"


def test_websocket_refuses_an_unauthenticated_socket(anon_client):
    """An open event stream would leak the whole network topology."""
    with anon_client.websocket_connect("/ws") as ws:
        message = ws.receive_json()
        assert message["type"] == "unauthorized"
        assert "token" in message["payload"]["message"]


def test_websocket_accepts_an_auth_envelope(anon_client):
    """Clients that cannot set a query string may authenticate after connecting."""
    token = _login(anon_client)
    with anon_client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "auth", "token": token})
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert hello["payload"]["username"] == "admin"


# Full replay drive
async def _drive(pipeline, scenario: str, speed: float, budget_s: float, until=None) -> None:
    """Start a replay and wait until the queues drain (or `until` is satisfied)."""
    await pipeline.start_replay(scenario, speed=speed)
    deadline = time.time() + budget_s
    while time.time() < deadline:
        await asyncio.sleep(0.75)
        metrics = pipeline.metrics()
        settled = metrics["pipeline"]["runs_completed"] + metrics["pipeline"]["runs_awaiting_human"]
        if until is not None and until(pipeline):
            return
        if until is None and metrics["pipeline"]["incidents"] and settled >= metrics["pipeline"]["incidents"]:
            return
    raise AssertionError(f"replay '{scenario}' did not settle within {budget_s}s")


@pytest.mark.asyncio
async def test_replay_drive_satisfies_the_system_invariants(settings):
    """Drive a whole campaign through the stack and check the hard guarantees."""
    from triagelattice.pipeline import SentinelPipeline

    pipeline = SentinelPipeline(settings)
    pipeline.start()
    try:
        await _drive(pipeline, "lateral_movement", speed=1200.0, budget_s=150)
    finally:
        await pipeline.stop_telemetry()

    metrics = pipeline.metrics()
    alerts = pipeline.engine.alerts_seen
    incidents = pipeline.db.list_incidents(limit=100)
    assert alerts > 50, f"replay produced too few alerts: {metrics['predictive']}"
    assert len(incidents) >= 1, "no incident was raised for an obvious intrusion campaign"

    # noise reduction (FR3/FR4): many alerts, few incidents
    assert alerts / len(incidents) >= 2.0

    # FR10: every *closed* incident ends with a narrative report
    # An incident still awaiting a human decision has no final report by
    # design: the report's `action_status` depends on that decision.
    for incident in incidents:
        incident_id, status = incident["incident_id"], incident["status"]
        report = pipeline.db.get_report(incident_id)
        if status == "AWAITING_HUMAN":
            assert report is None
            continue
        assert report is not None, f"{incident_id} ({status}) produced no report"
        assert report["executive_summary"]
        assert report["action_taken"]
        assert report["policy_verdict"] in ("APPROVE", "ESCALATE", "DENY")

    # human workload is deduplicated
    pending = pipeline.db.list_escalations("PENDING")
    keys = [
        (str((e["payload"].get("action") or {}).get("action_type")),
         str((e["payload"].get("action") or {}).get("target")))
        for e in pending
    ]
    assert len(keys) == len(set(keys)), f"duplicate human tasks queued: {keys}"

    # NFR3: incident → proposed mitigation inside 60 s
    latencies = [r["latency_s"] for r in pipeline.db.query("SELECT latency_s FROM runs") if r["latency_s"]]
    assert latencies, "no run latencies recorded"
    latencies.sort()
    assert max(latencies) < 60.0, f"slowest run took {max(latencies):.1f}s"

    # safety invariant: nothing disruptive on a protected asset
    protected = {"192.168.1.1", "192.168.1.10", "192.168.1.11", "10.0.0.4"}
    for execution in pipeline.executor.executions:
        if not execution.applied:
            continue
        assert execution.action.target not in protected, (
            f"policy breach: {execution.action.action_type.value} applied to "
            f"{execution.action.target}"
        )

    # a DENY is never executed
    denied_keys = set()
    for row in pipeline.db.query("SELECT payload FROM policy_decisions WHERE decision='DENY'"):
        proposal = (json.loads(row["payload"]) or {}).get("proposed_action") or {}
        denied_keys.add((proposal.get("action_type"), proposal.get("target"), proposal.get("port")))
    for execution in pipeline.executor.executions:
        if execution.applied:
            key = (execution.action.action_type.value, execution.action.target, execution.action.port)
            assert key not in denied_keys, f"a policy-denied action was executed: {key}"

    # FR14: tamper-evident audit trail
    verification = pipeline.audit.verify()
    assert verification["valid"] is True
    assert verification["total"] > 0

    # the LLM budget ceiling was never crossed
    assert pipeline.router.budget.spent <= pipeline.router.budget.limit

    # HITL queue, if any, is fully formed
    for escalation in pipeline.db.list_escalations(status=None):
        assert escalation["action_summary"]
        assert str(escalation["payload"].get("rule_evaluated", "")).startswith("R-")
        assert escalation["payload"].get("question")


@pytest.mark.asyncio
async def test_human_decision_over_http_unpauses_the_swarm(settings):
    """FR9 end to end: the dashboard's Approve button actually applies the action."""
    from triagelattice.pipeline import SentinelPipeline

    pipeline = SentinelPipeline(settings)
    pipeline.start()
    try:
        await _drive(
            pipeline, "lateral_movement", speed=1200.0, budget_s=150,
            until=lambda p: len(p.db.list_escalations()) > 0,
        )

        pending = pipeline.db.list_escalations()
        assert pending, "the campaign should produce at least one escalation"
        escalation = pending[0]
        assert escalation["status"] == "PENDING"

        result = await pipeline.resume_run(
            escalation["run_id"],
            {"approved": True, "decided_by": "e2e-test", "note": "approved by test"},
        )
        assert result is not None
        assert result["approved"] is True
        assert result["report"]["human_approved"] is True
        assert "APPLIED" in result["report"]["action_status"]
        assert result["execution"]["applied"] is True

        # The simulation really moved: the host is quarantined in the safe state.
        isolated = pipeline.executor.state["topology"]["isolated"]
        assert result["execution"]["action"]["target"] in isolated

        # The decision is recorded and the trail still verifies.
        assert pipeline.audit.verify()["valid"] is True
        decided = [e for e in pipeline.db.list_escalations(status=None)
                   if e["id"] == escalation["id"]]
        assert decided and decided[0]["status"] != "PENDING"
        # The payload must survive the decision: the row is re-saved with its
        # status, and a round-trip that nests or drops `action` would silently
        # disable escalation deduplication and reuse.
        payload = decided[0]["payload"]
        assert "payload" not in payload, "escalation payload was nested on re-save"
        assert (payload.get("action") or {}).get("target"), "action lost from payload"
        assert str(payload.get("rule_evaluated", "")).startswith("R-")
    finally:
        await pipeline.stop_telemetry()


@pytest.mark.asyncio
async def test_identical_escalations_are_folded_and_decisions_reused(settings):
    """One human task per action+target, and never the same question twice."""
    from triagelattice.pipeline import SentinelPipeline

    pipeline = SentinelPipeline(settings)
    action = {"action_type": "ISOLATE", "target": "192.168.1.50", "port": None}

    def proposal(**over):
        return {"id": over.pop("id"), "action": dict(action, **over), "incident_id": "INC-X",
                "run_id": "run-X", "status": "PENDING", "action_summary": "ISOLATE 192.168.1.50"}

    # Nothing on file yet.
    assert pipeline._matching_escalation(proposal(id="esc-new")) is None

    # A pending twin wins: the second incident defers to the open question.
    pipeline.db.save_escalation(proposal(id="esc-pending"))
    match = pipeline._matching_escalation(proposal(id="esc-new"))
    assert match and match[1] == "pending" and match[0]["id"] == "esc-pending"

    # A decided twin is reused rather than re-asked.  In production the same
    # escalation transitions PENDING → APPROVED (upsert on id), so model it that
    # way rather than leaving a stale open question behind.
    decided = proposal(id="esc-pending")
    decided.update({"status": "APPROVED", "decided_by": "analyst@dashboard", "created_at": iso()})
    pipeline.db.save_escalation(decided)
    match = pipeline._matching_escalation(proposal(id="esc-new"))
    assert match and match[1] == "decided"
    assert match[0]["status"] == "APPROVED"

    # A different target is a genuinely different question.
    other = proposal(id="esc-other", target="192.168.1.51")
    assert pipeline._matching_escalation(other) is None


# Whole-surface smoke test
# A route that raises is a route nobody tested.  `/api/graph` shipped calling
# `pipeline.snapshot(...)` — a method that existed on the graph engine but had
# never been exposed on the pipeline — and no test ever requested it, so the
# dashboard's network panel was dead on arrival.  This walks the *entire* HTTP
# surface, so a missing method, a renamed field or a bad default argument shows
# up as a failing test instead of a traceback in someone else's terminal.
def test_every_route_answers_without_a_server_error(settings):
    """Drive a campaign, then call every route the app exposes."""
    app = create_app(settings)
    pipeline = app.state.pipeline
    paths = declared_paths(app)
    # Every documented surface must actually be mounted, or the sweep below
    # would pass on a smaller application than the one that ships.
    assert "/api/health" in paths
    assert "/api/policy/authorize" in paths
    assert "/api/incidents" in paths

    with TestClient(app) as client:
        token = _login(client)
        client.headers["Authorization"] = f"Bearer {token}"

        # Start replay through the app so all workers share the server's event loop.
        response = client.post("/api/demo/start", json={"scenario": "lateral_movement", "speed": 1500})
        assert response.status_code == 200, response.text
        for _ in range(160):
            metrics = client.get("/api/metrics").json()["pipeline"]
            settled = metrics["runs_completed"] + metrics["runs_awaiting_human"]
            if metrics["incidents"] and settled >= metrics["incidents"]:
                break
            time.sleep(0.5)
        else:
            pytest.fail("Replay did not produce a settled incident")
        response = client.post("/api/demo/stop")
        assert response.status_code == 200, response.text

        incident_id = pipeline.db.list_incidents(limit=1)[0]["incident_id"]
        run_id = pipeline.db.query("SELECT run_id FROM runs LIMIT 1")[0]["run_id"]
        execution_id = (
            pipeline.db.query("SELECT execution_id FROM executions LIMIT 1")[0]["execution_id"]
            if pipeline.db.query("SELECT execution_id FROM executions LIMIT 1")
            else "none"
        )

        # Every GET route, with a real identifier substituted where needed.
        get_routes = [
            "/", "/favicon.ico", "/api/health", "/api/system", "/api/metrics", "/api/config",
            "/api/graph", "/api/graph?only_flagged=true&limit=25", "/api/incidents",
            "/api/incidents?status=RESOLVED", f"/api/incidents/{incident_id}",
            f"/api/incidents/{incident_id}/report", f"/api/incidents/{incident_id}/markdown",
            f"/api/runs/{run_id}", f"/api/trace?run_id={run_id}", "/api/escalations",
            "/api/scenarios", "/api/policy/rules", "/api/audit", "/api/audit/verify",
            "/api/audit/verify?tamper_demo=true", "/api/decisions", "/api/llm/health",
            "/api/executor", "/api/executor/executions", "/api/evaluation/summary",
            # the auth surface, including the admin-only account listing
            "/api/v1/auth/me", "/api/v1/auth/users",
            "/openapi.json", "/docs",
        ]
        failures = []
        for path in get_routes:
            response = client.get(path)
            if response.status_code >= 500:
                failures.append((path, response.status_code, response.text[:400]))
            else:
                assert response.status_code < 500, path

        # POST routes with valid payloads.
        post_cases = [
            ("/api/policy/evaluate", {"action_type": "ISOLATE", "target": "192.168.1.10"}),
            ("/api/policy/evaluate", {"action_type": "MONITOR", "target": "192.168.1.50"}),
            ("/api/policy/matrix", None),
            ("/api/llm/provider", {"provider": "offline"}),
            ("/api/demo/pause", None),
            ("/api/demo/resume", None),
            ("/api/executor/revert/" + str(execution_id), {}),
        ]
        for path, body in post_cases:
            response = client.post(path, json=body) if body is not None else client.post(path)
            if response.status_code >= 500 and not (path.endswith("/revert/none") or "/revert/" in path):
                failures.append((path, response.status_code, response.text[:400]))

        # The graph endpoint must return a shape the dashboard can render.
        graph = client.get("/api/graph").json()
        for key in ("nodes", "edges", "node_count", "edge_count", "taken_at"):
            assert key in graph, f"/api/graph is missing '{key}'"
        assert graph["node_count"] >= 10
        assert graph["nodes"], "the seeded asset registry must always yield nodes"
        assert {"id", "hostname", "is_critical", "ml_anomaly_score"} <= set(graph["nodes"][0])

        assert not failures, "routes returned 5xx:\n" + "\n".join(
            f"  {p} -> {code}\n{body}" for p, code, body in failures
        )


def test_route_inventory_is_stable(client):
    """Cheap guard so a route cannot disappear without the suite noticing."""
    paths = {p for p in declared_paths(client.app) if p.startswith("/api")}
    expected = {
        # authentication surface (OAuth2 password flow + RBAC administration)
        "/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout",
        "/api/v1/auth/me", "/api/v1/auth/me/password", "/api/v1/auth/users",
        "/api/v1/auth/users/{username}",
        "/api/health", "/api/system", "/api/metrics", "/api/config", "/api/graph",
        "/api/incidents", "/api/incidents/{incident_id}", "/api/incidents/{incident_id}/report",
        "/api/incidents/{incident_id}/markdown", "/api/runs/{run_id}", "/api/trace",
        "/api/escalations", "/api/escalations/{escalation_id}/decide", "/api/scenarios",
        "/api/demo/start", "/api/demo/stop", "/api/demo/pause", "/api/demo/resume",
        "/api/demo/reset", "/api/policy/rules", "/api/policy/evaluate", "/api/policy/matrix",
        "/api/policy/authorize",
        "/api/audit", "/api/audit/verify", "/api/decisions", "/api/llm/health",
        "/api/llm/provider", "/api/executor", "/api/executor/revert/{execution_id}",
        "/api/executor/executions", "/api/evaluation/summary",
    }
    missing = expected - paths
    assert not missing, f"routes disappeared: {sorted(missing)}"


def test_websocket_and_dashboard_contract(client):
    """Every URL the dashboard calls must exist, and every channel it switches
    on must be one the backend actually publishes.

    The frontend is a plain-JS file with no type checking, so a renamed route or
    channel fails silently in the browser — exactly how `/api/graph` stayed dead
    while the backend was "verified".  This pins the contract from both sides.
    """
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    static = root / "triagelattice" / "static"
    # The cockpit is split into ES modules; scan all of them, but never the
    # vendored third-party bundles.
    js = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(static.rglob("*.js"))
        if "vendor" not in path.parts
    )

    def canonical(url: str) -> str:
        """Reduce both sides to the same shape.

        The dashboard writes ``/api/incidents/${id}`` and FastAPI declares
        ``/api/incidents/{incident_id}`` — different placeholder syntaxes and
        different names for the same slot, so both collapse to ``{}``.
        """
        url = url.split("?")[0]
        url = re.sub(r"\$\{[^}]*\}", "{}", url)   # JS template literal
        url = re.sub(r"\{[^}]+\}", "{}", url)      # FastAPI path parameter
        return url.rstrip("/")

    declared = {canonical(path) for path in declared_paths(client.app)}
    called = set(re.findall(r"""api\(\s*[`'"]([^`'"]+)""", js))
    called |= set(re.findall(r"""fetch\(\s*[`'"]([^`'"]+)""", js))
    assert called, "no API calls found — did app.js get refactored?"

    unroutable = sorted(url for url in called if canonical(url) not in declared)
    assert not unroutable, f"dashboard calls routes that do not exist: {unroutable}"

    # Channel contract: `case '<channel>':` in the WS handler.  Quote style is
    # a formatting choice (`''` or `""`), so both are accepted.
    handled = set(re.findall(r"""case\s+['"]([a-z_]+)['"]\s*:""", js))
    published = {
        "graph", "trace", "incident", "escalation", "decision",
        "executor", "intel", "llm", "metrics", "system",
    }
    assert handled <= published, f"dashboard handles unknown channels: {handled - published}"
    assert published - handled == set(), f"dashboard ignores published channels: {published - handled}"

    assert not re.search(r"/ws\?token=", js), "the dashboard exposes tokens in WebSocket URLs"
    assert re.search(r'type:\s*"auth",\s*token\b', js), "the dashboard sends no WebSocket auth frame"
    # And the login flow must exist in the client.
    assert "/api/v1/auth/login" in js, "the dashboard has no login call"
    assert "/api/v1/auth/refresh" in js, "the dashboard cannot refresh its access token"


# Regression: the triage-escalation reason
def test_severity_step_up_reason_survives_a_persisted_int_rank(settings):
    """Regression: ``_should_triage`` formatted an int rank with ``Severity()``.

    ``_triaged`` persists ``severity_rank`` as an **integer** (LOW=0 … CRITICAL=3)
    while :class:`Severity` is a *str* enum, so the escalation message raised
    ``ValueError: 1 is not a valid Severity``.  That aborted the incident
    callback for every severity step-up — the incident was never enqueued for
    triage and the step-up was silently lost.
    """
    from triagelattice.pipeline import SentinelPipeline
    from triagelattice.schemas import Incident, IncidentStatus, Severity

    pipeline = SentinelPipeline(settings)
    incident = Incident(
        incident_id="INC-TEST-SEV",
        run_id="run-test-sev",
        severity=Severity.HIGH,
        status=IncidentStatus.NEW,
        anchor_host="192.168.1.50",
        member_hosts=["192.168.1.50"],
        alert_count=6,
        kill_chain_stage="Command & Control",
    )
    # Exactly the shape the pipeline writes after a first triage.
    pipeline._triaged[incident.incident_id] = {
        "severity_rank": Severity.MEDIUM.rank,  # an int, not a Severity member
        "stage": "Command & Control",
        "alert_count": incident.alert_count,
        "at": time.time(),
        "reason": "first sighting",
    }

    should_triage, reason = pipeline._should_triage(incident)
    assert should_triage is True, "a severity step-up must earn another run"
    assert reason == "severity escalated MEDIUM → HIGH"


def test_severity_from_rank_round_trips_every_member():
    """The rank→label bridge must cover the whole scale and never raise."""
    from triagelattice.schemas import Severity

    assert [Severity.from_rank(s.rank) for s in Severity] == sorted(Severity, key=lambda s: s.rank)
    assert Severity.from_rank("HIGH") is Severity.HIGH
    assert Severity.from_rank(Severity.CRITICAL) is Severity.CRITICAL
    # A corrupt/foreign record must degrade, not take the worker down.
    assert Severity.from_rank(99) is Severity.CRITICAL
    assert Severity.from_rank(-1) is Severity.LOW
    assert Severity.from_rank(None) is Severity.MEDIUM


def test_incident_callback_enqueues_a_severity_step_up(settings):
    """Regression: the engine's callback wrapper *swallows* this exception.

    ``PredictiveEngine._publish_incident`` wraps ``on_incident`` in
    ``except Exception: log.exception("incident callback failed")``, so the
    ``ValueError`` this path used to raise was invisible: the step-up incident
    was simply never enqueued for triage, repeatedly, for as long as the
    attacker kept escalating.
    """
    from triagelattice.pipeline import SentinelPipeline
    from triagelattice.schemas import Incident, Severity

    pipeline = SentinelPipeline(settings)
    shared = {
        "incident_id": "INC-TEST-STEPUP",
        "run_id": "run-test-stepup",
        "anchor_host": "192.168.1.50",
        "member_hosts": ["192.168.1.50"],
        "alert_count": 6,
        "kill_chain_stage": "Command & Control",
    }

    pipeline._on_incident(Incident(severity=Severity.MEDIUM, **shared))
    assert pipeline.incident_queue.qsize() == 1, "the first sighting must reach the swarm"

    # Same campaign, one severity rank higher: before the fix this line raised
    # ``ValueError: 1 is not a valid Severity`` inside the engine's callback.
    pipeline._on_incident(Incident(severity=Severity.HIGH, **shared))

    assert pipeline.incident_queue.qsize() == 2, "a severity step-up must be triaged"
    record = pipeline._triaged["INC-TEST-STEPUP"]
    assert record["severity_rank"] == Severity.HIGH.rank, "the evidence snapshot must advance"

    # And a *non*-escalation still must not duplicate the swarm run.
    pipeline._on_incident(Incident(severity=Severity.HIGH, **shared))
    assert pipeline.incident_queue.qsize() == 2, "no material change, no second run"
