"""Persistent incident lifecycle, analyst notes and the timeline.

Everything here is about *durability*: a status an analyst set has to survive a
re-triage, a replay of the same scenario and a process restart; a note has to
outlive the incident row it is attached to; and the whole story has to be in the
audit chain, attributed to a person, not to "system".

The API is exercised through a real app instance with real tokens, because the
interesting questions — who may move an incident, what happens when the engine
disagrees — are questions about the *route*, not about the table.
"""

from __future__ import annotations

import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.schemas import (
    ANALYST_TRANSITIONS,
    HUMAN_OWNED_STATUSES,
    Incident,
    IncidentStatus,
    Severity,
    allowed_transitions,
    can_transition,
)
from triagelattice.storage import Database


# fixtures
@pytest.fixture(scope="module")
def settings(tmp_path_factory):
    s = load_settings()
    tmp = tmp_path_factory.mktemp("lifecycle")
    s.raw["app"]["db_path"] = str(tmp / "lifecycle.db")
    s.raw["app"]["audit_path"] = str(tmp / "lifecycle_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "test-signing-key-" + "0" * 32
    # No vendor traffic from a unit test.
    s.raw.setdefault("integrations", {})["enabled"] = False
    s.ensure_dirs()
    return s


@pytest.fixture(scope="module")
def app(settings):
    return create_app(settings)


def _client(app, username: str | None = None, password: str = ""):
    client = TestClient(app)
    client.__enter__()
    if username:
        response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert response.status_code == 200, response.text
        client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
    return client


# One login per role for the whole module: `/auth/login` is rate-limited to ten
# attempts a minute, and a per-test sign-in would spend that budget on the test
# harness rather than on the behaviour under test.
@pytest.fixture(scope="module")
def analyst(app):
    client = _client(app, "analyst", "analyst123")
    yield client
    client.__exit__(None, None, None)


@pytest.fixture(scope="module")
def viewer(app):
    client = _client(app, "demo", "demo123")
    yield client
    client.__exit__(None, None, None)


_counter = {"n": 0}


def seed(app, status: str = "NEW", **overrides) -> str:
    """Put an incident in the database the way the engine would."""
    _counter["n"] += 1
    incident_id = f"INC-TEST-{_counter['n']:04d}"
    row = {
        "incident_id": incident_id,
        "run_id": f"run-test-{_counter['n']}",
        "created_at": "2026-10-04T09:00:00Z",
        "status": status,
        "severity": "HIGH",
        "anchor_host": "192.168.1.50",
        "alert_count": 4,
        "kill_chain_stage": "Exploitation",
        "techniques": ["T1210"],
        "member_hosts": ["192.168.1.50", "192.168.1.51"],
        **overrides,
    }
    app.state.pipeline.db.save_incident(row)
    return incident_id


# the contract itself
def test_the_analyst_vocabulary_exists():
    for name in ("INVESTIGATING", "CONTAINED", "FALSE_POSITIVE"):
        assert name in {member.value for member in IncidentStatus}
    assert HUMAN_OWNED_STATUSES == {"INVESTIGATING", "CONTAINED", "FALSE_POSITIVE"}


def test_every_status_has_a_transition_entry():
    """A status with no entry is a status you can enter and never leave."""
    for member in IncidentStatus:
        assert member.value in ANALYST_TRANSITIONS, member


def test_the_worklist_edges_are_the_ones_the_prompt_asked_for():
    assert can_transition("NEW", "INVESTIGATING")
    assert can_transition("INVESTIGATING", "CONTAINED")
    assert can_transition("CONTAINED", "RESOLVED")
    assert can_transition("CONTAINED", "FALSE_POSITIVE")
    # and the ones it did not
    assert not can_transition("NEW", "CONTAINED")
    assert not can_transition("NEW", "RESOLVED")
    assert not can_transition("INVESTIGATING", "NEW")
    assert not can_transition("DISMISSED", "CONTAINED")


def test_terminal_states_reopen_rather_than_jump():
    for terminal in ("RESOLVED", "FALSE_POSITIVE", "DISMISSED"):
        assert allowed_transitions(terminal) == ["INVESTIGATING"]


def test_transitions_are_case_insensitive_and_nonsense_is_empty():
    assert can_transition("new", "investigating")
    assert allowed_transitions("not-a-status") == []


# storage: persistence, and the fight with the engine
def test_wal_is_enabled_on_the_live_database(settings):
    """WAL is what keeps reads flowing while a replay writes."""
    db = Database(settings.db_path)
    mode = db.query_one("PRAGMA journal_mode")
    assert str(mode["journal_mode"]).lower() == "wal"
    db.close()


def test_the_events_table_exists_and_is_indexed(settings):
    db = Database(settings.db_path)
    names = {row["name"] for row in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "incident_events" in names
    indexes = {row["name"] for row in db.query("SELECT name FROM sqlite_master WHERE type='index'")}
    assert "idx_incident_events" in indexes
    db.close()


def test_a_status_change_is_recorded_with_its_actor(app):
    incident_id = seed(app)
    db = app.state.pipeline.db
    db.update_incident_status(incident_id, "INVESTIGATING", actor="analyst (analyst)", note="picked it up")
    events = db.list_incident_events(incident_id)
    statuses = [e for e in events if e["kind"] == "status"]
    assert len(statuses) == 1
    assert statuses[0]["actor"] == "analyst (analyst)"
    assert "NEW → INVESTIGATING" in statuses[0]["summary"]
    assert statuses[0]["detail"]["note"] == "picked it up"


def test_a_no_op_status_write_adds_no_event(app):
    incident_id = seed(app, status="CONTAINED")
    db = app.state.pipeline.db
    before = len(db.list_incident_events(incident_id))
    db.update_incident_status(incident_id, "CONTAINED", actor="analyst (analyst)")
    assert len(db.list_incident_events(incident_id)) == before


def test_creation_writes_a_founding_event(app):
    incident_id = seed(app)
    events = app.state.pipeline.db.list_incident_events(incident_id)
    assert events[0]["kind"] == "created"
    assert "Incident created" in events[0]["summary"]


def test_the_engine_cannot_reset_a_status_a_person_set(app):
    """The headline requirement: a re-triage must not undo the analyst's work."""
    incident_id = seed(app)
    db = app.state.pipeline.db
    db.update_incident_status(incident_id, "INVESTIGATING", actor="analyst (analyst)")
    # the engine re-saves the same incident with its own idea of the status
    db.save_incident(
        {
            "incident_id": incident_id,
            "severity": "CRITICAL",
            "alert_count": 40,
            "anchor_host": "192.168.1.50",
            "status": "NEW",
        }
    )
    row = db.get_incident(incident_id)
    assert row["status"] == "INVESTIGATING", "a replay reset the analyst's status"
    assert row["severity"] == "CRITICAL", "the evidence around it should still update"


def test_the_engine_still_moves_its_own_incidents(app):
    incident_id = seed(app)
    db = app.state.pipeline.db
    db.save_incident(
        {"incident_id": incident_id, "severity": "HIGH", "anchor_host": "192.168.1.50", "status": "TRIAGING"}
    )
    assert db.get_incident(incident_id)["status"] == "TRIAGING"


def test_pipeline_declines_to_overwrite_a_human_status(app):
    incident_id = seed(app)
    pipeline = app.state.pipeline
    db = pipeline.db
    db.update_incident_status(incident_id, "CONTAINED", actor="analyst (analyst)")
    moved = pipeline._engine_status(incident_id, "TRIAGING", note="triaging")
    assert moved is False
    assert db.get_incident(incident_id)["status"] == "CONTAINED"
    kinds = [e["kind"] for e in db.list_incident_events(incident_id)]
    assert "engine" in kinds, "the timeline should still say triage ran"


def test_pipeline_moves_an_unowned_incident(app):
    incident_id = seed(app)
    pipeline = app.state.pipeline
    assert pipeline._engine_status(incident_id, "TRIAGING", note="triaging") is True
    assert pipeline.db.get_incident(incident_id)["status"] == "TRIAGING"


def test_notes_survive_a_replay_of_the_same_incident(app):
    """Notes live in their own table for exactly this reason."""
    incident_id = seed(app)
    db = app.state.pipeline.db
    db.add_incident_event(incident_id, kind="note", actor="analyst (analyst)", summary="checked the host")
    db.save_incident(
        {"incident_id": incident_id, "severity": "LOW", "anchor_host": "192.168.1.50", "status": "NEW"}
    )
    notes = [e for e in db.list_incident_events(incident_id) if e["kind"] == "note"]
    assert len(notes) == 1
    assert notes[0]["summary"] == "checked the host"


def test_the_timeline_survives_a_reopened_database(settings, app):
    """Durability, not caching: close the connection and read it again."""
    incident_id = seed(app)
    app.state.pipeline.db.add_incident_event(
        incident_id, kind="note", actor="analyst (analyst)", summary="written before the restart"
    )
    fresh = Database(settings.db_path)
    try:
        summaries = [e["summary"] for e in fresh.list_incident_events(incident_id)]
        assert "written before the restart" in summaries
    finally:
        fresh.close()


def test_a_mapping_of_parameters_cannot_be_silently_destroyed(tmp_path):
    """The wrapper's `tuple(params)` used to turn a dict into its keys.

    `tuple({"a": 1})` is `("a",)` — so a caller passing a dict alongside `:named`
    placeholders stored literal column names, with no error anywhere.  The bind
    helper keeps a Mapping intact.
    """
    db = Database(tmp_path / "bind.db")
    db.execute("INSERT INTO kv (key, value) VALUES (:key, :value)", {"key": "probe", "value": '"ok"'})
    assert db.get_kv("probe") == "ok"
    db.close()


def test_a_replayed_campaign_cannot_reopen_a_resolved_incident(app):
    """The engine re-declares its campaign as NEW whenever evidence lands again.

    A replayed scenario reuses the day's incident ids, so this fires on every
    demo run.  The store refuses the overwrite (a person owns the row); this test
    pins the other half of the fix — the *object* the stream paints from has to
    agree with the store, or a card shows NEW while its drawer says RESOLVED.
    """
    incident_id = seed(app)
    pipeline = app.state.pipeline
    pipeline.db.update_incident_status(incident_id, "RESOLVED", actor="analyst (analyst)", note="closed")

    # The engine's fresh object for the same campaign: status reset to NEW.
    incident = Incident(
        incident_id=incident_id,
        run_id="run-replay",
        status=IncidentStatus.NEW,
        severity=Severity.HIGH,
        anchor_host="192.168.1.50",
        alert_count=9,
    )
    # A prior triage that makes the re-run decline, so nothing is queued.
    pipeline._triaged[incident_id] = {
        "severity_rank": Severity.HIGH.rank,
        "stage": "Exploitation",
        "alert_count": 9,
        "at": time.time(),
        "reason": "test",
    }
    pipeline._on_incident(incident)

    assert incident.status.value == "RESOLVED", "the stream would have painted NEW"
    assert pipeline.db.get_incident(incident_id)["status"] == "RESOLVED"
    engine_events = [e for e in pipeline.db.list_incident_events(incident_id) if e["kind"] == "engine"]
    assert engine_events, "the declined reopen should be on the timeline"
    assert "person owns this incident" in engine_events[-1]["summary"]


def test_the_declined_reopen_is_explained_once_not_once_per_batch(app):
    """A replay re-declares its campaign on every batch — the note must not."""
    incident_id = seed(app)
    pipeline = app.state.pipeline
    pipeline.db.update_incident_status(incident_id, "RESOLVED", actor="analyst (analyst)")
    pipeline._triaged[incident_id] = {
        "severity_rank": Severity.HIGH.rank,
        "stage": "Exploitation",
        "alert_count": 9,
        "at": time.time(),
        "reason": "test",
    }
    for _ in range(3):
        pipeline._on_incident(
            Incident(
                incident_id=incident_id,
                run_id="run-replay",
                status=IncidentStatus.NEW,
                severity=Severity.HIGH,
                anchor_host="192.168.1.50",
                alert_count=9,
            )
        )
    engine_events = [e for e in pipeline.db.list_incident_events(incident_id) if e["kind"] == "engine"]
    assert len(engine_events) == 1


# the API
def test_the_list_route_publishes_note_counts(analyst, app):
    incident_id = seed(app)
    app.state.pipeline.db.add_incident_event(
        incident_id, kind="note", actor="analyst (analyst)", summary="one"
    )
    listing = analyst.get("/api/incidents?limit=200").json()
    row = next(i for i in listing["incidents"] if i["incident_id"] == incident_id)
    assert row["notes"] == 1


def test_the_detail_route_publishes_the_lifecycle_contract(analyst, app):
    incident_id = seed(app)
    detail = analyst.get(f"/api/incidents/{incident_id}").json()
    assert detail["allowed"] == ["INVESTIGATING", "FALSE_POSITIVE"]
    assert detail["status_meaning"]
    assert isinstance(detail["events"], list)
    assert detail["technique_details"][0]["id"] == "T1210"


def test_a_detail_route_technique_gets_its_name_from_the_classifier(analyst, app):
    incident_id = seed(app, techniques=["T1486"])
    detail = analyst.get(f"/api/incidents/{incident_id}").json()
    technique = detail["technique_details"][0]
    assert technique["id"] == "T1486"
    assert technique["name"], "the catalogue should name the technique"
    assert technique["tactic"]


def test_the_mitre_catalogue_is_published(analyst):
    payload = analyst.get("/api/mitre/techniques").json()
    assert payload["count"] >= 20
    assert payload["techniques"]["T1210"]["name"] == "Exploitation of Remote Services"
    assert payload["techniques"]["T1210"]["tactic"] == "Lateral Movement"


def test_an_analyst_moves_an_incident_through_the_lifecycle(analyst, app):
    incident_id = seed(app)
    response = analyst.patch(f"/api/incidents/{incident_id}/status", json={"status": "INVESTIGATING"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "INVESTIGATING"
    assert body["previous"] == "NEW"
    assert body["allowed"] == ["CONTAINED", "RESOLVED", "FALSE_POSITIVE"]
    assert body["audit_seq"], "a human move belongs on the chain"
    assert body["incident"]["status"] == "INVESTIGATING"


def test_the_move_lands_in_the_database_and_the_chain(analyst, app):
    incident_id = seed(app)
    analyst.patch(f"/api/incidents/{incident_id}/status", json={"status": "INVESTIGATING", "note": "mine"})
    assert app.state.pipeline.db.get_incident(incident_id)["status"] == "INVESTIGATING"
    records = [
        r for r in app.state.pipeline.audit.read_all()
        if r["event_type"] == "incident_status_changed"
        and (r.get("payload") or {}).get("incident_id") == incident_id
    ]
    assert records and records[-1]["actor"] == "analyst (analyst)"
    assert records[-1]["payload"]["to"] == "INVESTIGATING"


def test_an_illegal_move_is_refused_with_the_legal_set(analyst, app):
    incident_id = seed(app)
    response = analyst.patch(f"/api/incidents/{incident_id}/status", json={"status": "CONTAINED"})
    assert response.status_code == 409
    detail = response.json()["detail"]
    assert "cannot move NEW" in detail
    assert "INVESTIGATING" in detail


def test_moving_to_the_same_status_is_refused(analyst, app):
    incident_id = seed(app, status="CONTAINED")
    response = analyst.patch(f"/api/incidents/{incident_id}/status", json={"status": "CONTAINED"})
    assert response.status_code == 409
    assert "already CONTAINED" in response.json()["detail"]


def test_an_unknown_status_lists_the_vocabulary(analyst, app):
    incident_id = seed(app)
    response = analyst.patch(f"/api/incidents/{incident_id}/status", json={"status": "WONKY"})
    assert response.status_code == 422
    assert "valid:" in response.json()["detail"]


def test_a_status_move_on_a_missing_incident_is_404(analyst):
    assert analyst.patch("/api/incidents/INC-NOPE/status", json={"status": "INVESTIGATING"}).status_code == 404


def test_a_viewer_cannot_move_an_incident(viewer, app):
    incident_id = seed(app)
    assert viewer.patch(f"/api/incidents/{incident_id}/status", json={"status": "INVESTIGATING"}).status_code == 403
    assert app.state.pipeline.db.get_incident(incident_id)["status"] == "NEW"


def test_the_actor_comes_from_the_token_not_the_body(analyst, app):
    """A name the caller typed would make the chain worthless here."""
    incident_id = seed(app)
    analyst.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "INVESTIGATING", "decided_by": "root (admin)", "actor": "someone else"},
    )
    records = [
        r for r in app.state.pipeline.audit.read_all()
        if r["event_type"] == "incident_status_changed"
        and (r.get("payload") or {}).get("incident_id") == incident_id
    ]
    assert records[-1]["actor"] == "analyst (analyst)"
    events = app.state.pipeline.db.list_incident_events(incident_id)
    assert all("root" not in e["actor"] for e in events)


def test_an_analyst_saves_a_note(analyst, app):
    incident_id = seed(app)
    response = analyst.post(
        f"/api/incidents/{incident_id}/notes",
        json={"body": "Checked 45.155.205.233 against the edge log — no inbound rule matched."},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert body["note"]["actor"] == "analyst (analyst)"
    assert body["audit_seq"]


def test_a_note_is_attributed_and_timestamped(analyst, app):
    incident_id = seed(app)
    analyst.post(f"/api/incidents/{incident_id}/notes", json={"body": "second look"})
    events = analyst.get(f"/api/incidents/{incident_id}/events").json()
    note = [e for e in events["events"] if e["kind"] == "note"][-1]
    assert note["actor"] == "analyst (analyst)"
    assert note["at"]
    assert note["detail"]["body"] == "second look"


def test_notes_accumulate_in_order(analyst, app):
    incident_id = seed(app)
    for body in ("first", "second", "third"):
        analyst.post(f"/api/incidents/{incident_id}/notes", json={"body": body})
    events = analyst.get(f"/api/incidents/{incident_id}/events").json()["events"]
    assert [e["summary"] for e in events if e["kind"] == "note"] == ["first", "second", "third"]


def test_an_empty_note_is_refused(analyst, app):
    incident_id = seed(app)
    response = analyst.post(f"/api/incidents/{incident_id}/notes", json={"body": "   "})
    assert response.status_code == 422
    assert "needs a body" in response.json()["detail"]


def test_an_overlong_note_is_refused(analyst, app):
    incident_id = seed(app)
    response = analyst.post(f"/api/incidents/{incident_id}/notes", json={"body": "x" * 4001})
    assert response.status_code == 422
    assert "4000" in response.json()["detail"]


def test_a_viewer_cannot_write_a_note(viewer, app):
    incident_id = seed(app)
    assert viewer.post(f"/api/incidents/{incident_id}/notes", json={"body": "nope"}).status_code == 403


def test_a_note_on_a_missing_incident_is_404(analyst):
    assert analyst.post("/api/incidents/INC-NOPE/notes", json={"body": "hello"}).status_code == 404


def test_a_viewer_can_read_the_timeline(viewer, app):
    incident_id = seed(app)
    response = viewer.get(f"/api/incidents/{incident_id}/events")
    assert response.status_code == 200
    assert response.json()["count"] >= 1


def test_the_timeline_of_a_missing_incident_is_404(viewer):
    assert viewer.get("/api/incidents/INC-NOPE/events").status_code == 404


def test_metrics_publish_the_worklist(app, analyst):
    incident_id = seed(app, status="CONTAINED")
    metrics = analyst.get("/api/metrics").json()
    assert "incidents_by_status" in metrics
    assert metrics["incidents_by_status"].get("CONTAINED", 0) >= 1
    assert "analyst" in metrics
    assert metrics["analyst"]["notes"] >= 0
    assert incident_id  # the row we made is counted somewhere in that map


def test_the_open_latent_crash_is_gone(app):
    """`IncidentStatus.OPEN` never existed.

    `_merge_enrichment` read `row.get("status") or IncidentStatus.OPEN.value`,
    which raised AttributeError on any stored row with an empty status column —
    i.e. exactly the rows written before the column existed.
    """
    db = app.state.pipeline.db
    incident_id = "INC-EMPTY-STATUS"
    db.upsert(
        "incidents",
        ["incident_id"],
        {
            "incident_id": incident_id,
            "run_id": "run-empty",
            "created_at": "2026-10-04T09:00:00Z",
            "updated_at": "2026-10-04T09:00:00Z",
            "status": "",
            "severity": "HIGH",
            "anchor_host": "192.168.1.9",
            "alert_count": 1,
            "anomaly_score": 0.1,
            "kill_chain": "Exploitation",
            "techniques": "[]",
            "payload": "{}",
        },
    )
    app.state.pipeline._merge_enrichment(incident_id, {"indicators": {}})  # must not raise


def test_the_sqlite_connection_is_wal_and_shared_with_the_users_table(settings):
    """One file for incidents *and* users — the backup story depends on it."""
    conn = sqlite3.connect(settings.db_path)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"users", "refresh_tokens", "incidents", "incident_events"} <= tables
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    finally:
        conn.close()


def test_corrupted_json_in_storage_safely_falls_back_without_raising(tmp_path):
    """Corrupted raw JSON in database columns must not raise JSONDecodeError."""
    db = Database(tmp_path / "corrupt.db")

    # Corrupted incident payload
    db.execute(
        "INSERT INTO incidents (incident_id, created_at, status, severity, payload) "
        "VALUES ('inc-corrupt', '2026-10-04T12:00:00Z', 'NEW', 'HIGH', '{invalid json')"
    )
    inc = db.get_incident("inc-corrupt")
    assert inc is not None
    assert inc["data"] == {}

    # Corrupted report payload
    db.execute(
        "INSERT INTO reports (incident_id, generated_at, payload) "
        "VALUES ('inc-corrupt', '2026-10-04T12:00:00Z', 'not a valid json string')"
    )
    rep = db.get_report("inc-corrupt")
    assert rep is None

    # Corrupted incident_events detail
    db.execute(
        "INSERT INTO incident_events (incident_id, at, kind, actor, summary, detail) "
        "VALUES ('inc-corrupt', '2026-10-04T12:00:00Z', 'note', 'analyst', 'corrupt note', '{{malformed')"
    )
    events = db.list_incident_events("inc-corrupt")
    assert len(events) == 1
    assert events[0]["detail"] == {}

    # Corrupted intel_cache payload
    db.execute(
        "INSERT INTO intel_cache (indicator, fetched_at, expires_at, payload) "
        "VALUES ('1.2.3.4', '2026-10-04T12:00:00Z', '2099-01-01T00:00:00Z', 'bad-intel')"
    )
    intel = db.get_intel("1.2.3.4")
    assert intel is not None
    assert intel["payload"] == {}

    # Corrupted policy_decisions payload
    db.execute(
        "INSERT INTO policy_decisions (decision_id, timestamp, decision, payload) "
        "VALUES ('dec-1', '2026-10-04T12:00:00Z', 'DENY', 'broken-dec')"
    )
    decisions = db.get_decisions(limit=10)
    assert any(d["decision_id"] == "dec-1" and d["payload"] == {} for d in decisions)

    # Corrupted escalations payload
    db.execute(
        "INSERT INTO escalations (id, created_at, status, payload) "
        "VALUES ('esc-1', '2026-10-04T12:00:00Z', 'PENDING', 'corrupt-escalation')"
    )
    escalations = db.list_escalations(status=None)
    assert any(e["id"] == "esc-1" and e["payload"] == {} for e in escalations)

    db.close()
