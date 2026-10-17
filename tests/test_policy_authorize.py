"""The what-if *authorisation* path — the one route that executes.

``POST /api/policy/evaluate`` decides and applies nothing: it is the simulator,
and the console's diff card is built from its answer.  ``POST
/api/policy/authorize`` is the other half — an operator's decision on a proposal
that the policy gated, recorded in the audit chain and applied to the simulated
topology.

The contract, as served (these tests assert the *real* shape, not a guess — the
route answers ``409`` with an explanation when the card it was built for no
longer exists, and ``200`` carries the executor's own record of what it did):

.. code-block:: json

    {"approved": true, "decided_by": "admin (admin)", "note": "",
     "audit_seq": 906, "audit_hash": "...", "decision": {...},
     "execution": {...}, "state": {...}}

The properties worth pinning are not the happy path:

* **only a gated proposal may be authorised.**  Approving something the policy
  already DENY'd would turn the console into a bypass of the console.
* **the recorded decision is re-evaluated, not remembered.**  A client presents
  its intent, not its evidence; a stale ``decision_id`` must not be able to
  launder a verdict the policy no longer returns.
* **the rejection path executes nothing**, and says so.
* **attribution comes from the token**, never from the request body.

Run alone::

    python -m pytest tests/test_policy_authorize.py -q
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.schemas import ActionType, Verdict

HOST = "192.168.1.50"


@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "authz.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "authz_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "authz-test-key-" + "0" * 32
    s.ensure_dirs()
    return s


def sign_in(client, username: str, password: str):
    response = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
    return response.json()


@pytest.fixture()
def client(settings):
    with TestClient(create_app(settings)) as c:
        sign_in(c, "admin", "admin123")
        yield c


def evaluate(client, action: str = ActionType.ISOLATE.value, target: str = HOST):
    response = client.post(
        "/api/policy/evaluate",
        json={"action_type": action, "target": target, "severity": "HIGH"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def audit_records(client) -> list[dict]:
    """The audit tail, read from the *same* app instance that wrote it.

    `/api/audit` prefers the process's in-memory tail and falls back to the file,
    so a second `TestClient` in the same test cannot see the first one's records
    until it has read the file.  Decisions are therefore always queried from the
    client that made them — which is also how the cockpit behaves.
    """
    return client.get("/api/audit?limit=200").json()["records"]


# 1. What evaluate does *not* do
def whatif_decisions(client) -> list[dict]:
    return [
        r for r in audit_records(client)
        if r["event_type"] == "human_decision" and r["payload"].get("origin") == "what-if"
    ]


def test_the_simulator_applies_nothing_and_records_no_human_decision(client):
    """A what-if is a question.  Asking it must never be the operation itself."""
    assert whatif_decisions(client) == []
    evaluate(client)
    assert whatif_decisions(client) == [], "a what-if evaluation authorised something"


# 2. Authorising a gated proposal
def test_authorising_a_gated_isolate_applies_it_and_records_who(client):
    decision = evaluate(client)
    assert decision["decision"] == Verdict.ESCALATE.value, decision

    response = client.post(
        "/api/policy/authorize",
        json={
            "action_type": ActionType.ISOLATE.value,
            "target": HOST,
            "decision_id": decision["decision_id"],
            "approved": True,
            "note": "authorised by test",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approved"] is True
    assert body["execution"]["applied"] is True
    assert body["decided_by"] == "admin (admin)"
    assert body["note"] == "authorised by test"
    # The executor really ran, and its own record says what it did.
    assert body["execution"]["action"]["action_type"] == ActionType.ISOLATE.value
    assert body["state"], "the executor returned no topology state"
    assert str(body["audit_hash"]), "the decision was not written to the chain"

    record = whatif_decisions(client)[0]
    assert record["payload"]["action"]["action_type"] == ActionType.ISOLATE.value
    assert record["payload"]["decision_id"] == body["decision"]["decision_id"]
    assert record["payload"]["approved"] is True
    assert record["payload"]["execution_id"] == body["execution"]["execution_id"]
    assert record["actor"] == "admin (admin)", "the decision must be attributed to the token"


def test_the_authorised_verdict_is_re_evaluated_rather_than_remembered(client):
    """A stale decision id may not launder a verdict the policy no longer returns.

    The route re-runs the guardian on the proposal in front of it.  Reusing the
    caller's ``decision_id`` would let a client authorise against a decision
    taken before the rules moved — which is exactly the window an attacker with a
    stolen token would want.
    """
    decision = evaluate(client)
    response = client.post(
        "/api/policy/authorize",
        json={
            "action_type": ActionType.ISOLATE.value,
            "target": HOST,
            "decision_id": decision["decision_id"],
            "approved": False,
            "note": "reject path still re-evaluates",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"]["decision_id"] != decision["decision_id"], (
        "the route echoed the caller's decision id instead of re-evaluating"
    )
    assert body["approved"] is False


def test_a_rejection_executes_nothing(client):
    evaluate(client)
    response = client.post(
        "/api/policy/authorize",
        json={"action_type": ActionType.ISOLATE.value, "target": HOST, "approved": False},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approved"] is False
    assert body["execution"]["applied"] is False
    # The executor records the *attempt* — it is the executor that refuses, and a
    # refusal that leaves no trace would be indistinguishable from a crash.  What
    # must not move is the topology.
    assert body["execution"]["before_state"] == body["execution"]["after_state"]
    assert body["execution"]["diff"] == []
    assert body["execution"]["detail"].startswith("REFUSED"), body["execution"]["detail"]
    record = whatif_decisions(client)[-1]
    assert record["payload"]["applied"] is False


# 3. What may not be authorised
def test_an_ungated_action_cannot_be_authorised(client):
    """`MONITOR` is not gated, so there is nothing for a human to authorise."""
    decision = evaluate(client, ActionType.MONITOR.value)
    assert decision["decision"] != Verdict.ESCALATE.value, decision
    response = client.post(
        "/api/policy/authorize",
        json={"action_type": ActionType.MONITOR.value, "target": HOST, "approved": True},
    )
    assert response.status_code == 409, response.text
    assert "no longer escalates" in response.text
    assert whatif_decisions(client) == [], "a refused authorisation was still recorded"


def test_a_denied_action_cannot_be_authorised(client):
    """Approving what the policy DENY'd would make the console a bypass of itself."""
    forced = evaluate(client, ActionType.CONTAIN_SUBNET.value, "192.168.1.0/24")
    assert forced["decision"] == Verdict.DENY.value, forced
    response = client.post(
        "/api/policy/authorize",
        json={
            "action_type": ActionType.CONTAIN_SUBNET.value,
            "target": "192.168.1.0/24",
            "approved": True,
        },
    )
    assert response.status_code == 409, response.text
    assert Verdict.DENY.value in response.text
    assert client.get("/api/executor").json() is not None  # and nothing blew up


def test_an_unknown_action_is_refused_with_the_roster(client):
    response = client.post(
        "/api/policy/authorize",
        json={"action_type": "ISOLATE_HOST", "target": HOST, "approved": True},
    )
    assert response.status_code == 422, response.text
    assert ActionType.CONTAIN_SUBNET.value in response.text


def test_a_proposal_with_no_target_is_refused_by_the_policy(client):
    """An empty target is a malformed proposal, and R-002 rejects it.

    The route therefore answers 409 — "this card no longer exists" — rather than
    executing something against nothing.  Asserted because the failure mode it
    guards is an action applied to the wrong host.
    """
    response = client.post(
        "/api/policy/authorize",
        json={"action_type": ActionType.ISOLATE.value, "target": "", "approved": True},
    )
    assert response.status_code == 409, response.text
    assert "no longer escalates" in response.text


# 4. Roles and attribution
def test_a_viewer_cannot_authorise_anything(settings):
    with TestClient(create_app(settings)) as viewer:
        sign_in(viewer, "demo", "demo123")
        response = viewer.post(
            "/api/policy/authorize",
            json={"action_type": ActionType.ISOLATE.value, "target": HOST, "approved": True},
        )
        assert response.status_code == 403, response.text


def test_an_analyst_may_authorise_but_not_switch_the_provider(settings):
    """Two different privileges, two different answers — the point of the roles."""
    with TestClient(create_app(settings)) as analyst:
        sign_in(analyst, "analyst", "analyst123")
        allowed = analyst.post(
            "/api/policy/authorize",
            json={"action_type": ActionType.ISOLATE.value, "target": HOST, "approved": False},
        )
        assert allowed.status_code == 200, allowed.text
        refused = analyst.post("/api/llm/settings", json={"provider": "mistral"})
        assert refused.status_code == 403, refused.text


def test_the_actor_on_the_audit_record_comes_from_the_token(settings):
    """A caller must not be able to name themselves whatever they like.

    The record carries the identity twice — in the payload and in the chain's own
    top-level `actor` field — because the console reads the second one for its
    "who" column.  A body field named `decided_by` is ignored: with `auth`
    disabled the route honours it only for the synthetic `system` principal, and
    a token is a token.
    """
    with TestClient(create_app(settings)) as analyst:
        sign_in(analyst, "analyst", "analyst123")
        response = analyst.post(
            "/api/policy/authorize",
            json={
                "action_type": ActionType.ISOLATE.value,
                "target": HOST,
                "approved": False,
                "note": "spoof attempt",
                "decided_by": "admin",
                "actor": "admin",
            },
        )
        assert response.status_code == 200, response.text
        assert response.json()["decided_by"] == "analyst (analyst)"
        records = whatif_decisions(analyst)
        assert records, "the authorisation decision was not recorded"
        assert all(r["actor"] == "analyst (analyst)" for r in records)
        assert all(r["payload"]["decided_by"] == "analyst (analyst)" for r in records)
