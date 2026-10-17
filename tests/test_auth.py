"""Authentication and RBAC tests — the security contract, pinned.

Everything here runs offline on a throwaway database.  The suite is organised
around the questions an auditor actually asks:

* Seeded      — do the advertised accounts exist with the advertised roles?
* Login       — can a wrong password, a locked account or a disabled account get in?
* Tokens      — are they signed, short-lived, and impossible to forge or replay?
* Rotation    — what happens when a refresh token is used twice?
* RBAC        — can a viewer really not do an analyst's job?
* Attribution — is a governance override recorded against the *authenticated* user?
* Transport   — are the security headers and rate limits actually applied?
* Evidence    — do all of the above land in the tamper-evident audit trail?

One client is used per test, with the ``Authorization`` header switched between
roles, so the application's lifespan runs once per test rather than once per
role check.
"""

from __future__ import annotations

import copy

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.auth import surface
from triagelattice.auth import tokens as jwt_tools
from triagelattice.config import load_settings

ADMIN = ("admin", "admin123")
ANALYST = ("analyst", "analyst123")
VIEWER = ("demo", "demo123")


# fixtures and helpers
@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "auth.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "auth_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "unit-test-key-" + "a" * 40
    s.raw.setdefault("security", {}).setdefault("rate_limit", {}).update(
        {"enabled": True, "default_per_minute": 5000, "login_per_minute": 1000}
    )
    s.ensure_dirs()
    return s


@pytest.fixture()
def app(settings):
    return create_app(settings)


@pytest.fixture()
def session(app):
    """One live app + client for the whole test; the role is switched per call."""
    with TestClient(app) as client:
        yield client


@pytest.fixture()
def client(session):
    """A client already signed in as the administrator."""
    set_role(session, *ADMIN)
    return session


def login(client: TestClient, username: str, password: str) -> str:
    response = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def set_role(client: TestClient, username: str, password: str) -> str:
    """Re-point the client's credentials at another account."""
    token = login(client, username, password)
    client.headers["Authorization"] = f"Bearer {token}"
    return token


def events(app) -> list[str]:
    return [r["event_type"] for r in app.state.pipeline.audit.read_all()]


# seeded accounts
def test_seeded_accounts_exist_with_the_documented_roles(client):
    payload = client.get("/api/v1/auth/users").json()
    roles = {u["username"]: u["role"] for u in payload["users"]}
    assert roles["admin"] == "admin"
    assert roles["analyst"] == "analyst"
    assert roles["demo"] == "viewer"
    assert payload["count"] >= 3


def test_user_objects_never_expose_credential_material(client):
    """No hash, no salt, no key — anywhere in a response body."""
    for path in ("/api/v1/auth/users", "/api/v1/auth/me", "/api/system", "/api/metrics"):
        body = client.get(path).text.lower()
        assert "password_hash" not in body, path
        assert "$argon2" not in body, path
        assert "pbkdf2_sha256$" not in body, path
        assert "secret_key" not in body, path


def test_system_reports_the_auth_posture_without_leaking_the_key(client):
    auth = client.get("/api/system").json()["auth"]
    assert auth["enabled"] is True
    assert auth["algorithm"] == "HS256"
    assert auth["refresh_rotation"] is True
    assert len(auth["key_fingerprint"]) == 12
    assert "secret" not in str(auth).lower()


# login
def test_login_returns_a_short_lived_access_token_and_an_httponly_cookie(session):
    response = session.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    assert body["user"]["role"] == "admin"
    assert body["user"]["permissions"]["manage_users"] is True

    cookie = response.headers.get("set-cookie", "").lower()
    assert "sf_refresh=" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/api/v1/auth" in cookie


def test_login_rejects_a_wrong_password(session):
    response = session.post("/api/v1/auth/login", json={"username": "admin", "password": "hunter2"})
    assert response.status_code == 401
    assert "invalid username or password" in response.json()["detail"].lower()


def test_login_does_not_reveal_whether_a_username_exists(session):
    wrong_password = session.post("/api/v1/auth/login", json={"username": "admin", "password": "nope"})
    unknown_user = session.post("/api/v1/auth/login", json={"username": "ghost", "password": "nope"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json()["detail"] == unknown_user.json()["detail"]


def test_login_accepts_oauth2_form_encoding(session):
    """The OAuth2 password flow is form encoded; the dashboard posts JSON."""
    response = session.post(
        "/api/v1/auth/login",
        data={"username": "analyst", "password": "analyst123"},
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["user"]["role"] == "analyst"


def test_login_rejects_a_malformed_body(session):
    assert session.post(
        "/api/v1/auth/login", content=b"not json", headers={"content-type": "application/json"}
    ).status_code == 400
    assert session.post(
        "/api/v1/auth/login", content=b"x", headers={"content-type": "text/plain"}
    ).status_code == 415
    assert session.post("/api/v1/auth/login", json={"username": "admin"}).status_code == 422


def test_account_locks_after_repeated_failures(session, settings):
    limit = settings.section("auth")["lockout"]["max_failures"]
    for _ in range(limit):
        response = session.post("/api/v1/auth/login", json={"username": "demo", "password": "wrong"})
        assert response.status_code == 401
    locked = session.post("/api/v1/auth/login", json={"username": "demo", "password": "wrong"})
    assert locked.status_code == 423, locked.text
    assert "locked" in locked.json()["detail"].lower()
    # Even the *correct* password is refused while the lock holds: otherwise the
    # counter would only cost an attacker one attempt per window.
    assert session.post(
        "/api/v1/auth/login", json={"username": "demo", "password": "demo123"}
    ).status_code == 423


def test_disabled_account_cannot_log_in(client):
    assert client.patch("/api/v1/auth/users/analyst", json={"is_active": False}).status_code == 200
    assert session_login(client, "analyst", "analyst123").status_code == 403


def session_login(client: TestClient, username: str, password: str):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


# tokens
def test_access_token_is_signed_and_carries_the_role(session, app):
    token = login(session, *ANALYST)
    service = app.state.auth
    claims = jwt_tools.decode_token(token, service.key, required_type="access")
    assert claims["role"] == "analyst"
    assert claims["username"] == "analyst"
    assert claims["iss"] == jwt_tools.ISSUER
    assert claims["exp"] - claims["iat"] == 900


def test_a_forged_or_tampered_token_is_rejected(session):
    token = login(session, *ADMIN)
    header, payload, signature = token.split(".")
    other = login(session, *VIEWER)

    # 1. A viewer's payload under the admin's header (privilege escalation).
    forged = f"{header}.{other.split('.')[1]}.{signature}"
    assert session.get("/api/system", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    # 2. alg=none
    none_token = f"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{payload}."
    assert session.get("/api/system", headers={"Authorization": f"Bearer {none_token}"}).status_code == 401
    # 3. Truncated signature
    assert session.get(
        "/api/system", headers={"Authorization": f"Bearer {header}.{payload}.{signature[:-2]}"}
    ).status_code == 401
    # 4. No credentials, and 5. nonsense
    assert session.get("/api/system").status_code == 401
    assert session.get("/api/system", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401


def test_an_expired_access_token_is_rejected(session, app):
    service = app.state.auth
    # An hour past its expiry — far beyond the 10 s clock-skew tolerance.
    stale = jwt_tools.encode_token(
        jwt_tools.build_claims(
            subject="1", username="admin", role="admin",
            token_type=jwt_tools.ACCESS_TYPE, ttl_seconds=-3600,
        ),
        service.key,
    )
    assert session.get("/api/system", headers={"Authorization": f"Bearer {stale}"}).status_code == 401


def test_a_refresh_token_cannot_be_used_as_an_access_token(session):
    session.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    refresh = session.cookies.get("sf_refresh") or ""
    assert refresh, "the refresh cookie should be set"
    response = session.get("/api/system", headers={"Authorization": f"Bearer {refresh}"})
    assert response.status_code == 401
    assert "invalid access token" in response.json()["detail"].lower()


# refresh rotation and reuse detection
def test_refresh_rotates_the_token(session):
    session.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    first = session.cookies["sf_refresh"]
    renewed = session.post("/api/v1/auth/refresh", json={})
    assert renewed.status_code == 200
    second = session.cookies["sf_refresh"]
    assert second and second != first, "the refresh token was not rotated"
    assert renewed.json()["user"]["role"] == "admin"
    token = renewed.json()["access_token"]
    assert session.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_reusing_a_rotated_refresh_token_is_detected(session):
    session.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    stolen = session.cookies["sf_refresh"]
    session.post("/api/v1/auth/refresh", json={})  # the legitimate client rotates
    replay = session.post("/api/v1/auth/refresh", json={"refresh_token": stolen})
    assert replay.status_code == 401
    assert "revoked" in replay.json()["detail"].lower()


def test_logout_revokes_the_session_and_clears_the_cookie(session):
    assert session.post(
        "/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}
    ).status_code == 200
    out = session.post("/api/v1/auth/logout", json={})
    assert out.status_code == 200
    assert out.json()["logged_out"] is True
    assert "max-age=0" in out.headers.get("set-cookie", "").lower()
    assert session.post("/api/v1/auth/refresh", json={}).status_code == 401


def test_logout_all_revokes_every_session(session):
    assert session.post(
        "/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}
    ).status_code == 200
    assert session.post("/api/v1/auth/logout", json={"all": True}).json()["all_sessions"] is True
    assert session.post("/api/v1/auth/refresh", json={}).status_code == 401


# RBAC
RBAC_MATRIX = [
    # (method, path, body, viewer, analyst, admin)
    ("GET", "/api/system", None, 200, 200, 200),
    ("GET", "/api/graph", None, 200, 200, 200),
    ("GET", "/api/incidents", None, 200, 200, 200),
    ("GET", "/api/audit", None, 200, 200, 200),
    ("GET", "/api/policy/rules", None, 200, 200, 200),
    ("GET", "/api/executor", None, 200, 200, 200),
    ("GET", "/api/v1/auth/me", None, 200, 200, 200),
    ("POST", "/api/policy/evaluate", {"action_type": "MONITOR", "target": "192.168.1.50"}, 403, 200, 200),
    ("POST", "/api/policy/matrix", None, 403, 200, 200),
    # Authorising a gated containment is a *decision* (analyst+), and the body
    # declines rather than approves so the matrix never moves the simulated
    # topology just by running.
    ("POST", "/api/policy/authorize",
     {"action_type": "ISOLATE", "target": "192.168.1.50", "approved": False}, 403, 200, 200),
    ("POST", "/api/demo/pause", None, 403, 200, 200),
    ("POST", "/api/demo/resume", None, 403, 200, 200),
    ("POST", "/api/escalations/esc-missing/decide", {"approved": True}, 403, 404, 404),
    # The integrations panel: the numbers are for everyone, the controls — a
    # webhook URL, reputation keys, the geolocation switch — are the admin's.
    ("GET", "/api/integrations/status", None, 200, 200, 200),
    # A body that changes nothing answers 422 rather than writing an audit record
    # that says something happened, so the admin row dials no vendor.
    ("POST", "/api/integrations/settings", {}, 403, 403, 422),
    # No webhook is configured in this fixture: 409, and nothing is dialled.
    ("POST", "/api/integrations/test-webhook", {}, 403, 403, 409),
    ("GET", "/api/config", None, 403, 403, 200),
    ("POST", "/api/llm/provider", {"provider": "offline"}, 403, 403, 200),
    ("GET", "/api/v1/auth/users", None, 403, 403, 200),
    # The analyst worklist.  Reading the catalogue is open to every
    # signed-in role; moving an incident and writing on it is the analyst's.  A
    # missing incident id is deliberate: the point of these rows is where the
    # *authorisation* stops a caller, and 404 proves the analyst got past it.
    ("GET", "/api/mitre/techniques", None, 200, 200, 200),
    ("GET", "/api/incidents/INC-MISSING/events", None, 404, 404, 404),
    ("POST", "/api/incidents/INC-MISSING/notes", {"body": "x"}, 403, 404, 404),
    ("PATCH", "/api/incidents/INC-MISSING/status", {"status": "INVESTIGATING"}, 403, 404, 404),
]

ROLE_CREDENTIALS = {"viewer": VIEWER, "analyst": ANALYST, "admin": ADMIN}


@pytest.mark.parametrize("method,path,body,viewer,analyst,admin", RBAC_MATRIX)
def test_rbac_matrix(session, method, path, body, viewer, analyst, admin):
    expected = {"viewer": viewer, "analyst": analyst, "admin": admin}
    for role, code in expected.items():
        set_role(session, *ROLE_CREDENTIALS[role])
        response = session.request(method, path, json=body)
        assert response.status_code == code, (
            f"{role} {method} {path} -> {response.status_code} (expected {code}): {response.text[:200]}"
        )


def test_the_integration_permission_is_gated_for_every_role_but_admin(session):
    """`manage_integrations` is claimed by the panel and pinned here.

    The status route is a *read* and stays open, so an analyst watching the
    incident stream sees the same country chips as the admin.  Everything that
    spends a credential, sends traffic or changes a switch is refused — including
    `ping`, which this test does not call as an admin because it dials vendors.
    """
    import triagelattice.auth.service as auth_service

    matrix = {role.value: perms for role, perms in auth_service.PERMISSIONS.items()}
    assert matrix["viewer"]["manage_integrations"] is False
    assert matrix["analyst"]["manage_integrations"] is False
    assert matrix["admin"]["manage_integrations"] is True
    assert {p for perms in matrix.values() for p in perms} == set(matrix["admin"]), (
        "every role must publish the same permission names, or `auth.can()` answers "
        "differently depending on which role asks"
    )

    for role, credentials in (("viewer", ROLE_CREDENTIALS["viewer"]), ("analyst", ROLE_CREDENTIALS["analyst"])):
        set_role(session, *credentials)
        assert session.get("/api/integrations/status").status_code == 200
        for path in ("/api/integrations/ping", "/api/integrations/settings", "/api/integrations/test-webhook"):
            response = session.post(path, json={})
            assert response.status_code == 403, f"{role} POST {path} -> {response.status_code}"


def test_anonymous_callers_are_refused(session):
    session.headers.pop("Authorization", None)
    for path in ("/api/system", "/api/graph", "/api/incidents", "/api/audit/verify",
                 "/api/policy/rules", "/api/v1/auth/users"):
        assert session.get(path).status_code == 401, path
    assert session.post("/api/policy/matrix").status_code == 401
    assert session.post("/api/policy/authorize", json={
        "action_type": "ISOLATE", "target": "192.168.1.50", "approved": True,
    }).status_code == 401
    assert session.post("/api/demo/start", json={}).status_code == 401
    # ...but liveness stays open, and says why.
    health = session.get("/api/health")
    assert health.status_code == 200
    assert health.json()["auth"]["login_required"] is True


def test_rbac_denials_are_recorded_in_the_audit_trail(session, app):
    set_role(session, *VIEWER)
    assert session.post("/api/policy/matrix").status_code == 403
    records = app.state.pipeline.audit.read_all()
    denied = [r for r in records if r["event_type"] == "auth_rbac_denied"]
    assert denied, "a refused action must be auditable"
    assert denied[-1]["payload"]["role"] == "viewer"
    assert "analyst" in denied[-1]["payload"]["required"]
    assert denied[-1]["payload"]["path"] == "/api/policy/matrix"


def test_governance_decision_is_attributed_to_the_authenticated_user(session, app):
    """``decided_by`` comes from the token; the request body cannot forge it."""
    app.state.pipeline.db.save_escalation(
        {
            "id": "esc-attribution",
            "incident_id": "INC-ATTR",
            "run_id": "run-attribution",
            "status": "PENDING",
            "created_at": "2026-10-03T00:00:00.000Z",
            "severity": "HIGH",
            "action_summary": "ISOLATE 192.168.1.50",
            "reason": "ESCALATE by R-010 (MandatoryHumanAuthorisation)",
            "blast_radius": 2,
            "payload": {
                "id": "esc-attribution",
                "action": {"action_type": "ISOLATE", "target": "192.168.1.50", "port": None},
                "rule_evaluated": "R-010 MandatoryHumanAuthorisation",
                "question": "Approve this simulated remediation action?",
            },
        }
    )
    set_role(session, *ANALYST)
    response = session.post(
        "/api/escalations/esc-attribution/decide",
        json={"approved": False, "decided_by": "somebody.else", "note": "no"},
    )
    assert response.status_code == 200, response.text
    recorded = response.json()["escalation"]["decided_by"]
    assert recorded == "analyst (analyst)"
    assert "somebody.else" not in recorded

    decisions = [r for r in app.state.pipeline.audit.read_all() if r["event_type"] == "human_decision"]
    assert decisions and decisions[-1]["payload"]["decided_by"] == "analyst (analyst)"


def test_websocket_requires_a_valid_token(session):
    with session.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "unauthorized"
    with session.websocket_connect("/ws?token=garbage") as ws:
        assert ws.receive_json()["type"] == "unauthorized"
    token = login(session, *VIEWER)
    with session.websocket_connect(f"/ws?token={token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert hello["payload"]["role"] == "viewer"
    with session.websocket_connect("/ws") as ws:
        ws.send_json({"type": "auth", "token": token})
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert hello["payload"]["role"] == "viewer"


# accounts and passwords
def test_password_change_requires_the_current_password(session):
    set_role(session, *ADMIN)
    assert session.post("/api/v1/auth/me/password",
                        json={"current_password": "wrong", "new_password": "Sup3rSecret!"}).status_code == 403
    assert session.post("/api/v1/auth/me/password",
                        json={"current_password": "admin123", "new_password": "Sup3rSecret!"}).status_code == 200
    # The new credential works; the old one does not.
    assert session.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "admin123"}).status_code == 401
    assert session.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "Sup3rSecret!"}).status_code == 200


def test_weak_passwords_are_refused(client):
    assert client.post("/api/v1/auth/users",
                       json={"username": "weakling", "password": "password", "role": "viewer"}).status_code == 422
    assert client.post("/api/v1/auth/users",
                       json={"username": "short", "password": "abc123", "role": "viewer"}).status_code == 422
    assert client.post("/api/v1/auth/users",
                       json={"username": "weakling", "password": "weakling1", "role": "viewer"}).status_code == 422


def test_admin_can_create_and_modify_accounts(client):
    created = client.post("/api/v1/auth/users", json={
        "username": "tier2", "password": "Sh3rlock!H0lmes", "role": "analyst",
        "full_name": "Tier-2 Analyst",
    })
    assert created.status_code == 201, created.text
    assert created.json()["user"]["role"] == "analyst"
    # Duplicate usernames are a conflict, not a silent overwrite.
    assert client.post("/api/v1/auth/users", json={
        "username": "tier2", "password": "Sh3rlock!H0lmes", "role": "admin"}).status_code == 409
    # Role change takes effect, and the account can be disabled.
    assert client.patch("/api/v1/auth/users/tier2", json={"role": "viewer"}).status_code == 200
    assert client.patch("/api/v1/auth/users/tier2", json={"is_active": False}).status_code == 200
    users = {u["username"]: u for u in client.get("/api/v1/auth/users").json()["users"]}
    assert users["tier2"]["role"] == "viewer"
    assert users["tier2"]["is_active"] is False


def test_an_admin_cannot_lock_themselves_out(client):
    assert client.patch("/api/v1/auth/users/admin", json={"is_active": False}).status_code == 409
    assert client.patch("/api/v1/auth/users/admin", json={"role": "viewer"}).status_code == 409
    assert client.patch("/api/v1/auth/users/nobody", json={"role": "viewer"}).status_code == 404


# transport hardening
def test_security_headers_are_present(session):
    headers = session.get("/api/health").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "object-src 'none'" in headers["Content-Security-Policy"]
    # connect-src must allow the WebSocket the cockpit opens.
    assert "ws:" in headers["Content-Security-Policy"]
    assert "Permissions-Policy" in headers


def test_framing_policy_is_configurable(settings):
    """Embedding is allowed by default (the hosted preview frames the cockpit)."""
    with TestClient(create_app(settings)) as client:
        default_headers = client.get("/api/health").headers
    assert "X-Frame-Options" not in default_headers
    assert "frame-ancestors *" in default_headers["Content-Security-Policy"]

    strict = copy.deepcopy(settings)
    strict.raw.setdefault("security", {})["allow_embedding"] = False
    with TestClient(create_app(strict)) as client:
        locked = client.get("/api/health").headers
    assert locked["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in locked["Content-Security-Policy"]


def test_login_rate_limit_stops_credential_stuffing(settings):
    settings.raw["security"]["rate_limit"]["login_per_minute"] = 4
    with TestClient(create_app(settings)) as client:
        codes = [
            client.post("/api/v1/auth/login", json={"username": "admin", "password": f"guess{i}"}).status_code
            for i in range(6)
        ]
        assert codes[:4] == [401, 401, 401, 401], codes
        assert codes[4] == 429, codes
        blocked = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
        assert blocked.status_code == 429
        assert blocked.headers["Retry-After"]
        # Other routes keep working: the limit is scoped to credentials.
        assert client.get("/api/health").status_code == 200


# the whole surface, not a sample
# The RBAC matrix above is a hand-written list, which proves what somebody
# remembered to write down.  These two tests walk the application's own route
# table instead: one reads the guards off the route objects, the other *calls*
# every mutating endpoint as an anonymous caller and as a viewer.  A route added
# tomorrow without a guard fails here even though nobody updated a list.
#
# (Both live in triagelattice/auth/surface.py, so `python3 tools/route_audit.py`
# and this file cannot disagree about what "protected" means.)
def test_every_endpoint_is_guarded_by_policy(app):
    rows = surface.collect(app)
    assert rows, "the route walker found no endpoints — the walker is broken"
    problems = surface.verdicts(rows)
    assert not problems, "authorisation surface violations:\n  " + "\n  ".join(problems)

    # The audit must actually have seen the two families that matter.
    paths = {r["path"] for r in rows}
    assert "/api/v1/auth/login" in paths, "the auth surface was not walked"
    assert "/api/policy/evaluate" in paths
    assert {r["path"] for r in rows if r["public"]} == {"/api/health"}


def test_no_mutating_route_can_be_reached_anonymously_or_as_a_viewer(session, app):
    """Behavioural twin of the structural check: the guards actually fire.

    Only the *denial* paths are exercised — 401 and 403 are produced by the
    dependency, before any handler body runs, so nothing is started, decided or
    reverted by this test.
    """
    routes = surface.mutating_routes(surface.collect(app))
    assert len(routes) >= 10, f"only {len(routes)} mutating routes found"

    session.headers.pop("Authorization", None)
    anonymous_refusals = {}
    for row in routes:
        path = surface.materialise(row["path"])
        response = session.request(row["method"], path, json={})
        anonymous_refusals[f"{row['method']} {row['path']}"] = response.status_code

    set_role(session, *VIEWER)
    viewer_refusals = {}
    for row in routes:
        path = surface.materialise(row["path"])
        response = session.request(row["method"], path, json={})
        viewer_refusals[f"{row['method']} {row['path']}"] = response.status_code

    for key, code in anonymous_refusals.items():
        assert code == 401, f"anonymous {key} -> {code} (expected 401)"
    for key, code in viewer_refusals.items():
        if key.split(" ", 1)[1] in surface.AUTHENTICATED_ONLY:
            # Identity operations (change my own password) need a session, not a
            # role: a viewer is *meant* to get past the guard.
            assert code != 403, f"viewer {key} -> 403 (unexpected: any session may call this)"
            continue
        assert code == 403, f"viewer {key} -> {code} (expected 403)"


# audit and the disabled mode
def test_every_auth_event_reaches_the_hash_chain(session, app):
    session.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
    session.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    session.post("/api/v1/auth/refresh", json={})
    session.post("/api/v1/auth/logout", json={})

    records = app.state.pipeline.audit.read_all()
    kinds = [r["event_type"] for r in records]
    for expected in ("auth_login_failed", "auth_login_success", "auth_token_refreshed", "auth_logout"):
        assert expected in kinds, f"{expected} missing: {sorted(set(kinds))}"
    assert app.state.pipeline.audit.verify()["valid"] is True
    success = [r for r in records if r["event_type"] == "auth_login_success"][-1]
    assert success["payload"]["username"] == "admin"
    assert success["payload"]["hash_algorithm"] in ("argon2id", "pbkdf2_sha256")


def test_authentication_can_be_disabled_for_air_gapped_demos(settings):
    settings.raw["auth"]["enabled"] = False
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/system").status_code == 200  # no token needed
        assert client.get("/api/health").json()["auth"]["enabled"] is False
        assert client.post("/api/policy/matrix").status_code == 200
        me = client.get("/api/v1/auth/me").json()
        assert me["username"] == "system"  # still an auditable actor
        assert me["permissions"]["manage_users"] is True
        assert app_has_no_users(client)
        # A login round-trip still answers, naming the implicit identity, so a
        # client that always logs in first does not have to special-case it.
        body = client.post("/api/v1/auth/login", json={"username": "x", "password": "y"}).json()
        assert body["user"]["username"] == "system"
        assert body["authentication_disabled"] is True


def app_has_no_users(client) -> bool:
    """In disabled mode the accounts are not seeded — there is nothing to protect."""
    return client.app.state.auth.store.count_users() == 0
