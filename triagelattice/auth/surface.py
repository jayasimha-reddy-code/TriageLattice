"""The API's authorisation surface, audited from the application's own routes.

A hand-written list of "everything that must be protected" is a list that goes
stale the first time somebody adds a route in a hurry.  This module walks the
live application instead — ``app.routes``, descending into mounts, and into the
private ``_IncludedRouter`` wrapper FastAPI builds around an
``include_router()`` group (the ``/api/v1/auth`` surface lives inside one, and a
walker that only reads ``app.routes`` audits every endpoint in the project
except the seven that decide who may use it).

``require_role()`` returns a closure, so the demanded roles are read out of that
closure's cells: there is no registry to drift away from the decorators.

Used by:
    ``tools/route_audit.py``        CLI table + exit code, for a manual check
    ``tests/test_auth.py``          CI: structure *and* live 401/403 behaviour
"""

from __future__ import annotations

from fastapi import FastAPI

from triagelattice.auth.models import Role, _ROLE_LEVELS

#: Endpoints that are deliberately reachable without a token.  Liveness only —
#: the launcher and the preview proxy poll it before a user exists.
PUBLIC = {"/api/health"}

#: The credential exchange itself.  ``login`` is how a caller obtains a token;
#: ``refresh`` and ``logout`` act on the HttpOnly cookie, so a client whose
#: access token has expired can still renew or shed its session.
COOKIE_AUTH = {
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/logout",
}

#: Identity operations that need *a* session rather than a particular role.
AUTHENTICATED_ONLY = {
    "/api/v1/auth/me",
    "/api/v1/auth/me/password",
}

#: The only endpoints that outrank ``analyst``.
ADMIN_ONLY = {
    "/api/config",
    "/api/llm/provider",
    # Handing a live credential to a running server, and spending it on an
    # outbound request, are both operator-level acts: they change what the SOC
    # reasons with and where its telemetry goes.
    "/api/llm/settings",
    "/api/llm/test",
    # Reputation keys, and a Slack/Discord webhook URL, are credentials; a probe
    # spends one against a third party and a test webhook posts into a channel a
    # human is watching.  All three are operator-level acts.
    "/api/integrations/ping",
    "/api/integrations/settings",
    "/api/integrations/test-webhook",
    "/api/v1/auth/users",
    "/api/v1/auth/users/{username}",
}

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}

#: Reused directly from triagelattice.auth.models to avoid parallel hierarchy drift.
ORDER = _ROLE_LEVELS

#: Roles a mutating route must demand at minimum (analyst or above).
MUTATION_FLOOR = "analyst"


def _roles_from_closure(call) -> set[str]:
    closure = dict(
        zip(call.__code__.co_freevars, (cell.cell_contents for cell in call.__closure__ or ()))
    )
    roles = closure.get("roles") or ()
    return {role.value if isinstance(role, Role) else str(role) for role in roles}


def declared_roles(dependant) -> set[str] | None:
    """Roles demanded by a dependency tree, or ``None`` when it is unguarded."""
    found: set[str] = set()

    def visit(node, depth: int = 0) -> None:
        if node is None or depth > 12:
            return
        call = getattr(node, "call", None)
        name = getattr(call, "__name__", "")
        if name == "authenticate_ws":
            found.add("token")
            return
        if name == "_dependency":                    # require_role(...)
            found.update(_roles_from_closure(call))
            # Do not descend: this dependency already demands a valid user; its
            # own get_current_user is the mechanism, not a second policy.
            return
        if name == "get_current_user":               # any authenticated role
            found.add("viewer")
            return
        for child in getattr(node, "dependencies", None) or []:
            visit(child, depth + 1)

    visit(dependant)
    return found or None


def walk(routes, depth: int = 0):
    """Every leaf route, descending into included routers and mounts."""
    if depth > 8:
        return
    for route in list(routes or []):
        children = getattr(route, "routes", None)
        if children:
            yield from walk(children, depth + 1)
            continue
        # FastAPI 0.142 wraps an include_router() group in _IncludedRouter; its
        # members live on `original_router`, not on the wrapper itself.
        inner = getattr(route, "original_router", None)
        if inner is not None and getattr(inner, "routes", None):
            yield from walk(inner.routes, depth + 1)
            continue
        yield route


def collect(app: FastAPI) -> list[dict]:
    """One row per (method, path): what it demands and how it is classified."""
    rows: list[dict] = []
    for route in walk(app.routes):
        path = getattr(route, "path", None)
        if not path or not path.startswith("/api"):
            continue

        if type(route).__name__ == "APIWebSocketRoute":
            rows.append({"method": "WS", "path": path, "roles": ["token"], "public": False,
                         "admin_only": False, "websocket": True})
            continue

        roles = declared_roles(route.dependant)
        methods = sorted(getattr(route, "methods", set()) or [])
        for method in methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            rows.append(
                {
                    "method": method,
                    "path": path,
                    "roles": sorted(roles) if roles else [],
                    "public": path in PUBLIC and method == "GET",
                    "admin_only": path in ADMIN_ONLY,
                    "websocket": False,
                }
            )
    rows.sort(key=lambda r: (r["path"], r["method"]))
    return rows


def verdicts(rows: list[dict]) -> list[str]:
    """Every way the surface could be wrong, as human-readable strings."""
    problems: list[str] = []
    for row in rows:
        method, path, roles = row["method"], row["path"], row["roles"]
        if row.get("websocket"):
            continue                                  # token required at handshake
        needed = min((ORDER[r] for r in roles), default=-1)

        if row["public"]:
            if roles:
                problems.append(f"{method} {path}: public but declares {roles}")
            continue
        if path in COOKIE_AUTH and method == "POST":
            if roles:
                problems.append(f"{method} {path}: cookie route declares {roles}")
            continue
        if not roles:
            problems.append(f"{method} {path}: NO ROLE DECLARED — anonymous access")
            continue
        if needed < ORDER["viewer"]:
            problems.append(f"{method} {path}: declares only {roles}")
        if path in AUTHENTICATED_ONLY:
            continue                                  # identity ops, any session
        if method in MUTATING and needed < ORDER[MUTATION_FLOOR]:
            problems.append(f"{method} {path}: mutating but only needs {roles}")
        if row["admin_only"] and needed != ORDER["admin"]:
            problems.append(f"{method} {path}: expected admin-only, got {roles}")
        if not row["admin_only"] and needed == ORDER["admin"]:
            problems.append(f"{method} {path}: admin-only but not in the ADMIN_ONLY list")
    return problems


def mutating_routes(rows: list[dict]) -> list[dict]:
    """The mutating routes a caller could be denied on — the safety-relevant set.

    Cookie-authenticated credential routes are excluded: ``login`` cannot be
    403 (it is how you get a role in the first place), and ``refresh``/``logout``
    act on a cookie rather than a role.
    """
    return [
        r for r in rows
        if r["method"] in MUTATING and not r.get("websocket") and r["path"] not in COOKIE_AUTH
    ]


def materialise(path: str) -> str:
    """Fill path parameters with values that cannot exist.

    Denial happens in the dependency, before the handler ever looks the id up,
    so a placeholder is enough to prove the guard — and a 404 afterwards would
    be a different failure than the 401/403 being asserted.
    """
    replacements = {
        "{escalation_id}": "esc-audit-missing",
        "{execution_id}": "exec-audit-missing",
        "{incident_id}": "INC-audit-missing",
        "{run_id}": "run-audit-missing",
        "{username}": "audit-missing-user",
    }
    for token, value in replacements.items():
        path = path.replace(token, value)
    return path


__all__ = [
    "ADMIN_ONLY",
    "AUTHENTICATED_ONLY",
    "COOKIE_AUTH",
    "MUTATING",
    "MUTATION_FLOOR",
    "ORDER",
    "PUBLIC",
    "collect",
    "declared_roles",
    "materialise",
    "mutating_routes",
    "verdicts",
    "walk",
]
