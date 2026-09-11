"""FastAPI dependencies for authentication and role-based access control.

Three entry points:

``get_current_user``
    Validates the ``Authorization: Bearer <jwt>`` header and returns the
    :class:`~triagelattice.auth.models.User`.  Raises 401 when the token is
    missing, malformed, expired or belongs to a disabled account.

``require_role(Role.X, ...)``
    Builds a dependency that additionally demands a minimum role.  Roles are
    hierarchical — ``require_role(Role.ANALYST)`` admits analysts *and* admins.
    A failed check is recorded in the audit trail as ``auth_rbac_denied``,
    because "who tried to do what and was refused" is exactly the kind of event
    an auditor asks about later.

``authenticate_ws``
    The WebSocket handshake equivalent.  The token arrives either as
    ``/ws?token=…`` or in an initial ``{"type": "auth", "token": …}`` envelope,
    and the socket is closed with code **4401** when neither is present.

When ``auth.enabled`` is false the dependencies return a synthetic system
administrator.  That mode exists for headless evaluation and for air-gapped
demonstrations, it is logged loudly at startup, and it is *not* the default.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import Depends, HTTPException, Request, WebSocket, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from triagelattice.auth.models import Role, User
from triagelattice.auth.service import AuthError, AuthService, permissions_for

log = logging.getLogger("sf.auth.deps")

ACCESS_DENIED = "auth_rbac_denied"

#: Returned when authentication is switched off.  Handing back an admin makes
#: the disabled mode coherent (everything is permitted anyway) while keeping a
#: real audit actor attached to every decision.
SYSTEM_USER = User(
    id=0,
    username="system",
    full_name="Authentication disabled",
    role=Role.ADMIN,
    is_active=True,
)

_bearer = HTTPBearer(
    auto_error=False,
    scheme_name="TriageLatticeAccessToken",
    description="JWT access token from POST /api/v1/auth/login",
)


def auth_service(request: Request) -> AuthService:
    """Return the AuthService attached to the running application."""
    return request.app.state.auth


def _too_many(msg: str) -> HTTPException:  # pragma: no cover - trivial
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, msg)


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User:
    """Resolve the bearer token to a user and record the rejection reason when it fails.

        Args:
            request: The incoming request.
            credentials: The parsed ``Authorization: Bearer`` header, if any.

        Returns:
            The authenticated user.

        Raises:
            HTTPException: 401 with ``WWW-Authenticate: Bearer``, audited as ``auth_token_rejected``."""
    service: AuthService = request.app.state.auth
    if not service.cfg.enabled:
        return SYSTEM_USER
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        user = service.user_from_token(credentials.credentials)
    except AuthError as exc:
        service._record(  # noqa: SLF001 - single audit path by design
            "auth_token_rejected",
            {"reason": exc.reason, "path": request.url.path, "ip": client_ip(request)},
        )
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            exc.detail,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    request.state.user = user
    return user


def require_role(*roles: Role) -> Any:
    """Dependency factory: allow the listed roles and anything above them."""
    if not roles:  # pragma: no cover - defensive
        raise ValueError("require_role needs at least one role")

    async def _dependency(
        request: Request,
        user: User = Depends(get_current_user),
    ) -> User:
        if any(user.role.at_least(role) for role in roles):
            return user
        service: AuthService = request.app.state.auth
        needed = ", ".join(sorted({r.value for r in roles}))
        service._record(  # noqa: SLF001 - single audit path by design
            ACCESS_DENIED,
            {
                "username": user.username,
                "role": user.role.value,
                "required": needed,
                "method": request.method,
                "path": request.url.path,
                "ip": client_ip(request),
            },
        )
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"role '{user.role.value}' may not perform this action (requires {needed})",
        )

    return _dependency


def optional_user(request: Request) -> User | None:
    """Best-effort identity for endpoints that work with or without a login."""
    service: AuthService | None = getattr(request.app.state, "auth", None)
    if service is None or not service.cfg.enabled:
        return None
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    try:
        return service.user_from_token(header.split(" ", 1)[1].strip())
    except AuthError:
        return None


def client_ip(request: Request | WebSocket) -> str:
    """Real client address, honouring the reverse proxy used by the preview host."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    real = request.headers.get("x-real-ip")
    if real:
        return real.strip()[:64]
    client = getattr(request, "client", None)
    return (client.host if client else "") or ""


def user_agent(request: Request | WebSocket) -> str:
    """Return the caller's User-Agent header, or an empty string when it is absent."""
    return (request.headers.get("user-agent") or "")[:200]


async def authenticate_ws(ws: WebSocket, token: str | None = None) -> tuple[User | None, str]:
    """Validate a WebSocket handshake.

    Returns ``(user, reason)``.  ``user is None`` means "not authenticated yet":
    the caller may still accept the socket and wait for an auth envelope.
    """
    service: AuthService | None = getattr(ws.app.state, "auth", None)
    if service is None or not service.cfg.enabled:
        return SYSTEM_USER, "auth_disabled"
    candidate = token or ws.query_params.get("token") or ""
    if not candidate:
        # Some clients cannot set headers on a WebSocket, so a subprotocol of the
        # form "bearer.<jwt>" is accepted as well.
        for protocol in (ws.headers.get("sec-websocket-protocol") or "").split(","):
            protocol = protocol.strip()
            if protocol.startswith("bearer."):
                candidate = protocol[len("bearer.") :]
                break
    if not candidate:
        return None, "missing_token"
    try:
        return service.user_from_token(candidate), "ok"
    except AuthError as exc:
        service._record(
            "auth_ws_denied",
            {"reason": exc.reason, "ip": client_ip(ws), "path": ws.url.path},
        )
        return None, exc.reason


def describe_role(user: User) -> dict[str, Any]:
    """Return the role, its permissions and the session facts the console shows for a user."""
    return {
        "username": user.username,
        "role": user.role.value,
        "permissions": permissions_for(user.role),
    }


__all__ = [
    "ACCESS_DENIED",
    "SYSTEM_USER",
    "auth_service",
    "authenticate_ws",
    "client_ip",
    "describe_role",
    "get_current_user",
    "optional_user",
    "require_role",
    "user_agent",
]
