"""The ``/api/v1/auth`` router — OAuth2 password flow with rotating refresh tokens.

Endpoints
---------
``POST /login``          access token in the body, refresh token in an HttpOnly cookie
``POST /refresh``        silent renewal; rotates and revokes the presented cookie
``POST /logout``         clears the cookie and revokes the session (``{"all": true}`` for every session)
``GET  /me``             profile, role and the permission set the UI should honour
``POST /me/password``    self-service password change (revokes other sessions)
``GET  /users``          admin: list accounts
``POST /users``          admin: create an account
``PATCH /users/{name}``  admin: change role / disable / reset password

The two rules that shape the code below:

1. **The refresh token never appears in a JSON body.** It is a cookie the
   browser cannot read (``HttpOnly``), cannot send cross-site
   (``SameSite=Strict``) and cannot send in the clear (``Secure`` whenever the
   request arrived over HTTPS — including through the preview proxy, which
   terminates TLS in front of the app).
2. **The credential check is the service's job.** The route only translates
   :class:`~triagelattice.auth.service.AuthError` into a status code, so there is
   exactly one place in the codebase where a password is compared.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status

from triagelattice.auth.deps import (
    client_ip,
    get_current_user,
    optional_user,
    require_role,
    user_agent,
)
from triagelattice.auth.models import (
    PasswordChange,
    RefreshTokenRequest,
    Role,
    RoleUpdate,
    User,
    UserCreate,
)
from triagelattice.auth.service import AuthError, AuthService, permissions_for

log = logging.getLogger("sf.auth.routes")

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

COOKIE_PATH = "/api/v1/auth"


def _service(request: Request) -> AuthService:
    return request.app.state.auth


def _http_error(exc: AuthError) -> HTTPException:
    headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
    return HTTPException(exc.status_code, exc.detail, headers=headers)


def _is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    # The preview host terminates TLS upstream and forwards the original scheme.
    forwarded = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return forwarded == "https"


def _set_refresh_cookie(
    response: Response, service: AuthService, request: Request, token: str, expires_at: datetime
) -> None:
    cfg = service.cfg
    if cfg.cookie_secure == "true":
        secure = True
    elif cfg.cookie_secure == "false":
        secure = False
    else:  # auto
        secure = _is_https(request)
    max_age = max(1, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    response.set_cookie(
        key=cfg.cookie_name,
        value=token,
        max_age=max_age,
        expires=max_age,
        path=COOKIE_PATH,
        secure=secure,
        httponly=True,
        samesite=cfg.cookie_samesite,  # type: ignore[arg-type]
    )


def _clear_refresh_cookie(response: Response, service: AuthService) -> None:
    response.delete_cookie(
        key=service.cfg.cookie_name,
        path=COOKIE_PATH,
        httponly=True,
        samesite=service.cfg.cookie_samesite,  # type: ignore[arg-type]
    )


async def _credentials(request: Request) -> tuple[str, str]:
    """Accept both JSON (the dashboard) and OAuth2 form encoding (curl, tools)."""
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, "request body is not valid JSON") from exc
        if not isinstance(body, dict):
            raise HTTPException(400, "request body must be a JSON object")
        return str(body.get("username") or ""), str(body.get("password") or "")
    if "form" in content_type:
        try:
            form = await request.form()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                415,
                "form encoding requires python-multipart: pip install python-multipart",
            ) from exc
        return str(form.get("username") or ""), str(form.get("password") or "")
    raise HTTPException(
        415,
        "use application/json or application/x-www-form-urlencoded",
    )


def _session_payload(service: AuthService, user: User) -> dict:
    return {
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role.value,
        "is_active": user.is_active,
        "must_change_password": user.must_change_password,
        "last_login_at": user.last_login_at,
        "permissions": permissions_for(user.role),
        "auth": {
            "enabled": service.cfg.enabled,
            "access_token_minutes": service.cfg.access_minutes,
            "refresh_token_days": service.cfg.refresh_days,
            "refresh_rotation": service.cfg.rotation,
        },
    }


# session lifecycle
@router.post("/login", response_model=None)
async def login(request: Request, response: Response):
    """OAuth2 password flow (RFC 6749 §4.3).

    Returns a short-lived access token and drops a rotating refresh token into
    an HttpOnly cookie.  Every outcome — success, wrong password, locked
    account, disabled account — is written to the hash-chained audit trail.
    """
    service = _service(request)
    if not service.cfg.enabled:
        # Authentication is off: there is exactly one identity, and saying so is
        # more honest than returning a 401 the UI would have to special-case.
        from triagelattice.auth.deps import SYSTEM_USER

        token = service.issue_access_only(SYSTEM_USER)
        payload = token.model_dump(mode="json")
        payload["user"] = _session_payload(service, SYSTEM_USER)
        payload["authentication_disabled"] = True
        return payload

    username, password = await _credentials(request)
    try:
        record = service.authenticate(
            username, password, ip=client_ip(request), user_agent=user_agent(request)
        )
    except AuthError as exc:
        raise _http_error(exc) from exc

    token, refresh_token, expires_at = service.issue(
        record, ip=client_ip(request), user_agent=user_agent(request)
    )
    _set_refresh_cookie(response, service, request, refresh_token, expires_at)
    payload = token.model_dump(mode="json")
    payload["user"] = _session_payload(service, record.public())
    return payload


@router.post("/refresh", response_model=None)
async def refresh_token(
    request: Request,
    response: Response,
    payload: RefreshTokenRequest | dict = Body(default={}),
):
    """Exchange the refresh cookie (or programmatic payload token) for a new access token.

    Rotation is the default: the presented token is revoked the moment it is
    used.  A second use is treated as theft and revokes the whole family of
    tokens descended from that login.
    """
    service = _service(request)
    if not service.cfg.enabled:
        raise HTTPException(400, "authentication is disabled in this deployment")
    # An explicitly supplied token wins over the cookie: a native client that
    # passes one means it, and the reuse-detection path must be reachable even
    # when the jar still holds a newer token.
    payload_dict = payload.model_dump(exclude_unset=True) if hasattr(payload, "model_dump") else (payload or {})
    cookie = str(payload_dict.get("refresh_token") or "") or request.cookies.get(service.cfg.cookie_name) or ""
    try:
        token, new_refresh, expires_at = service.refresh(
            cookie, ip=client_ip(request), user_agent=user_agent(request)
        )
    except AuthError as exc:
        _clear_refresh_cookie(response, service)
        raise _http_error(exc) from exc
    _set_refresh_cookie(response, service, request, new_refresh, expires_at)
    body = token.model_dump(mode="json")
    body["user"] = _session_payload(service, token.user)
    return body


@router.post("/logout")
async def logout(request: Request, response: Response, payload: dict = Body(default={})):
    """Revoke the presented session (or every session with ``{"all": true}``).

    Deliberately reachable without a valid access token: a client whose access
    token has expired must still be able to shed its cookie, and the only thing
    an unauthenticated caller can revoke is the session the cookie names.
    """
    service = _service(request)
    all_sessions = bool(payload.get("all", False))
    identity = optional_user(request)
    revoked = service.logout(
        request.cookies.get(service.cfg.cookie_name),
        all_sessions=all_sessions,
        user=identity,
        ip=client_ip(request),
    )
    _clear_refresh_cookie(response, service)
    return {"logged_out": True, "sessions_revoked": revoked, "all_sessions": all_sessions}


@router.get("/me")
async def me(request: Request, user: User = Depends(get_current_user)):
    """Current identity and the permissions the frontend should enforce."""
    return _session_payload(_service(request), user)


@router.post("/me/password")
async def change_password(
    request: Request,
    payload: PasswordChange,
    user: User = Depends(get_current_user),
):
    """Change the caller's own password and revoke their other sessions."""
    service = _service(request)
    try:
        service.change_password(user, payload.current_password, payload.new_password)
    except AuthError as exc:
        raise _http_error(exc) from exc
    return {"changed": True, "message": "password updated; other sessions were signed out"}


# administration
@router.get("/users")
async def list_users(request: Request, user: User = Depends(require_role(Role.ADMIN))):
    """List every account with its role, enabled state and last login (admin only)."""
    service = _service(request)
    return {
        "users": [u.model_dump(mode="json") for u in service.store.list_users()],
        "count": service.store.count_users(),
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    request: Request,
    payload: UserCreate,
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Create an account with the requested role (admin only)."""
    service = _service(request)
    try:
        created = service.create_user(payload, actor=user)
    except AuthError as exc:
        raise _http_error(exc) from exc
    return {"created": True, "user": created.model_dump(mode="json")}


@router.patch("/users/{username}")
async def update_user(
    request: Request,
    username: str,
    payload: RoleUpdate,
    user: User = Depends(require_role(Role.ADMIN)),
):
    """Change an account's role or enabled state (admin only)."""
    service = _service(request)
    try:
        updated = service.update_user(
            username,
            role=payload.role,
            is_active=payload.is_active,
            password=payload.password,
            must_change_password=payload.must_change_password,
            actor=user,
        )
    except AuthError as exc:
        raise _http_error(exc) from exc
    return {"updated": True, "user": updated.model_dump(mode="json")}


__all__ = ["router"]
