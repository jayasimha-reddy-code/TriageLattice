"""Authentication service — the only place credentials are checked or minted.

Everything that can go wrong in auth is expressed as an :class:`AuthError` with a
machine-readable ``reason``; the route layer turns that into a status code and
the audit layer records it.  No route ever touches a password hash directly.

Behaviour worth knowing:

* **Lockout** — repeated failures against one account lock it for a cooling-off
  window.  The counter lives in the database, so restarting the server does not
  reset an attack in progress.
* **Refresh rotation with reuse detection** — every refresh token belongs to a
  *family*.  Rotating issues a new token and revokes the old one; replaying a
  revoked token revokes the entire family, because a reused refresh token means
  somebody copied it.
* **Silent hash upgrades** — a login against a PBKDF2 hash on a machine where
  Argon2id is available re-hashes and rewrites it, so deployments converge on
  the stronger KDF without a migration script.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triagelattice.auth.tokens as jwt_tools
from triagelattice.auth.models import Permission, Role, Token, TokenData, User, UserCreate, UserInDB
from triagelattice.auth.passwords import algorithm_of, hash_password, needs_rehash, verify_password
from triagelattice.auth.store import UserStore

log = logging.getLogger("sf.auth")

#: Seeded accounts.  Passwords come from configuration so a deployment can
#: override them, and every seed is flagged ``must_change_password`` when
#: ``auth.bootstrap.force_password_change`` is set.
DEFAULT_SEEDS: tuple[dict[str, Any], ...] = (
    {
        "username": "admin",
        "password_key": "admin_password",
        "default_password": "admin123",
        "role": Role.ADMIN,
        "full_name": "SOC Administrator",
        "email": "admin@triagelattice.local",
    },
    {
        "username": "analyst",
        "password_key": "analyst_password",
        "default_password": "analyst123",
        "role": Role.ANALYST,
        "full_name": "Tier-1 Analyst",
        "email": "analyst@triagelattice.local",
    },
    {
        "username": "demo",
        "password_key": "viewer_password",
        "default_password": "demo123",
        "role": Role.VIEWER,
        "full_name": "Demo Guest",
        "email": "demo@triagelattice.local",
    },
)

PERMISSIONS: dict[Role, dict[str, bool]] = {
    Role.VIEWER: {
        Permission.READ_TELEMETRY.value: True,
        Permission.DECIDE_ESCALATIONS.value: False,
        Permission.CONTROL_DEMO.value: False,
        Permission.POLICY_WHATIF.value: False,
        Permission.REVERT_EXECUTION.value: False,
        Permission.SWITCH_PROVIDER.value: False,
        # Geolocation, reputation keys and the escalation webhook.  Admin-only
        # for the same reason `switch_provider` is: the settings hold
        # credentials and send traffic somewhere.
        Permission.MANAGE_INTEGRATIONS.value: False,
        # The analyst worklist: moving an incident along its lifecycle and
        # writing on it.  Mirrors the role floor on `PATCH /incidents/{id}/status`
        # and `POST /incidents/{id}/notes` — analyst and above.
        Permission.MANAGE_INCIDENTS.value: False,
        Permission.MANAGE_USERS.value: False,
    },
    Role.ANALYST: {
        Permission.READ_TELEMETRY.value: True,
        Permission.DECIDE_ESCALATIONS.value: True,
        Permission.CONTROL_DEMO.value: True,
        Permission.POLICY_WHATIF.value: True,
        Permission.REVERT_EXECUTION.value: True,
        Permission.SWITCH_PROVIDER.value: False,
        Permission.MANAGE_INTEGRATIONS.value: False,
        Permission.MANAGE_INCIDENTS.value: True,
        Permission.MANAGE_USERS.value: False,
    },
    Role.ADMIN: {
        Permission.READ_TELEMETRY.value: True,
        Permission.DECIDE_ESCALATIONS.value: True,
        Permission.CONTROL_DEMO.value: True,
        Permission.POLICY_WHATIF.value: True,
        Permission.REVERT_EXECUTION.value: True,
        Permission.SWITCH_PROVIDER.value: True,
        Permission.MANAGE_INTEGRATIONS.value: True,
        Permission.MANAGE_INCIDENTS.value: True,
        Permission.MANAGE_USERS.value: True,
    },
}


def permissions_for(role: Role) -> dict[str, bool]:
    """Return a copy of the permission map published for a role."""
    return dict(PERMISSIONS.get(role, PERMISSIONS[Role.VIEWER]))


from triagelattice.errors import AuthError


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass
class AuthSettings:
    """Parsed ``auth`` (and ``security``) configuration."""

    enabled: bool = True
    algorithm: str = "HS256"
    access_minutes: int = 15
    refresh_days: int = 7
    rotation: bool = True
    cookie_name: str = "sf_refresh"
    cookie_secure: str = "auto"
    cookie_samesite: str = "strict"
    ws_auth_timeout_seconds: float = 5.0
    lockout_max_failures: int = 5
    lockout_seconds: int = 300
    leeway_seconds: int = 10
    bootstrap: dict[str, Any] = field(default_factory=dict)
    allow_embedding: bool = True

    @classmethod
    def from_settings(cls, settings) -> "AuthSettings":
        auth = settings.section("auth") if hasattr(settings, "section") else {}
        security = settings.section("security") if hasattr(settings, "section") else {}
        lockout = auth.get("lockout") or {}
        return cls(
            enabled=bool(auth.get("enabled", True)),
            algorithm=str(auth.get("algorithm", "HS256")).upper(),
            access_minutes=int(auth.get("access_token_minutes", 15)),
            refresh_days=int(auth.get("refresh_token_days", 7)),
            rotation=bool(auth.get("refresh_rotation", True)),
            cookie_name=str(auth.get("cookie_name", "sf_refresh")),
            cookie_secure=str(auth.get("cookie_secure", "auto")).lower(),
            cookie_samesite=str(auth.get("cookie_samesite", "strict")).lower(),
            ws_auth_timeout_seconds=float(auth.get("ws_auth_timeout_seconds", 5)),
            lockout_max_failures=int(lockout.get("max_failures", 5)),
            lockout_seconds=int(lockout.get("lockout_seconds", 300)),
            leeway_seconds=int(auth.get("leeway_seconds", 10)),
            bootstrap=dict(auth.get("bootstrap") or {}),
            allow_embedding=bool(security.get("allow_embedding", True)),
        )


class AuthService:
    """Credential verification, token lifecycle and user administration."""

    def __init__(self, db, settings, audit=None, *, key_path: Path | None = None):
        self.settings = settings
        self.cfg = AuthSettings.from_settings(settings)
        self.store = UserStore(db)
        self.audit = audit
        self.key, self.key_source = jwt_tools.resolve_signing_key(settings, key_path=key_path)
        self.key_fingerprint = jwt_tools.key_fingerprint(self.key)
        self.bootstrap_notes: list[str] = []

    # Audit
    def _record(self, event_type: str, payload: dict[str, Any], **meta: Any) -> None:
        if not self.audit:
            return
        try:
            self.audit.append(event_type, payload, **meta)
        except Exception:  # noqa: BLE001 - auditing must never break authentication
            log.exception("failed to append %s to the audit trail", event_type)

    # Seeding
    def ensure_bootstrap(self) -> list[str]:
        """Create the seeded accounts that do not exist yet.

        Idempotent, and never *resets* a password: an existing account is left
        exactly as it is, so editing configuration cannot silently change a
        credential that an operator has already rotated.
        """
        notes: list[str] = []
        if not self.cfg.enabled:
            return ["auth disabled by configuration; no accounts seeded"]
        force_change = bool(self.cfg.bootstrap.get("force_password_change", False))
        for seed in DEFAULT_SEEDS:
            if self.store.get_by_username(seed["username"]):
                continue
            password = str(
                self.cfg.bootstrap.get(seed["password_key"]) or seed["default_password"]
            )
            self.store.create_user(
                username=seed["username"],
                password_hash=hash_password(password),
                role=seed["role"],
                email=seed["email"],
                full_name=seed["full_name"],
                must_change_password=force_change,
            )
            note = f"seeded {seed['role'].value} account '{seed['username']}'"
            notes.append(note)
            log.warning(
                "%s with the default password — change it (POST /api/v1/auth/me/password) "
                "or set auth.bootstrap.%s / SF_AUTH__BOOTSTRAP__%s",
                note,
                seed["password_key"],
                seed["password_key"].upper(),
            )
            self._record(
                "auth_user_seeded",
                {"username": seed["username"], "role": seed["role"].value, "bootstrap": True},
            )
        self.bootstrap_notes = notes
        return notes

    # Login
    def authenticate(
        self,
        username: str,
        password: str,
        *,
        ip: str = "",
        user_agent: str = "",
    ) -> UserInDB:
        """Verify credentials, enforcing lockout.  Raises :class:`AuthError`."""
        username = (username or "").strip()
        if not username or not password:
            raise AuthError("missing_credentials", "username and password are required", 422)

        user = self.store.get_by_username(username)
        if user is None:
            # Same shape of failure for unknown user and wrong password, so the
            # endpoint cannot be used to enumerate accounts.
            self._record(
                "auth_login_failed",
                {"username": username, "reason": "unknown_user", "ip": ip, "user_agent": user_agent[:200]},
            )
            raise AuthError("invalid_credentials", "invalid username or password")

        locked_until = _parse(user.locked_until)
        if locked_until and locked_until > datetime.now(timezone.utc):
            self._record(
                "auth_login_blocked",
                {
                    "username": user.username,
                    "reason": "locked_out",
                    "until": user.locked_until,
                    "ip": ip,
                },
            )
            raise AuthError(
                "account_locked",
                f"account locked until {user.locked_until} after repeated failures",
                423,
            )

        if not user.is_active:
            self._record("auth_login_blocked", {"username": user.username, "reason": "inactive"})
            raise AuthError("account_disabled", "this account is disabled", 403)

        if not verify_password(password, user.password_hash):
            failures = user.failed_logins + 1
            lock_until = None
            if failures >= self.cfg.lockout_max_failures:
                lock_until = _iso(datetime.now(timezone.utc) + timedelta(seconds=self.cfg.lockout_seconds))
            self.store.record_failure(user.id or 0, lock_until=lock_until)
            self._record(
                "auth_login_failed",
                {
                    "username": user.username,
                    "reason": "bad_password",
                    "failures": failures,
                    "locked_until": lock_until,
                    "ip": ip,
                    "hash_algorithm": algorithm_of(user.password_hash),
                },
            )
            raise AuthError("invalid_credentials", "invalid username or password")

        # Success: upgrade a legacy hash if the stronger KDF is available now.
        if needs_rehash(user.password_hash):
            self.store.set_password(user.id or 0, hash_password(password), must_change=user.must_change_password)
            self._record(
                "auth_hash_upgraded",
                {"username": user.username, "algorithm": "argon2id"},
            )

        self.store.record_login(user.id or 0)
        self._record(
            "auth_login_success",
            {
                "username": user.username,
                "role": user.role.value,
                "ip": ip,
                "user_agent": user_agent[:200],
                "hash_algorithm": algorithm_of(user.password_hash),
            },
        )
        refreshed = self.store.get_by_id(user.id or 0)
        return refreshed or user

    # Tokens
    def _access_token(self, user: UserInDB) -> tuple[str, int]:
        ttl = max(60, int(self.cfg.access_minutes * 60))
        claims = jwt_tools.build_claims(
            subject=str(user.id),
            username=user.username,
            role=user.role.value,
            token_type=jwt_tools.ACCESS_TYPE,
            ttl_seconds=ttl,
        )
        return jwt_tools.encode_token(claims, self.key, self.cfg.algorithm), ttl  # type: ignore[attr-defined]

    def issue(self, user: UserInDB, *, ip: str = "", user_agent: str = "", family: str | None = None) -> tuple[Token, str, datetime]:
        """Mint an access token plus a refresh token (returned for the cookie)."""
        access, ttl = self._access_token(user)
        refresh_ttl = max(300, int(self.cfg.refresh_days * 86400))
        claims = jwt_tools.build_claims(
            subject=str(user.id),
            username=user.username,
            role=user.role.value,
            token_type=jwt_tools.REFRESH_TYPE,
            ttl_seconds=refresh_ttl,
            extra={"fam": family or jwt_tools.new_jti()},
        )
        refresh_token = jwt_tools.encode_token(claims, self.key, self.cfg.algorithm)  # type: ignore[attr-defined]
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=refresh_ttl)
        self.store.store_refresh(
            jti=claims["jti"],
            user_id=user.id or 0,
            family=claims["fam"],
            issued_at=_iso(datetime.now(timezone.utc)),
            expires_at=_iso(expires_at),
            user_agent=user_agent,
            ip=ip,
        )
        self.store.purge_expired(_iso(datetime.now(timezone.utc)))
        return (
            Token(
                access_token=access,
                expires_in=ttl,
                user=user.public(),
                must_change_password=user.must_change_password,
            ),
            refresh_token,
            expires_at,
        )

    def issue_access_only(self, user: User) -> Token:
        """Mint an access token with no refresh companion.

        Used only when authentication is disabled: the dashboard still performs
        a login round-trip, and it should get back a well-formed answer that
        names the implicit ``system`` identity rather than an error.
        """
        ttl = max(60, int(self.cfg.access_minutes * 60))
        claims = jwt_tools.build_claims(
            subject=str(user.id or 0),
            username=user.username,
            role=user.role.value,
            token_type=jwt_tools.ACCESS_TYPE,
            ttl_seconds=ttl,
        )
        return Token(
            access_token=jwt_tools.encode_token(claims, self.key, self.cfg.algorithm),
            expires_in=ttl,
            user=user,
        )

    def verify_access(self, token: str) -> TokenData:
        try:
            claims = jwt_tools.decode_token(
                token,
                self.key,
                algorithms=(self.cfg.algorithm,),
                required_type=jwt_tools.ACCESS_TYPE,
                # Ten seconds of clock skew, not thirty: an access token lives
                # for fifteen minutes, so a generous leeway would hand an
                # expired token a meaningful extension.
                leeway=self.cfg.leeway_seconds,
            )
        except jwt_tools.TokenError as exc:
            raise AuthError("invalid_token", f"invalid access token: {exc.reason}") from exc
        return TokenData.from_claims(claims)

    def user_from_token(self, token: str) -> User:
        data = self.verify_access(token)
        if not data.sub:
            raise AuthError("invalid_token", "token has no subject")
        user = self.store.get_by_id(int(data.sub))
        if user is None:
            raise AuthError("unknown_user", "account no longer exists")
        if not user.is_active:
            raise AuthError("account_disabled", "this account is disabled", 403)
        return user.public()

    def refresh(self, refresh_token: str, *, ip: str = "", user_agent: str = "") -> tuple[Token, str, datetime]:
        """Rotate a refresh token, detecting replay of a revoked one."""
        if not refresh_token:
            raise AuthError("missing_refresh_token", "no refresh token cookie")
        try:
            claims = jwt_tools.decode_token(
                refresh_token,
                self.key,
                algorithms=(self.cfg.algorithm,),
                required_type=jwt_tools.REFRESH_TYPE,
                leeway=self.cfg.leeway_seconds,
            )
        except jwt_tools.TokenError as exc:
            self._record("auth_refresh_rejected", {"reason": exc.reason, "ip": ip})
            raise AuthError("invalid_refresh_token", f"invalid refresh token: {exc.reason}") from exc

        jti = str(claims.get("jti") or "")
        family = str(claims.get("fam") or "")
        row = self.store.get_refresh(jti)
        if row is None:
            # Unknown id: either already purged, or a forged token that somehow
            # verifies.  Treat it as compromised rather than merely invalid.
            self.store.revoke_family(family or jti, reason="unknown_token")
            self._record(
                "auth_refresh_reuse_detected",
                {"username": claims.get("username"), "jti": jti[:8], "reason": "unknown", "ip": ip},
            )
            raise AuthError("refresh_reuse", "refresh token is not recognised; sessions revoked")

        if row.get("revoked_at"):
            revoked_family = int(self.store.revoke_family(row["family"], reason="reuse_detected") or 0)
            self._record(
                "auth_refresh_reuse_detected",
                {
                    "username": claims.get("username"),
                    "jti": jti[:8],
                    "family": row["family"][:8],
                    "sessions_revoked": revoked_family,
                    "ip": ip,
                },
            )
            raise AuthError(
                "refresh_reuse",
                "refresh token was already used; all sessions for this login were revoked",
            )

        expires = _parse(row.get("expires_at"))
        if expires and expires < datetime.now(timezone.utc):
            raise AuthError("refresh_expired", "refresh token has expired")

        user = self.store.get_by_id(int(row["user_id"]))
        if user is None or not user.is_active:
            raise AuthError("account_disabled", "this account is disabled", 403)

        token, new_refresh, new_expiry = self.issue(
            user, ip=ip, user_agent=user_agent, family=row["family"]
        )
        if self.cfg.rotation:
            self.store.revoke_refresh(jti, replaced_by=new_refresh[-12:], reason="rotated")
        self._record(
            "auth_token_refreshed",
            {"username": user.username, "role": user.role.value, "ip": ip, "rotated": self.cfg.rotation},
        )
        return token, new_refresh, new_expiry

    def logout(self, refresh_token: str | None, *, all_sessions: bool = False, user: User | None = None, ip: str = "") -> int:
        """Revoke the presented refresh token (or every session for the user)."""
        revoked = 0
        if all_sessions and user and user.id:
            revoked = self.store.revoke_user_tokens(user.id, reason="logout_all")
        elif refresh_token:
            try:
                claims = jwt_tools.decode_token(
                    refresh_token,
                    self.key,
                    algorithms=(self.cfg.algorithm,),
                    required_type=jwt_tools.REFRESH_TYPE,
                    leeway=3600,
                )
                self.store.revoke_refresh(str(claims.get("jti") or ""), reason="logout")
                revoked = 1
            except jwt_tools.TokenError:
                # An expired or malformed cookie still needs clearing, but there
                # is nothing to revoke.
                pass
        elif user and user.id:
            revoked = self.store.revoke_user_tokens(user.id, reason="logout")
        self._record(
            "auth_logout",
            {
                "username": (user.username if user else None),
                "sessions_revoked": revoked,
                "all_sessions": all_sessions,
                "ip": ip,
            },
        )
        return revoked

    # -- self-service and administration -------------------------------------
    def change_password(self, user: User, current_password: str, new_password: str) -> None:
        record = self.store.get_by_id(user.id or 0)
        if record is None:
            raise AuthError("unknown_user", "account no longer exists", 404)
        if not verify_password(current_password, record.password_hash):
            self._record("auth_password_change_failed", {"username": user.username, "reason": "bad_password"})
            raise AuthError("invalid_credentials", "current password is incorrect", 403)
        if verify_password(new_password, record.password_hash):
            raise AuthError("password_reused", "the new password must differ from the current one", 422)
        self.store.set_password(record.id or 0, hash_password(new_password), must_change=False)
        revoked = self.store.revoke_user_tokens(record.id or 0, reason="password_changed")
        self._record(
            "auth_password_changed",
            {"username": record.username, "sessions_revoked": revoked},
        )

    def create_user(self, payload: UserCreate, *, actor: User | None = None) -> User:
        if self.store.get_by_username(payload.username):
            raise AuthError("user_exists", f"user '{payload.username}' already exists", 409)
        created = self.store.create_user(
            username=payload.username,
            password_hash=hash_password(payload.password),
            role=payload.role,
            email=payload.email,
            full_name=payload.full_name,
            must_change_password=payload.must_change_password,
        )
        self._record(
            "auth_user_created",
            {
                "username": created.username,
                "role": created.role.value,
                "actor": actor.username if actor else None,
            },
        )
        return created.public()

    def update_user(
        self,
        username: str,
        *,
        role: Role | None = None,
        is_active: bool | None = None,
        password: str | None = None,
        must_change_password: bool | None = None,
        actor: User | None = None,
    ) -> User:
        user = self.store.get_by_username(username)
        if user is None:
            raise AuthError("unknown_user", f"user '{username}' not found", 404)
        if actor and actor.username.lower() == username.lower() and is_active is False:
            raise AuthError("self_lockout", "you cannot disable your own account", 409)
        if actor and actor.username.lower() == username.lower() and role and role is not actor.role:
            raise AuthError("self_lockout", "you cannot change your own role", 409)
        changed: list[str] = []
        if role is not None:
            self.store.set_role(user.id or 0, role)
            changed.append(f"role={role.value}")
        if is_active is not None:
            self.store.set_active(user.id or 0, is_active)
            changed.append(f"active={is_active}")
            if not is_active:
                self.store.revoke_user_tokens(user.id or 0, reason="account_disabled")
        if password:
            self.store.set_password(
                user.id or 0, hash_password(password), must_change=bool(must_change_password)
            )
            self.store.revoke_user_tokens(user.id or 0, reason="admin_password_reset")
            changed.append("password=reset")
        elif must_change_password is not None:
            self.store.set_password(user.id or 0, user.password_hash, must_change=must_change_password)
            changed.append(f"must_change_password={must_change_password}")
        updated = self.store.get_by_username(username)
        assert updated is not None  # noqa: S101
        if changed:
            self._record(
                "auth_user_updated",
                {"username": updated.username, "changes": changed, "actor": actor.username if actor else None},
            )
        return updated.public()

    # Introspection
    def info(self) -> dict[str, Any]:
        """Non-secret summary for ``/api/system`` and the dashboard."""
        return {
            "enabled": self.cfg.enabled,
            "algorithm": self.cfg.algorithm,
            "key_source": self.key_source.split(":")[0],
            "key_fingerprint": self.key_fingerprint,
            "access_token_minutes": self.cfg.access_minutes,
            "refresh_token_days": self.cfg.refresh_days,
            "refresh_rotation": self.cfg.rotation,
            "lockout": {
                "max_failures": self.cfg.lockout_max_failures,
                "lockout_seconds": self.cfg.lockout_seconds,
            },
            "users": self.store.count_users(),
            "permissions": {role.value: permissions_for(role) for role in Role},
        }


__all__ = ["AuthError", "AuthService", "AuthSettings", "DEFAULT_SEEDS", "permissions_for"]
