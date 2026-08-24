"""Identity models for TriageLattice.

Kept in one module so the *shape* of a user, a token and a role is defined in
exactly one place — the SQLite store, the API schemas and the WebSocket
handshake all validate against these types rather than against dicts.

Naming follows the capstone spec (``UserCreate``, ``UserInDB``, ``Token``,
``TokenData``, ``RoleEnum``); ``RoleEnum`` is an alias of :class:`Role`, which
is the name used everywhere else in the codebase.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
MIN_PASSWORD_LENGTH = 8

#: Passwords that are refused even though they meet the length rule.  Short and
#: deliberately not exhaustive — this is a floor, not a password policy engine.
WEAK_PASSWORDS = {
    "password", "password1", "passw0rd", "12345678", "123456789", "qwerty123",
    "letmein", "changeme", "admin1234", "sentinel", "triagelattice",
}


class Role(str, Enum):
    """Access level, ordered weakest → strongest.

    ``admin``   full configuration, policy modification, manual action execution
    ``analyst`` incident triage, escalation handling, manual override
    ``viewer``  read-only telemetry (public demos, guest access)
    """

    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"

    @property
    def level(self) -> int:
        return _ROLE_LEVELS[self.value]

    def at_least(self, other: "Role") -> bool:
        return self.level >= other.level

    def __str__(self) -> str:  # pragma: no cover - display helper
        return self.value


class Permission(str, Enum):
    """System capability permissions."""

    READ_TELEMETRY = "read_telemetry"
    DECIDE_ESCALATIONS = "decide_escalations"
    CONTROL_DEMO = "control_demo"
    POLICY_WHATIF = "policy_whatif"
    REVERT_EXECUTION = "revert_execution"
    SWITCH_PROVIDER = "switch_provider"
    MANAGE_INTEGRATIONS = "manage_integrations"
    MANAGE_INCIDENTS = "manage_incidents"
    MANAGE_USERS = "manage_users"


_ROLE_LEVELS = {Role.VIEWER.value: 1, Role.ANALYST.value: 2, Role.ADMIN.value: 3}

#: The capstone specification calls this ``RoleEnum``; both names are the same
#: object so either import works.
RoleEnum = Role

RESERVED_USERNAMES = {"system", "anonymous", "root", "admin_internal"}


class User(BaseModel):
    """A user as the API presents them — never includes a password hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int | None = None
    username: str
    email: str | None = None
    full_name: str | None = None
    role: Role = Role.VIEWER
    is_active: bool = True
    must_change_password: bool = False
    created_at: str | None = None
    last_login_at: str | None = None

    @field_validator("username")
    @classmethod
    def _valid_username(cls, value: str) -> str:
        value = (value or "").strip()
        if not USERNAME_RE.match(value):
            raise ValueError(
                "username must be 3-32 characters of letters, digits, dot, dash or underscore"
            )
        return value


class UserCreate(BaseModel):
    """Registration payload.  Password rules are enforced here, not in the route."""

    username: str
    password: str = Field(..., min_length=MIN_PASSWORD_LENGTH, max_length=256)
    role: Role = Role.VIEWER
    email: str | None = None
    full_name: str | None = None
    must_change_password: bool = False

    @field_validator("username")
    @classmethod
    def _valid_username(cls, value: str) -> str:
        value = (value or "").strip()
        if value.lower() in RESERVED_USERNAMES:
            raise ValueError(f"username '{value}' is reserved by the system")
        if not USERNAME_RE.match(value):
            raise ValueError(
                "username must be 3-32 characters of letters, digits, dot, dash or underscore"
            )
        return value

    @field_validator("password")
    @classmethod
    def _strong_enough(cls, value: str, info) -> str:
        username = (info.data or {}).get("username") or ""
        if value.lower() in WEAK_PASSWORDS:
            raise ValueError("password is on the list of trivially guessable passwords")
        if username and username.lower() in value.lower():
            raise ValueError("password must not contain the username")
        return value


class UserInDB(User):
    """Internal representation: the stored credential is included.

    Only :mod:`triagelattice.auth.store` and :mod:`triagelattice.auth.service`
    ever construct this — the route layer converts to :class:`User` before
    anything is serialised.
    """

    password_hash: str = ""
    failed_logins: int = 0
    locked_until: str | None = None

    def public(self) -> User:
        return User(**self.model_dump(exclude={"password_hash", "failed_logins", "locked_until"}))


class Token(BaseModel):
    """Login response (the refresh token travels in an HttpOnly cookie, not here)."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: User
    must_change_password: bool = False


class TokenData(BaseModel):
    """Validated JWT claims."""

    sub: str | None = None
    username: str | None = None
    role: Role | None = None
    jti: str | None = None
    typ: str | None = None
    iss: str | None = None
    aud: str | None = None
    iat: int | None = None
    exp: int | None = None

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> "TokenData":
        role = claims.get("role")
        try:
            parsed_role = Role(role) if role else None
        except ValueError:
            parsed_role = None
        return cls(
            sub=str(claims["sub"]) if claims.get("sub") is not None else None,
            username=claims.get("username"),
            role=parsed_role,
            jti=claims.get("jti"),
            typ=claims.get("typ"),
            iss=claims.get("iss"),
            aud=claims.get("aud"),
            iat=claims.get("iat"),
            exp=claims.get("exp"),
        )


class PasswordChange(BaseModel):
    """Self-service password change."""

    current_password: str
    new_password: str = Field(..., min_length=MIN_PASSWORD_LENGTH, max_length=256)

    @field_validator("new_password")
    @classmethod
    def _strong_enough(cls, value: str) -> str:
        if value.lower() in WEAK_PASSWORDS:
            raise ValueError("password is on the list of trivially guessable passwords")
        return value


class RoleUpdate(BaseModel):
    """Administrative change to another account."""

    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=256)
    must_change_password: bool | None = None


class RefreshTokenRequest(BaseModel):
    """Payload for silent token renewal when passed outside HttpOnly cookies."""

    refresh_token: str | None = None


__all__ = [
    "MIN_PASSWORD_LENGTH",
    "PasswordChange",
    "Permission",
    "RefreshTokenRequest",
    "RESERVED_USERNAMES",
    "Role",
    "RoleEnum",
    "RoleUpdate",
    "Token",
    "TokenData",
    "User",
    "UserCreate",
    "UserInDB",
]
