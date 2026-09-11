"""Persistence for users and refresh tokens.

Lives in the same SQLite file as everything else (:mod:`triagelattice.storage`),
which keeps the deployment story to a single file that can be copied,
inspected or backed up.  The tables are created by this module's
``ensure_schema`` so an existing database from an earlier version gains them on
first boot without a migration step.

Two tables::

    users            credentials, role, lockout counters
    refresh_tokens   one row per issued refresh token (hashed id, family, state)

Refresh tokens are *stored*, not merely signed, so that a token can be revoked
before it expires — the property that makes rotation and logout meaningful.
The stored value is a SHA-256 of the token id, so a copy of the database does
not hand an attacker usable tokens.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from triagelattice.auth.models import Role, User, UserInDB
from triagelattice.schemas import iso

log = logging.getLogger("sf.auth.store")

USER_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE,
    email                TEXT,
    full_name            TEXT,
    role                 TEXT NOT NULL DEFAULT 'viewer',
    password_hash        TEXT NOT NULL,
    is_active            INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    failed_logins        INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,
    created_at           TEXT NOT NULL,
    last_login_at        TEXT
);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    jti_hash    TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL,
    family      TEXT NOT NULL,
    issued_at   TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    revoked_at  TEXT,
    replaced_by TEXT,
    reason      TEXT,
    user_agent  TEXT,
    ip          TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON refresh_tokens(family);
"""


def hash_jti(jti: str) -> str:
    """Store refresh-token ids irreversibly."""
    return hashlib.sha256(jti.encode("utf-8")).hexdigest()


def _row_to_user(row: dict[str, Any]) -> UserInDB:
    return UserInDB(
        id=row["id"],
        username=row["username"],
        email=row.get("email"),
        full_name=row.get("full_name"),
        role=Role(row.get("role") or Role.VIEWER.value),
        is_active=bool(row.get("is_active", 1)),
        must_change_password=bool(row.get("must_change_password", 0)),
        created_at=row.get("created_at"),
        last_login_at=row.get("last_login_at"),
        password_hash=row.get("password_hash") or "",
        failed_logins=int(row.get("failed_logins") or 0),
        locked_until=row.get("locked_until"),
    )


class UserStore:
    """CRUD over ``users`` and ``refresh_tokens``."""

    def __init__(self, db):
        self.db = db
        self.ensure_schema()

    def ensure_schema(self) -> None:
        lock = getattr(self.db, "_write_lock", None)
        if lock is not None:
            with lock:
                self.db.conn.executescript(USER_SCHEMA)
                self.db.conn.commit()
        else:
            self.db.conn.executescript(USER_SCHEMA)
            self.db.conn.commit()

    # Users
    def count_users(self) -> int:
        row = self.db.query_one("SELECT COUNT(*) AS c FROM users")
        return int(row["c"]) if row else 0

    def create_user(
        self,
        *,
        username: str,
        password_hash: str,
        role: Role | str = Role.VIEWER,
        email: str | None = None,
        full_name: str | None = None,
        must_change_password: bool = False,
    ) -> UserInDB:
        role_value = role.value if isinstance(role, Role) else str(role)
        self.db.execute(
            "INSERT INTO users (username, email, full_name, role, password_hash, "
            "is_active, must_change_password, created_at) VALUES (?,?,?,?,?,1,?,?)",
            (
                username,
                email,
                full_name or username,
                role_value,
                password_hash,
                1 if must_change_password else 0,
                iso(),
            ),
        )
        created = self.get_by_username(username)
        assert created is not None  # noqa: S101 - insert just succeeded
        return created

    def get_by_username(self, username: str) -> UserInDB | None:
        row = self.db.query_one(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
        )
        return _row_to_user(row) if row else None

    def get_by_id(self, user_id: int) -> UserInDB | None:
        row = self.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        return _row_to_user(row) if row else None

    def list_users(self) -> list[User]:
        rows = self.db.query("SELECT * FROM users ORDER BY id")
        return [_row_to_user(r).public() for r in rows]

    def set_password(self, user_id: int, password_hash: str, must_change: bool = False) -> None:
        self.db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = ?, "
            "failed_logins = 0, locked_until = NULL WHERE id = ?",
            (password_hash, 1 if must_change else 0, user_id),
        )

    def set_role(self, user_id: int, role: Role) -> None:
        self.db.execute("UPDATE users SET role = ? WHERE id = ?", (role.value, user_id))

    def set_active(self, user_id: int, active: bool) -> None:
        self.db.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if active else 0, user_id))

    def record_login(self, user_id: int) -> None:
        self.db.execute(
            "UPDATE users SET last_login_at = ?, failed_logins = 0, locked_until = NULL WHERE id = ?",
            (iso(), user_id),
        )

    def record_failure(self, user_id: int, *, lock_until: str | None) -> None:
        self.db.execute(
            "UPDATE users SET failed_logins = failed_logins + 1, locked_until = ? WHERE id = ?",
            (lock_until, user_id),
        )

    # Refresh tokens
    def store_refresh(
        self,
        *,
        jti: str,
        user_id: int,
        family: str,
        issued_at: str,
        expires_at: str,
        user_agent: str = "",
        ip: str = "",
    ) -> None:
        self.db.execute(
            "INSERT INTO refresh_tokens (jti_hash, user_id, family, issued_at, expires_at, "
            "user_agent, ip) VALUES (?,?,?,?,?,?,?)",
            (hash_jti(jti), user_id, family, issued_at, expires_at, user_agent[:200], ip[:64]),
        )

    def get_refresh(self, jti: str) -> dict[str, Any] | None:
        return self.db.query_one(
            "SELECT * FROM refresh_tokens WHERE jti_hash = ?", (hash_jti(jti),)
        )

    def revoke_refresh(self, jti: str, *, replaced_by: str | None = None, reason: str = "rotated") -> None:
        self.db.execute(
            "UPDATE refresh_tokens SET revoked_at = ?, replaced_by = ?, reason = ? "
            "WHERE jti_hash = ? AND revoked_at IS NULL",
            (iso(), replaced_by, reason, hash_jti(jti)),
        )

    def revoke_family(self, family: str, reason: str = "family_revoked") -> int:
        """Revoke every token in a rotation family (used on reuse detection)."""
        rows = self.db.query(
            "SELECT COUNT(*) AS c FROM refresh_tokens WHERE family = ? AND revoked_at IS NULL",
            (family,),
        )
        pending = int(rows[0]["c"]) if rows else 0
        self.db.execute(
            "UPDATE refresh_tokens SET revoked_at = ?, reason = ? WHERE family = ? AND revoked_at IS NULL",
            (iso(), reason, family),
        )
        return pending

    def revoke_user_tokens(self, user_id: int, reason: str = "logout_all") -> int:
        rows = self.db.query(
            "SELECT COUNT(*) AS c FROM refresh_tokens WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        )
        pending = int(rows[0]["c"]) if rows else 0
        self.db.execute(
            "UPDATE refresh_tokens SET revoked_at = ?, reason = ? WHERE user_id = ? AND revoked_at IS NULL",
            (iso(), reason, user_id),
        )
        return pending

    def purge_expired(self, now_iso: str) -> int:
        rows = self.db.query(
            "SELECT COUNT(*) AS c FROM refresh_tokens WHERE expires_at < ?", (now_iso,)
        )
        count = int(rows[0]["c"]) if rows else 0
        if count:
            self.db.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (now_iso,))
        return count

    def active_sessions(self, user_id: int) -> int:
        row = self.db.query_one(
            "SELECT COUNT(*) AS c FROM refresh_tokens WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        )
        return int(row["c"]) if row else 0


__all__ = ["USER_SCHEMA", "UserStore", "hash_jti"]
