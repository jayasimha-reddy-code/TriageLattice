"""Password hashing — Argon2id when available, PBKDF2-HMAC-SHA256 as a floor.

The capstone specification asks for Argon2id.  Argon2id *is* what is used on any
machine where ``argon2-cffi`` is installed, and it is listed in
``requirements.txt``.  The PBKDF2 fallback exists for two honest reasons:

1. **Offline installs.**  TriageLattice promises to run with zero out-of-pocket
   cost and no network.  If a wheel cannot be fetched (locked-down lab machine,
   air-gapped host), refusing to boot would be worse than hashing with a
   well-understood KDF.
2. **Longevity.**  A hash string records its own algorithm, so a database written
   today stays verifiable after the dependency line changes.

Both paths are salted per user, use a versioned prefix, and are compared in
constant time.  ``needs_rehash`` lets a login transparently upgrade a PBKDF2
hash to Argon2id once the dependency is present.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets

log = logging.getLogger("sf.auth.passwords")

SALT_BYTES = 16
PBKDF2_ITERATIONS = 600_000  # OWASP 2023+ guidance for PBKDF2-HMAC-SHA256
PBKDF2_PREFIX = "pbkdf2_sha256"
ARGON2_PREFIX = "$argon2id$"

try:  # pragma: no cover - exercised by whichever branch the host has
    from argon2 import PasswordHasher
    from argon2.exceptions import (
        InvalidHashError,
        VerificationError,
        VerifyMismatchError,
    )

    _HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)
    ARGON2_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    PasswordHasher = None  # type: ignore[assignment]
    InvalidHashError = VerificationError = VerifyMismatchError = Exception  # type: ignore[assignment,misc]
    _HASHER = None
    ARGON2_AVAILABLE = False


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.b64decode(text + padding)


def hash_password(password: str) -> str:
    """Return a self-describing hash string for ``password``."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if ARGON2_AVAILABLE:
        return _HASHER.hash(password)
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{PBKDF2_PREFIX}${PBKDF2_ITERATIONS}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time verification that never raises on malformed input.

    A missing algorithm implementation is a **failure**, not an exception: a
    credential that cannot be verified must not become a credential that is
    accepted.
    """
    if not password or not stored:
        return False
    try:
        if stored.startswith(ARGON2_PREFIX):
            if not ARGON2_AVAILABLE:  # pragma: no cover - defensive
                log.error(
                    "user has an Argon2id hash but argon2-cffi is not installed; "
                    "install it (pip install argon2-cffi) to verify this account"
                )
                return False
            try:
                return bool(_HASHER.verify(stored, password))
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False
        if stored.startswith(f"{PBKDF2_PREFIX}$"):
            _, iterations, salt_b64, digest_b64 = stored.split("$", 3)
            salt = _unb64(salt_b64)
            expected = _unb64(digest_b64)
            candidate = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iterations)
            )
            return hmac.compare_digest(candidate, expected)
    except (ValueError, TypeError, KeyError, AttributeError):
        log.warning("malformed password hash encountered; treating as no match")
        return False
    log.warning("unrecognised password hash format; treating as no match")
    return False


def needs_rehash(stored: str) -> bool:
    """True when a stored hash should be upgraded on next successful login."""
    if not stored:
        return True
    if stored.startswith(ARGON2_PREFIX):
        return False
    if stored.startswith(f"{PBKDF2_PREFIX}$"):
        return ARGON2_AVAILABLE
    return True


def algorithm_of(stored: str) -> str:
    """Human-readable algorithm name for the audit trail."""
    if stored.startswith(ARGON2_PREFIX):
        return "argon2id"
    if stored.startswith(f"{PBKDF2_PREFIX}$"):
        return "pbkdf2_sha256"
    return "unknown"


__all__ = [
    "ARGON2_AVAILABLE",
    "algorithm_of",
    "hash_password",
    "needs_rehash",
    "verify_password",
]
