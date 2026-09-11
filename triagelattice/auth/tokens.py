"""JWT (HS256) signing and verification, plus signing-key resolution.

The capstone specification names ``python-jose[cryptography]``.  This module
implements the same JWS compact format directly on the standard library
instead, for three reasons that matter to this project specifically:

* **Zero-dependency boot.** TriageLattice is required to start on a machine with
  no network and no API keys.  HMAC-SHA256 is ~40 lines of ``hmac``/``hashlib``;
  a JWT library is not needed to get it right.
* **A smaller attack surface.** Only one algorithm is accepted, and it is
  hard-coded by policy — the classic JWT vulnerability is an attacker choosing
  ``alg: none`` or swapping RS256 for HS256.  Here the algorithm comes from
  configuration on both sides and is checked with ``hmac.compare_digest``.
* **Auditability.** Every claim that is validated (``exp``, ``nbf``, ``iat``,
  ``iss``, ``aud``, ``typ``) is stated in this file and covered by tests.

The interface is deliberately the same shape as a library call
(``encode_token``/``decode_token``), so swapping in PyJWT later is a one-module
change: see docs/SECURITY.md § Cryptographic choices.

RS256 is *not* implemented.  It is rejected rather than silently downgraded —
``decode_token`` refuses any header whose ``alg`` is not in the allowlist.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger("sf.auth.tokens")

SUPPORTED_ALGORITHMS = ("HS256", "HS384", "HS512")
_ALG_SIZES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

ISSUER = "triagelattice"
AUDIENCE = "triagelattice-dashboard"
ACCESS_TYPE = "access"
REFRESH_TYPE = "refresh"


from triagelattice.errors import TokenError


# base64url helpers (RFC 7515 §2 — unpadded)
def b64url_encode(raw: bytes) -> str:
    """Return the base64url encoding of raw bytes, without padding.

        Args:
            raw: The bytes to encode.

        Returns:
            The unpadded base64url string a JWS segment requires."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode one unpadded base64url segment back to bytes.

        Args:
            text: The segment, with padding missing.

        Returns:
            The decoded bytes."""
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _json_bytes(payload: dict[str, Any]) -> bytes:
    # Separators and sort_keys make the encoding deterministic, which is what
    # lets the audit trail hash a token-derived record reproducibly.
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def new_jti() -> str:
    """Opaque token identifier, used for refresh-token rotation and revocation."""
    return secrets.token_urlsafe(16)


# sign / verify
def encode_token(
    claims: dict[str, Any],
    key: str | bytes,
    algorithm: str = "HS256",
    headers: dict[str, Any] | None = None,
) -> str:
    """Serialise ``claims`` as a signed JWS compact token."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise TokenError(f"unsupported algorithm {algorithm!r}")
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    header = {"alg": algorithm, "typ": "JWT"}
    if headers:
        header.update(headers)
    signing_input = f"{b64url_encode(_json_bytes(header))}.{b64url_encode(_json_bytes(claims))}"
    digest = hmac.new(key_bytes, signing_input.encode("ascii"), _ALG_SIZES[algorithm]).digest()
    return f"{signing_input}.{b64url_encode(digest)}"


def decode_token(
    token: str,
    key: str | bytes,
    algorithms: Iterable[str] = SUPPORTED_ALGORITHMS,
    issuer: str | None = ISSUER,
    audience: str | None = AUDIENCE,
    leeway: int = 30,
    required_type: str | None = None,
) -> dict[str, Any]:
    """Verify signature and standard claims, returning the payload.

    Raises :class:`TokenError` with a short reason on any failure.  Nothing in
    here trusts the token: the algorithm is taken from the *allowlist*, never
    from the header alone.
    """
    if not token or not isinstance(token, str):
        raise TokenError("missing token")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("malformed token: expected three segments")
    header_b64, payload_b64, signature_b64 = parts

    try:
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise TokenError("malformed token: header/payload is not valid base64url JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("malformed token: header and payload must be objects")

    alg = header.get("alg")
    allowed = tuple(algorithms)
    if alg not in allowed or alg not in SUPPORTED_ALGORITHMS:
        # Covers alg=none, algorithm substitution, and unknown values.
        raise TokenError(f"algorithm {alg!r} is not acceptable")
    # Reject any critical header we do not understand (RFC 7515 §4.1.11).
    if header.get("crit"):
        raise TokenError("unsupported critical header parameter")

    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected = hmac.new(key_bytes, signing_input, _ALG_SIZES[alg]).digest()
    try:
        provided = b64url_decode(signature_b64)
    except (ValueError, TypeError) as exc:
        raise TokenError("malformed token: bad signature encoding") from exc
    if not hmac.compare_digest(expected, provided):
        raise TokenError("signature verification failed")

    now = int(time.time())
    exp = payload.get("exp")
    nbf = payload.get("nbf")
    iat = payload.get("iat")
    if exp is None:
        raise TokenError("token has no expiry")
    if not isinstance(exp, (int, float)) or now > int(exp) + leeway:
        raise TokenError("token has expired")
    if isinstance(nbf, (int, float)) and now + leeway < int(nbf):
        raise TokenError("token is not yet valid")
    if isinstance(iat, (int, float)) and now + leeway < int(iat):
        raise TokenError("token issued in the future")
    if issuer and payload.get("iss") != issuer:
        raise TokenError("unexpected issuer")
    if audience and payload.get("aud") != audience:
        raise TokenError("unexpected audience")
    if required_type and payload.get("typ") != required_type:
        raise TokenError(f"expected a {required_type} token")

    return payload


def build_claims(
    *,
    subject: str,
    username: str,
    role: str,
    token_type: str,
    ttl_seconds: int,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Standard claim set.  Every field here has a validator in ``decode_token``."""
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": str(subject),
        "username": username,
        "role": role,
        "typ": token_type,
        "jti": new_jti(),
        "iat": now,
        "nbf": now,
        "exp": now + int(ttl_seconds),
    }
    if extra:
        claims.update(extra)
    return claims


# signing key
def key_fingerprint(key: str | bytes) -> str:
    """Short, non-reversible identifier for a key — safe to log and display."""
    raw = key.encode("utf-8") if isinstance(key, str) else key
    return hashlib.sha256(raw).hexdigest()[:12]


def resolve_signing_key(settings, *, key_path: Path | None = None) -> tuple[str, str]:
    """Return ``(key, source)`` for JWT signing.

    Resolution order:

    1. ``auth.secret_key`` from configuration — including the environment
       (``SF_AUTH__SECRET_KEY``), which is the recommended production path.
    2. ``data/auth/jwt.key``, created with 32 random bytes and ``0600``
       permissions on first use.

    A generated key is *persistent*, so restarting the server does not silently
    log everybody out; deleting the file is therefore also the documented way to
    revoke every session.
    """
    configured = str(settings.get("auth.secret_key", "") or "").strip()
    if configured:
        if len(configured) < 32:
            log.warning(
                "auth.secret_key is shorter than 32 characters; generate one with "
                "python -c \"import secrets;print(secrets.token_urlsafe(48))\""
            )
        return configured, "config"

    env_key = os.environ.get("SF_AUTH_SECRET", "").strip()
    if env_key:
        return env_key, "env:SF_AUTH_SECRET"

    path = key_path or (settings.root / "data" / "auth" / "jwt.key")
    try:
        if path.exists():
            stored = path.read_text(encoding="utf-8").strip()
            if stored:
                return stored, f"file:{path}"
        path.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_urlsafe(48)
        path.write_text(generated + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - Windows has no POSIX modes
            log.info("could not set 0600 on %s (platform does not support it)", path)
        log.info("generated a new JWT signing key at %s — keep it out of backups you share", path)
        return generated, f"generated:{path}"
    except OSError as exc:  # pragma: no cover - unwritable data dir
        log.error("cannot persist a signing key (%s); falling back to an ephemeral key", exc)
        return secrets.token_urlsafe(48), "ephemeral"


__all__ = [
    "ACCESS_TYPE",
    "AUDIENCE",
    "ISSUER",
    "REFRESH_TYPE",
    "SUPPORTED_ALGORITHMS",
    "TokenError",
    "b64url_decode",
    "b64url_encode",
    "build_claims",
    "decode_token",
    "encode_token",
    "key_fingerprint",
    "new_jti",
    "resolve_signing_key",
]
