"""HTTP middleware: security headers and rate limiting.

Both are deliberately additive — they never change a response body, only its
headers or its status when a limit is exceeded, so an existing caller cannot
start receiving a different shape of data because of them.

**The embedding question is answered honestly.** A strict deployment wants
``X-Frame-Options: DENY``; TriageLattice is usually demonstrated inside the
hosted preview, which renders the dashboard in a cross-origin iframe. With
``security.allow_embedding: true`` (the default) the frame policy therefore
permits framing and no ``X-Frame-Options`` header is sent. Set it to ``false``
— ``SF_SECURITY__ALLOW_EMBEDDING=false`` — and the strict pair
(``frame-ancestors 'none'`` + ``X-Frame-Options: DENY``) is emitted instead.
That is a deliberate, documented trade-off, not an oversight: see
docs/SECURITY.md § Clickjacking.
"""

from __future__ import annotations

import logging

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from triagelattice.auth.limiter import SlidingWindowLimiter
from triagelattice.auth.deps import client_ip

log = logging.getLogger("sf.security")

DEFAULT_CSP = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "object-src 'none'; "
    "script-src 'self'{script_extra}; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "form-action 'self'; "
    "frame-ancestors {frame_ancestors}"
)

#: Paths that are never rate limited: static assets are the same request
#: repeated by the browser and carry no risk, and the WebSocket is handled by
#: the application itself.
EXEMPT_PREFIXES = ("/static", "/favicon.ico")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach the standard hardening headers to every HTTP response."""

    def __init__(self, app, settings):
        super().__init__(app)
        security = settings.section("security") if hasattr(settings, "section") else {}
        self.enabled = bool(security.get("security_headers", True))
        allow_embedding = bool(security.get("allow_embedding", True))
        self.csp = str(security.get("csp") or "").strip() or DEFAULT_CSP.format(
            frame_ancestors="*" if allow_embedding else "'none'",
            script_extra="",
        )
        self.headers: dict[str, str] = {
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Content-Security-Policy": self.csp,
        }
        if not allow_embedding:
            self.headers["X-Frame-Options"] = "DENY"
        if bool(security.get("hsts", False)):
            self.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        if self.enabled:
            for name, value in self.headers.items():
                response.headers.setdefault(name, value)
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-client-IP sliding window, with a tighter budget on the login route."""

    def __init__(self, app, settings, limiter: SlidingWindowLimiter | None = None):
        super().__init__(app)
        security = settings.section("security") if hasattr(settings, "section") else {}
        cfg = security.get("rate_limit") or {}
        self.enabled = bool(cfg.get("enabled", True))
        self.default_limit = int(cfg.get("default_per_minute", 600))
        self.login_limit = int(cfg.get("login_per_minute", 10))
        self.window = float(cfg.get("window_seconds", 60))
        self.login_paths = tuple(cfg.get("login_paths") or ("/api/v1/auth/login",))
        self.limiter = limiter or SlidingWindowLimiter()

    async def dispatch(self, request, call_next):
        if not self.enabled:
            return await call_next(request)
        path = request.url.path
        if request.scope.get("type") != "http" or path.startswith(EXEMPT_PREFIXES):
            return await call_next(request)

        is_login = any(path.startswith(p) for p in self.login_paths)
        limit = self.login_limit if is_login else self.default_limit
        key = f"{'login' if is_login else 'api'}:{client_ip(request)}"
        allowed, retry_after, remaining = self.limiter.check(key, limit, self.window)
        if not allowed:
            log.warning("rate limit hit on %s by %s (retry in %.1fs)", path, key, retry_after)
            return JSONResponse(
                {
                    "error": "rate limit exceeded",
                    "detail": (
                        f"too many requests: {limit} per {int(self.window)}s for this endpoint"
                    ),
                    "retry_after": retry_after,
                },
                status_code=429,
                headers={"Retry-After": str(int(retry_after) + 1), "X-RateLimit-Limit": str(limit)},
            )
        response = await call_next(request)
        response.headers.setdefault("X-RateLimit-Limit", str(limit))
        response.headers.setdefault("X-RateLimit-Remaining", str(remaining))
        return response


__all__ = ["DEFAULT_CSP", "EXEMPT_PREFIXES", "RateLimitMiddleware", "SecurityHeadersMiddleware"]
