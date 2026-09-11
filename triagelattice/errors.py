"""Centralized exception hierarchy for TriageLattice."""

from __future__ import annotations


class TriageLatticeError(Exception):
    """Base exception for all domain errors raised by TriageLattice."""


class AuthError(TriageLatticeError):
    """An authentication or authorisation failure.

    ``reason`` is a stable machine-readable token (used in audit records and
    tests); ``detail`` is what a human sees.
    """

    def __init__(self, reason: str, detail: str = "", status_code: int = 401):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail or reason
        self.status_code = status_code


class TokenError(AuthError):
    """Raised for any invalid token.  ``reason`` is safe to log, not to return."""

    def __init__(self, reason: str):
        super().__init__(reason=reason, detail=reason, status_code=401)


class IntelError(TriageLatticeError):
    """Base exception for threat intelligence and external integration failures."""


class ProviderError(IntelError, RuntimeError):
    """Raised only for *retryable* conditions the caller should back off on."""


class LLMError(TriageLatticeError, RuntimeError):
    """Non-retryable provider failure (bad request, auth, malformed model)."""


class RateLimitError(LLMError):
    """Retryable: the provider asked us to slow down."""


class BudgetExceeded(LLMError):
    """Raised when the spend ceiling would be crossed."""


class DemoModeDisabled(TriageLatticeError, RuntimeError):
    """Raised when replay controls are invoked while demo mode is off."""


__all__ = [
    "AuthError",
    "BudgetExceeded",
    "DemoModeDisabled",
    "IntelError",
    "LLMError",
    "ProviderError",
    "RateLimitError",
    "TokenError",
    "TriageLatticeError",
]
