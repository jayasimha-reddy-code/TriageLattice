"""Tests for the unified TriageLattice error and exception hierarchy."""

import pytest

from triagelattice.errors import (
    AuthError,
    BudgetExceeded,
    DemoModeDisabled,
    IntelError,
    LLMError,
    ProviderError,
    RateLimitError,
    TokenError,
    TriageLatticeError,
)
from triagelattice.auth.service import AuthError as ImportedAuthError
from triagelattice.auth.tokens import TokenError as ImportedTokenError
from triagelattice.intel.providers import ProviderError as ImportedProviderError
from triagelattice.llm.base import LLMError as ImportedLLMError, RateLimitError as ImportedRateLimitError
from triagelattice.llm.budget import BudgetExceeded as ImportedBudgetExceeded
from triagelattice.pipeline import DemoModeDisabled as ImportedDemoModeDisabled


def test_root_exception_hierarchy():
    """Verify that all domain exceptions derive from TriageLatticeError."""
    exceptions = [
        AuthError("test_auth"),
        TokenError("test_token"),
        IntelError("test_intel"),
        ProviderError("test_provider"),
        LLMError("test_llm"),
        RateLimitError("test_rate_limit"),
        BudgetExceeded("test_budget"),
        DemoModeDisabled("test_demo"),
    ]
    for exc in exceptions:
        assert isinstance(exc, TriageLatticeError), f"{type(exc)} must inherit from TriageLatticeError"
        assert isinstance(exc, Exception)


def test_auth_exception_subtyping():
    """TokenError must be a specialization of AuthError."""
    err = TokenError("expired_token")
    assert isinstance(err, AuthError)
    assert isinstance(err, TriageLatticeError)
    assert err.reason == "expired_token"
    assert err.status_code == 401


def test_llm_exception_subtyping():
    """RateLimitError and BudgetExceeded must inherit from LLMError."""
    rate_err = RateLimitError("too many requests")
    budget_err = BudgetExceeded("spend limit reached")

    assert isinstance(rate_err, LLMError)
    assert isinstance(rate_err, RuntimeError)
    assert isinstance(rate_err, TriageLatticeError)

    assert isinstance(budget_err, LLMError)
    assert isinstance(budget_err, RuntimeError)
    assert isinstance(budget_err, TriageLatticeError)


def test_backward_compatibility_reexports():
    """Verify that subsystem modules re-export the identical unified exception classes."""
    assert ImportedAuthError is AuthError
    assert ImportedTokenError is TokenError
    assert ImportedProviderError is ProviderError
    assert ImportedLLMError is LLMError
    assert ImportedRateLimitError is RateLimitError
    assert ImportedBudgetExceeded is BudgetExceeded
    assert ImportedDemoModeDisabled is DemoModeDisabled


def test_catch_all_domain_errors_pattern():
    """Callers should be able to catch all domain errors using TriageLatticeError."""
    def raise_domain(kind: str):
        if kind == "auth":
            raise AuthError("auth_failed")
        if kind == "llm":
            raise LLMError("provider_down")
        if kind == "demo":
            raise DemoModeDisabled("disabled")
        raise RuntimeError("system_error")

    caught = []
    for kind in ("auth", "llm", "demo"):
        try:
            raise_domain(kind)
        except TriageLatticeError as exc:
            caught.append(type(exc).__name__)

    assert caught == ["AuthError", "LLMError", "DemoModeDisabled"]

    # Non-domain RuntimeError is NOT caught by TriageLatticeError
    with pytest.raises(RuntimeError) as excinfo:
        raise_domain("other")
    assert not isinstance(excinfo.value, TriageLatticeError)
