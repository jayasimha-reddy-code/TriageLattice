"""Provider-agnostic LLM abstraction (Objective 7 / NFR7).

Business logic calls ``LLMRouter.complete(task=..., context=..., schema=...)``
and never sees a provider SDK.  Swapping Bedrock for Groq or a local Ollama is
a one-line configuration change::

    SF_LLM__PROVIDER=groq

The abstraction is a hard architectural boundary, not a convenience wrapper.
Nothing in ``governance/`` may import from this package — the PolicyGuardian
must remain provably independent of any model.
"""

from triagelattice.llm.base import LLMProvider, LLMError, RateLimitError, extract_json  # noqa: F401
from triagelattice.llm.budget import BudgetTracker  # noqa: F401
from triagelattice.llm.router import LLMRouter  # noqa: F401

__all__ = [
    "LLMProvider",
    "LLMError",
    "RateLimitError",
    "extract_json",
    "BudgetTracker",
    "LLMRouter",
]
