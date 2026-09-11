"""Provider interface + shared response-parsing utilities."""

from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Callable

from triagelattice.errors import LLMError, RateLimitError
from triagelattice.schemas import LLMResponse, LLMUsage

log = logging.getLogger("sf.llm")


# Tasks the swarm can request.  A fixed vocabulary lets the offline provider
# answer deterministically and lets the router apply per-task token budgets.
TASKS = (
    "correlation",
    "hypothesis",
    "verdict",
    "verdict_retry",
    "explain",
)


class LLMProvider(ABC):
    """One provider.  Implementations must be stateless w.r.t. the pipeline."""

    name = "abstract"
    supports_json_mode = False
    is_remote = True
    is_llm = True

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.model = str(self.config.get("model", "unknown"))
        self.temperature = float(self.config.get("temperature", 0.2))
        self.max_tokens = int(self.config.get("max_tokens", 1200))
        self.timeout = float(self.config.get("timeout_seconds", 40))
        self.calls = 0
        self.errors = 0
        self.last_latency_ms = 0.0


    @abstractmethod
    async def complete(
        self,
        task: str,
        system: str,
        user: str,
        context: dict[str, Any] | None = None,
        schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Return a completion. ``context`` carries the structured facts."""
        raise NotImplementedError

    async def health(self) -> dict[str, Any]:
        return {"provider": self.name, "model": self.model, "ok": True}


    def _respond(
        self,
        text: str,
        parsed: dict | list | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        started: float | None = None,
        simulated: bool = False,
    ) -> LLMResponse:
        latency = (time.perf_counter() - started) * 1000 if started else 0.0
        self.last_latency_ms = round(latency, 2)
        return LLMResponse(
            text=text,
            parsed=parsed,
            usage=LLMUsage(
                provider=self.name,
                model=self.model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                latency_ms=round(latency, 2),
                simulated=simulated,
            ),
        )


# Structured-output helpers
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def extract_json(text: str) -> dict | list | None:
    """Best-effort extraction of a JSON object from a model response.

    Models are asked for bare JSON, but in practice they fence it, prefix it
    with "Here is the JSON:", or append commentary.  This function handles all
    three without ever raising, because a parsing failure must degrade to a
    deterministic fallback rather than crash the swarm.

    Strategy, in order:
        1. direct ``json.loads``
        2. fenced block extraction
        3. balanced brace/bracket scan from the first ``{`` or ``[``
    """
    if not text:
        return None
    candidate = text.strip()
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass

    fenced = _FENCE_RE.search(candidate)
    if fenced:
        try:
            return json.loads(fenced.group(1).strip())
        except json.JSONDecodeError:
            candidate = fenced.group(1).strip()

    for opener, closer in (("{", "}"), ("[", "]")):
        start = candidate.find(opener)
        if start == -1:
            continue
        depth = 0
        in_string = False
        escape = False
        for idx in range(start, len(candidate)):
            char = candidate[idx]
            if in_string:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                if depth == 0:
                    snippet = candidate[start : idx + 1]
                    try:
                        return json.loads(snippet)
                    except json.JSONDecodeError:
                        break
    log.debug("could not extract JSON from model output (len=%d)", len(text))
    return None


def estimate_tokens(text: str) -> int:
    """Cheap token estimator (~4 chars/token) for budget accounting.

    Used only when a provider does not return exact usage figures.  It is
    deliberately conservative (rounds up) so the budget errs on the side of
    stopping early rather than overspending.
    """
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def render_context(context: dict[str, Any], max_chars: int = 6000) -> str:
    """Compact deterministic rendering of structured facts for the prompt."""
    text = json.dumps(context, indent=2, default=str, sort_keys=True)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n… (truncated)"
    return text


async def with_retries(
    fn: Callable[..., Any],
    attempts: int,
    base_delay: float,
    on_retry: Callable[[int, Exception], None] | None = None,
) -> Any:
    """Exponential backoff with jitter (NFR5 — rate-limit resilience)."""
    import asyncio
    import random

    last: Exception | None = None
    for attempt in range(attempts):
        try:
            return await fn()
        except RateLimitError as exc:
            last = exc
        except LLMError:
            raise
        except Exception as exc:  # noqa: BLE001 - transient network faults
            last = exc
        if attempt < attempts - 1:
            delay = base_delay * (2**attempt) + random.uniform(0, 0.4)
            if on_retry:
                on_retry(attempt + 1, last)  # type: ignore[arg-type]
            await asyncio.sleep(min(delay, 20.0))
    raise last if last else LLMError("retries exhausted")


__all__ = [
    "LLMProvider",
    "LLMError",
    "RateLimitError",
    "TASKS",
    "extract_json",
    "estimate_tokens",
    "render_context",
    "with_retries",
]
