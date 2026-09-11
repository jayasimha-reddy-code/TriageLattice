"""OpenAI-compatible provider — covers Groq, Ollama and any /v1 endpoint.

One adapter, three products, because they share the Chat Completions wire
format:

    Mistral   https://api.mistral.ai/v1        (paid, EU-hosted)
    Groq      https://api.groq.com/openai/v1   (free tier, very fast)
    OpenAI    https://api.openai.com/v1        (paid)
    Ollama    http://127.0.0.1:11434/v1        (fully local, zero cost)
    LM Studio http://127.0.0.1:1234/v1
    vLLM      http://<host>:8000/v1

Using a single adapter for all of them is what makes NFR7 more than a
slogan: the difference between a cloud provider and a fully offline local
model is one URL and one model name.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from triagelattice.llm.base import LLMError, LLMProvider, RateLimitError, estimate_tokens
from triagelattice.schemas import LLMResponse

log = logging.getLogger("sf.llm.openai")


class OpenAICompatibleProvider(LLMProvider):
    """Adapter for any Chat-Completions endpoint."""
    name = "openai"

    def __init__(self, config: dict | None = None, api_key: str = "", label: str | None = None):
        super().__init__(config)
        self.base_url = str(self.config.get("base_url", "http://127.0.0.1:8080/v1")).rstrip("/")
        self.api_key = api_key or ""
        self.model = str(self.config.get("model", "local-model"))
        if label:
            self.name = label
        self.timeout = float(self.config.get("timeout_seconds", 60))  # local models are slow


    async def complete(
        self,
        task: str,
        system: str,
        user: str,
        context: dict[str, Any] | None = None,
        schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        started = time.perf_counter()
        self.calls += 1
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if schema is not None:
            # Broad compatibility: response_format is honoured by Groq, OpenAI
            # and recent Ollama; providers that ignore it still return JSON
            # because the prompt demands it, and extract_json handles both.
            payload["response_format"] = {"type": "json_object"}

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(f"{self.base_url}/chat/completions", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            self.errors += 1
            raise LLMError(f"{self.name} transport error: {exc}") from exc

        if resp.status_code == 429:
            raise RateLimitError(f"{self.name} rate limit (429)")
        if resp.status_code >= 500:
            raise RateLimitError(f"{self.name} server error ({resp.status_code}) — retryable")
        if resp.status_code >= 400:
            self.errors += 1
            raise LLMError(f"{self.name} rejected the request ({resp.status_code}): {resp.text[:300]}")

        data = resp.json()
        choices = data.get("choices") or []
        text = ""
        if choices:
            message = choices[0].get("message") or {}
            text = str(message.get("content") or "")
        usage = data.get("usage") or {}
        input_tokens = int(usage.get("prompt_tokens") or estimate_tokens(system + user))
        output_tokens = int(usage.get("completion_tokens") or estimate_tokens(text))

        from triagelattice.llm.base import extract_json

        return self._respond(
            text=text,
            parsed=extract_json(text),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            started=started,
            simulated=False,
        )

    async def health(self) -> dict[str, Any]:
        """Probe the endpoint — *with* the credential, not without it.

        The `Authorization` header was missing here for as long as this adapter
        existed, which made the probe useless in the one case anybody runs it:
        `GET /models` on a cloud endpoint answers 401 to an anonymous request, so
        a perfectly configured provider reported unhealthy and an operator was
        sent to look for a bug that was in the probe itself.  A health check that
        does not present the credential does not check the thing it claims to.

        Failure carries the reason, not just the fact: an HTTP status is the
        difference between "the key was rejected" and "the host is unreachable",
        and those two send an operator to two different places.
        """
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{self.base_url}/models", headers=headers)
                out: dict[str, Any] = {
                    "provider": self.name,
                    "model": self.model,
                    "base_url": self.base_url,
                    "ok": resp.status_code < 400,
                    "status": resp.status_code,
                }
                if not out["ok"]:
                    out["error"] = f"HTTP {resp.status_code} from {self.base_url}/models"
                    if resp.status_code in (401, 403):
                        out["error"] = (
                            f"HTTP {resp.status_code} — the endpoint rejected the credential"
                            if self.api_key
                            else f"HTTP {resp.status_code} — no credential was sent"
                        )
                return out
        except Exception as exc:  # noqa: BLE001
            return {
                "provider": self.name,
                "model": self.model,
                "base_url": self.base_url,
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            }


class MistralProvider(OpenAICompatibleProvider):
    """Mistral AI — the same Chat Completions protocol on an EU endpoint.

    Included in the shipped roster because it is the cheapest way to put a real
    model behind an SME deployment that cares where its telemetry goes: the
    endpoint is `api.mistral.ai` rather than a US-hosted one, the models are
    `mistral-small-latest` / `mistral-large-latest`, and the wire format is
    identical to every other provider here — which is the whole point of NFR7.
    Nothing about this class is special; that is the finding.
    """

    name = "mistral"

    def __init__(self, config: dict | None = None, api_key: str = "", label: str | None = None):
        config = dict(config or {})
        config.setdefault("base_url", "https://api.mistral.ai/v1")
        config.setdefault("model", "mistral-small-latest")
        super().__init__(config, api_key=api_key, label=label or "mistral")


class GroqProvider(OpenAICompatibleProvider):
    """Groq's hosted Chat-Completions endpoint."""
    name = "groq"


class OllamaProvider(OpenAICompatibleProvider):
    """A local Ollama server speaking the same protocol."""
    name = "ollama"

    def __init__(self, config: dict | None = None, **kwargs):
        super().__init__(config, api_key="", label="ollama")


__all__ = ["OpenAICompatibleProvider", "MistralProvider", "GroqProvider", "OllamaProvider"]
