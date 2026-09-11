"""Amazon Bedrock provider (report §1.3: the funded initial provider).

Uses the Bedrock **Converse** API, which is model-agnostic across the Bedrock
catalogue — so moving from Nova 2 Lite to Claude or Llama on Bedrock is a model
id change, not a code change.  ``boto3`` is imported lazily so the dependency
is only required when this provider is actually selected.

Cost accounting: Bedrock returns exact token counts, so spend is charged from
real usage rather than the character-based estimate used as a fallback.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from triagelattice.llm.base import LLMError, LLMProvider, RateLimitError, extract_json
from triagelattice.schemas import LLMResponse

log = logging.getLogger("sf.llm.bedrock")


class BedrockProvider(LLMProvider):
    """Amazon Bedrock adapter; ``boto3`` is imported lazily so it stays optional."""
    name = "bedrock"

    def __init__(self, config: dict | None = None, region: str = "us-east-1", profile: str | None = None):
        super().__init__(config)
        self.region = str(self.config.get("region") or region)
        self.profile = self.config.get("profile") or profile
        self.endpoint_url = self.config.get("endpoint_url")
        self.model = str(self.config.get("model", "amazon.nova-2-lite-v1:0"))
        self._client = None
        self._lock = asyncio.Lock()


    def _get_client(self):
        """Lazily build the boto3 client (and reuse it — cold start is ~1s)."""
        if self._client is not None:
            return self._client
        try:
            import boto3  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover
            raise LLMError(
                "boto3 is required for the Bedrock provider: pip install boto3"
            ) from exc
        try:
            session = boto3.Session(profile_name=self.profile) if self.profile else boto3.Session()
            self._client = session.client(
                "bedrock-runtime",
                region_name=self.region,
                endpoint_url=self.endpoint_url,
            )
        except Exception as exc:  # noqa: BLE001
            raise LLMError(f"could not create Bedrock client: {exc}") from exc
        return self._client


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

        inference_config: dict[str, Any] = {
            "temperature": self.temperature,
            "maxTokens": self.max_tokens,
        }
        request: dict[str, Any] = {
            "modelId": self.model,
            "messages": [{"role": "user", "content": [{"text": user}]}],
            "system": [{"text": system}],
            "inferenceConfig": inference_config,
        }

        client = self._get_client()
        try:
            # boto3 is synchronous; run it off the event loop so the swarm's
            # asyncio scheduling and the WebSocket server stay responsive.
            response = await asyncio.to_thread(client.converse, **request)
        except Exception as exc:  # noqa: BLE001
            self.errors += 1
            name = type(exc).__name__
            message = str(exc)
            if "ThrottlingException" in name or "TooManyRequests" in name or "429" in message:
                raise RateLimitError(f"bedrock throttled: {message}") from exc
            if "AccessDenied" in name or "ValidationException" in name:
                raise LLMError(f"bedrock rejected the request: {message}") from exc
            raise LLMError(f"bedrock error ({name}): {message}") from exc

        text = ""
        for block in (response.get("output", {}).get("message", {}).get("content") or []):
            if "text" in block:
                text += block["text"]
        usage = response.get("usage") or {}
        return self._respond(
            text=text,
            parsed=extract_json(text),
            input_tokens=int(usage.get("inputTokens", 0)),
            output_tokens=int(usage.get("outputTokens", 0)),
            started=started,
            simulated=False,
        )

    async def health(self) -> dict[str, Any]:
        try:
            client = self._get_client()
            await asyncio.to_thread(
                client.converse,
                modelId=self.model,
                messages=[{"role": "user", "content": [{"text": "ping"}]}],
                inferenceConfig={"maxTokens": 8, "temperature": 0},
            )
            return {"provider": self.name, "model": self.model, "region": self.region, "ok": True}
        except Exception as exc:  # noqa: BLE001
            return {
                "provider": self.name,
                "model": self.model,
                "region": self.region,
                "ok": False,
                "error": str(exc)[:200],
            }


__all__ = ["BedrockProvider"]
