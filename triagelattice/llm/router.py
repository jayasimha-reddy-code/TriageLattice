"""LLM router: provider selection, rate limiting, retries, fallback, budget.

This is the single place the rest of the application talks to a model.  It
enforces four cross-cutting concerns so no agent has to:

1. **Rate limiting.**  A token-bucket pacing to ``llm.requests_per_second``.
   The swarm is sequential by design; this makes that a guarantee rather than
   an assumption, which is what keeps free-tier quotas intact (NFR5).
2. **Retry with exponential backoff.**  Plus a hard cap, so a broken provider
   cannot hang the pipeline.
3. **Fallback chain.**  On retryable failure the router walks to the next
   provider in ``llm.fallback_chain``; the terminal entry is normally
   ``offline``, so the pipeline always completes.
4. **Budget enforcement.**  Estimated cost is checked *before* dispatch; the
   ledger is updated after.  Ceiling breach degrades to the offline provider
   rather than failing the incident (Objective 6).
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
from urllib.parse import urlsplit

from triagelattice.llm.base import LLMError, LLMProvider, RateLimitError, estimate_tokens
from triagelattice.llm.budget import BudgetExceeded, BudgetTracker
from triagelattice.schemas import LLMResponse, iso

log = logging.getLogger("sf.llm.router")


#: Providers that reach a network outside this machine and therefore need a
#: credential.  Everything else is either the offline reasoner or a local
#: endpoint (Ollama, LM Studio, vLLM) that authenticates nothing.
CLOUD_PROVIDERS = {"bedrock", "groq", "mistral", "openai"}

#: Environment variables `Settings.api_key()` reads, in priority order.  Only
#: the *names* are ever published; the values never leave the process.
PROVIDER_ENV: dict[str, tuple[str, ...]] = {
    "bedrock": ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN"),
    "groq": ("GROQ_API_KEY", "SF_GROQ_API_KEY"),
    "mistral": ("MISTRAL_API_KEY", "SF_MISTRAL_API_KEY"),
    "openai": ("OPENAI_API_KEY", "SF_OPENAI_API_KEY"),
    "virustotal": ("VIRUSTOTAL_API_KEY", "SF_VIRUSTOTAL_API_KEY"),
    "abuseipdb": ("ABUSEIPDB_API_KEY", "SF_ABUSEIPDB_API_KEY"),
    "otx": ("OTX_API_KEY", "SF_OTX_API_KEY"),
}


#: The model roster the Settings tab offers in its Model Name dropdown.
#:
#: Published through `catalogue()` rather than hard-coded in JavaScript, for the
#: same reason the action enum is published through `/api/policy/rules`: a picker
#: that disagrees with the backend is a picker that produces 400s.  The list is a
#: *suggestion set*, not a closed enum — an operator running Ollama can pull any
#: tag they like — so the endpoint accepts a name outside it and the UI offers
#: "custom…" as well.  Ordering is by expected usefulness to an SME deployment:
#: the cheap capable model first, the expensive one last.
PROVIDER_MODELS: dict[str, tuple[str, ...]] = {
    "offline": ("deterministic-heuristic",),
    "mistral": ("mistral-small-latest", "mistral-large-latest", "open-mistral-nemo", "ministral-8b-latest"),
    "openai": ("gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini"),
    "ollama": ("llama3.1:8b", "llama3.2:3b", "qwen2.5:7b", "mistral:7b-instruct", "phi4:14b"),
    "groq": ("llama-3.3-70b-versatile", "llama-3.1-8b-instant"),
    "bedrock": ("amazon.nova-2-lite-v1:0",),
}


def _is_loopback(url: str) -> bool:
    """True when a base URL points at this machine.

    The OpenAI-compatible adapter serves Groq, Ollama, LM Studio and vLLM
    alike, so the provider *name* says nothing about whether traffic leaves the
    host — the endpoint does.  `openai` pointing at 127.0.0.1 is a local model
    with no credential; the same adapter pointing at a public URL is a cloud
    provider.
    """
    try:
        host = urlsplit(url if "//" in url else f"//{url}").hostname or ""
    except ValueError:
        return False
    return host in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "[::1]"}


def key_for(name: str, settings) -> str:
    """Resolve a provider credential through the settings choke point.

    Deliberately not `os.environ.get(...)` here: `Settings.api_key()` is where the
    session vault, the environment and the config-file fallback are ordered, and a
    second implementation of that order is a second place for it to drift.
    """
    if settings is None:
        return ""
    try:
        return str(settings.api_key(name) or "").strip()
    except Exception as exc:  # noqa: BLE001 — a missing key reports as "absent", never a 500
        log.debug("credential lookup failed for %s: %s", name, exc)
        return ""


def build_provider(name: str, cfg: dict, settings) -> LLMProvider:
    """Construct a provider by name.  Import lazily so optional SDKs stay optional."""
    name = (name or "offline").lower()
    providers_cfg = cfg.get("providers", {}) or {}
    shared = {
        "temperature": cfg.get("temperature", 0.2),
        "max_tokens": cfg.get("max_tokens", 1200),
        "timeout_seconds": cfg.get("timeout_seconds", 40),
    }

    if name == "offline":
        from triagelattice.llm.offline import OfflineProvider

        # The label is cosmetic — the deterministic reasoner reads no model name —
        # but `info()["model"]` and the catalogue must agree, or the header badge
        # says "unknown" while the Settings tab says something else.
        return OfflineProvider({**shared, "model": PROVIDER_MODELS["offline"][0]})

    if name == "bedrock":
        from triagelattice.llm.bedrock import BedrockProvider

        return BedrockProvider(
            {**shared, **providers_cfg.get("bedrock", {}), "model": cfg.get("model"), "region": cfg.get("region")},
            region=cfg.get("region", "us-east-1"),
        )

    if name == "groq":
        from triagelattice.llm.openai_compat import GroqProvider

        return GroqProvider(
            {**shared, **providers_cfg.get("groq", {})},
            api_key=key_for("groq", settings),
        )

    if name == "mistral":
        from triagelattice.llm.openai_compat import MistralProvider

        return MistralProvider(
            {**shared, **providers_cfg.get("mistral", {})},
            api_key=key_for("mistral", settings),
        )

    if name == "ollama":
        from triagelattice.llm.openai_compat import OllamaProvider

        return OllamaProvider(
            {**shared, **providers_cfg.get("ollama", {}), "timeout_seconds": cfg.get("timeout_seconds", 120)},
        )

    if name in ("openai", "openai_compatible", "local"):
        from triagelattice.llm.openai_compat import OpenAICompatibleProvider

        return OpenAICompatibleProvider(
            {**shared, **providers_cfg.get("openai", {})},
            api_key=key_for("openai", settings),
        )

    raise ValueError(f"unknown LLM provider: {name}")


class _TokenBucket:
    """Simple pacing limiter — one token per ``1/rps`` seconds."""

    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._last = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if self.interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self._last + self.interval - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()


class LLMRouter:
    """Selects the active provider, tracks its health and walks the configured fallback chain."""
    def __init__(self, config: dict | None = None, settings=None, db=None, event_sink=None):
        cfg = config or {}
        self.cfg = cfg
        self.settings = settings
        self.event_sink = event_sink
        self.provider_name = str(cfg.get("provider", "offline")).lower()
        self.model = str(cfg.get("model", "unknown"))
        self.max_retries = int(cfg.get("max_retries", 4))
        self.backoff_base = float(cfg.get("backoff_base_seconds", 1.5))
        self.fallback_chain = [str(p).lower() for p in (cfg.get("fallback_chain") or ["offline"])]
        if self.provider_name not in self.fallback_chain:
            self.fallback_chain.insert(0, self.provider_name)

        self.budget = BudgetTracker(cfg.get("budget", {}), db)
        self.bucket = _TokenBucket(float(cfg.get("requests_per_second", 1.0)))
        self._providers: dict[str, LLMProvider] = {}
        # Last health sweep and when it was taken; see `health()`.
        self._health: dict[str, Any] | None = None
        self._health_at = 0.0
        self._health_at_iso: str | None = None
        self._lock = asyncio.Lock()
        self.stats = {
            "calls": 0,
            "retries": 0,
            "failures": 0,
            "fallbacks": 0,
            "budget_blocks": 0,
            "by_task": {},
            "by_provider": {},
        }


    def provider(self, name: str | None = None) -> LLMProvider:
        """The adapter for a provider name, built on first use.

        A name this build does not know is a *configuration* error and raises
        :class:`ValueError`: an unknown provider must not be silently swapped
        for the offline reasoner, because "the LLM is running" and "the
        deterministic engine is running" are very different claims and the
        dashboard has to be able to tell them apart.

        To obtain the active provider with graceful degradation to the offline
        reasoner on build error, callers should use :meth:`active_provider`.
        """
        key = (name or self.provider_name).lower()
        if key not in self._providers:
            self._providers[key] = build_provider(key, self.cfg, self.settings)
        return self._providers[key]

    def active_provider(self) -> LLMProvider:
        """The provider the router is currently using, never ``None``.

        Falls back to the offline reasoner when the configured name cannot be
        built.  Every caller that only needs the *name* of the active provider
        (the metrics endpoint, the header badge, the health sweep) goes
        through here, so a hand-edited config typo degrades the reasoner
        rather than raising a 500 out of the middle of a metrics poll.
        """
        try:
            return self.provider()
        except ValueError as exc:
            log.warning(
                "configured LLM provider %r cannot be built (%s); using the offline reasoner",
                self.provider_name, exc,
            )
            if "offline" not in self._providers:
                self._providers["offline"] = build_provider("offline", self.cfg, self.settings)
            return self._providers["offline"]

    @property
    def active_provider_name(self) -> str:
        return self.active_provider().name

    @property
    def is_llm(self) -> bool:
        """False when the configured provider is the deterministic engine."""
        return bool(getattr(self.active_provider(), "is_llm", True))


    async def complete(
        self,
        task: str,
        system: str,
        user: str,
        context: dict[str, Any] | None = None,
        schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Run one completion through the full policy (pace → call → retry → fallback)."""
        self.stats["calls"] += 1
        self.stats["by_task"][task] = self.stats["by_task"].get(task, 0) + 1

        # Budget gate
        estimated_in = estimate_tokens(system + user)
        estimated_cost = self.budget.price(estimated_in, self.cfg.get("max_tokens", 1200))
        try:
            self.budget.check(estimated_cost)
        except BudgetExceeded as exc:
            self.stats["budget_blocks"] += 1
            log.warning("budget ceiling hit — falling back to offline reasoning")
            self._emit("llm", "budget_block", {"task": task, "reason": str(exc)})
            return await self._call_provider("offline", task, system, user, context, schema, allow_retry=False)

        # Provider chain
        chain = list(dict.fromkeys(self.fallback_chain))
        last_error: Exception | None = None
        for index, provider_name in enumerate(chain):
            try:
                response = await self._call_provider(provider_name, task, system, user, context, schema)
                self.stats["by_provider"][response.usage.provider] = (
                    self.stats["by_provider"].get(response.usage.provider, 0) + 1
                )
                if index > 0:
                    self.stats["fallbacks"] += 1
                    self._emit(
                        "llm",
                        "fallback",
                        {"task": task, "from": chain[0], "to": provider_name, "error": str(last_error)[:200]},
                    )
                return response
            except BudgetExceeded as exc:
                last_error = exc
                self.stats["budget_blocks"] += 1
            except LLMError as exc:
                last_error = exc
                self.stats["failures"] += 1
                log.warning("provider %s failed for task=%s: %s", provider_name, task, exc)
            except Exception as exc:  # noqa: BLE001 - never let provider bugs kill the pipeline
                last_error = exc
                self.stats["failures"] += 1
                log.exception("unexpected provider error (%s)", provider_name)

        # Terminal degradation
        log.error("all providers failed (%s); using offline reasoning", last_error)
        return await self._call_provider("offline", task, system, user, context, schema, allow_retry=False)


    async def _call_provider(
        self,
        provider_name: str,
        task: str,
        system: str,
        user: str,
        context: dict | None,
        schema: dict | None,
        allow_retry: bool = True,
    ) -> LLMResponse:
        provider = self.provider(provider_name)
        attempts = self.max_retries if (allow_retry and provider.is_remote) else 1
        last: Exception | None = None

        for attempt in range(attempts):
            await self.bucket.acquire()
            started = time.perf_counter()
            try:
                response = await asyncio.wait_for(
                    provider.complete(task, system, user, context, schema),
                    timeout=float(self.cfg.get("timeout_seconds", 40)) + 5,
                )
            except (RateLimitError, asyncio.TimeoutError) as exc:
                last = exc
                self.stats["retries"] += 1
                delay = self.backoff_base * (2**attempt)
                log.info(
                    "retry %d/%d for %s (task=%s) in %.1fs — %s",
                    attempt + 1,
                    attempts,
                    provider_name,
                    task,
                    delay,
                    type(exc).__name__,
                )
                self._emit(
                    "llm",
                    "retry",
                    {"task": task, "provider": provider_name, "attempt": attempt + 1, "delay_s": round(delay, 2)},
                )
                await asyncio.sleep(min(delay, 20.0))
                continue
            except LLMError:
                raise
            except Exception as exc:  # noqa: BLE001
                last = exc
                self.stats["retries"] += 1
                await asyncio.sleep(min(self.backoff_base * (2**attempt), 10.0))
                continue

            latency_ms = (time.perf_counter() - started) * 1000
            cost = self.budget.record(response.usage)
            self._emit(
                "llm",
                "call",
                {
                    "task": task,
                    "provider": response.usage.provider,
                    "model": response.usage.model,
                    "tokens": response.usage.total_tokens,
                    "cost_usd": cost,
                    "latency_ms": round(latency_ms, 1),
                    "simulated": response.usage.simulated,
                    "retries": attempt,
                },
            )
            return response

        raise LLMError(f"{provider_name} failed after {attempts} attempt(s): {last}") from last


    def _emit(self, channel: str, type_: str, payload: dict) -> None:
        if self.event_sink:
            try:
                self.event_sink(channel, type_, payload)
            except Exception:  # pragma: no cover
                pass


    async def health(self, max_age: float | None = None) -> dict[str, Any]:
        """Provider health for the fallback chain — cached, deliberately.

        Two things forced the cache, and both are the same bug wearing different
        hats.  First, `GET /api/llm/health` is documented as a *read*: the
        cockpit calls it on a session load and again on every `provider_switched`
        broadcast, and each call was making a fresh outbound HTTPS request to
        whichever cloud provider was active.  A dashboard refresh should not
        spend a vendor request.  Second, that probe now presents the deployment's
        credential (that is the point of a health check), so an uncached read
        route let any authenticated viewer — including the read-only `demo`
        account — cause repeated credential-bearing requests to a third party.

        The probe that *is* meant to be live is `POST /api/llm/test`, which is
        admin-only, measured, and audited.  This one answers "what did we last
        see, and when", which is what a status panel should show anyway.

        `max_age=0` forces a fresh sweep; a provider switch invalidates the cache
        outright so the panel never shows the previous engine's health.
        """
        ttl = float(self.cfg.get("health_ttl_seconds", 60)) if max_age is None else max_age
        now = time.monotonic()
        if self._health is not None and ttl > 0 and (now - self._health_at) < ttl:
            return {
                name: {**row, "cached": True, "checked_at": self._health_at_iso}
                for name, row in self._health.items()
            }
        out: dict[str, Any] = {}
        for name in dict.fromkeys(self.fallback_chain):
            try:
                out[name] = await self.provider(name).health()
            except Exception as exc:  # noqa: BLE001
                out[name] = {"provider": name, "ok": False, "error": str(exc)[:200]}
        self._health = out
        self._health_at = now
        self._health_at_iso = iso()
        return {name: {**row, "cached": False, "checked_at": self._health_at_iso} for name, row in out.items()}

    def set_model(self, name: str, model: str) -> str:
        """Point one provider at a model, at runtime.

        Two config keys have to move together, and for a long time only one did:

        * ``llm.model`` — what Bedrock reads (it has no per-provider block);
        * ``llm.providers.<name>.model`` — what the OpenAI-compatible family
          reads, and *which wins* over anything passed in, because
          `build_provider` merges the provider block last.

        Writing only the first, as this used to, made a runtime model change a
        silent no-op for Groq, Ollama, Mistral and OpenAI: the switch reported
        success, the roster showed the old model, and the only way to find out
        was to read the request the adapter actually sent.
        """
        name = str(name or "").lower().strip()
        model = str(model or "").strip()
        if not name or not model:
            raise ValueError("a model name is required")
        self.cfg["model"] = model
        providers = self.cfg.setdefault("providers", {})
        providers.setdefault(name, {})["model"] = model
        self.model = model
        return model

    def set_provider(self, name: str, model: str | None = None) -> dict:
        """Runtime provider switch — the NFR7 demonstration.

        Changing provider must never require touching business logic, safety
        controls or the evaluation framework; this method is the proof.

        The switch is **validated before it is applied**.  Building the
        provider is what proves the name is real, and building it *after*
        `self.provider_name` has been overwritten leaves the router pointing at
        a provider that does not exist: every later ``provider()`` call raises
        ``ValueError``, and because the metrics endpoint asks for the active
        provider's name, a single bad switch takes down ``/api/metrics`` for
        the rest of the process.  The rejected switch is now a 400 and nothing
        else changes.
        """
        name = str(name or "").lower()
        if not name:
            raise ValueError("provider is required")

        # Build first: this raises ValueError for a name this build does not
        # know, and nothing has been mutated yet.
        provider = self.provider(name)

        if name not in self.fallback_chain:
            self.fallback_chain.insert(0, name)
        self.provider_name = name
        self._health = None            # a switch invalidates the cached status
        if model:
            self.set_model(name, model)
            self._providers.pop(name, None)
            provider = self.provider(name)
        log.info("LLM provider switched to %s (%s)", name, provider.model)
        return {"provider": name, "model": provider.model, "is_llm": self.is_llm}

    def vault(self):
        """The session credential store, or None when nothing attached one."""
        return getattr(self.settings, "credentials", None) if self.settings else None

    def credential_stats(self) -> dict[str, Any]:
        """How many session credentials this process holds — never which ones."""
        store = self.vault()
        stats = dict(store.stats) if store is not None else {"held": 0, "set": 0, "forgotten": 0}
        stats["source"] = "memory" if store is not None else "environment-only"
        return stats

    def invalidate(self, name: str | None = None) -> list[str]:
        """Drop cached adapters so the next call rebuilds them.

        A credential is read when an adapter is *constructed*, not when it is
        used, so storing a key has to evict whatever instance already exists —
        otherwise "I pasted a key and it still says unauthorized" is the bug the
        operator gets to debug at 2 a.m.  Called with no argument it clears the
        whole cache, which is what a settings write does.
        """
        self._health = None
        if name is None:
            dropped = sorted(self._providers)
            self._providers.clear()
            return dropped
        key = str(name).lower()
        return [key] if self._providers.pop(key, None) is not None else []


    def catalogue(self) -> list[dict[str, Any]]:
        """Every provider this build knows about, and whether it is usable.

        The Settings tab has to answer two questions an operator actually asks —
        *which reasoner is live* and *what would happen if I switched* — and it
        has to answer them without the browser ever holding a credential.  So
        this returns the provider roster with:
          * `key_required` / `key_present` — a boolean, never the key itself;
          * `env` — the environment variable *names* that supply it, so the UI
            can tell an operator exactly what to set;
          * `kind` — offline / local / cloud, decided by the effective endpoint
            (loopback addresses are local even when the provider speaks the
            OpenAI protocol), which is what decides whether a key is needed and
            whether a request leaves the machine.

        Nothing here is secret: names and booleans only.  The key material never
        leaves `Settings.api_key()`.
        """
        providers_cfg = self.cfg.get("providers", {}) or {}
        # offline and bedrock are always offered; the openai-compatible family is
        # whatever the config declares (groq, ollama, openai, …).
        names = ["offline", "bedrock", *providers_cfg.keys()]
        out: list[dict[str, Any]] = []
        for name in dict.fromkeys(str(n).lower() for n in names):
            entry: dict[str, Any] = {
                "name": name,
                "kind": "offline" if name == "offline" else "cloud" if name in CLOUD_PROVIDERS else "local",
                "active": name == self.provider_name,
                "in_chain": name in self.fallback_chain,
                "key_required": name in CLOUD_PROVIDERS,
                "env": list(PROVIDER_ENV.get(name, ())),
            }
            pcfg = dict(providers_cfg.get(name) or {})
            if name == "bedrock":
                entry["model"] = str(self.cfg.get("model", ""))
                entry["region"] = str(pcfg.get("region") or self.cfg.get("region", "") or "")
                entry["kind"] = "cloud"
            elif name == "offline":
                entry["model"] = "deterministic-heuristic"
            else:
                entry["model"] = str(pcfg.get("model", ""))
                base = str(pcfg.get("base_url", ""))
                if base:
                    entry["base_url"] = base
                    if _is_loopback(base):
                        entry["kind"] = "local"
                        entry["key_required"] = False
            # The picker's suggestion set, published so the Settings tab owns no
            # model list of its own.
            entry["models"] = list(PROVIDER_MODELS.get(name, ()))
            if entry["model"] and entry["model"] not in entry["models"]:
                # An operator may have pointed the config at something newer than
                # this build knows about; show it rather than silently dropping it.
                entry["models"].insert(0, entry["model"])
            if entry["key_required"]:
                try:
                    entry["key_present"] = bool(self.settings.api_key(name)) if self.settings else False
                    # *Where* it came from matters operationally: an environment key
                    # survives a restart, a session key does not.  A word, never a value.
                    entry["key_source"] = (
                        self.settings.api_key_source(name) if self.settings else None
                    )
                except Exception:  # noqa: BLE001 — a missing key must not 500 the panel
                    entry["key_present"] = False
                    entry["key_source"] = None
            else:
                entry["key_present"] = None      # nothing to hold
                entry["key_source"] = None
            out.append(entry)
        return out

    def info(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "active": self.active_provider_name,
            "model": self.active_provider().model,
            "is_llm": self.is_llm,
            "fallback_chain": self.fallback_chain,
            "rps": self.cfg.get("requests_per_second", 1.0),
            "max_retries": self.max_retries,
            "budget": self.budget.to_dict(),
            "stats": self.stats,
        }


__all__ = ["LLMRouter", "build_provider", "key_for", "CLOUD_PROVIDERS", "PROVIDER_ENV", "PROVIDER_MODELS"]
