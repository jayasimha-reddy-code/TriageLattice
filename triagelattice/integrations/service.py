"""The unified front door for external integrations: GeoIP, KEV, reputation, and webhooks."""

from __future__ import annotations

import asyncio
from pathlib import Path
import time
from typing import Any, Iterable

import httpx

from triagelattice.integrations.cache import TTLCache
from triagelattice.integrations.common import (
    DEFAULT_TIMEOUT,
    DEFAULT_TTL_SECONDS,
    KEV_TTL_SECONDS,
    MISS_TTL_SECONDS,
    STATUS_TTL_SECONDS,
    _now_ms,
    is_private_ip,
    validate_webhook_url,
)
from triagelattice.integrations.geo import GeoIPClient
from triagelattice.integrations.kev import KevCatalog
from triagelattice.integrations.reputation import ReputationClient
from triagelattice.integrations.webhooks import WebhookNotifier


class ExternalIntelService:
    """Everything the pipeline and the Settings tab need from the outside world.

    One instance lives on the pipeline.  It owns the four clients, the shared
    TTL cache, the config and the status snapshot; callers get dictionaries that
    always answer the question they asked and never raise.
    """

    name = "external-integrations"

    def __init__(
        self,
        settings,
        config: dict[str, Any] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        intel_cache: Any | None = None,
        enricher: Any | None = None,
    ):
        cfg = dict(config or {})
        self.settings = settings
        self.cfg = cfg
        self.transport = transport
        self.intel_cache = intel_cache
        self.enricher = enricher
        self.enabled = bool(cfg.get("enabled", True))
        # The ceiling is an invariant, not a default.  `integrations.timeout_seconds`
        # may tighten it — a deployment on a slow link can ask for 0.5 s — but a
        # config file cannot raise it, because the whole budget argument ("triage
        # stays under five seconds") rests on every vendor call being bounded by
        # two.  The clamp is reported: `settings_snapshot()["timeout_seconds"]` is
        # the value the clients were actually built with.
        requested = float(cfg.get("timeout_seconds", DEFAULT_TIMEOUT))
        self.timeout = min(requested, DEFAULT_TIMEOUT)
        self.max_ips = int(cfg.get("max_ips_per_incident", 4))
        geo_cfg = cfg.get("geolocation") or {}
        self.geo_enabled = bool(geo_cfg.get("enabled", True))
        kev_cfg = cfg.get("kev") or {}
        self.elevate_on_kev = bool(kev_cfg.get("elevate_severity", True))
        self.ping_ip = str(cfg.get("ping_ip") or "1.1.1.1")
        self.status_ttl = float(cfg.get("status_ttl_seconds", STATUS_TTL_SECONDS))

        self.cache = TTLCache(
            ttl_seconds=float(cfg.get("cache_ttl_seconds", DEFAULT_TTL_SECONDS)),
            max_entries=int(cfg.get("cache_max_entries", 1024)),
        )
        self.geo = GeoIPClient(timeout=self.timeout, transport=transport)
        self.reputation = ReputationClient(
            settings,
            timeout=self.timeout,
            vendors=tuple(cfg.get("reputation_providers") or ("abuseipdb", "virustotal")),
            transport=transport,
        )
        mirror = cfg.get("kev", {}).get("mirror_path", "data/cisa_kev.json")
        self.kev = KevCatalog(
            timeout=float(kev_cfg.get("timeout_seconds", 20.0)),
            ttl_seconds=float(kev_cfg.get("ttl_seconds", KEV_TTL_SECONDS)),
            mirror_path=self._resolve_mirror(mirror),
            transport=transport,
            url=kev_cfg.get("url"),
        )
        self.webhook = WebhookNotifier(
            url_getter=self.webhook_url, timeout=self.timeout, transport=transport
        )
        self._status: dict[str, Any] | None = None
        self._status_at: float = 0.0
        self.stats = {
            "incidents_enriched": 0,
            "indicators_enriched": 0,
            # A *match* count, not an elevation count: whether a match raises
            # the severity is the pipeline's decision (`_apply_kev_elevation`),
            # it is counted there, and it is on the audit chain.  This panel's
            # row used to call this number "elevations" and disagree with
            # /api/metrics about the same incident by one.
            "kev_matches": 0,
            "webhooks_sent": 0,
            "webhooks_failed": 0,
            "degraded": 0,
        }

    # -- configuration ------------------------------------------------------ #

    def _resolve_mirror(self, mirror: str | Path | None) -> Path | None:
        """Absolute, or relative to the deployment root — never CWD-dependent.

        `Settings.path()` expects a dotted *config key*, and this is a value, so
        the same rule (relative means "under the project root") is applied here
        in three lines rather than by inventing a path the process happens to be
        started from.
        """
        if not mirror:
            return None
        path = Path(str(mirror))
        if path.is_absolute():
            return path
        root = getattr(self.settings, "root", None) or Path.cwd()
        return Path(root) / path

    def webhook_url(self) -> str:
        """Vault → environment → config, the same order every other secret uses.

        ``api_key("webhook")`` is not a provider name; it is the project's one
        credential choke point, and a Slack webhook URL *is* a bearer
        credential — anyone holding it can post to that channel.
        """
        try:
            value = self.settings.api_key("webhook") if self.settings is not None else ""
        except Exception:  # noqa: BLE001
            value = ""
        return str(value or self.cfg.get("webhook_url") or "").strip()

    def webhook_kind(self) -> str:
        return WebhookNotifier.kind(self.webhook_url())

    def settings_snapshot(self) -> dict[str, Any]:
        """Configuration, as the panel should see it — never the secret itself."""
        url = self.webhook_url()
        return {
            "enabled": self.enabled,
            "geolocation": {
                "enabled": self.geo_enabled,
                "provider": self.geo.name,
                "endpoint": self.geo.BASE,
                "transport": "http",
                "requires_key": False,
            },
            "kev": {
                "enabled": True,
                "url": self.kev.url,
                "elevate_severity": self.elevate_on_kev,
                "entries": self.kev.count,
                "catalog_version": self.kev.catalog_version,
                "loaded": self.kev.loaded,
                "source": self.kev.source,
            },
            "reputation": {
                "configured": self.reputation.configured(),
                "providers": list(self.reputation.vendors),
                "endpoints": {
                    "abuseipdb": "https://api.abuseipdb.com/api/v2",
                    "virustotal": "https://www.virustotal.com/api/v3",
                },
            },
            "webhook": {
                "configured": bool(url),
                "kind": self.webhook_kind(),
                "host": self._redact(url),
                "tested_at": (self.webhook.last or {}).get("at"),
                "last_ok": (self.webhook.last or {}).get("ok"),
            },
            "timeout_seconds": self.timeout,
            "cache_ttl_seconds": self.cache.ttl,
            "max_ips_per_incident": self.max_ips,
        }

    @staticmethod
    def _redact(url: str) -> str | None:
        """A webhook URL is a credential: publish its host, never its path."""
        if not url:
            return None
        try:
            host = httpx.URL(url).host
        except Exception:  # noqa: BLE001
            return "configured"
        return f"{host}/…" if host else "configured"

    def apply_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and apply a Settings-tab change.  Raises ValueError on junk."""
        changed: list[str] = []
        if "geolocation_enabled" in payload:
            wanted = bool(payload["geolocation_enabled"])
            if wanted != self.geo_enabled:
                self.geo_enabled = wanted
                changed.append("geolocation")
        if "webhook_url" in payload:
            url = str(payload.get("webhook_url") or "").strip()
            if url:
                # Raises ValueError on a non-http(s) scheme, a missing host, or
                # a host inside this network.  The check runs on *save*, so
                # the delivery path never has to discover it.
                url = validate_webhook_url(url)
                if WebhookNotifier.kind(url) == "none":
                    raise ValueError("webhook_url is not a URL this integration can post to")
            vault = getattr(self.settings, "credentials", None) if self.settings else None
            if url and vault is not None:
                vault.put("webhook", url)
                changed.append("webhook_url")
            elif url:
                self.cfg["webhook_url"] = url
                changed.append("webhook_url")
            elif vault is not None and vault.forget("webhook"):
                changed.append("webhook_url_cleared")
        for name in self.reputation.vendors:
            key_field = f"{name}_api_key"
            if key_field not in payload:
                continue
            supplied = str(payload.get(key_field) or "").strip()
            vault = getattr(self.settings, "credentials", None) if self.settings else None
            if not supplied:
                if vault is not None and vault.forget(name):
                    changed.append(f"{key_field}_cleared")
                continue
            if len(supplied) > 512:
                raise ValueError(f"{key_field} is implausibly long")
            if vault is None:
                raise ValueError("no credential store is attached to this deployment")
            vault.put(name, supplied)
            changed.append(key_field)
        if not changed:
            raise ValueError(
                "nothing to change: send geolocation_enabled, webhook_url, "
                "abuseipdb_api_key or virustotal_api_key"
            )
        return {"changed": changed, **self.settings_snapshot()}

    # -- enrichment --------------------------------------------------------- #

    def geo_cached(self, ip: str) -> dict[str, Any] | None:
        """Cache-only geo.  The graph snapshot runs on a poll and must not dial."""
        record = self.cache.get(f"geo:{ip}")
        return record if isinstance(record, dict) and record.get("available") else None

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        """Geo + reputation for one address, both cached, both bounded."""
        target = str(ip or "").strip()
        if not target or is_private_ip(target):
            # An internal address is never dialed.  "Unavailable" is the right
            # answer for a public address nobody would answer for; for RFC1918 it
            # is the wrong one — nothing was asked, on purpose, and the drawer
            # should say exactly that.
            note = (
                "private or non-routable address — it is never sent to a third party"
                if target
                else "no address supplied"
            )
            return {
                "ip": target,
                "private": True,
                "geo": {"ip": target, "private": True, "available": False, "source": "local", "note": note},
                "reputation": {"ip": target, "private": True, "available": False, "source": "local", "note": note},
                "available": False,
            }
        started = _now_ms()
        geo_key, rep_key = f"geo:{target}", f"reputation:{target}"
        geo = self.cache.get(geo_key)
        reputation = self.cache.get(rep_key)
        if reputation is None and getattr(self, "intel_cache", None) is not None:
            cached_intel = self.intel_cache.get(target)
            if cached_intel:
                reputation = {
                    "ip": target,
                    "private": False,
                    "available": True,
                    "sources": {cached_intel.get("provider", "intel_cache"): cached_intel},
                    "providers": [cached_intel.get("provider", "intel_cache")],
                    "score": cached_intel.get("score", 0.0),
                    "malicious": bool(cached_intel.get("malicious", False)),
                    "categories": cached_intel.get("categories", []),
                    "cached": True,
                }
                self.cache.put(rep_key, reputation)
        tasks: list[Any] = []
        if geo is None and self.geo_enabled:
            tasks.append(self._fill(geo_key, self.geo.lookup(target)))
        if reputation is None:
            tasks.append(self._fill(rep_key, self.reputation.lookup(target)))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
            geo = geo if geo is not None else self.cache.get(geo_key)
            reputation = reputation if reputation is not None else self.cache.get(rep_key)
        geo = geo or {"ip": target, "available": False, "source": "disabled", "error": "geolocation is switched off"}
        reputation = reputation or {
            "ip": target,
            "available": False,
            "source": "unavailable",
            "error": "no reputation source answered",
        }
        self.stats["indicators_enriched"] += 1
        return self._compose(target, geo, reputation, started=started)

    def _compose(
        self, ip: str, geo: dict | None, reputation: dict | None, started: float | None = None
    ) -> dict[str, Any]:
        """One indicator record, whether it came off the wire or out of the cache."""
        geo = geo or {
            "ip": ip,
            "available": False,
            "source": "disabled" if not self.geo_enabled else "unavailable",
            "error": "geolocation is switched off" if not self.geo_enabled else "not looked up yet",
        }
        reputation = reputation or {
            "ip": ip,
            "available": False,
            "source": "unavailable",
            "error": "no reputation source answered",
        }
        return {
            "ip": ip,
            "private": False,
            "geo": geo,
            "reputation": reputation,
            "available": bool(geo.get("available") or reputation.get("available")),
            "lookup_ms": round(_now_ms() - started, 1) if started is not None else None,
        }

    def cached_indicator(self, ip: str) -> dict[str, Any] | None:
        """What is already known about an address, or ``None``.  Never dials.

        The write path uses this so an incident that is re-published keeps the
        badge it has already earned, instead of losing it to a fresh object with
        an empty enrichment slot.
        """
        target = str(ip or "").strip()
        if not target or is_private_ip(target):
            return None
        geo = self.cache.peek(f"geo:{target}")
        reputation = self.cache.peek(f"reputation:{target}")
        if geo is None and reputation is None:
            return None
        return self._compose(target, geo, reputation)

    async def _fill(self, key: str, coro) -> None:
        try:
            value = await coro
        except Exception as exc:  # noqa: BLE001 — belt and braces; clients do not raise
            value = {"available": False, "source": "unavailable", "error": f"{type(exc).__name__}: {exc}"[:160]}
        if isinstance(value, dict):
            # A hit is good for an hour; a miss is good for a minute.  Caching a
            # 429 for the full hour would turn one rate-limit into sixty minutes
            # of self-inflicted blindness.
            self.cache.put(key, value, ttl=None if value.get("available") else MISS_TTL_SECONDS)
            if key.startswith("reputation:") and getattr(self, "intel_cache", None) is not None and value.get("available"):
                target_ip = key.split(":", 1)[1]
                try:
                    self.intel_cache.put(target_ip, value)
                except Exception:  # noqa: BLE001
                    pass

    def external_indicators(self, incident) -> list[str]:
        """The external addresses in an incident, in the order they appear."""
        out: list[str] = []
        for alert in list(getattr(incident, "alerts", None) or []):
            for ip in (getattr(alert, "src_ip", None), getattr(alert, "dst_ip", None)):
                if ip and ip not in out and not is_private_ip(ip):
                    out.append(str(ip))
        return out[: self.max_ips]

    def kev_matches(self, text: str) -> list[dict[str, Any]]:
        """KEV hits for one string.  Synchronous on purpose: cache lookup only."""
        return self.kev.match_texts([text])

    def kev_matches_for_incident(self, incident) -> list[dict[str, Any]]:
        """KEV hits across an incident's signatures and categories."""
        return self.kev_matches_in(self.indicator_texts(incident))

    @staticmethod
    def indicator_texts(incident) -> list[str]:
        """Every string worth matching against the KEV catalogue.

        Suricata puts the payload in two places — the signature message and the
        classification category — and an exploit name in either one is the tell.
        """
        texts: list[str] = []
        for alert in list(getattr(incident, "alerts", None) or []):
            for attr in ("signature_msg", "category"):
                value = getattr(alert, attr, None)
                if value:
                    texts.append(str(value))
        return texts

    def kev_matches_in(self, texts: Iterable[str]) -> list[dict[str, Any]]:
        """KEV hits across a list of strings; empty while the catalogue is unloaded."""
        if not self.kev.loaded:
            return []
        material = [t for t in texts if t]
        return self.kev.match_texts(material) if material else []

    async def enrich_incident(self, incident, event_sink=None) -> dict[str, Any]:
        """The whole enrichment for one incident, inside a hard latency budget."""
        return await self.enrich_addresses(
            self.external_indicators(incident),
            texts=self.indicator_texts(incident),
            event_sink=event_sink,
        )

    async def enrich_addresses(
        self, indicators: Iterable[str], texts: Iterable[str] = (), event_sink=None
    ) -> dict[str, Any]:
        """Geo + reputation for addresses, plus KEV hits for strings.

        Split out from :meth:`enrich_incident` because the write path needs to
        enrich addresses it has *already* extracted — notably for an incident the
        swarm declined to triage, where there is no reason for the absence of a
        model call to also mean the absence of a country.
        """
        if not self.enabled:
            return {"enabled": False, "reason": "external integrations are switched off"}
        started = _now_ms()
        indicators = [str(i) for i in dict.fromkeys(str(i) for i in indicators if i)][: self.max_ips]
        results: dict[str, Any] = {}
        if indicators:
            gathered = await asyncio.gather(
                *(self.enrich_ip(ip) for ip in indicators), return_exceptions=True
            )
            for ip, value in zip(indicators, gathered):
                if isinstance(value, dict):
                    results[ip] = value
        kev_hits = self.kev_matches_in(texts)
        degraded = any(
            not (v.get("geo", {}).get("available") or v.get("reputation", {}).get("available"))
            for v in results.values()
        ) or (bool(indicators) and not self.kev.loaded)
        payload = {
            "enabled": True,
            "generated_at": time.time(),
            "indicators": results,
            "kev": kev_hits,
            "kev_catalog_version": self.kev.catalog_version,
            "indicators_considered": len(indicators),
            "latency_ms": round(_now_ms() - started, 1),
            "degraded": degraded,
            "sources": {
                "geolocation": self.geo.name if self.geo_enabled else "disabled",
                "reputation": self.reputation.configured(),
                "kev": self.kev.source,
            },
        }
        self.stats["incidents_enriched"] += 1
        if degraded:
            self.stats["degraded"] += 1
        if kev_hits:
            self.stats["kev_matches"] += 1
        if event_sink:
            # The bus channel vocabulary is a closed set (SystemEvent.channel);
            # external integration *is* threat intel, and it rides the existing
            # `intel` channel rather than widening that Literal for one producer.
            event_sink("intel", "enriched", payload)
        return payload

    async def notify_escalation(self, escalation: dict[str, Any], incident=None) -> dict[str, Any]:
        """Fire the human-escalation webhook.  Never raises, never blocks triage."""
        if not self.enabled:
            return {"ok": False, "configured": False, "error": "integrations disabled"}
        record = await self.webhook.send(dict(escalation or {}))
        if record.get("ok"):
            self.stats["webhooks_sent"] += 1
        elif record.get("configured"):
            self.stats["webhooks_failed"] += 1
        return record

    # -- status ------------------------------------------------------------- #

    async def ping(self, force: bool = False) -> dict[str, Any]:
        """Probe every integration and describe it.  The status bar's source."""
        if not force and self._status and (time.time() - self._status_at) < self.status_ttl:
            return {**self._status, "cached": True}
        if not self.enabled:
            snapshot = {
                "enabled": False,
                "rows": [],
                "checked_at": time.time(),
                "cached": False,
                "note": "external integrations are switched off",
            }
            self._status, self._status_at = snapshot, time.time()
            return snapshot

        rows: list[dict[str, Any]] = []
        if self.geo_enabled:
            probe = await self.geo.lookup(self.ping_ip)
            row = {
                "name": self.geo.name,
                "label": "ip-api",
                "ok": bool(probe.get("available")),
                "detail": (
                    f"{probe.get('country_code') or probe.get('country') or '—'} · "
                    f"{probe.get('isp') or '—'}"
                    if probe.get("available")
                    else probe.get("error") or "unavailable"
                ),
            }
            rows.append({**row, "latency_ms": probe.get("lookup_ms")})
        else:
            rows.append({"name": self.geo.name, "label": "ip-api", "ok": False, "detail": "switched off", "latency_ms": None})

        kev_state = self.kev.snapshot()
        rows.append(
            {
                "name": self.kev.name,
                "label": "CISA KEV",
                "ok": bool(kev_state["loaded"]),
                "latency_ms": kev_state["latency_ms"] if self.kev.refreshes else None,
                "detail": (
                    f"{kev_state['entries']:,} entries · {kev_state['source']} · "
                    f"age {int(kev_state['age_seconds'] or 0)}s"
                    if kev_state["loaded"]
                    else (kev_state["error"] or "not loaded")
                ),
                "cached": bool(kev_state["loaded"]),
            }
        )

        configured = self.reputation.configured()
        for vendor in self.reputation.vendors:
            if not configured.get(vendor):
                rows.append(
                    {
                        "name": vendor,
                        "label": "AbuseIPDB" if vendor == "abuseipdb" else "VirusTotal",
                        "ok": False,
                        "latency_ms": None,
                        "detail": "no key configured",
                    }
                )
                continue
            probe = await self.reputation.lookup(self.ping_ip)
            rows.append(
                {
                    "name": vendor,
                    "label": "AbuseIPDB" if vendor == "abuseipdb" else "VirusTotal",
                    "ok": bool(probe.get("available")),
                    "latency_ms": probe.get("lookup_ms"),
                    "detail": (
                        f"score {probe.get('score')} · {probe.get('provider')}"
                        if probe.get("available")
                        else probe.get("error") or "unavailable"
                    ),
                }
            )

        url = self.webhook_url()
        last = self.webhook.last or {}
        rows.append(
            {
                "name": self.webhook.name,
                "label": "Webhook",
                # "Active" means configured *and* not known-broken.  A webhook is
                # only probed when an operator presses the button, because the
                # probe is a message in somebody's channel.
                "ok": bool(url) and last.get("ok", True),
                "latency_ms": last.get("latency_ms"),
                "detail": (
                    f"{self.webhook_kind()} · {self._redact(url)}"
                    + ("" if last.get("ok", True) else f" · last delivery failed: {last.get('error')}")
                    if url
                    else "not configured"
                ),
            }
        )
        snapshot = {
            "enabled": True,
            "rows": rows,
            "checked_at": time.time(),
            "cached": False,
            "ping_ip": self.ping_ip,
            "timeout_seconds": self.timeout,
        }
        self._status, self._status_at = snapshot, time.time()
        return snapshot

    def _idle_rows(self) -> list[dict[str, Any]]:
        """Rows composed from local state alone — no socket is opened.

        The bar is the first thing an operator reads on the Settings tab, and on a
        cold process it still has facts to state: whether geolocation is on,
        whether the KEV catalogue loaded, which credentials are held, and whether
        a webhook is configured.  Answering "nothing has been probed yet" with an
        empty bar threw all of that away and made a working panel look broken.
        The prompt's own example — `ip-api: 42ms | CISA KEV: Cached | Webhook:
        Active` — is written mostly in this register: a state, not a measurement.
        """
        rows: list[dict[str, Any]] = [
            {
                "name": self.geo.name,
                "label": "ip-api",
                "ok": bool(self.geo_enabled),
                "latency_ms": None,
                "cached": True,
                "detail": "geolocation on · ip-api.com, not probed this session"
                if self.geo_enabled
                else "switched off",
            }
        ]
        kev_state = self.kev.snapshot()
        rows.append(
            {
                "name": self.kev.name,
                "label": "CISA KEV",
                "ok": bool(kev_state["loaded"]),
                "latency_ms": None,
                "cached": True,
                "detail": (
                    f"{kev_state['entries']:,} entries · {kev_state['source']} · not probed this session"
                    if kev_state["loaded"]
                    else (kev_state["error"] or "not loaded")
                ),
            }
        )
        configured = self.reputation.configured()
        for vendor in self.reputation.vendors:
            rows.append(
                {
                    "name": vendor,
                    "label": "AbuseIPDB" if vendor == "abuseipdb" else "VirusTotal",
                    "ok": bool(configured.get(vendor)),
                    "latency_ms": None,
                    "cached": True,
                    "detail": "key held · not probed this session"
                    if configured.get(vendor)
                    else "no key configured",
                }
            )
        url = self.webhook_url()
        last = self.webhook.last or {}
        rows.append(
            {
                "name": self.webhook.name,
                "label": "Webhook",
                "ok": bool(url) and last.get("ok", True),
                "latency_ms": None,
                "cached": True,
                "detail": f"{self.webhook_kind()} · {self._redact(url)} · not tested this session"
                if url
                else "not configured",
            }
        )
        return rows

    def cached_status(self) -> dict[str, Any]:
        """The last snapshot, without dialling.  A GET must never write traffic."""
        if self._status is None:
            return {
                "enabled": self.enabled,
                "rows": self._idle_rows(),
                "checked_at": None,
                "cached": True,
                "note": "no probe has run yet — press Ping integrations to measure",
            }
        return {**self._status, "cached": True, "age_seconds": round(time.time() - self._status_at, 1)}

    def stats_snapshot(self) -> dict[str, Any]:
        return {
            **self.stats,
            "enabled": self.enabled,
            "geolocation_enabled": self.geo_enabled,
            "kev": self.kev.snapshot(),
            "cache": self.cache.stats(),
            "webhook": {
                "attempts": self.webhook.attempts,
                "delivered": self.webhook.delivered,
                "failed": self.webhook.failed,
                "last": self.webhook.last,
                "configured": bool(self.webhook_url()),
                "kind": self.webhook_kind(),
            },
            "geo_client": {"calls": self.geo.calls, "errors": self.geo.errors, "last_latency_ms": self.geo.last_latency_ms},
            "reputation_client": {
                "calls": self.reputation.calls,
                "errors": self.reputation.errors,
                "last_latency_ms": self.reputation.last_latency_ms,
            },
        }


__all__ = ["ExternalIntelService"]
