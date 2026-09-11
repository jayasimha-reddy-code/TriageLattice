"""ThreatIntelEnricher (Agent 2) — deterministic, no LLM.

Extracts indicators of compromise from an incident, consults the SQLite cache
first, then live providers, then the offline seed.  Results are merged into a
single per-indicator verdict with a bounded, consistent schema.

Two design decisions worth calling out:

1. **External indicators only.**  Internal RFC1918 addresses are never sent to
   a third party.  Sending your own topology to a reputation API is a
   data-leakage bug, and it also produces garbage results.
2. **Bounded fan-out.**  ``max_iocs_per_incident`` caps external calls, so a
   scanning campaign touching 200 hosts cannot blow the rate limit.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from typing import Any

import triagelattice.intel.offline_source as offline_source
from triagelattice.intel.cache import IntelCache
from triagelattice.intel.providers import BaseProvider, ProviderError
from triagelattice.schemas import Incident, NormalizedAlert, coerce_float

log = logging.getLogger("sf.intel.enricher")


def is_internal(ip: str, private_ok: bool = True) -> bool:
    """Return True when an address is private or reserved and must not leave the network.

        Args:
            ip: The address to test.
            private_ok: When True, private ranges count as internal rather than as an error.

        Returns:
            True for RFC 1918, loopback, link-local and reserved ranges."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not private_ok:
        return addr.is_private or addr.is_loopback or addr.is_link_local
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


class ThreatIntelEnricher:
    """Agent 2 — deterministic enrichment."""

    name = "ThreatIntelEnricher"

    def __init__(
        self,
        cache: IntelCache,
        providers: list[BaseProvider] | None = None,
        config: dict | None = None,
        event_sink=None,
    ):
        cfg = config or {}
        self.cache = cache
        self.providers = providers or []
        self.enabled = bool(cfg.get("enabled", True))
        self.max_iocs = int(cfg.get("max_iocs_per_incident", 6))
        self.timeout = float(cfg.get("timeout_seconds", 8))
        self.event_sink = event_sink
        self.stats = {"lookups": 0, "cache_hits": 0, "provider_calls": 0, "errors": 0}

    # Indicator extraction
    def extract_indicators(self, incident: Incident) -> list[tuple[str, str]]:
        """Return ordered, de-duplicated (indicator, kind) pairs."""
        found: dict[str, str] = {}
        alerts: list[NormalizedAlert] = incident.alerts or []

        # External parties get priority: internal addresses are never queried.
        for alert in alerts:
            for ip in (alert.src_ip, alert.dst_ip):
                if ip and not is_internal(ip) and ip not in found:
                    found[ip] = "ip"
        for alert in alerts:
            for token in (alert.signature_msg, alert.category):
                for word in str(token).split():
                    w = word.strip(".,;:()[]\"'")
                    if len(w) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in w):
                        found.setdefault(w.lower(), "hash")
        # Anchor host first when it is external, then stable order.
        items = list(found.items())
        items.sort(key=lambda kv: (kv[1] != "ip", kv[0]))
        return items[: self.max_iocs]

    # Enrichment
    async def enrich(self, incident: Incident) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False, "indicators": {}, "summary": "Threat intel disabled by config."}

        # Warm cache from incident external_intel if available, preventing duplicate API calls
        external_intel = getattr(incident, "external_intel", None) or {}
        ext_indicators = external_intel.get("indicators") or {}
        for ind, data in ext_indicators.items():
            if not is_internal(ind) and not self.cache.peek(ind):
                rep = data.get("reputation") if isinstance(data, dict) and "reputation" in data else data
                if isinstance(rep, dict) and rep.get("available"):
                    geo_info = (data.get("geo") or {}) if isinstance(data, dict) else {}
                    self.cache.put(ind, {
                        "indicator": ind,
                        "kind": "ip",
                        "provider": rep.get("provider") or "+".join(rep.get("providers") or ["external_intel"]),
                        "malicious": bool(rep.get("malicious")),
                        "score": coerce_float(rep.get("score"), 0.0),
                        "verdicts": rep.get("verdicts", {}),
                        "categories": rep.get("categories", []),
                        "country": geo_info.get("country"),
                        "isp": geo_info.get("isp"),
                        "asn": geo_info.get("asn"),
                    })

        indicators = self.extract_indicators(incident)
        results: dict[str, dict[str, Any]] = {}

        for indicator, kind in indicators:
            cached = self.cache.get(indicator)
            if cached is not None:
                self.stats["cache_hits"] += 1
                results[indicator] = cached
                continue
            self.stats["lookups"] += 1
            record = await self._lookup_uncached(indicator, kind)
            if record:
                self.cache.put(indicator, record)
                results[indicator] = record

        summary = self._summarise(results)
        geo_dict = incident.geo_summary() if hasattr(incident, "geo_summary") else {}
        kev_list = list(external_intel.get("kev") or [])

        enriched = {
            "enabled": True,
            "indicators": results,
            "summary": summary,
            "count": len(results),
            "malicious_count": sum(1 for r in results.values() if r.get("malicious")),
            "providers_used": sorted({r.get("provider", "") for r in results.values() if r.get("provider")}),
            "cache_stats": self.cache.stats,
            "geo": geo_dict,
            "kev": kev_list,
        }

        # Synchronize into incident.external_intel to standardize the data contract
        ext = dict(incident.external_intel or {})
        ext_inds = dict(ext.get("indicators") or {})
        for ind, rec in results.items():
            if ind not in ext_inds:
                ext_inds[ind] = {
                    "ip": ind,
                    "private": False,
                    "geo": {
                        "ip": ind,
                        "country": rec.get("country"),
                        "isp": rec.get("isp"),
                        "asn": rec.get("asn"),
                        "available": bool(rec.get("country") or rec.get("isp")),
                    },
                    "reputation": {
                        "ip": ind,
                        "available": True,
                        "provider": rec.get("provider"),
                        "score": rec.get("score", 0.0),
                        "malicious": rec.get("malicious", False),
                        "categories": rec.get("categories", []),
                    },
                    "available": True,
                }
        ext["indicators"] = ext_inds
        if kev_list and "kev" not in ext:
            ext["kev"] = kev_list
        incident.external_intel = ext

        if self.event_sink:
            self.event_sink("intel", "enriched", enriched)
        return enriched

    async def _lookup_uncached(self, indicator: str, kind: str) -> dict[str, Any] | None:
        merged: dict[str, Any] = {}
        verdicts: dict[str, str] = {}
        categories: set[str] = set()
        scores: list[float] = []
        providers_hit: list[str] = []

        for provider in self.providers:
            try:
                self.stats["provider_calls"] += 1
                result = await asyncio.wait_for(provider.lookup(indicator, kind), timeout=self.timeout + 2)
            except ProviderError as exc:
                log.info("provider %s rate-limited (%s) — falling back", provider.name, exc)
                continue
            except Exception as exc:  # noqa: BLE001
                self.stats["errors"] += 1
                log.debug("provider %s error: %s", provider.name, exc)
                continue
            if not result:
                continue
            providers_hit.append(provider.name)
            verdicts.update(result.get("verdicts", {}))
            categories.update(result.get("categories", []))
            if isinstance(result.get("score"), (int, float)):
                scores.append(float(result["score"]))
            for key in ("country", "asn", "as_owner", "isp", "domain", "usage_type", "note"):
                if result.get(key) and key not in merged:
                    merged[key] = result[key]

        if not providers_hit:
            # No live provider produced anything: use the deterministic seed so
            # the pipeline downstream still receives a usable verdict.
            seed = offline_source.lookup(indicator, kind)
            self.stats["provider_calls"] += 1
            return seed

        # Aggregate conservatively: the *maximum* provider score wins, because
        # one confident "malicious" should not be averaged away by a silent API.
        score = max(scores) if scores else 0.0
        return {
            "indicator": indicator,
            "kind": kind,
            "provider": "+".join(providers_hit),
            "malicious": score >= 50 or any("c2" in c or "malware" in c for c in categories),
            "score": round(score, 2),
            "verdicts": verdicts,
            "categories": sorted(categories)[:8],
            "sources": providers_hit,
            **merged,
        }

    @staticmethod
    def _summarise(results: dict[str, dict[str, Any]]) -> str:
        if not results:
            return "No external indicators required enrichment (internal-only traffic)."
        bad = [i for i, r in results.items() if r.get("malicious")]
        if bad:
            return (
                f"{len(bad)} of {len(results)} external indicators carry malicious reputation "
                f"({', '.join(bad[:3])}{'…' if len(bad) > 3 else ''})."
            )
        worst = max(results.values(), key=lambda r: coerce_float(r.get("score"), 0.0))
        return (
            f"All {len(results)} external indicators are currently clean; highest reputation "
            f"risk is {worst['indicator']} at {coerce_float(worst.get('score'), 0.0):.0f}/100."
        )


__all__ = ["ThreatIntelEnricher", "is_internal"]
