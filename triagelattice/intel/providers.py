"""Live threat-intelligence providers.

Each provider is a thin, dependency-free (httpx) adapter that normalises its
response into one shape::

    {
      "indicator": "45.155.205.233",
      "provider": "virustotal",
      "malicious": True,
      "score": 78.0,              # 0–100, comparable across providers
      "verdicts": {...},          # provider-native detail, kept for the trace
      "categories": [...],
      "country": "RU",
      "note": "..."
    }

Everything is defensive: a provider that times out, 404s, rate-limits or
returns an unexpected shape yields ``None`` and the enricher moves on.  Threat
intel is *enrichment*, never a dependency — the pipeline must complete even if
every external API is unreachable.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from triagelattice.errors import ProviderError
from triagelattice.schemas import coerce_float, coerce_int

log = logging.getLogger("sf.intel")

USER_AGENT = "TriageLattice/1.0 (academic micro-SOC; +https://example.invalid/triagelattice)"


class BaseProvider:
    """Shared HTTP plumbing for one threat-intel vendor: enablement, timeout and one client."""
    name = "base"
    requires_key = True

    def __init__(self, api_key: str = "", timeout: float = 8.0, transport=None):
        self.api_key = (api_key or "").strip()
        self.timeout = timeout
        #: Optional httpx transport.  The integration layer sets it so its
        #: 2.0 s, cached reputation calls can be exercised against a mock
        #: without a second HTTP implementation per vendor.
        self.transport = transport
        self.calls = 0
        self.errors = 0

    @property
    def enabled(self) -> bool:
        return bool(self.api_key) or not self.requires_key

    async def lookup(self, indicator: str, kind: str = "ip") -> dict[str, Any] | None:
        """Look up an indicator and return a normalized verdict dict, or None if not found/unavailable.

        Raises:
            ProviderError: Strictly for retryable conditions (e.g. HTTP 429 rate limits)
                so orchestrators can apply backoff or fallback.
        """
        raise NotImplementedError

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            transport=getattr(self, "transport", None),
        )


class VirusTotalProvider(BaseProvider):
    """Look an indicator up in VirusTotal and return the normalised verdict."""
    name = "virustotal"
    BASE = "https://www.virustotal.com/api/v3"

    async def lookup(self, indicator: str, kind: str = "ip") -> dict[str, Any] | None:
        if not self.enabled or kind != "ip":
            return None
        self.calls += 1
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.BASE}/ip_addresses/{indicator}",
                    headers={"x-apikey": self.api_key},
                )
                if resp.status_code == 429:
                    raise ProviderError("virustotal rate limit")
                if resp.status_code == 404:
                    return None
                resp.raise_for_status()
                data = resp.json().get("data", {})
        except ProviderError:
            raise
        except Exception as exc:
            self.errors += 1
            log.debug("virustotal lookup failed for %s: %s", indicator, exc)
            return None

        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        score = round(min(100.0, malicious / total * 100 * 1.6), 2)
        return {
            "indicator": indicator,
            "kind": "ip",
            "provider": self.name,
            "malicious": malicious >= 2,
            "score": score,
            "verdicts": {self.name: f"{malicious}/{total} engines"},
            "categories": list(attrs.get("tags", []))[:8],
            "country": attrs.get("country"),
            "asn": attrs.get("asn"),
            "as_owner": attrs.get("as_owner"),
            "reputation": attrs.get("reputation"),
            "note": "VirusTotal aggregate engine verdicts.",
            "raw_ref": data.get("id"),
        }


class AbuseIPDBProvider(BaseProvider):
    """Look an address up in AbuseIPDB and return the normalised verdict."""
    name = "abuseipdb"
    BASE = "https://api.abuseipdb.com/api/v2"

    async def lookup(self, indicator: str, kind: str = "ip") -> dict[str, Any] | None:
        if not self.enabled or kind != "ip":
            return None
        self.calls += 1
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.BASE}/check",
                    params={"ipAddress": indicator, "maxAgeInDays": 90, "verbose": "true"},
                    headers={"Key": self.api_key, "Accept": "application/json"},
                )
                if resp.status_code == 429:
                    raise ProviderError("abuseipdb rate limit")
                if resp.status_code == 404:
                    return None
                resp.raise_for_status()
                data = resp.json().get("data", {})
        except ProviderError:
            raise
        except Exception as exc:
            self.errors += 1
            log.debug("abuseipdb lookup failed for %s: %s", indicator, exc)
            return None

        # Not `float(x or 0)`: a provider that answered `"score": "high"`
        # (or a NaN) raised ValueError *outside* the try/except above, so a
        # malformed third-party response turned into a 500 in the enrichment
        # path.  An unreadable score is treated as "no score" - a provider
        # that cannot be understood is not a source of accusations.
        confidence = coerce_float(data.get("abuseConfidenceScore"), 0.0)
        reports = coerce_int(data.get("totalReports"), 0)
        return {
            "indicator": indicator,
            "kind": "ip",
            "provider": self.name,
            "malicious": confidence >= 50,
            "score": round(confidence, 2),
            "verdicts": {self.name: f"{confidence:.0f}% confidence, {reports} reports"},
            "categories": [
                c.get("title", "") for c in (data.get("reports") or [])[:5] if isinstance(c, dict)
            ],
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "last_reported": data.get("lastReportedAt"),
            "note": "AbuseIPDB crowd-sourced abuse confidence.",
        }


class OTXProvider(BaseProvider):
    """Look an indicator up in AlienVault OTX and return the normalised verdict."""
    name = "otx"
    BASE = "https://otx.alienvault.com/api/v1"

    async def lookup(self, indicator: str, kind: str = "ip") -> dict[str, Any] | None:
        if not self.enabled or kind != "ip":
            return None
        self.calls += 1
        try:
            headers = {"X-OTX-API-KEY": self.api_key} if self.api_key else {}
            async with self._client() as client:
                resp = await client.get(
                    f"{self.BASE}/indicators/IPv4/{indicator}/general", headers=headers
                )
                if resp.status_code == 429:
                    raise ProviderError("otx rate limit")
                if resp.status_code == 404:
                    return None
                resp.raise_for_status()
                data = resp.json()
        except ProviderError:
            raise
        except Exception as exc:
            self.errors += 1
            log.debug("otx lookup failed for %s: %s", indicator, exc)
            return None

        pulses = data.get("pulse_info", {}).get("pulses", []) or []
        count = len(pulses)
        tags: list[str] = []
        for pulse in pulses[:6]:
            tags.extend(pulse.get("tags", [])[:4])
        score = round(min(100.0, 35.0 + count * 12.0), 2) if count else 0.0
        return {
            "indicator": indicator,
            "kind": "ip",
            "provider": self.name,
            "malicious": count >= 2,
            "score": score,
            "verdicts": {self.name: f"{count} pulses"},
            "categories": sorted(set(t.lower() for t in tags))[:8],
            "country": data.get("country_name"),
            "asn": data.get("asn"),
            "note": "AlienVault OTX community pulses.",
        }


def build_providers(config: dict[str, Any], settings) -> list[BaseProvider]:
    """Instantiate the enabled live providers in configuration order."""
    wanted = [p.lower() for p in config.get("providers", [])]
    timeout = float(config.get("timeout_seconds", 8))
    factory = {
        "virustotal": VirusTotalProvider,
        "abuseipdb": AbuseIPDBProvider,
        "otx": OTXProvider,
    }
    providers: list[BaseProvider] = []
    for name, cls in factory.items():
        if name not in wanted:
            continue
        key = settings.api_key(name)
        provider = cls(api_key=key, timeout=timeout)
        if provider.enabled:
            providers.append(provider)
    return providers


__all__ = [
    "BaseProvider",
    "VirusTotalProvider",
    "AbuseIPDBProvider",
    "OTXProvider",
    "ProviderError",
    "build_providers",
]
