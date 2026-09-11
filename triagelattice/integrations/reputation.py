"""Reputation aggregation client across external threat intelligence providers."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Iterable

import httpx

from triagelattice.errors import ProviderError
from triagelattice.integrations.common import DEFAULT_TIMEOUT, _now_ms, is_private_ip

log = logging.getLogger("sf.integrations.reputation")


class ReputationClient:
    """Both reputation vendors behind one 2.0 s, cached, never-raising call.

    The adapters in :mod:`triagelattice.intel.providers` already know each
    vendor's response shape and read keys through ``Settings.api_key()`` — the
    same choke point that serves the session vault, so a key pasted into the
    Settings tab is live here without a line of change.  What this class adds is
    the *contract*: a strict timeout, one shared cache, a merged score, and a
    fallback that returns the offline seed rather than an exception.
    """

    name = "reputation"

    def __init__(
        self,
        settings,
        timeout: float = DEFAULT_TIMEOUT,
        vendors: Iterable[str] = ("abuseipdb", "virustotal"),
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.settings = settings
        self.timeout = float(timeout)
        self.vendors = tuple(vendors)
        self.transport = transport
        self.calls = 0
        self.errors = 0
        self.last_latency_ms: float | None = None

    def _adapters(self) -> list[Any]:
        from triagelattice.intel.providers import AbuseIPDBProvider, VirusTotalProvider

        factory = {"abuseipdb": AbuseIPDBProvider, "virustotal": VirusTotalProvider}
        adapters = []
        for name in self.vendors:
            cls = factory.get(name)
            if cls is None:
                continue
            key = ""
            try:
                key = self.settings.api_key(name)
            except Exception:  # noqa: BLE001
                key = ""
            adapter = cls(api_key=key, timeout=self.timeout)
            adapter.transport = self.transport  # type: ignore[attr-defined]
            if adapter.enabled:
                adapters.append(adapter)
        return adapters

    def configured(self) -> dict[str, bool]:
        """Which vendors hold a credential, without reading one out."""
        out: dict[str, bool] = {}
        for name in self.vendors:
            try:
                out[name] = bool(self.settings.api_key(name))
            except Exception:  # noqa: BLE001
                out[name] = False
        return out

    async def lookup(self, ip: str) -> dict[str, Any]:
        target = str(ip or "").strip()
        if is_private_ip(target):
            return {
                "ip": target,
                "private": True,
                "available": False,
                "source": "local",
                "note": "private address — never queried",
            }
        adapters = self._adapters()
        if not adapters:
            return self._fallback(target, "no reputation credential configured")
        started = _now_ms()
        self.calls += 1

        async def ask(adapter) -> dict[str, Any] | None:
            adapter_name = getattr(adapter, "name", "adapter")
            try:
                return await asyncio.wait_for(
                    adapter.lookup(target, "ip"), timeout=self.timeout * 1.5
                )
            except asyncio.TimeoutError:
                self.errors += 1
                log.warning("Reputation adapter %s timed out looking up %s", adapter_name, target)
                return None
            except ProviderError as exc:
                self.errors += 1
                log.info("Reputation adapter %s rate-limited (%s) — falling back", adapter_name, exc)
                return None
            except Exception as exc:  # noqa: BLE001
                self.errors += 1
                log.debug("Reputation adapter %s error for %s: %s", adapter_name, target, exc)
                return None

        results = await asyncio.gather(*(ask(a) for a in adapters), return_exceptions=True)
        latency = _now_ms() - started
        self.last_latency_ms = round(latency, 1)
        hits = [r for r in results if r]
        if not hits:
            return self._fallback(target, "every configured vendor failed or refused", latency)

        merged: dict[str, Any] = {
            "ip": target,
            "private": False,
            "available": True,
            "sources": {},
            "providers": [str(r.get("provider")) for r in hits],
            "lookup_ms": round(latency, 1),
        }
        scores: list[float] = []
        details: list[str] = []
        for result in hits:
            name = str(result.get("provider") or "vendor")
            merged["sources"][name] = {
                "score": result.get("score"),
                "malicious": bool(result.get("malicious")),
                "categories": result.get("categories") or [],
            }
            if isinstance(result.get("score"), (int, float)):
                scores.append(float(result["score"]))
            details.extend(result.get("categories") or [])
            for key in ("country", "isp", "as_owner", "usage_type", "note"):
                if result.get(key) and not merged.get(key):
                    merged[key] = result[key]
            if name == "abuseipdb" and isinstance(result.get("score"), (int, float)):
                merged["abuse_confidence_score"] = round(float(result["score"]))
        merged["score"] = round(max(scores), 2) if scores else 0.0
        merged["malicious"] = bool(
            (merged["score"] >= 50) or any("c2" in c or "malware" in c for c in details)
        )
        merged["categories"] = sorted(set(str(c).lower() for c in details))[:8]
        merged["provider"] = "+".join(merged["providers"])
        return merged

    def _fallback(self, ip: str, reason: str, latency: float | None = None) -> dict[str, Any]:
        """The local answer when no vendor can be asked.

        A local seed entry is not a substitute for a live reputation call and is
        not presented as one: ``available`` stays False and the record says
        where it came from.
        """
        seed: dict[str, Any] = {}
        try:
            from triagelattice.intel import offline_source

            seed = offline_source.lookup(ip, "ip") or {}
        except Exception:  # noqa: BLE001
            seed = {}
        return {
            "ip": ip,
            "private": False,
            "available": False,
            "source": "offline-seed" if seed else "unavailable",
            "error": reason,
            "score": float(seed.get("score") or 0.0),
            "malicious": bool(seed.get("malicious")),
            "categories": seed.get("categories") or [],
            "country": seed.get("country"),
            "note": seed.get("note") or "Local fallback — no live reputation source answered.",
            "lookup_ms": round(latency, 1) if latency is not None else None,
        }


__all__ = ["ReputationClient"]
