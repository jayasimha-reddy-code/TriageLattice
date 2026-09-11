"""Geolocation client for public IP addresses via ip-api.com."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from triagelattice.integrations.common import DEFAULT_TIMEOUT, _USER_AGENT, _now_ms, is_private_ip


class GeoIPClient:
    """Country, city, ISP, ASN and coordinates for a public address.

    No credential: ip-api's free endpoint is open and rate-limited to 45
    requests per minute from one source.  The cache is what keeps a scanning
    campaign inside that budget — the second incident from the same address is
    a dictionary lookup.

    The free endpoint is HTTP, not HTTPS.  That is the vendor's choice, not
    this module's, and it is stated in the docs rather than hidden: the address
    being queried is hostile, but the query is still visible in transit.
    """

    name = "ip-api"
    BASE = "http://ip-api.com/json"
    FIELDS = (
        "status,message,country,countryCode,regionName,city,isp,org,"
        "as,asname,lat,lon,timezone,query"
    )

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, transport: httpx.AsyncBaseTransport | None = None):
        self.timeout = float(timeout)
        self.transport = transport
        self.calls = 0
        self.errors = 0
        self.last_latency_ms: float | None = None

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
            transport=self.transport,
        )

    async def lookup(self, ip: str) -> dict[str, Any]:
        """Return a geo record.  Never raises; ``available`` says what happened."""
        target = str(ip or "").strip()
        if not target:
            return self._unavailable(target, "no address supplied")
        if is_private_ip(target):
            return {
                "ip": target,
                "private": True,
                "available": False,
                "source": "local",
                "note": "RFC1918/loopback — a private address is never sent to a third party.",
            }
        started = _now_ms()
        self.calls += 1
        try:
            async with self._client() as client:
                resp = await asyncio.wait_for(
                    client.get(f"{self.BASE}/{target}", params={"fields": self.FIELDS}),
                    timeout=self.timeout * 1.5,
                )
            latency = _now_ms() - started
            self.last_latency_ms = round(latency, 1)
            if resp.status_code == 429:
                return self._unavailable(target, "rate limited by ip-api (45 req/min)", latency)
            if resp.status_code >= 400:
                return self._unavailable(target, f"HTTP {resp.status_code} from ip-api", latency)
            data = resp.json()
        except asyncio.TimeoutError:
            self.errors += 1
            return self._unavailable(target, f"timeout after {self.timeout:.1f}s")
        except Exception as exc:  # noqa: BLE001 — an enrichment never propagates
            self.errors += 1
            return self._unavailable(target, f"{type(exc).__name__}: {exc}"[:160])
        if str(data.get("status") or "").lower() == "fail":
            return self._unavailable(target, str(data.get("message") or "ip-api refused the query"))
        as_field = str(data.get("as") or "")
        return {
            "ip": target,
            "private": False,
            "available": True,
            "source": "ip-api.com",
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": as_field.split()[0] if as_field else None,
            "as_name": data.get("asname"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "timezone": data.get("timezone"),
            "lookup_ms": round(latency, 1),
        }

    @staticmethod
    def _unavailable(ip: str, reason: str, latency: float | None = None) -> dict[str, Any]:
        return {
            "ip": ip,
            "private": False,
            "available": False,
            "source": "unavailable",
            "error": reason,
            "lookup_ms": round(latency, 1) if latency is not None else None,
        }


__all__ = ["GeoIPClient"]
