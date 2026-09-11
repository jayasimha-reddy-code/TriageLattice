"""Enrichment coordinator for SentinelPipeline: KEV elevation, background lookups, and cache sync."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from triagelattice.schemas import Incident, IncidentStatus, Severity

log = logging.getLogger("sf.pipeline.enrichment")


class EnrichmentCoordinator:
    """Coordinates threat intelligence, KEV elevation, and background enrichment for incidents."""

    def __init__(self, pipeline: Any):
        self.pipeline = pipeline

    def restore_enrichment(self, incident: Incident) -> bool:
        """Re-attach what is already known to a re-published incident."""
        service = getattr(self.pipeline, "integrations", None)
        if service is None or not service.enabled:
            return False
        if (incident.external_intel or {}).get("indicators"):
            return False
        previous: dict = {}
        try:
            row = self.pipeline.db.get_incident(incident.incident_id)
            previous = ((row or {}).get("data") or {}).get("external_intel") or {}
        except Exception:  # noqa: BLE001
            previous = {}
        restored = dict(previous.get("indicators") or {})
        for ip in service.external_indicators(incident):
            record = service.cached_indicator(ip)
            if record:
                restored[ip] = record
        if not restored and not previous:
            return False
        incident.external_intel = {**previous, "indicators": restored}
        return True

    def schedule_enrichment(self, incident: Incident) -> bool:
        """Enrich an incident in the background without waiting for the swarm."""
        p = self.pipeline
        service = getattr(p, "integrations", None)
        loop = p._loop
        if service is None or not service.enabled or loop is None or loop.is_closed():
            return False
        if (incident.external_intel or {}).get("indicators"):
            return False
        indicators = service.external_indicators(incident)
        if not indicators:
            return False
        incident_id = incident.incident_id
        if incident_id in p._enrich_tasks:
            return False
        p._enrich_tasks.add(incident_id)

        async def job() -> None:
            try:
                semaphore = p._enrich_semaphore or asyncio.Semaphore(1)
                async with semaphore:
                    payload = await service.enrich_addresses(
                        indicators, texts=service.indicator_texts(incident)
                    )
                if payload.get("enabled") is False:
                    return
                self.merge_enrichment(incident_id, payload)
            except Exception:  # noqa: BLE001
                log.debug("background enrichment failed for %s", incident_id, exc_info=True)
            finally:
                p._enrich_tasks.discard(incident_id)

        try:
            asyncio.run_coroutine_threadsafe(job(), loop)
        except RuntimeError:
            p._enrich_tasks.discard(incident_id)
            return False
        return True

    def merge_enrichment(self, incident_id: str, payload: dict) -> None:
        """Merge one enrichment into the stored incident, and publish notification."""
        p = self.pipeline
        row = p.db.get_incident(incident_id)
        if not row:
            return
        status = row.get("status") or IncidentStatus.NEW.value
        p.db.update_incident_status(incident_id, status, {"external_intel": payload})
        if not p.bus:
            return
        indicators = payload.get("indicators") or {}
        p.bus.publish(
            "incident",
            "enriched",
            {
                "incident_id": incident_id,
                "run_id": row.get("run_id"),
                "geo": {
                    ip: {
                        "country_code": (rec.get("geo") or {}).get("country_code"),
                        "country": (rec.get("geo") or {}).get("country"),
                        "isp": (rec.get("geo") or {}).get("isp"),
                    }
                    for ip, rec in indicators.items()
                    if (rec.get("geo") or {}).get("available")
                },
                "kev": list(payload.get("kev") or []),
                "degraded": bool(payload.get("degraded")),
                "latency_ms": payload.get("latency_ms"),
            },
        )

    def apply_kev_elevation(self, incident: Incident) -> list[dict]:
        """Promote an incident to CRITICAL when a signature names a KEV entry."""
        p = self.pipeline
        service = getattr(p, "integrations", None)
        if service is None or not service.enabled or not service.elevate_on_kev:
            return []
        try:
            hits = service.kev_matches_for_incident(incident)
        except Exception:  # noqa: BLE001
            log.debug("KEV match failed for %s", incident.incident_id, exc_info=True)
            return []
        if not hits:
            return []
        external = dict(incident.external_intel or {})
        external["kev"] = hits
        external["kev_catalog_version"] = service.kev.catalog_version
        incident.external_intel = external
        previous = incident.severity
        if service.elevate_on_kev and previous is not Severity.CRITICAL:
            incident.severity = Severity.CRITICAL
            p.counters["kev_elevations"] += 1
            cves = ", ".join(sorted({h["cve"] for h in hits}))
            p.audit.append(
                "severity_elevated",
                {
                    "incident_id": incident.incident_id,
                    "from": previous.value,
                    "to": Severity.CRITICAL.value,
                    "reason": "CISA KEV match",
                    "cves": sorted({h["cve"] for h in hits}),
                    "matched_via": sorted({h.get("matched_via") for h in hits}),
                },
                actor="system (external-intel)",
            )
            p.trace_buffer.append(
                {
                    "run_id": incident.run_id,
                    "incident_id": incident.incident_id,
                    "agent": "ExternalIntel",
                    "title": f"CISA KEV match — {cves}",
                    "detail": (
                        f"{incident.severity.value}: a signature names an actively exploited "
                        f"vulnerability ({cves}); severity {previous.value} → CRITICAL."
                    ),
                }
            )
            if p.bus:
                p.bus.publish(
                    "incident",
                    "severity_elevated",
                    {
                        "incident_id": incident.incident_id,
                        "run_id": incident.run_id,
                        "from": previous.value,
                        "to": Severity.CRITICAL.value,
                        "reason": "CISA KEV match",
                        "cves": sorted({h["cve"] for h in hits}),
                    },
                )
        return hits

    async def enrich_with_integrations(self, incident: Incident) -> dict:
        """Geolocation + reputation for the incident's external addresses."""
        p = self.pipeline
        service = getattr(p, "integrations", None)
        if service is None or not service.enabled:
            return {}
        try:
            enrichment = await asyncio.wait_for(
                service.enrich_incident(incident, event_sink=p._on_event),
                timeout=max(3.0, service.timeout * 2 + 0.5),
            )
        except Exception:  # noqa: BLE001
            log.info("integration enrichment failed for %s", incident.incident_id, exc_info=True)
            return {}
        if not enrichment.get("enabled"):
            return {}
        merged = {**(incident.external_intel or {}), **enrichment}
        if (incident.external_intel or {}).get("kev") and not enrichment.get("kev"):
            merged["kev"] = incident.external_intel["kev"]
        incident.external_intel = merged
        p._save_incident(incident)
        if p.bus:
            p.bus.publish(
                "incident",
                "enriched",
                {
                    "incident_id": incident.incident_id,
                    "run_id": incident.run_id,
                    "geo": incident.geo_summary(),
                    "kev": list(merged.get("kev") or []),
                    "degraded": bool(merged.get("degraded")),
                    "latency_ms": merged.get("latency_ms"),
                },
            )
        return merged


__all__ = ["EnrichmentCoordinator"]
