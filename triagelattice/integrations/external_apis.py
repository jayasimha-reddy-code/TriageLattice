"""Unified external API integration layer.

Re-exports all integration components from their modular sibling packages:
- common: shared constants, SSRF validation, and helpers
- cache: TTLCache in-memory TTL caching
- geo: GeoIPClient for IP geolocation via ip-api
- kev: KevCatalog for CISA KEV vulnerability matching and offline mirror
- reputation: ReputationClient for AbuseIPDB and VirusTotal
- webhooks: WebhookNotifier for Slack, Discord, and generic escalation alerts
- service: ExternalIntelService facade coordinating all integration adapters
"""

from __future__ import annotations

from triagelattice.integrations.cache import TTLCache
from triagelattice.integrations.common import (
    BLOCKED_WEBHOOK_HOSTS,
    CVE_RE,
    DEFAULT_TIMEOUT,
    DEFAULT_TTL_SECONDS,
    EXPLOIT_ALIASES,
    KEV_TTL_SECONDS,
    MISS_TTL_SECONDS,
    STATUS_TTL_SECONDS,
    _USER_AGENT,
    _host_is_internal,
    _now_ms,
    is_private_ip,
    log,
    validate_webhook_url,
)
from triagelattice.integrations.geo import GeoIPClient
from triagelattice.integrations.kev import KevCatalog
from triagelattice.integrations.reputation import ReputationClient
from triagelattice.integrations.service import ExternalIntelService
from triagelattice.integrations.webhooks import WebhookNotifier

__all__ = [
    "BLOCKED_WEBHOOK_HOSTS",
    "CVE_RE",
    "DEFAULT_TIMEOUT",
    "DEFAULT_TTL_SECONDS",
    "EXPLOIT_ALIASES",
    "ExternalIntelService",
    "GeoIPClient",
    "KEV_TTL_SECONDS",
    "KevCatalog",
    "MISS_TTL_SECONDS",
    "ReputationClient",
    "STATUS_TTL_SECONDS",
    "TTLCache",
    "WebhookNotifier",
    "_USER_AGENT",
    "_host_is_internal",
    "_now_ms",
    "is_private_ip",
    "log",
    "validate_webhook_url",
]
