"""External integrations — geolocation, reputation, CISA KEV, escalation webhooks.

One package, one front door (:class:`ExternalIntelService`).  The pipeline holds
an instance and asks it three questions: *where is this address*, *is it known
bad*, and *is this being exploited right now*.  None of the answers is allowed
to slow a triage down, and none of them is allowed to be a dependency — see the
module docstring in :mod:`triagelattice.integrations.external_apis` for the
rules that enforce that.
"""

from triagelattice.integrations.external_apis import (
    CVE_RE,
    EXPLOIT_ALIASES,
    ExternalIntelService,
    GeoIPClient,
    KevCatalog,
    ReputationClient,
    TTLCache,
    WebhookNotifier,
    is_private_ip,
)

__all__ = [
    "CVE_RE",
    "EXPLOIT_ALIASES",
    "ExternalIntelService",
    "GeoIPClient",
    "KevCatalog",
    "ReputationClient",
    "TTLCache",
    "WebhookNotifier",
    "is_private_ip",
]
