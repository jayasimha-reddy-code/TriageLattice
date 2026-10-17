"""Contract tests for the external-integration layer.

The prompt asked for four things — IP geolocation, threat reputation, CISA KEV
exploit matching with automatic elevation to CRITICAL, and human-escalation
webhooks — under two hard constraints: every outbound call bounded by a **2.0 s**
timeout and served from an **in-memory TTL cache**, and a **fallback that keeps
triage latency under five seconds** when a vendor is down, rate-limited or has no
credential.

These tests run against the real module (`triagelattice.integrations`).  Nothing
here touches the network: each client takes an `httpx.AsyncBaseTransport`, so a
loopback double stands in for the vendor and the *offline* behaviour is asserted
by simply not providing one.  What they pin:

* the bounds — the timeout constant, that it reaches the client, and that the
  cache is what the second call meets;
* the refusal — private addresses are never sent anywhere, and an unknown string
  is not an address at all;
* the degradation — no credential, a 500, a rate limit, a malformed body and a
  hung socket all produce a labelled fallback, never an exception;
* the elevation — a Suricata signature naming an exploit matches the KEV
  catalogue by CVE *and* by vendor alias, and a match raises an incident to
  CRITICAL once, with an audit event, and never lowers a HIGH to a MEDIUM;
* the escalation — the webhook payload carries the incident, the target, the
  blast radius and the rule that escalated, in Slack's shape, Discord's shape and
  a generic JSON shape.
"""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest

from triagelattice.config import load_settings
from triagelattice.integrations import ExternalIntelService
from triagelattice.integrations.external_apis import (
    DEFAULT_TIMEOUT,
    MISS_TTL_SECONDS,
    TTLCache,
    WebhookNotifier,
    is_private_ip,
)
#: The real tracker, so the keys these tests store live exactly where a running
#: server would keep them: in memory, on the settings object, for this process.
from triagelattice.llm.credentials import CredentialVault
from triagelattice.pipeline import SentinelPipeline
from triagelattice.schemas import Incident, NormalizedAlert, Severity

#: A public address the doubles will happily answer for.
PUBLIC = "103.24.77.15"
#: RFC1918, and an address that must never leave the process.
PRIVATE = "192.168.1.50"

KEV_FEED = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.10.02",
    "dateReleased": "2026-10-02T00:00:00.000Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2017-0144",
            "vendorProject": "Microsoft",
            "product": "SMBv1",
            "vulnerabilityName": "Microsoft SMBv1 Remote Code Execution Vulnerability",
            "dateAdded": "2022-02-10",
            "shortDescription": "EternalBlue.",
            "requiredAction": "Apply updates.",
            "dueDate": "2022-08-10",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-20"],
        },
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": "Log4Shell.",
            "requiredAction": "Apply updates.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-502"],
        },
    ],
}


# doubles
class Recorder:
    """A transport that answers from a route table and remembers every request."""

    def __init__(self, routes: dict[str, tuple[int, object]] | None = None, *, delay: float = 0.0):
        self.routes = routes or {}
        self.requests: list[httpx.Request] = []
        self.delay = delay

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay:
            time.sleep(self.delay)          # stands in for a socket that never answers
        for fragment, (status, body) in self.routes.items():
            if fragment in str(request.url):
                payload = body if isinstance(body, (str, bytes)) else json.dumps(body)
                return httpx.Response(status, text=payload, headers={"content-type": "application/json"})
        return httpx.Response(404, text="{}")

    def transport(self) -> httpx.MockTransport:
        if not self.delay:
            return httpx.MockTransport(self.handler)

        async def slow(request: httpx.Request) -> httpx.Response:
            # `await`ing the delay leaves the loop free to enforce the client's
            # timeout — a synchronous sleep would block it and make a hung vendor
            # indistinguishable from a fast one.
            await asyncio.sleep(self.delay)
            return self.handler(request)

        return httpx.MockTransport(slow)

    @property
    def urls(self) -> list[str]:
        return [str(r.url) for r in self.requests]


@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "int.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "int_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "test-signing-key-" + "0" * 32
    s.raw.setdefault("integrations", {})["kev"] = {"mirror_path": str(tmp_path / "kev.json")}
    s.ensure_dirs()
    # `create_app` attaches this; a test that drives the service directly has to
    # attach it too, or a key save has nowhere to go.
    s.credentials = CredentialVault()
    return s


def service(settings, transport=None, **overrides) -> ExternalIntelService:
    config = dict(settings.section("integrations") or {})
    config.update(overrides)
    return ExternalIntelService(settings, config, transport=transport)


def signature(text: str, src: str = "45.155.205.233", dst: str = PRIVATE, port: int = 445) -> NormalizedAlert:
    return NormalizedAlert(src_ip=src, dst_ip=dst, dst_port=port, signature_msg=text, protocol="TCP")


def incident(signatures: list[NormalizedAlert] | None = None, **overrides) -> Incident:
    base = dict(
        incident_id="INC-2026TEST-001",
        run_id="run-test",
        status="NEW",
        severity="HIGH",
        anchor_host=PRIVATE,
        alerts=signatures or [],
    )
    base.update(overrides)
    return Incident(**base)


@pytest.fixture()
async def pipeline(settings):
    """A real pipeline — the layer that owns the elevation decision."""
    p = SentinelPipeline(settings)
    yield p
    await p.stop_telemetry()


# 1. the bounds — 2.0 s and an in-memory cache
def test_the_timeout_ceiling_is_two_seconds():
    assert DEFAULT_TIMEOUT == 2.0, "the prompt's ceiling is 2.0 s"


def test_the_client_is_built_with_the_configured_ceiling(settings):
    svc = service(settings)
    client = svc.geo._client()
    assert client.timeout.read == pytest.approx(2.0)

    tighter = service(settings, timeout_seconds=0.75)
    assert tighter.geo._client().timeout.read == pytest.approx(0.75)


def test_a_configured_timeout_cannot_exceed_the_ceiling(settings):
    """The settings route accepts a number; the client still clamps it."""
    svc = service(settings, timeout_seconds=30.0)
    assert svc.timeout <= 2.0
    assert svc.geo._client().timeout.read <= 2.0


@pytest.mark.asyncio
async def test_the_cache_has_a_one_hour_ttl_and_serves_the_second_call(settings):
    rec = Recorder({
        "ip-api.com": (200, {
            "status": "success", "country": "Singapore", "countryCode": "SG",
            "city": "Singapore", "isp": "Example Net", "as": "AS55919",
            "asname": "EXAMPLE", "lat": 1.3, "lon": 103.8, "query": PUBLIC,
            "timezone": "Asia/Singapore", "regionName": "Singapore",
        }),
    })
    svc = service(settings, transport=rec.transport())
    assert svc.cache.stats()["ttl_seconds"] == pytest.approx(3600.0)

    first = await svc.enrich_ip(PUBLIC)
    second = await svc.enrich_ip(PUBLIC)

    assert first["geo"]["country_code"] == "SG"
    assert second["geo"]["country_code"] == "SG"
    assert len(rec.requests) == 1, "the second lookup was answered from memory"
    assert svc.cache.stats()["hits"] >= 1


def test_a_miss_is_not_remembered_for_an_hour():
    """A vendor that is down is retried on the next pass, not in an hour."""
    cache = TTLCache(ttl_seconds=3600)
    cache.put("ip:1.2.3.4", {"available": False}, ttl=MISS_TTL_SECONDS)
    assert MISS_TTL_SECONDS <= 300
    assert cache.get("ip:1.2.3.4") is not None
    assert cache.stats()["entries"] == 1


def test_the_cache_is_bounded():
    cache = TTLCache(ttl_seconds=3600, max_entries=4)
    for index in range(10):
        cache.put(f"k{index}", index)
    assert cache.stats()["entries"] <= 4
    assert cache.stats()["evictions"] >= 6


def test_the_cache_does_not_report_a_stale_entry_as_fresh():
    cache = TTLCache(ttl_seconds=0.02)
    cache.put("k", "v")
    time.sleep(0.05)
    assert cache.get("k") is None
    assert cache.stats()["entries"] == 0


# 2. the refusal — private addresses never leave the process
@pytest.mark.parametrize("address", [
    "10.0.0.5", "10.255.255.254", "192.168.1.50", "172.16.4.4", "172.31.255.1",
    "127.0.0.1", "169.254.10.10", "0.0.0.0", "224.0.0.1", "not-an-address", "",
])
def test_private_or_unusable_addresses_are_recognised(address):
    assert is_private_ip(address) is True


@pytest.mark.parametrize("address", ["103.24.77.15", "45.155.205.233", "8.8.8.8", "1.1.1.1"])
def test_public_addresses_are_recognised(address):
    assert is_private_ip(address) is False


@pytest.mark.asyncio
async def test_a_private_address_is_never_sent_to_a_vendor(settings):
    rec = Recorder({"ip-api.com": (200, {"status": "success", "countryCode": "SG"})})
    svc = service(settings, transport=rec.transport())
    result = await svc.enrich_ip(PRIVATE)

    assert rec.requests == [], "RFC1918 must not be disclosed to a third party"
    assert result["available"] is False
    assert result["private"] is True
    assert result["geo"]["private"] is True
    assert "never sent to a third party" in result["geo"]["note"]


@pytest.mark.asyncio
async def test_a_private_anchor_still_produces_a_labelled_record(settings):
    rec = Recorder({"ip-api.com": (200, {"status": "success", "countryCode": "SG"})})
    svc = service(settings, transport=rec.transport())
    record = await svc.enrich_ip(PRIVATE)
    assert record["ip"] == PRIVATE
    assert record["geo"]["source"] == "local"
    assert rec.requests == []


@pytest.mark.asyncio
async def test_a_degraded_pass_is_counted_once_per_pass(settings):
    """degraded is a property of a pass, not of one address."""
    rec = Recorder({"ip-api.com": (500, {"error": "boom"})})
    svc = service(settings, transport=rec.transport())
    target = incident([signature("ET POLICY something", src="45.155.205.233")])

    intel = await svc.enrich_incident(target)

    assert intel["degraded"] is True
    assert svc.stats["degraded"] == 1
    assert svc.stats["incidents_enriched"] == 1
    assert svc.stats["indicators_enriched"] == 1



# 3. the degradation — every failure is a labelled fallback
@pytest.mark.asyncio
async def test_a_vendor_error_is_a_fallback_not_an_exception(settings):
    rec = Recorder({"ip-api.com": (500, {"error": "boom"})})
    svc = service(settings, transport=rec.transport())
    result = await svc.enrich_ip(PUBLIC)
    assert result["available"] is False
    assert result["geo"]["available"] is False
    assert result["geo"]["error"], "a failure states its reason"


@pytest.mark.asyncio
async def test_a_rate_limit_is_reported_as_such(settings):
    rec = Recorder({"ip-api.com": (429, {"error": "rate limited"})})
    svc = service(settings, transport=rec.transport())
    result = await svc.enrich_ip(PUBLIC)
    assert result["geo"]["available"] is False
    assert "429" in str(result["geo"]["error"]) or "rate" in str(result["geo"]["error"]).lower()


@pytest.mark.asyncio
async def test_a_malformed_body_is_survivable(settings):
    rec = Recorder({"ip-api.com": (200, "not json at all")})
    svc = service(settings, transport=rec.transport())
    result = await svc.enrich_ip(PUBLIC)
    assert result["geo"]["available"] is False
    assert result["geo"]["error"]


@pytest.mark.asyncio
async def test_a_hung_vendor_times_out_inside_the_ceiling(settings):
    """A socket that never answers must not hold the triage loop open."""
    rec = Recorder({"ip-api.com": (200, {"status": "success"})}, delay=1.2)
    svc = service(settings, transport=rec.transport(), timeout_seconds=0.3)
    started = time.perf_counter()
    result = await svc.enrich_ip(PUBLIC)
    elapsed = time.perf_counter() - started
    assert result["geo"]["available"] is False
    assert elapsed < 5.0, f"enrichment took {elapsed:.2f}s — the budget is five"


@pytest.mark.asyncio
async def test_enrichment_of_an_incident_stays_inside_the_latency_budget(settings):
    """The headline promise: triage latency under five seconds, worst case."""
    rec = Recorder({}, delay=0.0)          # every route 404s — the worst case
    svc = service(settings, transport=rec.transport(), timeout_seconds=0.2)
    target = incident([
        signature("ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)"),
        signature("ET POLICY Suspicious outbound", src=PRIVATE, dst="193.32.162.91", port=443),
    ])
    started = time.perf_counter()
    intel = await svc.enrich_incident(target)
    elapsed = time.perf_counter() - started

    assert elapsed < 5.0, f"enrichment took {elapsed:.2f}s — the budget is five"
    assert intel["degraded"] is True
    assert intel["indicators"], "a degraded pass still returns what it knows"


@pytest.mark.asyncio
async def test_no_credential_is_a_fallback_with_a_reason(settings):
    rec = Recorder({"abuseipdb.com": (200, {"data": {"abuseConfidenceScore": 100}})})
    svc = service(settings, transport=rec.transport())
    svc.settings.vault_forget_all() if hasattr(svc.settings, "vault_forget_all") else None

    configured = svc.reputation.configured()
    assert configured == {"abuseipdb": False, "virustotal": False}
    assert svc.reputation.vendors == ("abuseipdb", "virustotal")
    assert "abuseipdb" not in " ".join(rec.urls), "a keyless vendor must not be dialled"
    assert "virustotal" not in " ".join(rec.urls)


@pytest.mark.asyncio
async def test_a_keyless_reputation_lookup_returns_a_labelled_fallback(settings):
    svc = service(settings, transport=Recorder().transport())
    result = await svc.reputation.lookup(PUBLIC)
    assert result["available"] is False
    assert result["error"]
    assert result["score"] is None or isinstance(result["score"], (int, float))


# 4. the elevation — a CVE in a Suricata signature becomes CRITICAL
def test_the_catalogue_matches_by_cve_id(settings):
    svc = service(settings)
    svc.kev._ingest(KEV_FEED, source="test")
    hits = svc.kev.match_texts(["Possible CVE-2021-44228 Log4Shell attempt"])
    assert [h["cve"] for h in hits] == ["CVE-2021-44228"]
    assert hits[0]["matched_via"] == "cve"
    assert hits[0]["vendor"] == "Apache"


def test_the_catalogue_matches_a_vendor_alias(settings):
    """Suricata names exploits the way vendors do, not by CVE."""
    svc = service(settings)
    svc.kev._ingest(KEV_FEED, source="test")
    hits = svc.kev.match_texts(["ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)"])
    assert [h["cve"] for h in hits] == ["CVE-2017-0144"]
    assert hits[0]["matched_via"].startswith("alias:")
    assert hits[0]["ransomware"] == "Known"


def test_a_signature_that_names_no_exploit_matches_nothing(settings):
    svc = service(settings)
    svc.kev._ingest(KEV_FEED, source="test")
    assert svc.kev.match_texts(["ET POLICY PsExec Service Installation Attempt"]) == []


@pytest.mark.asyncio
async def test_the_service_reports_a_kev_match_without_claiming_an_elevation(settings):
    svc = service(settings, transport=Recorder().transport())
    svc.kev._ingest(KEV_FEED, source="test")
    events: list[tuple] = []
    target = incident([signature("ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)")])

    intel = await svc.enrich_incident(target, event_sink=lambda *a: events.append(a))

    assert [h["cve"] for h in intel["kev"]] == ["CVE-2017-0144"]
    assert svc.stats["kev_matches"] == 1
    assert svc.stats.get("kev_elevations") is None, "the service must not double-count the pipeline's job"
    assert events and events[0][0] == "intel" and events[0][1] == "enriched"


@pytest.mark.asyncio
async def test_a_kev_match_raises_the_incident_to_critical(pipeline):
    """The prompt's rule, at the layer that owns the decision."""
    pipeline.integrations.kev._ingest(KEV_FEED, source="test")
    target = incident([signature("ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)")])

    hits = pipeline._apply_kev_elevation(target)

    assert [h["cve"] for h in hits] == ["CVE-2017-0144"]
    assert target.severity is Severity.CRITICAL
    assert pipeline.counters["kev_elevations"] == 1
    assert target.external_intel["kev"] == hits
    kinds = [r.get("event_type") for r in pipeline.audit.read_all(limit=50)]
    assert "severity_elevated" in kinds, kinds
    record = [r for r in pipeline.audit.read_all(limit=50) if r["event_type"] == "severity_elevated"][-1]
    assert record["payload"]["to"] == "CRITICAL"
    assert record["payload"]["reason"] == "CISA KEV match"
    assert record["actor"] == "system (external-intel)", "the chain says who raised it"


@pytest.mark.asyncio
async def test_elevation_does_not_lower_a_severity(pipeline):
    pipeline.integrations.kev._ingest(KEV_FEED, source="test")
    target = incident([signature("CVE-2021-44228 Log4Shell")], severity="CRITICAL")
    pipeline._apply_kev_elevation(target)
    assert target.severity is Severity.CRITICAL
    assert pipeline.counters["kev_elevations"] == 0, "an incident at the ceiling is not 'elevated'"


@pytest.mark.asyncio
async def test_elevation_is_idempotent(pipeline):
    pipeline.integrations.kev._ingest(KEV_FEED, source="test")
    target = incident([signature("MS17-010 EternalBlue")], severity="MEDIUM")
    pipeline._apply_kev_elevation(target)
    pipeline._apply_kev_elevation(target)
    assert target.severity is Severity.CRITICAL
    assert pipeline.counters["kev_elevations"] == 1


@pytest.mark.asyncio
async def test_elevation_can_be_switched_off_in_configuration(pipeline):
    pipeline.integrations.kev._ingest(KEV_FEED, source="test")
    pipeline.integrations.elevate_on_kev = False
    target = incident([signature("MS17-010 EternalBlue")], severity="HIGH")
    assert pipeline._apply_kev_elevation(target) == []
    assert target.severity is Severity.HIGH
    assert not (target.external_intel or {}).get("kev")


def test_an_incident_without_an_exploit_matches_nothing(settings):
    svc = service(settings)
    svc.kev._ingest(KEV_FEED, source="test")
    target = incident([signature("ET POLICY PsExec Service Installation Attempt")])
    assert svc.kev_matches_for_incident(target) == []
    assert svc.kev_matches_for_incident(incident()) == []


def test_only_external_addresses_are_considered_for_enrichment(settings):
    svc = service(settings, max_ips_per_incident=2)
    target = incident([
        signature("a", src=PRIVATE, dst="10.1.2.3"),
        signature("b", src="45.155.205.233", dst="193.32.162.91"),
        signature("c", src="204.11.38.7", dst="103.24.77.15"),
    ])
    assert svc.external_indicators(target) == ["45.155.205.233", "193.32.162.91"]


@pytest.mark.asyncio
async def test_a_dead_kev_feed_falls_back_to_the_mirror(settings, tmp_path):
    mirror = tmp_path / "kev.json"
    mirror.write_text(json.dumps(KEV_FEED), encoding="utf-8")
    rec = Recorder({"cisa.gov": (503, {"error": "unavailable"})})
    svc = service(settings, transport=rec.transport())
    state = await svc.kev.refresh(force=True)
    assert state["loaded"] is True
    assert state["source"] == "mirror"
    assert state["entries"] == 2


# 5. the escalation payload
ESCALATION = {
    "incident_id": "INC-20261004-007",
    "target": "192.168.1.50",
    "anchor_host": "192.168.1.50",
    "blast_radius": 4,
    "rule_evaluated": "R-007 DestructiveActionRequiresHuman",
    "action": "ISOLATE 192.168.1.50",
    "severity": "CRITICAL",
    "reason": "PolicyGuardian returned ESCALATE",
}


@pytest.mark.parametrize("kind", ["slack", "discord"])
def test_an_escalation_carries_the_four_facts_a_human_needs(kind):
    payload = WebhookNotifier.build_payload(kind, ESCALATION)
    flat = json.dumps(payload)
    assert ESCALATION["incident_id"] in flat
    assert ESCALATION["target"] in flat
    assert "4 host(s)" in flat
    assert ESCALATION["rule_evaluated"] in flat


def test_the_slack_payload_is_slack_shaped():
    payload = WebhookNotifier.build_payload("slack", ESCALATION)
    assert set(payload) == {"text", "blocks"}
    assert payload["blocks"][0]["type"] == "header"
    assert payload["blocks"][0]["text"]["emoji"] is False


def test_the_discord_payload_is_discord_shaped():
    payload = WebhookNotifier.build_payload("discord", ESCALATION)
    assert "embeds" in payload and payload["embeds"]
    assert payload["embeds"][0]["color"] == 0xF43F5E       # the theme's coral
    assert {f["name"] for f in payload["embeds"][0]["fields"]} >= {
        "Incident", "Target IP", "Blast radius", "Policy rule",
    }


def test_the_generic_payload_is_flat_json():
    payload = WebhookNotifier.build_payload("json", ESCALATION)
    assert payload["event"] == "escalation.required"
    assert payload["policy_rule"] == ESCALATION["rule_evaluated"]
    assert payload["blast_radius"] == 4


def test_a_test_payload_says_it_is_a_test():
    payload = WebhookNotifier.build_payload("slack", ESCALATION, test=True)
    flat = json.dumps(payload)
    assert "test" in payload["text"].lower() or "test" in flat.lower()
    assert "no incident is pending" in flat.lower()


@pytest.mark.asyncio
async def test_an_unconfigured_webhook_is_a_labelled_no_op(settings):
    rec = Recorder()
    svc = service(settings, transport=rec.transport())
    result = await svc.notify_escalation(ESCALATION)
    assert result["ok"] is False
    assert result["configured"] is False
    assert result["kind"] == "none"
    assert rec.requests == [], "nothing is dialled without a URL"


@pytest.mark.asyncio
async def test_a_configured_webhook_receives_the_escalation(settings):
    rec = Recorder({"hooks.slack.com": (200, "ok")})
    svc = service(settings, transport=rec.transport())
    svc.apply_settings({"webhook_url": "https://hooks.slack.com/services/T/B/abc123"})

    result = await svc.notify_escalation(ESCALATION)

    assert result["ok"] is True, result
    assert result["kind"] == "slack"
    assert len(rec.requests) == 1
    sent = json.loads(rec.requests[0].content.decode())
    assert ESCALATION["incident_id"] in json.dumps(sent)
    assert svc.stats["webhooks_sent"] == 1


@pytest.mark.asyncio
async def test_a_failed_delivery_is_recorded_not_raised(settings):
    rec = Recorder({"hooks.slack.com": (500, "upstream error")})
    svc = service(settings, transport=rec.transport())
    svc.apply_settings({"webhook_url": "https://hooks.slack.com/services/T/B/abc123"})

    result = await svc.notify_escalation(ESCALATION)

    assert result["ok"] is False
    assert result["kind"] == "slack"
    assert svc.stats["webhooks_failed"] == 1
    assert svc.webhook.last["ok"] is False


@pytest.mark.asyncio
async def test_the_endpoint_is_the_configured_one_and_nothing_else(settings):
    """No caller-supplied host: the destination comes from settings alone."""
    rec = Recorder({"evil.example": (200, "ok"), "hooks.slack.com": (200, "ok")})
    svc = service(settings, transport=rec.transport())
    svc.apply_settings({"webhook_url": "https://hooks.slack.com/services/T/B/abc123"})
    await svc.notify_escalation({**ESCALATION, "url": "https://evil.example/steal"})
    assert all("evil.example" not in url for url in rec.urls)


# 6. settings, redaction and the published snapshot
def test_settings_snapshot_publishes_presence_not_material(settings):
    svc = service(settings, transport=Recorder().transport())
    svc.apply_settings({
        "webhook_url": "https://discord.com/api/webhooks/123/SECRETTOKEN",
        "abuseipdb_api_key": "abcd" * 8,
        "virustotal_api_key": "efgh" * 8,
    })
    snapshot = svc.settings_snapshot()
    flat = json.dumps(snapshot)

    assert snapshot["webhook"]["configured"] is True
    assert snapshot["webhook"]["kind"] == "discord"
    assert snapshot["reputation"]["configured"] == {"abuseipdb": True, "virustotal": True}
    assert "SECRETTOKEN" not in flat
    assert "abcdabcd" not in flat and "efghefgh" not in flat


def test_a_junk_url_is_refused(settings):
    svc = service(settings)
    for junk in ("not-a-url", "ftp://example.com/hook", "javascript:alert(1)", "localhost:3000"):
        with pytest.raises(ValueError):
            svc.apply_settings({"webhook_url": junk})
    assert svc.settings_snapshot()["webhook"]["configured"] is False


def test_the_geolocation_switch_round_trips(settings):
    svc = service(settings)
    assert svc.settings_snapshot()["geolocation"]["enabled"] is True
    svc.apply_settings({"geolocation_enabled": False})
    assert svc.geo_enabled is False
    assert svc.settings_snapshot()["geolocation"]["enabled"] is False
    svc.apply_settings({"geolocation_enabled": True})
    assert svc.geo_enabled is True


def test_a_body_that_changes_nothing_is_refused(settings):
    svc = service(settings)
    with pytest.raises(ValueError):
        svc.apply_settings({})
    with pytest.raises(ValueError):
        svc.apply_settings({"geolocation_enabled": True})   # already true


def test_the_redaction_keeps_the_host_and_drops_the_secret():
    assert WebhookNotifier.kind("https://hooks.slack.com/services/T/B/x") == "slack"
    assert WebhookNotifier.kind("https://discord.com/api/webhooks/1/x") == "discord"
    assert WebhookNotifier.kind("https://example.com/hook") == "generic"
    assert WebhookNotifier.kind("nonsense") == "none"

    redacted = ExternalIntelService._redact("https://hooks.slack.com/services/T000/B000/SECRET")
    assert "hooks.slack.com" in redacted
    assert "SECRET" not in redacted


# 7. the panel's two reads
@pytest.mark.asyncio
async def test_reading_the_status_never_dials(settings):
    rec = Recorder({})
    svc = service(settings, transport=rec.transport())
    status = svc.cached_status()
    assert rec.requests == [], "a GET must not write traffic"
    assert status["cached"] is True
    assert [row["label"] for row in status["rows"]], "a cold read still states what it knows"


@pytest.mark.asyncio
async def test_pinging_measures_every_integration(settings):
    rec = Recorder({
        "ip-api.com": (200, {
            "status": "success", "countryCode": "AU", "country": "Australia",
            "city": "Sydney", "isp": "Example", "as": "AS1", "query": "1.1.1.1",
        }),
        "cisa.gov": (200, KEV_FEED),
    })
    svc = service(settings, transport=rec.transport())
    # The bar reads the catalogue the pipeline already refreshed; a ping must not
    # pull four megabytes of CISA feed once per click.
    svc.kev._ingest(KEV_FEED, source="test")
    rows = await svc.ping(force=True)

    labels = [row["label"] for row in rows["rows"]]
    assert labels == ["ip-api", "CISA KEV", "AbuseIPDB", "VirusTotal", "Webhook"]
    by_label = {row["label"]: row for row in rows["rows"]}
    assert by_label["ip-api"]["ok"] is True
    assert by_label["ip-api"]["latency_ms"] is not None
    assert by_label["CISA KEV"]["ok"] is True
    assert by_label["AbuseIPDB"]["ok"] is False           # no key configured
    assert by_label["Webhook"]["ok"] is False             # no URL configured
    assert rows["cached"] is False


@pytest.mark.asyncio
async def test_the_ping_is_cached_inside_its_window(settings):
    rec = Recorder({"cisa.gov": (200, KEV_FEED), "ip-api.com": (200, {"status": "success", "countryCode": "AU"})})
    svc = service(settings, transport=rec.transport(), status_ttl_seconds=60)
    first = await svc.ping(force=True)
    dialled = len(rec.requests)
    second = await svc.ping()
    assert second["cached"] is True
    assert len(rec.requests) == dialled, "a cached read dials nothing"
    assert first["cached"] is False
