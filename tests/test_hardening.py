"""Regression tests for the hardening pass — the loose cases, pinned.

Every test in this file corresponds to a defect that was live at some point
during the upgrade.  They are grouped by the failure they prevent, and each
one names the defect in its docstring so the reason survives a future refactor
that "cleans up" the code the test is guarding.

The families:

* **confidence** - a malformed confidence used to break the response encoder
  (500) *and* to pass the autonomy floor it was supposed to fail;
* **replay speed** - a malformed speed used to 500, and a rejected start used
  to stop the replay the operator was watching;
* **webhook SSRF** - a webhook URL pointing inside the network used to be
  accepted, turning the escalation notifier into a request-forgery primitive;
* **scenario names** - a scenario name used to be interpolated straight into a
  path, so ``../../`` escaped the replay directory;
* **numeric coercion** - the ``float(x or default)`` idiom used to turn a
  modelled confidence of ``0.0`` into a middling default.

Run alone::

    python -m pytest tests/test_hardening.py -q
"""

from __future__ import annotations

import asyncio
import math

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.integrations.external_apis import (
    _host_is_internal,
    validate_webhook_url,
)
from triagelattice.schemas import (
    IncidentReport,
    ProposedAction,
    coerce_confidence,
    coerce_float,
    coerce_int,
)


# Fixtures
@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "hardening.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "hardening_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "hardening-test-key-" + "0" * 32
    s.ensure_dirs()
    return s


@pytest.fixture()
def client(settings):
    with TestClient(create_app(settings)) as c:
        response = c.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "admin123"}
        )
        assert response.status_code == 200, response.text
        c.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
        yield c


# 1. Confidence: a malformed number must not 500, and must not buy autonomy
class TestConfidence:
    """A confidence is a number a rule compares against 0.6.

    The failure mode was worse than a crash.  ``float("NaN")`` parses cleanly,
    JSON cannot represent it, and Python's ``min(1.0, nan)`` is ``1.0`` - so a
    NaN confidence both broke the response encoder *after* the policy had
    evaluated the proposal, and was quietly read as *full* confidence.
    """

    @pytest.mark.parametrize("bad", ["NaN", "nan", "Infinity", "-Infinity", "1e400", "-1e400"])
    def test_a_non_finite_confidence_answers_200_not_500(self, client, bad):
        response = client.post(
            "/api/policy/evaluate",
            json={"action_type": "BLOCK_IP", "target": "1.2.3.4", "confidence": bad},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        # And the body must be JSON-representable at all - that is what the
        # encoder refused.
        assert isinstance(body["decision"], str)

    @pytest.mark.parametrize("bad", ["NaN", "Infinity", "1e400"])
    def test_a_non_finite_confidence_fails_the_autonomy_floor(self, client, bad):
        """A nonsense confidence is *untrusted*, so it must not authorise.

        ``BLOCK_IP`` on a public address is a disruptive action; the confidence
        floor (R-012) escalates anything below 0.6.  A NaN that compared false
        against the floor was sailing straight through it.
        """
        response = client.post(
            "/api/policy/evaluate",
            json={"action_type": "BLOCK_IP", "target": "1.2.3.4", "confidence": bad},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["decision"] == "ESCALATE", body
        assert body["proposed_action"]["confidence"] == 0.0, body

    def test_a_zero_confidence_is_not_rewritten_to_the_default(self, client):
        """``float(x or 0.7)`` turned a deliberate 0.0 into 0.7.

        The what-if console is where an operator types "I am not sure about
        this".  Answering "you are 70% sure" is not a rounding detail: it is
        the difference between a proposal that escalates and one that does
        not.
        """
        response = client.post(
            "/api/policy/evaluate",
            json={"action_type": "BLOCK_IP", "target": "1.2.3.4", "confidence": 0.0},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["proposed_action"]["confidence"] == 0.0, body
        assert body["decision"] == "ESCALATE", body

    def test_an_out_of_range_confidence_is_clamped(self, client):
        """A confidence of 50 is a typo, not certainty.

        Clamping matters for safety, not just tidiness: an unclamped 50 would
        sail past the 0.6 floor that a well-formed 0.5 could not, so a
        malformed input would buy more autonomy than a valid one.
        """
        response = client.post(
            "/api/policy/evaluate",
            json={"action_type": "BLOCK_IP", "target": "1.2.3.4", "confidence": 50},
        )
        assert response.status_code == 200, response.text
        assert response.json()["proposed_action"]["confidence"] == 1.0

    def test_an_unparseable_confidence_falls_back_without_crashing(self, client):
        response = client.post(
            "/api/policy/evaluate",
            json={"action_type": "BLOCK_IP", "target": "1.2.3.4", "confidence": "quite sure"},
        )
        assert response.status_code == 200, response.text
        assert 0.0 <= response.json()["proposed_action"]["confidence"] <= 1.0

    def test_the_schema_owns_the_clamp(self):
        """The validator is the single place the rule lives."""
        assert ProposedAction(action_type="MONITOR", confidence=2.5).confidence == 1.0
        assert ProposedAction(action_type="MONITOR", confidence=-1.0).confidence == 0.0
        assert ProposedAction(action_type="MONITOR", confidence="NaN").confidence == 0.0
        assert ProposedAction(action_type="MONITOR", confidence=0.0).confidence == 0.0

    def test_a_report_confidence_never_reads_as_full_confidence(self):
        """``min(1.0, nan)`` is 1.0 - so the finiteness check must come first.

        A report whose confidence field was NaN came out of the clamp as
        *100% sure*, which is the fail-open direction on a field the
        executive narrative leans on.
        """
        report = IncidentReport(
            incident_id="INC-1",
            severity="HIGH",
            title="t",
            summary="s",
            kill_chain_stage="reconnaissance",
            confidence="NaN",
        )
        assert report.confidence == 0.0
        assert not math.isnan(report.confidence)

    def test_the_shared_helper_keeps_a_real_zero(self):
        assert coerce_confidence(0.0, 0.6) == 0.0
        assert coerce_confidence("0.0", 0.6) == 0.0
        assert coerce_confidence(float("nan"), 0.6) == 0.0
        assert coerce_confidence(float("inf"), 0.6) == 0.0
        assert coerce_confidence(None, 0.6) == 0.6
        assert coerce_confidence("junk", 0.6) == 0.6
        assert coerce_confidence(5.0, 0.6) == 1.0

    def test_the_float_and_int_helpers_refuse_non_finite_numbers(self):
        """A NaN metric would break the response encoder the same way."""
        assert coerce_float(float("nan"), 1.5) == 1.5
        assert coerce_float(float("inf"), 1.5) == 1.5
        assert coerce_float(None, 2.5) == 2.5
        assert coerce_float("3.5", 0.0) == 3.5
        assert coerce_int(float("nan"), 7) == 7
        assert coerce_int(None, 7) == 7
        assert coerce_int("12", 0) == 12


# 2. Replay speed: a malformed speed must not 500, and must not stop anything
class TestReplaySpeed:
    """``POST /api/demo/start`` used to 500 on a word, and to stop the replay.

    The order of operations was the real defect: ``stop_telemetry()`` ran
    *before* the request was validated, so a rejected request did not merely
    fail - it **stopped the replay the operator was watching** and then
    answered 4xx.  A bad request must leave the deployment as it found it.
    """

    @pytest.mark.parametrize(
        "bad", ["abc", "", -5, 0, -0.5, 1e12, "NaN", "Infinity", "-Infinity", "nan"]
    )
    def test_a_malformed_speed_is_a_422(self, client, bad):
        response = client.post("/api/demo/start", json={"speed": bad})
        assert response.status_code in (404, 409, 422), response.text

    def test_a_non_finite_speed_is_refused(self, client):
        """``float("nan")`` parses cleanly, so a range check alone is not enough.

        A NaN speed would make every comparison against it false, so the
        guard would have let it through and the replay's timing maths would
        have collapsed to zero.
        """
        for raw in ("NaN", "Infinity", "-Infinity"):
            response = client.post("/api/demo/start", json={"speed": raw})
            assert response.status_code in (404, 409, 422), response.text

    def test_an_omitted_speed_uses_the_configured_default(self, client, settings):
        """``speed: null`` is "the default", not "a malformed speed"."""
        replay = settings.root / "data" / "replay" / "lateral_movement.eve.json"
        if not replay.exists():  # pragma: no cover
            pytest.skip("replay scenario missing")
        response = client.post("/api/demo/start", json={"speed": None})
        assert response.status_code == 200, response.text
        client.post("/api/demo/stop")

    def test_a_malformed_speed_does_not_stop_a_running_replay(self, client, settings):
        """The regression that matters: the replay survives a bad request."""
        replay = settings.root / "data" / "replay" / "lateral_movement.eve.json"
        if not replay.exists():  # pragma: no cover
            pytest.skip("replay scenario missing")

        started = client.post("/api/demo/start", json={"speed": 25})
        assert started.status_code == 200, started.text

        # A rejected start, in the middle of a running replay.
        rejected = client.post("/api/demo/start", json={"speed": "abc"})
        assert rejected.status_code in (404, 409, 422), rejected.text

        # The source is still the one we started.
        metrics = client.get("/api/metrics")
        assert metrics.status_code == 200, metrics.text
        body = metrics.json()
        source = body.get("telemetry") or {}
        assert source.get("mode") == "replay", body
        assert source.get("running") is True, body

        client.post("/api/demo/stop")

    def test_a_valid_speed_still_starts(self, client, settings):
        replay = settings.root / "data" / "replay" / "lateral_movement.eve.json"
        if not replay.exists():  # pragma: no cover
            pytest.skip("replay scenario missing")
        response = client.post("/api/demo/start", json={"speed": 25})
        assert response.status_code == 200, response.text
        assert response.json()["started"] is True
        client.post("/api/demo/stop")


# 3. Webhook SSRF: the server dials this URL from inside the network
class TestWebhookSSRF:
    """A webhook is the one URL an operator supplies and the *server* dials.

    With no check, that is a request-forgery primitive: aim the server at
    ``169.254.169.254`` and it dutifully POSTs the escalation payload at the
    cloud metadata service; aim it at an internal console and it POSTs there
    too - with whatever the server is trusted to reach.
    """

    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://localhost:3000/x",
            "http://127.0.0.1:9000/x",
            "http://127.0.0.1/x",
            "http://10.1.2.3/x",
            "http://192.168.1.10/x",
            "http://172.16.0.5/x",
            "http://[::1]/x",
            "http://0.0.0.0/x",
        ],
    )
    def test_an_internal_destination_is_refused(self, client, url):
        response = client.post("/api/integrations/settings", json={"webhook_url": url})
        assert response.status_code == 422, f"{url} was accepted: {response.text}"

    @pytest.mark.parametrize(
        "url",
        [
            "file:///etc/passwd",
            "gopher://127.0.0.1:11211/",
            "ftp://example.com/x",
            "not-a-url",
            "",
        ],
    )
    def test_a_non_http_destination_is_refused(self, client, url):
        response = client.post("/api/integrations/settings", json={"webhook_url": url})
        assert response.status_code == 422, f"{url} was accepted: {response.text}"

    def test_a_public_destination_is_still_accepted(self, client):
        response = client.post(
            "/api/integrations/settings",
            json={"webhook_url": "https://hooks.slack.com/services/T000/B000/xxxx"},
        )
        assert response.status_code == 200, response.text

    def test_the_validator_itself_refuses_internal_hosts(self):
        with pytest.raises(ValueError):
            validate_webhook_url("http://169.254.169.254/")
        with pytest.raises(ValueError):
            validate_webhook_url("http://localhost/x")
        assert validate_webhook_url("https://hooks.slack.com/services/T/B/x")

    def test_the_internal_host_check_covers_the_usual_suspects(self):
        assert _host_is_internal("127.0.0.1")
        assert _host_is_internal("localhost")
        assert _host_is_internal("169.254.169.254")
        assert _host_is_internal("10.0.0.1")
        assert _host_is_internal("192.168.0.1")
        assert _host_is_internal("printer.local")
        assert _host_is_internal("db.internal")
        assert not _host_is_internal("hooks.slack.com")
        assert not _host_is_internal("8.8.8.8")


# 4. Scenario names must not escape the replay directory
class TestScenarioNames:
    """``name`` was interpolated straight into a path.

    ``../../somewhere`` was a legal scenario name, so a caller could name a
    file outside the replay directory and have it parsed as telemetry.
    """

    def test_a_traversing_scenario_name_cannot_escape(self, client, settings):
        response = client.post(
            "/api/demo/start", json={"scenario": "../../../../etc/passwd", "speed": 25}
        )
        # The name is reduced to its final component, so this either starts
        # the *default* scenario or refuses - what it must not do is read
        # a file outside data/replay.
        if response.status_code == 200:
            source = response.json().get("source") or {}
            assert "etc" not in str(source.get("path", "")).replace("\\", "/")
            client.post("/api/demo/stop")
        else:
            assert response.status_code in (404, 409, 422), response.text


# 5. The shared numeric helpers
class TestNumericHelpers:
    def test_a_zero_budget_is_a_zero_budget(self):
        """``float(cfg.get("limit_usd", 0.0) or 0.0)`` - harmless here, but
        the same idiom elsewhere turned a real 0.0 into a default."""
        from triagelattice.llm.budget import BudgetTracker

        tracker = BudgetTracker({"enabled": True, "limit_usd": 0.0})
        assert tracker.limit == 0.0

    def test_a_nan_budget_limit_cannot_disable_the_gate(self):
        """A NaN limit makes every comparison false, so the gate never fires."""
        from triagelattice.llm.budget import BudgetTracker

        tracker = BudgetTracker({"enabled": True, "limit_usd": float("nan")})
        assert math.isfinite(tracker.limit)
        assert tracker.limit == 0.0

    def test_an_unreadable_provider_score_does_not_raise(self):
        """A third-party response the parser cannot read is *no score*.

        The old ``float(data.get(...) or 0)`` raised ValueError *outside* the
        try/except, so a malformed provider response became a 500 in the
        enrichment path rather than "this provider has nothing to say".
        """
        from triagelattice.intel.providers import AbuseIPDBProvider

        class _Response:
            status_code = 200

            def json(self):
                return {"data": {"abuseConfidenceScore": "high", "totalReports": "many"}}

            def raise_for_status(self):
                return None

        class _Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def get(self, *args, **kwargs):
                return _Response()

        provider = AbuseIPDBProvider(api_key="k")
        provider._client = lambda: _Client()
        result = asyncio.run(provider.lookup("1.2.3.4"))
        assert result is not None
        assert result["score"] == 0.0
        assert result["malicious"] is False
