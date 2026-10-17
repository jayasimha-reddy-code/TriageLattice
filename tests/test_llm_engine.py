"""The multi-provider engine: roster, credentials, model selection, probing.

Four properties are worth more than the rest of this file, and each of them is
here because a plausible-looking implementation gets it wrong:

1. **A model change must reach the adapter.** `LLMRouter.set_model` writes two
   config keys; writing only one made every runtime model change a silent no-op
   for the whole OpenAI-compatible family (Groq, Mistral, Ollama, OpenAI).  The
   switch reported success, the panel showed the old model, and the only way to
   notice was to read the request the adapter actually sent.
2. **A credential goes in and never comes out.** The Settings tab can hand a key
   to a running server.  It lives in memory, it is never echoed by any route,
   and — the assertion that matters — it never reaches the audit chain, which is
   a plain text file the whole deployment can read.
3. **A probe measures, or it says nothing.** "Test API connection" may report a
   refusal, a timeout or a rejection; it may not invent a latency, and it may not
   switch the reasoner as a side effect of being curious.
4. **The health check presents the credential.** `GET /models` answers 401 to an
   anonymous request, so a probe that omits the header reports a healthy provider
   as broken — which it did, for as long as this adapter has existed.

The HTTP tests talk to a loopback echo server started inside the test, so nothing
here depends on a vendor being reachable, on a key being present, or on Ollama
being installed.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import API_KEY_ENV, load_settings
from triagelattice.llm.credentials import CredentialVault
from triagelattice.llm.openai_compat import MistralProvider, OllamaProvider, OpenAICompatibleProvider
from triagelattice.llm.router import CLOUD_PROVIDERS, PROVIDER_ENV, PROVIDER_MODELS, build_provider

ROOT = Path(__file__).resolve().parents[1]
PANELS = ROOT / "triagelattice" / "static" / "js" / "panels.js"

#: The four engines the Settings tab puts in front of an operator, plus the two
#: the build also knows about.  The prompt named four; the roster is six because
#: a provider that is configured but hidden is a provider nobody can switch to.
SPEC_PROVIDERS = ("offline", "mistral", "openai", "ollama")

TEST_KEY = "sf-session-probe-9f2c7a41-not-a-real-credential"


@pytest.fixture(scope="module")
def engine_settings(tmp_path_factory):
    """Settings on their own throwaway data dir.

    Deliberately *not* the session-scoped `settings` fixture: these tests store a
    credential, and a credential that outlives its test would change the answer
    the catalogue gives to a different module's question.
    """
    tmp = tmp_path_factory.mktemp("llm-engine")
    settings = load_settings()
    settings.raw["app"]["db_path"] = str(tmp / "engine.db")
    settings.raw["app"]["audit_path"] = str(tmp / "audit.jsonl")
    settings.ensure_dirs()
    return settings


@pytest.fixture(scope="module")
def client(engine_settings):
    with TestClient(create_app(engine_settings)) as test_client:
        response = test_client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "admin123"}
        )
        assert response.status_code == 200, response.text
        test_client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
        yield test_client


@pytest.fixture(scope="module")
def roster(client):
    return client.get("/api/llm/health").json()["catalogue"]


@pytest.fixture()
def panels_js() -> str:
    return PANELS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def index_html() -> str:
    return (ROOT / "triagelattice" / "static" / "index.html").read_text(encoding="utf-8")


# 1. The roster
def test_mistral_is_a_first_class_provider(roster):
    """The prompt names Mistral; it exists here, classified from its endpoint."""
    entry = next((e for e in roster if e["name"] == "mistral"), None)
    assert entry is not None, f"no mistral in the catalogue: {[e['name'] for e in roster]}"
    assert entry["kind"] == "cloud"
    assert entry["key_required"] is True, "a cloud endpoint must require a credential"
    assert entry["base_url"].startswith("https://api.mistral.ai/v1"), entry["base_url"]
    assert "mistral-small-latest" in entry["models"]
    assert "mistral-large-latest" in entry["models"]
    assert entry["env"] == ["MISTRAL_API_KEY", "SF_MISTRAL_API_KEY"]


def test_the_spec_roster_is_offered(roster):
    """Every engine the Settings tab puts in front of an operator is switchable."""
    names = {entry["name"] for entry in roster}
    missing = [name for name in SPEC_PROVIDERS if name not in names]
    assert not missing, f"the catalogue omits {missing}"
    by_name = {entry["name"]: entry for entry in roster}
    assert by_name["offline"]["kind"] == "offline"
    assert by_name["ollama"]["kind"] == "local", "a loopback endpoint is a local model"
    assert by_name["ollama"]["key_required"] is False
    assert by_name["openai"]["kind"] == "cloud", "gpt-4o is not a local model"
    assert "gpt-4o" in by_name["openai"]["models"]


def test_each_provider_publishes_a_model_roster_and_credential_provenance(roster):
    for entry in roster:
        assert entry["models"], f"{entry['name']} publishes no model suggestions"
        assert entry["model"], f"{entry['name']} publishes no configured model"
        # The configured model is always selectable, even when it postdates this
        # build's suggestion list — otherwise the dropdown could not round-trip.
        assert entry["model"] in entry["models"]
        assert "key_source" in entry, "the UI cannot say where a key came from"
        assert entry["key_source"] in (None, "session", "environment", "config")


def test_build_provider_constructs_mistral_from_config(engine_settings):
    cfg = engine_settings.section("llm")
    provider = build_provider("mistral", cfg, engine_settings)
    assert isinstance(provider, MistralProvider)
    assert provider.name == "mistral"
    assert provider.model == cfg["providers"]["mistral"]["model"]
    assert provider.base_url == "https://api.mistral.ai/v1"
    # Same adapter as Groq/OpenAI/Ollama: adding a provider is configuration.
    assert isinstance(provider, OpenAICompatibleProvider)
    assert isinstance(build_provider("ollama", cfg, engine_settings), OllamaProvider)


def test_the_published_credential_variables_match_the_loader():
    """A UI that names a variable the loader never reads is worse than no UI.

    `PROVIDER_ENV` is what the Settings tab prints; `Settings.API_KEY_ENV` is
    what `api_key()` actually consults.  They are two tables, so they get an
    assertion.  Bedrock is exempt: it resolves through the AWS credential chain,
    not an API key.
    """
    for name in sorted(CLOUD_PROVIDERS - {"bedrock"}):
        assert name in PROVIDER_ENV, f"{name} requires a key but publishes no variable name"
        assert name in API_KEY_ENV, f"{name} requires a key but the loader has no candidate"
        assert PROVIDER_ENV[name] == API_KEY_ENV[name], (
            f"{name}: the Settings tab advertises {PROVIDER_ENV[name]} but the "
            f"loader reads {API_KEY_ENV[name]}"
        )
    assert PROVIDER_ENV["mistral"], "mistral publishes no credential variable"
    assert all(name.isupper() for name in PROVIDER_ENV["mistral"])


def test_the_model_roster_covers_the_documented_models():
    assert "mistral-small-latest" in PROVIDER_MODELS["mistral"]
    assert "mistral-large-latest" in PROVIDER_MODELS["mistral"]
    assert "gpt-4o" in PROVIDER_MODELS["openai"]
    assert PROVIDER_MODELS["ollama"], "a local roster is the point of a local engine"
    for name, models in PROVIDER_MODELS.items():
        assert name in CLOUD_PROVIDERS or name in {"offline", "ollama"}, name
        assert len(models) == len(set(models)), f"{name} offers a model twice"


# 2. Model selection actually reaches the adapter
def test_a_runtime_model_change_reaches_the_adapter(engine_settings, tmp_path):
    """The regression this module was written for.

    `set_provider(name, model)` used to write only the top-level `llm.model`,
    which only Bedrock reads.  For everyone else `build_provider` merges the
    provider block *last*, so the configured model won and the change vanished.
    """
    from triagelattice.llm.router import LLMRouter
    from triagelattice.storage import Database

    settings = load_settings()
    settings.raw["app"]["db_path"] = str(tmp_path / "model.db")
    settings.raw["app"]["audit_path"] = str(tmp_path / "audit.jsonl")
    router = LLMRouter(settings.section("llm"), settings=settings, db=Database(tmp_path / "model.db"))

    info = router.set_provider("mistral", "mistral-large-latest")
    assert info["model"] == "mistral-large-latest", (
        "the switch reported success but the adapter kept the old model"
    )
    assert router.info()["model"] == "mistral-large-latest"
    assert router.provider("mistral").model == "mistral-large-latest"

    # And the other direction: a provider that is not active can still be
    # reconfigured without becoming the active one.
    assert router.set_model("ollama", "qwen2.5:7b") == "qwen2.5:7b"
    assert router.provider_name == "mistral"
    assert router.provider("ollama").model == "qwen2.5:7b"

    with pytest.raises(ValueError):
        router.set_model("mistral", "   ")


def test_health_is_cached_so_a_read_route_cannot_spam_a_vendor(engine_settings, tmp_path, echo_endpoint):
    """A dashboard refresh must not spend a vendor request.

    `GET /api/llm/health` is a *read*, called on every session load and on every
    `provider_switched` broadcast.  Uncached, each call made a fresh outbound
    HTTPS request carrying the deployment's credential — reachable by any
    authenticated viewer, including the read-only demo account.
    """
    from triagelattice.llm.router import LLMRouter
    from triagelattice.storage import Database

    settings = load_settings()
    settings.raw["app"]["db_path"] = str(tmp_path / "health.db")
    settings.raw["app"]["audit_path"] = str(tmp_path / "audit.jsonl")
    # A session credential, so this also proves the vault reaches the adapter
    # through `key_for()`: the echo endpoint answers 200 only to that token.
    settings.credentials = CredentialVault()
    settings.credentials.put("openai", GOOD_TOKEN)
    cfg = settings.section("llm")
    cfg["fallback_chain"] = ["openai"]
    cfg["providers"]["openai"] = {"base_url": echo_endpoint, "model": "gpt-4o"}
    router = LLMRouter(cfg, settings=settings, db=Database(tmp_path / "health.db"))

    first = asyncio.run(router.health())
    assert first["openai"]["ok"] is True
    assert first["openai"]["cached"] is False
    probes_after_first = len(_EchoHandler.received)
    assert probes_after_first == 1

    for _ in range(5):
        cached = asyncio.run(router.health())
        assert cached["openai"]["cached"] is True
        assert cached["openai"]["checked_at"] == first["openai"]["checked_at"]
    assert len(_EchoHandler.received) == probes_after_first, (
        "a read route probed the provider on every call"
    )

    # `max_age=0` is the explicit "probe now" switch, and a provider switch
    # invalidates outright — the panel must never show the previous engine's
    # status as though it belonged to the new one.
    forced = asyncio.run(router.health(max_age=0))
    assert forced["openai"]["cached"] is False
    assert len(_EchoHandler.received) == probes_after_first + 1
    router.set_provider("offline")
    assert asyncio.run(router.health())["offline"]["cached"] is False


# 3. Credentials: in, and never out
def test_the_vault_prefers_a_session_key_over_the_environment(monkeypatch):
    settings = load_settings()
    monkeypatch.setenv("MISTRAL_API_KEY", "from-the-environment")
    assert settings.api_key("mistral") == "from-the-environment"
    assert settings.api_key_source("mistral") == "environment"

    vault = CredentialVault()
    settings.credentials = vault
    assert vault.put("mistral", TEST_KEY) is True
    assert settings.api_key("mistral") == TEST_KEY, "a pasted key must win: it is the newer intent"
    assert settings.api_key_source("mistral") == "session"

    # An empty value is a forget, never a credential: a stored blank would make
    # `has()` true and send `Authorization: Bearer ` on every call.
    assert vault.put("mistral", "   ") is False
    assert settings.api_key("mistral") == TEST_KEY
    assert vault.forget("mistral") is True
    assert settings.api_key("mistral") == "from-the-environment"
    assert settings.api_key_source("mistral") == "environment"
    assert vault.forget("mistral") is False
    assert vault.stats["forgotten"] == 1


def test_the_settings_route_is_admin_only(engine_settings):
    """A credential is the sharpest object this API handles."""
    with TestClient(create_app(engine_settings)) as anonymous:
        assert anonymous.post("/api/llm/settings", json={"provider": "offline"}).status_code == 401
        assert anonymous.post("/api/llm/test", json={"provider": "offline"}).status_code == 401

    for username, password in (("demo", "demo123"), ("analyst", "analyst123")):
        with TestClient(create_app(engine_settings)) as client:
            login = client.post("/api/v1/auth/login", json={"username": username, "password": password})
            assert login.status_code == 200, login.text
            client.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
            assert client.post("/api/llm/settings", json={"provider": "offline"}).status_code == 403
            assert client.post("/api/llm/test", json={"provider": "offline"}).status_code == 403


def test_saving_a_key_reports_presence_and_never_the_material(client, engine_settings):
    saved = client.post(
        "/api/llm/settings", json={"provider": "mistral", "api_key": TEST_KEY}
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["key_present"] is True
    assert body["key_source"] == "session"
    assert body["credential_stored"] is True
    assert body["restart_note"], "an operator must be told a session key dies with the process"

    # Nothing in the response, or in any other route, contains the material.
    health = client.get("/api/llm/health")
    assert TEST_KEY not in saved.text
    assert TEST_KEY not in health.text
    entry = next(e for e in health.json()["catalogue"] if e["name"] == "mistral")
    assert entry["key_present"] is True and entry["key_source"] == "session"
    assert health.json()["credentials"]["held"] >= 1

    # Presence counters are published; the names they refer to are not.
    assert "mistral" not in json.dumps(health.json()["credentials"])

    # The audit chain is a plain text file the whole deployment can read, so the
    # strongest assertion in this file is that the key is not in it — and that
    # the provenance *is*, because "a credential was stored" is the event an
    # investigator needs and "which credential" is the one they must never get.
    audit_text = engine_settings.audit_path.read_text(encoding="utf-8")
    assert TEST_KEY not in audit_text, "the credential reached the audit chain"
    changed = [json.loads(line) for line in audit_text.splitlines() if "llm_settings_changed" in line]
    assert changed, "storing a credential left no record"
    last = changed[-1]
    assert last["payload"]["key_source"] == "session"
    assert last["actor"], "a configuration change with no actor is not an audit record"
    assert "api_key" not in last["payload"]


def test_forgetting_a_key_clears_the_session_credential(client):
    assert client.post("/api/llm/settings", json={"provider": "mistral", "api_key": TEST_KEY}).status_code == 200
    cleared = client.post("/api/llm/settings", json={"provider": "mistral", "forget_key": True})
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["credential_cleared"] is True
    assert cleared.json()["key_present"] is False
    assert cleared.json()["key_source"] is None

    # Erasing what was never there is a no-op, not an error.
    again = client.post("/api/llm/settings", json={"provider": "mistral", "api_key": ""})
    assert again.status_code == 200
    assert again.json()["credential_cleared"] is False


def test_a_change_that_changes_nothing_is_refused(client):
    """The route appends to a hash-chained ledger; a no-op must not append.

    An audit trail that records "something changed" for requests that changed
    nothing is a trail nobody reads by the time it matters.
    """
    response = client.post("/api/llm/settings", json={})
    assert response.status_code == 422
    assert "nothing to change" in response.json()["detail"]


def test_an_unknown_provider_is_refused_with_the_roster(client):
    response = client.post("/api/llm/settings", json={"provider": "gpt-5-mega"})
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "gpt-5-mega" in detail
    assert "mistral" in detail, "the error must name what would have been accepted"


def test_the_offline_reasoner_has_no_model_to_configure(client):
    """Accepting a model name here would imply the template engine had one."""
    response = client.post("/api/llm/settings", json={"provider": "offline", "model": "gpt-4o"})
    assert response.status_code == 422
    assert "offline" in response.json()["detail"]


def test_a_model_outside_the_roster_is_accepted_and_flagged(client):
    """Ollama serves whatever tag was pulled locally; refusing to name it would
    be the wrong kind of strict, so the roster is a suggestion set."""
    response = client.post("/api/llm/settings", json={"provider": "ollama", "model": "qwen3:4b-think"})
    assert response.status_code == 200, response.text
    assert response.json()["model"] == "qwen3:4b-think"
    assert response.json()["model_custom"] is True
    assert response.json()["model"] in response.json()["models"], (
        "a configured model must appear in the picker, or the dropdown cannot "
        "round-trip what the server is actually using"
    )
    # Put it back, so the module leaves the deployment as it found it.
    client.post("/api/llm/settings", json={"provider": "ollama", "model": "llama3.1:8b"})


def test_a_junk_model_name_is_rejected(client):
    for value in ("", "   ", "x" * 200, "bad\nnewline"):
        response = client.post("/api/llm/settings", json={"provider": "groq", "model": value})
        assert response.status_code == 422, f"{value!r} was accepted as a model name"


# 3b. A rejected switch changes nothing
#
# The bug this guards against is a process-wide one, so it is worth stating
# plainly: `LLMRouter.set_provider` used to assign `self.provider_name` and
# *then* discover that the name was not a provider.  The router was left
# pointing at a provider that could not be built, and because the metrics
# endpoint asks the router for the active provider's name, **every** later
# call to `GET /api/metrics` raised - a single bad POST turned the dashboard's
# busiest endpoint into a permanent 500.  The switch is now validated before
# it is applied, and a rejection is a rejection, not a migration.


def test_a_rejected_switch_leaves_the_router_untouched(client, engine_settings):
    """A bad provider name is a 400, and nothing about the router moves.

    The assertions are deliberately about *state*, not about the response:
    a route that returns 400 while having already mutated the router has
    still broken the deployment.
    """
    router = client.app.state.pipeline.router
    before_provider = router.provider_name
    before_chain = list(router.fallback_chain)

    response = client.post("/api/llm/provider", json={"provider": "nope"})
    assert response.status_code == 400, response.text
    assert "nope" in response.json()["detail"]

    assert router.provider_name == before_provider, (
        "the router was pointed at a provider that does not exist"
    )
    assert list(router.fallback_chain) == before_chain, (
        "the fallback chain was edited by a switch that failed"
    )


def test_a_rejected_switch_does_not_break_the_metrics_endpoint(client):
    """The regression that matters: one bad POST must not 500 the dashboard.

    `/api/metrics` asks the router for the active provider's name, so a
    router left pointing at a nonexistent provider turns this endpoint into
    a permanent 500 - and the dashboard polls it constantly.
    """
    assert client.get("/api/metrics").status_code == 200

    assert client.post("/api/llm/provider", json={"provider": "nope"}).status_code == 400

    after = client.get("/api/metrics")
    assert after.status_code == 200, after.text
    assert after.json()["llm"]["provider"], "metrics must still name a provider"

    # And the health route, which walks the fallback chain, must survive too.
    health = client.get("/api/llm/health")
    assert health.status_code == 200, health.text


def test_an_empty_provider_name_is_refused(client):
    for payload in ({"provider": ""}, {"provider": "   "}, {"provider": None}):
        response = client.post("/api/llm/provider", json=payload)
        assert response.status_code == 422, f"{payload!r} was accepted"


def test_a_hand_edited_config_typo_degrades_to_the_offline_reasoner(engine_settings):
    """A typo in the YAML must not take the SOC down.

    The *active* provider is the one named in the config tree, and that file
    can be edited between restarts by hand.  The router therefore degrades to
    the deterministic reasoner and says so, rather than raising a 500 out of
    the middle of a metrics poll.
    """
    from triagelattice.llm.router import LLMRouter

    router = LLMRouter({"provider": "not-a-provider", "model": "x", "fallback_chain": ["offline"]})
    provider = router.active_provider()
    assert provider.name == "offline"
    assert router.is_llm is False
    # The name is still reported as configured - the operator has to be able
    # to see *what* is wrong, not just that something is.
    assert router.provider_name == "not-a-provider"
    # And the name-bearing accessors must not raise either.
    assert router.active_provider_name == "offline"
    assert router.info()["model"]


def test_a_bogus_fallback_chain_entry_cannot_break_the_health_sweep(engine_settings):
    """One bad name in the chain must not 500 the health route.

    The chain is configuration, and configuration can be wrong.  The sweep
    reports the bad entry as unhealthy and carries on.
    """
    import asyncio

    from triagelattice.llm.router import LLMRouter

    router = LLMRouter({"provider": "offline", "fallback_chain": ["offline", "not-a-provider"]})
    report = asyncio.run(router.health(max_age=0))
    assert "offline" in report
    assert report["offline"]["ok"] is True
    assert report["not-a-provider"]["ok"] is False
    assert "unknown LLM provider" in report["not-a-provider"]["error"]


# 4. The probe
def test_the_probe_measures_the_offline_engine_in_process(client):
    response = client.post("/api/llm/test", json={"provider": "offline"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["ok"] is True
    assert isinstance(result["latency_ms"], float)
    assert result["outbound"] is False
    assert "in-process" in (result["note"] or ""), "the UI must not imply a network call happened"
    assert result["error"] is None


def test_a_keyless_cloud_provider_is_not_dialled(client):
    """No credential means nothing to test — and nothing is sent.

    The alternative is an anonymous request to a vendor's API whose 401 gets
    reported as though the endpoint were at fault.  `latency_ms` is null because
    no measurement was taken: a fabricated number is worse than an empty one.
    """
    client.post("/api/llm/settings", json={"provider": "groq", "forget_key": True})
    response = client.post("/api/llm/test", json={"provider": "groq"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["ok"] is False
    assert result["latency_ms"] is None, "a probe that never left the process reported a latency"
    assert result["outbound"] is False
    assert result["note"] == "not probed: nothing was sent"
    assert "GROQ_API_KEY" in result["error"]


def test_the_probe_never_switches_the_active_provider(client):
    before = client.get("/api/llm/health").json()["info"]["provider"]
    for name in ("ollama", "groq", "mistral", "openai"):
        client.post("/api/llm/test", json={"provider": name})
    after = client.get("/api/llm/health").json()["info"]["provider"]
    assert after == before, "probing a provider changed the reasoner"


def test_the_probe_reports_a_real_failure_with_a_real_latency(client):
    """Ollama is not installed in this environment: the honest answer is a
    refused connection, not a green tick."""
    response = client.post("/api/llm/test", json={"provider": "ollama"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert isinstance(result["latency_ms"], float)
    assert result["outbound"] is False, "a loopback endpoint does not leave the host"
    if not result["ok"]:
        assert result["error"], "a failed probe with no reason is not a diagnosis"
        assert result["latency_ms"] > 0, "the attempt was timed, so it took some time"


def test_an_unknown_provider_cannot_be_probed(client):
    assert client.post("/api/llm/test", json={"provider": "nope"}).status_code == 400
    assert client.post("/api/llm/test", json={}).status_code == 422


# 5. The health check presents the credential (loopback echo server)
GOOD_TOKEN = "good-token"


class _EchoHandler(BaseHTTPRequestHandler):
    """`/models` — 200 for the one good bearer token, 401 for anything else."""

    received: list[dict] = []

    def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler's spelling
        _EchoHandler.received.append({"path": self.path, "auth": self.headers.get("Authorization")})
        authorised = self.headers.get("Authorization") == f"Bearer {GOOD_TOKEN}"
        self.send_response(200 if authorised else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data": []}')

    def log_message(self, *args) -> None:  # silence the test output
        return


@pytest.fixture()
def echo_endpoint():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _EchoHandler.received = []
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_health_presents_the_credential_and_names_a_rejection(echo_endpoint):
    """The probe was anonymous for as long as this adapter existed.

    `GET /models` on a cloud endpoint answers 401 to an unauthenticated request,
    so a correctly configured provider reported unhealthy and the operator went
    looking for a bug that was in the health check.  A check that does not
    present the credential does not check the thing it claims to.
    """
    with_key = OpenAICompatibleProvider({"base_url": echo_endpoint, "model": "m"}, api_key=GOOD_TOKEN)
    result = asyncio.run(with_key.health())
    assert result["ok"] is True, result
    assert _EchoHandler.received[-1]["auth"] == f"Bearer {GOOD_TOKEN}", (
        "the probe sent no credential"
    )
    assert "/v1/models" in _EchoHandler.received[-1]["path"]

    anonymous = OpenAICompatibleProvider({"base_url": echo_endpoint, "model": "m"})
    refused = asyncio.run(anonymous.health())
    assert refused["ok"] is False
    assert "401" in refused["error"]
    assert "no credential was sent" in refused["error"]

    wrong = OpenAICompatibleProvider({"base_url": echo_endpoint, "model": "m"}, api_key="stale")
    rejected = asyncio.run(wrong.health())
    assert rejected["ok"] is False
    assert "rejected the credential" in rejected["error"], rejected["error"]


def test_health_reports_an_unreachable_host_as_unreachable():
    """A closed port is a transport error, and it must read like one."""
    provider = OpenAICompatibleProvider({"base_url": "http://127.0.0.1:1/v1", "model": "m"})
    result = asyncio.run(provider.health())
    assert result["ok"] is False
    assert result["error"], "an unreachable host produced no explanation"
    assert "Error" in result["error"] or "error" in result["error"]


# 6. The Settings tab binds to the catalogue, not to a copy of it
def test_the_provider_cards_are_built_from_the_catalogue(panels_js):
    """`PROVIDER_ORDER` is the four the operator chooses between, in order.

    Everything else on the card — the kind, the credential state, the endpoint —
    is read from the published catalogue, so the roster is never hardcoded in
    JavaScript.
    """
    order = re.search(r"PROVIDER_ORDER\s*=\s*\[(.*?)\]", panels_js, re.DOTALL)
    assert order, "panels.js no longer declares the engine order"
    names = re.findall(r'"([a-z_]+)"', order.group(1))
    assert names == list(SPEC_PROVIDERS), (
        f"the Settings tab leads with {names}, not the specified {list(SPEC_PROVIDERS)}"
    )
    assert "orderedCatalogue" in panels_js, "the roster is no longer read from the catalogue"
    assert re.search(r"entry\.key_source", panels_js), (
        "the card no longer discloses where a credential came from — a session "
        "key and an environment key fail differently after a restart"
    )


def test_the_badge_is_patched_the_moment_a_save_lands(panels_js):
    """Update the header badge from the save response.

    The save response is the new truth, so the badge is painted from it before
    the metrics round-trip lands; a refresh confirms rather than corrects it.
    """
    assert "function patchHeaderProvider(" in panels_js
    save = re.search(r"async function applyLlmForm\(\)(.*?)\n}\n", panels_js, re.DOTALL)
    assert save, "applyLlmForm is gone"
    body = save.group(1)
    assert "patchHeaderProvider(result)" in body, "the badge waits for a poll instead of the answer"
    assert "loadLlmSettings()" in body


def test_the_credential_field_is_masked_with_a_toggle(index_html, panels_js):
    field = re.search(r'<input[^>]*id="llm-api-key"[^>]*>', index_html)
    assert field, "the API-key field is gone from the settings form"
    assert 'type="password"' in field.group(0), "the key field is not masked"
    assert 'autocomplete="new-password"' in field.group(0), (
        "a browser may autofill a stored credential into this field"
    )
    toggle = re.search(r'<button[^>]*id="btn-llm-eye"[^>]*>', index_html)
    assert toggle, "the show/hide toggle is gone"
    assert 'aria-pressed="false"' in toggle.group(0), "the toggle does not state its state"
    assert "llm-api-key" in panels_js and "#i-eye-off" in panels_js, (
        "the toggle does not swap the glyph, so 'shown' and 'hidden' look identical"
    )


def test_the_settings_form_never_prefills_a_credential(index_html, panels_js):
    """Nothing the server sends may be typed into the field by the client."""
    field = re.search(r'<input[^>]*id="llm-api-key"[^>]*>', index_html).group(0)
    assert "value=" not in field, "the key field ships with a value"
    assert not re.search(r'\\$\("llm-api-key"\)\.value\s*=\s*[^""\']', panels_js), (
        "panels.js writes a value into the key field"
    )


def test_the_probe_result_is_announced_not_just_coloured(index_html):
    """A verdict carried only by colour is a verdict half the operators miss."""
    region = re.search(r'<div class="probe" id="llm-test-result"[^>]*>', index_html)
    assert region, "the probe result region is gone"
    assert 'role="status"' in region.group(0)
    assert 'aria-live="polite"' in region.group(0)


def test_no_emoji_in_the_new_surfaces(panels_js, index_html):
    """Provider settings use text and SVG icons."""
    emoji = re.compile(
        "[\U0001f300-\U0001faff\U00002600-\U000027bf\U0001f000-\U0001f0ff]"
    )
    for text, label in ((panels_js, "panels.js"), (index_html, "index.html")):
        hits = sorted(set(emoji.findall(text)))
        assert not hits, f"{label} carries emoji: {hits}"
