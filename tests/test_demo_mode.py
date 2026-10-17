"""Demo mode as a deployment switch.

The demonstration surface — replays, scenario files, the replay controls — has to
be switchable off without deleting a line of it, because the same build ships to
a laptop that is running a real monitoring deployment and to a room where a
demo is about to be given. This file pins the three layers of that switch: the
configuration (including the `ENABLE_DEMO_MODE` alias), the pipeline (a replay is
refused, host telemetry is not), and the routes (`409` with an actionable
sentence, and an empty scenario list rather than an error).

It also proves the *other* half: with the flag on, the live/file paths still work,
so switching the demo off cannot strand an operator with no source at all.
"""

from __future__ import annotations

import asyncio
import json
import pathlib

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.pipeline import DemoModeDisabled, SentinelPipeline


# configuration layer
def test_demo_mode_is_on_by_default():
    assert load_settings(environ={}).get("demo.enabled", None) is True


def test_the_environment_alias_disables_the_demo_surface():
    """`ENABLE_DEMO_MODE=false` is the spelling the deployment guide documents."""
    settings = load_settings(environ={"ENABLE_DEMO_MODE": "false"})
    assert settings.get("demo.enabled") is False


def test_the_native_variable_wins_over_the_alias():
    settings = load_settings(environ={"ENABLE_DEMO_MODE": "true", "SF_DEMO__ENABLED": "false"})
    assert settings.get("demo.enabled") is False


def test_an_empty_alias_is_not_an_override():
    """`ENABLE_DEMO_MODE=` in a half-written .env must not turn the flag off."""
    assert load_settings(environ={"ENABLE_DEMO_MODE": ""}).get("demo.enabled") is True


def test_the_telemetry_source_defaults_to_the_profile():
    pipeline = _pipeline(load_settings())
    assert pipeline._telemetry_mode() == pipeline.hw.telemetry_modes[0]


def test_an_explicit_source_beats_the_profile():
    """A CONSTRAINED box may still tail a file the operator points it at."""
    settings = load_settings(overrides={"telemetry": {"mode": "file"}})
    pipeline = _pipeline(settings)
    assert pipeline.hw.telemetry_modes == ["replay"]
    assert pipeline._telemetry_mode() == "file"


# pipeline layer
def _pipeline(settings) -> SentinelPipeline:
    return SentinelPipeline(settings)


def _settings(tmp_path, **overrides):
    settings = load_settings(overrides=overrides)
    settings.raw["app"]["db_path"] = str(tmp_path / "demo.db")
    settings.raw["app"]["audit_path"] = str(tmp_path / "demo_audit.jsonl")
    settings.raw.setdefault("auth", {})["secret_key"] = "test-key-" + "0" * 24
    settings.raw.setdefault("integrations", {})["enabled"] = False
    settings.ensure_dirs()
    return settings


def test_a_replay_is_refused_with_the_demo_flag_off(tmp_path):
    pipeline = _pipeline(_settings(tmp_path, demo={"enabled": False}))
    with pytest.raises(DemoModeDisabled) as excinfo:
        asyncio.run(pipeline.start_replay("lateral_movement", speed=2000))
    message = str(excinfo.value)
    # The sentence has to name the key an operator would change, and the way out.
    assert "demo.enabled" in message
    assert "ENABLE_DEMO_MODE" in message
    assert "telemetry.mode" in message


def test_file_mode_without_a_path_names_the_key_that_is_missing(tmp_path):
    pipeline = _pipeline(_settings(tmp_path, telemetry={"mode": "file", "file_path": ""}))
    with pytest.raises(FileNotFoundError) as excinfo:
        asyncio.run(pipeline.start_replay())
    assert "telemetry.file_path" in str(excinfo.value)


def test_the_file_source_tails_a_live_eve_json(tmp_path):
    """The host-telemetry path: append to the file, the pipeline ingests it.

    This is the mechanism a Sysmon/auditd/OSQuery JSON pipeline uses, so it is
    tested against a real file rather than a mock: the tailer has to notice the
    growth, parse an EVE record and hand a batch to the ingestion worker.
    """
    eve = tmp_path / "eve.json"
    eve.write_text("", encoding="utf-8")
    settings = _settings(
        tmp_path,
        demo={"enabled": False},
        telemetry={"mode": "file", "file_path": str(eve), "poll_seconds": 0.05},
    )
    pipeline = _pipeline(settings)

    async def drive():
        info = await pipeline.start_replay()
        assert info["mode"] == "file"
        assert info["kind"] == "file"
        with eve.open("a", encoding="utf-8") as handle:
            for port in (22, 3389, 445):
                handle.write(json.dumps({
                    "timestamp": "2026-10-04T12:00:00.000000+0000",
                    "event_type": "alert",
                    "src_ip": "10.20.30.40",
                    "dest_ip": "192.168.1.50",
                    "dest_port": port,
                    "proto": "TCP",
                    "alert": {"signature_id": 2001219, "signature": "ET SCAN ssh brute force",
                              "category": "Attempted Administrator Privilege Gain", "severity": 1},
                }) + "\n")
        for _ in range(200):                     # up to ~10 s, then give up loudly
            if pipeline.counters.get("alerts", 0) >= 3:
                break
            await asyncio.sleep(0.05)
        await pipeline.stop_telemetry()
        return dict(pipeline.counters)

    counters = asyncio.run(drive())
    assert counters.get("alerts", 0) >= 3, counters
    assert counters.get("batches", 0) >= 1, counters


def test_an_ingested_batch_becomes_an_incident(tmp_path):
    """End of the file-mode path: raw EVE records become an incident.

    The engine takes a `TelemetryBatch` of *raw* event dictionaries — the same
    shape the tailer reads off disk — and returns the incidents it created, so
    this is the parse → score → correlate step with no LLM and no replay file.
    """
    from triagelattice.telemetry.base import TelemetryBatch

    pipeline = _pipeline(_settings(tmp_path, demo={"enabled": False}))
    events = [
        {
            "timestamp": "2026-10-04T12:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "10.20.30.40",
            "dest_ip": "192.168.1.50",
            "dest_port": port,
            "proto": "TCP",
            "alert": {
                "signature_id": 2001219,
                "signature": "ET SCAN SMB probe",
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1,
            },
        }
        for port in (445, 139, 135, 3389, 22, 8080)
    ]
    incidents = pipeline.engine.process_batch(TelemetryBatch(source="test", events=events))
    assert incidents, "six CRITICAL alerts on one host must raise an incident"
    assert all(incident.incident_id.startswith("INC-") for incident in incidents)


# route layer
@pytest.fixture(scope="module")
def offline_app(tmp_path_factory):
    """A second app whose demo flag is off, in its own database."""
    tmp = tmp_path_factory.mktemp("demo-off")
    settings = load_settings(overrides={"demo": {"enabled": False}, "integrations": {"enabled": False}})
    settings.raw["app"]["db_path"] = str(tmp / "off.db")
    settings.raw["app"]["audit_path"] = str(tmp / "off_audit.jsonl")
    settings.raw.setdefault("auth", {})["secret_key"] = "test-key-off-" + "0" * 20
    settings.ensure_dirs()
    return create_app(settings)


@pytest.fixture(scope="module")
def analyst(offline_app):
    client = TestClient(offline_app)
    client.__enter__()
    response = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"})
    assert response.status_code == 200, response.text
    client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
    yield client
    client.__exit__(None, None, None)


def test_the_replay_route_answers_409_while_demo_mode_is_off(analyst):
    response = analyst.post("/api/demo/start", json={"scenario": "lateral_movement"})
    assert response.status_code == 409
    assert "demo.enabled" in response.json()["detail"]


def test_the_scenario_list_is_empty_rather_than_an_error(analyst):
    body = analyst.get("/api/scenarios").json()
    assert body["demo_enabled"] is False
    assert body["scenarios"] == []
    assert body["telemetry_mode"]


def test_the_system_payload_publishes_the_flag_and_the_source(analyst):
    body = analyst.get("/api/system").json()
    assert body["demo"]["enabled"] is False
    assert body["demo"]["default_scenario"]
    assert body["telemetry"]["mode"] in {"replay", "file", "live"}
    assert body["telemetry"]["demo_enabled"] is False


def test_the_non_replay_controls_still_work(analyst):
    """Pause/resume/stop are telemetry controls, not demo controls: an operator
    watching a live feed needs them with the demo surface switched off."""
    for route in ("/api/demo/pause", "/api/demo/resume", "/api/demo/stop"):
        assert analyst.post(route).status_code == 200, route


# boot-time ingestion (the same flag has to work with the demo switched off)
def _boot(settings, tmp):
    settings.raw["app"]["db_path"] = str(tmp / "boot.db")
    settings.raw["app"]["audit_path"] = str(tmp / "boot_audit.jsonl")
    settings.raw.setdefault("auth", {})["secret_key"] = "test-key-boot-" + "0" * 20
    settings.ensure_dirs()
    return TestClient(create_app(settings))


def test_boot_time_autostart_declines_a_replay_without_crashing(tmp_path):
    """`telemetry.autostart: true` with demo mode off is a configuration answer.

    The laptop that ships with the demo removed still has `autostart: true` in
    its site file. Booting has to log a sentence and carry on, not traceback —
    the operator asked for a source it is not allowed to start.
    """
    settings = load_settings(
        overrides={
            "demo": {"enabled": False},
            "telemetry": {"autostart": True, "mode": "replay"},
            "integrations": {"enabled": False},
        }
    )
    with _boot(settings, tmp_path) as client:
        assert client.get("/api/health").status_code in (200, 404)
        pipeline = client.app.state.pipeline
        assert pipeline.source_info()["running"] is False
        assert pipeline.source_info()["mode"] == "replay"


def test_boot_time_autostart_starts_a_configured_file_source(tmp_path):
    """The monitored-host spelling: demo off, file mode, autostart on."""
    eve = tmp_path / "eve.json"
    eve.write_text(
        json.dumps(
            {
                "timestamp": "2026-10-04T15:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "10.20.30.40",
                "dest_ip": "192.168.1.50",
                "dest_port": 445,
                "alert": {"signature_id": 2001219, "signature": "ET ATTACK", "severity": 1},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    settings = load_settings(
        overrides={
            "demo": {"enabled": False},
            "telemetry": {"autostart": True, "mode": "file", "file_path": str(eve)},
            "integrations": {"enabled": False},
        }
    )
    with _boot(settings, tmp_path) as client:
        info = client.app.state.pipeline.source_info()
        assert info["running"] is True
        assert info["kind"] == "file"
        assert info["demo_enabled"] is False


def test_the_start_payload_names_the_mode_it_started(tmp_path):
    """A file source started through the route must not claim a scenario name."""
    eve = tmp_path / "eve2.json"
    eve.write_text("", encoding="utf-8")
    settings = load_settings(
        overrides={
            "demo": {"enabled": True},
            "telemetry": {"mode": "file", "file_path": str(eve)},
            "integrations": {"enabled": False},
        }
    )
    with _boot(settings, tmp_path) as client:
        response = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"})
        client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
        started = client.post("/api/demo/start", json={})
        assert started.status_code == 200, started.text
        body = started.json()
        assert body["mode"] == "file"
        assert body["scenario"] is None
        assert body["source"]["kind"] == "file"


def test_a_replay_still_names_its_scenario(tmp_path):
    settings = load_settings(
        overrides={"demo": {"enabled": True}, "integrations": {"enabled": False}}
    )
    with _boot(settings, tmp_path) as client:
        response = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"})
        client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
        body = client.post("/api/demo/start", json={"scenario": "lateral_movement"}).json()
        assert body["mode"] == "replay"
        assert body["scenario"] == "lateral_movement"


# the command line refuses a combination that cannot work
def _run_cli(*args):
    """Run the server module in a child process and return (exit code, stderr)."""
    import subprocess
    import sys

    root = pathlib.Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-m", "triagelattice", *args, "--port", "8155"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc.returncode, proc.stderr


def test_an_explicit_replay_source_with_demo_off_exits_2():
    """`--no-demo --source replay` is a contradiction; say so before binding."""
    code, err = _run_cli("--no-demo", "--source", "replay")
    assert code == 2, err
    assert "--source replay" in err and "watch a real host" in err


def test_explicit_file_mode_without_a_path_exits_2():
    """`--source file` with no `--eve` cannot work, and failing at boot beats silence."""
    code, err = _run_cli("--no-demo", "--source", "file")
    assert code == 2, err
    assert "telemetry.file_path is empty" in err
    assert "SF_EVE_PATH" in err


def test_the_agent_frame_reports_the_counters_it_cannot_invent(tmp_path):
    """`parse_errors` and `events_ignored` come from the source, not from a default.

    A field read from the wrong object holds a permanent zero, which is the most
    expensive kind of wrong: it reads as healthy. So the file below carries one
    unparsable line and one non-alert record on purpose, and the frame has to
    report both — along with the queue belonging to the swarm, where it is
    consumed, rather than to ingestion, which pulls and cannot build a backlog.
    """
    eve = tmp_path / "eve.json"
    alert = {
        "timestamp": "2026-10-04T12:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.20.30.40",
        "dest_ip": "192.168.1.50",
        "dest_port": 445,
        "proto": "TCP",
        "alert": {"signature_id": 2001219, "signature": "ET SCAN SMB probe",
                  "category": "Attempted Administrator Privilege Gain", "severity": 1},
    }
    eve.write_text(
        "\n".join([json.dumps(alert)] * 5) + "\n"
        + "this line is not JSON\n"
        + json.dumps({"event_type": "flow"}) + "\n",
        encoding="utf-8",
    )
    client = _boot(_settings(tmp_path, demo={"enabled": False}), tmp_path)
    with client:
        pipeline = client.app.state.pipeline
        client.app.state.settings.raw["telemetry"]["mode"] = "file"
        client.app.state.settings.raw["telemetry"]["file_path"] = str(eve)
        client.app.state.settings.raw["telemetry"]["from_start"] = True

        async def drive():
            await pipeline.start_replay()
            for _ in range(80):
                if pipeline.counters.get("alerts", 0) >= 5:
                    break
                await asyncio.sleep(0.05)
            await pipeline.stop_telemetry()
            return pipeline.agent_stats()

        frame = asyncio.run(drive())

    assert "queue_depth" not in frame["ingestion"], "ingestion pulls; it has no backlog to report"
    assert frame["ingestion"]["alerts"] >= 5, frame["ingestion"]
    assert frame["ingestion"]["parse_errors"] >= 1, frame["ingestion"]
    assert frame["ingestion"]["events_ignored"] >= 1, frame["ingestion"]
    assert frame["swarm"]["queue_capacity"] >= 1
    assert 0 <= frame["swarm"]["queue_depth"] <= frame["swarm"]["queue_capacity"]
