"""Replay and telemetry ingestion coordinator for SentinelPipeline."""

from __future__ import annotations

import asyncio
import logging
import math
from pathlib import Path
from typing import Any

from triagelattice.errors import DemoModeDisabled
from triagelattice.telemetry.base import TelemetryBatch
from triagelattice.telemetry.factory import build_source

log = logging.getLogger("sf.pipeline.replay")

MAX_REPLAY_SPEED: float = 10_000.0


class ReplayCoordinator:
    """Manages telemetry source lifecycles, replay speed, scenario resolution, and ingestion."""

    def __init__(self, pipeline: Any):
        self.pipeline = pipeline

    @property
    def settings(self):
        return self.pipeline.settings

    def scenario_path(self, name: str) -> Path:
        """Resolve a scenario name to a verified file path with a safe fallback."""
        scenarios = self.settings.get("demo.scenarios", {}) or {}
        root = self.settings.root
        replay_dir = (root / "data" / "replay").resolve()

        def _within_replay_dir(candidate: Path) -> bool:
            try:
                candidate.resolve().relative_to(replay_dir)
            except (ValueError, OSError):
                return False
            return True

        if name in scenarios:
            candidate = root / str(scenarios[name])
            if candidate.exists():
                return candidate

        safe_name = Path(str(name)).name
        if safe_name and safe_name not in {".", ".."}:
            candidate = replay_dir / f"{safe_name}.eve.json"
            if candidate.exists() and _within_replay_dir(candidate):
                return candidate

        default = str(self.settings.get("demo.default_scenario", "lateral_movement"))
        return root / str(scenarios.get(default, f"data/replay/{default}.eve.json"))

    def telemetry_mode(self) -> str:
        """Resolve the active telemetry source: explicit setting first, then profile."""
        forced = str(self.settings.get("telemetry.mode", "") or "").strip().lower()
        if forced in {"replay", "file", "live"}:
            return forced
        modes = self.pipeline.hw.telemetry_modes
        return modes[0] if modes else "replay"

    async def start_replay(
        self, scenario: str | None = None, speed: float | None = None, loop: bool = False
    ) -> dict[str, Any]:
        """Start or switch the telemetry stream."""
        p = self.pipeline
        scenario_name = scenario or str(self.settings.get("demo.default_scenario", "lateral_movement"))
        path = self.scenario_path(scenario_name)
        mode = self.telemetry_mode()

        try:
            sp = float(speed if speed is not None else self.settings.get("demo.default_speed", 25))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"speed must be a number; got {speed!r}") from exc

        if not math.isfinite(sp):
            raise ValueError(f"speed must be a finite number; got {speed!r}")
        if not (1.0 <= sp <= MAX_REPLAY_SPEED):
            raise ValueError(f"speed must be between 1 and {MAX_REPLAY_SPEED:g}; got {sp:g}")

        if mode == "replay" and not p.demo_enabled:
            raise DemoModeDisabled(
                "demo mode is disabled (demo.enabled=false / ENABLE_DEMO_MODE=false): "
                "replays are unavailable; set telemetry.mode to file or live, or enable demo mode."
            )

        await self.stop_telemetry()

        if mode == "live":
            p.source = build_source("live", port=int(self.settings.get("telemetry.live_port", 8555)))
        elif mode == "file":
            eve = str(self.settings.get("telemetry.file_path", "") or "").strip()
            if not eve:
                raise FileNotFoundError(
                    "telemetry.mode is 'file' but telemetry.file_path is empty: "
                    "point it at the eve.json your collector writes"
                )
            target = Path(eve)
            if not target.is_absolute():
                target = self.settings.root / target
            p.source = build_source(
                "file",
                target,
                poll_interval=float(self.settings.get("telemetry.poll_seconds", 1.0)),
                from_start=bool(self.settings.get("telemetry.from_start", False)),
            )
        else:
            p.source = build_source("replay", path, speed=sp, loop=loop)

        p.source.start()
        p.counters["batches"] = 0
        p.paused.set()
        p.ingestion_task = asyncio.create_task(self.ingestion_worker(), name="sf-ingestion")
        info = p.source_info()
        p.publish_system_event(
            "telemetry_started",
            f"telemetry source {mode} started: {info.get('scenario', mode)}",
            info,
        )
        return info

    async def stop_telemetry(self) -> None:
        p = self.pipeline
        if p.ingestion_task and not p.ingestion_task.done():
            p.ingestion_task.cancel()
            try:
                await p.ingestion_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        if p.source is not None:
            p.source.stop()
        p.ingestion_task = None

    def pause(self) -> None:
        self.pipeline.paused.clear()
        self.pipeline.publish_system_event("paused", "ingestion paused by operator")

    def resume(self) -> None:
        self.pipeline.paused.set()
        self.pipeline.publish_system_event("resumed", "ingestion resumed by operator")

    async def ingestion_worker(self) -> None:
        p = self.pipeline
        assert p.source is not None
        batch_size = int(self.settings.get("predictive.batch_size", 40))
        log.info("ingestion worker started (%s)", p.source.kind)
        try:
            while not p.stop_flag:
                await p.paused.wait()
                batch: TelemetryBatch | None = await asyncio.to_thread(
                    p.source.next_batch, batch_size, 0.8
                )
                if batch is None:
                    if p.source.kind == "replay":
                        log.info("replay exhausted")
                        p.publish_system_event(
                            "telemetry_finished", "replay scenario exhausted", p.source_info()
                        )
                        break
                    await asyncio.sleep(0.4)
                    continue
                p.counters["batches"] += 1
                p.counters["alerts"] += len(batch.alert_events())
                await asyncio.to_thread(p.engine.process_batch, batch)
        except asyncio.CancelledError:
            log.info("ingestion worker cancelled")
            raise
        except Exception:  # noqa: BLE001
            log.exception("ingestion worker crashed")
            p.publish_system_event("ingestion_error", "ingestion worker crashed — see server logs")


__all__ = ["DemoModeDisabled", "MAX_REPLAY_SPEED", "ReplayCoordinator"]
