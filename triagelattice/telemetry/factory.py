"""Telemetry source factory."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from triagelattice.telemetry.base import TelemetrySource


def build_source(kind: str, scenario_path: str | Path | None = None, **kwargs) -> TelemetrySource:
    """Factory used by the API and the CLI."""
    kind = (kind or "replay").lower()
    if kind == "replay":
        from triagelattice.telemetry.replay import ReplaySource

        if scenario_path is None:
            raise ValueError("replay source requires a scenario path")
        return ReplaySource(Path(scenario_path), **kwargs)
    if kind == "file":
        from triagelattice.telemetry.tailer import FileTailSource

        if scenario_path is None:
            raise ValueError("file source requires a path to eve.json")
        return FileTailSource(Path(scenario_path), **kwargs)
    if kind == "live":
        from triagelattice.telemetry.live import LiveSuricataSource

        return LiveSuricataSource(**kwargs)
    raise ValueError(f"unknown telemetry source: {kind}")


__all__ = ["build_source"]
