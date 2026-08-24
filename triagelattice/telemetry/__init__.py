"""Telemetry ingestion package (Subsystem 1 entry point, report §5.1.1).

Three interchangeable sources feed the same pipeline:

    replay  — pre-recorded EVE JSON, replayable at N× speed   (all profiles)
    file    — tailing a live eve.json written by Suricata     (STANDARD+)
    live    — UDP JSON listener fed by a Suricata sidecar     (FULL/HIGH_END)

The predictive engine cannot tell which source it is attached to, which is
exactly what §7.7 requires for Fallback Mode: swapping live capture for a
replay must be undetectable downstream.
"""

from triagelattice.telemetry.base import (
    TelemetrySource,
    TelemetryBatch,
    TelemetryStats,
)
from triagelattice.telemetry.factory import build_source
from triagelattice.telemetry.replay import ReplaySource
from triagelattice.telemetry.tailer import FileTailSource
from triagelattice.telemetry.live import LiveSuricataSource

__all__ = [
    "TelemetrySource",
    "TelemetryBatch",
    "TelemetryStats",
    "build_source",
    "ReplaySource",
    "FileTailSource",
    "LiveSuricataSource",
]
