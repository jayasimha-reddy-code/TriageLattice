"""Hardware Profiler (report §5.3.5, NFR1).

Detects available RAM, CPU count and Docker availability at startup and
selects the richest deployment profile the machine can actually sustain.
This is what lets the same codebase run on an 8 GB student laptop
(replay-only, CONSTRAINED/STANDARD) and a 16–32 GB workstation
(live Suricata + CALDERA, FULL/HIGH_END) without code changes.

The profiler never *enables* a capability the host cannot support; it only
ever narrows scope.  That "narrow, never widen" rule is what makes the
adaptive behaviour safe to run unattended.
"""

from __future__ import annotations

import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path

try:  # psutil is optional; we fall back to /proc and sysconf
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


class Profile(str, Enum):
    """The hardware profile detection adapts to, ordered by capability."""
    CONSTRAINED = "CONSTRAINED"
    STANDARD = "STANDARD"
    FULL = "FULL"
    HIGH_END = "HIGH_END"


@dataclass
class HardwareReport:
    """Immutable snapshot of the host's capabilities."""

    profile: Profile
    total_ram_gb: float
    available_ram_gb: float
    cpu_count: int
    platform: str
    python: str
    docker_available: bool
    docker_detail: str
    telemetry_modes: list[str]
    ml_enabled: bool
    live_capture: bool
    gnn_eligible: bool
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["profile"] = self.profile.value
        return data


# Low-level probes
def total_ram_gb() -> float:
    """Total physical RAM in GiB."""
    if psutil is not None:
        return round(psutil.virtual_memory().total / (1024**3), 2)
    # Linux fallback: /proc/meminfo
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text().splitlines():
            if line.startswith("MemTotal:"):
                kb = float(line.split()[1])
                return round(kb / (1024**2), 2)
    # POSIX fallback
    try:  # pragma: no cover
        pages = os_sysconf("SC_PHYS_PAGES")
        page_size = os_sysconf("SC_PAGE_SIZE")
        return round(pages * page_size / (1024**3), 2)
    except Exception:
        return 8.0  # conservative assumption


def available_ram_gb() -> float:
    """Return available physical memory in gibibytes, or 50% of total RAM when unreportable."""
    if psutil is not None:
        return round(psutil.virtual_memory().available / (1024**3), 2)
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return round(float(line.split()[1]) / (1024**2), 2)
    return total_ram_gb() * 0.5


def os_sysconf(name: str) -> int:  # pragma: no cover - POSIX only
    """Call ``os.sysconf`` by name, returning 0 when the platform does not provide it."""
    import os

    key = getattr(os, name, None)
    if key is None or not hasattr(os, "sysconf"):
        return 0
    try:
        return int(os.sysconf(key))
    except (AttributeError, ValueError, OSError):
        return 0


def check_docker(timeout: int = 4) -> tuple[bool, str]:
    """Return (available, human-readable detail).

    We require the daemon to *answer*, not merely the client binary to exist —
    a stopped Docker Desktop is the single most common demo-day failure, and
    we would rather degrade to replay than hang waiting on it.
    """
    if shutil.which("docker") is None:
        return False, "docker client not found on PATH"
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=timeout,
            # The return code is inspected below, so a non-zero exit must not
            # raise: "docker daemon not reachable" is a different answer from
            # "docker is not installed", and both are degradation, not failure.
            check=False,
        )
    except Exception as exc:  # timeout, permission, etc.
        return False, f"docker probe failed: {type(exc).__name__}"
    if proc.returncode != 0:
        return False, "docker daemon not reachable"
    return True, f"docker server {proc.stdout.strip() or 'ok'}"


def lan_peer_probe(port: int = 8000, timeout: float = 0.35) -> str | None:
    """Best-effort scan for a TriageLattice peer on the local /24 (DISTRIBUTED).

    Only inspects a handful of plausible addresses and never blocks startup for
    longer than a fraction of a second per host.
    """
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        prefix = ".".join(hostname_ip.split(".")[:3])
    except Exception:
        return None
    for last in (5, 10, 20, 30, 50, 100, 101, 102):
        candidate = f"{prefix}.{last}"
        try:
            with socket.create_connection((candidate, port), timeout=timeout):
                return candidate
        except OSError:
            continue
    return None


# Profiler
class HardwareProfiler:
    """Selects the operating profile.  Pure function of the detected facts."""

    def __init__(self, thresholds: dict | None = None, override: str = "auto"):
        self.thresholds = thresholds or {"constrained": 8, "standard": 14, "full": 24}
        self.override = (override or "auto").upper()

    def _pick_profile(self, ram_gb: float, docker_ok: bool) -> tuple[Profile, list[str], bool]:
        t = self.thresholds
        constrained_at = float(t.get("constrained", 8))
        standard_at = float(t.get("standard", 14))
        full_at = float(t.get("full", 24))
        notes: list[str] = []

        if ram_gb >= full_at:
            profile = Profile.HIGH_END
        elif ram_gb >= standard_at:
            profile = Profile.FULL
        elif ram_gb >= constrained_at:
            profile = Profile.STANDARD
        else:
            profile = Profile.CONSTRAINED

        # Docker is only relevant for FULL and up; absent Docker we cap at
        # STANDARD (replay/file telemetry still gives full ML capability).
        if profile in (Profile.FULL, Profile.HIGH_END) and not docker_ok:
            notes.append("docker unavailable -> capped at STANDARD (replay telemetry)")
            profile = Profile.STANDARD

        # Live packet capture requires Docker (Suricata sidecar).
        live = profile in (Profile.FULL, Profile.HIGH_END) and docker_ok
        return profile, notes, live

    def detect(self, distributed_peer: str | None = None) -> HardwareReport:
        ram = total_ram_gb()
        avail = available_ram_gb()
        cpus = _cpu_count()
        docker_ok, docker_detail = check_docker()
        reasons: list[str] = []

        profile, notes, live = self._pick_profile(ram, docker_ok)
        reasons.extend(notes)
        reasons.append(f"detected {ram:.1f} GiB RAM across {cpus} CPU(s)")

        if distributed_peer:
            reasons.append(f"LAN peer discovered at {distributed_peer} (DISTRIBUTED topology)")
        elif profile is Profile.STANDARD:
            reasons.append("single-node STANDARD: replay/file telemetry, full ML pipeline")

        # CONSTRAINED: 4–8 GB.  We keep the ML path but shrink the graph and
        # disable PageRank-recomputation every batch to hold the memory line.
        ml_enabled = ram >= 4.0
        if not ml_enabled:
            reasons.append("ML disabled: memory below CONSTRAINED floor — alert-only mode")
        elif profile is Profile.CONSTRAINED:
            reasons.append("CONSTRAINED: reduced graph size, deferred PageRank")

        # HIGH-END is the only profile eligible for the GNN stretch goal (needs
        # headroom for ONNX runtime alongside the rest of the stack).
        gnn = profile is Profile.HIGH_END

        # Runtime safety valve: if free memory is critically low, drop a rung.
        if avail < 0.9 and profile in (Profile.FULL, Profile.HIGH_END):  # pragma: no cover
            profile = Profile.STANDARD
            live = False
            reasons.append(f"only {avail:.2f} GiB free -> demoted to STANDARD at runtime")

        return HardwareReport(
            profile=profile,
            total_ram_gb=ram,
            available_ram_gb=avail,
            cpu_count=cpus,
            platform=f"{platform.system()} {platform.release()}",
            python=platform.python_version(),
            docker_available=docker_ok,
            docker_detail=docker_detail,
            telemetry_modes=self.telemetry_modes(profile),
            ml_enabled=ml_enabled,
            live_capture=live,
            gnn_eligible=gnn,
            reasons=reasons,
        )

    def telemetry_modes(self, profile: Profile) -> list[str]:
        table = {
            Profile.CONSTRAINED: ["replay"],
            Profile.STANDARD: ["replay", "file"],
            Profile.FULL: ["replay", "file", "live"],
            Profile.HIGH_END: ["replay", "file", "live"],
        }
        if self.override in Profile.__members__ and self.override != "AUTO":
            return table[Profile[self.override]]
        return table[profile]

    def apply_override(self, report: HardwareReport) -> HardwareReport:
        """Operator force-profile (``profile.override``) — used for demos."""
        if self.override not in Profile.__members__ or self.override == "AUTO":
            return report
        forced = Profile[self.override]
        report.profile = forced
        report.telemetry_modes = self.telemetry_modes(forced)
        report.ml_enabled = forced is not Profile.CONSTRAINED
        report.live_capture = forced in (Profile.FULL, Profile.HIGH_END) and report.docker_available
        report.gnn_eligible = forced is Profile.HIGH_END
        report.reasons.append(f"profile.override={forced.value} (operator forced)")
        return report


def _cpu_count() -> int:
    try:
        import os

        return os.cpu_count() or 1
    except Exception:  # pragma: no cover
        return 1


__all__ = ["Profile", "HardwareReport", "HardwareProfiler", "total_ram_gb", "check_docker"]
