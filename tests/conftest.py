"""Shared pytest fixtures.

Tests deliberately run against the **real** subsystems rather than mocks
wherever possible: the PolicyGuardian matrix, the audit chain, the offline LLM
provider and the deterministic predictive engine are all cheap and
reproducible, so testing them for real is both faster and more convincing than
testing doubles.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.audit import AuditLog  # noqa: E402
from triagelattice.config import load_settings  # noqa: E402
from triagelattice.governance.assets import AssetRegistry  # noqa: E402
from triagelattice.governance.guardian import PolicyGuardian  # noqa: E402
from triagelattice.llm.router import LLMRouter  # noqa: E402


@pytest.fixture(scope="session")
def settings(tmp_path_factory):
    """Settings pointed at a throwaway data directory."""
    tmp = tmp_path_factory.mktemp("sf")
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp / "test.db")
    s.raw["app"]["audit_path"] = str(tmp / "audit.jsonl")
    s.ensure_dirs()
    return s


@pytest.fixture
def registry(settings):
    return AssetRegistry.from_yaml(settings.assets_path)


@pytest.fixture
def guardian(registry, settings, tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    g = PolicyGuardian(registry, settings.section("policy"), audit=audit)
    g.audit_for_test = audit  # convenience handle
    return g


@pytest.fixture
def router(settings, tmp_path):
    cfg = settings.section("llm")
    cfg["provider"] = "offline"
    cfg["fallback_chain"] = ["offline"]
    from triagelattice.storage import Database

    return LLMRouter(cfg, settings=settings, db=Database(tmp_path / "router.db"))


@pytest.fixture(scope="session")
def replay_path():
    path = ROOT / "data" / "replay" / "lateral_movement.eve.json"
    if not path.exists():  # pragma: no cover
        pytest.skip("replay scenario missing — run tools/make_scenarios.py")
    return path
