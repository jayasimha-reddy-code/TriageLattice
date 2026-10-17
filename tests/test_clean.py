"""The cleanup tool must never remove anything the program needs.

`tools/clean.py` is the one thing in this repository that deletes files, so it is
the one thing that needs a test proving what it *will not* touch: the shipped
configuration, the source, the fixtures and the seed corpora are as important as
the artefacts it does remove. A dry run must also remove nothing at all — the
flag exists so an operator can read the plan before committing to it.
"""

from __future__ import annotations

import pathlib
import sys


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import clean  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent

SHIPPED = (
    "config/",
    "triagelattice/config.py",
    "triagelattice/app.py",
    "triagelattice/static/js/app.js",
    "triagelattice/static/css/theme.css",
    "tests/conftest.py",
    "tools/clean.py",
    "README.md",
    "requirements.txt",
    "data/intel_seed.json",
    "data/replay/lateral_movement.eve.json",
)


def test_the_plan_never_touches_a_shipped_path():
    stripped = {ROOT / rel for rel in (
        "data/intel_seed.json", "data/replay/lateral_movement.eve.json", "data/replay/ransomware.eve.json",
        "data/replay/cloud_exfil.eve.json",
    )}
    for include_state in (False, True):
        for include_deps in (False, True):
            paths = clean.collect(include_state=include_state, include_deps=include_deps)
            for path in paths:
                assert path not in stripped, f"{path} is a seed corpus, not an artefact"
                rel = path.relative_to(ROOT).as_posix()
                for shipped in SHIPPED:
                    assert not (rel == shipped or rel.startswith(shipped)), f"{rel} is shipped"
                # the source tree is only ever touched for bytecode
                if rel.startswith("triagelattice/") or rel.startswith("tests/") or rel.startswith("tools/"):
                    assert path.name in clean.BUILD_DIRS or rel.endswith((".pyc", ".pyo")) or path.name in (
                        ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache"
                    ), f"{rel} is source, not an artefact"


def test_the_full_plan_keeps_the_tree_inside_the_root():
    for path in clean.collect(include_state=True, include_deps=True):
        assert ROOT in path.parents, f"{path} escapes the repository root"


def test_state_targets_are_the_things_a_restart_recreates():
    for rel in clean.STATE_PATHS:
        assert rel.startswith("data/"), f"{rel} should live under data/"
    assert "data/auth/jwt.key" in clean.STATE_PATHS, "the signing key is runtime state"


def test_a_dry_run_deletes_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(clean, "ROOT", tmp_path)
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "x.pyc").write_bytes(b"payload")
    (tmp_path / "keep.py").write_text("print('shipped')", encoding="utf-8")

    assert clean.main(["--dry-run"]) == 0
    assert (tmp_path / "__pycache__" / "x.pyc").exists(), "a dry run removed a file"
    assert "would remove" in capsys.readouterr().out


def test_a_real_run_removes_build_artefacts_and_leaves_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr(clean, "ROOT", tmp_path)
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "x.pyc").write_bytes(b"payload")
    (tmp_path / "scratch.tmp").write_text("scratch", encoding="utf-8")
    (tmp_path / "keep.py").write_text("print('shipped')", encoding="utf-8")

    assert clean.main(["--quiet"]) == 0
    assert not (tmp_path / "__pycache__").exists()
    assert not (tmp_path / "scratch.tmp").exists()
    assert (tmp_path / "keep.py").exists()


def test_a_clean_tree_reports_clean(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(clean, "ROOT", tmp_path)
    (tmp_path / "keep.py").write_text("print('shipped')", encoding="utf-8")
    assert clean.main([]) == 0
    assert "already clean" in capsys.readouterr().out


def test_a_nested_match_reports_the_parent_once(tmp_path, monkeypatch):
    """`__pycache__` inside a `.venv` is one deletion, not two."""
    monkeypatch.setattr(clean, "ROOT", tmp_path)
    venv = tmp_path / ".venv" / "lib" / "__pycache__"
    venv.mkdir(parents=True)
    (venv / "x.pyc").write_bytes(b"payload")
    paths = clean.collect(include_state=False, include_deps=True)
    assert [p.name for p in paths] == [".venv"], paths
