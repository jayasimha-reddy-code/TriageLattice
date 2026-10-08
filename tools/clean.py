#!/usr/bin/env python3
"""Remove the artefacts a run leaves behind, without touching anything shipped.

Three kinds of file live under this repository and only two of them are the
program's:

* **shipped** — `config/`, `triagelattice/`, `static/`, `tests/`, `tools/`, the
  documentation, and the seed corpora in `data/` that the offline mode needs
  (`intel_seed.json`, `data/replay/*.eve.json`). Never touched by any flag.
* **runtime** — the incident database, the audit ledger, the JWT signing key,
  the checkpoint file, the CISA mirror, the generated reports. Recreated on the
  next start; deleting them is what "a fresh slate" means.
* **build** — `__pycache__`, `.pytest_cache`, `.mypy_cache`, the virtual
  environment, coverage output, scratch files.

`--all` removes runtime *and* build; `--state` removes only the runtime state (a
fresh demo with the code and the corpora intact); the default is build only, so
a bare `python tools/clean.py` is always safe to run mid-work. Nothing is ever
removed outside the repository root, and `--dry-run` prints the plan.

    python tools/clean.py                # build artefacts
    python tools/clean.py --state        # runtime state, keep the code
    python tools/clean.py --all          # both, plus scratch files
    python tools/clean.py --all --dry-run
"""

from __future__ import annotations

import argparse
import fnmatch
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# The report is printed with box-drawing characters.  A stock Windows console
# encodes stdout as cp1252 and those characters are not in that code page, so
# the report would die half-printed.  `triagelattice.console` owns the fix; the
# fallback keeps this tool working even in an environment where the package
# cannot be imported (which is exactly when a tree needs cleaning).
try:
    from triagelattice.console import enable_unicode_console
except Exception:  # pragma: no cover - only when the package is unimportable
    def enable_unicode_console(stream=None) -> None:
        for name in ("stdout", "stderr"):
            handle = getattr(sys, name, None)
            reconfigure = getattr(handle, "reconfigure", None)
            if reconfigure is None:
                continue
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError, AttributeError):
                pass

enable_unicode_console()

#: Directories removed wholesale, anywhere in the tree.
BUILD_DIRS = ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache", "htmlcov", ".coverage*")
#: File patterns removed by name.
BUILD_FILES = ("*.pyc", "*.pyo", "*.orig", "*.rej", "*.tmp", "*.bak", "*.log")

#: Runtime state. Deleting these is recoverable — the next start recreates each
#: one — and is exactly what a fresh demonstration needs.
STATE_PATHS = (
    "data/triagelattice.db",
    "data/triagelattice.db-wal",
    "data/triagelattice.db-shm",
    "data/checkpoints.sqlite",
    "data/cisa_kev.json",
    "data/audit/audit_log.jsonl",
    "data/audit/audit_log.jsonl.lock",
    "data/auth/jwt.key",
)
#: Generated output, removed with `--all` but not with `--state`: an operator
#: mid-investigation keeps the reports and clears the database.
OUTPUT_DIRS = ("reports",)

#: The virtual environment and dependency trees, removed only with `--all`.
DEP_DIRS = (".venv", "venv", "env", "node_modules", ".next", "dist", "build", "target")


def _size(path: pathlib.Path) -> str:
    if path.is_file():
        return f"{path.stat().st_size:>9,} B"
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return f"{total:>9,} B"


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def collect(include_state: bool, include_deps: bool) -> list[pathlib.Path]:
    """Return the paths to remove, deepest last, skipping anything shipped.

    Args:
        include_state: Also remove the runtime database, ledger and key.
        include_deps: Also remove virtual environments and dependency trees.

    Returns:
        A sorted list of existing paths.
    """
    targets: list[pathlib.Path] = []

    for path in sorted(ROOT.rglob("*")):
        if any(part in {".git"} for part in path.relative_to(ROOT).parts):
            continue
        if path.is_dir() and path.name in BUILD_DIRS:
            targets.append(path)
        elif path.is_file() and _matches(path.name, BUILD_FILES):
            targets.append(path)

    if include_state:
        targets.extend(ROOT / rel for rel in STATE_PATHS)
        targets.extend(ROOT / rel for rel in OUTPUT_DIRS)

    if include_deps:
        for rel in DEP_DIRS:
            candidate = ROOT / rel
            if candidate.exists() and not str(candidate).startswith(str(ROOT / "config")):
                targets.append(candidate)

    # A directory and its children both matched (`__pycache__` inside a
    # deleted `.venv`): keep the parent and drop the redundant child.
    unique = sorted({path for path in targets if path.exists()}, key=lambda p: len(p.parts))
    kept: list[pathlib.Path] = []
    for path in unique:
        if any(parent in path.parents for parent in kept):
            continue
        kept.append(path)
    return sorted(kept, key=lambda p: len(p.parts), reverse=True)


def remove(paths: list[pathlib.Path], dry_run: bool) -> tuple[int, int]:
    """Delete each path; return (count, bytes freed)."""
    removed = 0
    freed = 0
    for path in paths:
        size = sum(p.stat().st_size for p in path.rglob("*") if p.is_file()) if path.is_dir() else path.stat().st_size
        print(f"  {'would remove' if dry_run else 'removed    '} {path.relative_to(ROOT)}")
        if not dry_run:
            shutil.rmtree(path) if path.is_dir() else path.unlink()
        removed += 1
        freed += size
    return removed, freed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Remove build and runtime artefacts from this repository.")
    parser.add_argument("--state", action="store_true", help="also remove the database, ledger, key and reports")
    parser.add_argument("--all", action="store_true", help="state + build + virtual environments")
    parser.add_argument("--dry-run", action="store_true", help="print the plan, remove nothing")
    parser.add_argument("--quiet", action="store_true", help="print only the summary")
    args = parser.parse_args(argv)

    include_state = args.state or args.all
    include_deps = args.all
    paths = collect(include_state=include_state, include_deps=include_deps)

    if not paths:
        print("nothing to remove: the tree is already clean")
        return 0

    if args.quiet:
        for path in paths:
            if not args.dry_run:
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        freed = sum(
            (sum(p.stat().st_size for p in path.rglob("*") if p.is_file()) if path.is_dir() else path.stat().st_size)
            for path in paths
            if path.exists() or args.dry_run
        )
        print(f"{len(paths)} path(s), {freed / 1_048_576:.1f} MiB")
        return 0

    scope = "build + runtime state + environments" if args.all else ("build + runtime state" if args.state else "build artefacts")
    print(f"TriageLattice cleanup — {scope}{' (dry run)' if args.dry_run else ''}")
    print(f"root: {ROOT}")
    removed, freed = remove(paths, args.dry_run)
    verb = "would be removed" if args.dry_run else "removed"
    print(f"\n{removed} path(s) {verb}, {freed / 1_048_576:.1f} MiB")
    if include_state and not args.dry_run:
        print("The database, the audit ledger and the signing key will be recreated on the next start.")
        print("Accounts return to the seeded three (admin / analyst / demo).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
