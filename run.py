#!/usr/bin/env python3
"""Start the TriageLattice dashboard. Pass --demo to start the default replay."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from triagelattice.console import install as _install_console
except ModuleNotFoundError:  # pragma: no cover - dependency-free fallback
    def _install_console() -> None:  # type: ignore[misc]
        """No-op fallback when the package cannot be imported yet."""
else:
    _install_console()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # `--demo` is sugar for "start the default scenario when the server boots".
    if "--demo" in argv:
        argv.remove("--demo")
        argv += ["--autostart"]

    try:
        from triagelattice.server import main as server_main
    except ModuleNotFoundError as exc:  # pragma: no cover - first-run guidance
        print(
            f"TriageLattice could not start: missing dependency '{exc.name}'.\n"
            f"Install the requirements first:\n\n    pip install -r {ROOT / 'requirements.txt'}\n",
            file=sys.stderr,
        )
        return 2

    return server_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
