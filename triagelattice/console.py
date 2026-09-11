"""Print CLI output on consoles with legacy code pages.

Use UTF-8 where the stream supports it. Replace unprintable characters so
printing a report cannot interrupt the command.
"""

from __future__ import annotations

import sys
from typing import Any, TextIO


def _reconfigure(stream: TextIO | None) -> bool:
    """Reconfigure one stream to UTF-8, tolerating streams that cannot be.

    Returns:
        True when the stream was reconfigured.
    """
    if stream is None:
        return False
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None:
        # A stream replaced by a non-TextIOWrapper (a test double, a capture
        # object) cannot be reconfigured; that is fine, it already handles
        # unicode.
        return False
    try:
        reconfigure(encoding="utf-8", errors="replace")
    except (ValueError, OSError, AttributeError):  # pragma: no cover - defensive
        return False
    return True


def enable_unicode_console(stream: Any = None) -> None:
    """Make the standard streams safe for non-ASCII output.

    Safe to call more than once, and safe to call on a stream that does not
    support reconfiguration.  It is a no-op on POSIX terminals that are
    already UTF-8, and it never raises: a console that cannot be fixed is
    left alone rather than being turned into a startup failure.
    """
    if stream is not None:
        _reconfigure(stream)
        return
    for name in ("stdout", "stderr"):
        _reconfigure(getattr(sys, name, None))


def install() -> None:
    """Install the console fix.  Idempotent.

    Called from the entry points (``triagectl.py``, ``run.py``,
    ``triagelattice/server.py``) before anything is printed.
    """
    enable_unicode_console()


__all__ = ["enable_unicode_console", "install"]
