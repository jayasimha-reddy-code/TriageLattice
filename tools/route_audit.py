#!/usr/bin/env python3
"""Route-surface audit — a table of which role every endpoint demands.

The policy and the walker live in ``triagelattice/auth/surface.py`` so the CLI
and the test suite cannot disagree about what "protected" means; this file is
only the presentation and the exit code.

    python3 tools/route_audit.py            # human table, exit 1 on violation
    python3 tools/route_audit.py --json     # machine-readable
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.app import create_app                                  # noqa: E402
from triagelattice.auth import surface                                    # noqa: E402
from triagelattice.console import enable_unicode_console                  # noqa: E402

enable_unicode_console()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    app = create_app()
    rows = surface.collect(app)
    problems = surface.verdicts(rows)

    if args.json:
        print(json.dumps({"routes": rows, "problems": problems}, indent=1))
        return 1 if problems else 0

    width = max(len(r["path"]) for r in rows)
    print(f"{'METHOD':6} {'PATH':{width}}  REQUIRES")
    print("-" * (16 + width))
    for row in rows:
        role = "PUBLIC" if row["public"] else (" + ".join(row["roles"]) or "—")
        marker = "  <- mutating" if row["method"] in surface.MUTATING else ""
        print(f"{row['method']:6} {row['path']:{width}}  {role}{marker}")
    print("-" * (16 + width))
    print("\n".join(
        f"  no role, credential or cookie only: {r['method']} {r['path']}"
        for r in rows
        if r["public"] or r["path"] in surface.COOKIE_AUTH
    ))
    print("-" * (16 + width))
    mutating = surface.mutating_routes(rows)
    print(f"{len(rows)} endpoints \u00b7 {len(mutating)} mutating (deniable) \u00b7 "
          f"{sum(1 for r in rows if r['public'])} public \u00b7 "
          f"{sum(1 for r in rows if r['admin_only'] and r['method'] != 'WS')} admin-only")
    if problems:
        print("\nVIOLATIONS:")
        for problem in problems:
            print("  x", problem)
        return 1
    print("\nno violations: every /api route is guarded, and every mutating route "
          "outside the credential exchange requires analyst or above")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
