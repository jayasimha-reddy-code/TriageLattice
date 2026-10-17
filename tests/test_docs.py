"""Documentation contract — the docs cannot drift from the code.

The documentation set is part of the deliverable, and a stale document is worse
than no document: it is a claim that is *wrong* while looking verified. Two
failure modes are worth a test, and both have happened in this project:

1. **A link that goes nowhere.** Cross-references between twelve documents rot
   silently the moment a heading is renamed. The anchor algorithm below mirrors
   GitHub's slugger (lowercase, drop punctuation, spaces → hyphens, keep
   consecutive hyphens) so a link that works here works in the rendered view.
2. **An endpoint documented but not served** (or served but not documented).
   The route index in `API-REFERENCE.md` is checked against the live OpenAPI
   schema, which is the same source the route-surface test uses.

Both are pure text/CPU checks: no network, no database, well under a second.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOC_FILES = sorted((ROOT / "docs").glob("*.md")) + [
    ROOT / "README.md",
    ROOT / "CHANGELOG.md",
    ROOT / "CONTRIBUTING.md",
]

LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
EXTERNAL = ("http://", "https://", "mailto:")


def github_slug(heading: str) -> str:
    """GitHub's heading-anchor algorithm, near enough to be useful."""
    text = heading.strip().lower()
    text = re.sub(r"`([^`]*)`", r"\1", text)          # inline code
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)  # inline links
    text = re.sub(r"[^\w\s-]", "", text)              # punctuation
    return text.replace(" ", "-")


def anchors_of(path: Path) -> list[str]:
    return [
        github_slug(match.group(1))
        for line in path.read_text(encoding="utf-8").splitlines()
        if (match := HEADING_RE.match(line))
    ]


def iter_links(path: Path):
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        for label, target in LINK_RE.findall(line):
            yield line_no, label, target


@pytest.fixture(scope="module")
def anchor_index() -> dict[Path, list[str]]:
    return {path: anchors_of(path) for path in DOC_FILES}


def test_every_documentation_link_resolves(anchor_index):
    """Relative links must point at a file that exists, and at an anchor in it."""
    broken: list[str] = []
    for path in DOC_FILES:
        for line_no, label, target in iter_links(path):
            if target.startswith(EXTERNAL):
                continue
            relative_path, _, fragment = target.partition("#")
            destination = (path.parent / relative_path).resolve() if relative_path else path
            try:
                destination.relative_to(ROOT)
            except ValueError:
                broken.append(f"{path.name}:{line_no} '{label}' leaves the repository")
                continue
            if not destination.exists():
                broken.append(f"{path.name}:{line_no} '{label}' -> {target} (no such file)")
                continue
            if fragment and destination in anchor_index and fragment not in anchor_index[destination]:
                broken.append(f"{path.name}:{line_no} '{label}' -> {target} (no such anchor)")
    assert not broken, "broken documentation links:\n  " + "\n  ".join(broken)


def canonical(path: str) -> str:
    """Collapse placeholder names so the index and FastAPI can be compared.

    The reference writes ``/api/incidents/{id}`` for readability while FastAPI
    declares ``/api/incidents/{incident_id}``; both name the same slot.
    """
    path = re.sub(r"\{[^}]+\}", "{}", path)
    return path[:-1] if len(path) > 1 and path.endswith("/") else path


@pytest.fixture(scope="module")
def declared_routes(settings) -> dict[str, set[str]]:
    """The served routes, as ``{canonical path: {METHOD, ...}}``.

    Built without a ``TestClient``: the schema is available as soon as the app
    object exists, so this costs milliseconds and starts no telemetry.
    """
    from triagelattice.app import create_app

    schema = create_app(settings).openapi().get("paths", {})
    routes = {canonical(path): {method.upper() for method in spec} for path, spec in schema.items()}
    # The dashboard shell is real, served, and deliberately absent from the
    # schema (`include_in_schema=False`), so it is added by hand.
    routes.setdefault("/", set()).add("GET")
    return routes


def test_documented_routes_are_actually_served(declared_routes):
    """Every endpoint in the API reference's index must exist in the OpenAPI schema.

    Deliberately one-directional: the reference documents the *public surface*,
    and FastAPI's own `/docs`, `/redoc` and `/openapi.json` routes are
    framework furniture rather than product endpoints.
    """
    reference = ROOT / "docs" / "API-REFERENCE.md"
    text = reference.read_text(encoding="utf-8")

    documented: set[tuple[str, str]] = set()
    for line in text.splitlines():
        match = re.match(r"\| (GET|POST|PATCH) \| \[`([^`]+)`\]", line)
        if not match:
            continue
        method, target = match.groups()
        documented.add((method, canonical(target.split("?")[0].split(" ")[0])))

    undocumented = sorted(
        f"{method} {path}" for method, path in documented
        if method not in declared_routes.get(path, set())
    )
    assert not undocumented, f"documented but not served: {undocumented}"

    # And the authentication surface specifically — a whole subsystem that a
    # naive `app.routes` walk cannot see (see tests/test_pipeline.py).
    served_auth = {
        (method, path)
        for path, methods in declared_routes.items()
        if path.startswith("/api/v1/auth")
        for method in methods
    }
    documented_auth = {(m, p) for m, p in documented if p.startswith("/api/v1/auth")}
    assert len(served_auth) == 8, f"the auth surface changed size: {sorted(served_auth)}"
    assert documented_auth == served_auth, (
        "docs/API-REFERENCE.md and the served auth surface disagree: "
        f"missing from docs {sorted(served_auth - documented_auth)}, "
        f"documented but absent {sorted(documented_auth - served_auth)}"
    )
