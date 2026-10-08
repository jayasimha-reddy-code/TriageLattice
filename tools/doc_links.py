#!/usr/bin/env python3
"""Check local Markdown links, heading anchors, and inline file references."""

from __future__ import annotations

import os
import pathlib
import re
import sys
from urllib.parse import unquote

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.console import enable_unicode_console  # noqa: E402

enable_unicode_console()

LINK = re.compile(r'\[[^\]]+\]\((?P<target>[^)\s]+)(?:\s+"[^"]*")?\)')
CODE_PATH = re.compile(
    r"`(?P<path>[A-Za-z0-9_][\w./-]*\.(?:py|js|mjs|css|html|md|yaml|yml|json|jsonl|sh|txt|ini|toml|db|sqlite))`"
)
HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")

# These paths name generated files, operator settings, or a served resource.
RUNTIME_PATHS = {
    "config/site.yaml",
    "config/local.yaml",
    "data/audit/audit_log.jsonl",
    "data/checkpoints.sqlite",
    "data/cisa_kev.json",
    "data/triagelattice.db",
    "evaluation.json",
    "reports/evaluation.json",
    "eve.json",
    "openapi.json",
}
SKIP_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".agents", ".codex", ".aws", "node_modules", "build", "dist", "reports",
}


def anchors_of(text: str) -> set[str]:
    anchors = set()
    counts: dict[str, int] = {}
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        if fenced or not (heading := HEADING.match(line)):
            continue
        slug = re.sub(r"[^\w\s-]", "", heading[1].lower())
        slug = re.sub(r"\s", "-", slug)
        number = counts.get(slug, 0)
        anchors.add(f"{slug}-{number}" if number else slug)
        counts[slug] = number + 1
    return anchors


def repository_files() -> set[str]:
    files = set()
    for folder, subdirs, names in os.walk(ROOT):
        subdirs[:] = sorted(set(subdirs) - SKIP_DIRS)
        base = pathlib.Path(folder)
        files.update((base / name).relative_to(ROOT).as_posix() for name in names)
    return files


def main() -> int:
    show_all = "--list" in sys.argv
    index = repository_files()
    docs = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"),
                   *(ROOT / ".github").rglob("*.md")])
    contents = {doc: doc.read_text(encoding="utf-8") for doc in docs}
    anchors = {doc: anchors_of(text) for doc, text in contents.items()}
    problems = []
    references = 0
    links = 0

    for doc, text in contents.items():
        rel = doc.relative_to(ROOT)
        for match in LINK.finditer(text):
            target = unquote(match["target"])
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            links += 1
            file_part, _, anchor = target.partition("#")
            path = (doc.parent / file_part).resolve() if file_part else doc
            if not path.is_relative_to(ROOT) or not path.exists():
                problems.append(f"{rel}: broken link {target}")
                continue
            if anchor and path.suffix.lower() == ".md":
                headings = anchors.get(path)
                if headings is None:
                    headings = anchors_of(path.read_text(encoding="utf-8"))
                if anchor not in headings:
                    problems.append(f"{rel}: link {target} has no matching heading")
            if show_all:
                print(f"  link  {rel} -> {path.relative_to(ROOT)}")

        for match in CODE_PATH.finditer(text):
            raw = match["path"]
            if raw in RUNTIME_PATHS:
                continue
            references += 1
            if raw not in index and not any(name.endswith(f"/{raw}") for name in index):
                problems.append(f"{rel}: {raw} does not match a repository file")
            elif show_all:
                print(f"  path  {rel} -> {raw}")

    print(f"Checked {len(docs)} Markdown files, {links} links, and {references} inline paths.")
    if problems:
        print("\n".join(problems))
        return 1
    print("All local documentation references resolve.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
