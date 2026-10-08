#!/usr/bin/env python3
"""Flag decorative emoji, stock marketing phrases, and redundant comments."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.console import enable_unicode_console  # noqa: E402

enable_unicode_console()

EMOJI_BLOCKS = (
    (0x1F000, 0x1FAFF, "emoji, pictographs, regional indicators"),
    (0x1F1E6, 0x1F1FF, "flags"),
    (0x2600, 0x27BF, "miscellaneous symbols and dingbats"),
    (0x2B00, 0x2BFF, "additional arrows and symbols"),
    (0x23E9, 0x23FA, "media control symbols"),
    (0xFE0F, 0xFE0F, "variation selector-16"),
)

MARKETING = (
    "revolutionary", "cutting-edge", "cutting edge", "seamless", "seamlessly",
    "supercharge", "unleash", "tapestry", "delve", "leverage", "world-class",
    "best-in-class", "game-changing", "next-generation", "paradigm shift",
    "synergy", "holistic", "effortless", "turn-key", "turnkey", "state of the art",
    "blazing", "magical", "delightful", "elegant", "beautiful", "powerful",
    "intuitive", "simply put", "unparalleled", "industry-leading",
)

SLOP_COMMENTS = re.compile(
    r"(#|//|\*)\s*(import (the )?(libraries|modules|packages)|define (the )?(variables|constants)"
    r"|function to (handle|do|process)|return (the )?response|set ?up the|initialise the|initialize the"
    r"|declare the|main function|entry point|helper function|loop over|now we|here we|this function)\b",
    re.I,
)

TEXT_SUFFIXES = (".md", ".py", ".js", ".mjs", ".css", ".html", ".yaml", ".yml", ".txt", ".json", ".sh", ".ini", ".toml")
SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor", "data", "reports", ".venv", "build", "dist"}
# This file *contains* the vocabulary it bans; scanning itself would report the
# list as hits. The emoji scanner in tests/test_icons.py keeps its own samples
# the same way: data, not prose.
SELF = pathlib.Path(__file__).resolve().relative_to(ROOT).as_posix()

# Hits that are correct as written. Each carries its reason, and every run prints
# the list, so an excuse cannot hide a second occurrence of the same word.
# Empty on purpose: every hit in this tree was fixed rather than excused. Add an
# entry only with a reason that a reviewer would accept, e.g.
# ("docs/EVALUATION.md", "powerful"): "quoted from original specification".
EXCUSED: dict[tuple[str, str], str] = {}


def emoji_hits(text: str) -> list[tuple[int, str]]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for char in line:
            code = ord(char)
            for low, high, label in EMOJI_BLOCKS:
                if low <= code <= high:
                    out.append((lineno, f"U+{code:04X} {label}"))
                    break
    return out


def main() -> int:
    show_all = "--list" in sys.argv
    problems: list[str] = []
    excused: list[str] = []
    scanned = 0

    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        if SKIP_DIRS & set(path.relative_to(ROOT).parts):
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel == SELF:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scanned += 1

        for lineno, label in emoji_hits(text):
            problems.append(f"{rel}:{lineno}: decorative emoji ({label})")

        low = text.lower()
        for word in MARKETING:
            for match in re.finditer(r"\b" + re.escape(word) + r"\b", low):
                lineno = low[: match.start()].count("\n") + 1
                key = (rel, word)
                entry = f"{rel}:{lineno}: '{word}'"
                if key in EXCUSED:
                    excused.append(f"{entry} — {EXCUSED[key]}")
                else:
                    problems.append(entry)

        for match in SLOP_COMMENTS.finditer(text):
            lineno = text[: match.start()].count("\n") + 1
            problems.append(f"{rel}:{lineno}: comment restates the code — {match.group(0).strip()}")

    if show_all:
        print(f"scanned {scanned} text files under {ROOT.name}/")

    print("-" * 74)
    print(f"{scanned} text files scanned · {len(MARKETING)} vocabulary patterns · {len(EMOJI_BLOCKS)} emoji blocks")
    if excused:
        print(f"{len(excused)} hit(s) excused by name:")
        for item in sorted(set(excused)):
            print(f"  - {item}")
    if problems:
        print(f"{len(problems)} problem(s):")
        for problem in problems:
            print(f"  * {problem}")
        return 1
    print("no decorative emoji, no marketing vocabulary, no restating comments")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
