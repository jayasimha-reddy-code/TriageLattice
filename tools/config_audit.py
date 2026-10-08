#!/usr/bin/env python3
"""Reconcile `config/default.yaml` with the keys the code actually reads.

A shipped default file drifts in two directions and both are silent: a key the
parser reads but the YAML does not declare means the code's fallback is the real
default, and a key the YAML declares but nothing reads is a setting an operator
can change with no effect. Neither raises an exception at runtime.

The scan is static — it reads `get("a.b")` / `path("a.b")` calls and `section()`
/  dynamic f-string lookups — so it errs on the side of "declared but maybe read
dynamically" rather than the other way round. Anything it cannot prove is
reported as an informational note, never as a failure.

    python3 tools/config_audit.py            # summary
    python3 tools/config_audit.py --verbose  # every key and where it is read
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "triagelattice"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.console import enable_unicode_console  # noqa: E402

enable_unicode_console()
YAML_PATH = ROOT / "config" / "default.yaml"

# Only a settings object's own accessors count: `data.get("action")` is a dict
# read, not a configuration read, and counting those produced 400 false
# positives in the first draft of this script.
# The `(?<![\w.])` matters: without it `self.config.get("profile")` matches the
# bare `config` alternative and a provider dict read looks like a settings read.
RECEIVER = r"(?<![\w.])(?:self\.cfg|self\.settings|settings|cfg|config|SETTINGS)"
# Subsystems that read a whole section as a dict, so every key below it counts as
# read even though no literal dotted key appears in the code.
WHOLE_SECTION_CALLS = re.compile(RECEIVER + r"""\.section\(\s*["']([\w.]+)["']""")
DOTTED_CALLS = re.compile(RECEIVER + r"""\.(?:get|path)\(\s*["']([\w.]+)["']""")
DOTTED_FSTRING = re.compile(RECEIVER + r"""\.(?:get|path)\(\s*f["']([\w.{}]+)["']""")
# settings.get("llm.providers." + name + ".base_url") style concatenation
DOTTED_CONCAT = re.compile(RECEIVER + r"""\.(?:get|path)\(\s*["']([\w.]+)["']\s*\+""")

# intel.api_keys.<provider> is built from a provider name; the vault and the
# environment are the real sources, the YAML entry is a compatibility fallback.
DYNAMIC_PREFIXES = ("intel.api_keys.", "llm.providers.", "demo.scenarios.", "profile.telemetry_modes.", "profile.thresholds_gb.")


def yaml_leaves() -> dict[str, object]:
    import yaml

    data = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))

    leaves: dict[str, object] = {}

    def walk(node: object, prefix: str) -> None:
        if isinstance(node, dict):
            if not node:
                leaves[prefix] = "{}"
                return
            for key, value in node.items():
                walk(value, f"{prefix}{key}." if prefix else f"{key}.")
            return
        leaves[prefix.rstrip(".")] = node

    walk(data, "")
    return leaves


def top_level_sections() -> set[str]:
    import yaml as _yaml

    return set(_yaml.safe_load(YAML_PATH.read_text(encoding="utf-8")))


def static_reads() -> tuple[set[str], set[str], set[str], dict[str, list[str]]]:
    """Return (literal keys, whole sections, dynamic patterns, provenance)."""
    literals: set[str] = set()
    sections: set[str] = set()
    dynamic: set[str] = set()
    where: dict[str, list[str]] = {}
    roots = top_level_sections()

    # `config.py` reads its own keys through `self.get(...)`; nowhere else does a
    # bare `self` hold a settings object, so it is only accepted in that file.
    for path in sorted(PACKAGE.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        rel = str(path.relative_to(ROOT))
        if rel.endswith("config.py"):
            text = text.replace("self.get(", "settings.get(").replace("self.path(", "settings.path(")
        for match in DOTTED_CALLS.finditer(text):
            key = match.group(1)
            if key.split(".")[0] not in roots:
                continue  # a mapping read that happens to look like a dotted key
            literals.add(key)
            where.setdefault(key, []).append(rel)
        for match in DOTTED_FSTRING.finditer(text):
            pattern = re.sub(r"\{[^}]*\}", "*", match.group(1))
            dynamic.add(pattern)
            where.setdefault(pattern, []).append(rel)
        for match in DOTTED_CONCAT.finditer(text):
            dynamic.add(match.group(1) + "*")
            where.setdefault(match.group(1) + "*", []).append(rel)
        for match in WHOLE_SECTION_CALLS.finditer(text):
            sections.add(match.group(1))

    return literals, sections, dynamic, where


def main() -> int:
    verbose = "--verbose" in sys.argv
    leaves = yaml_leaves()
    literals, sections, dynamic, where = static_reads()

    def is_read(key: str) -> bool:
        if key in literals:
            return True
        if any(key == s or key.startswith(s + ".") for s in sections):
            return True
        # A literal read of a subtree root (`settings.get("demo.scenarios", {})`)
        # means every declared key under it is reachable by name.
        if any(key.startswith(literal + ".") for literal in literals):
            return True
        for pattern in dynamic:
            regex = "^" + re.escape(pattern).replace(r"\*", "[^.]+") + "$"
            if re.match(regex, key) and not key.startswith(DYNAMIC_PREFIXES) or (
                re.match(regex, key) and key.startswith(DYNAMIC_PREFIXES)
            ):
                return True
        return False

    obsolete = sorted(key for key in leaves if not is_read(key))
    declared = set(leaves)
    # A read of a subtree root (`settings.get("demo.scenarios", {})`) is satisfied
    # by the subtree's declared children — there is no scalar to declare.
    def is_subtree_root(key: str) -> bool:
        return any(leaf.startswith(key + ".") for leaf in declared)

    undeclared = sorted(
        key
        for key in literals
        if key not in declared
        and not is_subtree_root(key)
        and not any(key.startswith(p) for p in DYNAMIC_PREFIXES)
        and not key.startswith("_")
    )

    print(f"config/default.yaml declares {len(leaves)} leaf keys")
    print(f"static scan found {len(literals)} literal key reads, {len(sections)} whole sections, {len(dynamic)} dynamic patterns")
    if verbose:
        print("\nread and declared:")
        for key in sorted(declared):
            print(f"  ok    {key}")
        print("\ndynamic patterns (informational):")
        for pattern in sorted(dynamic):
            print(f"  dyn   {pattern}  ({', '.join(sorted(set(where.get(pattern, []))))})")

    if obsolete:
        print(f"\n{len(obsolete)} key(s) declared but never read — a setting that changes nothing:")
        for key in obsolete:
            print(f"  ~ {key}")
    if undeclared:
        print(f"\n{len(undeclared)} key(s) read but not declared — the code's fallback is the real default:")
        for key in undeclared:
            print(f"  * {key}  ({', '.join(sorted(set(where.get(key, []))))})")

    if obsolete or undeclared:
        return 1
    print("\nconfig/default.yaml matches the parsers: every declared key is read, every read key is declared")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
