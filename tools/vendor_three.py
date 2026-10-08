#!/usr/bin/env python3
"""Vendor Three.js — the core module plus the post-processing addons — into
``triagelattice/static/vendor/three``.

**Why this is a script and not a build step.**  TriageLattice has no bundler,
no npm install and no CDN at runtime, so third-party code is copied into the
repository and served by the app itself.  That is a decision, not an accident,
and this script is the record of it: re-running it reproduces the vendor tree
byte for byte from a pinned npm release.

**Why the addons are rewritten.**  Upstream, `examples/jsm/**` import the
engine as a bare specifier — ``from 'three'`` — which a browser resolves only
through an import map, and an import map must be an *inline* ``<script>``.  The
application ships ``script-src 'self'`` (see ``auth/middleware.py``), which
blocks inline scripts by design, so an import map is not available to us and
loosening the policy for a chatty JSON block would be the wrong trade.  Instead
every bare ``'three'`` specifier is rewritten to a relative path at vendoring
time: a mechanical, reviewable edit, applied to files that are already pinned
copies of upstream.  `tests/test_graph3d.py` fails if a bare specifier or an
unresolvable relative import ever reappears in the tree.

**Why not the whole package.**  ``three`` ships ~30 MB of source.  The cockpit
needs the engine and eleven addon files; the closure below is computed from the
entry points rather than guessed, and anything the closure does not reach stays
out of the repository.

    python3 tools/vendor_three.py                # pin default version
    python3 tools/vendor_three.py 0.166.1        # re-pin and re-vendor
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import posixpath
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagelattice.console import enable_unicode_console  # noqa: E402

enable_unicode_console()
DEST = ROOT / "triagelattice" / "static" / "vendor" / "three"
DEFAULT_VERSION = "0.166.1"

#: The addons the graded render needs.  `EffectComposer` pulls `Pass`,
#: `ShaderPass`, `MaskPass` and `CopyShader` on its own; the closure walk below
#: finds them, so only the entry points are listed.
ENTRIES = (
    "controls/OrbitControls.js",
    "postprocessing/EffectComposer.js",
    "postprocessing/RenderPass.js",
    "postprocessing/ShaderPass.js",
    "postprocessing/UnrealBloomPass.js",
    "postprocessing/OutputPass.js",
)

CORE_FILE = "three.module.min.js"
IMPORT_RE = re.compile(r"""(from\s*)(['"])([^'"]+)\2""")


def fetch_package(version: str, workdir: pathlib.Path) -> pathlib.Path:
    """Download and unpack the npm tarball.  Registry, not a CDN: this runs on
    a developer's machine, never in the product."""
    url = f"https://registry.npmjs.org/three/-/three-{version}.tgz"
    tarball = workdir / "three.tgz"
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 (pinned https URL)
        tarball.write_bytes(response.read())
    # The archive's members are already prefixed `package/`, so it unpacks to
    # `<workdir>/package` — three's npm layout, kept as-is.
    with tarfile.open(tarball) as archive:
        archive.extractall(workdir, filter="data")
    return workdir / "package"


def closure(package: pathlib.Path) -> list[str]:
    """Every addon file reachable from the entry points, depth first."""
    jsm = package / "examples" / "jsm"
    seen: list[str] = []

    def walk(relative: str) -> None:
        if relative in seen:
            return
        seen.append(relative)
        source = (jsm / relative).read_text(encoding="utf-8")
        for _prefix, _quote, spec in IMPORT_RE.findall(source):
            if spec == "three" or not spec.startswith("."):
                continue
            # `posixpath.normpath` is load-bearing: two addons reach the same
            # shader by different routes (`./x.js` from one, `../shaders/x.js`
            # from another), and an un-collapsed `..` in the key would produce a
            # wrong up-path when that file's own `'three'` import is rewritten.
            resolved = posixpath.normpath(
                (pathlib.PurePosixPath(relative).parent / spec).as_posix()
            )
            if not (jsm / resolved).is_file():
                raise SystemExit(f"{relative} imports {spec}, which is not in the package")
            walk(resolved)

    for entry in ENTRIES:
        walk(entry)
    return sorted(seen)


def rewrite(source: str, relative: str) -> str:
    """Point bare ``'three'`` imports at the vendored core, relatively."""
    depth = len(pathlib.PurePosixPath(relative).parts) - 1
    up = "../" * (depth + 1)
    return IMPORT_RE.sub(
        lambda match: f"{match.group(1)}'{up}{CORE_FILE}'" if match.group(3) == "three" else match.group(0),
        source,
    )


def main(argv: list[str]) -> int:
    version = argv[1] if len(argv) > 1 else DEFAULT_VERSION
    if DEST.exists():
        shutil.rmtree(DEST)
    (DEST / "addons").mkdir(parents=True)

    with tempfile.TemporaryDirectory() as tmp:
        package = fetch_package(version, pathlib.Path(tmp))
        core = package / "build" / CORE_FILE
        if not core.is_file():
            raise SystemExit(f"{CORE_FILE} is not in three@{version}")
        shutil.copyfile(core, DEST / CORE_FILE)
        shutil.copyfile(package / "LICENSE", DEST / "LICENSE")

        files = closure(package)
        for relative in files:
            target = DEST / "addons" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            original = (package / "examples" / "jsm" / relative).read_text(encoding="utf-8")
            target.write_text(rewrite(original, relative))

    inventory = {}
    for path in sorted(DEST.rglob("*")):
        if path.is_file() and path.name != "VENDOR.json":
            inventory[str(path.relative_to(DEST))] = {
                "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()[:16],
            }
    (DEST / "VENDOR.json").write_text(json.dumps({
        "package": "three",
        "version": version,
        "registry": "https://registry.npmjs.org/three",
        "core": CORE_FILE,
        "note": (
            "Bare 'three' specifiers in addons/ are rewritten to a relative path "
            "by tools/vendor_three.py, because the CSP (script-src 'self') "
            "forbids the inline import map that would otherwise resolve them."
        ),
        "files": inventory,
    }, indent=2) + "\n")

    total = sum(entry["bytes"] for entry in inventory.values())
    print(f"three@{version} vendored — {len(inventory)} files, {total / 1024:.0f} KB")
    for name, entry in inventory.items():
        print(f"  {entry['bytes']:>8,} B  {entry['sha256']}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
