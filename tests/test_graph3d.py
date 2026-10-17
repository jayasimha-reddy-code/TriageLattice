"""Check graph geometry, palette, vendored imports, and fallback states."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "triagelattice" / "static"
GRAPH_JS = STATIC / "js" / "graph3d.js"
VIZ_STATE = STATIC / "js" / "viz-state.js"
INDEX = STATIC / "index.html"
THEME = STATIC / "css" / "theme.css"
COCKPIT = STATIC / "css" / "cockpit.css"
VENDOR = STATIC / "vendor"
THREE = VENDOR / "three"
VENDOR_TOOL = ROOT / "tools" / "vendor_three.py"

#: Files the previous revision of this view shipped.  Both are retired: the
#: library bundled Three.js and exported one symbol, which is exactly what made
#: the graded pipeline unreachable.
RETIRED = (STATIC / "js" / "viz-3d.js", VENDOR / "3d-force-graph.min.js")


def source() -> str:
    return GRAPH_JS.read_text(encoding="utf-8")


def _palette() -> dict[str, str]:
    block = re.search(r"export const VIZ_PALETTE\s*=\s*\{(.*?)\n\};", VIZ_STATE.read_text(encoding="utf-8"), re.S)
    assert block, "VIZ_PALETTE is not exported from viz-state.js"
    return {
        key.upper(): value.upper()
        for key, value in re.findall(
            r'([A-Za-z_][\w]*)\s*:\s*"(#[0-9A-Fa-f]{6})"', block.group(1)
        )
    }


def _grade() -> dict[str, float]:
    block = re.search(r"const GRADE\s*=\s*\{(.*?)\n\};", source(), re.S)
    assert block, "GRADE is not declared in graph3d.js"
    return {key: float(value) for key, value in re.findall(r"(\w+):\s*([0-9.]+)", block.group(1))}


def _css_token(name: str) -> str:
    match = re.search(rf"^\s*{re.escape(name)}:\s*([^;]+);", THEME.read_text(encoding="utf-8"), re.M)
    assert match, f"{name} is not declared in theme.css"
    return match.group(1).strip()


# 1. Vendored, offline, no build step

def test_the_core_and_addons_are_vendored() -> None:
    core = THREE / "three.module.min.js"
    assert core.is_file(), "three.module.min.js is not vendored"
    assert core.stat().st_size > 400_000, "the vendored core looks truncated"
    for addon in (
        "addons/controls/OrbitControls.js",
        "addons/postprocessing/EffectComposer.js",
        "addons/postprocessing/RenderPass.js",
        "addons/postprocessing/ShaderPass.js",
        "addons/postprocessing/UnrealBloomPass.js",
        "addons/postprocessing/OutputPass.js",
        "addons/postprocessing/Pass.js",
        "addons/shaders/CopyShader.js",
        "addons/shaders/LuminosityHighPassShader.js",
        "addons/shaders/OutputShader.js",
    ):
        assert (THREE / addon).is_file(), f"{addon} is missing from the vendor tree"


def test_vendor_tree_carries_its_provenance() -> None:
    """Re-runnable provenance: version, source and per-file hashes."""
    manifest = THREE / "VENDOR.json"
    assert manifest.is_file(), "tools/vendor_three.py did not record a manifest"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["package"] == "three"
    assert re.fullmatch(r"\d+\.\d+\.\d+", data["version"]), data["version"]
    assert "registry.npmjs.org" in data["registry"]
    assert data["core"] in data["files"]
    assert len(data["files"]) >= 12


def test_no_bare_specifiers_and_no_cdn_in_the_vendor_tree() -> None:
    """The reason the addons are rewritten rather than mapped.

    An import map has to be an inline <script>, and the app ships
    `script-src 'self'`.  So the vendored tree must be self-sufficient: every
    import it makes resolves to a file next to it.
    """
    offenders = []
    for path in sorted((THREE / "addons").rglob("*.js")):
        for spec in re.findall(r"""from\s*['"]([^'"]+)['"]""", path.read_text(encoding="utf-8")):
            if spec == "three" or spec.startswith("three/"):
                offenders.append((path.name, spec, "bare specifier"))
            elif not (path.parent / spec).is_file():
                offenders.append((path.name, spec, "does not resolve"))
    assert not offenders, f"the vendored tree is not self-sufficient: {offenders}"


def test_no_cdn_reference_anywhere_in_the_frontend() -> None:
    watched = [GRAPH_JS, INDEX, STATIC / "js" / "panels.js", STATIC / "js" / "app.js"]
    for path in watched:
        text = path.read_text(encoding="utf-8")
        for host in ("unpkg.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "esm.sh", "skypack"):
            assert host not in text, f"{path.name} points at {host}; the demo must run air-gapped"


def test_vendoring_script_pins_a_version_and_rewrites_imports() -> None:
    tool = VENDOR_TOOL.read_text(encoding="utf-8")
    assert "registry.npmjs.org/three" in tool
    assert re.search(r'DEFAULT_VERSION\s*=\s*"\d+\.\d+\.\d+"', tool), "the version is not pinned"
    assert "posixpath.normpath" in tool, (
        "the closure walk must normalise `..` — two addons import the same shader "
        "by different routes and an un-collapsed key produces a wrong up-path"
    )


def test_the_retired_library_is_gone() -> None:
    for path in RETIRED:
        assert not path.exists(), f"{path.name} is still shipped but nothing loads it"
    assert "3d-force-graph" not in INDEX.read_text(encoding="utf-8"), "index.html still references the retired bundle"
    assert "viz-3d" not in (STATIC / "js" / "graph3d.js").read_text(encoding="utf-8").replace("viz-3d-active", "")


# 2. The graded pipeline

def test_bloom_strength_is_the_specified_eight_tenths() -> None:
    assert _grade()["bloomStrength"] == 0.8, "the spec pins bloom at 0.8"


def test_grade_stays_subtle_rather_than_neon() -> None:
    """Strength is only a third of "not washed out" — threshold and radius are
    the other two, and a low threshold is what turns a frame into grey haze."""
    grade = _grade()
    assert grade["bloomThreshold"] >= 0.75, (
        "a threshold this low lets the wireframes and link lines bloom; the grade "
        "is supposed to mark emissive geometry, not lift the whole frame"
    )
    assert grade["bloomRadius"] <= 0.6, "a wide radius blooms everything by accident"
    assert 0.4 <= grade["vignetteDarkness"] <= 0.9, "the vignette must darken, not black out"


def test_composer_passes_are_composed_in_order() -> None:
    """Render -> bloom -> vignette -> output.  Order is the whole design: the
    vignette darkens composited light, and the colour-space conversion is last."""
    text = source()
    order = [
        "this.composer.addPass(new RenderPass(this.scene, this.camera));",
        "this.composer.addPass(this.bloom);",
        "this.composer.addPass(this.vignette);",
        "this.composer.addPass(new OutputPass());",
    ]
    positions = [text.index(step) for step in order]
    assert positions == sorted(positions), "the post-processing chain is out of order"
    assert "UnrealBloomPass" in text and "EffectComposer" in text


def test_the_vignette_is_a_shader_pass_not_a_css_overlay() -> None:
    text = source()
    assert "fragmentShader" in text and "vUv" in text
    assert "smoothstep" in text, "the vignette should have a soft edge"
    # A gradient div would darken the HUD and the tooltip too.
    assert "radial-gradient" not in COCKPIT.read_text(encoding="utf-8")


# 3. Procedural geometry

def test_the_three_archetypes_use_the_specified_primitives() -> None:
    text = source()
    assert "SphereGeometry" in text, "safe hosts are not spheres"
    assert "IcosahedronGeometry" in text, "anomalous hosts are not icosahedrons"
    assert "DodecahedronGeometry" in text, "threat hosts are not dodecahedrons"
    assert text.count("DodecahedronGeometry") >= 2, (
        "the threat node is specified as a dual layer — two dodecahedral shells"
    )
    assert "OctahedronGeometry" in text, "the inner rotating diamond is missing"
    assert "TorusGeometry" in text, "the criticality ring is missing"


def test_the_threat_node_is_animated_on_every_axis() -> None:
    """Dual shells counter-rotating, a diamond spinning, a ring of particles."""
    text = source()
    assert "animated.outer.rotation.y" in text and "animated.inner.rotation.y -=" in text, (
        "the dodecahedral shells must turn against each other"
    )
    assert "animated.diamond.rotation" in text
    assert "ringPoints(" in text, "the threat node has no external particle ring"


def test_archetype_is_derived_from_the_host_state() -> None:
    """One mapping, in one place: shape follows state, or the legend lies."""
    block = re.search(r"function archetypeFor\(state\)\s*\{(.*?)\n\}", source(), re.S)
    assert block, "archetypeFor() is gone"
    body = block.group(1)
    assert '"isolated"' in body and "THREAT" in body
    assert '"anomaly"' in body and "ANOMALY" in body
    assert "SAFE" in body


def test_safe_hosts_are_zinc_wireframes_with_an_emerald_core() -> None:
    text = source()
    assert "VIZ_PALETTE.wire" in text, "the wireframe colour is not the shared token"
    assert "wireMaterial" in text, "safe hosts lost their wireframe shell"
    assert "glowMaterial(T, colour" in text, "safe hosts lost their emissive core"


def test_every_built_material_can_be_dimmed() -> None:
    """Focus mode is per-material, so every material must remember its base
    opacity — a material without one dims to NaN the moment an incident is
    selected, and the node disappears instead of fading."""
    text = source()
    builders = re.findall(r"function (\w*[Mm]aterial)\(T, hex[^)]*\)", text)
    assert builders, "no material builders found"
    for name in builders:
        block = re.search(rf"function {name}\((.*?)\n\}}", text, re.S)
        assert block, name
        assert "remember(" in block.group(0), f"{name} does not record its base opacity"


def test_materials_are_disposed_with_their_node() -> None:
    """A live replay rebuilds the graph several times a minute: geometry that is
    removed without being disposed is a leak the demo will find on hour two."""
    text = source()
    assert "removeNode(id)" in text
    assert "geometry?.dispose?.()" in text and "material.dispose?.()" in text


def test_the_shared_sprite_texture_is_not_disposed_per_node() -> None:
    """The dot sprite is page-wide.  Disposing it with the first removed node
    blanks every particle already on screen."""
    text = source()
    assert "sharedDotTexture" in text
    assert "dotTextureCache" in text
    assert "Textures are shared page-wide" in text


# 4. Interaction

def test_focus_orbits_the_cluster_it_was_given() -> None:
    text = source()
    block = re.search(r"\n  focus\(nodeId, duration = \d+\)\s*\{(.*?)\n  \},", text, re.S)
    assert block, "focus() is gone"
    body = block.group(1)
    assert "this.focusHosts" in body, "focus must orbit the incident's own hosts, not a single point"
    assert "autoRotate" in body, "the camera must orbit once it has arrived"
    assert "centre of mass" in text or "centroid" in text or "centre" in body


def test_the_camera_fit_is_a_view_plane_solve_not_a_bounding_sphere() -> None:
    """A 2.5:1 letterbox cannot be fitted with a sphere without wasting most of
    the frame; the pose solve projects onto the camera's own axes."""
    text = source()
    assert "poseFor(" in text
    assert "crossVectors(look, new T.Vector3(0, 1, 0))" in text, "no camera basis is built"
    assert "aspect" in text and "tanV" in text
    assert "0.9" in text, "the farthest decile should not decide the frame"


def test_streams_carry_the_payload_direction() -> None:
    """Source -> target is the collector's orientation; the classes colour and
    pace it.  Exfiltration outbound, SMB enum inbound, everything else indigo."""
    text = source()
    block = re.search(r"function streamClass\(edge\)\s*\{(.*?)\n\}", text, re.S)
    assert block, "streamClass() is gone"
    body = block.group(1)
    assert "isExternal" in body and "exfil" in body
    assert "SMB_PORTS" in body and "smb" in body
    assert "flow" in body
    assert "145" not in body, "445 is the SMB port; 145 is a typo with a plausible look"


def test_particles_run_from_source_to_target() -> None:
    block = re.search(r"animateStreams\(dt, \{ spread = false \} = \{\}\) \{(.*?)\n  \},", source(), re.S)
    assert block, "animateStreams() is gone (or lost its spread option)"
    body = block.group(1)
    assert "stream.t" in body and "% 1" in body, "particles must cycle along the link"
    assert "(b.x - a.x)" in body or "(b.x - a.x) * stream.t" in body, (
        "particle position must be interpolated from source to target"
    )


def test_the_render_loop_skips_invisible_frames() -> None:
    """A hidden tab is display:none and a background tab is throttled; rendering
    either is battery spent on nothing."""
    text = source()
    assert "document.visibilityState" in text
    assert "clientWidth" in text


def test_the_idle_orbit_is_frame_rate_independent() -> None:
    """OrbitControls.update() without a delta advances per *frame*, which is a
    different speed on every machine."""
    text = source()
    assert "this.controls.update(clockDt)" in text
    assert "clockDt" in text and "elapsed" in text


# 5. Palette and legend

def test_the_canvas_palette_extended_the_three_d_roles() -> None:
    palette = _palette()
    for key in ("WIRE", "CANVAS", "TEXT"):
        assert key in palette, f"VIZ_PALETTE has no {key.lower()} entry for the 3D view"
    assert palette["WIRE"] == _css_token("--wire").upper(), "wire does not match theme.css"
    assert palette["CANVAS"] == _css_token("--bg-canvas").upper()
    assert palette["TEXT"] == _css_token("--text-primary").upper()


def test_graph3d_reads_the_shared_palette_and_no_stray_hexes() -> None:
    text = source()
    assert "VIZ_PALETTE" in text, "graph3d.js does not import the shared palette"
    stray = set(re.findall(r'"#[0-9A-Fa-f]{6}"', text)) - set(_palette())
    # The gradient stops in the point sprite are white by construction: they
    # multiply a per-particle colour, they are not a colour themselves.
    assert not stray, f"graph3d.js hard-codes colours outside the palette: {sorted(stray)}"


def test_the_3d_only_legend_keys_exist_and_are_gated() -> None:
    """Two ideas the tree does not have, taught only while the spatial view is
    on screen."""
    index = INDEX.read_text(encoding="utf-8")
    assert "quarantined" in index and "flow direction" in index
    assert index.count("only-3d") >= 2, "the 3D-only legend keys are not marked"
    css = COCKPIT.read_text(encoding="utf-8")
    assert ".viz-legend .only-3d { display: none; }" in css
    assert ".viz-3d-active .viz-legend .only-3d" in css


def test_the_tooltip_reads_from_tokens() -> None:
    css = COCKPIT.read_text(encoding="utf-8")
    assert ".graph3d-tip" in css
    assert "pointer-events: none" in css, (
        "a tooltip that swallows the pointermove that would dismiss it flickers"
    )
    assert "var(--overlay-surface)" in css


# 6. Degradation

def test_webgl_absence_is_detected_before_anything_is_built() -> None:
    text = source()
    assert "function hasWebGL()" in text
    assert "this browser or embedded frame has WebGL disabled" in text
    init = text.index("async init(container")
    assert text.index("hasWebGL()", init) < text.index("await loadThree()", init), (
        "the WebGL probe must run before the 700 KB import"
    )


def test_the_composer_failure_keeps_the_graph() -> None:
    text = source()
    assert "this.postError" in text
    assert re.search(r"if \(this\.composer\) this\.composer\.render\(dt\);", text.replace("\n", " "))
    assert "else this.renderer.render(this.scene, this.camera);" in text, (
        "a composer that fails to build must fall back to a direct render"
    )


def test_a_failed_import_is_retryable() -> None:
    text = source()
    assert "threePromise.catch(() => { threePromise = null; })" in text, (
        "caching a rejected import makes one transient failure permanent"
    )


def test_nothing_is_imported_at_module_evaluation() -> None:
    """The module is imported by app.js on boot.  If the Three.js import were
    static, a missing vendor tree would break the whole cockpit shell instead of
    one view."""
    text = source()
    assert "import(CORE)" in text
    assert not re.search(r"^import\s+.*from\s+['\"]\.\./vendor", text, re.M), (
        "a static vendor import would break boot"
    )


@pytest.mark.parametrize("name", ["available", "reason", "post", "inspect", "dispose", "settle"])
def test_the_public_surface_is_stable(name: str) -> None:
    """panels.js, app.js, the probes and `sf.graph3d` all call these."""
    assert re.search(rf"\b{name}[(:]", source()), f"graph3d.{name} is gone"


# 7. Motion

def test_the_scene_honours_prefers_reduced_motion() -> None:
    """The 2D view has honoured this preference since it was written; a scene
    that ignored it would be the odd one out in the same panel.  Honoured by
    default, not enforced: `#btn-orbit` is an explicit request."""
    text = source()
    assert "function reducedMotion()" in text, "the preference is not read"
    assert re.search(r'matchMedia\?\.\("?\(prefers-reduced-motion: reduce\)"?\)', text) or \
           '(prefers-reduced-motion: reduce)' in text, "the media query text changed"
    assert "this.reduced = reducedMotion();" in text
    assert "this.controls.autoRotate = !this.reduced;" in text, (
        "the idle orbit must not start under the preference"
    )
    assert "this.reduced ? 0 : duration" in text, "camera flights must cut, not fly"


def test_reduced_motion_freezes_what_moves_on_its_own() -> None:
    """Orbit, node rotation, pulse and streams all start still; the explicit
    request still works."""
    text = source()
    tick = re.search(r"tick\(\) \{(.*?)\n  \},", text, re.S)
    assert tick, "tick() is gone"
    assert "if (this.reduced)" in tick.group(1), "the frame loop does not branch on the preference"
    assert "spread" in tick.group(1), (
        "a frozen stream should be laid out with a direction cue (skew toward the target)"
    )
    assert "setAutoRotate(!this.reduced)" in text, (
        "clearing focus must not switch the orbit back on under the preference"
    )


def test_a_static_stream_still_reads_as_travelling() -> None:
    """Direction is the point of the stream; with no motion, bunching toward the
    far end is what carries it."""
    block = re.search(r"animateStreams\(dt, \{ spread = false \} = \{\}\) \{(.*?)\n  \},", source(), re.S)
    assert block, "animateStreams() lost its spread option"
    assert re.search(r"stream\.t = 0\.\d+ \+ [0-9.]+ \* \(stream\.t \*\* [0-9.]+", block.group(1)), (
        "the frozen layout must skew toward the target end"
    )
