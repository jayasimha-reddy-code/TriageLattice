"""Check the dashboard icon registry, palette, and markup."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "triagelattice" / "static"
THEME = STATIC / "css" / "theme.css"
COCKPIT = STATIC / "css" / "cockpit.css"
INDEX = STATIC / "index.html"
ICONS_JS = STATIC / "js" / "icons.js"
VIZ_JS = STATIC / "js" / "viz-state.js"

#: The bespoke set PROMPT-1 specifies, by registry name.
REQUIRED_GLYPHS = ("operations", "graph", "governance", "audit", "settings", "terminal")

#: The published master palette.  Pinning the *values*, not just the names, is
#: the point: the design system is the contract, and a token that silently
#: changes shade is a redesign nobody signed off on.
MASTER_PALETTE = {
    "--bg-canvas": "#090A0F",
    "--surface-panel": "#12141C",
    "--surface-panel-hover": "#191C28",
    "--text-primary": "#F1F5F9",
    "--text-muted": "#64748B",
    "--threat": "#F43F5E",
    "--alert": "#F59E0B",
    "--safe": "#10B981",
    "--focus": "#6366F1",
}

#: Emoji presentation blocks.  Deliberately *not* "any non-ASCII character":
#: the cockpit is full of legitimate typography — em dashes, box-drawing rules
#: in comment banners, the rightwards arrow in "detector → triage", section
#: signs and degree symbols.  Banning non-ASCII would force those out for no
#: reason.  Banning these ranges bans exactly the thing the rule is about.
EMOJI_BLOCKS = (
    (0x1F000, 0x1FAFF, "emoji, pictographs and regional indicators"),
    (0x2600, 0x26FF, "miscellaneous symbols (warning signs, suns, crosses)"),
    (0x2700, 0x27BF, "dingbats (checks, crosses, scissors, arrows)"),
    (0x2B00, 0x2BFF, "miscellaneous symbols and arrows (stars, squares)"),
    (0x20E3, 0x20E3, "combining enclosing keycap"),
    (0x3030, 0x3030, "wavy dash"),
    (0x303D, 0x303D, "part alternation mark"),
    (0x3297, 0x3297, "circled ideograph congratulation"),
    (0x3299, 0x3299, "circled ideograph secret"),
    (0xFE0F, 0xFE0F, "variation selector-16 (forces emoji presentation)"),
)


def _css_token(name: str) -> str:
    """Return the declared value of a custom property, upper-cased for hexes."""
    match = re.search(rf"^\s*{re.escape(name)}:\s*([^;]+);", THEME.read_text(encoding="utf-8"), re.M)
    assert match, f"{name} is not declared in {THEME.name}"
    return match.group(1).strip()


def _viz_palette() -> dict[str, str]:
    """Parse the VIZ_PALETTE object literal out of js/viz-state.js."""
    source = VIZ_JS.read_text(encoding="utf-8")
    block = re.search(r"export const VIZ_PALETTE\s*=\s*\{(.*?)\n\};", source, re.S)
    assert block, "VIZ_PALETTE is not exported from viz-state.js"
    pairs = re.findall(r'([A-Za-z_][\w]*)\s*:\s*"(#[0-9A-Fa-f]{3,8})"', block.group(1))
    assert pairs, "VIZ_PALETTE declares no hex colours"
    return {key: value.upper() for key, value in pairs}


def _declared_icon_functions() -> set[str]:
    return set(re.findall(r"export function (Icon[A-Za-z0-9]+)\(", ICONS_JS.read_text(encoding="utf-8")))


def _icon_registry() -> dict[str, str]:
    """name -> Icon* function, as registered in the ICONS frozen object."""
    source = ICONS_JS.read_text(encoding="utf-8")
    block = re.search(r"export const ICONS\s*=\s*Object\.freeze\(\{(.*?)\n\}\);", source, re.S)
    assert block, "ICONS is not exported from icons.js"
    return dict(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:\s*(Icon[A-Za-z0-9]+)\s*,", block.group(1), re.M))


def _stroke_constant() -> float:
    match = re.search(r"export const STROKE\s*=\s*([0-9.]+);", ICONS_JS.read_text(encoding="utf-8"))
    assert match, "STROKE is not exported from icons.js"
    return float(match.group(1))


def _emoji_hits(text: str) -> list[str]:
    hits = []
    for index, char in enumerate(text):
        point = ord(char)
        for low, high, label in EMOJI_BLOCKS:
            if low <= point <= high:
                line = text.count("\n", 0, index) + 1
                name = unicodedata.name(char, "unnamed")
                hits.append(f"line {line}: U+{point:04X} {char} ({name}) — {label}")
                break
    return hits


def _scanned_files() -> list[Path]:
    return [INDEX, THEME, COCKPIT, *sorted((STATIC / "js").glob("*.js"))]


# 1. One palette

def test_master_palette_is_declared_verbatim() -> None:
    """The tokens PROMPT-1 published are the tokens the stylesheet carries."""
    drift = {
        name: (want, _css_token(name))
        for name, want in MASTER_PALETTE.items()
        if _css_token(name).upper() != want
    }
    assert not drift, f"master palette drifted: {drift}"


def test_panel_light_catcher_and_radius_are_declared() -> None:
    """Depth is a 1px top edge and a neutral shadow — never a coloured glow."""
    assert _css_token("--panel-top-border") == "1px solid rgba(255, 255, 255, 0.07)"
    assert _css_token("--radius") == "12px"
    assert "rgba(0, 0, 0" in _css_token("--shadow"), "elevation must be neutral black"


def test_canvas_palette_matches_the_stylesheet() -> None:
    """The drift guard viz-state.js promises: canvas hexes == CSS tokens."""
    palette = _viz_palette()
    expected = {
        "safe": _css_token("--safe"),
        "anomaly": _css_token("--alert"),
        "isolated": _css_token("--threat"),
        "critical": _css_token("--focus"),
        "dim": _css_token("--text-muted"),
    }
    drift = {
        key: (want.upper(), palette.get(key))
        for key, want in expected.items()
        if palette.get(key) != want.upper()
    }
    assert not drift, (
        "js/viz-state.js and css/theme.css disagree about the palette "
        f"(token, canvas): {drift}"
    )


def test_flow_colour_stays_on_the_focus_channel() -> None:
    """Motion is indigo-400 — a lighter step of the focus channel, not a hue."""
    flow = _viz_palette()["flow"]
    focus = _css_token("--focus")
    lighter = tuple(min(255, int(focus[i:i + 2], 16) + 32) for i in (1, 3, 5))
    actual = tuple(int(flow[i:i + 2], 16) for i in (1, 3, 5))
    assert all(abs(a - b) <= 34 for a, b in zip(actual, lighter)), (
        f"flow {flow} is no longer a lighter step of focus {focus}"
    )


def test_host_states_are_complete_and_labelled() -> None:
    """Three states on the canvas, three labels in the legend, one critical ring."""
    source = VIZ_JS.read_text(encoding="utf-8")
    labels = re.search(r"export const STATE_LABEL\s*=\s*\{(.*?)\n\};", source, re.S)
    assert labels, "STATE_LABEL is not exported from viz-state.js"
    names = set(re.findall(r"([A-Za-z_][\w]*)\s*:", labels.group(1)))
    assert names == {"safe", "anomaly", "isolated"}, names
    assert names <= set(_viz_palette()), "a labelled state has no colour"
    # The legend in the markup must read from the same tokens, not from hexes.
    index = INDEX.read_text(encoding="utf-8")
    for state in names:
        assert f"var(--state-{state})" in index, f"legend swatch for {state} is not tokenised"


def test_machine_type_is_monospace_with_tabular_figures() -> None:
    """Hashes, IPs and metric values share one face and one advance width."""
    font = _css_token("--font-mono")
    assert font.split(",")[0].strip().strip('"') == "JetBrains Mono", font
    machine = re.search(r"code, kbd, pre, samp[^{]*\{(.*?)\}", THEME.read_text(encoding="utf-8"), re.S)
    assert machine, "the machine-type rule is gone from theme.css"
    body = machine.group(1)
    assert "var(--font-mono)" in body
    assert "tabular-nums" in body
    assert '"tnum" 1, "zero" 1' in body, "slashed zero keeps 0 and O distinguishable"


# 2. One icon geometry

def test_icon_factory_exports_the_bespoke_glyphs() -> None:
    registry = _icon_registry()
    missing = [name for name in REQUIRED_GLYPHS if name not in registry]
    assert not missing, f"the icon registry is missing {missing}"
    declared = _declared_icon_functions()
    undeclared = sorted({fn for fn in registry.values() if fn not in declared})
    assert not undeclared, f"registry names functions that do not exist: {undeclared}"


def test_icon_factory_exports_its_api() -> None:
    source = ICONS_JS.read_text(encoding="utf-8")
    assert "export function icon(" in source
    assert "export function applyIcons(" in source
    assert re.search(r"export function applyIcons\(root = ", source), (
        "applyIcons must default to the document so boot() can call it bare"
    )


def test_support_glyphs_use_the_factory_stroke_weight() -> None:
    """A hand-written `<symbol>` is allowed; a different weight is not."""
    stroke = _stroke_constant()
    assert stroke == 1.25, f"factory stroke is {stroke}px, not the specified 1.25px"
    widths = set(re.findall(r'stroke-width="([0-9.]+)"', INDEX.read_text(encoding="utf-8")))
    assert widths == {f"{stroke:g}"}, (
        f"index.html draws glyphs at {sorted(widths)}; the factory draws at {stroke:g}"
    )


def test_every_glyph_reference_resolves() -> None:
    """`<use href="#i-x">` with no `<symbol id="i-x">` renders as an empty box."""
    index = INDEX.read_text(encoding="utf-8")
    symbols = set(re.findall(r'<symbol[^>]*\bid="(i-[a-z0-9-]+)"', index))
    referenced = set(re.findall(r'href="#(i-[a-z0-9-]+)"', index))
    missing = sorted(referenced - symbols)
    assert not missing, f"index.html references undefined symbols: {missing}"


def test_every_data_icon_mount_is_registered() -> None:
    """The six nav mounts are filled by applyIcons() from the registry."""
    mounts = set(re.findall(r'data-icon="([a-z0-9-]+)"', INDEX.read_text(encoding="utf-8")))
    registry = set(_icon_registry())
    assert mounts, "index.html declares no data-icon mounts"
    unknown = sorted(mounts - registry)
    assert not unknown, f"data-icon mounts name unregistered glyphs: {unknown}"


def test_canvas_renderers_do_not_hand_roll_state_colours() -> None:
    """Every graph surface reads the shared palette instead of its own hexes."""
    for module in ("viz-dag.js", "graph3d.js", "panels.js"):
        path = STATIC / "js" / module
        source = path.read_text(encoding="utf-8")
        assert "VIZ_PALETTE" in source, f"{module} does not import the shared palette"
        stray = set(re.findall(r'"#[0-9A-Fa-f]{6}"', source)) - {
            value for value in _viz_palette().values()
        }
        assert not stray, f"{module} hard-codes colours outside the palette: {sorted(stray)}"


# 3. No emoji, anywhere

@pytest.mark.parametrize("path", _scanned_files(), ids=lambda p: p.name)
def test_no_emoji_in_markup_scripts_or_styles(path: Path) -> None:
    hits = _emoji_hits(path.read_text(encoding="utf-8"))
    assert not hits, (
        f"{path.relative_to(ROOT)} contains emoji; replace each with an inline SVG "
        f"from js/icons.js — " + "; ".join(hits)
    )


def test_emoji_scan_actually_catches_emoji() -> None:
    """Negative control: the scanner must not pass everything it is given."""
    assert _emoji_hits("all clear \u2192 done") == [], "typographic arrow is not emoji"
    for sample in ("\U0001F4CA", "\u26A0", "\u2705", "\U0001F5C3\uFE0F"):
        assert _emoji_hits(sample), f"the scanner missed U+{ord(sample[0]):04X}"

# 4. The executive tab shell

def test_every_tab_has_a_button_and_a_panel() -> None:
    """Five sections, five buttons, five panels — named identically.

    The link between them is a string in `data-tab`, which is exactly the kind
    of join that rots silently: a renamed tab stops switching rather than
    failing loudly, and the panel it used to reveal becomes unreachable while
    still rendering correctly in the DOM.
    """
    index = INDEX.read_text(encoding="utf-8")
    buttons = set(re.findall(r'<button[^>]*class="exec-tab[^"]*"[^>]*data-tab="([a-z-]+)"', index))
    panels = set(re.findall(r'<section[^>]*class="tab-panel[^"]*"[^>]*data-tab="([a-z-]+)"', index))
    assert buttons == panels == {"operations", "attack-graph", "governance", "audit", "settings"}
    for name in buttons:
        assert f'aria-controls="panel-{name}"' in index, f"tab {name} controls nothing"
        assert f'id="panel-{name}"' in index and f'id="tab-{name}"' in index
    # Exactly one tab is active in the served markup, so the shell is never
    # briefly empty while the module graph loads.
    assert index.count('class="exec-tab active"') == 1
    assert index.count('class="tab-panel active"') == 1


def test_tab_bar_glyphs_come_from_the_factory() -> None:
    """The five tabs mount bespoke glyphs, not emoji and not ad-hoc drawings."""
    index = INDEX.read_text(encoding="utf-8")
    bar = re.search(r'<nav class="exec-tabs".*?</nav>', index, re.S)
    assert bar, "the executive tab bar is gone from index.html"
    mounts = re.findall(r'data-icon="([a-z0-9-]+)"', bar.group(0))
    assert mounts == ["operations", "graph", "governance", "audit", "settings"], mounts
    registry = set(_icon_registry())
    assert set(mounts) <= registry, f"unregistered tab glyphs: {set(mounts) - registry}"
    # An inline <svg> in the bar would be a second source of geometry.
    assert "<svg" not in bar.group(0), "the tab bar inlines SVG instead of mounting it"


def test_active_tab_styling_is_the_specified_rule() -> None:
    """Indigo top rule, lifted plate, full-contrast label; muted when inactive."""
    css = COCKPIT.read_text(encoding="utf-8")
    active = re.search(r"\.exec-tab\.active \{(.*?)\}", css, re.S)
    assert active, ".exec-tab.active is not styled in cockpit.css"
    body = active.group(1)
    assert "2px solid var(--focus)" in body, "the active tab lost its 2px top rule"
    assert "var(--surface-panel-hover)" in body, "the active plate is not #191C28"
    assert "var(--text-primary)" in body, "the active label is not full contrast"
    base = re.search(r"\.exec-tab \{(.*?)\}", css, re.S).group(1)
    assert "var(--text-muted)" in base, "inactive tabs are no longer muted"
    assert _css_token("--focus").upper() == "#6366F1"
    assert _css_token("--surface-panel-hover").upper() == "#191C28"


def test_micro_texture_is_mounted_and_subtle() -> None:
    """A 3% noise plate: present in the markup, and never a visible speck."""
    index = INDEX.read_text(encoding="utf-8")
    assert '<div class="grain"' in index, "the grain layer is not mounted"
    rule = re.search(r"\.grain \{(.*?)\}", THEME.read_text(encoding="utf-8"), re.S)
    assert rule, ".grain is not defined in theme.css"
    body = rule.group(1)
    assert "opacity: 0.03" in body, "the grain is no longer 3%"
    assert "pointer-events: none" in body, "the grain would swallow clicks"
    assert "position: fixed" in body
    assert "data:image/svg+xml" in body, "the texture must be inline — no network fetch"


def test_deck_is_outside_every_tab() -> None:
    """Replay controls stay reachable from all five sections."""
    index = INDEX.read_text(encoding="utf-8")
    deck = re.search(r'<div class="deck">(.*?)\n  </div>', index, re.S)
    assert deck, "the control deck is gone"
    for control in ("scenario-select", "speed-select", "btn-start", "btn-pause", "btn-stop", "btn-reset"):
        assert f'id="{control}"' in deck.group(0), f"{control} left the deck"
    for pill in ("pill-profile", "pill-budget", "pill-audit", "pill-auth"):
        assert f'id="{pill}"' in deck.group(0), f"{pill} left the deck"
