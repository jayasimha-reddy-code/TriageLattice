"""Layout contracts for the cockpit.

Three classes of interface defect that a screenshot review catches late and a
test catches immediately:

* **ghost glyphs** — an `<span class="icon">` that never receives a drawing, an
  `icon("…")` whose name is not in the registry (which returns an empty string by
  design, so the failure is silent), or a pseudo-element that injects a
  character no font in the stack is guaranteed to have;
* **overflow** — a 64-character digest, an IPv6 address or a JSON log line in a
  container that is not allowed to shrink, so it paints over its neighbour;
* **spacing** — a layout where every padding is a number that happens to look
  right, so the next component starts from a different ladder.

The rules live in `theme.css` (tokens and the global safety rules) and
`cockpit.css` (the containers). These tests read the files rather than a rendered
page: the invariants are in the source, and the source is what a reviewer can
diff.
"""

from __future__ import annotations

import pathlib
import re
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "triagelattice" / "static"
THEME = (STATIC / "css" / "theme.css").read_text(encoding="utf-8")
COCKPIT = (STATIC / "css" / "cockpit.css").read_text(encoding="utf-8")
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")
ICONS_JS = (STATIC / "js" / "icons.js").read_text(encoding="utf-8")

NUMBER = re.compile(r"^\d+(\.\d+)?(px|rem|em|%)$")


# 1. spacing scale
def _declared_tokens(css: str) -> dict[str, str]:
    return dict(re.findall(r"(--[a-z0-9-]+):\s*([^;]+);", css))


def test_the_spacing_ladder_is_defined_once_and_is_monotonic():
    tokens = _declared_tokens(THEME)
    steps = [(int(name.rsplit("-", 1)[1]), tokens[name]) for name in tokens if re.fullmatch(r"--sp-\d+", name)]
    assert len(steps) >= 8, "the scale needs enough rungs to cover padding and gaps"
    values = []
    for _, value in sorted(steps):
        match = re.fullmatch(r"(\d+)px", value)
        assert match, f"a ladder step must be a bare px value, got {value!r}"
        values.append(int(match.group(1)))
    assert values == sorted(values), "a spacing ladder that is not monotonic is not a ladder"
    assert len(set(values)) == len(values), "duplicate rungs make the scale lie"


def test_the_named_aliases_point_at_rungs():
    tokens = _declared_tokens(THEME)
    aliases = {name: value for name, value in tokens.items() if name.startswith("--spacing-")}
    assert {"--spacing-xs", "--spacing-sm", "--spacing-md", "--spacing-lg", "--spacing-xl"} <= set(aliases)
    for name, value in aliases.items():
        assert re.fullmatch(r"var\(--sp-\d+\)", value.strip()), f"{name} must resolve to a rung, got {value!r}"


def test_layouts_use_the_scale_rather_than_loose_numbers():
    uses = len(re.findall(r"var\(--sp(?:acing)?-", COCKPIT))
    assert uses >= 15, f"only {uses} layout rules use the scale; the ladder is decoration otherwise"


# 2. long values
def test_the_global_rule_wraps_every_monospace_container():
    block = THEME[THEME.index("/* ---- long-value safety") :]
    rule = block[block.index("code") : block.index("}") + 1]
    assert "overflow-wrap: anywhere" in rule
    for selector in ("code", "pre", ".mono", ".hash", ".ip"):
        assert selector in rule, f"{selector} must be covered by the global wrap rule"


def _strip_comments(css: str) -> str:
    """CSS without its comments: they contain braces, colons and prose."""
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _rules(css: str) -> dict[str, list[str]]:
    """selector → every body that names it.

    A selector can be stated more than once — theme.css restates `.kv dd` for
    tabular figures while cockpit.css owns its wrapping — so the caller asks
    whether *any* rule carries a property, not what the last one said.
    Comments are stripped first: a rule that follows a block comment would
    otherwise carry the comment's text into its selector.
    """
    css = _strip_comments(css)
    out: dict[str, list[str]] = {}
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
        for selector in match.group(1).split(","):
            selector = selector.strip()
            if selector and not selector.startswith("@"):
                out.setdefault(selector, []).append(match.group(2))
    return out


def test_the_containers_that_receive_a_digest_are_allowed_to_shrink():
    rules: dict[str, list[str]] = {}
    for css in (THEME, COCKPIT):
        for selector, bodies in _rules(css).items():
            rules.setdefault(selector, []).extend(bodies)
    assert "LONG-VALUE CONTAINERS" in COCKPIT, "the container block was removed"
    for selector in (".audit-list li", ".note-item", ".kv dd", ".inc-id", "code"):
        bodies = rules.get(selector)
        assert bodies, f"{selector} has no rule at all"
        assert any("overflow-wrap: anywhere" in body or "word-break: break" in body for body in bodies), (
            f"{selector} cannot wrap a long value"
        )


#: Chips whose content is a fixed vocabulary or a bounded number — a lifecycle
#: state, a severity, a count, an age in seconds, a step index, a verdict verb.
#: These are atoms by design: they never wrap, and they cannot overflow because
#: nothing variable-length is ever put in them. Anything *not* listed here and
#: not truncating is a bug, which is what this test is for.
ATOMIC_CHIPS = {
    ".tag": "severity and source labels from a closed enumeration",
    ".pill-tag": "geo / KEV chips built from a fixed set of labels",
    ".count-chip": "a row count, `tabular-nums`",
    ".step-badge": "a step index from the swarm's fixed pipeline",
    ".hitl-age": "an age in seconds",
    ".inc-stats .stat": "a metric with its unit, `tabular-nums`",
    ".escalation-actions .approve-containment": "a verb on a button, inside a wrapping action row",
    ".escalation-actions .reject-escalation": "a verb on a button, inside a wrapping action row",
}


def test_no_container_anywhere_forces_a_long_value_to_stay_on_one_line():
    """A nowrap rule is only safe with an ellipsis, which needs a named width."""
    rules = _rules(COCKPIT)
    offenders = []
    for selector, bodies in rules.items():
        if not any("white-space: nowrap" in body for body in bodies):
            continue
        # The truncation may live in a second rule for the same selector — a
        # `.llm-detail span` is nowrap on one line and bounded on the next.
        if not any("text-overflow" in body or "overflow: hidden" in body for body in bodies):
            offenders.append(selector)
    unexplained = [selector for selector in offenders if selector not in ATOMIC_CHIPS]
    assert not unexplained, (
        f"nowrap without a truncation strategy and not a known atom: {unexplained}"
    )


# 3. ghost glyphs
class _IconScan(HTMLParser):
    """Find every element that claims to be an icon and record how it is drawn."""

    def __init__(self) -> None:
        super().__init__()
        self.claimed: list[tuple[int, str, bool, bool]] = []   # line, tag, has data-icon, has <use>
        self._open: list[dict] = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        classes = set((attr.get("class") or "").split())
        if "icon" in classes:
            self._open.append({"tag": tag, "line": self.getpos()[0],
                               "data_icon": "data-icon" in attr, "use": False})
        if tag == "use" and self._open:
            self._open[-1]["use"] = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if self._open and self._open[-1]["tag"] == tag:
            node = self._open.pop()
            self.claimed.append((node["line"], node["tag"], node["data_icon"], node["use"]))


def test_every_icon_element_has_a_way_to_be_drawn():
    scan = _IconScan()
    scan.feed(INDEX)
    ghosts = [line for line, _tag, data_icon, use in scan.claimed if not (data_icon or use)]
    assert not ghosts, f"icon elements with no drawing at lines {ghosts}"


def test_every_icon_name_in_use_resolves_in_the_registry():
    """`icon("typo")` returns an empty string by design, so nothing throws."""
    registry = set(re.findall(r"^\s{2}([a-zA-Z0-9_-]+):\s*Icon", ICONS_JS, re.M))
    assert registry, "the icon registry moved"
    names: dict[str, set[str]] = {}
    for path in sorted((STATIC / "js").glob("*.js")) + [STATIC / "index.html"]:
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"""icon\(\s*["'`]([a-zA-Z0-9_-]+)["'`]""", text):
            names.setdefault(match.group(1), set()).add(path.name)
        for match in re.finditer(r"""data-icon=["']([a-zA-Z0-9_-]+)["']""", text):
            names.setdefault(match.group(1), set()).add(path.name)
    unknown = {name: sorted(where) for name, where in names.items() if name not in registry}
    assert not unknown, f"icon names with no drawing: {unknown}"


def test_no_pseudo_element_injects_a_glyph_character():
    """Text in `content` is a font dependency: a heading, or nothing."""
    allowed = {'""', "''", "attr(data-tab)"}
    for raw in (THEME, COCKPIT):
        for match in re.finditer(r"(?<![-\w])content:\s*([^;]+);", _strip_comments(raw)):
            value = match.group(1).strip()
            assert value in allowed, f"pseudo-element content {value!r} renders as a glyph, not a shape"


# 4. the demo-mode gate is wired through all three layers
def test_the_replay_controls_are_marked_and_hidden_by_a_class():
    assert "deck-replay" in INDEX and "data-demo-only" in INDEX
    assert "body.demo-off .deck-replay" in COCKPIT
    assert "body.demo-off [data-demo-only]" in COCKPIT


def test_the_console_reads_the_flag_from_the_server():
    panels = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
    assert "export function applyMode" in panels
    assert 'classList.toggle("demo-off"' in panels
    assert "loadSystem" in panels and "applyMode(system)" in panels


# 5. the agent strip reads the frame the pipeline actually publishes
def _render_agents_body() -> str:
    panels = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
    start = panels.index("export function renderAgents")
    end = panels.index("export async function loadMetrics")
    return panels[start:end]


def test_the_agent_strip_elements_exist_in_the_markup():
    for element_id in ("agent-strip", "as-source", "as-queue", "as-bus",
                       "as-retries", "as-provider", "as-dropped"):
        assert f'id="{element_id}"' in INDEX, f"the strip writes to #{element_id}, which the markup does not have"


def test_the_strip_reads_the_incident_queue_where_it_is_published():
    """Ingestion pulls from the source; the bounded queue is the swarm's input.

    A depth read from the wrong place does not raise — it paints a permanent
    zero, which is worse than a missing field because it looks healthy.
    """
    body = _render_agents_body()
    assert "swarm.queue_depth" in body and "swarm.queue_capacity" in body
    assert "ingestion.queue_depth" not in body


# 6. a render function that throws paints nothing — and looks like an empty tab
def test_the_provider_card_template_only_names_things_in_scope():
    """A wrong receiver in a template literal empties the whole Settings tab.

    `provider.active` inside `providerCard(entry, selected)` throws a
    ReferenceError while the string is being built, so the card list renders as
    `0 cards` with no message on screen and no syntax error to catch — the exact
    failure this test exists to prevent from coming back.
    """
    panels = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
    start = panels.index("function providerCard")
    body = panels[start:panels.index("const rememberedModels", start)]
    template = body[body.index("return `"):body.index("</label>`;")]
    in_scope = {"entry", "selected", "label", "note", "endpoint", "esc",
                "PROVIDER_LABEL", "KIND_WORD"}
    receivers = {name for name in re.findall(r"\b([a-z][A-Za-z0-9_]*)\.", template) if name not in in_scope}
    assert not receivers, f"the card template reads {sorted(receivers)}, which is not in scope there"
