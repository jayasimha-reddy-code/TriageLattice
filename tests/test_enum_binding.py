"""Enum binding — the cockpit's vocabularies are bound to the schema, not copied.

The what-if console once shipped with ``ISOLATE_HOST`` and ``DISABLE_ACCOUNT`` in
its action dropdown.  Both are plausible names for actions this system performs,
and neither is a member of :class:`triagelattice.schemas.ActionType`, so the API
answered ``422`` to the one thing the console exists to do — and nothing failed,
because nothing was checking a *vocabulary*.

These tests close that class of defect from both ends:

* **the source** — the dropdown declares no actions of its own, and the fallback
  list in `panels.js` is a mirror of the Python enum that this file compares
  member-for-member;
* **the wire** — ``GET /api/policy/rules`` publishes every enumeration the
  console needs, and every value it offers is accepted by the engine.

Run alone::

    python -m pytest tests/test_enum_binding.py -q
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triagelattice.app import create_app
from triagelattice.config import load_settings
from triagelattice.schemas import ActionType, Severity, Verdict

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "triagelattice" / "static"
PANELS = STATIC / "js" / "panels.js"

#: The marker pair `panels.js` uses to fence its fallback list.  The markers exist
#: so this test can find the list without parsing JavaScript.
MIRROR_OPEN = "// >>> action-enum"
MIRROR_CLOSE = "// <<< action-enum"


def schema_actions() -> set[str]:
    """The action enum, read from the Python source rather than from an import.

    Reading the source is the point: an import would happily follow a rename, and
    a rename that the fallback list has not followed is exactly the drift being
    tested for.
    """
    path = ROOT / "triagelattice" / "schemas_core.py"
    source = path.read_text(encoding="utf-8") if path.exists() else (ROOT / "triagelattice" / "schemas.py").read_text(encoding="utf-8")
    block = source[source.index("class ActionType"):]
    block = block[: block.index("\nclass ") if "\nclass " in block else len(block)]
    return set(re.findall(r'^\s+([A-Z][A-Z_0-9]*)\s*=\s*"', block, re.M))


def mirrored_actions() -> list[str]:
    source = PANELS.read_text(encoding="utf-8")
    assert source.count(MIRROR_OPEN) == 1, "the action-enum mirror lost its opening marker"
    assert source.count(MIRROR_CLOSE) == 1, "the action-enum mirror lost its closing marker"
    block = source.split(MIRROR_OPEN, 1)[1].split(MIRROR_CLOSE, 1)[0]
    return re.findall(r'"([A-Z][A-Z_0-9]*)"', block)


def select_block(html: str, element_id: str) -> str:
    match = re.search(
        rf'<select[^>]*id="{re.escape(element_id)}"[^>]*>(.*?)</select>', html, re.S
    )
    assert match, f"index.html no longer contains <select id=\"{element_id}\">"
    return match.group(1)


@pytest.fixture(scope="module")
def index_html() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")


@pytest.fixture()
def settings(tmp_path):
    s = load_settings()
    s.raw["app"]["db_path"] = str(tmp_path / "enum.db")
    s.raw["app"]["audit_path"] = str(tmp_path / "enum_audit.jsonl")
    s.raw.setdefault("demo", {})["autostart"] = False
    s.raw.setdefault("auth", {})["secret_key"] = "enum-test-key-" + "0" * 32
    s.ensure_dirs()
    return s


@pytest.fixture()
def client(settings):
    with TestClient(create_app(settings)) as c:
        login = c.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
        assert login.status_code == 200, login.text
        c.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
        yield c


# 1. Source: the mirror, the markup
def test_the_enum_exists_and_is_what_the_api_guards_on():
    actions = schema_actions()
    assert actions == {member.value for member in ActionType}, actions
    # A sanity floor: an empty read would make every other assertion vacuous.
    assert len(actions) >= 9


def test_the_javascript_mirror_matches_the_schema_exactly():
    """Same members, same order.  A new action that only lands in Python fails here."""
    expected = [member.value for member in ActionType]
    assert mirrored_actions() == expected, (
        "panels.js ACTION_ENUM_FALLBACK has drifted from schemas.ActionType — "
        f"python says {expected}, javascript says {mirrored_actions()}"
    )


def test_the_dropdown_declares_no_actions_of_its_own(index_html):
    """The console's action list may only arrive from the API.

    A hardcoded ``<option>`` is how a dropdown ends up offering a value the
    engine rejects: the markup looks authoritative and nothing compares it to
    the schema.
    """
    block = select_block(index_html, "wi-action")
    declared = re.findall(r'value="([A-Z][A-Z_0-9]*)"', block)
    assert declared == [], f"#wi-action hardcodes action values: {declared}"
    assert 'data-enums="policy.actions"' in index_html
    # It must say what it is waiting for, rather than render an empty box.
    assert "loading" in block.lower()


def test_the_severity_dropdown_declares_no_severities_of_its_own(index_html):
    block = select_block(index_html, "wi-severity")
    declared = re.findall(r'value="([A-Z][A-Z_0-9]*)"', block)
    assert declared == [], f"#wi-severity hardcodes severity values: {declared}"
    assert 'data-enums="policy.severities"' in index_html


def test_the_incident_filter_offers_exactly_the_severity_enum(index_html):
    """A filter built from its own list shows severities the system cannot emit."""
    values = {
        value
        for value in re.findall(r'value="([A-Za-z][A-Za-z_0-9]*)"', select_block(index_html, "severity-filter"))
    }
    assert values == {"all"} | {member.value for member in Severity}, values


def test_no_action_value_is_hardcoded_in_javascript():
    """A quoted literal used *as* an action must be in the enum.

    Scanned narrowly — near the token ``action_type`` — because a blanket scan of
    every screaming-case string in a 4,000-line module reports HTTP methods and
    status names and gets turned off.
    """
    source = PANELS.read_text(encoding="utf-8")
    known = {member.value for member in ActionType}
    offenders: list[str] = []
    # HTTP method names are screaming-case and sit near `action_type` in the
    # fetch wrappers; they are not actions and are excluded by name.
    not_actions = {"POST", "GET", "PUT", "PATCH", "DELETE", "HEAD"}
    for match in re.finditer(r"action_type", source):
        window = source[max(0, match.start() - 60): match.end() + 60]
        for literal in re.findall(r'"([A-Z][A-Z_0-9]{2,})"', window):
            if literal not in known and literal not in not_actions:
                offenders.append(literal)
    assert not offenders, (
        "panels.js uses literals as action types that ActionType does not define: "
        f"{sorted(set(offenders))}"
    )


# 2. Wire: what the API publishes, and what it accepts
def test_the_rules_endpoint_publishes_every_enumeration(client):
    payload = client.get("/api/policy/rules").json()
    assert payload["actions"] == [member.value for member in ActionType]
    assert payload["verdicts"] == [member.value for member in Verdict]
    assert payload["severities"] == [member.value for member in Severity]
    classes = payload["action_classes"]
    assert set(classes["always_escalate"]) <= set(payload["actions"])
    assert set(classes["allowed"]) <= set(payload["actions"])
    assert payload["max_blast_radius"] >= 1


def test_the_published_vocabulary_is_the_one_the_console_mirrors(client):
    """The three copies — schema, endpoint, JavaScript fallback — agree."""
    payload = client.get("/api/policy/rules").json()
    assert payload["actions"] == mirrored_actions() == [member.value for member in ActionType]


@pytest.mark.parametrize("action", [member.value for member in ActionType])
def test_every_offered_action_is_accepted_by_the_engine(client, action):
    """None of the values in the dropdown may be refused as malformed."""
    response = client.post(
        "/api/policy/evaluate",
        json={"action_type": action, "target": "192.168.1.50", "port": 445, "severity": "HIGH"},
    )
    assert response.status_code == 200, f"{action} → {response.status_code}: {response.text}"
    body = response.json()
    assert body["decision"] in {member.value for member in Verdict}
    assert body["proposed_action"]["action_type"] == action


@pytest.mark.parametrize("action", ["ISOLATE_HOST", "DISABLE_ACCOUNT", "BLOCK_HOST"])
def test_the_retired_spellings_are_still_refused(client, action):
    """The regression that motivated this file: they must not quietly become valid."""
    response = client.post(
        "/api/policy/evaluate",
        json={"action_type": action, "target": "192.168.1.50", "port": 445, "severity": "HIGH"},
    )
    assert response.status_code == 422, f"{action} was accepted: {response.text}"


def test_the_two_gated_actions_are_the_ones_that_escalate(client):
    """`always_escalate` is published, and it is the same set that actually gates."""
    payload = client.get("/api/policy/rules").json()
    gated = set(payload["action_classes"]["always_escalate"])
    assert gated, "no action class is marked as always escalating"
    for action in sorted(gated):
        body = client.post(
            "/api/policy/evaluate",
            json={"action_type": action, "target": "192.168.1.50", "severity": "HIGH"},
        ).json()
        assert body["decision"] == Verdict.ESCALATE.value, f"{action} no longer gates: {body['decision']}"


def test_a_consumer_that_ignores_the_enum_still_gets_a_named_roster(client):
    """The 422 has to say what would have worked, or the fix is a guessing game."""
    response = client.post(
        "/api/policy/evaluate", json={"action_type": "ISOLATE_HOST", "target": "192.168.1.50"}
    )
    detail = response.text
    for member in (ActionType.ISOLATE.value, ActionType.CONTAIN_SUBNET.value):
        assert member in detail, f"the error does not mention {member}: {detail[:200]}"
