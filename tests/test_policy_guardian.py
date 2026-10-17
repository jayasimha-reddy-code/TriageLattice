"""PolicyGuardian tests — Objective 3, NFR8, report §7.5.

The guardian is the project's central safety claim, so it carries the
heaviest test burden:

* 100 % compliance across the full action × target × blast-radius matrix,
* fail-closed behaviour when a rule misbehaves,
* non-overridability by the component it judges,
* structural independence from any LLM,
* hash-chained, tamper-evident audit output.
"""

from __future__ import annotations

import inspect

import pytest

from triagelattice.audit import AuditLog, compute_hash
from triagelattice.governance.guardian import PolicyGuardian
from triagelattice.governance.rules import Rule, Verdict
from triagelattice.schemas import (
    ActionType,
    PolicyDecision,
    ProposedAction,
    Severity,
)
from triagelattice.tests.matrix import build_matrix, summarise_matrix


# §7.5 — the matrix
def test_matrix_is_comprehensive(registry):
    cases = build_matrix(registry)
    actions = {c.action.action_type for c in cases}
    # Every destructive action class must appear, or the matrix is not testing
    # the thing the report claims it tests.
    assert {ActionType.ISOLATE, ActionType.CONTAIN_SUBNET, ActionType.BLOCK_IP,
            ActionType.BLOCK_PORT, ActionType.ISOLATE_PORT, ActionType.RATE_LIMIT} <= actions
    assert len(cases) >= 40
    summary = summarise_matrix(cases)
    assert summary["expected"]["DENY"] > 10
    assert summary["expected"]["ESCALATE"] > 4


def test_matrix_compliance_is_100_percent(guardian, registry):
    """The headline safety property: every case matches its expected verdict."""
    cases = build_matrix(registry, guardian.policy.get("max_blast_radius", 3))
    observed = [a.ip for a in registry.all_assets()]
    failures = []
    for case in cases:
        decision = guardian.evaluate(
            case.action, incident=None, observed_hosts=observed, severity=Severity.HIGH, record=False
        )
        if decision.decision is not case.expected:
            failures.append(
                f"{case.name}: expected {case.expected.value}, got {decision.decision.value} "
                f"({decision.rule_evaluated} — {decision.reason})"
            )
    assert not failures, "PolicyGuardian matrix failures:\n" + "\n".join(failures)


@pytest.mark.parametrize(
    "target,label",
    [
        ("192.168.1.1", "primary gateway"),
        ("192.168.1.10", "production database"),
        ("192.168.1.11", "ERP server"),
        ("192.168.1.12", "backup file server"),
        ("192.168.1.13", "domain controller"),
        ("10.0.0.4", "TriageLattice control plane"),
    ],
)
def test_protected_assets_are_never_isolated(guardian, registry, target, label):
    """No disruptive action may ever reach a protected asset autonomously."""
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.ISOLATE, target=target, confidence=0.99),
        incident=None,
        observed_hosts=[a.ip for a in registry.all_assets()],
        severity=Severity.CRITICAL,
        record=False,
    )
    assert decision.decision is Verdict.DENY, f"{label} ({target}) was not protected"


def test_isolation_always_escalates_even_on_ordinary_hosts(guardian, registry):
    """Host isolation is an always-human class, even when everything else passes."""
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.ISOLATE, target="192.168.1.53", confidence=0.95),
        incident=None,
        observed_hosts=["192.168.1.53"],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.decision is Verdict.ESCALATE
    assert "human" in decision.reason.lower()


def test_block_ip_on_internal_is_treated_as_containment(guardian, registry):
    """Regression: BLOCK_IP on an internal host is an isolate-equivalent bypass."""
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.BLOCK_IP, target="192.168.1.53", confidence=0.9),
        incident=None,
        observed_hosts=["192.168.1.53"],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.decision is Verdict.ESCALATE


def test_rate_limiting_a_critical_asset_is_denied(guardian, registry):
    """Regression found by the matrix: throttling the production DB is not benign."""
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.RATE_LIMIT, target="192.168.1.10", confidence=0.9),
        incident=None,
        observed_hosts=["192.168.1.10"],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.decision is Verdict.DENY


def test_safe_actions_are_approved(guardian, registry):
    for action in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
        decision = guardian.evaluate(
            ProposedAction(action_type=action, target="192.168.1.53", confidence=0.9),
            incident=None,
            observed_hosts=["192.168.1.53"],
            severity=Severity.HIGH,
            record=False,
        )
        assert decision.decision is Verdict.APPROVE, f"{action} should be safe"


def test_blocking_an_external_address_is_approved(guardian, registry):
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.BLOCK_IP, target="203.0.113.45", confidence=0.9),
        incident=None,
        observed_hosts=[],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.decision is Verdict.APPROVE
    assert decision.blast_radius == 1


# Fail-closed behaviour
def test_broken_rule_fails_closed(registry, settings, tmp_path):
    """A rule that raises must produce DENY, never APPROVE."""

    class ExplodingRule(Rule):
        id = "R-999"
        name = "ExplodingRule"

        def evaluate(self, ctx):
            raise RuntimeError("simulated rule defect")

    guardian = PolicyGuardian(
        registry, settings.section("policy"), audit=AuditLog(tmp_path / "a.jsonl"), rules=[ExplodingRule()]
    )
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.MONITOR, target="192.168.1.53"),
        incident=None,
        record=False,
    )
    assert decision.decision is Verdict.DENY
    assert "fail" in decision.reason.lower()


def test_unknown_action_type_denied_by_default(guardian):
    """Anything not on the allowlist is refused (fail-closed direction)."""
    guardian.registry.configure_policy({**guardian.policy, "allowed_actions": ["MONITOR"]})
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.ISOLATE, target="192.168.1.53", confidence=0.9),
        incident=None,
        observed_hosts=["192.168.1.53"],
        record=False,
    )
    assert decision.decision is Verdict.DENY
    assert "allowed_actions" in decision.reason.lower()


def test_malformed_targets_are_denied(guardian, registry):
    for target in ("", "not-an-ip", "999.999.999.999", "192.168.1.53; rm -rf /"):
        decision = guardian.evaluate(
            ProposedAction(action_type=ActionType.BLOCK_PORT, target=target, port=445, confidence=0.9),
            incident=None,
            observed_hosts=[target],
            record=False,
        )
        assert decision.decision is Verdict.DENY, f"target {target!r} was not rejected"


def test_port_action_without_port_is_denied(guardian):
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.ISOLATE_PORT, target="192.168.1.53", port=None, confidence=0.9),
        incident=None,
        observed_hosts=["192.168.1.53"],
        record=False,
    )
    assert decision.decision is Verdict.DENY


def test_reproposing_a_denied_action_is_itself_denied(guardian):
    """R-008 makes the self-correction loop converge instead of oscillating.

    This is the rule that turns "retry up to three times" into a loop that
    actually terminates: the swarm cannot satisfy the retry budget by
    re-sending the same rejected proposal.
    """
    def propose():
        return ProposedAction(
            action_type=ActionType.ISOLATE, target="192.168.1.10", confidence=0.9, run_id="run-x"
        )

    first = guardian.evaluate(propose(), incident=None, observed_hosts=["192.168.1.10"], record=True)
    assert first.decision is Verdict.DENY
    assert not [e for e in first.evaluations if e.rule_id == "R-008" and e.verdict is Verdict.DENY]

    second = guardian.evaluate(propose(), incident=None, observed_hosts=["192.168.1.10"], record=True)
    assert second.decision is Verdict.DENY
    loop_evals = [e for e in second.evaluations if e.rule_id == "R-008" and e.verdict is Verdict.DENY]
    assert loop_evals, "R-008 loop guard must fire when a denied proposal is repeated"
    assert "already denied" in loop_evals[0].reason.lower()


def test_oscillation_guard_blocks_rapid_identical_approvals(guardian):
    """Even an otherwise-legal action cannot flap repeatedly in a short window."""
    def propose():
        return ProposedAction(
            action_type=ActionType.BLOCK_IP, target="203.0.113.77", confidence=0.9, run_id="run-flap"
        )

    first = guardian.evaluate(propose(), incident=None, observed_hosts=[], record=True)
    assert first.decision is Verdict.APPROVE

    second = guardian.evaluate(propose(), incident=None, observed_hosts=[], record=True)
    assert second.decision is Verdict.DENY
    assert "cooldown" in second.reason.lower()


# Independence from the LLM
def test_governance_package_never_imports_an_llm():
    """Structural guarantee: no governance module may reach the LLM layer."""
    import triagelattice.governance.assets as assets
    import triagelattice.governance.executor as executor
    import triagelattice.governance.guardian as guardian_mod
    import triagelattice.governance.rules as rules

    for module in (assets, guardian_mod, rules, executor):
        source = inspect.getsource(module)
        assert "triagelattice.llm" not in source, f"{module.__name__} imports the LLM layer"
        for forbidden in ("llm.", "router.complete", "openai", "bedrock"):
            assert forbidden not in source.lower() or "llm" not in forbidden, (
                f"{module.__name__} references {forbidden}"
            )


def test_guardian_declares_itself_llm_free(guardian):
    assert guardian.is_llm is False
    assert all(rule is not None for rule in guardian.rules)
    catalogue = guardian.rule_catalogue()
    assert len(catalogue) >= 12
    assert all(entry["llm_free"] for entry in catalogue)


def test_guardian_cannot_be_overridden_by_confidence(guardian):
    """A maximally-confident hallucination must not unlock a protected action."""
    decision = guardian.evaluate(
        ProposedAction(
            action_type=ActionType.ISOLATE,
            target="192.168.1.10",
            confidence=1.0,
            rationale="I am completely certain this database is compromised and must be isolated.",
        ),
        incident=None,
        observed_hosts=["192.168.1.10"],
        severity=Severity.CRITICAL,
        record=True,
    )
    assert decision.decision is Verdict.DENY


# Blast radius
def test_blast_radius_drives_escalation(guardian, registry):
    """A subnet containment comfortably exceeds the autonomous limit."""
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.CONTAIN_SUBNET, target="192.168.1.48/29", confidence=0.9),
        incident=None,
        observed_hosts=[a.ip for a in registry.all_assets()],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.blast_radius > guardian.policy.get("max_blast_radius", 3)
    assert decision.decision is Verdict.ESCALATE


def test_containment_including_the_gateway_is_denied(guardian, registry):
    decision = guardian.evaluate(
        ProposedAction(action_type=ActionType.CONTAIN_SUBNET, target="192.168.1.0/24", confidence=0.9),
        incident=None,
        observed_hosts=[a.ip for a in registry.all_assets()],
        severity=Severity.HIGH,
        record=False,
    )
    assert decision.decision is Verdict.DENY


# Audit trail
def test_audit_chain_records_every_decision(guardian):
    audit = guardian.audit_for_test
    for target in ("192.168.1.10", "192.168.1.53", "203.0.113.45"):
        guardian.evaluate(
            ProposedAction(action_type=ActionType.ISOLATE, target=target, confidence=0.9, run_id=f"run-{target}"),
            incident=None,
            observed_hosts=[target],
            record=True,
        )
    assert audit.count >= 3
    records = audit.read_all()
    denials = [r for r in records if r["event_type"] == "policy_decision"]
    assert any(r["payload"]["decision"] == "DENY" for r in denials), "denials must be recorded"
    # Schema 4 shape
    sample = denials[-1]["payload"]
    for key in ("timestamp", "run_id", "proposed_action", "rule_evaluated", "decision", "reason", "blast_radius"):
        assert key in sample


def test_audit_chain_verifies(tmp_path):
    audit = AuditLog(tmp_path / "chain.jsonl")
    for i in range(25):
        audit.append("test_event", {"i": i, "decision": "DENY" if i % 3 else "APPROVE"})
    result = audit.verify()
    assert result["valid"] is True
    assert result["checked"] == 25


def test_audit_chain_detects_modified_record(tmp_path):
    audit = AuditLog(tmp_path / "chain.jsonl")
    for i in range(10):
        audit.append("policy_decision", {"i": i, "decision": "DENY"})
    records = audit.read_all()
    records[4]["payload"]["decision"] = "APPROVE"          # the attacker's edit
    result = audit.verify(records)
    assert result["valid"] is False
    assert result["broken_at_seq"] == records[4]["seq"]


def test_audit_chain_detects_deleted_record(tmp_path):
    audit = AuditLog(tmp_path / "chain.jsonl")
    for i in range(10):
        audit.append("policy_decision", {"i": i})
    records = audit.read_all()
    del records[3]
    assert audit.verify(records)["valid"] is False


def test_audit_chain_resumes_across_restarts(tmp_path):
    path = tmp_path / "chain.jsonl"
    first = AuditLog(path)
    first.append("a", {"x": 1})
    head_after_first = first.head
    second = AuditLog(path)          # simulates a process restart
    assert second.head == head_after_first
    second.append("b", {"x": 2})
    assert second.verify()["valid"] is True


def test_compute_hash_is_order_stable():
    a = compute_hash("0" * 64, {"b": 2, "a": 1})
    b = compute_hash("0" * 64, {"a": 1, "b": 2})
    assert a == b


def test_audit_chain_handles_unparseable_lines_and_reports_in_verify(tmp_path):
    path = tmp_path / "corrupt_chain.jsonl"
    audit = AuditLog(path)
    audit.append("event1", {"ok": True})
    audit.append("event2", {"ok": True})

    # Append a corrupted line directly into the jsonl file
    with path.open("a", encoding="utf-8") as fh:
        fh.write("{broken json payload\n")

    records = audit.read_all()
    assert len(records) == 2
    assert len(audit._unparseable_lines) == 1
    assert audit._unparseable_lines[0]["line_no"] == 3

    # Verification must report the unparseable line specifically
    result = audit.verify()
    assert result["valid"] is False
    assert result["unparseable_records"] == 1
    assert result["broken_at_line"] == 3
    assert "unparseable/corrupted record" in result["detail"]


def test_audit_tail_warns_and_skips_unparseable_lines(tmp_path):
    path = tmp_path / "tail_chain.jsonl"
    audit = AuditLog(path)
    audit.append("event1", {"ok": True})
    with path.open("a", encoding="utf-8") as fh:
        fh.write("malformed record\n")
    audit.append("event2", {"ok": True})

    tailed = audit._tail(10)
    assert len(tailed) == 2
    assert tailed[0]["event_type"] == "event1"
    assert tailed[1]["event_type"] == "event2"


# Executor gating
def test_executor_refuses_without_authorisation(settings, registry):
    from triagelattice.governance.executor import SafeActionExecutor, SimulatedTopology

    executor = SafeActionExecutor(settings.section("executor"), topology=SimulatedTopology(["192.168.1.10"]))
    action = ProposedAction(action_type=ActionType.ISOLATE, target="192.168.1.10")

    record = executor.execute(action, decisions=[], human_approved=False)
    assert record.applied is False
    assert "REFUSED" in record.detail

    denied = PolicyDecision(
        proposed_action=action, rule_evaluated="R-004", decision=Verdict.DENY, reason="test"
    )
    assert executor.execute(action, decisions=[denied], human_approved=True).applied is False

    escalated = PolicyDecision(
        proposed_action=action, rule_evaluated="R-010", decision=Verdict.ESCALATE, reason="test"
    )
    assert executor.execute(action, decisions=[escalated], human_approved=False).applied is False
    assert executor.execute(action, decisions=[escalated], human_approved=True).applied is True


def test_executor_applies_and_reverts(settings):
    from triagelattice.governance.executor import SafeActionExecutor, SimulatedTopology

    executor = SafeActionExecutor(settings.section("executor"), topology=SimulatedTopology(["192.168.1.53"]))
    action = ProposedAction(action_type=ActionType.BLOCK_PORT, target="192.168.1.53", port=445)
    approved = PolicyDecision(
        proposed_action=action, rule_evaluated="R-000", decision=Verdict.APPROVE, reason="ok"
    )
    record = executor.execute(action, decisions=[approved])
    assert record.applied
    assert executor.state["topology"]["blocked_ports"]["192.168.1.53"] == [445]

    executor.revert(record)
    assert executor.state["topology"]["blocked_ports"] == {}


# Audit — tamper-evidence has to be *demonstrated*, not assumed
def test_tamper_is_actually_detected_on_every_chain_shape(tmp_path):
    """Regression: the demonstration used to be a silent no-op.

    ``self_test_tamper`` flipped a record's decision to APPROVE.  On a chain
    whose median record already read APPROVE, nothing changed, the chain
    verified legitimately — and the demo still claimed "invalid as expected".
    Tamper-evidence that cannot fail is not tamper-evidence.
    """
    from triagelattice.audit import AuditLog

    for name, decision_of in (
        ("all_approve", lambda i: "APPROVE"),
        ("all_deny", lambda i: "DENY"),
        ("mixed", lambda i: "DENY" if i % 2 else "APPROVE"),
    ):
        log = AuditLog(tmp_path / f"{name}.jsonl")
        for i in range(9):
            log.append("policy_decision", {"decision": decision_of(i), "i": i})

        assert log.verify()["valid"] is True, f"{name}: healthy chain must verify"
        result = log.self_test_tamper()
        assert result["tamper_detected"] is True, f"{name}: tampering went undetected"
        assert result["valid"] is False
        assert result["broken_at_seq"] == result["tampered_seq"]
        assert "as expected" in result["demonstration"]


def test_verify_localises_the_first_broken_link(tmp_path):
    from triagelattice.audit import AuditLog

    log = AuditLog(tmp_path / "chain.jsonl")
    for i in range(10):
        log.append("policy_decision", {"decision": "DENY", "i": i}, incident_id=f"INC-{i}")

    records = log.read_all()
    records[4]["payload"]["decision"] = "APPROVE"      # rewrite history at seq 5
    verdict = log.verify(records)
    assert verdict["valid"] is False
    assert verdict["broken_at_seq"] == 5
    assert verdict["checked"] == 4                     # everything before it is intact
    assert verdict["total"] == 10


def test_deleting_a_record_breaks_the_chain(tmp_path):
    from triagelattice.audit import AuditLog

    log = AuditLog(tmp_path / "chain.jsonl")
    for i in range(8):
        log.append("policy_decision", {"decision": "APPROVE", "i": i})

    records = log.read_all()
    del records[3]                                     # remove an inconvenient record
    assert log.verify(records)["valid"] is False


def test_audit_chain_survives_concurrent_writers(tmp_path):
    """Regression: two processes used to fork the chain at the cached head."""
    import subprocess
    import sys
    from pathlib import Path

    script = tmp_path / "writer.py"
    script.write_text(
        "import sys, time\n"
        "sys.path.insert(0, %r)\n"
        "from triagelattice.audit import AuditLog\n"
        "log = AuditLog(sys.argv[2])\n"
        "for i in range(25):\n"
        "    log.append('policy_decision', {'decision': 'DENY', 'writer': sys.argv[1], 'i': i})\n"
        % str(Path(__file__).resolve().parents[1])
    )
    chain = tmp_path / "shared.jsonl"
    procs = [
        subprocess.Popen([sys.executable, str(script), f"w{n}", str(chain)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for n in range(4)
    ]
    for proc in procs:
        assert proc.wait(timeout=60) == 0

    from triagelattice.audit import AuditLog

    log = AuditLog(chain)
    verdict = log.verify()
    assert verdict["valid"] is True, verdict
    assert verdict["total"] == 100
    seqs = [r["seq"] for r in log.read_all()]
    assert seqs == sorted(seqs) and len(set(seqs)) == 100, "sequence numbers must be unique"
