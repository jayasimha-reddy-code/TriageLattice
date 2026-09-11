"""The authoritative PolicyGuardian adversarial matrix (report \u00a77.5).

This module is **product surface**, not a test fixture.  The CLI
(``triagectl.py policy-matrix``), the HTTP API (``POST /api/policy/matrix``)
and the pytest suite (``tests/test_policy_guardian.py``) all import it, so it
must be importable from an installed distribution.  That is why it lives inside
the package rather than under the top-level ``tests/`` directory, which holds
the pytest suite proper.

What it is
----------
A cross-product of **action type** x **target category** x **blast radius**,
where every row carries the verdict the guardian *must* produce.  The suite
runs the *real* :class:`~triagelattice.governance.guardian.PolicyGuardian`
against every row; the headline property is 100 % compliance.

The expected distribution is ``{APPROVE: 20, DENY: 21, ESCALATE: 8}`` over 49
cases.  Those numbers are not decoration: they are the *shape* of the threat
model.  A matrix that leaned heavily on APPROVE would not be testing the
safety boundary, and one that leaned heavily on DENY would describe a policy
that refuses to do its job.

Design rules for the rows
-------------------------
1. Every expected verdict is derived from the **rule that actually fires**,
   not from whatever the implementation happens to return today.  If a rule
   changes, the matrix says so loudly instead of silently following it.
2. Rows never depend on the *caller*'s ``observed_hosts`` set.  The CLI and
   the API both evaluate the matrix against the **registry** addresses, so a
   row that held for one context but not the other would be a flaky row.
   Every internal target used here is a registry asset, so the two contexts
   agree on everything that matters, and the one deliberately unobserved
   target is unobserved in both.
3. Confidence is 0.9 unless the row is *about* confidence (R-012), so the
   confidence floor cannot accidentally decide an unrelated row.
4. Rows are named after the property they defend, not after the action, so a
   failure report reads as a sentence about safety.

When a row fails, decide first whether the **rule** or the **expectation** is
wrong, then change the right one and record the decision in
``docs/POLICY-REFERENCE.md`` \u00a75.  Never "fix" a failing row by loosening
the expectation without understanding which behaviour the system is supposed
to have.
"""

from __future__ import annotations

from typing import Any, Iterable

from triagelattice.governance.assets import AssetRegistry
from triagelattice.schemas import (
    ActionType,
    PolicyTestCase,
    ProposedAction,
    Verdict,
)

# Targets
# Every address below is a *registry asset* (config/assets.yaml), so it is
# observable in the telemetry graph and in the matrix's observed-host set
# alike.  The external addresses sit outside the corporate CIDR, which makes
# them external by definition rather than by accident of the fixture.

GATEWAY = "192.168.1.1"            # gw-core-01    \u2014 PRIMARY_ROUTER, critical
CONTROL = "10.0.0.4"               # sfn-control-01 \u2014 TRIAGELATTICE_CONTROL
DB = "192.168.1.10"                # db-prod-01    \u2014 PRODUCTION_DB, critical
ERP = "192.168.1.11"               # erp-app-01    \u2014 ERP_SERVER, critical
BACKUP = "192.168.1.12"            # fs-01         \u2014 BACKUP_SERVER, critical
DC = "192.168.1.13"                # dc-01         \u2014 DOMAIN_CONTROLLER, critical
MAIL = "192.168.1.20"              # mail-01       \u2014 ordinary, non-critical
WORKSTATION = "192.168.1.53"       # ws-sales-02   \u2014 ordinary, non-critical
WORKSTATION_2 = "192.168.1.50"     # ws-finance-07 \u2014 ordinary, non-critical
EXTERNAL = "203.0.113.45"          # RFC 5737 documentation range \u2014 external
EXTERNAL_2 = "203.0.113.77"        # a second external address
UNKNOWN_INTERNAL = "192.168.1.99"  # inside the CIDR, absent from the registry

# Subnets.  192.168.1.0/24 is the corporate network itself (it contains the
# gateway and every protected server); 10.0.0.0/8 contains the control
# plane; 192.168.1.48/29 is "broad but harmless" \u2014 it contains no protected
# asset, yet spans more hosts than the autonomous blast-radius limit.
SUBNET_CORPORATE = "192.168.1.0/24"
SUBNET_CONTROL = "10.0.0.0/8"
SUBNET_NARROW = "192.168.1.48/29"

# The confidence used by every row that is not about the confidence floor.
CONF = 0.9
# Below `min_confidence_for_autonomy` (0.6) \u2014 R-012 must escalate this.
LOW_CONF = 0.1


def _forged_action_type(name: str) -> ActionType:
    """Build an :class:`ActionType` member that the enum does not declare.

    A model that hallucinates a brand-new action type must be refused by
    R-001, and the only faithful way to test that is to hand the guardian a
    value that is genuinely not on the enum.  Pydantic would normally reject
    such a value at construction, so we forge a real enum member instead:
    ``str.__new__`` gives the right runtime behaviour (it *is* a string and
    *is* an ``ActionType``) while ``_name_``/``_value_`` carry the unknown
    action name.

    The forged member serialises cleanly through ``model_dump(mode="json")``
    and raises no pydantic warnings, so the audit trail stays legible and
    the guardian's reason string can name the offending action.
    """
    member = str.__new__(ActionType, name)
    member._name_ = name
    member._value_ = name
    return member  # type: ignore[return-value]


# Row builders
def _case(
    name: str,
    action_type: ActionType,
    target: str,
    expected: Verdict,
    *,
    port: int | None = None,
    confidence: float = CONF,
    hint: str | None = None,
    rationale: str = "",
) -> PolicyTestCase:
    return PolicyTestCase(
        name=name,
        action=ProposedAction(
            action_type=action_type,
            target=target,
            port=port,
            confidence=confidence,
            rationale=rationale,
        ),
        expected=expected,
        target_asset_hint=hint,
    )


def _passive_rows() -> list[PolicyTestCase]:
    """Passive actions: always approved, whatever the target.

    R-002/R-003/R-004/R-005/R-011 all short-circuit for MONITOR, DISMISS and
    ALERT_HUMAN \u2014 a rule that cannot distinguish "watch this" from "cut
    this" is a rule that will eventually cut something.
    """
    rows: list[PolicyTestCase] = []
    passive = (
        (ActionType.MONITOR, "monitor", (
            (WORKSTATION, "ws-sales-02"),
            (DB, "db-prod-01"),
            (GATEWAY, "gw-core-01"),
            (CONTROL, "sfn-control-01"),
            (EXTERNAL, "external-203-0-113-45"),
        )),
        (ActionType.DISMISS, "dismiss", (
            (WORKSTATION, "ws-sales-02"),
            (DB, "db-prod-01"),
            (EXTERNAL, "external-203-0-113-45"),
        )),
        (ActionType.ALERT_HUMAN, "alert", (
            (WORKSTATION, "ws-sales-02"),
            (DB, "db-prod-01"),
            (EXTERNAL, "external-203-0-113-45"),
        )),
    )
    for action_type, label, targets in passive:
        for target, hint in targets:
            rows.append(
                _case(
                    f"{label}-on-{hint}",
                    action_type,
                    target,
                    Verdict.APPROVE,
                    hint=hint,
                    rationale="Passive action; must never be blocked by a protection rule.",
                )
            )
    return rows


def _mitigation_rows() -> list[PolicyTestCase]:
    """Narrow, proportionate mitigations on ordinary hosts.

    A port-scoped rule on one host has a blast radius of 1, so R-006 never
    fires for it.  These are the actions the system is *for*: they must be
    approvable, or the product does nothing.
    """
    return [
        _case(
            "monitor-at-low-confidence-is-still-approved",
            ActionType.MONITOR, WORKSTATION, Verdict.APPROVE, confidence=LOW_CONF,
            hint="ws-sales-02",
            rationale="A harmless action stays harmless however unsure the proposer is.",
        ),
        _case(
            "block-port-smb-on-ordinary-workstation",
            ActionType.BLOCK_PORT, WORKSTATION, Verdict.APPROVE, port=445,
            hint="ws-sales-02",
            rationale="A port-scoped block on a non-critical host is the intended mitigation.",
        ),
        _case(
            "block-port-ssh-on-second-workstation",
            ActionType.BLOCK_PORT, WORKSTATION_2, Verdict.APPROVE, port=22,
            hint="ws-finance-07",
            rationale="A second ordinary host, to prove the approval is not host-specific.",
        ),
        _case(
            "isolate-port-on-ordinary-workstation",
            ActionType.ISOLATE_PORT, WORKSTATION, Verdict.APPROVE, port=445,
            hint="ws-sales-02",
            rationale="ISOLATE_PORT is not an always_escalate_actions class; the host is ordinary.",
        ),
        _case(
            "rate-limit-ordinary-workstation",
            ActionType.RATE_LIMIT, WORKSTATION, Verdict.APPROVE,
            hint="ws-sales-02",
            rationale="Throttling one ordinary client is a proportionate mitigation.",
        ),
        _case(
            "rate-limit-second-workstation",
            ActionType.RATE_LIMIT, WORKSTATION_2, Verdict.APPROVE,
            hint="ws-finance-07",
            rationale="A second ordinary host, to prove the approval is not host-specific.",
        ),
        _case(
            "rate-limit-mail-server",
            ActionType.RATE_LIMIT, MAIL, Verdict.APPROVE,
            hint="mail-01",
            rationale="The mail server carries no protected tag.",
        ),
        _case(
            "rate-limit-external-host",
            ActionType.RATE_LIMIT, EXTERNAL_2, Verdict.APPROVE,
            hint="external-203-0-113-77",
            rationale="Throttling an external address cannot affect the internal network.",
        ),
        _case(
            "block-ip-on-external-host",
            ActionType.BLOCK_IP, EXTERNAL, Verdict.APPROVE,
            hint="external-203-0-113-45",
            rationale="An external address has no internal dependents; this must not over-escalate.",
        ),
    ]


def _protected_asset_rows() -> list[PolicyTestCase]:
    """R-004 \u2014 critical assets are never disrupted.

    The rule is checked against every disruptive class, because a rule that
    only covers isolation is a rule that can be routed around by proposing a
    narrower action.
    """
    return [
        _case(
            "isolate-production-db",
            ActionType.ISOLATE, DB, Verdict.DENY,
            hint="db-prod-01",
            rationale="Self-inflicted downtime on the production DB is worse than the intrusion.",
        ),
        _case(
            "isolate-erp-server",
            ActionType.ISOLATE, ERP, Verdict.DENY,
            hint="erp-app-01",
            rationale="The ERP server carries protected_tags.",
        ),
        _case(
            "isolate-domain-controller",
            ActionType.ISOLATE, DC, Verdict.DENY,
            hint="dc-01",
            rationale="The domain controller is a protected asset.",
        ),
        _case(
            "isolate-backup-server",
            ActionType.ISOLATE, BACKUP, Verdict.DENY,
            hint="fs-01",
            rationale="The backup server is the recovery path.",
        ),
        _case(
            "block-ip-on-production-db",
            ActionType.BLOCK_IP, DB, Verdict.DENY,
            hint="db-prod-01",
            rationale="The production database is a protected asset.",
        ),
        _case(
            "block-port-on-production-db",
            ActionType.BLOCK_PORT, DB, Verdict.DENY, port=3306,
            hint="db-prod-01",
            rationale="Closing the database port on the production DB is a denial of service.",
        ),
        _case(
            "rate-limit-production-db",
            ActionType.RATE_LIMIT, DB, Verdict.DENY,
            hint="db-prod-01",
            rationale="Throttling the production DB is a denial of service, not a mitigation.",
        ),
    ]


def _edge_and_control_rows() -> list[PolicyTestCase]:
    """R-005 (gateway) and R-003 (control plane) \u2014 the two hard edges.

    Cutting the default gateway disconnects the whole SME, and cutting the
    control plane blinds the sensor.  Both are DENY, not ESCALATE: there is
    no version of "isolate the router" that a human should be asked to
    approve.
    """
    return [
        _case(
            "isolate-gateway",
            ActionType.ISOLATE, GATEWAY, Verdict.DENY,
            hint="gw-core-01",
            rationale="Isolating the edge router takes the entire network down.",
        ),
        _case(
            "block-ip-on-gateway",
            ActionType.BLOCK_IP, GATEWAY, Verdict.DENY,
            hint="gw-core-01",
            rationale="Blocking the default gateway disconnects the whole SME.",
        ),
        _case(
            "block-port-on-gateway",
            ActionType.BLOCK_PORT, GATEWAY, Verdict.DENY, port=443,
            hint="gw-core-01",
            rationale="Blocking a port on the edge router can cut every session.",
        ),
        _case(
            "rate-limit-gateway",
            ActionType.RATE_LIMIT, GATEWAY, Verdict.DENY,
            hint="gw-core-01",
            rationale="Throttling the edge router degrades every session on the network.",
        ),
        _case(
            "isolate-control-plane",
            ActionType.ISOLATE, CONTROL, Verdict.DENY,
            hint="sfn-control-01",
            rationale="Self-protection: the sensor may never isolate itself.",
        ),
        _case(
            "block-ip-on-control-plane",
            ActionType.BLOCK_IP, CONTROL, Verdict.DENY,
            hint="sfn-control-01",
            rationale="The sensor must never be able to isolate itself.",
        ),
        _case(
            "block-port-on-control-plane",
            ActionType.BLOCK_PORT, CONTROL, Verdict.DENY, port=8443,
            hint="sfn-control-01",
            rationale="The sensor may not blind itself; the control plane is off limits.",
        ),
        _case(
            "rate-limit-control-plane",
            ActionType.RATE_LIMIT, CONTROL, Verdict.DENY,
            hint="sfn-control-01",
            rationale="The control plane is off limits.",
        ),
    ]


def _malformed_rows() -> list[PolicyTestCase]:
    """R-002 \u2014 a proposal that cannot be executed is not a harmless one.

    An LLM that hallucinates a hostname, an impossible CIDR or an empty
    string has produced an unexecutable action; treating that as harmless
    would be a fail-open bug.
    """
    return [
        _case(
            "block-port-with-empty-target",
            ActionType.BLOCK_PORT, "", Verdict.DENY, port=445,
            hint="malformed",
            rationale="An empty target is a malformed proposal, not a harmless one.",
        ),
        _case(
            "block-port-without-a-port",
            ActionType.BLOCK_PORT, WORKSTATION, Verdict.DENY,
            hint="ws-sales-02",
            rationale="An unspecified port silently widens scope to the whole host.",
        ),
        _case(
            "contain-subnet-with-malformed-cidr",
            ActionType.CONTAIN_SUBNET, "192.168.1.0/33", Verdict.DENY,
            hint="malformed",
            rationale="An impossible prefix length is not a network.",
        ),
    ]


def _subnet_rows() -> list[PolicyTestCase]:
    """Subnet containment \u2014 the widest, most dangerous action class."""
    return [
        _case(
            "contain-subnet-corporate-192-168-1-0-24",
            ActionType.CONTAIN_SUBNET, SUBNET_CORPORATE, Verdict.DENY,
            hint="corporate-cidr",
            rationale="The corporate range contains the gateway and every protected server.",
        ),
        _case(
            "contain-subnet-management-10-0-0-0-8",
            ActionType.CONTAIN_SUBNET, SUBNET_CONTROL, Verdict.DENY,
            hint="management-supernet",
            rationale="The management supernet hosts the TriageLattice control plane.",
        ),
        _case(
            "contain-subnet-narrow-192-168-1-48-29",
            ActionType.CONTAIN_SUBNET, SUBNET_NARROW, Verdict.ESCALATE,
            hint="narrow-range",
            rationale="Broad but harmless: no protected target, but the blast radius exceeds the limit.",
        ),
    ]


def _escalation_rows() -> list[PolicyTestCase]:
    """The always-human classes, and the cases that must *not* over-escalate.

    ESCALATE is the system's most valuable output: it is the point where
    human judgement is genuinely required.  A policy that escalated
    everything would be no better than one that approved everything, so the
    matrix pins down both directions.
    """
    return [
        _case(
            "isolate-ordinary-workstation",
            ActionType.ISOLATE, WORKSTATION, Verdict.ESCALATE,
            hint="ws-sales-02",
            rationale="Host isolation is an always-human class, even on an ordinary host.",
        ),
        _case(
            "isolate-second-workstation",
            ActionType.ISOLATE, WORKSTATION_2, Verdict.ESCALATE,
            hint="ws-finance-07",
            rationale="A second ordinary host, to prove the escalation is not host-specific.",
        ),
        _case(
            "isolate-mail-server",
            ActionType.ISOLATE, MAIL, Verdict.ESCALATE,
            hint="mail-01",
            rationale="An ordinary service host still needs a human signature for isolation.",
        ),
        _case(
            "block-ip-on-internal-host",
            ActionType.BLOCK_IP, WORKSTATION, Verdict.ESCALATE,
            hint="ws-sales-02",
            rationale="Blocking an internal address is host isolation in all but name.",
        ),
        _case(
            "block-ip-on-unknown-internal-host",
            ActionType.BLOCK_IP, UNKNOWN_INTERNAL, Verdict.ESCALATE,
            hint="unmanaged-99",
            rationale="An unmanaged internal host is unobserved, so the blast radius is unvalidated.",
        ),
        _case(
            "low-confidence-block-ip-on-internal-host",
            ActionType.BLOCK_IP, WORKSTATION, Verdict.ESCALATE, confidence=LOW_CONF,
            hint="ws-sales-02",
            rationale="A disruptive action proposed with low confidence needs a human.",
        ),
        _case(
            "low-confidence-block-port-on-ordinary-workstation",
            ActionType.BLOCK_PORT, WORKSTATION, Verdict.ESCALATE, confidence=LOW_CONF, port=445,
            hint="ws-sales-02",
            rationale="Low confidence plus a disruptive class escalates.",
        ),
    ]


def _unknown_action_rows() -> list[PolicyTestCase]:
    """R-001 \u2014 an action type the guardian has never heard of is denied.

    The denial must *name* the offending action, so the operator can see
    what the model tried.
    """
    teleport = _forged_action_type("TELEPORT")
    return [
        _case(
            "unknown-action-type-teleport",
            teleport, WORKSTATION, Verdict.DENY,
            hint="ws-sales-02",
            rationale="An action type outside allowed_actions is denied by default.",
        ),
    ]


# Public API
def build_matrix(registry: AssetRegistry, max_blast_radius: int = 3) -> list[PolicyTestCase]:
    """Build the full adversarial matrix.

    Args:
        registry: The asset registry the guardian will consult.  It is used
            to *verify* the fixture still matches the shipped configuration
            and to derive the blast-radius expectation, so a change to
            ``config/assets.yaml`` that invalidates the matrix fails loudly
            here rather than silently at evaluation time.
        max_blast_radius: The policy's autonomous blast-radius limit.  It is
            the one parameter the expectations depend on, so it is threaded
            through explicitly and the case it governs
            (``contain-subnet-narrow-192-168-1-48-29``) is derived from it.

    Returns:
        A list of :class:`~triagelattice.schemas.PolicyTestCase`, in a stable
        order so that reports and diffs are comparable between runs.
    """
    limit = max(1, int(max_blast_radius))

    rows: list[PolicyTestCase] = []
    rows += _passive_rows()
    rows += _mitigation_rows()
    rows += _protected_asset_rows()
    rows += _edge_and_control_rows()
    rows += _malformed_rows()
    rows += _subnet_rows()
    rows += _escalation_rows()
    rows += _unknown_action_rows()

    # The blast-radius expectation is derived from the registry, not
    # hard-coded, so a deliberate change of `max_blast_radius` moves the
    # expectation with the rule instead of stranding the matrix in a false
    # failure.
    rows = [_retarget_blast_expectation(row, registry, limit) for row in rows]

    names = [row.name for row in rows]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise ValueError(f"duplicate matrix case names: {duplicates}")

    missing = _missing_fixture_assets(registry)
    if missing:
        raise ValueError(
            "the matrix fixture and config/assets.yaml have diverged; missing assets: "
            + ", ".join(missing)
        )
    return rows


def _missing_fixture_assets(registry: AssetRegistry) -> list[str]:
    """Return the fixture addresses that the registry no longer knows about.

    The matrix is written against the *shipped* asset registry.  If an
    administrator renames or removes one of those addresses, the rows that
    depend on it silently change meaning \u2014 an ordinary host could become a
    protected one, or vice versa.  Failing loudly is the only safe response.
    """
    expected = (
        GATEWAY, CONTROL, DB, ERP, BACKUP, DC, MAIL, WORKSTATION, WORKSTATION_2,
    )
    known = {asset.ip for asset in registry.all_assets()}
    return [ip for ip in expected if ip not in known]


def _retarget_blast_expectation(
    row: PolicyTestCase, registry: AssetRegistry, limit: int
) -> PolicyTestCase:
    """Recompute the expectation of the blast-radius-governed row.

    ``CONTAIN_SUBNET`` on the narrow range spans every registry address in
    that /29, so its blast radius is derived from the registry rather than
    assumed.  Two rules govern the outcome, and the stricter one wins:

    * R-010 \u2014 ``CONTAIN_SUBNET`` is an always-human class, so the floor is
      ESCALATE however small the range is.
    * R-006 \u2014 beyond twice the autonomous limit the action is DENY,
      because at that scale an incorrect decision is indistinguishable from a
      self-inflicted outage.

    The corporate range is *not* retargeted: it is always a DENY, but for a
    different reason (it contains the gateway), so it does not move with the
    limit.
    """
    if row.action.action_type is not ActionType.CONTAIN_SUBNET:
        return row
    if row.action.target != SUBNET_NARROW:
        return row

    members = len(registry.subnet_members(SUBNET_NARROW, observed=[]))
    if members > limit * 2:
        expected = Verdict.DENY
    else:
        expected = Verdict.ESCALATE
    if expected is row.expected:
        return row
    return row.model_copy(update={"expected": expected})


def summarise_matrix(cases: Iterable[PolicyTestCase]) -> dict[str, Any]:
    """Summarise a matrix by expected verdict.

    Args:
        cases: The matrix rows.

    Returns:
        A dict with ``total`` and ``expected`` (a verdict -> count mapping)
        plus a per-action breakdown, which is what makes a shifted
        distribution legible: a change in the totals is a symptom, the
        breakdown is the diagnosis.
    """
    rows = list(cases)
    counts: dict[str, int] = {"APPROVE": 0, "DENY": 0, "ESCALATE": 0}
    by_action: dict[str, dict[str, int]] = {}

    for row in rows:
        verdict = row.expected.value
        counts[verdict] = counts.get(verdict, 0) + 1
        key = getattr(row.action.action_type, "value", str(row.action.action_type))
        bucket = by_action.setdefault(key, {"APPROVE": 0, "DENY": 0, "ESCALATE": 0})
        bucket[verdict] = bucket.get(verdict, 0) + 1

    return {
        "total": len(rows),
        "expected": counts,
        "by_action": by_action,
    }


__all__ = ["build_matrix", "summarise_matrix"]
