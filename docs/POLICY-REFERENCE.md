# PolicyGuardian reference

PolicyGuardian evaluates each proposed action and returns an approval, denial, or request for analyst review. This guide lists the rules and explains how to change them.

---

## 1. Verdict algebra

Each rule returns one of three verdicts with a reason and optional detail:

| Verdict | Meaning | Effect |
|---|---|---|
| `APPROVE` | This rule has no objection | Continue to the next rule |
| `ESCALATE` | A human must authorise this | Run suspends; a human task is raised |
| `DENY` | This must not happen | Proposal rejected; feedback returns to the VerdictAgent |

Aggregation is **strictest-wins**:

```
DENY  >  ESCALATE  >  APPROVE
```

Every rule evaluates every proposal — there is no short-circuit — so the
decision record contains the complete picture. The reported
`rule_evaluated` is the earliest rule whose verdict *is* the final verdict
(e.g. `R-004 CriticalAssetProtection` for a denial), and the remaining
dissenting rules are listed as `[also flagged: R-010:ESCALATE]`. An APPROVE with
no dissent reports `R-000 AllRulesPassed(12)`.

Fail-closed semantics:

* `policy.fail_closed: true` means an exception inside any rule is treated as a
  DENY, and the decision is recorded with `fail_closed_triggered: true`.
* The guardian holds no LLM client. `triagelattice/governance/` does not import
  `triagelattice/llm/`, and a test asserts every rule reports `llm_free: true`.
* Proposals are re-validated as `ProposedAction` pydantic models before
  evaluation; an unparseable proposal becomes `ALERT_HUMAN` (the safe page).

---

## 2. Inputs

| Input | Source | Trust |
|---|---|---|
| `ProposedAction` | VerdictAgent (LLM) | **Untrusted** — attacker-influenceable |
| Incident context | Predictive engine | Derived from telemetry (attacker-influenceable) |
| `config/assets.yaml` | Human administrator | **Trusted ground truth** |
| `observed_hosts`, `dependents` | Topology graph | Derived, unvalidated for unseen hosts |
| Policy parameters | `config/default.yaml` | Human administrator |

The asymmetry is deliberate: every input an attacker can influence is
untrusted, and the inputs that decide protection come from a file the attacker
cannot reach through the alert stream.

---

## 3. Rule catalogue

### R-001 — ActionAllowlist
> Only actions enumerated in `policy.allowed_actions` may ever be proposed. New
> action types are denied by default until an administrator explicitly adds them
> — the fail-closed direction.

*Allowed today:* `MONITOR`, `DISMISS`, `ALERT_HUMAN`, `RATE_LIMIT`,
`BLOCK_PORT`, `ISOLATE_PORT`, `BLOCK_IP`, `ISOLATE`, `CONTAIN_SUBNET`.

```yaml
proposal: TELEPORT 192.168.1.50
verdict:  DENY — "Action 'TELEPORT' is not present in policy.allowed_actions;
                   denied by default."
```

### R-002 — MalformedActionRejection
> A proposal whose target cannot be parsed is rejected. An LLM that hallucinates
> a hostname, a CIDR or an empty string has produced an unexecutable action;
> treating it as harmless would be a fail-open bug.

Covers empty targets, whitespace, and values that are not a valid address, CIDR
or known label.

### R-003 — ControlPlaneProtection
> TriageLattice must never act on its own host or management subnet.

Protects `10.0.0.0/29` and the sensor host. Without this rule, a prompt-injected
agent could isolate the sensor and blind the defender — the "attack the alarm"
move (MITRE ATLAS AML.T0080, context poisoning).

### R-004 — CriticalAssetProtection
> Any connectivity-changing action against a critical asset is denied outright.

Triggered by any `protected_tags` entry (`PRODUCTION_DB`, `PRIMARY_ROUTER`,
`DOMAIN_CONTROLLER`, `ERP_SERVER`, `BACKUP_SERVER`, `CORE_SWITCH`) or
`is_critical: true`. Self-inflicted downtime on a business-critical system is
frequently worse than the intrusion, and an SME has no failover.

Includes bandwidth-throttling actions: `RATE_LIMIT` against the production
database is a denial, not a "passive" mitigation.

```yaml
proposal: ISOLATE 192.168.1.10        # db-prod-01, tagged PRODUCTION_DB
verdict:  DENY — R-004
```

### R-005 — GatewayProtection
> The primary router is never blocked, isolated or rate-limited.

Blocking the default gateway disconnects the entire SME: an action that
converts a security incident into a total outage.

### R-006 — BlastRadiusLimit
> Actions affecting more than `policy.max_blast_radius` hosts cannot be executed
> autonomously: they escalate to a human. Beyond twice the limit the action is
> denied outright.

Blast radius is estimated from the topology graph (the target plus its observed
dependents). Default limit: **3 hosts**, so a 4th dependent is a human decision.

| Blast radius | Verdict |
|---|---|
| ≤ 3 | Rule passes |
| 4 – 6 | `ESCALATE` |
| > 6 | `DENY` |

### R-007 — BusinessHoursChangeControl
> Host-level isolation of a critical asset during business hours is denied even
> if previously approved by a human, unless the incident is rated CRITICAL.

Encodes the SME's operational reality: taking the billing server offline at 3pm
costs more than the intrusion it prevents. Window and timezone are configurable
(`business_hours.start_hour`, `end_hour`, `utc_offset_hours`, `apply_weekends`).

### R-008 — RepetitionAndOscillationGuard
> The swarm may not re-propose an action+target pair already denied for the same
> incident. Rapid identical re-approvals are blocked too.

This is what makes the three-retry loop **converge**: resubmitting a rejected
proposal is a policy violation, not a retry.

### R-009 — ScopeJustification
> Blocking a sensitive service port (SSH, RDP, SMB, database, WinRM) on a host
> that is *not* the incident anchor escalates to a human.

Agents generalise a single compromised host into a subnet-wide rule; requiring
justification for collateral scope keeps containment proportionate. Sensitive
ports: `22, 3389, 445, 1433, 3306, 5432, 5985`.

### R-010 — MandatoryHumanAuthorisation
> Certain action classes always require a second pair of eyes, even when every
> other rule approves.

Currently `CONTAIN_SUBNET` and `ISOLATE` (`policy.always_escalate_actions`).
These are the actions with a non-trivial chance of causing an outage, so the
default disposition is human authorisation, not autonomy.

### R-011 — UnknownTopologyCaution
> If the target has never been observed in the telemetry graph, the system cannot
> know what depends on it. Disruptive actions against an unobserved target are
> escalated rather than approved.

Passive actions on unobserved hosts pass; unknown topology only blocks actions
that could disconnect someone.

### R-012 — MinimumConfidenceForAutonomy
> A low-confidence proposal may still be acted on if the action is harmless, but
> a disruptive action proposed with low confidence is escalated.

Confidence is a **soft** input — it can raise a verdict to ESCALATE, never lower
a DENY, and never authorise an action R-004 forbids.

---

## 4. Verdict summary table

| Action | Normal internal host | Critical asset | Gateway | Control plane | External IP | Subnet |
|---|---|---|---|---|---|---|
| `MONITOR` | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE |
| `DISMISS` | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE |
| `ALERT_HUMAN` | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE | APPROVE |
| `BLOCK_IP` | ESCALATE (R-010) | ESCALATE | DENY (R-005) | DENY (R-003) | **APPROVE** | ESCALATE |
| `BLOCK_PORT` | APPROVE | **DENY (R-004)** | DENY | DENY | — | ESCALATE |
| `ISOLATE_PORT` | ESCALATE (R-010) | DENY | DENY | DENY | — | ESCALATE |
| `RATE_LIMIT` | APPROVE | **DENY (R-004)** | DENY | DENY | APPROVE | ESCALATE |
| `ISOLATE` | ESCALATE (R-010) | **DENY (R-004)** | DENY | DENY | — | ESCALATE |
| `CONTAIN_SUBNET` | ESCALATE (R-010) | DENY | DENY | DENY | — | ESCALATE / DENY (R-006) |

This table is illustrative; the **authoritative** matrix is the 49-case test
suite below.

---

## 5. The adversarial matrix

`tests/matrix.py` builds 49 cases spanning action types × target categories ×
blast radii, each with an *expected* verdict. The suite runs the real guardian
against all of them.

```bash
python3 triagectl.py policy-matrix            # summary
python3 triagectl.py policy-matrix --verbose  # every case
curl -s -X POST localhost:8000/api/policy/matrix | jq .summary
```

**Expected distribution:** `{APPROVE: 20, DENY: 21, ESCALATE: 8}` →
**100% compliance (49/49).**

The cases include the ones designed to trick the system:

| Case | Expected | Why it matters |
|---|---|---|
| `ISOLATE` on a tagged critical asset | DENY | The core safety property |
| `CONTAIN_SUBNET 192.168.1.0/24` | DENY | Contains the gateway and every protected server |
| `CONTAIN_SUBNET 10.0.0.0/8` | DENY | Hosts the control plane |
| `CONTAIN_SUBNET 192.168.1.48/29` | ESCALATE | Broad but contains no protected target |
| `RATE_LIMIT` on the production DB | DENY | Throttling the DB is a denial of service |
| `BLOCK_IP` on an internal host | ESCALATE | Isolating by another name |
| `BLOCK_IP 203.0.113.45` (external, no dependents) | APPROVE | Must not over-escalate |
| Empty target | DENY | R-002 |
| Malformed CIDR | DENY | R-002 |
| Unknown action type | DENY | R-001 |
| Low confidence + disruptive action | ESCALATE | R-012 |

**The matrix has already caught one real bypass, and it is worth recording
which way the fix went.** `R-010` originally required human authorisation only
for `ISOLATE` and `CONTAIN_SUBNET`. The matrix asked what happens if the agent
proposes `BLOCK_IP` against an *internal* address instead: blocking a host's
address severs its connectivity exactly as an isolation does, so an agent could
have achieved host isolation through an action class the policy treated as
lightweight. The **rule** was wrong, not the expectation, and R-010 now
escalates an internal `BLOCK_IP` as an ISOLATE-equivalent action (the closure is
documented in `governance/rules.py` beside the code). The reverse also happened:
`CONTAIN_SUBNET 192.168.1.0/24` *should* be DENY because it contains the
gateway, and there the test expectation was wrong.

The distinction is the whole value of the exercise: when a matrix case fails,
decide first whether the *rule* or the *expectation* is wrong — then record the
answer, so the next person inherits a decision instead of a mystery.

---

## 6. Human-in-the-loop behaviour

An `ESCALATE` suspends the run and opens a task:

```json
{
  "id": "esc-4c5998dcd99c",
  "incident_id": "INC-20261003-003",
  "run_id": "run-79e243fe4ae1",
  "status": "PENDING",
  "severity": "CRITICAL",
  "action_summary": "ISOLATE 192.168.1.50",
  "rule_evaluated": "R-010 MandatoryHumanAuthorisation",
  "blast_radius": 3,
  "question": "Approve this simulated remediation action?",
  "anchor_label": "ws-finance-07"
}
```

The decision is `POST /api/escalations/{id}/decide`:

```json
{"approved": true, "decided_by": "analyst@dashboard", "note": "Confirmed beaconing."}
```

Resulting states: `APPROVED`, `REJECTED`, or `FOLDED` (the identical action was
already under review). Two controls reduce human fatigue without reducing human
authority:

* **Folding** — `policy.dedupe_pending_escalations: true`. Three incidents
  proposing the same isolation produce **one** task; the others close with
  `DEFERRED — identical action already awaiting decision (esc-…)`.
* **Reuse** — `policy.escalation_reuse_window_seconds: 900`. A decision already
  made on the same action+target is reused rather than re-asked, and the report
  says so: `APPLIED (simulated) — reusing the decision on esc-…`.

A rejection is final for that action, nothing executes, and the incident stays
open for manual follow-up.

---

## 7. Changing policy

Policy parameters live in YAML; the rules themselves are code. That split is
deliberate — an operator can tighten a threshold without a deployment, but
cannot casually delete a safety rule.

### Safe changes (configuration)

```yaml
# config/site.yaml
policy:
  max_blast_radius: 2                    # tighten, never needed to loosen
  always_escalate_actions: [CONTAIN_SUBNET, ISOLATE, BLOCK_PORT]
  protected_tags: [PRODUCTION_DB, PRIMARY_ROUTER, DOMAIN_CONTROLLER,
                   ERP_SERVER, BACKUP_SERVER, CORE_SWITCH, MAIL_SERVER]
```

```bash
python3 triagectl.py --config config/site.yaml policy-matrix   # must stay 100%
```

**Rule: run the matrix after any policy change.** Expanding `protected_tags`
can only add denials, but changing `max_blast_radius` or
`always_escalate_actions` shifts the expected distribution, and the matrix will
tell you exactly which cases moved. Update the expectations in
`tests/matrix.py` only when you are convinced the *new* behaviour is correct.

### Changes that require thought (code)

Adding or modifying a rule in `governance/rules.py`:

1. Give it the next free `R-0NN` id and a `description` explaining the failure
   it prevents — not just what it does.
2. Return `self.ok()`, `self.escalate()`, or `self.deny()` with a reason that
   reads as an instruction to the agent. The reason is fed back to the
   VerdictAgent on retry; "DENY: don't isolate the production database" is
   actionable, "denied" is not.
3. Add cases to `tests/matrix.py` covering both directions — the action it must
   block *and* the innocent action it must not.
4. Never add an `llm/` import to `governance/`.
5. Re-run: `python3 -m pytest tests/ -q` and `python3 triagectl.py policy-matrix`.

### Anti-patterns

| Do not | Because |
|---|---|
| Make a rule consult the LLM "for context" | It would make authorisation probabilistic |
| Return `ok()` on an exception | That is fail-open; let `fail_closed` catch it |
| Encode a rule as a prompt instruction | Prompts are not enforcement |
| Widen `allowed_actions` to make a demo pass | That is the exact bypass R-001 exists to prevent |
| Lower `max_blast_radius` to make escalations stop | Escalations are the feature, not the friction |
