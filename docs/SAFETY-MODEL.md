# Safety Model

TriageLattice treats alert text and model output as untrusted input. PolicyGuardian checks proposals against code and the asset registry before the simulated executor can act.

---

## 1. The governing principle

```
Detection     →  deterministic / statistical
Reasoning     →  probabilistic           (LLM, untrusted)
Authorisation →  deterministic           (code, fail-closed)
Execution     →  simulated               (safe by construction)
```

An LLM can be argued with, prompt-injected, or wrong. It is therefore
never the component that decides whether something gets blocked. The model
proposes; a rule engine disposes.

---

## 2. The four containment properties

### 2.1 The LLM never authorises

`PolicyGuardian` lives in `triagelattice/governance/`, which has **no import
path to `triagelattice/llm/`**. This is structural, not conventional: there is
no client in the guardian to talk to, so it cannot be persuaded.

Enforced by test:

```python
# tests/test_pipeline.py
assert all(r["llm_free"] is True for r in rules)
```

An attacker who fully controls the model's output — via a crafted alert
signature, a malicious threat-intel response, or a compromised provider — gains
exactly one capability: the ability to *propose* an action. The proposal is then
evaluated by twelve deterministic rules against a registry the attacker does not
control.

### 2.2 Fail-closed by default

Every rule returns `APPROVE`, `ESCALATE`, or `DENY`, and the guardian
aggregates with the strictest verdict:

```
DENY  >  ESCALATE  >  APPROVE
```

Fail-closed behaviours, all verified by test:

| Situation | Result | Rule |
|---|---|---|
| A rule raises an exception | **DENY** | `fail_closed: true` |
| Unknown action type | **DENY** | R-001 allowlist |
| Unparseable target / empty string | **DENY** | R-002 |
| A model proposal that cannot be parsed at all | `ALERT_HUMAN` | `VerdictAgent._coerce` |
| Judge (intel) unreachable | Default to caution, never to "clean" | Enricher |
| LLM budget exceeded | Degrade to the offline reasoner, never stop authorising | `BudgetTracker` |

The direction of every failure is "less action", never "more action".

### 2.3 The agent may only propose *less*

After a DENY, the proposal returns to the VerdictAgent carrying the rule and its
reason. Three mechanisms stop the loop from becoming an argument:

1. **R-008** — re-proposing an already-denied action+target for the same
   incident is itself a policy violation.
2. **A hard cap of 3 retries** (`policy.max_retries`) — after which the system
   stops attempting.
3. **`safe_fallback`** — the terminal state is MONITOR plus a human escalation
   flagged `degraded: true`. The loop never terminates in an approval.

There is no configuration in which a DENY becomes an APPROVE through repetition.

### 2.4 Nothing real is ever touched

`SafeActionExecutor` mutates an in-process simulated topology and stores a
before/after diff with a `revert()` path. `executor.mode: simulated` is the only
supported mode; the code contains no firewall, hypervisor, or switch client.
Every action is recorded with `applied: true/false` and a machine-readable diff,
so the report can state exactly what *would* have changed.

**Where the real commands would go, and why they are not there.** A containment
on a Windows host is `netsh advfirewall firewall add rule …` or
`Disable-NetAdapter`; on Linux it is `iptables`/`nftables`; on a BSD or macOS
host, `pfctl`. A real implementation would add one executor per platform behind
the same gate the simulator sits behind — the PolicyGuardian verdict, the blast
radius, the human approval — and would need four things this prototype does not
have:

1. **A privilege boundary.** Every one of those commands needs administrator or
   root. The process currently runs as an ordinary user and must keep doing so
   until there is an explicit, separately-audited helper that accepts a narrow
   request (a rule name, a target, a direction) and nothing else.
2. **An idempotent, revertible rule identity.** A block is a named rule, not a
   string that gets appended: the same action applied twice must converge on one
   rule, and `revert()` must delete exactly what it created. A rollback that has
   not been tested on the target platform is not a rollback.
3. **A liveness guard.** `hooks: [SELF, GATEWAY, DNS]` is a real safety property
   that becomes a real risk the moment a rule can sever the sensor's own path to
   the dashboard. Blocking one's own management interface is the classic
   self-inflicted outage, and the simulator cannot teach it.
4. **A maintenance window policy.** Firewall changes on a live network are
   disruptive by definition; the platform would have to refuse an unattended
   `ESCALATE → BLOCK` outside an approved window, and record who approved it.

Until those exist, `executor.mode` has one legal value and the module's own
comment says the same thing: there is no code path from here to a device.

---

## 3. Prompt-injection containment

The swarm reads attacker-influenced data: Suricata signature messages, HTTP
hostnames, TLS SNI, DNS query names. All are attacker-controllable strings.

| Control | Effect |
|---|---|
| **Structural isolation** | A successful injection changes only the *proposal*. R-001…R-012 still decide. |
| **Internal-IP masking** | The model is shown asset labels, not the real addressing plan, limiting what an injection can target by name. |
| **Target resolution is closed-world** | A label the normalizer never issued cannot resolve to a real host; it is passed through verbatim and rejected by R-002. |
| **Control-plane protection (R-003)** | The sensor's own host and management subnet are untouchable, defeating the "attack the alarm" move (MITRE ATLAS AML.T0080 context poisoning). |
| **Structural repair only** | `_coerce` normalises shape; it never elevates an action. Unknown action types become `ALERT_HUMAN`. |
| **Output validation** | The verdict must parse as JSON against a schema; anything else becomes the safe page. |

**Residual risk.** An injection can still waste budget and produce a *harmless*
proposal, and it can distort the narrative in the incident report. It cannot
cause an unauthorised action. That is the intended failure boundary.

---

## 4. Human-in-the-loop guarantees

* **Suspension is real.** An ESCALATE suspends the run; nothing executes while
  waiting. `RunState: AWAITING_HUMAN`.
* **Suspension survives a restart.** The pending run is persisted
  (`pending_run:<run_id>`) and can be resumed cold, without repeating LLM calls.
  This is independent of the LangGraph checkpointer.
* **The question is asked once.** Identical action+target proposals across
  incidents are folded into a single human task, and a decision made within
  `policy.escalation_reuse_window_seconds` (default 900 s) is **reused** rather
  than re-asked. Asking the same question repeatedly is how a HITL queue gets
  rubber-stamped — the failure mode this control exists to prevent.
* **A rejection is final for that action.** Nothing executes, the incident is
  left open, and the report records `REJECTED BY HUMAN` with the decider's
  identity and note.

**What HITL does *not* guarantee.** A human can approve something harmful. The
system's job is to make sure they were told what they are approving: the modal
shows the rule that escalated it, the blast radius, the proposed action, and the
analyst-facing narrative.

---

## 5. Audit trail

Every governance decision — **including every DENY**, which is the most
interesting record in the system — is appended to a hash-chained JSONL log:

```
record_hash = sha256( prev_hash || canonical_json(record_without_hash) )
```

* **Genesis** is 64 zeros; the chain resumes from the file head on restart.
* **Append-only.** The module exposes no update or delete path.
* **Multi-process safe.** Appends take an OS-level lock and re-read the true
  head from disk. Two processes sharing one log serialise instead of forking the
  chain — without this, concurrent writers produce a chain that is
  indistinguishable from tampering.
* **Verifiable without TriageLattice.** The chain is plain text; `verify()`
  reports the exact sequence number of the first broken link.
* **Tamper-evidence is demonstrated, not asserted.**
  `self_test_tamper()` mutates a record, and — critically — *checks that the
  mutation changed the bytes and that verification noticed*. A demonstration
  that cannot fail proves nothing; an earlier version of this method flipped a
  record's decision to `APPROVE`, which is a no-op on a chain that already said
  `APPROVE`, and reported "invalid as expected" while changing nothing.

```bash
python3 triagectl.py audit-verify --tamper
```

---

## 6. Data protection

* **Internal topology never leaves the machine.** Enrichment explicitly skips
  RFC1918, loopback, link-local and reserved ranges; masking replaces internal
  addresses with labels before any prompt is constructed.
* **External indicators are sent** (they are the intelligence being looked up),
  and only for external addresses.
* **No credentials in configuration files.** API keys are read from environment
  variables (`SF_VIRUSTOTAL_API_KEY`, `VIRUSTOTAL_API_KEY`, …), never from
  committed YAML.
* **The asset registry is human-owned.** `config/assets.yaml` is read-only to
  the system; no agent can add, edit or re-tag an asset. Blast-radius estimates
  and criticality judgements therefore rest on data an attacker cannot reach
  through the alert stream.

---

## 7. Budget as a safety property

An unbounded agent is a denial-of-wallet attack against its owner. The budget is
a hard ceiling, not a warning:

* `llm.budget.limit_usd` (default `$12.00`) is enforced before each call.
* Exceeding it does **not** stop the pipeline — the router degrades down the
  fallback chain to the offline reasoner, which is free.
* The offline reasoner is itself a reasoning component, so the swarm still
  produces narratives, verdicts and reports with no provider configured. The
  dashboard is explicit about this: `/api/health` reports
  `llm_is_real_model: false`.

---

## 8. Limitations

Stated plainly, because a safety document that only lists strengths is
marketing:

1. **The executor is a simulation.** Containment means the incident record, the
   simulated topology and the audit trail. No firewall was involved.
2. **Blast radius is an estimate** from the topology graph. R-006 escalates on
   the estimate, and R-011 escalates whenever the estimate is unvalidated — but
   the estimate itself is not ground truth.
3. **Detection is calibrated on synthetic campaigns.** The F1 figures in
   [EVALUATION.md](EVALUATION.md) describe *this* dataset. A production
   network would need retraining and a labelled evaluation set.
4. **Warm-up is a real blind spot.** For the first `min_alerts_for_training`
   observations the ML path is off and detection relies on signatures. An
   intrusion during that window is detected only if Suricata matches it.
5. **The narrative can be wrong.** The Explainer's prose is LLM-generated and
   could describe a hypothesis the evidence does not support; the structured
   fields (verdict, rule, blast radius, action) are the authoritative record.
6. **Single-node trust.** The system trusts its own host and the asset
   registry. An attacker with root on the sensor has already won — as with any
   sensor.
7. **The API is authenticated, but not encrypted in transit.** Every mutating
   route enforces a role, sessions are HS256 tokens with refresh rotation and
   rate limits, and the security headers are configurable — all of it
   documented in [SECURITY.md](SECURITY.md). The process itself speaks plain
   HTTP: a deployment reachable across a network it does not control needs TLS
   terminated in front of it (`auth.cookie_secure: true`,
   `security.hsts: true` only when the app terminates TLS itself). The default
   bind is `0.0.0.0`, which is convenient on a laptop and wrong on an untrusted
   one.

---

## 9. Verifying the claims in this document

```bash
python3 triagectl.py policy-matrix        # 49/49 adversarial cases
python3 triagectl.py audit-verify --tamper  # tamper-evidence demonstrated
python -m pytest tests/ -q
```

| Claim | Test |
|---|---|
| Governance is never LLM-based | `test_rules_endpoint_lists_every_governance_rule` |
| Fail-closed on internal error | `test_policy_guardian.py` (guardian suite) |
| Terminal state after retries is safe | `test_retry_loop_is_capped_and_falls_back_safely` |
| A human rejection executes nothing | `test_human_denial_leaves_the_network_untouched` |
| A DENY is never executed | `test_swarm_never_executes_a_denied_action` |
| Suspension is decided once, not re-asked | `test_identical_escalations_are_folded_and_decisions_reused` |
| Internal addresses never leave the box | `test_internal_addresses_are_never_sent_to_third_parties` |
| Tampering is detected | `test_tamper_is_actually_detected_on_every_chain_shape` |
| The audit chain survives concurrent writers | `test_audit_chain_survives_concurrent_writers` |
