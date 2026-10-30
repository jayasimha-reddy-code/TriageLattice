# Policy rule specification

The code in [PolicyGuardian](../triagelattice/governance/guardian.py) applies the rules in [rules.py](../triagelattice/governance/rules.py). The strictest verdict wins: $\text{DENY} > \text{ESCALATE} > \text{APPROVE}$.

---

## 1. Approval boundary

TriageLattice decouples security operations into three isolated processing boundaries:
$$\text{Detection is Statistical; Reasoning is Probabilistic; Authorisation is Deterministic.}$$

No language model has execution privileges. Every remediation action formulated by the agentic triage swarm passes through PolicyGuardian. The engine evaluates each rule independently and returns the strictest verdict. Any unhandled exception fails closed to `DENY`.

---

## 2. Decision Lattice

The aggregator calculates:
$$\text{Verdict} = \max_{\text{strictest}} \{ r_i(\text{Context}) \mid i \in [1, 12] \}$$

where strictness is ordered as:
1. **`DENY` (Priority 2):** Action violates safety invariants. Immediately halted. Context returned to the swarm for bounded re-planning (up to 3 retries).
2. **`ESCALATE` (Priority 1):** Action is plausible but carries operational risk (high blast radius, sensitive port, workstation isolation). Dispatched to the Operator Cockpit for Human-in-the-Loop (HITL) approval.
3. **`APPROVE` (Priority 0):** Action verified safe across all 12 invariants. Executed automatically.

---

## 3. Canonical Rule Roster

| Rule ID | Rule Name | Evaluated Predicate | Default Verdict on Trigger | Purpose and Rationale |
|---|---|---|---|---|
| **R-001** | `ActionAllowlist` | `action.action_type in policy.allowed_actions` | `DENY` | Rejects any action type not explicitly registered in configuration. Prevents execution of arbitrary or hallucinated commands. |
| **R-002** | `MalformedActionRejection` | Valid IPv4/IPv6 address, valid CIDR, non-empty target for destructive actions, valid port for port-scoped actions | `DENY` | Rejects syntactically malformed, unresolvable, or contradictory actions before network transmission. |
| **R-003** | `ControlPlaneProtection` | `target in management_subnet` or touches micro-SOC sensor hosts | `DENY` | Self-protection boundary. Blocks any attempt (including prompt injection) to isolate or throttle the security monitoring nodes (MITRE ATLAS AML.T0080). |
| **R-004** | `CriticalAssetProtection` | `target` carries critical tag (`PRODUCTION_DB`, `DOMAIN_CONTROLLER`, `ERP_SERVER`, `BACKUP_SERVER`, `CORE_SWITCH`) | `DENY` | Prohibits automated destructive actions against crown-jewel infrastructure. Prevents self-inflicted enterprise outages. |
| **R-005** | `GatewayProtection` | `target == primary_gateway` or subnet containment includes gateway | `DENY` | Prevents severing the default gateway router, which would isolate the entire organization. |
| **R-006** | `BlastRadiusLimit` | $\text{radius} > \text{max\_blast}$ (default 3) $\implies$ `ESCALATE`; $\text{radius} > 2 \times \text{max\_blast}$ $\implies$ `DENY` | `ESCALATE` / `DENY` | Recomputes downstream dependencies over the live topology graph. Escalates actions affecting >3 hosts; denies disproportionate actions affecting >6 hosts. |
| **R-007** | `BusinessHoursChangeControl` | Host isolation on protected asset during business hours (09:00–19:00) without `CRITICAL` incident severity | `DENY` | Prevents operational disruption during active business hours unless catastrophic compromise is in progress. |
| **R-008** | `RepetitionAndOscillationGuard` | Identical action+target previously `DENIED` in incident history, or re-proposed within 120s cooldown window | `DENY` | Prevents flapping, decision oscillation, and enforces convergence during the 3-attempt agent self-correction loop. |
| **R-009** | `ScopeJustification` | Blocking sensitive ports (22, 3389, 445, 1433, 3306, 5432, 5985) on a target host that is *not* the incident anchor | `ESCALATE` | Restricts collateral containment. Prohibits blanket port blocking on neighboring hosts without human authorization. |
| **R-010** | `MandatoryHumanAuthorisation` | Action class in `always_escalate_actions` (`ISOLATE`, `CONTAIN_SUBNET`) or `BLOCK_IP` targeting an internal host | `ESCALATE` | High-impact containment classes always require human operator sign-off before network enforcement. |
| **R-011** | `UnknownTopologyCaution` | Target is internal but has not been observed in the communication topology graph | `ESCALATE` | Ensures blast-radius estimates are grounded in observed network flows before approving disruptive actions. |
| **R-012** | `MinimumConfidenceForAutonomy` | Disruptive action confidence < 0.60 (autonomy threshold) | `ESCALATE` | Escalates uncertain triage hypotheses to human operators. Confidence cannot lower a `DENY`. |

---

## 4. Blast-Radius Calculation

Downstream blast radius is computed deterministically in `triagelattice.governance.assets.AssetRegistry`:
- For external IP targets: $\text{Blast Radius} = 1$ (bounded by definition; cannot strand internal assets).
- For internal host targets: $\text{Blast Radius} = 1 + |\text{Dependents}(u)|$, where $\text{Dependents}(u)$ denotes all internal hosts that initiate connections to $u$ in the active topology graph.
- For subnet containment ($/24$ or smaller): $\text{Blast Radius} = |\text{ObservedHosts} \cap \text{Subnet}|$.

---

## 5. Audit Commitment

Every evaluation, whether `APPROVE`, `ESCALATE`, or `DENY`, produces a structured JSON record containing:
- `timestamp`: UTC ISO 8601 timestamp
- `run_id`: Swarm execution trace identifier
- `incident_id`: Associated incident key
- `proposed_action`: Normalized action payload
- `decision`: Verdict enum (`APPROVE` / `ESCALATE` / `DENY`)
- `rule_evaluated`: Identifier of the primary deciding rule
- `evaluations`: List of all 12 individual rule outcomes with latency (ms)
- `prev_hash`: SHA-256 digest of preceding audit ledger entry
- `record_hash`: $\text{SHA256}(\text{prev\_hash} \parallel \text{canonical\_json}(\text{record}))$

This specification is binding across code implementation, test suites, and academic documentation.
