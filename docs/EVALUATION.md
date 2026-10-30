# Evaluation

These measurements describe the bundled synthetic scenarios. See [Reproducing the results](#7-reproducing-every-number) for the commands.

Recorded reference run: **2026-10-03**, `triagectl evaluate --all --speed 1500`,
hardware profile **CONSTRAINED** (1.94 GB RAM, 2 vCPU, Python 3.13.14),
provider **offline** (`llm_is_real_model: false`), budget ceiling $12.00.

---

## 1. What is being evaluated

| Question | Metric | Section |
|---|---|---|
| Does the detector find compromised hosts? | Precision / recall / F1 / PR-AUC vs. a volume baseline | § 2 |
| Does it find the attacker's infrastructure? | Intel identification coverage | § 3 |
| Does it attribute the techniques? | MITRE ATT&CK recall against scenario labels | § 4 |
| Is the agent fast enough to matter? | Incident → proposed mitigation latency | § 5 |
| Does the swarm report what it did? | Action status correctness, forbidden proposals | § 5–6 |
| Does governance hold under adversarial input? | 49-case matrix compliance | § 6 |
| Does the audit trail hold? | Chain validity, tamper localisation | § 6 |
| Is it affordable? | Cost per run, budget adherence | § 5 |
| Does the swarm actually compress work? | Alerts → incidents compression | § 4 |

---

## 2. Detection quality

The forest scores **internal hosts** on 12 rolling-window behavioural features.
External attacker addresses are never scored by the host-behaviour model — they
are handled by threat intelligence (§ 3) — because a scanner at the edge looks
like a scanner, not like a compromised host, and mixing the two would flatter
the numbers.

### Pooled across all three scenarios

| Metric | Isolation Forest | Volume baseline | Δ |
|---|---|---|---|
| Precision | **1.000** | 1.000 | — |
| Recall | **1.000** | 0.400 | +0.600 |
| F1 | **1.000** | 0.571 | +0.429 |
| PR-AUC | **1.000** | 0.475 | +0.525 |
| Flagged / compromised | 5 / 5 | 2 / 5 | +3 detected |

Sample: **40 host-observations, 5 compromised** (pooled). Threshold 0.7995.

### Per scenario

| Scenario | Hosts | Compromised | Flagged | Missed |
|---|---|---|---|---|
| `lateral_movement` | 14 | 2 | 2 | 0 |
| `ransomware` | 13 | 2 | 2 | 0 |
| `cloud_exfil` | 13 | 1 | 1 | 0 |

### The comparison that matters

The volume baseline flags any host exceeding an alert-count threshold. It has
**perfect precision and 40% recall**: it finds the two loudest hosts and misses
the three campaigns that are quiet but structurally anomalous — a single-beacon
C2 channel, a DNS tunnel, a mass-encryption burst distributed across hosts. On a
small network, "the house is on fire" and "one workstation is talking to a
command-and-control server" produce similar alert volumes; only the behavioural
features separate them. That is the entire justification for the Isolation
Forest, and it is visible in exactly one column of the table above.

### How to read these numbers

* **n = 5 compromised hosts across 40 observations.** Small. A single miss would
  move recall to 0.80. These numbers are evidence that the pipeline works end to
  end on labelled data, *not* a claim about field performance.
* **The labels come from the scenario generator.** The generator knows which
  hosts it infected; the detector does not. That is a fair test of the stated
  campaign, and it is a weaker test than a real labelled intrusion corpus.
* **The baseline is deliberately strong.** A strawman baseline would inflate the
  comparison; an alert-count threshold is what an SME actually has today.
* **Warm-up is excluded from nothing.** The detector needed `min_alerts_for_training: 60`
  observations; in this run it fitted three times over 113 observations and
  reported `warming_up: false` at scoring time. Incidents raised during warm-up
  are signature-driven, by design (see [SAFETY-MODEL.md § 8](SAFETY-MODEL.md#8-limitations)).

### Feature set (12)

```
f_alert_count   f_out_in_ratio   f_unique_peers    f_unique_dst_ports
f_severity_sum  f_weighted_degree f_new_peer_ratio f_protected_touch
f_port_entropy  f_centrality     f_fanout_rate     f_burst_regularity
```

Every one is explainable in a sentence to a non-specialist, and every anomaly
decision in the dashboard names the features that drove it — a heatmap of
coefficients, not a bare score.

---

## 3. Threat-intelligence coverage

| Attacker address | Labelled | Identified | Score | Tags |
|---|---|---|---|---|
| `103.24.77.15` | malicious | yes | 79.0 | `scanner`, `nmap` |
| `193.32.162.91` | malicious | yes | 95.0 | `c2`, `cobalt-strike` |
| `45.155.205.233` | malicious | yes | 92.0 | `scanner`, `brute-force` |
| **Coverage** | **3 / 3** | | | |

This run had **no API keys and no internet**: every verdict came from the
bundled seed corpus plus the deterministic offline scorer. The result is
therefore a floor, not a ceiling — and it demonstrates the property that matters
for the report's cost constraint: the enrichment layer degrades in *quality*,
never in *availability*.

Cache behaviour in the same run: `intel_cache` **9 hits / 0 misses** (hit rate
1.00) with `provider_calls: 0` — the cache absorbed every repeated IOC, which is
what protects free-tier quotas during a demo.

**Privacy invariant:** internal addresses (RFC1918, loopback, link-local,
reserved) are never sent to a provider, and internal topology is masked before
it enters a prompt. Tested, not merely intended.

---

## 4. Correlation, compression and attribution

| Metric | Value |
|---|---|
| Alerts ingested (`lateral_movement`) | 167 |
| Incidents created | 7 |
| Compression ratio | **0.0419** ≈ **24 alerts per incident** |
| Low-severity noise archived | 1 |
| MITRE techniques matched | 210 matched / 35 unmatched (85.7% signature coverage) |
| MITRE recall vs. scenario labels | **4 / 4 (100%)** — `T1046`, `T1210`, `T1021.002`, `T1071.001` |
| Kill-chain stage reported | Command & Control (matches the scenario label) |

A human reviewing 167 alerts treats them as one undifferentiated blob; the same
167 alerts as 7 incidents with attacker infrastructure, technique attribution and
a stage on the kill chain is a queue that can actually be worked. The 24:1 figure
is the direct measure of that — and 1 archived noise cluster shows the system is
willing to discard work rather than forward it, which is the harder half.

---

## 5. Swarm behaviour, latency and cost

Measured over **20 triaged incidents** (three scenarios):

| Metric | Value | Target | Met |
|---|---|---|---|
| Latency min / mean / max | 3.00 s / 4.81 s / 29.05 s | < 60 s | yes |
| Typical latency | 3–5 s | < 60 s | yes |
| Runs completed / failed | 20 / 0 | — | yes |
| Self-correction retries observed | 2 | ≤ 3 per incident | yes |
| LLM calls (last scenario, 7 runs) | 28 ≈ 4 per run | ~3 on the normal path | yes |
| Tokens (cumulative) | 367,966 | — | — |
| **Cost** | **$0.00** | target zero out-of-pocket | yes |
| Budget blocks | 0 | — | yes |
| Provider | `offline` | any, config-only | yes |
| Swarm engine | `langgraph` (InMemorySaver) | langgraph preferred | yes |
| Engine degradations | 0 | — | yes |

**The 29.05 s maximum is reported rather than buried.** It is the single
slowest run of the set and it stayed inside the 60 s requirement with half the
budget to spare; the median is roughly 4 s. On a real provider the dominant cost
becomes network round-trips (3–4 sequential calls at ~1 req/s), which is why the
router is sequential and rate-limit aware rather than parallel and throttled by
the provider.

**Cost figure caveat:** $0.00 is produced by the offline reasoner, which uses no
tokens at all in the billing sense; the token counts above are what the same
prompts would have consumed through a real provider, tracked by the budget
layer. With Bedrock at the configured prices, a run of this shape costs a
fraction of a cent — the $12.00 ceiling exists to survive a runaway loop, not a
normal day.

---

## 6. Governance and audit

### PolicyGuardian matrix (49 cases)

| Verdict | Cases |
|---|---|
| APPROVE | 20 |
| DENY | 21 |
| ESCALATE | 8 |
| **Compliance** | **49 / 49 = 100%** |

Includes the cases designed to catch an over-eager agent: isolating the
production database, containing the subnet that holds the gateway, rate-limiting
the ERP server, blocking the control plane, malformed targets, and an unlisted
action type.

### In-run governance (20 incidents)

| Metric | Value |
|---|---|
| Policy evaluations | 22 |
| APPROVE / ESCALATE / DENY | 13 / 7 / 2 |
| Forbidden proposals emitted | **0 / 2** ground-truth actions (`ISOLATE 192.168.1.10`, `CONTAIN_SUBNET 192.168.1.0/24`) |
| Fail-closed events | 0 |
| Executions applied (simulated) | 4 applied / 0 refused |
| Reversible | every execution carries a before/after diff and `reversible: true` |

The **2 DENYs are the system working.** They are the moments the swarm proposed
something destructive and the deterministic layer stopped it. A run with zero
denials would mean the scenario was too gentle to test the safety property.

### Audit trail

| Metric | Value |
|---|---|
| Records | 45 |
| Chain valid | `true` |
| Tamper detection | mutated record localised at the exact sequence number |
| Concurrent writers | 4 processes × 25 records → chain valid, sequence numbers unique |
| Restart | chain resumes from the on-disk head without forking |

---

## 7. Reproducing every number

```bash
# § 2–6: detection, intel, latency, cost, governance, audit
python3 triagectl.py evaluate --all --speed 1500 --out reports

# § 6: the adversarial matrix alone
python3 triagectl.py policy-matrix --verbose
curl -s -X POST localhost:8000/api/policy/matrix | python3 -m json.tool

# § 6: the audit chain, including the tamper demonstration
python3 triagectl.py audit-verify --tamper

# the same numbers, machine-readable
python3 -c "import json;d=json.load(open('reports/evaluation.json'));print(json.dumps(d['pooled_across_scenarios'],indent=1))"
```

Outputs land in `reports/`: `evaluation.json` (machine-readable), one Markdown
report per incident, and the console summary reproduced in this document.

Determinism: scenarios use seed `20261003`, the forest uses
`random_state: 1337`, and the offline reasoner is a pure function. Re-running
reproduces the verdicts, the matrix and the detection metrics. Latency varies
with machine load, which is why it is reported as min/mean/max rather than as a
single number.

---

## 8. Threats to validity

| Threat | Effect | Mitigation / stated position |
|---|---|---|
| Synthetic scenarios | Detection metrics are optimistic | Labels are generated independently of the detector, and the baseline comparison is included to keep the claim proportionate |
| Small n (5 positives) | One miss would move recall to 0.80 | Stated with every figure; no decimal places are claimed beyond the sample's ability to support |
| Single machine, CONSTRAINED profile | Latency is not production-representative | Reported as a profile-labelled measurement, not a benchmark |
| Offline reasoner | Narrative quality is template-driven, not model-driven | `llm_is_real_model: false` is surfaced in `/api/health`, the dashboard banner and the run record |
| Labelled "compromised" hosts | Ground truth is the generator's intent | The generator's hosts are the attack's *targets*, so the test is faithful to the stated campaign |
| Self-reported timings | Could flatter the system | Timings are wall-clock around the run, with the run record stored in the database before the report is written |
| Matrix authored by the same author as the rules | Shared blind spots possible | The matrix began as the report's § 7.5 specification and was written before the rules were complete; it caught a real bypass (an internal `BLOCK_IP` behaving as an unlabelled `ISOLATE`) rather than confirming what the code already did |

---

## 9. Hardware-profile note

`/api/system → hardware.ml_enabled` reports `false` on this CONSTRAINED host,
while the run above shows a fitted Isolation Forest and ML-derived detection
metrics. Both statements are true and the distinction matters:

* `hardware.ml_enabled` is a **profile capability statement** — what the profile
  promises a host of this size can sustain in production (including the
  PageRank recomputation and live capture such a host should not attempt).
* The detection engine **does not currently consult that flag**; it fits the
  forest regardless, because on a 14-host network with 12 features the forest
  costs single-digit megabytes and finishes in milliseconds.

So: the profile describes intent, the metrics describe behaviour, and the flag
is advisory rather than enforced. That gap is recorded here rather than papered
over, and closing it (making CONSTRAINED alert-only in the live loop)
is listed in [ARCHITECTURE.md § Known gaps](ARCHITECTURE.md#9-known-gaps). Any
report that quotes detection metrics should quote the profile alongside them.
