# Requirements Traceability

This table maps project requirements to implementation, tests, and recorded measurements.

Legend — **Status**: **implemented** (verified and measured) · **partial**
(implemented with a stated limitation) · **not built** (optional, out of scope).

---

## 1. Functional requirements

### FR1 — Real-time ingestion of Suricata EVE JSON

| | |
|---|---|
| **Requirement** | Ingest Suricata EVE JSON alerts in real time from the local Docker environment |
| **Implementation** | `triagelattice/telemetry/` for sources and `triagelattice/pipeline_components/replay.py` for batching |
| **Interface** | `TelemetrySource` protocol; `pipeline.start_replay()`, `start_file()`, `POST /api/demo/start` |
| **Tests** | `tests/test_predictive.py` — EVE parsing, malformed-line tolerance, batch assembly |
| **Evidence** | 201 events ingested, 167 alerts, 0 parse errors, 6 batches, `alert_ratio 0.831` |
| **Status** | implemented — Live + file + replay. Live capture is gated on the hardware profile (Docker detection), so on this host the measured path is replay/file. |

### FR2 — Dynamic network topology graph

| | |
|---|---|
| **Requirement** | Continuously build and update a dynamic topology graph (hosts as nodes, connections as edges) |
| **Implementation** | `predictive/graph.py` — `TopologyGraph` on NetworkX: edge weight increments, per-batch decay, isolated-node pruning, PageRank centrality |
| **Interface** | `GET /api/graph`; `graph/snapshot` WebSocket frames |
| **Tests** | `test_predictive.py` — weight increments, decay, pruning, centrality ordering, density |
| **Evidence** | 20 nodes / 21 edges / density 0.0553 after a 201-event run; PageRank recomputed on a profile-appropriate cadence |
| **Status** | implemented |

### FR3 — Anomaly detection with Isolation Forest

| | |
|---|---|
| **Requirement** | Apply Isolation Forest to engineered features and assign anomaly scores to nodes |
| **Implementation** | `predictive/features.py` (12 rolling-window features), `predictive/anomaly.py` (Isolation Forest, dynamic threshold with a floor, bootstrap warm-up) |
| **Interface** | `graph/anomaly` WebSocket frames; `/api/evaluation/summary → detector` |
| **Tests** | `test_predictive.py` — feature extraction, warm-up gate, threshold floor, quiet-network non-alarm |
| **Evidence** | Pooled 40 host-observations / 5 positives → **F1 1.000, PR-AUC 1.000**; volume baseline F1 0.571 (see [EVALUATION.md](EVALUATION.md#2-detection-quality)) |
| **Status** | implemented |

### FR4 — DBSCAN alert clustering

| | |
|---|---|
| **Requirement** | Cluster raw alerts into correlated incident campaigns by temporal and spatial proximity |
| **Implementation** | `predictive/clustering.py` — DBSCAN over normalised `(time, topology-hop distance)` space; noise handling with severity-based archiving |
| **Interface** | Incident creation events; `/api/evaluation/summary → clustering` |
| **Tests** | `test_predictive.py` — temporal proximity, topology proximity, noise classification, the Euclidean-without-topology counterexample |
| **Evidence** | 167 alerts → 7 incidents (**24:1** compression), 1 low-severity cluster archived |
| **Status** | implemented |

### FR5 — Threat-intelligence enrichment

| | |
|---|---|
| **Requirement** | Query VirusTotal / AbuseIPDB (and OTX) to enrich identified IoCs |
| **Implementation** | `swarm/agents.py` — `AlertNormalizer` (IOC extraction, masking), `intel/` — cache-first client, `providers.py` (VirusTotal, AbuseIPDB, OTX), `offline_source.py` (offline corpus + deterministic scorer). Since 1.6.0 also `integrations/` — ip-api geolocation, the CISA KEV catalogue, the same vendors through their JSON APIs, and the escalation webhook |
| **Interface** | `intel/enriched` WebSocket frames; `/api/metrics → llm.intel_cache`, `enricher`; `GET /api/integrations/status`, `POST /api/integrations/ping`; the `geo` / `kev` fields on every incident row and its detail |
| **Tests** | `test_swarm.py` — cache hit avoids the provider, TTL expiry, malformed provider response, **internal addresses never sent**; `test_integrations.py` — the 2.0 s ceiling, the one-hour TTL with a one-minute miss, six failure modes, KEV matching by CVE and alias, the elevation, the payloads |
| **Evidence** | 3/3 attacker addresses identified with no keys and no network; cache hit rate 1.00, 0 provider calls. Live: 1733-entry CISA catalogue read at 171 ms, `103.24.77.15 → SG · AS55919 · 36 ms`, `45.155.205.233 → RU`, 7 incidents enriched in one replay with 9 indicators, 2 KEV matches and 2 elevations, every call inside the ceiling |
| **Status** | implemented — Live providers implemented and key-gated; the measured run is the offline path by design (zero-cost constraint). |

### FR6 — Competing hypothesis generation

| | |
|---|---|
| **Requirement** | The LLM swarm shall generate at least two competing hypotheses per correlated incident |
| **Implementation** | `swarm/agents.py` — `HypothesisGenerator` (the hypothesis stage), structured output with `for` / `against` / confidence, plus explicit evidence gaps |
| **Interface** | `trace/output` frames; report `hypotheses[]`, `evidence_gaps[]` |
| **Tests** | `test_swarm.py` — ≥ 2 hypotheses on every incident, adversarial inputs produce competing (not identical) hypotheses, parse failures fall back safely |
| **Evidence** | Every triaged incident in `reports/*.md` carries ≥ 2 hypotheses with opposing evidence and a named gap |
| **Status** | implemented |

### FR7 — Deterministic policy evaluation

| | |
|---|---|
| **Requirement** | PolicyGuardian evaluates every proposed remediation against hardcoded SME rules, returning APPROVE / DENY / ESCALATE |
| **Implementation** | `governance/rules.py` (R-001…R-012), `governance/guardian.py` (strictest-wins aggregation, fail-closed) |
| **Interface** | `POST /api/policy/evaluate`, `GET /api/policy/rules`, `POST /api/policy/matrix`; `decision/policy_verdict` frames |
| **Tests** | `test_policy_guardian.py` (36) — every rule in both directions, aggregation, fail-closed on internal error, the 49-case matrix |
| **Evidence** | **49/49 = 100%** matrix compliance `{APPROVE 20, DENY 21, ESCALATE 8}`; 0 forbidden proposals in-run |
| **Status** | implemented — See [POLICY-REFERENCE.md](POLICY-REFERENCE.md) |

### FR8 — Self-correction after a DENY

| | |
|---|---|
| **Requirement** | On DENY, force a retry with an alternative action, up to a maximum of 3 retries |
| **Implementation** | `swarm/orchestrator.py` — retry loop feeding the rule and reason back to the VerdictAgent; `policy.max_retries: 3`; R-008 blocks re-proposing the denied pair |
| **Interface** | `trace/decision` frames; report `retries`; `GET /api/evaluation/summary → FR8_self_correction` |
| **Tests** | `test_swarm.py` — retry produces a lesser-impact action; the loop stops at 3; the terminal state is MONITOR + human with `degraded: true` |
| **Evidence** | 2 retries observed across 20 incidents; every retry terminated in an authorised action or the safe fallback — never an approval of the denied action |
| **Status** | implemented |

### FR9 — Human-in-the-loop

| | |
|---|---|
| **Requirement** | An interface for administrators to review and approve escalated actions |
| **Implementation** | `swarm/orchestrator.py` interrupt/resume, `db` persisted pending runs, `POST /api/escalations/{id}/decide` for a paused run, `POST /api/policy/authorize` for a gated what-if, dashboard modal (one modal, two modes) |
| **Interface** | `GET /api/escalations`, `POST /api/escalations/{id}/decide`, `POST /api/policy/authorize`; `escalation/raised`, `escalation/resolved` frames |
| **Tests** | `test_swarm.py` + `test_pipeline.py` — suspension, resume, approve, deny, persistence across restart, folding, decision reuse, and (what-if) apply-and-record, refuse-and-record, `409` on a non-gated action, token attribution. Since 1.7.0, `test_lifecycle.py` — the analyst worklist that follows the decision: legal and illegal moves, attribution from the token, an engine that may not overwrite a person's status, and notes that survive a replay |
| **Evidence** | 7 escalations raised and 13 approvals/rejections recorded across the runs; a suspended run survived a process restart and was answered afterwards; a gated what-if authorised from the console isolated the host in the simulated topology and landed in the chain as `human_decision {"origin": "what-if"}`. Since 1.6.0 the queue can also page a human out of band: `notify_escalation()` posts incident id, target, blast radius and the escalating rule to Slack or Discord, and the payload is asserted in `test_integrations.py` for all three shapes |
| **Status** | implemented |

### FR10 — Plain-English, MITRE-mapped incident reports

| | |
|---|---|
| **Requirement** | Automatically generate comprehensive plain-English incident reports mapped to MITRE ATT&CK |
| **Implementation** | `swarm/agents.py` — `Explainer`; deterministic signature → technique mapping in `predictive/mitre.py` + `config/mitre_map.yaml` |
| **Interface** | `GET /api/incidents/{id}/report`, `…/markdown`; `reports/*.md` |
| **Tests** | `test_swarm.py` — report contains verdict, technique, blast radius and the *actual* action status; `test_predictive.py` — mapping determinism and the `T1595` fallback |
| **Evidence** | 4/4 expected techniques recalled (100%); `action_status` reflects execution state (`APPLIED (simulated)`, `DEFERRED — …`, `REJECTED BY HUMAN`) rather than the proposal. Since 1.7.0 the report is also a *forensic artifact*: `GET /api/incidents/{id}/forensic?format=html` compiles it with the timeline, per-alert fingerprints and the hash chain's state into a self-contained printable document (and `format=json` for a ticket or a script) |
| **Status** | implemented |

---

## 2. Non-functional requirements

### NFR1 — Hardware adaptation

| | |
|---|---|
| **Requirement** | Detect hardware at startup and select CONSTRAINED / STANDARD / FULL / HIGH-END |
| **Implementation** | `triagelattice/hardware.py` — RAM + Docker detection, per-profile capabilities and telemetry modes, human-readable `reasons` |
| **Interface** | `/api/health → profile`, `/api/system → hardware`, `triagectl info`, `--profile` override |
| **Tests** | `tests/test_pipeline.py` — profile selection is deterministic for given inputs; forced profile cannot exceed detected capability |
| **Evidence** | This host: 1.94 GB / 2 CPU → **CONSTRAINED**, `telemetry_modes: [replay]`, `docker_available: false` |
| **Status** | partial — Profile *reporting* is complete; `hardware.ml_enabled` is advisory and the detection engine does not yet gate on it (documented in [EVALUATION.md § 9](EVALUATION.md#9-hardware-profile-note)) |

### NFR2 — Zero out-of-pocket cost with hard budget limits

| | |
|---|---|
| **Requirement** | Target zero out-of-pocket cost; built-in cost tracking and hard budget limits |
| **Implementation** | Offline provider as default; `llm/router.py` budget tracker with per-model prices; provider fallback chain; free/local providers first-class |
| **Interface** | `GET /api/llm/health → budget`; per-run `cost_usd` |
| **Tests** | `test_swarm.py` — budget blocks the paid path, degrades to offline, run still completes |
| **Evidence** | **$0.00** for 20 runs / 105 calls / 367,966 tokens; ceiling $12.00; 0 budget blocks |
| **Status** | implemented |

### NFR3 — Latency under 60 seconds

| | |
|---|---|
| **Requirement** | Correlated incident → proposed mitigation presented on the dashboard within 60 s of anomaly detection |
| **Implementation** | Sequential, rate-limit-aware swarm (~4 calls); batching; async pipeline |
| **Interface** | Run records; `GET /api/evaluation/summary → NFR3_latency_under_60s` |
| **Tests** | `test_pipeline.py` — every completed run records a latency under the cap |
| **Evidence** | 20 runs: min 3.00 s, mean 4.81 s, **max 29.05 s** — all inside 60 s |
| **Status** | implemented |

### NFR4 — 15-minute demonstrable cycle

| | |
|---|---|
| **Requirement** | The end-to-end attack simulation and response cycle must fit a strict 15-minute window |
| **Implementation** | Bundled replay scenarios with a speed multiplier; dashboard Start/Stop; scripted demo |
| **Interface** | `POST /api/demo/start {scenario, speed}`, `--speed` flags |
| **Tests** | `test_pipeline.py` — a full scenario at `speed 1500` completes with incidents, decisions, reports and executions |
| **Evidence** | A full three-scenario evaluation (20 incidents) finishes in ~2 minutes at `speed 1500`; the demo script paces a single scenario inside the 15-minute window with time to narrate |
| **Status** | implemented — See [DEMO-SCRIPT.md](DEMO-SCRIPT.md) |

### NFR5 — Rate-limit resilience

| | |
|---|---|
| **Requirement** | Graceful handling of provider rate limits: configurable retries, exponential backoff, optional fallback chains |
| **Implementation** | `llm/router.py` — `requests_per_second`, `max_retries: 4`, `backoff_base_seconds: 1.5` (`base × 2**attempt`), ordered `fallback_chain`, per-call timeout |
| **Interface** | `/api/metrics → llm.stats {calls, retries, failures, fallbacks}` |
| **Tests** | `test_swarm.py` — retryable vs. fatal errors, backoff growth, fallback on exhaustion, no retry storm |
| **Evidence** | The offline path shows `retries: 0, failures: 0, fallbacks: 0` — the mechanism is exercised by tests with a failing fake provider rather than by an incident |
| **Status** | implemented — Mechanism tested; not observed in the measured run because the default provider cannot rate-limit |

### NFR6 — Extensibility

| | |
|---|---|
| **Requirement** | Modular addition of LLM providers, a GNN module and additional intel sources |
| **Implementation** | `LLMProvider` protocol + `OpenAICompatibleProvider` base (`llm/base.py`, `openai_compat.py`); `IntelProvider` base with `requires_key`; optional GNN hook (`gnn_compromised_prob` already present in the graph payload) |
| **Interface** | `config/default.yaml → llm.providers`, `intel.providers` |
| **Tests** | `test_swarm.py` — a custom provider class is usable without touching business logic |
| **Evidence** | Adding Ollama/OpenAI-compatible endpoints required configuration and one thin adapter; the GNN remains a documented extension point |
| **Status** | implemented — Providers and intel sources. not built: GNN: out of scope (explicit stretch goal); the node schema and profile gate are in place for it |

### NFR7 — Provider portability by configuration only

| | |
|---|---|
| **Requirement** | Changing LLM provider must require only configuration changes, not changes to business logic, safety controls or the evaluation framework |
| **Implementation** | `llm/router.py` resolves the provider from settings; no module outside `llm/` names a provider |
| **Interface** | `--provider`, `SF_LLM__PROVIDER`, `POST /api/llm/provider`, `POST /api/llm/settings` (provider + model + session credential in one call), the Settings tab's engine form |
| **Tests** | `test_swarm.py` — the same incident triaged under different providers yields the same policy verdicts and audit shape |
| **Evidence** | Runtime switch with no restart; `governance/` has no `llm/` import at all, so a provider change cannot reach the safety controls. `tests/test_llm_engine.py` (30) pins the whole path: the roster, the factory, the credential chain (vault → environment → config), the settings route and the probe; `test_policy_guardian.py::test_the_governance_package_names_no_provider` fails if a cloud provider is ever named inside `governance/` |
| **Status** | implemented |

### NFR8 — Auditability

| | |
|---|---|
| **Requirement** | All decisions recorded in an append-only, tamper-evident audit trail with hash chaining |
| **Implementation** | `triagelattice/audit.py` — `sha256(prev_hash ‖ canonical_json(record))`, genesis zeros, flock with disk-head re-read, fsync, verification that reports the first broken sequence |
| **Interface** | `GET /api/audit`, `GET /api/audit/verify[?tamper_demo=true]`, `triagectl audit-verify --tamper` |
| **Tests** | `test_pipeline.py` — verification, tamper localisation, concurrent writers, restart-resume |
| **Evidence** | 45 records, chain valid; tamper localised at the exact sequence; 4 concurrent writers × 25 records → valid chain, unique sequence numbers |
| **Status** | implemented |

---

## 3. Security requirements (added by the 1.1.0 overhaul)

These requirements derive from the production UI/UX and security hardening
specification, and they are traced here for the same reason the rest of
this document exists: so that "we added authentication" is checkable.

| # | Requirement | Implementation | Tests | Evidence | Status |
|---|---|---|---|---|---|
| SEC1 | OAuth2 password flow with short-lived JWTs | `auth/routes.py`, `auth/tokens.py` — 15-minute HS256 access tokens, `iss`/`aud`/`typ`/`jti` validated | `test_auth.py` — login, signature, claims, `alg: none`, payload swap, expiry | `exp - iat == 900` asserted; forged tokens refused with 401 | implemented |
| SEC2 | Refresh-token rotation in an `HttpOnly` cookie | `auth/service.py`, `auth/store.py` — hashed `jti`, family revocation on reuse | `test_auth.py` — rotation, reuse revocation, logout-all | Cookie flags asserted (`HttpOnly`, `SameSite=strict`, `Path=/api/v1/auth`) | implemented |
| SEC3 | Argon2id password hashing | `auth/passwords.py` — Argon2id (t=3, m=64 MiB, p=4) with a PBKDF2-600k fallback and rehash-on-login | `test_auth.py` — policy rejections, hash upgrade path | `algorithm_of()` reported in the audit record; no hash ever leaves the API | implemented |
| SEC3b | No UI control may send a value the API rejects | `app.py` publishes `actions`/`verdicts`/`severities` from `schemas.py`; `static/js/panels.js` builds the dropdown from that response with a marked offline mirror | `test_enum_binding.py` — mirror ≡ enum (order included), every offered action POSTed, retired spellings `422` | The console that offered `ISOLATE_HOST`/`DISABLE_ACCOUNT` now offers exactly the nine members of `ActionType` | implemented |
| SEC4 | RBAC: `admin` / `analyst` / `viewer` | `auth/deps.py::require_role`, applied to every route | `test_auth.py::test_role_matrix` — 16 routes × 3 roles | Anonymous 401, insufficient role 403 + `auth_rbac_denied` in the chain | implemented |
| SEC5 | Authenticated WebSocket | `auth/deps.py::authenticate_ws` — query token, subprotocol or first-frame envelope | `test_pipeline.py` / `test_auth.py` — authorized hello, garbage refused | Unauthenticated sockets close with **4401**, audited | implemented |
| SEC6 | Security headers and CORS restriction | `auth/middleware.py` — CSP, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, configurable framing and CORS | `test_auth.py` — header set present, both framing modes | `frame-ancestors 'none'` + `X-Frame-Options: DENY` when `security.allow_embedding: false` | partial — Default permits framing so the hosted preview can render the cockpit; documented as a deliberate trade-off |
| SEC7 | Rate limiting and lockout | `auth/limiter.py`, `auth/middleware.py` — 600/min general, 10/min login, 5 failures → 423 | `test_auth.py` — 429 with `Retry-After`, lockout blocks even a correct password | In-process window; per-process counters are a stated limitation | partial |
| SEC8 | Auth and governance events in the audit chain | `auth/service.py` — sixteen `auth_*` event types through `audit.py` | `test_auth.py::test_every_auth_event_lands_in_the_hash_chain` | Chain verifies after a full auth exercise (`audit-verify` → 45+ records, valid) | implemented |

---

## 4. Optional / stretch

| Item | Status | Note |
|---|---|---|
| GNN (GAT/GraphSAGE → ONNX) | not built | The report marks it optional. The payload already carries `gnn_compromised_prob`, and `HIGH_END` is the only GNN-eligible profile, so the seam exists without a half-finished model. |
| MITRE heatmap | not built | Technique attribution is complete and exposed in the report and API; only the heatmap visualisation is absent. |
| Live Suricata via Docker | partial — gated | Implemented behind profile detection; this development host has no Docker, so the measured evidence is replay/file. |

---

## 5. Report chapter coverage

| Report chapter | Where it is answered |
|---|---|
| § 1 Introduction, scope, limitations | [SAFETY-MODEL.md](SAFETY-MODEL.md), [ARCHITECTURE.md § 1](ARCHITECTURE.md#1-design-principles) |
| § 2 Literature / related work | Design principles and rejected alternatives in [ARCHITECTURE.md § 8](ARCHITECTURE.md) |
| § 3 System architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| § 4 Predictive engine | [ARCHITECTURE.md § 4](ARCHITECTURE.md) |
| § 5 Agentic triage swarm | [ARCHITECTURE.md § 5](ARCHITECTURE.md) |
| § 6 PolicyGuardian & safety | [POLICY-REFERENCE.md](POLICY-REFERENCE.md), [SAFETY-MODEL.md](SAFETY-MODEL.md) |
| § 7 Implementation & evaluation | [EVALUATION.md](EVALUATION.md), [TESTING.md](TESTING.md) |
| § 8 Dashboard & HITL | [API-REFERENCE.md](API-REFERENCE.md), [DEMO-SCRIPT.md](DEMO-SCRIPT.md) |
| § 9 Conclusions & future work | [ARCHITECTURE.md § 9](ARCHITECTURE.md), [EVALUATION.md § 8](EVALUATION.md#8-threats-to-validity) |
