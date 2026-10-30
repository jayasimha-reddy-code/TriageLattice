# Architecture

This guide follows an incident through detection, triage, policy, and storage. See the [safety model](SAFETY-MODEL.md) for policy boundaries and [Evaluation](EVALUATION.md) for measurements from the bundled replays.

[Architecture diagram (SVG)](figures/fig1_system_architecture.svg) · [Editable diagram](figures/triagelattice_architecture.drawio)

Run `python generate_drawio.py` from the repository root to regenerate the editable diagram. To regenerate the SVG, PNG, and PDF versions, install Pillow and Chrome and run `python generate_architecture_diagram.py`. Set `CHROME_BIN` if Chrome is installed outside the default location or `PATH`.

---

## 1. Design principles

Five decisions shape every module in the codebase.

**1. The LLM reasons; it never authorises.** Detection is deterministic or
statistical, reasoning is probabilistic, and authorisation is deterministic
again. The `governance/` package has no import path to `llm/` — not by
convention, but by construction, and a test asserts every rule reports
`llm_free: true`.

**2. Degrade, never fail open.** Every optional capability — the ML detector,
the LangGraph engine, each LLM provider, every threat-intel provider — has a
degraded path that keeps the system working and *loud about it*. The failure
mode is always "less capable, visibly", never "silently less safe".

**3. The cheapest correct answer wins.** A single Nmap sweep produces thousands
of alerts and an SME cannot pay for thousands of LLM calls. Noise reduction
happens in three places — EVE parsing, DBSCAN clustering, and a salience gate —
before anything reaches a model. Alert-to-incident compression is ~24:1 on the
bundled campaigns, and an incident that has not materially changed is *not*
re-triaged.

**4. Everything a human needs to disagree is recorded.** Every proposal,
including every denial, is written to a hash-chained audit log with the rule
that decided it and the reason it gave. A decision you cannot review is a
decision you cannot trust.

**5. Run anywhere, at zero cost.** No API key is required, no dependency is
paid, and no build step exists. D3 is vendored rather than fetched, the default
reasoner is deterministic and offline, and the hardware profile adapts
automatically.

---

## 2. Package map

| Package | Responsibility | Key classes |
|---|---|---|
| `triagelattice/config.py` | Layered configuration: defaults → YAML → environment → CLI | `Settings`, `load_settings` |
| `triagelattice/hardware.py` | Detect RAM/CPU/Docker, select the operating profile | `HardwareProfiler`, `Profile` |
| `triagelattice/schemas.py` | Pydantic models shared by every subsystem | `Incident`, `ProposedAction`, `PolicyDecision`, `IncidentReport`, `NormalizedAlert` |
| `triagelattice/storage.py` | SQLite (WAL) persistence, thread-local connections | `Database` |
| `triagelattice/audit.py` | Hash-chained, append-only, multi-process-safe audit trail | `AuditLog` |
| `triagelattice/events.py` | In-process pub/sub with replay buffer for late WebSocket subscribers | `EventBus`, `EventStore` |
| `triagelattice/telemetry/` | Suricata EVE ingestion: replay, file tail, live socket | `SuricataEveParser`, replay/file/live sources |
| `triagelattice/predictive/` | Subsystem 1 — graph, features, anomaly detection, clustering, MITRE | `GraphEngine`, `FeatureExtractor`, `AnomalyDetector`, `IncidentClusterer`, `MitreClassifier`, `PredictiveEngine` |
| `triagelattice/swarm/` | Subsystem 2 — the seven-agent triage pipeline | `SwarmOrchestrator`, `SwarmNodes`, `AlertNormalizer`, `CorrelationAnalyst`, `HypothesisGenerator`, `VerdictAgent`, `Explainer` |
| `triagelattice/governance/` | Deterministic authorisation and simulated execution | `AssetRegistry`, `PolicyGuardian`, `RULES`, `SafeActionExecutor` |
| `triagelattice/intel/` | Threat-intel enrichment with SQLite TTL cache and offline seed | `ThreatIntelEnricher`, `IntelCache`, provider clients |
| `triagelattice/llm/` | Provider abstraction, budget ceiling, retries, fallback chain | `LLMRouter`, `BudgetTracker`, `OfflineProvider`, `BedrockProvider`, `OpenAICompatProvider` |
| `triagelattice/pipeline.py` | Wires every subsystem; owns the workers and the incident lifecycle | `SentinelPipeline` |
| `triagelattice/auth/` | Authentication and authorisation: JWT issuing/validation, Argon2id hashing, RBAC dependencies, rate limiting, security headers | `AuthService`, `UserStore`, `require_role`, `authenticate_ws`, `SlidingWindowLimiter`, `SecurityHeadersMiddleware` |
| `triagelattice/app.py` | FastAPI app: REST (auth-gated), authenticated WebSocket, static cockpit | `create_app` |
| `triagelattice/server.py`, `__main__.py` | CLI entry points | `main`, `build_parser` |
| `triagelattice/static/` | No-build-step cockpit (HTML/CSS/ES modules + vendored D3 and Three.js, imported on demand) | — |

---

## 3. Subsystem 1 — Predictive Engine

The detection engine groups EVE alerts and annotates the resulting incidents.

### 3.1 Topology graph (`predictive/graph.py`)

A `networkx` graph seeded from the asset registry, then grown from observed
traffic. Every alert increments the weight of the `(src → dst)` edge and
records the destination port; old weight is decayed per batch
(`edge_weight_decay: 0.995`) so the graph reflects recent behaviour rather than
history.

* **PageRank centrality** identifies structurally important hosts, so an alert
  touching a hub weighs more than the same alert touching a leaf.
* **`graph_distance(a, b)`** returns hop count, saturating at
  `topology_hops` — used by the clusterer as a proximity measure and by the
  blast-radius estimator.
* **Node attributes** carry alert count, severity sum, techniques observed,
  whether the host is protected, and its graph-derived centrality.
* **Bounded memory:** `max_nodes: 4000`, with isolated nodes pruned after 40
  batches.

### 3.2 Rolling-window features (`predictive/features.py`)

Twelve features per host, computed over `window_seconds: 300`:

| # | Feature | What it captures |
|---|---|---|
| 1 | `f_alert_count` | Volume |
| 2 | `f_out_in_ratio` | Egress asymmetry — exfiltration and C2 |
| 3 | `f_unique_peers` | Breadth of contact — scanning, lateral movement |
| 4 | `f_unique_dst_ports` | Service enumeration |
| 5 | `f_severity_sum` | Severity-weighted volume, not raw count |
| 6 | `f_weighted_degree` | Centrality-weighted interaction volume |
| 7 | `f_new_peer_ratio` | Fraction of peers never seen before — first contact |
| 8 | `f_protected_touch` | Contacts with protected assets |
| 9 | `f_port_entropy` | Uniform port spread indicates a sweep |
| 10 | `f_centrality` | PageRank position in the topology |
| 11 | `f_fanout_rate` | Peers contacted per second — worm-like spread |
| 12 | `f_burst_regularity` | Inter-arrival timing regularity — **beaconing** |

Feature 12 exists because beaconing is invisible to volume-based detection: a
C2 channel checking in every 30 seconds emits *fewer* alerts than a busy
workstation. Machine-precise timing is the signal, not the count.

### 3.3 Anomaly detection (`predictive/anomaly.py`)

`IsolationForest` (`n_estimators: 120`, `contamination: 0.08`, fixed
`random_state` for reproducibility) over the twelve features, with a **dynamic
threshold**: the `score_threshold_quantile: 0.93` of recent scores, floored at
`score_threshold_min: 0.55` so a quiet network cannot drift into self-alarming.

Two disciplines matter more than the algorithm:

* **Warm-up is enforced.** `min_alerts_for_training: 60` node-observations are
  required before the forest is consulted. Until then the engine runs in
  bootstrap mode and raises incidents from signature severity and ATT&CK weight
  alone, rather than inventing anomalies from an untrained model.
* **Scores are explainable.** Each flagged node carries its dominant
  contributing features (z-score against the feature baseline), which is what
  the dashboard's Decision Trace shows and what makes a false positive
  debuggable.

### 3.4 Clustering and MITRE mapping (`predictive/clustering.py`, `predictive/mitre.py`)

DBSCAN over a **custom three-dimensional metric** — `(time, topology distance,
severity)` — rather than raw IP space. Two alerts are "close" if they happened
near in time, between near-topology hosts, at similar severity. That makes a
cluster a *campaign* rather than a geometric accident, and it collapses a
5,000-alert sweep into one incident.

* `eps: 0.55`, `min_samples: 2`, `time_scale_seconds: 90` (one unit of distance
  equals 90 seconds of drift), `topology_hops: 3`.
* Scope: `min_samples: 2` is per-campaign smallness. A *lone* point is noise
  even when it is the only point in the batch — DBSCAN always runs, including
  for single alerts, so an isolated alert is correctly labelled noise.
* Isolated points below `clustering.archive_below_severity: LOW` are archived
  rather than triaged (noise-reduction stage three).

The MITRE classifier is **deterministic**: a curated signature→technique table
(`config/mitre_map.yaml`, 24 signature rules over 23 techniques), a
severity mapping, and a kill-chain ordering. Unmapped signatures fall back to
`T1595 Active Scanning` rather than being dropped. Determinism matters because
the technique mapping feeds severity, and severity feeds the blast-radius
estimate — a probabilistic mapper there would make policy outcomes
irreproducible.

### 3.5 The salience gate

The gate deciding whether a cluster is worth an LLM call (`engine.py`) requires
at least one of: an Isolation Forest flag, HIGH-or-above severity, an ATT&CK
weight ≥ 0.85, an intel-flagged external address at MEDIUM+, or ≥ 8 alerts.
Everything else is counted as `suppressed_benign_clusters`. This is where the
cost saving actually happens — the clusterer reduces *volume*, the gate
reduces *cost*.

---

## 4. Subsystem 2 — Agentic Triage Swarm

Seven components in a `LangGraph` state machine. Three of them are not LLM
calls, and the most important one deliberately has no model at all.

| # | Component | LLM? | Responsibility |
|---|---|---|---|
| 1 | `AlertNormalizer` | **No** | Dedupe alerts, mask internal IPs → asset labels, cap the prompt payload |
| 2 | `ThreatIntelEnricher` | **No** | SQLite TTL cache; RFC1918 never leaves the machine; optional VT/AbuseIPDB/OTX |
| 3 | `CorrelationAnalyst` | Yes | Attack narrative, kill-chain position, confidence |
| 4 | `HypothesisGenerator` | Yes | ≥ 2 competing hypotheses with supporting *and* contradicting evidence, plus explicit evidence gaps |
| 5 | `VerdictAgent` | Yes | Triage category and a strict-JSON action proposal |
| 6 | `PolicyGuardian` | **No** | Deterministic, fail-closed authorisation — see [POLICY-REFERENCE.md](POLICY-REFERENCE.md) |
| 7 | `Explainer` | Yes | Plain-English incident report, MITRE-mapped |

The happy path is **three LLM invocations** (correlation, hypothesis, verdict),
or four with the Explainer. A denial adds one verdict retry — charged against
the same budget, with `max_retries: 3`.

### 4.1 Why masking matters

Before any prompt is built, internal addresses are replaced with human-readable
asset labels (`192.168.1.50` → `ws-finance-07`) and external indicators are left
intact because they *are* the threat intelligence. Three consequences:

1. **Privacy.** The internal topology never leaves the machine: enrichment
   explicitly skips RFC1918 space.
2. **Legibility.** "Isolate ws-finance-07" reads better to a model, and to the
   analyst reading the trace, than "isolate 192.168.1.50".
3. **Safety.** The model can only name hosts it was shown; a hallucinated label
   is rejected by target resolution and denied by R-002.

### 4.2 The state machine

```
normalize → enrich → correlate → hypothesize → verdict → policy_gate
                                                            │
                       ┌────────────────────────────────────┼───────────────┐
                       │ DENY                               │ ESCALATE      │ APPROVE
                       ▼                                    ▼               ▼
              retry < max_retries ?              human_gate (interrupt)   execute
                 yes │        no │                        │                 │
                     ▼           ▼                        ▼                 ▼
                  verdict   safe_fallback ──────────► human_gate        explain
                                (MONITOR + human)
```

`VerdictAgent._coerce()` repairs a proposal **structurally only**: an unknown
action type becomes `ALERT_HUMAN` (the safe page, not a guess), a missing port
defaults to the observed port or downgrades, an unparseable target becomes an
escalation. It never softens a policy-relevant field — that is the guardian's
decision, not the model's.

### 4.3 Two engines, identical behaviour

`swarm.engine` selects `langgraph`, `builtin`, or `auto` (LangGraph when
importable). Both run the *same* node functions, so they produce identical
decisions and identical audit records; the builtin runner exists so that a
LangGraph version incompatibility cannot take the SOC down. If LangGraph raises
at runtime the orchestrator degrades to the builtin engine **and re-runs the
incident**, announcing `engine_degraded` over the WebSocket and in
`/api/metrics`. See [OPERATIONS.md § Failure modes](OPERATIONS.md#6-troubleshooting).

### 4.4 Self-correction

When the guardian returns DENY, the proposal returns to the VerdictAgent
carrying the rule that rejected it and its reason
(`prompts.build_verdict_feedback`). Two mechanisms make the loop converge
rather than oscillate:

* **R-008** treats re-proposing an already-denied action+target as a policy
  violation, so the retry budget cannot be spent resubmitting the same idea.
* **R-006 / R-004 feedback** names the constraint that failed, giving the model
  something actionable to narrow.

The retry counter is advanced inside the `verdict` node itself — the one place
both runners execute once per attempt — so the LangGraph graph and the built-in
state machine cannot drift apart in how long they try (patch 1.1.1; when only
the built-in runner counted, a DENY loop on the LangGraph engine ran until the
library's recursion limit). Attempts are therefore always: 1 initial proposal +
`max_retries` self-corrections + the fallback.

After `max_retries` denials the system stops trying: `safe_fallback` proposes
MONITOR, opens a human escalation marked `degraded: true`, and says so in the
report. Exhausting the loop never means "approve anyway".

---

## 5. Subsystem 3 — Dashboard and event bus

A single-page **cockpit** served by the same FastAPI process. The shell is an
executive tabbed application — a header (identity, liveness, active reasoner), a
five-section tab bar, a control deck that stays on screen in every section, and
one working area per tab:

| Tab | Contents |
|---|---|
| Operations | the four HUD metrics, the incident stream, the live agent decision trace, the evaluation scorecard |
| Attack graph | the full-bleed left-to-right attack-sequence tree (Mode 1) or the graded procedural WebGL threat graph (Mode 2), with the 2D/3D toggle and the topology/detector rail |
| Governance & policy | the twelve PolicyGuardian rules, the what-if simulator, the human-approval queue |
| Audit trail | chain integrity (verify / tamper demo) beside the SHA-256 hash chain itself |
| LLM config & settings | the active reasoner, the provider selector, the provider/credential roster, the budget ledger |

**Mode 2 — the 3D threat graph** (`js/graph3d.js`) is a bespoke Three.js scene
rather than a force-graph library. Geometry is generated at runtime — wireframe
spheres, icosahedrons, dodecahedrons — because the view's job is to say *what
kind of thing this host is* before it says how big it is: shape carries the
threat class, colour carries the host state, and the indigo ring still carries
criticality. Its layout is a Fruchterman-Reingold relaxation with tier anchors,
so it keeps the tree's left-to-right grammar (entry vectors › internal hosts ›
protected assets) in three dimensions; its render is graded through an
`EffectComposer` chain (render → `UnrealBloomPass` 0.8 → vignette shader →
`OutputPass`) so only emissive geometry blooms. Selection re-targets the camera
to the incident's own cluster; particle streams run along links in payload
direction.  Under `prefers-reduced-motion` the scene starts still — no orbit, no
pulse, no moving particles, and camera flights become cuts — with the orbit left
available behind the explicit `#btn-orbit` control, the same way `viz-dag.js`
skips its motion and the stylesheet collapses its animations. It is imported on demand (`await import`), so a missing vendor tree —
or a machine without WebGL — leaves the 2D view untouched and says why in the
panel rather than blanking.

Tabs are deep-linkable (`#governance` and friends) and the last one is
remembered, so a walkthrough can be scripted with bookmarks instead of clicks.
Because a hidden panel is `display: none` — and therefore measures 0×0 — the
tab controller re-measures the graph views two frames after a switch
(`js/tabs.js` → `tab:change`); without that, a graph first drawn while its tab
was closed would keep its fallback size until the window was resized.

* **No build step.** Plain ES modules, vendored D3 (`static/vendor/d3.min.js`)
  for the pulse trace, and a vendored Three.js (`static/vendor/three/` — engine
  plus the `EffectComposer`/`UnrealBloomPass`/`ShaderPass`/`OutputPass` addons)
  imported only when the 3D mode is selected. No CDN, so it works on an air-gapped demo
  laptop; the browser sandbox has no network access, which is exactly why this
  constraint exists.
* **Authenticated by construction.** The access token lives in memory only and
  is refreshed from an `HttpOnly` cookie; a failed refresh returns the sign-in
  gate. The WebSocket carries a token or closes with 4401, and the UI only
  *hides* what RBAC would refuse — the API decides (`auth/deps.py`).
* **One writer per state.** Every WebSocket frame lands in a small store
  (`js/state.js`) that the panels subscribe to, with a 10-second polling
  reconciliation behind it: a missed frame cannot leave two panels disagreeing
  about what happened.
* **Contract verified by test.** `test_websocket_and_dashboard_contract` parses
  every non-vendor module for the URLs it calls and the channels it handles, and
  asserts each exists server-side — because a broken panel in plain JavaScript
  fails silently in a browser.
* **The vocabularies are bound, not copied.** `GET /api/policy/rules` publishes
  `actions` / `verdicts` / `severities` from `triagelattice.schemas` itself, and the
  what-if console builds its dropdown from that response. The JavaScript keeps a
  marked fallback mirror — for the offline case where the endpoint has not
  answered — and `tests/test_enum_binding.py` parses it and fails if it differs
  from `ActionType` by so much as one member or one position. This exists because
  the console once offered `ISOLATE_HOST` and `DISABLE_ACCOUNT`: perfectly valid
  markup, perfectly valid JavaScript, and two names the engine has never heard
  of.
* **Failures are visible.** A failed API call lights a red `api` pill in the
  header, an expired session returns the sign-in gate, and a reconnect count
  appears in the `ws` pill rather than logging to a console nobody is watching
  during a demo.

### 5.1 The what-if console, and the two doors a human decision uses

The Governance tab's simulator answers "what would happen if the swarm proposed
this?" without proposing it: `POST /api/policy/evaluate` runs all twelve rules,
returns every verdict, and records nothing. The card the cockpit renders is that
response verbatim — one row per rule, the deciding rule highlighted, and the
banner the strictest verdict earned (`APPROVE` → APPROVED, `DENY` → DENIED,
`ESCALATE` → **GATED**). The backend word is always printed beside the human one,
because renaming a verdict in the UI is how a UI stops describing the system.

`ESCALATE` is the one verdict that cannot end at a card, so it opens the
authorisation modal — the same modal a paused run opens, in its rehearsal mode —
with the rules that objected above the two answers. The buttons are wired to
**two different routes, because they are two different situations**:

```
a paused run          POST /api/escalations/{id}/decide   resumes the LangGraph checkpoint
a what-if rehearsal   POST /api/policy/authorize          re-evaluates, applies in the
                                                          simulated topology, appends a
                                                          human_decision to the chain
```

The rehearsal route exists because the queue's route needs a run to resume and a
what-if has none; the alternatives — a dead button, or a fabricated run id —
would both be worse than one small endpoint. It refuses with `409` unless the
fresh verdict is still `ESCALATE`, so the card can never become a general
approval bypass, and it hands the authorisation to the executor's own
fail-closed gate rather than executing on its own authority.

The event bus (`events.py`) is an in-process pub/sub with a bounded replay
buffer (`api.event_buffer_size: 500`), so a browser that connects mid-incident
immediately receives the recent history instead of an empty dashboard.

### 5.2 The engine configuration form, and where a credential is allowed to live

The prompt asked for a *factory* — `get_llm_reasoner(provider, api_key)` — and
that is what the router already was: `build_provider(name, cfg, settings)` maps a
name to an adapter and raises `ValueError` for anything else, which the route
turns into a `400` naming the roster. Mistral is the one piece that was
missing, and it needed no new machinery: Mistral's API *is* the Chat Completions
protocol, the adapter for that protocol already existed (`OpenAICompatibleProvider`),
and `httpx` was already the transport. The whole provider is a twelve-line
subclass that sets a name, a base URL and a default model.

Four moving parts, and one rule that shapes all of them:

```
config/default.yaml  providers.<name> {base_url, model}   the roster and its endpoints
llm/router.py        PROVIDER_MODELS, PROVIDER_ENV         what the picker may offer
                     build_provider(), set_model()         construction, and the two keys
llm/credentials.py   CredentialVault                       the session key, in memory
llm/openai_compat.py OpenAICompatibleProvider.health()      presents the credential
```

**The rule: a credential goes in and never comes out.** `Settings.api_key()` is
the single choke point every adapter already resolved through, so the vault is
consulted *there* rather than in four adapters — session key first, then
environment, then a config file. Nothing else in the system learns that a vault
exists. `catalogue()` publishes `key_present` (a boolean) and `key_source` (a
word), the settings route echoes only those two, and the audit record for a
credential change carries `credential_stored: true` and `key_source: "session"`
— never the material, in a hash-chained file the whole deployment can read.

**Two config keys, not one.** `build_provider` merges `llm.providers.<name>`
*last*, so `set_model()` has to write both `llm.model` (Bedrock reads it) and
`llm.providers.<name>.model` (everyone else does). Writing only the first — which
is what the router did — made a runtime model change a silent no-op for Groq,
Ollama, Mistral and OpenAI: the switch reported success and the adapter kept
sending the old model name.

**A read route does not dial out.** `health()` presents the credential (it must,
or `GET /models` answers 401 and a healthy provider reads as broken) and answers
from a cache (`llm.health_ttl_seconds`, default 60). Without the cache, every
dashboard refresh — and every viewer session — caused an authenticated request to
a third party. The *live* probe is `POST /api/llm/test`: admin-only, measured,
bounded at 8 s, audited, and never a switch.

**Classification follows the endpoint, not the name.** `openai` pointing at
`127.0.0.1` is a local model with no credential; the same adapter pointing at
`api.openai.com` is cloud and requires one. `_is_loopback()` decides, which is
why re-pointing a provider at LM Studio or vLLM is a one-line config change with
no code edit.

---

### 5.3 The external-intel layer, and why its failure mode is a record

`integrations/external_apis.py` owns four clients and one cache, and every one of
them is built to answer a question rather than to succeed at a task:

```
ExternalIntelService
├── GeoIPClient        ip-api.com       country / city / ISP / ASN   no key, HTTP
├── ReputationClient   AbuseIPDB, VirusTotal                          key-gated
├── KevCatalog         CISA feed, mirrored to disk                    background
└── WebhookNotifier    Slack / Discord / generic JSON                 admin-set
```

The integration layer bounds vendor latency and records missing enrichment:

1. **Bounded twice.**  `httpx.AsyncClient(timeout=2.0)` per call, *unclamped from
   above*, and `asyncio.gather` over the addresses so four lookups take as long as
   the slowest one rather than the sum. The pipeline wraps the whole pass in
   `asyncio.wait_for`.
2. **A cache that distinguishes a hit from a miss.**  A real answer is good for an
   hour; a *failure* is cached for 60 s. Caching a miss for an hour is how a
   transient 503 becomes an outage on the status bar.
3. **A fallback is a populated record, not an empty one.**  Nobody raises:
   `enrich_ip` returns what it knows, `available: false` and an `error` string in
   the vendor's own words. The dashboard then says *"no key configured"* or
   *"HTTP 429: rate limited"* — which is what an operator needs to act on — rather
   than drawing a green dot over nothing.

The KEV catalogue is the exception to the timeout rule and it is deliberate: it is
a 1.7 MB document, it is fetched **once** in the background at startup, mirrored
to `data/cisa_kev.json`, and read from memory thereafter. A deployment with no
egress still matches signatures against the last mirror it saw.

The elevation is the pipeline's decision, not the client's: `_apply_kev_elevation`
matches the incident's signature messages and categories against the catalogue,
raises the severity to CRITICAL, and writes a `severity_elevated` record naming
the CVE and the actor (`system (external-intel)`). The service counts *matches*;
the pipeline counts *elevations*; the two numbers are published separately and the
panel labels each one.

### 5.4 The analyst lifecycle, the timeline, and who owns a status

Analysts can move incidents through `INVESTIGATING`, `CONTAINED`, and `FALSE_POSITIVE`. The triage engine preserves an analyst's status during replay and re-triage.

Three layers make that rule hold:

* **`schemas.py` owns the vocabulary.** `IncidentStatus` is the union of what
  the engine may say (`NEW`, `TRIAGING`, `AWAITING_HUMAN`, `RESOLVED`,
  `DISMISSED`, `FAILED`) and what a person may say (`INVESTIGATING`,
  `CONTAINED`, `FALSE_POSITIVE`), plus `ANALYST_TRANSITIONS`, the table of legal
  moves, and `STATUS_MEANING`, one sentence per state. The vocabulary, the legal
  moves and the wording are published (`/api/incidents/{id}` → `allowed`,
  `status_meaning`), so no surface re-derives them.
* **`storage.py` remembers.** Every move is a row in `incident_events`
  (`kind`, `actor`, `summary`, `detail`) written in the same transaction as the
  status column, and `save_incident` — the function the engine calls on *every*
  batch — refuses to write a status over one a person set. It is the exact seam
  where a replayed scenario used to reset an analyst's `INVESTIGATING` back to
  `NEW`, because a replay reuses the day's incident ids.
* **`pipeline.py` reports instead of fighting.** `_engine_status()` asks
  `_status_is_human_owned()` before every engine-side transition and, when the
  answer is yes, records what triage *wanted* as an `engine` event and leaves the
  row alone. `_save_incident()` then reconciles the in-memory object with what
  the store kept, so the object the WebSocket paints from cannot disagree with
  the row the drawer reads.

`tests/test_lifecycle.py` pins all of it, including the case that matters most:
a replayed campaign re-declaring a resolved incident as `NEW` leaves the status
`RESOLVED`, publishes `RESOLVED`, and explains the refusal on the timeline
exactly once — not once per batch.

The forensic export (`forensic.py`) reads these four layers — incident, report,
timeline, chain — and compiles them into one artifact whose last section states
whether the hash chain is intact at the moment of export. A report that omits
that verification is not evidence.

## 6. One incident, end to end

### 6.1 The pipeline, in order

```
Suricata EVE JSON          live / file tail / replay
  → triagelattice/telemetry/          parse; flow and dns records dropped (noise stage 1)
  → triagelattice/predictive/         graph weights, 12-feature window, Isolation Forest,
                                      DBSCAN campaign collapse, MITRE mapping, salience gate
  → triagelattice/integrations/       enrichment, off the triage path: GeoIP (country, city,
                                      ISP, ASN), AbuseIPDB / VirusTotal reputation, CISA KEV
                                      match → severity elevation, stored in the incident payload
  → triagelattice/swarm/              normalise → enrich → correlate → hypothesise → verdict
  → triagelattice/governance/         PolicyGuardian: 12 rules, deterministic, fail-closed
  → triagelattice/governance/executor.py   simulated execution, or a human task (HITL)
  → triagelattice/storage.py          SQLite in WAL mode:
                                          incidents        status, severity, payload, campaign key
                                          incident_events  append-only timeline — created,
                                                           status, note, engine (a refused act)
  → triagelattice/audit.py            SHA-256 hash-chained JSONL ledger; `GET /api/audit/verify`
                                      recomputes every link
  → exporters                         escalation webhook (Slack / Discord), per-incident forensic
                                      HTML/JSON, `/api/metrics`, the WebSocket stream
```

Enrichment is deliberately **off** the triage path: a cached lookup fills the
country chip in the time one dictionary read takes, the KEV elevation is applied
to the incident it names, and a vendor that is slow or down costs a labelled
record rather than a delayed incident. The swarm therefore never waits on the
network, and triage stays inside the 5-second objective.

### 6.2 A worked trace

A worked trace of `lateral_movement` (167 alerts, 7 incidents):

```
t+0.0s   SuricataEveParser      alert parsed; flow/dns records discarded (noise stage 1)
t+0.0s   GraphEngine            edge weights incremented; PageRank recalculated
t+0.1s   FeatureExtractor       12-dim vector updated for both hosts
t+0.2s   AnomalyDetector        ws-finance-07 scored 0.9526 (threshold 0.8379), flagged
t+0.2s   MitreClassifier        signature → T1071.001, stage Command & Control
t+0.3s   IncidentClusterer      DBSCAN groups 9 alerts by (time, topology, severity)
t+0.3s   salience gate          flagged + CRITICAL → triage worth the spend
t+0.3s   Incident               INC-20261003-007 created, campaign key assigned
───────────────────────────── swarm ─────────────────────────────
t+0.3s   AlertNormalizer        9 alerts deduped → 1; IPs masked to labels
t+0.4s   ThreatIntelEnricher    193.32.162.91 → malicious, cached for 24 h
t+1.2s   CorrelationAnalyst     [LLM 1] narrative
t+2.1s   HypothesisGenerator    [LLM 2] targeted intrusion 65% vs worm 28% vs benign 10%
t+3.0s   VerdictAgent           [LLM 3] propose ISOLATE ws-finance-07
t+3.0s   PolicyGuardian         ESCALATE by R-006 (blast radius 4 > 3)
t+3.0s   human gate             run suspends; state persisted; dashboard modal raised
───────────────────────────── human ─────────────────────────────
t+42s    POST /api/escalations/{id}/decide   approved by analyst@dashboard
t+42s    SafeActionExecutor     applied to the SIMULATED topology; before/after diff stored
t+43s    Explainer              [LLM 4] report: "APPROVED ... APPLIED (simulated)"
t+43s    Explainer              report persisted to `reports`; state saved with the run
t+43s    Storage                `incidents.status = RESOLVED`; one `incident_events` row per move
t+43s    AuditLog               every proposal, denial and approval chained and verifiable
t+43s    Exporters              webhook fired on the escalation; forensic HTML/JSON on demand
```

Latency from incident to *proposed* mitigation is the p95 **4.997 s** in
[EVALUATION.md](EVALUATION.md). The pause is the human, and it is not counted
against the requirement — the requirement is time to a *proposal*, not time to
an approval.

---

## 7. Concurrency and persistence

**Threads.** Telemetry ingestion runs in a background thread (a file tail is
blocking I/O); the swarm runs in an asyncio task. Incidents cross the boundary
via `loop.call_soon_threadsafe` into an `asyncio.Queue`. SQLite connections are
thread-local, in WAL mode, so readers never block the writer.

**Workers.** Two long-lived tasks: `_ingestion_worker` (parse → detect → emit
incidents) and `_swarm_worker` (consume incidents → triage). The swarm is
**sequential by design**: providers rate-limit around 1 req/s
(`requests_per_second: 1.0`), and parallel triage would spend the same budget
faster while making the Decision Trace unreadable.

**Persistence.** SQLite holds incidents, reports, decisions, trace events,
escalations, intel cache, runs, executions, assets, and a key-value store.

| Table | Holds |
|---|---|
| `incidents`, `reports` | Detection output and the final narrative |
| `policy_decisions` | Every guardian verdict, with the failing rule and reason |
| `escalations` | The human queue; `PENDING`/`APPROVED`/`REJECTED`/`FOLDED` |
| `runs`, `executions` | Per-run metrics; simulated actions with before/after diffs |
| `trace_events` | Agent-level trace, replayable in the dashboard |
| `intel_cache`, `assets`, `kv` | Indicator cache, registry snapshot, misc state |

**Audit.** A separate append-only JSONL file: `record_hash =
sha256(prev_hash || canonical_json(record))`. Appends take a POSIX inter-process
lock and re-read the true head from disk, so two TriageLattice processes sharing
one log serialise instead of forking the chain. Suspended runs are persisted
(`pending_run:<run_id>`), which is what makes human-in-the-loop work across a
restart independently of the LangGraph checkpointer.

---

## 8. Decisions and rejected alternatives

| Decision | Alternative rejected | Why |
|---|---|---|
| Deterministic signature→ATT&CK table | LLM-based technique classification | The mapping feeds severity, which feeds blast radius, which feeds policy. Probabilistic input to a deterministic decision is untestable. |
| DBSCAN over `(time, topology, severity)` | IP-prefix or pure-time grouping | Prefix grouping misses an attack that crosses subnets; time grouping merges unrelated campaigns. |
| Isolation Forest | Supervised classifier | No labelled SME data exists. Unsupervised detection plus a labelled *evaluation* set is the honest combination. |
| In-process asyncio swarm | Celery/Redis task queue | An SME deployment that needs a broker is a deployment that does not happen. Sequential is also cheaper and more auditable. |
| Simulated executor | Real firewall API calls | Removes an entire class of self-inflicted outage; the report scopes remediation as simulation-only. |
| Vendored D3, no build step | React/Vite frontend | The dashboard must run on an air-gapped laptop from a git checkout, with no toolchain. |
| Offline deterministic reasoner as the default | Requiring an API key | Zero-cost operation is a requirement, and a demo that dies without internet is not a demo. |

## 9. Known gaps

* **No GNN.** The GAT/GraphSAGE stretch goal from the report is out of scope;
  `hardware.gnn_eligible` reports whether a machine could host one. The
  Isolation Forest fills that role.
* **Blast radius is estimated, not measured.** It is derived from the topology
  graph, and R-011 escalates when the target has never been observed so an
  unvalidated estimate cannot authorise a disruptive action.
* **Single-process architecture.** Scaling out would need the event bus
  externalised (the audit log is already multi-process safe; the bus is not).
  The rate limiter has the same shape: its counters are per process, so a
  multi-worker deployment multiplies the effective limit.
* **Authentication is deliberately simple.** The JWT implementation is
  hand-rolled (one algorithm, no third-party dependency), there is no MFA or
  SSO, access tokens cannot be revoked individually before they expire, and the
  seeded demo credentials are published in the README. Each of these is stated
  with its mitigation in [SECURITY.md § 12](SECURITY.md#12-known-limitations-and-residual-risk).
* **Simulation only.** "Containment" means the incident record, the simulated
  topology and the audit trail — never a changed firewall.
* **`hardware.ml_enabled` is advisory.** The CONSTRAINED profile reports ML as
  disabled, but the detection engine fits the Isolation Forest regardless and
  does not consult the flag. The flag describes what the profile *recommends* a
  host of that size attempt; it is not an enforced gate. Closing the gap means
  either honouring the flag in the detection loop or renaming it — either way,
  the state today is "reported, not enforced", which is why
  [EVALUATION.md § 9](EVALUATION.md#9-hardware-profile-note) quotes the profile
  alongside every detection figure.
