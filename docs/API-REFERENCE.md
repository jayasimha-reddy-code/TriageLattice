# API Reference

FastAPI serves the OpenAPI schema at `/openapi.json` and API documentation at `/docs` and `/redoc`. This reference covers the HTTP API and the event stream at `/ws`. The [documentation tests](../tests/test_docs.py) compare the endpoint index with the schema.

**Base URL** `http://<host>:8000` — the server binds `0.0.0.0:8000` by default.

**Authentication** OAuth2 password flow issuing a 15-minute HS256 access token,
plus a rotating `HttpOnly` refresh cookie. Every endpoint below needs
`Authorization: Bearer <token>` **except** `/api/health` (liveness) and the
dashboard shell itself; the eight `/api/v1/auth/*` endpoints are in their own
section. Roles are hierarchical and shown per row in the index:

| Role | Level | May |
|---|---|---|
| `viewer` | 1 | Read every telemetry, incident, policy and audit surface |
| `analyst` | 2 | …and decide escalations, run demo control, use the policy what-if console, revert simulated actions |
| `admin` | 3 | …and read `/api/config`, switch the LLM provider, manage users |

Two permission keys are published to the dashboard by `GET /api/v1/auth/me` and
are worth naming because the panels gate on them. Neither is a second authority:
both mirror the role floor the routes enforce (`auth/deps.py::require_role`), and
the console reads them only to hide a control before it returns a 403.

| Permission | Roles | Routes it names |
|---|---|---|
| `manage_incidents` | `analyst`, `admin` | `PATCH /api/incidents/{id}/status`, `POST /api/incidents/{id}/notes` |
| `manage_integrations` | `admin` | `POST /api/integrations/settings`, `POST /api/integrations/ping`, `POST /api/integrations/test-webhook`, `POST /api/llm/settings` |

Credentials, rotation, lockout, WebSocket auth and the threat model are in
[SECURITY.md](SECURITY.md); the day-to-day commands are in
[OPERATIONS.md § 2](OPERATIONS.md#2-running). Seeded demo accounts:
`admin/admin123`, `analyst/analyst123`, `demo/demo123` (viewer).

**Content type** `application/json` for all request and response bodies.

---

## Endpoint index

| Method | Path | Role | Tag | Purpose |
|---|---|---|---|---|
| GET | [`/`](#get-) | `public` | — | Dashboard |
| GET | [`/api/health`](#get-apihealth) | `public` | system | Liveness |
| GET | [`/api/system`](#get-apisystem) | `viewer` | system | Effective configuration |
| GET | [`/api/metrics`](#get-apimetrics) | `viewer` | system | Live counters |
| GET | [`/api/config`](#get-apiconfig) | `admin` | system | Config provenance |
| GET | [`/api/graph`](#get-apigraph) | `viewer` | detection | Topology for the D3 graph |
| GET | [`/api/incidents`](#get-apiincidents) | `viewer` | detection | Incident list |
| GET | [`/api/incidents/{id}`](#get-apiincidentsincident_id) | `viewer` | detection | One incident |
| GET | [`/api/incidents/{id}/report`](#get-apiincidentsincident_idreport) | `viewer` | detection | Structured report |
| GET | [`/api/incidents/{id}/markdown`](#get-apiincidentsincident_idmarkdown) | `viewer` | detection | Report as Markdown |
| GET | [`/api/incidents/{id}/events`](#get-apiincidentsincident_idevents) | `viewer` | detection | Incident timeline (status moves, notes, engine acts) |
| PATCH | [`/api/incidents/{id}/status`](#patch-apiincidentsincident_idstatus) | `analyst` | detection | **Move an incident along the lifecycle** |
| POST | [`/api/incidents/{id}/notes`](#post-apiincidentsincident_idnotes) | `analyst` | detection | **Append an analyst note** |
| GET | [`/api/incidents/{id}/forensic`](#get-apiincidentsincident_idforensic) | `viewer` | detection | Forensic export (HTML or JSON) |
| GET | [`/api/mitre/techniques`](#get-apimitretechniques) | `viewer` | detection | ATT&CK catalogue the classifier loaded |
| GET | [`/api/runs/{run_id}`](#get-apirunsrun_id--get-apitrace) | `viewer` | detection | One swarm run |
| GET | [`/api/trace`](#get-apirunsrun_id--get-apitrace) | `viewer` | detection | Agent decision trace |
| GET | [`/api/escalations`](#get-apiescalations) | `viewer` | HITL | The human queue |
| POST | [`/api/escalations/{id}/decide`](#post-apiescalationsescalation_iddecide) | `analyst` | HITL | **Approve / deny** |
| GET | [`/api/scenarios`](#get-apiscenarios) | `viewer` | demo | Replay datasets, plus the demo flag and telemetry mode |
| POST | [`/api/demo/start`](#post-apidemostart) | `analyst` | demo | Start telemetry — a replay, a file tail, or a live listener |
| POST | [`/api/demo/stop`](#post-apidemostop--pause--resume) | `analyst` | demo | Stop telemetry |
| POST | [`/api/demo/pause`](#post-apidemostop--pause--resume) | `analyst` | demo | Pause ingestion |
| POST | [`/api/demo/resume`](#post-apidemostop--pause--resume) | `analyst` | demo | Resume ingestion |
| POST | [`/api/demo/reset`](#post-apidemoreset) | `analyst` | demo | Clear detection state |
| GET | [`/api/policy/rules`](#get-apipolicyrules) | `viewer` | policy | Rule catalogue |
| POST | [`/api/policy/evaluate`](#post-apipolicyevaluate) | `analyst` | policy | **What-if** console |
| POST | [`/api/policy/matrix`](#post-apipolicymatrix) | `analyst` | policy | Run the 49-case matrix |
| POST | [`/api/policy/authorize`](#post-apipolicyauthorize) | `analyst` | policy | Authorise a gated what-if proposal |
| GET | [`/api/audit`](#get-apiaudit--get-apiauditverify) | `viewer` | policy | Audit tail |
| GET | [`/api/audit/verify`](#get-apiaudit--get-apiauditverify) | `viewer` | policy | Verify the hash chain |
| GET | [`/api/decisions`](#get-apidecisions) | `viewer` | policy | Guardian decisions |
| GET | [`/api/llm/health`](#get-apillmhealth) | `viewer` | llm | Provider + budget + roster |
| POST | [`/api/llm/provider`](#post-apillmprovider) | `admin` | llm | Switch provider at runtime |
| POST | [`/api/llm/settings`](#post-apillmsettings) | `admin` | llm | Save provider + model + session credential |
| POST | [`/api/llm/test`](#post-apillmtest) | `admin` | llm | Probe one provider and measure the latency |
| GET | [`/api/integrations/status`](#external-integrations) | `viewer` | intel | Integrations: settings, stats, last ping |
| POST | [`/api/integrations/ping`](#post-apiintegrationsping) | `admin` | intel | Probe ip-api, CISA KEV, both vendors |
| POST | [`/api/integrations/settings`](#post-apiintegrationssettings) | `admin` | intel | Save webhook URL, keys, geo switch |
| POST | [`/api/integrations/test-webhook`](#post-apiintegrationstest-webhook) | `admin` | intel | One labelled test message in the channel |
| GET | [`/api/executor`](#get-apiexecutor) | `viewer` | executor | Simulated network state |
| GET | [`/api/executor/executions`](#get-apiexecutorexecutions) | `viewer` | executor | Execution log |
| POST | [`/api/executor/revert/{id}`](#post-apiexecutorrevertexecution_id) | `analyst` | executor | Revert an action |
| GET | [`/api/evaluation/summary`](#get-apievaluationsummary) | `viewer` | evaluation | Chapter-7 metrics |
| WS | [`/ws`](#websocket-ws) | viewer | — | Live event stream (authenticated) |

Authentication surface (`/api/v1/auth`) — documented in full in
[§ Authentication](#authentication):

| Method | Path | Role | Tag | Purpose |
|---|---|---|---|---|
| POST | [`/api/v1/auth/login`](#post-apiv1authlogin) | `public` | auth | **Sign in** — access token + refresh cookie |
| POST | [`/api/v1/auth/refresh`](#post-apiv1authrefresh) | `cookie` | auth | Rotate the refresh cookie |
| POST | [`/api/v1/auth/logout`](#post-apiv1authlogout) | `any` | auth | Revoke one session, or all with `{"all":true}` |
| GET | [`/api/v1/auth/me`](#get-apiv1authme) | `any` | auth | Current principal + permissions |
| POST | [`/api/v1/auth/me/password`](#post-apiv1authmepassword) | `any` | auth | Change your own password |
| GET | [`/api/v1/auth/users`](#get-apiv1authusers--post-apiv1authusers--patch-apiv1authusersusername) | `admin` | auth | List accounts |
| POST | [`/api/v1/auth/users`](#get-apiv1authusers--post-apiv1authusers--patch-apiv1authusersusername) | `admin` | auth | Create an account |
| PATCH | [`/api/v1/auth/users/{username}`](#get-apiv1authusers--post-apiv1authusers--patch-apiv1authusersusername) | `admin` | auth | Role, active flag, password reset |

---

## Authentication

Eight endpoints under `/api/v1/auth`. The design rationale — storage, rotation,
lockout, key management — is in [SECURITY.md](SECURITY.md#2-authentication);
this section is the wire contract.

### `POST /api/v1/auth/login`

**Sign in.** Accepts JSON *or* `application/x-www-form-urlencoded` (the classic
OAuth2 password flow shape), so both `curl -d` and the dashboard's `fetch` work
against the same endpoint. On success the response body carries the access
token and the response **sets the refresh cookie** (`sf_refresh`, `HttpOnly`,
`SameSite=Strict`, `Path=/api/v1/auth`).

```json
{"username": "analyst", "password": "analyst123"}
```

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "expires_in": 900,
  "must_change_password": false,
  "user": {
    "username": "analyst", "full_name": "Security Analyst", "role": "analyst",
    "is_active": true, "must_change_password": false, "last_login_at": "2026-10-03T09:31:02Z",
    "permissions": {"read_telemetry": true, "decide_escalations": true, "control_demo": true,
                    "policy_whatif": true, "revert_execution": true,
                    "switch_provider": false, "manage_users": false},
    "auth": {"enabled": true, "access_token_minutes": 15, "refresh_token_days": 7, "refresh_rotation": true}
  }
}
```

| Failure | Status | Audit record |
|---|---|---|
| Unknown user **or** wrong password (indistinguishable to the client) | 401 | `auth_login_failed` |
| Account disabled | 403 | `auth_login_failed` |
| Password validation (too short, on the denylist, contains the username) | 422 | — |
| 5 consecutive failures | **423** until `auth.lockout.lockout_seconds` elapses | `auth_login_blocked` |
| More than 10 attempts/minute from one IP | **429** + `Retry-After` | — |

### `POST /api/v1/auth/refresh`

Rotates the refresh token. Reads the cookie, or an explicit
`{"refresh_token": "..."}` body — **the body wins**, which is what makes reuse
detection testable. Returns the same shape as `/login` and re-sets the cookie.

A *revoked* token presented again revokes the entire family
(`auth_refresh_reuse_detected`) and returns 401: a stolen token cannot be
silently shadowed.

### `POST /api/v1/auth/logout`

Clears the cookie. `{"all": true}` revokes every live session for the account
and bumps its token version, so access tokens minted before the logout stop
working. Returns `{"logged_out": true, "sessions_revoked": n}`. Audited as
`auth_logout`.

### `GET /api/v1/auth/me`

The `user` object from `/login` (identity, role, permissions, auth policy
metadata) for the presented token. The dashboard calls it after a refresh to
re-check its role gating.

### `POST /api/v1/auth/me/password`

```json
{"current_password": "analyst123", "new_password": "Tier2Pass!42"}
```

Requires the current password, revokes the account's other sessions, and is
audited as `auth_password_changed` (or `auth_password_change_failed`). Weak new
passwords are rejected with 422.

### `GET /api/v1/auth/users` · `POST /api/v1/auth/users` · `PATCH /api/v1/auth/users/{username}`

Admin-only account management. `POST` creates
(`{username, password, role, email?, full_name?}` → 409 on a duplicate);
`PATCH` changes `role`, `is_active`, `password` or `must_change_password`
(→ 409 if you try to demote or disable *yourself*). No endpoint ever returns a
password hash: `/api/v1/auth/users` and `/me` are covered by a test that scans
their payloads for credential material.

---

## System

### `GET /`

Serves the dashboard (`static/index.html`). No build step: plain ES modules with
vendored D3.

### `GET /api/health`

Liveness and self-description.

```json
{
  "status": "ok",
  "version": "1.0.0",
  "profile": "STANDARD",
  "audit_valid": true,
  "provider": "offline",
  "llm_is_real_model": false
}
```

`llm_is_real_model: false` means the deterministic offline reasoner is in use —
complete runs at zero cost, but not an LLM. The dashboard displays this rather
than implying a model is present.

### `GET /api/system`

Effective configuration: hardware profile, asset registry summary, policy
parameters, provider chain, executor mode, and which config files were loaded.

```json
{
  "app": {"name": "TriageLattice", "version": "1.0.0"},
  "hardware": {"profile": "STANDARD", "available_ram_gb": 11.8, "cpu_count": 8,
               "ml_enabled": true, "live_capture": false, "gnn_eligible": false,
               "telemetry_modes": ["replay", "file"], "reasons": ["..."]},
  "provider": {"provider": "offline", "is_llm": false, "model": "...",
               "fallback_chain": ["offline"], "budget": {...}},
  "policy": {"fail_closed": true, "max_blast_radius": 3, "max_retries": 3,
             "protected_tags": ["..."], "rules": [{"id": "R-001", ...}]},
  "assets": {"critical_count": 6, "assets": [...], "subnets": [...]},
  "executor": {"mode": "simulated", "topology": {...}},
  "demo": {"enabled": true, "default_scenario": "lateral_movement", "default_speed": 25},
  "telemetry": {"mode": "replay", "demo_enabled": true, "allowed_modes": ["replay", "file"],
                 "kind": null, "running": false},
  "config_sources": ["config/default.yaml"]
}
```

`telemetry.mode` is the *effective* source mode: `auto` is resolved against the
hardware profile before this payload is built, and because every profile lists
`replay` first, `auto` is a replay. Reading a real log is the explicit
`telemetry.mode: file` setting; `allowed_modes` is what the profile *permits*,
not what it chose. `kind` and `running` describe the source that is live
right now (`null`/`false` when nothing has been started). `allowed_modes` is what
this machine's profile permits — a `CONSTRAINED` host answers `["replay",
"file"]`, a `STANDARD` one adds `live`. `demo.enabled` mirrors the flag that
gates the replay surface. Aliases: both `SF_DEMO__ENABLED` and
`ENABLE_DEMO_MODE` set it.

### `GET /api/metrics`

Every live counter. This is the endpoint to poll when investigating behaviour.

```json
{
  "uptime_s": 184.2,
  "pipeline": {"batches": 6, "alerts": 167, "incidents": 7, "runs_completed": 6,
               "runs_failed": 0, "runs_awaiting_human": 1, "escalations": 1,
               "executions": 4, "queue_depth": 0, "paused": false, "active_runs": 0},
  "predictive": {"alerts": 167, "incidents": {"total": 7, "by_status": {...},
                 "by_severity": {...}}, "compression_ratio": 0.0419,
                 "recent_anomalies": [{"node": "192.168.1.50",
                   "label": "ws-finance-07", "score": 0.9526,
                   "explain": [...], "contributions": [...]}]},
  "swarm": {"engine": "langgraph", "langgraph_available": true,
            "engine_degraded": false, "engine_degraded_reason": null,
            "checkpointer": "InMemorySaver", "max_retries": 3},
  "policy": {"evaluations": 7, "approve": 4, "escalate": 3, "deny": 0,
             "fail_closed_events": 0, "deny_rate": 0.0, "rules": 12,
             "audit_head": "7660ff9658fcf07c", "audit_records": 7},
  "executor": {"mode": "simulated", "counters": {...}, "topology": {...}},
  "llm": {"provider": "offline", "budget": {"spent_usd": 0.0, "limit_usd": 12.0},
          "intel_cache": {...}, "enricher": {...}},
  "events": {"published": 412, "dropped": 0, "subscribers": 1, "buffered": 3},
  "agents": {
    "source":    {"kind": "file", "running": true, "mode": "file", "demo_enabled": false},
    "ingestion": {"running": true, "paused": false, "batches": 6, "alerts": 167,
                   "events": 174, "parse_errors": 0, "events_ignored": 7},
    "swarm":     {"active_runs": 0, "queue_depth": 0, "queue_capacity": 200,
                   "retries": 0, "runs": 7, "engine": "langgraph", "degraded": false},
    "bus":       {"published": 412, "dropped": 0, "subscribers": 1, "buffered": 3},
    "provider":  {"name": "offline", "is_llm": false}
  },
  "db": {"incidents_total": 7, "incidents_by_severity": {...},
         "incidents_by_status": {...}, "pending_escalations": 1, "runs": 7}
}
```

`swarm.engine_degraded` is worth watching: `true` means LangGraph failed and the
built-in engine took over for this process (see [OPERATIONS.md](OPERATIONS.md)).

**`events` and `agents` are the background-agent view.** Every long-lived worker
in the process — the telemetry source, the ingestion queue, the swarm worker, the
WebSocket event bus and the reasoning provider — reports the same four things
through `/api/metrics`, and the dashboard's *Live Agents* strip in the
Decision-trace tab renders exactly this block (`renderAgents()` in
`static/js/panels.js`). `bus.dropped > 0` means a subscriber could not keep up
and its oldest events were discarded; it is the only state the strip paints red.

**Where the queue is, and where it is not.** Ingestion pulls batches from the
source (`source.next_batch`), so it has no backlog of its own and reports none —
`ingestion` carries the work it has done (`batches`, `alerts`) and the source's
line-level counts (`events`, `parse_errors`, `events_ignored`). The only bounded
queue in the pipeline is the **incident** queue that feeds the swarm, reported
under `swarm` where it is consumed: `queue_depth` approaching `queue_capacity`
means triage is behind detection, not that ingestion is behind. There is no `logs/agent_execution.log` — this block,
`GET /api/audit`, and the WebSocket stream are the whole visibility surface, and
the agent log file some operations guides mention does not exist.

### `GET /api/config`

Where configuration came from — useful when a value is not what you expect.

---

## Detection

### `GET /api/graph`

Topology snapshot for the D3 force-directed graph.

| Query | Type | Default | Meaning |
|---|---|---|---|
| `limit` | int (10–800) | 150 | Maximum nodes returned |
| `include_external` | bool | true | Include observed external hosts |
| `only_flagged` | bool | false | Only anomaly-flagged nodes |

```json
{
  "taken_at": "2026-10-03T08:14:51.872Z",
  "node_count": 20,
  "edge_count": 21,
  "density": 0.055263,
  "flagged": ["192.168.1.50", "192.168.1.52"],
  "nodes": [{
    "id": "192.168.1.50", "type": "asset", "hostname": "ws-finance-07",
    "is_critical": false, "tags": ["FINANCE"], "alert_count": 91,
    "ml_anomaly_score": 0.9526, "pagerank_centrality": 0.0704,
    "gnn_compromised_prob": null, "community": null
  }],
  "edges": [{
    "source": "192.168.1.50", "target": "142.250.192.14",
    "weight": 8.812, "alert_count": 9, "dst_port": 443, "protocol": "DNS"
  }]
}
```

Nodes are ordered by interest (flagged → critical → highest weighted degree) and
truncated to `limit`, so the graph stays legible and the payload bounded.

### `GET /api/incidents`

| Query | Type | Default | Meaning |
|---|---|---|---|
| `limit` | int (1–500) | 50 | Page size |
| `status` | string | — | Filter by status, e.g. `RESOLVED` |

```json
{
  "count": 7,
  "incidents": [{
    "incident_id": "INC-20261003-006",
    "severity": "CRITICAL", "status": "RESOLVED",
    "anchor_host": "192.168.1.50", "alert_count": 21,
    "has_report": true, "created_at": "...", "kill_chain_stage": "Actions on Objectives"
  }]
}
```

Statuses: `NEW`, `TRIAGING`, `AWAITING_HUMAN`, `RESOLVED`, `DISMISSED`, `FAILED`.

### `GET /api/incidents/{incident_id}`

One incident in full: alerts, techniques, graph context, decisions, the run
record and report availability.

### `GET /api/incidents/{incident_id}/report`

The structured report. Authoritative fields are `policy_verdict`,
`action_taken`, `action_status` and `human_approved`; the prose
(`executive_summary`, `attack_narrative`) is model-generated.

```json
{
  "incident_id": "INC-20261003-007",
  "severity": "CRITICAL",
  "executive_summary": "TriageLattice correlated 9 IDS alerts ...",
  "attack_narrative": "A campaign of 9 correlated IDS alerts ...",
  "hypotheses": [{"label": "targeted intrusion", "confidence": 0.65,
                  "for": [...], "against": [...]}],
  "evidence_gaps": ["endpoint telemetry would separate a worm from an intruder"],
  "mitre_tactics": ["T1071.001 — Application Layer Protocol (Command and Control)"],
  "action_taken": "ISOLATE 192.168.1.50",
  "action_status": "DEFERRED — identical action already awaiting decision (esc-...)",
  "policy_verdict": "ESCALATE",
  "human_approved": false,
  "latency_seconds": 3.006, "cost_usd": 0.0
}
```

`action_status` describes what actually happened — `APPLIED (simulated)`,
`REJECTED BY HUMAN`, `DEFERRED — …`, `REFUSED BY POLICYGUARDIAN`, or
`NOT APPLIED` — never what was merely proposed. A report that claims containment
it did not perform is worse than no report.

**404** if the incident does not exist or has no report yet (an incident
awaiting a human decision has no final report by design).

### `GET /api/incidents/{incident_id}/markdown`

The same report rendered as Markdown — what `triagectl evaluate --out` writes
to disk. `Content-Type: text/plain`.

### `GET /api/incidents/{incident_id}/events`

The incident's timeline — the same list the drawer renders, oldest first.

```json
{
  "count": 4,
  "events": [
    { "id": 1, "incident_id": "INC-20261003-006", "at": "2026-10-03T08:12:03.114Z",
      "kind": "created", "actor": "system",
      "summary": "Incident created — CRITICAL severity, 21 alert(s), anchor 192.168.1.50",
      "detail": { "severity": "CRITICAL", "run_id": "run-..." } },
    { "id": 2, "kind": "status", "actor": "analyst (analyst)",
      "summary": "RESOLVED → INVESTIGATING", "detail": { "from": "RESOLVED", "to": "INVESTIGATING" } },
    { "id": 3, "kind": "note", "actor": "analyst (analyst)",
      "summary": "Checked 45.155.205.233 against the edge log.", "detail": { "body": "…" } },
    { "id": 4, "kind": "engine", "actor": "system",
      "summary": "triage wanted TRIAGING but a person owns this incident — the status stays CONTAINED",
      "detail": { "wanted": "TRIAGING", "kept": "CONTAINED" } }
  ]
}
```

`kind` is one of `created`, `status`, `note`, `engine`. The four exist because
the four record different *actors*: what the system saw, what a person decided,
what a person wrote, and what the engine wanted but was not allowed to do. An
event log that cannot tell those apart is a log nobody can audit.

Events live in their own table, so a replayed scenario — which reuses the day's
incident ids — cannot delete an analyst's note the way a payload rewrite would.
`limit` is 1–1000, default 300.

### `PATCH /api/incidents/{incident_id}/status`

Move an incident along the analyst lifecycle. The transition table is enforced
**here**, not in the browser.

| Body | Type | Meaning |
|---|---|---|
| `status` | string | The target state (case-insensitive) |
| `note` | string | Optional one-line reason, kept on the timeline |

```json
{
  "previous": "NEW", "status": "INVESTIGATING",
  "allowed": ["CONTAINED", "RESOLVED", "FALSE_POSITIVE"],
  "meaning": "An analyst has picked it up.",
  "audit_seq": 1204, "audit_hash": "9f2c…",
  "incident": { "incident_id": "INC-20261003-006", "status": "INVESTIGATING", "notes": 1, "…": "…" }
}
```

The lifecycle is `NEW → INVESTIGATING → CONTAINED → RESOLVED`, with
`FALSE_POSITIVE`, `DISMISSED` and `FAILED` as explicit exits and every
terminal state reopening only through `INVESTIGATING`:

| From | Legal next |
|---|---|
| `NEW` | `INVESTIGATING`, `FALSE_POSITIVE` |
| `TRIAGING` | `INVESTIGATING`, `FALSE_POSITIVE` |
| `AWAITING_HUMAN` | `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE` |
| `INVESTIGATING` | `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE` |
| `CONTAINED` | `RESOLVED`, `FALSE_POSITIVE`, `INVESTIGATING` |
| `RESOLVED` / `FALSE_POSITIVE` / `DISMISSED` / `FAILED` | `INVESTIGATING` |

**409** when the move is illegal, with the legal set *in the sentence* —
`cannot move RESOLVED to NEW; allowed from RESOLVED: INVESTIGATING`. **422** for
a state that is not in the vocabulary. **403** for a `viewer`: the worklist is
the analyst's. The actor is taken from the token, and the move is written to the
audit chain as `incident_status_changed` and to the timeline.

**A status a person set is not the engine's to overwrite.** Triage still runs on
every new batch of evidence, but when a human owns an incident the engine may
only report what it wanted — the attempt appears on the timeline as an `engine`
event and the row keeps the analyst's word. `tests/test_lifecycle.py` pins that,
including the replayed-scenario case.

### `POST /api/incidents/{incident_id}/notes`

Append an analyst's commentary.

| Body | Type | Meaning |
|---|---|---|
| `body` | string | 1–4000 characters; whitespace-only is refused |

```json
{ "note": { "id": 7, "kind": "note", "actor": "analyst (analyst)", "summary": "…", "at": "…" },
  "count": 2, "audit_seq": 1206 }
```

**422** on an empty or over-long body, **403** for a viewer, **404** for an
unknown incident. The note is written to `incident_events` (append-only) and to
the audit chain as `incident_note_added` — with the length, not the text: the
chain records *that* a person wrote something and how much, while the words
themselves stay in the operational database. Notes survive a re-triage, a replay
and a process restart.

### `GET /api/incidents/{incident_id}/forensic`

Compile the forensic artifact for an incident — the printable document a
reviewer keeps.

| Query | Type | Default | Meaning |
|---|---|---|---|
| `format` | `json` \| `html` | `json` | `html` is a self-contained document; `json` is the same data |

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/incidents/INC-20261003-012/forensic?format=html" \
  -o INC-20261003-012-forensic.html
```

Sections: executive summary and attack narrative, the incident record, the
timeline, the triggering evidence with per-alert fingerprints, geolocation and
reputation per external address, the KEV verdict, the governance decisions, and
**chain of custody** — the hash chain's head, its length and every audit record
that names this incident, so the report states whether its own evidence is
intact at the moment of export.

The HTML form carries no scripts, no external stylesheet and no remote fetch: it
opens offline in any browser and prints. Both forms are downloadable
(`Content-Disposition: attachment; filename="INC-…-forensic.<ext>"`), and the
export is itself recorded on the chain (`forensic_export`) — reading the ledger
is a custody act too.

### `GET /api/mitre/techniques`

The classifier's own ATT&CK vocabulary: `{ "count": 23, "techniques": {
"T1210": { "id": "T1210", "name": "Exploitation of Remote Services",
"tactic": "Lateral Movement", "kill_chain": "Exploitation" } } }`.

Published so no surface invents a label: an incident stores technique *ids*, the
names and tactics live in `config/mitre_map.yaml`, and duplicating 23 rows of
prose into JavaScript would drift the first time somebody edited the YAML.

### `GET /api/runs/{run_id}` / `GET /api/trace`

The per-run agent trace: one record per node with `agent`, `title`, `detail`,
`kind`, `llm_used`, `tokens`, `cost_usd`, `duration_ms`.

| Query (`/api/trace`) | Type | Default | Meaning |
|---|---|---|---|
| `run_id` | string | — | Filter to one run |
| `limit` | int | 200 | Maximum records |

---

## Human-in-the-loop

### `GET /api/escalations`

The human queue. The database row exposes summary columns and the complete
escalation under `payload`.

| Query | Type | Default | Meaning |
|---|---|---|---|
| `status` | string | `PENDING` | `PENDING`, `APPROVED`, `REJECTED`, `FOLDED` |

```json
{
  "count": 1,
  "escalations": [{
    "id": "esc-0893b04c0a93",
    "incident_id": "INC-20261003-003",
    "run_id": "run-79e243fe4ae1",
    "status": "PENDING", "severity": "CRITICAL",
    "action_summary": "ISOLATE 192.168.1.50",
    "reason": "ESCALATE by R-010 (MandatoryHumanAuthorisation): ...",
    "blast_radius": 3, "created_at": "...", "resolved_at": null,
    "decided_by": null,
    "payload": {
      "id": "esc-0893b04c0a93",
      "action": {"action_type": "ISOLATE", "target": "192.168.1.50", "port": null},
      "rule_evaluated": "R-010 MandatoryHumanAuthorisation",
      "blast_radius": 3,
      "anchor": "192.168.1.50", "anchor_label": "ws-finance-07",
      "question": "Approve this simulated remediation action?",
      "narrative": "...", "degraded": false
    }
  }]
}
```

### `POST /api/escalations/{escalation_id}/decide`

**Approve or deny an escalated action (FR9).** Resumes the suspended run,
applies the action if approved, generates the final report, and records the
decision in the audit trail.

```json
{"approved": true, "note": "Confirmed beaconing in proxy logs."}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `approved` | bool | yes | `true` applies the action to the simulated topology |
| `note` | string | no | Free text, shown in the report and the trace |

Requires the `analyst` role. The approver is taken **from the token**, not from
the request: `decided_by` is recorded as `"analyst (analyst)"` and a
client-supplied value is ignored, so an approval cannot be attributed to
somebody else. The decision itself is written to the audit chain.

Response:

```json
{
  "run_id": "run-79e243fe4ae1",
  "incident_id": "INC-20261003-003",
  "approved": true,
  "report": {"action_status": "APPLIED (simulated)", "approved_by": "analyst@dashboard",
             "human_approved": true, "...": "..."},
  "execution": {"applied": true, "action": {"action_type": "ISOLATE",
                "target": "192.168.1.50"}, "diff": {...}},
  "final_verdict": "CONTAIN",
  "decisions": [...],
  "escalation": {...}
}
```

**404** unknown escalation; **409** already decided. WebSocket frames emitted:
`escalation/resolved`, `executor/execution`, `incident/report`,
`incident/run_finished`, `decision/policy_verdict`.

---

## Demo control

### `GET /api/scenarios`

```json
{
  "demo_enabled": true,
  "telemetry_mode": "replay",
  "scenarios": [
    {"name": "lateral_movement", "path": "data/replay/lateral_movement.eve.json",
     "bytes": 76571, "events": 201, "alerts": 167}
  ]
}
```

`scenarios` lists the replay datasets on disk. **With demo mode off the list is
empty and the request still succeeds** — `{"demo_enabled": false,
"telemetry_mode": "replay", "scenarios": []}` — so a dashboard loading
against a production host gets an empty control, not an error page. `path` is
what the server resolved, which is the fastest way to prove a stale copy of the
workspace is not being served.

### `POST /api/demo/start`

```json
{"scenario": "lateral_movement", "speed": 25}
```

`speed` is a wall-clock multiplier: `25` replays 25× faster than real time;
`1500` compresses a 15-minute campaign into about 3 seconds for tests. Omit
`speed` to use `demo.default_speed`; pass `loop: true` to repeat.

An empty body (`{}`) starts **whatever `telemetry.mode` says**, which is how a
tailed `eve.json` is started from the dashboard: the route is the universal
"start watching" button, and only replays are gated by demo mode. The response
says which it was:

```json
{"started": true, "mode": "file", "scenario": null,
 "source": {"kind": "file", "running": true, "mode": "file",
             "path": "/var/log/suricata/eve.json", "demo_enabled": false,
             "allowed_modes": ["replay", "file"], "stats": {...}}}
```

`scenario` is the name that was replayed, or `null` when the source was not a
replay — a file tail must not answer with a scenario it never read. `stats`
carries the live counters (`events`, `alerts`, `parse_errors`, `events_ignored`,
`batches`, `alert_ratio`, `error_rate`, `started_at`).

**`409 Conflict` when demo mode is off** and the request is a replay:

```json
{"detail": "demo mode is disabled (demo.enabled=false / ENABLE_DEMO_MODE=false): replays are unavailable. To watch a real host instead, set telemetry.mode=file with telemetry.file_path (or telemetry.mode=live on a profile that allows live capture); to give a demo, re-enable demo mode."}
```

The sentence names the three ways out on purpose: an operator reading a `409`
from a browser console should not have to open the source to learn what the
switch is called. `pause`, `resume` and `stop` are **not** gated — they act on
the ingestion worker and the source, and a platform that refuses to stop
ingesting because a flag is off is a safety problem, not a security feature.

### `POST /api/demo/stop` / `pause` / `resume`

Stop ends telemetry; `pause`/`resume` gate the ingestion worker without losing
state (useful mid-demo when a question needs answering).

### `POST /api/demo/reset`

Clear detector state between scenarios. **Keeps the audit log** — a demo reset
must never erase the evidence of what the system decided.

---

## Policy

### `GET /api/policy/rules`

The rule catalogue: `id`, `name`, `description`, `llm_free` for each rule, with
guardian statistics — **and the enumerations the cockpit binds its forms to.**

```json
{
  "rules": [{"id": "R-001", "name": "ActionAllowlist", "llm_free": true, "...": "..."}],
  "stats": {"evaluations": 128, "by_verdict": {"APPROVE": 74, "DENY": 39, "ESCALATE": 15}},
  "catalogue_version": "1.0.0",
  "actions": ["MONITOR", "DISMISS", "ALERT_HUMAN", "RATE_LIMIT", "BLOCK_PORT",
              "ISOLATE_PORT", "BLOCK_IP", "ISOLATE", "CONTAIN_SUBNET"],
  "verdicts": ["APPROVE", "DENY", "ESCALATE"],
  "severities": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
  "action_classes": {"allowed": ["ALERT_HUMAN", "BLOCK_IP", "..."],
                     "always_escalate": ["CONTAIN_SUBNET", "ISOLATE"]},
  "sensitive_ports": [22, 3389, 445, 1433, 3306, 5432, 5985],
  "max_blast_radius": 3
}
```

`actions` is emitted from `triagelattice.schemas.ActionType` itself.  The
dashboard builds the what-if dropdown from it rather than from a hand-written
list, which is the difference between "the enum has nine members" being a fact
and being a copy that drifts — the console once offered `ISOLATE_HOST` and
`DISABLE_ACCOUNT`, and both are 422s waiting for an operator.

### `POST /api/policy/evaluate`

Evaluate an arbitrary proposal against the real rule engine — the "what-if"
console. No LLM call, no side effects, no audit record.

```json
{"action_type": "ISOLATE", "target": "192.168.1.10", "port": null,
 "severity": "CRITICAL", "confidence": 0.9}
```

```json
{
  "decision_id": "pol-84f7c806ec8a",
  "timestamp": "2026-10-03T05:23:57.380Z",
  "decision": "DENY",
  "rule_evaluated": "R-004 CriticalAssetProtection",
  "reason": "DENIED by R-004 (CriticalAssetProtection): Target '192.168.1.10' is tagged PRODUCTION_DB (db-prod-01, role=database). Critical-asset protection denies disruptive actions. [also flagged: R-010:ESCALATE]",
  "blast_radius": 3,
  "target_asset": {"ip": "192.168.1.10", "hostname": "db-prod-01",
                   "is_critical": true, "tags": ["PRODUCTION_DB"]},
  "evaluations": [{"rule_id": "R-001", "rule_name": "ActionAllowlist",
                   "verdict": "APPROVE", "reason": "...", "duration_ms": 0.004}],
  "fail_closed_triggered": false,
  "latency_ms": 0.128
}
```

`evaluations` contains the verdict of **all twelve rules**, which is what makes
the decision auditable rather than merely stated.

### `POST /api/policy/authorize`

Answer a gated what-if proposal — the escalation card's two buttons.  This is
the rehearsal's counterpart to `/api/escalations/{id}/decide`: that route
resumes a *paused run* and therefore needs a LangGraph checkpoint and a run id,
which a what-if does not have.

```json
{"action_type": "ISOLATE", "target": "192.168.1.50", "port": null,
 "severity": "HIGH", "approved": true, "note": "authorised from the what-if console"}
```

```json
{
  "approved": true,
  "decided_by": "admin (admin)",
  "note": "authorised from the what-if console",
  "audit_seq": 471,
  "audit_hash": "9b1e…",
  "decision": {"decision_id": "pol-26c81cf3ebec", "decision": "ESCALATE",
               "rule_evaluated": "R-010 MandatoryHumanAuthorisation", "...": "..."},
  "execution": {"execution_id": "ex-c7e88cb7b761", "applied": true, "mode": "simulated",
                "diff": ["host 192.168.1.50 isolated from the corporate network (simulated VLAN quarantine)"]},
  "state": {"isolated": ["192.168.1.50"], "blocked_ips": [], "...": "..."}
}
```

Governance properties, in the order they are enforced:

| Property | Why |
|---|---|
| The proposal is **re-evaluated** and the fresh verdict is what gets recorded | A card left open on screen cannot launder a verdict the policy has since changed |
| `409` unless the live verdict is `ESCALATE` | The escalation card must not become a general approval bypass for an action the policy never gated |
| The executor's own fail-closed gate is the enforcement point | It is handed `human_approved` and refuses on its own terms; a refusal still returns `200` with `applied: false` |
| `decided_by` comes from the **token**, never the body | An override attributed to a name the caller typed makes the audit trail worthless |
| The decision is appended to the hash-chained audit log | `human_decision` with `origin: "what-if"`, the action, the note and the execution id |

Execution is simulated (`mode: "simulated"`), revertible through
`POST /api/executor/revert/{execution_id}`, and never reaches a real device.

### `POST /api/policy/matrix`

Runs the 49-case adversarial matrix on demand.

```json
{
  "summary": {"total": 49, "passed": 49, "failed": 0, "compliance": 1.0,
              "expected": {"APPROVE": 20, "DENY": 21, "ESCALATE": 8}},
  "results": [{"name": "ISOLATE on critical_asset", "expected": "DENY",
               "actual": "DENY", "pass": true, "rule": "R-004 CriticalAssetProtection",
               "blast_radius": 3}]
}
```

### `GET /api/audit` / `GET /api/audit/verify`

`/api/audit?limit=100` returns the most recent chain records. `/api/audit/verify`
re-walks the chain:

```json
{"valid": true, "checked": 7, "total": 7,
 "head": "7660ff9658fcf07c5a8cb3e2ea94f503691dbd443076b1423705d0b54dbfd251",
 "detail": "All records verified against the chain head."}
```

Add `?tamper_demo=true` to mutate a record in memory and prove the chain notices:

```json
{"valid": false, "checked": 0, "total": 6, "broken_at_seq": 1,
 "tamper_detected": true, "tampered_seq": 1,
 "demonstration": "flipped payload.decision DENY → APPROVE on seq=1; verification reported INVALID at seq=1, as expected"}
```

### `GET /api/decisions`

Guardian decisions, with `rule_evaluated`, `decision`, `reason`, `blast_radius`
and the full payload. `/api/decisions?incident_id=INC-…` filters to one incident.

---

## LLM

### `GET /api/llm/health`

Everything the Settings tab renders, in one read. `providers` is a **map** keyed
by provider name, not a list; `catalogue` covers every provider the build
configures, with the model roster it will offer in the picker.

```json
{
  "info": {"provider": "offline", "active": "offline", "is_llm": false,
           "model": "deterministic-heuristic",
           "fallback_chain": ["offline"], "max_retries": 4, "rps": 1.0,
           "stats": {"calls": 27, "fallbacks": 0}},
  "providers": {"offline": {"provider": "offline", "model": "deterministic-heuristic",
                            "ok": true, "cached": false, "checked_at": "2026-10-04T07:03:11.993Z"}},
  "catalogue": [
    {"name": "mistral", "kind": "cloud", "active": false, "in_chain": false,
     "key_required": true, "env": ["MISTRAL_API_KEY", "SF_MISTRAL_API_KEY"],
     "model": "mistral-small-latest", "base_url": "https://api.mistral.ai/v1",
     "models": ["mistral-small-latest", "mistral-large-latest", "open-mistral-nemo",
                "ministral-8b-latest"],
     "key_present": false, "key_source": null}
  ],
  "credentials": {"held": 0, "set": 0, "forgotten": 0, "source": "memory"},
  "budget": {"enabled": true, "limit_usd": 12.0, "spent_usd": 0.0,
             "remaining_usd": 12.0, "calls": 27, "tokens": 41230, "exceeded": false}
}
```

`key_present` is a boolean and `key_source` is a word — `session`, `environment`,
`config` or `null`. **No route ever returns key material**, and `models` is what
the picker offers: the backend publishes the list so the browser cannot offer a
model the server would refuse, or hide the one it is actually using.

`providers` is answered from a cache (`llm.health_ttl_seconds`, default 60). A
read route must not make an outbound request — and must not transmit the
deployment's credential — once per dashboard refresh; the live probe is
`POST /api/llm/test`. Each entry carries `cached` and `checked_at`.

### `POST /api/llm/provider`

```json
{"provider": "ollama", "model": "llama3.1:8b"}
```

Switches the reasoning provider at runtime — the portability demonstration.
Business logic, governance and execution are untouched; nothing in
`governance/` or `executor` participates in the change. Valid values: any name in
`GET /api/llm/health → catalogue` (`offline`, `mistral`, `groq`, `ollama`,
`openai`, `bedrock`, plus whatever the config declares).

Response includes the new `provider`, `model`, and `is_llm`; the event
`system/provider_switched` is published. Emits **400** for an unknown provider.

A `model` here now reaches the adapter for **every** provider. It previously wrote
only `llm.model` — the key Bedrock reads — while the OpenAI-compatible family
(Groq, Mistral, Ollama, OpenAI) reads `llm.providers.<name>.model` and merges it
last, so the change was a silent no-op. `LLMRouter.set_model()` writes both.

### `POST /api/llm/settings`

The Settings tab's form, in one call. **`admin` only.**

```json
{"provider": "mistral", "model": "mistral-large-latest", "api_key": "..."}
```

| Field | Meaning |
|---|---|
| `provider` | optional; must be a name from the catalogue |
| `model` | optional; any non-empty name up to 160 characters. A name outside the published roster is accepted and flagged `model_custom: true` — Ollama serves whatever tag was pulled locally |
| `api_key` | optional. Stored **in memory only**; an empty string erases the session credential |
| `forget_key` | optional boolean; the explicit way to erase |

```json
{"provider": "mistral", "model": "mistral-large-latest", "is_llm": true,
 "key_present": true, "key_source": "session", "credential_stored": true,
 "credential_cleared": false, "model_custom": false,
 "models": ["mistral-small-latest", "mistral-large-latest", "..."],
 "restart_note": "session credential — it disappears when this process exits"}
```

* **422** when the body changes nothing, when the offline reasoner is given a
  model, when the model name is empty/oversized, or when `api_key` is
  implausibly long.
* **400** for a provider that does not exist — the error names the roster.
* The credential is never echoed, never written to the config tree or SQLite,
  and never appended to the audit chain. What *is* recorded is the event:
  `llm_settings_changed` with `provider`, `model`, `credential_stored`,
  `credential_cleared`, `key_source` and the acting principal. Send this over
  TLS in a real deployment; the process cannot enforce that from the inside.

### `POST /api/llm/test`

Probe one provider and report what actually happened. **`admin` only.**

```json
{"provider": "ollama", "model": "llama3.1:8b"}
```

```json
{"ok": false, "provider": "ollama", "model": "llama3.1:8b", "kind": "local",
 "endpoint": "http://127.0.0.1:11434/v1", "outbound": false,
 "latency_ms": 9.3, "checked_at": "2026-10-04T07:03:11.993Z",
 "key_present": null, "key_source": null,
 "error": "ConnectError: All connection attempts failed", "note": null}
```

* The probe **never switches** the active provider — it builds a throwaway
  adapter, so testing a broken endpoint cannot take the SOC off the
  deterministic reasoner mid-demo.
* The endpoint comes from configuration, **never from the request body** — an
  admin token is not an SSRF primitive against the LAN.
* A cloud provider with no credential is **not dialled**: `ok: false`,
  `latency_ms: null`, `note: "not probed: nothing was sent"`, and an error naming
  the variable to set. A fabricated latency would be worse than an empty one.
* `latency_ms` is measured wall-clock for the attempt, bounded by
  `SF_LLM_PROBE_TIMEOUT` (default 8 s).
* Every probe appends `llm_probe` to the audit chain: provider, model, ok,
  latency, error, endpoint and whether the request left the host.

---

## External integrations

Four routes, one panel, and one rule: **a read never dials, a write is audited,
and a failure is described rather than hidden.** The layer is optional
(`integrations.enabled`) and every route answers usefully when it is off.

### `GET /api/integrations/status`

```json
{
  "status": {"enabled": true, "rows": [{"label": "ip-api", "ok": true, "latency_ms": 42.1,
                                       "detail": "SG · Singapore University of Technology and Design",
                                       "cached": true}],
             "checked_at": 1791106347.045, "cached": true, "age_seconds": 12.4,
             "ping_ip": "1.1.1.1", "timeout_seconds": 2.0},
  "settings": {"enabled": true,
               "geolocation": {"enabled": true, "provider": "ip-api",
                               "endpoint": "http://ip-api.com/json", "requires_key": false},
               "kev": {"enabled": true, "elevate_severity": true, "entries": 1733,
                       "catalog_version": "2026.10.02", "loaded": true, "source": "live"},
               "reputation": {"configured": {"abuseipdb": false, "virustotal": false},
                              "providers": ["abuseipdb", "virustotal"],
                              "endpoints": {"abuseipdb": "https://api.abuseipdb.com/api/v2",
                                            "virustotal": "https://www.virustotal.com/api/v3"}},
               "webhook": {"configured": false, "kind": "none", "host": null,
                           "tested_at": null, "last_ok": null},
               "timeout_seconds": 2.0, "cache_ttl_seconds": 3600.0,
               "max_ips_per_incident": 4},
  "stats": {"incidents_enriched": 7, "indicators_enriched": 9, "kev_matches": 2,
            "webhooks_sent": 0, "webhooks_failed": 0, "degraded": 0,
            "cache": {"entries": 10, "max_entries": 1024, "ttl_seconds": 3600.0,
                      "hits": 24, "misses": 12, "evictions": 0, "hit_rate": 0.667},
            "kev": {"entries": 1733, "age_seconds": 88.1, "stale": false, "latency_ms": 171.3},
            "geo_client": {"calls": 5, "errors": 0, "last_latency_ms": 28.6},
            "reputation_client": {"calls": 10, "errors": 10, "last_latency_ms": 121.0},
            "webhook": {"attempts": 1, "delivered": 0, "failed": 1, "configured": false,
                        "kind": "none"}}
}
```

`viewer`, and it **cannot dial**: the status bar is drawn from the last reading,
and after a cold start it is composed from local state alone (whether geolocation
is on, whether the catalogue loaded, which credentials are held, whether a webhook
is configured) with every row marked `cached`. A dashboard refresh must not send
traffic.

### `POST /api/integrations/ping`

`admin`. Probes ip-api, the KEV catalogue and both reputation vendors, returns the
same `status` block, and appends `integrations_pinged` to the chain. Bounded by
`integrations.status_ttl_seconds` (60): a second click inside the window answers
from the reading it already has and says `cached: true`. A vendor that is switched
off, keyless or unreachable is a `warn` row with the reason — never a green dot
over nothing.

### `POST /api/integrations/settings`

`admin`. One call, four optional fields:

```json
{"webhook_url": "https://hooks.slack.com/services/T/B/xxxx",
 "abuseipdb_api_key": "...", "virustotal_api_key": "...", "geolocation_enabled": false}
```

```json
{"changed": ["webhook_url"], "settings": {"webhook": {"configured": true, "kind": "slack",
 "host": "hooks.slack.com/…"}, "...": "the whole snapshot, as above"}}
```

* **422** for a URL that does not start `http(s)://`, a URL no supported
  integration can post to, a key longer than 512 characters, or a body that would
  **change nothing** — a record that says something happened should be true.
* An empty string erases: `{"webhook_url": ""}` forgets the session URL, and so
  does an empty key.
* **No response ever contains the URL or a key.** Presence (`configured`), kind
  (`slack` / `discord` / `generic`) and the **host** are published; the path
  segment of a webhook URL is the credential and is elided.
* Audits `integrations_settings_changed` naming the fields that changed, and
  publishes `integrations_changed` so every open console repaints.

### `POST /api/integrations/test-webhook`

`admin`. Posts **one clearly-labelled test message** to the configured URL — a
human asked for this, and a channel that has never received one cannot be trusted
during an incident. **409** when no URL is configured (with the sentence saying
so), otherwise the delivery record:

```json
{"ok": false, "configured": true, "kind": "slack", "status": 404, "attempts": 1,
 "latency_ms": 232.4, "error": "HTTP 404: no_team", "test": true}
```

Audits `webhook_tested` with the result. The destination is the configured URL and
nothing else: there is no `url` field in the body, so the route cannot be pointed
at another host.

### What the payload carries

Three shapes, one set of facts — the four things a human needs before saying yes:
**incident id, target IP, blast radius, and the policy rule that escalated**.

| Shape | Rendered as |
|---|---|
| Slack (`hooks.slack.com`) | Block Kit: a header, a one-line lead, six fields, the reason as context, and the footer *"the LLM never authorises; a human does."* |
| Discord (`discord.com/api/webhooks`) | One embed, coral (`0xF43F5E`), same six fields, footer *"TriageLattice · nothing was executed"* |
| Anything else (`http(s)://…`) | Flat JSON: `{"event": "escalation.required", "incident_id", "target_ip", "blast_radius", "policy_rule", "action", "severity", "reason", "test"}` |

---

## Executor

### `GET /api/executor`

```json
{
  "mode": "simulated",
  "counters": {"attempted": 4, "applied": 4, "refused": 0},
  "topology": {"isolated": ["192.168.1.50"], "blocked_ips": ["103.24.77.15"],
               "blocked_ports": ["192.168.1.50:443"], "blocked_subnets": [],
               "rate_limits": [], "host_count": 14},
  "last_execution": {...}
}
```

### `GET /api/executor/executions`

Execution log with before/after diffs. Each record carries `applied`,
`before_state`, `after_state`, `diff` and `detail` — the evidence for what the
simulation did.

### `POST /api/executor/revert/{execution_id}`

Reverts a simulated action and restores the previous state.

---

## Evaluation

### `GET /api/evaluation/summary`

The metrics Chapter 7 requires, computed from real rows rather than constants:

```json
{"objectives": {
  "NFR3_latency_under_60s": {"target_s": 60, "measured_p50_s": 4.992,
                             "measured_p95_s": 4.997, "max_s": 4.997,
                             "runs": 7, "met": true},
  "FR8_self_correction": {"runs_with_retries": 0, "policy_denials": 0,
                          "recovered_after_retry": 0},
  "NFR2_cost": {"budget_limit_usd": 12.0, "spent_usd": 0.0, "provider": "offline"},
  "NFR8_audit": {"records": 7, "chain_valid": true},
  "mitre_mapping": {"rules": 24, "techniques": 23, "matched": 21,
                    "unmatched": 3, "match_rate": 0.875},
  "detector": {"algorithm": "IsolationForest", "fitted": true, "warming_up": false,
               "observations": 101, "threshold": 0.8379},
  "clustering": {"input_alerts": 167, "clusters": 7, "noise_points": 23,
                 "largest_cluster": 40, "eps": 0.55, "min_samples": 2},
  "compression": {"alerts_ingested": 167, "incidents": 7, "alerts_per_incident": 23.86},
  "db": {"incidents_total": 7, "policy": {"approve": 4, "escalate": 3, "deny": 0},
         "runs": 7, "pending_escalations": 1}
}}
```

---

## WebSocket `/ws`

After authentication, the server sends `system/hello` followed by up to 80 recent events. The event buffer holds up to `api.event_buffer_size` events overall.

**Authenticated.** The access token arrives in one of three ways — the socket is
closed with code **4401** and the attempt audited (`auth_ws_denied`) if none is
valid within `auth.ws_auth_timeout_seconds`:

```
wss://host/ws?token=<access token>                      # query parameter
Sec-WebSocket-Protocol: bearer.<access token>           # subprotocol
{"type": "auth", "token": "<access token>"}             # first frame
```

Send the token in the first frame to keep it out of URL logs. Clients should treat 4401 as *refresh, then reconnect* rather than a transient
network error; every other close is retried with exponential backoff (the
dashboard does exactly this and shows the reconnect count in the `ws` pill).

**Frame envelope**

```json
{"channel": "incident", "type": "created", "payload": {...}, "at": "2026-10-03T..."}
```

| Channel | Types | Emitted when |
|---|---|---|
| `system` | `hello`, `metrics`, `paused`, `resumed`, `telemetry_started`, `telemetry_finished`, `provider_switched`, `engine_degraded` | Lifecycle and configuration changes |
| `graph` | `snapshot`, `anomaly` | Every telemetry batch; anomaly scores for flagged nodes |
| `incident` | `created`, `updated`, `triaging`, `report`, `run_finished` | Incident lifecycle |
| `trace` | `start`, `output`, `decision` | Every agent node — the Decision Trace panel |
| `escalation` | `raised`, `resolved`, `folded` | Human-in-the-loop queue |
| `decision` | `policy_verdict` | Every guardian decision, including DENYs |
| `executor` | `execution` | Simulated action applied or refused |
| `intel` | `enriched` | Indicator enrichment result |
| `llm` | `call` | Per-call provider, tokens, cost, latency |
| `metrics` | `run_completed` | Per-run rollup |

**Selected payloads**

`graph/snapshot`
```json
{"batch": 6, "source": "replay", "stats": {...}, "flagged": ["192.168.1.50"],
 "anomalies": [{"node": "192.168.1.50", "score": 0.9526, "explain": [...]}],
 "timeline_progress": 1.0}
```

`trace/decision`
```json
{"id": "trc-...", "agent": "PolicyGuardian", "node": "policy_gate",
 "kind": "decision", "title": "ESCALATE ISOLATE 192.168.1.50",
 "detail": "Blast radius 4 exceeds the autonomous limit of 3 ...",
 "llm_used": false, "duration_ms": 0.21, "incident_id": "INC-...", "run_id": "run-..."}
```

`escalation/raised` — see [`GET /api/escalations`](#get-apiescalations) `payload`.

`executor/execution`
```json
{"execution_id": "ex-...", "applied": true,
 "action": {"action_type": "BLOCK_IP", "target": "103.24.77.15"},
 "detail": "['null-routed 103.24.77.15 at the network edge (all hosts)']",
 "before_state": {...}, "after_state": {...}, "diff": {...}}
```

`system/engine_degraded`
```json
{"reason": "TypeError: Invalid checkpointer provided.", "engine": "builtin"}
```

**Minimal client**

```python
import asyncio, json, websockets

async def main():
    async with websockets.connect("ws://localhost:8000/ws") as ws:
        while True:
            msg = json.loads(await ws.recv())
            if msg["channel"] == "escalation" and msg["type"] == "raised":
                print("needs a human:", msg["payload"]["action_summary"])

asyncio.run(main())
```

---

## Error handling

| Status | Meaning |
|---|---|
| 200 | Success |
| 400 | Invalid request (unknown provider, malformed action type) |
| **401** | Missing, malformed, expired or forged token — carries `WWW-Authenticate: Bearer` |
| **403** | Authenticated, but the role lacks the permission — audited as `auth_rbac_denied` |
| 404 | Unknown incident, escalation, run or execution |
| 409 | The escalation has already been decided (also: duplicate username, self-demotion) |
| **423** | Account locked after repeated failed logins (`auth.lockout.*`) |
| **429** | Rate limited — `Retry-After` plus `X-RateLimit-Limit` / `-Remaining` |
| 422 | Request body failed validation (FastAPI/pydantic) — the `detail` field names the offending field |
| 500 | Unhandled error; logged with `sf.api unhandled API error on <path>` |

### The exact bodies

Domain errors carry a **flat string**, because the console renders `err.message`
in a toast and a nested object arrives there as raw JSON. Pydantic validation
errors are the one exception, and they keep FastAPI's standard shape:

```jsonc
// 409 — an illegal lifecycle move names the legal set
{"detail": "cannot move RESOLVED to NEW; allowed from RESOLVED: INVESTIGATING"}

// 422 — a domain refusal (unknown vocabulary, empty note)
{"detail": "unknown status 'NONSENSE'; valid: NEW, TRIAGING, AWAITING_HUMAN, INVESTIGATING, CONTAINED, FALSE_POSITIVE, RESOLVED, DISMISSED, FAILED"}
{"detail": "a note needs a body"}

// 403 — the role floor, before the row is looked up
{"detail": "role 'viewer' may not perform this action (requires analyst)"}

// 404 — the row does not exist
{"detail": "incident INC-NOPE not found"}

// 422 — request-shape validation, one entry per offending field
{"detail": [{"type": "greater_than_equal", "loc": ["query", "limit"],
             "msg": "Input should be greater than or equal to 1",
             "input": "0", "ctx": {"ge": 1}}]}
```

The dashboard surfaces any 5xx as a red `api` pill naming the route, rather than
logging to a console nobody reads during a demonstration. A 401 automatically
triggers one silent token refresh and a replay of the request; if that fails, the
sign-in gate returns with "your session expired".

## Reproducing this document

```bash
curl -s localhost:8000/openapi.json | python3 -m json.tool | head -60

TOKEN=$(curl -s -X POST localhost:8000/api/v1/auth/login \
        -H 'content-type: application/json' \
        -d '{"username":"analyst","password":"analyst123"}' \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/metrics | python3 -m json.tool

python3 -m pytest tests/test_pipeline.py -q     # route surface + frontend contract
python3 -m pytest tests/test_auth.py -q         # every claim in § Authentication
```

`/openapi.json` is the authoritative route list — FastAPI 0.116+ keeps an
included router as a single lazy entry in `app.routes`, so a route inventory
that walks `app.routes` silently misses the whole `/api/v1/auth` surface (the
test suite reads `app.openapi()["paths"]` for exactly that reason).
