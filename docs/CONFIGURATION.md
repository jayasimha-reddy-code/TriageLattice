# Configuration

The defaults come from [config/default.yaml](../config/default.yaml). Run `python triagectl.py info` to inspect the effective configuration.

---

## 1. Resolution order

Later sources win:

| # | Source | Use |
|---|---|---|
| 1 | `config/default.yaml` | Shipped defaults. Never edited on a deployed host. |
| 2 | `--config <path>` | Site overlay. Only the keys you want to change. |
| 3 | `TL_*` and legacy `SF_*` environment variables | Override keys for a deployment or a shell session. `TL_*` wins when both prefixes set the same key. |

```bash
python3 -m triagelattice --config config/site.yaml
python3 triagectl.py --config config/site.yaml info     # ← flag before the subcommand
SF_LLM__PROVIDER=groq python3 run.py --demo
```

`config/site.yaml` (overlays are deep-merged, so you list only your deltas):

```yaml
policy:
  max_blast_radius: 2
llm:
  provider: ollama
api:
  port: 9000
```

### Environment variables

Use `TL_` followed by the uppercase dotted path, with `__` in place of each dot:

| Variable | Effect |
|---|---|
| `SF_LLM__PROVIDER=groq` | `llm.provider` |
| `SF_POLICY__MAX_BLAST_RADIUS=5` | `policy.max_blast_radius` |
| `SF_SWARM__ENGINE=builtin` | `swarm.engine` |
| `SF_DEMO__DEFAULT_SPEED=1500` | `demo.default_speed` |
| `SF_AUTH__ENABLED=false` | `auth.enabled` — turns authentication off entirely |
| `SF_AUTH__ACCESS_TOKEN_MINUTES=5` | `auth.access_token_minutes` |
| `SF_SECURITY__ALLOW_EMBEDDING=false` | `security.allow_embedding` — emits `frame-ancestors 'none'` |
| `SF_SECURITY__CORS_ORIGINS='["https://console.example"]'` | `security.cors_origins` |
| `SF_DEMO__ENABLED=false` | `demo.enabled` — removes the demonstration surface |
| `SF_TELEMETRY__MODE=file` | `telemetry.mode` — `auto`, `replay`, `file` or `live` |
| `SF_TELEMETRY__FILE_PATH=C:\ProgramData\suricata\eve.json` | `telemetry.file_path` |
| `SF_TELEMETRY__AUTOSTART=true` | `telemetry.autostart` — start the configured source at boot |

Values are parsed as YAML, so `true`, `5`, `3.5` and `[a, b]` all behave as
written. This is the supported way to configure containers and the only way to
inject secrets.

**Deployment aliases.** Three keys also answer to a friendlier name, because they
are the ones an operator sets on a machine they did not build:

| Alias | Sets | Why |
|---|---|---|
| `ENABLE_DEMO_MODE=true\|false` | `demo.enabled` | The spelling §1 of the deployment guide uses; safe to put in a service wrapper or a scheduled task |
| `SF_TELEMETRY_MODE=live` | `telemetry.mode` | Same value, one separator instead of two |
| `SF_EVE_PATH=<path>` | `telemetry.file_path` | Points the tailer at Suricata's output without a config file |

When you set the same key more than once, `TL_*` wins over `SF_*`, which wins over the alias. Empty variables leave the configured value alone. Set variables in the shell or service environment using [the example](../.env.example) as a reference. The app does not load dotenv files.

### Secrets

Keys are read from the environment and **never** from a committed file:

| Provider | Accepted variables |
|---|---|
| VirusTotal | `VIRUSTOTAL_API_KEY`, `SF_VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY`, `SF_ABUSEIPDB_API_KEY` |
| AlienVault OTX | `OTX_API_KEY`, `SF_OTX_API_KEY` |
| Groq | `GROQ_API_KEY`, `SF_GROQ_API_KEY` |
| Mistral | `MISTRAL_API_KEY`, `SF_MISTRAL_API_KEY` |
| OpenAI | `OPENAI_API_KEY`, `SF_OPENAI_API_KEY` |
| TriageLattice itself | `SF_AUTH_SECRET` — the JWT signing key, when you do not want the generated `data/auth/jwt.key` |

`config/default.yaml` ships `api_keys:` and `auth.secret_key` empty. Setting a
key in YAML is possible but discouraged and logged as such; environment
variables are the supported path, and the signing key is never echoed in a log
or an API response (only a 12-hex fingerprint, in `/api/metrics`).

#### Resolution order (and the third source)

`Settings.api_key(provider)` resolves a credential in this order, and every
adapter goes through it:

1. **the session vault** — a key handed to a *running* server through the
   Settings tab (`POST /api/llm/settings`). In memory only: never written to
   `config/*.yaml`, to SQLite, to a log line, or to the audit chain, and never
   returned by any route. `key_source: "session"` says so, and the panel warns
   that it disappears when the process exits;
2. **the environment** — the table above. The right answer for a deployment,
   because it survives a restart;
3. **`intel.api_keys.<provider>`** in a config file, still honoured and still
   discouraged.

The UI can only ever disclose *presence* and *provenance*: `key_present: true`,
`key_source: "session" | "environment" | "config"`.

---

## 2. `app` — paths

| Key | Default | Notes |
|---|---|---|
| `app.name` / `app.version` | `TriageLattice` / `1.0.0` | Shown in `/api/health` |
| `app.data_dir` | `data` | Created at startup |
| `app.db_path` | `data/triagelattice.db` | SQLite |
| `app.audit_path` | `data/audit/audit_log.jsonl` | Append-only |
| `app.asset_registry` | `config/assets.yaml` | Human-owned ground truth |
| `app.mitre_map` | `config/mitre_map.yaml` | Signature → ATT&CK |

All paths are resolved relative to the repository root, not the shell's working
directory, so the app behaves identically however it is launched.

---

## 3. `profile` — hardware adaptation (NFR1)

| Key | Default | Meaning |
|---|---|---|
| `profile.override` | `auto` | `auto`, or force `CONSTRAINED` / `STANDARD` / `FULL` / `HIGH_END` |
| `profile.thresholds_gb.constrained` | `8` | Below this → CONSTRAINED |
| `profile.thresholds_gb.standard` | `14` | Below this → STANDARD |
| `profile.thresholds_gb.full` | `24` | Below this → FULL |
| `profile.thresholds_gb.high_end` | `0` | `>= 24 GB` → HIGH_END |
| `profile.telemetry_modes` | — | **Not a config key.** The profile → telemetry-source table is `HardwareProfile.telemetry_modes()` in `triagelattice/hardware.py`; the table below is the operator-facing view of it. |

| Profile | RAM | Telemetry | ML | Notes |
|---|---|---|---|---|
| CONSTRAINED | < 8 GB | replay only | **off** — alerts still flow, no ML anomalies | Smallest footprint |
| STANDARD | < 14 GB | replay, file | on | The common development target |
| FULL | < 24 GB | replay, file, live | on | Live Suricata via Docker |
| HIGH_END | ≥ 24 GB | replay, file, live | on | GNN stretch goal eligible |

The profiler also checks for a usable Docker daemon before enabling live capture:
RAM alone is not sufficient evidence that a live sensor can run. `reasons` in
`/api/system` explains the decision in words. The sandbox this project was
developed in reports CONSTRAINED (1.9 GiB, 2 cores) and therefore serves
`/api/health → profile: CONSTRAINED`.

`--profile FULL` forces a profile for testing, but the system still refuses
telemetry modes the machine cannot support — forcing a profile raises ambition,
never capability.

---

## 4. `predictive` — the detection engine

| Key | Default | Meaning |
|---|---|---|
| `window_seconds` | `300` | Rolling feature window |
| `min_alerts_for_training` | `60` | Node observations before the forest is trusted |
| `contamination` | `0.08` | Expected anomalous fraction |
| `n_estimators` | `120` | Trees |
| `random_state` | `1337` | Determinism |
| `dynamic_threshold` | `true` | Threshold follows the score distribution |
| `score_threshold_quantile` | `0.93` | Quantile used as the threshold |
| `score_threshold_min` | `0.55` | Floor, so a quiet network never self-alarms |
| `bootstrap_warmup_batches` | `2` | Batches before anomalies are emitted |

### Graph

| Key | Default | Meaning |
|---|---|---|
| `graph.edge_weight_decay` | `0.995` | Per-batch decay; ages out old flows so the graph reflects *recent* topology |
| `graph.max_nodes` | `4000` | Memory ceiling on CONSTRAINED |
| `graph.prune_isolated_after_batches` | `40` | Drop nodes with no recent activity |

### DBSCAN clustering

| Key | Default | Meaning |
|---|---|---|
| `dbscan.eps` | `0.55` | Max distance in normalised (time × topology) space |
| `dbscan.min_samples` | `2` | Minimum alerts to form a cluster |
| `dbscan.time_scale_seconds` | `90` | 1 unit of distance = 90 s of drift |
| `dbscan.topology_hops` | `3` | Graph distance saturates at 3 hops |
| `clustering.archive_below_severity` | `LOW` | Isolated low-severity noise is archived, not triaged |

**Tuning notes.** These three scales define what "one incident" means. Raising
`eps` merges nearby campaigns; raising `time_scale_seconds` lets alerts spread
further apart in time still cluster; raising `topology_hops` lets alerts on
distant hosts join if the time window is close. After any change, check
`/api/evaluation/summary → clustering` and confirm the alert-to-incident
compression is still sensible for your network.

### MITRE

| Key | Default | Meaning |
|---|---|---|
| `mitre.fallback_technique` | `T1595` | Signature with no mapping → Active Scanning, rather than no technique |

Every cluster is MITRE-mapped deterministically from Suricata signatures —
never from the LLM, so technique attribution is reproducible between runs.

---

## 5. `policy` — the PolicyGuardian

These are the *parameters* of the rules; the rules themselves are code (see
[POLICY-REFERENCE.md](POLICY-REFERENCE.md)).

| Key | Default | Meaning |
|---|---|---|
| `fail_closed` | `true` | Internal error → DENY. Do not set false. |
| `max_blast_radius` | `3` | Above this → ESCALATE; above `2 ×` → DENY |
| `max_retries` | `3` | Hard cap on the self-correction loop |
| `action_cooldown_seconds` | `120` | Window in which an identical action is treated as repetition |
| `dedupe_pending_escalations` | `true` | One human task per action+target across incidents |
| `escalation_reuse_window_seconds` | `900` | Reuse a recent decision instead of re-asking |
| `management_subnet` | `10.0.0.0/29` | The control plane, protected by R-003 |
| `protected_tags` | 6 tags | Critical-asset protection (R-004) |
| `sensitive_ports` | `22,3389,445,1433,3306,5432,5985` | R-009 scope justification |
| `always_escalate_actions` | `CONTAIN_SUBNET, ISOLATE` | R-010 human signature |
| `allowed_actions` | 9 actions | Everything else is denied by R-001 |

**Verify any change against the matrix** — the guardian's behaviour is a
contract, not a preference:

```bash
SF_POLICY__MAX_BLAST_RADIUS=2 python3 triagectl.py policy-matrix
```

Expanding `protected_tags` can only add denials; lowering `max_blast_radius` can
only add escalations; both are safe directionally. Loosening either is a
conscious decision that should be recorded in [CHANGELOG.md](../CHANGELOG.md).

---

## 6. `llm` — reasoning provider (NFR7)

Provider portability is a configuration change, nothing else. Business logic,
governance and execution do not know which provider ran.

| Key | Default | Meaning |
|---|---|---|
| `provider` | `offline` | `offline` \| `mistral` \| `openai` \| `ollama` \| `groq` \| `bedrock` |
| `fallback_chain` | `[offline]` | Tried in order on retryable failures |
| `model` | `amazon.nova-2-lite-v1:0` | Bedrock model id |
| `region` | `us-east-1` | Bedrock region |
| `temperature` | `0.2` | Low, for reproducible structured output |
| `max_tokens` | `1200` | Per call |
| `requests_per_second` | `1.0` | Sequential swarm respects ~1 req/s free tiers |
| `health_ttl_seconds` | `60` | `GET /api/llm/health` answers from this cache instead of probing the provider on every read. `0` probes per read — sensible only for a local endpoint |
| `max_retries` | `4` | Per call |
| `backoff_base_seconds` | `1.5` | Exponential: `base × 2**attempt` |
| `timeout_seconds` | `40` | Per request |

### Budget

| Key | Default | Meaning |
|---|---|---|
| `budget.enabled` | `true` | |
| `budget.limit_usd` | `12.00` | Hard ceiling (NFR2) |
| `budget.warn_at_pct` | `80` | Warning threshold |
| `budget.price_per_1k_input_usd` | `0.00006` | Cost accounting |
| `budget.price_per_1k_output_usd` | `0.00024` | Cost accounting |

Exceeding the ceiling does **not** stop the pipeline: the router degrades to the
offline reasoner and the run completes at zero cost. A budget stop that halts
triage would be a denial-of-service against the defender.

### Cost profiles

| Provider | Requires | Indicative cost | Notes |
|---|---|---|---|
| `offline` | nothing | **$0.00** | Default. Deterministic templates. Complete runs, no key, no network. |
| `mistral` | key | ~$0.10–2 / M tokens | EU-hosted, OpenAI-compatible wire format. `mistral-small-latest` is the cheap default; `mistral-large-latest` the escalation |
| `ollama` | local daemon | $0.00 | Real LLM, local. `ollama: {base_url, model}` |
| `groq` | key | Free tier | Fast; rate-limit-aware via `requests_per_second` |
| `openai` | key | per-token | Cloud (`gpt-4o`). Point `base_url` at a local server (LM Studio `:1234/v1`, vLLM `:8000/v1`) and the catalogue reclassifies it as local automatically |
| `bedrock` | AWS credentials | per-token | The reference configuration in the report |

Classification follows the **endpoint**, not the provider name: loopback or LAN
addresses are `local` (no credential required, nothing billed), public ones are
`cloud`. That is why re-pointing `openai.base_url` at LM Studio is a one-line
change with no code edit.

### Provider blocks

```yaml
llm:
  providers:
    bedrock: {profile: null, endpoint_url: null}
    mistral: {base_url: "https://api.mistral.ai/v1",      model: "mistral-small-latest"}
    groq:    {base_url: "https://api.groq.com/openai/v1", model: "llama-3.3-70b-versatile"}
    ollama:  {base_url: "http://127.0.0.1:11434/v1",      model: "llama3.1:8b"}
    openai:  {base_url: "https://api.openai.com/v1",      model: "gpt-4o"}
```

Ollama's OpenAI-compatible surface lives under `/v1`; without the suffix every
probe 404s against the daemon's native API and health reports "unreachable" on a
perfectly healthy install.

Switching at runtime (no restart, no code change):

```bash
# one call: provider, model and a session credential
curl -s -X POST localhost:8000/api/llm/settings \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"provider":"mistral","model":"mistral-large-latest","api_key":"$MISTRAL_API_KEY"}'

# the older, narrower route still works
curl -s -X POST localhost:8000/api/llm/provider \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"provider":"ollama"}'
```

---

## 7. `swarm` — engine and checkpointer

| Key | Default | Meaning |
|---|---|---|
| `engine` | `auto` | `auto` \| `langgraph` \| `builtin` |
| `max_retries` | `3` | Self-correction attempts after a DENY |
| `checkpointer` | `memory` | `memory` \| `sqlite` \| `none` — for the LangGraph interrupt |
| `checkpoint_db` | `data/checkpoints.sqlite` | Used when `checkpointer: sqlite` |

| Engine | Meaning |
|---|---|
| `auto` | LangGraph when it imports, built-in otherwise. **The default.** |
| `langgraph` | Require LangGraph; if the graph cannot be compiled the orchestrator degrades to built-in and emits `system/engine_degraded` |
| `builtin` | Pure-Python state machine — same node functions, no dependency |

Both engines run the *same* node implementations, so decisions and audit records
are identical; the engine only changes who sequences the nodes. Check
`/api/metrics → swarm.engine` to confirm which one is live — do not infer it
from the absence of an error message.

`checkpointer: sqlite` is the only option that survives a process restart
*inside LangGraph* (durable interrupt state). Cross-restart suspension does not
depend on it: the pipeline keeps its own persisted run snapshot, which works
with every checkpointer setting. The SQLite variant requires
`langgraph-checkpoint-sqlite`; without it the orchestrator logs the reason and
falls back to memory rather than failing to start.

```yaml
swarm: {engine: langgraph, checkpointer: sqlite, checkpoint_db: data/checkpoints.sqlite}
```

---

## 8. `intel` — threat intelligence (Agent 2)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `cache_ttl_hours` | `24` | SQLite TTL cache — the reason a demo does not exhaust free tiers |
| `timeout_seconds` | `8` | Per provider |
| `max_iocs_per_incident` | `6` | Bounds external calls per incident |
| `providers` | `[seed, virustotal, abuseipdb, otx]` | Tried in order; providers without keys are skipped |
| `offline_seed_path` | `data/intel_seed.json` | Local indicators |
| `api_keys.*` | `""` | Discouraged — use environment variables |

With no keys and no network, `seed` alone answers every lookup: 8 curated
indicators plus whatever is in `data/intel_seed.json` (7 more by default). An
unknown address gets a deterministic hash-derived score in the 12–70 range, so
the offline path is *plausible*, not merely non-crashing — and reproducible,
because the same address always yields the same score.

**Privacy invariant.** RFC1918, loopback, link-local and reserved addresses are
never sent to a third party. Internal topology is masked before it enters any
prompt. Enforced by test, not by convention.

---

## 8b. `integrations` — the external APIs

`intel` supplies context to triage. `integrations` adds operator-facing incident data and sends escalation webhooks. Set `TL_INTEGRATIONS__ENABLED=false` to turn off those external requests. Leave reputation API keys unset for a replay that makes no provider requests.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Master switch; off means no client is ever built |
| `timeout_seconds` | `2.0` | **The ceiling**, not merely a default. A config file may tighten it and cannot raise it — the "triage stays under five seconds" argument rests on every vendor call being bounded by two |
| `cache_ttl_seconds` | `3600` | One hour, in memory. A *miss* is cached for 60 s instead, so a vendor that is down is retried on the next pass rather than remembered as broken for an hour |
| `cache_max_entries` | `1024` | Bounded, so a scan cannot turn the cache into the leak |
| `max_ips_per_incident` | `4` | Bounds the fan-out per incident |
| `status_ttl_seconds` | `60` | How long a "Pings & API status" reading is valid |
| `ping_ip` | `1.1.1.1` | Canary address for the latency probe |
| `geolocation.enabled` | `true` | ip-api.com, no key, HTTP-only free tier |
| `reputation_providers` | `[abuseipdb, virustotal]` | Tried in order; a keyless vendor is skipped, not dialled |
| `kev.url` | the CISA feed | Known-exploited catalogue |
| `kev.timeout_seconds` | `20` | The one call that is **not** on the triage path: fetched once in the background and mirrored to disk |
| `kev.ttl_seconds` | `21600` | Six hours before a refresh is attempted |
| `kev.mirror_path` | `data/cisa_kev.json` | Read when the feed is unreachable — an air-gapped deployment still matches |
| `kev.elevate_severity` | `true` | A match raises the incident to CRITICAL |
| `webhook_url` | `""` | Or `SF_WEBHOOK_URL` / `SLACK_WEBHOOK_URL`, or paste it into the panel |

**The private-address invariant holds here too.** RFC1918, loopback, link-local
and reserved addresses are never sent to a geolocation or reputation vendor — the
record says so (`"note": "…never sent to a third party"`) and a test asserts the
transport recorded zero requests.

**Where a webhook URL and the vendor keys live.** In the session vault
(`llm/credentials.py`), for the life of the process: not in `config/*.yaml`, not
in SQLite, not in the audit chain, and never echoed by a response. The panel
publishes *presence* and the destination's **host** — the path segment of a
Slack webhook URL is the credential, so it is elided (`hooks.slack.com/…`).

---

## 9. `executor` — simulated remediation

| Key | Default | Meaning |
|---|---|---|
| `mode` | `simulated` | Only supported mode |
| `simulate_latency_ms` | `120` | Makes the simulation visibly non-instant in the UI |
| `auto_revert_after_seconds` | `0` | `0` = never auto-revert; a human decides |

`mode` is deliberately not a free string: the report scopes remediation to
simulation, so there is no code path that touches a real device.

---

## 10. `auth` — authentication and session policy

Full design in [SECURITY.md](SECURITY.md#2-authentication); these are the knobs.

| Key | Default | Meaning |
|---|---|---|
| `auth.enabled` | `true` | `false` runs every request as a synthetic `system` admin — headless evaluation and air-gapped demos only; never the default |
| `auth.algorithm` | `HS256` | `HS256` / `HS384` / `HS512`. The value here, not the token header, decides what is accepted |
| `auth.secret_key` | `""` | Empty → `SF_AUTH_SECRET`, else a generated `data/auth/jwt.key` (`chmod 600`) |
| `auth.access_token_minutes` | `15` | Access-token lifetime. Short by design: it is the revocation window |
| `auth.refresh_token_days` | `7` | Refresh-token lifetime, rotated on every use |
| `auth.refresh_rotation` | `true` | A reused refresh token revokes its entire family |
| `auth.cookie_name` | `sf_refresh` | The only cookie the app sets |
| `auth.cookie_secure` | `auto` | `auto` = `Secure` when the request arrives over HTTPS |
| `auth.cookie_samesite` | `strict` | `strict` / `lax` / `none` |
| `auth.ws_auth_timeout_seconds` | `5` | Grace period for the first `{"type":"auth"}` WebSocket envelope |
| `auth.leeway_seconds` | `10` | Clock-skew tolerance on `exp` / `nbf` |
| `auth.lockout.max_failures` | `5` | Consecutive failures before the account locks |
| `auth.lockout.lockout_seconds` | `300` | Cooling-off window (HTTP 423) |
| `auth.bootstrap.admin_password` | `admin123` | Seeded **once**; existing accounts are never overwritten |
| `auth.bootstrap.analyst_password` | `analyst123` | |
| `auth.bootstrap.viewer_password` | `demo123` | |
| `auth.bootstrap.force_password_change` | `false` | When true, the first `/me` response carries `must_change_password` |

Seeding is idempotent and deliberately non-destructive: changing
`bootstrap.admin_password` on a database that already has `admin` does **not**
reset the password (that would be a privilege-escalation foot-gun). Reset it by
logging in and calling `POST /api/v1/auth/me/password`, or — as an admin —
`PATCH /api/v1/auth/users/{username}` with a new `password` (which also clears
any lockout and revokes that user's sessions).

---

## 11. `security` — transport hardening

| Key | Default | Meaning |
|---|---|---|
| `security.security_headers` | `true` | Emit CSP, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP |
| `security.allow_embedding` | `true` | `false` → `frame-ancestors 'none'` **and** `X-Frame-Options: DENY`. The default permits the hosted preview to frame the cockpit |
| `security.hsts` | `false` | Only enable when the app terminates TLS itself |
| `security.csp` | `""` | Empty → the built-in policy in `auth/middleware.py` (see [SECURITY.md](SECURITY.md#7-browser-and-transport-hardening)) |
| `security.cors_origins` | `["*"]` | The dashboard is same-origin; pin this list for a real deployment |
| `security.rate_limit.enabled` | `true` | Per-client-IP sliding window |
| `security.rate_limit.default_per_minute` | `600` | Every API route |
| `security.rate_limit.login_per_minute` | `10` | Credential endpoints — much tighter on purpose |
| `security.rate_limit.window_seconds` | `60` | Window size |

Static assets (`/static/*`, `/favicon.ico`) are exempt from rate limiting: they
are the same bytes for everyone, and throttling them would blank the dashboard
without protecting anything.

---

## 12. `api`, `demo` and `telemetry`

| Key | Default | Meaning |
|---|---|---|
| `api.host` | `0.0.0.0` | Bind address |
| `api.port` | `8000` | |
| `api.event_buffer_size` | `500` | Events replayed to a late WebSocket subscriber, so opening the dashboard mid-run still shows history |
| `demo.enabled` | `true` | The demonstration surface: replay sources, the scenario files, the replay controls in the dashboard. Off does not delete anything — it refuses replays and hides the controls |
| `demo.autostart` | `false` | Start a replay at boot (the CLI's `--autostart`/`--scenario` set this) |
| `demo.default_scenario` | `lateral_movement` | |
| `demo.default_speed` | `25` | 25× wall-clock |
| `demo.scenarios.*` | 3 EVE JSON files | Replay datasets |

### `telemetry` — where alerts come from

This block answers one question: *what is the operator actually monitoring?* It
is independent of `demo.enabled`, so a laptop can run the same build for a
classroom replay and for a host that is really being watched.

| Key | Default | Meaning |
|---|---|---|
| `telemetry.mode` | `auto` | `auto` \| `replay` \| `file` \| `live` |
| `telemetry.file_path` | — | The file `mode: file` tails — Suricata's `eve.json`, typically |
| `telemetry.from_start` | `false` | Replay the file from byte 0 instead of tailing from the end |
| `telemetry.poll_seconds` | `0.5` | Tail poll interval |
| `telemetry.live_port` | `9001` | The TCP port `mode: live` accepts NDJSON on |
| `telemetry.autostart` | `false` | Start the configured source at boot |

| `mode` | What runs | Start it with |
|---|---|---|
| `auto` | The hardware profile decides (see §3) | Nothing |
| `replay` | A scenario file at `demo.default_speed` | `/api/demo/start`, or `--scenario` |
| `file` | A tailer on `telemetry.file_path`, forwarding every new line | `/api/demo/start` (no body), or `--source file --eve <path>` |
| `live` | A TCP listener that accepts one JSON alert per line | `/api/demo/start` (no body), or `--source live` |

`auto` means "whatever the hardware profile lists first", and every profile
lists `replay` first — so `auto` resolves to a replay, always. What the profile
actually decides is what is **permitted**: `CONSTRAINED` allows replay only,
`STANDARD` adds `file`, `FULL` and `HIGH_END` add `live` (see
`/api/system.telemetry.allowed_modes`). Reading a real log is therefore always an
explicit choice — `telemetry.mode: file` — and **an explicit mode is honoured
even when the profile would not have chosen it**, which is the point: a laptop on
a locked-down profile can still tail a real log by setting one key.

Both halves of a `file` source fail loudly rather than silently: `mode: file`
without `file_path` exits **2** at boot with the two example paths (Windows and
Linux), and pointing it at a path that does not exist raises when the source is
started, naming the key.

A `file` source ignores `demo.default_speed` entirely — it forwards what actually
appended, at the rate it appended. See `docs/OPERATIONS.md` §2b for the runbook.

---

## 13. Reference: complete default file

The authoritative text lives at `config/default.yaml` and is reproduced in the
repository; use it as the copy source for overlays. `python3 triagectl.py info`
prints the fully merged result, including which files contributed:

```bash
python3 triagectl.py info
python3 -m triagelattice --config config/site.yaml --port 9000
curl -s localhost:8000/api/config | python3 -m json.tool    # sources actually loaded
```

The `auth` and `security` blocks are part of that file; when you copy the file
to review it, remember that the **seeded passwords inside it are only used on a
fresh database** (see §10) and that `security.allow_embedding: true` exists for
the hosted preview, not for production.

**Never edit `config/default.yaml` to change behaviour.** A local edit is
invisible to everyone else and is silently lost on the next copy of the
workspace — the exact problem overlays and `SF_*` variables exist to solve.
