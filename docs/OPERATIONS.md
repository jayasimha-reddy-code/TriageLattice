# Operations

Use this guide to start the server, inspect its state, and diagnose common failures. The bundled replay runs without API keys. Live integrations need network access.

---

## 1. Install

```bash
cd TriageLattice
python3 -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Use Python 3.10 or later. The install includes LangGraph. If LangGraph is unavailable, the app uses its built-in triage runner. Authentication uses Argon2id when `argon2-cffi` is available and PBKDF2-HMAC-SHA256 otherwise.

Verify the install without starting a server:

```bash
python3 triagectl.py info         # profile, effective config, provider chain
python -m pytest tests/ -q
python3 -m pytest tests/test_auth.py -q   # just the authentication suite (~35 s)
```

---

## 2. Running

### The dashboard (normal use)

```bash
python -m triagelattice --host 127.0.0.1 --port 8000 \
        --scenario lateral_movement --speed 150 --autostart
```

Open <http://localhost:8000>. `--autostart` begins the replay immediately;
without `--scenario` nothing is ingested unless you press **Start** in the UI or
call `POST /api/demo/start`.

### Watching a real host instead of a replay

Same build, one configuration change. Nothing in the repository is edited, and
the demo surface stays in the tree — it is switched off rather than removed.

```bash
# 1. demo off, ingest a real Suricata log (Linux)
python3 -m triagelattice --port 8000 --no-demo \
        --source file --eve /var/log/suricata/eve.json --autostart

# 2. the same, with a site file (keeps the flag with the machine, not the shell)
python3 -m triagelattice --config config/site.yaml
```

```powershell
# Windows, PowerShell — the spelling a Task Scheduler entry uses
$env:ENABLE_DEMO_MODE = "false"
$env:SF_TELEMETRY_MODE = "file"
$env:SF_EVE_PATH = "C:\ProgramData\suricata\eve.json"
python -m triagelattice --port 8000 --autostart
```

`config/site.yaml` for the same arrangement:

```yaml
demo:
  enabled: false          # no replay surface, no scenario files in the UI
telemetry:
  mode: file              # an explicit mode always beats the hardware profile
  file_path: /var/log/suricata/eve.json
  poll_seconds: 0.5
  autostart: true
```

What changes when the flag is off, in full:

| Surface | With demo on | With demo off |
|---|---|---|
| `POST /api/demo/start` with a scenario | replays it | **`409`**, with the sentence in [API-REFERENCE.md](API-REFERENCE.md) |
| `POST /api/demo/start` with `{}` | replays the default scenario | starts the configured source (file/live) |
| `GET /api/scenarios` | the three datasets | `{"demo_enabled": false, "scenarios": []}`, still `200` |
| Dashboard replay deck | scenario picker, speed, play/pause/stop/reset | greyed out, replaced by a mode pill reading `telemetry: file` |
| `pause` / `resume` / `stop` | ingestion control | **unchanged** — a platform must always be able to stop ingesting |
| `/api/system`, `/api/metrics`, incidents, policy, audit | unchanged | unchanged |

**Two operational consequences worth internalising.** First, `telemetry.mode` is
the switch that decides what is watched, and `demo.enabled` only decides whether
a *replay* is permitted — a machine with demo off and `mode: replay` will boot,
serve the API, and ingest nothing, which is a legitimate "watch nothing until I
say so" configuration and not a failure. Second, **suricata has to be writing
that file before the tailer can be useful**; the tailer does not start Suricata
and does not validate the file's format beyond JSON per line (see §6).

Per-host integration — Suricata configuration for the interface you are
watching, Sysmon/auditd/OSQuery collectors, elevated privileges, and the
recommendation to keep remediation simulated — is covered in
[SAFETY-MODEL.md](SAFETY-MODEL.md) and §6 below.

### Signing in

The first boot seeds the following accounts. Sign in before using protected routes or the dashboard.

| User | Password | Role |
|---|---|---|
| `admin` | `admin123` | full control, including users and provider switching |
| `analyst` | `analyst123` | triage, escalation decisions, demo control |
| `demo` | `demo123` | read-only |

Get a token for the `curl` examples in §5:

```bash
TOKEN=$(curl -s -X POST localhost:8000/api/v1/auth/login \
        -H 'content-type: application/json' \
        -d '{"username":"analyst","password":"analyst123"}' \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/metrics | head -c 200
```

Access tokens last 15 minutes; the browser refreshes them silently from an
`HttpOnly` cookie. Long-running scripts should log in again rather than hold a
token for hours. Passwords are changed with `POST /api/v1/auth/me/password`,
and key rotation, lockouts and 401/403 handling are in §6. The full design is in
[SECURITY.md](SECURITY.md).

### Headless (servers, CI, quick checks)

```bash
python3 triagectl.py demo --scenario ransomware --speed 1500
python3 triagectl.py demo --auto-approve      # answers escalations itself
python3 triagectl.py evaluate --all --out reports
```

### Make targets

| Target | Does |
|---|---|
| `make install` | Virtualenv + dependencies |
| `make run` | Dashboard on `0.0.0.0:8000` |
| `make demo` | Headless end-to-end demo |
| `make evaluate` | Evaluation run, writes `reports/` |
| `make test` | Full test suite |
| `make matrix` | The 49-case PolicyGuardian matrix |
| `make audit` / `make audit-tamper` | Verify the chain; verify + tamper demo |
| `make scenarios` | Regenerate the replay datasets |
| `make info` | Hardware profile + effective config |
| `make clean` | Remove caches and `__pycache__` |
| `make clean-state` | Remove `data/` and `reports/` — **destroys the audit log** |

---

## 3. Health and monitoring

`/api/health` is public on purpose — a load balancer has to be able to ask
whether the process is alive without holding a credential. Everything else needs
a token (`$TOKEN` from §2).

```bash
curl -s localhost:8000/api/health   | python3 -m json.tool
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/metrics | python3 -m json.tool
python3 triagectl.py audit-verify
```

| Check | Healthy | Investigate if |
|---|---|---|
| `status` | `ok` | anything else |
| `audit_valid` | `true` | **Any** false value requires attention |
| `auth.enabled` / `auth.login_required` | `true` | `false` means the process is running unauthenticated |
| `auth.algorithm` | `HS256` | Anything else means the config changed |
| `api.auth.key_fingerprint` (in `/api/metrics`) | stable across restarts | It changed: the signing key was regenerated, and every session was invalidated |
| `api.auth.users` | the accounts you created | A user you did not create |
| `profile` | the profile you expect | A machine change altered it (e.g. lost Docker) |
| `llm_is_real_model` | matches your intent | `false` during an "LLM" demo is accurate, not broken |
| `pipeline.queue_depth` | ~0 | Growing = incidents waiting for triage; check escalations |
| `pipeline.runs_awaiting_human` | > 0 during a demo | The HITL feature working |
| `pipeline.runs_failed` | `0` | Any growth is a bug |
| `swarm.engine_degraded` | `false` | `true` = LangGraph failed; see §6 |
| `policy.fail_closed_events` | `0` | Any growth means a rule raised |
| `llm.budget.exceeded` | `false` | `true` = running on the offline reasoner |
| `agents.source.running` | `true` while monitoring | `false` with `mode: file` means the tailer died or was never started |
| `agents.swarm.queue_depth` | ~0 | Climbing towards `queue_capacity` = triage behind detection (the bounded queue is the swarm's input) |
| `agents.bus.dropped` | `0` | **Any growth means a dashboard subscriber was too slow to keep up** |
| `agents.swarm.retries` | `0` | Growth without incidents = the provider is being retried (429s) |

The dashboard itself shows two pills: `llm` (provider, and whether it is a real
model) and `api` (green, or red with the failing route — so a 500 during a demo
is visible rather than buried in a console).

---

## 4. What the process writes

| Path | Written by | Safe to delete? |
|---|---|---|
| `data/triagelattice.db` | Incidents, runs, decisions, escalations, reports, trace, intel cache — **and the `users` / `refresh_tokens` tables** | Yes, but you lose history *and every account* |
| `data/audit/audit_log.jsonl` | Append-only hash chain | **Never** — it is the evidence |
| `data/auth/jwt.key` | Generated JWT signing key (32 random bytes, `chmod 600`) when neither `auth.secret_key` nor `SF_AUTH_SECRET` is set | Yes — but deleting it invalidates every issued token and signs everyone out |
| `data/audit/audit_log.jsonl.lock` | Append lock | Yes, only while stopped |
| `data/checkpoints.sqlite` | LangGraph (only if `swarm.checkpointer: sqlite`) | Yes — suspension state also lives in the DB |
| `data/replay/*.eve.json` | Scenario generator | Yes; `make scenarios` regenerates them |
| `data/intel_seed.json` | Shipped seed indicators | Yes, but enrichment gets duller |
| `reports/*.json`, `reports/*.md` | `evaluate`, `demo` | Yes |

`data/` and `reports/` are runtime state. A clean deployment is
`make clean-state && make scenarios`.

---

## 5. Common operations

### Start a replay on a running server

```bash
curl -s -X POST localhost:8000/api/demo/start \
     -H "Authorization: Bearer $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"scenario":"ransomware","speed":150}'
```

Speed reference: `25` = demo pace (a 15-minute campaign in ~35 s), `150` =
lively, `1500` = compressed, for tests and evaluation runs.

### Start (or stop) a real-log tail on a running server

```bash
curl -s -X POST localhost:8000/api/demo/start \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{}'
curl -s -X POST localhost:8000/api/demo/stop -H "Authorization: Bearer $TOKEN"
```

An empty body means "start whichever source `telemetry.mode` names", so the same
button starts a replay, a file tail or a live listener. The response tells you
which: `{"started": true, "mode": "file", "scenario": null, "source": {...}}`.

**`telemetry.mode` is read at boot, not per request.** Changing it — replay to
file, file to live — is a restart, because the source kind is decided once and a
half-switched ingestion pipeline would be a worse answer than a two-second
outage:

```bash
# stop, edit config/site.yaml (telemetry.mode), start again
python3 -m triagelattice --config config/site.yaml
```

`pause` and `resume` **are** live, and are the right tool for "stop reading the
log for ten minutes without losing detector state":

```bash
curl -s -X POST localhost:8000/api/demo/pause  -H "Authorization: Bearer $TOKEN"
curl -s -X POST localhost:8000/api/demo/resume -H "Authorization: Bearer $TOKEN"
```

Paused means the ingestion worker stops asking the source for batches; the file
tailer keeps reading, buffering what arrives in memory, so a long pause costs
memory proportional to the log volume and buys a burst on resume — minutes, not
hours, is the honest guidance. Watch `agents.source.running` (still `true`) and
`agents.ingestion.batches` (frozen) to confirm what is happening.

### Answer a human-in-the-loop question

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
     localhost:8000/api/escalations?status=PENDING | python3 -m json.tool
curl -s -X POST localhost:8000/api/escalations/<id>/decide \
     -H "Authorization: Bearer $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"approved":true,"note":"Confirmed beaconing."}'
```

Approving applies the action **to the simulated topology** and completes the
report. Rejecting leaves the network untouched and records why. The `decided_by`
field is taken from the token, not from the request body — an approval cannot be
attributed to somebody else.

### Manage accounts

```bash
# who am I, and what am I allowed to do?
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/v1/auth/me | python3 -m json.tool

# add an analyst (admin only)
curl -s -X POST localhost:8000/api/v1/auth/users \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"username":"priya","password":"Tier2Pass!42","role":"analyst","full_name":"Priya S."}'

# change your own password (needs the current one)
curl -s -X POST localhost:8000/api/v1/auth/me/password \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"current_password":"demo123","new_password":"Tier2Pass!43"}'

# disable an account without deleting it (admin only; sessions are revoked with it)
curl -s -X PATCH localhost:8000/api/v1/auth/users/demo \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"is_active":false}'

# promote somebody, or force a password change at next login
curl -s -X PATCH localhost:8000/api/v1/auth/users/priya \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"role":"analyst","must_change_password":true}'
```

Passwords must be at least 8 characters, must not be on the trivially-guessable
list, and must not contain the username.

### Sign everyone out / rotate the signing key

```bash
curl -s -X POST localhost:8000/api/v1/auth/logout -H "Authorization: Bearer $TOKEN" \
     -H 'content-type: application/json' -d '{"all":true}'   # revokes every session + all live tokens

rm data/auth/jwt.key        # rotate the signing key: every issued token dies with it
```

Both are deliberate, documented ways to invalidate access. Deleting `jwt.key`
means the next start generates a new one — an auth event in the audit chain, so
the change is visible rather than silent.

### Run without authentication (headless / air-gapped only)

```bash
SF_AUTH__ENABLED=false python3 triagectl.py demo --scenario lateral_movement --speed 1500
```

Every request then runs as a synthetic `system` administrator over the API, and
routes marked `require_role(Role.ADMIN)` skip their role check (the read-only
guard is bypassed too, by design: with authentication off there is nobody to
authorise). Use it for evaluation runs and offline benchmarks, never on a shared
machine. The startup log says so loudly, and `/api/health.auth.enabled` reports
it.

### Pause without losing state

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" localhost:8000/api/demo/pause
curl -s -X POST -H "Authorization: Bearer $TOKEN" localhost:8000/api/demo/resume
```

Useful mid-demo when a question needs a moment's thought. Ingestion pauses;
nothing is dropped.

### Switch reasoning provider live

```bash
curl -s -X POST localhost:8000/api/llm/provider \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'content-type: application/json' -d '{"provider":"ollama"}'
```

The portability demonstration. Nothing else changes — the audit trail records
the same decisions made by the same deterministic rules. Switching the provider
is an `admin` action: it changes what the whole swarm reasons with.

### Hand a credential to a running server (Settings tab)

The narrower `POST /api/llm/provider` takes a provider name and nothing else. To
switch *and* supply the key for a cloud provider in one call:

```bash
curl -s -X POST localhost:8000/api/llm/settings \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'content-type: application/json' \
     -d '{"provider":"mistral","model":"mistral-large-latest","api_key":"'"$MISTRAL_API_KEY"'"}'
```

The key goes to the in-memory `CredentialVault` — not to `config/*.yaml`, not to
SQLite, not to the audit chain, and never back out in a response. It is lost when
the process exits; the environment variable is the durable path. Erase it with
`{"provider":"mistral","forget_key":true}`.

### Prove the audit trail is tamper-evident

```bash
python3 triagectl.py audit-verify --tamper
```

Expect `chain VALID` for the real log and `tamper detected at seq=N` for the
mutated copy. The self-test asserts the mutation actually changed bytes before
claiming success; a demonstration that cannot fail is not a demonstration.

### Back up

```bash
tar czf triagelattice-$(date +%F).tgz data/ reports/ config/
```

The database and the audit log are the two things to keep.

---

## 6. Troubleshooting

### Every request suddenly answers `401 Unauthorized`

The access token expired (15 minutes) or the server restarted with a new signing
key. This is the system working: check `auth` in `/api/health`, then log in
again. In the browser the cockpit refreshes silently; if it does not, the
refresh cookie is gone (new browser profile, cookie cleared, or
`auth.cookie_secure` set while testing over plain HTTP).

```bash
curl -s localhost:8000/api/health | python3 -m json.tool | grep -A4 '"auth"'
curl -s localhost:8000/api/v1/auth/me -H "Authorization: Bearer $TOKEN"
```

### `403 Forbidden` on an action that used to work

The role changed, or the same code is now running as a different user. The
response body names the permission you lack, and the attempt is in the audit
chain as `auth_rbac_denied` with the route and the principal:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/config   # admin only
curl -s localhost:8000/api/v1/auth/me | python3 -c \
  'import json,sys; d=json.load(sys.stdin); print(d["role"], d["permissions"])'
```

### `423 Locked`

Five consecutive failed logins locked the account for 300 s
(`auth.lockout.max_failures` / `auth.lockout.lockout_seconds`). Wait it out, or
have an admin reset the password, which clears the lock and revokes that user's
sessions in one step:

```bash
curl -s -X PATCH localhost:8000/api/v1/auth/users/priya \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"password":"Tier2Pass!44"}'
```

A *correct* password does not bypass an active lock — that is intentional, and
the order (check lock, then verify password) is pinned by a test.

### `429 Too Many Requests` while loading the dashboard

The per-IP limiter fired: 600 requests/minute generally, 10/minute on
`/api/v1/auth/login`. Static assets are exempt, so a page that loads but then
throttles means something is polling in a loop. The response carries
`Retry-After`.

### The WebSocket disconnects with close code 4401

The socket failed authentication: no token, an expired token, or a disabled
account. The dashboard treats 4401 as "refresh the session, then reconnect"
and shows the sequence in the `ws` pill. If it persists, the access token is
stale in a long-lived browser tab — reload, or sign in again.

### The audit chain reports `valid: false`

Something wrote a byte into `data/audit/audit_log.jsonl` outside the app. The
verifier names the first bad sequence number:

```bash
python3 triagectl.py audit-verify         # prints broken_at_seq
head -n <seq> data/audit/audit_log.jsonl > /tmp/chain.jsonl   # quarantine the tail
```

Keep the bytes — a broken chain is evidence of a real problem, not a file to
tidy up. `make audit-tamper` demonstrates detection on purpose (it restores the
original bytes afterwards).

### "I forgot the seeded password"

Seeds never overwrite an existing account, by design. Reset through the API as
an admin, or re-create the database (which destroys incident history too):

```bash
rm data/triagelattice.db*      # accounts are re-seeded on next start
```

### `system/engine_degraded` appears, or `swarm.engine_degraded: true`

LangGraph failed to compile or execute, and the orchestrator fell back to the
built-in engine. **This is a degraded-but-correct state**: the same node
functions run, decisions and audit records are identical. The reason is
recorded in `swarm.engine_degraded_reason` and printed in the log.

A `GraphRecursionError` here used to be a *bug*, not an environment fault, and
it is worth recognising if it ever returns: the self-correction counter was
advanced only by the built-in runner, so on the LangGraph engine a
PolicyGuardian `DENY` looped `verdict → policy_gate → verdict` until the
recursion limit tripped, the engine degraded, and the incident was triaged a
**second** time on the built-in engine (observed: 32 s wall-clock, `retries=1`,
where 3 s / `retries=0` is normal). Patch **1.1.1** moved the counter into the
`verdict` node, which is the node LangGraph re-enters, and both engines now run
exactly 1 initial proposal + `max_retries` self-corrections + the
`safe_fallback` MONITOR.

The degradation path is still there, and still correct, for genuine library
faults: the orchestrator catches any failure, logs
`swarm engine degraded to builtin: <reason>`, re-runs the incident on the
built-in engine, and the run completes with a correct verdict. But if you see a
recursion error specifically, do not raise `swarm.max_retries` to silence it —
that only moves the ceiling. Check `engine_degraded_reason` and the trace for a
node that keeps re-entering, and confirm you are on 1.1.1 or later.

To confirm whether LangGraph is healthy:

```bash
python3 -c "import langgraph; print(langgraph.__version__)"
curl -s localhost:8000/api/metrics | python3 -c "import json,sys;print(json.load(sys.stdin)['swarm'])"
```

To force the built-in engine and remove the variable:

```bash
SF_SWARM__ENGINE=builtin python3 run.py --demo
```

**Background:** an earlier build always passed
`AsyncSqliteSaver.from_conn_string(...)` straight into `compile()`. That helper
is an `@asynccontextmanager` — it returns a context manager, not a saver — so
compilation raised `TypeError: Invalid checkpointer provided`. The checkpointer
is now validated by type before use, and the SQLite saver is entered explicitly
in `astart()`. A contributing cause was a missing `swarm:` section in
`config/default.yaml`, which made the checkpointer option default to `auto` and
forced the SQLite path on every host.

### `409` on **Start**, and the replay controls are greyed out

Demo mode is off — which is the correct state on a host that is really being
monitored. The replay deck greys itself out and the mode pill reads the source
that is actually configured. Check what the process thinks it is doing:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/system \
  | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['demo'], d['telemetry'])"
```

To give a demo again, re-enable it (`ENABLE_DEMO_MODE=true`, `demo.enabled:
true`, or drop `--no-demo`) and restart. Do **not** re-enable it on a monitoring
host just to clear the error — start the file source instead (empty-body
`/api/demo/start`), or accept that nothing is being watched.

### The tailer starts, but no alerts ever arrive

Work down this list; each step is one command.

| Check | Command | Reading |
|---|---|---|
| Is the source running? | `curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/metrics` → `agents.source` | `running: false` with `mode: file` = it was never started, or it exited |
| Is the file growing? | `ls -l /var/log/suricata/eve.json` twice, or `tail -f` | A file that is not growing is a Suricata problem, not a TriageLattice one |
| Are lines valid JSON? | `tail -n 3 /var/log/suricata/eve.json \| python3 -m json.tool` | One JSON object per line. Suricata writes this; a hand-written log may not |
| Is it the right `event_type`? | `grep -c '"event_type": "alert"' <file>` | Only `alert` records become alerts; flow and DNS records are parsed and counted as **ignored**, not as errors |
| Is the path the process resolved what you think? | `/api/metrics` → `pipeline` counters, then `source.path` in `POST /api/demo/start` | A stale copy of the workspace is the classic cause: the file is real, but the server is not in the directory you think |
| Permissions | `sudo -u <the user the service runs as> head -1 <file>` | Reading `/var/log/suricata/eve.json` usually needs group membership or elevation |
| Log rotation | `ls -l /var/log/suricata/` | The tailer follows the path it was given; after a rotation to `eve.json.1` and a fresh `eve.json`, restart the source |

The counters that distinguish the cases live in one place:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/metrics \
  | python3 -c "import json,sys; a=json.load(sys.stdin)['agents']['ingestion']; print(a)"
```

`alerts: 0` with `batches > 0` means lines are arriving and being classified as
non-alert records. `parse_errors > 0` means the file is not one JSON object per
line. `agents.swarm.queue_depth` rising means ingestion is fine and triage is
behind; `agents.ingestion.parse_errors` rising means the opposite — the file is
not one JSON object per line.

### The dashboard is empty

1. `curl -s localhost:8000/api/health` — is the server up?
2. Has telemetry started? `curl -s localhost:8000/api/metrics | grep -o '"batches":[0-9]*'`
3. Start it: `POST /api/demo/start` or press **Start** in the UI.
4. If the graph is empty but batches are flowing, check the `api` pill — the
   dashboard reports 5xx failures in the header rather than silently.

### Everything escalates

Expected on a small network. The scenario is designed to produce destructive
proposals (isolating the production database, containing the whole subnet);
those *must* be refused or escalated. Confirm the refusals are correct:

```bash
python3 triagectl.py policy-matrix            # 49/49 expected
curl -s localhost:8000/api/decisions | python3 -m json.tool | head -40
```

### Runs succeed but no LLM cost is recorded

`provider: offline` is in use. That is the shipped default and requires no key.
Set `SF_LLM__PROVIDER=groq` (plus `GROQ_API_KEY`) or switch to Ollama for a real
model.

### Budget exceeded mid-run

The router degrades to the offline reasoner; runs keep completing. Raise
`llm.budget.limit_usd` or switch to a free/local provider. Budget exhaustion is
recorded per run in `cost_usd`, so the evaluation is not overstated.

### "database is locked" / slow runs

SQLite with concurrent writers. Use `swarm.checkpointer: memory` (the default)
and avoid running `evaluate` against the same database as a live dashboard
session. Two processes sharing the **audit log** are fine — appends take an OS
lock and re-read the true disk head, which is exactly why concurrent writers
cannot fork the chain.

### Port already in use

The launcher checks the port **before** printing its banner, so this is now a
clear one-liner rather than a successful-looking startup followed by a crash:

```
TriageLattice cannot start: 0.0.0.0:8000 is already in use.
```

Find the process and either stop it or use another port:

```bash
ss -ltnp | grep :8000                 # Linux/macOS
netstat -ano | findstr :8000          # Windows
python3 -m triagelattice --port 8010
```

### Windows notes

* Activate the venv with `.\.venv\Scripts\Activate.ps1`.
* `fcntl` does not exist on Windows. The audit module detects this and falls
  back to an atomic create/rename lock file; the chain is verified by the
  Windows-simulation test, which has been exercised with `fcntl` disabled.
* Run commands from the project root so relative `data/` paths resolve as
  documented. All shipped paths are repository-relative, so this is the only
  habit required.
* If you copy the workspace rather than using git, re-run
  `python -m pip install -r requirements.txt` after copying — the venv holds absolute
  paths and will not survive the move.

---

## 7. Performance expectations

Measured in the CONSTRAINED profile sandbox (1.9 GiB RAM, 2 cores):

| Metric | Value |
|---|---|
| Incident → proposed mitigation (p50 / p95) | **4.99 s / 4.997 s** (target < 60 s) |
| Full test suite | Runtime depends on the hardware, installed optional packages, and replay workload. |
| 49-case policy matrix | < 1 s |
| Replay at `speed 1500` | 201 events in well under a second |
| Cost with `provider: offline` | **$0.00** |
| Database after a demo run | a few hundred KB |

---

## 8. Shutdown and restart

`Ctrl-C`. On SIGINT the app stops telemetry, closes the LangGraph checkpointer
cleanly, flushes the audit log, and closes the database. A run suspended at a
human gate is persisted and reappears after restart:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:8000/api/escalations?status=PENDING
```

Re-run the same command you started with and the pending question is still
there, answerable — suspension is durable state, not process memory.

One caveat that surprises people: a **new access token is needed after a
restart** if the signing key was regenerated with the process (only when
neither `auth.secret_key` nor `SF_AUTH_SECRET` is set *and* `data/auth/jwt.key`
was deleted). The pending escalation survives; your session does not.
