# Security

TriageLattice authenticates dashboard and API users, checks their roles, and records security events in a tamper-evident audit log. The deployment checklist below covers settings to review before exposing the service to a shared network.

---

## 1. Scope and threat model

TriageLattice is an autonomous micro-SOC: it watches network telemetry, makes
containment decisions, and (in simulation) acts on them. The assets worth
protecting, in order:

| Asset | Why it matters | Primary control |
|---|---|---|
| Containment actions | A wrong one takes a host off the network | PolicyGuardian (deterministic, fail-closed) + human approval |
| The audit trail | It is the record of what the system decided and who approved it | SHA-256 hash chain, append-only file |
| Credentials | They gate the two above | Argon2id, 15-minute access tokens, rotating refresh cookies |
| Telemetry and reports | Operational data of the simulated estate | Role-based access control |

The threat model assumes: a curious or malicious *insider* (a viewer-role user
probing for privileges), a network attacker who can reach the HTTP surface, and
a stolen browser session. It explicitly does **not** assume a compromised
operator workstation with a live session — see §12.

Three properties of the architecture shrink the attack surface before any
authentication code runs:

1. **The executor is simulation-only.** There is no code path from any endpoint
   to a real device. The worst outcome of a compromised admin account is a
   corrupted simulation and a truthful audit record of it.
2. **The LLM is never the final authority.** Detection is deterministic/ML,
   authorisation is deterministic; the agent swarm only *proposes*.
3. **PolicyGuardian is strictly non-LLM and fail-closed.** It does not import
   `llm/`, and any exception inside it returns `DENY`.

---

## 2. Authentication

**Flow.** OAuth2 password flow against `POST /api/v1/auth/login` (JSON or
`application/x-www-form-urlencoded`), returning a short-lived access token in
the response body and a rotating refresh token in an `HttpOnly` cookie.

| Item | Value | Configured by |
|---|---|---|
| Access token lifetime | 15 minutes | `auth.access_token_minutes` |
| Access token transport | `Authorization: Bearer <jwt>` | — |
| Refresh token lifetime | 7 days | `auth.refresh_token_days` |
| Refresh transport | cookie `sf_refresh` — `HttpOnly`, `SameSite=Strict`, `Path=/api/v1/auth`, `Secure` when HTTPS | `auth.cookie_*` |
| Claims | `iss`, `aud`, `sub`, `username`, `role`, `typ`, `jti`, `iat`, `nbf`, `exp` | `auth/tokens.py` |
| Algorithm | HS256 (HS384/HS512 supported) | `auth.algorithm` |
| Clock skew tolerance | 10 s | `auth.leeway_seconds` |
| Failed logins before lockout | 5, for 300 s (HTTP **423**) | `auth.lockout.*` |

`auth/tokens.py` is a deliberately small HS256 implementation rather than a
JWT library (the deployment target is an offline lab machine with no
third-party wheels). The decisions that make it defensible:

* the accepted algorithm comes from an **allowlist**, never from the token
  header — so `alg: none` and RS256→HS256 substitution are refused;
* `typ` distinguishes access from refresh tokens, so a refresh token cannot be
  replayed as an access token;
* `iss` and `aud` are validated on every decode;
* the signature is compared with `hmac.compare_digest`;
* the signing key never appears in a log or an API response — only a 12-hex
  fingerprint (`/api/metrics` → `api.auth.key_fingerprint`).

Tokens are presented in a header, not a cookie, which is why the dashboard's
JavaScript can hold one in memory and no CSRF token is needed for API calls
(§7 and §12).

**Disabled mode.** `auth.enabled: false` makes every request run as a synthetic
`system` administrator so headless evaluation and air-gapped demos work without
credentials. It is logged loudly at startup, `/api/health.auth.enabled` reports
it, `/api/v1/auth/login` answers `authentication_disabled: true`, and the
dashboard shows the identity as `system`. It is **not** the default and not the
configuration in `config/default.yaml`.

---

## 3. Password storage

| Property | Value |
|---|---|
| Algorithm | Argon2id (RFC 9106 profile) via `argon2-cffi` |
| Parameters | `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=4`, 32-byte hash, 16-byte salt |
| Fallback | PBKDF2-HMAC-SHA256, 600 000 iterations, stored with a `pbkdf2_sha256$` prefix |
| Upgrade path | on successful login, a hash that `needs_rehash()` is transparently replaced (audited as `auth_hash_upgraded`) |
| Comparison | `hmac.compare_digest` on the derived key |

Argon2id is used when the wheel is present, which it is in
`requirements.txt`; the PBKDF2 fallback exists so the prototype still runs on a
machine where the compiler-free wheel cannot be installed. Both formats are
self-describing, so a database can hold a mix and migrates itself as people log
in.

**Password policy** (enforced by Pydantic, so a bad password is rejected with
**422** before it reaches the hasher): at least 8 characters, not on the
trivially-guessable denylist, and it must not contain the username.
The denylist is a floor, not a policy engine — `admin123` is accepted because
this is a demo whose credentials are printed in the documentation, and §14
gives the procedure for changing it.

**User enumeration.** A login against a non-existent account and a login with a
wrong password both return the same status, body shape and timing profile; the
audit trail distinguishes them (`auth_login_failed` vs a seeded-user record),
the client does not.

---

## 4. Sessions and refresh-token rotation

```
login ─► access token (15 min, memory only)
      └► refresh token  (7 d, HttpOnly cookie) ──store sha256(jti)──► sqlite
refresh ─► new access token + new refresh token, old one revoked (rotated)
reuse of a revoked refresh token ─► the whole family is revoked + audited
```

Details that matter:

* Only `sha256(jti)` is stored, so a database leak does not yield usable tokens.
* Every refresh rotates the token and links the replacement (`replaced_by`).
* Presenting a **revoked** refresh token revokes every live token in that
  family (`auth_refresh_reuse_detected`) — the standard counter to stolen-token
  shadowing.
* `POST /api/v1/auth/logout` revokes one session; `{"all": true}` revokes every
  live session for that account and **bumps the user's token version**, so
  access tokens issued before the logout stop validating.
* An explicit token in the request body takes precedence over the cookie, so
  reuse detection is reachable even when a stale cookie is still present.
* The dashboard never writes the access token to `localStorage`; a page reload
  is recovered through the refresh cookie.

---

## 5. Authorisation (RBAC)

Three hierarchical roles: `viewer` (1) < `analyst` (2) < `admin` (3).

| Permission | viewer | analyst | admin |
|---|:--:|:--:|:--:|
| `read_telemetry` | ● | ● | ● |
| `decide_escalations` | | ● | ● |
| `control_demo` | | ● | ● |
| `policy_whatif` | | ● | ● |
| `revert_execution` | | ● | ● |
| `manage_incidents` | | ● | ● |
| `manage_integrations` | | | ● |
| `switch_provider` | | | ● |
| `manage_users` | | | ● |

Enforcement is a FastAPI dependency, not a middleware afterthought:

```python
@app.get("/api/graph", dependencies=[Depends(require_role(Role.VIEWER))])
@app.post("/api/escalations/{id}/decide",
          dependencies=[Depends(require_role(Role.ANALYST))])
@app.patch("/api/incidents/{id}/status",
           dependencies=[Depends(require_role(Role.ANALYST))])
@app.get("/api/config", dependencies=[Depends(require_role(Role.ADMIN))])
```

`require_role` takes roles and only roles: `Role.at_least()` orders them
(`auth/models.py`), the dependency enforces the floor, and the `PERMISSIONS` map
is the **published** mirror of that floor — what `/api/v1/auth/me` hands the
console so it can hide a control before it 403s. One ordering, two consumers; the
permission keys are never a second, independent authority.

* Missing/invalid credentials → **401** with `WWW-Authenticate: Bearer`.
* Authenticated but insufficient → **403**, and the attempt is written to the
  audit chain as `auth_rbac_denied` with the principal, the route and the
  permission it lacked.
* The actor on a decision is **derived from the token** — `POST /api/escalations/{id}/decide`
  and `POST /api/policy/authorize` both record `decided_by: "analyst (analyst)"`
  and ignore any client-supplied value, so an approval cannot be forged in the
  audit trail. The same holds for the worklist: `PATCH /api/incidents/{id}/status`
  and `POST /api/incidents/{id}/notes` ignore `actor` / `decided_by` in the body
  and attribute the act to the session (`test_the_actor_comes_from_the_token_not_the_body`).
* A lifecycle move is a *custody* act: it is written to the hash chain
  (`incident_status_changed`) **and** to the incident's own timeline with the
  actor and the reason, and the forensic export carries the chain's state at the
  moment it was produced. The three record types a reviewer looks for are
  `incident_status_changed`, `incident_note_added` and `forensic_export`.
* The dashboard hides controls the role cannot use, but that is cosmetic:
  every one of them is enforced again server-side. A viewer who crafts the
  request gets 403 (`tests/test_auth.py::test_role_matrix`).

The endpoint-to-role map is in [API-REFERENCE.md](API-REFERENCE.md#authentication)
and the invariant it protects in [SAFETY-MODEL.md](SAFETY-MODEL.md).

### 5.1 The surface is audited, not asserted

A table in a document proves nothing; the surface has to be *checked*. Two
mechanisms do that, and they share one implementation
(`triagelattice/auth/surface.py`) so they cannot drift apart:

```bash
python3 tools/route_audit.py        # every /api route, the role it demands, exit 1 on a gap
```

The audit walks the application's own route table — descending into mounts and
into the private container FastAPI builds around an `include_router()` group,
which is where the whole `/api/v1/auth` surface lives — and reads the demanded
roles straight out of the `require_role()` closure. There is no registry to
forget to update. It fails on any of:

* an `/api` route with no role dependency at all (anonymous access);
* a mutating route that asks for less than `analyst`;
* an endpoint that is admin-only in code but missing from the documented
  admin-only set (or the reverse).

`tests/test_auth.py::test_every_endpoint_is_guarded_by_policy` asserts the same
invariants, and its twin
`test_no_mutating_route_can_be_reached_anonymously_or_as_a_viewer` *calls* every
mutating endpoint as an anonymous caller and as a viewer and demands 401 then
403. Only denial paths are exercised — both statuses are produced by the
dependency, before any handler body runs, so the test cannot start a replay,
decide an escalation or revert an execution. As of this release: **42
endpoints, 16 of them mutating and deniable, 1 public (`/api/health`), 7
admin-only, no violations.**

---

## 6. WebSocket authentication

The dashboard sends the access token in its first WebSocket message. That keeps it out of request URLs and access logs. `authenticate_ws` accepts:

1. `wss://host/ws?token=<access token>`
2. the `Sec-WebSocket-Protocol: bearer.<access token>` subprotocol
3. a first-message envelope `{"type": "auth", "token": "<access token>"}` within
   `auth.ws_auth_timeout_seconds` (default 5 s)

When none arrives — or the token is invalid, expired, or belongs to a disabled
account — the socket is closed with code **4401** and the attempt is recorded as
`auth_ws_denied`. The dashboard treats 4401 as "refresh, then reconnect", never
as "retry blindly"; other closes use exponential backoff (§8).

---

## 7. Browser and transport hardening

TriageLattice ships no CDN, no bundler and no inline script, which lets the
Content-Security-Policy stay tight:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; base-uri 'self'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; form-action 'self'; frame-ancestors *` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Strict-Transport-Security` | emitted only when `security.hsts: true` (i.e. when the app itself terminates TLS) |
| `X-Frame-Options` | `DENY` when `security.allow_embedding: false` |

### 7.1 Why the 3D view does not use an import map

`static/js/graph3d.js` imports Three.js from the vendored tree by *path*, and
`tools/vendor_three.py` rewrites the addons' `from 'three'` specifiers to
relative ones at vendoring time. The tidier-looking alternative — an import map
resolving the bare specifier `three` — is not available here: an import map must
be an inline `<script>`, and `script-src 'self'` blocks inline scripts. The
choices were to add `'unsafe-inline'` (or a hash) to the policy for a JSON block,
or to rewrite eleven pinned third-party files mechanically. The policy stays
tight and `tests/test_graph3d.py` fails if a bare specifier, an unresolvable
relative import, or a remote origin ever reappears in the vendored tree.

Two deliberate relaxations, both configurable and both explained rather than
hidden:

* **`style-src 'unsafe-inline'`** — the cockpit sets a handful of dynamic style
  *attributes* (sparkline width, matrix progress bar). Scripts remain strictly
  `'self'`, so this cannot be escalated into script execution; it is the
  standard trade-off for a no-build dashboard.
* **`frame-ancestors *`** (the default) with `security.allow_embedding: true` —
  the hosted preview renders the cockpit inside a cross-origin iframe. A real
  deployment should set `allow_embedding: false`, which emits
  `frame-ancestors 'none'` **and** `X-Frame-Options: DENY`; both branches have a
  test.

**CORS.** `security.cors_origins` defaults to `["*"]` with
`allow_credentials=False`, because the dashboard is served same-origin and the
wildcard only affects third-party callers. Bearer tokens are *not* sent by the
browser automatically, so a wildcard CORS policy does not by itself leak
anything — but a deployment that puts the API on a different origin should
still pin the list.

**Cookies.** The only cookie in the system is `sf_refresh`, scoped to
`/api/v1/auth`, `HttpOnly`, `SameSite=Strict`, and `Secure` when the request
arrives over HTTPS (or immediately when `auth.cookie_secure: true`).

---

## 8. Rate limiting and lockout

| Scope | Limit | Response when exceeded |
|---|---|---|
| Every API route, per client IP | 600 / min | **429** + `Retry-After` + `X-RateLimit-Limit` / `-Remaining` |
| `POST /api/v1/auth/login` (credential endpoints) | 10 / min | as above |
| `/static/*`, `/favicon.ico` | exempt | — |
| One account, consecutive failures | 5 | **423 Locked** for 300 s, logged as `auth_login_blocked` |

The limiter is an in-process sliding window (`auth/limiter.py`) — no Redis, no
extra service, consistent with the zero-cost constraint. The consequence, stated
plainly: the counter is **per worker process**, so a multi-worker deployment
multiplies the effective limit. That is acceptable here because the app is a
single-node lab deployment; §14 says what to change if that stops being true.

Lockout is per **account**, not per IP (an attacker cannot lock a victim out by
guessing from many addresses without also tripping the per-IP limit), and a
correct password does **not** bypass it — the lock is checked before the
password is verified, and that order is pinned by a test.

---

## 9. Audit trail and tamper evidence

Every security-relevant event is appended to the same SHA-256 hash-chained
JSONL file the rest of the system uses (`data/audit/audit_log.jsonl`):

```
record_hash = sha256( prev_hash || canonical_json(record without record_hash) )
```

The first record chains to a genesis value of zeros. Appends take an exclusive
`flock` and re-read the on-disk head, so two processes cannot fork the chain —
the classic failure mode of "verify passes but the history is broken".

Events written by the authentication and governance layers:

| Event | Raised when |
|---|---|
| `auth_user_seeded` | a bootstrap account is created |
| `auth_login_success` / `auth_login_failed` / `auth_login_blocked` | each login outcome, including lockouts |
| `auth_hash_upgraded` | a stored hash was transparently upgraded on login |
| `auth_token_refreshed` / `auth_refresh_rejected` / `auth_refresh_reuse_detected` | refresh rotation, rejection, and family revocation |
| `auth_logout` / `auth_password_changed` / `auth_password_change_failed` | session and credential lifecycle |
| `auth_user_created` / `auth_user_updated` | administrative changes |
| `auth_token_rejected` / `auth_ws_denied` / `auth_rbac_denied` | refused credentials, sockets and permissions |
| `escalation_*`, `action_applied`, `action_reverted` | governance overrides and simulated response |

Verification is available three ways, all of them the same code path:

```bash
python3 triagectl.py audit-verify              # CLI
curl  /api/audit/verify                          # API → {valid, checked, total, head}
# dashboard → Audit chain panel → "Tamper demo"
```

`audit-verify --tamper` mutates a historical `DENY` into an `APPROVE` **in
memory**, re-verifies, and reports where the chain breaks — the demo of
tamper-evidence that a reader can reproduce in one command:

```
tamper simulation (flip a historical DENY to APPROVE):
  valid          False   ← correctly detected
  broken_at_seq  1
```

The audit file is append-only by convention: the application never rewrites it,
`make audit-tamper` restores the original bytes, and a chain that fails
verification is surfaced as `pill-audit → CHAIN BROKEN` in the cockpit header
rather than buried in a log.

---

## 10. Defence in depth and failure modes

| Failure | Behaviour | Where |
|---|---|---|
| PolicyGuardian raises | `DENY`, fail-closed, `fail_closed_triggered: true` | `governance/` |
| LLM provider unreachable | built-in deterministic engine, run continues, event logged | `swarm/orchestrator.py` |
| LangGraph recursion/limits | degrades to the built-in engine and **retries the run** | `swarm/orchestrator.py` |
| JWT malformed/expired/forged | 401, `auth_token_rejected` audited | `auth/deps.py` |
| Token valid, role insufficient | 403, `auth_rbac_denied` audited | `auth/deps.py` |
| Refresh token replayed | family revoked, user must log in again | `auth/service.py` |
| Audit file unreadable | `/api/audit/verify` reports `valid: false`; the header shows the break | `audit.py` |
| Executor asked to act on a real host | refused — simulation-only by construction | `executor/` |
| Authorisation requested for an action the policy does not gate | `409`; nothing is executed and nothing is appended to the chain | `app.py::policy_authorize` |
| Authorisation requested with a stale verdict on screen | re-evaluated first; the *fresh* verdict is what the chain records | `app.py::policy_authorize` |
| A gated action is authorised without a human | the executor refuses it itself (`authorised()`), and the refusal is recorded | `governance/executor.py` |

The dashboard never decides authorisation, the swarm never decides it, and the
LLM never decides anything binding: the only component that authorises an action
is the deterministic rule engine, and the only actor that can approve a
dangerous action is a human.

---

## 11. Secrets and key management

Signing-key resolution order:

1. `auth.secret_key` in configuration (not recommended outside tests)
2. the environment variable **`SF_AUTH_SECRET`** (recommended for CI/deployments)
3. otherwise a generated key at `data/auth/jwt.key` — 32 random bytes,
   `chmod 600`, created on first boot and reused afterwards

Rules and facts:

* No secret is ever committed: `config/default.yaml` ships `secret_key: ""`.
* Provider API keys are resolved by `Settings.api_key()`: **session vault →
  environment → config file (discouraged)**. `SF_VIRUSTOTAL_API_KEY`,
  `SF_ABUSEIPDB_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `OPENAI_API_KEY` and
  friends; the offline default needs none.
* The key fingerprint (12 hex of `sha256(key)`) is exposed for verification, the
  key itself is not, and tokens signed with a rotated key fail closed.
* `data/auth/jwt.key` is as sensitive as the database: exclude both from
  backups you share, and rotate by deleting the file (every session is
  invalidated — which is the point).

### 11.1 The LLM credential a running server holds

The Settings tab can hand a provider key to a live process. That is a real
credential with real authority, so its handling is specified rather than
implied:

| Property | How |
|---|---|
| Stored in memory only | `llm/credentials.py::CredentialVault`; never written to `config/*.yaml`, SQLite, or a log line |
| Never returned | `catalogue()` and `POST /api/llm/settings` publish `key_present` (bool) and `key_source` (`session` \| `environment` \| `config`) and nothing else |
| Never audited | the `llm_settings_changed` record carries `credential_stored: true` and the provenance word; the material never reaches the chain, which is a plain text file anyone with the data dir can read |
| Dropped on exit | it is process memory; the panel says so (`restart_note`) rather than letting an operator assume it persisted |
| Erasable | `{"forget_key": true}` or `"api_key": ""` — an empty value is a forget, not a credential |
| Admin-only | `POST /api/llm/settings` and `POST /api/llm/test` are in the audited `ADMIN_ONLY` set; a viewer gets `403` from the API, not just a disabled button |
| In transit | the process cannot enforce TLS from the inside. **Deploy behind HTTPS** if a key will be pasted into the form; the route is not the place to pretend otherwise |

Two consequences of that design are deliberate:

* **A read route must not send the credential.** `GET /api/llm/health` answers
  from a 60-second cache precisely because an uncached read made an
  authenticated outbound request per dashboard refresh — reachable by any
  authenticated viewer, including the read-only `demo` account. The live probe
  is admin-only, measured and audited.
* **The probe endpoint comes from configuration, never from the request.** The
  body can name a provider and a model string; it cannot name a URL, so an admin
  token is not an SSRF primitive against the LAN.

What the probe does disclose is proportionate: an operator learns that a provider
is unreachable and why (`HTTP 401 — the endpoint rejected the credential`,
`ConnectError: …`). That is a diagnostic, not a secret, and it is recorded as
`llm_probe` in the chain with `outbound` and `endpoint`.

---

### 11.2 The webhook URL and the reputation keys a running server holds

The integration credentials follow the LLM credential's rule exactly, because
they are the same kind of thing: a Slack webhook URL **is** a bearer credential
(anyone holding it can post into the channel), and an AbuseIPDB or VirusTotal key
spends a quota in the deployment's name.

| Property | How it is held |
|---|---|
| Stored in memory only | `llm/credentials.py::CredentialVault`; written by `POST /api/integrations/settings`, never to `config/*.yaml`, SQLite, a log line or the audit chain |
| Never echoed | `GET /api/integrations/status` publishes `configured`, `kind` and the **host** (`hooks.slack.com/…`). The path segment — the secret — is elided; the panel says why |
| Never audited | the chain records `integrations_settings_changed` with the *names* of the fields that changed, and `webhook_tested` with the delivery result. The URL and the keys themselves are absent; asserted by searching the chain, not by trusting the shape |
| Erased explicitly | an empty string erases (`webhook_url: ""`, `abuseipdb_api_key: ""`), and the panel offers *Forget* |
| Destination fixed | the test-webhook route posts to the configured URL only; there is no request field that can point it at another host |

Outbound geolocation and reputation traffic is bounded and privacy-preserving:
addresses classified as private or non-routable are never sent anywhere, and the
per-incident fan-out is capped (`integrations.max_ips_per_incident`, default 4).

## 12. Known limitations and residual risk

Stated plainly, because a security document that only lists strengths is
marketing.

| Limitation | Impact | Mitigation / upgrade path |
|---|---|---|
| JWT implementation is hand-rolled | A subtle bug would be a full auth bypass | Single algorithm allowlist, 46 auth tests including `alg: none`, signature truncation and payload-swap cases; swap in `pyjwt`/`python-jose` behind `auth/tokens.py` when a dependency budget allows |
| No MFA, no SSO | Password compromise = account compromise | Out of scope for a BTech prototype; the role model localises the blast radius |
| Password denylist is short | `admin123` is accepted | Seeded demo credentials only; `force_password_change` exists; enumerate your own policy for real use |
| Access tokens cannot be revoked individually | A stolen access token is usable for ≤15 min | Token-version bump on logout-all and on password change; keep the TTL short |
| Rate limiting is per process | Multi-worker deployments multiply limits | Pin to one worker, or move `SlidingWindowLimiter` behind Redis |
| `style-src 'unsafe-inline'` | Style injection via a hypothetical HTML-injection bug | No user-controlled HTML is rendered — every value passes through `esc()` in `format.js` |
| Wildcard CORS by default | Any origin may *call* the API with a token it already holds | Bearer tokens are never auto-sent; set `cors_origins` for real deployments |
| `allow_embedding: true` by default | The dashboard can be framed | Flip to `false` for a deployment; the strict branch is tested |
| `auth.enabled: false` exists | One config edit removes all authentication | Logged at startup, reported by `/api/health`, absent from the default config |
| Tokens traverse the browser's memory | A compromised operator workstation owns the session | Out of scope: physical/endpoint security is the customer's responsibility |

---

## 13. Verification

Everything claimed above is reproducible in about two minutes on the same
offline machine:

```bash
cd triagelattice
pip install -r requirements.txt argon2-cffi python-multipart   # last two are optional extras
python3 -m pytest tests/test_auth.py -q       # 48 tests: authn, RBAC, WS, audit, headers
python3 tools/route_audit.py                  # every route → role; exit 1 on an unguarded one
python -m pytest tests/ -q
python3 triagectl.py policy-matrix          # 49/49 deterministic verdicts
python3 triagectl.py audit-verify --tamper  # chain valid → tamper detected at seq 1
```

What `tests/test_auth.py` covers, by group: seeded roles and credential
handling; no credential material in any API response; login (cookie flags,
wrong password, enumeration parity, form encoding, 400/415/422 shapes, lockout,
disabled accounts); access-token signature/claims/lifetime, `alg: none`,
truncated signature, payload swap, expired and cross-type tokens; refresh
rotation, reuse detection and logout-all; a 23-route × 3-role permission matrix;
anonymous 401s with a still-public health endpoint; `decided_by` attribution
derived from the token; security headers and both framing modes; the login rate
limit; every auth event present in a **valid** hash chain; the
authentication-disabled mode; and the full-surface pair described in § 5.1 —
every endpoint's guard read off the route objects, then exercised as an
anonymous caller and as a viewer.

---

## 14. Secure deployment checklist

Before this goes anywhere near a real network:

- [ ] Change `auth.bootstrap.*` passwords and delete the ones you do not need.
- [ ] Set `auth.secret_key` **or** `SF_AUTH_SECRET`; do not ship a generated key
      between hosts, and restrict `data/auth/jwt.key` to the service account.
- [ ] `security.allow_embedding: false` (emits `frame-ancestors 'none'` and
      `X-Frame-Options: DENY`).
- [ ] `security.cors_origins: ["https://your-console.example"]` — never `["*"]`
      in front of a public API.
- [ ] `security.hsts: true` **only** if the app terminates TLS itself.
- [ ] Terminate TLS in front of uvicorn; `auth.cookie_secure: true`.
- [ ] Keep the executor in `simulated` mode — the alternative does not exist in
      this codebase, and that is deliberate.
- [ ] Ship `data/audit/audit_log.jsonl` to write-once storage; verify the chain
      on a schedule, not on demand.
- [ ] Run behind a reverse proxy that enforces its own rate limit; keep the
      in-process limiter as the second layer.
- [ ] Re-read §12 and decide which residual risks you are accepting.

---

*See also:* [API-REFERENCE.md](API-REFERENCE.md) (auth endpoints and errors) ·
[CONFIGURATION.md](CONFIGURATION.md) (every `auth`/`security` key) ·
[OPERATIONS.md](OPERATIONS.md) (rotating keys, adding users, troubleshooting
401/403/423/429/4401) · [SAFETY-MODEL.md](SAFETY-MODEL.md) (why the system
cannot act dangerously even when compromised) · [TESTING.md](TESTING.md) (how
these properties are tested).
