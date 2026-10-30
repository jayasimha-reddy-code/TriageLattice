# Changelog

The dated entries below come from the project notes included with this source snapshot.

## Unreleased

- Added GitHub issue and pull request forms, updated CI checks, and documented how to run the demo from a clean checkout.
- Updated the configuration example and replaced references to local preview scripts with checks available from the repository.
- Included the license for the vendored D3 bundle and removed developer-specific output paths from the diagram tools.
- Moved the dashboard's WebSocket token out of the request URL.
- Fixed approval pauses and reuse of saved decisions on Python 3.10.

## 1.9.0 (2026-10-04)

- Added a demo-mode switch and a configurable choice of replay, file tailing, and live telemetry. Deployments can disable the replay endpoints while keeping ingestion controls.
- Fixed dashboard behavior when replay is disabled and added tests for the telemetry mode and environment overrides.

## 1.8.0 (2026-10-04)

- Added scripts for checking route permissions, configuration keys, and documentation references.
- Declared the replay autostart and predictive batch size settings in the default config. Documented the Bedrock SDK as optional.

## 1.7.0 (2026-10-04)

- Added an analyst worklist with incident status, notes, and an event timeline. Analyst changes survive re-triage and replay.
- Added forensic Markdown export with evidence, policy decisions, and audit status. Moved the incident store to SQLite WAL mode.

## 1.6.0 (2026-10-04)

- Added optional IP geolocation, AbuseIPDB and VirusTotal reputation, CISA KEV matching, and escalation webhooks.
- Added bounded integration requests, caching, and a settings panel for viewing and testing provider status.

## 1.5.0 (2026-10-04)

- Added provider switching and credential configuration in the dashboard. Provider status reports credential availability and origin.
- Split provider health reads from the admin-only live probe. Fixed startup and provider settings behavior found during browser checks.

## 1.4.0 (2026-10-04)

- Populated the what-if form from the backend action, verdict, and severity enums. Removed retired action names.
- Added a separate authorization step that checks the current policy result and records the operator's decision.

## 1.3.0 (2026-10-03)

- Replaced the previous graph bundle with a vendored Three.js scene. Added focus controls, orbit navigation, and views for the network and attack sequence.
- Fixed canvas sizing, graph refresh, and tab visibility issues.

## 1.2.0 (2026-10-03)

- Grouped the dashboard into Operations, Attack Graph, Policy, Audit, and Settings. Added shared design tokens, inline icons, and keyboard navigation.

## 1.1.1 (2026-10-03)

- Fixed severity step-ups during replay and corrected route inventory checks for included FastAPI routers.

## 1.1.0 (2026-10-03)

- Added role-based access, password hashing, short-lived access tokens, refresh rotation, and authenticated WebSocket sessions.
- Added audit records for authentication and permission checks, along with browser hardening and rate limits.

## 1.0.0 (2026-10-03)

- Added EVE ingestion, anomaly scoring, incident grouping, triage, and policy evaluation.
- Shipped a dashboard, synthetic replays, a simulated containment executor, and a hash-chained audit log.
