# TriageLattice

[![CI](https://github.com/jayasimha-reddy-code/TriageLattice/actions/workflows/ci.yml/badge.svg)](https://github.com/jayasimha-reddy-code/TriageLattice/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

TriageLattice turns Suricata EVE alerts into incidents an analyst can investigate. It groups alerts using network topology and anomaly scores, builds a triage report, and checks proposed containment against policy. Analysts can review pending approvals and see the outcome in a hash-chained audit log. Containment changes a simulated network.

## Quick start

Use Python 3.10 or later. The demo works without API keys. You need access to PyPI or a package mirror to install dependencies.

```bash
git clone https://github.com/jayasimha-reddy-code/TriageLattice.git
cd TriageLattice
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
TL_INTEGRATIONS__ENABLED=false python run.py --demo --source replay --host 127.0.0.1
```

On Windows, run the clone and directory commands above, then use PowerShell.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:TL_INTEGRATIONS__ENABLED = "false"
.\.venv\Scripts\python.exe run.py --demo --source replay --host 127.0.0.1
```

Open <http://127.0.0.1:8000> and choose **One-click demo login**. The server starts the bundled `lateral_movement` replay. To start the replay yourself, run `python -m triagelattice --source replay --host 127.0.0.1` and use the controls in the dashboard header.

The repository ships demo credentials. Before exposing the server to another machine, follow the [deployment checklist](docs/SECURITY.md#14-secure-deployment-checklist).

## Follow an incident

1. Open an incident from the Operations tab. Its record ties the alert evidence to the triage verdict.
2. Open **Decision trace** to see how the system reached that verdict. When a proposal needs approval, open **Governance & policy** and review the proposed action, target, and rule before deciding.
3. In **Audit trail**, select **Verify** to check the ledger. Use the incident timeline to find analyst notes and status changes.

The [demo walkthrough](docs/DEMO-SCRIPT.md) also covers headless replay, the policy matrix, and audit verification.

## Architecture

| Stage | Responsibility |
| --- | --- |
| Telemetry | Replay a bundled scenario or ingest Suricata EVE records. |
| Detection | Build a host graph, score anomalies with Isolation Forest, and use DBSCAN to group alerts. |
| Triage | Correlate evidence and produce a verdict with the built-in offline reasoner or a configured model. |
| Policy | Check action scope, protected assets, and blast radius. Route escalations to an analyst. |
| Execution and storage | Apply allowed actions to the simulated topology. Store incident history in SQLite and record decisions in a JSONL audit ledger. |

FastAPI serves the API and dashboard. The dashboard uses plain JavaScript and includes local copies of [D3](triagelattice/static/vendor/d3.LICENSE) and [Three.js](triagelattice/static/vendor/three/LICENSE).

## Configuration and operations

- [Configuration](docs/CONFIGURATION.md) lists defaults, site overlays, environment variables, and provider options.
- [Operations](docs/OPERATIONS.md) covers live telemetry, accounts, state files, and troubleshooting.
- [API reference](docs/API-REFERENCE.md) covers request formats, permissions, and WebSocket events.
- [Safety model](docs/SAFETY-MODEL.md) explains what the policy checks and where the simulation stops.

See the [documentation index](docs/README.md) for the design, feature reference, and evaluation.

## Checks

```bash
python -m pytest tests/ -q
python triagectl.py policy-matrix
python tools/doc_links.py
```

Run `python triagectl.py evaluate --all --out reports` to score the bundled scenarios. The [evaluation notes](docs/EVALUATION.md) describe the fixtures and the limits of those measurements.

See [Contributing](CONTRIBUTING.md) for the full CI check list and [Security](SECURITY.md) for private reporting. The project uses the [MIT License](LICENSE).
