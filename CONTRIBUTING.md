# Contributing

Start with the [local setup](README.md#quick-start). The tests use bundled replay data and temporary state, so you can run them without API keys or a Suricata installation.

## Where to make changes

| Area | Location |
| --- | --- |
| EVE ingestion and replay | [triagelattice/telemetry](triagelattice/telemetry) |
| Detection and grouping | [triagelattice/predictive](triagelattice/predictive) |
| Triage and provider adapters | [triagelattice/swarm](triagelattice/swarm) and [triagelattice/llm](triagelattice/llm) |
| Approval and simulated containment | [triagelattice/governance](triagelattice/governance) |
| Dashboard | [triagelattice/static](triagelattice/static) |
| Replay generator and verification scripts | [tools](tools) |

Keep decisions in the policy engine. Derive rule inputs from telemetry and the asset registry, and deny or escalate when required information is missing. The executor applies actions to the in-memory topology. Preserve append-only audit records, including records from a chain that fails verification. See the [safety model](docs/SAFETY-MODEL.md) and [rule reference](docs/POLICY-REFERENCE.md).

## Verify a change

```bash
python -m pytest tests/ -q
python triagectl.py policy-matrix
python tools/route_audit.py
python tools/config_audit.py
python tools/doc_links.py
python tools/slop_audit.py
```

Add a regression test when you fix behavior. For a policy change, include a case that reaches the new rule and another that shows where it should leave the verdict alone. Document changes to configuration in [Configuration](docs/CONFIGURATION.md) and update the [API reference](docs/API-REFERENCE.md) when routes or payloads change.

The dashboard loads ES modules and vendored libraries from the server. For dashboard changes, check the affected flow in a browser at desktop and mobile widths. Include screenshots if they help reviewers see the change.

## Open a pull request

Describe the problem, the change, and the commands you ran. Call out any change to an approval rule, the role required for a route, or a configuration default. Link a related issue if one exists. Keep sample telemetry synthetic and remove credentials and sensitive incident data from reports.

For vulnerability reports, follow the [security policy](SECURITY.md). For community expectations, see the [code of conduct](CODE_OF_CONDUCT.md).
