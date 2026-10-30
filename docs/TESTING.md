# Testing

Run the suite from the repository root with the dependencies in [requirements.txt](../requirements.txt) installed.

```bash
python -m pytest tests/ -q
python -m pytest tests/ --collect-only -q
```

The second command lists the tests available in your environment. The suite uses synthetic replay fixtures and temporary state. Tests for optional providers and checkpoint storage depend on the packages you install.

## Where to look

| Area | Coverage |
| --- | --- |
| Telemetry and detection | [Predictive tests](../tests/test_predictive.py) cover feature windows, anomaly scoring, grouping, and technique mapping. [Pipeline tests](../tests/test_pipeline.py) drive replays through detection and triage. |
| Governance and audit | [Policy rules](../tests/test_policy_guardian.py) and [authorization](../tests/test_policy_authorize.py) cover protected targets, escalation, decision expiry, and execution. [Hardening tests](../tests/test_hardening.py) exercise the audit chain and persistence boundaries. |
| Incident lifecycle | [Lifecycle tests](../tests/test_lifecycle.py) cover status transitions, analyst notes, timeline storage, and replay updates. |
| Authentication | [Auth tests](../tests/test_auth.py) cover login, refresh rotation, lockout, roles, WebSockets, and audit events. |
| Models and integrations | [Swarm tests](../tests/test_swarm.py) cover triage, retries, approvals, and budget limits. [Provider](../tests/test_llm_engine.py) and [integration](../tests/test_integrations.py) tests cover settings, redaction, caching, and failure handling. |
| Dashboard and API | [UI contract tests](../tests/test_ui_contract.py), [enum binding tests](../tests/test_enum_binding.py), and [pipeline tests](../tests/test_pipeline.py) check markup and server wiring. [Icon tests](../tests/test_icons.py) and [graph tests](../tests/test_graph3d.py) check design tokens and graph behavior. |
| Documentation | [Documentation tests](../tests/test_docs.py) check links and compare the API index with FastAPI's OpenAPI schema. |

## Focused checks

```bash
python -m pytest tests/test_auth.py -q
python -m pytest tests/test_lifecycle.py -q
python -m pytest tests/test_pipeline.py -q -k dashboard_contract
python triagectl.py policy-matrix --verbose
python tools/route_audit.py
python tools/config_audit.py
python tools/doc_links.py
python tools/slop_audit.py
```

After a policy change, check what happens on both sides of the new rule. Include the action you expect it to stop and an action that should still proceed.

## Browser checks

Start the [local demo](../README.md#quick-start) and check the affected flow at desktop and mobile widths. Use Tab and arrow keys to navigate the main tabs, then try the relevant flow with the keyboard. Inspect the console and network panel while signing in, starting a replay, opening an incident, and switching between panels. For graph changes, check the 2D and 3D views and repeat with reduced motion enabled.

## Continuous integration

[GitHub Actions](../.github/workflows/ci.yml) runs the test suite and policy matrix on Linux and Windows across Python 3.10 through 3.13. The repository checks cover documentation references, route permissions, configuration keys, and text patterns.

To regenerate the evaluation reports, run `python triagectl.py evaluate --all --out reports`. See [Evaluation](EVALUATION.md) for the method and limits of the synthetic scenarios.
