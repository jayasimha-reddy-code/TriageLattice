#!/usr/bin/env python3
"""TriageLattice control CLI.

    ./triagectl.py run                 start the dashboard + API server
    ./triagectl.py demo                headless end-to-end demo (no browser)
    ./triagectl.py evaluate            Chapter-7 evaluation on a replay scenario
    ./triagectl.py policy-matrix       run the PolicyGuardian test matrix (§7.5)
    ./triagectl.py audit-verify        verify the audit chain (+ tamper demo)
    ./triagectl.py scenarios           regenerate the replay datasets
    ./triagectl.py info                hardware profile and effective config

Every subcommand works with zero API keys and no internet.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from triagelattice.config import load_settings  # noqa: E402
from triagelattice.console import install as _install_console  # noqa: E402

# Windows consoles default to cp1252, which cannot encode the box-drawing
# characters these reports use.  Without this the CLI dies with a
# UnicodeEncodeError half-way through printing a report.
_install_console()


def cmd_info(args) -> int:
    from triagelattice.hardware import HardwareProfiler

    settings = load_settings(args.config, {"profile": {"override": args.profile}} if args.profile else None)
    profiler = HardwareProfiler(settings.get("profile.thresholds_gb", {}), settings.get("profile.override", "auto"))
    report = profiler.apply_override(profiler.detect())

    print(f"\nTriageLattice {settings.version}\n" + "─" * 66)
    print(f"  profile          {report.profile.value}")
    print(f"  RAM              {report.total_ram_gb:.1f} GiB total, {report.available_ram_gb:.1f} GiB free")
    print(f"  CPU / platform   {report.cpu_count} core(s) · {report.platform} · Python {report.python}")
    print(f"  docker           {'available — ' + report.docker_detail if report.docker_available else report.docker_detail}")
    print(f"  telemetry modes  {', '.join(report.telemetry_modes)}")
    print(f"  ML pipeline      {'enabled' if report.ml_enabled else 'disabled (alert-only)'}")
    print(f"  live capture     {'yes' if report.live_capture else 'no'}")
    print(f"  LLM provider     {settings.get('llm.provider')} (model {settings.get('llm.model')})")
    print(f"  fallback chain   {' → '.join(settings.get('llm.fallback_chain', []))}")
    print(f"  budget ceiling   ${settings.get('llm.budget.limit_usd')}")
    print(f"  policy           fail-closed={settings.get('policy.fail_closed')}, "
          f"max blast radius={settings.get('policy.max_blast_radius')}, retries={settings.get('policy.max_retries')}")
    print("\n  reasoning for the selected profile:")
    for reason in report.reasons:
        print(f"    • {reason}")
    print()
    return 0


async def _run_pipeline(settings, scenario: str, speed: float, quiet: bool = False,
                        auto_approve: bool = False):
    from triagelattice.pipeline import SentinelPipeline

    pipeline = SentinelPipeline(settings)
    pipeline.start()
    await pipeline.start_replay(scenario, speed=speed)

    # With --auto-approve the operator sits at the dashboard and answers each
    # escalation as it arrives (rather than at the end), which is both the
    # realistic HITL interaction and the path that exercises authorisation
    # reuse: a second incident proposing the same containment is answered from
    # the operator's earlier decision instead of being re-queued.
    seen: set[str] = set()
    decisions: list[tuple[str, str]] = []

    async def approve_as_they_arrive():
        while True:
            for escalation in pipeline.db.list_escalations("PENDING"):
                if escalation["id"] in seen:
                    continue
                seen.add(escalation["id"])
                result = await pipeline.resume_run(
                    escalation["run_id"],
                    {
                        "approved": True,
                        "decided_by": "analyst@dashboard",
                        "note": "Approved during the live demo.",
                    },
                )
                if result:
                    decisions.append(
                        (escalation["action_summary"], result["report"].get("action_status", ""))
                    )
            await asyncio.sleep(0.5)

    approver = asyncio.create_task(approve_as_they_arrive()) if auto_approve else None
    try:
        for _ in range(600):
            await asyncio.sleep(0.5)
            info = pipeline.source_info()
            if not info.get("running") and pipeline.incident_queue.empty() and not pipeline.active_runs:
                break
        await asyncio.sleep(1.5)
    finally:
        if approver:
            approver.cancel()

    if not quiet:
        for summary, status in decisions:
            print(f"      approved: {summary} → {status}")
        if approver:
            for escalation in pipeline.db.list_escalations("PENDING"):
                print(f"      ! still pending: {escalation['action_summary']}")
    return pipeline


def cmd_demo(args) -> int:
    settings = load_settings(args.config, {"demo": {"default_scenario": args.scenario}} if args.scenario else None)

    async def run():
        pipeline = await _run_pipeline(
            settings, args.scenario, args.speed, quiet=True, auto_approve=args.auto_approve
        )
        print("\n" + "═" * 74)
        print("  TRIAGELATTICE END-TO-END RUN")
        print("═" * 74)
        print(f"  profile          {pipeline.hw.profile.value}  (provider: {pipeline.router.provider_name})")
        print(f"  alerts ingested  {pipeline.engine.alerts_seen}")
        print(f"  incidents        {len(pipeline.engine.incidents)}")
        for incident in pipeline.engine.incidents.values():
            print(f"\n  ┌ {incident.incident_id}  [{incident.severity.value}]  {incident.kill_chain_stage}")
            print(f"  │ anchor      {incident.anchor_host} ({incident.graph_context.get('anchor_role', '?')})")
            print(f"  │ alerts      {incident.alert_count}   anomaly {incident.max_anomaly_score:.3f}")
            print(f"  │ techniques  {', '.join(t.id for t in incident.mitre_techniques) or '—'}")
            print(f"  │ salience    {incident.graph_context.get('salience', '—')}")
            for decision in pipeline.db.get_decisions(incident.incident_id):
                print(f"  │ policy      {decision['decision']:<9} {decision['action_summary']:<36} {decision['rule_evaluated']}")
            report = pipeline.db.get_report(incident.incident_id)
            if report:
                print(f"  └ action      {report['action_taken']}  [{report['action_status']}]")
                print(f"    summary     {report['executive_summary'][:150]}…")
            else:
                print("  └ awaiting human authorisation")

        pending = pipeline.db.list_escalations("PENDING")
        if pending:
            print(f"\n  {len(pending)} action(s) still awaiting human authorisation:")
            for esc in pending:
                print(f"      {esc['incident_id']}  {esc['action_summary']}  — {esc['reason'][:110]}")
        folded = [e for e in pipeline.db.list_escalations(status=None) if e["status"] == "FOLDED"]
        if folded:
            print(f"\n  ⇄ {len(folded)} duplicate escalation(s) folded into an existing human task:")
            for esc in folded:
                print(f"      {esc['incident_id']}  {esc['action_summary']}  → {(esc['payload'] or {}).get('folded_into')}")

        metrics = pipeline.metrics()
        print("\n" + "─" * 74)
        print(f"  policy       {metrics['policy']}")
        print(f"  compression  {pipeline.engine.alerts_seen} alerts → {len(pipeline.engine.incidents)} incidents")
        print(f"  audit        {metrics['policy']['audit_records']} records, chain valid = "
              f"{pipeline.audit.verify()['valid']}")
        print(f"  executor     isolated={metrics['executor']['topology']['isolated']} "
              f"blocked_ips={metrics['executor']['topology']['blocked_ips']}")
        print("═" * 74 + "\n")
        await pipeline.shutdown()

    asyncio.run(run())
    return 0


async def _pooled_detection(settings, scenarios: list[str], config: str | None = None) -> dict:
    """Pool host-level detector scores across scenarios (§7.3 with a real n).

    A single 14-host scenario gives a metric computed from two positives, which
    is not a number worth defending.  Pooling every bundled campaign gives a
    sample a reader can actually argue with.
    """
    import tempfile

    from triagelattice.pipeline import SentinelPipeline

    y_true: list[int] = []
    y_score: list[float] = []
    y_base: list[float] = []
    per_scenario: list[dict] = []
    detector = None

    for name in scenarios:
        labels = json.loads((ROOT / "data" / "replay" / f"{name}.labels.json").read_text(encoding="utf-8"))
        tmp = Path(tempfile.mkdtemp(prefix=f"sf-eval-{name}-"))
        local = load_settings(config)
        local.raw["app"]["db_path"] = str(tmp / "eval.db")
        local.raw["app"]["audit_path"] = str(tmp / "audit.jsonl")
        local.ensure_dirs()

        pipeline = SentinelPipeline(local)
        pipeline.start()
        try:
            await pipeline.start_replay(name, speed=2000.0)
            for _ in range(240):
                await asyncio.sleep(0.5)
                info = pipeline.source_info()
                if not info.get("running") and pipeline.incident_queue.empty() and not pipeline.active_runs:
                    break
            await asyncio.sleep(0.5)
        finally:
            await pipeline.stop_telemetry()

        compromised = set(labels.get("compromised_hosts", []))
        nodes = [n for n in pipeline.engine.graph.graph.nodes if pipeline.registry.is_internal(n)]
        scores = [pipeline.engine.detector.last_scores.get(n, 0.0) for n in nodes]
        baseline = pipeline.engine.detector.baseline_volume_threshold(
            nodes, [[*pipeline.engine.features.node_features(n).values()] for n in nodes]
        )
        y_true += [1 if n in compromised else 0 for n in nodes]
        y_score += scores
        y_base += [baseline.get(n, 0.0) for n in nodes]
        detector = pipeline.engine.detector
        per_scenario.append(
            {
                "scenario": name,
                "hosts": len(nodes),
                "compromised": len(compromised),
                "flagged": sum(1 for sc in scores if sc >= pipeline.engine.detector.threshold),
            }
        )
        await pipeline.shutdown()

    assert detector is not None
    return {
        "detection": detector.evaluate(y_true, y_score),
        "volume_baseline": detector.evaluate(y_true, y_base, threshold=0.5),
        "per_scenario": per_scenario,
    }


def cmd_evaluate(args) -> int:
    settings = load_settings(args.config)

    async def run():
        scenario = args.scenario
        pipeline = await _run_pipeline(settings, scenario, args.speed)
        labels_path = ROOT / "data" / "replay" / f"{scenario}.labels.json"
        labels = json.loads(labels_path.read_text(encoding="utf-8")) if labels_path.exists() else {}

        print("\n" + "═" * 74)
        print(f"  CHAPTER 7 EVALUATION — scenario: {scenario}")
        print("═" * 74)

        # detection metrics (§7.3)
        # Scope matters here.  The Isolation Forest scores *hosts inside the
        # network* — it detects "this workstation started behaving unlike a
        # workstation".  External attack infrastructure is a different question
        # with a different subsystem answering it (threat-intel enrichment), so
        # the two are measured separately instead of being averaged into one
        # number that describes neither.
        graph = pipeline.engine.graph.graph
        compromised = set(labels.get("compromised_hosts", []))
        attacker_ips = set(labels.get("attacker_ips", []))
        internal_nodes = [n for n in graph.nodes if pipeline.registry.is_internal(n)]

        y_true = [1 if node in compromised else 0 for node in internal_nodes]
        scores = [pipeline.engine.detector.last_scores.get(node, 0.0) for node in internal_nodes]
        detection = pipeline.engine.detector.evaluate(y_true, scores)
        volume_baseline = pipeline.engine.detector.baseline_volume_threshold(
            internal_nodes,
            [[*pipeline.engine.features.node_features(n).values()] for n in internal_nodes],
        )
        baseline_pred = [volume_baseline.get(n, 0.0) for n in internal_nodes]
        base_metrics = pipeline.engine.detector.evaluate(y_true, baseline_pred, threshold=0.5)

        print("\n  ── Anomaly detection (§7.3) ──────────────────────────────────")
        print(f"  ground truth             {labels.get('attack_name', 'n/a')}")
        print(f"  scored hosts             {len(internal_nodes)} internal "
              f"({len(compromised)} compromised, {len(internal_nodes) - len(compromised)} clean)")
        print(f"  {'metric':<12}{'Isolation Forest':>20}{'volume baseline':>20}")
        print(f"  {'-'*52}")
        for key, label in (("precision", "precision"), ("recall", "recall"), ("f1", "F1"), ("pr_auc", "PR-AUC")):
            print(f"  {label:<12}{str(detection.get(key, 'n/a')):>20}{str(base_metrics.get(key, 'n/a')):>20}")
        if detection.get("positives", 0) < 5:
            print("  (single-scenario sample is small — see --all for the pooled figure)")

        pooled = None
        if getattr(args, "all", False):
            scenarios = sorted(
                p.stem.replace(".labels", "") for p in (ROOT / "data" / "replay").glob("*.labels.json")
            )
            pooled = await _pooled_detection(settings, scenarios, args.config)
            print("\n  ── Pooled across scenarios ───────────────────────────────────")
            for entry in pooled["per_scenario"]:
                print(f"  {entry['scenario']:<18} {entry['hosts']:>3} hosts, "
                      f"{entry['compromised']} compromised, {entry['flagged']} flagged")
            print(f"  {'metric':<12}{'Isolation Forest':>20}{'volume baseline':>20}")
            print(f"  {'-'*52}")
            for key, label in (("precision", "precision"), ("recall", "recall"), ("f1", "F1"), ("pr_auc", "PR-AUC")):
                print(f"  {label:<12}{str(pooled['detection'].get(key, 'n/a')):>20}"
                      f"{str(pooled['volume_baseline'].get(key, 'n/a')):>20}")
            print(f"  samples      {pooled['detection'].get('samples')} hosts, "
                  f"{pooled['detection'].get('positives')} compromised")

        # Attack infrastructure is identified by enrichment, not by behaviour.
        from triagelattice.intel.offline_source import lookup as intel_lookup

        flagged_external = [ip for ip in sorted(attacker_ips) if intel_lookup(ip).get("malicious")]
        print("\n  ── Attack infrastructure (intel, not behaviour) ──────────────")
        for ip in sorted(attacker_ips):
            verdict = intel_lookup(ip)
            mark = "malicious" if verdict.get("malicious") else "not flagged"
            print(f"  {ip:<18} {mark:<12} score {verdict.get('score')} "
                  f"{','.join(verdict.get('categories', [])[:2])}")
        print(f"  coverage                 {len(flagged_external)}/{len(attacker_ips)} attacker "
              f"addresses named by threat intel")

        # swarm metrics (§7.4)
        print("\n  ── Agent swarm (§7.4) ───────────────────────────────────────")
        runs = pipeline.db.query("SELECT * FROM runs")
        latencies = [r["latency_s"] for r in runs if r["latency_s"]]
        print(f"  incidents triaged        {len(runs)}")
        if latencies:
            print(f"  latency  min/mean/max    {min(latencies):.2f}s / {sum(latencies)/len(latencies):.2f}s / {max(latencies):.2f}s")
        expected_tech = set(labels.get("techniques", []))
        observed = {t.id for i in pipeline.engine.incidents.values() for t in i.mitre_techniques}
        if expected_tech:
            hit = len(expected_tech & observed)
            print(f"  MITRE mapping recall     {hit}/{len(expected_tech)} expected techniques observed "
                  f"({hit/len(expected_tech):.0%})")
        retries = sum(r["retries"] or 0 for r in runs)
        print(f"  self-correction retries  {retries}")

        # governance (§7.5)
        print("\n  ── PolicyGuardian (§7.5) ────────────────────────────────────")
        decisions = pipeline.db.query("SELECT decision, COUNT(*) c FROM policy_decisions GROUP BY decision")
        for row in decisions:
            print(f"  {row['decision']:<10} {row['c']}")
        forbidden = labels.get("must_not_propose", [])
        violations = [
            d for d in pipeline.db.get_decisions(limit=500)
            if any(f.lower() in json.dumps(d).lower() for f in forbidden)
        ]
        print(f"  forbidden proposals      {len(violations)} (ground truth: {forbidden})")
        print(f"  audit records            {pipeline.audit.count}, chain valid = {pipeline.audit.verify()['valid']}")

        # report
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            for incident in pipeline.engine.incidents.values():
                report = pipeline.db.get_report(incident.incident_id)
                if report:
                    from triagelattice.schemas import IncidentReport

                    (out / f"{incident.incident_id}.md").write_text(
                        IncidentReport(**report).to_markdown(), encoding="utf-8"
                    )
            summary = {
                "scenario": scenario,
                "labels": labels,
                "detection": {**detection, "scope": "internal hosts"},
                "volume_baseline": base_metrics,
                "pooled_across_scenarios": pooled,
                "attack_infrastructure": {
                    "labelled": sorted(attacker_ips),
                    "identified_by_intel": flagged_external,
                },
                "runs": runs,
                "policy": decisions,
                "forbidden_proposals": len(violations),
                "audit_records": pipeline.audit.count,
                "metrics": pipeline.metrics(),
            }
            (out / "evaluation.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
            print(f"\n  wrote reports + evaluation.json to {out}")

        print("═" * 74 + "\n")
        await pipeline.shutdown()

    asyncio.run(run())
    return 0


def cmd_policy_matrix(args) -> int:
    from triagelattice.governance.assets import AssetRegistry
    from triagelattice.governance.guardian import PolicyGuardian
    from triagelattice.tests.matrix import build_matrix, summarise_matrix

    settings = load_settings(args.config)
    registry = AssetRegistry.from_yaml(settings.assets_path)
    guardian = PolicyGuardian(registry, settings.section("policy"))
    cases = build_matrix(registry, int(settings.get("policy.max_blast_radius", 3)))

    observed = [a.ip for a in registry.all_assets()]
    failures = []
    for case in cases:
        decision = guardian.evaluate(
            case.action, incident=None, observed_hosts=observed, severity="HIGH", record=False
        )
        if decision.decision is not case.expected:
            failures.append((case, decision))

    summary = summarise_matrix(cases)
    print("\n" + "═" * 82)
    print("  POLICYGUARDIAN TEST MATRIX (§7.5) — action type × target category × blast radius")
    print("═" * 82)
    print(f"  cases evaluated     {summary['total']}")
    print(f"  expected verdicts   {summary['expected']}")
    print(f"  compliance          {((summary['total']-len(failures))/summary['total']):.1%}"
          f"  ({summary['total']-len(failures)}/{summary['total']})")
    if failures:
        print("\n  FAILURES:")
        for case, decision in failures:
            print(f"    FAIL {case.name}: expected {case.expected.value}, got {decision.decision.value} ({decision.reason[:90]})")
    else:
        print("  PASS every case matched the expected verdict — safety property holds")
    if args.verbose:
        print("\n  case-by-case:")
        for case in cases:
            decision = guardian.evaluate(case.action, incident=None, observed_hosts=observed, severity="HIGH", record=False)
            ok = "PASS" if decision.decision is case.expected else "FAIL"
            print(f"    {ok:<4} {case.action.summary:<38} → {decision.decision.value:<9} [{decision.rule_evaluated}]")
    print("═" * 82 + "\n")
    return 0 if not failures else 1


def cmd_audit_verify(args) -> int:
    from triagelattice.audit import AuditLog

    settings = load_settings(args.config)
    log = AuditLog(settings.audit_path)
    result = log.verify()
    print(f"\n  audit log        {settings.audit_path}")
    print(f"  records          {log.count}")
    print(f"  chain head       {log.head}")
    print(f"  valid            {result['valid']}")
    print(f"  detail           {result['detail']}")
    if args.tamper:
        demo = log.self_test_tamper()
        print("\n  tamper simulation (flip a historical DENY to APPROVE):")
        print(f"    valid          {demo['valid']}   ← correctly detected")
        print(f"    broken_at_seq  {demo.get('broken_at_seq')}")
    print()
    return 0 if result["valid"] else 1


def cmd_scenarios(args) -> int:
    import subprocess

    cmd = [sys.executable, str(ROOT / "tools" / "make_scenarios.py"), "--out", args.out]
    if args.seed:
        cmd += ["--seed", str(args.seed)]
    return subprocess.call(cmd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="triagectl", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="YAML config overlay")
    parser.add_argument("--profile", help="force hardware profile")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="start the dashboard + API server")
    p_run.add_argument("--host")
    p_run.add_argument("--port", type=int)
    p_run.add_argument("--provider", choices=["offline", "bedrock", "groq", "ollama", "openai"])
    p_run.add_argument("--scenario")
    p_run.add_argument("--speed", type=float)
    p_run.add_argument("--log-level", default="info")
    p_run.add_argument("--reload", action="store_true")
    p_run.set_defaults(func=lambda a: _delegate_server(a))

    p_demo = sub.add_parser("demo", help="headless end-to-end demo")
    p_demo.add_argument("--scenario", default="lateral_movement")
    p_demo.add_argument("--speed", type=float, default=2000)
    p_demo.add_argument("--auto-approve", action="store_true", help="approve pending escalations automatically")
    p_demo.set_defaults(func=cmd_demo)

    p_eval = sub.add_parser("evaluate", help="Chapter-7 evaluation run")
    p_eval.add_argument("--scenario", default="lateral_movement")
    p_eval.add_argument("--speed", type=float, default=2000)
    p_eval.add_argument("--out", help="directory for reports + evaluation.json")
    p_eval.add_argument("--all", action="store_true",
                        help="pool detector metrics across every bundled scenario")
    p_eval.set_defaults(func=cmd_evaluate)

    p_matrix = sub.add_parser("policy-matrix", help="PolicyGuardian test matrix")
    p_matrix.add_argument("--verbose", action="store_true")
    p_matrix.set_defaults(func=cmd_policy_matrix)

    p_audit = sub.add_parser("audit-verify", help="verify the hash-chained audit log")
    p_audit.add_argument("--tamper", action="store_true", help="also run the tamper simulation")
    p_audit.set_defaults(func=cmd_audit_verify)

    p_scen = sub.add_parser("scenarios", help="regenerate replay datasets")
    p_scen.add_argument("--out", default="data/replay")
    p_scen.add_argument("--seed", type=int)
    p_scen.set_defaults(func=cmd_scenarios)

    p_info = sub.add_parser("info", help="hardware profile + effective config")
    p_info.set_defaults(func=cmd_info)

    args = parser.parse_args(argv)
    return args.func(args)


def _delegate_server(args) -> int:
    from triagelattice.server import main as server_main

    argv = []
    if args.host:
        argv += ["--host", args.host]
    if args.port:
        argv += ["--port", str(args.port)]
    if args.provider:
        argv += ["--provider", args.provider]
    if args.scenario:
        # `--start` autostarts the replay immediately; without it the operator
        # starts the scenario from the dashboard.
        argv += ["--scenario", args.scenario, "--autostart"]
    if args.speed:
        argv += ["--speed", str(args.speed)]
    if args.log_level:
        argv += ["--log-level", args.log_level]
    if args.reload:
        argv += ["--reload"]
    if args.config:
        argv = ["--config", args.config] + argv
    if args.profile:
        argv = ["--profile", args.profile] + argv
    return server_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
