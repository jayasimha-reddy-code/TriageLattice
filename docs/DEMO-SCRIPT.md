# Demo walkthrough

Use the bundled `lateral_movement` replay to follow an incident from ingestion to an analyst's decision. Run the demo with the offline reasoner and external integrations disabled, as in the [quick start](../README.md#quick-start).

## Start a replay

From a checkout with dependencies installed, run these commands in the activated virtual environment.

```bash
python triagectl.py info
python triagectl.py policy-matrix
python -m triagelattice --source replay --host 127.0.0.1
```

Open <http://127.0.0.1:8000>. Choose **One-click demo login** for the demo administrator, or sign in as `analyst` with the demo password `analyst123` to use the worklist without admin settings. Select `lateral_movement` in the header and start playback.

## Review the evidence

1. In **Operations**, select an incident after the first batches arrive. Check its affected hosts, related techniques, and triage verdict.
2. Read **Decision trace** to see the inputs and outputs of the triage steps. The policy decision records the rule that allowed, denied, or escalated a proposal.
3. If a containment request needs approval, open **Governance & policy** and inspect the target and blast radius. Choose **Approve** or **Deny** and record why. Approval applies the action to the simulated network. You can inspect the resulting change on the network graph.
4. Open **Audit trail** and use **Verify** to check the ledger. You can run the same check from the command line after a replay.

## Run without the dashboard

```bash
python triagectl.py demo --scenario lateral_movement
python triagectl.py audit-verify
python triagectl.py evaluate --all --out reports
```

The demo leaves escalations pending unless you pass `--auto-approve`. The evaluation writes its results and incident reports under `reports/`.

If a replay stalls or the app uses the wrong telemetry source, see [Operations](OPERATIONS.md#6-troubleshooting). For details about the policy and audit checks, see [Safety model](SAFETY-MODEL.md).
