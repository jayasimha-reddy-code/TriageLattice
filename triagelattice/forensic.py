"""Forensic report compiler.

Turns everything the SOC knows about one incident into a single artifact an
analyst can hand to somebody else: the narrative the swarm wrote, the timeline
of who did what, the alerts that triggered it with their fingerprints, where the
addresses were, and — the part that makes it *forensic* rather than a summary —
the state of the hash chain at the moment of export.

Two renderings, one source of truth:

* :func:`build_forensic_report` returns a plain dict (JSON on the wire);
* :func:`render_html` renders that same dict as a **self-contained** document —
  no stylesheet link, no font, no script, no image URL.  It opens from a USB
  stick on a machine that has never seen this network, which is the only test of
  a forensic export that matters.

Everything user-supplied is escaped on the way into the HTML.  An analyst note
is free text typed by a person, and a report that executes it is a report that
attacks the reader; there is a test for that.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = "triagelattice.forensic/1"

#: Kept deliberately small: the palette is the cockpit's own, so a printed
#: report and the screen an analyst exported it from do not disagree.
_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px 40px 64px; background: #F8FAFC; color: #0F172A;
  font: 13px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; }
header { border-bottom: 2px solid #0F172A; padding-bottom: 16px; margin-bottom: 24px; }
h1 { font-size: 22px; margin: 0 0 6px; letter-spacing: -0.01em; }
h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.08em; color: #475569;
  margin: 32px 0 10px; border-bottom: 1px solid #CBD5E1; padding-bottom: 6px; }
h3 { font-size: 13px; margin: 18px 0 6px; }
.sub { color: #475569; font-size: 12px; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 0; }
.chip { border: 1px solid #CBD5E1; border-radius: 999px; padding: 2px 9px; font-size: 11px;
  font-weight: 600; letter-spacing: 0.03em; background: #fff; }
.chip.critical { color: #9F1239; border-color: #FDA4AF; background: #FFF1F2; }
.chip.high { color: #B45309; border-color: #FCD34D; background: #FFFBEB; }
.chip.ok { color: #047857; border-color: #6EE7B7; background: #ECFDF5; }
.chip.bad { color: #9F1239; border-color: #FCA5A5; background: #FEF2F2; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 0; font-size: 12px; }
th, td { text-align: left; vertical-align: top; padding: 7px 9px; border-bottom: 1px solid #E2E8F0; }
th { background: #F1F5F9; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #475569; }
td.k { width: 168px; color: #475569; font-weight: 600; }
dl { display: grid; grid-template-columns: 168px 1fr; gap: 4px 14px; margin: 8px 0 0; }
dt { color: #475569; font-weight: 600; }
dd { margin: 0; }
.block { background: #fff; border: 1px solid #E2E8F0; border-radius: 8px; padding: 14px 16px; margin-top: 10px; }
.banner { border-radius: 8px; padding: 12px 16px; margin: 18px 0 0; font-weight: 600; }
.banner.ok { background: #ECFDF5; border: 1px solid #6EE7B7; color: #065F46; }
.banner.bad { background: #FEF2F2; border: 1px solid #FCA5A5; color: #991B1B; }
.muted { color: #64748B; }
.empty { color: #64748B; font-style: italic; }
footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #CBD5E1;
  color: #64748B; font-size: 11px; }
code { background: #F1F5F9; padding: 1px 5px; border-radius: 4px; font-size: 11px; }
@media print { body { background: #fff; padding: 0; } .block { break-inside: avoid; } }
""".strip()


# JSON shape
@dataclass
class ForensicContext:
    """Structured context container grouping parameters for forensic report compilation."""

    incident: dict[str, Any]
    report: dict[str, Any] | None = None
    decisions: list[dict] | None = None
    executions: list[dict] | None = None
    escalations: list[dict] | None = None
    events: list[dict] | None = None
    trace: list[dict] | None = None
    alerts: list[dict] | None = None
    techniques: list[dict] | None = None
    geo: dict[str, Any] | None = None
    kev: list[dict] | None = None
    chain: dict[str, Any] | None = None
    chain_records: list[dict] | None = None
    generated_at: str = ""


def build_forensic_report(
    context: ForensicContext | None = None,
    *,
    incident: dict[str, Any] | None = None,
    report: dict[str, Any] | None = None,
    decisions: list[dict] | None = None,
    executions: list[dict] | None = None,
    escalations: list[dict] | None = None,
    events: list[dict] | None = None,
    trace: list[dict] | None = None,
    alerts: list[dict] | None = None,
    techniques: list[dict] | None = None,
    geo: dict[str, Any] | None = None,
    kev: list[dict] | None = None,
    chain: dict[str, Any] | None = None,
    chain_records: list[dict] | None = None,
    generated_at: str = "",
) -> dict[str, Any]:
    """Compile the artifact.  Pure function: no I/O, no clock unless asked."""
    if context is not None:
        incident = context.incident
        report = context.report
        decisions = context.decisions
        executions = context.executions
        escalations = context.escalations
        events = context.events
        trace = context.trace
        alerts = context.alerts
        techniques = context.techniques
        geo = context.geo
        kev = context.kev
        chain = context.chain
        chain_records = context.chain_records
        generated_at = context.generated_at
    if incident is None:
        raise ValueError("incident is required for build_forensic_report")
    decisions = decisions or []
    executions = executions or []
    escalations = escalations or []
    events = events or []
    alerts = alerts or []
    techniques = techniques or []
    geo = geo or {}
    kev = kev or []
    chain = chain or {}
    chain_records = chain_records or []
    report = report or {}

    timeline = _timeline(events, decisions, escalations, executions, trace or [])

    fingerprints = sorted({str(a.get("fingerprint") or "") for a in alerts if a.get("fingerprint")})
    record_hashes = [str(r.get("record_hash") or "") for r in chain_records if r.get("record_hash")]

    return {
        "schema": SCHEMA_VERSION,
        "generated_at": generated_at,
        "incident": {
            "incident_id": incident.get("incident_id"),
            "run_id": incident.get("run_id"),
            "created_at": incident.get("created_at"),
            "updated_at": incident.get("updated_at"),
            "status": incident.get("status"),
            "severity": incident.get("severity"),
            "anchor_host": incident.get("anchor_host"),
            "member_hosts": incident.get("member_hosts") or [],
            "alert_count": incident.get("alert_count", 0),
            "max_anomaly_score": incident.get("max_anomaly_score", 0.0),
            "kill_chain_stage": incident.get("kill_chain_stage") or incident.get("kill_chain"),
            "campaign_key": incident.get("campaign_key"),
            "cluster_size": incident.get("cluster_size"),
            "techniques": techniques,
        },
        "narrative": {
            "title": report.get("title") or "",
            "executive_summary": report.get("executive_summary") or report.get("summary") or "",
            "attack_narrative": report.get("attack_narrative") or "",
            "hypotheses": report.get("hypotheses") or [],
            "evidence_gaps": report.get("evidence_gaps") or [],
            "recommended_followups": report.get("recommended_followups") or [],
            "impact": report.get("impact") or "",
            "action_taken": report.get("action_taken") or "None",
            "action_status": report.get("action_status") or "",
            "policy_verdict": report.get("policy_verdict") or "",
            "human_approved": bool(report.get("human_approved")),
            "approved_by": report.get("approved_by"),
            "confidence": report.get("confidence", 0.0),
            "provider": report.get("provider", ""),
            "cost_usd": report.get("cost_usd", 0.0),
        },
        "timeline": timeline,
        "evidence": {
            "alert_count": len(alerts),
            "alerts": alerts,
            "hashes": {
                "alert_fingerprints": fingerprints,
                "campaign_key": incident.get("campaign_key"),
                "run_id": incident.get("run_id"),
                "audit_record_hashes": record_hashes,
            },
        },
        "geolocations": geo,
        "known_exploited": kev,
        "governance": {
            "decisions": decisions,
            "executions": executions,
            "escalations": escalations,
            "notes": [e for e in events if e.get("kind") == "note"],
        },
        "chain_of_custody": {
            "valid": bool(chain.get("valid")),
            "checked": chain.get("checked"),
            "total": chain.get("total"),
            "head": chain.get("head"),
            "detail": chain.get("detail", ""),
            "broken_at_seq": chain.get("broken_at_seq"),
            "records": chain_records,
            "record_count": len(chain_records),
        },
    }


def _timeline(
    events: list[dict],
    decisions: list[dict],
    escalations: list[dict],
    executions: list[dict],
    trace: list[dict],
) -> list[dict]:
    """Merge every dated thing into one order.

    Only events and decisions carry a reliable timestamp; trace rows are added
    with the timestamp they were stamped with when they were written, and rows
    without one are dropped rather than placed at an invented position — a
    forensic timeline that guesses is worse than one that is short.
    """
    rows: list[dict] = []
    for event in events:
        rows.append(
            {
                "at": event.get("at"),
                "kind": event.get("kind") or "event",
                "actor": event.get("actor") or "system",
                "summary": event.get("summary") or "",
                "source": "incident_events",
            }
        )
    for decision in decisions:
        rows.append(
            {
                "at": decision.get("timestamp"),
                "kind": "decision",
                "actor": "PolicyGuardian",
                "summary": (
                    f"{decision.get('decision', '?')} {decision.get('rule_evaluated', '')}"
                    f"{' — ' + decision.get('reason', '') if decision.get('reason') else ''}"
                ).strip(),
                "source": "policy_decisions",
            }
        )
    for escalation in escalations:
        rows.append(
            {
                "at": escalation.get("created_at"),
                "kind": "escalation",
                "actor": escalation.get("decided_by") or "PolicyGuardian",
                "summary": f"Escalated on {escalation.get('rule') or escalation.get('rule_evaluated') or 'a rule'}"
                + (f" — {escalation.get('status')}" if escalation.get("status") else ""),
                "source": "escalations",
            }
        )
    for execution in executions:
        rows.append(
            {
                "at": execution.get("timestamp") or execution.get("created_at"),
                "kind": "execution",
                "actor": execution.get("actor") or "executor",
                "summary": (
                    f"{execution.get('action_type', 'action')} on {execution.get('target', '?')}"
                    f"{' — ' + execution.get('detail', '') if execution.get('detail') else ''}"
                ).strip(),
                "source": "executions",
            }
        )
    for step in trace:
        if not (step.get("created_at") or step.get("timestamp")):
            continue
        rows.append(
            {
                "at": step.get("created_at") or step.get("timestamp"),
                "kind": "trace",
                "actor": step.get("agent") or step.get("node") or "agent",
                "summary": (step.get("title") or "") + (f" — {step.get('detail')}" if step.get("detail") else ""),
                "source": "trace_events",
            }
        )
    rows.sort(key=lambda r: str(r.get("at") or ""))
    return rows


# HTML rendering
def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _chip(text: str, kind: str = "") -> str:
    return f'<span class="chip {kind}">{_e(text)}</span>'


def render_html(data: dict[str, Any], *, title: str | None = None) -> str:
    """One self-contained document.  No link, no script, no font, no fetch."""
    incident = data.get("incident") or {}
    narrative = data.get("narrative") or {}
    chain = data.get("chain_of_custody") or {}
    incident_id = incident.get("incident_id") or "incident"
    severity = str(incident.get("severity") or "").upper()
    status = str(incident.get("status") or "").upper()
    severity_class = "critical" if severity in {"CRITICAL", "HIGH"} else ""

    chain_banner = (
        f'<div class="banner ok">Audit chain verified at export — '
        f'{_e(chain.get("checked"))} of {_e(chain.get("total"))} records, head '
        f'<span class="mono">{_e((chain.get("head") or "")[:24])}…</span></div>'
        if chain.get("valid")
        else f'<div class="banner bad">Audit chain FAILED verification — broken at record '
        f'<span class="mono">{_e(chain.get("broken_at_seq"))}</span>. Treat this report as '
        f'evidence of tampering, not of the incident.</div>'
    )

    techniques = incident.get("techniques") or []
    technique_html = "".join(
        _chip(f"{t.get('id', '')} {t.get('name', '')}".strip()) for t in techniques
    ) or '<span class="empty">none mapped</span>'

    hosts = incident.get("member_hosts") or []
    hosts_html = "".join(_chip(h) for h in hosts) or '<span class="empty">none recorded</span>'

    geo_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(ip)}</td>"
        f"<td>{_e((g or {}).get('country') or '—')} {_e((g or {}).get('country_code') or '')}</td>"
        f"<td>{_e((g or {}).get('city') or '—')}</td>"
        f"<td>{_e((g or {}).get('isp') or '—')}</td>"
        f"<td class=\"mono\">{_e((g or {}).get('asn') or '—')}</td>"
        f"<td>{_e(((g or {}).get('reputation') or {}).get('score', '—'))}</td>"
        "</tr>"
        for ip, g in (data.get("geolocations") or {}).items()
    ) or '<tr><td colspan="6" class="empty">no external address in this incident</td></tr>'

    kev_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(k.get('cve') or k.get('cveID'))}</td>"
        f"<td>{_e(k.get('product') or '—')}</td>"
        f"<td>{_e(k.get('vendor_project') or k.get('vendor') or '—')}</td>"
        f"<td>{_e(k.get('date_added') or '—')}</td>"
        f"<td>{_e(k.get('due_date') or '—')}</td>"
        f"<td>{'yes' if k.get('known_ransomware') or k.get('ransomware') else 'no'}</td>"
        f"<td class=\"mono\">{_e(k.get('matched_on') or '')}</td>"
        "</tr>"
        for k in (data.get("known_exploited") or [])
    )

    alert_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(a.get('timestamp'))}</td>"
        f"<td class=\"mono\">{_e(a.get('src_ip'))}{':' + _e(a.get('src_port')) if a.get('src_port') else ''}</td>"
        f"<td class=\"mono\">{_e(a.get('dst_ip'))}{':' + _e(a.get('dst_port')) if a.get('dst_port') else ''}</td>"
        f"<td>{_e(a.get('signature_msg'))}</td>"
        f"<td>{_e(a.get('category'))}</td>"
        f"<td>{_e(a.get('severity'))}</td>"
        f"<td class=\"mono\">{_e(a.get('fingerprint'))}</td>"
        "</tr>"
        for a in (data.get("evidence") or {}).get("alerts", [])
    ) or '<tr><td colspan="7" class="empty">no alert detail retained</td></tr>'

    timeline_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(row.get('at'))}</td>"
        f"<td>{_e(row.get('kind'))}</td>"
        f"<td>{_e(row.get('actor'))}</td>"
        f"<td>{_e(row.get('summary'))}</td>"
        "</tr>"
        for row in (data.get("timeline") or [])
    ) or '<tr><td colspan="4" class="empty">no timeline recorded</td></tr>'

    notes = (data.get("governance") or {}).get("notes") or []
    notes_html = "".join(
        f'<div class="block"><div class="sub">{_e(n.get("actor"))} · {_e(n.get("at"))}</div>'
        f'<div>{_e(n.get("summary") or (n.get("detail") or {}).get("body") or "")}</div></div>'
        for n in notes
    ) or '<div class="empty">no analyst notes on this incident</div>'

    decisions_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(d.get('timestamp'))}</td>"
        f"<td>{_e(d.get('rule_evaluated'))}</td>"
        f"<td>{_e(d.get('decision'))}</td>"
        f"<td>{_e(d.get('reason'))}</td>"
        "</tr>"
        for d in (data.get("governance") or {}).get("decisions", [])
    ) or '<tr><td colspan="4" class="empty">no policy decision recorded</td></tr>'

    chain_rows = "".join(
        "<tr>"
        f"<td class=\"mono\">{_e(r.get('seq'))}</td>"
        f"<td class=\"mono\">{_e(r.get('timestamp'))}</td>"
        f"<td>{_e(r.get('event_type'))}</td>"
        f"<td>{_e(r.get('actor') or '—')}</td>"
        f"<td class=\"mono\">{_e((r.get('record_hash') or '')[:20])}</td>"
        "</tr>"
        for r in chain.get("records", [])
    ) or '<tr><td colspan="5" class="empty">no chain record names this incident</td></tr>'

    doc_title = title or f"Forensic report — {incident_id}"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(doc_title)}</title>
<style>{_CSS}</style>
</head><body>
<header>
  <h1>Forensic report — <span class="mono">{_e(incident_id)}</span></h1>
  <div class="sub">Generated {_e(data.get("generated_at"))} · TriageLattice · schema {_e(data.get("schema"))}</div>
  <div class="chips">
    {_chip(severity or "UNKNOWN", severity_class)}
    {_chip(status or "UNKNOWN")}
    {_chip(f"anchor {incident.get('anchor_host') or 'unknown'}")}
    {_chip(f"{incident.get('alert_count', 0)} alerts")}
    {_chip(f"kill chain: {incident.get('kill_chain_stage') or '—'}")}
  </div>
</header>

{chain_banner}

<h2>Executive summary</h2>
<div class="block">{_e(narrative.get("executive_summary") or "No narrative was generated for this incident.")}</div>

<h2>Attack narrative</h2>
<div class="block">{_e(narrative.get("attack_narrative") or "—")}</div>

<h2>Incident</h2>
<dl>
  <dt>Status</dt><dd>{_e(status or "—")} — {_e((narrative.get("action_status") or "")) }</dd>
  <dt>First seen</dt><dd class="mono">{_e(incident.get("created_at"))}</dd>
  <dt>Last update</dt><dd class="mono">{_e(incident.get("updated_at"))}</dd>
  <dt>Run</dt><dd class="mono">{_e(incident.get("run_id"))}</dd>
  <dt>Anchor host</dt><dd class="mono">{_e(incident.get("anchor_host"))}</dd>
  <dt>Blast radius</dt><dd>{hosts_html}</dd>
  <dt>ATT&amp;CK techniques</dt><dd>{technique_html}</dd>
  <dt>Policy verdict</dt><dd>{_e(narrative.get("policy_verdict") or "—")}
    {'· approved by ' + _e(narrative.get("approved_by")) if narrative.get("human_approved") else ''}</dd>
  <dt>Action taken</dt><dd>{_e(narrative.get("action_taken") or "None")}</dd>
  <dt>Analyst confidence</dt><dd>{_e(narrative.get("confidence"))}</dd>
</dl>

<h2>Timeline</h2>
<table><thead><tr><th>When</th><th>Kind</th><th>Actor</th><th>What</th></tr></thead>
<tbody>{timeline_rows}</tbody></table>

<h2>Triggering evidence</h2>
<table><thead><tr><th>When</th><th>Source</th><th>Destination</th><th>Signature</th><th>Category</th><th>Severity</th><th>Fingerprint</th></tr></thead>
<tbody>{alert_rows}</tbody></table>

<h2>Geolocation &amp; reputation</h2>
<table><thead><tr><th>Address</th><th>Country</th><th>City</th><th>ISP</th><th>ASN</th><th>Abuse score</th></tr></thead>
<tbody>{geo_rows}</tbody></table>

{f'<h2>Known exploited vulnerabilities</h2><table><thead><tr><th>CVE</th><th>Product</th><th>Vendor</th><th>Added</th><th>Due</th><th>Ransomware</th><th>Matched on</th></tr></thead><tbody>{kev_rows}</tbody></table>' if kev_rows else ''}

<h2>Analyst notes</h2>
{notes_html}

<h2>Governance decisions</h2>
<table><thead><tr><th>When</th><th>Rule</th><th>Verdict</th><th>Reason</th></tr></thead>
<tbody>{decisions_rows}</tbody></table>

<h2>Chain of custody</h2>
<p class="sub">Every audit record that names this incident, with the hash that links it to the
one before it. Changing any record breaks every hash after it.</p>
<table><thead><tr><th>Seq</th><th>When</th><th>Event</th><th>Actor</th><th>Record hash</th></tr></thead>
<tbody>{chain_rows}</tbody></table>

<footer>
  {_e(doc_title)} · generated by TriageLattice · this document is self-contained:
  it references no network resource and renders identically offline.
</footer>
</body></html>
"""


def to_json(data: dict[str, Any]) -> str:
    """Stable JSON: sorted keys, indented, ASCII-safe."""
    return json.dumps(data, indent=2, sort_keys=True, default=str)
