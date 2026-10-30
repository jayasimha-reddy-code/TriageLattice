"""Generate the editable TriageLattice architecture diagram."""

import os
import xml.sax.saxutils as saxutils
import xml.etree.ElementTree as ET

def escape_xml_attr(val):
    # XML escape: < -> &lt;, > -> &gt;, & -> &amp;, " -> &quot;
    # Replace &nbsp; with &#160;
    val = val.replace('&nbsp;', '&#160;')
    # Do saxutils escape for & < > "
    return saxutils.escape(val, entities={'"': '&quot;'})

def create_drawio_xml():
    cells = []
    cell_id = 2

    def next_id():
        nonlocal cell_id
        cid = f"cell_{cell_id}"
        cell_id += 1
        return cid

    # Root cell definitions
    cells.append('<mxCell id="0" />')
    cells.append('<mxCell id="1" parent="0" />')

    c_white = "#ffffff"
    c_bg_band = "#f8fafc"
    c_bg_band_blue = "#eff6ff"
    c_border_gray = "#64748b"
    c_border_blue = "#3b82f6"
    c_border_orange = "#ea580c"
    c_border_green = "#16a34a"
    c_border_amber = "#d97706"
    c_text_dark = "#0f172a"

    # 0. TOP PRINCIPLE BANNER
    b0_id = next_id()
    b0_raw = "<b>ARCHITECTURAL PARADIGM:</b> &#160;• Detection is Statistical / ML &#160;&#160;&#160;&#160;• Reasoning is Probabilistic (Swarm) &#160;&#160;&#160;&#160;<font color='#b91c1c'><b>• Authorisation is Deterministic (PolicyGuardian)</b></font>"
    cells.append(f'''
    <mxCell id="{b0_id}" value="{escape_xml_attr(b0_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};align=center;verticalAlign=middle;" vertex="1" parent="1">
      <mxGeometry x="20" y="15" width="1160" height="34" as="geometry" />
    </mxCell>''')

    # TIER 1: TELEMETRY INGESTION & TOPOLOGY REPRESENTATION
    t1_id = next_id()
    t1_raw = "<b>TIER 1: Telemetry Ingestion &amp; Topology Representation</b>"
    cells.append(f'''
    <mxCell id="{t1_id}" value="{escape_xml_attr(t1_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=12;fontColor={c_text_dark};align=left;verticalAlign=top;spacingLeft=15;spacingTop=8;" vertex="1" parent="1">
      <mxGeometry x="20" y="60" width="1160" height="150" as="geometry" />
    </mxCell>''')

    # Box 1.1: Suricata EVE
    c11_id = next_id()
    c11_raw = "<b>Suricata EVE Telemetry Stream</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• Ingestion: live UNIX socket, tail, replay<br>• Scenario datasets (25x–600x clock replay)<br>• Normalizes EVE alerts, DNS, flow telemetry</div>"
    cells.append(f'''
    <mxCell id="{c11_id}" value="{escape_xml_attr(c11_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#94a3b8;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="95" width="355" height="100" as="geometry" />
    </mxCell>''')

    # Box 1.2: Asset Registry
    c12_id = next_id()
    c12_raw = "<b>Asset &amp; Threat Intelligence</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• RFC1918 host asset registry &amp; tags<br>• Protected asset tags (domain controllers)<br>• CISA KEV feed mirror (local zero-egress match)</div>"
    cells.append(f'''
    <mxCell id="{c12_id}" value="{escape_xml_attr(c12_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#94a3b8;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="415" y="95" width="370" height="100" as="geometry" />
    </mxCell>''')

    # Box 1.3: Dynamic Topology Graph
    c13_id = next_id()
    c13_raw = "<b>Dynamic Topology Graph</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• NetworkX graph with decay (0.995)<br>• PageRank structural host centrality<br>• Hop distance blast-radius metric (max 4,000 nodes)</div>"
    cells.append(f'''
    <mxCell id="{c13_id}" value="{escape_xml_attr(c13_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="810" y="95" width="355" height="100" as="geometry" />
    </mxCell>''')

    # TIER 2: SUBSYSTEM 1 - PREDICTIVE ENGINE
    t2_id = next_id()
    t2_raw = "<b>TIER 2: Subsystem 1 — Predictive Engine (Statistical &amp; Unsupervised ML)</b>"
    cells.append(f'''
    <mxCell id="{t2_id}" value="{escape_xml_attr(t2_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=12;fontColor={c_text_dark};align=left;verticalAlign=top;spacingLeft=15;spacingTop=8;" vertex="1" parent="1">
      <mxGeometry x="20" y="230" width="1160" height="160" as="geometry" />
    </mxCell>''')

    # Arrow Tier 1 -> Tier 2
    e_t1_t2 = next_id()
    cells.append(f'''
    <mxCell id="{e_t1_t2}" value="Network Telemetry &amp; Graph Flow" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#2563eb;strokeWidth=1.5;fontSize=10;fontColor=#1e40af;fontStyle=1;endArrow=block;endFill=1;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{t1_id}" target="{t2_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Box 2.1: Feature Extractor
    c21_id = next_id()
    c21_raw = "<b>Feature Extractor</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• 12 host metrics (300 s window)<br>• Egress asymmetry &amp; unique peers<br>• Port entropy &amp; fanout rate<br>• <b>Beacon arrival regularity</b></div>"
    cells.append(f'''
    <mxCell id="{c21_id}" value="{escape_xml_attr(c21_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#94a3b8;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="265" width="265" height="110" as="geometry" />
    </mxCell>''')

    # Box 2.2: Isolation Forest
    c22_id = next_id()
    c22_raw = "<b>Isolation Forest Detector</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• Unsupervised host scoring<br>• 120 decision estimators<br>• Dynamic quantile (q ≥ 0.93)<br>• Warm-up: ≥ 60 host events</div>"
    cells.append(f'''
    <mxCell id="{c22_id}" value="{escape_xml_attr(c22_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="325" y="265" width="265" height="110" as="geometry" />
    </mxCell>''')

    # Box 2.3: MITRE ATT&CK Mapper
    c23_id = next_id()
    c23_raw = "<b>MITRE ATT&amp;CK Mapper</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• Deterministic signature rules<br>• 23 ATT&amp;CK techniques cataloged<br>• Kill-chain tactical progression<br>• Reproducible severity map</div>"
    cells.append(f'''
    <mxCell id="{c23_id}" value="{escape_xml_attr(c23_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#94a3b8;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="615" y="265" width="265" height="110" as="geometry" />
    </mxCell>''')

    # Box 2.4: DBSCAN & Salience Gate
    c24_id = next_id()
    c24_raw = "<b>DBSCAN &amp; Salience Gate</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• 3D metric: time × hops × sev<br>• <b>~24:1 alert compression</b><br>• Salience admission filter<br>• Suppresses benign bursts</div>"
    cells.append(f'''
    <mxCell id="{c24_id}" value="{escape_xml_attr(c24_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#334155;strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="905" y="265" width="260" height="110" as="geometry" />
    </mxCell>''')

    # TIER 3: SUBSYSTEM 2 - AGENTIC TRIAGE SWARM (LANGGRAPH)
    t3_id = next_id()
    t3_raw = "<b>TIER 3: Subsystem 2 — Multi-Role Agentic Triage Swarm (LangGraph State Machine)</b>"
    cells.append(f'''
    <mxCell id="{t3_id}" value="{escape_xml_attr(t3_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band_blue};strokeColor={c_border_blue};strokeWidth=1.5;fontFamily=Helvetica;fontSize=12;fontColor=#1e3a8a;align=left;verticalAlign=top;spacingLeft=15;spacingTop=8;" vertex="1" parent="1">
      <mxGeometry x="20" y="415" width="1160" height="310" as="geometry" />
    </mxCell>''')

    # Arrow Tier 2 -> Tier 3
    e_t2_t3 = next_id()
    cells.append(f'''
    <mxCell id="{e_t2_t3}" value="Salient Incident Clusters (~24:1 Compressed)" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#2563eb;strokeWidth=1.5;fontSize=10;fontColor=#1e40af;fontStyle=1;endArrow=block;endFill=1;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{t2_id}" target="{t3_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Row 1 of Swarm: 1. Normalizer, 2. Threat Intel, 3. Correlation Analyst
    # Agent 1: Normalizer
    a1_id = next_id()
    a1_raw = "<b>1. AlertNormalizer</b> <span style='font-size:9px; background:#f1f5f9; padding:2px 4px; border:1px solid #cbd5e1; border-radius:3px;'>Deterministic</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• Deduplicates burst alerts in batch<br>• Masks RFC1918 IPs to asset tags (ws-07)</div>"
    cells.append(f'''
    <mxCell id="{a1_id}" value="{escape_xml_attr(a1_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#93c5fd;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="450" width="355" height="72" as="geometry" />
    </mxCell>''')

    # Agent 2: ThreatIntelEnricher
    a2_id = next_id()
    a2_raw = "<b>2. ThreatIntelEnricher</b> <span style='font-size:9px; background:#f1f5f9; padding:2px 4px; border:1px solid #cbd5e1; border-radius:3px;'>Deterministic</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• SQLite TTL reputation cache<br>• Strict privacy: zero RFC1918 egress</div>"
    cells.append(f'''
    <mxCell id="{a2_id}" value="{escape_xml_attr(a2_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#93c5fd;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="420" y="450" width="360" height="72" as="geometry" />
    </mxCell>''')

    # Agent 3: CorrelationAnalyst
    a3_id = next_id()
    a3_raw = "<b>3. CorrelationAnalyst</b> <span style='font-size:9px; background:#eff6ff; padding:2px 4px; border:1px solid #3b82f6; border-radius:3px; color:#1d4ed8;'>LLM Agent</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• Synthesises multi-stage attack narrative<br>• Evaluates kill-chain progression</div>"
    cells.append(f'''
    <mxCell id="{a3_id}" value="{escape_xml_attr(a3_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#3b82f6;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="810" y="450" width="355" height="72" as="geometry" />
    </mxCell>''')

    # Arrows Row 1
    e_a1_a2 = next_id()
    cells.append(f'''
    <mxCell id="{e_a1_a2}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a1_id}" target="{a2_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    e_a2_a3 = next_id()
    cells.append(f'''
    <mxCell id="{e_a2_a3}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a2_id}" target="{a3_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Row 2 of Swarm: 6. PolicyGuardian (Left) <- 5. VerdictAgent (Center) <- 4. HypothesisGenerator (Right)
    # Agent 4: HypothesisGenerator
    a4_id = next_id()
    a4_raw = "<b>4. HypothesisGenerator</b> <span style='font-size:9px; background:#eff6ff; padding:2px 4px; border:1px solid #3b82f6; border-radius:3px; color:#1d4ed8;'>LLM Agent</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• Generates ≥ 2 competing hypotheses<br>• Highlights explicit evidence gaps &amp; contradictions</div>"
    cells.append(f'''
    <mxCell id="{a4_id}" value="{escape_xml_attr(a4_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#3b82f6;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="810" y="540" width="355" height="76" as="geometry" />
    </mxCell>''')

    # Arrow 3 -> 4 (Direct vertical drop)
    e_a3_a4 = next_id()
    cells.append(f'''
    <mxCell id="{e_a3_a4}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a3_id}" target="{a4_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Agent 5: VerdictAgent
    a5_id = next_id()
    a5_raw = "<b>5. VerdictAgent</b> <span style='font-size:9px; background:#eff6ff; padding:2px 4px; border:1px solid #2563eb; border-radius:3px; color:#1d4ed8;'>LLM Agent</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• Decides status (ESCALATE / CONTAIN / MONITOR)<br>• Proposes strict JSON containment action</div>"
    cells.append(f'''
    <mxCell id="{a5_id}" value="{escape_xml_attr(a5_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#2563eb;strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="420" y="540" width="360" height="76" as="geometry" />
    </mxCell>''')

    # Arrow 4 -> 5
    e_a4_a5 = next_id()
    cells.append(f'''
    <mxCell id="{e_a4_a5}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a4_id}" target="{a5_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Gate 6: PolicyGuardian Sole Authoriser
    a6_id = next_id()
    a6_raw = "<b>6. PolicyGuardian (Sole Authoriser)</b> <span style='font-size:9px; background:#ffedd5; padding:2px 4px; border:1px solid #ea580c; border-radius:3px; color:#c2410c;'>Deterministic</span><br><div style='text-align:left; font-size:10px; margin-top:4px; color:#7c2d12;'>• 12 deterministic rules; non-LLM, fail-closed validation<br>• Evaluates action blast radius, asset tags, change windows<br>• <b>Strict boundary: LLM proposals cannot bypass policy</b></div>"
    cells.append(f'''
    <mxCell id="{a6_id}" value="{escape_xml_attr(a6_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor=#fff7ed;strokeColor={c_border_orange};strokeWidth=1.8;fontFamily=Helvetica;fontSize=11;fontColor=#9a3412;verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="535" width="355" height="86" as="geometry" />
    </mxCell>''')

    # Arrow 5 -> 6
    e_a5_a6 = next_id()
    cells.append(f'''
    <mxCell id="{e_a5_a6}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a5_id}" target="{a6_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Self-Correction Feedback Loop (DENY path: 6 -> 5)
    e_deny = next_id()
    cells.append(f'''
    <mxCell id="{e_deny}" value="DENY: rule feedback (max 3 retries)" style="edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor=#dc2626;strokeWidth=1.5;fontSize=9;fontColor=#dc2626;fontStyle=1;endArrow=block;endFill=1;dashed=1;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{a6_id}" target="{a5_id}">
      <mxGeometry relative="1" as="geometry">
        <Array as="points">
          <mxPoint x="212" y="527" />
          <mxPoint x="600" y="527" />
        </Array>
      </mxGeometry>
    </mxCell>''')

    # Row 3: Agent 7 (Explainer) + Dual Orchestration Framework
    # Agent 7: Explainer
    a7_id = next_id()
    a7_raw = "<b>7. Explainer Agent</b> <span style='font-size:9px; background:#eff6ff; padding:2px 4px; border:1px solid #3b82f6; border-radius:3px; color:#1d4ed8;'>LLM Agent</span><br><div style='text-align:left; font-size:10px; margin-top:4px;'>• Plain-English incident post-mortem report<br>• Maps observed activity to ATT&amp;CK matrix</div>"
    cells.append(f'''
    <mxCell id="{a7_id}" value="{escape_xml_attr(a7_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#3b82f6;strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="635" width="355" height="74" as="geometry" />
    </mxCell>''')

    # Arrow 6 -> 7
    e_a6_a7 = next_id()
    cells.append(f'''
    <mxCell id="{e_a6_a7}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#64748b;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{a6_id}" target="{a7_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Dual Orchestration Container
    d_id = next_id()
    d_raw = "<b>Triage runners</b><br><div style='text-align:left; font-size:10px; margin-top:4px; line-height:1.4;'>• Primary: LangGraph asynchronous state machine with state checkpoints<br>• Fallback: offline deterministic runner producing identical decision schemas and audit records<br>• Both runners use the same policy rules and decision schema</div>"
    cells.append(f'''
    <mxCell id="{d_id}" value="{escape_xml_attr(d_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor={c_border_gray};strokeWidth=1.2;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=6;spacingLeft=8;spacingRight=8;" vertex="1" parent="1">
      <mxGeometry x="420" y="635" width="745" height="74" as="geometry" />
    </mxCell>''')

    # TIER 4: GOVERNANCE GATEWAYS, SAFE EXECUTION, AUDIT & COCKPIT
    t4_id = next_id()
    t4_raw = "<b>TIER 4: Governance Gateways, Cryptographic Auditing &amp; Operator Cockpit</b>"
    cells.append(f'''
    <mxCell id="{t4_id}" value="{escape_xml_attr(t4_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=12;fontColor={c_text_dark};align=left;verticalAlign=top;spacingLeft=15;spacingTop=8;" vertex="1" parent="1">
      <mxGeometry x="20" y="760" width="1160" height="175" as="geometry" />
    </mxCell>''')

    # Box 4.1: HITL Gate
    c41_id = next_id()
    c41_raw = "<b>Human-in-the-Loop Gate</b><br><hr size='1' style='border-color:#fde68a;'/><div style='text-align:left; font-size:10px; line-height:1.4; color:#78350f;'>• Suspends run on ESCALATE<br>• Blast radius &gt; threshold<br>• Web cockpit approval modal<br>• <b>Duplicate decisions folded</b></div>"
    cells.append(f'''
    <mxCell id="{c41_id}" value="{escape_xml_attr(c41_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor=#fffbeb;strokeColor={c_border_amber};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor=#92400e;verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="35" y="800" width="265" height="120" as="geometry" />
    </mxCell>''')

    # Box 4.2: Safe Action Executor
    c42_id = next_id()
    c42_raw = "<b>Safe Action Executor</b><br><hr size='1' style='border-color:#bbf7d0;'/><div style='text-align:left; font-size:10px; line-height:1.4; color:#14532d;'>• Simulation-first execution<br>• ISOLATE / BLOCK / RESTART<br>• Safe fallback: MONITOR action<br>• Dynamic topology updates</div>"
    cells.append(f'''
    <mxCell id="{c42_id}" value="{escape_xml_attr(c42_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor=#f0fdf4;strokeColor={c_border_green};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor=#14532d;verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="325" y="800" width="265" height="120" as="geometry" />
    </mxCell>''')

    # Box 4.3: Cryptographic Audit Ledger
    c43_id = next_id()
    c43_raw = "<b>Audit Ledger (SHA-256)</b> <span style='font-size:9px; background:#dcfce7; padding:2px 4px; border:1px solid #16a34a; border-radius:3px; color:#15803d;'>Tamper-Proof</span><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• Append-only JSONL hash chain<br>• Hashes proposals &amp; reviews<br>• Cryptographic parent hash<br>• Standalone CLI validation</div>"
    cells.append(f'''
    <mxCell id="{c43_id}" value="{escape_xml_attr(c43_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor={c_border_green};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="615" y="800" width="265" height="120" as="geometry" />
    </mxCell>''')

    # Box 4.4: Operator Cockpit
    c44_id = next_id()
    c44_raw = "<b>Operator Cockpit &amp; API</b><br><hr size='1' style='border-color:#cbd5e1;'/><div style='text-align:left; font-size:10px; line-height:1.4;'>• FastAPI REST (51 routes)<br>• Argon2id + HttpOnly cookies<br>• WebSocket telemetry bus<br>• 2D DAG &amp; 3D Threat Graph</div>"
    cells.append(f'''
    <mxCell id="{c44_id}" value="{escape_xml_attr(c44_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_white};strokeColor=#2563eb;strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor=#1e40af;verticalAlign=top;spacingTop=8;spacingLeft=6;spacingRight=6;" vertex="1" parent="1">
      <mxGeometry x="905" y="800" width="260" height="120" as="geometry" />
    </mxCell>''')

    # PolicyGuardian Gates to Tier 4:
    # ESCALATE -> HITL Gate 4.1
    e_esc = next_id()
    cells.append(f'''
    <mxCell id="{e_esc}" value="ESCALATE" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor={c_border_amber};strokeWidth=1.5;fontSize=10;fontColor=#d97706;fontStyle=1;endArrow=block;endFill=1;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{a6_id}" target="{c41_id}">
      <mxGeometry relative="1" as="geometry">
        <Array as="points">
          <mxPoint x="140" y="630" />
          <mxPoint x="140" y="800" />
        </Array>
      </mxGeometry>
    </mxCell>''')

    # APPROVE -> Safe Action Executor 4.2
    e_app = next_id()
    cells.append(f'''
    <mxCell id="{e_app}" value="APPROVE" style="edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor={c_border_green};strokeWidth=1.5;fontSize=10;fontColor=#16a34a;fontStyle=1;endArrow=block;endFill=1;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{a6_id}" target="{c42_id}">
      <mxGeometry relative="1" as="geometry">
        <Array as="points">
          <mxPoint x="320" y="625" />
          <mxPoint x="320" y="745" />
          <mxPoint x="457" y="745" />
        </Array>
      </mxGeometry>
    </mxCell>''')

    # HITL Approval -> Safe Action Executor
    e_hitl_exec = next_id()
    cells.append(f'''
    <mxCell id="{e_hitl_exec}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor={c_border_green};strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{c41_id}" target="{c42_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Executor -> Audit Ledger
    e_exec_audit = next_id()
    cells.append(f'''
    <mxCell id="{e_exec_audit}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor={c_border_gray};strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{c42_id}" target="{c43_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # Audit Ledger -> Cockpit
    e_audit_ui = next_id()
    cells.append(f'''
    <mxCell id="{e_audit_ui}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;strokeColor=#2563eb;strokeWidth=1.2;endArrow=block;endFill=1;" edge="1" parent="1" source="{c43_id}" target="{c44_id}">
      <mxGeometry relative="1" as="geometry" />
    </mxCell>''')

    # 5. BOTTOM SYSTEM ASSURANCES FOOTER
    foot_id = next_id()
    foot_raw = "<b>LOCAL REPLAY</b> &#160;• Local dashboard assets &#160;&#160;&#160;&#160;• Deterministic non-LLM authorisation &#160;&#160;&#160;&#160;• Replay needs no API keys"
    cells.append(f'''
    <mxCell id="{foot_id}" value="{escape_xml_attr(foot_raw)}" style="rounded=1;whiteSpace=wrap;html=1;fillColor={c_bg_band};strokeColor={c_border_gray};strokeWidth=1.5;fontFamily=Helvetica;fontSize=11;fontColor={c_text_dark};align=center;verticalAlign=middle;" vertex="1" parent="1">
      <mxGeometry x="20" y="950" width="1160" height="34" as="geometry" />
    </mxCell>''')

    # Wrap in mxfile xml
    xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<mxfile host="app.diagrams.net" modified="2026-11-15T17:30:00.000Z" agent="Mozilla/5.0" version="24.0.0" type="device">',
        '  <diagram id="triagelattice-architecture" name="TriageLattice Architecture">',
        '    <mxGraphModel dx="1422" dy="850" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1200" pageHeight="1010" background="#ffffff" math="0" shadow="0">',
        '      <root>'
    ]
    xml.extend(cells)
    xml.append('      </root>')
    xml.append('    </mxGraphModel>')
    xml.append('  </diagram>')
    xml.append('</mxfile>')

    return '\n'.join(xml)

def main():
    content = create_drawio_xml()
    ET.fromstring(content)
    path = os.path.join('docs', 'figures', 'triagelattice_architecture.drawio')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as output:
        output.write(content)
    print(f"Wrote {path}")

if __name__ == '__main__':
    main()
