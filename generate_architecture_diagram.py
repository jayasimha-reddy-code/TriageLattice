"""Render the TriageLattice architecture diagram at 160 by 142 mm."""

import os
import shutil
import subprocess
from pathlib import Path
from PIL import Image

def build_svg_serpentine():
    # Canvas: 1600 x 1420 units (160 mm x 142 mm)
    # 10 units = 1 mm.
    # 1 pt = 3.52778 units.
    # 8.2 pt = 29.0 units (Minimum font)
    # 8.5 pt = 30.0 units
    # 9.0 pt = 31.7 units
    # 9.5 pt = 33.5 units

    svg = []
    svg.append('<?xml version="1.0" encoding="UTF-8"?>')
    svg.append('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 1420" width="160mm" height="142mm">')
    svg.append('<defs>')
    svg.append('''
    <style>
      .font-main { font-family: "Calibri", "Arial", "Helvetica", sans-serif; }

      .h-principle { font-size: 28px; font-weight: bold; fill: #0f172a; }
      .t-principle { font-size: 28px; fill: #334155; }
      .hl-principle { font-size: 28px; font-weight: bold; fill: #b91c1c; }

      .band-title { font-size: 31px; font-weight: bold; fill: #0f172a; }
      .box-title { font-size: 29px; font-weight: bold; fill: #0f172a; }
      .box-text { font-size: 25px; fill: #334155; }
      .box-text-bold { font-size: 25px; font-weight: bold; fill: #0f172a; }
      .box-sub { font-size: 27px; fill: #475569; }

      .badge-lbl { font-size: 23px; font-weight: bold; }
      .flow-lbl { font-size: 24px; font-weight: bold; }

      .wire-gray { stroke: #475569; stroke-width: 3.8; fill: none; stroke-linecap: round; stroke-linejoin: round; }
      .wire-blue { stroke: #2563eb; stroke-width: 4.0; fill: none; stroke-linecap: round; stroke-linejoin: round; }
      .wire-green { stroke: #16a34a; stroke-width: 4.0; fill: none; stroke-linecap: round; stroke-linejoin: round; }
      .wire-amber { stroke: #d97706; stroke-width: 4.0; fill: none; stroke-linecap: round; stroke-linejoin: round; }
      .wire-red { stroke: #dc2626; stroke-width: 4.0; fill: none; stroke-linecap: round; stroke-linejoin: round; stroke-dasharray: 8 5; }
    </style>
    ''')

    # Arrowhead markers
    svg.append('''
    <marker id="arr-gray" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="8" refX="9" refY="4" orient="auto">
      <path d="M 0 0 L 11 4 L 0 8 Z" fill="#475569" />
    </marker>
    <marker id="arr-blue" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="8" refX="9" refY="4" orient="auto">
      <path d="M 0 0 L 11 4 L 0 8 Z" fill="#2563eb" />
    </marker>
    <marker id="arr-green" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="8" refX="9" refY="4" orient="auto">
      <path d="M 0 0 L 11 4 L 0 8 Z" fill="#16a34a" />
    </marker>
    <marker id="arr-amber" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="8" refX="9" refY="4" orient="auto">
      <path d="M 0 0 L 11 4 L 0 8 Z" fill="#d97706" />
    </marker>
    <marker id="arr-red" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="8" refX="9" refY="4" orient="auto">
      <path d="M 0 0 L 11 4 L 0 8 Z" fill="#dc2626" />
    </marker>
    ''')
    svg.append('</defs>')

    # Background canvas: white, zero outer border box
    svg.append('<rect x="0" y="0" width="1600" height="1420" fill="#ffffff" />')

    # 0. TOP ARCHITECTURAL PRINCIPLE HEADER
    svg.append('<rect x="12" y="10" width="1576" height="46" rx="6" fill="#f8fafc" stroke="#64748b" stroke-width="3.5" />')
    svg.append('<text x="26" y="42" class="font-main h-principle">ARCHITECTURAL PARADIGM:</text>')
    svg.append('<text x="395" y="42" class="font-main t-principle">&#8226; Detection: Statistical / ML</text>')
    svg.append('<text x="765" y="42" class="font-main t-principle">&#8226; Reasoning: Probabilistic (Swarm)</text>')
    svg.append('<text x="1205" y="42" class="font-main hl-principle">&#8226; Authorisation: Deterministic</text>')

    # TIER 1: TELEMETRY INGESTION & TOPOLOGY REPRESENTATION (y: 68 to 274, h: 206)
    svg.append('<rect x="12" y="68" width="1576" height="206" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<rect x="12" y="68" width="1576" height="42" rx="8" fill="#e2e8f0" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<text x="26" y="98" class="font-main band-title">TIER 1: Telemetry Ingestion &amp; Topology Representation</text>')

    # Box 1.1: Suricata EVE Ingest (x: 24, w: 490)
    svg.append('<rect x="24" y="118" width="490" height="144" rx="6" fill="#ffffff" stroke="#94a3b8" stroke-width="3.2" />')
    svg.append('<text x="38" y="148" class="font-main box-title">Suricata EVE Telemetry Stream</text>')
    svg.append('<text x="38" y="178" class="font-main box-text">&#8226; Ingestion: live UNIX socket, tail, replay</text>')
    svg.append('<text x="38" y="206" class="font-main box-text">&#8226; Scenario datasets (25x&#8211;600x clock replay)</text>')
    svg.append('<text x="38" y="234" class="font-main box-text">&#8226; Normalizes EVE alerts, DNS, flow telemetry</text>')

    # Box 1.2: Asset & Threat Registry (x: 540, w: 500)
    svg.append('<rect x="540" y="118" width="500" height="144" rx="6" fill="#ffffff" stroke="#94a3b8" stroke-width="3.2" />')
    svg.append('<text x="554" y="148" class="font-main box-title">Asset &amp; Threat Intelligence</text>')
    svg.append('<text x="554" y="178" class="font-main box-text">&#8226; RFC1918 host asset registry &amp; tags</text>')
    svg.append('<text x="554" y="206" class="font-main box-text">&#8226; Protected asset tags (domain controllers)</text>')
    svg.append('<text x="554" y="234" class="font-main box-text">&#8226; CISA KEV feed mirror (local cache)</text>')

    # Box 1.3: Dynamic Topology Graph (x: 1066, w: 510)
    svg.append('<rect x="1066" y="118" width="510" height="144" rx="6" fill="#ffffff" stroke="#64748b" stroke-width="3.5" />')
    svg.append('<text x="1080" y="148" class="font-main box-title">Dynamic Topology Graph</text>')
    svg.append('<text x="1080" y="178" class="font-main box-text">&#8226; NetworkX graph with decay (0.995)</text>')
    svg.append('<text x="1080" y="206" class="font-main box-text">&#8226; PageRank structural host centrality</text>')
    svg.append('<text x="1080" y="234" class="font-main box-text">&#8226; Hop distance blast-radius metric</text>')


    # Flow Connector Tier 1 -> Tier 2
    svg.append('<line x1="800" y1="274" x2="800" y2="296" class="wire-blue" marker-end="url(#arr-blue)" />')
    svg.append('<rect x="680" y="275" width="240" height="20" fill="#ffffff" />')
    svg.append('<text x="800" y="291" class="font-main flow-lbl" fill="#1e40af" text-anchor="middle">Network Telemetry &amp; Graph Flow</text>')


    # TIER 2: SUBSYSTEM 1 - PREDICTIVE ENGINE (y: 298 to 518, h: 220)
    svg.append('<rect x="12" y="298" width="1576" height="220" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<rect x="12" y="298" width="1576" height="42" rx="8" fill="#e2e8f0" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<text x="26" y="328" class="font-main band-title">TIER 2: Subsystem 1 &#8212; Predictive Engine (Statistical &amp; Unsupervised ML)</text>')

    # Box 2.1: Feature Extraction (x: 24, w: 360)
    svg.append('<rect x="24" y="348" width="360" height="158" rx="6" fill="#ffffff" stroke="#94a3b8" stroke-width="3.2" />')
    svg.append('<text x="38" y="378" class="font-main box-title">Rolling Feature Extractor</text>')
    svg.append('<text x="38" y="408" class="font-main box-text">&#8226; 12 host dimensions (300 s)</text>')
    svg.append('<text x="38" y="436" class="font-main box-text">&#8226; Egress asymmetry &amp; peers</text>')
    svg.append('<text x="38" y="464" class="font-main box-text">&#8226; Port entropy &amp; fanout rate</text>')
    svg.append('<text x="38" y="492" class="font-main box-text-bold">&#8226; Beacon arrival regularity</text>')

    # Box 2.2: Isolation Forest Anomaly Detection (x: 406, w: 370)
    svg.append('<rect x="406" y="348" width="370" height="158" rx="6" fill="#ffffff" stroke="#475569" stroke-width="3.5" />')
    svg.append('<text x="420" y="378" class="font-main box-title">Isolation Forest Detector</text>')
    svg.append('<text x="420" y="408" class="font-main box-text">&#8226; Unsupervised host scoring</text>')
    svg.append('<text x="420" y="436" class="font-main box-text">&#8226; 120 decision estimators</text>')
    svg.append('<text x="420" y="464" class="font-main box-text">&#8226; Dynamic quantile (q &#8805; 0.93)</text>')
    svg.append('<text x="420" y="492" class="font-main box-text">&#8226; Warm-up: &#8805; 60 host events</text>')

    # Box 2.3: MITRE ATT&CK Mapping (x: 798, w: 370)
    svg.append('<rect x="798" y="348" width="370" height="158" rx="6" fill="#ffffff" stroke="#94a3b8" stroke-width="3.2" />')
    svg.append('<text x="812" y="378" class="font-main box-title">MITRE ATT&amp;CK Mapper</text>')
    svg.append('<text x="812" y="408" class="font-main box-text">&#8226; Deterministic signature rules</text>')
    svg.append('<text x="812" y="436" class="font-main box-text">&#8226; 23 ATT&amp;CK techniques</text>')
    svg.append('<text x="812" y="464" class="font-main box-text">&#8226; Kill-chain tactical progression</text>')
    svg.append('<text x="812" y="492" class="font-main box-text">&#8226; Reproducible severity map</text>')

    # Box 2.4: DBSCAN Clustering & Salience Gate (x: 1190, w: 386)
    svg.append('<rect x="1190" y="348" width="386" height="158" rx="6" fill="#ffffff" stroke="#334155" stroke-width="3.8" />')
    svg.append('<text x="1204" y="378" class="font-main box-title">DBSCAN &amp; Salience Gate</text>')
    svg.append('<text x="1204" y="408" class="font-main box-text">&#8226; 3D metric: time &#215; hops &#215; sev</text>')
    svg.append('<text x="1204" y="436" class="font-main box-text-bold" fill="#0f172a">&#8226; ~24:1 alert compression</text>')
    svg.append('<text x="1204" y="464" class="font-main box-text">&#8226; Salience admission filter</text>')
    svg.append('<text x="1204" y="492" class="font-main box-text">&#8226; Suppresses benign bursts</text>')


    # Flow Connector Tier 2 -> Tier 3
    svg.append('<line x1="800" y1="518" x2="800" y2="542" class="wire-blue" marker-end="url(#arr-blue)" />')
    svg.append('<rect x="660" y="520" width="280" height="20" fill="#ffffff" />')
    svg.append('<text x="800" y="536" class="font-main flow-lbl" fill="#1e40af" text-anchor="middle">Salient Incident Clusters (~24:1 Compressed)</text>')


    # TIER 3: SUBSYSTEM 2 - AGENTIC TRIAGE SWARM (y: 544 to 980, h: 436)
    svg.append('<rect x="12" y="544" width="1576" height="436" rx="8" fill="#eff6ff" stroke="#3b82f6" stroke-width="4.2" />')
    svg.append('<rect x="12" y="544" width="1576" height="42" rx="8" fill="#dbeafe" stroke="#3b82f6" stroke-width="4.2" />')
    svg.append('<text x="26" y="574" class="font-main band-title" fill="#1e3a8a">TIER 3: Subsystem 2 &#8212; Multi-Role Agentic Triage Swarm (LangGraph State Machine)</text>')

    # Row 1 of Agents: 1. Normalizer -> 2. Threat Intel -> 3. Correlation Analyst (Left to Right)
    # Agent 1 (x: 24, w: 490, y: 594, h: 98)
    svg.append('<rect x="24" y="594" width="490" height="98" rx="6" fill="#ffffff" stroke="#93c5fd" stroke-width="3.2" />')
    svg.append('<text x="38" y="624" class="font-main box-title">1. AlertNormalizer</text>')
    svg.append('<rect x="360" y="604" width="140" height="26" rx="4" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.6" />')
    svg.append('<text x="372" y="623" class="font-main badge-lbl" fill="#475569">Deterministic</text>')
    svg.append('<text x="38" y="652" class="font-main box-text">&#8226; Deduplicates burst alerts in batch</text>')
    svg.append('<text x="38" y="680" class="font-main box-text">&#8226; Masks RFC1918 IPs to asset tags</text>')

    # Agent 2 (x: 540, w: 500, y: 594, h: 98)
    svg.append('<rect x="540" y="594" width="500" height="98" rx="6" fill="#ffffff" stroke="#93c5fd" stroke-width="3.2" />')
    svg.append('<text x="554" y="624" class="font-main box-title">2. ThreatIntelEnricher</text>')
    svg.append('<rect x="886" y="604" width="140" height="26" rx="4" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.6" />')
    svg.append('<text x="898" y="623" class="font-main badge-lbl" fill="#475569">Deterministic</text>')
    svg.append('<text x="554" y="652" class="font-main box-text">&#8226; SQLite TTL reputation cache</text>')
    svg.append('<text x="554" y="680" class="font-main box-text">&#8226; Strict privacy: zero RFC1918 egress</text>')

    # Agent 3 (x: 1066, w: 510, y: 594, h: 98)
    svg.append('<rect x="1066" y="594" width="510" height="98" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="3.2" />')
    svg.append('<text x="1080" y="624" class="font-main box-title">3. CorrelationAnalyst</text>')
    svg.append('<rect x="1410" y="604" width="150" height="26" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.6" />')
    svg.append('<text x="1424" y="623" class="font-main badge-lbl" fill="#1d4ed8">LLM Agent</text>')
    svg.append('<text x="1080" y="652" class="font-main box-text">&#8226; Synthesises attack narrative</text>')
    svg.append('<text x="1080" y="680" class="font-main box-text">&#8226; Evaluates kill-chain progression</text>')

    # Arrow 1->2
    svg.append('<line x1="514" y1="643" x2="538" y2="643" class="wire-gray" marker-end="url(#arr-gray)" />')
    # Arrow 2->3
    svg.append('<line x1="1040" y1="643" x2="1064" y2="643" class="wire-gray" marker-end="url(#arr-gray)" />')


    # Serpentine Row 2: 6. PolicyGuardian (Left) <- 5. VerdictAgent (Center) <- 4. HypothesisGenerator (Right)
    # Arrow from 3 (Top Right) directly down to 4 (Bottom Right):
    svg.append('<line x1="1321" y1="692" x2="1321" y2="722" class="wire-gray" marker-end="url(#arr-gray)" />')

    # Agent 4: HypothesisGenerator (x: 1066, w: 510, y: 724, h: 108)
    svg.append('<rect x="1066" y="724" width="510" height="108" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="3.2" />')
    svg.append('<text x="1080" y="754" class="font-main box-title">4. HypothesisGenerator</text>')
    svg.append('<rect x="1410" y="734" width="150" height="26" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.6" />')
    svg.append('<text x="1424" y="753" class="font-main badge-lbl" fill="#1d4ed8">LLM Agent</text>')
    svg.append('<text x="1080" y="784" class="font-main box-text">&#8226; Generates &#8805; 2 competing hypotheses</text>')
    svg.append('<text x="1080" y="812" class="font-main box-text">&#8226; Highlights explicit evidence gaps</text>')

    # Arrow 4 -> 5 (Right to Center)
    svg.append('<line x1="1066" y1="778" x2="1042" y2="778" class="wire-gray" marker-end="url(#arr-gray)" />')

    # Agent 5: VerdictAgent (x: 540, w: 500, y: 724, h: 108)
    svg.append('<rect x="540" y="724" width="500" height="108" rx="6" fill="#ffffff" stroke="#2563eb" stroke-width="3.5" />')
    svg.append('<text x="554" y="754" class="font-main box-title">5. VerdictAgent</text>')
    svg.append('<rect x="876" y="734" width="150" height="26" rx="4" fill="#eff6ff" stroke="#2563eb" stroke-width="1.6" />')
    svg.append('<text x="890" y="753" class="font-main badge-lbl" fill="#1d4ed8">LLM Agent</text>')
    svg.append('<text x="554" y="784" class="font-main box-text">&#8226; Decides status (ESCALATE / CONTAIN)</text>')
    svg.append('<text x="554" y="812" class="font-main box-text">&#8226; Proposes strict JSON containment action</text>')

    # Arrow 5 -> 6 (Center to Left)
    svg.append('<line x1="540" y1="778" x2="516" y2="778" class="wire-gray" marker-end="url(#arr-gray)" />')

    # Agent 6: PolicyGuardian Sole Authoriser (x: 24, w: 490, y: 718, h: 120)
    svg.append('<rect x="24" y="718" width="490" height="120" rx="6" fill="#fff7ed" stroke="#ea580c" stroke-width="4.5" />')
    svg.append('<text x="38" y="750" class="font-main box-title" fill="#9a3412">6. PolicyGuardian</text>')
    svg.append('<rect x="360" y="730" width="140" height="26" rx="4" fill="#ffedd5" stroke="#ea580c" stroke-width="1.6" />')
    svg.append('<text x="372" y="749" class="font-main badge-lbl" fill="#c2410c">Deterministic</text>')
    svg.append('<text x="38" y="780" class="font-main box-text" fill="#7c2d12">&#8226; 12 deterministic rules; non-LLM, fail-closed</text>')
    svg.append('<text x="38" y="806" class="font-main box-text" fill="#7c2d12">&#8226; Enforces scope, blast radius, asset tags</text>')
    svg.append('<text x="38" y="828" class="font-main box-text-bold" fill="#9a3412">&#8226; Sole authority: LLM output is proposal only</text>')

    # Red Self-Correction Feedback Loop (DENY path: 6 -> 5)
    # Direct short arrow from Box 6 (top-right) back to Box 5 (top-left)
    svg.append('<path d="M 460 718 L 460 702 L 600 702 L 600 722" class="wire-red" marker-end="url(#arr-red)" />')
    svg.append('<rect x="440" y="690" width="220" height="24" rx="4" fill="#ffffff" stroke="#dc2626" stroke-width="1.6" />')
    svg.append('<text x="550" y="707" class="font-main flow-lbl" fill="#dc2626" text-anchor="middle">DENY (max 3 retries)</text>')

    # Row 3: Agent 7 (Explainer) + Dual Orchestration Framework
    # Arrow from 6 directly down to 7:
    svg.append('<line x1="269" y1="838" x2="269" y2="852" class="wire-gray" marker-end="url(#arr-gray)" />')

    # Agent 7 (x: 24, w: 490, y: 854, h: 112)
    svg.append('<rect x="24" y="854" width="490" height="112" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="3.2" />')
    svg.append('<text x="38" y="884" class="font-main box-title">7. Explainer Agent</text>')
    svg.append('<rect x="350" y="864" width="150" height="26" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.6" />')
    svg.append('<text x="364" y="883" class="font-main badge-lbl" fill="#1d4ed8">LLM Agent</text>')
    svg.append('<text x="38" y="914" class="font-main box-text">&#8226; Generates operator incident summary</text>')
    svg.append('<text x="38" y="942" class="font-main box-text">&#8226; Maps observed activity to ATT&amp;CK matrix</text>')

    # Dual Execution Box (x: 540, w: 1036, y: 854, h: 112)
    svg.append('<rect x="540" y="854" width="1036" height="112" rx="6" fill="#ffffff" stroke="#64748b" stroke-width="3.5" />')
    svg.append('<text x="554" y="884" class="font-main box-title">Triage runners</text>')
    svg.append('<text x="554" y="914" class="font-main box-text">&#8226; Primary: LangGraph state machine with state checkpoints</text>')
    svg.append('<text x="554" y="940" class="font-main box-text">&#8226; Fallback: offline deterministic runner producing identical decision schemas</text>')


    # Route policy branches around the Explainer card.
    svg.append('<path d="M 160 838 L 160 845 L 19 845 L 19 998 L 160 998 L 160 1024" class="wire-amber" marker-end="url(#arr-amber)" />')
    svg.append('<rect x="90" y="988" width="140" height="22" rx="3" fill="#ffffff" stroke="#d97706" stroke-width="1.4" />')
    svg.append('<text x="160" y="1004" class="font-main flow-lbl" fill="#d97706" text-anchor="middle">ESCALATE</text>')

    svg.append('<path d="M 380 838 L 380 845 L 523 845 L 523 998 L 604 998 L 604 1024" class="wire-green" marker-end="url(#arr-green)" />')
    svg.append('<rect x="440" y="987" width="140" height="22" rx="3" fill="#ffffff" stroke="#16a34a" stroke-width="1.4" />')
    svg.append('<text x="510" y="1003" class="font-main flow-lbl" fill="#16a34a" text-anchor="middle">APPROVE</text>')


    # TIER 4: GOVERNANCE, SAFE EXECUTION, AUDIT & COCKPIT (y: 1030 to 1340, h: 310)
    svg.append('<rect x="12" y="1030" width="1576" height="310" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<rect x="12" y="1030" width="1576" height="42" rx="8" fill="#e2e8f0" stroke="#64748b" stroke-width="4.0" />')
    svg.append('<text x="26" y="1060" class="font-main band-title">TIER 4: Governance Gateways, Cryptographic Auditing &amp; Operator Cockpit</text>')

    # Box 4.1: HITL Gate (x: 24, w: 375, y: 1084, h: 240)
    svg.append('<rect x="24" y="1084" width="375" height="240" rx="6" fill="#fffbeb" stroke="#d97706" stroke-width="4.0" />')
    svg.append('<text x="38" y="1118" class="font-main box-title" fill="#92400e">Analyst approval</text>')
    svg.append('<text x="38" y="1152" class="font-main box-text" fill="#78350f">&#8226; Suspends run on ESCALATE</text>')
    svg.append('<text x="38" y="1182" class="font-main box-text" fill="#78350f">&#8226; Blast radius &gt; threshold</text>')
    svg.append('<text x="38" y="1212" class="font-main box-text" fill="#78350f">&#8226; Web cockpit approval modal</text>')
    svg.append('<text x="38" y="1242" class="font-main box-text" fill="#78350f">&#8226; Re-validates rules before apply</text>')
    svg.append('<text x="38" y="1272" class="font-main box-text-bold" fill="#78350f">&#8226; Duplicate decisions folded</text>')
    svg.append('<text x="38" y="1302" class="font-main box-sub" fill="#92400e">&#8226; Operator override capability</text>')

    # Box 4.2: Safe Action Executor (x: 419, w: 370, y: 1084, h: 240)
    svg.append('<rect x="419" y="1084" width="370" height="240" rx="6" fill="#f0fdf4" stroke="#16a34a" stroke-width="4.0" />')
    svg.append('<text x="433" y="1118" class="font-main box-title" fill="#14532d">Safe Action Executor</text>')
    svg.append('<text x="433" y="1152" class="font-main box-text" fill="#14532d">&#8226; Simulation-first execution</text>')
    svg.append('<text x="433" y="1182" class="font-main box-text" fill="#14532d">&#8226; ISOLATE / BLOCK / RESTART</text>')
    svg.append('<text x="433" y="1212" class="font-main box-text" fill="#14532d">&#8226; Safe fallback: MONITOR action</text>')
    svg.append('<text x="433" y="1242" class="font-main box-text" fill="#14532d">&#8226; Dynamic topology updates</text>')
    svg.append('<text x="433" y="1272" class="font-main box-text" fill="#14532d">&#8226; Zero raw shell execution</text>')
    svg.append('<text x="433" y="1302" class="font-main box-sub" fill="#14532d">&#8226; Deterministic containment</text>')

    # Box 4.3: Cryptographic Audit Ledger (x: 809, w: 380, y: 1084, h: 240)
    svg.append('<rect x="809" y="1084" width="380" height="240" rx="6" fill="#ffffff" stroke="#15803d" stroke-width="4.0" />')
    svg.append('<text x="823" y="1118" class="font-main box-title">Audit Ledger</text>')
    svg.append('<rect x="1035" y="1098" width="145" height="26" rx="4" fill="#dcfce7" stroke="#15803d" stroke-width="1.6" />')
    svg.append('<text x="1045" y="1117" class="font-main badge-lbl" fill="#15803d">SHA-256</text>')
    svg.append('<text x="823" y="1152" class="font-main box-text">&#8226; Append-only JSONL hash chain</text>')
    svg.append('<text x="823" y="1182" class="font-main box-text">&#8226; Hashes proposals &amp; decisions</text>')
    svg.append('<text x="823" y="1212" class="font-main box-text">&#8226; Cryptographic parent hash</text>')
    svg.append('<text x="823" y="1242" class="font-main box-text">&#8226; Standalone verification tool</text>')
    svg.append('<text x="823" y="1272" class="font-main box-text">&#8226; Detects any record tampering</text>')
    svg.append('<text x="823" y="1302" class="font-main box-sub">&#8226; Zero external verification keys</text>')

    # Box 4.4: Persistence & Operator Cockpit (x: 1209, w: 367, y: 1084, h: 240)
    svg.append('<rect x="1209" y="1084" width="367" height="240" rx="6" fill="#ffffff" stroke="#2563eb" stroke-width="4.0" />')
    svg.append('<text x="1223" y="1118" class="font-main box-title" fill="#1e40af">Operator Cockpit &amp; API</text>')
    svg.append('<text x="1223" y="1152" class="font-main box-text">&#8226; FastAPI REST (51 routes)</text>')
    svg.append('<text x="1223" y="1182" class="font-main box-text">&#8226; Argon2id + HttpOnly cookies</text>')
    svg.append('<text x="1223" y="1212" class="font-main box-text">&#8226; WebSocket telemetry bus</text>')
    svg.append('<text x="1223" y="1242" class="font-main box-text">&#8226; 2D DAG &amp; 3D Threat Graph</text>')
    svg.append('<text x="1223" y="1272" class="font-main box-text">&#8226; SQLite persistence in WAL mode</text>')
    svg.append('<text x="1223" y="1302" class="font-main box-sub" fill="#1e40af">&#8226; Local dashboard assets</text>')

    # Internal Tier 4 Connectors: HITL Approval -> Executor
    svg.append('<line x1="399" y1="1204" x2="417" y2="1204" class="wire-green" marker-end="url(#arr-green)" />')
    # Executor -> Audit Ledger
    svg.append('<line x1="789" y1="1204" x2="807" y2="1204" class="wire-gray" marker-end="url(#arr-gray)" />')
    # Audit Ledger -> Persistence/Cockpit
    svg.append('<line x1="1189" y1="1204" x2="1207" y2="1204" class="wire-blue" marker-end="url(#arr-blue)" />')


    # 5. BOTTOM SYSTEM ASSURANCES FOOTER
    svg.append('<rect x="12" y="1354" width="1576" height="52" rx="6" fill="#f1f5f9" stroke="#64748b" stroke-width="3.5" />')
    svg.append('<text x="26" y="1389" class="font-main h-principle">LOCAL REPLAY</text>')
    svg.append('<text x="290" y="1389" class="font-main box-text">&#8226; Dashboard assets bundled locally</text>')
    svg.append('<text x="910" y="1389" class="font-main box-text">&#8226; Non-LLM deterministic authorisation</text>')
    svg.append('<text x="1380" y="1389" class="font-main box-text">&#8226; Offline replay</text>')

    svg.append('</svg>')
    return '\n'.join(line.rstrip() for line in '\n'.join(svg).splitlines())

def main():
    chrome = os.environ.get("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chrome")
    if not chrome and os.environ.get("ProgramFiles"):
        windows_chrome = Path(os.environ["ProgramFiles"]) / "Google" / "Chrome" / "Application" / "chrome.exe"
        if windows_chrome.is_file():
            chrome = str(windows_chrome)
    if not chrome:
        raise SystemExit("Install Chrome or set CHROME_BIN to the Chrome executable.")

    out_dir = os.path.abspath('docs/figures')
    os.makedirs(out_dir, exist_ok=True)

    svg_path = os.path.join(out_dir, 'fig1_system_architecture.svg')
    svg_content = build_svg_serpentine()
    with open(svg_path, 'w', encoding='utf-8') as f:
        f.write(svg_content)
    print(f'Wrote SVG to {svg_path}')

    # 160 mm x 142 mm
    # 6.2992 in x 5.5906 in
    # At 300 DPI: 1890 px x 1677 px
    # At 600 DPI: 3780 px x 3354 px

    html_path = os.path.join(out_dir, 'render_wrapper.html')
    html_content = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>TriageLattice architecture</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ background: #ffffff; width: 1890px; height: 1677px; overflow: hidden; }}
  svg {{ width: 1890px; height: 1677px; display: block; }}
  @page {{ size: 160mm 142mm; margin: 0; }}
  @media print {{ body, svg {{ width: 159.9mm; height: 141.9mm; }} }}
</style>
</head>
<body>
{svg_content}
</body>
</html>'''
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_content)

    png_300_path = os.path.join(out_dir, 'fig1_system_architecture_300dpi.png')
    pdf_path = os.path.join(out_dir, 'fig1_system_architecture.pdf')

    # Render 300 DPI PNG
    cmd_png = [
        chrome,
        '--headless=new',
        f'--screenshot={png_300_path}',
        '--window-size=1890,1677',
        '--hide-scrollbars',
        '--force-device-scale-factor=1',
        'file:///' + html_path.replace('\\', '/')
    ]
    subprocess.run(cmd_png, check=True)

    if os.path.exists(png_300_path):
        img = Image.open(png_300_path)
        img.save(png_300_path, dpi=(300, 300))
        print(f'Saved 300 DPI PNG: {png_300_path} (size: {img.size})')

    # Render 600 DPI PNG
    html_600_path = os.path.join(out_dir, 'render_wrapper_600.html')
    html_600_content = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>TriageLattice architecture</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ background: #ffffff; width: 3780px; height: 3354px; overflow: hidden; }}
  svg {{ width: 3780px; height: 3354px; display: block; }}
</style>
</head>
<body>
{svg_content}
</body>
</html>'''
    with open(html_600_path, 'w', encoding='utf-8') as f:
        f.write(html_600_content)

    png_600_path = os.path.join(out_dir, 'fig1_system_architecture_600dpi.png')
    cmd_png600 = [
        chrome,
        '--headless=new',
        f'--screenshot={png_600_path}',
        '--window-size=3780,3354',
        '--hide-scrollbars',
        '--force-device-scale-factor=1',
        'file:///' + html_600_path.replace('\\', '/')
    ]
    subprocess.run(cmd_png600, check=True)
    if os.path.exists(png_600_path):
        img600 = Image.open(png_600_path)
        img600.save(png_600_path, dpi=(600, 600))
        print(f'Saved 600 DPI PNG: {png_600_path} (size: {img600.size})')

    # Render vector PDF
    cmd_pdf = [
        chrome,
        '--headless=new',
        f'--print-to-pdf={pdf_path}',
        '--no-pdf-header-footer',
        'file:///' + html_path.replace('\\', '/')
    ]
    subprocess.run(cmd_pdf, check=True)
    print(f'Saved vector PDF: {pdf_path}')

    # Clean temporary html wrappers
    if os.path.exists(html_path):
        os.remove(html_path)
    if os.path.exists(html_600_path):
        os.remove(html_600_path)

if __name__ == '__main__':
    main()
