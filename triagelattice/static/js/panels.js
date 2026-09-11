/* Panel wiring: every DOM surface that is not a modal.

   One rule runs through the whole file: **render from state, never from the
   event**.  WebSocket frames, polled snapshots and user actions all land in the
   store (state.js) and the renderers subscribe to it, so a reconnect or a
   refresh cannot leave two panels disagreeing about what happened. */

import { API, api, tryApi } from "./api.js";
import { auth } from "./auth.js";
import {
  actionSummary, clock, duration, esc, externalRefs, fixed, geoChip, initials, kevBadge, num,
  pct, timeAgo, truncate,
} from "./format.js";
import { icon } from "./icons.js";
import { emit, filteredIncidents, on, set, state, upsertEscalation } from "./state.js";
import { openEscalation, openIncident, toast } from "./modals.js";
import { exportForensic } from "./forensic.js";
import { selectedIncidentId } from "./hotkeys.js";
import { VIZ_PALETTE, withAlpha } from "./viz-state.js";
import { renderDag } from "./viz-dag.js";
import { graph3d } from "./graph3d.js";

const $ = (id) => document.getElementById(id);

// header
function renderHeader() {
  const ws = state.ws.status;
  const pill = $("pill-ws");
  if (pill) {
    pill.className = `pill ${ws === "live" ? "ok live" : ws === "reconnecting" ? "warn" : ws === "unauthenticated" ? "bad" : ""}`;
    const attempt = state.ws.attempt || 0;
    const nextIn = state.ws.nextRetryMs ? Math.round(state.ws.nextRetryMs / 1000) : null;
    // While the socket is down the pill carries the schedule, not a vibe: the
    // operator should be able to read when the next attempt lands.
    pill.querySelector("b").textContent =
      ws === "live" ? "live" : ws === "reconnecting" && attempt ? `retry ${attempt} · ${nextIn}s` : ws;
    const reconnects = state.ws.reconnects;
    pill.title = reconnects
      ? `${reconnects} reconnect(s) so far${attempt ? `: attempt ${attempt}, next in ${nextIn}s` : ""}`
      : "event stream connected";
  }

  const metrics = state.metrics || {};
  const hw = metrics.hardware || state.system?.hardware || {};
  const profilePill = $("pill-profile");
  if (profilePill) {
    profilePill.className = `pill ${hw.profile === "CONSTRAINED" ? "warn" : "ok"}`;
    profilePill.querySelector("b").textContent = hw.profile || "--";
    profilePill.title = (hw.reasons || []).join(" · ");
  }

  const llm = metrics.llm || {};
  const providerPill = $("pill-provider");
  if (providerPill) {
    const real = Boolean(llm.is_llm);
    providerPill.className = `pill ${real ? "ok" : "warn"}`;
    // "offline (offline)" is what a suffix applied unconditionally looks like.
    // The suffix carries information only when a *named* cloud provider has
    // degraded to the deterministic engine: that is the state worth flagging.
    const providerName = llm.provider || state.system?.provider?.provider || "--";
    providerPill.querySelector("b").textContent =
      real || providerName === "offline" ? providerName : `${providerName} (offline)`;
    providerPill.title = real
      ? `real model: ${llm.model || "?"}`
      : "deterministic offline reasoner: complete runs, no API key, no cost";
    // The badge is two lines: provider on top, model underneath.  "Which LLM
    // is running" is a question about the model, and a tooltip is not an
    // answer an executive can screenshot.
    const model = llm.model || state.system?.provider?.model || "";
    const modelEl = $("pill-provider-model");
    if (modelEl) modelEl.textContent = model || (real ? "--" : "deterministic");
  }

  const budget = llm.budget || {};
  const budgetPill = $("pill-budget");
  if (budgetPill) {
    const spent = Number(budget.spent_usd || 0);
    const limit = Number(budget.limit_usd || 0);
    const ratio = limit ? spent / limit : 0;
    budgetPill.className = `pill ${ratio > 0.8 ? "bad" : ratio > 0.5 ? "warn" : "ok"}`;
    budgetPill.querySelector("b").textContent = `$${spent.toFixed(2)} / $${limit.toFixed(2)}`;
  }

  const policy = metrics.policy || {};
  const auditPill = $("pill-audit");
  if (auditPill) {
    const valid = state.auditValid !== false;
    auditPill.className = `pill ${valid ? "ok" : "bad"}`;
    auditPill.querySelector("b").textContent = valid ? `${policy.audit_records ?? state.auditCount ?? 0} valid` : "CHAIN BROKEN";
  }

  const escalations = (state.escalations || []).filter((e) => e.status === "PENDING");
  const escPill = $("pill-escalations");
  if (escPill) {
    escPill.style.display = escalations.length ? "inline-flex" : "none";
    escPill.className = "pill warn";
    escPill.querySelector("b").textContent = String(escalations.length);
  }

  const apiPill = $("pill-api");
  if (apiPill) {
    const health = state.apiHealth || { failures: 0 };
    apiPill.style.display = health.lastError && health.failures ? "inline-flex" : "none";
    apiPill.className = "pill bad";
    const target = apiPill.querySelector("b");
    if (target) target.textContent = health.lastPath || "--";
    apiPill.title = health.lastError || "";
  }

  const user = auth.user;
  const badge = $("user-badge");
  if (badge && user) {
    badge.className = `user-badge role-${user.role}`;
    badge.querySelector(".avatar").textContent = initials(user.username);
    badge.querySelector(".who b").textContent = user.username;
    badge.querySelector(".who span").textContent = user.role;
    badge.title = `permissions: ${Object.entries(user.permissions || {})
      .filter(([, v]) => v).map(([k]) => k).join(", ")}`;
  }
  const authPill = $("pill-auth");
  if (authPill && user) {
    authPill.className = `pill ${user.role === "admin" ? "ok" : user.role === "analyst" ? "live" : "warn"}`;
    authPill.querySelector("b").textContent = user.role;
    authPill.title = "authenticated session (JWT, 15-min access token)";
  }
}

/** Apply role gating to every control that performs a privileged action. */
export function applyRoleGating() {
  const rules = [
    ["[data-perm='control_demo']", "control_demo"],
    ["[data-perm='policy_whatif']", "policy_whatif"],
    ["[data-perm='switch_provider']", "switch_provider"],
    ["[data-perm='manage_integrations']", "manage_integrations"],
    ["[data-perm='revert_execution']", "revert_execution"],
    ["[data-perm='decide_escalations']", "decide_escalations"],
  ];
  for (const [selector, permission] of rules) {
    document.querySelectorAll(selector).forEach((node) => {
      const allowed = auth.can(permission);
      node.disabled = !allowed;
      node.classList.toggle("gated", !allowed);
      node.title = allowed ? "" : `requires a role with '${permission}'`;
    });
  }
  document.body.dataset.role = auth.role || "anonymous";
}

// metrics HUD + system pulse
export function renderMetrics() {
  const metrics = state.metrics || {};
  const pipeline = metrics.pipeline || {};
  const predictive = metrics.predictive || {};
  const policy = metrics.policy || {};
  const runs = metrics.db?.runs || {};

  const alerts = predictive.alerts_seen ?? pipeline.alerts ?? 0;
  if ($("kpi-alerts")) $("kpi-alerts").textContent = num(alerts);
  if ($("kpi-compression")) {
    $("kpi-compression").textContent = predictive.compression_ratio
      ? `${num(predictive.alerts_seen)} alerts → ${num(predictive.incidents_created)} incidents (${pct(predictive.compression_ratio, 1)} ratio)`
      : "awaiting traffic";
  }
  if ($("kpi-incidents")) $("kpi-incidents").textContent = num(state.incidents.length || predictive.incidents_created || 0);
  if ($("kpi-incidents-sub")) {
    const byStatus = {};
    state.incidents.forEach((i) => { byStatus[i.status] = (byStatus[i.status] || 0) + 1; });
    $("kpi-incidents-sub").textContent = Object.entries(byStatus).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(" · ") || "none yet";
  }
  if ($("kpi-latency")) $("kpi-latency").textContent = runs.avg_latency_s ? `${fixed(runs.avg_latency_s, 2)}s` : "-";
  if ($("kpi-latency-sub")) {
    $("kpi-latency-sub").textContent = runs.max_latency_s
      ? `max ${fixed(runs.max_latency_s, 1)}s · target < 60s`
      : "target < 60s";
  }
  if ($("kpi-denials")) $("kpi-denials").textContent = num(policy.deny || 0);
  if ($("kpi-policy-sub")) {
    $("kpi-policy-sub").textContent = `${num(policy.approve || 0)} approved · ${num(policy.escalate || 0)} escalated · ${num(policy.rules || 12)} rules`;
  }
  if ($("kpi-graph")) {
    const graph = metrics.predictive?.graph || {};
    $("kpi-graph").textContent = num(graph.nodes || 0);
    $("kpi-graph-sub").textContent = `${num(graph.edges || 0)} edges · density ${fixed(graph.density || 0, 3)}`;
  }
  if ($("kpi-anomalies")) {
    const detector = predictive.detector || {};
    const flagged = (state.graph?.flagged || []).length;
    $("kpi-anomalies").textContent = num(flagged);
    $("kpi-anom-sub").textContent = detector.fitted
      ? `Isolation Forest · threshold ${fixed(detector.threshold || 0, 3)}`
      : "detector warming up";
  }
  if ($("uptime")) $("uptime").textContent = `${duration(metrics.uptime_s || 0)} uptime`;
  if ($("pipeline-status")) {
    const paused = pipeline.paused ? "paused" : "running";
    $("pipeline-status").textContent =
      `${state.system?.hardware?.profile || ""} · ${paused} · queue ${pipeline.queue_depth ?? 0}`;
  }
  renderHeader();
}

export function pushPulseSample(eventsPerSecond) {
  state.pulse.rate = eventsPerSecond;
  state.pulse.series.push(eventsPerSecond);
  if (state.pulse.series.length > 140) state.pulse.series.shift();
  drawPulse();
  if ($("pulse-rate")) $("pulse-rate").textContent = `${eventsPerSecond.toFixed(1)} ev/s`;
}

function drawPulse() {
  const canvas = $("pulse-canvas");
  if (!canvas) return;
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 220;
  const height = 46;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const series = state.pulse.series.length > 1 ? state.pulse.series : [0, 0];
  const max = Math.max(1, ...series);
  // One accent for the metric channel: a two-hue gradient said "decorative",
  // and the trace is a reading, not a decoration.
  const INK = withAlpha(VIZ_PALETTE.critical, 0.90);   // --focus, the metric channel
  const INK_FILL = withAlpha(VIZ_PALETTE.critical, 0.10);

  const d3lib = window.d3;
  if (d3lib?.line && d3lib?.area) {
    // The vendored D3 bundle does the path maths: one place, one curve policy.
    const x = d3lib.scaleLinear().domain([0, series.length - 1]).range([0, width]);
    const y = d3lib.scaleLinear().domain([0, max]).range([height - 3, 4]);
    const curve = d3lib.curveMonotoneX;
    const line = new Path2D(d3lib.line().x((_, i) => x(i)).y((v) => y(v)).curve(curve)(series));
    const area = new Path2D(
      d3lib.area().x((_, i) => x(i)).y0(height).y1((v) => y(v)).curve(curve)(series),
    );
    ctx.fillStyle = INK_FILL;
    ctx.fill(area);
    ctx.strokeStyle = INK;
    ctx.lineWidth = 1.6;
    ctx.stroke(line);
    return;
  }

  // No D3 (script blocked, trimmed build): the same picture by hand.
  ctx.beginPath();
  series.forEach((value, index) => {
    const px = (index / Math.max(1, series.length - 1)) * width;
    const py = height - (value / max) * (height - 7) - 3;
    if (index === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  });
  ctx.strokeStyle = INK;
  ctx.lineWidth = 1.6;
  ctx.stroke();
  ctx.lineTo(width, height);
  ctx.lineTo(0, height);
  ctx.closePath();
  ctx.fillStyle = INK_FILL;
  ctx.fill();
}

// incident stream
/** Status → pill class.  Presentation lives here; the *contract* (which moves
    are legal, what a state means) is published by the server and never guessed. */
const STATUS_TONE = {
  NEW: "status-open",
  TRIAGING: "status-triaging",
  AWAITING_HUMAN: "status-awaiting",
  INVESTIGATING: "status-investigating",
  CONTAINED: "status-contained",
  RESOLVED: "status-resolved",
  FALSE_POSITIVE: "status-false",
  DISMISSED: "status-resolved",
  FAILED: "status-failed",
};

export function renderIncidents() {
  const list = $("incident-list");
  if (!list) return;
  const incidents = filteredIncidents();
  if ($("incident-count")) {
    $("incident-count").textContent = `${incidents.length}/${state.incidents.length}`;
  }
  if (!incidents.length) {
    // Three states, not one: nothing yet (and we are still asking), nothing
    // matches the filter, and nothing at all.  "No incidents yet" shown before
    // the first response arrives is a lie the operator reads as a quiet network.
    list.innerHTML = state.loading.incidents
      ? `<div class="skeleton-list" aria-busy="true" aria-label="loading incidents">
           ${'<div class="skeleton-row"></div>'.repeat(4)}
         </div>`
      : `<div class="empty-state">${
          state.incidents.length ? "No incident matches the filter." : "No incidents yet: launch a scenario."
        }</div>`;
    return;
  }

  const fresh = freshKeys("incidents", incidents.map((i) => i.incident_id));

  list.innerHTML = incidents.map((incident) => {
    const selected = state.selectedIncident === incident.incident_id;
    const severity = (incident.severity || "").toUpperCase();
    const severityClass = severity === "CRITICAL" ? "critical"
      : severity === "HIGH" || severity === "MEDIUM" ? "anomaly" : "low";
    const techniques = (incident.techniques || []).slice(0, 3)
      .map((t) => `<span class="pill-tag tech">${esc(t)}</span>`).join("");
    const blast = (incident.member_hosts || []).length;
    // An ANOMALY tag is a claim about the detector, so it is derived from the
    // detector's own threshold (published in /api/metrics) rather than from
    // severity: an incident can be severe without being anomalous.
    const threshold = state.metrics?.predictive?.detector?.threshold ?? 0.55;
    const anomalous = Number(incident.anomaly_score || 0) >= threshold;
    const status = (incident.status || "NEW").toUpperCase();
    // The analyst lifecycle gets its own tone: emerald for closed, amber for
    // "a person must look", indigo for "a person is looking".  A worklist where
    // INVESTIGATING and CONTAINED look the same is a worklist nobody scans.
    const statusClass = STATUS_TONE[status] || "status-open";
    const statusLabel = status.replace(/_/g, " ");
    return `
      <li class="incident sev-${severity.toLowerCase()}${selected ? " selected" : ""}${fresh.has(incident.incident_id) ? " fresh" : ""}"
          data-incident="${esc(incident.incident_id)}" tabindex="0" role="button"
          aria-pressed="${selected ? "true" : "false"}"
          aria-label="${esc(severity)} incident ${esc(incident.incident_id)} on ${esc(incident.anchor_host || "unknown")}">
        <div class="inc-head">
          <span class="inc-id">${esc(incident.incident_id)}</span>
          <span class="pill-tag ${severityClass}">${esc(severity || "--")}</span>
        </div>
        <div class="inc-host">
          <svg class="icon" aria-hidden="true"><use href="#i-server"></use></svg>
          <span class="host-ip">${esc(incident.anchor_host || "unknown")}</span>
          ${incident.hostname ? `<span class="host-name">${esc(incident.hostname)}</span>` : ""}
        </div>
        ${externalRefs(incident)}
        <div class="inc-stats">
          <span class="stat" title="alerts correlated into this incident">
            <svg class="icon" aria-hidden="true"><use href="#i-activity"></use></svg>${esc(num(incident.alert_count || 0))} alerts
          </span>
          <span class="stat" title="hosts inside the blast radius">
            <svg class="icon" aria-hidden="true"><use href="#i-share-2"></use></svg>blast ${esc(num(blast))}
          </span>
          <span class="stat" title="first seen">
            <svg class="icon" aria-hidden="true"><use href="#i-clock"></use></svg>${esc(timeAgo(incident.created_at))}
          </span>
        </div>
        <div class="inc-foot">
          ${kevBadge(incident.kev)}
          ${anomalous ? `<span class="pill-tag anomaly" title="Isolation Forest scored this host ${esc(fixed(incident.anomaly_score, 3))}, at or above the detector threshold">ANOMALY</span>` : ""}
          <span class="pill-tag ${statusClass}">${esc(statusLabel)}</span>
          ${techniques}
        </div>
      </li>`;
  }).join("");

  list.querySelectorAll("[data-incident]").forEach((node) => {
    // One gesture, two jobs, because the demo script promises exactly this:
    // "click the incident in the stream → the drawer opens with the report".
    // Selecting is what focuses the graph; opening is what shows the report and
    // the external-context block.  `openIncident` had no caller at all before
    // this: the drawer was built, styled, exported and unreachable, so the KEV
    // badge and the geo rows never appeared on the incident-details surface the
    // specification asks for.
    const select = () => {
      selectIncident(node.dataset.incident);
      openIncident(node.dataset.incident);
    };
    node.addEventListener("click", select);
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); }
    });
  });
}

export function selectIncident(incidentId) {
  if (!incidentId) return;
  const incident = state.incidents.find((i) => i.incident_id === incidentId);
  const focusHosts = incident
    ? [...new Set([incident.anchor_host, ...(incident.member_hosts || [])].filter(Boolean))]
    : [];
  const same = state.selectedIncident === incidentId;
  set({
    selectedIncident: same ? null : incidentId,
    focusHosts: same ? [] : focusHosts,
  }, "focus");

  const banner = $("focus-banner");
  if (banner) {
    banner.classList.toggle("show", Boolean(state.selectedIncident));
    if (state.selectedIncident && incident) {
      $("focus-text").textContent =
        `Focus: ${incident.incident_id}: ${focusHosts.length} host(s) in scope, ` +
        `${incident.severity || "?"} severity, ${incident.status || ""}`;
    }
    const ext = $("focus-ext");
    if (ext) {
      // The addresses in the *incident*, not the hosts: this is the one place
      // in the stream where an external address is named, so it is also the
      // place where saying what it is costs nothing.
      ext.innerHTML = state.selectedIncident && incident
        ? `${kevBadge(incident.kev)}${Object.entries(incident.geo || {})
            .slice(0, 3)
            .map(([ip, geo]) => geoChip(ip, geo))
            .join("")}`
        : "";
    }
  }
  renderIncidents();
  redrawGraph();
  if (state.selectedIncident && incident) {
    graph3d.focus(incident.anchor_host);
    emit("focus:changed", { incidentId: state.selectedIncident, focusHosts });
  } else if (graph3d.available) {
    graph3d.clearFocus();
  }
}

// decision trace + human queue
// render churn

/** Which of these keys were not on screen at the previous render?
 *
 *  These lists are rebuilt with innerHTML whenever anything arrives, which is
 *  how a build-step-free panel works.  The catch is the entrance animation: a
 *  freshly inserted `<li>` replays it, and a *running* CSS animation outranks
 *  a `:hover` transform: so re-animating rows that were already on screen made
 *  the timeline flicker and swallowed the hover lift for up to 400 ms.  Marking
 *  only genuinely new rows keeps both the pop-in and the hover honest.
 */
const seen = { incidents: new Set(), trace: new Set() };

function freshKeys(listName, keys) {
  const store = seen[listName];
  const fresh = new Set(keys.filter((key) => !store.has(key)));
  store.clear();                       // prune keys that have scrolled away
  keys.forEach((key) => store.add(key));
  return fresh;
}

// decision trace: vertical step timeline

/** Which Lucide glyph belongs to which agent in the chain. */
const AGENT_ICONS = {
  AlertNormalizer: "i-filter",
  CorrelationAnalyst: "i-share-2",
  HypothesisGenerator: "i-brain-circuit",
  VerdictAgent: "i-scale",
  PolicyGuardian: "i-gavel",
  Explainer: "i-scroll-text",
  human_gate: "i-hand",
  HumanGate: "i-hand",
  execute: "i-zap",
  Executor: "i-zap",
  pipeline: "i-activity",
};

/** Badge vocabulary for a timeline step.  APPROVED / ESCALATED / DENIED are
    verdicts; DONE and FAILED describe the non-decision steps (a normaliser or
    an explainer has not approved anything, and saying so would be a lie). */
const STEP_STATUS = {
  APPROVED: { label: "APPROVED", cls: "approved" },
  ESCALATED: { label: "ESCALATED", cls: "escalated" },
  DENIED: { label: "DENIED", cls: "denied" },
  DONE: { label: "DONE", cls: "done" },
  FAILED: { label: "FAILED", cls: "failed" },
};

/**
 * Derive a step's badge from what the trace entry actually carries.
 *
 * Order matters: an explicit verdict (what the PolicyGuardian returned, or
 * what a human decided) outranks anything inferred from the title, and a
 * decision payload outranks the title text.
 */
export function stepStatus(entry) {
  const explicit = String(entry.verdict || entry.status || "").toUpperCase();
  if (explicit.startsWith("APPROV")) return STEP_STATUS.APPROVED;
  if (explicit.startsWith("DEN") || explicit.startsWith("REJECT")) return STEP_STATUS.DENIED;
  if (explicit.startsWith("ESCAL")) return STEP_STATUS.ESCALATED;

  const payload = entry.payload || {};
  if (typeof payload.approved === "boolean") {
    return payload.approved ? STEP_STATUS.APPROVED : STEP_STATUS.DENIED;
  }
  if (entry.kind === "deny") return STEP_STATUS.DENIED;
  if (entry.kind === "error") return STEP_STATUS.FAILED;
  if (entry.kind === "execute") return STEP_STATUS.APPROVED;

  const title = String(entry.title || "").toUpperCase();
  if (title.includes("AWAITING HUMAN") || title.includes("ESCALATE")) return STEP_STATUS.ESCALATED;
  if (title.includes("REJECT") || title.includes("DENIED") || title.includes("DENY")) return STEP_STATUS.DENIED;
  if (title.includes("APPROV")) return STEP_STATUS.APPROVED;
  return STEP_STATUS.DONE;
}

export function renderTrace() {
  const list = $("trace-list");
  if (!list) return;
  const items = state.trace.slice(-60).reverse();
  if (!items.length) {
    list.innerHTML = `<div class="empty-state">The agent chain has not run yet. Launch a scenario to watch the swarm work.</div>`;
    return;
  }
  const keyOf = (entry) => entry.id
    || `${entry.agent || entry.node}|${entry.at || entry.started_at || ""}|${entry.title || ""}`;
  const fresh = freshKeys("trace", items.map(keyOf));

  list.innerHTML = items.map((entry) => {
    const agent = entry.agent || entry.node || "agent";
    const kind = entry.kind === "deny" ? "kind-deny"
      : entry.kind === "policy" ? "kind-policy"
      : entry.kind === "execute" ? "kind-execute"
      : entry.kind === "decision" ? "kind-decision" : "";
    const status = stepStatus(entry);
    const icon = AGENT_ICONS[agent] || AGENT_ICONS[entry.node] || "i-circle-dot";
    return `
      <li class="trace-step ${kind} ${entry.llm_used ? "llm" : ""}${fresh.has(keyOf(entry)) ? " fresh" : ""}">
        <div class="step-rail" aria-hidden="true"><span class="step-dot"></span></div>
        <div class="step-card">
          <div class="step-head">
            <svg class="icon" aria-hidden="true"><use href="#${icon}"></use></svg>
            <span class="step-agent">${esc(agent)}</span>
            ${entry.llm_used ? `<span class="pill-tag llm" title="this step called the language model">LLM</span>` : ""}
            <span class="step-badge ${status.cls}">${esc(status.label)}</span>
          </div>
          <div class="step-title">${esc(truncate(entry.title || "", 110))}</div>
          ${entry.detail ? `<div class="step-detail">${esc(truncate(entry.detail, 240))}</div>` : ""}
          <div class="step-meta">
            <span title="wall clock">
              <svg class="icon" aria-hidden="true"><use href="#i-clock"></use></svg>${esc(clock(entry.at || entry.started_at || entry.timestamp))}
            </span>
            ${entry.duration_ms ? `<span title="execution time">
              <svg class="icon" aria-hidden="true"><use href="#i-timer"></use></svg>${esc(fixed(entry.duration_ms, 1))} ms</span>` : ""}
            ${entry.tokens ? `<span title="model tokens">${esc(num(entry.tokens))} tok</span>` : ""}
            ${entry.incident_id ? `<span class="step-ref">${esc(entry.incident_id)}</span>` : ""}
          </div>
        </div>
      </li>`;
  }).join("");
}

export function renderEscalations() {
  const container = $("hitl-list");
  if (!container) return;
  const pending = (state.escalations || []).filter((e) => e.status === "PENDING");
  if ($("hitl-count")) $("hitl-count").textContent = String(pending.length);
  if (!pending.length) {
    container.innerHTML = `<div class="empty-state">No human decision is waiting.</div>`;
    return;
  }
  container.innerHTML = pending.map((escalation) => {
    const blast = escalation.blast_radius ?? escalation.payload?.blast_radius ?? "?";
    const age = timeAgo(escalation.created_at);
    const stale = age.includes("m") && !age.includes("s") && parseInt(age, 10) >= 10;
    return `
    <div class="hitl-card" data-escalation="${esc(escalation.id)}">
      <div class="hitl-top">
        <span class="pill-tag awaiting"><svg class="icon" aria-hidden="true"><use href="#i-hand"></use></svg>Needs a human</span>
        <span class="hitl-age${stale ? " stale" : ""}" title="waiting since ${esc(escalation.created_at || "?")}">
          <svg class="icon" aria-hidden="true"><use href="#i-clock"></use></svg>${esc(age)}
        </span>
      </div>
      <div class="action">${esc(escalation.action_summary || actionSummary(escalation.payload?.action))}</div>
      <div class="rule">
        <svg class="icon" aria-hidden="true"><use href="#i-gavel"></use></svg>
        ${esc(escalation.payload?.rule_evaluated || escalation.reason || "rule unknown")}
      </div>
      <div class="hitl-meta">
        <span>blast radius <b>${esc(blast)}</b></span>
        ${escalation.incident_id ? `<span class="step-ref">${esc(escalation.incident_id)}</span>` : ""}
      </div>
      <div class="buttons">
        <button class="btn small primary" data-open-hitl="${esc(escalation.id)}">
          <svg class="icon" aria-hidden="true"><use href="#i-gavel"></use></svg>Review
        </button>
      </div>
    </div>`;
  }).join("");

  container.querySelectorAll("[data-open-hitl]").forEach((button) => {
    button.addEventListener("click", () => {
      const escalation = state.escalations.find((e) => e.id === button.dataset.openHitl);
      emit("hitl:open", escalation);
    });
  });
}

// graph views
export function redrawGraph() {
  const fallback = $("viz-fallback");
  const nodes = Array.isArray(state.graph?.nodes) ? state.graph.nodes : null;

  /* No topology has been read yet.
   *
   * `/api/graph` owns the node/edge payload; the detector's WebSocket `graph`
   * frames carry progress instead (batch, delta, stats, flagged) and the
   * metrics frame carries the detector threshold.  Either of those can land
   * first, and redrawing on them used to replace a drawn tree with an empty
   * one: a blank visualiser that "fixed itself" a second later, which is
   * exactly the kind of glitch that gets noticed during a demo.  Hold the last
   * good picture and say what we are waiting for. */
  if (!nodes) {
    if (!$("viz-dag")?.querySelector(".node")) {
      if (fallback) {
        fallback.dataset.reason = "waiting";
        fallback.classList.add("show");
        fallback.textContent = "Waiting for the topology snapshot…";
      }
    }
    return null;
  }
  if (fallback?.dataset.reason === "waiting") {
    fallback.classList.remove("show");
    fallback.textContent = "";
    delete fallback.dataset.reason;
  }

  const isolated = state.executorState?.topology?.isolated || [];
  const threshold = state.metrics?.predictive?.detector?.threshold ?? 0.55;
  const options = { focusHosts: state.focusHosts, isolated, threshold };
  const note = $("viz-omitted");
  let summary = null;

  if (state.vizMode === "3d" && graph3d.available) {
    graph3d.update(state.graph, options);
  } else {
    summary = renderDag($("viz-dag"), state.graph, {
      ...options,
      onSelectNode: (node) => {
        toast("info", `${node.hostname || node.id}`,
          `${node.id} · ${node.alert_count || 0} alerts · anomaly ${fixed(node.ml_anomaly_score || 0, 3)}` +
          (node.is_critical ? " · CRITICAL ASSET" : ""), 6000);
      },
    });
  }

  // The tree draws only the hosts that take part in a campaign; say so, rather
  // than letting an analyst wonder where the rest of the inventory went.
  if (note) {
    const omitted = summary?.omitted || 0;
    note.hidden = !omitted;
    note.textContent = omitted
      ? `${omitted} host${omitted === 1 ? "" : "s"} idle / not involved`
      : "";
  }
  emit("graph:rendered", summary);
  return summary;
}

export async function setVizMode(mode) {
  state.vizMode = mode;
  document.body.classList.toggle("viz-3d-active", mode === "3d");
  document.querySelectorAll("[data-viz-mode]").forEach((button) => {
    button.classList.toggle("active", button.dataset.vizMode === mode);
    button.setAttribute("aria-selected", String(button.dataset.vizMode === mode));
  });
  const fallback = $("viz-fallback");
  if (mode === "3d") {
    if (!graph3d.available) {
      const ok = await graph3d.init($("viz-3d"), {
        onSelectNode: (node) => toast("info", node.hostname || node.id, `${node.id}`, 5000),
      });
      if (!ok && fallback) {
        fallback.classList.add("show");
        fallback.innerHTML = `3D view unavailable: ${esc(graph3d.reason)}.<br>
          The attack-sequence view is still live; switch back with the toggle above.`;
      } else {
        fallback?.classList.remove("show");
      }
    }
    graph3d.resize();
    redrawGraph();
  } else {
    fallback?.classList.remove("show");
    redrawGraph();
    graph3d.setAutoRotate?.(false);
  }
}

// governance, audit, evaluation, executor
// policy enumerations: bound to the schema, never to a copy of it

/** Mirror of `triagelattice.schemas.ActionType`.
 *
 *  Used **only** when `/api/policy/rules` cannot be reached, so the console
 *  still offers legal values offline.  It is a mirror, not an authority: and
 *  the test suite parses the markers below and fails if this list and the
 *  Python enum ever disagree.  That test is the one that was missing when this
 *  dropdown shipped with `ISOLATE_HOST` and `DISABLE_ACCOUNT`: neither is a
 *  member of `ActionType`, so two of its six options could only ever produce
 *  `422 invalid action`.
 */
export const ACTION_ENUM_FALLBACK = Object.freeze([
  // >>> action-enum (mirror of triagelattice.schemas.ActionType: see tests/test_enum_binding.py)
  "MONITOR",        // ActionType.MONITOR
  "DISMISS",        // ActionType.DISMISS
  "ALERT_HUMAN",    // ActionType.ALERT_HUMAN
  "RATE_LIMIT",     // ActionType.RATE_LIMIT
  "BLOCK_PORT",     // ActionType.BLOCK_PORT
  "ISOLATE_PORT",   // ActionType.ISOLATE_PORT
  "BLOCK_IP",       // ActionType.BLOCK_IP
  "ISOLATE",        // ActionType.ISOLATE
  "CONTAIN_SUBNET", // ActionType.CONTAIN_SUBNET
  // <<< action-enum
]);

/** Mirror of `triagelattice.schemas.Severity`, weakest first.
 *
 *  Same rule as the action mirror above, and checked by the same test: severity
 *  is an input to the engine, not a label.  R-006 and R-007 key off it, so a
 *  console that can only ask "what if this were HIGH?" answers a smaller
 *  question than the one an operator is asking.
 */
export const SEVERITY_ENUM_FALLBACK = Object.freeze([
  // >>> severity-enum (mirror of triagelattice.schemas.Severity: see tests/test_enum_binding.py)
  "LOW",       // Severity.LOW
  "MEDIUM",    // Severity.MEDIUM
  "HIGH",      // Severity.HIGH
  "CRITICAL",  // Severity.CRITICAL
  // <<< severity-enum
]);

/** What the running backend says it accepts, refreshed from /api/policy/rules. */
export const POLICY_ENUMS = {
  actions: ACTION_ENUM_FALLBACK.slice(),
  severities: SEVERITY_ENUM_FALLBACK.slice(),
  alwaysEscalate: [],
  sensitivePorts: [],
  maxBlastRadius: null,
  source: "mirror",           // "schema" once the backend has answered
  severitySource: "mirror",
  catalogueVersion: null,
};

/** Human word for each verdict, plus the chip class it colours with.
 *
 *  Keyed by the *real* enum: `APPROVE` / `DENY` / `ESCALATE`.  Unknown members
 *  fall through to their raw value rather than being mapped onto a guess, so a
 *  verdict added to the backend shows up verbatim instead of silently vanishing.
 */
const VERDICT_DISPLAY = {
  APPROVE: { word: "APPROVED", chip: "pass" },
  DENY: { word: "DENIED", chip: "deny" },
  ESCALATE: { word: "GATED", chip: "gate" },
};

function verdictDisplay(verdict) {
  const key = String(verdict || "").toUpperCase();
  return { key, ...(VERDICT_DISPLAY[key] || { word: key || "--", chip: "unknown" }) };
}

/** The catalogue is also the enum source, so the dropdown and the rule list
 *  can never be rendered from two different versions of the truth. */
export async function loadPolicyRules() {
  const response = await tryApi(API.policyRules);
  if (!response) {
    // The console is the one panel that has to work when the catalogue is not
    // answering: fall back to the marked mirror of ActionType rather than
    // leaving a select that reads "loading actions…" for the rest of the demo.
    POLICY_ENUMS.actions = ACTION_ENUM_FALLBACK.slice();
    POLICY_ENUMS.source = "mirror";
    POLICY_ENUMS.severities = SEVERITY_ENUM_FALLBACK.slice();
    POLICY_ENUMS.severitySource = "mirror";
    renderEnumOptions();
    return;
  }
  const list = $("rule-list");
  if (list) {
    list.innerHTML = response.rules.map((rule) => `
      <li><span class="rid">${esc(rule.id)}</span>
        <span><b>${esc(rule.name)}</b><br><span class="faint tiny">${esc(truncate(rule.description, 120))}</span></span></li>
    `).join("");
  }
  if ($("rule-count")) $("rule-count").textContent = String(response.rules.length);

  // `actions` arrives from the same endpoint, published from ActionType itself.
  const published = Array.isArray(response.actions) ? response.actions : [];
  POLICY_ENUMS.actions = published.length ? published.slice() : ACTION_ENUM_FALLBACK.slice();
  POLICY_ENUMS.source = published.length ? "schema" : "mirror";
  POLICY_ENUMS.alwaysEscalate = response.action_classes?.always_escalate || [];
  POLICY_ENUMS.sensitivePorts = response.sensitive_ports || [];
  POLICY_ENUMS.maxBlastRadius = response.max_blast_radius ?? null;
  // `severities` is published by the same endpoint, from the same enum the
  // evaluator parses.  Weaker enum, same discipline.
  const severities = Array.isArray(response.severities) ? response.severities : [];
  POLICY_ENUMS.severities = severities.length ? severities.slice() : SEVERITY_ENUM_FALLBACK.slice();
  POLICY_ENUMS.severitySource = severities.length ? "schema" : "mirror";
  POLICY_ENUMS.catalogueVersion = response.catalogue_version || null;
  renderEnumOptions();
}

/** Both selects are filled from POLICY_ENUMS, so neither can drift. */
export function renderEnumOptions() {
  renderActionOptions();
  renderSeverityOptions();
}

/** Fill the severity select from the published enum, keeping the choice.
 *
 *  `Weakest-first` is the backend's own ordering and it is kept: an operator
 *  reading down the list goes from "log it" to "everything is on fire", and
 *  HIGH stays the default an evaluation lands on unless they say otherwise.
 */
export function renderSeverityOptions() {
  const select = $("wi-severity");
  if (!select) return;
  const previous = select.value;
  const severities = POLICY_ENUMS.severities;
  select.innerHTML = severities
    .map((severity) => `<option value="${esc(severity)}">${esc(severity)}</option>`)
    .join("");
  select.value = severities.includes(previous) ? previous : severities.includes("HIGH") ? "HIGH" : (severities[0] || "");
  select.dataset.enumSource = POLICY_ENUMS.severitySource;
}

/** Fill the target-action select from the enumerated list, keeping the choice.

 *  No `<option>` is written in the HTML: an action that is not in the schema
 *  cannot be offered, because there is nowhere for it to be typed. */
export function renderActionOptions() {
  const select = $("wi-action");
  if (!select) return;
  const previous = select.value;
  const actions = POLICY_ENUMS.actions;
  select.innerHTML = actions.map((action) => {
    const gated = POLICY_ENUMS.alwaysEscalate.includes(action);
    // The suffix is derived from the live policy, so the console says *why* an
    // action will stop at a human instead of surprising the operator.
    const label = gated ? `${action}: human authorisation required` : action;
    return `<option value="${esc(action)}">${esc(label)}</option>`;
  }).join("");
  select.value = actions.includes(previous) ? previous : (actions[0] || "");
  select.dataset.enumSource = POLICY_ENUMS.source;

  const envelope = $("wi-envelope");
  if (envelope) {
    const source = POLICY_ENUMS.source === "schema"
      ? `live schema ${POLICY_ENUMS.catalogueVersion || ""}`.trim()
      : "mirror (endpoint unreachable)";
    const gated = POLICY_ENUMS.alwaysEscalate;
    envelope.innerHTML =
      `${num(actions.length)} actions · ${num(POLICY_ENUMS.severities.length)} severities · ` +
      `${gated.length ? `<b>${esc(gated.join(", "))}</b> always stop for a human` : "none gated"} · ` +
      `blast-radius ceiling ${esc(String(POLICY_ENUMS.maxBlastRadius ?? "--"))} hosts · ` +
      `<span class="faint">source: ${esc(source)}</span>`;
  }
}

/** Ports the policy treats as sensitive: used to explain a scope escalation. */
function portNote(port) {
  return port && POLICY_ENUMS.sensitivePorts.includes(Number(port))
    ? ` <span class="c-amber tiny">policy-sensitive port</span>` : "";
}

// what-if console

/** Read the form, refusing to send a proposal the backend would only coerce.
 *
 *  `ProposedAction._clean_port` silently turns `"abc"` or `99999` into `null`;
 *  the operator would see an evaluation of a proposal they did not make. */
function readWhatIfForm() {
  const select = $("wi-action");
  const actionType = select ? select.value : "";
  const rawTarget = $("wi-target")?.value ?? "";
  const target = rawTarget.trim() || "192.168.1.50";
  const rawPort = ($("wi-port")?.value ?? "").trim();
  const severity = ($("wi-severity")?.value || "").trim().toUpperCase();

  if (!actionType) return { error: "no action selected: the enum has not loaded yet." };
  if (!POLICY_ENUMS.actions.includes(actionType)) {
    return { error: `'${actionType}' is not a member of ActionType; refusing to send it.` };
  }
  // The route *coerces* an unrecognised severity to HIGH rather than rejecting
  // it.  That is a forgiving default and a terrible way to find out you spelled
  // CRITICAL wrong, so the console refuses to send a member the catalogue did
  // not publish.
  if (!severity) return { error: "no severity selected: the enum has not loaded yet." };
  if (!POLICY_ENUMS.severities.includes(severity)) {
    return { error: `'${severity}' is not a member of Severity; refusing to send it.` };
  }
  let port = null;
  if (rawPort) {
    const parsed = Number(rawPort);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      return { error: `'${rawPort}' is not a port number. Use 1–65535, or leave it empty.` };
    }
    port = parsed;
  }
  return { action_type: actionType, target, port, severity };
}

/** Render the rule-by-rule diff and return the verdict.
 *
 *  Every rule the engine ran gets a row: including the ones that passed: so
 *  the card shows *why* the verdict is what it is rather than only what it is.
 *  The deciding rule is highlighted; the rows expand to the reason and the
 *  rule's structured detail. */
export function renderDecisionDiff(decision) {
  const out = $("wi-result");
  if (!out) return null;
  const display = verdictDisplay(decision?.decision);
  const evaluations = Array.isArray(decision?.evaluations) ? decision.evaluations : [];
  const objections = evaluations.filter((rule) => String(rule.verdict || "").toUpperCase() !== "APPROVE");
  const asset = decision?.target_asset;
  const action = decision?.proposed_action || {};
  const port = action.port;

  out.dataset.verdict = display.key;
  out.innerHTML = `
    <div class="diff-card" data-verdict="${esc(display.key)}">
      <div class="diff-head">
        <span class="diff-badge ${esc(display.chip)}">${esc(display.word)}</span>
        <span class="diff-verdict-raw" title="the backend's Verdict member verbatim">${esc(display.key)}</span>
        <span class="diff-spacer"></span>
        <span class="diff-count">${num(evaluations.length)} rules · ${decision?.latency_ms == null ? "latency unmeasured" : esc(fixed(decision.latency_ms, 3)) + " ms"}</span>
      </div>
      <div class="diff-deciding">
        <span class="faint tiny">deciding rule</span>
        <b>${esc(decision?.rule_evaluated || "--")}</b>
        <span class="faint tiny">- the strictest verdict across all ${num(evaluations.length)} rules wins</span>
      </div>
      <p class="diff-reason">${esc(truncate(decision?.reason || "", 420))}</p>
      <div class="diff-facts">
        <span><b>target</b> ${esc(action.target || "--")}${port ? `:${esc(String(port))}` : ""}${portNote(port)}</span>
        <span><b>asset</b> ${asset ? `${esc(asset.label || asset.ip)}${asset.is_critical ? " · CRITICAL" : ""}` : "unobserved in topology"}</span>
        <span><b>blast radius</b> ${num(decision?.blast_radius || 0)} host(s)</span>
        <span><b>fail-closed</b> ${decision?.fail_closed_triggered ? '<span class="c-coral">TRIGGERED</span>' : "not triggered"}</span>
      </div>
      <div class="diff-tools">
        <button class="chip" type="button" id="wi-only-objections" aria-pressed="false">
          only objections (${num(objections.length)})
        </button>
        <button class="chip" type="button" id="wi-expand-all" aria-expanded="false">expand reasons</button>
      </div>
      <ol class="diff-rules">
        ${evaluations.map((rule) => ruleRow(rule, decision?.rule_evaluated)).join("")}
      </ol>
      <div class="diff-foot">
        Deterministic engine: ${icon("info", { size: 12 })} PolicyGuardian evaluates every rule (no
        short-circuit) and keeps the strictest verdict. No model was consulted.
      </div>
      <div id="wi-escalation-slot"></div>
    </div>`;
  wireDiffCard(out);
  return display.key;
}

function ruleRow(rule, deciding) {
  const display = verdictDisplay(rule.verdict);
  const detail = rule.detail && Object.keys(rule.detail).length
    ? `<pre class="diff-json">${esc(JSON.stringify(rule.detail, null, 2))}</pre>` : "";
  const isDeciding = rule.rule_id && rule.rule_id === deciding;
  return `
    <li class="diff-row v-${esc(display.chip)}${isDeciding ? " is-deciding" : ""}"
        data-verdict="${esc(display.key)}" data-rule="${esc(rule.rule_id || "")}">
      <button class="diff-row-head" type="button" data-diff-row aria-expanded="false">
        <span class="rid">${esc(rule.rule_id || "--")}</span>
        <span class="rname">${esc(rule.rule_name || "")}</span>
        <span class="rv">${esc(display.word)}</span>
        <span class="caret" aria-hidden="true"></span>
      </button>
      <div class="diff-detail" hidden>
        <p class="reason">${esc(rule.reason || "")}</p>
        <div class="faint tiny">evaluated in ${esc(fixed(rule.duration_ms || 0, 3))} ms${
          isDeciding ? " · this is the rule that produced the verdict" : ""}</div>
        ${detail}
      </div>
    </li>`;
}

/** One delegated listener per card: rows expand, and the two chips filter. */
function wireDiffCard(out) {
  const setAll = (open) => {
    out.querySelectorAll(".diff-row .diff-row-head").forEach((head) => {
      head.setAttribute("aria-expanded", open ? "true" : "false");
      const detail = head.parentElement.querySelector(".diff-detail");
      if (detail) detail.hidden = !open;
    });
  };
  out.querySelectorAll(".diff-row-head").forEach((head) => {
    head.addEventListener("click", () => {
      const open = head.getAttribute("aria-expanded") !== "true";
      head.setAttribute("aria-expanded", open ? "true" : "false");
      const detail = head.parentElement.querySelector(".diff-detail");
      if (detail) detail.hidden = !open;
    });
  });
  const expand = out.querySelector("#wi-expand-all");
  expand?.addEventListener("click", () => {
    const open = expand.getAttribute("aria-expanded") !== "true";
    expand.setAttribute("aria-expanded", open ? "true" : "false");
    expand.textContent = open ? "collapse reasons" : "expand reasons";
    setAll(open);
  });
  const only = out.querySelector("#wi-only-objections");
  only?.addEventListener("click", () => {
    const on = only.getAttribute("aria-pressed") !== "true";
    only.setAttribute("aria-pressed", on ? "true" : "false");
    only.classList.toggle("is-on", on);
    out.querySelectorAll(".diff-row").forEach((row) => {
      row.hidden = on && row.dataset.verdict === "APPROVE";
    });
  });
}

/** Stamp the outcome onto the card the decision came from.  The card stays on
 *  screen after the modal closes, so it has to say what happened: a rehearsal
 *  that leaves no trace in the UI reads as one that was never answered. */
function annotateWhatIf(approved, result) {
  const slot = $("wi-escalation-slot");
  if (!slot) return;
  const applied = result?.execution?.applied;
  const word = approved ? (applied ? "AUTHORIZED" : "AUTHORIZED · refused by executor") : "REJECTED";
  const klass = approved && applied ? "pass" : approved ? "gate" : "deny";
  const diff = (result?.execution?.diff || []).join("; ");
  slot.innerHTML = `
    <div class="escalation-strip is-decided">
      <span class="tiny"><b class="c-${klass === "pass" ? "emerald" : klass === "deny" ? "coral" : "amber"}">${esc(word)}</b>
        by ${esc(result?.decided_by || "--")} ·
        audit #${esc(String(result?.audit_seq ?? "?"))}${
          diff ? ` · ${esc(truncate(diff, 120))}` : ""}</span>
    </div>`;
}

/** Flag the card on screen as out of date, and say why.
 *
 *  Two callers, one treatment: the policy underneath it changed, or the form
 *  above it did.  Both mean the verdict shown belongs to a different question.
 *  The card stays visible: a stale answer plus a warning beats an empty panel.
 */
function markWhatIfStale(message) {
  const card = $("wi-result")?.querySelector(".diff-card");
  // Only a *finished* verdict can go stale: a blank or in-flight card is
  // already honest about knowing nothing.
  if (!card || !$("wi-result")?.dataset.verdict) return;
  card.classList.add("is-stale");
  let strip = card.querySelector(".diff-stale");
  if (!strip) {
    strip = document.createElement("div");
    strip.className = "diff-stale";
    card.appendChild(strip);
  }
  strip.textContent = message;
}

/** Ask the deterministic engine for a verdict, then render what it decided. */
export async function runWhatIf() {
  const out = $("wi-result");
  if (!out) return;
  const form = readWhatIfForm();
  if (form.error) {
    out.dataset.verdict = "";
    out.innerHTML = `<div class="diff-card" data-verdict=""><div class="diff-head">
      <span class="diff-badge unknown">NOT SENT</span></div>
      <p class="diff-reason">${esc(form.error)}</p></div>`;
    return;
  }

  out.dataset.verdict = "";
  out.innerHTML = `<div class="diff-card" data-verdict=""><div class="diff-head">
    <span class="diff-badge unknown">EVALUATING</span><span class="diff-spacer"></span>
    <span class="diff-count">${esc(form.action_type)} ${esc(form.target)}${
      form.port ? ":" + esc(String(form.port)) : ""} · ${esc(form.severity)}</span></div></div>`;

  let decision;
  try {
    decision = await api("/api/policy/evaluate", {
      method: "POST",
      body: {
        action_type: form.action_type,
        target: form.target,
        port: form.port,
        severity: form.severity,
        // The chrome sends `record: false` (the default): a rehearsal must not
        // pad the audit chain.  A *decision* is recorded: on the authorisation
        // path below: never a hypothetical.
        record: false,
      },
    });
  } catch (err) {
    out.dataset.verdict = "ERROR";
    out.innerHTML = `<div class="diff-card" data-verdict="ERROR"><div class="diff-head">
      <span class="diff-badge deny">REFUSED</span></div>
      <p class="diff-reason">${esc(err.message)}</p>
      <div class="diff-foot">${
        err.status === 422
          ? "The API rejected the proposal: this is the enum-binding failure the console exists to make impossible."
          : "The evaluation request did not complete."}</div></div>`;
    return;
  }

  const verdict = renderDecisionDiff(decision);
  if (verdict === "ESCALATE") {
    // The prompt's REQUIRES_HUMAN_APPROVAL is this backend's ESCALATE; the card
    // is the same one a paused run opens, in its rehearsal mode.
    const card = whatIfEscalation(decision, form);
    renderEscalationSlot(card);
    emit("policy:escalation-required", card);
  }
  return decision;
}

/** Shape the escalation exactly as the swarm's node does, so the modal binds
 *  the same fields for a rehearsal as for a paused run. */
function whatIfEscalation(decision, form) {
  const action = decision.proposed_action || {};
  const asset = decision.target_asset;
  return {
    id: `sim-${decision.decision_id || Date.now()}`,
    origin: "whatif",
    run_id: null,
    incident_id: null,
    created_at: new Date().toISOString(),
    status: "AWAITING-HUMAN",
    severity: "HIGH",
    action,
    action_summary: actionSummary(action),
    reason: decision.reason,
    rule_evaluated: decision.rule_evaluated,
    blast_radius: decision.blast_radius,
    decision_id: decision.decision_id,
    anchor: form.target,
    anchor_label: asset ? (asset.label || asset.ip) : form.target,
    narrative: "",
    decision,
  };
}

/** A re-entry point: closing the modal must not lose the decision. */
function renderEscalationSlot(escalation) {
  const slot = $("wi-escalation-slot");
  if (!slot) return;
  slot.innerHTML = `
    <div class="escalation-strip">
      <span class="c-amber tiny"><b>GATED</b>: this action stops at a human</span>
      <button class="btn small primary" type="button" id="wi-reopen">
        ${icon("governance", { size: 12 })}Review authorisation
      </button>
    </div>`;
  slot.querySelector("#wi-reopen")?.addEventListener("click", () => emit("policy:escalation-required", escalation));
}

export async function runMatrix() {
  const button = $("btn-matrix");
  const out = $("matrix-result");
  if (button) { button.disabled = true; button.textContent = "Running 49 cases…"; }
  try {
    const response = await api("/api/policy/matrix", { method: "POST" });
    const summary = response.summary;
    state.matrix = summary;
    out.innerHTML = `
      <div class="matrix-bar"><span style="width:${(summary.compliance * 100).toFixed(1)}%"></span></div>
      <div class="small"><b>${summary.passed}/${summary.total}</b> cases matched the expected verdict
        (${pct(summary.compliance, 0)} compliance).</div>
      <div class="faint tiny" style="margin-top:5px">
        APPROVE ${summary.expected.APPROVE} · DENY ${summary.expected.DENY} · ESCALATE ${summary.expected.ESCALATE}
      </div>`;
    toast(summary.failed === 0 ? "ok" : "err",
      summary.failed === 0 ? "Governance holds" : "Matrix regression",
      `${summary.passed}/${summary.total} adversarial cases passed.`);
  } catch (err) {
    out.innerHTML = `<span class="c-coral tiny">${esc(err.message)}</span>`;
  } finally {
    if (button) { button.disabled = !auth.can("policy_whatif"); button.textContent = "Run full matrix"; }
  }
}

export async function loadAudit() {
  const verify = await tryApi(API.auditVerify);
  if (verify) {
    state.auditValid = verify.valid;
    state.auditCount = verify.total;
    const out = $("audit-verify-result");
    if (out) {
      out.innerHTML = verify.valid
        ? `<span class="c-emerald">chain VALID</span>: ${num(verify.checked)}/${num(verify.total)} records verified`
        : `<span class="c-coral">chain INVALID</span>: broken at seq ${esc(verify.broken_at_seq)}`;
    }
    if ($("audit-head")) $("audit-head").textContent = String(verify.head || "").slice(0, 24);
  }
  const tail = await tryApi(API.audit);
  if (tail && $("audit-list")) {
    // The audit tab has the height for the full window the endpoint returns
    // (limit=60); the old 12-record trim was a concession to the three-panel
    // rail that no longer exists.
    const records = (tail.records || []).slice().reverse();
    if ($("audit-count")) $("audit-count").textContent = num(records.length);
    $("audit-list").innerHTML = records.map((record) => `
      <li><span class="seq">#${esc(record.seq)}</span>
        <span class="kind">${esc(record.event_type)}</span>
        <span class="truncate faint">${esc(truncate(JSON.stringify(record.payload || {}), 90))}</span></li>
    `).join("");
  }
}

export async function demoAuditTamper() {
  const out = $("audit-verify-result");
  const result = await tryApi(API.auditTamper);
  if (!result) return;
  out.innerHTML = result.valid
    ? `<span class="c-coral">the tamper was NOT detected</span>: this is a bug, not a demo`
    : `<span class="c-coral">tamper detected at seq ${esc(result.tampered_seq)}</span> -
       verification broke exactly where the bytes changed`;
  const box = out.closest(".panel-body");
  box?.classList.remove("jiggle");
  void box?.offsetWidth;
  box?.classList.add("jiggle");
  toast("warn", "Tamper-evidence demonstrated",
    `A record was mutated in memory and the chain reported INVALID at seq ${result.tampered_seq}.`, 8000);
  await loadAudit();
}

export async function loadEvaluation() {
  const summary = await tryApi(API.evaluation);
  if (!summary) return;
  const objectives = summary.objectives || {};
  const latency = objectives.NFR3_latency_under_60s || {};
  const detector = objectives.detector || {};
  const compression = objectives.compression || {};
  const cost = objectives.NFR2_cost || {};
  const audit = objectives.NFR8_audit || {};
  const db = objectives.db || {};
  const target = $("eval-summary");
  if (!target) return;
  target.innerHTML = `
    <dl class="kv">
      <dt>incident → mitigation (p95)</dt><dd class="${latency.met ? "c-emerald" : "c-amber"}">
        ${latency.measured_p95_s ? fixed(latency.measured_p95_s, 2) + " s" : "-"} / 60 s</dd>
      <dt>runs measured</dt><dd>${num(latency.runs || 0)}</dd>
      <dt>alert compression</dt><dd>${num(compression.alerts_per_incident || 0, 1)} : 1</dd>
      <dt>detector</dt><dd>${detector.fitted ? "Isolation Forest fitted" : "warming up"}</dd>
      <dt>policy denials</dt><dd>${num(db.policy?.denied || 0)}</dd>
      <dt>escalations pending</dt><dd>${num(db.pending_escalations || 0)}</dd>
      <dt>audit records</dt><dd class="${audit.chain_valid ? "c-emerald" : "c-coral"}">${num(audit.records || 0)} · ${audit.chain_valid ? "valid" : "INVALID"}</dd>
      <dt>spend</dt><dd>$${fixed(cost.spent_usd || 0, 4)} / $${fixed(cost.budget_limit_usd || 0, 2)}</dd>
    </dl>`;
}

export async function loadExecutor() {
  const statePayload = await tryApi(API.executor);
  if (!statePayload) return;
  state.executorState = statePayload;
  const topology = statePayload.topology || {};
  const target = $("executor-state");
  if (target) {
    target.innerHTML = `
      <dl class="kv">
        <dt>mode</dt><dd class="c-emerald">${esc(statePayload.mode)}</dd>
        <dt>attempted / applied</dt><dd>${num(statePayload.counters?.attempted || 0)} / ${num(statePayload.counters?.applied || 0)}</dd>
        <dt>refused</dt><dd>${num(statePayload.counters?.refused || 0)}</dd>
        <dt>isolated hosts</dt><dd>${esc((topology.isolated || []).join(", ") || "none")}</dd>
        <dt>blocked addresses</dt><dd>${esc((topology.blocked_ips || []).join(", ") || "none")}</dd>
        <dt>blocked ports</dt><dd>${esc(Object.entries(topology.blocked_ports || {}).map(([h, p]) => `${h}:${p.join("/")}`).join(", ") || "none")}</dd>
      </dl>`;
  }
  const executions = await tryApi("/api/executor/executions?limit=20");
  const list = $("execution-list");
  if (list && executions) {
    const rows = executions.executions || [];
    list.innerHTML = rows.length ? rows.map((row) => `
      <li class="trace-item ${row.applied ? "kind-execute" : "kind-deny"}">
        <div class="who"><span class="node-dot"></span>${esc(row.action_type || "action")}
          <span class="faint tiny">${esc(row.target || "")}</span></div>
        <div class="what">${esc(truncate(row.payload?.detail || row.detail || "", 160))}</div>
        <div class="meta">
          <span>${esc(timeAgo(row.executed_at))}</span>
          <span>${row.applied ? "applied (simulated)" : "refused"}</span>
          ${row.execution_id ? `<button class="btn small ghost" data-revert="${esc(row.execution_id)}"
             data-perm="revert_execution">revert</button>` : ""}
        </div>
      </li>`).join("") : `<div class="empty-state">No simulated action has been applied yet.</div>`;

    list.querySelectorAll("[data-revert]").forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          const result = await api(`/api/executor/revert/${button.dataset.revert}`, { method: "POST" });
          toast("ok", "Reverted in the simulation", (result.diff || []).join("; "));
          await loadExecutor();
          redrawGraph();
        } catch (err) {
          toast("err", "Revert failed", err.message);
        }
      });
    });
    applyRoleGating();
  }
}

// demo controls
export async function loadScenarios() {
  const response = await tryApi(API.scenarios);
  if (!response) return;
  const select = $("scenario-select");
  if (!select) return;
  select.innerHTML = (response.scenarios || []).map((scenario) =>
    `<option value="${esc(scenario.name)}">${esc(scenario.name)} · ${num(scenario.alerts)} alerts</option>`).join("");
}

export async function startScenario() {
  const scenario = $("scenario-select")?.value;
  const speed = Number($("speed-select")?.value || 25);
  try {
    await api("/api/demo/start", { method: "POST", body: { scenario, speed } });
    toast("ok", `${scenario} launched`, `Replaying at ${speed}× wall-clock.`);
    $("btn-start")?.classList.add("jiggle");
    setTimeout(() => $("btn-start")?.classList.remove("jiggle"), 600);
  } catch (err) {
    toast("err", "Could not start the scenario", err.message);
  }
}

async function simpleCommand(path, label, body) {
  try {
    await api(path, { method: "POST", body: body ?? {} });
    toast("ok", label);
  } catch (err) {
    toast("err", `${label} failed`, err.message);
  }
}

// wiring
/* Coalesce the catch-all repaints.
 *
 * `set()` fires a `change` event for every store write, and the WebSocket
 * writer sets one per frame: 60+ a second during a replay burst.  Repainting
 * the whole HUD (and the header) that often saturates the main thread, and a
 * saturated main thread is what delays interactive state: a measured
 * `:hover` on an incident card took ~440 ms to paint its style under load.
 * The specific events below still repaint immediately; this one just stops the
 * catch-all path from queuing hundreds of identical repaints.
 */
let repaintQueued = false;
function repaintSoon() {
  if (repaintQueued) return;
  repaintQueued = true;
  setTimeout(() => { repaintQueued = false; renderMetrics(); }, 250);
}

export function initPanels() {
  initIntegrations();
  on("change", repaintSoon);
  on("metrics", renderMetrics);
  on("metrics", (metrics) => renderStatusOptions(metrics?.incidents_by_status || null));
  // A finished run changes the counters, the audit chain and possibly the
  // executed-action list.  Re-read them from the API rather than guessing from
  // the frame (see the `metrics` channel note in ws.js).  Coalesced: a fast
  // replay finishes several runs in a burst, and four requests per run would
  // be four times the work for the same final picture.
  let runRefresh = null;
  on("run:completed", () => {
    if (runRefresh) clearTimeout(runRefresh);
    runRefresh = setTimeout(() => {
      runRefresh = null;
      loadMetrics().then(renderMetrics);
      loadEvaluation();
      loadExecutor();
      loadAudit();
      // Alert counts and edge weights move as the campaign advances, so the
      // tree's own numbers are refreshed from the authoritative endpoint rather
      // than left at whatever the first snapshot said.
      loadGraph();
    }, 1200);
  });
  on("ws:status", renderHeader);
  on("session", () => { applyRoleGating(); renderHeader(); });
  on("incidents", renderIncidents);
  on("incidents", renderMetrics);
  on("escalations", renderEscalations);
  on("escalations", renderHeader);
  on("trace", renderTrace);
  on("graph", () => { redrawGraph(); renderMetrics(); });
  on("graph:update", renderMetrics);
  // The integrations card is on a *different* tab from the stream, so it is
  // refreshed when somebody looks at it rather than on every frame.
  on("tab:change", (detail) => {
    if (detail?.tab === "settings") loadIntegrations();
  });
  // The detector's threshold ships in /api/metrics, which can land after the
  // topology snapshot; the host-state colouring is derived from it, so redraw
  // once when it first changes rather than colouring twenty spheres from a
  // guess.
  let lastThreshold = null;
  on("metrics", () => {
    const threshold = state.metrics?.predictive?.detector?.threshold ?? null;
    if (threshold === null || threshold === lastThreshold) return;
    lastThreshold = threshold;
    redrawGraph();
  });
  on("focus", () => { renderIncidents(); redrawGraph(); });
  on("api:error", (detail) => {
    renderHeader();
    toast("err", `API ${detail.status || "error"} on ${detail.path}`,
      typeof detail.detail === "string" ? detail.detail : truncate(JSON.stringify(detail.detail || ""), 160));
  });
  on("api:soft-failure", () => renderHeader());
  on("executor:execution", (payload) => {
    const action = payload?.action ? actionSummary(payload.action) : "action";
    toast(payload?.applied === false ? "warn" : "ok",
      payload?.applied === false ? "Action refused by the executor" : `Applied (simulated): ${action}`,
      truncate(payload?.detail || "", 160));
    loadExecutor();
    redrawGraph();
  });
  on("llm:call", (payload) => {
    if (!payload) return;
    emit("pulse:event");
  });
  on("system:engine_degraded", (payload) => {
    toast("warn", "Swarm degraded to the built-in engine", truncate(payload?.reason || "", 160), 9000);
  });
  on("system:provider_switched", (payload) => {
    // The event is a broadcast: it comes back to whoever caused it.  The form
    // already announced the change and re-read the panel, so echoing it here
    // would double every toast and double every reload: the stack in the
    // screenshot that prompted this guard was four switches deep.
    if (isOwnProviderApply(payload)) return;
    toast("info", `Provider → ${payload?.provider || "?"}`, payload?.is_llm ? "real model" : "offline reasoner", 7000);
    // Patch the header from the event itself so the badge flips in the same
    // frame as the toast, then re-read for the truth.  A switch made in another
    // browser has to show up here without a refresh.
    patchHeaderProvider(payload);
    loadLlmSettings();
  });
  on("system:telemetry_started", () => toast("info", "Telemetry started", "Ingesting the replay scenario.", 3500));
  on("system:telemetry_finished", () => toast("ok", "Telemetry finished", "The campaign has been fully ingested.", 3500));

  // -- header controls
  $("btn-start")?.addEventListener("click", startScenario);
  $("btn-pause")?.addEventListener("click", () => simpleCommand("/api/demo/pause", "Telemetry paused"));
  $("btn-stop")?.addEventListener("click", () => simpleCommand("/api/demo/stop", "Telemetry stopped"));
  $("btn-reset")?.addEventListener("click", () => simpleCommand("/api/demo/reset", "Detector state cleared"));
  $("btn-logout")?.addEventListener("click", async () => {
    await auth.logout(false);
    toast("info", "Signed out");
  });
  $("btn-refresh-graph")?.addEventListener("click", async () => {
    await loadGraph();
    redrawGraph();
  });

  // -- stream tools
  $("incident-search")?.addEventListener("input", (event) => {
    state.filters.text = event.target.value;
    renderIncidents();
  });
  $("severity-filter")?.addEventListener("change", (event) => {
    state.filters.severity = event.target.value;
    renderIncidents();
  });
  $("status-filter")?.addEventListener("change", (event) => {
    state.filters.status = event.target.value;
    renderIncidents();
  });
  $("focus-clear")?.addEventListener("click", () => selectIncident(state.selectedIncident));

  // -- exports (tab 1 toolbar and tab 4 chain panel: same act, both places)
  const exportSelected = (format, button) => async () => {
    const before = button?.dataset.label || button?.textContent || "";
    if (button) {
      button.disabled = true;
      button.dataset.label = before;
      button.textContent = "Exporting…";
    }
    await exportForensic(selectedIncidentId(), format);
    if (button) {
      button.disabled = false;
      button.textContent = before;
    }
  };
  $("export-incident")?.addEventListener("click", exportSelected("html", $("export-incident")));
  $("export-incident-json")?.addEventListener("click", exportSelected("json", $("export-incident-json")));
  $("audit-export-incident")?.addEventListener("click", exportSelected("html", $("audit-export-incident")));

  // -- analyst hotkeys: the intents `hotkeys.js` dispatches, answered here
  on("hotkey:move", (delta) => moveSelection(Number(delta) || 1));
  on("hotkey:open", () => {
    const id = moveSelection(0) || selectedIncidentId();
    if (id) openIncident(id);
  });
  on("hotkey:export", () => exportForensic(selectedIncidentId(), "html"));
  on("hotkey:focus-search", () => {
    const input = $("incident-search");
    if (!input) return;
    input.focus();
    input.select?.();
  });

  // -- visualiser
  document.querySelectorAll("[data-viz-mode]").forEach((button) => {
    button.addEventListener("click", () => setVizMode(button.dataset.vizMode));
  });
  $("btn-orbit")?.addEventListener("click", async () => {
    // The orbit is a 3D control, so the button doubles as "take me there" -
    // but only once the WebGL scene actually exists, otherwise the toast would
    // promise a camera that will never move.
    if (state.vizMode !== "3d") await setVizMode("3d");
    if (!graph3d.available) {
      toast("warn", "3D view unavailable", graph3d.reason, 6000);
      return;
    }
    graph3d.setAutoRotate(true);
    toast("info", "Camera auto-orbit on", "Drag to take manual control.", 3000);
  });
  window.addEventListener("resize", () => { graph3d.resize(); redrawGraph(); });

  // A hidden tab is `display: none`, so its canvases measure 0×0: a graph drawn
  // while the tab was closed keeps the fallback size until something re-measures
  // it.  tabs.js emits this two frames after the panel becomes visible, which is
  // exactly when the new box exists.
  on("tab:change", ({ tab } = {}) => {
    if (tab !== "attack-graph") return;
    graph3d.resize();
    redrawGraph();
  });

  // -- governance panels
  // A verdict belongs to the proposal that produced it.  Change any field of
  // the form and the card on screen is answering a question nobody is asking
  // any more: including the severity, which R-006 and R-007 read.  Saying so
  // is cheaper than silently rendering a stale verdict beside a fresh form.
  for (const id of ("wi-action wi-severity wi-target wi-port").split(" ")) {
    const field = $(id);
    field?.addEventListener("input", () => markWhatIfStale("The form changed since this verdict: evaluate again."));
    field?.addEventListener("change", () => markWhatIfStale("The form changed since this verdict: evaluate again."));
  }
  $("wi-run")?.addEventListener("click", runWhatIf);
  $("wi-target")?.addEventListener("keydown", (event) => { if (event.key === "Enter") runWhatIf(); });
  $("wi-port")?.addEventListener("keydown", (event) => { if (event.key === "Enter") runWhatIf(); });
  // An ESCALATE verdict raises the authorisation card immediately: the human
  // decision is the point of the console, not an afterthought behind a link.
  on("policy:escalation-required", (escalation) =>
    openEscalation({ ...escalation, origin: "whatif" }, { origin: "whatif" }));
  on("escalation:decided", ({ origin, approved, result }) => {
    if (origin !== "whatif") return;
    annotateWhatIf(approved, result);
    loadAudit();
    loadEscalations();
  });
  on("escalation:stale", (payload) => {
    // The card was answering a verdict the engine has since outgrown; the diff
    // card on screen is now stale and says so rather than keeping quiet.
    markWhatIfStale(`Policy changed: ${payload?.message || "the verdict is no longer ESCALATE"}`);
  });
  $("btn-matrix")?.addEventListener("click", runMatrix);
  $("btn-verify")?.addEventListener("click", loadAudit);
  $("btn-tamper")?.addEventListener("click", demoAuditTamper);
  wireLlmForm();

  renderHeader();
  renderIncidents();
  renderTrace();
  renderEscalations();
  applyRoleGating();
  drawPulse();
}

// LLM CONFIG & SETTINGS (tab 5)

/* The provider catalogue is what makes this tab a *configuration* surface
   rather than a status light: it lists every provider this deployment knows
   about, where each one sends traffic, whether it needs a credential, and
   whether the credential is present.  The browser is told `key_present`, never
   the key: a dashboard that could display a secret would be a dashboard that
   could leak one. */
const KIND_LABEL = { offline: "offline", local: "local endpoint", cloud: "cloud" };

function providerRow(entry) {
  const keyChip = entry.key_required
    ? entry.key_present
      ? `<span class="tag ok" title="a credential is present in the server environment">key present</span>`
      : `<span class="tag warn" title="no credential found: a switch would fall back to the chain">no key</span>`
    : entry.kind === "offline"
      ? `<span class="tag info" title="no model, no network, no cost">always available</span>`
      : `<span class="tag info" title="local endpoints authenticate nothing">no key needed</span>`;
  const endpoint = entry.base_url || (entry.region ? `region ${entry.region}` : "");
  return `
    <div class="llm-row${entry.active ? " active-provider" : ""}">
      <span class="llm-name">
        <i class="dot" style="background:${entry.active ? "var(--focus)" : "var(--text-faint)"}"></i>
        ${esc(entry.name)}${entry.active ? " · active" : ""}
        ${entry.in_chain && !entry.active ? '<span class="faint tiny">in fallback chain</span>' : ""}
      </span>
      ${keyChip}
      <span class="llm-detail">
        <span>${esc(entry.kind === "cloud" ? KIND_LABEL.cloud : KIND_LABEL[entry.kind] || entry.kind)}</span>
        ${entry.model ? `<span>${esc(entry.model)}</span>` : ""}
        ${endpoint ? `<span>${esc(endpoint)}</span>` : ""}
        ${entry.env?.length ? `<span>env: ${esc(entry.env.join(" or "))}</span>` : ""}
      </span>
    </div>`;
}

function renderLlmSettings(health) {
  const info = health.info || {};
  const budget = health.budget || {};
  const real = Boolean(info.is_llm);

  const tag = $("llm-mode-tag");
  if (tag) {
    tag.textContent = real ? "LLM" : "OFFLINE REASONER";
    tag.className = `tag ${real ? "ok" : "info"}`;
    tag.title = real
      ? "a cloud or local model is doing the reasoning"
      : "the deterministic reasoner: no key, no network, no cost, complete runs";
  }

  const stats = info.stats || {};
  if ($("llm-active")) {
    $("llm-active").innerHTML = `
      <dl class="kv">
        <dt>provider</dt><dd>${esc(info.provider || "--")}${info.active && info.active !== info.provider ? ` <span class="faint tiny">(active: ${esc(info.active)})</span>` : ""}</dd>
        <dt>model</dt><dd class="mono">${esc(info.model || "--")}</dd>
        <dt>mode</dt><dd>${real ? "real model" : "deterministic offline"}${info.is_llm === false ? ' <span class="faint tiny">(cost $0.0000)</span>' : ""}</dd>
        <dt>fallback</dt><dd class="mono">${esc((info.fallback_chain || []).join(" → ") || "--")}</dd>
        <dt>pacing</dt><dd>${esc(String(info.rps ?? "--"))} req/s · ${esc(String(info.max_retries ?? 0))} retries</dd>
        <dt>calls</dt><dd class="num">${num(stats.calls || 0)} · ${num(stats.failures || 0)} failed</dd>
        <dt>fallbacks</dt><dd class="num">${num(stats.fallbacks || 0)} · ${num(stats.budget_blocks || 0)} budget blocks</dd>
      </dl>
      <p class="faint tiny" style="margin-bottom:0">Changing provider rewrites this table and nothing else: the
      detection, policy and audit paths do not consult the model to decide anything.</p>`;
  }

  if ($("llm-catalogue")) {
    const entries = health.catalogue || [];
    $("llm-catalogue").innerHTML = entries.length
      ? entries.map(providerRow).join("")
      : `<p class="faint small">The server published no provider catalogue.</p>`;
  }

  if ($("llm-budget")) {
    const spent = Number(budget.spent_usd || 0);
    const limit = Number(budget.limit_usd || 0);
    const ratio = limit ? Math.min(1, spent / limit) : 0;
    const tone = budget.exceeded ? "bad" : ratio > 0.8 ? "bad" : ratio > 0.5 ? "warn" : "";
    const byProvider = Object.entries(budget.by_provider || {});
    $("llm-budget").innerHTML = `
      <div class="meter ${tone}" title="${pct(ratio * 100, 1)} of the ceiling spent">
        <i style="width:${(ratio * 100).toFixed(1)}%"></i>
      </div>
      <dl class="kv" style="margin-top:8px">
        <dt>spent</dt><dd class="num">$${spent.toFixed(4)}</dd>
        <dt>ceiling</dt><dd class="num">$${limit.toFixed(2)}</dd>
        <dt>remaining</dt><dd class="num">$${Number(budget.remaining_usd || 0).toFixed(4)}</dd>
        <dt>calls</dt><dd class="num">${num(budget.calls || 0)}</dd>
        <dt>tokens</dt><dd class="num">${num(budget.tokens || 0)}</dd>
      </dl>
      ${byProvider.length ? `<div class="faint tiny">by provider: ${byProvider.map(([n, v]) => `${esc(n)} $${Number(v).toFixed(4)}`).join(" · ")}</div>` : ""}
      <p class="faint tiny">The ceiling is a hard stop, not a warning: past it the router degrades to the offline
      reasoner rather than failing an incident: which is why a run can never end in "no verdict because the
      budget ran out".</p>`;
  }

  renderProviderHint(health);
}


/* Settings tab · the engine configuration form                                */
/*                                                                            */
/* The roster, the model suggestions and the credential state all come from    */
/* GET /api/llm/health.  Nothing in this section owns a list of providers or   */
/* models of its own: an option the browser can offer but the server rejects  */
/* is a bug with a delay fuse, and the fuse is a demo.                        */


/** How each provider reads on a card.  The *name* stays the API's. */
const PROVIDER_LABEL = {
  offline: "Offline deterministic",
  mistral: "Mistral AI",
  openai: "OpenAI",
  ollama: "Local Ollama",
  groq: "Groq",
  bedrock: "AWS Bedrock",
};

/** The four engines the operator chooses between, in the order they are read;
    anything else the build knows about follows. */
const PROVIDER_ORDER = ["offline", "mistral", "openai", "ollama"];

const KIND_WORD = { offline: "in-process", local: "on this machine", cloud: "leaves this host" };

function catalogue(health = state.llm) {
  return health?.catalogue || [];
}

function entryFor(name, health = state.llm) {
  return catalogue(health).find((entry) => entry.name === name) || null;
}

function orderedCatalogue(health = state.llm) {
  const entries = catalogue(health);
  const rank = (entry) => {
    const index = PROVIDER_ORDER.indexOf(entry.name);
    return index === -1 ? PROVIDER_ORDER.length : index;
  };
  return [...entries].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

/** Which card is ticked: the operator's pending choice, not yet the server's. */
function selectedProvider(health = state.llm) {
  const ticked = $("llm-provider-cards")?.querySelector("input[name='llm-provider']:checked");
  return ticked?.value || health?.info?.provider || "offline";
}

/** The model the form would send: the dropdown, or the custom field when the
    operator picked "custom…". */
function chosenModel(entry) {
  if (!entry || entry.name === "offline") return null;
  const select = $("llm-model-select");
  const custom = $("llm-model-custom");
  if (select?.value === "__custom__") return (custom?.value || "").trim() || null;
  return select?.value ? select.value.trim() : null;
}

/** The switch this client just made, so its own broadcast is not re-announced.
 *
 *  Kept short-lived on purpose: the same switch made from *another* browser a
 *  minute later is news and must be shown.
 */
let ownProviderApply = null;

function isOwnProviderApply(payload) {
  return Boolean(
    ownProviderApply
    && payload?.provider === ownProviderApply.provider
    && (payload?.model || null) === (ownProviderApply.model || null)
    && Date.now() - ownProviderApply.at < 5000
  );
}

/** Paint the header's reasoner badge from a provider payload: called the moment
    a switch is confirmed, before the metrics round-trip lands, so the badge
    changes *with* the button rather than a second later. */
function patchHeaderProvider(payload) {
  if (!payload?.provider) return;
  state.metrics = {
    ...(state.metrics || {}),
    llm: {
      ...((state.metrics || {}).llm || {}),
      provider: payload.provider,
      model: payload.model ?? ((state.metrics || {}).llm || {}).model,
      is_llm: payload.is_llm ?? ((state.metrics || {}).llm || {}).is_llm,
    },
  };
  renderHeader();
}

/** One radio card: a real `<input type="radio">` so the arrow keys work, wrapped
    in a label so the whole card is the target. */
function providerCard(entry, selected) {
  const label = PROVIDER_LABEL[entry.name] || entry.name;
  let note;
  if (entry.name === "offline") {
    note = "no key · no network · $0.00";
  } else if (entry.key_required) {
    note = entry.key_present
      ? `credential: ${entry.key_source || "configured"}`
      : `needs ${entry.env?.[0] || "a credential"}`;
  } else {
    note = `${KIND_WORD[entry.kind] || entry.kind} · no key`;
  }
  const endpoint = entry.base_url ? entry.base_url.replace(/^https?:\/\//, "") : "";
  return `
    <label class="provider-card${entry.active ? " is-active" : ""}">
      <input type="radio" name="llm-provider" value="${esc(entry.name)}"${entry.name === selected ? " checked" : ""}>
      <span class="pc-top">
        <span class="pc-name">${esc(label)}</span>${
          entry.active ? '<span class="pc-state">active</span>' : ""
        }
        <span class="pc-kind ${esc(entry.kind)}">${esc(entry.kind)}</span>
      </span>
      <span class="pc-note">${esc(note)}</span>
      ${endpoint ? `<span class="pc-endpoint mono">${esc(endpoint)}</span>` : ""}
    </label>`;
}

/** The model the operator has picked per provider, until it is applied.
 *
 *  Browsing the roster is how an operator decides: mistral, then ollama, then
 *  back to mistral: and having the model you chose disappear because you looked
 *  at another card is the kind of small betrayal that makes a form feel
 *  unreliable.  Kept only until the server has it, and only in this page. */
const rememberedModels = new Map();

function renderModelOptions(entry, { preserve } = {}) {
  const select = $("llm-model-select");
  const custom = $("llm-model-custom");
  if (!select) return;
  const fixed = !entry || entry.name === "offline";
  const models = entry?.models?.length ? entry.models : entry?.model ? [entry.model] : [];
  // Read the current choice *before* the list is rebuilt: assigning innerHTML
  // resets a <select> to its first option, which would silently rewrite the
  // operator's model on every repaint.
  const before = select.value;
  if (preserve && before && before !== "__custom__" && entry) rememberedModels.set(entry.name, before);
  const wanted = (entry && rememberedModels.get(entry.name)) || entry?.model;
  select.disabled = fixed;
  select.innerHTML = models
    .map((model) => `<option value="${esc(model)}">${esc(model)}</option>`)
    .join("") + (fixed ? "" : `<option value="__custom__">custom…</option>`);
  if (wanted && models.includes(wanted)) select.value = wanted;
  else if (models.length) select.value = models[0];
  if (custom) {
    const isCustom = select.value === "__custom__";
    custom.classList.toggle("hidden", !isCustom);
    if (!isCustom) custom.value = "";
  }
}

function renderKeyState(entry) {
  const el = $("llm-key-state");
  const input = $("llm-api-key");
  if (!el) return;
  if (!entry) { el.textContent = ""; return; }
  if (!entry.key_required) {
    el.innerHTML = `<span class="faint">This provider authenticates nothing -</span> ` +
      `traffic ${esc(KIND_WORD[entry.kind] || entry.kind)}.`;
    if (input) { input.value = ""; input.disabled = true; input.placeholder = "not used by this provider"; }
    return;
  }
  if (input) {
    input.disabled = false;
    input.placeholder = entry.env?.[0] ? `${entry.env[0]}` : "paste the provider key";
  }
  const where = entry.key_present
    ? entry.key_source === "session"
      ? "a session key is held by this server process (lost when it restarts)"
      : entry.key_source === "environment"
        ? "a key is configured in the environment (survives a restart)"
        : "a key is configured"
    : `no credential configured: set ${entry.env?.[0] || "the provider key"}, or paste one below`;
  el.innerHTML = `<span class="${entry.key_present ? "ok-text" : "warn-text"}">${esc(where)}.</span> ` +
    `<span class="faint">Pasted keys live in server memory only: never written to disk, ` +
    `never returned by the API, never appended to the audit chain.</span>`;
}

/** Say out loud what the pending selection would do, before it is applied. */
function renderProviderHint(health = state.llm) {
  const hint = $("provider-hint");
  const tag = $("llm-form-state");
  if (!hint || !tag) return;
  const chosen = entryFor(selectedProvider(health), health);
  const active = health?.info?.provider;
  if (!chosen) { hint.textContent = ""; tag.textContent = "-"; return; }

  const pendingModel = chosenModel(chosen);
  const dirty = chosen.name !== active
    || (pendingModel && pendingModel !== health?.info?.model);

  tag.textContent = dirty ? "unsaved changes" : chosen.active ? "in use" : "ready";
  tag.className = `tag ${dirty ? "warn" : chosen.active ? "ok" : "info"}`;

  if (dirty) {
    hint.textContent = chosen.key_required && !chosen.key_present
      ? `No ${chosen.env?.[0] || "credential"} in this deployment: the router would fall down the fallback chain on the first call. Test the connection first.`
      : `Apply to switch the reasoner to ${chosen.name}${pendingModel ? ` (${pendingModel})` : ""}.`;
    return;
  }
  hint.textContent = chosen.active
    ? "this is the provider already in use."
    : chosen.kind === "local"
      ? "traffic stays on this machine; nothing is billed."
      : "ready to use.";
}

export function renderLlmForm(health = state.llm) {
  const cards = $("llm-provider-cards");
  if (!cards) return;
  const entries = orderedCatalogue(health);
  if (!entries.length) {
    cards.innerHTML = `<p class="faint small">The server published no provider catalogue.</p>`;
    return;
  }
  // Rebuilding the cards would otherwise throw away a tick the operator has
  // already made, so the pending choice survives every repaint.
  const selected = selectedProvider(health);
  cards.innerHTML = entries.map((entry) => providerCard(entry, selected)).join("");
  markSelectedCard();

  const stillThere = entries.some((entry) => entry.name === selected);
  const chosen = entryFor(stillThere ? selected : health?.info?.provider, health) || entries[0];
  renderModelOptions(chosen, { preserve: stillThere });
  renderKeyState(chosen);
  renderProviderHint(health);
}

/** The ticked state lives on the radio (so the keyboard owns it); the card just
    mirrors it.  No `:has()` dependency: one browser that misses the selector is
    one operator who cannot see which engine is selected. */
function markSelectedCard() {
  for (const card of $("llm-provider-cards")?.querySelectorAll(".provider-card") || []) {
    card.classList.toggle("is-selected", Boolean(card.querySelector("input")?.checked));
  }
}

function applySelection() {
  markSelectedCard();
  const chosen = entryFor(selectedProvider());
  renderModelOptions(chosen);
  renderKeyState(chosen);
  renderProviderHint();
}

/** POST /api/llm/settings and paint the result.  Never sends the key anywhere
    but this origin, and clears the field as soon as the server has it. */
async function applyLlmForm() {
  const entry = entryFor(selectedProvider());
  if (!entry) return;
  const body = { provider: entry.name };
  const model = chosenModel(entry);
  if (model) body.model = model;
  const field = $("llm-api-key");
  const key = (field?.value || "").trim();
  if (key) body.api_key = key;

  const button = $("btn-llm-apply");
  if (button) button.disabled = true;
  try {
    // Claim the broadcast *before* it is sent.  The server publishes
    // `provider_switched` while it handles this request, so the event can land
    // on the socket ahead of the response: claiming after the await was a race
    // and the actor announced its own change twice.
    ownProviderApply = { provider: body.provider, model: body.model || null, at: Date.now() };
    const result = await api("/api/llm/settings", { method: "POST", body });
    if (field) field.value = "";
    rememberedModels.delete(result.provider);
    ownProviderApply = { provider: result.provider, model: result.model, at: Date.now() };
    patchHeaderProvider(result);
    toast(
      "info",
      `Reasoner → ${result.provider}`,
      `${result.is_llm ? `model ${result.model}` : "deterministic offline engine"}` +
        (result.credential_stored ? " · key held for this session" : "") +
        (result.model_custom ? " · custom model name" : ""),
    );
    if (result.restart_note) toast("warn", "Session credential", result.restart_note, 8000);
    await Promise.all([loadLlmSettings(), loadMetrics(), loadAudit()]);
  } catch (err) {
    ownProviderApply = null; // the switch did not happen: whatever arrives is news
    toast("err", "Could not save the engine configuration", err.message, 9000);
  } finally {
    if (button) button.disabled = false;
  }
}

async function forgetLlmKey() {
  const entry = entryFor(selectedProvider());
  if (!entry) return;
  try {
    const result = await api("/api/llm/settings", {
      method: "POST",
      body: { provider: entry.name, forget_key: true },
    });
    toast(
      result.credential_cleared ? "info" : "warn",
      result.credential_cleared ? "Session credential erased" : "Nothing to erase",
      result.key_present
        ? `a key is still resolved for ${entry.name} from the ${result.key_source || "environment"}`
        : `${entry.name} now has no credential`,
    );
    await loadLlmSettings();
  } catch (err) {
    toast("err", "Could not erase the credential", err.message);
  }
}

function renderProbe(result) {
  const out = $("llm-test-result");
  if (!out) return;
  // `null` means "nothing was measured": a pre-flight refusal, not a fast
  // answer.  `Math.round(null)` is 0, which rendered as a confident "0 ms" over
  // a probe that never left the process; an em dash is the honest glyph.
  const measured = result.latency_ms === null || result.latency_ms === undefined;
  const latency = measured
    ? "--"
    : result.latency_ms >= 1000
      ? `${(result.latency_ms / 1000).toFixed(2)} s`
      : `${Math.round(result.latency_ms)} ms`;
  out.className = `probe ${result.ok ? "ok" : "bad"}`;
  out.innerHTML = `
    <span class="probe-head">
      <span class="tag ${result.ok ? "ok" : "bad"}">${result.ok ? "reachable" : "unreachable"}</span>
      <b class="probe-latency mono">${esc(latency)}</b>
      <span class="faint tiny">${esc(result.provider)} · ${esc(result.model)}` +
      `${result.endpoint ? ` · ${esc(result.endpoint)}` : ""}` +
      `${result.outbound ? " · request leaves this host" : ""}</span>
    </span>
    ${result.error ? `<span class="probe-error mono">${esc(result.error)}</span>` : ""}
    ${result.note ? `<span class="faint tiny">${esc(result.note)}</span>` : ""}`;
}

/** Test API Connection: a measured probe, never a canned "OK".  When there is
    no key and no daemon this must report the failure, because that is the
    answer to the question the operator asked. */
async function testLlmConnection() {
  const entry = entryFor(selectedProvider());
  const out = $("llm-test-result");
  if (!entry || !out) return;
  const model = chosenModel(entry);
  out.className = "probe pending";
  out.innerHTML = `<span class="probe-head"><i class="dot"></i><b class="probe-latency mono">…</b>` +
    `<span class="faint tiny">probing ${esc(entry.base_url || entry.name)}</span></span>`;
  const button = $("btn-llm-test");
  if (button) button.disabled = true;
  try {
    renderProbe(await api("/api/llm/test", { method: "POST", body: { provider: entry.name, model } }));
  } catch (err) {
    out.className = "probe bad";
    out.innerHTML = `<span class="probe-head"><span class="tag bad">probe refused</span>` +
      `<span class="faint tiny">${esc(err.message)}</span></span>`;
  } finally {
    if (button) button.disabled = false;
  }
}

/** Bind the configuration form.  The gating lives on the wrapping <fieldset>
 *  (`data-perm="switch_provider"`), so nothing here has to know about roles: a
 *  disabled fieldset swallows the clicks and the keyboard alike. */
function wireLlmForm() {
  const cards = $("llm-provider-cards");
  cards?.addEventListener("change", applySelection);
  $("llm-model-select")?.addEventListener("change", () => {
    renderModelOptions(entryFor(selectedProvider()), { preserve: true });
    renderProviderHint();
  });
  $("llm-model-custom")?.addEventListener("input", () => {
    const entry = entryFor(selectedProvider());
    const typed = ($("llm-model-custom")?.value || "").trim();
    if (entry) {
      if (typed) rememberedModels.set(entry.name, typed);
      else rememberedModels.delete(entry.name);
    }
    renderProviderHint();
  });
  $("btn-llm-apply")?.addEventListener("click", applyLlmForm);
  $("btn-llm-forget")?.addEventListener("click", forgetLlmKey);
  $("btn-llm-test")?.addEventListener("click", testLlmConnection);
  $("llm-api-key")?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") applyLlmForm();
  });
  $("btn-llm-eye")?.addEventListener("click", () => {
    const field = $("llm-api-key");
    const button = $("btn-llm-eye");
    if (!field) return;
    const hidden = field.type === "password";
    field.type = hidden ? "text" : "password";
    if (button) {
      button.setAttribute("aria-pressed", String(hidden));
      button.setAttribute("aria-label", hidden ? "hide the API key" : "show the API key");
      button.querySelector("use")?.setAttribute("href", hidden ? "#i-eye-off" : "#i-eye");
    }
    field.focus();
  });
}

// initial data load
export async function loadGraph() {
  const graph = await tryApi(API.graph);
  if (graph) set({ graph }, "graph");
}

export async function loadIncidents() {
  set({ loading: { ...state.loading, incidents: true } }, "loading");
  const response = await tryApi(API.incidents);
  // The flag is cleared even on failure: a skeleton that never resolves is a
  // screen that never tells the truth.
  set({ loading: { ...state.loading, incidents: false } }, "loading");
  if (!response) {
    renderIncidents();
    return;
  }
  set({ incidents: response.incidents || [] }, "incidents");
  renderIncidents();
}

/** Move the stream selection by `delta`: what `j` and `k` are bound to. */
export function moveSelection(delta) {
  const list = filteredIncidents();
  if (!list.length) return null;
  const current = list.findIndex((i) => i.incident_id === state.selectedIncident);
  const nextIndex = current < 0
    ? (delta < 0 ? list.length - 1 : 0)   // delta 0 means "just take the first"
    : Math.min(list.length - 1, Math.max(0, current + delta));
  const incident = list[nextIndex];
  selectIncident(incident.incident_id);
  // Bring it into view without stealing the page scroll from the rest of the
  // cockpit: `block: "nearest"` scrolls the stream, not the window.
  document
    .querySelector(`[data-incident="${CSS.escape(incident.incident_id)}"]`)
    ?.scrollIntoView({ block: "nearest" });
  return incident.incident_id;
}

/** The status dropdown, rebuilt with the worklist counts the API published. */
export function renderStatusOptions(counts = null) {
  const select = document.getElementById("status-filter");
  if (!select) return;
  const listed = counts || state.metrics?.incidents_by_status || {};
  const total = Object.values(listed).reduce((a, b) => a + Number(b || 0), 0);
  const options = [
    `<option value="all">all statuses (${total})</option>`,
    ...Object.keys(listed)
      .sort()
      .map((key) => `<option value="${key}">${key.replace(/_/g, " ").toLowerCase()} (${listed[key]})</option>`),
  ];
  const previous = select.value || "all";
  select.innerHTML = options.join("");
  select.value = [...select.options].some((o) => o.value === previous) ? previous : "all";
}

export async function loadEscalations() {
  const response = await tryApi("/api/escalations?status=PENDING");
  if (!response) return;
  set({ escalations: response.escalations || [] }, "escalations");
  renderEscalations();
}

/**
 * Render the agent inspector from `/api/metrics → agents`.
 *
 * Six counters, each one a fact the pipeline already keeps: which source is
 * feeding it, how deep the swarm's queue is, how much the bus has fanned out,
 * how many retries the swarm has spent, which provider is answering, and
 * whether anything was dropped. A dropped event is the only figure here that is
 * ever a problem, so it is the only one that can turn red.
 *
 * @param {object} [metrics] the metrics frame; `state.metrics` when omitted
 */
export function renderAgents(metrics = state.metrics || {}) {
  const agents = metrics?.agents;
  if (!agents || !$("agent-strip")) return;
  const source = agents.source || {};
  const bus = agents.bus || {};
  const swarm = agents.swarm || {};
  const ingestion = agents.ingestion || {};

  const set = (id, text, tone = "") => {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.classList.remove("ok", "warn", "bad");
    if (tone) el.classList.add(tone);
  };

  const running = source.running === true;
  set("as-source", `source ${source.kind || "--"}${source.mode ? ` · ${source.mode}` : ""}`,
      running ? "ok" : "warn");
  // The bounded queue is the swarm's input (incidents waiting for triage), not
  // an ingestion backlog: ingestion pulls from the source and cannot build one.
  const depth = swarm.queue_depth ?? 0;
  const capacity = swarm.queue_capacity || 0;
  const pressure = capacity ? depth / capacity : 0;
  const queued = `triaging ${depth}${capacity ? `/${capacity}` : ""}`;
  set("as-queue", queued, pressure > 0.8 ? "warn" : "");
  set("as-bus", `bus ${bus.published ?? 0} · ${bus.subscribers ?? 0} ws`);
  const bad = (ingestion.parse_errors ?? 0) + (ingestion.events_ignored ?? 0);
  set("as-retries", `${swarm.retries ?? 0} retries · ${bad} unparsed`, swarm.degraded ? "warn" : "");
  const provider = agents.provider || {};
  set("as-provider", provider.name || "--", provider.is_llm ? "" : "warn");
  set("as-dropped", bus.dropped ? `dropped ${bus.dropped}` : "no drops", bus.dropped ? "bad" : "ok");
}

export async function loadMetrics() {
  const metrics = await tryApi(API.metrics);
  if (metrics) {
    set({ metrics }, "metrics");
    renderAgents(metrics);
  }
}

/**
 * Reflect the demo flag and the active telemetry source in the chrome.
 *
 * The replay controls are hidden rather than removed: `demo.enabled` is a
 * deployment switch, and an operator who flips it back expects the deck to come
 * back with it.  The pill states which source is live, because "no replay
 * controls" and "nothing is running" look the same otherwise.
 *
 * @param {{demo?: {enabled?: boolean}, telemetry?: {mode?: string}}} [system]
 */
export function applyMode(system = state.system || {}) {
  const enabled = system?.demo?.enabled !== false;
  const telemetry = system?.telemetry || {};
  const mode = telemetry.mode || (enabled ? "replay" : "-");

  document.body.classList.toggle("demo-off", !enabled);
  const pill = $("pill-mode");
  if (pill) {
    pill.classList.toggle("live", !enabled);
    pill.classList.toggle("warn", !enabled && telemetry.running !== true);
    const label = enabled ? `demo · ${mode}` : `live · ${mode}`;
    pill.title = enabled
      ? "demo mode: replays enabled (demo.enabled=true)"
      : "demo mode disabled: replays refused, host telemetry only (demo.enabled=false)";
    const b = pill.querySelector("b");
    if (b) b.textContent = label;
  }
}

export async function loadSystem() {
  const system = await tryApi(API.system);
  if (system) {
    state.system = system;
    applyMode(system);
  }
}

export async function loadTrace() {
  const trace = await tryApi("/api/trace?limit=120");
  if (trace?.trace) {
    state.trace = trace.trace;
    renderTrace();
  }
}

export async function loadLlmSettings() {
  const health = await tryApi(API.llmHealth);
  if (!health) return;
  state.llm = health;
  renderLlmSettings(health);
  renderLlmForm(health);
}

export async function loadAll() {
  await Promise.all([
    loadSystem(), loadMetrics(), loadGraph(), loadIncidents(),
    loadEscalations(), loadTrace(), loadPolicyRules(), loadEvaluation(),
    loadExecutor(), loadAudit(), loadScenarios(), loadLlmSettings(),
    loadIntegrations(),
  ]);
  renderMetrics();
}

/** The latency column.  `Cached` is a claim about *when* it was measured, so it
 *  is only printed when the reading really came out of the cache. */
function intLatency(row) {
  const ms = row?.latency_ms;
  if (row?.cached && (ms === null || ms === undefined)) return { text: "cached", cached: true };
  if (ms === null || ms === undefined) return { text: row?.ok ? "ok" : "not probed", cached: false };
  const measured = Number(ms) >= 1000
    ? `${(Number(ms) / 1000).toFixed(2)} s`
    : `${Math.round(Number(ms))} ms`;
  return { text: row?.cached ? `cached · ${measured}` : measured, cached: Boolean(row?.cached) };
}

/** "Pings & API status": one row per dependency. */
export function renderIntegrationStatus(status = state.integrations?.status) {
  const list = $("int-status");
  if (!list) return;
  const rows = status?.rows || [];
  if (!rows.length) {
    list.innerHTML = `<li><span class="dot"></span><span class="int-label">-</span>` +
      `<span class="int-detail">${esc(status?.note || "no reading yet")}</span><span class="int-lat">-</span></li>`;
  } else {
    list.innerHTML = rows.map((row) => {
      const lat = intLatency(row);
      const unconfigured = /no key|not configured|switched off/i.test(String(row.detail || ""));
      const cls = row.ok ? "ok" : unconfigured ? "warn" : "bad";
      return `
        <li class="${cls}">
          <span class="dot"></span>
          <span class="int-label">${esc(row.label || row.name || "--")}</span>
          <span class="int-detail" title="${esc(row.detail || "")}">${esc(row.detail || "")}</span>
          <span class="int-lat${lat.cached ? " cached" : ""}">${esc(lat.text)}</span>
        </li>`;
    }).join("");
  }

  const summary = $("int-status-summary");
  if (summary) {
    const healthy = rows.filter((r) => r.ok).length;
    const when = status?.checked_at ? timeAgo(new Date(status.checked_at * 1000).toISOString()) : "never";
    summary.textContent = status?.cached
      ? `reading cached from ${when}: press Ping integrations to measure again`
      : `measured ${when} · ${healthy}/${rows.length || 0} healthy`;
  }
  const age = $("int-ping-age");
  if (age && status?.checked_at) {
    age.textContent = `last measured ${timeAgo(new Date(status.checked_at * 1000).toISOString())}`;
  }
}

/** The whole integrations card: state chips, form defaults, key state. */
export function renderIntegrationPanel(payload = state.integrations) {
  const settings = payload?.settings;
  const stats = payload?.stats;
  if (!settings) return;

  const tag = $("int-state");
  if (tag) {
    const webhook = settings.webhook || {};
    tag.className = `tag ${webhook.configured ? "ok" : "info"}`;
    tag.textContent = !settings.enabled
      ? "disabled"
      : `${settings.geolocation?.enabled ? "geo on" : "geo off"} · ` +
        `${stats?.kev?.entries ? `${num(stats.kev.entries)} KEV entries` : "KEV not loaded"} · ` +
        `${webhook.configured ? `webhook ${webhook.kind}` : "no webhook"}`;
  }

  // The URL is never echoed by the API (it is a bearer credential), so the field
  // is left empty on purpose and the state line carries what is known: presence,
  // destination host, and whether a test has ever succeeded.
  const url = $("int-webhook");
  if (url && document.activeElement !== url) url.value = "";
  const webhook = settings.webhook || {};
  const wstate = $("int-webhook-state");
  if (wstate) {
    wstate.innerHTML = webhook.configured
      ? `<span class="ok-text">configured</span>: kind <b>${esc(webhook.kind)}</b>, posting to ` +
        `<code>${esc(webhook.host || "?")}</code>. ` +
        (webhook.tested_at
          ? `last test ${esc(timeAgo(webhook.tested_at))}: ${webhook.last_ok === false ? '<span class="warn-text">failed</span>' : '<span class="ok-text">delivered</span>'}`
          : "never tested from this process") +
        `. <span class="faint">Only the host is shown: the path segment of a webhook URL is the secret.</span>`
      : `<span class="warn-text">not configured</span>: an escalation will be decided by a human in this console and nobody will be paged.`;
  }

  const keys = $("int-key-state");
  if (keys) {
    const configured = settings.reputation?.configured || {};
    const parts = (settings.reputation?.providers || []).map(
      (name) => `${name}: ${configured[name] ? '<span class="ok-text">key held</span>' : '<span class="faint">no key</span>'}`
    );
    keys.innerHTML = `${parts.join(" · ")}. <span class="faint">Keys are held in memory for this process only, never written to disk and never echoed back.</span>`;
  }

  const toggle = $("int-geo-toggle");
  if (toggle) toggle.checked = Boolean(settings.geolocation?.enabled);

  renderIntegrationsLedger(stats);
  renderIntegrationStatus(payload.status);
}

/** The ledger under the panel: what the loop has actually done. */
function renderIntegrationsLedger(stats) {
  const host = $("int-ledger");
  if (!host || !stats) return;
  const cache = stats.cache || {};
  const geo = stats.geo_client || {};
  const rep = stats.reputation_client || {};
  const hook = stats.webhook || {};
  const row = (label, value, note) => `
    <div class="stat-row">
      <span class="stat-label">${esc(label)}</span>
      <span class="stat-value mono">${esc(value)}</span>
      ${note ? `<span class="stat-note faint tiny">${esc(note)}</span>` : ""}
    </div>`;
  const rate = Number.isFinite(cache.hit_rate) ? `${Math.round(cache.hit_rate * 100)}%` : "-";
  host.innerHTML =
    row("incidents enriched", num(stats.incidents_enriched || 0), "one pass per triaged incident") +
    row("indicators resolved", num(stats.indicators_enriched || 0), `${num(cache.entries || 0)} of ${num(cache.max_entries || 0)} cache entries held`) +
    row("cache hit rate", rate, `${num(cache.hits || 0)} hits · ${num(cache.misses || 0)} misses · ${num(cache.evictions || 0)} evicted`) +
    row("CISA KEV matches", num(stats.kev_matches || 0), stats.kev?.entries ? `catalogue ${esc(stats.kev.catalog_version || "?")} · ${num(stats.kev.entries)} entries · ${esc(stats.kev.source || "?")} · each match raises the incident to CRITICAL` : "catalogue not loaded") +
    row("geolocation calls", num(geo.calls || 0), geo.last_latency_ms != null ? `last ${Math.round(geo.last_latency_ms)} ms · ${num(geo.errors || 0)} errors` : `${num(geo.errors || 0)} errors`) +
    row("reputation calls", num(rep.calls || 0), rep.last_latency_ms != null ? `last ${Math.round(rep.last_latency_ms)} ms · ${num(rep.errors || 0)} errors` : `${num(rep.errors || 0)} errors`) +
    row("webhook deliveries", num(hook.delivered || 0), `${num(hook.failed || 0)} failed of ${num(hook.attempts || 0)} attempted`) +
    row("degraded passes", num(stats.degraded || 0), "an enrichment that fell back to labelled local data");
}

/** The probe box under the webhook field. */
function renderWebhookProbe(record) {
  const out = $("int-webhook-result");
  if (!out || !record) return;
  out.className = `probe ${record.ok ? "ok" : "bad"}`;
  const lat = record.latency_ms;
  const when = lat == null ? "no response" : Number(lat) >= 1000
    ? `${(Number(lat) / 1000).toFixed(2)} s` : `${Math.round(Number(lat))} ms`;
  // The transport error arrives as "HTTP 404: no_team" and the head already
  // prints the status code, so rendering both read "HTTP 404          HTTP 404:
  // no_team": one sentence, said twice.  The code is kept where it is measured.
  const why = String(record.error || "").replace(/^HTTP\s+\d{3}:?\s*/i, "");
  out.innerHTML = `
    <span class="probe-head">
      <span class="tag ${record.ok ? "ok" : "bad"}">${record.ok ? "delivered" : "refused"}</span>
      <b class="probe-latency">${esc(when)}</b>
      <span class="faint tiny">${esc(record.kind || "--")}${record.status ? ` · HTTP ${esc(String(record.status))}` : ""}${record.attempts ? ` · ${esc(String(record.attempts))} attempt(s)` : ""}</span>
    </span>
    ${why ? `<span class="probe-error">${esc(why)}</span>` : ""}
    ${record.ok ? `<span class="faint tiny">One clearly-labelled test message. Nothing was executed.</span>` : ""}`;
}

export async function loadIntegrations() {
  const payload = await tryApi(API.integrations);
  if (!payload) return;
  state.integrations = payload;
  renderIntegrationPanel(payload);
}

/** POST a settings change, then repaint from the server's answer. */
async function saveIntegrationSettings(body, note, button) {
  if (button) button.disabled = true;
  try {
    const result = await api("/api/integrations/settings", { method: "POST", body });
    state.integrations = { ...(state.integrations || {}), settings: result };
    await loadIntegrations();
    toast("ok", "Integrations updated", `${(result.changed || []).join(", ")}${note ? `: ${note}` : ""}`, 7000);
    return result;
  } catch (err) {
    toast("err", "Could not save", err.message || String(err), 9000);
    return null;
  } finally {
    if (button) button.disabled = false;
  }
}

async function saveWebhook() {
  const value = ($("int-webhook")?.value || "").trim();
  await saveIntegrationSettings({ webhook_url: value }, value ? "the URL is held in memory, not in config" : "cleared", $("btn-int-save-webhook"));
}

async function saveReputationKeys() {
  const abuse = ($("int-key-abuseipdb")?.value || "").trim();
  const vt = ($("int-key-virustotal")?.value || "").trim();
  if (!abuse && !vt) {
    toast("info", "Nothing to save", "type a key first: empty fields are left untouched", 6000);
    return;
  }
  const body = {};
  if (abuse) body.abuseipdb_api_key = abuse;
  if (vt) body.virustotal_api_key = vt;
  const result = await saveIntegrationSettings(body, "stored for this process only", $("btn-int-save-keys"));
  if (result) {
    if ($("int-key-abuseipdb")) $("int-key-abuseipdb").value = "";
    if ($("int-key-virustotal")) $("int-key-virustotal").value = "";
  }
}

async function testWebhook() {
  const out = $("int-webhook-result");
  const button = $("btn-int-test-webhook");
  if (out) {
    out.className = "probe pending";
    out.innerHTML = `<span class="probe-head"><span class="dot"></span><span class="faint tiny">posting one test message…</span></span>`;
  }
  if (button) button.disabled = true;
  try {
    renderWebhookProbe(await api("/api/integrations/test-webhook", { method: "POST" }));
    await loadIntegrations();
  } catch (err) {
    if (out) {
      out.className = "probe bad";
      out.innerHTML = `<span class="probe-head"><span class="tag bad">not sent</span>` +
        `<span class="probe-error">${esc(err.message || String(err))}</span></span>`;
    }
  } finally {
    if (button) button.disabled = false;
  }
}

async function pingIntegrations() {
  const button = $("btn-int-ping");
  if (button) button.disabled = true;
  if ($("int-ping-age")) $("int-ping-age").textContent = "measuring…";
  try {
    const status = await api("/api/integrations/ping", { method: "POST" });
    state.integrations = { ...(state.integrations || {}), status };
    renderIntegrationStatus(status);
    const healthy = (status.rows || []).filter((r) => r.ok).length;
    toast("info", "Integrations probed", `${healthy}/${(status.rows || []).length} healthy`, 6000);
  } catch (err) {
    toast("err", "Ping failed", err.message || String(err), 8000);
  } finally {
    if (button) button.disabled = false;
  }
}

/** Show / hide a masked field.  The input keeps its value; only its type flips. */
function wireEye(buttonId, inputId) {
  const button = $(buttonId);
  if (!button) return;
  button.addEventListener("click", () => {
    const input = $(inputId);
    if (!input) return;
    const shown = input.type === "text";
    input.type = shown ? "password" : "text";
    button.setAttribute("aria-pressed", String(!shown));
    button.setAttribute("aria-label", shown ? "show" : "hide");
    const use = button.querySelector("use");
    if (use) use.setAttribute("href", shown ? "#i-eye" : "#i-eye-off");
  });
}

/** Bind the integrations surface.  Called once, from initPanels. */
export function initIntegrations() {
  wireEye("btn-int-webhook-eye", "int-webhook");
  wireEye("btn-int-eye-abuseipdb", "int-key-abuseipdb");
  wireEye("btn-int-eye-virustotal", "int-key-virustotal");
  $("btn-int-save-webhook")?.addEventListener("click", saveWebhook);
  $("btn-int-test-webhook")?.addEventListener("click", testWebhook);
  $("btn-int-forget-webhook")?.addEventListener("click", () =>
    saveIntegrationSettings({ webhook_url: "" }, "session webhook erased", $("btn-int-forget-webhook")));
  $("btn-int-save-keys")?.addEventListener("click", saveReputationKeys);
  $("btn-int-ping")?.addEventListener("click", pingIntegrations);
  $("int-geo-toggle")?.addEventListener("change", (event) =>
    saveIntegrationSettings(
      { geolocation_enabled: Boolean(event.target.checked) },
      event.target.checked ? "public addresses will be resolved" : "no address will be sent to ip-api",
      null,
    ));

  // An escalation webhook is not the only thing that changes: the enrichment
  // ledger moves whenever an incident is enriched, and the stream has to show
  // the chip that just arrived.  Debounced, because a burst of incidents
  // arrives as a burst of these.
  let intelRefresh = null;
  on("incident:enriched", () => {
    if (intelRefresh) clearTimeout(intelRefresh);
    intelRefresh = setTimeout(() => {
      intelRefresh = null;
      loadIncidents().then(renderIncidents);
      loadIntegrations();
    }, 400);
  });
  on("system:integrations_changed", loadIntegrations);
}
