/* Login gate, human-in-the-loop escalation modal, incident drawer and toasts.

   The escalation modal is the most important 200 lines in the frontend: it is
   the moment a human being takes responsibility for a destructive action, and
   it has to show them exactly what they are approving: the proposed action,
   the rule that escalated it, the blast radius, and the narrative the swarm
   produced: without dressing any of it up. */

import { api } from "./api.js";
import { auth } from "./auth.js";
import { actionSummary, clock, esc, geoChip, kevBadge, timeAgo, truncate } from "./format.js";
import { exportForensic } from "./forensic.js";
import { icon } from "./icons.js";
import { emit, on, state, upsertIncident } from "./state.js";
import { toast } from "./toast.js";

// Keep existing toast imports from this module working.
export { toast } from "./toast.js";

// login gate
export function showLogin(message = "") {
  const overlay = document.getElementById("view-login");
  if (!overlay) return;
  overlay.classList.add("open");
  const error = document.getElementById("login-error");
  if (error) {
    error.textContent = message;
    error.classList.toggle("show", Boolean(message));
    if (message) {
      error.classList.remove("jiggle");
      void error.offsetWidth;   // restart the animation
      error.classList.add("jiggle");
    }
  }
  document.getElementById("login-username")?.focus();
}

export function hideLogin() {
  document.getElementById("view-login")?.classList.remove("open");
}

export function initLoginModal() {
  const form = document.getElementById("login-form");
  if (!form) return;

  /** Fill the form from an account and submit it as if typed. */
  const signInAs = (username, password) => {
    document.getElementById("login-username").value = username;
    document.getElementById("login-password").value = password;
    form.requestSubmit();
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = document.getElementById("login-submit");
    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    if (!username || !password) {
      showLogin("Username and password are required.");
      return;
    }
    button.disabled = true;
    button.textContent = "Authenticating…";
    try {
      await auth.login(username, password);
      document.getElementById("login-password").value = "";
      hideLogin();
      toast("ok", `Signed in as ${auth.user?.username}`, `Role: ${auth.role}`);
    } catch (err) {
      showLogin(err.message || "Login failed");
    } finally {
      button.disabled = false;
      button.textContent = "Sign in";
    }
  });

  // One-click demo accounts.  The credentials are the seeded defaults and are
  // printed on the card: this is a prototype whose whole point is to be shown.
  document.querySelectorAll("[data-demo-user]").forEach((button) => {
    button.addEventListener("click", () => signInAs(button.dataset.demoUser, button.dataset.demoPass));
  });

  // One-click demo login: the seeded administrator, so a walkthrough can never
  // be interrupted by a 403 halfway through (switching provider, reading
  // /api/config and managing users all need admin).  The button says which
  // account it uses in its title, because a login that does not tell you who
  // you became is a trap.
  document.getElementById("login-demo")?.addEventListener("click", () => {
    signInAs("admin", "admin123");
  });

  document.getElementById("login-help")?.addEventListener("click", () => {
    toast("info", "Roles",
      "admin: everything, including users and provider changes. " +
      "analyst: triage, escalation decisions, demo control. " +
      "viewer: read-only.", 9000);
  });
}

// human-in-the-loop
let currentEscalation = null;
/** Which door opened the card: a paused graph (`run`) or a what-if (`whatif`). */
let currentOrigin = "run";

export function openEscalation(escalation, options = {}) {
  if (!escalation) return;
  if (!auth.can("decide_escalations")) {
    toast("warn", "Read-only role",
      `Signed in as '${auth.role}': requesting approval needs an analyst or admin account.`);
    return;
  }
  const origin = options.origin || escalation.origin || "run";
  const rehearsal = origin === "whatif";
  currentEscalation = escalation;
  currentOrigin = origin;
  const payload = escalation.payload || {};
  const action = payload.action || escalation.action || {};
  const modal = document.getElementById("hitl-modal");
  if (!modal) return;

  document.getElementById("hitl-action").textContent = actionSummary(action);
  document.getElementById("hitl-rule").textContent =
    payload.rule_evaluated || escalation.rule_evaluated || "--";
  document.getElementById("hitl-blast").textContent =
    `${payload.blast_radius ?? escalation.blast_radius ?? "?"} host(s)`;
  document.getElementById("hitl-anchor").textContent =
    `${payload.anchor_label || payload.anchor || escalation.anchor_label || escalation.anchor || "--"}`
    + ` (${payload.anchor || escalation.anchor || "--"})`;
  document.getElementById("hitl-incident").textContent =
    escalation.incident_id || (rehearsal ? "- (no run; what-if)" : "-");
  document.getElementById("hitl-severity").textContent = escalation.severity || "--";
  document.getElementById("hitl-note").value = "";

  // The header says which question is being asked.  A rehearsal has no run to
  // resume, and pretending otherwise would be the one lie this UI must not
  // tell.
  document.getElementById("hitl-eyebrow").textContent = rehearsal
    ? "What-if rehearsal: human authorisation required"
    : "Human authorisation required";
  document.getElementById("hitl-title").textContent = rehearsal
    ? "Containment gated by policy"
    : "Containment awaiting a decision";
  document.getElementById("hitl-sub").textContent = rehearsal
    ? "Nothing is paused: this evaluation was a simulation. Authorising applies the action to the "
      + "simulated topology and appends a human_decision record to the audit chain."
    : "PolicyGuardian refuses to take this decision on its own: and so does the swarm.";

  // The what-if card shows the diff it was decided from; the run card leaves it
  // empty, because its evidence is the incident report behind it.
  const diff = document.getElementById("hitl-diff");
  if (diff) {
    diff.hidden = !rehearsal;
    diff.innerHTML = rehearsal ? escalationDiff(escalation) : "";
  }
  const narrative = document.getElementById("hitl-narrative");
  if (narrative) {
    narrative.hidden = rehearsal;
    narrative.textContent = rehearsal
      ? ""
      : payload.narrative || "No analyst narrative was produced for this escalation.";
  }

  const why = document.getElementById("hitl-why");
  const degraded = Boolean(payload.degraded);
  // The degraded path is the one case where the human must slow down, so it
  // gets the alert glyph *and* the warning tone: not an emoji pasted into a
  // sentence.
  why.classList.toggle("degraded", degraded);
  why.innerHTML = rehearsal
    ? `${icon("info", { size: 14 })}<span>Simulation only: no real device is touched, and no run is resumed. The
       decision itself is real: your account, this action, this note, in the chain.</span>`
    : degraded
      ? `${icon("warn", { size: 14 })}<span>Raised from the degraded safe-fallback path: the swarm stopped proposing alternatives.</span>`
      : "Approving applies the action to the simulated topology only: no real device is touched.";

  modal.classList.add("open");
  document.getElementById("hitl-approve")?.focus();
}

/** The rules that objected, straight from the decision the card is answering. */
function escalationDiff(escalation) {
  const decision = escalation.decision || {};
  const evaluations = Array.isArray(decision.evaluations) ? decision.evaluations : [];
  const objections = evaluations.filter(
    (rule) => String(rule.verdict || "").toUpperCase() !== "APPROVE");
  const rows = objections.length ? objections : evaluations.slice(0, 1);
  return `
    <div class="hitl-diff-head">
      <span class="faint tiny">${evaluations.length} rules evaluated ·
        ${objections.length} objection${objections.length === 1 ? "" : "s"} ·
        deciding rule <b>${esc(decision.rule_evaluated || "--")}</b></span>
    </div>
    <ul class="hitl-diff-list">
      ${rows.map((rule) => `
        <li data-verdict="${esc(String(rule.verdict || "").toUpperCase())}">
          <span class="rid">${esc(rule.rule_id)}</span>
          <span class="rname">${esc(rule.rule_name)}</span>
          <span class="rv">${esc(String(rule.verdict || "").toUpperCase())}</span>
          <span class="rreason">${esc(truncate(rule.reason || "", 220))}</span>
        </li>`).join("")}
    </ul>
    <div class="diff-foot">
      ${icon("info", { size: 12 })} The strictest verdict across every rule decides the outcome;
      this action is gated because the highlighted rule stopped it.
    </div>`;
}

export function closeEscalation() {
  document.getElementById("hitl-modal")?.classList.remove("open");
  currentEscalation = null;
  currentOrigin = "run";
}

async function decide(approved) {
  if (!currentEscalation) return;
  const note = document.getElementById("hitl-note").value.trim();
  const escalation = currentEscalation;
  const origin = currentOrigin;
  if (origin === "whatif") return decideWhatIf(escalation, approved, note);
  const id = escalation.id;
  try {
    const result = await api(`/api/escalations/${id}/decide`, {
      method: "POST",
      body: { approved, note },
    });
    closeEscalation();
    if (result?.resumed === false) {
      toast("warn", "Decision recorded",
        "The run state was gone (the process restarted), so only the decision was stored.");
    } else {
      toast(approved ? "ok" : "warn",
        approved ? "Containment authorized" : "Containment rejected",
        approved
          ? `${actionSummary(result?.execution?.action)} applied in the simulated environment.`
          : "Nothing was executed; the incident stays open for manual follow-up.");
    }
    emit("escalation:decided", { id, approved, result });
  } catch (err) {
    toast("err", "Decision failed", err.message);
  }
}

/** A what-if has no run to resume, so the decision takes the rehearsal's own
 *  route: re-evaluate, authorise (or refuse), apply in simulation, record. */
async function decideWhatIf(escalation, approved, note) {
  const decision = escalation.decision || {};
  const action = decision.proposed_action || escalation.action || {};
  try {
    const result = await api("/api/policy/authorize", {
      method: "POST",
      body: {
        action_type: action.action_type,
        target: action.target,
        port: action.port ?? null,
        severity: escalation.severity || "HIGH",
        approved,
        note,
      },
    });
    closeEscalation();
    const applied = result?.execution?.applied;
    const where = `#${result?.audit_seq ?? "?"} · ${result?.decided_by || auth.role}`;
    if (approved && applied) {
      toast("ok", "Containment authorized",
        `${(result?.execution?.diff || []).join("; ") || actionSummary(action)}: recorded at ${where}.`);
    } else if (approved) {
      toast("warn", "Authorization recorded",
        `${result?.execution?.detail || "the executor refused the action."} Recorded at ${where}.`);
    } else {
      toast("warn", "Containment rejected",
        `Nothing was executed; the refusal is recorded at ${where}.`);
    }
    emit("escalation:decided", { id: escalation.id, origin: "whatif", approved, result });
  } catch (err) {
    if (err.status === 409) {
      // The policy moved under the card.  Saying so is the whole point of
      // re-evaluating before authorising.
      toast("warn", "The policy changed", err.message, 9000);
      closeEscalation();
      emit("escalation:stale", { id: escalation.id, message: err.message });
    } else {
      toast("err", "Authorisation failed", err.message);
    }
  }
}

export const escalationOrigin = () => currentOrigin;

export function initEscalationModal() {
  document.getElementById("hitl-approve")?.addEventListener("click", () => decide(true));
  document.getElementById("hitl-deny")?.addEventListener("click", () => decide(false));
  document.getElementById("hitl-close")?.addEventListener("click", closeEscalation);
  document.getElementById("hitl-audit")?.addEventListener("click", async () => {
    const response = await api("/api/audit?limit=12");
    const records = response?.records || [];
    const recent = records.slice(-6).map((r) => `#${r.seq} ${r.event_type}`).join(", ");
    toast("info", "Latest audit records", recent || "the chain is empty", 9000);
  });
}

// incident drawer
export async function openIncident(incidentId) {
  const drawer = document.getElementById("drawer");
  if (!drawer || !incidentId) return;
  drawer.classList.add("open");
  drawer.dataset.incident = incidentId;
  document.getElementById("drawer-title").textContent = incidentId;
  const body = document.getElementById("drawer-body");
  // A skeleton, not the word "Loading": the drawer is opened dozens of times a
  // shift and the shape of the answer arriving is easier to read than a notice.
  body.innerHTML = `
    <div class="drawer-skeleton" aria-busy="true" aria-label="loading incident ${esc(incidentId)}">
      <div class="skeleton-row"></div><div class="skeleton-row"></div>
      <div class="skeleton-row short"></div><div class="skeleton-row"></div>
    </div>`;

  try {
    const detail = await api(`/api/incidents/${incidentId}`);
    renderIncident(detail, incidentId);
  } catch (err) {
    // An error state you can act on: the reason, and the button that tries
    // again.  The old version printed the message and left the operator there.
    body.innerHTML = `
      <div class="drawer-error" role="alert">
        <div class="de-title">Could not load ${esc(incidentId)}</div>
        <div class="de-body">${esc(err.message)}</div>
        <button class="btn small" id="drawer-retry" type="button">Try again</button>
      </div>`;
    document.getElementById("drawer-retry")?.addEventListener("click", () => openIncident(incidentId));
  }
}

export function closeIncident() {
  document.getElementById("drawer")?.classList.remove("open");
}

/** The external-intel section of the incident drawer.
 *
 *  Four questions, in the order an operator asks them: what is this address,
 *  what does it have to do with the exploit, how fresh is the answer, and where
 *  did it come from.  A section that cannot answer the last one is a section
 *  that cannot be trusted, so the sources line is not optional here.
 *
 *  Rows are flat `<dt>/<dd>` pairs.  Nesting a list inside a `<dd>` would be
 *  re-parented by the HTML parser and land the addresses outside the grid.
 */
function intelSection(intel) {
  const indicators = Object.entries(intel.indicators || {});
  const kev = Array.isArray(intel.kev) ? intel.kev : [];
  if (!indicators.length && !kev.length) {
    return `<h3 class="drawer-section">External context</h3>
      <p class="faint tiny" style="margin:0">No external indicator was resolved for this incident: it is
      internal-only, or external integrations are switched off.</p>`;
  }

  const rows = [];
  indicators.forEach(([ip, record], index) => {
    const geo = record.geo || {};
    const rep = record.reputation || {};
    const place = geo.available
      ? [geo.country, geo.city, geo.asn].filter(Boolean).join(" · ")
      : (geo.error || "not resolved");
    const network = geo.available ? (geo.isp || "network unknown") : "";
    const score = rep.available
      ? `abuse confidence ${esc(String(rep.score ?? "?"))}/100 via ${esc(rep.provider || "?")}`
      : `<span class="faint">${esc(rep.error || "no reputation source")}</span>`;
    rows.push(`<dt>${index === 0 ? "External address" : ""}</dt>
      <dd>${geoChip(ip, geo)}
      <div class="faint tiny">${esc(place)}${network ? `: ${esc(network)}` : ""}</div>
      <div class="tiny">${score}</div></dd>`);
  });

  kev.forEach((hit, index) => {
    rows.push(`<dt>${index === 0 ? "Known exploited" : ""}</dt>
      <dd>
        <span class="pill-tag kev">${esc(hit.cve || "?")}</span>
        <b>${esc(hit.product || "unknown product")}</b>
        <div class="faint tiny">${esc(hit.vendor_project || "")}${hit.date_added ? ` · added ${esc(hit.date_added)}` : ""}${hit.due_date ? ` · remediation due ${esc(hit.due_date)}` : ""}${String(hit.ransomware || "").toLowerCase().startsWith("known") ? " · used in ransomware campaigns" : ""}</div>
        <div class="faint tiny">matched on <code>${esc(hit.matched_via || "signature")}</code>${hit.snippet ? `: ${esc(truncate(hit.snippet, 90))}` : ""}</div>
      </dd>`);
  });

  const fresh = intel.generated_at
    ? `${esc(timeAgo(new Date(intel.generated_at * 1000).toISOString()))} (${esc(String(intel.latency_ms ?? "?"))} ms)`
    : "-";
  const sources = intel.sources
    ? Object.entries(intel.sources)
        .map(([key, value]) => `${key}: ${typeof value === "object" && value !== null
          ? Object.entries(value).map(([name, ok]) => `${name}${ok ? "" : " (no key)"}`).join(", ")
          : value}`)
        .join(" · ")
    : "-";

  return `
    <h3 class="drawer-section">External context</h3>
    <dl class="hitl-summary">
      ${rows.join("")}
      <dt>Reading taken</dt><dd>${fresh}${intel.degraded
        ? ' · <span class="warn-text">degraded: a source did not answer</span>'
        : " · every source answered or was cached"}</dd>
      <dt>Sources</dt><dd class="faint tiny">${esc(sources)}</dd>
    </dl>`;
}

/** A field that may arrive as a list, a JSON string, or a comma-separated one.
 *
 *  `techniques` is a JSON column: the server now parses it, but the drawer is
 *  also opened against rows written by an older process, and a drawer that
 *  throws on `("[]" || []).map` shows an error message instead of a report. */
function asList(value) {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  const text = value.trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed;
  } catch { /* not JSON: treat it as a delimited string */ }
  return text.split(",").map((part) => part.trim()).filter(Boolean);
}

function renderIncident(detail, incidentId) {
  const body = document.getElementById("drawer-body");
  const incident = detail?.incident || {};
  const report = detail?.report;
  const decisions = detail?.decisions || [];
  const trace = detail?.trace || [];
  const data = incident.data || {};
  const intel = data.external_intel || {};
  const events = asList(detail?.events);
  const allowed = asList(detail?.allowed);
  const meaning = detail?.status_meaning || "";
  const notes = events.filter((e) => e.kind === "note");

  // The badges carry the name and the tactic, from the server's own catalogue -
  // `T1210` alone is an identifier, `T1210 Exploitation of Remote Services` is
  // an answer, and the console should not ask an analyst to hold 23 of them in
  // their head.
  const techniqueDetails = asList(detail?.technique_details);
  const techniques = (techniqueDetails.length
    ? techniqueDetails
    : asList(incident.techniques).map((id) => ({ id }))
  ).map((t) => `
      <span class="ttp-badge" title="${esc([t.tactic, t.kill_chain].filter(Boolean).join(" · ") || "no tactic recorded")}">
        <code>${esc(t.id)}</code>${t.name ? `<span class="ttp-name">${esc(t.name)}</span>` : ""}
      </span>`).join(" ");
  const members = asList(incident.member_hosts || data.member_hosts)
    .map((h) => `<code>${esc(h)}</code>`).join(" ");

  body.innerHTML = `
    <div class="report-tabs">
      <span class="tag ${(incident.severity || "").toLowerCase()}">${esc(incident.severity || "--")}</span>
      <span class="tag info">${esc(incident.status || "--")}</span>
      ${kevBadge(intel.kev || incident.kev)}
      ${techniques}
      <span class="faint tiny">updated ${esc(timeAgo(incident.updated_at || incident.created_at))}</span>
    </div>

    <dl class="hitl-summary">
      <dt>Anchor host</dt><dd>${esc(incident.anchor_host || "--")}</dd>
      <dt>Alerts correlated</dt><dd>${esc(incident.alert_count ?? data.alert_count ?? "--")}</dd>
      <dt>Member hosts</dt><dd>${members || "--"}</dd>
      <dt>External addresses</dt><dd>${Object.entries(incident.geo || {}).length
        ? Object.entries(incident.geo).map(([ip, geo]) => geoChip(ip, geo)).join(" ")
        : "-"}</dd>
      <dt>Kill-chain stage</dt><dd>${esc(incident.kill_chain_stage || data.kill_chain_stage || "--")}</dd>
      <dt>Anomaly score</dt><dd>${esc((incident.anomaly_score ?? 0).toFixed ? incident.anomaly_score.toFixed(3) : incident.anomaly_score)}</dd>
      <dt>Run</dt><dd>${esc(incident.run_id || "--")}</dd>
    </dl>

    <div class="lifecycle-block">
      <div class="lc-head">
        <span class="panel-title">Lifecycle</span>
        <span class="faint tiny">${esc(meaning || "--")}</span>
      </div>
      <div class="status-actions" data-allowed="${esc(allowed.join(","))}">
        ${allowed.length
          ? allowed.map((status) => `
              <button class="btn small status-move" type="button" data-status="${esc(status)}"
                      title="move this incident to ${esc(status.toLowerCase().replace(/_/g, " "))}">
                ${esc(status.replace(/_/g, " "))}
              </button>`).join("")
          : `<span class="faint tiny">No transition is legal from ${esc(incident.status || "?")}: reopen it first.</span>`}
      </div>
      ${auth.can("manage_incidents") === false
        ? `<div class="faint tiny" style="margin-top:6px">Your role can read the lifecycle but not move it.</div>`
        : `<div class="faint tiny" style="margin-top:6px">Every move is written to the hash chain with your name and the time.</div>`}
    </div>

    ${intelSection(intel)}

    <h3 class="panel-title" style="margin-top:16px">Analyst notes (${notes.length})</h3>
    <div class="note-list">
      ${notes.length
        ? notes.map((n) => `
            <div class="note-item">
              <div class="note-meta"><b>${esc(n.actor)}</b><span class="faint tiny">${esc(clock(n.at))}</span></div>
              <div class="note-body">${esc(n.summary || n.detail?.body || "")}</div>
            </div>`).join("")
        : `<div class="faint tiny">No notes yet: the first one you save is kept with your name and the time.</div>`}
    </div>
    <div class="note-compose">
      <textarea id="note-input" rows="3" placeholder="What did you check, and what did you conclude?"
                aria-label="Analyst note for ${esc(incidentId)}"></textarea>
      <div class="note-actions">
        <button class="btn small" id="note-save" type="button">
          <svg class="icon" aria-hidden="true"><use href="#i-clipboard-check"></use></svg>Save note
        </button>
        <span class="faint tiny" id="note-state">Notes are append-only and survive a re-triage.</span>
      </div>
    </div>

    <h3 class="panel-title" style="margin-top:16px">Timeline (${events.length})</h3>
    <ol class="event-timeline">
      ${events.length
        ? events.map((e) => `
            <li class="ev ev-${esc(e.kind)}">
              <span class="ev-dot"></span>
              <div class="ev-body">
                <div class="ev-top"><b>${esc(e.kind)}</b><span class="faint tiny">${esc(clock(e.at))} · ${esc(e.actor)}</span></div>
                <div class="ev-sum">${esc(e.summary)}</div>
              </div>
            </li>`).join("")
        : `<li class="faint tiny">No events recorded.</li>`}
    </ol>

    ${report ? `
      <h3 class="panel-title" style="margin-top:16px">Executive summary</h3>
      <div class="hitl-narrative">${esc(report.executive_summary || "--")}</div>
      <h3 class="panel-title" style="margin-top:14px">Attack narrative</h3>
      <div class="hitl-narrative">${esc(report.attack_narrative || "--")}</div>
      <dl class="hitl-summary" style="margin-top:14px">
        <dt>Verdict</dt><dd>${esc(report.policy_verdict || "--")}</dd>
        <dt>Action</dt><dd>${esc(report.action_taken || "--")}</dd>
        <dt>Status</dt><dd>${esc(report.action_status || "--")}</dd>
        <dt>Human approved</dt><dd>${report.human_approved ? "yes" : "no"}</dd>
        <dt>Latency</dt><dd>${esc((report.latency_seconds ?? 0).toFixed ? report.latency_seconds.toFixed(2) + " s" : "-")}</dd>
        <dt>Cost</dt><dd>$${esc((report.cost_usd ?? 0).toFixed ? report.cost_usd.toFixed(4) : "0")}</dd>
      </dl>
      <h3 class="panel-title" style="margin-top:14px">Competing hypotheses</h3>
      <ul class="rule-list">
        ${(report.hypotheses || []).map((h) => `
          <li><span class="rid">${esc((h.confidence * 100).toFixed(0))}%</span>
          <span><b>${esc(h.label)}</b>: ${esc(truncate(h.reason || h.summary || "", 220))}</span></li>`).join("") || "<li class='faint'>none recorded</li>"}
      </ul>
      <p class="faint tiny" style="margin-top:10px">
        Evidence gaps: ${esc((report.evidence_gaps || []).join("; ") || "--")}
      </p>
    ` : `<div class="empty-state">No report yet: the incident is ${esc(incident.status || "open")}.</div>`}

    <h3 class="panel-title" style="margin-top:16px">Governance decisions (${decisions.length})</h3>
    <ul class="rule-list">
      ${decisions.map((d) => `
        <li><span class="rid ${d.decision === "DENY" ? "c-coral" : d.decision === "ESCALATE" ? "c-amber" : "c-emerald"}">${esc(d.decision)}</span>
        <span><b>${esc(d.rule_evaluated || "")}</b> ${esc(truncate(d.reason, 200))}</span></li>`).join("") || "<li class='faint'>none</li>"}
    </ul>

    <h3 class="panel-title" style="margin-top:16px">Decision trace (${trace.length})</h3>
    <ul class="trace-list" style="padding:0">
      ${trace.slice(-24).map((t) => `
        <li class="trace-item ${t.llm_used ? "llm" : ""}">
          <div class="who"><span class="node-dot"></span>${esc(t.agent || t.node || "agent")}
            <span class="faint tiny">${esc(clock(t.created_at || t.timestamp))}</span></div>
          <div class="what">${esc(truncate(t.detail || t.title || "", 220))}</div>
        </li>`).join("") || "<li class='faint'>no trace recorded</li>"}
    </ul>`;

  wireDrawerActions(incidentId, incident);
}

/** Everything the drawer's controls do.  Split out so the render stays a
    template and the behaviour stays testable by reading one function. */
function wireDrawerActions(incidentId, incident) {
  const body = document.getElementById("drawer-body");

  body.querySelectorAll(".status-move").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = button.dataset.status;
      button.disabled = true;
      const label = button.textContent;
      button.textContent = "Saving…";
      try {
        const result = await api(`/api/incidents/${encodeURIComponent(incidentId)}/status`, {
          method: "PATCH",
          body: { status: target },
        });
        toast("ok", `${incidentId} → ${target}`, result?.meaning || "", { key: `status:${incidentId}` });
        if (result?.incident) upsertIncident(result.incident);
        await openIncident(incidentId);      // re-render from the server's answer
      } catch (err) {
        button.disabled = false;
        button.textContent = label;
        // The server's 409 carries the legal set in the sentence, so the
        // operator is told what *is* possible rather than just "no".
        toast("err", "Could not move this incident", err.message, { ttlMs: 9000 });
      }
    });
  });

  document.getElementById("note-save")?.addEventListener("click", async () => {
    const input = document.getElementById("note-input");
    const state_node = document.getElementById("note-state");
    const payload = (input?.value || "").trim();
    if (!payload) {
      if (state_node) state_node.textContent = "A note needs a body.";
      input?.focus();
      return;
    }
    const button = document.getElementById("note-save");
    button.disabled = true;
    button.textContent = "Saving…";
    try {
      const result = await api(`/api/incidents/${encodeURIComponent(incidentId)}/notes`, {
        method: "POST",
        body: { body: payload },
      });
      toast("ok", "Note saved", `${result?.count ?? "?"} note(s) on ${incidentId}`, { key: `note:${incidentId}` });
      await openIncident(incidentId);
    } catch (err) {
      button.disabled = false;
      button.textContent = "Save note";
      toast("err", "Could not save the note", err.message);
    }
  });

  // The export button is in the drawer's *header*, so it is re-pointed on every
  // render: it was previously wired to an `incidentId` that was not in scope,
  // which threw a ReferenceError on click and downloaded nothing.
  const headerExport = document.getElementById("drawer-export");
  if (headerExport) headerExport.onclick = () => exportForensic(incidentId, "html");
  const jsonExport = document.getElementById("drawer-export-json");
  if (jsonExport) jsonExport.onclick = () => exportForensic(incidentId, "json");
  const mdExport = document.getElementById("drawer-export-md");
  if (mdExport) mdExport.onclick = () => exportForensic(incidentId, "md");
}

export function initDrawer() {
  document.getElementById("drawer-close")?.addEventListener("click", closeIncident);
}

// shared overlay behaviour
export function initOverlays() {
  document.querySelectorAll(".overlay").forEach((overlay) => {
    overlay.addEventListener("click", (event) => {
      if (event.target !== overlay) return;
      if (overlay.id === "view-login") return;   // the gate only opens with a session
      overlay.classList.remove("open");
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    document.querySelectorAll(".overlay.open").forEach((overlay) => {
      if (overlay.id !== "view-login") overlay.classList.remove("open");
    });
  });
}

export function escalationQueue() {
  return state.escalations;
}
