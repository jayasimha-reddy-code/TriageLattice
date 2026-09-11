/* TriageLattice cockpit: bootstrap.

   Boot order matters: prove who we are, then open the event stream, then draw.
   Rendering before the session is known would show a viewer a dashboard full of
   controls that will 403 the moment they touch them.

   The cockpit is deliberately dual-source: the WebSocket carries live events,
   and a slow poll (10 s) reconciles state after a missed frame or a reconnect.
   A dashboard that can be wrong for 40 minutes because one frame went missing is
   not trustworthy enough to base a containment decision on. */

import { API, api, tryApi } from "./api.js";
import { auth } from "./auth.js";
import { connect, disconnect } from "./ws.js";
import { applyIcons } from "./icons.js";
import { emit, on, set, state } from "./state.js";
import { hideLogin, initDrawer, initEscalationModal, initLoginModal, initOverlays,
  openEscalation, showLogin, toast } from "./modals.js";
import { applyRoleGating, initPanels, loadAll, loadGraph, loadIncidents, loadMetrics,
  pushPulseSample, redrawGraph, renderIncidents, selectIncident, setVizMode } from "./panels.js";
import { HOTKEYS, initHotkeys } from "./hotkeys.js";
import { initTabs } from "./tabs.js";
import { graph3d } from "./graph3d.js";

const POLL_MS = 10000;
let pollTimer = null;
let pulseTimer = null;
let lastEventCount = 0;
let sessionReady = false;   // has the snapshot been loaded for this session?

/** Render the keyboard card from the same list the listener implements. */
function renderHotkeyCard() {
  const list = document.getElementById("hotkey-list");
  if (!list) return;
  list.innerHTML = HOTKEYS.map((entry) => `
    <div class="hk-row">
      <dt>${entry.keys.map((k) => `<kbd>${k}</kbd>`).join(" ")}</dt>
      <dd>${entry.what}</dd>
    </div>`).join("");
}

/** Two nets, because "no silent JavaScript crashes" is a requirement (§5).
 *
 *  An uncaught exception anywhere in the cockpit used to be a console line
 *  nobody reads and a panel that quietly stops updating.  Now it also raises a
 *  toast, so the person looking at the screen knows the picture may be stale -
 *  and the console keeps the stack for whoever is debugging it.
 */
function installErrorHandlers() {
  window.addEventListener("error", (event) => {
    if (event?.target && event.target !== window && event.target.tagName) return;  // resource error
    toast("err", "Interface error", String(event?.message || "an unexpected error occurred").slice(0, 220), {
      key: "ui:error",
      ttlMs: 10000,
    });
  });
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event?.reason;
    // An ApiError already surfaces itself where it happened; only the ones
    // nobody caught are news here.
    if (reason?.name === "ApiError" || reason?.status) return;
    toast("err", "Interface error", String(reason?.message || reason || "unhandled rejection").slice(0, 220), {
      key: "ui:rejection",
      ttlMs: 10000,
    });
  });
}

async function boot() {
  // Mount the declarative glyphs first: `data-icon="…"` in index.html is
  // resolved from the icons.js registry, so the markup never carries a drawing
  // and the icon set has exactly one home.
  applyIcons();
  // Pick the working section before anything measures a canvas: a restored
  // `#governance` deep link has to be in place *before* the graph views get
  // their first size, or the attack-graph tab would paint once at 0×0.
  initTabs();
  initOverlays();
  initLoginModal();
  initEscalationModal();
  initDrawer();
  initPanels();
  initHotkeys();
  renderHotkeyCard();
  installErrorHandlers();

  auth.onChange((current) => {
    if (!current) {
      sessionReady = false;         // logged out: the next grant reloads
      return;
    }
    if (!sessionReady) {
      // First grant of a session (page-load restore *or* an interactive
      // sign-in).  Both paths have to bootstrap the same way: bind the socket
      // **and** load the REST snapshot.  Loading it only on page load was the
      // reason a signed-in cockpit showed an empty rule list, an empty audit
      // list and a HUD that only ever filled from live WS frames.
      sessionReady = true;
      startSession();
      return;
    }
    // A silent token rotation: the session identity is unchanged, so the
    // snapshot is still valid.  Only make sure the socket is bound.
    connect();
    redrawGraph();
  });

  on("session:ended", (reason) => {
    disconnect();
    stopTimers();
    const message = reason === "expired"
      ? "Your session expired. Sign in again to continue."
      : reason === "logout" ? "" : "Signed out.";
    showLogin(message);
  });

  on("hitl:open", (escalation) => openEscalation(escalation));
  on("escalation:raised", (escalation) => {
    toast("warn", "Human approval requested",
      `${escalation?.action_summary || "containment action"}: rule ${escalation?.payload?.rule_evaluated || "?"}`);
  });
  on("incident:created", (payload) => {
    const incident = payload?.incident || payload;
    if (incident?.incident_id) {
      toast("info", `Incident ${incident.incident_id}`,
        `${incident.anchor_host || "?"} · ${incident.severity || "?"} severity`, 6000);
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
  });

  const restored = await auth.restore();
  if (!restored) {
    showLogin("");
    return;
  }
  // `restore()` adopts the session, which fires the onChange handler above -
  // that is what starts the session now, exactly once, for both entry paths.
  // Calling startSession() here too would load every panel twice on reload.
}

async function startSession() {
  applyRoleGating();
  startTimers();
  try {
    await loadAll();
  } catch (err) {
    toast("warn", "Some panels could not load", err.message, 8000);
  }
  setVizMode(state.vizMode);
  connect();
}

function startTimers() {
  stopTimers();
  pollTimer = setInterval(refresh, POLL_MS);
  // "System pulse": events per second, sampled from the WS counter, with an
  // HTTP-side fallback so a disconnected socket shows 0 rather than a lie.
  pulseTimer = setInterval(async () => {
    let rate = 0;
    if (state.ws.status === "live") {
      rate = Math.max(0, (state.ws.events - lastEventCount) / 5);
      lastEventCount = state.ws.events;
    } else {
      const metrics = await tryApi(API.metrics);
      rate = Number(metrics?.pipeline?.events_per_second || 0);
    }
    pushPulseSample(rate);
  }, 5000);
}

function stopTimers() {
  if (pollTimer) clearInterval(pollTimer);
  if (pulseTimer) clearInterval(pulseTimer);
  pollTimer = null;
  pulseTimer = null;
}

async function refresh() {
  if (!auth.isAuthenticated) return;
  await Promise.all([loadMetrics(), loadGraph(), loadIncidents()]);
  renderIncidents();
}

/* Expose a tiny console API: the demo script calls these out loud, and being
   able to type `sf.logout()` while presenting is worth more than the purity of
   a closed module scope. */
window.sf = {
  state,
  auth,
  api,
  refresh,
  reload: loadAll,
  showLogin,
  hideLogin,
  setVizMode,
  selectIncident,
  // Both visualisers, for the same reason as the rest of this console API: the
  // first question during a demo is "why does the graph look like that?", and
  // `sf.graph3d.reason` / `sf.graph3d.post` / `sf.graph3d.inspect()` answer it without a
  // debugger.
  graph3d,
  logout: () => auth.logout(false),
  async whoami() {
    const me = await api(API.me);
    console.table({ username: me.username, role: me.role, permissions: JSON.stringify(me.permissions) });
    return me;
  },
};

document.addEventListener("DOMContentLoaded", boot);
export { boot };
