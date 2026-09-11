/* A very small observable store.

   The cockpit has six or seven panels that all read the same evolving picture
   (graph, incidents, trace, escalations, metrics, session).  Rather than let
   each one poll and re-render independently, they subscribe to named events
   and to a coarse `change` event: which keeps the WebSocket handler as the
   single writer. */

const listeners = new Map();

export const state = {
  session: null,          // { accessToken, expiresAt, user }
  graph: null,            // last /api/graph payload
  metrics: null,          // last /api/metrics payload (the HUD's source of truth)
  lastRun: null,          // last completed swarm run (the `metrics` WS channel)
  incidents: [],
  escalations: [],
  trace: [],              // decision-trace timeline (newest last)
  executions: [],
  selectedIncident: null, // { incident_id, ... }
  focusHosts: [],         // hosts belonging to the selected incident
  vizMode: "dag",
  filters: { text: "", severity: "all", status: "all" },
  // `attempt` and `nextRetryMs` are what let the header say *reconnecting -
  // attempt 3, next in 4s* instead of animating a spinner at the operator.
  ws: { status: "connecting", reconnects: 0, attempt: 0, nextRetryMs: null, lastEventAt: null, events: 0 },
  loading: { incidents: true, drawer: false },
  pulse: { rate: 0, series: [] },
  matrix: null,
  llm: null,              // last /api/llm/health payload
  integrations: null,     // last /api/integrations/status payload
};

export function on(event, handler) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event).add(handler);
  return () => listeners.get(event)?.delete(handler);
}

export function emit(event, detail) {
  listeners.get(event)?.forEach((handler) => {
    try {
      handler(detail);
    } catch (err) {
      console.error(`[state] listener for '${event}' threw`, err);
    }
  });
  if (event !== "*") listeners.get("*")?.forEach((h) => h({ event, detail }));
}

export function set(patch, event = "change") {
  Object.assign(state, patch);
  emit(event, patch);
}

/** Bounded ring buffer: the trace panel must not grow without limit during a
    long demo. */
export function pushTrace(entry, limit = 400) {
  state.trace.push(entry);
  if (state.trace.length > limit) state.trace.splice(0, state.trace.length - limit);
  emit("trace", entry);
}

export function upsertIncident(incident) {
  const list = state.incidents;
  const index = list.findIndex((i) => i.incident_id === incident.incident_id);
  if (index >= 0) list[index] = { ...list[index], ...incident };
  else list.unshift(incident);
  list.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  emit("incidents", list);
  return index >= 0 ? "updated" : "created";
}

export function upsertEscalation(escalation) {
  const list = state.escalations;
  const index = list.findIndex((e) => e.id === escalation.id);
  if (index >= 0) list[index] = { ...list[index], ...escalation };
  else list.unshift(escalation);
  emit("escalations", list);
}

export function filteredIncidents() {
  const { text, severity, status } = state.filters;
  const needle = text.trim().toLowerCase();
  return state.incidents.filter((incident) => {
    if (severity !== "all" && String(incident.severity).toLowerCase() !== severity) return false;
    if (status && status !== "all" && String(incident.status || "").toUpperCase() !== status) return false;
    if (!needle) return true;
    return [
      incident.incident_id, incident.anchor_host, incident.status, incident.severity,
      incident.kill_chain_stage, ...(incident.techniques || []),
      ...(incident.member_hosts || []),
    ].join(" ").toLowerCase().includes(needle);
  });
}
