/* Reconnect after 1, 2, 4, 8, 16, and then 30 seconds.
   A 4401 close triggers a session refresh before reconnecting. */

import { auth } from "./auth.js";
import { emit, set, pushTrace, upsertIncident, upsertEscalation, state } from "./state.js";
import { toast } from "./toast.js";

const MAX_BACKOFF_MS = 30000;
const BASE_BACKOFF_MS = 1000;
const PING_INTERVAL_MS = 25000;

let socket = null;
let attempt = 0;
let pingTimer = null;
let reconnectTimer = null;
let closedByUs = false;

function url() {
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${location.host}/ws`;
}

function setStatus(status) {
  set({ ws: { ...state.ws, status } }, "ws:status");
}

export function connect() {
  closedByUs = false;
  const token = auth.token;
  if (!token) {
    setStatus("unauthenticated");
    return;
  }
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
    return;
  }

  try {
    socket = new WebSocket(url());
  } catch (err) {
    scheduleReconnect();
    return;
  }

  socket.onopen = () => {
    // Keep the access token out of the URL that proxies and servers may log.
    socket.send(JSON.stringify({ type: "auth", token }));
  };

  const onAuthenticated = () => {
    const recovered = attempt;
    attempt = 0;
    setStatus("live");
    set({ ws: { ...state.ws, attempt: 0, nextRetryMs: null } }, "ws:status");
    if (recovered > 0) {
      // A reconnect is news: the operator was told the stream was down, so they
      // are told when it is back and how long it took.
      toast("ok", "WebSocket reconnected", `Live stream restored after ${recovered} attempt${recovered === 1 ? "" : "s"}.`, {
        key: "ws:reconnected",
        ttlMs: 4000,
      });
    }
    emit("ws:open");
    if (pingTimer) clearInterval(pingTimer);
    pingTimer = setInterval(() => {
      if (socket?.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: "ping" }));
      }
    }, PING_INTERVAL_MS);
  };

  socket.onmessage = (event) => {
    let message;
    try {
      message = JSON.parse(event.data);
    } catch {
      return;
    }
    if (message?.channel === "system" && message.type === "hello") onAuthenticated();
    set({
      ws: { ...state.ws, lastEventAt: new Date().toISOString(), events: state.ws.events + 1 },
    });
    handleEvent(message);
  };

  socket.onerror = () => { /* onclose always follows; handled there */ };

  socket.onclose = async (event) => {
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (closedByUs) { setStatus("closed"); return; }

    if (event.code === 4401) {
      setStatus("reauthenticating");
      const renewed = await auth.refresh();
      if (renewed) { scheduleReconnect(0); return; }
      emit("session:ended", "ws-unauthorized");
      setStatus("unauthenticated");
      return;
    }
    // Only the first drop of a run is announced; the retries that follow are
    // visible on the pill (attempt N, next in Ns) and would otherwise stack
    // four identical cards on top of the panel.
    if (attempt === 0) {
      toast("warn", "Live stream lost", `Backend not answering: retrying in ${Math.round(backoffFor(1) / 1000)}s.`, {
        key: "ws:lost",
        ttlMs: 6000,
      });
    }
    scheduleReconnect();
  };
}

/** The schedule, as a pure function of the attempt number: testable, and the
    same number the header renders. */
export function backoffFor(attemptNumber) {
  const step = Math.max(1, Number(attemptNumber) || 1);
  return Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** (step - 1));
}

function scheduleReconnect(delayHint) {
  if (reconnectTimer) clearTimeout(reconnectTimer);
  attempt += 1;
  const delay = delayHint ?? backoffFor(attempt);
  set(
    {
      ws: {
        ...state.ws,
        status: "reconnecting",
        reconnects: state.ws.reconnects + 1,
        attempt,
        nextRetryMs: delay,
      },
    },
    "ws:status",
  );
  reconnectTimer = setTimeout(connect, delay);
}

export function disconnect() {
  closedByUs = true;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  if (pingTimer) clearInterval(pingTimer);
  socket?.close();
  socket = null;
  setStatus("closed");
}

export function send(payload) {
  if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(payload));
}

// event fan-out
function handleEvent(message) {
  const { channel, type, payload } = message || {};
  switch (channel) {
    case "graph":
      handleGraph(type, payload);
      break;
    case "trace":
      pushTrace({ ...payload, at: message.timestamp });
      emit("trace:step", payload);
      break;
    case "incident":
      handleIncident(type, payload);
      break;
    case "escalation":
      handleEscalation(type, payload);
      break;
    case "decision":
      handleDecision(payload);
      break;
    case "executor":
      emit("executor:execution", payload);
      break;
    case "intel":
      emit("intel:enriched", payload);
      break;
    case "llm":
      emit("llm:call", payload);
      break;
    case "metrics":
      // This channel carries a *completed run* (incident_id, status, latency,
      // tokens, report…): not a metrics snapshot.  It used to be assigned to
      // state.metrics, which replaced the HUD's source of truth with a run
      // record: after the first finished run the counter card read 0, the
      // triage time read "-" and the compression badge said "awaiting
      // traffic".  Keep it under its own key and let the panels re-read the
      // real snapshot.
      set({ lastRun: payload }, "run:completed");
      break;
    case "system":
      handleSystem(type, payload);
      break;
    default:
      emit("ws:unknown", message);
  }
}

function handleGraph(type, payload) {
  if (type === "snapshot") {
    set({ graph: payload }, "graph");
  } else if (type === "anomaly") {
    set({ graph: { ...(state.graph || {}), anomalies: payload.anomalies || payload } }, "graph:anomaly");
  }
  emit("graph:update", payload);
}

function handleIncident(type, payload) {
  if (!payload) return;
  if (["created", "updated", "triaging", "run_finished", "report"].includes(type)) {
    const incident = payload.incident || payload;
    if (incident?.incident_id) upsertIncident(incident);
    emit(`incident:${type}`, payload);
  }
}

function handleEscalation(type, payload) {
  if (!payload) return;
  const escalation = payload.escalation || payload;
  if (escalation?.id) upsertEscalation(escalation);
  if (type === "raised") emit("escalation:raised", escalation);
  if (type === "resolved") emit("escalation:resolved", escalation);
  if (type === "folded") emit("escalation:folded", escalation);
}

function handleDecision(payload) {
  // The frame's payload *is* the serialised PolicyDecision: `payload.decision`
  // is the verdict string ("APPROVE" / "DENY" / "ESCALATE"), not a nested
  // object.  Reading `payload.decision` as the record produced a timeline step
  // titled "undefined" for every policy verdict.
  const decision = payload?.decision && typeof payload.decision === "object"
    ? payload.decision
    : payload;
  if (!decision) return;
  const verdict = String(decision.decision ?? decision.verdict ?? "").toUpperCase();
  const rule = decision.rule_evaluated || decision.rule || "";
  const summary = decision.proposed_action?.summary || decision.proposed_action?.action_type || "";
  pushTrace({
    agent: "PolicyGuardian",
    title: `${verdict} ${rule}${summary ? `: ${summary}` : ""}`.trim(),
    detail: decision.reason,
    kind: verdict === "DENY" ? "deny" : "policy",
    // Kept so the timeline can render a verdict badge without re-parsing the
    // title.  Without this the APPROVED/ESCALATED/DENIED badge would be a
    // guess about prose.
    verdict,
    incident_id: decision.incident_id || undefined,
    duration_ms: decision.latency_ms || undefined,
    llm_used: false,
    at: new Date().toISOString(),
  });
  emit("decision:verdict", decision);
}

function handleSystem(type, payload) {
  if (type === "hello") {
    set({ ws: { ...state.ws, hello: payload } }, "ws:hello");
  }
  emit(`system:${type}`, payload);
}

export const connectStream = connect;
