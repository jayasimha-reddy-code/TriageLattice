/* The single HTTP entry point for the cockpit.

   Responsibilities, in order of importance:

   1. Attach the bearer token.
   2. On 401, try **one** silent refresh and replay the request: the reason a
      15-minute access token is workable in a demo that runs all afternoon.
   3. Surface failures where a human will see them: 5xx and network errors turn
      the header `api` pill red, and a 403 is reported as a role problem rather
      than a mystery.  A dashboard that fails silently is worse than one that
      fails loudly.
*/

import { auth } from "./auth.js";
import { emit, set } from "./state.js";

export class ApiError extends Error {
  constructor(status, detail, path) {
    super(typeof detail === "string" ? detail : detail ? JSON.stringify(detail) : `HTTP ${status}`);
    this.status = status;
    this.detail = detail;
    this.path = path;
  }
  get isAuth() { return this.status === 401; }
  get isForbidden() { return this.status === 403; }
  get isMissing() { return this.status === 404; }
}

const API_HEALTH = { failures: 0, lastError: null, lastPath: null, lastAt: null };

export function apiHealth() { return { ...API_HEALTH }; }

function reportFailure(path, status, detail) {
  API_HEALTH.failures += 1;
  API_HEALTH.lastError = typeof detail === "string" ? detail : `HTTP ${status}`;
  API_HEALTH.lastPath = `${status} ${path}`;
  API_HEALTH.lastAt = new Date().toISOString();
  emit("api:error", { path, status, detail });
}

function reportSuccess(path) {
  API_HEALTH.lastPath = path;
  API_HEALTH.lastAt = new Date().toISOString();
}

export async function api(path, options = {}) {
  const { method = "GET", body, retry = true, timeoutMs = 20000, signal } = options;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const composed = signal ? signal : controller.signal;

  try {
    const response = await fetch(path, {
      method,
      headers: {
        accept: "application/json",
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...auth.authHeader(),
      },
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: composed,
    });

    if (response.status === 401 && retry && !path.startsWith("/api/v1/auth/")) {
      const renewed = await auth.refresh();
      if (renewed) return api(path, { ...options, retry: false });
      emit("session:ended", "expired");
      throw new ApiError(401, "session expired: sign in again", path);
    }

    if (response.status === 204) return null;

    const text = await response.text();
    let payload = null;
    if (text) {
      try { payload = JSON.parse(text); } catch { payload = text; }
    }

    if (!response.ok) {
      const detail = payload?.detail ?? payload?.error ?? payload;
      if (response.status >= 500) reportFailure(path, response.status, detail);
      else if (response.status === 403) reportFailure(path, response.status, detail);
      throw new ApiError(response.status, detail, path);
    }

    reportSuccess(path);
    set({ apiHealth: apiHealth() }, "api:ok");
    return payload;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    // AbortError and TypeError (offline) land here.
    reportFailure(path, 0, err?.name === "AbortError" ? "request timed out" : "network unreachable");
    throw new ApiError(0, err?.name === "AbortError" ? "request timed out" : "network unreachable", path);
  } finally {
    clearTimeout(timer);
  }
}

/** Try a request, swallow expected failures: for optional panels. */
export async function tryApi(path, options = {}) {
  try {
    return await api(path, options);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status >= 500) emit("api:soft-failure", { path, err });
    return null;
  }
}

export const API = {
  health: "/api/health",
  login: "/api/v1/auth/login",
  refresh: "/api/v1/auth/refresh",
  logout: "/api/v1/auth/logout",
  me: "/api/v1/auth/me",
  users: "/api/v1/auth/users",
  system: "/api/system",
  metrics: "/api/metrics",
  graph: "/api/graph?limit=400",
  incidents: "/api/incidents?limit=200",
  scenarios: "/api/scenarios",
  policyRules: "/api/policy/rules",
  audit: "/api/audit?limit=60",
  auditVerify: "/api/audit/verify",
  auditTamper: "/api/audit/verify?tamper_demo=true",
  evaluation: "/api/evaluation/summary",
  executor: "/api/executor",
  llmHealth: "/api/llm/health",
  integrations: "/api/integrations/status",
  decisions: "/api/decisions?limit=80",
};
