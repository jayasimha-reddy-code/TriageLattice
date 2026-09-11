/* Session handling: OAuth2 password flow, silent refresh, role gating.

   Two decisions worth stating, because they are the difference between "has a
   login screen" and "is actually authenticated":

   1. **The access token lives in memory only.**  It is never written to
      localStorage or sessionStorage, so an XSS payload cannot read a
      long-lived credential out of browser storage.  A page reload is recovered
      through the HttpOnly refresh cookie instead: which is exactly what that
      cookie is for.
   2. **The UI never decides authorisation.**  `can()` only hides controls the
      server would reject anyway; every one of them is enforced again on the
      API (see docs/SECURITY.md § Defence in depth). */

import { emit, set } from "./state.js";

const LOGIN_PATH = "/api/v1/auth/login";
const REFRESH_PATH = "/api/v1/auth/refresh";
const ME_PATH = "/api/v1/auth/me";
const LOGOUT_PATH = "/api/v1/auth/logout";

/* A *hint*, not a credential: one boolean saying "this browser held a session
   recently", so a cold first visit does not POST /auth/refresh purely to be
   told 401.  It carries no token, no username, no expiry: an XSS payload
   learns nothing from it, and the server still decides every request. */
const SESSION_HINT = "sf.session-hint";

function hintPresent() {
  try { return localStorage.getItem(SESSION_HINT) === "1"; } catch { return true; }
}

function hintWrite(on) {
  try {
    if (on) localStorage.setItem(SESSION_HINT, "1");
    else localStorage.removeItem(SESSION_HINT);
  } catch { /* storage disabled: fall back to probing the cookie */ }
}

const DEFAULT_PERMISSIONS = {
  read_telemetry: false, decide_escalations: false, control_demo: false,
  policy_whatif: false, revert_execution: false, switch_provider: false, manage_users: false,
};

let session = null;          // { accessToken, expiresAt, user }
let refreshTimer = null;
let refreshing = null;       // in-flight refresh promise (dedupes parallel 401s)
const listeners = new Set();

function notify() {
  listeners.forEach((fn) => fn(session));
  set({ session });
  emit("session", session);
}

export const auth = {
  get session() { return session; },
  get token() { return session?.accessToken || null; },
  get user() { return session?.user || null; },
  get role() { return session?.user?.role || null; },
  get isAuthenticated() { return Boolean(session?.accessToken); },
  get mustChangePassword() { return Boolean(session?.user?.must_change_password); },

  onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); },

  /** Does the current role hold this permission?  UI gating only. */
  can(permission) {
    const permissions = session?.user?.permissions || DEFAULT_PERMISSIONS;
    return Boolean(permissions[permission]);
  },

  /** Recover a session on page load.  Returns true when one was restored. */
  async restore() {
    if (!hintPresent()) return false;
    try {
      const response = await fetch(REFRESH_PATH, {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "same-origin",
        body: "{}",
      });
      if (!response.ok) return false;
      const body = await response.json();
      adopt(body);
      return true;
    } catch {
      return false;
    }
  },

  async login(username, password) {
    const response = await fetch(LOGIN_PATH, {
      method: "POST",
      headers: { "content-type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ username, password }),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = body?.detail;
      throw new Error(
        typeof detail === "string" ? detail
          : Array.isArray(detail) ? detail.map((d) => d.msg || d).join("; ")
            : `login failed (HTTP ${response.status})`,
      );
    }
    adopt(body);
    if (body?.authentication_disabled) {
      session.disableAuth = true;
    }
    return session;
  },

  /** Rotate the refresh cookie and adopt the new access token. */
  async refresh() {
    if (refreshing) return refreshing;
    refreshing = (async () => {
      try {
        const response = await fetch(REFRESH_PATH, {
          method: "POST",
          headers: { "content-type": "application/json" },
          credentials: "same-origin",
          body: "{}",
        });
        if (!response.ok) {
          clear("expired");
          return null;
        }
        adopt(await response.json());
        return session;
      } catch {
        clear("network");
        return null;
      } finally {
        refreshing = null;
      }
    })();
    return refreshing;
  },

  async logout(all = false) {
    try {
      await fetch(LOGOUT_PATH, {
        method: "POST",
        headers: { "content-type": "application/json", ...this.authHeader() },
        credentials: "same-origin",
        body: JSON.stringify({ all }),
      });
    } catch { /* the cookie is cleared server-side whatever happens here */ }
    clear("logout");
  },

  authHeader() {
    return session?.accessToken ? { authorization: `Bearer ${session.accessToken}` } : {};
  },
};

function adopt(body) {
  if (!body?.access_token) return;
  const ttl = Number(body.expires_in) || 900;
  session = {
    accessToken: body.access_token,
    expiresAt: Date.now() + ttl * 1000,
    user: body.user || session?.user || null,
  };
  scheduleRefresh(ttl);
  hintWrite(true);
  notify();
}

function scheduleRefresh(ttlSeconds) {
  if (refreshTimer) clearTimeout(refreshTimer);
  // Refresh a minute before expiry; never sooner than 5 s from now.
  const delay = Math.max(5, ttlSeconds - 60) * 1000;
  refreshTimer = setTimeout(() => { auth.refresh(); }, delay);
}

function clear(reason) {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = null;
  session = null;
  hintWrite(false);
  notify();
  emit("session:ended", reason);
}

export const SESSION_PATHS = { LOGIN_PATH, REFRESH_PATH, ME_PATH, LOGOUT_PATH };
