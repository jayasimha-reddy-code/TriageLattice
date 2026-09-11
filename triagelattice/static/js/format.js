/* Formatting helpers shared by every panel.
   Deliberately tiny and dependency-free: the cockpit has no build step, so
   anything shared has to be a plain ES module. */

export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

export function num(value, digits = 0) {
  const n = Number(value);
  if (!Number.isFinite(n)) return "--";
  return n.toLocaleString(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export function pct(value, digits = 0) {
  const n = Number(value);
  if (!Number.isFinite(n)) return "--";
  return `${(n * 100).toFixed(digits)}%`;
}

export function fixed(value, digits = 2) {
  const n = Number(value);
  return Number.isFinite(n) ? n.toFixed(digits) : "-";
}

export function timeAgo(iso) {
  if (!iso) return "--";
  const then = new Date(iso).getTime();
  if (!Number.isFinite(then)) return "--";
  const seconds = Math.max(0, (Date.now() - then) / 1000);
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${Math.floor(seconds)}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export function clock(iso) {
  if (!iso) return "--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "--";
  return d.toLocaleTimeString(undefined, { hour12: false });
}

export function duration(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n)) return "--";
  if (n < 1) return `${Math.round(n * 1000)} ms`;
  if (n < 60) return `${n.toFixed(n < 10 ? 2 : 1)} s`;
  const m = Math.floor(n / 60);
  return `${m}m ${Math.round(n % 60)}s`;
}

export function severityClass(severity) {
  return String(severity || "").toLowerCase().replace(/[^a-z]/g, "") || "info";
}

export function initials(name) {
  const parts = String(name || "?").split(/[\s._-]+/).filter(Boolean);
  if (!parts.length) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

/** "ISOLATE 192.168.1.50:445": one string for an action, used everywhere. */
export function actionSummary(action) {
  if (!action) return "--";
  const type = action.action_type || action.type || "ACTION";
  const target = action.target || "?";
  return action.port ? `${type} ${target}:${action.port}` : `${type} ${target}`;
}

export function isPrivate(ip) {
  const v = String(ip || "");
  return /^10\./.test(v) || /^192\.168\./.test(v) || /^172\.(1[6-9]|2\d|3[01])\./.test(v);
}

export function truncate(text, max = 160) {
  const s = String(text || "").replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}


/* external threat-intel reference chips                                      */
/*                                                                            */
/* These render the output of the external-integration layer, and they live    */
/* here rather than in panels.js because two surfaces need them: the incident  */
/* stream and drawer (panels.js) and the incident drawer's own header          */
/* (modals.js).  A second copy of "what a KEV badge looks like" would drift    */
/* the moment one of them is restyled.                                         */


/** `103.24.77.15 [SG | Comcast]`: the reference form, one chip per address.
 *
 *  The country code is text, never a flag emoji: the cockpit bans emoji
 *  outright, and a 9.5px regional-indicator pair is unreadable besides. */
export function geoChip(ip, geo) {
  if (!ip) return "";
  const code = esc(String(geo?.country_code || "??").toUpperCase());
  const isp = esc(truncate(geo?.isp || geo?.country || "unknown network", 26));
  const title = [
    geo?.country ? `${geo.country}${geo.city ? ` · ${geo.city}` : ""}` : "location not resolved",
    geo?.isp || "",
    geo?.asn || "",
  ].filter(Boolean).join(" · ");
  return `<span class="ext-ref" title="${esc(title)}"><code>${esc(ip)}</code>` +
    `<span class="pill-tag geo"><span class="flag">${code}</span> | ${isp}</span></span>`;
}

/** The external addresses an incident touched, up to two of them. */
export function externalRefs(incident) {
  const entries = Object.entries(incident.geo || {});
  if (!entries.length) return "";
  const shown = entries.slice(0, 2).map(([ip, geo]) => geoChip(ip, geo)).join("");
  const extra = entries.length > 2
    ? `<span class="pill-tag intel-missing">+${entries.length - 2} more</span>` : "";
  return `<div class="inc-ext">${shown}${extra}</div>`;
}

/** `[CISA KEV EXPLOITED]`: only ever rendered from a real catalogue match.
 *
 *  The tooltip carries the receipt: the CVE, the product, when CISA added it,
 *  the remediation deadline, whether it is used in ransomware campaigns, and
 *  *what string in the alert matched*: which matters here, because the replay
 *  scenarios name exploits the way Suricata names them (`MS17-010 EternalBlue`)
 *  rather than by CVE. */
export function kevBadge(kev) {
  const hits = Array.isArray(kev) ? kev.filter(Boolean) : [];
  if (!hits.length) return "";
  const cves = [...new Set(hits.map((h) => h.cve).filter(Boolean))];
  const via = [...new Set(hits.map((h) => h.matched_via).filter(Boolean))];
  const ransom = hits.some((h) => String(h.ransomware || "").toLowerCase().startsWith("known"));
  const first = hits[0] || {};
  const title = [
    `Actively exploited in the wild: CISA Known Exploited Vulnerabilities: ${cves.join(", ")}`,
    first.product ? `Product: ${first.vendor_project ? `${first.vendor_project} ` : ""}${first.product}` : "",
    first.date_added ? `Added ${first.date_added}${first.due_date ? ` · remediation due ${first.due_date}` : ""}` : "",
    via.length ? `Matched on: ${via.join(", ")}` : "",
    ransom ? "Known use in ransomware campaigns." : "",
  ].filter(Boolean).join("\n");
  return `<span class="pill-tag kev" title="${esc(title)}">` +
    `<svg class="icon" aria-hidden="true"><use href="#i-shield-x"></use></svg>CISA KEV EXPLOITED</span>`;
}
