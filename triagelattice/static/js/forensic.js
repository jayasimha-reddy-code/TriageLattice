/* Forensic report export.

   Three exports, one of which is a promise:

   * **HTML**: the artifact.  Self-contained, printable, opens on a machine that
     has never seen this network.
   * **JSON**: the same data for a ticketing system or a script.
   * **Markdown**: the narrative the swarm wrote, as before.

   The download is built from the server's own bytes rather than re-composed in
   the browser: the report has to be the thing the chain was verified against,
   and a client-side re-render is a second source of truth about the evidence.

   Lives in its own module because both `panels.js` (tabs 1 and 4) and
   `modals.js` (the drawer) export reports, and the alternative: one importing
   the other: is the cycle that makes a module graph fragile.
*/

import { api } from "./api.js";
import { auth } from "./auth.js";
import { toast } from "./toast.js";

function saveBlob(text, filename, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Revoked on the next tick: revoking synchronously raced the download in
  // Chromium and produced a zero-byte file.
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

async function fetchText(path) {
  const response = await fetch(path, { headers: { ...auth.authHeader() }, credentials: "same-origin" });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const payload = await response.json();
      detail = payload?.detail || detail;
    } catch { /* a non-JSON error body is not worth a second failure */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return response.text();
}

/**
 * Download one incident's forensic report.
 *
 * @param {string} incidentId
 * @param {"html"|"json"|"md"} [format]
 */
export async function exportForensic(incidentId, format = "html") {
  if (!incidentId) {
    toast("warn", "Nothing selected", "Select an incident first: the report is about one incident, not the whole SOC.");
    return false;
  }
  const path = format === "md"
    ? `/api/incidents/${encodeURIComponent(incidentId)}/markdown`
    : `/api/incidents/${encodeURIComponent(incidentId)}/forensic?format=${format}`;
  const mime = format === "html" ? "text/html" : format === "json" ? "application/json" : "text/markdown";
  const filename = format === "md" ? `${incidentId}.md` : `${incidentId}-forensic.${format}`;
  try {
    const text = await fetchText(path);
    saveBlob(text, filename, mime);
    toast("ok", "Forensic report exported", `${filename} · ${Math.round(text.length / 1024)} KB`, {
      key: `export:${incidentId}:${format}`,
    });
    return true;
  } catch (err) {
    toast("err", "Export failed", `${filename}: ${err.message}`, { ttlMs: 9000 });
    return false;
  }
}

/** Refresh one incident from the API: shared by the drawer and the stream. */
export async function reloadIncident(incidentId) {
  try {
    return await api(`/api/incidents/${encodeURIComponent(incidentId)}`);
  } catch {
    return null;
  }
}
