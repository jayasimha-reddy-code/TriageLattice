/* Host state + palette shared by every graph view.

   The 2D attack-sequence tree and the 3D spatial graph must agree about what a
   colour means, or the mode switcher becomes a lie: an analyst who learns
   "amber = anomalous" in the tree must not find amber meaning something else
   the moment they flip to WebGL.  So the mapping lives here, once.

       EMERALD  #10B981   SAFE      : observed, inside the detector threshold
       AMBER    #F59E0B   ANOMALY   : scored anomalous by the Isolation Forest
       CORAL    #F43F5E   ISOLATED  : quarantined by the executor (simulated)

   These are *host states*, not alert severities; the criticality of an asset is
   carried by a separate indigo ring so the two signals never compete for the
   same channel (see the legend under the graph).

   These hexes are the same tokens theme.css declares (--safe, --alert,
   --threat, --focus, --text-muted, --bg-canvas, --wire, --text-primary).  A
   canvas cannot read a CSS custom property, so the values are repeated here -
   and tests/test_icons.py fails if they ever drift apart from the stylesheet.

   The earlier palette used cyan for "safe" and violet for ambient depth; both
   were retired in the studio pass (cyan was the loudest thing on the canvas and
   violet carried no meaning at all). */
export const VIZ_PALETTE = {
  safe: "#10B981",       // --safe    (Safe Emerald)
  anomaly: "#F59E0B",    // --alert   (Alert Amber)
  isolated: "#F43F5E",   // --threat  (Threat Coral)
  critical: "#6366F1",   // --focus   (Focus Indigo): ring only, never a fill
  dim: "#64748B",        // --text-muted
  flow: "#818CF8",       // indigo-400: motion on the focus channel
  wire: "#334155",       // --wire        3D only: the wireframe of an ordinary host
  canvas: "#090A0F",     // --bg-canvas   3D only: the WebGL clear colour
  text: "#F1F5F9",       // --text-primary 3D only: light sources, never a fill
};

/** Focus mode fades everything that is not part of the selected incident to
    this opacity.  0.15 keeps the surrounding topology readable as context
    while making the incident's own hosts unmissable. */
export const VIZ_DIM = 0.15;

export const STATE_LABEL = {
  safe: "safe",
  anomaly: "anomalous",
  isolated: "isolated",
};

/** #RRGGBB (or rgba()) -> rgba(r,g,b,alpha).  The 3D library multiplies its
    global opacity by the alpha it parses out of the colour string, so rgba()
    colours are the only way to fade one sphere without fading them all. */
export function withAlpha(colour, alpha) {
  const hex = String(colour || "").trim();
  if (hex.startsWith("#")) {
    const n = hex.length === 4
      ? hex.slice(1).split("").map((c) => c + c).join("")
      : hex.slice(1, 7);
    const value = Number.parseInt(n, 16);
    if (Number.isFinite(value)) {
      // eslint-disable-next-line no-bitwise
      return `rgba(${(value >> 16) & 255}, ${(value >> 8) & 255}, ${value & 255}, ${alpha})`;
    }
  }
  const parts = hex.match(/[\d.]+/g);
  if (parts && parts.length >= 3) return `rgba(${parts[0]}, ${parts[1]}, ${parts[2]}, ${alpha})`;
  return `rgba(100, 116, 139, ${alpha})`;
}

/** Is this node anomalous?  The server decides: `/api/graph.flagged` is the
    detector's own answer with the live threshold already applied, so the UI
    never has to guess a cut-off.  The threshold is only a fallback for a
    payload that predates the `flagged` field. */
export function isFlagged(node, { flagged, threshold = 0.5 } = {}) {
  if (!node) return false;
  if (flagged?.has?.(node.id)) return true;
  return (node.ml_anomaly_score || 0) >= threshold;
}

/** The single state of a host: isolated beats anomalous beats safe. */
export function hostState(node, { flagged, isolated, threshold = 0.5 } = {}) {
  if (isolated?.has?.(node.id)) return "isolated";
  if (isFlagged(node, { flagged, threshold })) return "anomaly";
  return "safe";
}

export function stateColour(node, options) {
  return VIZ_PALETTE[hostState(node, options)] || VIZ_PALETTE.safe;
}

/** True for anything the topology model calls external: the attack surface. */
export function isExternal(node) {
  return node?.type === "external_host" || node?.type === "external";
}

/** Build the lookup sets both renderers need from a /api/graph payload. */
export function readStates(graph, { flagged, isolated = [], threshold = 0.5 } = {}) {
  const flaggedSet = flagged instanceof Set
    ? new Set(flagged)
    : new Set(flagged || graph?.flagged || []);
  return {
    flagged: flaggedSet,
    isolated: new Set(isolated || []),
    threshold,
  };
}
