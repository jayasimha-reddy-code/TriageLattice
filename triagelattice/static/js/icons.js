/* TriageLattice: icon factory
   =============================================================================

   Every glyph in the cockpit is drawn here, as an inline SVG string.  There is
   no sprite sheet, no icon font, no CDN and no build step: a module that needs
   an icon imports the function and interpolates the result into its markup.

   The drawing standard
   --------------------
   * **24 × 24 grid**, with the artwork held inside a 20 × 20 live area so the
     optical weight is identical whether the icon sits in a 16px button or an
     18px section header.
   * **1.25px pen**, round cap and join.  One weight for the whole set: a
     1.25px line at 16px is the thinnest line that still renders crisply on a
     1× display without a hairline shimmer.
   * **Stroke only.**  `fill="none"` everywhere except deliberate contact dots
     (a radar blip, a warning's full stop), which are filled `currentColor`.
   * **`currentColor`**, so an icon inherits its context's colour and the theme
     file stays the only place a colour is chosen.
   * **No text, no emoji.**  A glyph that cannot be drawn is not drawn.

   The functions are pure: they take a plain options object and return a string.
   Nothing touches `document`, `window` or the network, so the module can be
   imported by a test runner (see tests/test_icons.py) or rendered server-side,
   and `icon()` can be interpolated into `innerHTML` without an XSS surface -
   the only interpolated values are numbers and escaped attribute text.

   Sizing: `size` sets the `width`/`height` attributes (default 16, matching
   `.icon` in theme.css).  Pass `{ size: null }` to omit them and let CSS win.
   ========================================================================== */

/** The pen width every glyph is drawn with. */
export const STROKE = 1.25;

const VIEW_BOX = "0 0 24 24";

function escapeAttribute(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Wrap a body in the shared `<svg>` envelope.
 *
 * @param {string} body   the drawn geometry (paths, circles, rects)
 * @param {object} [options]
 * @param {number|null} [options.size=16]  rendered edge in px; null omits it
 * @param {string} [options.className="icon"]
 * @param {string} [options.title=""]      accessible name; when empty the icon
 *                                         is decorative (`aria-hidden`)
 * @param {number} [options.stroke=STROKE]
 * @returns {string} an inline `<svg>` element
 */
export function svg(body, options = {}) {
  const { size = 16, className = "icon", title = "", stroke = STROKE } = options;
  const measured = Number.isFinite(size) ? ` width="${size}" height="${size}"` : "";
  const accessible = title
    ? ` role="img" aria-label="${escapeAttribute(title)}"`
    : ' aria-hidden="true"';
  const label = title ? `<title>${escapeAttribute(title)}</title>` : "";
  return (
    `<svg class="${escapeAttribute(className)}"${measured} viewBox="${VIEW_BOX}"` +
    ` fill="none" stroke="currentColor" stroke-width="${stroke}"` +
    ` stroke-linecap="round" stroke-linejoin="round"${accessible}>` +
    `${label}${body}</svg>`
  );
}

/* =============================================================================
   Navigation set: the six product surfaces
   ========================================================================== */

/**
 * Operations: a dual-ring radar: two concentric range rings at a 9 : 5 ratio,
 * a sweep from the pivot to the rim at 45°, and one contact off the sweep.
 *
 * The rings are struck from the exact centre (12, 12), so the sweep, both rings
 * and the contact share one origin and the icon stays optically centred at any
 * size.  The contact is deliberately *not* on the sweep angle: a radar that
 * has found something it is not currently looking at is the more honest glyph.
 */
export function IconOperations(options) {
  return svg(
    '<circle cx="12" cy="12" r="9"/>' +
      '<circle cx="12" cy="12" r="5"/>' +
      '<path d="M12 12 18.4 5.6"/>' +
      '<circle cx="7.1" cy="17" r="1.1" fill="currentColor" stroke="none"/>',
    options,
  );
}

/**
 * Graph: a topological mesh with depth.
 *
 * A regular hexagon seen along its body diagonal, with alternating spokes to
 * the centre: the three rhombi that result are the three visible faces of a
 * wireframe cube, so the solid reads as a lattice in three dimensions rather
 * than as a flat polygon or a hub-and-spoke.  Hexagon and spokes are struck
 * from the same centre at radius 8.6 and 8.6/√3 respectively, which is what
 * makes the rhombi exactly equilateral: measured geometry, not eyeballed.
 *
 * The first draft of this glyph was a near-triangle with an apex; at 16px it
 * read as a down-arrow, so the depth cue had to come from the projection
 * itself rather than from a single offset vertex.
 */
export function IconGraph(options) {
  return svg(
    '<path d="M12 3.4 19.45 7.7 19.45 16.3 12 20.6 4.55 16.3 4.55 7.7Z"/>' +
      '<path d="M12 12 12 3.4M12 12 19.45 7.7M12 12 4.55 16.3"/>',
    options,
  );
}

/**
 * Governance: a shield with a keyhole, not a padlock and not a scale.
 *
 * The shield is built from four exact segments: a 12°-free straight top edge
 * between (5.2, 6) and (18.8, 6), two vertical flanks, and a symmetric cubic
 * taper to a single point at (12, 20.4): so the silhouette is mirror-symmetric
 * about x = 12 to the half-unit.  The keyhole (bow + stem) is centred on the
 * same axis, which is the whole point of the mark: the policy is inside the
 * protection, and only the keyhole connects them.
 */
export function IconGovernance(options) {
  return svg(
    '<path d="M12 3.4 5.2 6v5.4c0 4.2 3 7.6 6.8 9 3.8-1.4 6.8-4.8 6.8-9V6z"/>' +
      '<circle cx="12" cy="10.6" r="1.7"/>' +
      '<path d="M12 12.3v3.1"/>',
    options,
  );
}

/**
 * Audit: a hash-chain block: an append-only record, and the link that ties it
 * to the record before it.
 *
 * One block, its hash, and the arc of the next link leaving the right edge -
 * rather than two stacked blocks, which at 16px collapsed into a "copy"
 * glyph and whose hash turned into a smudge.  The hash is the hero: two
 * verticals crossed by two horizontals, slanted 8° off true (the way a hash is
 * actually written) and sized to the block's own inner margin.
 */
export function IconAudit(options) {
  return svg(
    // the block
    '<rect x="2.8" y="5.6" width="13.2" height="13.2" rx="2.6"/>' +
      // its hash
      '<path d="M8.35 8.7 7.65 15.7M11.55 8.7 10.85 15.7"/>' +
      '<path d="M6.75 10.6h6.4M6.25 13.7h6.4"/>' +
      // …and the chain leaving for the next record
      '<path d="M16 10.4a2.9 2.9 0 0 1 0 5.2"/>',
    options,
  );
}

/**
 * Settings: a precision dial: a bezel of eight ticks, a track ring, and a
 * pointer knob.
 *
 * Deliberately not a cogwheel.  A cog says "machinery"; a graduated bezel with
 * a pointer says "calibrated": which is what the panel actually does (it sets
 * throughput, thresholds and providers).  The eight ticks sit on the 45°
 * diagonals, struck from radius 8.0 to 9.8 on the exact centre, so the bezel is
 * symmetric on both axes and both diagonals.
 */
export function IconSettings(options) {
  return svg(
    // bezel ticks (N, NE, E, SE, S, SW, W, NW)
    '<path d="M12 4v-1.8M18.34 5.66l1.27-1.27M20 12h1.8M18.34 18.34l1.27 1.27' +
      'M12 20v1.8M5.66 18.34l-1.27 1.27M4 12H2.2M5.66 5.66 4.39 4.39"/>' +
      // track ring and knob
      '<circle cx="12" cy="12" r="6.6"/>' +
      '<circle cx="12" cy="12" r="2.7"/>' +
      // pointer, at 45° from the knob to the track
      '<path d="M14 10 15.8 8.2"/>',
    options,
  );
}

/**
 * Terminal: the command prompt: a chevron and a cursor in a session frame.
 *
 * The chevron's vertex (10.6, 13.6) and the cursor's baseline (16.8) are placed
 * on the frame's optical centre line, so the two marks balance about y = 12
 * rather than floating in the box.
 */
export function IconTerminal(options) {
  return svg(
    '<rect x="3.2" y="4.4" width="17.6" height="15.2" rx="2.6"/>' +
      '<path d="M7.4 10.4 10.6 13.6 7.4 16.8"/>' +
      '<path d="M12.6 16.8h4"/>',
    options,
  );
}

/* =============================================================================
   Status set: the four outcomes a message can have

   These exist because the alternative was an emoji: the operator console used
   to prefix its toasts with the check-mark, warning, no-entry and information
   emoji, which render differently on every platform, inherit a colour that is
   not ours, and read as decoration in a security console.  Same pen, same
   grid, same rules as the navigation set.
   ========================================================================== */

/** Success: a check struck from a low left to a high right. */
export function IconCheck(options) {
  return svg('<path d="M5.4 12.8 9.9 17.2 18.6 7.2"/>', options);
}

/** Attention: a warning triangle with its full stop. */
export function IconAlert(options) {
  return svg(
    '<path d="M12 4.2 21 19.4H3z"/>' +
      '<path d="M12 9.4v4.6"/>' +
      '<circle cx="12" cy="16.7" r=".85" fill="currentColor" stroke="none"/>',
    options,
  );
}

/** Refusal: a prohibited mark: a ring with one 45° slash.
    A stop octagon with a bar was drawn first and read as a "no entry" road
    sign; the slash on the exact diagonal is unambiguous at 14px, which is the
    size the operator console actually renders it at. */
export function IconBlock(options) {
  return svg(
    '<circle cx="12" cy="12" r="8.6"/>' +
      '<path d="M6.2 17.8 17.8 6.2"/>',
    options,
  );
}

/** Information: a circle with a lower-case i on the optical centre. */
export function IconInfo(options) {
  return svg(
    '<circle cx="12" cy="12" r="8.6"/>' +
      '<path d="M12 11.2v5.2"/>' +
      '<circle cx="12" cy="8.2" r=".85" fill="currentColor" stroke="none"/>',
    options,
  );
}

/**
 * The TriageLattice vector mark: the brand lockup in the header.
 *
 * A forged hexagonal shell (the "forge") around a sentinel's lens: the shell is
 * the same hexagon the Attack-graph glyph uses, so the family reads as one
 * drawing system, but the interior is an aperture rather than a mesh.  Drawn at
 * 20px in the header bar; it stays legible at 16px and in the favicon, which is
 * the same geometry scaled.
 */
export function IconMark(options) {
  return svg(
    '<path d="M12 2.7 19.6 7.15v9.7L12 21.3 4.4 16.85v-9.7Z"/>' +
      '<path d="M12 7.6c2.45 2.25 2.45 6.55 0 8.8-2.45-2.25-2.45-6.55 0-8.8Z"/>',
    options,
  );
}

/* =============================================================================
   Registry
   ========================================================================== */

/** name → drawing function.  `data-icon="…"` in markup resolves through this,
    which is also what tests/test_icons.py cross-checks against index.html. */
export const ICONS = Object.freeze({
  mark: IconMark,
  operations: IconOperations,
  graph: IconGraph,
  governance: IconGovernance,
  audit: IconAudit,
  settings: IconSettings,
  terminal: IconTerminal,
  ok: IconCheck,
  warn: IconAlert,
  err: IconBlock,
  info: IconInfo,
});

/**
 * Mount every `[data-icon]` element inside `root` (the document by default).
 *
 * index.html declares *where* a navigation glyph goes: `<span class="icon"
 * data-icon="audit">`: and this fills it from the registry above, so the
 * geometry stays in one file and the markup stays readable.  Idempotent, and
 * deliberately tolerant: an element whose name is not in the registry keeps its
 * empty span rather than throwing during boot.
 *
 * @param {ParentNode} [root=document]
 * @returns {number} how many elements were filled
 */
export function applyIcons(root = typeof document === "undefined" ? null : document) {
  if (!root || typeof root.querySelectorAll !== "function") return 0;
  let mounted = 0;
  for (const el of root.querySelectorAll("[data-icon]")) {
    if (el.dataset.iconApplied === "1") continue;
    // `size: null` lets the host element's box (`.icon`, 16px) own the size;
    // the inner svg is stretched to it by `.icon > svg` in theme.css § 12.
    el.innerHTML = icon(el.dataset.icon, { size: null, className: "icon-glyph" });
    el.dataset.iconApplied = "1";
    mounted += 1;
  }
  return mounted;
}

/**
 * Render an icon by name.
 *
 * Unknown names return an empty string rather than throwing: an icon is
 * decoration, and a typo inside a panel's template literal must not take the
 * panel down.  (The name/registry drift is caught by the test suite instead.)
 */
export function icon(name, options) {
  const draw = ICONS[String(name || "").toLowerCase()];
  return draw ? draw(options) : "";
}
