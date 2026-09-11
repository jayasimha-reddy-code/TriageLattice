/* Attack-sequence tree: the default SOC view (Mode 1 of the graph module).

   A force-directed hairball answers "what is connected to what"; it does not
   answer "how did they get in, where did they spread, and what are they about
   to reach", which is the question an analyst actually asks during triage.  So
   the default view is a left-to-right DAG with three fixed stages:

       ENTRY VECTORS  →  LATERAL MOVEMENT  →  TARGET ASSETS

   Two properties are deliberate and load-bearing:

   * **Deterministic.**  No simulation, no random seed.  The same incident draws
     the same picture every time, which matters when two people are looking at
     the same screen, or comparing two screenshots of the same campaign.

   * **Subordinate to the topology.**  Nodes are placed by what they *are*
     (external / internal hopping / critical), never by what would look tidy.
     Anything not involved in the campaign is left out and counted in the corner,
     rather than padding the picture with idle inventory.

   Movement is carried by particles travelling along the bezier curves: the
   direction of travel is the direction of the attack, so the picture reads
   correctly even in a still screenshot (each active edge also carries an
   arrowhead).  Motion is skipped entirely under `prefers-reduced-motion`, and
   the loop stops while the tab is hidden. */

import { isPrivate } from "./format.js";
import { VIZ_PALETTE, readStates, hostState, isExternal, withAlpha } from "./viz-state.js";

const NS = "http://www.w3.org/2000/svg";

/** The three stages, in the order the attack crosses them. */
const STAGE_LABEL = ["Entry Vectors", "Lateral Movement", "Target Assets"];
const STAGE_HINT = ["external contact", "spread inside", "protected assets"];
const STAGE_X = [0.155, 0.5, 0.845];

/* Card geometry: one card size for all three columns keeps the rows visually
   aligned across the picture.  Everything scales with the container so the tree
   never horizontally overflows its panel (a bento card is `overflow: hidden`). */
const CARD_MIN = 84;
const CARD_MAX = 138;
const GUTTER = 44;         // horizontal breathing room, both sides
const COL_GAP = 14;        // minimum gap between neighbouring columns

const MOTION = {
  /** Particle travel speed in user units per second.  Constant across edges -
      a particle on a short hop and one on a long haul move at the same speed,
      so the eye reads "flow", not "race". */
  speed: 54,
  maxPerEdge: 4,
  min: 1,
};

let raf = 0;
let particles = [];
let startedAt = 0;
let visibilityHooked = false;

function el(name, attrs = {}) {
  const node = document.createElementNS(NS, name);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== null && value !== undefined) node.setAttribute(key, String(value));
  }
  return node;
}

function clamp(value, low, high) {
  return Math.min(high, Math.max(low, value));
}

/** Truncate to what actually fits inside a card.  Measuring real text width for
    ~20 labels per frame would mean a layout read per label; the average advance
    width of the UI typeface at these sizes is close enough and costs nothing. */
function fit(text, px, size = 10.5) {
  const value = String(text ?? "");
  const max = Math.max(3, Math.floor(px / (size * 0.58)));
  return value.length > max ? `${value.slice(0, Math.max(1, max - 1))}…` : value;
}

function reducedMotion() {
  try {
    return window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches === true;
  } catch {
    return false;
  }
}

// classification

/** Undirected hop-distance from the nearest entry vector.  Used to order the
    middle column so the chain reads outward from the way in. */
function hopDepth(nodes, edges, roots) {
  const depth = new Map(roots.map((id) => [id, 0]));
  const adjacency = new Map();
  for (const edge of edges) {
    if (!adjacency.has(edge.source)) adjacency.set(edge.source, []);
    if (!adjacency.has(edge.target)) adjacency.set(edge.target, []);
    adjacency.get(edge.source).push(edge.target);
    adjacency.get(edge.target).push(edge.source);
  }
  const queue = [...depth.keys()];
  while (queue.length) {
    const id = queue.shift();
    for (const next of adjacency.get(id) || []) {
      if (depth.has(next)) continue;
      depth.set(next, depth.get(id) + 1);
      queue.push(next);
    }
  }
  for (const node of nodes) if (!depth.has(node.id)) depth.set(node.id, 99);
  return depth;
}

/** Split the topology into the three stages.
 *
 *  `focusHosts` marks one incident's hosts; the renderer keeps every node on
 *  screen and fades the rest, so the columns are identical whether or not
 *  something is selected. */
export function buildStages(graph, focusHosts = [], options = {}) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const states = readStates(graph, options);
  const focus = new Set(focusHosts);
  const alerts = (node) => node.alert_count || 0;

  const externals = nodes.filter((node) => isExternal(node));
  const internals = nodes.filter((node) => !isExternal(node));

  const entry = externals.filter((node) => alerts(node) > 0);
  const targets = internals.filter((node) => node.is_critical);
  const targetIds = new Set(targets.map((node) => node.id));

  const adjacent = new Set();
  for (const edge of edges) {
    const sourceEntry = externals.some((n) => n.id === edge.source);
    const targetEntry = externals.some((n) => n.id === edge.target);
    if (sourceEntry) adjacent.add(edge.target);
    if (targetEntry) adjacent.add(edge.source);
    if (targetIds.has(edge.source)) adjacent.add(edge.target);
    if (targetIds.has(edge.target)) adjacent.add(edge.source);
  }

  const lateral = internals.filter(
    (node) => !targetIds.has(node.id) && (alerts(node) > 0 || adjacent.has(node.id)),
  );

  const depth = hopDepth(nodes, edges, entry.map((node) => node.id));
  const byActivity = (a, b) => alerts(b) - alerts(a);
  const byDepth = (a, b) => (depth.get(a.id) - depth.get(b.id)) || byActivity(a, b);

  entry.sort(byActivity);
  lateral.sort(byDepth);
  targets.sort(byActivity);

  /* Focus mode *dims* rather than filters.  Dropping every unrelated host
     would answer "what is in this incident" by destroying the context that
     makes the answer useful: you cannot judge blast radius from a picture with
     the blast radius removed.  So the columns keep every host they had and the
     incident's own hosts are the ones left at full strength. */
  const shownIds = new Set([...entry, ...lateral, ...targets].map((node) => node.id));
  const relevantEdges = edges.filter(
    (edge) => shownIds.has(edge.source) && shownIds.has(edge.target),
  );

  return {
    columns: [entry, lateral, targets],
    edges: relevantEdges,
    focus,
    states,
    omitted: nodes.length - shownIds.size,
  };
}

// motion

function cancelFrame() {
  if (raf) cancelAnimationFrame(raf);
  raf = 0;
}

/** Stop animating *and* forget the particles: used when the picture is about
    to be rebuilt.  `startMotion()` must use `cancelFrame()` instead: it is
    called after the list has just been filled, and clearing it there was a
    silent no-op that left every edge with invisible, motionless dots. */
function stopMotion() {
  cancelFrame();
  particles = [];
}

function hookVisibility() {
  if (visibilityHooked) return;
  visibilityHooked = true;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    } else if (particles.length && !raf && !reducedMotion()) {
      startedAt = performance.now();
      raf = requestAnimationFrame(tick);
    }
  });
}

/** Place every particle at its phase-correct position.  Called both from the
    animation frame and once with a frozen clock, so the static
    (reduced-motion) render still shows evenly spaced dots instead of a pile at
    the start of each curve. */
function place(seconds) {
  for (const particle of particles) {
    if (!particle.length) continue;
    const travel = (seconds * MOTION.speed) / particle.length + particle.phase;
    const progress = travel - Math.floor(travel);
    const point = particle.path.getPointAtLength(progress * particle.length);
    particle.group.setAttribute("transform", `translate(${point.x.toFixed(2)} ${point.y.toFixed(2)})`);
    // Dots fade in and out at the ends so they never pop at a card edge.
    const edgeFade = Math.min(1, Math.min(progress, 1 - progress) * 7);
    particle.group.setAttribute("opacity", (particle.opacity * edgeFade).toFixed(3));
  }
}

function tick(now) {
  place((now - startedAt) / 1000);
  raf = particles.length ? requestAnimationFrame(tick) : 0;
}

function startMotion() {
  cancelFrame();
  if (!particles.length) return;
  hookVisibility();
  if (reducedMotion() || document.hidden) {
    place(0.85);            // evenly spread, frozen
    return;
  }
  startedAt = performance.now();
  raf = requestAnimationFrame(tick);
}

// render

function defs() {
  const group = el("g", { class: "viz-defs" });
  for (const [name, colour] of Object.entries({
    safe: VIZ_PALETTE.safe, anomaly: VIZ_PALETTE.anomaly, isolated: VIZ_PALETTE.isolated,
  })) {
    const marker = el("marker", {
      id: `dag-arrow-${name}`, viewBox: "0 0 8 8", refX: 7, refY: 4,
      markerWidth: 5.5, markerHeight: 5.5, orient: "auto-start-reverse", markerUnits: "userSpaceOnUse",
    });
    marker.appendChild(el("path", { d: "M0.5,1 L7,4 L0.5,7", fill: "none", stroke: colour,
      "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round" }));
    group.appendChild(marker);
  }
  return group;
}

export function renderDag(svg, graph, {
  focusHosts = [],
  isolated = [],
  flagged,
  threshold = 0.5,
  onSelectNode = () => {},
} = {}) {
  if (!svg) return;
  stopMotion();

  const box = svg.getBoundingClientRect?.() || {};
  const width = Math.max(300, Math.round(box.width || svg.parentElement?.clientWidth || 900));
  const height = Math.max(240, Math.round(box.height || svg.parentElement?.clientHeight || 420));
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
  while (svg.firstChild) svg.removeChild(svg.firstChild);

  const stages = buildStages(graph, focusHosts, { flagged, isolated, threshold });
  const [entryList, lateralList, targetList] = stages.columns;
  const focusActive = stages.focus.size > 0;

  svg.appendChild(defs());

  /* ---- geometry --------------------------------------------------------- */
  const cardW = clamp((width - GUTTER * 2 - COL_GAP * 2) / 3, CARD_MIN, CARD_MAX);
  const headerH = 34;
  const top = headerH + 12;
  const avail = Math.max(80, height - top - 16);

  const columns = [entryList, lateralList, targetList];
  const fits = columns.map((list) => (avail / Math.max(1, list.length)) - 10);
  const cardH = clamp(Math.min(...fits, 46), 24, 46);
  const roomy = cardH >= 33;

  const placed = new Map();
  const bands = el("g", { class: "viz-bands" });
  const edgesLayer = el("g", { class: "viz-edges" });
  const particleLayer = el("g", { class: "viz-particles" });
  const nodesLayer = el("g", { class: "viz-nodes" });
  svg.appendChild(bands);
  svg.appendChild(edgesLayer);
  svg.appendChild(particleLayer);
  svg.appendChild(nodesLayer);

  columns.forEach((list, stage) => {
    const centre = width * STAGE_X[stage];
    const bandW = cardW + 24;

    bands.appendChild(el("rect", {
      class: "col-band", x: centre - bandW / 2, y: headerH - 4,
      width: bandW, height: height - headerH - 4, rx: 14,
    }));

    const head = el("text", { class: "col-head", x: centre, y: 15, "text-anchor": "middle" });
    head.textContent = fit(STAGE_LABEL[stage], bandW, 11);
    bands.appendChild(head);

    const hint = el("text", { class: "col-hint", x: centre, y: 26, "text-anchor": "middle" });
    hint.textContent = `${list.length} · ${STAGE_HINT[stage]}`;
    bands.appendChild(hint);

    if (!list.length) {
      const note = el("text", {
        class: "col-empty", x: centre, y: headerH + avail / 2, "text-anchor": "middle",
      });
      note.textContent = stage === 0 ? "no external contact observed" : "-";
      bands.appendChild(note);
      return;
    }

    const step = avail / list.length;
    list.forEach((node, row) => {
      placed.set(node.id, {
        node, stage, row,
        x: centre,
        y: top + step * (row + 0.5),
        w: cardW,
        h: cardH,
      });
    });
  });

  /* ---- edges ------------------------------------------------------------ */
  const rank = { safe: 0, anomaly: 1, isolated: 2 };
  const stateOf = (node) => hostState(node, stages.states);
  /** An edge is as dangerous as its worst endpoint: that is where the alarm
      came from, and colouring by the calmer end would hide the pivot. */
  const worstState = (a, b) => (rank[stateOf(a)] >= rank[stateOf(b)] ? stateOf(a) : stateOf(b));

  const drawn = new Set();
  for (const edge of stages.edges) {
    const from = placed.get(edge.source);
    const to = placed.get(edge.target);
    if (!from || !to) continue;
    const key = from.stage <= to.stage
      ? `${edge.source}->${edge.target}`
      : `${edge.target}->${edge.source}`;
    if (drawn.has(key)) continue;
    drawn.add(key);

    const alerts = edge.alert_count || 0;
    const colour = VIZ_PALETTE[worstState(from.node, to.node)];
    const dimmed = focusActive && !(stages.focus.has(edge.source) && stages.focus.has(edge.target));

    let d;
    let particlePath;
    if (from.stage === to.stage) {
      /* Sibling hops (a pivot chain inside one column) arc out of the side of
         the column: drawn but not animated: the chain is context, not flow. */
      const bulge = from.stage === 2 ? -1 : 1;
      const x = from.x + bulge * (from.w / 2);
      const reach = Math.min(46, (width * (STAGE_X[1] - STAGE_X[0])) - cardW) * bulge;
      d = `M ${x} ${from.y} C ${x + reach} ${from.y}, ${x + reach} ${to.y}, ${x} ${to.y}`;
    } else {
      const [left, right] = from.x <= to.x ? [from, to] : [to, from];
      const x1 = left.x + left.w / 2;
      const x2 = right.x - right.w / 2 - 3;      // leave room for the arrowhead
      const dx = x2 - x1;
      d = `M ${x1} ${left.y} C ${x1 + dx * 0.44} ${left.y}, ${x2 - dx * 0.44} ${right.y}, ${x2} ${right.y}`;
      particlePath = true;
    }

    const group = el("g", {
      class: "edge-group" + (dimmed ? " dimmed" : "") + (alerts ? " active" : " idle"),
    });
    const title = el("title");
    title.textContent =
      `${from.node.hostname || from.node.id} → ${to.node.hostname || to.node.id}\n` +
      `${edge.protocol || "?"}${edge.dst_port ? ` / ${edge.dst_port}` : ""} · ${alerts} alert(s)`;
    group.appendChild(title);

    // Two passes, no SVG filter: a wide translucent stroke reads as a glow on
    // the dark canvas without the per-element render pass a blur filter costs.
    group.appendChild(el("path", {
      class: "edge-glow", d, stroke: colour, "stroke-width": clamp(6 + Math.log2(1 + alerts), 6, 11),
      "stroke-opacity": alerts ? 0.13 : 0.06,
    }));
    group.appendChild(el("path", {
      class: "edge", d, stroke: colour,
      "stroke-width": clamp(1 + Math.log2(1 + alerts), 1, 3.2),
      "stroke-opacity": alerts ? 0.62 : 0.30,
      "marker-end": particlePath && alerts ? `url(#dag-arrow-${worstState(from.node, to.node)})` : null,
    }));
    if (alerts && particlePath) {
      group.appendChild(el("path", {
        class: "edge-flow", d, stroke: VIZ_PALETTE.flow,
        "stroke-width": 1.1, "stroke-opacity": 0.5,
        "stroke-dasharray": "3 11",
      }));
    }
    edgesLayer.appendChild(group);

    if (particlePath && !dimmed) {
      const path = group.querySelector(".edge");
      const length = path.getTotalLength();
      const count = clamp(Math.round(alerts / 6) + MOTION.min, MOTION.min, MOTION.maxPerEdge);
      const halo = withAlpha(colour, 0.30);
      for (let i = 0; i < count; i += 1) {
        const dot = el("g", { class: "particle" });
        dot.appendChild(el("circle", { class: "particle-halo", r: 5, fill: halo }));
        dot.appendChild(el("circle", { class: "particle-core", r: 1.9, fill: colour }));
        particleLayer.appendChild(dot);
        particles.push({
          group: dot, path, length, phase: i / count,
          opacity: clamp(0.45 + alerts / 40, 0.5, 1),
        });
      }
    }
  }

  /* ---- node cards ------------------------------------------------------- */
  const NODE_COLOUR = { safe: "safe", anomaly: "anomaly", isolated: "isolated" };
  for (const { node, stage, x, y, w, h } of placed.values()) {
    const state = stateOf(node);
    const colour = VIZ_PALETTE[NODE_COLOUR[state]];
    const external = isExternal(node);
    const critical = Boolean(node.is_critical);
    const dimmed = focusActive && !stages.focus.has(node.id);
    const alerts = node.alert_count || 0;

    const group = el("g", {
      class: "node" + (dimmed ? " dimmed" : "") + (focusActive && !dimmed ? " focused" : "") +
        (external ? " external" : "") + (critical ? " critical" : ""),
      "data-node": node.id,
      "data-state": state,
      "data-stage": stage,
      transform: `translate(${(x - w / 2).toFixed(2)} ${(y - h / 2).toFixed(2)})`,
      tabindex: "0",
      role: "button",
    });

    if (critical) {
      group.appendChild(el("rect", {
        class: "ring-critical", x: -4, y: -4, width: w + 8, height: h + 8, rx: 13,
        stroke: VIZ_PALETTE.critical,
      }));
    }
    group.appendChild(el("rect", {
      class: "node-card", x: 0, y: 0, width: w, height: h, rx: 10,
      stroke: external ? VIZ_PALETTE.isolated : "rgba(255,255,255,0.10)",
      "stroke-dasharray": external ? "5 4" : null,
    }));
    group.appendChild(el("rect", { class: "node-bar", x: 0, y: 0, width: 3.5, height: h, rx: 2, fill: colour }));

    const label = el("text", { class: "node-label", x: 11, y: roomy ? 14.5 : (h / 2 + 3.6) });
    // An external node carries its country code in the label: `45.155.205.233
    // [RU]`.  Two characters, and they change how the next line is read.
    const country = external && node.geo?.country_code ? ` [${String(node.geo.country_code).toUpperCase()}]` : "";
    label.textContent = fit(external ? `${node.id}${country}` : (node.hostname || node.id), w - 26);
    group.appendChild(label);

    if (roomy) {
      const sub = el("text", { class: "node-sub", x: 11, y: 26.5 });
      const bits = [`${alerts} alert${alerts === 1 ? "" : "s"}`];
      // The ISP goes on the sub-line rather than in the label: the label is an
      // identifier, the sub-line is context, and only the second one may be cut.
      if (external && node.geo?.isp) bits.push(node.geo.isp);
      if (critical) bits.push("critical");
      else if (state === "isolated") bits.push("isolated");
      sub.textContent = fit(bits.join(" · "), w - 22, 9);
      group.appendChild(sub);
    }

    const score = node.ml_anomaly_score || 0;
    if (score >= 0.05) {
      const badge = el("text", {
        class: "node-score", x: w - 8, y: roomy ? 14.5 : (h / 2 + 3.6),
        "text-anchor": "end", fill: score >= threshold || stages.states.flagged.has(node.id)
          ? VIZ_PALETTE.anomaly : "rgba(100,116,139,0.55)",
      });
      badge.textContent = (score * 100).toFixed(0);
      group.appendChild(badge);
    }

    const tip = el("title");
    tip.textContent =
      `${node.hostname || node.id}\n${node.id} · ${isPrivate(node.id) ? "internal" : "external"}\n` +
      `state: ${state}${critical ? " · CRITICAL ASSET" : ""}${external ? " · ENTRY VECTOR" : ""}\n` +
      `alerts: ${alerts}\nanomaly: ${(node.ml_anomaly_score || 0).toFixed(3)}\n` +
      `pagerank: ${(node.pagerank_centrality || 0).toFixed(4)}` +
      (node.geo
        ? `\n${[node.geo.country, node.geo.city, node.geo.asn].filter(Boolean).join(" · ")}` +
          `\n${node.geo.isp || "network unknown"}`
        : external
          ? "\ngeolocation: not resolved (switch it on in Settings, or no reading yet)"
          : "");
    group.appendChild(tip);

    group.addEventListener("click", () => onSelectNode(node));
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onSelectNode(node);
      }
    });
    nodesLayer.appendChild(group);
  }

  svg.dataset.stages = columns.map((list) => list.length).join("/");
  svg.dataset.omitted = String(stages.omitted);
  svg.dataset.particles = String(particles.length);
  svg.dataset.dimmed = String(focusActive ? nodesLayer.querySelectorAll(".node.dimmed").length : 0);

  startMotion();

  return {
    columns: columns.map((list) => list.length),
    shown: placed.size,
    omitted: stages.omitted,
    particles: particles.length,
    focused: focusActive,
  };
}

/** Freeze the animation (used when the panel is torn down). */
export function stopDagMotion() {
  stopMotion();
}
