/* 3D WebGL threat graph: TAB 2, Mode 2 (spatial view).

   A bespoke Three.js scene, not a library scene.  The previous revision of this
   view wrapped the vendored `3d-force-graph` bundle, which was the right call
   for a first pass and the wrong one for a second: that bundle compiles Three.js
   in and exports exactly one symbol, so `EffectComposer`, `UnrealBloomPass` and
   everything else a graded render needs were unreachable.  This module talks to
   Three.js directly (vendored under `static/vendor/three`, still no build step
   and still no CDN) and owns the whole pipeline.

   Four jobs, and the reason each one exists:

   1. **Cinematic grading.**  `EffectComposer` -> `UnrealBloomPass` (strength
      0.8, deliberately under the "neon soup" line) -> a vignette `ShaderPass`
      that darkens the frame edges -> `OutputPass` for tone mapping and sRGB.
      Only the emissive cores, the threat diamond and the particle streams carry
      enough energy to bloom; the wireframes stay under the threshold, so glow
      marks *attention* rather than decoration.

   2. **Procedural node geometry.**  Three archetypes, built from primitives at
      runtime: nothing is loaded, nothing is modelled:

          SAFE       zinc wireframe sphere  #334155, emerald core   #10B981
          ANOMALY    pulsing amber icosahedron                      #F59E0B
          THREAT     dual-layer dodecahedron shells, inner rotating
                     coral diamond, external particle ring          #F43F5E

      Shape carries the threat class, colour carries the host state (see
      `viz-state.js`), and criticality keeps its own channel: the indigo ring
      the 2D legend already teaches.  A quarantined critical asset wears both.

   3. **Interaction.**  OrbitControls with damping and an idle auto-orbit;
      selecting an incident re-targets the pivot to that incident's cluster
      centroid and orbits *that*, so the camera becomes a focus lens rather than
      a decoration.

   4. **Flow.**  Particle streams run along the links in payload direction -
      coral outbound to an external host (exfiltration), amber into 139/445
      (SMB enumeration), indigo otherwise: because "which way is the data
      going" is the question the spatial view exists to answer.

   Degradation falls back cleanly: WebGL failure preserves the 2D DAG view. */

import { isPrivate } from "./format.js";
import { VIZ_PALETTE, VIZ_DIM, readStates, hostState, isExternal } from "./viz-state.js";

// 1. the vendor, loaded on demand
/* Relative vendor paths satisfy CSP script-src 'self' and load on init(). */
const VENDOR = "../vendor/three/";
//: What the *user* is shown when the import fails: a relative specifier is
//: meaningless in a toast, and this is the path they will have forgotten to copy.
const VENDOR_DISPLAY = "/static/vendor/three";
const CORE = `${VENDOR}three.module.min.js`;
const ADDONS = {
  EffectComposer: `${VENDOR}addons/postprocessing/EffectComposer.js`,
  RenderPass: `${VENDOR}addons/postprocessing/RenderPass.js`,
  ShaderPass: `${VENDOR}addons/postprocessing/ShaderPass.js`,
  UnrealBloomPass: `${VENDOR}addons/postprocessing/UnrealBloomPass.js`,
  OutputPass: `${VENDOR}addons/postprocessing/OutputPass.js`,
  OrbitControls: `${VENDOR}addons/controls/OrbitControls.js`,
};

let threePromise = null;

function loadThree() {
  if (threePromise) return threePromise;
  threePromise = (async () => {
    const [THREE, ...addons] = await Promise.all([
      import(CORE),
      ...Object.values(ADDONS).map((spec) => import(spec)),
    ]);
    const named = {};
    Object.keys(ADDONS).forEach((key, index) => { named[key] = addons[index][key]; });
    return { THREE, ...named };
  })();
  // A rejected module promise is cached by us; dropping our copy lets a
  // transient failure (a half-copied vendor tree, a reload mid-deploy) be
  // retried without restarting the page.
  threePromise.catch(() => { threePromise = null; });
  return threePromise;
}

/** The same preference `viz-dag.js` honours, and the same helper shape.
 *
 *  A continuously orbiting camera, a pulsing icosahedron and 300 moving
 *  particles are precisely the kind of ambient motion `prefers-reduced-motion`
 *  exists to stop: and the 2D view has honoured it since it was written, so a
 *  scene that ignored it would be the odd one out in the same panel.
 *
 *  The preference is honoured by *default*, not enforced: `#btn-orbit` is an
 *  explicit request to start the orbit, so it still works (WCAG asks that
 *  auto-playing motion stop, not that the user be unable to ask for it).
 *  Everything that moves on its own: the orbit, the node rotations, the pulse,
 *  the particle streams: starts still under this preference.
 */
function reducedMotion() {
  try {
    return window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches === true;
  } catch {
    return false;
  }
}

function hasWebGL() {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(
      window.WebGLRenderingContext &&
      (canvas.getContext("webgl2") || canvas.getContext("webgl") || canvas.getContext("experimental-webgl")),
    );
  } catch {
    return false;
  }
}

// 2. procedural geometry

/** Radius from alert volume: log-scaled, because one host in this campaign
    carries nine times the alerts of the next and linear sizing would hide
    everything else behind it. */
const NODE_BASE = 3.2;
const NODE_LOG = 1.2;
function nodeRadius(node) {
  return NODE_BASE + Math.log2(1 + (node.alerts || 0)) * NODE_LOG;
}

/** Which of the three meshes a host gets.
 *
 *  `safe` and `anomaly` are host states.  `threat` is quarantine: the state
 *  the executor writes when it isolates a host in the simulation: because that
 *  is the one host in the room everyone is looking at.  Criticality rides on
 *  top of any archetype as the indigo ring (see `criticalRing`), which is how
 *  the 2D tree already draws it: a protected asset that is *also* anomalous must
 *  not have to choose which truth to display. */
const ARCHETYPE = { SAFE: "sphere", ANOMALY: "icosa", THREAT: "dodeca" };

function archetypeFor(state) {
  if (state === "isolated") return ARCHETYPE.THREAT;
  if (state === "anomaly") return ARCHETYPE.ANOMALY;
  return ARCHETYPE.SAFE;
}

/** Deterministic 0..1 from a node id: the layout seeds from this instead of
    `Math.random` so two analysts opening the same incident see the same shape,
    and so a probe can assert on framing rather than on luck. */
function hash01(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) % 100000) / 100000;
}

/** Linear-space colour for the GPU.  Three's colour management converts a
    `#RRGGBB` into the linear working space on construction, so the hexes in
    `viz-state.js` stay the single source of truth here exactly as they are on
    the 2D canvas.  `intensity` is how a material is pushed past the bloom
    threshold: only cores, the diamond and the streams ever are. */
function tint(T, hex, intensity = 1) {
  return new T.Color(hex).multiplyScalar(intensity);
}

function remember(material, opacity) {
  material.userData.baseOpacity = opacity;
  return material;
}

/** Solid, self-lit geometry: the faceted bodies and the threat diamond. */
function emissiveMaterial(T, hex, { intensity = 1, flat = false } = {}) {
  return remember(new T.MeshStandardMaterial({
    color: tint(T, hex, 0.45),
    emissive: tint(T, hex, intensity),
    emissiveIntensity: 1,
    flatShading: flat,
    metalness: 0.15,
    roughness: 0.55,
  }), 1);
}

/** Solid dark body under a wireframe shell.  Deliberately dimmer than the
    wire: it exists to occlude, not to be seen. */
function bodyMaterial(T, hex, intensity, opacity) {
  return remember(new T.MeshBasicMaterial({
    color: tint(T, hex, intensity),
    transparent: true,
    opacity,
    // No depth write: the body is a *tint inside the wire*, so the glowing core
    // must stay visible through it.  Sorting between concentric transparent
    // shells is ambiguous, so the draw order is set explicitly per node instead.
    depthWrite: false,
    side: T.DoubleSide,
  }), opacity);
}

/** Wireframe shell: unlit, and always below the bloom threshold.  `intensity`
    lifts a token that is too dark to draw with, without changing its hue. */
function wireMaterial(T, hex, opacity, intensity = 1) {
  return remember(new T.MeshBasicMaterial({
    color: tint(T, hex, intensity),
    wireframe: true,
    transparent: true,
    opacity,
    depthWrite: false,
  }), opacity);
}

/** Flat decal material: the criticality ring, which must never glow like a
    state core. */
function ringMaterial(T, hex, opacity) {
  return remember(new T.MeshBasicMaterial({
    color: tint(T, hex, 1.2),
    transparent: true,
    opacity,
    depthWrite: false,
  }), opacity);
}

/** Line geometry (wireframe overlays) needs `LineBasicMaterial`, not a mesh
    material: a `MeshBasicMaterial` on a `LineSegments` is a broken draw. */
function strokeMaterial(T, hex, opacity) {
  return remember(new T.LineBasicMaterial({
    color: tint(T, hex, 1.5),
    transparent: true,
    opacity,
    depthWrite: false,
  }), opacity);
}

/** Emissive core: bright enough to bloom, which is the whole point. */
function glowMaterial(T, hex, opacity) {
  return remember(new T.MeshBasicMaterial({
    color: tint(T, hex, 2.4),
    transparent: true,
    opacity,
    blending: T.AdditiveBlending,
    depthWrite: false,
  }), opacity);
}

/** A radial-gradient sprite, drawn into a canvas at runtime.  No image asset
    and no fetch, and it is the only thing that makes a `Points` cloud read as
    a stream rather than a row of squares. */
function dotTexture(T) {
  const size = 64;
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext("2d");
  const gradient = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  gradient.addColorStop(0, "rgba(255,255,255,1)");
  gradient.addColorStop(0.35, "rgba(255,255,255,0.62)");
  gradient.addColorStop(1, "rgba(255,255,255,0)");
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, size, size);
  const texture = new T.CanvasTexture(canvas);
  texture.colorSpace = T.SRGBColorSpace;
  return texture;
}

/* One texture per page: a ring per threat node with its own canvas would leak
   a GPU texture on every update, and the field can rebuild several times a
   minute while a scenario replays. */
let dotTextureCache = null;
function sharedDotTexture(T) {
  if (!dotTextureCache) dotTextureCache = dotTexture(T);
  return dotTextureCache;
}

/** Build one node's mesh graph.  Returns the Group plus the meshes the raycaster
    is allowed to hit (the wireframe *surface*, which is accurate, rather than a
    hidden proxy sphere). */
function buildNode(T, record) {
  const { node, radius: r, archetype, dimmed, colour } = record;
  const group = new T.Group();
  const pickables = [];
  const animated = {};

  const add = (object, pickable = false) => {
    group.add(object);
    if (pickable) {
      object.userData.nodeId = node.id;
      pickables.push(object);
    }
    return object;
  };

  if (archetype === ARCHETYPE.SAFE) {
    /* Dark zinc wireframe sphere.  Two parts, because one cannot work: a 1px
       wireframe in --wire (#334155) on a #090A0F canvas is a rumour, not a
       shape.  The body is a darker step of the same token so the sphere still
       occludes what is behind it, and the wireframe is lifted until it reads -
       same hue, same identity, visible geometry. */
    const body = add(new T.Mesh(new T.SphereGeometry(r * 0.99, 18, 12), bodyMaterial(T, VIZ_PALETTE.wire, 0.75, 0.4)));
    const wire = add(new T.Mesh(new T.SphereGeometry(r, 12, 8), wireMaterial(T, VIZ_PALETTE.wire, 0.8, 1.9)), true);
    body.renderOrder = 0;
    wire.renderOrder = 3;
    // Emerald core: small, bright, and the reason the safe class still reads at
    // a glance instead of dissolving into the background.
    animated.core = add(new T.Mesh(new T.SphereGeometry(r * 0.4, 12, 10), glowMaterial(T, colour, 0.98)));
    animated.core.renderOrder = 1;
    const halo = add(new T.Mesh(new T.SphereGeometry(r * 0.78, 12, 10), glowMaterial(T, colour, 0.09)));
    halo.renderOrder = 2;
  } else if (archetype === ARCHETYPE.ANOMALY) {
    animated.body = add(new T.Mesh(
      new T.IcosahedronGeometry(r, 1),
      emissiveMaterial(T, colour, { intensity: 0.32, flat: true }),
    ), true);
    add(new T.LineSegments(
      new T.WireframeGeometry(new T.IcosahedronGeometry(r * 1.01, 0)),
      strokeMaterial(T, colour, 0.5),
    ));
    animated.phase = hash01(node.id) * Math.PI * 2;
  } else {
    /* Quarantine.  Two dodecahedral shells turning against each other, a solid
       coral diamond inside, and a ring of particles outside it: the only node
       in the scene that moves on every axis, which is what "this one is
       contained" should feel like. */
    animated.outer = add(new T.Mesh(
      new T.DodecahedronGeometry(r * 1.24, 0),
      wireMaterial(T, colour, 0.55),
    ), true);
    animated.inner = add(new T.Mesh(
      new T.DodecahedronGeometry(r * 0.88, 0),
      wireMaterial(T, VIZ_PALETTE.wire, 0.5),
    ));
    animated.diamond = add(new T.Mesh(
      new T.OctahedronGeometry(r * 0.34, 0),
      emissiveMaterial(T, VIZ_PALETTE.isolated, { intensity: 1.6, flat: true }),
    ), true);
    // Stretched into a gem.  A regular octahedron is the right primitive, but
    // face-on it reads as a bright square; the elongation means every bearing
    // shows a diamond.
    animated.diamond.scale.set(0.8, 1.35, 0.8);
    animated.ring = add(ringPoints(T, r * 1.85, 44, VIZ_PALETTE.isolated));
    animated.ring.rotation.x = 0.32;   // see the criticality ring: never edge-on
    animated.phase = hash01(`${node.id}|threat`) * Math.PI * 2;
  }

  // Criticality: the indigo ring, flat in the XZ plane so it never reads as a
  // second status colour.  `TorusGeometry` is the honest primitive for it.
  if (node.critical) {
    /* A ring hugging the sphere, tilted off the equator by ~20°.  A flat
       equator ring is correct geometry and a bad read: seen nearly edge-on it
       collapses into a bar crossing the node, which looks like a rendering
       fault rather than a role marker.  The tilt keeps it legible from every
       bearing the orbit ever takes. */
    animated.crown = add(new T.Mesh(
      new T.TorusGeometry(r * 1.18, Math.max(0.05, r * 0.035), 8, 44),
      ringMaterial(T, VIZ_PALETTE.critical, 0.42),
    ));
    animated.crown.rotation.x = Math.PI / 2 - 0.34;
  }

  const materials = [];
  group.traverse((object) => {
    if (!object.material) return;
    const list = Array.isArray(object.material) ? object.material : [object.material];
    list.forEach((material) => materials.push(material));
  });

  const entry = {
    node,
    archetype,
    radius: r,
    colour,
    dimmed,
    materials,
    hover: 0,
    animated,
  };
  group.userData = entry;
  applyDim(entry, dimmed);

  return { group, pickables };
}

/** Ring of additive points: the "external particle ring" on a threat node. */
function ringPoints(T, radius, count, hex) {
  const positions = new Float32Array(count * 3);
  const colours = new Float32Array(count * 3);
  const colour = new T.Color(hex);
  for (let i = 0; i < count; i += 1) {
    const angle = (i / count) * Math.PI * 2;
    const spread = 0.9 + hash01(`${i}|ring`) * 0.22;
    positions[i * 3] = Math.cos(angle) * radius * spread;
    positions[i * 3 + 1] = (hash01(`${i}|y`) - 0.5) * radius * 0.16;
    positions[i * 3 + 2] = Math.sin(angle) * radius * spread;
    const fade = 0.55 + hash01(`${i}|a`) * 0.45;
    colours[i * 3] = colour.r * fade;
    colours[i * 3 + 1] = colour.g * fade;
    colours[i * 3 + 2] = colour.b * fade;
  }
  const geometry = new T.BufferGeometry();
  geometry.setAttribute("position", new T.BufferAttribute(positions, 3));
  geometry.setAttribute("color", new T.BufferAttribute(colours, 3));
  return new T.Points(geometry, new T.PointsMaterial({
    size: Math.max(0.6, radius * 0.13),
    sizeAttenuation: true,
    vertexColors: true,
    map: sharedDotTexture(T),
    transparent: true,
    opacity: 0.85,
    blending: T.AdditiveBlending,
    depthWrite: false,
  }));
}

/** Focus mode fades everything that is not part of the selected incident.
    Materials are the only per-node handle Three gives us here, so every
    material built above remembers its own base opacity for exactly this. */
function applyDim(entry, dimmed) {
  const factor = dimmed ? VIZ_DIM : 1;
  entry.materials.forEach((material) => {
    material.opacity = (material.userData.baseOpacity ?? material.opacity) * factor;
  });
  entry.dimmed = dimmed;
}

// 3. force layout

/* A Fruchterman-Reingold relaxation in three dimensions: pairwise repulsion,
   Hooke springs on the links, and a weak pull toward a tier anchor so the shape
   settles into the same left-to-right grammar as the 2D tree: entry vectors on
   the left, internal hosts in the middle, protected assets on the right.  Runs
   a couple of ticks per frame and cools to a stop; twenty hosts do not need a
   Barnes-Hut octree, they need to stop jittering while an analyst reads them. */
const SIM = {
  anchorSpan: 92,
  jitter: 20,
  repulsion: 0.42,
  spring: 0.06,
  restLength: 42,
  gravity: 0.05,
  flatten: 2.2,           // y/z are pulled onto the plane this much harder than x
  maxStep: 5,
  alphaMin: 0.03,
  alphaDecay: 0.982,
  stepsPerFrame: 2,
};

function tierAnchor(node) {
  const x = isExternal(node) ? -SIM.anchorSpan : (node.is_critical ? SIM.anchorSpan : 0);
  return { x, y: 0, z: 0 };
}

function seedPosition(node) {
  const anchor = tierAnchor(node);
  return {
    x: anchor.x + (hash01(node.id) - 0.5) * SIM.jitter,
    y: (hash01(`${node.id}|y`) - 0.5) * SIM.jitter * 1.5,
    z: (hash01(`${node.id}|z`) - 0.5) * SIM.jitter * 1.5,
  };
}

function simulate(view, alpha) {
  const { nodes, links } = view;
  const count = nodes.length;
  if (!count) return;
  const index = new Map();
  nodes.forEach((record, position) => index.set(record.node.id, position));
  const disp = new Array(count);
  for (let i = 0; i < count; i += 1) disp[i] = { x: 0, y: 0, z: 0 };

  for (let i = 0; i < count; i += 1) {
    const a = nodes[i];
    const pa = a.group.position;
    for (let j = i + 1; j < count; j += 1) {
      const b = nodes[j];
      const pb = b.group.position;
      const dxx = pa.x - pb.x;
      const dyy = pa.y - pb.y;
      const dzz = pa.z - pb.z;
      const distance = Math.max(0.5, Math.hypot(dxx, dyy, dzz));
      // Crowding a large node is worse than crowding a small one, so the ideal
      // separation grows with both radii.
      const ideal = (a.radius + b.radius) * 2.1;
      /* Inverse *square*, not the textbook `k^2/d`.  With `k^2/d` every distant
         pair keeps pushing, and gravity: the only thing holding the graph
         together: is linear, so the equilibrium radius sits far outside the
         frame and the topology keeps drifting outward (measured: the bounding
         sphere grew from 200 to 240 units and climbing).  `k^3/d^2` separates
         overlapping hosts just as firmly but fades to nothing at range, which
         puts the equilibrium inside the camera instead of past it. */
      const force = ((ideal * ideal * ideal) / (distance * distance)) *
        SIM.repulsion / Math.max(1, scalarConstant(count));
      const ux = (dxx / distance) * force;
      const uy = (dyy / distance) * force;
      const uz = (dzz / distance) * force;
      disp[i].x += ux; disp[i].y += uy; disp[i].z += uz;
      disp[j].x -= ux; disp[j].y -= uy; disp[j].z -= uz;
    }
  }

  for (let i = 0; i < links.length; i += 1) {
    const link = links[i];
    const a = link.sourceRecord;
    const b = link.targetRecord;
    if (!a || !b) continue;
    const dxx = a.group.position.x - b.group.position.x;
    const dyy = a.group.position.y - b.group.position.y;
    const dzz = a.group.position.z - b.group.position.z;
    const distance = Math.max(0.5, Math.hypot(dxx, dyy, dzz));
    const force = (distance - SIM.restLength) * SIM.spring;
    const ux = (dxx / distance) * force;
    const uy = (dyy / distance) * force;
    const uz = (dzz / distance) * force;
    const ai = index.get(a.node.id);
    const bi = index.get(b.node.id);
    if (ai !== undefined) { disp[ai].x -= ux; disp[ai].y -= uy; disp[ai].z -= uz; }
    if (bi !== undefined) { disp[bi].x += ux; disp[bi].y += uy; disp[bi].z += uz; }
  }

  const temperature = Math.max(0.4, SIM.maxStep * alpha);
  for (let i = 0; i < count; i += 1) {
    const record = nodes[i];
    const anchor = tierAnchor(record.node);
    const position = record.group.position;
    disp[i].x += (anchor.x - position.x) * SIM.gravity;
    disp[i].y += (anchor.y - position.y) * SIM.gravity * SIM.flatten;
    disp[i].z += (anchor.z - position.z) * SIM.gravity * SIM.flatten;
    const length = Math.max(0.0001, Math.hypot(disp[i].x, disp[i].y, disp[i].z));
    const scale = Math.min(length, temperature) / length;
    position.x += disp[i].x * scale;
    position.y += disp[i].y * scale;
    position.z += disp[i].z * scale;
  }
}

/** Repulsion is divided by a slowly growing constant so a denser topology
    spreads out instead of exploding off screen: 19 hosts settle like the old
    view, 200 keep roughly the same footprint. */
function scalarConstant(count) {
  return 1 + Math.max(0, count - 24) / 40;
}

// 4. colour grading

/** Edge darkening, applied after the bloom has been composited.  It is a pass
    rather than a CSS overlay because it must darken *what was rendered*: a
    gradient div over the canvas would sit on top of the HUD and the tooltip. */
const VignetteShader = {
  name: "VignetteShader",
  uniforms: {
    tDiffuse: { value: null },
    uRadius: { value: 0.52 },
    uDarkness: { value: 0.8 },
  },
  vertexShader: /* glsl */`
    varying vec2 vUv;
    void main() {
      vUv = uv;
      gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
    }`,
  fragmentShader: /* glsl */`
    uniform sampler2D tDiffuse;
    uniform float uRadius;
    uniform float uDarkness;
    varying vec2 vUv;
    void main() {
      vec4 texel = texture2D(tDiffuse, vUv);
      float d = distance(vUv, vec2(0.5));
      float edge = smoothstep(0.5 * uRadius, uRadius + 0.3, d);
      texel.rgb *= mix(1.0, 1.0 - uDarkness, edge);
      gl_FragColor = texel;
    }`,
};

/** The published grade.  `tests/test_icons.py` pins the two numbers the spec
    names (bloom strength 0.8, a vignette that darkens the edges) so a later
    "let us make it punchier" edit has to be a deliberate one. */
const GRADE = {
  bloomStrength: 0.8,
  // Threshold and radius are what keep 0.8 subtle rather than neon: at 0.62 the
  // zinc wireframes and link lines fed the glow and the whole frame lifted to a
  // grey haze; at 0.85 only emissive cores, the threat diamond and the streams
  // carry enough energy to bloom.
  bloomRadius: 0.4,
  bloomThreshold: 0.85,
  vignetteRadius: 0.52,
  vignetteDarkness: 0.62,
};

// 5. streams

/** Flow classes.  Direction comes from the payload (source -> target), which
    the collector already orients; the class decides colour and pace. */
const STREAM = {
  exfil: { colour: VIZ_PALETTE.isolated, speed: 0.11 },
  smb: { colour: VIZ_PALETTE.anomaly, speed: 0.19 },
  flow: { colour: VIZ_PALETTE.flow, speed: 0.08 },
};

const SMB_PORTS = new Set([139, 445]);

function streamClass(edge) {
  if (isExternal({ type: edge.targetType })) return "exfil";
  if (SMB_PORTS.has(edge.dst_port) || String(edge.protocol || "").toUpperCase() === "SMB") return "smb";
  return "flow";
}

// 6. the view

export const graph3d = {
  available: false,
  reason: "not initialised",
  post: false,
  settled: false,
  THREE: null,

  container: null,
  onSelectNode: null,
  renderer: null,
  scene: null,
  camera: null,
  composer: null,
  controls: null,
  bloom: null,
  vignette: null,
  lines: null,
  particles: null,
  root: null,
  tooltip: null,

  /* Records, not loose arrays: `nodes` is the layout's working set, `byId` is
     the diff key for updates, `streams` carries the particle pools. */
  nodes: [],
  byId: new Map(),
  links: [],
  streams: [],
  pickables: [],

  focusHosts: new Set(),
  reduced: false,
  userFocused: false,
  hovered: null,
  alpha: 1,
  running: false,
  cam: null,
  framed: false,
  _raf: null,
  _frameTimer: null,
  _last: 0,

  /* -- lifecycle ---------------------------------------------------------- */

  async init(container, { onSelectNode } = {}) {
    this.container = container;
    this.onSelectNode = onSelectNode;
    if (!container) {
      this.reason = "no canvas container was supplied";
      return false;
    }
    if (!hasWebGL()) {
      this.reason = "this browser or embedded frame has WebGL disabled";
      return false;
    }
    let libs;
    try {
      libs = await loadThree();
    } catch (err) {
      this.reason = `three.js could not be loaded from ${VENDOR_DISPLAY} (${err?.message || err})`;
      return false;
    }

    const {
      THREE, OrbitControls, EffectComposer, RenderPass, ShaderPass, UnrealBloomPass, OutputPass,
    } = libs;
    this.THREE = THREE;

    try {
      const width = Math.max(1, container.clientWidth);
      const height = Math.max(1, container.clientHeight);

      this.renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
      this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      this.renderer.setSize(width, height, false);
      // The scene paints the canvas token itself rather than compositing over
      // the page: bloom on a transparent background bleeds colour into the
      // empty alpha, which reads as a smudge around every bright node.
      this.renderer.setClearColor(new THREE.Color(VIZ_PALETTE.canvas), 1);
      // `info` resets on every `renderer.render()` call, and a composer frame
      // makes several: so the reported totals would be the last fullscreen
      // quad.  Resetting once per frame instead measures the frame.
      this.renderer.info.autoReset = false;
      container.appendChild(this.renderer.domElement);

      this.scene = new THREE.Scene();
      // A shallow depth cue at the far edge only: the fit distance puts the
      // topology around 260 units out, so fog any nearer would wash the graph.
      this.scene.fog = new THREE.Fog(new THREE.Color(VIZ_PALETTE.canvas), 460, 1500);

      this.camera = new THREE.PerspectiveCamera(50, width / height, 0.5, 2400);
      this.camera.position.set(0, 62, 235);

      this.reduced = reducedMotion();
      this.controls = new OrbitControls(this.camera, this.renderer.domElement);
      this.controls.enableDamping = true;
      this.controls.dampingFactor = 0.07;
      this.controls.rotateSpeed = 0.6;
      this.controls.zoomSpeed = 0.8;
      this.controls.minDistance = 30;
      this.controls.maxDistance = 700;
      this.controls.autoRotate = !this.reduced;
      this.controls.autoRotateSpeed = 0.55;

      /* Two lights, a cool key and a dim indigo rim: enough for the faceted
         bodies to read as solid without turning the scene into a lit product
         render.  Everything emissive is unlit by design. */
      this.scene.add(new THREE.AmbientLight(new THREE.Color(VIZ_PALETTE.text), 0.34));
      const key = new THREE.DirectionalLight(new THREE.Color(VIZ_PALETTE.text), 1.1);
      key.position.set(90, 140, 120);
      this.scene.add(key);
      const rim = new THREE.DirectionalLight(new THREE.Color(VIZ_PALETTE.critical), 0.7);
      rim.position.set(-140, -60, -120);
      this.scene.add(rim);
      // A third, weaker fill from below-left: without it the lower facets of the
      // icosahedrons fall to black and the amber body reads as a flat disc.
      const fill = new THREE.DirectionalLight(new THREE.Color(VIZ_PALETTE.text), 0.45);
      fill.position.set(-120, -140, 90);
      this.scene.add(fill);

      this.root = new THREE.Group();
      this.scene.add(this.root);

      this.buildPosts(
        THREE, { EffectComposer, RenderPass, ShaderPass, UnrealBloomPass, OutputPass }, width, height,
      );
      this.buildParticles(THREE);
      this.buildTooltip();
      this.bindPointer(THREE);

      this.running = true;
      this._last = performance.now();
      this.tick = this.tick.bind(this);
      this._raf = requestAnimationFrame(this.tick);

      this.available = true;
      this.reason = this.post
        ? "ok"
        : `ok: bloom disabled (${this.postError || "post-processing unavailable"})`;
      return true;
    } catch (err) {
      this.reason = `WebGL initialisation failed: ${err?.message || err}`;
      this.dispose();
      return false;
    }
  },

  /** Composer stack.  If the targets cannot be allocated (a WebGL1 context
      without half-float, an embedded frame out of VRAM) the scene still
      renders: through the plain renderer, with the glow from the emissive
      cores but without bloom.  Grading is a nicety; the graph is the product. */
  buildPosts(T, passes, width, height) {
    try {
      const {
        EffectComposer, RenderPass, ShaderPass, UnrealBloomPass, OutputPass,
      } = passes;
      this.composer = new EffectComposer(this.renderer);
      this.composer.setPixelRatio(this.renderer.getPixelRatio());
      this.composer.setSize(width, height);
      this.composer.addPass(new RenderPass(this.scene, this.camera));

      this.bloom = new UnrealBloomPass(
        new T.Vector2(width, height),
        GRADE.bloomStrength,
        GRADE.bloomRadius,
        GRADE.bloomThreshold,
      );
      this.composer.addPass(this.bloom);

      this.vignette = new ShaderPass(VignetteShader);
      this.vignette.uniforms.uRadius.value = GRADE.vignetteRadius;
      this.vignette.uniforms.uDarkness.value = GRADE.vignetteDarkness;
      this.composer.addPass(this.vignette);

      // Tone mapping and the linear -> sRGB step belong last, so the vignette
      // is applied to scene-referred light rather than to display values.
      this.composer.addPass(new OutputPass());
      this.post = true;
    } catch (err) {
      this.postError = err?.message || String(err);
      this.composer = null;
      this.bloom = null;
      this.vignette = null;
      this.post = false;
    }
  },

  /** One Points cloud drives every stream: one draw call, one material, and a
      per-particle colour straight from the flow class. */
  buildParticles(T) {
    const MAX = 900;
    const geometry = new T.BufferGeometry();
    geometry.setAttribute("position", new T.BufferAttribute(new Float32Array(MAX * 3), 3));
    geometry.setAttribute("color", new T.BufferAttribute(new Float32Array(MAX * 3), 3));
    geometry.setDrawRange(0, 0);
    this.particles = new T.Points(geometry, new T.PointsMaterial({
      size: 2.1,
      sizeAttenuation: true,
      vertexColors: true,
      map: sharedDotTexture(T),
      transparent: true,
      opacity: 0.95,
      blending: T.AdditiveBlending,
      depthWrite: false,
    }));
    this.particles.frustumCulled = false;
    this.root.add(this.particles);
  },

  buildTooltip() {
    const tip = document.createElement("div");
    tip.className = "graph3d-tip";
    tip.hidden = true;
    this.container.appendChild(tip);
    this.tooltip = tip;
  },

  /* -- interaction -------------------------------------------------------- */

  bindPointer(T) {
    const canvas = this.renderer.domElement;
    const raycaster = new T.Raycaster();
    const pointer = new T.Vector2();
    let downAt = null;

    const hit = (event) => {
      const rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, this.camera);
      const intersections = raycaster.intersectObjects(this.pickables, false);
      for (let i = 0; i < intersections.length; i += 1) {
        const record = this.byId.get(intersections[i].object.userData.nodeId);
        if (record) return record;
      }
      return null;
    };

    canvas.addEventListener("pointermove", (event) => {
      const record = hit(event);
      if (record !== this.hovered) {
        if (this.hovered) this.hovered.group.userData.hover = 0;
        this.hovered = record;
        if (record) record.group.userData.hover = 1;
        canvas.style.cursor = record ? "pointer" : "";
      }
      if (record) this.showTooltip(record, event);
      else this.hideTooltip();
    });

    canvas.addEventListener("pointerleave", () => {
      if (this.hovered) this.hovered.group.userData.hover = 0;
      this.hovered = null;
      this.hideTooltip();
    });

    // A click selects; an orbit drag must not.  Six pixels of slack is the
    // difference between the two gestures on a trackpad.
    canvas.addEventListener("pointerdown", (event) => { downAt = { x: event.clientX, y: event.clientY }; });
    canvas.addEventListener("pointerup", (event) => {
      if (!downAt) return;
      const moved = Math.hypot(event.clientX - downAt.x, event.clientY - downAt.y);
      downAt = null;
      if (moved > 6) return;
      const record = hit(event);
      if (record) this.onSelectNode?.(record.node);
    });

    // Double-click is the fast path to "show me this host".
    canvas.addEventListener("dblclick", (event) => {
      const record = hit(event);
      if (record) this.focus(record.node.id);
    });
  },

  showTooltip(record, event) {
    const tip = this.tooltip;
    if (!tip) return;
    const node = record.node;
    const rect = this.container.getBoundingClientRect();
    tip.innerHTML =
      `<b>${node.hostname || node.id}</b>` +
      `<span class="tip-ip">${node.id}</span>` +
      `<span class="tip-state ${node.state}">${node.state}</span>` +
      `<span class="tip-meta">${node.alerts || 0} alerts · anomaly ${(node.anomaly || 0).toFixed(3)}</span>` +
      (node.critical ? `<span class="tip-tag">CRITICAL ASSET</span>` : "") +
      (node.external ? `<span class="tip-tag">ENTRY VECTOR</span>` : "") +
      // Country, city and ISP for an external node: the same record the DOM
      // tree shows, so the two views of one graph cannot disagree.
      (node.geo
        ? `<span class="tip-meta">${node.geo.country_code ? `${node.geo.country_code} · ` : ""}${node.geo.country || ""}` +
          `${node.geo.city ? ` · ${node.geo.city}` : ""}</span>` +
          `<span class="tip-ip">${node.geo.isp || "network unknown"}${node.geo.asn ? ` · ${node.geo.asn}` : ""}</span>`
        : "") +
      (record.archetype === ARCHETYPE.THREAT ? `<span class="tip-tag">ISOLATED in the simulation</span>` : "");
    tip.hidden = false;
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    // Flip the card rather than let it hang off the panel edge.
    const flip = x > rect.width - tip.offsetWidth - 28;
    const left = flip ? x - tip.offsetWidth - 16 : x + 16;
    const top = Math.min(y + 14, Math.max(8, rect.height - tip.offsetHeight - 10));
    tip.style.transform = `translate(${Math.max(8, left)}px, ${top}px)`;
  },

  hideTooltip() {
    if (this.tooltip) this.tooltip.hidden = true;
  },

  /* -- data --------------------------------------------------------------- */

  /** Reconcile the scene with a /api/graph payload.
   *
   *  Positions are never recomputed for a host that is already on screen: the
   *  graph is re-read on every poll, and re-seeding the layout on each arrival
   *  would make the view twitch under the analyst's cursor.  New ids are seeded,
   *  departed ids are disposed, and the simulation is reheated only when the
   *  membership actually changed. */
  update(payload, { focusHosts = [], isolated = [], flagged, threshold = 0.5 } = {}) {
    if (!this.scene || !payload) return;
    const T = this.THREE;
    const states = readStates(payload, { flagged, isolated, threshold });
    this.focusHosts = new Set(focusHosts);
    const focus = this.focusHosts;

    const seen = new Set();
    let changed = false;

    (payload.nodes || []).forEach((raw) => {
      const state = hostState(raw, states);
      const archetype = archetypeFor(state);
      const dimmed = focus.size > 0 && !focus.has(raw.id);
      const colour = VIZ_PALETTE[state];
      seen.add(raw.id);

      const node = {
        ...raw,
        state,
        external: isExternal(raw),
        critical: Boolean(raw.is_critical),
        alerts: raw.alert_count || 0,
        anomaly: raw.ml_anomaly_score || 0,
      };

      const existing = this.byId.get(raw.id);
      if (existing && existing.archetype === archetype) {
        existing.node = node;
        existing.colour = colour;
        if (existing.dimmed !== dimmed) applyDim(existing, dimmed);
        return;
      }
      if (existing) this.removeNode(raw.id);

      const record = { node, archetype, radius: nodeRadius(node), colour, dimmed };
      const { group, pickables } = buildNode(T, record);
      const seed = seedPosition(node);
      group.position.set(seed.x, seed.y, seed.z);
      this.root.add(group);

      const entry = {
        ...record,
        state,
        group,
        materials: group.userData.materials,
        hover: 0,
        animated: group.userData.animated,
      };
      this.byId.set(node.id, entry);
      this.nodes.push(entry);
      this.pickables.push(...pickables);
      changed = true;
    });

    for (const id of [...this.byId.keys()]) {
      if (!seen.has(id)) { this.removeNode(id); changed = true; }
    }
    this.pickables = this.pickables.filter((mesh) => this.byId.has(mesh.userData.nodeId));

    this.syncLinks(payload, focus);
    this.syncStreams();
    if (changed) {
      this.alpha = 0.5;
      /* Aim the camera once shortly after new hosts land, unless an incident is
         focused: that pose was chosen deliberately and a poll must not undo
         it.  Debounced: a burst of updates must not queue four camera flights. */
      if (!this.userFocused) {
        clearTimeout(this._frameTimer);
        this._frameTimer = setTimeout(() => {
          this._frameTimer = null;
          if (!this.userFocused) this.frame();
        }, 900);
      }
    }
    if (this.alpha <= SIM.alphaMin) this.settled = true;
  },

  removeNode(id) {
    const entry = this.byId.get(id);
    if (!entry) return;
    this.root.remove(entry.group);
    entry.group.traverse((object) => {
      object.geometry?.dispose?.();
      const list = Array.isArray(object.material) ? object.material : (object.material ? [object.material] : []);
      // Textures are shared page-wide (the dot sprite) and outlive the mesh, so
      // they are deliberately not disposed here.
      list.forEach((material) => material.dispose?.());
    });
    this.byId.delete(id);
    this.nodes = this.nodes.filter((record) => record !== entry);
    if (this.hovered === entry) this.hovered = null;
  },

  /** Links share one LineSegments object; colours are per-vertex, so a dimmed
      edge costs nothing beyond a buffer write. */
  syncLinks(payload, focus) {
    const T = this.THREE;
    const edges = (payload.edges || []).filter(
      (edge) => this.byId.has(edge.source) && this.byId.has(edge.target),
    );
    this.links = edges.map((edge) => {
      const sourceRecord = this.byId.get(edge.source);
      const targetRecord = this.byId.get(edge.target);
      const involves = (id) => !focus.size || focus.has(id);
      return {
        edge,
        sourceRecord,
        targetRecord,
        alerts: edge.alert_count || 0,
        dimmed: !(involves(edge.source) && involves(edge.target)),
        type: streamClass({
          dst_port: edge.dst_port,
          protocol: edge.protocol,
          targetType: targetRecord.node.type,
        }),
      };
    });

    if (!this.lines) {
      const material = remember(new T.LineBasicMaterial({
        vertexColors: true, transparent: true, opacity: 0.55, depthWrite: false,
      }), 0.55);
      this.lines = new T.LineSegments(new T.BufferGeometry(), material);
      this.lines.frustumCulled = false;
      this.root.add(this.lines);
    }

    const positions = new Float32Array(this.links.length * 6);
    const colours = new Float32Array(this.links.length * 6);
    this.links.forEach((record, index) => {
      const colour = new T.Color(STREAM[record.type].colour);
      const dim = record.dimmed ? VIZ_DIM * 1.4 : 1;
      for (let vertex = 0; vertex < 2; vertex += 1) {
        const offset = index * 6 + vertex * 3;
        colours[offset] = colour.r * dim;
        colours[offset + 1] = colour.g * dim;
        colours[offset + 2] = colour.b * dim;
      }
    });
    this.lines.geometry.dispose();
    const geometry = new T.BufferGeometry();
    geometry.setAttribute("position", new T.BufferAttribute(positions, 3));
    geometry.setAttribute("color", new T.BufferAttribute(colours, 3));
    this.lines.geometry = geometry;
  },

  /** Particle pools, rebuilt whenever the link set changes.  Density carries
      volume: more alerts, more traffic: and `setDrawRange` keeps the whole
      field in one draw call. */
  syncStreams() {
    const streams = [];
    this.links.forEach((record) => {
      const kind = STREAM[record.type];
      const count = record.dimmed
        ? 1
        : Math.max(2, Math.min(9, 2 + Math.round(Math.log2(1 + (record.alerts || 0)) * 2)));
      for (let i = 0; i < count; i += 1) {
        const key = `${record.edge.source}>${record.edge.target}`;
        streams.push({
          record,
          kind,
          t: i / count + hash01(`${key}|t${i}`) * 0.08,
          speed: kind.speed * (0.75 + hash01(`${key}|s${i}`) * 0.6),
          bob: (hash01(`${key}|b${i}`) - 0.5) * 0.6,
          off: (hash01(`${key}|o${i}`) - 0.5) * 1.1,
          dim: record.dimmed ? VIZ_DIM * 2.2 : 1,
        });
      }
    });
    this.streams = streams.slice(0, 900);
    this._placed = false;      // re-place from the raw fractions (see tick)
    const geometry = this.particles.geometry;
    geometry.setDrawRange(0, this.streams.length);

    const colours = geometry.getAttribute("color");
    this.streams.forEach((stream, index) => {
      const colour = new this.THREE.Color(stream.kind.colour);
      colours.setXYZ(index, colour.r * stream.dim, colour.g * stream.dim, colour.b * stream.dim);
    });
    colours.needsUpdate = true;
  },

  /* -- camera ------------------------------------------------------------- */

  /** Fly the camera and its pivot to a new pose over `ms`. */
  flyTo(position, target, ms = 1100) {
    if (!this.camera || !this.controls) return;
    // A camera flight is a lot of screen movement; under the preference it is a
    // cut.  Computed here rather than spread into the object below, because the
    // `ms` parameter key would overwrite it.
    const duration = this.reduced ? 0 : ms;
    this.cam = {
      t0: performance.now(),
      duration,
      fromP: this.camera.position.clone(),
      toP: position,
      fromT: this.controls.target.clone(),
      toT: target,
    };
  },

  /** The hosts worth framing: the campaign, not the inventory: an alerted
      host, an entry vector, or a large asset.  A merely-critical box with no
      alerts stays in shot as context but does not get a vote on the camera. */
  points(interestingOnly = true) {
    return this.nodes
      .filter((record) => {
        if (record.dimmed) return false;
        if (!interestingOnly) return true;
        return (record.node.alerts || 0) > 0 || record.node.external || record.radius > 6;
      })
      .map((record) => ({ position: record.group.position, radius: record.radius }));
  },

  /** A camera pose that fits these hosts into the view plane.
   *
   *  Deliberately not a bounding *sphere*.  This panel is a 2.5:1 letterbox and
   *  a force layout is a wide, flat slab: measured on the live payload, 355
   *  units across and 134 tall.  Fitting the sphere that encloses that slab
   *  means fitting 190 units into a frame whose binding dimension is the
   *  vertical, which leaves the attack occupying a third of a mostly empty
   *  canvas.  Projecting the hosts onto the camera's own right/up axes and
   *  solving for each axis separately puts them where they belong.
   *
   *  The farthest 10 % of hosts are dropped first: one unlinked host drifting
   *  past the others is not part of the picture, and letting it set the frame
   *  is what makes a spatial view look like a spec of dust in the middle.
   */
  poseFor(points, { margin = 1.06, bearing = null, centreY = 0.6 } = {}) {
    const T = this.THREE;
    const list = points.length ? points : [{ position: new T.Vector3(), radius: 8 }];
    const positions = list.map((entry) => entry.position);

    const centroid = positions.reduce(
      (acc, p) => acc.addScaledVector(p, 1 / positions.length),
      new T.Vector3(),
    );
    const ranked = positions
      .map((p) => ({ p, d: p.distanceTo(centroid) }))
      .sort((a, b) => a.d - b.d);
    const keep = ranked.slice(0, Math.max(1, Math.floor(ranked.length * 0.9))).map((entry) => entry.p);
    const radius = Math.max(...list.map((entry) => entry.radius));

    const look = bearing || this.camera.position.clone().sub(this.controls.target);
    look.y = Math.abs(look.y) * 0.55 + 0.28;      // keep some height in the pose
    look.normalize();

    const right = new T.Vector3().crossVectors(look, new T.Vector3(0, 1, 0));
    if (right.lengthSq() < 1e-6) right.set(1, 0, 0);
    right.normalize();
    const up = new T.Vector3().crossVectors(right, look).normalize();

    let halfW = 0;
    let halfH = 0;
    let halfD = 0;
    for (const p of keep) {
      const offset = p.clone().sub(centroid);
      halfW = Math.max(halfW, Math.abs(offset.dot(right)));
      halfH = Math.max(halfH, Math.abs(offset.dot(up)));
      halfD = Math.max(halfD, Math.abs(offset.dot(look)));
    }
    halfW += radius;
    halfH += radius;

    const tanV = Math.tan(((this.camera?.fov || 50) * Math.PI) / 360);
    const aspect = this.camera?.aspect || 1.6;
    const distance = Math.max(halfH / tanV, halfW / (tanV * aspect)) * margin + halfD;

    const target = new T.Vector3(centroid.x, centroid.y + centreY, centroid.z);
    return {
      target,
      distance: Math.max(70, distance),
      position: target.clone().add(look.multiplyScalar(Math.max(70, distance))),
    };
  },

  /** Pull back to the whole picture.  Deliberately a no-op while an incident is
      focused: the analyst asked to look at one cluster, and the poll that
      re-renders the graph must not drag the camera back out. */
  frame(duration = 800, { force = false } = {}) {
    if (!this.camera || !this.controls || this.userFocused) return;
    const pose = this.poseFor(this.points(true));
    /* During a live replay the membership changes every few seconds.  Re-flying
       the camera on each change makes the view lurch while an analyst is
       reading it, so after the first framing the camera only moves when the
       topology has genuinely outgrown the shot. */
    const current = this.controls.target.distanceTo(this.camera.position);
    if (!force && this.framed && pose.distance < current * 1.15) return;
    this.framed = true;
    this.flyTo(pose.position, pose.target, duration);
    this.controls.autoRotate = !this.reduced;
    this.controls.autoRotateSpeed = 0.55;
  },

  /** Incident selected: pivot on that incident's own hosts and orbit *them*.
   *
   *  The cluster is the focus set the caller already computed (the incident's
   *  in-scope hosts); falling back to the clicked host keeps a bare
   *  `graph3d.focus(id)` meaningful from the console or a probe.
   */
  focus(nodeId, duration = 1200) {
    const T = this.THREE;
    if (!this.scene || !T || !this.controls) return;
    this.userFocused = true;
    const ids = this.focusHosts.size ? [...this.focusHosts] : [nodeId];
    const records = ids.map((id) => this.byId.get(id)).filter(Boolean);
    const anchor = this.byId.get(nodeId);
    const scene = records.length ? records : (anchor ? [anchor] : []);
    if (!scene.length) return;

    /* The pivot is the cluster's own centre of mass, and the camera keeps its
       current bearing so the move reads as a dolly rather than a cut.  The fit
       is the same view-plane solve as the wide framing, with less slack: an
       incident is meant to fill the panel. */
    const pose = this.poseFor(
      scene.map((record) => ({ position: record.group.position, radius: record.radius })),
      { margin: 0.98, centreY: 0.4 },
    );
    this.flyTo(pose.position, pose.target, this.reduced ? 0 : duration);
    this.controls.autoRotate = !this.reduced;
    this.controls.autoRotateSpeed = 0.85;   // orbit the cluster, a touch brisker
  },

  clearFocus() {
    this.userFocused = false;
    for (const record of this.nodes) {
      if (record.dimmed) applyDim(record, false);
    }
    this.frame(900);
    // Not `true`: under prefers-reduced-motion the scene stays still unless the
    // analyst asks for the orbit with #btn-orbit.
    this.setAutoRotate(!this.reduced);
  },

  setAutoRotate(on, speed) {
    if (!this.controls) return;
    this.controls.autoRotate = Boolean(on);
    if (typeof speed === "number") this.controls.autoRotateSpeed = speed;
  },

  /* -- frame loop --------------------------------------------------------- */

  animateNodes(time, dt) {
    const lerp = Math.min(1, dt * 8);
    for (const record of this.nodes) {
      const { group, animated } = record;
      const hover = group.userData.hover || 0;
      const wanted = 1 + hover * 0.12;
      const pulse = record.archetype === ARCHETYPE.ANOMALY && !record.dimmed
        ? wanted * (1 + 0.055 * Math.sin(time * 2.2 + (animated.phase || 0)))
        : wanted;
      group.scale.setScalar(group.scale.x + (pulse - group.scale.x) * lerp);

      // Pulsing emissive is what makes an anomalous host feel alive without a
      // shader of its own: it rides the same bloom budget as everything else.
      // The pulse rides emissiveIntensity over a low base: enough to breathe,
      // not enough to blur the facet edges into a disc.
      if (animated.body && !record.dimmed) {
        animated.body.material.emissiveIntensity = 0.5 + 0.85 * (0.5 + 0.5 * Math.sin(time * 2.2 + (animated.phase || 0)));
      }
      if (animated.diamond && !record.dimmed) {
        animated.diamond.rotation.y += dt * 1.6;
        animated.diamond.rotation.z += dt * 0.55;
        animated.diamond.material.emissiveIntensity = 2.4 + 0.9 * Math.sin(time * 1.7);
      }
      if (animated.outer) animated.outer.rotation.y += dt * 0.22;
      if (animated.inner) { animated.inner.rotation.y -= dt * 0.34; animated.inner.rotation.x += dt * 0.12; }
      if (animated.ring && !record.dimmed) animated.ring.rotation.y -= dt * 0.55;
      if (animated.crown) animated.crown.rotation.z += dt * 0.15;
    }
  },

  /** Advance every particle along its link and write the whole cloud back to
      the GPU in one buffer update. */
  animateStreams(dt, { spread = false } = {}) {
    if (!this.particles || !this.streams.length) return;
    const attribute = this.particles.geometry.getAttribute("position");
    const array = attribute.array;
    for (let i = 0; i < this.streams.length; i += 1) {
      const stream = this.streams[i];
      if (spread) stream.t = 0.08 + 0.84 * (stream.t ** 1.7);
      const { sourceRecord, targetRecord } = stream.record;
      if (!sourceRecord || !targetRecord) continue;
      stream.t = (stream.t + stream.speed * dt) % 1;
      const a = sourceRecord.group.position;
      const b = targetRecord.group.position;
      // A little bow keeps parallel links from collapsing into one line and
      // makes the direction of travel readable at a glance.
      const bow = Math.sin(stream.t * Math.PI) * stream.off * (stream.record.dimmed ? 0 : 7);
      array[i * 3] = a.x + (b.x - a.x) * stream.t + bow * 0.4;
      array[i * 3 + 1] = a.y + (b.y - a.y) * stream.t + bow + Math.sin(stream.t * 6.28 + stream.bob) * 1.4;
      array[i * 3 + 2] = a.z + (b.z - a.z) * stream.t + bow * 0.6;
    }
    attribute.needsUpdate = true;
  },

  tick() {
    this._raf = requestAnimationFrame(this.tick);
    if (!this.running) return;
    const now = performance.now();
    const elapsed = Math.max(0, (now - this._last) / 1000);
    this._last = now;
    // Two clamps, because they protect different things.  The simulation gets a
    // tight one: a long stall (a hidden tab, a slow first paint) must not turn
    // one step into a launch.  The camera gets a generous one, because its job
    // is to match *wall-clock*: at 5 fps under software rasterisation a 0.05 s
    // clamp made the idle orbit crawl at a quarter of its published speed.
    const dt = Math.min(0.05, elapsed);
    const clockDt = Math.min(0.25, elapsed);

    // A hidden tab is `display: none` and a background tab is throttled: skip
    // both rather than burn a constrained laptop's battery on an invisible
    // render.  No state is lost: the loop resumes where it left off.
    if (!this.container?.clientWidth || document.visibilityState === "hidden") return;
    this.renderer.info.reset();

    if (this.alpha > SIM.alphaMin) {
      // Frame-rate independent cooling and a step count that follows the
      // elapsed time: a constrained laptop settles the layout in the same
      // wall-clock seconds as a workstation, it just draws fewer frames.
      const steps = Math.max(1, Math.min(4, Math.round(dt * 120)));
      for (let i = 0; i < steps; i += 1) simulate(this, this.alpha);
      this.alpha *= SIM.alphaDecay ** (dt * 60);
      if (this.alpha <= SIM.alphaMin) { this.alpha = SIM.alphaMin; this.settled = true; }
    }

    if (this.lines) {
      const attribute = this.lines.geometry.getAttribute("position");
      const array = attribute.array;
      this.links.forEach((record, index) => {
        const a = record.sourceRecord.group.position;
        const b = record.targetRecord.group.position;
        array[index * 6] = a.x; array[index * 6 + 1] = a.y; array[index * 6 + 2] = a.z;
        array[index * 6 + 3] = b.x; array[index * 6 + 4] = b.y; array[index * 6 + 5] = b.z;
      });
      attribute.needsUpdate = true;
    }

    if (this.reduced) {
      /* Placed once, evenly and *skewed toward the target*: the comet-tail
         bunching is what lets a frozen stream still read as travelling in the
         payload direction, which is the one thing a static particle cannot say
         on its own. */
      if (!this._placed) {
        this.animateStreams(0, { spread: true });
        this._placed = true;
      }
    } else {
      this.animateNodes(now / 1000, dt);
      this.animateStreams(dt);
    }
    this.animateCamera(now);
    // Delta, not the no-argument form: without it OrbitControls advances the
    // idle orbit by a fixed angle *per frame*, so on a slow machine (software
    // rasterisation, a constrained laptop) the camera crawls: measured at 5 fps
    // that is a fifth of the intended speed, and on a fast one it overshoots.
    this.controls.update(clockDt);
    if (this.composer) this.composer.render(dt);
    else this.renderer.render(this.scene, this.camera);
  },

  animateCamera(now) {
    if (!this.cam) return;
    const k = this.cam.duration <= 0 ? 1 : Math.min(1, (now - this.cam.t0) / this.cam.duration);
    const eased = k < 0.5 ? 4 * k * k * k : 1 - ((-2 * k + 2) ** 3) / 2;
    this.camera.position.lerpVectors(this.cam.fromP, this.cam.toP, eased);
    this.controls.target.lerpVectors(this.cam.fromT, this.cam.toT, eased);
    if (k >= 1) this.cam = null;
  },

  /** Run the layout to convergence right now.
   *
   *  The render loop cools over a couple of seconds of wall-clock time, which
   *  is right for a human and wrong for anything that wants a finished shape -
   *  a screenshot, a probe measuring framing, or an analyst who typed
   *  `sf.graph3d.settle()` because a scenario just landed mid-demo. */
  settle(steps = 320) {
    for (let i = 0; i < steps && this.alpha > SIM.alphaMin; i += 1) {
      simulate(this, this.alpha);
      this.alpha *= SIM.alphaDecay;
    }
    this.alpha = Math.max(SIM.alphaMin, this.alpha);
    this.settled = true;
  },

  resize() {
    if (!this.renderer || !this.container) return;
    const { clientWidth: width, clientHeight: height } = this.container;
    if (width <= 0 || height <= 0) return;
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(width, height, false);
    this.composer?.setSize(width, height);
    this._last = performance.now();
  },

  /* -- introspection ------------------------------------------------------ */

  /** Everything a probe: or an analyst in the demo console: wants to know
      about the current scene, as plain JSON. */
  inspect() {
    const hex = (colour) => `#${colour.getHexString(this.THREE.SRGBColorSpace).toUpperCase()}`;
    const round = (n) => Number(n.toFixed(1));
    return {
      available: this.available,
      reason: this.reason,
      post: this.post,
      settled: this.settled,
      grade: { ...GRADE },
      nodes: this.nodes.map((record) => ({
        id: record.node.id,
        state: record.state,
        archetype: record.archetype,
        critical: record.node.critical,
        dimmed: record.dimmed,
        radius: Number(record.radius.toFixed(2)),
        colour: hex(new this.THREE.Color(record.colour)),
        position: record.group.position.toArray().map(round),
      })),
      links: this.links.map((record) => ({
        source: record.edge.source,
        target: record.edge.target,
        port: record.edge.dst_port ?? null,
        protocol: record.edge.protocol || null,
        stream: record.type,
        dimmed: record.dimmed,
      })),
      particles: this.streams.length,
      camera: {
        position: this.camera?.position.toArray().map(round) ?? null,
        target: this.controls?.target.toArray().map(round) ?? null,
        distance: this.camera && this.controls
          ? round(this.camera.position.distanceTo(this.controls.target))
          : null,
        autoRotate: Boolean(this.controls?.autoRotate),
        autoRotateSpeed: this.controls?.autoRotateSpeed ?? null,
        fov: this.camera?.fov ?? null,
      },
      // Per-frame totals (autoReset is off, see init) plus a scene census, so a
      // probe can tell "nothing drew" from "nothing was there to draw".
      drawCalls: this.renderer?.info?.render?.calls ?? 0,
      triangles: this.renderer?.info?.render?.triangles ?? 0,
      scene: (() => {
        const census = { groups: 0, meshes: 0, lines: 0, points: 0, lights: 0 };
        this.scene?.traverse((object) => {
          if (object.isGroup) census.groups += 1;
          else if (object.isMesh) census.meshes += 1;
          else if (object.isLine) census.lines += 1;
          else if (object.isPoints) census.points += 1;
          else if (object.isLight) census.lights += 1;
        });
        census.geometries = this.renderer?.info?.memory?.geometries ?? 0;
        census.textures = this.renderer?.info?.memory?.textures ?? 0;
        return census;
      })(),
    };
  },

  dispose() {
    if (this._raf) cancelAnimationFrame(this._raf);
    if (this._frameTimer) clearTimeout(this._frameTimer);
    this._raf = null;
    this._frameTimer = null;
    this.running = false;
    this.streams = [];
    this.pickables = [];
    this.nodes = [];
    this.links = [];
    this.byId = new Map();
    try {
      this.controls?.dispose?.();
      this.composer?.dispose?.();
      this.scene?.traverse((object) => {
        object.geometry?.dispose?.();
        const list = Array.isArray(object.material) ? object.material : (object.material ? [object.material] : []);
        list.forEach((material) => material.dispose?.());
      });
      this.renderer?.dispose?.();
      this.renderer?.domElement?.remove?.();
      this.tooltip?.remove?.();
    } catch { /* best effort: a torn-down canvas is not worth an exception */ }
    this.renderer = null;
    this.composer = null;
    this.bloom = null;
    this.vignette = null;
    this.lines = null;
    this.particles = null;
    this.THREE = null;
    this.available = false;
    this.post = false;
  },
};
