/* Executive tab controller: the five-section navigation.
 *
 * One job: decide which `.tab-panel` is on screen, and tell the rest of the app
 * when that changes.  The styling lives in cockpit.css § 3b; the panels live in
 * index.html; nothing here knows what a metric or a graph is.
 *
 * Three decisions worth stating:
 *
 * 1. **Re-measure on activation.**  A hidden panel is `display: none`, so every
 *    canvas inside it measures 0×0.  A graph drawn while its tab was closed is
 *    therefore drawn at a fallback size and stays wrong until the window is
 *    resized: which is exactly the kind of bug that only shows up in a demo.
 *    `activate()` emits `tab:change` and the graph views re-measure; see the
 *    subscriber in panels.js.
 * 2. **The hash is the source of truth.**  `#governance` in the URL deep-links
 *    to a tab, so a walkthrough can be scripted and a browser bookmark survives
 *    a reload.  The stored preference is only a fallback for a bare URL, and it
 *    holds a name: never a token or anything about the user.
 * 3. **Keyboard behaviour follows the ARIA tabs pattern**: one tab stop for the
 *    whole bar, Left/Right to move, Home/End to jump, and activation follows
 *    focus.  A five-item bar is small enough that manual activation (Enter to
 *    switch) would just be extra keystrokes.
 */

import { emit } from "./state.js";

const STORE_KEY = "sf.tab";

/** The tab order, which is also the keyboard order. */
export const TAB_NAMES = ["operations", "attack-graph", "governance", "audit", "settings"];

const ALIASES = { attack: "attack-graph", graph: "attack-graph", policy: "governance", llm: "settings" };

let current = null;

const store = {
  read() {
    try { return localStorage.getItem(STORE_KEY); } catch { return null; }
  },
  write(name) {
    try { localStorage.setItem(STORE_KEY, name); } catch { /* private mode */ }
  },
};

/** The tab named in the URL hash, if it names one. */
function hashTab() {
  const raw = String(location.hash || "").replace(/^#\/?/, "").trim().toLowerCase();
  if (!raw) return null;
  const name = ALIASES[raw] || raw;
  return TAB_NAMES.includes(name) ? name : null;
}

const buttons = () => Array.from(document.querySelectorAll("[data-tab]")).filter((el) => el.matches("button"));
const panelFor = (name) => document.getElementById(`panel-${name}`);

export function activeTab() {
  return current;
}

/**
 * Show one tab.  Safe to call before init (it will simply render), and safe to
 * call with an unknown name (it does nothing rather than blanking the shell).
 */
export function activateTab(name, { focus = false, updateLocation = true, persist = true } = {}) {
  const target = ALIASES[String(name || "").toLowerCase()] || String(name || "");
  if (!TAB_NAMES.includes(target)) return false;

  for (const button of buttons()) {
    const on = button.dataset.tab === target;
    button.classList.toggle("active", on);
    button.setAttribute("aria-selected", String(on));
    // Roving tabindex: exactly one tab is reachable with Tab, the rest with arrows.
    button.tabIndex = on ? 0 : -1;
    if (on && focus) button.focus({ preventScroll: true });
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("active", panel.dataset.tab === target);
    panel.setAttribute("aria-hidden", String(panel.dataset.tab !== target));
  }
  document.body.dataset.tab = target;
  if (persist) store.write(target);
  if (updateLocation && hashTab() !== target) {
    // replaceState, not location.hash: assigning the hash would scroll the page
    // to the anchor and add a history entry for every tab click.
    history.replaceState(null, "", `#${target}`);
  }

  const changed = current !== target;
  current = target;
  if (changed) {
    // Two frames: the first lets the browser lay the panel out at its new size,
    // the second lets anything that measured in the first frame settle.  Both
    // subscribers are cheap and idempotent.
    requestAnimationFrame(() => requestAnimationFrame(() => emit("tab:change", { tab: target })));
  }
  return true;
}

/** Wire the bar: clicks, arrow keys, deep links and the back button. */
export function initTabs() {
  for (const button of buttons()) {
    button.addEventListener("click", () => activateTab(button.dataset.tab));
  }

  const bar = document.querySelector(".exec-tabs");
  bar?.addEventListener("keydown", (event) => {
    const keys = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 1, ArrowUp: -1 };
    let index = TAB_NAMES.indexOf(current);
    if (event.key in keys) {
      index = (index + keys[event.key] + TAB_NAMES.length) % TAB_NAMES.length;
    } else if (event.key === "Home") {
      index = 0;
    } else if (event.key === "End") {
      index = TAB_NAMES.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    activateTab(TAB_NAMES[index], { focus: true });
  });

  window.addEventListener("hashchange", () => {
    const name = hashTab();
    if (name && name !== current) activateTab(name, { updateLocation: false });
  });

  // Deep link wins over the stored preference; the stored preference wins over
  // the server-rendered default (Operations is `active` in the markup, so the
  // shell is never briefly empty if this module fails to load).
  const initial = hashTab() || store.read() || "operations";
  activateTab(TAB_NAMES.includes(initial) ? initial : "operations", { updateLocation: false });
  return current;
}

export { panelFor };
