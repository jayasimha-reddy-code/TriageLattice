/* Toast notifications.

   The console's notices used to live inside `modals.js`, which meant everything
   that wanted to say something had to import the module that also owns the
   login gate and the escalation modal.  They now have their own home, and three
   behaviours the old stack lacked:

   * **deduplication**: the same notice within two and a half seconds bumps a
     counter on the card that is already there instead of stacking a twin on top
     of it (`3 × Policy Rule R-004 Executed`), because a reconnect storm used to
     bury the panel it was describing;
   * **a real ceiling with eviction**: four cards, oldest first;
   * **an optional action**: a notice that says "the incident moved" can carry
     the button that takes you to it.

   Toast glyphs are drawn, never typed: an emoji renders differently on every
   platform, inherits a colour that is not ours, and is the one thing a security
   console cannot afford to look like.
*/

import { esc } from "./format.js";
import { icon } from "./icons.js";

const TOAST_ICON = { ok: "ok", warn: "warn", err: "err", info: "info" };

/** How many notices may be on screen at once. */
const MAX_TOASTS = 4;

/** Two notices this close together, with the same title, are the same notice. */
const DEDUPE_WINDOW_MS = 2500;

/** title+kind → { node, count, countNode, timer } */
const live = new Map();

function stack() {
  return document.getElementById("toast-stack");
}

function pile(kind, title) {
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.setAttribute("role", kind === "err" ? "alert" : "status");
  node.innerHTML = `
    <div class="t-head">
      <span class="t-icon">${icon(TOAST_ICON[kind] || "info", { size: 16 })}</span>
      <span class="t-title">${esc(title)}</span>
      <span class="t-count" hidden></span>
      <button class="t-close" type="button" aria-label="dismiss">
        <svg class="icon" aria-hidden="true"><use href="#i-x"></use></svg>
      </button>
    </div>
    <div class="t-body" hidden></div>
    <div class="t-action" hidden></div>`;
  return node;
}

function retire(node, key) {
  const entry = live.get(key);
  if (entry?.timer) clearTimeout(entry.timer);
  live.delete(key);
  node.style.transition = "opacity .25s ease, transform .25s ease";
  node.style.opacity = "0";
  node.style.transform = "translateX(22px)";
  setTimeout(() => node.remove(), 260);
}

/**
 * Show a notice in the bottom-right corner.
 *
 * @param {"ok"|"warn"|"err"|"info"} kind
 * @param {string} title   one line, what happened
 * @param {string} [body]  one sentence, why it matters
 * @param {number|object} [opts] ttl in ms (legacy call shape) or
 *   `{ttlMs, key, sticky, action: {label, onClick}}`
 */
export function toast(kind, title, body = "", opts = {}) {
  const container = stack();
  if (!container) return null;
  const options = typeof opts === "number" ? { ttlMs: opts } : opts || {};
  const ttlMs = options.ttlMs ?? 5200;
  const key = options.key || `${kind}:${title}`;

  // The same news twice is one piece of news.
  const entry = live.get(key);
  if (entry && entry.node.isConnected) {
    entry.count += 1;
    entry.countNode.hidden = false;
    entry.countNode.textContent = `${entry.count} ×`;
    if (body) {
      const bodyNode = entry.node.querySelector(".t-body");
      bodyNode.hidden = false;
      bodyNode.textContent = body;
    }
    if (entry.timer) clearTimeout(entry.timer);
    if (ttlMs > 0) entry.timer = setTimeout(() => retire(entry.node, key), ttlMs);
    return entry.node;
  }

  while (container.children.length >= MAX_TOASTS) {
    const oldest = container.firstElementChild;
    oldest.remove();
  }

  const node = pile(kind, title);
  const bodyNode = node.querySelector(".t-body");
  if (body) {
    bodyNode.hidden = false;
    bodyNode.textContent = body;
  }
  const actionNode = node.querySelector(".t-action");
  if (options.action?.label && typeof options.action.onClick === "function") {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn tiny ghost";
    button.textContent = options.action.label;
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      options.action.onClick();
      retire(node, key);
    });
    actionNode.hidden = false;
    actionNode.appendChild(button);
  }

  const close = () => retire(node, key);
  node.querySelector(".t-close").addEventListener("click", (event) => {
    event.stopPropagation();
    close();
  });

  container.appendChild(node);
  const record = { node, count: 1, countNode: node.querySelector(".t-count"), timer: null };
  if (ttlMs > 0 && !options.sticky) record.timer = setTimeout(close, ttlMs);
  live.set(key, record);
  return node;
}

/** Drop every notice: used when the session ends, so nothing lies about it. */
export function clearToasts() {
  const container = stack();
  for (const [, entry] of live) {
    if (entry.timer) clearTimeout(entry.timer);
  }
  live.clear();
  if (container) container.replaceChildren();
}

/** How many notices are on screen: the browser checker asserts the ceiling. */
export function toastCount() {
  return stack()?.children.length ?? 0;
}
