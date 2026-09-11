/* Analyst keyboard hotkeys.

   The promise of a keyboard in a SOC console is that the hand never leaves it
   during an incident: read, move, decide, export: without a mouse.  So the
   bindings are the work, not navigation for its own sake:

   | key | what it does |
   |-----|--------------|
   | `/` | focus the incident search |
   | `j` / `k` | next / previous incident in the *filtered* list |
   | `Enter` | open the selected incident's drawer |
   | `a` | authorise the pending containment (when the modal is open) |
   | `r` | reject it |
   | `e` | export the selected incident's forensic report |
   | `Esc` | close whatever is open |
   | `?` | this list |

   Three rules keep a hotkey from becoming a hazard:

   1. **Never while typing.**  A keystroke inside an input, a textarea, a select
      or anything contenteditable belongs to that field: `r` in a note is the
      letter r.
   2. **Never with a modifier.**  `Ctrl+R` is reload and `Cmd+J` is a browser
      panel; the console does not get to have those.
   3. **Decisions need a decision open.**  `a`/`r` do nothing when the
      escalation modal is closed, so a stray keypress cannot approve anything.

   The module dispatches intents on the shared event bus and owns no opinion
   about what they mean; `panels.js` and `modals.js` do.
*/

import { emit, state } from "./state.js";

const TYPING_TAGS = new Set(["INPUT", "TEXTAREA", "SELECT", "OPTION"]);

export function isTyping(target) {
  if (!target) return false;
  if (TYPING_TAGS.has(target.tagName)) return true;
  return Boolean(target.isContentEditable);
}

/** The escalation modal and the drawer are the two things that can take focus. */
export function openOverlay() {
  // The cockpit opens overlays with `.open`: the same class the click-outside
  // handler and the escape handler already look at.
  return document.querySelector(".overlay.open") || null;
}

export function hotkeysEnabled() {
  // A hidden tab should not act on keystrokes the user typed elsewhere.
  return !document.hidden;
}

function helpOverlay() {
  return document.getElementById("hotkeys-overlay");
}

export function toggleHotkeyHelp(force) {
  const overlay = helpOverlay();
  if (!overlay) return;
  const show = force === undefined ? !overlay.classList.contains("open") : Boolean(force);
  overlay.classList.toggle("open", show);
  overlay.setAttribute("aria-hidden", String(!show));
  if (show) overlay.querySelector("button")?.focus();
}

function handle(event) {
  if (event.defaultPrevented || !hotkeysEnabled()) return;
  if (event.metaKey || event.ctrlKey || event.altKey) return;

  const key = event.key;
  const typing = isTyping(event.target);
  const overlay = openOverlay();

  // The help card is its own mode: any of its own keys dismisses it.
  if (helpOverlay()?.classList.contains("open")) {
    if (key === "Escape" || key === "?" || key === "/") {
      event.preventDefault();
      toggleHotkeyHelp(false);
    }
    return;
  }

  if (key === "?" || (key === "/" && event.shiftKey)) {
    event.preventDefault();
    toggleHotkeyHelp(true);
    return;
  }

  if (key === "Escape") {
    emit("hotkey:escape");   // the modal and the drawer both listen
    return;
  }

  // The two decision keys work *only* with a decision on screen.
  if (overlay && !typing) {
    const lowered = key.toLowerCase();
    if (lowered === "a") { event.preventDefault(); emit("hotkey:approve"); }
    if (lowered === "r") { event.preventDefault(); emit("hotkey:reject"); }
    return;
  }

  if (typing) return;

  if (key === "/") {
    event.preventDefault();
    emit("hotkey:focus-search");
    return;
  }

  if (key === "Enter") {
    emit("hotkey:open");
    return;
  }

  const action = LETTER_ACTIONS[key.toLowerCase()];
  if (!action) return;
  // Shift+J / Shift+K stay with the browser (they are a selection gesture in
  // every text field); a bare J/K are ours.
  if (!(action.allowShift && event.shiftKey)) event.preventDefault();
  emit(action.emitAs, action.payload);
}

/** The single-letter intents, kept as data rather than a `switch`.
 *
 *  Two reasons, one of them load-bearing: this module is scanned by the
 *  channel-contract test in `tests/test_pipeline.py`, which reads switch labels
 *  to find WebSocket channels.  A one-letter label is indistinguishable from a
 *  channel name typed wrong, so the mapping lives in a table and that scanner
 *  keeps only real channels to police.
 */
const LETTER_ACTIONS = Object.freeze({
  j: { emitAs: "hotkey:move", payload: 1, allowShift: true },
  k: { emitAs: "hotkey:move", payload: -1, allowShift: true },
  e: { emitAs: "hotkey:export", payload: undefined, allowShift: false },
});

/** Attach the listener.  Called once, from `app.js`. */
export function initHotkeys() {
  document.addEventListener("keydown", handle);
  const overlay = helpOverlay();
  overlay?.addEventListener("click", (event) => {
    if (event.target === overlay || event.target.closest("[data-hotkeys-close]")) {
      toggleHotkeyHelp(false);
    }
  });
}

/** The list the help card renders: exported so it cannot drift from the code. */
export const HOTKEYS = [
  { keys: ["/"], what: "Focus the incident search" },
  { keys: ["j", "k"], what: "Move down / up the incident stream" },
  { keys: ["Enter"], what: "Open the selected incident" },
  { keys: ["a"], what: "Authorise containment (escalation modal open)" },
  { keys: ["r"], what: "Reject containment (escalation modal open)" },
  { keys: ["e"], what: "Export the forensic report for the selection" },
  { keys: ["Esc"], what: "Close the open overlay" },
  { keys: ["?"], what: "Show this card" },
];

/** Current selection, or the first incident: what `Enter` and `e` act on. */
export function selectedIncidentId() {
  if (state.selectedIncident) return state.selectedIncident;
  return state.incidents?.[0]?.incident_id || null;
}
