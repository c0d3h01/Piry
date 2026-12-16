// The popup's view of the session: messages to the background worker, the status strip
// with its live countdowns, copying, and sync state. The worker owns the real auto-lock
// deadline and the clipboard timer (docs/decisions.md D41, D42); the popup only shows
// them, and goes to the lock screen when the worker says the vault locked.
import { h, icon, toast, clearToast, closeDialog, clock, iconButton } from "./ui.js";
import { digest } from "./clipboard.js";

const S = {
  schema: null,
  status: null,
  /** The worker's auto-lock deadline (ms), from its last reply. */
  lockAt: null,
  /** What the worker will clear from the clipboard: { label, until }. */
  clip: null,
  /** { state: "idle" | "busy" | "ok" | "error", at?: Date, error?: string } */
  sync: { state: "idle" },
  ticker: null,
  lastTouch: 0,
  /** Shows the lock screen. Set by the router. */
  route: async () => {},
};

export const schema = () => S.schema;
export const status = () => S.status;
export const kindOf = (kind) => S.schema.kinds.find((k) => k.kind === kind);
export const route = () => S.route();

/**
 * Ask the worker. Errors arrive as the worker's message, thrown as a string. "locked"
 * means the worker locked on its own deadline: the lock screen comes up.
 */
export async function send(type, args = {}) {
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type, ...args });
  } catch {
    throw "Piry's background did not answer";
  }
  if (!r) throw "Piry's background did not answer";
  // Every reply carries the worker's deadline; show a new one at once, not on the next tick.
  if (r.lockAt !== S.lockAt) {
    S.lockAt = r.lockAt;
    queueMicrotask(paint);
  }
  if (!r.ok) {
    if (r.error === "locked" && S.status?.unlocked) lockedElsewhere();
    throw r.error;
  }
  return r.value;
}

// Everything a screen holds while unlocked registers a way to drop it here.
const forgetters = new Set();
export const onForget = (f) => forgetters.add(f);
function forgetAll() {
  for (const f of forgetters) f();
  closeDialog();
  clearToast();
}

export async function boot(router) {
  S.route = router;
  S.schema = await send("schema");
  for (const ev of ["pointerdown", "keydown", "wheel"]) window.addEventListener(ev, activity, { passive: true });
  // The worker tells every open page when it locks: on its deadline, the screen lock or Lock now.
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id === chrome.runtime.id && msg?.event === "locked") lockedElsewhere();
  });
}

/** Read the status and start or end the session to match. */
export async function refreshStatus() {
  const st = await send("status");
  S.status = st;
  S.lockAt = st.lockAt;
  S.clip = st.clip;
  if (st.unlocked && !S.ticker) {
    S.ticker = setInterval(tick, 1000);
    S.lastTouch = Date.now();
  } else if (!st.unlocked) endSession();
  paint();
  return st;
}

function activity() {
  if (!S.status?.unlocked || Date.now() - S.lastTouch < 10_000) return;
  S.lastTouch = Date.now();
  send("touch").catch(() => {});
}

/**
 * Keep the vault open while `showing()` holds and the popup has focus. The recovery key
 * screen uses it: the user may spend minutes writing the key down without a keystroke.
 */
export function holdOpen(showing) {
  const id = setInterval(() => {
    if (!showing()) return clearInterval(id);
    if (!S.status?.unlocked || !document.hasFocus()) return;
    S.lastTouch = Date.now();
    send("touch").catch(() => {});
  }, 5_000);
}

const remaining = () => Math.ceil((S.lockAt - Date.now()) / 1000);

let checking = false;
async function tick() {
  if (S.clip && Date.now() >= S.clip.until) S.clip = null;
  paint();
  // The worker's alarm locks at the deadline. Ask it once the countdown runs out.
  if (S.status?.unlocked && remaining() <= 0 && !checking) {
    checking = true;
    try {
      if (!(await refreshStatus()).unlocked) await showLocked();
    } finally {
      checking = false;
    }
  }
}

function endSession() {
  clearInterval(S.ticker);
  S.ticker = null;
  S.clip = null;
  S.sync = { state: "idle" };
  forgetAll();
}

/** Drop the screen first, so nothing from the vault stays on it, then lock. */
export async function lockNow() {
  endSession();
  document.getElementById("app").replaceChildren();
  await send("lock").catch(() => {});
  await route();
}

async function showLocked() {
  endSession();
  document.getElementById("app").replaceChildren();
  await route();
}

function lockedElsewhere() {
  if (S.status?.unlocked) {
    S.status.unlocked = false;
    showLocked();
  }
}

/** Copy a value. The worker clears it from the clipboard after the core's timeout. */
export async function copy(label, value) {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    return toast("Could not copy to the clipboard.");
  }
  try {
    S.clip = await send("clipArm", { label, digest: await digest(value) });
  } catch {
    return toast(`${label} copied. Piry could not set the clipboard timer.`);
  }
  toast(`${label} copied. Clears in ${schema().defaults.clipboard_clear_secs}\u00a0s.`);
  paint();
}

async function clearClip() {
  await send("clipClear").catch(() => {});
  S.clip = null;
  paint();
  toast("Clipboard cleared.");
}

/** Sync if it is on. Resolves once the list can be refreshed, whatever the outcome. */
export async function sync() {
  if (!S.status?.syncOn || S.sync.state === "busy") return;
  S.sync = { state: "busy" };
  paint();
  try {
    const warnings = await send("sync");
    S.sync = { state: "ok", at: new Date() };
    if (warnings.length) toast(`Warning: ${warnings.length} item(s) went back in time on the server.`);
  } catch (e) {
    S.sync = { state: "error", error: String(e) };
  }
  paint();
}

// The status strip. Each screen picks a layout; live cells repaint every second.
const dot = (kind) => h("span", { class: `dot ${kind}`, "aria-hidden": "true" });
const hm = (d) => d.toTimeString().slice(0, 5);

function syncCell(el) {
  const st = S.status;
  el.removeAttribute("title");
  if (!st?.syncOn) return el.replaceChildren(dot("off"), "Local");
  const s = S.sync;
  if (s.state === "busy") return el.replaceChildren(dot("warn pulse"), "Syncing");
  if (s.state === "error") {
    el.title = `Sync failed: ${s.error}`;
    return el.replaceChildren(dot("bad"), "Sync failed");
  }
  if (s.state === "ok") return el.replaceChildren(dot("ok"), `Synced ${hm(s.at)}`);
  return el.replaceChildren(dot("ok"), "Sync on");
}

function clipCell(el) {
  el.hidden = !S.clip;
  if (!S.clip) return;
  const left = Math.max(0, Math.ceil((S.clip.until - Date.now()) / 1000));
  el.setAttribute("aria-label", `${S.clip.label} on the clipboard, clears in ${left} seconds. Clear now.`);
  el.title = `${S.clip.label} on the clipboard. Click to clear it now.`;
  el.replaceChildren(icon("copy"), h("b", { text: `${left}s` }));
}

function lockCell(el) {
  const secs = Math.max(0, remaining());
  el.setAttribute("aria-label", `Auto-lock in ${clock(secs)}`);
  el.title = `Auto-lock in ${clock(secs)}`;
  el.replaceChildren(icon("timer"), h("b", { text: clock(secs) }));
}

const PAINT = { sync: syncCell, clip: clipCell, autolock: lockCell };
function paint() {
  for (const el of document.querySelectorAll("[data-live]")) PAINT[el.dataset.live](el);
}

/**
 * The status strip. "locked" and "setup" are for screens without an open vault (`note`
 * is their text); "vault" shows the live cells and the lock button.
 */
export function strip(layout, note) {
  const st = S.status || {};
  const cells = [h("span", { class: "brand", text: "PIRY" })];
  if (layout === "locked") {
    cells.push(h("span", {}, dot("off"), note || "Locked"),
      h("span", { class: "grow ellip", text: st.syncOn ? st.email : "Local vault" }));
  } else if (layout === "setup") {
    cells.push(h("span", { text: note }), h("span", { class: "grow" }),
      st.unlocked ? h("span", { "data-live": "autolock", role: "timer" }) : null);
  } else {
    cells.push(h("span", {}, dot("ok"), "Unlocked"),
      h("span", { "data-live": "sync" }),
      h("button", { type: "button", class: "strip-btn clip-cell", "data-live": "clip", hidden: true, onclick: clearClip }),
      h("span", { class: "grow" }),
      h("span", { "data-live": "autolock", role: "timer" }),
      h("span", { class: "strip-act" }, iconButton("lock", "Lock now (Ctrl+L)", { class: "strip-btn", onclick: lockNow })));
  }
  const el = h("header", { class: "strip", "aria-label": "Status" }, cells);
  queueMicrotask(paint);
  return el;
}

// Ctrl+L locks from any unlocked screen.
window.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "l" && S.status?.unlocked) {
    e.preventDefault();
    lockNow();
  }
});
