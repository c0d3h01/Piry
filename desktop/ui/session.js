// The unlocked session: the auto-lock and clipboard countdowns, lock on blur, sync
// state, and the status strip that shows them. Rust owns the real auto-lock deadline
// (docs/decisions.md D33); the countdown here mirrors it and brings up the lock screen.
import { h, icon, invoke, call, route, toast, forgetAll, clock, MOD } from "./lib.js";

const S = {
  on: false,
  schema: null,
  status: null,
  version: "",
  autoLockSecs: 300,
  lockOnBlur: false,
  /** When Rust last heard of activity. Its deadline is this plus autoLockSecs. */
  lastTouch: 0,
  ticker: null,
  /** What Piry put on the clipboard: { label, value, until }. */
  clip: null,
  /** A file chooser or print dialog has the focus, so a blur is not the user leaving. */
  holdBlur: false,
  /** { state: "idle" | "busy" | "ok" | "error", at?: Date, error?: string } */
  sync: { state: "idle" },
};

export const schema = () => S.schema;
export const status = () => S.status;
export const kindOf = (kind) => S.schema.kinds.find((k) => k.kind === kind);

export function boot(schemaValue, version) {
  S.schema = schemaValue;
  S.version = version;
  for (const ev of ["pointerdown", "keydown", "wheel", "mousemove"]) window.addEventListener(ev, activity, { passive: true });
  window.addEventListener("blur", left);
  document.addEventListener("visibilitychange", () => document.hidden && left());
  window.addEventListener("focus", () => (S.holdBlur = false));
  // A native file chooser takes the focus; picking a file is not leaving Piry.
  document.addEventListener("click", (e) => e.target.matches?.("input[type=file]") && holdBlurLock(), true);
}

export const holdBlurLock = () => (S.holdBlur = true);

/** Called with every fresh status. Starts the session the first time Rust is unlocked. */
export function track(st) {
  S.status = st;
  S.autoLockSecs = st.prefs.autoLockSecs;
  S.lockOnBlur = st.prefs.lockOnBlur;
  if (!st.unlocked) return endSession();
  if (S.on) return;
  S.on = true;
  S.lastTouch = Date.now();
  S.sync = { state: "idle" };
  S.ticker = setInterval(tick, 1000);
}

/** Read the status again, starting or ending the session to match. */
export async function refreshStatus() {
  const st = await invoke("status");
  track(st);
  return st;
}

export function applyPrefs(prefs) {
  S.status.prefs = prefs;
  S.autoLockSecs = prefs.autoLockSecs;
  S.lockOnBlur = prefs.lockOnBlur;
  S.lastTouch = Date.now();
  paint();
}

function activity() {
  if (!S.on || Date.now() - S.lastTouch < 10_000) return;
  S.lastTouch = Date.now();
  invoke("touch").catch(() => {});
}

/**
 * Keep the vault open while `showing()` holds and the window has focus. The recovery key
 * screen uses it: auto-lock there would discard a key that is never shown again.
 * Lock on blur and Lock now still apply.
 */
export function holdOpen(showing) {
  const id = setInterval(() => {
    if (!showing()) return clearInterval(id);
    if (!S.on || !document.hasFocus()) return;
    S.lastTouch = Date.now();
    invoke("touch").catch(() => {});
  }, 5_000);
}

function left() {
  if (S.on && S.lockOnBlur && !S.holdBlur) lockNow();
}

function tick() {
  if (S.clip && Date.now() >= S.clip.until) clearClip();
  if (S.on && remaining() <= 0) return lockNow();
  paint();
}

const remaining = () => Math.ceil(S.autoLockSecs - (Date.now() - S.lastTouch) / 1000);

/** Drop the screen first, so nothing from the vault stays on it while Rust locks. */
export async function lockNow() {
  endSession();
  document.getElementById("app").replaceChildren();
  await invoke("lock").catch(() => {});
  await route();
}

/** Forget everything the unlocked session held: views, timers, and Piry's clipboard value. */
function endSession() {
  if (!S.on && !S.clip) return;
  S.on = false;
  clearInterval(S.ticker);
  S.ticker = null;
  clearClip();
  forgetAll();
}

/** Copy a value and clear it from the clipboard after the core's timeout. */
export async function copy(label, value) {
  const secs = S.schema.defaults.clipboard_clear_secs;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    return toast("Could not copy to the clipboard.");
  }
  S.clip = { label, value, until: Date.now() + secs * 1000 };
  toast(`${label} copied. Clipboard clears in ${secs} s.`);
  paint();
}

/**
 * Clear the clipboard if it still holds what Piry copied. A clipboard that cannot be
 * read is cleared too: an emptied clipboard is better than a secret left on it.
 */
async function clearClip() {
  const c = S.clip;
  S.clip = null;
  paint();
  if (!c) return;
  const now = await navigator.clipboard.readText().catch(() => null);
  if (now === null || now === c.value) await navigator.clipboard.writeText("").catch(() => {});
}

/** Sync if it is on. Resolves once the list can be refreshed, whatever the outcome. */
export async function sync() {
  if (!S.status?.syncOn || S.sync.state === "busy") return;
  S.sync = { state: "busy" };
  paint();
  try {
    const warnings = await call("sync");
    S.sync = { state: "ok", at: new Date() };
    if (warnings.length) toast(`Warning: ${warnings.length} item(s) went back in time on the server.`);
  } catch (e) {
    S.sync = { state: "error", error: e };
  }
  paint();
}

// The status strip. Each screen picks a layout; live cells repaint every second.
const dot = (kind) => h("span", { class: `dot ${kind}`, "aria-hidden": "true" });
const hm = (d) => d.toTimeString().slice(0, 5);

function syncCell() {
  const st = S.status;
  if (!st?.syncOn) return [dot("off"), "Sync off"];
  const s = S.sync;
  if (s.state === "busy") return [dot("warn pulse"), "Syncing…"];
  if (s.state === "error") return [dot("bad"), `Sync failed: ${s.error}`];
  if (s.state === "ok") return [dot("ok"), `Synced ${hm(s.at)}`];
  return [dot("ok"), "Sync on"];
}

function clipCell() {
  if (!S.clip) return ["Clipboard empty"];
  const left = Math.max(0, Math.ceil((S.clip.until - Date.now()) / 1000));
  return [dot("warn"), `${S.clip.label} on clipboard, clears in `, h("b", { text: `${left}s` })];
}

function paint() {
  for (const el of document.querySelectorAll("[data-live]")) {
    const kind = el.dataset.live;
    if (kind === "autolock") el.replaceChildren("Auto-lock in ", h("b", { text: clock(Math.max(0, remaining())) }));
    else if (kind === "clip") {
      el.classList.toggle("armed", Boolean(S.clip));
      el.replaceChildren(...clipCell());
    } else if (kind === "sync") el.replaceChildren(...syncCell());
  }
}

/**
 * The status strip for a screen. "locked" and "setup" are for screens without a vault
 * open; "vault" shows the live session cells and the Lock now button.
 */
export function strip(layout, label) {
  const st = S.status || {};
  const cells = [h("span", { class: "brand", text: "PIRY" })];
  if (layout === "locked") {
    cells.push(h("span", {}, dot("off"), label || "Vault locked"),
      h("span", { text: st.syncOn ? `Synced as ${st.email}` : "Stored on this computer" }),
      h("span", { class: "grow" }),
      S.version ? h("span", { text: `v${S.version}` }) : null);
  } else if (layout === "setup") {
    cells.push(h("span", { text: label }), h("span", { class: "grow" }),
      h("span", { text: label === "New vault setup" ? "Nothing leaves this computer" : "Only ciphertext leaves this computer" }),
      S.on ? h("span", { "data-live": "autolock" }) : null);
  } else {
    cells.push(h("span", {}, dot("ok"), "Unlocked"),
      h("span", { "data-live": "sync" }),
      h("span", { class: "clip-cell", "data-live": "clip" }),
      h("span", { class: "grow" }),
      h("span", { "data-live": "autolock" }),
      h("span", { class: "strip-act" },
        h("button", { type: "button", class: "strip-btn", title: `Lock now (${MOD}+L)`, onclick: lockNow }, icon("lock"), "Lock now")));
  }
  const el = h("header", { class: "strip", "aria-label": "Status" }, cells);
  queueMicrotask(paint);
  return el;
}
