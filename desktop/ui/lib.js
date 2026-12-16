// DOM helpers and widgets shared by every screen. Vault data only ever reaches the
// page through textContent, value and attributes, never as markup.

export const invoke = window.__TAURI__.core.invoke;
export const mac = /Mac/.test(navigator.platform);
/** The modifier for shortcuts, as shown to the user. Both Ctrl and Cmd work everywhere. */
export const MOD = mac ? "⌘" : "Ctrl";

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat().filter((c) => c != null && c !== false));
  return el;
}

const SVG = "http://www.w3.org/2000/svg";
/** An icon from the sprite in index.html. Decorative: the control carries the name. */
export function icon(id, cls = "ic") {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("class", cls);
  s.setAttribute("aria-hidden", "true");
  const u = document.createElementNS(SVG, "use");
  u.setAttribute("href", `#i-${id}`);
  s.append(u);
  return s;
}

export function svg(tag, attrs = {}) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

export const kbd = (...keys) => keys.map((k) => h("kbd", { text: k }));

export function button(label, props = {}, ic) {
  return h("button", { type: "button", class: "btn", ...props }, ic ? icon(ic) : null, label);
}

let toastTimer;
export function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2800);
}
export function clearToast() {
  clearTimeout(toastTimer);
  const t = document.getElementById("toast");
  t.classList.remove("show");
  t.textContent = "";
}

// The router lives in app.js. Screens reach it through here so no module imports app.js.
let router = async () => {};
export const setRouter = (f) => (router = f);
export const route = () => router();

/** Invoke a command. When Rust has locked the vault on its own deadline, show the lock screen. */
export async function call(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (e) {
    if (String(e) === "locked") route();
    throw String(e);
  }
}

// Everything a screen holds while unlocked registers a way to drop it here.
const forgetters = new Set();
export const onForget = (f) => forgetters.add(f);
export function forgetAll() {
  for (const f of forgetters) f();
  closeDialog();
  clearToast();
}

/**
 * Run `work` once while `form` shows it is busy: every control is disabled, so a second
 * click or Enter cannot start it again. `label` replaces the submit button's text.
 * Errors land in the form's error line, or a toast when it has none.
 */
export async function busy(form, label, work) {
  if (form.dataset.busy) return;
  const set = form.querySelector("fieldset") || form;
  const btn = form.querySelector("[data-submit]") || form.querySelector("button[type=submit]");
  const err = form.querySelector("[data-error]");
  const before = btn && [...btn.childNodes];
  form.dataset.busy = "1";
  form.setAttribute("aria-busy", "true");
  set.disabled = true;
  if (btn) {
    btn.disabled = true;
    btn.replaceChildren(h("span", { class: "spin", "aria-hidden": "true" }), label);
  }
  if (err) err.textContent = "";
  try {
    return await work();
  } catch (e) {
    if (String(e) === "locked") return;
    if (err) err.textContent = sentence(String(e));
    else toast(sentence(String(e)));
  } finally {
    delete form.dataset.busy;
    form.removeAttribute("aria-busy");
    set.disabled = false;
    if (btn) {
      btn.disabled = false;
      btn.replaceChildren(...before);
    }
  }
}

/** Core and Rust errors are lower case fragments ("wrong password"). */
export const sentence = (s) => (s ? s[0].toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".") : "");

let uid = 0;
export const nextId = (p) => `${p}-${++uid}`;

/** A labelled input. `hint` and the error line are tied to it with aria-describedby. */
export function field(label, input, { hint, extra } = {}) {
  input.id ||= nextId("f");
  const hintEl = hint ? h("span", { class: "hint", id: `${input.id}-hint`, text: hint }) : null;
  if (hintEl) input.setAttribute("aria-describedby", hintEl.id);
  return h("div", { class: "field" }, h("label", { class: "field-label", for: input.id, text: label }), extra || input, hintEl);
}

/** A password input with a show/hide button. The button keeps its accessible name in sync. */
export function secretInput(props = {}) {
  const input = h("input", { class: "input", type: "password", spellcheck: "false", autocomplete: "off", ...props });
  const eye = h("button", { type: "button", class: "btn icon ghost", "aria-label": "Show password", "aria-pressed": "false" }, icon("eye"));
  eye.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    eye.setAttribute("aria-pressed", String(show));
    eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
    eye.replaceChildren(icon(show ? "eye-off" : "eye"));
  });
  const wrap = h("div", { class: "pw-wrap" }, input, eye);
  return { input, wrap };
}

const STRENGTH = ["Too guessable", "Very weak", "Weak", "Good", "Strong"];
/**
 * A strength meter for a new master password, scored by the core (zxcvbn). Calls
 * `onChange(acceptable)` after each estimate.
 */
export function strengthMeter(input, minChars, onChange) {
  const bars = [0, 1, 2, 3].map(() => h("span"));
  const label = h("span", { class: "meter-label", text: "Strength" });
  const advice = h("p", { class: "meter-advice" });
  const el = h("div", { class: "meter", "data-score": "", "aria-live": "polite" },
    h("div", { class: "meter-bars", "aria-hidden": "true" }, bars), label, advice);
  let timer;
  let seq = 0;
  const run = async () => {
    const mine = ++seq;
    const pw = input.value;
    if (!pw) {
      el.dataset.score = "";
      label.textContent = "Strength";
      advice.textContent = "";
      return onChange(false);
    }
    const s = await invoke("strength", { password: pw });
    if (mine !== seq) return;
    el.dataset.score = String(s.score);
    const n = [...pw].length;
    label.textContent = `Strength: ${STRENGTH[s.score]}`;
    advice.textContent = n < minChars
      ? `Use at least ${minChars} characters (${n} so far).`
      : [s.warning, ...s.suggestions].filter(Boolean).join(" ") || (s.acceptable ? "" : "Add another word or two.");
    onChange(s.acceptable);
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(run, 120);
  });
  return el;
}

// Modal dialogs: one <dialog> element, filled per use. Esc and Cancel resolve to null.
const dlg = () => document.getElementById("dialog");
let settle = null;

export function closeDialog() {
  const d = dlg();
  if (d.open) d.close();
  d.replaceChildren();
  if (settle) settle(null);
  settle = null;
}

/**
 * Ask in a modal. `body` is the content; `confirm` names the action and runs it with
 * the form, busy and once. Resolves with the action's result, or null if cancelled.
 */
export function ask({ title, body = [], confirm, danger = false, run, focus }) {
  closeDialog();
  const d = dlg();
  return new Promise((resolve) => {
    settle = resolve;
    const titleId = nextId("dlg");
    const cancel = h("button", { type: "button", class: "btn", onclick: closeDialog }, "Cancel");
    const ok = h("button", { type: "submit", class: `btn ${danger ? "danger" : "primary"}`, "data-submit": "" }, confirm);
    const form = h("form", { class: "dlg", method: "dialog" },
      h("fieldset", {},
        h("h2", { id: titleId, text: title }),
        body,
        h("p", { class: "error", "data-error": "", role: "alert" }),
        h("div", { class: "dlg-actions" }, cancel, ok)));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      let done = false;
      let result;
      await busy(form, `${confirm}…`, async () => {
        result = await run(form);
        done = true;
      });
      if (!done) return;
      settle = null;
      d.close();
      d.replaceChildren();
      resolve(result ?? true);
    });
    d.setAttribute("aria-labelledby", titleId);
    d.classList.toggle("danger", danger);
    d.replaceChildren(form);
    d.showModal();
    (focus || ok).focus();
  });
}
dlg()?.addEventListener("cancel", (e) => {
  if (dlg().querySelector("[aria-busy=true]")) e.preventDefault();
  else closeDialog();
});

/** 4:05 from seconds. */
export const clock = (secs) => `${Math.floor(secs / 60)}:${String(Math.max(0, secs) % 60).padStart(2, "0")}`;

/** "5 minutes", "1 hour" from seconds. */
export function duration(secs) {
  if (secs % 3600 === 0) return `${secs / 3600} hour${secs === 3600 ? "" : "s"}`;
  const m = secs / 60;
  return `${m} minute${m === 1 ? "" : "s"}`;
}
