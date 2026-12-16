// Screens shown without an open vault, plus the recovery key: first run, the recovery
// key and its confirmation, unlock, a password reset with the recovery key, and signing
// in to an existing sync account.
import { h, icon, busy, field, secretInput, strengthMeter, toast, button, nextId, screen } from "./ui.js";
import { strip, status, schema, send, copy, holdOpen, refreshStatus, route } from "./session.js";

function steps(list, current) {
  return h("ol", { class: "steps", "aria-label": "Setup steps" },
    list.map((t, i) => h("li", {
      class: i < current ? "done" : "",
      "aria-current": i === current ? "step" : null,
    }, h("span", { class: "n", "aria-hidden": "true" }, i < current ? icon("check") : String(i + 1)), h("span", { class: "t", text: t }))));
}

/** A new password typed twice, with the core's strength meter. `ready()` says whether it can be used. */
function newPassword(label) {
  const pw = secretInput({ autocomplete: "new-password", required: true, id: nextId("pw") });
  const matchId = nextId("match");
  const again = secretInput({ autocomplete: "new-password", required: true, id: nextId("pw"), "aria-describedby": matchId });
  const match = h("span", { class: "hint", id: matchId, "aria-live": "polite" });
  let acceptable = false;
  const listeners = [];
  const changed = () => listeners.forEach((f) => f());
  const meter = strengthMeter(pw.input, schema().defaults.min_password_chars, (password) => send("strength", { password }), (ok) => {
    acceptable = ok;
    changed();
  });
  const check = () => {
    const a = again.input.value;
    const same = a === pw.input.value;
    match.textContent = !a ? "" : same ? "Passwords match." : "Passwords do not match yet.";
    match.dataset.ok = String(Boolean(a) && same);
    again.input.setAttribute("aria-invalid", String(Boolean(a) && !same && a.length >= pw.input.value.length));
    changed();
  };
  pw.input.addEventListener("input", check);
  again.input.addEventListener("input", check);
  return {
    el: [field(label, pw.input, { extra: h("div", {}, pw.wrap, meter) }),
      field(`Repeat ${label.toLowerCase()}`, again.input, { extra: h("div", {}, again.wrap, match) })],
    value: () => pw.input.value,
    ready: () => acceptable && pw.input.value === again.input.value,
    onChange: (f) => listeners.push(f),
    clear: () => (pw.input.value = again.input.value = ""),
    focus: () => pw.input.focus(),
  };
}

const CREATE_STEPS = ["Password", "Recovery key", "Done"];

/** First run: create a local vault. Sync is optional and can be turned on later. */
export function welcome() {
  const pw = newPassword("Master password");
  const create = h("button", { type: "submit", class: "btn primary wide", "data-submit": "", disabled: true }, "Create vault");
  pw.onChange(() => (create.disabled = !pw.ready()));
  const form = h("form", { class: "stack" },
    h("fieldset", { class: "stack" }, pw.el,
      h("p", { class: "error", "data-error": "", role: "alert" }),
      create));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!pw.ready()) return;
    busy(form, "Creating vault…", async () => {
      await send("create", { password: pw.value() });
      pw.clear();
      await route();
    });
  });
  screen("setup", strip("setup", "New vault"),
    h("main", { class: "body pad" },
      steps(CREATE_STEPS, 0),
      h("h1", { text: "Create your vault" }),
      h("p", { class: "lede", text: "Your vault is encrypted and kept in this browser. No account is needed; you can turn on sync later." }),
      form,
      h("p", { class: "fine" }, "Four or more uncommon words make a strong password that is easy to type."),
      h("div", { class: "foot-link" }, h("button", { type: "button", class: "linkish", onclick: signInFirstRun }, "I already use Piry sync"))));
  pw.focus();
}

/**
 * Show a recovery key and make the user type one group of it back. The worker keeps it
 * in session memory until then, so closing the popup does not lose it (D43). `sync`
 * marks the key that replaced the old one when sync was turned on with a new account.
 */
export function recoveryKey(key, { sync = false } = {}) {
  const groups = key.split("-");
  const n = 1 + Math.floor(Math.random() * groups.length);
  const input = h("input", { class: "input key-input", id: "rk-input", maxlength: "4", autocomplete: "off", spellcheck: "false", "aria-describedby": "rk-msg" });
  const msg = h("span", { id: "rk-msg", class: "hint", "aria-live": "polite" });
  const saved = h("input", { type: "checkbox", id: "rk-saved" });
  const done = h("button", { type: "submit", class: "btn primary", "data-submit": "", disabled: true }, sync ? "Done" : "Finish setup");
  const check = () => {
    const v = input.value.trim().toUpperCase();
    const ok = v === groups[n - 1];
    input.setAttribute("aria-invalid", String(v.length === 4 && !ok));
    msg.textContent = !v ? `Type the 4 characters of group ${n}.` : ok ? "Group matches." : v.length < 4 ? "Keep typing." : `That is not group ${n}.`;
    msg.dataset.ok = String(ok);
    done.disabled = !(ok && saved.checked);
  };
  input.addEventListener("input", check);
  saved.addEventListener("change", check);
  check();
  const grid = h("div", { class: "keygrid", role: "list", "aria-label": `Recovery key, ${groups.length} groups of 4 characters` },
    groups.map((g, i) => h("div", { class: "kg", role: "listitem", "aria-label": `Group ${i + 1}: ${g.split("").join(" ")}` },
      h("b", { text: g, "aria-hidden": "true" }), h("small", { text: String(i + 1).padStart(2, "0"), "aria-hidden": "true" }))));
  // Focus lands on the heading, not the confirm box: focusing the box blurs the key.
  const heading = h("h1", { tabindex: "-1", text: sync ? "Your new recovery key" : "Write down your recovery key" });
  // The actions sit in a footer outside the scrolling body, so Finish is always in view.
  const form = h("form", { class: "screen-form" },
    h("main", { class: "body pad" },
      sync ? null : steps(CREATE_STEPS, 1),
      heading,
      h("p", { class: "lede", text: sync
        ? "It replaces the old key, which no longer works. It is the only way back in if you forget your master password."
        : "It is the only way into this vault if you forget your master password. Keep it on paper, offline." }),
      grid,
      h("div", { class: "warnline" }, icon("warn"), "Shown until you confirm it, then never again."),
      h("fieldset", { class: "stack" },
        h("div", { class: "confirm" },
          h("label", { class: "field-label", for: "rk-input", text: `Group ${n}, from your copy` }),
          input,
          msg),
        h("label", { class: "check" }, saved, h("span", { text: "I wrote the key down and stored it offline. Piry cannot recover it for me." })),
        h("p", { class: "error", "data-error": "", role: "alert" }))),
    h("div", { class: "foot actions" },
      button("Copy key", { onclick: () => copy("Recovery key", key) }, "copy"),
      h("span", { class: "grow" }), done));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (done.disabled) return;
    busy(form, "Saving…", async () => {
      await send("confirmRecovery");
      await route();
    });
  });
  screen("setup recovery", strip("setup", sync ? "Sync on" : "New vault"), form);
  heading.focus();
  holdOpen(() => heading.isConnected);
}

/** Locked: unlock with the master password, or reset it with the recovery key. */
export function locked() {
  const st = status();
  const { input, wrap } = secretInput({ autocomplete: "current-password", required: true, "aria-describedby": "unlock-err" });
  const caps = h("div", { class: "caps", "aria-live": "polite" }, h("span", { class: "dot off", "aria-hidden": "true" }), "Caps Lock is off");
  const showCaps = (e) => {
    const on = e.getModifierState?.("CapsLock");
    caps.classList.toggle("on", Boolean(on));
    caps.lastChild.textContent = on ? "Caps Lock is on" : "Caps Lock is off";
  };
  input.addEventListener("keydown", showCaps);
  input.addEventListener("keyup", showCaps);
  const form = h("form", { class: "card brackets" },
    h("fieldset", { class: "stack" },
      h("div", { class: "shield" }, icon("lock", "ic lg")),
      h("h1", { text: "Vault locked" }),
      h("p", { class: "meta", text: st.syncOn ? `Synced as ${st.email}.` : "Encrypted in this browser." }),
      field("Master password", input, { extra: wrap }),
      caps,
      h("p", { class: "error", id: "unlock-err", "data-error": "", role: "alert" }),
      h("button", { type: "submit", class: "btn primary wide", "data-submit": "" }, "Unlock", h("kbd", { class: "on-accent", text: "Enter" })),
      h("div", { class: "card-foot" },
        st.canRecover && !st.syncOn ? h("button", { type: "button", class: "linkish", onclick: recover }, "Forgot master password?") : h("span"),
        st.kdfMib ? h("span", { title: "Key derivation", text: `Argon2id ${st.kdfMib} MiB` }) : null)));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(form, "Unlocking…", async () => {
      try {
        await send("unlock", { password: input.value });
      } catch (err) {
        input.setAttribute("aria-invalid", "true");
        throw err;
      }
      input.value = "";
      await route();
    }).then(() => {
      if (input.isConnected) {
        input.focus();
        input.select();
      }
    });
  });
  input.addEventListener("input", () => input.removeAttribute("aria-invalid"));
  screen("locked", strip("locked"), h("main", { class: "body grid-bg" }, form));
  input.focus();
}

function recover() {
  const rk = h("input", { class: "input upper", autocomplete: "off", spellcheck: "false", required: true });
  const pw = newPassword("New master password");
  const go = h("button", { type: "submit", class: "btn primary wide", "data-submit": "", disabled: true }, "Reset master password");
  const ready = () => (go.disabled = !(pw.ready() && rk.value.replace(/[^a-z0-9]/gi, "").length === 52));
  pw.onChange(ready);
  rk.addEventListener("input", ready);
  const form = h("form", { class: "stack" },
    h("fieldset", { class: "stack" },
      field("Recovery key", rk, { hint: "13 groups of 4. Dashes and spaces are optional." }),
      pw.el,
      h("p", { class: "error", "data-error": "", role: "alert" }),
      go));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (go.disabled) return;
    busy(form, "Resetting…", async () => {
      await send("recover", { recoveryKey: rk.value, newPassword: pw.value() });
      rk.value = "";
      pw.clear();
      toast("Master password changed.");
      await route();
    });
  });
  screen("setup", strip("locked"),
    h("main", { class: "body pad" },
      h("div", { class: "head-row" }, h("button", { type: "button", class: "btn icon ghost", "aria-label": "Back to unlock", title: "Back to unlock", onclick: () => route() }, icon("back")),
        h("h1", { text: "Reset master password" })),
      h("p", { class: "lede", text: "Enter your recovery key and choose a new master password. Your items stay as they are." }),
      form));
  rk.focus();
}

/**
 * Ask for access to a sync server. Must run straight from a click or Enter: the browser
 * shows its prompt only during a user gesture. Returns the server URL or throws.
 */
export async function allowServer(server) {
  let url;
  try {
    url = new URL(server);
  } catch {
    throw "enter a valid https:// server URL";
  }
  if (url.protocol !== "https:") throw "server URL must start with https://";
  if (!(await chrome.permissions.request({ origins: [`${url.origin}/*`] }))) throw "Piry needs permission to reach the server";
  return server;
}

/** Sign in to an existing sync account in a browser with no vault yet. */
function signInFirstRun() {
  const server = h("input", { class: "input", type: "url", placeholder: "https://", required: true, autocomplete: "url" });
  const email = h("input", { class: "input", type: "email", required: true, autocomplete: "username" });
  const { input: pw, wrap } = secretInput({ autocomplete: "current-password", required: true });
  const form = h("form", { class: "stack" },
    h("fieldset", { class: "stack" },
      field("Server", server), field("Email", email), field("Master password", pw, { extra: wrap }),
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("button", { type: "submit", class: "btn primary wide", "data-submit": "" }, "Sign in")));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const asked = allowServer(server.value);
    asked.catch(() => {});
    busy(form, "Signing in…", async () => {
      await asked;
      await send("enableSyncExisting", { server: server.value, email: email.value, password: pw.value });
      pw.value = "";
      toast("Sync is on.");
      await refreshStatus();
      await route();
    });
  });
  screen("setup", strip("setup", "Sync setup"),
    h("main", { class: "body pad" },
      h("div", { class: "head-row" }, h("button", { type: "button", class: "btn icon ghost", "aria-label": "Back to create a vault", title: "Back", onclick: welcome }, icon("back")),
        h("h1", { text: "Sign in to Piry sync" })),
      h("p", { class: "lede", text: "Your vault is downloaded, kept encrypted in this browser, and stays in sync with your other devices." }),
      form));
  server.focus();
}
