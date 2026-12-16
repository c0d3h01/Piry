// Screens shown without an open vault: first run, the recovery key, unlock, password
// reset with the recovery key, and a vault file Piry cannot read.
import { h, icon, call, route, busy, field, secretInput, strengthMeter, toast, button, nextId } from "./lib.js";
import { strip, status, schema, copy, holdBlurLock, holdOpen, refreshStatus } from "./session.js";

const app = () => document.getElementById("app");
const show = (...children) => app().replaceChildren(...children);

function steps(list, current) {
  return h("nav", { class: "steps", "aria-label": "Setup steps" },
    h("ol", {}, list.map(([t, d], i) => h("li", {
      class: i < current ? "done" : "",
      "aria-current": i === current ? "step" : null,
    }, h("span", { class: "n", "aria-hidden": "true" }, i < current ? icon("check") : String(i + 1)),
    h("span", {}, h("span", { class: "t", text: t }), h("span", { class: "d", text: d }))))));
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
  const meter = strengthMeter(pw.input, schema().defaults.min_password_chars, (ok) => {
    acceptable = ok;
    changed();
  });
  const sync = () => {
    const a = again.input.value;
    const same = a === pw.input.value;
    match.textContent = !a ? "" : same ? "Passwords match." : "Passwords do not match yet.";
    match.dataset.ok = String(Boolean(a) && same);
    again.input.setAttribute("aria-invalid", String(Boolean(a) && !same && a.length >= pw.input.value.length));
    changed();
  };
  pw.input.addEventListener("input", sync);
  again.input.addEventListener("input", sync);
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

const CREATE_STEPS = [
  ["Master password", "Encrypts the vault on this computer."],
  ["Recovery key", "Write it down, then confirm."],
  ["Add items", "Optional. Import from another manager in Settings."],
];

/** First run: create a local vault. Sync is optional and can be turned on later. */
export function welcome() {
  const pw = newPassword("Master password");
  const create = h("button", { type: "submit", class: "btn primary", "data-submit": "", disabled: true }, "Create vault");
  pw.onChange(() => (create.disabled = !pw.ready()));
  const form = h("form", { class: "setup-form" },
    h("fieldset", {}, pw.el,
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("div", { class: "actions" }, create,
        h("span", { class: "grow" }),
        h("button", { type: "button", class: "linkish", onclick: signInFirstRun }, "I already use Piry sync"))));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!pw.ready()) return;
    busy(form, "Creating vault…", async () => {
      const password = pw.value();
      const key = await call("create", { password });
      pw.clear();
      await refreshStatus();
      recoveryKey(key);
    });
  });
  show(h("section", { class: "screen-full" },
    strip("setup", "New vault setup"),
    h("div", { class: "setup" },
      steps(CREATE_STEPS, 0),
      h("main", { class: "setup-main" },
        h("h1", { text: "Create your vault" }),
        h("p", { class: "lede", text: "Piry keeps your vault encrypted on this computer. No account is needed. You can turn on sync later in Settings." }),
        form,
        h("p", { class: "fine" }, "A long phrase of four or more uncommon words is strong and easy to type. The key is derived with Argon2id, so creating and unlocking take about a second.")))));
  pw.focus();
}

/**
 * Show a recovery key once and make the user type one group of it back. `sync` marks
 * the key that replaced the old one when sync was turned on with a new account.
 */
export function recoveryKey(key, { sync = false } = {}) {
  const groups = key.split("-");
  const n = 1 + Math.floor(Math.random() * groups.length);
  const input = h("input", { class: "input key-input", maxlength: "4", autocomplete: "off", spellcheck: "false", "aria-describedby": "rk-msg" });
  const msg = h("span", { id: "rk-msg", class: "hint mono", "aria-live": "polite" });
  const saved = h("input", { type: "checkbox", id: "rk-saved" });
  const done = h("button", { type: "submit", class: "btn primary", "data-submit": "", disabled: true }, sync ? "Back to my vault" : "Finish setup");
  const check = () => {
    const v = input.value.trim().toUpperCase();
    const ok = v === groups[n - 1];
    input.setAttribute("aria-invalid", String(v.length === 4 && !ok));
    msg.textContent = !v ? `Type the 4 characters of group ${n}.` : ok ? "Group matches." : v.length < 4 ? "Keep typing." : `That is not group ${n}. Check your copy.`;
    msg.dataset.ok = String(ok);
    done.disabled = !(ok && saved.checked);
  };
  input.addEventListener("input", check);
  saved.addEventListener("change", check);
  check();
  const grid = h("div", { class: "keygrid mono", role: "list", "aria-label": `Recovery key, ${groups.length} groups of 4 characters` },
    groups.map((g, i) => h("div", { class: "kg", role: "listitem", "aria-label": `Group ${i + 1}: ${g.split("").join(" ")}` },
      h("b", { text: g, "aria-hidden": "true" }), h("small", { text: String(i + 1).padStart(2, "0"), "aria-hidden": "true" }))));
  const printSheet = h("div", { class: "print-sheet", "aria-hidden": "true" },
    h("h1", { text: "Piry recovery key" }),
    h("p", { text: `Printed ${new Date().toLocaleDateString()}. It unlocks this vault if you forget the master password. Keep it somewhere safe and offline.` }),
    h("p", { class: "print-key", text: groups.join(" ") }));
  const form = h("form", { class: "confirm-form" },
    h("fieldset", {},
      h("div", { class: "confirm" },
        h("div", {}, h("label", { class: "field-label", for: "rk-input", text: `Group ${n}, from your copy` }), input, msg),
        h("label", { class: "check" }, saved, h("span", { text: "I wrote the key down and stored it offline. I understand Piry cannot recover it." }))),
      h("div", { class: "actions" },
        button("Copy key", { onclick: () => copy("Recovery key", key) }, "copy"),
        button("Print key", { onclick: () => { holdBlurLock(); window.print(); } }, "print"),
        h("span", { class: "grow" }), done)));
  input.id = "rk-input";
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!done.disabled) route();
  });
  // Focus lands on the heading, not the confirm box: focusing the box blurs the key.
  const heading = h("h1", { tabindex: "-1", text: "Write down your recovery key" });
  const list = sync
    ? [["Sync account", "Created. This vault is uploaded."], ["New recovery key", "Write it down, then confirm."], ["Done", "Back to your vault."]]
    : [["Master password", "Set."], CREATE_STEPS[1], CREATE_STEPS[2]];
  show(h("section", { class: "screen-full" },
    strip("setup", sync ? "Sync setup" : "New vault setup"),
    h("div", { class: "setup" },
      steps(list, 1),
      h("main", { class: "setup-main recovery" },
        heading,
        h("p", { class: "lede", text: sync
          ? "Sync is on. This new recovery key replaces the old one, which no longer works. It is the only way back in if you forget your master password."
          : "It is the only way into this vault if you forget your master password. Piry cannot reset it for you. Keep it on paper, somewhere offline." }),
        grid,
        h("div", { class: "warnline" }, icon("warn"), "Shown once. It will not appear again after you finish this step."),
        form)),
    printSheet));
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
    h("fieldset", {},
      h("div", { class: "shield" }, icon("lock", "ic lg")),
      h("h1", { text: "Vault locked" }),
      h("p", { class: "meta", text: st.syncOn ? `Synced as ${st.email}.` : "Encrypted on this computer." }),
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
        await call("unlock", { password: input.value });
      } catch (err) {
        input.setAttribute("aria-invalid", "true");
        throw err;
      }
      input.value = "";
      await route();
    }).then(() => {
      if (document.activeElement === document.body && input.isConnected) {
        input.focus();
        input.select();
      }
    });
  });
  input.addEventListener("input", () => input.removeAttribute("aria-invalid"));
  show(h("section", { class: "screen-full" }, strip("locked"), h("main", { class: "grid-bg" }, form)));
  input.focus();
}

function recover() {
  const rk = h("input", { class: "input mono upper", autocomplete: "off", spellcheck: "false", required: true });
  const pw = newPassword("New master password");
  const go = h("button", { type: "submit", class: "btn primary wide", "data-submit": "", disabled: true }, "Reset master password");
  const ready = () => (go.disabled = !(pw.ready() && rk.value.replace(/[^a-z0-9]/gi, "").length === 52));
  pw.onChange(ready);
  rk.addEventListener("input", ready);
  const form = h("form", { class: "card brackets wide-card" },
    h("fieldset", {},
      h("h1", { text: "Reset master password" }),
      h("p", { class: "meta", text: "Enter your recovery key and choose a new master password. Your items stay as they are." }),
      field("Recovery key", rk, { hint: "13 groups of 4 characters. Dashes and spaces are optional." }),
      pw.el,
      h("p", { class: "error", "data-error": "", role: "alert" }),
      go,
      h("div", { class: "card-foot" }, h("button", { type: "button", class: "linkish", onclick: () => route() }, "Back to unlock"))));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (go.disabled) return;
    busy(form, "Resetting…", async () => {
      await call("recover", { recoveryKey: rk.value, newPassword: pw.value() });
      rk.value = "";
      pw.clear();
      toast("Master password changed.");
      await route();
    });
  });
  show(h("section", { class: "screen-full" }, strip("locked"), h("main", { class: "grid-bg" }, form)));
  rk.focus();
}

/** Sign in to an existing sync account on a computer with no vault yet. */
function signInFirstRun() {
  const server = h("input", { class: "input", type: "url", placeholder: "https://", required: true, autocomplete: "url" });
  const email = h("input", { class: "input", type: "email", required: true, autocomplete: "username" });
  const { input: pw, wrap } = secretInput({ autocomplete: "current-password", required: true });
  const form = h("form", { class: "card brackets wide-card" },
    h("fieldset", {},
      h("h1", { text: "Sign in to Piry sync" }),
      h("p", { class: "meta", text: "Your vault is downloaded, kept encrypted on this computer, and stays in sync with your other devices." }),
      field("Server", server), field("Email", email), field("Master password", pw, { extra: wrap }),
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("button", { type: "submit", class: "btn primary wide", "data-submit": "" }, "Sign in"),
      h("div", { class: "card-foot" }, h("button", { type: "button", class: "linkish", onclick: welcome }, "Back to create a vault"))));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(form, "Signing in…", async () => {
      await call("enable_sync_existing", { server: server.value, email: email.value, password: pw.value });
      pw.value = "";
      toast("Sync is on.");
      await route();
    });
  });
  show(h("section", { class: "screen-full" }, strip("setup", "Sync setup"), h("main", { class: "grid-bg" }, form)));
  server.focus();
}

/** Piry never writes over files it cannot read, so the user decides what happens to them. */
export function damaged() {
  const st = status();
  const copyPath = () => navigator.clipboard.writeText(st.dataDir).then(() => toast("Folder path copied."), () => toast("Could not copy."));
  show(h("section", { class: "screen-full" },
    strip("locked", "Vault unavailable"),
    h("main", { class: "grid-bg" },
      h("div", { class: "card brackets wide-card bad" },
        h("div", { class: "shield bad" }, icon("warn", "ic lg")),
        h("h1", { text: "Piry cannot open this vault" }),
        h("p", { class: "meta", text: st.damaged === "unsupported"
          ? "It was saved by a newer version of Piry. Update Piry to open it."
          : "The vault file is damaged or incomplete." }),
        h("p", { text: "Nothing in the data folder has been changed. Restore its files from a backup, or move them elsewhere to start a new vault." }),
        h("div", { class: "path" }, icon("folder"), h("span", { class: "mono", text: st.dataDir }),
          button("Copy path", { onclick: copyPath }, "copy"))))));
}
