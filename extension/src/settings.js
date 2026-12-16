// Settings: the auto-lock interval, what else locks the vault, the clipboard, sync, and
// erasing the vault behind a guard.
import { h, icon, busy, field, secretInput, ask, toast, button, iconButton, duration, sentence, screen } from "./ui.js";
import { strip, status, schema, send, sync, refreshStatus, route } from "./session.js";
import { allowServer } from "./setup.js";

const short = (secs) => (secs % 3600 === 0 ? `${secs / 3600}h` : `${secs / 60}m`);

/** The settings screen. `back` returns to the vault. */
export function settings({ back }) {
  const body = h("main", { class: "body pad-sm settings" }, autoLock(), alsoLock(), clipboard(), syncSection(), eraseSection());
  screen("settings", strip("vault"),
    h("div", { class: "ihead" },
      iconButton("back", "Back to the vault", { class: "btn icon ghost", onclick: back }),
      h("div", { class: "dtitle" }, h("h1", { text: "Settings" }))),
    body);
  document.querySelector(".ihead .btn").focus();
}

function sect(title, help, ...children) {
  const id = `${title.replace(/\W+/g, "-").toLowerCase()}-h`;
  return h("section", { class: "sect", "aria-labelledby": id },
    h("h2", { id, text: title }), help ? h("p", { class: "help", text: help }) : null, children);
}

function autoLock() {
  const st = status();
  const current = h("b", { text: duration(st.autoLockSecs) });
  const set = h("fieldset", { class: "seg" },
    h("legend", { class: "vh", text: "Lock after" }),
    schema().defaults.auto_lock_choices_secs.map((secs) => {
      const r = h("input", { type: "radio", name: "autolock", value: String(secs), "aria-label": duration(secs) });
      r.checked = secs === st.autoLockSecs;
      r.addEventListener("change", async () => {
        const before = status().autoLockSecs;
        set.disabled = true;
        try {
          await send("setPrefs", { autoLockSecs: secs });
          status().autoLockSecs = secs;
          current.textContent = duration(secs);
          toast(`Piry now locks after ${duration(secs)} without use.`);
        } catch (e) {
          set.querySelector(`input[value="${before}"]`).checked = true;
          if (e !== "locked") toast(sentence(String(e)));
        } finally {
          set.disabled = false;
        }
      });
      return h("label", {}, r, h("span", { "aria-hidden": "true", text: short(secs) }));
    }));
  return h("section", { class: "sect", "aria-labelledby": "al-h" },
    h("h2", { id: "al-h", text: "Lock after inactivity" }),
    h("p", { class: "help" }, "Piry locks and forgets the key when you stop using it. Currently ", current, "."),
    set);
}

function alsoLock() {
  return sect("Also locks when", null,
    h("ul", { class: "ticks" },
      h("li", {}, icon("check"), "The screen locks or the computer sleeps"),
      h("li", {}, icon("check"), "The browser closes")));
}

function clipboard() {
  const secs = schema().defaults.clipboard_clear_secs;
  return sect("Copied secrets", `Piry clears the clipboard ${secs} seconds after you copy a secret, and when the vault locks, if the clipboard still holds what Piry put there. This works with the popup closed.`);
}

function syncSection() {
  const st = status();
  if (st.syncOn) {
    const now = h("form", { class: "inline-form" }, h("fieldset", { class: "stack" },
      h("div", { class: "kv" }, h("span", { class: `dot ${st.serverAllowed ? "ok" : "bad"}`, "aria-hidden": "true" }),
        h("span", { class: "kv-text" }, "On. Signed in as ", h("b", { text: st.email }), " on ", h("span", { class: "mono", text: st.server }), ".")),
      st.serverAllowed ? null : h("p", { class: "warnline" }, icon("warn"), "Piry no longer has permission to reach this server."),
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("div", { class: "actions" },
        st.serverAllowed
          ? h("button", { type: "submit", class: "btn", "data-submit": "" }, icon("sync"), "Sync now")
          : h("button", { type: "button", class: "btn primary", onclick: allowAgain }, "Allow access"),
        button("Turn off sync", { onclick: turnOff }))));
    now.addEventListener("submit", (e) => {
      e.preventDefault();
      busy(now, "Syncing…", async () => {
        await sync();
        toast("Synced.");
      });
    });
    async function allowAgain() {
      try {
        await allowServer(st.server);
        await refreshStatus();
        route();
      } catch (e) {
        toast(sentence(String(e)));
      }
    }
    async function turnOff() {
      const ok = await ask({
        title: "Turn off sync?",
        body: [h("p", { text: "This browser signs out and keeps its copy of the vault. Your other devices and the sync account are not changed." })],
        confirm: "Turn off sync",
        run: () => send("disableSync"),
      });
      if (!ok) return;
      toast("Sync is off.");
      await refreshStatus();
      route();
    }
    return sect("Sync", null, now);
  }

  const server = h("input", { class: "input", type: "url", placeholder: "https://", required: true, autocomplete: "url" });
  const email = h("input", { class: "input", type: "email", required: true, autocomplete: "username" });
  const pw = secretInput({ autocomplete: "current-password", required: true });
  const form = h("form", { class: "inline-form", hidden: true },
    h("fieldset", { class: "stack" },
      h("p", { class: "help", text: "Sync keeps this vault on your other devices. The server only stores encrypted data. Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on." }),
      field("Server", server), field("Email", email), field("Master password", pw.input, { extra: pw.wrap, hint: "For a new account, this vault's master password." }),
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("div", { class: "actions" },
        h("button", { type: "submit", class: "btn primary", "data-submit": "", value: "new" }, "Create sync account"),
        h("button", { type: "submit", class: "btn", value: "existing" }, "Sign in instead"))));
  const args = () => ({ server: server.value, email: email.value, password: pw.input.value });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const existing = e.submitter?.value === "existing";
    // The permission prompt needs the click itself, so it is asked before anything waits.
    const asked = allowServer(server.value);
    asked.catch(() => {});
    busy(form, existing ? "Signing in…" : "Creating account…", async () => {
      await asked;
      if (existing) {
        const n = await send("enableSyncExisting", args());
        pw.input.value = "";
        toast(n ? `Sync is on. ${n} item(s) from this browser were added to your account.` : "Sync is on.");
      } else {
        await send("enableSyncNew", args());
        pw.input.value = "";
      }
      await refreshStatus();
      route();
    });
  });
  const open = button("Turn on sync", { "aria-expanded": "false" }, "sync");
  open.addEventListener("click", () => {
    form.hidden = !form.hidden;
    open.setAttribute("aria-expanded", String(!form.hidden));
    if (!form.hidden) server.focus();
  });
  return sect("Sync", null,
    h("div", { class: "kv spread" }, h("span", {}, h("span", { class: "dot off", "aria-hidden": "true" }), "Off. Only in this browser."), open),
    form);
}

/** Erase sits under a guard the user lifts first, then asks for the master password. */
function eraseSection() {
  const st = status();
  const erase = h("button", { type: "button", class: "btn danger", hidden: true, id: "erase-btn" }, icon("trash"), "Erase vault…");
  const guard = h("button", { type: "button", class: "guard-cover", "aria-expanded": "false", "aria-controls": "erase-btn" }, h("span", { text: "Lift guard" }));
  guard.addEventListener("click", () => {
    const open = guard.getAttribute("aria-expanded") !== "true";
    guard.setAttribute("aria-expanded", String(open));
    guard.firstChild.textContent = open ? "Lower guard" : "Lift guard";
    erase.hidden = !open;
    if (open) erase.focus();
  });
  erase.addEventListener("click", async () => {
    const pw = secretInput({ autocomplete: "current-password", required: true });
    const ok = await ask({
      title: "Erase this vault from this browser?",
      body: [h("p", { class: st.syncOn ? "" : "bad-text", text: st.syncOn
        ? "Your items stay in your sync account. This browser signs out and forgets the vault."
        : "Sync is off, so this is the only copy. Every item is deleted for good." }),
      field("Master password", pw.input, { extra: pw.wrap })],
      confirm: "Erase vault",
      danger: true,
      focus: pw.input,
      run: () => send("erase", { password: pw.input.value }),
    });
    if (!ok) return;
    toast("The vault was erased from this browser.");
    await refreshStatus();
    route();
  });
  return h("section", { class: "danger-zone", "aria-labelledby": "erase-h" },
    h("div", { class: "guard" }, guard,
      h("div", {},
        h("h2", { id: "erase-h", text: "Erase vault from this browser" }),
        h("p", { class: "help", text: st.syncOn ? "The sync account keeps your items." : "Sync is off, so no other copy exists." }),
        erase)));
}
