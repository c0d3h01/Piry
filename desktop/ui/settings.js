// The settings drawer: auto-lock, lock on blur, sync, import, backup, restore,
// plaintext export, and erasing the vault behind a guard.
import { h, icon, call, route, busy, field, secretInput, ask, toast, button, duration, sentence } from "./lib.js";
import { status, schema, applyPrefs, sync } from "./session.js";
import { recoveryKey } from "./setup.js";

const FORMATS = [
  ["bitwarden_json", "Bitwarden (.json, unencrypted)"],
  ["chrome_csv", "Chrome (.csv)"],
  ["firefox_csv", "Firefox (.csv)"],
  ["onepassword_csv", "1Password (.csv)"],
  ["lastpass_csv", "LastPass (.csv)"],
];

const short = (secs) => (secs % 3600 === 0 ? `${secs / 3600}h` : `${secs / 60}m`);

/** Open the drawer over the vault panes. `refresh` reloads the item list after imports. */
export function openSettings(main, { refresh, section } = {}) {
  if (main.querySelector(".drawer")) return;
  const opener = document.activeElement;
  const behind = [...main.children];
  const body = h("div", { class: "drawer-body" });
  const closeBtn = h("button", { type: "button", class: "btn icon", "aria-label": "Close settings" }, icon("x"));
  const drawer = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": "set-h" },
    h("header", {}, h("h2", { id: "set-h", text: "Settings" }), closeBtn), body);
  const scrim = h("div", { class: "scrim", "aria-hidden": "true" });
  const close = () => {
    drawer.remove();
    scrim.remove();
    behind.forEach((el) => (el.inert = false));
    if (opener?.isConnected) opener.focus();
  };
  closeBtn.addEventListener("click", close);
  scrim.addEventListener("click", close);
  drawer.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !e.defaultPrevented && !document.getElementById("dialog").open) {
      e.preventDefault();
      close();
    }
  });
  const ctx = { refresh, close };
  body.replaceChildren(autoLock(), alsoLock(), clipboard(), syncSection(ctx), dataSection(ctx), eraseSection(ctx));
  behind.forEach((el) => (el.inert = true));
  main.append(scrim, drawer);
  if (section === "data") body.querySelector("#data-h")?.scrollIntoView({ block: "start" });
  (section === "data" ? body.querySelector("#data-h + * select") : closeBtn)?.focus();
}

function sect(title, help, ...children) {
  const id = `${title.replace(/\W+/g, "-").toLowerCase()}-h`;
  return h("section", { class: "sect", "aria-labelledby": id },
    h("h3", { id, text: title }), help ? h("p", { class: "help", text: help }) : null, children);
}

async function savePrefs(change, group) {
  const prefs = { ...status().prefs, ...change };
  group.disabled = true;
  try {
    await call("set_prefs", { prefs });
    applyPrefs(prefs);
    return true;
  } catch (e) {
    if (e !== "locked") toast(sentence(e));
    return false;
  } finally {
    group.disabled = false;
  }
}

function autoLock() {
  const current = h("b", { text: duration(status().prefs.autoLockSecs) });
  const set = h("fieldset", { class: "seg" },
    h("legend", { class: "vh", text: "Lock after" }),
    schema().defaults.auto_lock_choices_secs.map((secs) => {
      const r = h("input", { type: "radio", name: "autolock", value: String(secs), "aria-label": duration(secs) });
      r.checked = secs === status().prefs.autoLockSecs;
      r.addEventListener("change", async () => {
        const before = status().prefs.autoLockSecs;
        if (await savePrefs({ autoLockSecs: secs }, set)) {
          current.textContent = duration(secs);
          toast(`Piry now locks after ${duration(secs)} without use.`);
        } else set.querySelector(`input[value="${before}"]`).checked = true;
      });
      return h("label", {}, r, h("span", { "aria-hidden": "true", text: short(secs) }));
    }));
  const help = h("p", { class: "help" }, "Piry locks and forgets the key when you stop using it. Currently ", current, ".");
  return h("section", { class: "sect", "aria-labelledby": "al-h" }, h("h3", { id: "al-h", text: "Lock after inactivity" }), help, set);
}

function alsoLock() {
  const sw = h("input", { type: "checkbox", role: "switch" });
  sw.checked = status().prefs.lockOnBlur;
  const set = h("fieldset", {}, h("label", { class: "sw" }, h("span", { text: "The Piry window loses focus or is minimized" }), sw));
  sw.addEventListener("change", async () => {
    if (!(await savePrefs({ lockOnBlur: sw.checked }, set))) sw.checked = !sw.checked;
  });
  return sect("Also lock when", null, set);
}

function clipboard() {
  const secs = schema().defaults.clipboard_clear_secs;
  return sect("Copied secrets", `Piry clears the clipboard ${secs} seconds after you copy a secret, and when the vault locks, if the clipboard still holds what Piry put there.`);
}

function syncSection(ctx) {
  const st = status();
  if (st.syncOn) {
    const now = h("form", { class: "inline-form" }, h("fieldset", {},
      h("div", { class: "kv" }, h("span", { class: "dot ok", "aria-hidden": "true" }),
        h("span", { class: "kv-text" }, "On. Signed in as ", h("b", { text: st.email }), " on ", h("span", { class: "mono", text: st.server }), ".")),
      h("div", { class: "actions" },
        h("button", { type: "submit", class: "btn", "data-submit": "" }, icon("sync"), "Sync now"),
        button("Turn off sync", { onclick: turnOff }))));
    now.addEventListener("submit", (e) => {
      e.preventDefault();
      busy(now, "Syncing…", async () => {
        await sync();
        await ctx.refresh();
      });
    });
    async function turnOff() {
      const ok = await ask({
        title: "Turn off sync?",
        body: [h("p", { text: "This computer signs out and keeps its copy of the vault. Your other devices and the sync account are not changed." })],
        confirm: "Turn off sync",
        run: () => call("disable_sync"),
      });
      if (!ok) return;
      toast("Sync is off.");
      ctx.close();
      route();
    }
    return sect("Sync", null, now);
  }

  const server = h("input", { class: "input", type: "url", placeholder: "https://", required: true, autocomplete: "url" });
  const email = h("input", { class: "input", type: "email", required: true, autocomplete: "username" });
  const pw = secretInput({ autocomplete: "current-password", required: true });
  const form = h("form", { class: "inline-form", hidden: true },
    h("fieldset", {},
      h("p", { class: "help", text: "Sync keeps this vault on your other devices. The server only stores encrypted data. Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on." }),
      field("Server", server), field("Email", email), field("Master password", pw.input, { extra: pw.wrap, hint: "For a new account, this vault's master password." }),
      h("p", { class: "error", "data-error": "", role: "alert" }),
      h("div", { class: "actions" },
        h("button", { type: "submit", class: "btn primary", "data-submit": "", value: "new" }, "Create sync account"),
        h("button", { type: "submit", class: "btn", value: "existing" }, "Sign in to existing account"))));
  const args = () => ({ server: server.value, email: email.value, password: pw.input.value });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const existing = e.submitter?.value === "existing";
    busy(form, existing ? "Signing in…" : "Creating account…", async () => {
      if (existing) {
        const n = await call("enable_sync_existing", args());
        pw.input.value = "";
        toast(n ? `Sync is on. ${n} item(s) from this computer were added to your account.` : "Sync is on.");
        ctx.close();
        return route();
      }
      const key = await call("enable_sync_new", args());
      pw.input.value = "";
      ctx.close();
      recoveryKey(key, { sync: true });
    });
  });
  const open = button("Turn on sync", { "aria-expanded": "false" }, "sync");
  open.addEventListener("click", () => {
    form.hidden = !form.hidden;
    open.setAttribute("aria-expanded", String(!form.hidden));
    if (!form.hidden) server.focus();
  });
  return sect("Sync", null,
    h("div", { class: "kv spread" }, h("span", {}, h("span", { class: "dot off", "aria-hidden": "true" }), "Off. This vault exists only on this computer."), open),
    form);
}

function fileInput(accept) {
  return h("input", { class: "file", type: "file", accept, required: true });
}

async function readFile(input) {
  const f = input.files[0];
  if (!f) throw "choose a file first";
  return f.text();
}

function dataSection(ctx) {
  const st = status();
  const after = async (n, what) => {
    toast(`${what} ${n} item${n === 1 ? "" : "s"}.`);
    await ctx.refresh();
    sync().then(ctx.refresh);
  };

  const format = h("select", { class: "input" }, FORMATS.map(([v, l]) => h("option", { value: v, text: l })));
  const importFile = fileInput(".csv,.json");
  const importForm = h("form", { class: "sub-form" }, h("fieldset", {},
    h("h4", { text: "Import from another manager" }),
    field("Format", format), field("Export file", importFile),
    h("p", { class: "fine", text: "Imported items are added; nothing is overwritten. Delete the export file afterwards: it holds your passwords in plain text." }),
    h("p", { class: "error", "data-error": "", role: "alert" }),
    h("div", { class: "actions" }, h("button", { type: "submit", class: "btn", "data-submit": "" }, icon("download"), "Import"))));
  importForm.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(importForm, "Importing…", async () => {
      const n = await call("import_items", { format: format.value, data: await readFile(importFile) });
      importFile.value = "";
      await after(n, "Imported");
    });
  });

  const bpw = secretInput({ autocomplete: "new-password", required: true, minlength: "12" });
  const bpw2 = secretInput({ autocomplete: "new-password", required: true });
  const backupForm = h("form", { class: "sub-form" }, h("fieldset", {},
    h("h4", { text: "Encrypted backup" }),
    h("p", { class: "fine", text: "A backup has its own password, so you can keep it apart from your master password. Without it the backup cannot be opened." }),
    field("Backup password", bpw.input, { extra: bpw.wrap, hint: "12 or more characters." }),
    field("Repeat backup password", bpw2.input, { extra: bpw2.wrap }),
    h("p", { class: "error", "data-error": "", role: "alert" }),
    h("div", { class: "actions" },
      h("button", { type: "submit", class: "btn", "data-submit": "", value: "file" }, icon("download"), "Save to Downloads"),
      st.syncOn ? h("button", { type: "submit", class: "btn", value: "upload" }, icon("upload"), "Upload to sync server") : null)));
  backupForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const upload = e.submitter?.value === "upload";
    busy(backupForm, upload ? "Uploading…" : "Encrypting…", async () => {
      if (bpw.input.value !== bpw2.input.value) throw "the backup passwords do not match";
      const password = bpw.input.value;
      const where = upload
        ? `Uploaded ${await call("upload_backup", { password })}.`
        : `Saved to ${await call("export_to_downloads", { kind: "backup", password })}.`;
      bpw.input.value = bpw2.input.value = "";
      toast(where);
    });
  });

  const restoreFile = fileInput(".json");
  const rpw = secretInput({ autocomplete: "off", required: true });
  const restoreForm = h("form", { class: "sub-form" }, h("fieldset", {},
    h("h4", { text: "Restore a backup" }),
    field("Backup file", restoreFile), field("Backup password", rpw.input, { extra: rpw.wrap }),
    h("p", { class: "fine", text: "Restored items are added next to the ones you have." }),
    h("p", { class: "error", "data-error": "", role: "alert" }),
    h("div", { class: "actions" }, h("button", { type: "submit", class: "btn", "data-submit": "" }, icon("upload"), "Restore"))));
  restoreForm.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(restoreForm, "Restoring…", async () => {
      const n = await call("restore_backup", { data: await readFile(restoreFile), password: rpw.input.value });
      rpw.input.value = "";
      restoreFile.value = "";
      await after(n, "Restored");
    });
  });

  const exportBtn = button("Export plaintext…", { onclick: exportPlain }, "warn");
  return h("section", { class: "sect", "aria-labelledby": "data-h" },
    h("h3", { id: "data-h", text: "Import and backup" }),
    importForm, backupForm, restoreForm,
    h("div", { class: "sub-form" },
      h("h4", { text: "Plaintext export" }),
      h("p", { class: "fine", text: "Bitwarden-compatible JSON with every password readable. Only for moving to another manager." }),
      h("div", { class: "actions" }, exportBtn)));
}

async function exportPlain() {
  const pw = secretInput({ autocomplete: "current-password", required: true });
  const path = await ask({
    title: "Export every password in plain text?",
    body: [h("p", { text: "The file in Downloads can be read by anyone who gets it. Delete it as soon as you have imported it elsewhere." }),
      field("Master password", pw.input, { extra: pw.wrap })],
    confirm: "Export plaintext",
    danger: true,
    focus: pw.input,
    run: async () => {
      const p = await call("export_to_downloads", { kind: "bitwarden", password: pw.input.value });
      pw.input.value = "";
      return p;
    },
  });
  if (path) toast(`Saved to ${path}.`);
}

/** Erase sits under a guard the user lifts first, then asks for the master password. */
function eraseSection(ctx) {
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
      title: "Erase this vault from this computer?",
      body: [h("p", { class: st.syncOn ? "" : "bad-text", text: st.syncOn
        ? "Your items stay in your sync account. This computer signs out and forgets the vault."
        : "Sync is off, so this is the only copy. Every item is deleted for good. Save an encrypted backup first if you may need them." }),
      field("Master password", pw.input, { extra: pw.wrap })],
      confirm: "Erase vault",
      danger: true,
      focus: pw.input,
      run: () => call("erase", { password: pw.input.value }),
    });
    if (!ok) return;
    ctx.close();
    toast("The vault was erased from this computer.");
    route();
  });
  return h("section", { class: "danger-zone", "aria-labelledby": "erase-h" },
    h("div", { class: "guard" }, guard,
      h("div", {},
        h("h3", { id: "erase-h", text: "Erase vault from this computer" }),
        h("p", { class: "help", text: st.syncOn ? "The sync account keeps your items." : "Sync is off, so no other copy exists. Save an encrypted backup first." }),
        erase)));
}
