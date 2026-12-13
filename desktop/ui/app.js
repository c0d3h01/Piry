// Piry desktop UI. All data goes through Tauri commands; item values are only ever
// set with textContent / value, never innerHTML, so vault content cannot inject markup.
"use strict";

const invoke = window.__TAURI__.core.invoke;
const app = document.getElementById("app");
// Item types, their fields and the shared defaults come from the core (`schema` command).
let schema;
const kindOf = (type) => schema.kinds.find((k) => k.kind === type);
const fieldOf = (type, key) => kindOf(type)?.fields.find((f) => f.key === key);

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v);
  }
  el.append(...children.filter((c) => c != null));
  return el;
}

// window.confirm is not available in every webview, so destructive buttons ask on a second click.
function confirmButton(label, ask, action) {
  const b = h("button", { class: "ghost" }, label);
  b.addEventListener("click", () => {
    if (b.textContent === ask) return action();
    b.textContent = ask;
    setTimeout(() => (b.textContent = label), 3000);
  });
  return b;
}

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2000);
}

async function call(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (e) {
    // Rust locks the vault on its own deadline; show the lock screen when it has.
    if (String(e) === "locked") route();
    else toast(String(e));
    throw e;
  }
}

// True while a value Piry copied may still be on the clipboard.
let copied = false;
let clipTimer;
function clearClipboard() {
  clearTimeout(clipTimer);
  copied = false;
  return navigator.clipboard.writeText("").catch(() => {});
}

async function copy(label, value) {
  const secs = schema.defaults.clipboard_clear_secs;
  await navigator.clipboard.writeText(value);
  copied = true;
  toast(`${label} copied (clears in ${secs} s)`);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(async () => {
    // Leave something the user copied since then alone, but clear the clipboard when
    // it cannot be read: a secret left there is worse than an emptied clipboard.
    const now = await navigator.clipboard.readText().catch(() => null);
    if (now === null || now === value) await clearClipboard();
    else copied = false;
  }, secs * 1000);
}

// On lock, drop everything the unlocked session held: the TOTP timer (its closure holds
// the secret), the selected item, the list, and a value Piry put on the clipboard.
function forgetSession() {
  clearInterval(totpTimer);
  totpTimer = undefined;
  selected = null;
  window.__refresh = null;
  if (copied) clearClipboard();
}

// Rust owns the auto-lock deadline and locks even if this timer never fires. The timer
// only brings up the lock screen on time; activity is reported to Rust every 10 s at most.
let autoLockMs;
let idleTimer;
let lastTouch = 0;
function resetIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(async () => {
    await invoke("lock");
    route();
  }, autoLockMs);
  if (Date.now() - lastTouch > 10_000) {
    lastTouch = Date.now();
    invoke("touch").catch(() => {});
  }
}
async function route() {
  const s = await invoke("status");
  autoLockMs = s.autoLockSecs * 1000;
  if (!s.unlocked) forgetSession();
  if (s.damaged) return damagedView(s);
  if (!s.setUp) return welcomeView();
  if (!s.unlocked) return lockedView(s);
  resetIdle();
  return vaultView(s);
}

// Piry never writes over files it cannot read, so the user decides what happens to them.
function damagedView(s) {
  app.replaceChildren(h("div", { class: "center" },
    h("h2", { text: "Piry cannot open this vault" }),
    h("p", { text: s.damaged === "unsupported" ? "It was saved by a newer version of Piry. Update Piry to open it." : "The vault file is damaged or incomplete." }),
    h("p", { text: `Nothing in ${s.dataDir} has been changed. Restore the files from a backup, or move them elsewhere to start a new vault.` })));
}

// First run: the vault lives on this computer. Sync is optional and can be turned on later.
function welcomeView() {
  const pw = h("input", { placeholder: "Master password (12+ characters)", type: "password" });
  const pw2 = h("input", { placeholder: "Repeat master password", type: "password" });
  const create = async () => {
    if (pw.value !== pw2.value) return toast("Passwords do not match");
    const rk = await call("create", { password: pw.value });
    pw.value = pw2.value = "";
    recoveryView(rk);
  };
  app.replaceChildren(
    h("div", { class: "center" },
      h("h1", { text: "Piry" }),
      h("p", { text: "Your vault is stored encrypted on this computer. No account is needed. You can turn on sync later in Settings." }),
      pw, pw2,
      h("button", { onclick: create }, "Create vault"),
      h("button", { class: "ghost", onclick: () => syncForm(app, { firstRun: true }) }, "I already use Piry sync")),
  );
}

function recoveryView(key, note) {
  app.replaceChildren(
    h("div", { class: "center" },
      h("h2", { text: "Save your recovery key" }),
      h("p", { text: note || "It is the only way back in if you forget your master password. Write it down and keep it offline. It will not be shown again." }),
      h("pre", { class: "recovery", text: key }),
      h("button", { onclick: route }, "I saved it")),
  );
}

function lockedView(s) {
  const pw = h("input", { placeholder: "Master password", type: "password", autofocus: "" });
  const unlock = async () => {
    await call("unlock", { password: pw.value });
    pw.value = "";
    route();
  };
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  app.replaceChildren(h("div", { class: "center" },
    h("h2", { text: "Piry is locked" }),
    h("p", { text: s.syncOn ? `Synced as ${s.email}` : "Local vault" }),
    pw, h("button", { onclick: unlock }, "Unlock"),
    s.canRecover && !s.syncOn ? h("button", { class: "ghost", onclick: recoverView }, "Forgot password?") : null));
  pw.focus();
}

function recoverView() {
  const rk = h("input", { placeholder: "Recovery key" });
  const pw = h("input", { placeholder: "New master password (12+ characters)", type: "password" });
  const pw2 = h("input", { placeholder: "Repeat new master password", type: "password" });
  const go = async () => {
    if (pw.value !== pw2.value) return toast("Passwords do not match");
    await call("recover", { recoveryKey: rk.value, newPassword: pw.value });
    rk.value = pw.value = pw2.value = "";
    toast("Master password changed");
    route();
  };
  app.replaceChildren(h("div", { class: "center" },
    h("h2", { text: "Reset master password" }), rk, pw, pw2,
    h("button", { onclick: go }, "Reset"),
    h("button", { class: "ghost", onclick: route }, "Back")));
}

/** Turn on sync: create a sync account for this vault, or sign in to an existing one. */
function syncForm(pane, { firstRun = false } = {}) {
  clearInterval(totpTimer);
  const server = h("input", { placeholder: "Server URL (https://…)", type: "url" });
  const email = h("input", { placeholder: "Email", type: "email" });
  const pw = h("input", { placeholder: firstRun ? "Master password" : "Your current master password", type: "password" });
  const args = () => ({ server: server.value, email: email.value, password: pw.value });
  const signIn = async () => {
    const n = await call("enable_sync_existing", args());
    pw.value = "";
    toast(n ? `Sync on. ${n} local item(s) added to your account.` : "Sync on");
    await route();
  };
  const create = async () => {
    const rk = await call("enable_sync_new", args());
    pw.value = "";
    recoveryView(rk, "Sync is on. This new recovery key replaces the old one, which no longer works. Write it down and keep it offline. It will not be shown again.");
  };
  pane.replaceChildren(
    h("div", { class: firstRun ? "center" : "" },
      h("h2", { text: firstRun ? "Sign in to Piry sync" : "Turn on sync" }),
      h("p", { text: firstRun
        ? "Your vault is downloaded and kept on this computer, and stays in sync with your other devices."
        : "Sync keeps this vault on your other devices. The server only ever stores encrypted data. Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on." }),
      server, email, pw,
      h("div", { class: "row" },
        h("button", { onclick: signIn }, "Sign in to existing account"),
        firstRun ? null : h("button", { class: "ghost", onclick: create }, "Create sync account")),
      firstRun ? h("button", { class: "ghost", onclick: route }, "Back") : null),
  );
}

function settingsView(pane, s) {
  clearInterval(totpTimer);
  const erasePw = h("input", { type: "password", placeholder: "Master password" });
  pane.replaceChildren(
    h("h2", { text: "Settings" }),
    h("h3", { text: "Sync" }),
    s.syncOn
      ? h("div", {}, h("p", { text: `On. Signed in as ${s.email} on ${s.server}.` }),
        confirmButton("Turn off sync", "Stop syncing this computer?", async () => { await call("disable_sync"); route(); }))
      : h("div", {}, h("p", { text: "Off. Your vault is only on this computer." }),
        h("button", { onclick: () => syncForm(pane) }, "Turn on sync…")),
    h("h3", { text: "This computer" }),
    h("div", { class: "row" }, erasePw,
      confirmButton("Erase vault from this computer", s.syncOn ? "Erase local copy?" : "Erase forever? No copy exists elsewhere", async () => { await call("erase", { password: erasePw.value }); erasePw.value = ""; route(); })),
  );
}

let selected = null;

async function vaultView(status) {
  const search = h("input", { placeholder: "Search", type: "search" });
  const list = h("ul", { role: "listbox" });
  const detail = h("section", { class: "detail" });
  const kind = h("select", {}, ...schema.kinds.map((k) => h("option", { value: k.kind }, k.label)));
  let items = await call("list");
  const render = () => {
    const q = search.value.toLowerCase();
    list.replaceChildren(
      ...items
        .filter((i) => !q || i.name.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q))
        .map((i) =>
          h("li", { role: "option", "aria-selected": String(i.id === selected), onclick: () => { selected = i.id; render(); showItem(detail, i.id); } },
            (i.favorite ? "★ " : "") + i.name, h("small", { text: [kindOf(i.kind)?.label, i.subtitle].filter(Boolean).join(" · ") }))),
    );
  };
  search.addEventListener("input", render);
  const refresh = async () => { items = await call("list"); render(); };
  const doSync = async () => {
    if (!status.syncOn) return;
    const warnings = await call("sync");
    if (warnings.length) toast(`Warning: ${warnings.length} item(s) went back in time on the server`);
    await refresh();
  };
  app.replaceChildren(
    h("aside", { class: "side" },
      h("header", {}, search, status.syncOn ? h("button", { class: "ghost", onclick: doSync, title: "Sync" }, "⟳") : null,
        h("button", { class: "ghost", title: "Lock", onclick: async () => { await invoke("lock"); route(); } }, "🔒")),
      list,
      h("footer", { class: "row pad" }, kind, h("button", { onclick: () => editItem(detail, null, kind.value, refresh) }, "New"),
        h("button", { class: "ghost", onclick: () => transferView(detail, refresh, status.syncOn) }, "Import / Backup"),
        h("button", { class: "ghost", onclick: () => settingsView(detail, status) }, "Settings"))),
    detail,
  );
  window.__refresh = refresh;
  render();
  doSync().catch(() => {});
}

function valueRow(label, value, secret) {
  const v = h("span", { class: "v", text: secret ? "••••••••" : value });
  let shown = !secret;
  return h("div", { class: "row" }, h("label", { text: label.replace(/_/g, " ") }), v,
    secret ? h("button", { class: "ghost", onclick: () => { shown = !shown; v.textContent = shown ? value : "••••••••"; } }, "Show") : null,
    h("button", { class: "ghost", onclick: () => copy(label, value) }, "Copy"));
}

let totpTimer;
async function showItem(pane, id) {
  clearInterval(totpTimer);
  const it = await call("get", { id });
  const sub = it[it.type] || {};
  const rows = [];
  for (const [k, v] of Object.entries(sub)) {
    const f = fieldOf(it.type, k);
    const label = f?.label ?? k;
    if (f?.input === "totp" && v) {
      const row = h("div", { class: "row" });
      const tick = async () => {
        let c = null;
        try {
          c = await invoke("totp", { uri: v });
        } catch (e) {
          if (String(e) === "locked") return route();
        }
        row.replaceChildren(...(c ? valueRow(`code (${c.remaining}s)`, c.code, false).childNodes : [h("span", { class: "err", text: "invalid TOTP secret" })]));
      };
      tick();
      totpTimer = setInterval(tick, 1000);
      rows.push(row);
    } else if (Array.isArray(v)) v.forEach((x) => rows.push(valueRow(label, x, false)));
    else rows.push(valueRow(label, String(v), Boolean(f?.secret)));
  }
  (it.fields || []).forEach((f) => rows.push(valueRow(f.name, f.value, f.hidden)));
  if (it.notes) rows.push(valueRow("notes", it.notes, it.type === "note"));
  pane.replaceChildren(
    h("h2", { text: it.name }),
    ...rows,
    h("div", { class: "row" },
      h("button", { onclick: () => editItem(pane, id, it.type, window.__refresh, it) }, "Edit"),
      confirmButton("Delete", "Really delete?", async () => { await call("delete", { id }); pane.replaceChildren(); window.__refresh(); })),
  );
}

function editItem(pane, id, type, refresh, original = { type, name: "" }) {
  clearInterval(totpTimer);
  const sub = original[type] || {};
  const name = h("input", { value: original.name || "" });
  const notes = h("textarea", { rows: "4" });
  notes.value = original.notes || "";
  const { fields } = kindOf(type);
  const { password_length: length, password_symbols: symbols } = schema.defaults;
  const inputs = fields.map((f) => {
    const list = f.input === "list";
    const input = list ? h("textarea", { rows: "2" }) : h("input", { type: f.secret ? "password" : "text" });
    input.value = list ? (sub[f.key] || []).join("\n") : sub[f.key] || "";
    return input;
  });
  const rows = fields.map((f, i) => {
    const input = inputs[i];
    const gen = f.input === "generated" ? h("button", { class: "ghost", onclick: async () => { input.value = await invoke("generate", { length, symbols }); input.type = "text"; } }, "Generate") : null;
    return h("div", { class: "row" }, h("label", { text: f.label }), input, gen);
  });
  const save = async () => {
    // Start from the original so fields this form does not show survive.
    const item = structuredClone(original);
    item.type = type;
    item.name = name.value || "Untitled";
    item.notes = notes.value;
    if (fields.length) {
      const s = { ...(item[type] || {}) };
      fields.forEach((f, i) => (s[f.key] = f.input === "list" ? inputs[i].value.split("\n").map((x) => x.trim()).filter(Boolean) : inputs[i].value));
      item[type] = s;
    }
    const newId = await call("save", { id, item });
    selected = newId;
    await refresh();
    showItem(pane, newId);
  };
  pane.replaceChildren(
    h("h2", { text: id ? "Edit" : `New ${kindOf(type).label}` }),
    h("div", { class: "row" }, h("label", { text: "name" }), name),
    ...rows,
    h("div", { class: "row" }, h("label", { text: "notes" }), notes),
    h("div", { class: "row" }, h("button", { onclick: save }, "Save")),
  );
}

function transferView(pane, refresh, syncOn) {
  clearInterval(totpTimer);
  const format = h("select", {},
    ...[["bitwarden_json", "Bitwarden (.json, unencrypted)"], ["chrome_csv", "Chrome (.csv)"], ["firefox_csv", "Firefox (.csv)"], ["onepassword_csv", "1Password (.csv)"], ["lastpass_csv", "LastPass (.csv)"]]
      .map(([v, l]) => h("option", { value: v }, l)));
  const file = h("input", { type: "file", accept: ".csv,.json" });
  const backupPw = h("input", { type: "password", placeholder: "Backup password (12+ characters)" });
  const restoreFile = h("input", { type: "file", accept: ".json" });
  const restorePw = h("input", { type: "password", placeholder: "Backup password" });
  const masterPw = h("input", { type: "password", placeholder: "Master password" });
  const read = async (input) => {
    if (!input.files[0]) throw new Error(toast("Choose a file first"));
    return input.files[0].text();
  };
  const after = async (n, what) => { toast(`${what} ${n} item(s)`); await refresh(); if (syncOn) invoke("sync").catch(() => {}); };
  pane.replaceChildren(
    h("h2", { text: "Import" }),
    h("div", { class: "row" }, format, file),
    h("div", { class: "row" }, h("button", { onclick: async () => after(await call("import_items", { format: format.value, data: await read(file) }), "Imported") }, "Import")),
    h("p", { text: "Delete the export file from the other manager afterwards: it holds your passwords in plain text." }),
    h("h2", { text: "Encrypted backup" }),
    h("div", { class: "row" }, backupPw),
    h("div", { class: "row" },
      h("button", { onclick: async () => toast(`Saved ${await call("export_to_downloads", { kind: "backup", password: backupPw.value })}`) }, "Save to Downloads"),
      syncOn ? h("button", { class: "ghost", onclick: async () => toast(`Uploaded ${await call("upload_backup", { password: backupPw.value })}`) }, "Upload to server") : null),
    h("h2", { text: "Restore backup" }),
    h("div", { class: "row" }, restoreFile, restorePw),
    h("div", { class: "row" }, h("button", { onclick: async () => after(await call("restore_backup", { data: await read(restoreFile), password: restorePw.value }), "Restored") }, "Restore")),
    h("h2", { text: "Plaintext export" }),
    h("p", { text: "Bitwarden-compatible JSON with every password readable. Only for moving to another manager." }),
    h("div", { class: "row" }, masterPw,
      confirmButton("Export plaintext to Downloads", "Unencrypted. Sure?", async () => {
        const path = await call("export_to_downloads", { kind: "bitwarden", password: masterPw.value });
        masterPw.value = "";
        toast(`Saved ${path}`);
      })),
  );
}

async function start() {
  schema = await invoke("schema");
  await route();
  ["mousemove", "keydown", "pointerdown"].forEach((e) => window.addEventListener(e, resetIdle));
}
start();
