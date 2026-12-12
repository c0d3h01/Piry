// Pity desktop UI. All data goes through Tauri commands; item values are only ever
// set with textContent / value, never innerHTML, so vault content cannot inject markup.
"use strict";

const invoke = window.__TAURI__.core.invoke;
const app = document.getElementById("app");
const AUTO_LOCK_MS = 5 * 60 * 1000;
const FIELDS = {
  login: ["username", "password", "uris", "totp"],
  password: ["secret"],
  card: ["cardholder", "number", "brand", "exp_month", "exp_year", "code"],
  identity: ["title", "first_name", "last_name", "email", "phone", "address", "city", "postal_code", "country"],
  api_key: ["key", "secret", "endpoint"],
  note: [],
};
const SECRET = new Set(["password", "secret", "number", "code", "totp"]);
const KIND_LABEL = { login: "Login", password: "Password", card: "Card", identity: "Identity", note: "Secure note", api_key: "API key" };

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
    toast(String(e));
    throw e;
  }
}

async function copy(label, value) {
  await navigator.clipboard.writeText(value);
  toast(`${label} copied (clears in 30 s)`);
  setTimeout(async () => {
    // Only clear if the clipboard still holds our value.
    try {
      if ((await navigator.clipboard.readText()) === value) await navigator.clipboard.writeText("");
    } catch {}
  }, 30_000);
}

let idleTimer;
function resetIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(async () => {
    await invoke("lock");
    route();
  }, AUTO_LOCK_MS);
}
["mousemove", "keydown"].forEach((e) => window.addEventListener(e, resetIdle));

async function route() {
  const s = await invoke("status");
  if (!s.setUp) return setupView();
  if (!s.unlocked) return lockedView(s.email);
  resetIdle();
  return vaultView();
}

function setupView() {
  const server = h("input", { placeholder: "Server URL (https://…)", type: "url" });
  const email = h("input", { placeholder: "Email", type: "email" });
  const pw = h("input", { placeholder: "Master password (12+ characters)", type: "password" });
  const go = (cmd) => async () => {
    const r = await call(cmd, { server: server.value, email: email.value, password: pw.value });
    pw.value = "";
    if (cmd === "register") return recoveryView(r);
    route();
  };
  app.replaceChildren(
    h("div", { class: "center" },
      h("h1", { text: "Pity" }), server, email, pw,
      h("button", { onclick: go("login") }, "Log in"),
      h("button", { class: "ghost", onclick: go("register") }, "Create account")),
  );
}

function recoveryView(key) {
  app.replaceChildren(
    h("div", { class: "center" },
      h("h2", { text: "Save your recovery key" }),
      h("p", { text: "It is the only way back in if you forget your master password. Write it down and keep it offline. It will not be shown again." }),
      h("pre", { class: "recovery", text: key }),
      h("button", { onclick: route }, "I saved it")),
  );
}

function lockedView(email) {
  const pw = h("input", { placeholder: "Master password", type: "password", autofocus: "" });
  const unlock = async () => {
    await call("unlock", { password: pw.value });
    pw.value = "";
    route();
  };
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  app.replaceChildren(h("div", { class: "center" }, h("h2", { text: "Pity is locked" }), h("p", { text: email }), pw, h("button", { onclick: unlock }, "Unlock")));
  pw.focus();
}

let selected = null;

async function vaultView() {
  const search = h("input", { placeholder: "Search", type: "search" });
  const list = h("ul", { role: "listbox" });
  const detail = h("section", { class: "detail" });
  const kind = h("select", {}, ...Object.entries(KIND_LABEL).map(([k, v]) => h("option", { value: k }, v)));
  let items = await call("list");
  const render = () => {
    const q = search.value.toLowerCase();
    list.replaceChildren(
      ...items
        .filter((i) => !q || i.name.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q))
        .map((i) =>
          h("li", { role: "option", "aria-selected": String(i.id === selected), onclick: () => { selected = i.id; render(); showItem(detail, i.id); } },
            (i.favorite ? "★ " : "") + i.name, h("small", { text: [KIND_LABEL[i.kind], i.subtitle].filter(Boolean).join(" · ") }))),
    );
  };
  search.addEventListener("input", render);
  const refresh = async () => { items = await call("list"); render(); };
  const doSync = async () => {
    const warnings = await call("sync");
    if (warnings.length) toast(`Warning: ${warnings.length} item(s) went back in time on the server`);
    await refresh();
  };
  app.replaceChildren(
    h("aside", { class: "side" },
      h("header", {}, search, h("button", { class: "ghost", onclick: doSync, title: "Sync" }, "⟳"),
        h("button", { class: "ghost", title: "Lock", onclick: async () => { await invoke("lock"); route(); } }, "🔒")),
      list,
      h("footer", { class: "row pad" }, kind, h("button", { onclick: () => editItem(detail, null, kind.value, refresh) }, "New"),
        h("button", { class: "ghost", onclick: () => transferView(detail, refresh) }, "Import / Backup"),
        confirmButton("Log out", "Erase local data?", async () => { await invoke("logout"); route(); }))),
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
    if (k === "totp" && v) {
      const row = h("div", { class: "row" });
      const tick = async () => {
        const c = await invoke("totp", { uri: v }).catch(() => null);
        row.replaceChildren(...(c ? valueRow(`code (${c.remaining}s)`, c.code, false).childNodes : [h("span", { class: "err", text: "invalid TOTP secret" })]));
      };
      tick();
      totpTimer = setInterval(tick, 1000);
      rows.push(row);
    } else if (Array.isArray(v)) v.forEach((x) => rows.push(valueRow(k, x, false)));
    else rows.push(valueRow(k, String(v), SECRET.has(k)));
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
  const inputs = {};
  const rows = FIELDS[type].map((f) => {
    const val = f === "uris" ? (sub.uris || []).join("\n") : sub[f] || "";
    const input = f === "uris" ? h("textarea", { rows: "2" }) : h("input", { type: SECRET.has(f) ? "password" : "text" });
    input.value = val;
    inputs[f] = input;
    const gen = f === "password" || f === "secret" ? h("button", { class: "ghost", onclick: async () => { input.value = await invoke("generate", { length: 20, symbols: true }); input.type = "text"; } }, "Generate") : null;
    return h("div", { class: "row" }, h("label", { text: f === "uris" ? "websites" : f.replace(/_/g, " ") }), input, gen);
  });
  const save = async () => {
    // Start from the original so fields this form does not show survive.
    const item = structuredClone(original);
    item.type = type;
    item.name = name.value || "Untitled";
    item.notes = notes.value;
    if (FIELDS[type].length) {
      const s = { ...(item[type] || {}) };
      for (const [f, input] of Object.entries(inputs)) s[f] = f === "uris" ? input.value.split("\n").map((x) => x.trim()).filter(Boolean) : input.value;
      item[type] = s;
    }
    const newId = await call("save", { id, item });
    selected = newId;
    await refresh();
    showItem(pane, newId);
  };
  pane.replaceChildren(
    h("h2", { text: id ? "Edit" : `New ${KIND_LABEL[type]}` }),
    h("div", { class: "row" }, h("label", { text: "name" }), name),
    ...rows,
    h("div", { class: "row" }, h("label", { text: "notes" }), notes),
    h("div", { class: "row" }, h("button", { onclick: save }, "Save")),
  );
}

function transferView(pane, refresh) {
  clearInterval(totpTimer);
  const format = h("select", {},
    ...[["bitwarden_json", "Bitwarden (.json, unencrypted)"], ["chrome_csv", "Chrome (.csv)"], ["firefox_csv", "Firefox (.csv)"], ["onepassword_csv", "1Password (.csv)"], ["lastpass_csv", "LastPass (.csv)"]]
      .map(([v, l]) => h("option", { value: v }, l)));
  const file = h("input", { type: "file", accept: ".csv,.json" });
  const backupPw = h("input", { type: "password", placeholder: "Backup password (12+ characters)" });
  const restoreFile = h("input", { type: "file", accept: ".json" });
  const restorePw = h("input", { type: "password", placeholder: "Backup password" });
  const read = async (input) => {
    if (!input.files[0]) throw new Error(toast("Choose a file first"));
    return input.files[0].text();
  };
  const after = async (n, what) => { toast(`${what} ${n} item(s)`); await refresh(); invoke("sync").catch(() => {}); };
  pane.replaceChildren(
    h("h2", { text: "Import" }),
    h("div", { class: "row" }, format, file),
    h("div", { class: "row" }, h("button", { onclick: async () => after(await call("import_items", { format: format.value, data: await read(file) }), "Imported") }, "Import")),
    h("p", { text: "Delete the export file from the other manager afterwards: it holds your passwords in plain text." }),
    h("h2", { text: "Encrypted backup" }),
    h("div", { class: "row" }, backupPw),
    h("div", { class: "row" },
      h("button", { onclick: async () => toast(`Saved ${await call("export_to_downloads", { kind: "backup", password: backupPw.value })}`) }, "Save to Downloads"),
      h("button", { class: "ghost", onclick: async () => toast(`Uploaded ${await call("upload_backup", { password: backupPw.value })}`) }, "Upload to server")),
    h("h2", { text: "Restore backup" }),
    h("div", { class: "row" }, restoreFile, restorePw),
    h("div", { class: "row" }, h("button", { onclick: async () => after(await call("restore_backup", { data: await read(restoreFile), password: restorePw.value }), "Restored") }, "Restore")),
    h("h2", { text: "Plaintext export" }),
    h("p", { text: "Bitwarden-compatible JSON with every password readable. Only for moving to another manager." }),
    confirmButton("Export plaintext to Downloads", "Unencrypted. Sure?", async () => toast(`Saved ${await call("export_to_downloads", { kind: "bitwarden" })}`)),
  );
}

route();
