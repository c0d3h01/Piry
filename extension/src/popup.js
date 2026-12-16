// Popup UI. Renders with textContent only; all vault work happens in the background worker.
import { digest } from "./clipboard.js";
const app = document.getElementById("app");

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

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2200);
}

async function send(type, args = {}) {
  const r = await chrome.runtime.sendMessage({ type, ...args });
  if (!r?.ok) {
    toast(r?.error ?? "error");
    throw new Error(r?.error);
  }
  return r.value;
}

async function copy(label, value) {
  await navigator.clipboard.writeText(value);
  toast(`${label} copied`);
  await send("clipArm", { label, digest: await digest(value) });
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

// Item types, their fields and the shared defaults, from the core.
let schema;

async function route() {
  schema ??= await send("schema");
  const s = await send("status");
  if (!s.setUp) return setupView();
  if (!s.unlocked) return lockedView(s);
  if (s.pendingRecovery) return recoveryView(await send("pendingRecoveryKey"), s.pendingRecovery === "sync" ? "Sync is on. This new recovery key replaces the old one. Keep it offline. It will not be shown again." : null);
  return mainView(s);
}

function recoveryView(key, note) {
  app.replaceChildren(h("h2", { text: "Save your recovery key" }),
    h("p", { text: note ?? "The only way back in if you forget your master password. Keep it offline. It will not be shown again." }),
    h("pre", { text: key }), h("button", { onclick: () => send("confirmRecovery").then(route) }, "I saved it"));
}

// First run: the vault lives in this browser. Sync is optional.
function setupView() {
  const pw = h("input", { placeholder: "Master password (12+ characters)", type: "password" });
  const pw2 = h("input", { placeholder: "Repeat master password", type: "password" });
  const create = async () => {
    if (pw.value !== pw2.value) return toast("Passwords do not match");
    await send("create", { password: pw.value });
    pw.value = pw2.value = "";
    route();
  };
  app.replaceChildren(h("h2", { text: "Piry" }),
    h("small", { text: "Your vault is stored encrypted in this browser. No account is needed. You can turn on sync later." }),
    pw, pw2, h("button", { onclick: create }, "Create vault"),
    h("button", { class: "ghost", onclick: () => syncView(true) }, "I already use Piry sync"));
}

/** Turn on sync. Host permission must be requested from a user gesture, so the popup asks first. */
function syncView(firstRun) {
  const server = h("input", { placeholder: "Server URL (https://…)", type: "url" });
  const email = h("input", { placeholder: "Email", type: "email" });
  const pw = h("input", { placeholder: firstRun ? "Master password" : "Current master password", type: "password" });
  const go = (type) => async () => {
    let origin;
    try {
      origin = new URL(server.value).origin;
    } catch {
      return toast("Enter a valid https:// server URL");
    }
    if (!origin.startsWith("https://")) return toast("Server URL must start with https://");
    if (!(await chrome.permissions.request({ origins: [origin + "/*"] }))) return toast("Permission needed to reach the server");
    const r = await send(type, { server: server.value, email: email.value, password: pw.value });
    pw.value = "";
    if (type === "enableSyncNew") return route();
    toast(r ? `Sync on. ${r} local item(s) added.` : "Sync on");
    route();
  };
  app.replaceChildren(h("button", { class: "ghost", onclick: route }, "← Back"),
    h("h2", { text: firstRun ? "Sign in to Piry sync" : "Turn on sync" }),
    firstRun ? null : h("small", { text: "Signing in to an existing account adds this vault's items to it, and that account's master password is used from then on." }),
    server, email, pw,
    h("button", { onclick: go("enableSyncExisting") }, "Sign in to existing account"),
    firstRun ? null : h("button", { class: "ghost", onclick: go("enableSyncNew") }, "Create sync account"));
}

function settingsView(s) {
  let armed = false;
  const pw = h("input", { placeholder: "Master password", type: "password", hidden: "" });
  const erase = h("button", { class: "ghost" }, "Erase vault from this browser");
  erase.addEventListener("click", async () => {
    if (!armed) {
      armed = true;
      erase.textContent = s.syncOn ? "Erase local copy?" : "Erase forever? No other copy exists";
      pw.hidden = false;
      return pw.focus();
    }
    await send("erase", { password: pw.value });
    route();
  });
  app.replaceChildren(h("button", { class: "ghost", onclick: route }, "← Back"),
    h("h2", { text: "Settings" }),
    h("h3", { text: "Sync" }),
    s.syncOn ? h("small", { text: `On. Signed in as ${s.email}.` }) : h("small", { text: "Off. Your vault is only in this browser." }),
    s.syncOn
      ? h("button", { class: "ghost", onclick: async () => { await send("disableSync"); toast("Sync off"); route(); } }, "Turn off sync")
      : h("button", { onclick: () => syncView(false) }, "Turn on sync"),
    h("h3", { text: "This browser" }), pw, erase);
}

function lockedView(s) {
  const pw = h("input", { placeholder: "Master password", type: "password" });
  const unlock = async () => {
    await send("unlock", { password: pw.value });
    pw.value = "";
    route();
  };
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  app.replaceChildren(h("h2", { text: "Piry is locked" }), h("small", { text: s.syncOn ? `Synced as ${s.email}` : "Local vault" }), pw, h("button", { onclick: unlock }, "Unlock"));
  pw.focus();
}

function row(item, tab) {
  return h("li", {},
    h("span", { class: "name", onclick: () => detailView(item.id, tab) }, item.name, h("small", { text: item.subtitle })),
    item.kind === "login" && tab ? h("button", { onclick: async () => { await send("fill", { id: item.id, tabId: tab.id }); window.close(); } }, "Fill") : null);
}

async function mainView(status) {
  status ??= await send("status");
  const tab = await activeTab();
  const matches = tab?.url ? await send("matches", { url: tab.url }) : [];
  let all = await send("list");
  const search = h("input", { placeholder: "Search vault", type: "search" });
  const list = h("ul");
  const render = () => {
    const q = search.value.toLowerCase();
    list.replaceChildren(...all.filter((i) => !q || i.name.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q)).map((i) => row(i, tab)));
  };
  search.addEventListener("input", render);
  app.replaceChildren(
    h("div", { class: "bar" }, search,
      status.syncOn ? h("button", { class: "ghost", title: "Sync", onclick: async () => { const w = await send("sync"); if (w.length) toast("Warning: server sent older versions of some items"); all = await send("list"); render(); } }, "⟳") : null,
      h("button", { class: "ghost", title: "Lock", onclick: async () => { await send("lock"); route(); } }, "Lock"),
      h("button", { class: "ghost", title: "Settings", onclick: () => settingsView(status) }, "⚙")),
    h("h3", { text: "This site" }),
    matches.length ? h("ul", {}, ...matches.map((i) => row(i, tab))) : h("small", { text: "No saved logins for this site." }),
    h("h3", { text: "All items" }), list,
    h("button", { class: "ghost", onclick: () => newLoginView(tab, status) }, "New login"));
  render();
  search.focus();
}

async function detailView(id, tab) {
  const it = await send("get", { id });
  const sub = it[it.type] ?? {};
  const fields = schema.kinds.find((k) => k.kind === it.type)?.fields ?? [];
  const rows = [];
  const line = (label, value, secret = false) =>
    rows.push(h("li", {}, h("span", { class: "name" }, label.replace(/_/g, " "), h("small", { text: secret ? "••••••••" : value })),
      h("button", { class: "ghost", onclick: () => copy(label, value) }, "Copy")));
  for (const [k, v] of Object.entries(sub)) {
    const f = fields.find((x) => x.key === k);
    if (f?.input === "totp" && v) {
      const c = await send("totp", { id }).catch(() => null);
      if (c) line(`code (${c.remaining}s)`, c.code);
    } else if (Array.isArray(v)) v.forEach((x) => line(f?.label ?? k, x));
    else line(f?.label ?? k, String(v), f?.secret);
  }
  if (it.notes) line("notes", it.notes);
  app.replaceChildren(h("button", { class: "ghost", onclick: () => mainView() }, "← Back"), h("h2", { text: it.name }), h("ul", {}, ...rows));
}

function newLoginView(tab, status) {
  const name = h("input", { placeholder: "Name" });
  const user = h("input", { placeholder: "Username" });
  const pw = h("input", { placeholder: "Password", type: "password" });
  const uri = h("input", { placeholder: "Website", value: tab?.url?.startsWith("http") ? new URL(tab.url).origin : "" });
  name.value = tab?.url?.startsWith("http") ? new URL(tab.url).hostname : "";
  app.replaceChildren(
    h("button", { class: "ghost", onclick: () => mainView() }, "← Back"), name, user, pw, uri,
    h("button", { class: "ghost", onclick: async () => { pw.value = await send("generate"); pw.type = "text"; } }, "Generate password"),
    h("button", { onclick: async () => {
      await send("save", { item: { type: "login", name: name.value || "Untitled", login: { username: user.value, password: pw.value, uris: uri.value ? [uri.value] : [] } } });
      if (status.syncOn) send("sync").catch(() => {});
      mainView();
    } }, "Save"));
}

route();
