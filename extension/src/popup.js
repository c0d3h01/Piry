// Popup UI. Renders with textContent only; all vault work happens in the background worker.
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
  // shortcut: the popup closes on blur, so this clear only runs if it stays open 30 s; a background clipboard clear needs an offscreen document.
  setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30_000);
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function route() {
  const s = await send("status");
  if (!s.setUp) return setupView();
  if (!s.unlocked) return lockedView(s.email);
  return mainView();
}

function setupView() {
  const server = h("input", { placeholder: "Server URL (https://…)", type: "url" });
  const email = h("input", { placeholder: "Email", type: "email" });
  const pw = h("input", { placeholder: "Master password (12+ characters)", type: "password" });
  const go = (type) => async () => {
    // Host permission must be requested from a user gesture, so the popup asks before the worker connects.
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
    if (type === "register") {
      return app.replaceChildren(h("h2", { text: "Save your recovery key" }),
        h("p", { text: "The only way back in if you forget your master password. Keep it offline. It will not be shown again." }),
        h("pre", { text: r }), h("button", { onclick: route }, "I saved it"));
    }
    route();
  };
  app.replaceChildren(h("h2", { text: "Piry" }), server, email, pw,
    h("button", { onclick: go("login") }, "Log in"), h("button", { class: "ghost", onclick: go("register") }, "Create account"));
}

function lockedView(email) {
  const pw = h("input", { placeholder: "Master password", type: "password" });
  const unlock = async () => {
    await send("unlock", { password: pw.value });
    pw.value = "";
    route();
  };
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  app.replaceChildren(h("h2", { text: "Piry is locked" }), h("small", { text: email }), pw, h("button", { onclick: unlock }, "Unlock"));
  pw.focus();
}

function row(item, tab) {
  return h("li", {},
    h("span", { class: "name", onclick: () => detailView(item.id, tab) }, item.name, h("small", { text: item.subtitle })),
    item.kind === "login" && tab ? h("button", { onclick: async () => { await send("fill", { id: item.id, tabId: tab.id }); window.close(); } }, "Fill") : null);
}

async function mainView() {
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
      h("button", { class: "ghost", title: "Sync", onclick: async () => { const w = await send("sync"); if (w.length) toast("Warning: server sent older versions of some items"); all = await send("list"); render(); } }, "⟳"),
      h("button", { class: "ghost", title: "Lock", onclick: async () => { await send("lock"); route(); } }, "Lock")),
    h("h3", { text: "This site" }),
    matches.length ? h("ul", {}, ...matches.map((i) => row(i, tab))) : h("small", { text: "No saved logins for this site." }),
    h("h3", { text: "All items" }), list,
    h("button", { class: "ghost", onclick: () => newLoginView(tab) }, "New login"));
  render();
  search.focus();
}

async function detailView(id, tab) {
  const it = await send("get", { id });
  const sub = it[it.type] ?? {};
  const rows = [];
  const line = (label, value) =>
    rows.push(h("li", {}, h("span", { class: "name" }, label.replace(/_/g, " "), h("small", { text: ["password", "secret", "number", "code"].includes(label) ? "••••••••" : value })),
      h("button", { class: "ghost", onclick: () => copy(label, value) }, "Copy")));
  for (const [k, v] of Object.entries(sub)) {
    if (k === "totp" && v) {
      const c = await send("totp", { id }).catch(() => null);
      if (c) line(`code (${c.remaining}s)`, c.code);
    } else if (Array.isArray(v)) v.forEach((x) => line(k, x));
    else line(k, String(v));
  }
  if (it.notes) line("notes", it.notes);
  app.replaceChildren(h("button", { class: "ghost", onclick: mainView }, "← Back"), h("h2", { text: it.name }), h("ul", {}, ...rows));
}

function newLoginView(tab) {
  const name = h("input", { placeholder: "Name" });
  const user = h("input", { placeholder: "Username" });
  const pw = h("input", { placeholder: "Password", type: "password" });
  const uri = h("input", { placeholder: "Website", value: tab?.url?.startsWith("http") ? new URL(tab.url).origin : "" });
  name.value = tab?.url?.startsWith("http") ? new URL(tab.url).hostname : "";
  app.replaceChildren(
    h("button", { class: "ghost", onclick: mainView }, "← Back"), name, user, pw, uri,
    h("button", { class: "ghost", onclick: async () => { pw.value = await send("generate"); pw.type = "text"; } }, "Generate password"),
    h("button", { onclick: async () => {
      await send("save", { item: { type: "login", name: name.value || "Untitled", login: { username: user.value, password: pw.value, uris: uri.value ? [uri.value] : [] } } });
      send("sync").catch(() => {});
      mainView();
    } }, "Save"));
}

route();
