// Piry background service worker: holds the unlocked vault and, when sync is on, talks
// to the server. The vault is local first (docs/decisions.md D26): sync is optional.
// Only the popup may call it (content scripts are rejected). Plaintext leaves here only
// for the one item the user asked to view, copy or fill.
import init, * as piry from "../pkg/piry_wasm.js";
import { apiCall, apiJson, sync } from "./sync.js";
import { fillForm } from "./fill.js";

const ready = init();
// Item types, their fields and the shared defaults, from the core.
const schema = ready.then(() => JSON.parse(piry.itemSchema()));
let client = null;

const local = chrome.storage.local;
// storage.session is in memory only and cleared when the browser closes. It keeps the
// account key across service worker restarts so the vault does not lock every 30 s.
const session = chrome.storage.session;

const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function prefs() {
  const p = await local.get(["header", "server", "email", "prelogin", "bundle", "token", "cache"]);
  // Installs from before local-first stored the sync login's params and bundle separately.
  if (!p.header && p.prelogin && p.bundle) {
    await ready;
    p.header = JSON.parse(piry.headerFromLogin(JSON.stringify(p.prelogin), JSON.stringify(p.bundle)));
    await local.set({ header: p.header });
    await local.remove(["prelogin", "bundle"]);
  }
  return p;
}

async function remember(c) {
  client = c;
  const key = c.accountKey();
  await session.set({ accountKey: b64(key) });
  key.fill(0);
  await touch();
}

async function touch() {
  const { defaults } = await schema;
  chrome.alarms.create("autolock", { delayInMinutes: defaults.auto_lock_secs / 60 });
}

async function lock() {
  client?.free();
  client = null;
  await session.remove("accountKey");
}

chrome.alarms.onAlarm.addListener((a) => a.name === "autolock" && lock());

async function getClient() {
  await ready;
  if (client) return client;
  const { accountKey } = await session.get("accountKey");
  if (!accountKey) return null;
  const p = await prefs();
  client = piry.openWithAccountKey(unb64(accountKey), JSON.stringify(p.header.bundle), p.cache ?? null);
  return client;
}

async function save() {
  if (client) await local.set({ cache: client.cache() });
}

async function requireClient() {
  const c = await getClient();
  if (!c) throw new Error("locked");
  await touch();
  return c;
}

async function ensureHostPermission(server) {
  const origin = new URL(server).origin + "/*";
  if (!origin.startsWith("https://")) throw new Error("server URL must start with https://");
  return chrome.permissions.contains({ origins: [origin] });
}

const handlers = {
  schema: () => schema,

  async status() {
    const p = await prefs();
    return {
      setUp: Boolean(p.header),
      unlocked: Boolean(await getClient()),
      syncOn: Boolean(p.server),
      email: p.email ?? "",
      server: p.server ?? "",
    };
  },

  /** First run: create the vault in extension storage. No account or server. */
  async create({ password }) {
    await ready;
    if ((await prefs()).header) throw new Error("a vault already exists");
    const r = piry.createLocalVault(password);
    const c = r.takeClient();
    await local.clear();
    await local.set({ header: JSON.parse(r.header), cache: c.cache() });
    await remember(c);
    return r.recoveryKey;
  },

  async unlock({ password }) {
    await ready;
    const p = await prefs();
    let c;
    try {
      c = piry.unlockLocal(JSON.stringify(p.header), password, p.cache ?? null);
    } catch {
      throw new Error("wrong password");
    }
    await remember(c);
  },

  /** Turn on sync with a new account holding this vault. Returns the new recovery key. */
  async enableSyncNew({ server, email, password }) {
    const c = await requireClient();
    const p = await prefs();
    if (p.server) throw new Error("sync is already on");
    if (!(await ensureHostPermission(server))) throw new Error("permission for this server was not granted");
    let s;
    try {
      s = JSON.parse(c.syncSignup(JSON.stringify(p.header), email, password));
    } catch (e) {
      throw new Error(String(e?.message).includes("decryption") ? "wrong master password" : e?.message);
    }
    const reg = JSON.parse(s.registration);
    await apiJson(server, null, "POST", "/v1/register", s.registration);
    const login = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email: reg.email, auth_key: reg.auth_key }));
    c.detachSync();
    await local.set({ header: JSON.parse(s.header), server: server.replace(/\/+$/, ""), email: reg.email, token: login.token });
    await save();
    return s.recoveryKey;
  },

  /** Turn on sync by signing in to an existing account (also the first-run path). Returns items copied. */
  async enableSyncExisting({ server, email, password }) {
    await ready;
    const p = await prefs();
    if (p.server) throw new Error("sync is already on");
    const old = await getClient();
    if (p.header && !old) throw new Error("locked");
    if (!(await ensureHostPermission(server))) throw new Error("permission for this server was not granted");
    const e = email.trim().toLowerCase();
    const prelogin = await apiJson(server, null, "POST", "/v1/prelogin", JSON.stringify({ email: e }));
    const keys = piry.deriveLogin(password, JSON.stringify(prelogin));
    const login = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email: e, auth_key: keys.authKey() }));
    const c = keys.open(JSON.stringify(login.bundle), null);
    keys.free();
    const copied = old ? c.mergeLocal(old) : 0;
    const header = JSON.parse(piry.headerFromLogin(JSON.stringify(prelogin), JSON.stringify(login.bundle)));
    await local.set({ header, server: server.replace(/\/+$/, ""), email: e, token: login.token });
    if (old && old !== c) old.free();
    client = null;
    await remember(c);
    await save();
    return copied;
  },

  /** Stop syncing; the vault stays in this browser. */
  async disableSync() {
    const p = await prefs();
    if (p.token) await apiCall(p.server, p.token, "POST", "/v1/logout", "{}").catch(() => {});
    await local.remove(["server", "email", "token"]);
  },

  lock,

  /** Delete the vault from this browser. */
  async erase() {
    await handlers.disableSync();
    await lock();
    await local.clear();
  },

  async sync() {
    const c = await requireClient();
    const p = await prefs();
    if (!p.server) return [];
    const warnings = await sync(c, (m, path, body) => apiCall(p.server, p.token, m, path, body));
    await save();
    return warnings;
  },

  async list() {
    return JSON.parse((await requireClient()).summaries());
  },

  async matches({ url }) {
    return JSON.parse((await requireClient()).matchingLogins(url));
  },

  async get({ id }) {
    return JSON.parse((await requireClient()).get(id));
  },

  async save({ id, item }) {
    const newId = (await requireClient()).upsert(id ?? null, JSON.stringify(item));
    await save();
    return newId;
  },

  async delete({ id }) {
    (await requireClient()).delete(id);
    await save();
  },

  async totp({ id }) {
    const it = JSON.parse((await requireClient()).get(id));
    return JSON.parse(piry.totp(it.login?.totp ?? "", Date.now() / 1000));
  },

  async generate() {
    const { defaults } = await schema;
    return piry.generatePassword(defaults.password_length, defaults.password_symbols);
  },

  /** Fill the active tab's top frame, only if the item matches the tab's URL right now. */
  async fill({ id, tabId }) {
    const c = await requireClient();
    const tab = await chrome.tabs.get(tabId);
    const login = JSON.parse(c.get(id)).login;
    if (!tab.url || !login || !login.uris?.some((u) => piry.uriMatches(u, tab.url))) throw new Error("this login does not match the page");
    const [res] = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: fillForm,
      args: [login.username ?? "", login.password ?? "", new URL(tab.url).origin],
    });
    if (!res?.result) throw new Error("no login form found");
  },
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  // Only this extension's own pages (the popup) may talk to the vault; content scripts
  // report the web page's URL and other extensions a different id.
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL(""))) return false;
  const fn = handlers[msg?.type];
  if (!fn) return false;
  fn(msg)
    .then((value) => reply({ ok: true, value }))
    .catch((e) => reply({ ok: false, error: String(e?.message ?? e) }));
  return true;
});
