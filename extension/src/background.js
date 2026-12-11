// Pity background service worker: holds the unlocked vault and talks to the server.
// Only the popup may call it (content scripts are rejected). Plaintext leaves here only
// for the one item the user asked to view, copy or fill.
import init, * as pity from "../pkg/pity_wasm.js";
import { apiCall, apiJson, sync } from "./sync.js";
import { fillForm } from "./fill.js";

const AUTO_LOCK_MINUTES = 5;
const ready = init();
let client = null;

const local = chrome.storage.local;
// storage.session is in memory only and cleared when the browser closes. It keeps the
// account key across service worker restarts so the vault does not lock every 30 s.
const session = chrome.storage.session;

const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function prefs() {
  return local.get(["server", "email", "prelogin", "bundle", "token", "cache"]);
}

async function remember(c) {
  client = c;
  const key = c.accountKey();
  await session.set({ accountKey: b64(key) });
  key.fill(0);
  touch();
}

function touch() {
  chrome.alarms.create("autolock", { delayInMinutes: AUTO_LOCK_MINUTES });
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
  client = pity.openWithAccountKey(unb64(accountKey), JSON.stringify(p.bundle), p.cache ?? null);
  return client;
}

async function save() {
  if (client) await local.set({ cache: client.cache() });
}

async function afterLogin(server, email, prelogin, login, c) {
  await local.set({ server: server.replace(/\/+$/, ""), email, prelogin, bundle: login.bundle, token: login.token, cache: null });
  await remember(c);
  await save();
}

async function requireClient() {
  const c = await getClient();
  if (!c) throw new Error("locked");
  touch();
  return c;
}

async function ensureHostPermission(server) {
  const origin = new URL(server).origin + "/*";
  if (!origin.startsWith("https://")) throw new Error("server URL must start with https://");
  return chrome.permissions.contains({ origins: [origin] });
}

const handlers = {
  async status() {
    const p = await prefs();
    return { setUp: Boolean(p.bundle), unlocked: Boolean(await getClient()), email: p.email ?? "", server: p.server ?? "" };
  },

  async register({ server, email, password }) {
    await ready;
    if (!(await ensureHostPermission(server))) throw new Error("permission for this server was not granted");
    const r = pity.register(email, password);
    const reg = JSON.parse(r.registration);
    await apiJson(server, null, "POST", "/v1/register", r.registration);
    const login = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email: reg.email, auth_key: reg.auth_key }));
    await afterLogin(server, reg.email, { kdf: reg.kdf, salt: reg.salt }, login, r.takeClient());
    return r.recoveryKey;
  },

  async login({ server, email, password }) {
    await ready;
    if (!(await ensureHostPermission(server))) throw new Error("permission for this server was not granted");
    const e = email.trim().toLowerCase();
    const prelogin = await apiJson(server, null, "POST", "/v1/prelogin", JSON.stringify({ email: e }));
    const keys = pity.deriveLogin(password, JSON.stringify(prelogin));
    const login = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email: e, auth_key: keys.authKey() }));
    await afterLogin(server, e, prelogin, login, keys.open(JSON.stringify(login.bundle), null));
    keys.free();
  },

  async unlock({ password }) {
    await ready;
    const p = await prefs();
    const keys = pity.deriveLogin(password, JSON.stringify(p.prelogin));
    try {
      await remember(keys.open(JSON.stringify(p.bundle), p.cache ?? null));
    } catch {
      throw new Error("wrong password");
    } finally {
      keys.free();
    }
  },

  lock,

  async logout() {
    const p = await prefs();
    if (p.token) await apiCall(p.server, p.token, "POST", "/v1/logout", "{}").catch(() => {});
    await lock();
    await local.clear();
  },

  async sync() {
    const c = await requireClient();
    const p = await prefs();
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
    return JSON.parse(pity.totp(it.login?.totp ?? "", Date.now() / 1000));
  },

  async generate() {
    await ready;
    return pity.generatePassword(20, true);
  },

  /** Fill the active tab's top frame, only if the item matches the tab's URL right now. */
  async fill({ id, tabId }) {
    const c = await requireClient();
    const tab = await chrome.tabs.get(tabId);
    const login = JSON.parse(c.get(id)).login;
    if (!tab.url || !login || !login.uris?.some((u) => pity.uriMatches(u, tab.url))) throw new Error("this login does not match the page");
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
