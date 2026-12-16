// Piry background service worker: holds the unlocked vault, locks it, clears the
// clipboard and, when sync is on, talks to the server. The vault is local first
// (docs/decisions.md D26): sync is optional. Only the extension's own pages may call it
// (content scripts are rejected). Plaintext leaves here only for the one item the user
// asked to view, copy or fill.
import init, * as piry from "../pkg/piry_wasm.js";
import { apiCall, drive } from "./sync.js";
import { fillForm } from "./fill.js";
import { clearIfHolds } from "./clipboard.js";

const ready = init();
// Item types, their fields and the shared defaults, from the core.
const schema = ready.then(() => JSON.parse(piry.itemSchema()));
let client = null;

// storage.local survives restarts: the header, sync settings, the encrypted item cache
// and the user's preferences. Nothing in it opens the vault (D20 covers the sync token).
const local = chrome.storage.local;
// storage.session is in memory only, cleared when the browser closes, and closed to
// content scripts. While the vault is unlocked it holds the account key (D19), the
// auto-lock deadline, a digest of what Piry put on the clipboard, and a new recovery key
// the user has not confirmed yet (D43).
const session = chrome.storage.session;
const SESSION_KEYS = ["accountKey", "lockAt", "pendingRecovery"];

const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function stored() {
  const p = await local.get(["header", "server", "email", "token", "cache", "prelogin", "bundle"]);
  // Installs from before local-first stored the sync login's params and bundle separately.
  if (!p.header && p.prelogin && p.bundle) {
    await ready;
    p.header = JSON.parse(piry.headerFromLogin(JSON.stringify(p.prelogin), JSON.stringify(p.bundle)));
    await local.set({ header: p.header });
    await local.remove(["prelogin", "bundle"]);
  }
  return p;
}

/** The user's auto-lock interval if the core offers it, the core's default otherwise (D41). */
async function autoLockSecs() {
  const [{ defaults }, { prefs }] = await Promise.all([schema, local.get("prefs")]);
  const secs = prefs?.autoLockSecs;
  return defaults.auto_lock_choices_secs.includes(secs) ? secs : defaults.auto_lock_secs;
}

/** Use of the vault: push the auto-lock deadline back by the interval. */
async function touch() {
  const lockAt = Date.now() + (await autoLockSecs()) * 1000;
  await session.set({ lockAt });
  await chrome.alarms.create("autolock", { when: lockAt });
  return lockAt;
}

async function remember(c) {
  client = c;
  const key = c.accountKey();
  await session.set({ accountKey: b64(key) });
  key.fill(0);
  await touch();
}

/** Forget the key and everything unlocked, clear Piry's value from the clipboard, tell the popup. */
async function lock() {
  const { accountKey } = await session.get("accountKey");
  const was = Boolean(client || accountKey);
  client?.free();
  client = null;
  await session.remove(SESSION_KEYS);
  await chrome.alarms.clear("autolock");
  await clearClipboard();
  if (was) chrome.runtime.sendMessage({ event: "locked" })?.catch?.(() => {});
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "autolock") lock();
  else if (a.name === "clipboard") clearClipboard();
});
// The screen locked or the computer went to sleep (D41). "idle" is left to the deadline.
chrome.idle.onStateChanged.addListener((state) => state === "locked" && lock());

/** The unlocked client, or null. Locks first if the deadline passed while no alarm ran. */
async function getClient() {
  await ready;
  const { accountKey, lockAt } = await session.get(["accountKey", "lockAt"]);
  if (!accountKey) {
    client?.free();
    client = null;
    return null;
  }
  if (!(Date.now() < lockAt)) {
    await lock();
    return null;
  }
  if (!client) {
    const p = await stored();
    client ??= piry.openWithAccountKey(unb64(accountKey), JSON.stringify(p.header.bundle), p.cache ?? null);
  }
  return client;
}

/** The unlocked client for a handler. `use: false` reads it without counting as activity. */
async function vault({ use = true } = {}) {
  const c = await getClient();
  if (!c) throw new Error("locked");
  if (use) await touch();
  return c;
}

async function save() {
  if (client) await local.set({ cache: client.cache() });
}

/** The host permission pattern for a sync server. Only https servers are accepted. */
function serverOrigins(server) {
  let url;
  try {
    url = new URL(server);
  } catch {
    throw new Error("enter a valid https:// server URL");
  }
  if (url.protocol !== "https:") throw new Error("server URL must start with https://");
  return [`${url.origin}/*`];
}

async function requireServerPermission(server) {
  if (!(await chrome.permissions.contains({ origins: serverOrigins(server) }))) {
    throw new Error("Piry has no permission to reach the sync server");
  }
}

// Clipboard clearing (D42). Runs one at a time, so a lock and the alarm cannot overlap.
const OFFSCREEN = "src/offscreen.html";
let clipboardWork = Promise.resolve();
const clearClipboard = () => (clipboardWork = clipboardWork.then(clearNow, clearNow));

async function clearNow() {
  await chrome.alarms.clear("clipboard");
  const { clip } = await session.get("clip");
  if (!clip) return;
  await session.remove("clip");
  try {
    // Firefox runs this worker as a page with a DOM; Chrome needs an offscreen document.
    if (!chrome.offscreen) return await clearIfHolds(clip.digest);
    const open = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
    if (!open.length) {
      await chrome.offscreen.createDocument({ url: OFFSCREEN, reasons: ["CLIPBOARD"], justification: "Clear a copied secret from the clipboard." });
    }
    await chrome.runtime.sendMessage({ target: "offscreen", type: "clearClipboard", digest: clip.digest });
    await chrome.offscreen.closeDocument();
  } catch {
    // Nothing to report: the popup already stopped showing the countdown.
  }
}

const handlers = {
  schema: () => schema,

  async status() {
    const p = await stored();
    const unlocked = Boolean(await getClient());
    const s = await session.get(["lockAt", "clip", "pendingRecovery"]);
    return {
      setUp: Boolean(p.header),
      unlocked,
      syncOn: Boolean(p.server),
      email: p.email ?? "",
      server: p.server ?? "",
      serverAllowed: p.server ? await chrome.permissions.contains({ origins: serverOrigins(p.server) }) : false,
      canRecover: Boolean(p.header?.wrapped_by_recovery),
      kdfMib: p.header ? Math.round(p.header.kdf.m / 1024) : 0,
      autoLockSecs: await autoLockSecs(),
      lockAt: unlocked ? s.lockAt : null,
      clip: s.clip ? { label: s.clip.label, until: s.clip.until } : null,
      pendingRecovery: unlocked ? (s.pendingRecovery?.reason ?? null) : null,
    };
  },

  /** First run: create the vault in extension storage. No account or server. */
  async create({ password }) {
    await ready;
    if ((await stored()).header) throw new Error("a vault already exists");
    const r = piry.createLocalVault(String(password));
    const c = r.takeClient();
    await local.clear();
    await local.set({ header: JSON.parse(r.header), cache: c.cache() });
    await remember(c);
    await session.set({ pendingRecovery: { key: r.recoveryKey, reason: "create" } });
    r.free();
  },

  /** The recovery key the user has not confirmed yet, so a closed popup does not lose it. */
  async pendingRecoveryKey() {
    await vault({ use: false });
    return (await session.get("pendingRecovery")).pendingRecovery?.key ?? null;
  },

  async confirmRecovery() {
    await session.remove("pendingRecovery");
  },

  async unlock({ password }) {
    await ready;
    const p = await stored();
    if (!p.header) throw new Error("no vault in this browser");
    let c;
    try {
      c = piry.unlockLocal(JSON.stringify(p.header), String(password), p.cache ?? null);
    } catch {
      throw new Error("wrong password");
    }
    await remember(c);
  },

  /** Forgotten master password: open with the recovery key and set a new password. */
  async recover({ recoveryKey, newPassword }) {
    await ready;
    const p = await stored();
    if (!p.header) throw new Error("no vault in this browser");
    if (p.server) throw new Error("turn off sync before resetting the password here");
    let r;
    try {
      r = piry.resetLocalPassword(JSON.stringify(p.header), String(recoveryKey), String(newPassword), p.cache ?? null);
    } catch (e) {
      throw new Error(/too short/.test(e?.message) ? "password too short" : "wrong recovery key");
    }
    await lock();
    await local.set({ header: JSON.parse(r.header) });
    await remember(r.takeClient());
    r.free();
  },

  async strength({ password }) {
    await ready;
    return JSON.parse(piry.passwordStrength(String(password)));
  },

  /** Activity in the popup. Returns the new deadline. */
  async touch() {
    await vault({ use: false });
    return touch();
  },

  async setPrefs({ autoLockSecs: secs }) {
    await vault({ use: false });
    const { defaults } = await schema;
    if (!defaults.auto_lock_choices_secs.includes(secs)) throw new Error("not one of the auto-lock choices");
    await local.set({ prefs: { autoLockSecs: secs } });
    return touch();
  },

  /** The popup copied a value. Keep its digest and clear it after the core's timeout. */
  async clipArm({ label, digest }) {
    if (typeof label !== "string" || typeof digest !== "string" || !/^[0-9a-f]{64}$/.test(digest)) throw new Error("bad request");
    const { defaults } = await schema;
    const clip = { label: label.slice(0, 40), digest, until: Date.now() + defaults.clipboard_clear_secs * 1000 };
    await session.set({ clip });
    await chrome.alarms.create("clipboard", { when: clip.until });
    return { label: clip.label, until: clip.until };
  },

  async clipClear() {
    await clearClipboard();
  },

  /** Turn on sync with a new account holding this vault. Leaves a new recovery key to confirm. */
  async enableSyncNew({ server, email, password }) {
    const c = await vault();
    const p = await stored();
    if (p.server) throw new Error("sync is already on");
    await requireServerPermission(server);
    let flow;
    try {
      flow = new piry.SignUpFlow(c, JSON.stringify(p.header), String(email), String(password));
    } catch (e) {
      throw new Error(String(e?.message).includes("decryption") ? "wrong master password" : e?.message);
    }
    try {
      await drive(server, null, (status, body) => flow.next(c, status, body));
      const up = JSON.parse(flow.result());
      await local.set({ header: up.header, server: server.replace(/\/+$/, ""), email: up.email, token: up.token });
      await save();
      await session.set({ pendingRecovery: { key: up.recoveryKey, reason: "sync" } });
    } finally {
      flow.free();
    }
  },

  /** Turn on sync by signing in to an existing account (also the first-run path). Returns items copied. */
  async enableSyncExisting({ server, email, password }) {
    await ready;
    const p = await stored();
    if (p.server) throw new Error("sync is already on");
    const old = await getClient();
    if (p.header && !old) throw new Error("locked");
    await requireServerPermission(server);
    const flow = new piry.SignInFlow(String(email), String(password));
    try {
      await drive(server, null, (status, body) => flow.next(status, body));
      const account = JSON.parse(flow.result());
      const c = flow.takeClient();
      const copied = old ? c.mergeLocal(old) : 0;
      await local.set({ header: account.header, server: server.replace(/\/+$/, ""), email: account.email, token: account.token });
      old?.free();
      client = null;
      await session.remove("pendingRecovery");
      await remember(c);
      await save();
      return copied;
    } finally {
      flow.free();
    }
  },

  /** Stop syncing; the vault stays in this browser. */
  async disableSync() {
    const p = await stored();
    if (p.token) await apiCall(p.server, p.token, "POST", "/v1/logout", "{}").catch(() => {});
    await local.remove(["server", "email", "token"]);
    if (p.server) await chrome.permissions.remove({ origins: serverOrigins(p.server) }).catch(() => {});
  },

  lock,

  /** Delete the vault from this browser, after checking the master password (D34). */
  async erase({ password }) {
    await vault({ use: false });
    const p = await stored();
    try {
      piry.unlockLocal(JSON.stringify(p.header), String(password), null).free();
    } catch {
      throw new Error("wrong password");
    }
    await handlers.disableSync();
    await lock();
    await local.clear();
  },

  async sync() {
    const c = await vault();
    const p = await stored();
    if (!p.server) return [];
    await requireServerPermission(p.server);
    const flow = new piry.SyncFlow();
    try {
      await drive(p.server, p.token, (status, body) => flow.next(c, status, body));
      await save();
      return flow.warnings();
    } finally {
      flow.free();
    }
  },

  async list() {
    return JSON.parse((await vault()).summaries());
  },

  async matches({ url }) {
    return JSON.parse((await vault()).matchingLogins(String(url)));
  },

  async get({ id }) {
    return JSON.parse((await vault()).get(String(id)));
  },

  async save({ id, item }) {
    const newId = (await vault()).upsert(id ?? null, JSON.stringify(item));
    await save();
    return newId;
  },

  async delete({ id }) {
    (await vault()).delete(String(id));
    await save();
  },

  /** The live code for an item. Read every second, so it does not count as activity. */
  async totp({ id }) {
    const it = JSON.parse((await vault({ use: false })).get(String(id)));
    return JSON.parse(piry.totp(it.login?.totp ?? "", Date.now() / 1000));
  },

  async generate({ length, symbols }) {
    await ready;
    const { defaults } = await schema;
    const n = Number.isInteger(length) && length >= 8 && length <= 64 ? length : defaults.password_length;
    return piry.generatePassword(n, typeof symbols === "boolean" ? symbols : defaults.password_symbols);
  },

  /** Fill the active tab's top frame, only if the item matches the tab's URL right now. */
  async fill({ id, tabId }) {
    const c = await vault();
    const tab = await chrome.tabs.get(tabId);
    const login = JSON.parse(c.get(String(id))).login;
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
  // Own properties only, so "constructor" or "__proto__" never reach a function.
  if (typeof msg?.type !== "string" || !Object.hasOwn(handlers, msg.type)) return false;
  // Every reply carries the auto-lock deadline, so the popup's countdown matches it.
  const answer = (r) => session.get("lockAt").then(({ lockAt }) => reply({ ...r, lockAt: lockAt ?? null }));
  Promise.resolve()
    .then(() => handlers[msg.type](msg))
    .then((value) => answer({ ok: true, value }))
    .catch((e) => answer({ ok: false, error: String(e?.message ?? e) }));
  return true;
});
