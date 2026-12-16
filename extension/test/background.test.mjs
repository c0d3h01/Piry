// The background service worker against a fake `chrome`, with the real core as wasm.
// Drives it the way the popup does, through runtime messages, and checks what the
// popup and the browser would see: replies, storage, alarms and the offscreen requests.
import { cpSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ext = path.resolve(import.meta.dirname, "..");
const root = path.join(ext, "build/sw");
const ID = "piry-test";
const POPUP = { id: ID, url: `chrome-extension://${ID}/src/popup.html` };
const PASSWORD = "correct horse battery staple";

function events() {
  const list = [];
  return { addListener: (f) => list.push(f), fire: (...args) => list.forEach((f) => f(...args)), list };
}

function area() {
  const m = new Map();
  return {
    m,
    async get(keys) {
      const ks = keys == null ? [...m.keys()] : [].concat(keys);
      return Object.fromEntries(ks.filter((k) => m.has(k)).map((k) => [k, structuredClone(m.get(k))]));
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) m.set(k, structuredClone(v));
    },
    async remove(keys) {
      for (const k of [].concat(keys)) m.delete(k);
    },
    async clear() {
      m.clear();
    },
  };
}

/** Just enough of the extension APIs for the worker, recording what it asks of the browser. */
const fake = {
  alarms: new Map(),
  sent: [],
  offscreenOpen: false,
  granted: new Set(),
};
globalThis.chrome = {
  storage: { local: area(), session: area() },
  alarms: {
    create: async (name, info) => void fake.alarms.set(name, info),
    clear: async (name) => fake.alarms.delete(name),
    onAlarm: events(),
  },
  idle: { onStateChanged: events() },
  runtime: {
    id: ID,
    getURL: (p) => `chrome-extension://${ID}/${p}`,
    onMessage: events(),
    sendMessage: async (m) => void fake.sent.push(m),
    getContexts: async () => (fake.offscreenOpen ? [{ contextType: "OFFSCREEN_DOCUMENT" }] : []),
  },
  offscreen: {
    createDocument: async ({ reasons }) => {
      assert.deepEqual(reasons, ["CLIPBOARD"]);
      fake.offscreenOpen = true;
    },
    closeDocument: async () => void (fake.offscreenOpen = false),
  },
  permissions: {
    contains: async ({ origins }) => origins.every((o) => fake.granted.has(o)),
    remove: async ({ origins }) => origins.forEach((o) => fake.granted.delete(o)),
  },
};
const { local, session } = chrome.storage;

before(async () => {
  // The worker as built: src next to the web build of the core, which it loads with fetch.
  rmSync(root, { recursive: true, force: true });
  mkdirSync(root, { recursive: true });
  cpSync(path.join(ext, "src"), path.join(root, "src"), { recursive: true });
  cpSync(path.join(ext, "dist/pkg"), path.join(root, "pkg"), { recursive: true });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith("file:")) {
      return new Response(readFileSync(new URL(url)), { headers: { "content-type": "application/wasm" } });
    }
    return realFetch(url, init);
  };
  await import(pathToFileURL(path.join(root, "src/background.js")));
});

after(() => rmSync(root, { recursive: true, force: true }));

/** Send a message as `sender` and wait for the reply. Resolves "ignored" if the worker does not answer. */
function message(msg, sender = POPUP) {
  return new Promise((resolve) => {
    const [listener] = chrome.runtime.onMessage.list;
    if (!listener(msg, sender, resolve)) resolve("ignored");
  });
}

async function send(type, args = {}) {
  const r = await message({ type, ...args });
  if (!r.ok) throw new Error(r.error);
  return r.value;
}

const alarmIn = (name) => fake.alarms.get(name)?.when - Date.now();

test("only the extension's own pages, and only real handlers, are answered", async () => {
  for (const type of ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf", "nope", undefined]) {
    assert.equal(await message({ type }), "ignored", String(type));
  }
  assert.equal(await message({ type: "status" }, { id: ID, url: "https://evil.example/" }), "ignored");
  assert.equal(await message({ type: "status" }, { id: "other-extension", url: "chrome-extension://other-extension/x.html" }), "ignored");
  assert.equal((await send("status")).setUp, false);
});

test("a new vault keeps its recovery key in session memory until the user confirms it", async () => {
  await send("create", { password: PASSWORD });
  let st = await send("status");
  assert.equal(st.unlocked, true);
  assert.equal(st.pendingRecovery, "create");
  assert.equal(st.canRecover, true);
  assert.equal(st.kdfMib, 64);
  const key = await send("pendingRecoveryKey");
  assert.match(key, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
  assert.equal(JSON.stringify(await local.get()).includes(key), false, "never in storage.local");

  await send("confirmRecovery");
  st = await send("status");
  assert.equal(st.pendingRecovery, null);
  assert.equal(await send("pendingRecoveryKey"), null);
});

test("auto-lock uses the chosen interval and locks when its alarm fires", async () => {
  assert.ok(Math.abs(alarmIn("autolock") - 300_000) < 2000, "core default, 5 minutes");
  await assert.rejects(send("setPrefs", { autoLockSecs: 61 }), /not one of the auto-lock choices/);
  const lockAt = await send("setPrefs", { autoLockSecs: 60 });
  assert.ok(Math.abs(alarmIn("autolock") - 60_000) < 2000);
  assert.equal((await send("status")).lockAt, lockAt);
  assert.equal((await send("status")).autoLockSecs, 60);

  fake.sent.length = 0;
  chrome.alarms.onAlarm.fire({ name: "autolock" });
  await new Promise((r) => setTimeout(r, 50));
  const st = await send("status");
  assert.equal(st.unlocked, false);
  assert.equal(st.autoLockSecs, 60, "the interval survives the lock");
  assert.equal((await session.get()).accountKey, undefined);
  assert.deepEqual(fake.sent, [{ event: "locked" }]);
  await assert.rejects(send("list"), /^Error: locked$/);
});

test("a deadline that passed while no alarm ran still locks", async () => {
  await assert.rejects(send("unlock", { password: "wrong password!!" }), /wrong password/);
  await send("unlock", { password: PASSWORD });
  assert.deepEqual(await send("list"), []);
  await session.set({ lockAt: Date.now() - 1 });
  await assert.rejects(send("list"), /^Error: locked$/);
  assert.equal((await send("status")).unlocked, false);
});

test("the screen locking locks the vault; plain idleness is left to the deadline", async () => {
  await send("unlock", { password: PASSWORD });
  chrome.idle.onStateChanged.fire("idle");
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await send("status")).unlocked, true);
  chrome.idle.onStateChanged.fire("locked");
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await send("status")).unlocked, false);
});

test("reading the live code does not keep the vault open; using it does", async () => {
  await send("unlock", { password: PASSWORD });
  const id = await send("save", { item: { type: "login", name: "GitHub", login: { username: "octo", totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } } });
  await session.set({ lockAt: Date.now() + 5000 });
  const before = (await session.get("lockAt")).lockAt;
  const code = await send("totp", { id });
  assert.match(code.code, /^\d{6}$/);
  assert.equal(code.period, 30);
  assert.equal((await session.get("lockAt")).lockAt, before);
  await send("get", { id });
  assert.ok((await session.get("lockAt")).lockAt > before + 50_000);
  assert.ok((await send("touch")) > before + 50_000);
  const reply = await message({ type: "list" });
  assert.equal(reply.lockAt, (await session.get("lockAt")).lockAt, "replies carry the deadline");
});

test("the clipboard is cleared by digest after the timeout, and on lock", async () => {
  const digest = "a".repeat(64);
  await assert.rejects(send("clipArm", { label: "Password", digest: "not a digest" }), /bad request/);
  const clip = await send("clipArm", { label: "Password", digest });
  assert.ok(Math.abs(clip.until - Date.now() - 30_000) < 2000);
  assert.ok(Math.abs(alarmIn("clipboard") - 30_000) < 2000);
  assert.deepEqual((await send("status")).clip, clip);

  fake.sent.length = 0;
  chrome.alarms.onAlarm.fire({ name: "clipboard" });
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(fake.sent, [{ target: "offscreen", type: "clearClipboard", digest }]);
  assert.equal(fake.offscreenOpen, false, "closed again");
  assert.equal((await send("status")).clip, null);

  await send("clipArm", { label: "Password", digest: "b".repeat(64) });
  fake.sent.length = 0;
  await send("lock");
  assert.deepEqual(fake.sent, [{ target: "offscreen", type: "clearClipboard", digest: "b".repeat(64) }, { event: "locked" }]);
  assert.equal(fake.alarms.has("clipboard"), false);
});

test("forgot password: the recovery key sets a new master password", async () => {
  await local.clear();
  await send("create", { password: PASSWORD });
  const key = await send("pendingRecoveryKey");
  await send("confirmRecovery");
  const id = await send("save", { item: { type: "note", name: "Kept", notes: "still here" } });
  await send("lock");

  await assert.rejects(send("recover", { recoveryKey: "AAAA-".repeat(12) + "AAAA", newPassword: "quarry tundra mantle sorrel" }), /wrong recovery key/);
  await send("recover", { recoveryKey: key, newPassword: "quarry tundra mantle sorrel" });
  assert.equal((await send("get", { id })).notes, "still here");
  await send("lock");
  await assert.rejects(send("unlock", { password: PASSWORD }), /wrong password/);
  await send("unlock", { password: "quarry tundra mantle sorrel" });

  // A synced vault resets through the server, not here.
  await local.set({ server: "https://sync.example" });
  await assert.rejects(send("recover", { recoveryKey: key, newPassword: "quarry tundra mantle sorrel" }), /turn off sync/);
  assert.equal((await send("status")).serverAllowed, false);
  await local.remove("server");
});

test("erasing needs the master password", async () => {
  await assert.rejects(send("erase", { password: PASSWORD }), /wrong password/);
  assert.equal((await send("status")).setUp, true);
  await send("erase", { password: "quarry tundra mantle sorrel" });
  const st = await send("status");
  assert.equal(st.setUp, false);
  assert.equal(st.unlocked, false);
  assert.deepEqual(await local.get(), {});
});

test("generated passwords follow the requested length and fall back to the core's defaults", async () => {
  assert.equal((await send("generate", { length: 32, symbols: false })).length, 32);
  assert.match(await send("generate", { length: 40, symbols: false }), /^[A-Za-z0-9]{40}$/);
  assert.equal((await send("generate", { length: 9999 })).length, 20);
});
