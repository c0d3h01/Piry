// End to end: the real Rust core (as wasm) against the real Worker (wrangler dev, local D1).
// Proves the client and server agree on the wire format, auth, sync and conflicts.
import { spawn } from "node:child_process";
import { writeFileSync, rmSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { apiCall, drive } from "../src/sync.js";

const require = createRequire(import.meta.url);
const piry = require("../build/node-pkg/piry_wasm.js");
const backend = path.resolve(import.meta.dirname, "../../backend");
const PORT = 8787 + Math.floor(Math.random() * 1000);
const server = `http://127.0.0.1:${PORT}`;
let wrangler;
let persistDir;

before(async () => {
  writeFileSync(path.join(backend, ".dev.vars"), "PRELOGIN_SECRET=e2e-test-only\n");
  persistDir = path.join(backend, `.wrangler/e2e-${PORT}`);
  const run = (args) =>
    new Promise((ok, fail) => {
      const p = spawn("npx", ["wrangler", ...args], { cwd: backend, stdio: "ignore" });
      p.on("exit", (c) => (c === 0 ? ok() : fail(new Error(`wrangler ${args[0]} exited ${c}`))));
    });
  await run(["d1", "migrations", "apply", "piry", "--local", "--persist-to", persistDir]);
  wrangler = spawn("npx", ["wrangler", "dev", "--port", String(PORT), "--ip", "127.0.0.1", "--persist-to", persistDir], { cwd: backend, stdio: "ignore" });
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`${server}/health`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("wrangler dev did not start");
});

after(() => {
  wrangler?.kill();
  rmSync(path.join(backend, ".dev.vars"), { force: true });
  if (persistDir && existsSync(persistDir)) rmSync(persistDir, { recursive: true, force: true });
});

/** Turn on sync for a vault with a new account. Returns {header, email, token, recoveryKey}. */
async function signUp(client, header, email, password) {
  const flow = new piry.SignUpFlow(client, header, email, password);
  await drive(server, null, (status, body) => flow.next(client, status, body));
  return JSON.parse(flow.result());
}

/** Sign in to an existing account as a new device. */
async function signIn(email, password) {
  const flow = new piry.SignInFlow(email, password);
  await drive(server, null, (status, body) => flow.next(status, body));
  return { token: JSON.parse(flow.result()).token, client: flow.takeClient() };
}

/** One sync round. Returns the rollback warnings. */
async function sync({ client, token }) {
  const flow = new piry.SyncFlow();
  await drive(server, token, (status, body) => flow.next(client, status, body));
  return flow.warnings();
}

test("register, sync across two devices, conflict copy, wrong password", { timeout: 120_000 }, async () => {
  const email = `e2e-${Date.now()}@example.com`;
  const password = "correct horse battery staple";

  const created = piry.createLocalVault(password);
  const up = await signUp(created.takeClient(), created.header, ` ${email.toUpperCase()}`, password);
  assert.equal(up.email, email);
  assert.match(up.recoveryKey, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);

  const a = await signIn(email, password);
  const b = await signIn(email, password);

  const id = a.client.upsert(null, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-1", uris: ["https://github.com"] } }));
  assert.deepEqual(await sync(a), []);
  await sync(b);
  assert.equal(JSON.parse(b.client.get(id)).login.password, "pw-1");
  assert.equal(JSON.parse(b.client.matchingLogins("https://github.com/login")).length, 1);

  // Concurrent edits: A wins the race, B's edit becomes a conflict copy.
  a.client.upsert(id, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-a" } }));
  b.client.upsert(id, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-b" } }));
  await sync(a);
  await sync(b);
  await sync(a);
  const names = (c) => JSON.parse(c.summaries()).map((s) => s.name).sort();
  assert.deepEqual(names(a.client), ["GitHub", "GitHub (conflict)"]);
  assert.deepEqual(names(b.client), names(a.client));
  assert.equal(JSON.parse(a.client.get(id)).login.password, "pw-a");

  // The server only ever saw ciphertext.
  const raw = await apiCall(server, null, "GET", "/v1/sync?since=0");
  assert.equal(raw.status, 401);
  const pulled = (await apiCall(server, b.token, "GET", "/v1/sync?since=0")).text;
  assert.ok(!pulled.includes("pw-a") && !pulled.includes("GitHub") && !pulled.includes("octo"));

  // Wrong password fails at login, not later.
  await assert.rejects(signIn(email, "wrong password here"), /^Error: bad_credentials$/);
});

test("import, plaintext export and encrypted backup through the wasm build", { timeout: 60_000 }, () => {
  const c = piry.createLocalVault("correct horse battery staple").takeClient();
  assert.equal(c.importItems("chrome_csv", "name,url,username,password\nGH,https://github.com,octo,pw1\n"), 1);
  assert.equal(JSON.parse(c.exportBitwarden()).items[0].login.password, "pw1");
  const backup = c.createBackup("backup password 123");
  assert.ok(!backup.includes("pw1"));
  const fresh = piry.createLocalVault("correct horse battery staple").takeClient();
  assert.equal(fresh.restoreBackup(backup, "backup password 123"), 1);
  assert.throws(() => fresh.restoreBackup(backup, "wrong password 1234"), /decryption failed/);
});

test("item types, their fields and the shared defaults come from the core", () => {
  const schema = JSON.parse(piry.itemSchema());
  assert.deepEqual(schema.kinds.map((k) => k.kind), ["login", "password", "card", "identity", "note", "api_key"]);
  const apiKey = schema.kinds.find((k) => k.kind === "api_key").fields;
  assert.deepEqual(apiKey.filter((f) => f.secret).map((f) => f.key), ["key", "secret"]);
  assert.deepEqual(schema.defaults, {
    min_password_chars: 12,
    password_length: 20,
    password_symbols: true,
    auto_lock_secs: 300,
    auto_lock_choices_secs: [60, 300, 900, 1800, 3600],
    clipboard_clear_secs: 30,
  });
});

test("strength, TOTP period and a password reset with the recovery key", { timeout: 60_000 }, () => {
  const weak = JSON.parse(piry.passwordStrength("password1234"));
  assert.equal(weak.acceptable, false);
  assert.ok(weak.score < 3 && weak.warning);
  assert.equal(JSON.parse(piry.passwordStrength("quarry tundra mantle sorrel")).acceptable, true);

  // RFC 6238 SHA-1 vector at t=59, with a 30 s period.
  const code = JSON.parse(piry.totp("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", 59));
  assert.deepEqual(code, { code: "94287082", remaining: 1, period: 30 });
  assert.equal(JSON.parse(piry.totp("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=60", 0)).period, 60);

  const created = piry.createLocalVault("correct horse battery staple");
  const c = created.takeClient();
  const id = c.upsert(null, JSON.stringify({ type: "note", name: "Kept", notes: "still here" }));
  const cache = c.cache();
  assert.throws(() => piry.resetLocalPassword(created.header, "AAAA-".repeat(12) + "AAAA", "quarry tundra mantle sorrel", cache), /decryption failed/);
  assert.throws(() => piry.resetLocalPassword(created.header, created.recoveryKey, "short", cache), /password too short/);
  const reset = piry.resetLocalPassword(created.header, created.recoveryKey.toLowerCase(), "quarry tundra mantle sorrel", cache);
  assert.equal(JSON.parse(reset.takeClient().get(id)).notes, "still here");
  assert.equal(JSON.parse(piry.unlockLocal(reset.header, "quarry tundra mantle sorrel", cache).get(id)).name, "Kept");
  assert.throws(() => piry.unlockLocal(reset.header, "correct horse battery staple", cache), /decryption failed/);
});

test("local vault first, then opt-in sync: new account and merge into existing", { timeout: 120_000 }, async () => {
  const password = "correct horse battery staple";

  // A vault made with no server at all.
  const created = piry.createLocalVault(password);
  const header = created.header;
  const local = created.takeClient();
  const id = local.upsert(null, JSON.stringify({ type: "login", name: "Bank", login: { username: "me", password: "local-pw" } }));
  const reopened = piry.unlockLocal(header, password, local.cache());
  assert.equal(JSON.parse(reopened.get(id)).login.password, "local-pw");
  assert.throws(() => piry.unlockLocal(header, "wrong password here", null), /decryption failed/);

  // Turn on sync with a new account: the server accepts the local keys and the items upload.
  const email = `local-${Date.now()}@example.com`;
  const up = await signUp(reopened, header, email, password);
  assert.notEqual(up.recoveryKey, created.recoveryKey);
  await sync({ client: reopened, token: up.token });

  // A second device signs in with the same master password and sees the local item.
  const other = await signIn(email, password);
  await sync(other);
  assert.equal(JSON.parse(other.client.get(id)).login.password, "local-pw");

  // A third device made its own local vault, then signs in to that account: its items merge in.
  const third = piry.createLocalVault("another long password").takeClient();
  third.upsert(null, JSON.stringify({ type: "note", name: "Wifi", notes: "router" }));
  const joined = await signIn(email, password);
  assert.equal(joined.client.mergeLocal(third), 1);
  await sync(joined);
  await sync(other);
  assert.deepEqual(JSON.parse(other.client.summaries()).map((x) => x.name).sort(), ["Bank", "Wifi"]);
});
