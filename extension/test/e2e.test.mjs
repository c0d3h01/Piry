// End to end: the real Rust core (as wasm) against the real Worker (wrangler dev, local D1).
// Proves the client and server agree on the wire format, auth, sync and conflicts.
import { spawn } from "node:child_process";
import { writeFileSync, rmSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { apiCall, apiJson, sync } from "../src/sync.js";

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

async function login(email, password) {
  const prelogin = await apiJson(server, null, "POST", "/v1/prelogin", JSON.stringify({ email }));
  const keys = piry.deriveLogin(password, JSON.stringify(prelogin));
  const res = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email, auth_key: keys.authKey() }));
  return { client: keys.open(JSON.stringify(res.bundle), null), http: (m, p, b) => apiCall(server, res.token, m, p, b) };
}

test("register, sync across two devices, conflict copy, wrong password", { timeout: 120_000 }, async () => {
  const email = `e2e-${Date.now()}@example.com`;
  const password = "correct horse battery staple";

  const created = piry.createLocalVault(password);
  const reg = JSON.parse(created.takeClient().syncSignup(created.header, email, password));
  await apiJson(server, null, "POST", "/v1/register", reg.registration);
  assert.match(reg.recoveryKey, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);

  const a = await login(email, password);
  const b = await login(email, password);

  const id = a.client.upsert(null, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-1", uris: ["https://github.com"] } }));
  await sync(a.client, a.http);
  await sync(b.client, b.http);
  assert.equal(JSON.parse(b.client.get(id)).login.password, "pw-1");
  assert.equal(JSON.parse(b.client.matchingLogins("https://github.com/login")).length, 1);

  // Concurrent edits: A wins the race, B's edit becomes a conflict copy.
  a.client.upsert(id, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-a" } }));
  b.client.upsert(id, JSON.stringify({ type: "login", name: "GitHub", login: { username: "octo", password: "pw-b" } }));
  await sync(a.client, a.http);
  await sync(b.client, b.http);
  await sync(a.client, a.http);
  const names = (c) => JSON.parse(c.summaries()).map((s) => s.name).sort();
  assert.deepEqual(names(a.client), ["GitHub", "GitHub (conflict)"]);
  assert.deepEqual(names(b.client), names(a.client));
  assert.equal(JSON.parse(a.client.get(id)).login.password, "pw-a");

  // The server only ever saw ciphertext.
  const raw = await apiCall(server, null, "GET", "/v1/sync?since=0");
  assert.equal(raw.status, 401);
  const pulled = (await b.http("GET", "/v1/sync?since=0")).text;
  assert.ok(!pulled.includes("pw-a") && !pulled.includes("GitHub") && !pulled.includes("octo"));

  // Wrong password fails at login, not later.
  const prelogin = await apiJson(server, null, "POST", "/v1/prelogin", JSON.stringify({ email }));
  const bad = piry.deriveLogin("wrong password here", JSON.stringify(prelogin));
  await assert.rejects(apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email, auth_key: bad.authKey() })), /bad_credentials/);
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
  const s = JSON.parse(reopened.syncSignup(header, email, password));
  assert.notEqual(s.recoveryKey, created.recoveryKey);
  await apiJson(server, null, "POST", "/v1/register", s.registration);
  reopened.detachSync();
  const session = await apiJson(server, null, "POST", "/v1/login", JSON.stringify({ email, auth_key: JSON.parse(s.registration).auth_key }));
  await sync(reopened, (m, p, b) => apiCall(server, session.token, m, p, b));

  // A second device signs in with the same master password and sees the local item.
  const other = await login(email, password);
  await sync(other.client, other.http);
  assert.equal(JSON.parse(other.client.get(id)).login.password, "local-pw");

  // A third device made its own local vault, then signs in to that account: its items merge in.
  const third = piry.createLocalVault("another long password").takeClient();
  third.upsert(null, JSON.stringify({ type: "note", name: "Wifi", notes: "router" }));
  const joined = await login(email, password);
  assert.equal(joined.client.mergeLocal(third), 1);
  await sync(joined.client, joined.http);
  await sync(other.client, other.http);
  assert.deepEqual(JSON.parse(other.client.summaries()).map((x) => x.name).sort(), ["Bank", "Wifi"]);
});
