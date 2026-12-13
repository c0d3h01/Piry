import { createScheduledController } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index";

// The server treats all key material as opaque bytes, so random bytes of the right size stand in for it.
const rand = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const KDF = { m: 65536, t: 3, p: 4 };

async function call(method: string, path: string, body?: unknown, token?: string, extra: Record<string, string> = {}) {
  const headers: Record<string, string> = { ...extra };
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await exports.default.fetch(`https://api.test${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body),
  });
  const text = await res.text();
  let data: any = text;
  try {
    data = JSON.parse(text);
  } catch {}
  return { status: res.status, data };
}

async function newAccount(email: string) {
  const authKey = rand(32);
  const recoveryAuth = rand(32);
  const reg = {
    email,
    kdf: KDF,
    salt: rand(16),
    auth_key: authKey,
    recovery_auth: recoveryAuth,
    wrapped_by_password: rand(73),
    wrapped_by_recovery: rand(73),
    public_key: rand(32),
    wrapped_private_key: rand(73),
  };
  expect((await call("POST", "/v1/register", reg)).status).toBe(201);
  const login = await call("POST", "/v1/login", { email, auth_key: authKey });
  expect(login.status).toBe(200);
  return { ...reg, token: login.data.token as string, id: login.data.account_id as string };
}

const nowSecs = () => Math.floor(Date.now() / 1000);
const count = (codes: number[]) => codes.reduce<Record<number, number>>((acc, c) => ({ ...acc, [c]: (acc[c] ?? 0) + 1 }), {});
const statuses = async (reqs: Promise<{ status: number }>[]) => count((await Promise.all(reqs)).map((r) => r.status));
const ip = (addr: string) => ({ "cf-connecting-ip": addr });

/** A body that hands out `total` bytes on demand and records how many the server pulled. */
function pulledBody(total: number, chunk = 64 << 10) {
  let sent = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent >= total) return c.close();
      const n = Math.min(chunk, total - sent);
      sent += n;
      c.enqueue(new Uint8Array(n).fill(65));
    },
  });
  return { stream, sent: () => sent };
}

const hexId = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
const itemBody = (base_rev: number, share_id: string | null = null) => ({ base_rev, share_id, wrapped_key: rand(73), ciphertext: rand(200) });

describe("accounts", () => {
  it("prelogin returns the real salt, and a stable fake salt for unknown emails", async () => {
    const a = await newAccount("alice@example.com");
    const real = await call("POST", "/v1/prelogin", { email: "Alice@Example.com " });
    expect(real.data).toEqual({ kdf: KDF, salt: a.salt });
    const fake1 = await call("POST", "/v1/prelogin", { email: "nobody@example.com" });
    const fake2 = await call("POST", "/v1/prelogin", { email: "nobody@example.com" });
    expect(fake1.data).toEqual(fake2.data);
    expect(fake1.data.kdf).toEqual(KDF);
    expect(atob(fake1.data.salt).length).toBe(16);
  });

  it("rejects duplicate email, weak KDF and malformed keys", async () => {
    const a = await newAccount("dup@example.com");
    const { token: _t, id: _i, ...reg } = a;
    expect((await call("POST", "/v1/register", reg)).data.error).toBe("email_taken");
    const weak = await call("POST", "/v1/register", { ...reg, email: "w@example.com", kdf: { m: 1024, t: 1, p: 1 } });
    expect(weak.data).toEqual({ error: "invalid_field", field: "kdf" });
    const bad = await call("POST", "/v1/register", { ...reg, email: "b@example.com", public_key: rand(31) });
    expect(bad.data).toEqual({ error: "invalid_field", field: "public_key" });
  });

  it("caps registrations per IP", async () => {
    const reg = (i: number) =>
      exports.default.fetch("https://api.test/v1/register", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.9", "content-type": "application/json" },
        body: JSON.stringify({ email: `ip${i}@example.com`, kdf: KDF, salt: rand(16), auth_key: rand(32), recovery_auth: rand(32),
          wrapped_by_password: rand(73), wrapped_by_recovery: rand(73), public_key: rand(32), wrapped_private_key: rand(73) }),
      });
    for (let i = 0; i < 10; i++) expect((await reg(i)).status).toBe(201);
    expect((await reg(10)).status).toBe(429);
  });

  it("rejects wrong credentials and rate limits", async () => {
    await newAccount("rl@example.com");
    for (let i = 0; i < 10; i++) {
      expect((await call("POST", "/v1/login", { email: "rl@example.com", auth_key: rand(32) })).status).toBe(401);
    }
    expect((await call("POST", "/v1/login", { email: "rl@example.com", auth_key: rand(32) })).status).toBe(429);
    // Unknown emails get the same 401, not a 404.
    expect((await call("POST", "/v1/login", { email: "ghost@example.com", auth_key: rand(32) })).data.error).toBe("bad_credentials");
  });

  it("requires auth and ends sessions on logout", async () => {
    const a = await newAccount("lo@example.com");
    expect((await call("GET", "/v1/sync")).status).toBe(401);
    expect((await call("GET", "/v1/sync", undefined, a.token)).status).toBe(200);
    await call("POST", "/v1/logout", {}, a.token);
    expect((await call("GET", "/v1/sync", undefined, a.token)).status).toBe(401);
  });

  it("password change needs the current password and revokes other sessions", async () => {
    const a = await newAccount("pw@example.com");
    const other = (await call("POST", "/v1/login", { email: a.email, auth_key: a.auth_key })).data.token;
    const change = { kdf: KDF, salt: rand(16), auth_key: rand(32), wrapped_by_password: rand(73) };
    expect((await call("POST", "/v1/password", { ...change, current_auth_key: rand(32) }, a.token)).status).toBe(401);
    expect((await call("POST", "/v1/password", { ...change, current_auth_key: a.auth_key }, a.token)).status).toBe(200);
    expect((await call("GET", "/v1/sync", undefined, other)).status).toBe(401);
    expect((await call("GET", "/v1/sync", undefined, a.token)).status).toBe(200);
    expect((await call("POST", "/v1/login", { email: a.email, auth_key: change.auth_key })).status).toBe(200);
  });

  it("recovery token can only set a new password", async () => {
    const a = await newAccount("rec@example.com");
    expect((await call("POST", "/v1/recover", { email: a.email, recovery_auth: rand(32) })).status).toBe(401);
    const rec = await call("POST", "/v1/recover", { email: a.email, recovery_auth: a.recovery_auth });
    expect(rec.data.wrapped_by_recovery).toBe(a.wrapped_by_recovery);
    expect(rec.data.bundle.wrapped_private_key).toBe(a.wrapped_private_key);
    const t = rec.data.recovery_token;
    expect((await call("GET", "/v1/sync", undefined, t)).status).toBe(403);
    const change = { kdf: KDF, salt: rand(16), auth_key: rand(32), wrapped_by_password: rand(73) };
    expect((await call("POST", "/v1/password", change, t)).status).toBe(200);
    // Recovery token and old sessions are gone; the new password works.
    expect((await call("POST", "/v1/password", change, t)).status).toBe(401);
    expect((await call("GET", "/v1/sync", undefined, a.token)).status).toBe(401);
    expect((await call("POST", "/v1/login", { email: a.email, auth_key: change.auth_key })).status).toBe(200);
  });

  it("parallel wrong logins never get past the cap", async () => {
    const a = await newAccount("par@example.com");
    const tries = Array.from({ length: 25 }, () => call("POST", "/v1/login", { email: a.email, auth_key: rand(32) }));
    expect(await statuses(tries)).toEqual({ 401: 10, 429: 15 });
  });

  it("failures from one IP do not lock the owner out from another", async () => {
    const a = await newAccount("lockout@example.com");
    const attacker = ip("198.51.100.1");
    for (let i = 0; i < 10; i++) expect((await call("POST", "/v1/login", { email: a.email, auth_key: rand(32) }, undefined, attacker)).status).toBe(401);
    expect((await call("POST", "/v1/login", { email: a.email, auth_key: rand(32) }, undefined, attacker)).status).toBe(429);
    expect((await call("POST", "/v1/login", { email: a.email, auth_key: a.auth_key }, undefined, ip("198.51.100.2"))).status).toBe(200);
  });

  it("caps credential attempts per IP across emails", async () => {
    const spray = Array.from({ length: 101 }, (_, i) =>
      call("POST", i % 2 ? "/v1/login" : "/v1/recover", { email: `spray${i}@example.com`, auth_key: rand(32), recovery_auth: rand(32) }, undefined, ip("198.51.100.3")),
    );
    expect(await statuses(spray)).toEqual({ 401: 100, 429: 1 });
  });

  it("parallel wrong recovery attempts never get past the cap", async () => {
    const a = await newAccount("rec-par@example.com");
    const tries = Array.from({ length: 12 }, () => call("POST", "/v1/recover", { email: a.email, recovery_auth: rand(32) }));
    expect(await statuses(tries)).toEqual({ 401: 10, 429: 2 });
  });

  it("parallel registrations from one IP never get past the cap", async () => {
    const regs = Array.from({ length: 12 }, (_, i) =>
      call("POST", "/v1/register", { email: `preg${i}@example.com`, kdf: KDF, salt: rand(16), auth_key: rand(32), recovery_auth: rand(32),
        wrapped_by_password: rand(73), wrapped_by_recovery: rand(73), public_key: rand(32), wrapped_private_key: rand(73) }, undefined, ip("203.0.113.10")),
    );
    expect(await statuses(regs)).toEqual({ 201: 10, 429: 2 });
  });

  it("limits password-change attempts per account", async () => {
    const a = await newAccount("pw-rl@example.com");
    const change = { kdf: KDF, salt: rand(16), auth_key: rand(32), wrapped_by_password: rand(73) };
    const wrong = Array.from({ length: 10 }, () => call("POST", "/v1/password", { ...change, current_auth_key: rand(32) }, a.token));
    expect(await statuses(wrong)).toEqual({ 401: 10 });
    expect((await call("POST", "/v1/password", { ...change, current_auth_key: a.auth_key }, a.token)).status).toBe(429);
  });

  it("refuses an expired token", async () => {
    const a = await newAccount("expired@example.com");
    expect((await call("GET", "/v1/sync", undefined, a.token)).status).toBe(200);
    await env.DB.prepare("UPDATE sessions SET expires_at = ? WHERE account_id = ?").bind(nowSecs() - 1, a.id).run();
    expect((await call("GET", "/v1/sync", undefined, a.token)).data).toEqual({ error: "unauthenticated" });
  });

  it("the scheduled cleanup drops expired sessions and finished rate-limit windows", async () => {
    const stale = await newAccount("cron-stale@example.com");
    const live = await newAccount("cron-live@example.com");
    await env.DB.prepare("UPDATE sessions SET expires_at = ? WHERE account_id = ?").bind(nowSecs() - 1, stale.id).run();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO login_attempts (key, window_start, count) VALUES ('cron:old', ?, 3)").bind(nowSecs() - 16 * 60),
      env.DB.prepare("INSERT INTO login_attempts (key, window_start, count) VALUES ('cron:new', ?, 3)").bind(nowSecs()),
    ]);
    await worker.scheduled(createScheduledController({ cron: "23 * * * *" }), env);
    const sessions = await env.DB.prepare("SELECT account_id FROM sessions WHERE account_id IN (?, ?)").bind(stale.id, live.id).all();
    expect(sessions.results).toEqual([{ account_id: live.id }]);
    const attempts = await env.DB.prepare("SELECT key FROM login_attempts WHERE key LIKE 'cron:%'").all();
    expect(attempts.results).toEqual([{ key: "cron:new" }]);
    expect((await call("GET", "/v1/sync", undefined, live.token)).status).toBe(200);
  });

  it("without the prelogin secret, prelogin fails the same way for every email", async () => {
    await newAccount("nosecret@example.com");
    const noSecret = { ...env, PRELOGIN_SECRET: undefined };
    const pre = async (email: string) => {
      const res = await worker.fetch(new Request("https://api.test/v1/prelogin", { method: "POST", body: JSON.stringify({ email }) }), noSecret);
      return { status: res.status, data: await res.json() };
    };
    const known = await pre("nosecret@example.com");
    expect(known).toEqual({ status: 500, data: { error: "server_misconfigured" } });
    expect(await pre("nobody-nosecret@example.com")).toEqual(known);
  });
});

describe("items and sync", () => {
  it("push, pull, conflict and delete", async () => {
    const a = await newAccount("sync@example.com");
    const id = hexId();
    const first = itemBody(0);
    const put = await call("PUT", `/v1/items/${id}`, first, a.token);
    expect(put.status).toBe(200);
    const rev1 = put.data.rev;

    const pull = await call("GET", "/v1/sync?since=0", undefined, a.token);
    expect(pull.data.items).toEqual([{ id, share_id: null, rev: rev1, deleted: false, wrapped_key: first.wrapped_key, ciphertext: first.ciphertext }]);
    expect(pull.data.cursor).toBeGreaterThanOrEqual(rev1);

    // Nothing new since the cursor.
    expect((await call("GET", `/v1/sync?since=${pull.data.cursor}`, undefined, a.token)).data.items).toEqual([]);

    const second = itemBody(rev1);
    const rev2 = (await call("PUT", `/v1/items/${id}`, second, a.token)).data.rev;
    expect(rev2).toBeGreaterThan(rev1);

    // A stale writer gets 409 with the current version.
    const stale = await call("PUT", `/v1/items/${id}`, itemBody(rev1), a.token);
    expect(stale.status).toBe(409);
    expect(stale.data.current.ciphertext).toBe(second.ciphertext);
    // Creating an id that exists is a conflict too.
    expect((await call("PUT", `/v1/items/${id}`, itemBody(0), a.token)).status).toBe(409);

    const del = await call("DELETE", `/v1/items/${id}`, { base_rev: rev2 }, a.token);
    expect(del.status).toBe(200);
    const after = await call("GET", `/v1/sync?since=${rev2}`, undefined, a.token);
    expect(after.data.items).toEqual([{ id, share_id: null, rev: del.data.rev, deleted: true, wrapped_key: null, ciphertext: null }]);
  });

  it("never exposes or lets others overwrite an item", async () => {
    const a = await newAccount("own@example.com");
    const b = await newAccount("thief@example.com");
    const id = hexId();
    const rev = (await call("PUT", `/v1/items/${id}`, itemBody(0), a.token)).data.rev;
    const steal = await call("PUT", `/v1/items/${id}`, itemBody(0), b.token);
    expect(steal).toEqual({ status: 404, data: { error: "not_found" } });
    expect((await call("PUT", `/v1/items/${id}`, itemBody(rev), b.token)).status).toBe(404);
    expect((await call("DELETE", `/v1/items/${id}`, { base_rev: rev }, b.token)).status).toBe(404);
    expect((await call("GET", "/v1/sync?since=0", undefined, b.token)).data.items).toEqual([]);
  });

  it("validates ids and caps body size", async () => {
    const a = await newAccount("val@example.com");
    expect((await call("PUT", "/v1/items/x", itemBody(0), a.token)).status).toBe(400);
    const huge = { ...itemBody(0), ciphertext: "A".repeat(2 << 20) };
    expect((await call("PUT", `/v1/items/${hexId()}`, huge, a.token)).status).toBe(413);
  });

  it("a stale delete gets 409 with the current item", async () => {
    const a = await newAccount("stale-del@example.com");
    const id = hexId();
    const rev1 = (await call("PUT", `/v1/items/${id}`, itemBody(0), a.token)).data.rev;
    const second = itemBody(rev1);
    const rev2 = (await call("PUT", `/v1/items/${id}`, second, a.token)).data.rev;
    const del = await call("DELETE", `/v1/items/${id}`, { base_rev: rev1 }, a.token);
    expect(del.status).toBe(409);
    expect(del.data.current).toEqual({ id, share_id: null, rev: rev2, deleted: false, wrapped_key: second.wrapped_key, ciphertext: second.ciphertext });
  });

  it("a create race never hands the loser the winner's item", async () => {
    const a = await newAccount("race-a@example.com");
    const m = await newAccount("race-m@example.com");
    for (let i = 0; i < 5; i++) {
      const id = hexId();
      const results = await Promise.all([call("PUT", `/v1/items/${id}`, itemBody(0), a.token), call("PUT", `/v1/items/${id}`, itemBody(0), m.token)]);
      const loser = results.find((r) => r.status !== 200);
      expect(results.filter((r) => r.status === 200)).toHaveLength(1);
      expect(loser).toEqual({ status: 404, data: { error: "not_found" } });
    }
  });

  it("each writer is told the rev of its own write", async () => {
    const a = await newAccount("rev-race@example.com");
    const id = hexId();
    const rev0 = (await call("PUT", `/v1/items/${id}`, itemBody(0), a.token)).data.rev;
    const cursor = (await call("GET", "/v1/sync?since=0", undefined, a.token)).data.cursor;
    // The second writer guesses the first one's rev, so both can succeed back to back.
    const first = itemBody(rev0);
    const second = itemBody(cursor + 1);
    const [x, y] = await Promise.all([call("PUT", `/v1/items/${id}`, first, a.token), call("PUT", `/v1/items/${id}`, second, a.token)]);
    expect(x.status).toBe(200);
    const item = (await call("GET", "/v1/sync?since=0", undefined, a.token)).data.items.find((i: any) => i.id === id);
    if (y.status === 200) {
      expect(x.data.rev).toBeLessThan(y.data.rev);
      expect(item).toMatchObject({ rev: y.data.rev, ciphertext: second.ciphertext });
    } else {
      expect(item).toMatchObject({ rev: x.data.rev, ciphertext: first.ciphertext });
    }
  });

  it("stops reading a streamed body once it passes the cap", async () => {
    const a = await newAccount("stream@example.com");
    const body = pulledBody(32 << 20);
    const res = await exports.default.fetch(`https://api.test/v1/items/${hexId()}`, { method: "PUT", headers: { authorization: `Bearer ${a.token}` }, body: body.stream });
    expect(res.status).toBe(413);
    expect(body.sent()).toBeLessThan(4 << 20);
  });
});

describe("sharing", () => {
  it("members see shared items; readers cannot write; removal hides the share", async () => {
    const alice = await newAccount("s-alice@example.com");
    const bob = await newAccount("s-bob@example.com");
    const carol = await newAccount("s-carol@example.com");

    const key = await call("POST", "/v1/users/key", { email: "S-Bob@example.com" }, alice.token);
    expect(key.data).toEqual({ account_id: bob.id, public_key: bob.public_key });

    const shareId = hexId();
    const created = await call(
      "POST",
      "/v1/shares",
      {
        id: shareId,
        members: [
          { account_id: alice.id, sealed_key: rand(80), role: "owner" },
          { account_id: bob.id, sealed_key: rand(80), role: "write" },
          { account_id: carol.id, sealed_key: rand(80), role: "read" },
        ],
      },
      alice.token,
    );
    expect(created.status).toBe(201);

    // Writes after Bob's cursor reach him through the share.
    const bobCursor = (await call("GET", "/v1/sync?since=0", undefined, bob.token)).data.cursor;
    const itemId = hexId();
    const rev = (await call("PUT", `/v1/items/${itemId}`, itemBody(0, shareId), alice.token)).data.rev;

    const bobSync = await call("GET", `/v1/sync?since=${bobCursor}`, undefined, bob.token);
    expect(bobSync.data.items.map((i: any) => i.id)).toEqual([itemId]);
    expect(bobSync.data.shares).toHaveLength(1);
    expect(bobSync.data.shares[0].members.map((m: any) => m.email).sort()).toEqual(["s-alice@example.com", "s-bob@example.com", "s-carol@example.com"]);

    // Bob (write) can edit; Carol (read) cannot.
    const rev2 = (await call("PUT", `/v1/items/${itemId}`, itemBody(rev, shareId), bob.token)).data.rev;
    expect(rev2).toBeGreaterThan(rev);
    expect((await call("PUT", `/v1/items/${itemId}`, itemBody(rev2, shareId), carol.token)).status).toBe(404);
    expect((await call("PUT", `/v1/items/${hexId()}`, itemBody(0, shareId), carol.token)).status).toBe(403);

    // Moving out of a share is refused.
    expect((await call("PUT", `/v1/items/${itemId}`, itemBody(rev2, null), alice.token)).data.error).toBe("move_out_of_share_unsupported");

    // Only the owner manages members; owner cannot be removed.
    expect((await call("DELETE", `/v1/shares/${shareId}/members/${carol.id}`, undefined, bob.token)).status).toBe(404);
    expect((await call("DELETE", `/v1/shares/${shareId}/members/${alice.id}`, undefined, alice.token)).status).toBe(400);
    expect((await call("DELETE", `/v1/shares/${shareId}/members/${bob.id}`, undefined, alice.token)).status).toBe(200);
    const gone = await call("GET", "/v1/sync?since=0", undefined, bob.token);
    expect(gone.data.shares).toEqual([]);
    expect(gone.data.items).toEqual([]);

    // Re-adding Bob makes all share items visible again even with a recent cursor.
    const cursorNow = gone.data.cursor;
    expect((await call("PUT", `/v1/shares/${shareId}/members/${bob.id}`, { role: "read", sealed_key: rand(80) }, alice.token)).status).toBe(200);
    const back = await call("GET", `/v1/sync?since=${cursorNow}`, undefined, bob.token);
    expect(back.data.items.map((i: any) => i.id)).toEqual([itemId]);
  });

  it("rejects shares without the caller as sole owner", async () => {
    const a = await newAccount("so-a@example.com");
    const b = await newAccount("so-b@example.com");
    const bad = await call("POST", "/v1/shares", { id: hexId(), members: [{ account_id: b.id, sealed_key: rand(80), role: "owner" }] }, a.token);
    expect(bad.status).toBe(400);
  });

  it("key lookup takes the email in a POST body and hides nothing else", async () => {
    const a = await newAccount("kl-a@example.com");
    expect(await call("POST", "/v1/users/key", { email: "kl-nobody@example.com" }, a.token)).toEqual({ status: 404, data: { error: "not_found" } });
    expect((await call("POST", "/v1/users/key", { email: a.email })).status).toBe(401);
    expect((await call("GET", `/v1/users/key?email=${encodeURIComponent(a.email)}`, undefined, a.token)).status).toBe(405);
  });

  it("only the owner adds members", async () => {
    const alice = await newAccount("po-alice@example.com");
    const bob = await newAccount("po-bob@example.com");
    const carol = await newAccount("po-carol@example.com");
    const shareId = hexId();
    const members = [
      { account_id: alice.id, sealed_key: rand(80), role: "owner" },
      { account_id: bob.id, sealed_key: rand(80), role: "write" },
    ];
    expect((await call("POST", "/v1/shares", { id: shareId, members }, alice.token)).status).toBe(201);
    const add = await call("PUT", `/v1/shares/${shareId}/members/${carol.id}`, { role: "read", sealed_key: rand(80) }, bob.token);
    expect(add).toEqual({ status: 404, data: { error: "not_found" } });
    expect((await call("GET", "/v1/sync?since=0", undefined, carol.token)).data.shares).toEqual([]);
  });

  it("a member can leave a share; the owner cannot", async () => {
    const alice = await newAccount("lv-alice@example.com");
    const bob = await newAccount("lv-bob@example.com");
    const shareId = hexId();
    const members = [
      { account_id: alice.id, sealed_key: rand(80), role: "owner" },
      { account_id: bob.id, sealed_key: rand(80), role: "read" },
    ];
    expect((await call("POST", "/v1/shares", { id: shareId, members }, alice.token)).status).toBe(201);
    expect((await call("PUT", `/v1/items/${hexId()}`, itemBody(0, shareId), alice.token)).status).toBe(200);
    expect((await call("DELETE", `/v1/shares/${shareId}/members/${bob.id}`, undefined, bob.token)).status).toBe(200);
    const bobSync = (await call("GET", "/v1/sync?since=0", undefined, bob.token)).data;
    expect(bobSync.shares).toEqual([]);
    expect(bobSync.items).toEqual([]);
    const aliceShare = (await call("GET", "/v1/sync?since=0", undefined, alice.token)).data.shares.find((s: any) => s.id === shareId);
    expect(aliceShare.members.map((m: any) => m.account_id)).toEqual([alice.id]);
    expect((await call("DELETE", `/v1/shares/${shareId}/members/${alice.id}`, undefined, alice.token)).data).toEqual({ error: "cannot_remove_owner" });
  });

  it("a failed share write leaves the sync cursor alone", async () => {
    const a = await newAccount("cur-a@example.com");
    const shareId = hexId();
    expect((await call("POST", "/v1/shares", { id: shareId, members: [{ account_id: a.id, sealed_key: rand(80), role: "owner" }] }, a.token)).status).toBe(201);
    const cursor = async () => (await call("GET", "/v1/sync?since=0", undefined, a.token)).data.cursor;
    const before = await cursor();
    const ghost = crypto.randomUUID();
    const put = await call("PUT", `/v1/shares/${shareId}/members/${ghost}`, { role: "read", sealed_key: rand(80) }, a.token);
    expect(put.data).toEqual({ error: "unknown_account" });
    const members = [
      { account_id: a.id, sealed_key: rand(80), role: "owner" },
      { account_id: ghost, sealed_key: rand(80), role: "read" },
    ];
    expect((await call("POST", "/v1/shares", { id: hexId(), members }, a.token)).data).toEqual({ error: "unknown_account" });
    expect(await cursor()).toBe(before);
  });

  it("rejects share members that are not objects", async () => {
    const a = await newAccount("nonobj@example.com");
    const res = await call("POST", "/v1/shares", { id: hexId(), members: [{ account_id: a.id, sealed_key: rand(80), role: "owner" }, null] }, a.token);
    expect(res).toEqual({ status: 400, data: { error: "invalid_field", field: "members" } });
  });
});

describe("backups", () => {
  it("stores opaque blobs per account", async () => {
    const a = await newAccount("bk-a@example.com");
    const b = await newAccount("bk-b@example.com");
    const blob = crypto.getRandomValues(new Uint8Array(1024));
    expect((await call("PUT", "/v1/backups/backup-2026-12-11", blob, a.token)).status).toBe(201);
    const res = await exports.default.fetch("https://api.test/v1/backups/backup-2026-12-11", { headers: { authorization: `Bearer ${a.token}` } });
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(blob);
    expect((await call("GET", "/v1/backups", undefined, a.token)).data.backups.map((x: any) => x.id)).toEqual(["backup-2026-12-11"]);
    expect((await call("GET", "/v1/backups/backup-2026-12-11", undefined, b.token)).status).toBe(404);
    expect((await call("GET", "/v1/backups", undefined, b.token)).data.backups).toEqual([]);
  });

  it("deletes a backup", async () => {
    const a = await newAccount("bk-del@example.com");
    expect((await call("PUT", "/v1/backups/backup-del-1", new Uint8Array(16), a.token)).status).toBe(201);
    expect((await call("DELETE", "/v1/backups/backup-del-1", undefined, a.token)).status).toBe(200);
    expect((await call("GET", "/v1/backups/backup-del-1", undefined, a.token)).status).toBe(404);
    expect((await call("GET", "/v1/backups", undefined, a.token)).data.backups).toEqual([]);
  });

  it("checks the backup id before reading the body", async () => {
    const a = await newAccount("bk-id@example.com");
    const body = pulledBody(8 << 20);
    const res = await exports.default.fetch("https://api.test/v1/backups/x", { method: "PUT", headers: { authorization: `Bearer ${a.token}` }, body: body.stream });
    expect(await res.json()).toEqual({ error: "invalid_field", field: "id" });
    expect(body.sent()).toBeLessThan(1 << 20);
  });

  it("needs a length, refuses one over the cap and one the body does not match", async () => {
    const a = await newAccount("bk-len@example.com");
    const put = (body: BodyInit, length?: number) =>
      exports.default.fetch("https://api.test/v1/backups/backup-len", {
        method: "PUT",
        headers: { authorization: `Bearer ${a.token}`, ...(length === undefined ? {} : { "content-length": String(length) }) },
        body,
      });
    expect((await put(pulledBody(1024).stream)).status).toBe(411);
    expect((await put(new Uint8Array(16), (64 << 20) + 1)).status).toBe(413);
    expect((await put(pulledBody(32).stream, 16)).status).toBe(400);
    expect((await call("GET", "/v1/backups", undefined, a.token)).data.backups).toEqual([]);
  });

  it("lists every backup, past one R2 page", async () => {
    const a = await newAccount("bk-many@example.com");
    const ids = Array.from({ length: 1001 }, (_, i) => `backup-${String(i).padStart(5, "0")}`);
    for (let i = 0; i < ids.length; i += 100) {
      await Promise.all(ids.slice(i, i + 100).map((b) => env.BLOBS.put(`backups/${a.id}/${b}`, "x")));
    }
    const listed = (await call("GET", "/v1/backups", undefined, a.token)).data.backups.map((b: any) => b.id);
    expect(listed.sort()).toEqual(ids);
  });
});

describe("responses", () => {
  it("every response is no-store and nosniff", async () => {
    const a = await newAccount("hdr@example.com");
    expect((await call("PUT", "/v1/backups/backup-hdr", new Uint8Array(8), a.token)).status).toBe(201);
    const auth = { authorization: `Bearer ${a.token}` };
    const responses = await Promise.all([
      exports.default.fetch("https://api.test/health"),
      exports.default.fetch("https://api.test/nope"),
      exports.default.fetch("https://api.test/v1/sync"),
      exports.default.fetch("https://api.test/v1/sync", { headers: auth }),
      exports.default.fetch("https://api.test/v1/backups/backup-hdr", { headers: auth }),
    ]);
    for (const res of responses) {
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    }
  });

  it("a malformed percent escape in the path is a 400", async () => {
    expect(await call("GET", "/v1/backups/%E0%A4%A")).toEqual({ status: 400, data: { error: "bad_path" } });
  });
});

it("unknown routes and methods", async () => {
  expect((await call("GET", "/nope")).status).toBe(404);
  expect((await call("PATCH", "/v1/login")).status).toBe(405);
});
