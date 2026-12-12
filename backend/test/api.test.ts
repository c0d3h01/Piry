import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

// The server treats all key material as opaque bytes, so random bytes of the right size stand in for it.
const rand = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const KDF = { m: 65536, t: 3, p: 4 };

async function call(method: string, path: string, body?: unknown, token?: string) {
  const headers: Record<string, string> = {};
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
});

describe("sharing", () => {
  it("members see shared items; readers cannot write; removal hides the share", async () => {
    const alice = await newAccount("s-alice@example.com");
    const bob = await newAccount("s-bob@example.com");
    const carol = await newAccount("s-carol@example.com");

    const key = await call("GET", `/v1/users/key?email=${encodeURIComponent("S-Bob@example.com")}`, undefined, alice.token);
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
});

it("unknown routes and methods", async () => {
  expect((await call("GET", "/nope")).status).toBe(404);
  expect((await call("PATCH", "/v1/login")).status).toBe(405);
});
