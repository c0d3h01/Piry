// Accounts and sessions (docs/design.md §1.3, §1.4, §3).
import { HttpError, b64Field, email, json, now, randomToken, readJson, sha256Hex, timingSafeEqualStr } from "./util";

const SESSION_TTL = 30 * 24 * 3600;
const RECOVERY_TTL = 10 * 60;
// Rate limits share one fixed window, so cleanup() knows when a row is finished.
const WINDOW = 15 * 60;
const MAX_FAILURES = 10; // per email and client IP, or per account for /v1/password
const MAX_ATTEMPTS_PER_IP = 100; // login and recover across all emails
const MAX_REGISTRATIONS_PER_IP = 10;

export const DEFAULT_KDF = { m: 65536, t: 3, p: 4 };
// Same floor as the core's KdfParams::MIN, so the server never stores weaker params.
const MIN_KDF = { m: 19456, t: 2, p: 1 };

export interface Caller {
  accountId: string;
  kind: "session" | "recovery";
  tokenHash: string;
}

type Body = Record<string, unknown>;

function kdf(o: Body) {
  const k = o.kdf as Record<string, unknown> | undefined;
  const ok =
    k &&
    [k.m, k.t, k.p].every((v) => Number.isSafeInteger(v)) &&
    (k.m as number) >= MIN_KDF.m &&
    (k.t as number) >= MIN_KDF.t &&
    (k.p as number) >= MIN_KDF.p &&
    (k.m as number) <= 1024 * 1024 &&
    (k.t as number) <= 100 &&
    (k.p as number) <= 64;
  if (!ok) throw new HttpError(400, "invalid_field", { field: "kdf" });
  return JSON.stringify({ m: k.m, t: k.t, p: k.p });
}

async function fakeSalt(secret: string, e: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(e)));
  return btoa(String.fromCharCode(...mac.slice(0, 16)));
}

export async function prelogin(req: Request, env: Env) {
  // Fail before the lookup, so a missing secret cannot tell known emails from unknown ones.
  const secret = env.PRELOGIN_SECRET;
  if (!secret) throw new HttpError(500, "server_misconfigured");
  const e = email(await readJson(req));
  const row = await env.DB.prepare("SELECT kdf, salt FROM accounts WHERE email = ?").bind(e).first<{ kdf: string; salt: string }>();
  if (row) return json({ kdf: JSON.parse(row.kdf), salt: row.salt });
  return json({ kdf: DEFAULT_KDF, salt: await fakeSalt(secret, e) });
}

/** Count one attempt against `key` in the current window and refuse it with 429 once the count passes `max`. One statement, so parallel requests cannot slip past the cap. */
async function hit(env: Env, key: string, max: number) {
  const row = await env.DB.prepare(
    `INSERT INTO login_attempts (key, window_start, count) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN window_start > ?2 - ?3 THEN count + 1 ELSE 1 END,
       window_start = CASE WHEN window_start > ?2 - ?3 THEN window_start ELSE ?2 END
     RETURNING count`,
  )
    .bind(key, now(), WINDOW)
    .first<{ count: number }>();
  if (row!.count > max) throw new HttpError(429, "rate_limited");
}

// CF-Connecting-IP is set by Cloudflare's edge. Local dev and tests have none, so per-IP caps do not apply there.
const clientIp = (req: Request) => req.headers.get("cf-connecting-ip");

export async function register(req: Request, env: Env) {
  const ip = clientIp(req);
  if (ip) await hit(env, `register:${ip}`, MAX_REGISTRATIONS_PER_IP);
  const b = await readJson(req);
  const e = email(b);
  const accountId = crypto.randomUUID();
  const authHash = await sha256Hex(b64Field(b, "auth_key", 32));
  const recoveryHash = await sha256Hex(b64Field(b, "recovery_auth", 32));
  try {
    await env.DB.prepare(
      `INSERT INTO accounts (id, email, kdf, salt, auth_hash, recovery_auth_hash, wrapped_by_password,
        wrapped_by_recovery, public_key, wrapped_private_key, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    )
      .bind(
        accountId,
        e,
        kdf(b),
        b64Field(b, "salt", 16, false),
        authHash,
        recoveryHash,
        b64Field(b, "wrapped_by_password", 73),
        b64Field(b, "wrapped_by_recovery", 73),
        b64Field(b, "public_key", 32),
        b64Field(b, "wrapped_private_key", 73),
        now(),
      )
      .run();
  } catch (err) {
    if (String(err).includes("UNIQUE")) throw new HttpError(409, "email_taken");
    throw err;
  }
  return json({ account_id: accountId }, 201);
}

async function issueToken(env: Env, accountId: string, kind: Caller["kind"]) {
  const token = randomToken();
  const ttl = kind === "session" ? SESSION_TTL : RECOVERY_TTL;
  await env.DB.prepare("INSERT INTO sessions (token_hash, account_id, kind, expires_at) VALUES (?,?,?,?)")
    .bind(await sha256Hex(token), accountId, kind, now() + ttl)
    .run();
  return token;
}

interface AccountRow {
  id: string;
  auth_hash: string;
  recovery_auth_hash: string;
  wrapped_by_password: string;
  wrapped_by_recovery: string;
  public_key: string;
  wrapped_private_key: string;
}

/**
 * Verify a credential against a stored hash. Unknown emails fail the same way.
 * Attempts count per email and client IP, so failures from one address cannot lock the owner out from another,
 * and per IP across emails. A success clears the email and IP count.
 */
async function verify(req: Request, env: Env, field: "auth_key" | "recovery_auth", scope: string): Promise<AccountRow> {
  const b = await readJson(req);
  const e = email(b);
  const ip = clientIp(req);
  if (ip) await hit(env, `auth:${ip}`, MAX_ATTEMPTS_PER_IP);
  const limitKey = `${scope}:${e}:${ip ?? ""}`;
  await hit(env, limitKey, MAX_FAILURES);
  const given = await sha256Hex(b64Field(b, field, 32));
  const row = await env.DB.prepare("SELECT * FROM accounts WHERE email = ?").bind(e).first<AccountRow>();
  const stored = row ? (field === "auth_key" ? row.auth_hash : row.recovery_auth_hash) : "0".repeat(64);
  if (!row || !timingSafeEqualStr(given, stored)) throw new HttpError(401, "bad_credentials");
  await env.DB.prepare("DELETE FROM login_attempts WHERE key = ?").bind(limitKey).run();
  return row;
}

const bundle = (r: AccountRow) => ({
  wrapped_by_password: r.wrapped_by_password,
  public_key: r.public_key,
  wrapped_private_key: r.wrapped_private_key,
});

export async function login(req: Request, env: Env) {
  const row = await verify(req, env, "auth_key", "login");
  return json({ token: await issueToken(env, row.id, "session"), account_id: row.id, bundle: bundle(row) });
}

export async function recover(req: Request, env: Env) {
  const row = await verify(req, env, "recovery_auth", "recover");
  return json({
    recovery_token: await issueToken(env, row.id, "recovery"),
    account_id: row.id,
    wrapped_by_recovery: row.wrapped_by_recovery,
    bundle: bundle(row),
  });
}

export async function authenticate(req: Request, env: Env): Promise<Caller> {
  const h = req.headers.get("authorization") ?? "";
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(h);
  if (!m) throw new HttpError(401, "unauthenticated");
  const tokenHash = await sha256Hex(m[1]);
  const row = await env.DB.prepare("SELECT account_id, kind, expires_at FROM sessions WHERE token_hash = ?")
    .bind(tokenHash)
    .first<{ account_id: string; kind: Caller["kind"]; expires_at: number }>();
  if (!row || row.expires_at < now()) throw new HttpError(401, "unauthenticated");
  return { accountId: row.account_id, kind: row.kind, tokenHash };
}

export async function logout(caller: Caller, env: Env) {
  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(caller.tokenHash).run();
  return json({ ok: true });
}

/** Set a new password. A normal session must also prove the current password; a recovery token need not. */
export async function changePassword(req: Request, env: Env, caller: Caller) {
  await hit(env, `password:${caller.accountId}`, MAX_FAILURES);
  const b = await readJson(req);
  if (caller.kind === "session") {
    const row = await env.DB.prepare("SELECT auth_hash FROM accounts WHERE id = ?").bind(caller.accountId).first<{ auth_hash: string }>();
    const given = await sha256Hex(b64Field(b, "current_auth_key", 32));
    if (!row || !timingSafeEqualStr(given, row.auth_hash)) throw new HttpError(401, "bad_credentials");
  }
  await env.DB.batch([
    env.DB.prepare("UPDATE accounts SET kdf = ?, salt = ?, auth_hash = ?, wrapped_by_password = ? WHERE id = ?").bind(
      kdf(b),
      b64Field(b, "salt", 16, false),
      await sha256Hex(b64Field(b, "auth_key", 32)),
      b64Field(b, "wrapped_by_password", 73),
      caller.accountId,
    ),
    // Every other session (including the recovery token) ends.
    env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND token_hash != ?").bind(
      caller.accountId,
      caller.kind === "session" ? caller.tokenHash : "",
    ),
  ]);
  return json({ ok: true });
}

export function requireSession(caller: Caller) {
  if (caller.kind !== "session") throw new HttpError(403, "recovery_token_not_allowed");
}

/** Drop expired tokens and finished rate-limit windows. The cron trigger in wrangler.jsonc runs this. */
export async function cleanup(env: Env) {
  const t = now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(t),
    env.DB.prepare("DELETE FROM login_attempts WHERE window_start <= ?").bind(t - WINDOW),
  ]);
}
