// Items, sync and sharing (docs/design.md §3–§5). All payloads are opaque ciphertext.
import type { Caller } from "./auth";
import { HttpError, b64Field, email, id, int, json, now, optStr, readJson, str } from "./util";

interface ItemRow {
  id: string;
  owner_id: string;
  share_id: string | null;
  rev: number;
  deleted: number;
  wrapped_key: string | null;
  ciphertext: string | null;
}

const MAX_ITEM_BYTES = 1 << 20;
const ROLES = ["owner", "write", "read"] as const;
type Role = (typeof ROLES)[number];

const toWire = (r: ItemRow) => ({
  id: r.id,
  share_id: r.share_id,
  rev: r.rev,
  deleted: r.deleted === 1,
  wrapped_key: r.wrapped_key,
  ciphertext: r.ciphertext,
});

async function role(env: Env, shareId: string, accountId: string): Promise<Role | null> {
  const r = await env.DB.prepare("SELECT role FROM share_members WHERE share_id = ? AND account_id = ?")
    .bind(shareId, accountId)
    .first<{ role: Role }>();
  return r?.role ?? null;
}

async function canAccess(env: Env, caller: Caller, item: ItemRow, write: boolean): Promise<boolean> {
  if (item.share_id === null) return item.owner_id === caller.accountId;
  const r = await role(env, item.share_id, caller.accountId);
  return r !== null && (!write || r !== "read");
}

// A write bumps the counter and stamps its rows with the new value in one batch (one transaction),
// so a sync can never see the counter move before the rows it covers.
const bumpRev = (env: Env) => env.DB.prepare("UPDATE counters SET value = value + 1 WHERE name = 'rev'");
const CURRENT_REV = "(SELECT value FROM counters WHERE name = 'rev')";

export async function sync(req: Request, env: Env, caller: Caller) {
  const since = Number(new URL(req.url).searchParams.get("since") ?? "0");
  if (!Number.isSafeInteger(since) || since < 0) throw new HttpError(400, "invalid_field", { field: "since" });
  const me = caller.accountId;
  // Read the cursor first: anything written after this is picked up by the next sync.
  const cursor = (await env.DB.prepare("SELECT value FROM counters WHERE name = 'rev'").first<{ value: number }>())!.value;
  const [items, shares, members] = await env.DB.batch([
    env.DB.prepare(
      `SELECT i.* FROM items i WHERE i.share_id IS NULL AND i.owner_id = ?1 AND i.rev > ?2 AND i.rev <= ?3
       UNION ALL
       SELECT i.* FROM items i JOIN share_members m ON m.share_id = i.share_id AND m.account_id = ?1
       WHERE (i.rev > ?2 OR m.joined_rev > ?2) AND i.rev <= ?3`,
    ).bind(me, since, cursor),
    env.DB.prepare(
      "SELECT s.id, s.owner_id, m.sealed_key FROM share_members m JOIN shares s ON s.id = m.share_id WHERE m.account_id = ?",
    ).bind(me),
    env.DB.prepare(
      `SELECT m.share_id, m.account_id, a.email, m.role FROM share_members m JOIN accounts a ON a.id = m.account_id
       WHERE m.share_id IN (SELECT share_id FROM share_members WHERE account_id = ?)`,
    ).bind(me),
  ]);
  const byShare = new Map<string, unknown[]>();
  for (const m of members.results as { share_id: string; account_id: string; email: string; role: string }[]) {
    const list = byShare.get(m.share_id) ?? [];
    list.push({ account_id: m.account_id, email: m.email, role: m.role });
    byShare.set(m.share_id, list);
  }
  return json({
    cursor,
    items: (items.results as unknown as ItemRow[]).map(toWire),
    shares: (shares.results as { id: string; owner_id: string; sealed_key: string }[]).map((s) => ({
      ...s,
      members: byShare.get(s.id) ?? [],
    })),
  });
}

/** PUT (upsert) or DELETE (tombstone) with optimistic concurrency on `base_rev`. */
export async function writeItem(req: Request, env: Env, caller: Caller, itemId: string, del: boolean) {
  id(itemId);
  const b = await readJson(req, MAX_ITEM_BYTES + 4096);
  const baseRev = int(b, "base_rev");
  const existing = await env.DB.prepare("SELECT * FROM items WHERE id = ?").bind(itemId).first<ItemRow>();
  // Same answer for "not yours" and "does not exist": never leak another account's ciphertext.
  if (existing && !(await canAccess(env, caller, existing, true))) throw new HttpError(404, "not_found");
  if (!existing && (baseRev !== 0 || del)) throw new HttpError(404, "not_found");

  let shareId: string | null = existing?.share_id ?? null;
  let wrappedKey: string | null = null;
  let ciphertext: string | null = null;
  if (!del) {
    shareId = b.share_id == null ? null : id(optStr(b, "share_id", 64), "share_id");
    wrappedKey = b64Field(b, "wrapped_key", 73);
    ciphertext = str(b, "ciphertext", Math.ceil((MAX_ITEM_BYTES * 4) / 3));
    if (existing?.share_id && shareId !== existing.share_id) {
      // Other members would never learn the item left; clients copy + delete instead.
      throw new HttpError(400, "move_out_of_share_unsupported");
    }
    if (shareId) {
      const r = await role(env, shareId, caller.accountId);
      if (r === null || r === "read") throw new HttpError(403, "forbidden");
    }
  }

  const ownerId = existing?.owner_id ?? caller.accountId;
  const [, write] = await env.DB.batch([
    bumpRev(env),
    env.DB.prepare(
      `INSERT INTO items (id, owner_id, share_id, rev, deleted, wrapped_key, ciphertext, updated_at)
       VALUES (?1, ?2, ?3, ${CURRENT_REV}, ?4, ?5, ?6, ?7)
       ON CONFLICT(id) DO UPDATE SET share_id = excluded.share_id, rev = excluded.rev, deleted = excluded.deleted,
         wrapped_key = excluded.wrapped_key, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at
       WHERE items.rev = ?8
       RETURNING rev`,
    ).bind(itemId, ownerId, shareId, del ? 1 : 0, wrappedKey, ciphertext, now(), baseRev),
  ]);
  // Read the rev from the write itself: a later write may already have replaced the row.
  const written = (write.results as { rev: number }[])[0];
  if (written) return json({ rev: written.rev });
  const current = await env.DB.prepare("SELECT * FROM items WHERE id = ?").bind(itemId).first<ItemRow>();
  // Check access again: the row may be another account's item created after the check above.
  if (!current || !(await canAccess(env, caller, current, false))) throw new HttpError(404, "not_found");
  throw new HttpError(409, "conflict", { current: toWire(current) });
}

export async function userKey(req: Request, env: Env) {
  const e = email(await readJson(req));
  const row = await env.DB.prepare("SELECT id, public_key FROM accounts WHERE email = ?").bind(e).first<{ id: string; public_key: string }>();
  if (!row) throw new HttpError(404, "not_found");
  return json({ account_id: row.id, public_key: row.public_key });
}

const SEALED_KEY_BYTES = 80; // 32-byte ephemeral key + 16-byte tag + 32-byte share key

function memberRole(v: unknown): Role {
  if (!ROLES.includes(v as Role)) throw new HttpError(400, "invalid_field", { field: "role" });
  return v as Role;
}

export async function createShare(req: Request, env: Env, caller: Caller) {
  const b = await readJson(req);
  const shareId = id(str(b, "id", 64));
  const members = b.members;
  if (!Array.isArray(members) || members.length === 0 || members.length > 100) throw new HttpError(400, "invalid_field", { field: "members" });
  if (!members.every((m) => m !== null && typeof m === "object" && !Array.isArray(m))) throw new HttpError(400, "invalid_field", { field: "members" });
  const parsed = members.map((m: Record<string, unknown>) => ({
    accountId: str(m, "account_id", 64),
    sealedKey: b64Field(m, "sealed_key", SEALED_KEY_BYTES),
    role: memberRole(m.role),
  }));
  const owners = parsed.filter((m) => m.role === "owner");
  if (owners.length !== 1 || owners[0].accountId !== caller.accountId) throw new HttpError(400, "invalid_field", { field: "members" });
  if (new Set(parsed.map((m) => m.accountId)).size !== parsed.length) throw new HttpError(400, "invalid_field", { field: "members" });
  try {
    await env.DB.batch([
      bumpRev(env),
      env.DB.prepare("INSERT INTO shares (id, owner_id, created_at) VALUES (?, ?, ?)").bind(shareId, caller.accountId, now()),
      ...parsed.map((m) =>
        env.DB.prepare(`INSERT INTO share_members (share_id, account_id, sealed_key, role, joined_rev) VALUES (?,?,?,?,${CURRENT_REV})`).bind(
          shareId,
          m.accountId,
          m.sealedKey,
          m.role,
        ),
      ),
    ]);
  } catch (err) {
    const s = String(err);
    if (s.includes("UNIQUE") || s.includes("PRIMARY")) throw new HttpError(409, "exists");
    if (s.includes("FOREIGN")) throw new HttpError(400, "unknown_account");
    throw err;
  }
  return json({ id: shareId }, 201);
}

async function requireOwner(env: Env, caller: Caller, shareId: string) {
  const s = await env.DB.prepare("SELECT owner_id FROM shares WHERE id = ?").bind(shareId).first<{ owner_id: string }>();
  if (!s || s.owner_id !== caller.accountId) throw new HttpError(404, "not_found");
}

/** Add a member, change a role, or replace a sealed key after rotation. */
export async function putMember(req: Request, env: Env, caller: Caller, shareId: string, accountId: string) {
  await requireOwner(env, caller, id(shareId));
  const b = await readJson(req);
  const r = memberRole(b.role);
  if ((r === "owner") !== (accountId === caller.accountId)) throw new HttpError(400, "invalid_field", { field: "role" });
  const sealedKey = b64Field(b, "sealed_key", SEALED_KEY_BYTES);
  try {
    await env.DB.batch([
      bumpRev(env),
      env.DB.prepare(
        `INSERT INTO share_members (share_id, account_id, sealed_key, role, joined_rev) VALUES (?1, ?2, ?3, ?4, ${CURRENT_REV})
         ON CONFLICT(share_id, account_id) DO UPDATE SET sealed_key = excluded.sealed_key, role = excluded.role, joined_rev = excluded.joined_rev`,
      ).bind(shareId, accountId, sealedKey, r),
    ]);
  } catch (err) {
    if (String(err).includes("FOREIGN")) throw new HttpError(400, "unknown_account");
    throw err;
  }
  return json({ ok: true });
}

/** The owner removes a member, or a member removes themself (leaves). The owner cannot leave. */
export async function deleteMember(env: Env, caller: Caller, shareId: string, accountId: string) {
  id(shareId);
  if (accountId !== caller.accountId) await requireOwner(env, caller, shareId);
  else if ((await role(env, shareId, caller.accountId)) === "owner") throw new HttpError(400, "cannot_remove_owner");
  await env.DB.prepare("DELETE FROM share_members WHERE share_id = ? AND account_id = ?").bind(shareId, accountId).run();
  return json({ ok: true });
}
