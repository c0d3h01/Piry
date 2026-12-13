// Encrypted backups in R2. The client encrypts before upload (docs/design.md §7).
import type { Caller } from "./auth";
import { HttpError, id, json } from "./util";

const MAX_BACKUP_BYTES = 64 << 20;
const prefix = (c: Caller) => `backups/${c.accountId}/`;
const key = (c: Caller, backupId: string) => prefix(c) + id(backupId);

/** Stream the body to R2 without buffering it. The declared length is capped, and R2 refuses a body that does not match it. */
export async function putBackup(req: Request, env: Env, caller: Caller, backupId: string) {
  const k = key(caller, backupId);
  const declared = req.headers.get("content-length");
  const len = Number(declared);
  if (declared === null || !Number.isSafeInteger(len) || len < 0) throw new HttpError(411, "length_required");
  if (len > MAX_BACKUP_BYTES) throw new HttpError(413, "too_large");
  const body = new FixedLengthStream(len);
  const [, put] = await Promise.allSettled([(req.body ?? new Blob().stream()).pipeTo(body.writable), env.BLOBS.put(k, body.readable)]);
  if (put.status === "rejected") {
    // FixedLengthStream fails the upload with a TypeError when the body is longer or shorter than declared.
    if (put.reason instanceof TypeError) throw new HttpError(400, "invalid_field", { field: "body" });
    throw put.reason;
  }
  return json({ id: backupId, size: len }, 201);
}

export async function getBackup(env: Env, caller: Caller, backupId: string) {
  const obj = await env.BLOBS.get(key(caller, backupId));
  if (!obj) throw new HttpError(404, "not_found");
  return new Response(obj.body, { headers: { "content-type": "application/octet-stream" } });
}

export async function listBackups(env: Env, caller: Caller) {
  const backups = [];
  let cursor: string | undefined;
  do {
    const page = await env.BLOBS.list({ prefix: prefix(caller), cursor });
    backups.push(...page.objects.map((o) => ({ id: o.key.split("/").pop(), size: o.size, uploaded: o.uploaded.toISOString() })));
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return json({ backups });
}

export async function deleteBackup(env: Env, caller: Caller, backupId: string) {
  await env.BLOBS.delete(key(caller, backupId));
  return json({ ok: true });
}
