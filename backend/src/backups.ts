// Encrypted backups in R2. The client encrypts before upload (docs/design.md §7).
import type { Caller } from "./auth";
import { HttpError, id, json, readBody } from "./util";

const MAX_BACKUP_BYTES = 64 << 20;
const key = (c: Caller, backupId: string) => `backups/${c.accountId}/${id(backupId)}`;

export async function putBackup(req: Request, env: Env, caller: Caller, backupId: string) {
  const body = await readBody(req, MAX_BACKUP_BYTES);
  await env.BLOBS.put(key(caller, backupId), body);
  return json({ id: backupId, size: body.byteLength }, 201);
}

export async function getBackup(env: Env, caller: Caller, backupId: string) {
  const obj = await env.BLOBS.get(key(caller, backupId));
  if (!obj) throw new HttpError(404, "not_found");
  return new Response(obj.body, { headers: { "content-type": "application/octet-stream" } });
}

export async function listBackups(env: Env, caller: Caller) {
  const list = await env.BLOBS.list({ prefix: `backups/${caller.accountId}/` });
  return json({
    backups: list.objects.map((o) => ({ id: o.key.split("/").pop(), size: o.size, uploaded: o.uploaded.toISOString() })),
  });
}

export async function deleteBackup(env: Env, caller: Caller, backupId: string) {
  await env.BLOBS.delete(key(caller, backupId));
  return json({ ok: true });
}
