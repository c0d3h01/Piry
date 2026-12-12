// Shared helpers. Nothing here logs request data.

export class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    public extra?: Record<string, unknown>,
  ) {
    super(code);
  }
}

export const json = (data: unknown, status = 200) => Response.json(data, { status });

export const now = () => Math.floor(Date.now() / 1000);

const enc = new TextEncoder();

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  const h = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const x = enc.encode(a);
  const y = enc.encode(b);
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

export function randomToken(bytes = 32): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** Read a JSON body with a size cap. */
export async function readJson(req: Request, maxBytes = 1 << 20): Promise<Record<string, unknown>> {
  const buf = await readBody(req, maxBytes);
  try {
    const v = JSON.parse(new TextDecoder().decode(buf));
    if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error();
    return v as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "bad_json");
  }
}

/** Buffer the body, stopping with 413 as soon as it passes `maxBytes`, whatever Content-Length claims. */
export async function readBody(req: Request, maxBytes: number): Promise<Uint8Array> {
  if (Number(req.headers.get("content-length") ?? "0") > maxBytes) throw new HttpError(413, "too_large");
  if (!req.body) return new Uint8Array();
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      throw new HttpError(413, "too_large");
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(size);
  chunks.reduce((at, c) => (buf.set(c, at), at + c.byteLength), 0);
  return buf;
}

// Field validators: throw 400 with the field name, never the value.

export function str(o: Record<string, unknown>, k: string, max = 1 << 20): string {
  const v = o[k];
  if (typeof v !== "string" || v.length === 0 || v.length > max) throw new HttpError(400, "invalid_field", { field: k });
  return v;
}

export function optStr(o: Record<string, unknown>, k: string, max = 1 << 20): string | null {
  return o[k] === undefined || o[k] === null ? null : str(o, k, max);
}

export function int(o: Record<string, unknown>, k: string): number {
  const v = o[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new HttpError(400, "invalid_field", { field: k });
  return v;
}

/** Base64 of exactly / at least `n` bytes. */
export function b64Field(o: Record<string, unknown>, k: string, n: number, exact = true): string {
  const v = str(o, k, 4096);
  let bytes: Uint8Array;
  try {
    bytes = b64decode(v);
  } catch {
    throw new HttpError(400, "invalid_field", { field: k });
  }
  if (exact ? bytes.length !== n : bytes.length < n) throw new HttpError(400, "invalid_field", { field: k });
  return v;
}

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
export function id(v: string | undefined | null, field = "id"): string {
  if (!v || !ID_RE.test(v)) throw new HttpError(400, "invalid_field", { field });
  return v;
}

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
export function email(o: Record<string, unknown>): string {
  const e = str(o, "email", 320).trim().toLowerCase();
  if (!EMAIL_RE.test(e)) throw new HttpError(400, "invalid_field", { field: "email" });
  return e;
}
