// Piry API worker. Routes: docs/design.md §3.
import * as auth from "./auth";
import * as backups from "./backups";
import { HttpError, json } from "./util";
import * as vault from "./vault";

type Handler = (req: Request, env: Env, params: string[]) => Promise<Response>;

const authed =
  (fn: (req: Request, env: Env, caller: auth.Caller, params: string[]) => Promise<Response>, allowRecovery = false): Handler =>
  async (req, env, params) => {
    const caller = await auth.authenticate(req, env);
    if (!allowRecovery) auth.requireSession(caller);
    return fn(req, env, caller, params);
  };

const routes: [string, RegExp, Handler][] = [
  ["GET", /^\/health$/, async () => json({ ok: true })],
  ["POST", /^\/v1\/prelogin$/, (r, e) => auth.prelogin(r, e)],
  ["POST", /^\/v1\/register$/, (r, e) => auth.register(r, e)],
  ["POST", /^\/v1\/login$/, (r, e) => auth.login(r, e)],
  ["POST", /^\/v1\/recover$/, (r, e) => auth.recover(r, e)],
  ["POST", /^\/v1\/logout$/, authed((_r, e, c) => auth.logout(c, e), true)],
  ["POST", /^\/v1\/password$/, authed((r, e, c) => auth.changePassword(r, e, c), true)],
  ["GET", /^\/v1\/sync$/, authed((r, e, c) => vault.sync(r, e, c))],
  ["PUT", /^\/v1\/items\/([^/]+)$/, authed((r, e, c, [i]) => vault.writeItem(r, e, c, i, false))],
  ["DELETE", /^\/v1\/items\/([^/]+)$/, authed((r, e, c, [i]) => vault.writeItem(r, e, c, i, true))],
  ["GET", /^\/v1\/users\/key$/, authed((r, e) => vault.userKey(r, e))],
  ["POST", /^\/v1\/shares$/, authed((r, e, c) => vault.createShare(r, e, c))],
  ["PUT", /^\/v1\/shares\/([^/]+)\/members\/([^/]+)$/, authed((r, e, c, [s, a]) => vault.putMember(r, e, c, s, a))],
  ["DELETE", /^\/v1\/shares\/([^/]+)\/members\/([^/]+)$/, authed((_r, e, c, [s, a]) => vault.deleteMember(e, c, s, a))],
  ["GET", /^\/v1\/backups$/, authed((_r, e, c) => backups.listBackups(e, c))],
  ["PUT", /^\/v1\/backups\/([^/]+)$/, authed((r, e, c, [b]) => backups.putBackup(r, e, c, b))],
  ["GET", /^\/v1\/backups\/([^/]+)$/, authed((_r, e, c, [b]) => backups.getBackup(e, c, b))],
  ["DELETE", /^\/v1\/backups\/([^/]+)$/, authed((_r, e, c, [b]) => backups.deleteBackup(e, c, b))],
];

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const path = new URL(req.url).pathname;
    try {
      let pathMatched = false;
      for (const [method, re, handler] of routes) {
        const m = re.exec(path);
        if (!m) continue;
        pathMatched = true;
        if (method === req.method) return await handler(req, env, m.slice(1).map(decodeURIComponent));
      }
      throw new HttpError(pathMatched ? 405 : 404, pathMatched ? "method_not_allowed" : "not_found");
    } catch (err) {
      if (err instanceof HttpError) return json({ error: err.code, ...err.extra }, err.status);
      // Log the error class only: messages can contain SQL parameters.
      console.error("unhandled", err instanceof Error ? err.name : typeof err);
      return json({ error: "internal" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
