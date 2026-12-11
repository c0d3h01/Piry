// Secrets are not in wrangler.jsonc, so `wrangler types` cannot see them.
declare namespace Cloudflare {
  interface Env {
    PRELOGIN_SECRET?: string;
  }
}
interface Env {
  PRELOGIN_SECRET?: string;
}
