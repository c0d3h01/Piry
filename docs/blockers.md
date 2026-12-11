# Blockers

Things only the owner can provide. Work continues around each one.

## B1. GitHub repository
The build session could not create a repository (its GitHub access is scoped to existing repos).
Create an empty private repo (suggested: `c0d3h01/pity`) and attach it to the project.
Until then, history is kept as a git bundle in the project files.

## B2. Cloudflare deploy
Needs the owner's Cloudflare account. Steps once logged in (`npx wrangler login` in `backend/`):
1. `npx wrangler d1 create pity` and paste the `database_id` into `backend/wrangler.jsonc`.
2. `npx wrangler r2 bucket create pity-blobs`.
3. `npx wrangler secret put PRELOGIN_SECRET` (a long random value, e.g. `openssl rand -base64 32`).
4. `npx wrangler d1 migrations apply pity --remote`, then `npm run deploy`.
Not done by the build session: the backend is tested locally in workerd only.

## B3. Android release signing
Release builds need a signing key the owner creates and keeps (`keytool -genkeypair ...`), plus Play Console access if published. Debug builds work without it.

## B4. Desktop code signing
macOS needs an Apple Developer ID certificate and notarization credentials; Windows needs an Authenticode certificate. Without them the bundles CI builds are unsigned and will show OS warnings.

## B5. Extension store listings
Publishing needs a Chrome Web Store developer account and an addons.mozilla.org account. Unpacked loading works without them.
