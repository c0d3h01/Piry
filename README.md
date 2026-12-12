# Piry

Piry is a zero-knowledge secrets manager. It stores logins (with TOTP), passphrases, cards, identities, notes and API keys. The vault lives on your device: the first run creates it with a master password, with no account or server. Sync is optional and can be turned on later in Settings; when it is, the server only ever sees ciphertext.

Status: v0.1, pre-release. Not independently audited. Do not trust it with real secrets yet (see [docs/security-review.md](docs/security-review.md)).

## Layout

| Path | What it is |
|---|---|
| `core/` | Rust core shared by every client: crypto, vault format, sync, TOTP, generator, import/export, encrypted backups. |
| `core/ffi/` | UniFFI bindings (Kotlin) used by Android. |
| `core/wasm/` | wasm-bindgen bindings used by the browser extension. |
| `backend/` | Cloudflare Worker (TypeScript) with D1 and R2. Auth, vault sync, sharing, backup blobs. |
| `android/` | Android app (Compose): vault UI, biometric unlock, autofill service, sync. |
| `desktop/` | Tauri 2 app for macOS and Windows (also runs on Linux). |
| `extension/` | Manifest V3 browser extension with click-to-fill. |
| `docs/` | Threat model, design, decisions, blockers, security review. |

## Crypto in one paragraph

Your master password goes through Argon2id (64 MiB, t=3, p=4). HKDF-SHA256 splits the result into a login key (the server stores only its hash) and a key that wraps a random account key. A 256-bit recovery key, shown once when the vault is created (and again, rotated, when sync is turned on), wraps the same account key; nobody else can reset your password. Each item has its own key and is sealed with XChaCha20-Poly1305, with the item id bound into the associated data. Sharing uses X25519 sealed boxes. Only audited RustCrypto crates are used. Details: [docs/design.md](docs/design.md), [docs/threat-model.md](docs/threat-model.md).

## Build and test

Prerequisites: stable Rust, Node 22+, and for the extension `wasm32-unknown-unknown` plus `wasm-bindgen-cli 0.2.130`.

```sh
make check        # Rust fmt + clippy + tests, backend tsc + tests (in workerd)
make extension    # build wasm core, lint, end-to-end test against wrangler dev
make android      # needs ANDROID_HOME, NDK 29 and cargo-ndk; see android/README.md
```

Per component:

- Core: `cargo test --workspace --locked`
- Backend: `cd backend && npm ci && npm test`; run locally with `npx wrangler dev`
- Desktop: `cd desktop && cargo tauri dev` (see desktop/README.md)
- Extension: `cd extension && npm ci && npm run build`, then load `extension/dist` unpacked

CI (`.github/workflows/ci.yml`) runs all of the above and builds the macOS and Windows desktop bundles.

Installable builds come from `.github/workflows/release.yml`: run it from the Actions tab, or push a tag like `v0.1.0` to also get a draft GitHub release. It produces Android APKs and an AAB, a universal macOS `.dmg`, Windows `.msi` and `.exe` installers, Linux `.deb` and `.AppImage`, and a Chromium extension zip. Desktop builds are unsigned until code-signing certificates are added (docs/blockers.md B4).

## Deploy the backend

See [docs/blockers.md](docs/blockers.md) (B2) for the exact steps: create the D1 database and R2 bucket, put the database id in `backend/wrangler.jsonc`, set the `PRELOGIN_SECRET` secret, apply migrations and `wrangler deploy`. Then point each client at the Worker URL.

## Docs

- [Threat model](docs/threat-model.md)
- [Design](docs/design.md): crypto, data model, API, sync, sharing
- [Decisions](docs/decisions.md): every default picked along the way
- [Blockers](docs/blockers.md): things only the owner can provide
- [Security review](docs/security-review.md)

## License

Not decided yet. All rights reserved until a license is added.
