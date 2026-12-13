# CLAUDE.md

Guidance for working in this repository.

## What Piry is

A zero-knowledge secrets manager: logins (with TOTP), passphrases, cards, identities, notes and API keys. Pre-release (v0.1), not independently audited.

- **Local-first.** The vault lives on the device and unlocks offline from the master password. There is no login at startup. Cloud sync is opt-in, turned on later from settings ("Turn on sync" or "I already use Piry sync"). See docs/decisions.md D26 and `core/src/local.rs`. (Until the `feat/local-first-vault` PR merges, `main` still has the older sync-account-first flow; new work should assume local-first.)
- **Zero-knowledge.** Everything is encrypted on the device. The server (Cloudflare Worker + D1 + R2) only ever stores ciphertext, wrapped keys and hashes.
- **One shared Rust core** (`core/`) used by every client through bindings. Platform code holds UI, storage and networking, never crypto.

## Layout

| Path | What it is |
|---|---|
| `core/` | `piry-core`: crypto, account keys, items, local vault, sync, TOTP, generator, import/export, backups |
| `core/ffi/` | `piry-ffi`: UniFFI bindings (Kotlin) for Android |
| `core/wasm/` | `piry-wasm`: wasm-bindgen bindings for the extension |
| `backend/` | Cloudflare Worker (TypeScript). Routes in `src/index.ts`, D1 schema in `migrations/`, R2 for backup blobs |
| `android/` | Kotlin + Jetpack Compose app, autofill service, `app.piry` |
| `desktop/` | Tauri 2 app (`src-tauri/` is `piry-desktop`, links `piry-core` directly; `ui/` is plain HTML/JS) |
| `extension/` | Manifest V3 extension, core runs as wasm in the service worker |
| `design/` | `tokens.json` (colour, type, spacing, motion) and the generator that writes each client's theme file |
| `docs/` | Design, threat model, decisions, blockers, security review |
| `.github/workflows/` | `ci.yml` (every push/PR), `release.yml` (manual or `v*` tag) |

The Cargo workspace members are `core`, `core/ffi`, `core/wasm` and `desktop/src-tauri`.

## Commands

The root `Makefile` is the entry point; CI runs the same targets. Run `make check` before every push.

```sh
make check          # lint + test: Rust fmt, clippy -D warnings, cargo test; backend tsc + vitest; design tokens up to date
make core-lint      # cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings
make core-test      # cargo test --workspace --locked
make backend-lint   # cd backend && npm run lint   (tsc --noEmit)
make backend-test   # cd backend && npm test       (vitest in workerd via @cloudflare/vitest-plugin)
make extension      # build wasm + bundle, node --check, node --test end-to-end against wrangler dev
make android        # ./gradlew assembleDebug testDebugUnitTest lintDebug
make tokens         # regenerate client theme files from design/tokens.json (tokens-check runs in lint)
```

Narrower runs:

- One core test or module: `cargo test -p piry-core <name>` (for example `cargo test -p piry-core crypto`).
- Desktop: `cargo test -p piry-desktop`; dev run `cargo run -p piry-desktop`; bundles `cd desktop/src-tauri && cargo tauri build` (needs `cargo install tauri-cli --version '^2' --locked`).
- Backend: run `npm ci` in `backend/` first. Local server `npx wrangler dev`; one test file `npx vitest run test/api.test.ts`. After changing bindings run `npm run types`.
- Extension: run `npm ci` in `backend/` first (its tests start `wrangler dev`). `cd extension && npm run build`, then load `extension/dist` unpacked.
- Key-derivation cross-check: `pip install argon2-cffi cryptography && python3 core/tests/crosscheck_vectors.py` must reproduce `AUTH_VECTOR` / `KEK_VECTOR` in `core/src/account.rs`.

Environment notes:

- Clippy over the whole workspace compiles the Tauri crate, which on Linux needs `libwebkit2gtk-4.1-dev libsoup-3.0-dev librsvg2-dev libxdo-dev`. Without them, use `cargo clippy -p piry-core -p piry-ffi -p piry-wasm --all-targets -- -D warnings` locally and let CI cover desktop.
- The extension needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` pinned at **0.2.130** (must match the `wasm-bindgen` crate).
- Android needs JDK 21, SDK platform 36, NDK 29.0.14206865, `cargo-ndk`, and the `aarch64-linux-android` / `x86_64-linux-android` targets. Cloud containers have no Android SDK, so Android is verified only in CI.
- Debug builds keep Argon2 fast through `[profile.dev.package.argon2] opt-level = 3` in the root `Cargo.toml`; don't remove it.
- The repo uses the SHA-256 git object format. Workflows need `actions/checkout@v6` or newer (v4 fails to fetch).

## Architecture

**Key hierarchy** (docs/design.md §1). Master password (NFC-normalized) → Argon2id (64 MiB, t=3, p=4; per-account params, never below the minimum) → HKDF-SHA256 splits into `auth_key` (server stores only its SHA-256) and a KEK that wraps a random account key. Each item has its own key, sealed with XChaCha20-Poly1305 under the account key, with the item id bound into the associated data. Sharing uses X25519 sealed boxes (`crypto_box`). Domain-separation strings are `piry/v1/...`.

**Recovery key.** A 256-bit key shown once at vault creation wraps the same account key. It is user-held; there is no server-side recovery. Turning on sync with a new account rotates it. The device never stores `auth_key` or `recovery_auth`; they are derived only when sync is turned on.

**Local vault** (`core/src/local.rs`). `LocalHeader` holds the KDF params, salt and wrapped keys, so it is safe on disk unencrypted. Unlocking is offline. The same hierarchy as a sync account means turning on sync uploads the vault without re-encryption. Signing in to an existing account merges local items in as new items.

**Sync** (`core/src/sync.rs`, `client.rs`). Transport-agnostic: the core builds requests and applies responses; each platform does the HTTP. Item writes are versioned; on a 409 the losing edit is kept as "<name> (conflict)" (D6). Imports and restores only add items (D23).

**Backend.** Stateless Worker: auth (prelogin, register, login, recover, password change), `/v1/sync`, item PUT/DELETE, shares, backup blobs in R2. It never sees plaintext and must stay that way. Not deployed yet; deploying needs the owner's go-ahead (docs/blockers.md B2).

## Docs to read first

- `docs/design.md`: crypto, data model, API, sync, sharing, milestones. Update it when you change any of those.
- `docs/threat-model.md`: adversaries and the rules that follow from them.
- `docs/decisions.md`: every choice made without explicit sign-off (D1, D2, ...).
- `docs/blockers.md`: things only the owner can provide (B1, B2, ...).
- `docs/security-review.md`: known issues and reviewed exceptions (also `.cargo/audit.toml`).

## Rules

**Crypto and secrets**

- Use audited libraries only (RustCrypto `argon2`, `chacha20poly1305`, `hkdf`, `crypto_box`, ...). Never write custom primitives or constructions beyond composing them as design.md documents. All crypto lives in `core/`, never in platform code.
- Never log secrets on any platform: no passwords, keys, tokens, item contents or decrypted fields in logs, errors, panics or test output. Core errors are coarse on purpose (`core::Error` carries no user data); keep it that way. `core` is `#![forbid(unsafe_code)]`.
- Zeroize key material (`zeroize`). Compare secret values in constant time (the `subtle` crate is already a dependency).
- Never commit secrets: no `.dev.vars`, keystores, `.env`, signing keys or real vault data. Use `backend/.dev.vars.example` for placeholders.
- Changing a derivation or format means bumping its version and recomputing pinned vectors with the Python cross-check. Keep published-vector tests (RFC 9106, XChaCha draft, RFC 5869, RFC 6238) passing.

**Process**

- When a choice is ambiguous, pick a sensible default, keep going, and record it in `docs/decisions.md` as the next `D<n>` entry: what, why, how to reverse.
- Anything only the owner can provide (accounts, certificates, deploy approval) goes in `docs/blockers.md` as the next `B<n>`. Work around it; don't wait.
- Never deploy the backend or change anything in Cloudflare without the owner's explicit approval.
- Commits: Conventional Commits, `type(scope): imperative summary` (for example `feat(core): ...`, `fix(security): ...`, `ci: ...`). Scopes in use: `core`, `backend`, `android`, `desktop`, `extension`, `security`. No Claude or AI mentions anywhere: no Co-Authored-By trailers or generated-by lines in commits, PRs, code or docs.
- Branches: `feat/`, `fix/`, `chore/` or `docs/` plus a short topic. Open a PR into `main`; CI must be green.
