# Piry design

Piry is a zero-knowledge secrets manager. Every client links one Rust core (`core/`) that owns the vault format, all crypto, the sync protocol and import/export. The backend is a Cloudflare Worker with D1 (metadata + ciphertext) and R2 (encrypted backups). The server stores ciphertext only.

## 1. Crypto

All primitives come from RustCrypto crates (see threat-model.md, A7). Constructions below compose their public APIs; nothing is hand-rolled.

| Purpose | Primitive |
|---|---|
| Password KDF | Argon2id v1.3, m = 64 MiB, t = 3, p = 4, 16-byte random salt, 32-byte output (RFC 9106 second recommended option) |
| Subkey derivation | HKDF-SHA256 |
| Symmetric AEAD | XChaCha20-Poly1305 (192-bit random nonce) |
| Sharing (public-key) | X25519 sealed box (`crypto_box::seal`, libsodium-compatible) |
| Hashing | SHA-256 |
| TOTP | RFC 6238 over HMAC-SHA1/256/512 |

### 1.1 Key hierarchy

```
password ──NFC──▶ Argon2id(salt, params) ──▶ master_key (32 B)
master_key ─HKDF "piry/v1/auth"──▶ auth_key   (sent at login; server stores SHA-256)
master_key ─HKDF "piry/v1/kek"───▶ password_kek

recovery_key (32 B random, shown once) ─HKDF "piry/v1/recovery-auth"─▶ recovery_auth
recovery_key ─HKDF "piry/v1/recovery-kek"─▶ recovery_kek

account_key (32 B random) wrapped twice:
  wrapped_by_password = AEAD(password_kek, account_key, aad "piry/v1/account-key")
  wrapped_by_recovery = AEAD(recovery_kek, account_key, aad "piry/v1/account-key")

x25519 keypair: public key plaintext on server,
  private key = AEAD(account_key, sk, aad "piry/v1/private-key")

item_key (32 B random per item)
  item.wrapped_key = AEAD(container_key, item_key, aad "piry/v1/item-key|" + item_id)
  item.ciphertext  = AEAD(item_key, json(item), aad "piry/v1/item|" + item_id)
  container_key = account_key for personal items, share_key for shared items

share_key (32 B random per share), per member: sealed_box(member_public_key, share_key)
```

Changing the master password rewraps `account_key` only; items are untouched. Rotating the account key is a future feature.

### 1.2 Envelope

Every AEAD output is `0x01 ‖ nonce (24 B) ‖ ciphertext ‖ tag (16 B)`, base64 (standard, padded) on the wire. The leading byte is the format version; unknown versions are rejected.

### 1.3 Recovery
The recovery key is shown once at registration as 52 base32 characters in groups of four. To recover: the client derives `recovery_auth`, the server returns `wrapped_by_recovery` and a 10-minute recovery token, the client unwraps the account key and sets a new password. There is no server-side recovery.

A local vault (§1.3.1) keeps `wrapped_by_recovery` in its header, so the recovery key also resets the password offline while sync is off.

### 1.3.1 Local vault (primary mode)
The first run creates the key hierarchy above on the device, with no account: random salt, Argon2id → `password_kek`, random `account_key` and X25519 pair, and a recovery key. The device stores a header `{version, kdf, salt, bundle, wrapped_by_recovery}` (`core/src/local.rs`) next to the item cache. Neither `auth_key` nor `recovery_auth` is stored, so a stolen header cannot sign in to or reset a sync account. Unlock refuses KDF params below the minimum, like prelogin.

Turning on sync is opt-in (decisions.md D26):
- **New sync account**: the client checks the master password against the header, derives `auth_key` from the stored salt, makes a new recovery key (rewrapping the account key) and registers the same `account_key`, keypair and wrapped values. Server state in the local cache is reset so every item uploads with `base_rev = 0`.
- **Existing account**: normal prelogin and login. The local vault's own items are decrypted and re-encrypted under the account's key as new items (or the cache is reused if it is the same account), and the header is replaced by the account's params and bundle.
- **Turning sync off** signs out and keeps the vault and cache on the device.

### 1.4 Prelogin and enumeration
`prelogin(email)` returns the account's salt and KDF params. For an unknown email it returns a deterministic fake salt (`HMAC-SHA256(PRELOGIN_SECRET, email)[..16]`) with default params, so responses do not reveal whether an account exists.

## 2. Data model

### 2.1 Items (plaintext JSON, inside `item.ciphertext`)
```json
{ "type": "login", "name": "...", "notes": "...", "favorite": false,
  "fields": [{"name": "...", "value": "...", "hidden": true}],
  "login": {"username": "...", "password": "...", "uris": ["https://..."], "totp": "otpauth://..."} }
```
`type` is one of `login`, `password` (standalone passphrase), `card`, `identity`, `note`, `api_key`, each with its own sub-object. Unknown fields are preserved on round-trip so older clients do not drop data.

`core/src/schema.rs` lists each type's label, its plural (for filters), and the fields of its sub-object. A field has a key, a label, a secret flag, and an input kind: `text`, `generated` (offers the password generator), `list` (one value per line), or `totp`. The same module holds the defaults every client shares: master passwords of at least 12 characters, generated passwords of 20 characters with symbols, auto-lock after 5 minutes idle with 1, 5, 15, 30 or 60 minutes on offer, and the clipboard cleared after 30 seconds. Clients build their forms and detail views from it and mask every secret field. They read it with `item_schema()` (UniFFI), `itemSchema()` (wasm), or the desktop `schema` command.

`core/src/strength.rs` scores a new master password from 0 to 4 with zxcvbn, with a warning and suggestions to show. A score of 3 or more and the minimum length make it acceptable. Clients show it as a meter while the user types (decisions.md D38).

### 2.2 D1 schema (server)
- `accounts(id, email UNIQUE, kdf JSON, salt, auth_hash, recovery_auth_hash, wrapped_by_password, wrapped_by_recovery, public_key, wrapped_private_key, created_at)`
- `sessions(token_hash PK, account_id, expires_at, kind)` (`kind`: `session` or `recovery`)
- `items(id PK, owner_id, share_id NULL, rev, deleted, wrapped_key, ciphertext, updated_at)`
- `shares(id PK, owner_id, created_at)`
- `share_members(share_id, account_id, sealed_key, role, joined_rev)`
- `counters(name PK, value)` (one global revision counter)
- `login_attempts(key, window_start, count)`: rate-limit counters, one fixed 15-minute window per key (§3.1)

An hourly cron trigger deletes expired sessions and finished rate-limit windows.

R2: `backups/<account_id>/<backup_id>` objects, already encrypted by the client.

## 3. API (JSON over HTTPS, `Authorization: Bearer <token>`)

| Method & path | Purpose |
|---|---|
| `POST /v1/prelogin` | `{email}` → `{kdf, salt}` |
| `POST /v1/register` | Create account with all wrapped material |
| `POST /v1/login` | `{email, auth_key}` → `{token, account bundle}` |
| `POST /v1/logout` | Revoke current token |
| `POST /v1/recover` | `{email, recovery_auth}` → `{recovery_token, wrapped_by_recovery}` |
| `POST /v1/password` | Set new salt/kdf/auth/wrapped key (session or recovery token) |
| `GET /v1/sync?since=N` | Changed items, all shares and memberships, new cursor |
| `PUT /v1/items/:id` | `{base_rev, share_id?, wrapped_key, ciphertext}` → `{rev}`, `409` on conflict |
| `DELETE /v1/items/:id` | `{base_rev}` → tombstone |
| `POST /v1/users/key` | `{email}` → `{account_id, public_key}` for sharing. The email goes in the body so it stays out of URLs and logs |
| `POST /v1/shares` | Create share with members' sealed keys |
| `PUT /v1/shares/:id/members/:account_id` | Add member / replace sealed key (rotation) |
| `DELETE /v1/shares/:id/members/:account_id` | The owner removes a member. A member removes their own account id to leave. The owner cannot leave (`400 cannot_remove_owner`) |
| `PUT /v1/backups/:id`, `GET /v1/backups/:id`, `DELETE /v1/backups/:id`, `GET /v1/backups` | Encrypted backups in R2. The list returns every backup, across R2 pages |

Errors: `{"error": "<code>"}` with no echo of input values. A malformed percent escape in the path is `400 bad_path`.

Every response carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

Request bodies are capped while they are read, so a body without `Content-Length`, or with a false one, is cut off at the cap with `413 too_large`. The caps are 1 MiB for JSON and items, and 64 MiB for backups. A backup upload streams to R2 without buffering. It needs `Content-Length` (`411 length_required` without it), and a body that does not match that length is `400`. The backup id is checked before the body is read.

The Worker answers only on its custom domain: `workers_dev` and `preview_urls` are off.

### 3.1 Rate limits

Each limit is one atomic upsert on `login_attempts` that returns the new count, so parallel requests cannot pass the cap. All windows are 15 minutes. `CF-Connecting-IP` is the client IP. Without it (local dev and tests), the per-IP limits do not apply.

| Key | Cap | Counts |
|---|---|---|
| `login:<email>:<ip>`, `recover:<email>:<ip>` | 10 | Attempts since the last success. A success clears the key |
| `auth:<ip>` | 100 | Login and recover attempts across all emails |
| `register:<ip>` | 10 | Registrations |
| `password:<account_id>` | 10 | `POST /v1/password` attempts, with a session or a recovery token |

Failures are keyed by email and IP together, so failures from one address cannot lock the owner out from another (D29).

## 4. Sync

- A single global counter assigns `rev` on every write. Clients keep `cursor` (highest rev seen).
- Pull: `GET /v1/sync?since=cursor` returns items the caller can see with `rev > since`, plus every item of a share the caller joined after `since`. Shares and memberships are returned in full each time; a share that disappears means the client was removed and purges it locally.
- Push: optimistic concurrency. `PUT` carries `base_rev` (0 for new). If the server's rev differs, it answers `409` with the current item; the core merges by keeping both versions (the local one is saved as a copy named "… (conflict)"). No silent last-write-wins.
- An accepted push records the version that was sent as the server's at the new `rev`. An edit or delete made while that push was in flight stays pending on top of that `rev` and goes up in the same round or the next.
- Deletes are tombstones so other devices learn about them.
- Item ids are 128 random bits as 32 lowercase hex characters, made by the core. The core skips a pulled item with any other id, and refuses a `409` whose current item has another id or a lower `rev` than one it already saw.
- The core's `sync` module is transport-agnostic: platforms provide the HTTP call, the core builds requests and applies responses.

### 4.1 Flows: the core drives sync and turning on sync
`core/src/flow.rs` holds sync and both ways of turning on sync as state machines that do no I/O. A platform starts a flow, sends each request the flow names, and hands back the status and body. The flow applies the answer and names the next request until it is done. The platform adds the server URL, the `Authorization` header and the transport. It never decides what to send or how to read an answer.

| Flow | Requests | Result |
|---|---|---|
| `SyncFlow` | `GET /v1/sync`, then one `PUT` or `DELETE /v1/items/:id` per pending edit, a second pass for the conflict copies the first pass made, and a last `GET /v1/sync` | Ids whose revision went backwards (possible rollback) |
| `SignUpFlow` | `POST /v1/register`, then `POST /v1/login` | Header, email, session token and the new recovery key. The client's server state is reset, so every item uploads on the next round |
| `SignInFlow` | `POST /v1/prelogin`, then `POST /v1/login` | Header, email, session token and a client for the account. The platform merges a local vault into it with `merge_local` |

- The core normalizes the email (trimmed, lower case) in both sign-in flows.
- Any status other than the expected one ends the flow with `FlowError::Server`, whose message is the server's `error` code, or `server error <status>` without one. Answers applied before the failure stay applied, so the next round does not send them again.
- `flow::run` drives a flow over a blocking transport, for desktop and the core's tests. The extension drives flows with `drive` in `extension/src/sync.js`, and Android with `Api.drive`.
- `core/tests/wire.rs` pins the exact requests each flow sends against an in-memory server with the backend's rules.

## 5. Sharing
1. Owner fetches the recipient's public key, shows its fingerprint (first 16 bytes of SHA-256, hex in groups of 4) for optional out-of-band check, and pins it.
2. Owner creates `share_key`, seals it to each member (including themself), and moves items into the share by rewrapping their `item_key` under `share_key`.
3. Moving an item out of a share is refused by the server (other members would never learn it left). Clients copy the item into the personal vault and delete it from the share.
4. Removing a member: owner creates a new `share_key`, rewraps every item key in the share, and replaces sealed keys for remaining members. Until rotation completes, the removed member could still decrypt ciphertext they already downloaded; that is unavoidable.

## 6. Clients

| Platform | Tech | Core binding |
|---|---|---|
| Android | Kotlin, Jetpack Compose, AutofillService, BiometricPrompt + Keystore | UniFFI (`core/ffi`) |
| macOS, Windows | Tauri 2 (Rust backend, web UI) | Direct Rust dependency |
| Browser extension | Manifest V3, TypeScript | WebAssembly (`core/wasm`, wasm-bindgen) |

Every client starts with a local vault (§1.3.1) and works fully offline; sync is turned on from Settings. Clients keep no item tables or sync logic of their own. Forms and detail views come from the core's schema (§2.1), and sync and turning on sync from the core's flows (§4.1). Logout and backup uploads are still single requests the platform sends itself. Local storage: the vault header (wrapped keys, salt, KDF params) plus the item cache (ciphertext), and when sync is on, the session token. The desktop app keeps the header, the sync settings and the cache in one file, `local-vault.json`, replaced atomically (temporary file, fsync, rename, folder fsync) with mode 0600 in a 0700 folder, so the header and the items it unlocks always change together (decisions.md D32). Unlock = derive keys from the password with the header, or release the account key from the OS keystore after biometrics (Android).

## 7. Import, export, backups
- Import parsers (core `import` module): Bitwarden JSON (unencrypted), Chrome CSV, Firefox CSV, 1Password CSV, LastPass CSV. Each maps to Piry items; unknown columns become custom fields.
- Export: Bitwarden-compatible JSON (plaintext, with a warning) and Piry encrypted backup.
- Encrypted backup format: JSON `{"format":"piry-backup","version":1,"kdf":{...},"salt":"...","data":"<envelope>"}` where `data` = AEAD(Argon2id(backup password), json(items), aad "piry/v1/backup"). Backups can be saved locally or uploaded to R2.

## 8. Stack
- Rust stable, RustCrypto crates (see section 1).
- Backend: TypeScript Worker, D1, R2, tested with `@cloudflare/vitest-plugin` running in workerd.
- CI: GitHub Actions running the root `Makefile` targets.

## 9. Milestones
1. Scaffold and CI.
2. These docs.
3. Core: crypto, vault, TOTP, sync logic, with test vectors.
4. Backend: auth, sync, sharing, backups, with tests.
5. Android app.
6. Desktop (macOS, Windows).
7. Browser extension.
8. Import/export and encrypted backups.
9. Security review pass and README.

## 10. Test vectors
The core's tests check our wrappers against published vectors: RFC 9106 §5.3 (Argon2id), draft-irtf-cfrg-xchacha-03 §A.3.1 (XChaCha20-Poly1305, through the Piry envelope), RFC 5869 A.3 (HKDF-SHA256) and RFC 6238 Appendix B (TOTP, SHA-1/256/512). The password → `auth_key`/`kek` derivation is pinned by a vector that `core/tests/crosscheck_vectors.py` reproduces with libargon2 and pyca/cryptography.
