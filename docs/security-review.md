# Security review (v0.1, 2026-12-12)

This is a self-review by the team that built the code, not an independent audit. Get an external audit before trusting this with real secrets.

## Method
- Read every component against docs/threat-model.md.
- Grepped all sources for logging (`console.*`, `println!`, `Log.*`, `dbg!`). The only log line is the Worker's unhandled-error handler, which logs the error class name only.
- `cargo audit` (RustSec) and `npm audit` on every lockfile.
- Ran every test suite (see "Verified" below).

## Fixed during this pass
| Issue | Fix |
|---|---|
| A malicious server could swap the user's public key in the account bundle, so the user would seal their own share keys to the attacker. | Clients recompute the public key from the decrypted private key and refuse a mismatch (`account::checked_public_key`, test `swapped_public_key_is_refused`). |
| A server or backup file could demand up to 4 GiB of Argon2 memory, crashing phones. | KDF memory capped at 1 GiB on client and server. |
| Unlimited account creation. | Registrations limited to 10 per IP per 15 minutes (uses `CF-Connecting-IP`). |
| Expired sessions were never removed. | An hourly cron trigger deletes expired sessions and finished rate-limit windows. |
| Extension worker accepted messages from any tab with the extension's id. | Accepts only senders whose URL is under the extension's own origin. |
| Android autofill trusted the `webDomain` reported by any app, so a malicious app could claim a bank's domain and get its login. | `webDomain` is trusted only from pinned browsers whose signing certificate matches (D28, `TrustedBrowsersTest`, `FillTargetTest`). |
| Android autofill turned every page into `https://`, so an `https` login could be offered on an `http` page. | The page's own scheme is kept (`FillTargetTest`). |
| The Android autofill service filled from an unlocked vault after the auto-lock deadline had passed, and the deadline used the wall clock. | The service locks an idle vault before it fills. A fill request does not count as activity, and the deadline uses `SystemClock.elapsedRealtime()` (`AutoLockTest`). |

## Fixed in the v0.2 backend hardening
Each fix has a vitest case in `backend/test/api.test.ts` that failed before it.

| Issue | Fix |
|---|---|
| Rate limits read the count, then wrote it, so parallel requests passed the cap. | One atomic upsert with `RETURNING count` per attempt. |
| Failures were keyed by email alone, so anyone could lock an owner out. `/v1/password` had no limit. | Keys are email and IP, plus a per-IP cap and a per-account limit on `/v1/password` (D29). |
| Request bodies were buffered in full before the size check. A backup was buffered up to 64 MiB, and its id was checked after the read. | Bodies are cut off at the cap while they are read. Backups stream to R2 with a checked length (D30), and the id is checked first. |
| Responses could be cached, and a backup blob could be content-sniffed. | `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every response. |
| A malformed percent escape in the path, or a `null` share member, caused a 500. | Both are `400`. |
| A revision bump and its rows were separate writes in `createShare` and `putMember`. A failed write used up a revision, and a sync could see the counter before the rows. | The bump and the rows are one batch. |
| A 409 returned the current item without checking access again, so a create race handed another account's item to the loser. | Access is checked again, and the loser gets `404`. |
| An item write read its new rev in a separate query, so a writer could be told a later writer's rev and then overwrite that write without a conflict. | The rev comes from the write itself (`RETURNING rev`). |
| Without `PRELOGIN_SECRET`, prelogin answered known emails and failed unknown ones. | Prelogin fails for every email when the secret is missing. |
| The Worker would also serve on `*.workers.dev` and preview URLs. | Both are off. |

## Reviewed and accepted
- **RUSTSEC-2026-0620** (curve25519-dalek 4.1.3, AVX-512 backend). That backend is only compiled on nightly Rust, and the bug is in multiscalar multiplication, which X25519 sealed boxes do not use. We build on stable. Recorded in `.cargo/audit.toml`. Clears when crypto_box 0.10 is stable.
- Two "unmaintained" RustSec warnings (`basic-toml`, `chrono`). Both come in through Tauri/UniFFI build tooling, not crypto paths.
- Metadata is visible to the server: email, item count and sizes, timestamps, share membership (threat model non-goal).
- Rollback: a malicious server can serve old item versions. Clients detect a revision going backwards for items they already have and warn. They cannot detect withheld items.
- Registration and `POST /v1/users/key` reveal whether an email has an account (D12).

## Open items (not fixed)
1. **No independent audit** of the core crypto composition (docs/design.md §1).
2. **Key-change warnings for sharing.** The fingerprint is shown, but the clients do not yet pin it (trust on first use) or warn when it changes. Sharing has API and core support but no UI on any client, so this is not reachable yet.
3. **Desktop has no biometric unlock**, and the session token in the OS keychain is readable by other processes of the same user on Windows.
4. **Extension token** sits unencrypted in `chrome.storage.local` (D20).
5. **Android autofill** trusts the domain that a pinned browser reports, so a compromised browser could still lie about it. Unlisted browsers and in-app WebViews get no web autofill. They are matched by package name only (D28).
6. **No account deletion** endpoint yet.
7. **No email verification**, so anyone can register any address.
8. **Rate limits live in D1** (design.md §3.1, D29). Add a Cloudflare WAF rate-limiting rule on `/v1/login`, `/v1/recover` and `/v1/register` at deploy time.

## Verified (commands run in the build session)
- `make check`: core (39 tests incl. RFC 9106, XChaCha20-Poly1305 draft, RFC 5869 and RFC 6238 vectors), UniFFI (1), desktop (2), backend in workerd (15).
- `make extension`: wasm core against the Worker under `wrangler dev` (register, two-device sync, conflict copy, ciphertext-only on the wire, wrong password), plus import/backup through wasm.
- `make android`: APK builds, JVM unit tests and Android lint pass.
- Manual: the desktop app was launched under Xvfb on Linux; the extension was driven in Chromium with Playwright (register, save, sync, fill on a matching page, refusal on a look-alike domain, lock and unlock).

## Not verified
- Android on a real device or emulator (no KVM in the build environment).
- macOS and Windows desktop bundles (CI builds them; they were not run).
- Firefox extension (only Chromium was driven).
- Production deployment on Cloudflare.
