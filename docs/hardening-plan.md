# Hardening and redesign plan (v0.2)

Goal: take Piry from a working v0.1 to production quality. That means closing every issue found in the December 2026 audit, moving logic the clients duplicate into the core, and redesigning the UI and workflows so all three clients behave the same way.

Evidence: three read-only audits (core and bindings, backend, clients) run on `main` at `9e89b87`. The findings below are cited as file:line from that commit.

## Definition of done

The work is done when all four of these hold:

1. Every finding below is either fixed with a test that failed before the fix, or recorded as accepted in `docs/security-review.md` with a reason.
2. `make check` and `make extension` pass, and Android CI is green.
3. Each client has been driven through the core flows, and a screenshot is recorded for each step. The flows are: create the vault and confirm the recovery key, unlock, add/edit/delete each item type, TOTP, generator, auto-lock, clipboard clear, turn on sync, and backup. Desktop runs under Xvfb, the extension in Chromium through Playwright, and Android in CI only.
4. `docs/design.md`, `docs/threat-model.md` and `docs/decisions.md` match the code.

## PRs in landing order

```
PR1 core-fixes ─┬─> PR5 core-owns-logic ─┬─> PR7 ui-system ─> PR8a desktop ─> PR8b extension ─> PR8c android
PR2 desktop-storage ┘                    └─> PR6 rollback-counter (format bump)
PR3 android-autofill   (independent)
PR4 backend-hardening ─> PR9 backend-quotas-pagination (protocol change)
```

PR1 through PR4 are independent of each other and branch from `main`. PR7 and the PR8 series change how users interact with the app, so they wait for the owner's review.

### PR1 `fix/core-hardening` (core, ffi, wasm)
- [ ] `client.rs:343` slices card numbers by byte position, which panics on multi-byte text. Fix it to count characters, and add a regression test with `"a€bcd"`.
- [ ] Validate item ids as 32 hex characters in `apply_pull`, `resolve_conflict` and `upsert` (`sync.rs:255`, `:361`). In `resolve_conflict`, also check that `current.id == id` and that the revision does not go backwards.
- [ ] Make `Key` equality constant-time with `subtle` (`crypto.rs:24`).
- [ ] Give `Registration` and `PasswordChange` a redacting `Debug`, and store their secret fields as `Zeroizing<String>` (`account.rs:21,58`).
- [ ] Cap the KDF cost at t·m (`crypto.rs:85`).
- [ ] In the ffi, always take the two client locks in the same order, by pointer (`ffi/src/lib.rs:414,425`).
- [ ] Zeroize rejected generator candidates (`generator.rs:31`).
- Verify: new unit tests, plus `cargo test --workspace`.

### PR2 `fix/desktop-storage`
- [ ] A `prefs.json` that is missing or fails to parse must stop startup with an error, not start a fresh install. `create` must refuse when `vault.json` already exists (`vault.rs:104,183`).
- [ ] Write the header and the cache as one atomic file with fsync on the file and on the directory, so a crash between two writes cannot lose data (`vault.rs:132-148`).
- [ ] Create files with mode 0600 and the data directory with 0700 on unix. Write the plaintext export with mode 0600.
- [ ] Release the state mutex before any network call, and move the lock deadline into Rust so a slow request cannot delay locking (`lib.rs:15,66`, `vault.rs:333`).
- [ ] Check the header version with `LocalHeader::from_json`, and report a damaged header separately from a wrong password (`vault.rs:27,200`).
- [ ] Require the master password again before `erase` and before a plaintext export.
- Verify: tests for a corrupt prefs file, a crash between the header and cache writes, and file modes, plus a run under Xvfb.

### PR3 `fix/android-autofill`
- [ ] Accept `webDomain` only from an allowlist of known browser packages with known signing certificates (`AutofillParser.kt:45`).
- [ ] Keep the page's real scheme instead of always adding `https://` (`AutofillParser.kt:36`).
- [ ] Apply the auto-lock deadline inside the autofill service (`PiryAutofillService.kt:30`).
- Verify: JVM unit tests and Android CI.

### PR4 `fix/backend-hardening`
- [ ] Use one atomic `hit(key, max)` limiter (`INSERT … ON CONFLICT … RETURNING count`) keyed by email and IP. Use it for login, recover, register and `/v1/password` (`auth.ts:57,94,133,189`).
- [ ] Cap the request body while streaming it, and validate the backup id before reading the body (`util.ts:54`, `backups.ts:9`).
- [ ] Add `Cache-Control: no-store` and `nosniff` to every response. Return 400 for a malformed path or member entry (`index.ts:47`, `vault.ts:148`).
- [ ] In `putMember`, put the revision bump and the member insert in one batch. When returning a 409, check access again before including the current item (`vault.ts:191`, `:121`).
- [ ] Set `workers_dev: false` and `preview_urls: false`. Move the email lookup to a POST. Add a scheduled cleanup of old sessions and attempts. Let a member leave a share. Page through the backup list.
- Verify: a vitest case for each item above, including a test with parallel requests against the limiter.

### PR5 `refactor/core-owns-logic`
- [ ] Delete the bindings nothing calls: ffi `register`, `open_with_recovery` and `change_password_json`, and wasm `register`, plus `Client::register` and `Client::change_password`.
- [ ] Have the core export the item schema: the fields of each type, which fields are secret, and their labels. Also move the shared defaults (generator, auto-lock, clipboard timeout) into the core. Today the three clients each keep their own copy, and the copies have drifted.
- [ ] Have the core run the sync loop and the "turn on sync" sequence as a state machine. Each platform only performs the HTTP requests. This removes three hand-written copies.
- [ ] Consolidate the unlock and setup paths in `client.rs`, `account.rs` and `local.rs`, and add the missing wasm functions.

### PR6 `feat/core-rollback-counter`: one-way door
- [ ] Add an authenticated counter inside each item's ciphertext so the client can detect a server replaying an old item (`sync.rs:256`). This changes the item format, so bump its version and recompute the pinned test vectors. Run `architect` on it first.

### PR7 `feat/ui-system`: needs review
- [x] Build three HTML prototypes of the visual direction and pick one. The owner chose A, a tactical console: dark slate with amber controls, monospaced data, a status strip that is always visible (lock state, sync, clipboard countdown, auto-lock timer), and a bar of keyboard shortcuts. From prototype C it keeps one idea, a guard that must be lifted before erasing the vault.
- [ ] Write shared tokens for colour, type, spacing and motion, and use them on all three clients.

### PR8a/b/c: redesign of each client, needs review
Each client gets the same set of workflows:
- Auto-lock interval set by the user. Lock on sleep, screen lock and window blur (the extension uses `chrome.idle`). Clear the clipboard on lock.
- Clear the clipboard from the background, and only if the clipboard still holds what Piry copied.
- Recovery key: show it, offer copy or print, and require the user to type part of it back.
- A strength meter on the master password, and a show/hide toggle on every secret field.
- Every operation that waits on Argon2 or the network shows a loading state and cannot be started twice. Lists have empty states. Deletes ask for confirmation, and a sync runs after each save.
- Full keyboard navigation, labelled inputs, and an accessible name on every icon button.
- Every client offers the same features: edit and delete, recovery, live TOTP, custom fields, backup and restore, and changing the master password.

### PR9 `feat/backend-quotas`
- [ ] Page the sync response. Add per-account quotas on item count and bytes.

## Open questions for the owner
- Whether PR6 (an item format change) and PR9 (an API change) belong in v0.2.
