# Decisions

Choices made without explicit sign-off. Each entry: what, why, how to reverse.

## D1. Monorepo layout
`core/` (Rust workspace member), `backend/` (Worker, TypeScript), `android/`, `desktop/`, `extension/`, `docs/`.
A root `Makefile` is the single entry point for lint and test; CI calls the same targets.

## D2. Repository and license
The repo is private. `license = "UNLICENSED"` in Cargo metadata until a license is chosen.

## D3. Auth hash stored as SHA-256, not a second slow hash
`auth_key` is a 256-bit HKDF output of an Argon2id result, so it has full entropy. A fast hash is enough to keep a DB leak from being a login credential, and keeps Worker CPU time low. Reverse: switch to PBKDF2 via WebCrypto in `backend/src/auth.ts`.

## D4. Sharing uses libsodium-style sealed boxes
`crypto_box::seal` (X25519 + XSalsa20-Poly1305) is a standard, widely deployed construction from an audited crate family. HPKE (RFC 9180) would also work; sealed boxes have more cross-platform tooling today.

## D5. Password normalization
Passwords are Unicode NFC-normalized before Argon2id so the same password typed on different platforms yields the same key.

## D6. Sync conflicts keep both copies
On a 409 the losing local edit is saved as a new item named "<name> (conflict)". Safer than last-write-wins for secrets.

## D7. No web vault
All clients are installed apps or extensions. This removes the "server serves malicious JS" attack class.

## D8. Default KDF parameters
Argon2id m=64 MiB, t=3, p=4 (RFC 9106 second recommendation). Stored per account so they can be raised later.

## D9. Crate generation
Core pins the mature RustCrypto line (argon2 0.5, chacha20poly1305 0.10, crypto_box 0.9, hkdf 0.12) rather than the newest pre-1.0 releases, because those are the versions in wide production use. Upgrade together once the new line is stable.

## D10. KDF downgrade floor
Clients refuse server-supplied Argon2id params below m=19 MiB, t=2, p=1 (OWASP minimum) so a malicious server cannot make offline guessing cheap.

## D11. Backend without a framework
The Worker uses a 20-line regex router instead of Hono: the API is small and every dependency is attack surface.

## D12. Account enumeration
Prelogin and login do not reveal whether an email exists. Registration does (409 `email_taken`), and so does `POST /v1/users/key` for signed-in users, since sharing needs it. Accepted trade-off; revisit with email verification.

## D13. Rate limiting in D1
Superseded by D29 for the keys and caps.

Failed logins and recovery attempts are limited to 10 per email per 15 minutes in a D1 table. This needs no extra binding. A Cloudflare rate-limiting rule on `/v1/login` per IP is recommended at deploy time as well.

## D14. Android minimum API 30
`setUserAuthenticationParameters` (per-use strong biometric keys) needs API 30. Android 10 and older are not supported.

## D15. Android dependency versions
Compose BOM 2026.06.01 with AGP 8.13. Newer Compose (1.13) requires compileSdk 37 and AGP 9.1, and SDK 37 was not yet published as a stable platform when this was built. Upgrade together.

## D16. Android session token at rest
The bearer token is encrypted with a non-auth Keystore key. It only grants access to ciphertext, but a stolen token would let someone delete items, so it is not stored in plain prefs.

## D17. Desktop on Tauri 2 with a framework-free UI
One Rust binary for macOS and Windows that links the core directly. The UI is ~300 lines of vanilla JS rendered with `textContent` only, so vault data cannot inject markup. No Tauri plugins are enabled.

## D18. No biometric unlock on desktop yet
Touch ID and Windows Hello need per-platform native code to guard a key the way Android's Keystore does. Storing the account key in the plain OS credential store would be weaker than the password, so desktop is password-only for now.

## D19. Extension keeps the account key in storage.session while unlocked
MV3 service workers are killed after ~30 s idle. Keeping the key only in worker memory would lock the vault constantly. `chrome.storage.session` is memory-only, cleared on browser exit, and not readable by content scripts. Auto-lock (D41) removes it.

## D20. Extension session token in storage.local
The bearer token is stored unencrypted in extension storage (like a cookie). It grants access to ciphertext only. Encrypting it under the account key would force a full login after every restart, since unlock is offline.

## D21. Sender check by URL, not by tab
The worker accepts messages only from URLs under the extension's own origin. Checking `sender.tab` alone would also refuse the popup when it is opened as a tab.

## D22. Import scope
Supported: Bitwarden unencrypted JSON, Chrome CSV, Firefox CSV, 1Password CSV, LastPass CSV. Not supported: Bitwarden account-encrypted exports (only Bitwarden can read them) and 1Password `.1pux`. CSV columns are matched by header name, so column order does not matter. Unknown Bitwarden item types (e.g. SSH keys) are kept as notes with the raw data attached.

## D23. Restore and import add items, never overwrite
Imports and backup restores create new items. Duplicates are possible; nothing existing is replaced or deleted.

## D24. Backups have their own password
A backup is Argon2id + XChaCha20-Poly1305 under a separate backup password, so it can be restored on a fresh account and survives a master password change. Desktop saves to Downloads or uploads to R2 (`PUT /v1/backups/:id`). Android and the extension have the bindings but no UI for it yet.

## D25. Project renamed from Pity to Piry
Renamed everywhere, including the HKDF/AEAD domain strings (`piry/v1/...`), the backup format id and the app ids (`app.piry`). Nothing was deployed or released yet, so no data needed migrating. The pinned key-derivation vectors were recomputed with the independent Python cross-check.

## D26. Local vault first, sync is opt-in
Harshal's ask: no login at startup; secrets are stored on the device by default. The first run on Android, desktop and the extension creates a local vault from a master password (Argon2id + XChaCha20-Poly1305 through the shared core, `core/src/local.rs`) and shows a recovery key. Unlock is offline, by password or (Android) biometrics. Settings has "Turn on sync" with two paths, plus "I already use Piry sync" on the first-run screen for a fresh device.
- The local vault uses the same key hierarchy as a sync account, so creating a sync account uploads the vault as it is: no re-encryption, and the server still sees only ciphertext.
- The device never stores `auth_key` or `recovery_auth`. Both let someone act on a server account (sign in, reset the password), so they are derived only at the moment sync is turned on.
- Turning on sync with a new account rotates the recovery key. The server must store a hash of `recovery_auth`, and the old key may have been written down while the vault was local only; a fresh one keeps the server credential from ever depending on it. The UI says the old key stops working.
- Signing in to an existing account from a device that has its own vault merges: the local vault's own items are copied into the account as new items (re-encrypted under its key), and that account's master password is used from then on. Biometric unlock is turned off when the account key changes. Duplicates are possible, consistent with D23.
- Turning sync off signs out and keeps the vault on the device. "Erase vault" deletes it, and warns harder when sync is off because no other copy exists.
- The recovery key resets the password offline only while sync is off. With sync on, a password change must go through the server so other devices keep working; that flow has no UI yet.
- The extension has no recovery-key reset screen yet (Android and desktop do). Biometric unlock stays Android-only (D18).
- Installs that were already signed in keep working: their stored prelogin params and bundle are turned into a local header on first launch.

## D27. Cap on total Argon2 cost
`KdfParams::check` also refuses parameters whose memory times passes exceeds 3 GiB (`KdfParams::MAX_COST`, in KiB). The separate bounds (m up to 1 GiB, t up to 100) allowed 1 GiB at t=100, so a server's prelogin answer, an edited local header or a backup file could make one unlock take minutes. The cap still admits the default (64 MiB, t=3, 1/16 of the cap), the 1 GiB maximum at t=3, and the minimum memory at t=100. To raise it, change `MAX_COST`. Clients only read parameters within the cap, so a higher value needs every client updated before any account or backup uses it. The backend's register check does not apply the cap yet.

## D28. Android autofill trusts web domains only from pinned browsers
Any app can put any `webDomain` in its view tree. Before this change, an app could claim to be `bank.com` and get that login. Autofill now trusts `webDomain` only from seven browsers: Chrome, Firefox, Brave, Edge, Samsung Internet, DuckDuckGo and Vivaldi. Both the package name and the SHA-256 of its signing certificate must match, and Android checks the certificate with `PackageManager.hasSigningCertificate` (`android/.../autofill/TrustedBrowsers.kt`). Every other app is matched by `androidapp://<package>` only. That includes apps that show a login page in a WebView.
- Digests come from Google's Credential Manager list of privileged browsers, https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json. Only the release certificate of each stable package is pinned. The vendors' own `assetlinks.json` files agree for Firefox (accounts.firefox.com), Brave (brave.com), Edge (login.microsoftonline.com) and DuckDuckGo (duckduckgo.com). The Chrome entry is Google's own. For Samsung Internet and Vivaldi, Google's list is the only source. The Bitwarden and KeePassDX lists are byte-for-byte copies of Google's, so they do not count as a second source.
- Beta, nightly and other channels are left out to keep the list short. To add one, take its release digest from the same file, for example `curl -s https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json | jq -r '.apps[].info | select(.package_name=="com.chrome.beta") | .signatures[] | select(.build=="release") | .cert_fingerprint_sha256'`. Then add the package to `TrustedBrowsers.pinned` and to `<queries>` in the manifest. Android 11+ hides undeclared packages, and `TrustedBrowsersTest` checks that the two lists match.
- `hasSigningCertificate` also accepts a certificate from the app's proven rotation history. A browser that rotates its signing key with APK Signature Scheme v3 therefore stays trusted.
- The page's own scheme is kept. A browser that reports a domain without a scheme gets `http`, because that is how Android reads it (`AssistStructure.ViewNode.setWebDomain`). The core never offers an `https` login on an `http` page, so in that case the user gets no fill rather than a forced `https`. Any scheme other than `http` or `https` fills nothing.
- To reverse: remove the `trustedBrowser` check in `FillTarget.of` (not recommended), or replace the pinned list with a Digital Asset Links check of each app.

## D29. Rate limits keyed by email and IP, with a per-IP cap
D13 keyed failures by email alone, so anyone could lock an owner out by failing 10 logins with their email. Failures are now keyed by email and client IP together, and each IP also has a cap of 100 login and recover attempts across all emails (design.md §3.1). There is no global per-email cap, because a botnet could use one to lock out any account. Many IPs can therefore guess one account's password in parallel. Each guess still costs the attacker one Argon2id run, and the WAF rule from security-review.md is the second line. Each limit is a single upsert with `RETURNING count`, so parallel requests cannot pass a cap. To go back to per-email limits, change the key in `verify` in `backend/src/auth.ts`.

## D30. Backup uploads need Content-Length
`PUT /v1/backups/:id` streams the body to R2 through a `FixedLengthStream` instead of buffering up to 64 MiB in the Worker. R2 needs the length up front, so a request without `Content-Length` gets `411`, and one whose body does not match it gets `400`. Every client sends a fixed-size body, so none is affected. To drop the requirement, buffer the body with `readBody` again and accept the memory cost.

## D31. A member can leave a share
A member deletes their own membership with `DELETE /v1/shares/:id/members/:own_account_id`. The owner cannot leave. Ownership transfer and share deletion are future work. The server does not force key rotation when a member leaves. As with a removal, the owner client should rotate the share key (design.md §5).

## D32. Desktop keeps the whole vault in one file and never overwrites one it cannot read
The desktop app stored the header in `prefs.json` and the items in `vault.json`, written one after the other. A crash between the two writes could pair a new header with items encrypted under the old account key, which loses those items for good after signing in to an existing account. A `prefs.json` that failed to parse was treated as a new install, so the next "Create vault" overwrote the real one.
- Everything now lives in `local-vault.json` (header, sync server and email, item cache), written to a temporary file, flushed, renamed over the old file, and the folder flushed. The file is mode 0600 and the folder 0700 on Unix.
- The v0.1 files are still read. The first save writes the new file and then deletes them. If a crash leaves both, the new file wins.
- A file that cannot be read, a header that fails `LocalHeader::from_json`, or items without a header put the app in a "damaged" state (or "unsupported" for a newer header version). The app shows the data folder and writes nothing there. `create` refuses whenever any vault file exists. There is no in-app "start over" button yet. The user moves the files away by hand.
- Reverse: read `local-vault.json` and write the two files again. Nothing in the format depends on desktop alone; the header and cache are the same JSON the core already produces.

## D33. Desktop: network calls run outside the state lock, and auto-lock is enforced in Rust
Every desktop command used to hold one mutex for its whole run, so a sync stuck on a slow server (up to 30 s per request) also held up "Lock", and auto-lock was only a JavaScript timer.
- The state mutex is held only for local work. Sync, turning sync on or off, erase and backup upload take a copy of the client (`Client::open_with_account_key` with the cached items, no Argon2id), do the network calls without the lock, then put the result back. If the vault was locked meanwhile it stays locked, and only the stored items are updated, so what the server accepted is not sent again.
- A second mutex lets one change happen at a time. Saving, deleting, importing and restoring wait for a sync in progress instead of being overwritten by it. Lock, status, list and get never wait for it.
- The deadline (5 minutes) lives in Rust. Every command checks it first, a background thread checks it every 5 seconds, and the UI reports activity with a `touch` command at most every 10 seconds. The UI timer only brings up the lock screen.
- Cost: while a network call is in flight after a lock, its copy of the keys stays in memory until the call returns. Argon2id work (unlock, recovery) still runs under the state lock, so "Lock" can wait about a second for it.
- Reverse: hold the state mutex in each command again. PR5 is meant to move the sync loop into the core as a state machine, which would let the platform apply each step under the lock instead of using a copy.

## D34. Desktop asks for the master password before erasing the vault or exporting plaintext
An unlocked window was enough to delete a vault that may exist nowhere else, or to write every password to Downloads in plain text. Both now take the master password, checked with Argon2id against the stored header outside the state lock. Exports (plaintext and encrypted) are created new with mode 0600 on Unix and never overwrite an existing file. The extension asks for it too since D45. Android still asks for a second click only; PR8c brings it in line.
- Reverse: drop the `check_password` calls in `App::erase` and `App::export`.

## D35. The core owns the item schema and the shared defaults
Each client kept its own field list per item type, its own list of fields to mask, its own type labels, and its own generator, auto-lock and clipboard settings. The lists had drifted. No client masked an API key's `key`, and the extension did not mask an empty TOTP field.
- `core/src/schema.rs` holds them once (design.md §2.1). Desktop, the extension and Android read it at startup.
- Visible changes: the API key's `key` is masked, and desktop and Android edit it in a password field. Labels are the core's, so the login's `uris` reads "websites" in detail views, the extension's copy notices read "exp month" rather than "exp_month", and Android's "Websites (one per line)" is now "websites (one per line)".
- There is no separate multi-line flag. A `list` field is the only kind that takes several lines.
- Reverse: change a label or a flag in `schema.rs`. To let one client differ, add an override in that client instead of copying the table back.

## D36. The core drives sync and turning on sync as flows that do no I/O
Each platform had its own sync loop (desktop through `Client::sync`, the extension in `sync.js`, Android in `Vault.sync`) and its own register, prelogin and login sequence. They differed in small ways: which statuses counted as success, where the email was normalized, and how errors read.
- `core/src/flow.rs` (design.md §4.1) now names every request and reads every answer. The requests on the wire are unchanged. `core/tests/wire.rs` pinned them before the move and passes unchanged after it.
- A flow is a state machine fed one answer at a time, not a function that takes an HTTP callback. The core is synchronous and the extension's `fetch` is not, so the core cannot call `fetch` and wait for it. Fed one answer at a time, a flow lets each platform wait its own way: blocking calls on desktop and on Android's worker thread, `await` in the extension.
- A flow takes the client as an argument at each step instead of holding it. The client keeps one owner on every platform, so the wasm and UniFFI client objects did not have to change.
- Errors read the same everywhere: the server's `error` code, or `server error <status>`. Desktop sync used to say "server answered <status>", and the extension "sync failed: <status>" or "push failed: <status>". Android still shows the code, or "Server error <status>".
- Desktop still syncs on a copy of the client (D33). A flow would let it apply each answer under the state lock instead. That changes how edits made during a sync interleave, so it is left for its own change.
- Reverse: restore `Client::sync` and the removed wasm and UniFFI sync bindings from before this change, and call them from each platform again.

## D37. One design token file, generated per client, in the tactical console style
The redesign follows direction A from the UI prototypes: a dark console with an amber accent, a status strip, monospace for data, and system font stacks only, since the CSP allows no external fonts. Each client used to carry its own colours and spacing.
- `design/tokens.json` holds colour, type, spacing, radius, size and motion. `design/tokens.mjs` writes `desktop/ui/tokens.css`, `extension/src/tokens.css` and Android's `Tokens.kt`. Run `make tokens` after editing the JSON.
- `make tokens-check` runs in `make lint` and in CI. It fails when a generated file differs from what the JSON produces, or when a text and background pair listed under `contrast` falls below its WCAG AA minimum.
- The extension's popup uses the same CSS, written to `extension/src/tokens.css`. Android has its own emitter, a Kotlin Compose theme written to `android/app/src/main/java/app/piry/ui/theme/Tokens.kt` (D50).
- Reverse: delete `design/`, the two make targets and the CI step, and edit `tokens.css` by hand.

## D38. Master password strength comes from zxcvbn in the core
The desktop only checked a minimum length, so `password1234` passed.
- `core/src/strength.rs` wraps the `zxcvbn` crate (3.1, maintained, no network, default features off). It returns a 0 to 4 score, a warning and suggestions. Acceptable means a score of 3 or more and at least `MIN_PASSWORD_CHARS` characters. Only the first 100 characters are scored, which bounds the time.
- The desktop shows it as a meter and enables Create and Reset only for an acceptable password. The core does not refuse a weak password in `create` or `recover`, so other clients, imports and tests are unchanged.
- zxcvbn copies the password into strings it does not zeroize. They live in the same process that already holds the password, for the length of one estimate.
- Reverse: remove the `strength` command and the meter, and drop the crate.

## D39. The auto-lock interval is a preference stored with the local vault
Auto-lock was fixed at 5 minutes.
- `Prefs { autoLockSecs, lockOnBlur }` is saved in `local-vault.json` next to the header. The choices are the core's `auto_lock_choices_secs` (1, 5, 15, 30 and 60 minutes). `set_prefs` needs an unlocked vault and refuses any other value. A stored value off the list reads as the default, so a hand-edited file cannot disable auto-lock or break the vault.
- The Rust deadline (D33) uses the stored interval. Signing in to an existing account keeps the local preferences.
- Preferences are not encrypted. Anyone who can write the file can set the interval to one hour, but they could also replace the app.
- Reverse: drop `prefs` from the stored file and use the core default again.

## D40. Lock on blur runs in the page and is off by default
"Lock when the window loses focus or is minimized" locks on the window's `blur` and on the page becoming hidden.
- It lives in the page because only the page knows when it opened a file chooser or the print dialog, which also take the focus. The page holds the blur lock while one of them is open.
- It is off by default. Copying a password and switching to the browser to paste it would lock the vault every time.
- If the page stops running, the blur lock does not fire. The Rust deadline still does.
- Reverse: remove the listeners in `session.js` and the `lockOnBlur` field, or move the check to Tauri's `WindowEvent::Focused` in Rust.

## D41. Extension auto-lock: the user's interval, enforced by the service worker, and screen lock
The extension locked after a fixed 5 minutes, checked when the popup asked for something.
- The interval is one of the core's `auto_lock_choices_secs`, saved as `prefs.autoLockSecs` in `storage.local` like desktop's (D39). A value off the list reads as the default.
- The deadline lives in `storage.session` next to the account key, with a `chrome.alarms` alarm at that time. Every handler that uses the vault moves it. The popup reports typing and clicks at most every 10 seconds, and while the recovery key is on screen. Reading a TOTP code does not count, so an open item cannot hold the vault open. A worker that wakes after the deadline locks before it answers.
- `chrome.idle.onStateChanged` locks on `"locked"`, which Chrome reports when the screen locks and, on most systems, on sleep. `"idle"` is left to the deadline: it fires after a system-wide idle time that Piry does not choose. Firefox may not report `"locked"` at all, so there the deadline is what locks.
- Lock on blur (D40) does not apply: the popup closes when it loses focus, and the vault stays unlocked behind it by design.
- Reverse: drop the `prefs` read and the idle listener in `background.js`.

## D42. The extension clears the clipboard from the service worker, only if it still holds Piry's value
The popup used to clear the clipboard with a timer, which stopped when the popup closed, so a copied password usually stayed on the clipboard.
- On copy the popup writes the value and sends the worker a label and the SHA-256 digest of the value, never the value. The worker keeps them in `storage.session` and sets a `chrome.alarms` alarm for `clipboard_clear_secs` (30 s). Alarms fire at most every 30 s in packed extensions, so this is the shortest delay they allow.
- When the alarm fires, or on lock, the worker opens an offscreen document (`reasons: ["CLIPBOARD"]`). It reads the clipboard with `execCommand("paste")` and empties it only if the digest matches, then the worker closes it. A service worker has no DOM, and MV3 gives it no other way to read the clipboard.
- That needs the `clipboardRead` and `clipboardWrite` permissions, and Chrome warns at install that Piry can read and modify data you copy and paste. Without `clipboardRead`, or where reading fails, the worker empties the clipboard anyway: losing something the user copied since is better than leaving a secret there.
- Firefox runs the background as an event page with a DOM, so it does the same work in the background page.
- The popup shows the countdown in its status strip and can clear early. Locking clears it too.
- Reverse: drop the offscreen document and the two permissions, and clear from the popup only.

## D43. An unconfirmed recovery key waits in storage.session
Creating a vault (and turning on sync with a new account) shows the recovery key once. The popup closes whenever it loses focus, for example when the user switches to a password manager or a notes app to save the key, and the key used to be lost with it.
- The worker keeps the new key in `storage.session` until the user retypes a group and confirms. A reopened popup shows the same key. Confirming or locking removes it.
- It is the same exposure as the account key next to it (D19): memory only, gone when the browser closes, not readable by content scripts, and only while the vault is unlocked.
- Reverse: return the key from `create` and `enableSyncNew` and drop `pendingRecoveryKey`.

## D44. The extension asks for its sync server's origin only, and only while sync is on
The manifest granted `https://*.workers.dev/*` at install, which covers every Worker on Cloudflare's shared domain, not only Piry's. The Worker no longer answers there anyway (`workers_dev` is off).
- `host_permissions` is gone. `optional_host_permissions` keeps `https://*/*` so the popup can ask for the one origin the user typed, when they turn on sync. Turning sync off gives it back.
- If the permission is missing later (removed in the browser's settings), sync stops with a clear error and Settings offers "Allow access" to ask again.
- Fill still uses `activeTab`, which a click on the toolbar button grants for that tab.
- Reverse: put a `host_permissions` entry back in `manifest.json`.

## D45. The extension asks for the master password before erasing the vault
Desktop does since D34. Erasing in the extension now needs the guard lifted and the master password, checked with Argon2id against the stored header in the worker.
- Reverse: drop the password from the `erase` handler and the dialog.

## D50. Android's Compose theme is generated from the design tokens
The Android app used stock Material colours.
- `design/tokens.mjs` also writes `android/app/src/main/java/app/piry/ui/theme/Tokens.kt`: one `PiryTokens` object whose names are the CSS names in camelCase (`--color-line-soft` is `colorLineSoft`). Colours become `Color(0xAARRGGBB)`, sizes `.sp` and `.dp`, line heights and tracking `.em`, easing `CubicBezierEasing`. `make tokens-check` covers it like the CSS.
- Font stacks map to the platform's generic families (`FontFamily.Monospace`, `FontFamily.SansSerif`). No font is bundled or downloaded.
- `Theme.kt` maps the tokens onto a Material 3 dark scheme. Body text is one step larger than on desktop, and a `size.touch` token (48) sets the minimum touch target.
- Reverse: drop the Kotlin target from `tokens.mjs` and write the theme by hand.

## D51. The sync server must use https; debug builds also allow http to this machine
Android accepted any server address and sent the master-password-derived `auth_key` to it.
- `ServerUrl.parse` accepts `https://` only. Debug builds also accept `http://` to `localhost`, `127.0.0.1` and `10.0.2.2` (the emulator's address for the host), for `wrangler dev`. The address may not carry a user, query or fragment, and is stored without a trailing slash.
- A debug-only `network_security_config.xml` (`src/debug/res/xml`) permits cleartext to the same three hosts. Release builds keep Android's default, which refuses cleartext.
- Reverse: edit `LOCAL_HOSTS` and the debug network config together.

## D52. Android clears the clipboard only if it still holds Piry's copy
Clearing the clipboard unconditionally after 30 seconds would wipe whatever the user copied since.
- Each copy carries a random tag in its `ClipDescription` extras, next to `EXTRA_IS_SENSITIVE`. Clearing reads only the description, which needs no focus and does not make Android show its "pasted" notice, and clears when the tag matches.
- When Piry is in the background, Android hides the clipboard from it (the description reads as null). Piry then clears anyway: the clipboard cannot be checked, and losing a later copy is better than leaving a password there.
- The clear runs after the core's `clipboard_clear_secs`, on lock, and from an `AlarmManager` alarm with the tag kept in preferences, so it still runs if Android ends the process first.
- Reverse: drop the tag check in `ClipboardRule` and clear unconditionally.

## D53. Android's lock preferences
- The auto-lock interval is one of the core's `auto_lock_choices_secs`, saved in `SharedPreferences`. A value off the list reads as the default, as on desktop (D39). It is checked on resume, before autofill, and by a 5-second watchdog while the vault is open, using `elapsedRealtime`, which keeps counting in deep sleep.
- Locking when the screen turns off is on by default: it is a clear sign the user has stepped away.
- Locking when Piry goes to the background is off by default, as on desktop (D40). Opening the system file picker holds it until Piry is back in front.
- The recovery key screen keeps the screen on and the vault open while it shows, because writing 52 characters down takes longer than the shortest interval. Turning the screen off still locks, and the key is then gone from memory.
- Reverse: change the defaults in `Vault`.

## D54. MainActivity handles configuration changes itself
Rotating the phone recreates the activity, and Compose then keeps state only through the saved-state bundle, which would put typed passwords and the recovery key into it.
- The manifest declares `configChanges` for rotation, screen size, keyboard, density, font scale, night mode and locale, so the activity and its composition survive them. Nothing in the UI uses `rememberSaveable`.
- If Android does recreate the activity, typed text is lost and the screen starts from the vault's state.
- Reverse: remove `configChanges` and move non-secret state to `rememberSaveable`.

## D55. Android backups are files the user picks, and the recovery key is copied, not printed
- Encrypted backups, restores, imports and the plaintext export go through the system file picker (Storage Access Framework). Files over 16 MiB are refused rather than read into memory.
- Android does not upload backups to the sync server yet. The desktop's upload stays the only one.
- The recovery key screen offers Copy (cleared like any copied secret) but not Print.
- The plaintext export asks for the master password first, as on desktop (D34).
- Reverse: add an upload button that sends `createBackup` output to `PUT /v1/backups/<id>`, and a print path through `PrintManager`.

## D56. Android shows errors as sentences and never shows other exceptions' text
- Server error codes (`bad_credentials`, `email_taken`, `rate_limited`, `unauthenticated`) and the core's coarse reasons map to sentences. A decryption failure becomes the caller's message, such as "Wrong master password." or "Wrong backup password."
- Any other exception shows "Something went wrong.", because its message can quote input, which may be vault data.
- A vault that locked while an operation ran ends it silently.
- Reverse: edit `AppUi.message`.

## D90. Ice identity: pure black, one sky-blue accent, the cipher-grid logo

- **What:** The owner chose the cipher-grid mark in the "Ice" colourway (white to sky blue on pure black). `design/tokens.json` now carries a neutral pure-black palette with `#7dd3fc` as the single accent, 4/6/10 px radii, and a 208 px left drawer; the mono face is kept only for secrets and codes. `design/logo.svg` is the master mark; the desktop, extension and Android launcher icons are generated from it.
- **Why:** The orange tactical look was judged too bold. A neutral black surface with one cool accent reads as calmer and keeps contrast high (the token check still enforces it).
- **Reverse:** Restore the colour block, radii and sizes in `design/tokens.json` from git history, run `node design/tokens.mjs`, and restore the icon files.
