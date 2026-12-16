# Piry for Android

Kotlin + Jetpack Compose. The Rust core is linked through UniFFI (`core/ffi`); Gradle builds it with `cargo ndk` and generates the Kotlin bindings before compiling.

## Build
Requirements: JDK 21, Android SDK (platform 36), NDK 29.0.14206865, Rust with `aarch64-linux-android` and `x86_64-linux-android` targets, `cargo install cargo-ndk`.

```sh
export ANDROID_HOME=~/Android/Sdk ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
./gradlew assembleDebug testDebugUnitTest lintDebug
```

## What is here
- `Vault` (PiryApp.kt): session state, offline unlock, biometric unlock, sync, lock preferences, auto-lock watchdog, lock on screen off or in the background. Persists only ciphertext.
- `Keystore.kt`: hardware-backed AES-GCM keys. The biometric key requires a strong biometric per use and is invalidated when enrollment changes.
- `Clipboard.kt`, `ClipboardRule.kt`: copied secrets are marked sensitive and cleared after 30 s or on lock, only if the clipboard still holds Piry's copy (docs/decisions.md D52).
- `ServerUrl.kt`: the sync server must use https; debug builds also allow http to localhost and the emulator host (D51).
- `MainActivity.kt`: the single activity. `FLAG_SECURE` blocks screenshots; it handles configuration changes itself so typed secrets never go into saved state (D54).
- `ui/`: the tactical console UI, one file per screen. `Route.kt` maps each screen to a vault state; `App.kt` holds shared UI state and the status strip's data; `Components.kt` the controls; `theme/Tokens.kt` is generated from `design/tokens.json` by `make tokens` (D50).
  - First run: create a local vault with a strength meter, then the recovery key, confirmed by typing one group back. Or sign in to an existing sync account.
  - Lock screen with biometric unlock and recovery-key reset.
  - Vault list with search and type filters, item details with masked secrets and a live TOTP ring, an editor for every item type with the password generator.
  - Settings: auto-lock interval, lock triggers, biometrics, master password change (local vaults), sync on and off, import, encrypted backup and restore, plaintext export, erase.
- `autofill/`: `AutofillService` that fills logins whose saved URI matches the page's registrable domain or `androidapp://<package>`. The page's domain is trusted only from pinned browsers (`TrustedBrowsers.kt`, docs/decisions.md D28); any other app is matched by package. When locked it asks to unlock first.

## Not done yet
- Saving new logins from autofill (onSaveRequest is a no-op).
- Sharing UI (the core and API support it).
- Changing the master password of a sync account, uploading backups to the sync server, and printing the recovery key (D55).
- Release signing (see docs/blockers.md).
- Instrumented/UI tests and screenshots: the build environment had no emulator. Pure rules (routes, server addresses, clipboard ownership, auto-lock, filters, recovery-key confirmation) have JVM tests.
