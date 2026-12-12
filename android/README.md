# Piry for Android

Kotlin + Jetpack Compose. The Rust core is linked through UniFFI (`core/ffi`); Gradle builds it with `cargo ndk` and generates the Kotlin bindings before compiling.

## Build
Requirements: JDK 21, Android SDK (platform 36), NDK 29.0.14206865, Rust with `aarch64-linux-android` and `x86_64-linux-android` targets, `cargo install cargo-ndk`.

```sh
export ANDROID_HOME=~/Android/Sdk ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
./gradlew assembleDebug testDebugUnitTest lintDebug
```

## What is here
- `Vault` (PiryApp.kt): session state, offline unlock, biometric unlock, sync loop. Persists only ciphertext.
- `Keystore.kt`: hardware-backed AES-GCM keys. The biometric key requires a strong biometric per use and is invalidated when enrollment changes.
- `MainActivity.kt`: first-run local vault creation, lock screen with biometric unlock and recovery-key reset, opt-in sync setup (new account or existing), vault list, detail with live TOTP, editor for all item types, password generator, settings. `FLAG_SECURE` blocks screenshots; copied secrets are marked sensitive and cleared after 30 s.
- `autofill/`: `AutofillService` that fills logins whose saved URI matches the page's registrable domain or `androidapp://<package>`. The page's domain is trusted only from pinned browsers (`TrustedBrowsers.kt`, docs/decisions.md D27); any other app is matched by package. When locked it asks to unlock first.

## Not done yet
- Saving new logins from autofill (onSaveRequest is a no-op).
- Sharing UI (the core and API support it).
- Release signing (see docs/blockers.md).
- Instrumented/UI tests: the build environment had no emulator.
