# Pity desktop (macOS, Windows)

Tauri 2 app. The Rust side (`src-tauri`) links `pity-core` directly, does all networking and storage, and exposes a small set of commands. The UI (`ui/`) is plain HTML/JS with a strict CSP and no Tauri plugins, so the webview cannot touch files, the shell or the network.

- Storage: `prefs.json` (server, email, KDF params, wrapped key bundle) and `vault.json` (ciphertext cache) in the app data dir. The session token is kept in macOS Keychain / Windows Credential Manager.
- Unlock: master password, offline. Auto-locks after 5 minutes idle. Copied secrets are cleared after 30 s.
- HTTPS only: plain `http://` server URLs are refused.

## Build
```sh
cargo install tauri-cli --version '^2' --locked
cd desktop/src-tauri && cargo tauri build      # .app/.dmg on macOS, .msi/.exe on Windows
cargo run -p pity-desktop                       # dev run (Linux needs libwebkit2gtk-4.1-dev)
```
CI builds unsigned bundles for both platforms (`.github/workflows/ci.yml`, job `desktop`).

## Not done yet
- Touch ID / Windows Hello unlock.
- Sharing UI, account recovery UI (core and API support both).
- Code signing and notarization (docs/blockers.md, B4).
