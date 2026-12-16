# Piry threat model

## Assets

| Asset | Where it lives |
|---|---|
| Master password | User's head only. Never stored, never sent. |
| Recovery key | User-held (printed or saved offline). Never sent. |
| Account key (vault key) | In client memory while unlocked. At rest only as ciphertext. |
| Item plaintext (logins, TOTP seeds, cards, identities, notes, API keys) | Client memory while unlocked. |
| X25519 private key (sharing) | Client memory while unlocked; at rest encrypted under the account key. |
| Share keys | Client memory; at rest sealed to each member's public key. |
| Session tokens | Client storage; server stores only SHA-256 of each token. |
| Metadata (email, item count, sizes, revision times, share membership) | Server, in plaintext. |

## Adversaries and what they get

### A1. Server compromise (full D1 + R2 dump, or a malicious operator)
- Gets: emails, KDF salts and parameters, SHA-256 of each auth key, wrapped keys, item ciphertext, share membership, timestamps, sizes.
- Does not get: any plaintext or key. Every key at rest is wrapped under a key derived from the master password (Argon2id) or the recovery key (256-bit random).
- Offline attack: guessing the master password costs one Argon2id (64 MiB, t=3, p=4) per guess. A weak password is still weak; the client enforces a minimum strength (zxcvbn-style score is future work, a 12-character minimum ships now).
- Active malicious server can:
  - Withhold or roll back items (serve an older revision). **Not prevented** in v1. Clients detect a revision going backwards for a cached item and warn.
  - Swap ciphertext between items or accounts. **Prevented**: the item id is bound into the AEAD associated data, so a moved ciphertext fails to decrypt.
  - Substitute a recipient's public key when sharing (MITM). **Mitigated, not prevented**: clients show a key fingerprint that users can compare out of band. Fingerprint pinning (trust on first use) is planned but not built yet (docs/security-review.md, open item 2).
  - Substitute the user's own public key in their account bundle. **Prevented**: clients recompute the public key from the decrypted private key and refuse a mismatch.
  - Inject a fake share. Sealed boxes are anonymous, so the server can create a share the user did not ask for. **Mitigated by design**: shares must be accepted in the UI, and the inviter is shown (sharing UI is not built yet). Data is only at risk if the user then moves items into it.
  - Serve a malicious web client. **Not applicable**: there is no web vault. All clients are installed apps or extensions.

### A2. Network attacker
- TLS (Cloudflare edge) protects transport. Even with TLS broken, the attacker sees what A1 sees, plus the auth key in transit, which lets them log in and read ciphertext, but not decrypt it.

### A3. Stolen or lost device (locked)
- Local cache is the same ciphertext the server holds. Unlock needs the master password or biometrics.
- Biometric unlock stores the account key wrapped by a hardware-backed OS key (Android Keystore with `setUserAuthenticationRequired`, macOS Keychain with biometry access control, Windows Hello / DPAPI). Strength equals the OS's.
- Auto-lock after inactivity (default 5 min) and on screen lock clears keys from memory. On desktop the deadline is enforced in Rust, so it holds even if the UI's timers stop (decisions.md D33). In the extension the service worker enforces it with an alarm and also locks when the screen locks (D41). The user can choose 1 minute to 1 hour, and can have the desktop lock when its window loses focus (D39, D40). Android also locks when the screen turns off (on by default) and, if chosen, when Piry goes to the background (D53).
- Desktop files are readable only by the user on Unix (vault file 0600, folder 0700).

### A4. Malware on an unlocked device, or a compromised OS
- **Out of scope.** It can read memory and keystrokes. We reduce exposure (zeroize keys on lock, clipboard auto-clear after 30 s, and on desktop, in the extension and on Android also on lock and only while it still holds what Piry copied (D42, D52), no secrets in logs) but cannot defend.

### A5. Malicious web page (extension autofill)
- Autofill only fills on an exact registrable-domain match (eTLD+1) and only after a user gesture. No fill into cross-origin iframes. No fill on `http:` pages when the saved URI is `https:`.
- The page never talks to the vault; the content script receives only the selected credential.

### A6. Malicious import file
- Parsers treat input as untrusted: size limits, no code execution, errors without echoing secret values.

### A7. Supply chain
- Only audited or widely reviewed crypto crates (RustCrypto `argon2`, `chacha20poly1305`, `crypto_box`, `hkdf`, `sha2`, `hmac`). Lockfiles committed; CI uses `--locked` / `npm ci`.

### A8. Malicious app on the device (Android autofill)
- An app can report any web domain to the autofill service. Piry trusts the reported domain only from pinned browsers whose signing certificate Android confirms (decisions.md D28). Every other app is matched by its package name (`androidapp://<package>`).
- The page's own scheme is kept, so an `https` login is not offered on an `http` page.
- A fill request does not count as activity, so an app that keeps asking cannot hold the vault open past auto-lock.

## Non-goals (v1)
- Hiding metadata (who shares with whom, item counts, timing).
- Forward secrecy for shares after a member leaves without key rotation. Removing a member, or a member leaving, triggers rotation of that share key by the owner client (see design.md).
- Server-side account recovery. Losing both the master password and the recovery key loses the vault, by design.

## Rules that follow from this model
1. The server never receives a password, the master key, the account key or any plaintext.
2. Nothing secret is logged on any platform. Errors carry codes, not values.
3. No custom crypto primitives or constructions beyond composing audited AEAD/KDF/key-exchange APIs as documented in design.md.
