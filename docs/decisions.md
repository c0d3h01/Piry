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
