//! Account keys: registration, login, unlock, recovery, password change (design.md §1.1, §1.3).

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, b64, unb64, KdfParams, Key, KeyPair};
use crate::Error;

pub const MIN_PASSWORD_CHARS: usize = 12;

const INFO_AUTH: &str = "piry/v1/auth";
const INFO_KEK: &str = "piry/v1/kek";
const INFO_RECOVERY_AUTH: &str = "piry/v1/recovery-auth";
const INFO_RECOVERY_KEK: &str = "piry/v1/recovery-kek";
pub(crate) const AAD_ACCOUNT_KEY: &[u8] = b"piry/v1/account-key";
pub(crate) const AAD_PRIVATE_KEY: &[u8] = b"piry/v1/private-key";

/// What the server needs to create an account. All fields are base64; none is secret
/// to the server except `auth_key`/`recovery_auth`, which it stores only as SHA-256.
/// Those two are wiped on drop, and Debug prints only the KDF params.
#[derive(Clone, Serialize, Deserialize)]
pub struct Registration {
    pub email: String,
    pub kdf: KdfParams,
    pub salt: String,
    pub auth_key: Zeroizing<String>,
    pub recovery_auth: Zeroizing<String>,
    pub wrapped_by_password: String,
    pub wrapped_by_recovery: String,
    pub public_key: String,
    pub wrapped_private_key: String,
}

/// The wrapped key material the server returns after login.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountBundle {
    pub wrapped_by_password: String,
    pub public_key: String,
    pub wrapped_private_key: String,
}

/// Unlocked account: lives only in client memory.
pub struct Unlocked {
    pub account_key: Key,
    pub private_key: Key,
    pub public_key: [u8; 32],
}

/// Keys derived from the master password.
pub struct PasswordKeys {
    /// Sent to the server as the login credential (base64).
    pub auth_key: Key,
    /// Never leaves the client.
    pub kek: Key,
}

/// New password material to send to `POST /v1/password`. `auth_key` is wiped on
/// drop, and Debug prints only the KDF params.
#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordChange {
    pub kdf: KdfParams,
    pub salt: String,
    pub auth_key: Zeroizing<String>,
    pub wrapped_by_password: String,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("kdf", &self.kdf)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChange")
            .field("kdf", &self.kdf)
            .finish_non_exhaustive()
    }
}

pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub fn check_password(password: &str) -> Result<(), Error> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::WeakPassword);
    }
    Ok(())
}

pub fn derive_password_keys(
    password: &str,
    salt: &[u8],
    kdf: KdfParams,
) -> Result<PasswordKeys, Error> {
    let master = crypto::argon2id(password, salt, kdf)?;
    Ok(PasswordKeys {
        auth_key: crypto::hkdf(&master, INFO_AUTH),
        kek: crypto::hkdf(&master, INFO_KEK),
    })
}

/// Prelogin params come from the server, so refuse a downgrade before spending CPU.
pub fn derive_password_keys_checked(
    password: &str,
    salt_b64: &str,
    kdf: KdfParams,
) -> Result<PasswordKeys, Error> {
    kdf.check()?;
    let salt = unb64(salt_b64)?;
    if salt.len() < 16 {
        return Err(Error::Format);
    }
    derive_password_keys(password, &salt, kdf)
}

/// Recovery key as shown to the user: 52 base32 chars in groups of 4.
pub fn format_recovery_key(k: &Key) -> String {
    let s = BASE32_NOPAD.encode(k.as_bytes());
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("base32 is ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn parse_recovery_key(s: &str) -> Result<Key, Error> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    let bytes = Zeroizing::new(
        BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| Error::RecoveryKey)?,
    );
    Key::from_slice(&bytes).map_err(|_| Error::RecoveryKey)
}

pub struct RecoveryKeys {
    pub auth: Key,
    pub kek: Key,
}

pub fn derive_recovery_keys(recovery_key: &Key) -> RecoveryKeys {
    RecoveryKeys {
        auth: crypto::hkdf(recovery_key, INFO_RECOVERY_AUTH),
        kek: crypto::hkdf(recovery_key, INFO_RECOVERY_KEK),
    }
}

/// A fresh recovery key for an existing account key: `(shown_once, recovery_auth_b64,
/// wrapped_by_recovery_b64)`. Used when a local vault turns on sync, so the
/// server-side recovery credential is never derived from a key that sat in a local file.
pub fn new_recovery(account_key: &Key) -> (String, Zeroizing<String>, String) {
    let recovery_key = Key::random();
    let rk = derive_recovery_keys(&recovery_key);
    (
        format_recovery_key(&recovery_key),
        Zeroizing::new(rk.auth.to_b64()),
        b64(&crypto::wrap_key(&rk.kek, account_key, AAD_ACCOUNT_KEY)),
    )
}

/// Create a new account. Returns what to send to the server, the recovery key to
/// show the user once, and the unlocked keys.
pub fn register(
    email: &str,
    password: &str,
    kdf: KdfParams,
) -> Result<(Registration, String, Unlocked), Error> {
    check_password(password)?;
    let salt = crypto::random_bytes::<16>();
    let pk = derive_password_keys(password, &salt, kdf)?;
    let recovery_key = Key::random();
    let rk = derive_recovery_keys(&recovery_key);
    let account_key = Key::random();
    let pair = KeyPair::generate();

    let reg = Registration {
        email: normalize_email(email),
        kdf,
        salt: b64(&salt),
        auth_key: Zeroizing::new(pk.auth_key.to_b64()),
        recovery_auth: Zeroizing::new(rk.auth.to_b64()),
        wrapped_by_password: b64(&crypto::wrap_key(&pk.kek, &account_key, AAD_ACCOUNT_KEY)),
        wrapped_by_recovery: b64(&crypto::wrap_key(&rk.kek, &account_key, AAD_ACCOUNT_KEY)),
        public_key: b64(&pair.public),
        wrapped_private_key: b64(&crypto::wrap_key(
            &account_key,
            &pair.secret,
            AAD_PRIVATE_KEY,
        )),
    };
    let unlocked = Unlocked {
        account_key,
        private_key: pair.secret.clone(),
        public_key: pair.public,
    };
    Ok((reg, format_recovery_key(&recovery_key), unlocked))
}

fn unlock_with(
    kek: &Key,
    wrapped_account_key: &str,
    bundle: &AccountBundle,
) -> Result<Unlocked, Error> {
    let account_key = crypto::unwrap_key(kek, &unb64(wrapped_account_key)?, AAD_ACCOUNT_KEY)?;
    let private_key = crypto::unwrap_key(
        &account_key,
        &unb64(&bundle.wrapped_private_key)?,
        AAD_PRIVATE_KEY,
    )?;
    let public_key = checked_public_key(&private_key, bundle)?;
    Ok(Unlocked {
        account_key,
        private_key,
        public_key,
    })
}

/// The server stores our public key in plaintext. Recompute it from the private key
/// and refuse a mismatch, so a tampered bundle cannot make us seal shares to someone else.
pub fn checked_public_key(private_key: &Key, bundle: &AccountBundle) -> Result<[u8; 32], Error> {
    let public_key = crypto::public_from_secret(private_key);
    if unb64(&bundle.public_key)? != public_key {
        return Err(Error::Decrypt);
    }
    Ok(public_key)
}

/// Unlock with the password-derived KEK.
pub fn unlock(kek: &Key, bundle: &AccountBundle) -> Result<Unlocked, Error> {
    unlock_with(kek, &bundle.wrapped_by_password, bundle)
}

/// Unlock with the recovery KEK and the server's `wrapped_by_recovery`.
pub fn unlock_with_recovery(
    recovery_kek: &Key,
    wrapped_by_recovery: &str,
    bundle: &AccountBundle,
) -> Result<Unlocked, Error> {
    unlock_with(recovery_kek, wrapped_by_recovery, bundle)
}

/// Rewrap the account key under a new password. Items are untouched.
pub fn change_password(
    account_key: &Key,
    new_password: &str,
    kdf: KdfParams,
) -> Result<PasswordChange, Error> {
    check_password(new_password)?;
    let salt = crypto::random_bytes::<16>();
    let pk = derive_password_keys(new_password, &salt, kdf)?;
    Ok(PasswordChange {
        kdf,
        salt: b64(&salt),
        auth_key: Zeroizing::new(pk.auth_key.to_b64()),
        wrapped_by_password: b64(&crypto::wrap_key(&pk.kek, account_key, AAD_ACCOUNT_KEY)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Small params keep tests fast; production uses KdfParams::default().
    const FAST: KdfParams = KdfParams { m: 256, t: 1, p: 1 };

    fn bundle(r: &Registration) -> AccountBundle {
        AccountBundle {
            wrapped_by_password: r.wrapped_by_password.clone(),
            public_key: r.public_key.clone(),
            wrapped_private_key: r.wrapped_private_key.clone(),
        }
    }

    /// Pins password → auth_key/kek so a change to normalization, Argon2id wiring or
    /// HKDF labels breaks loudly. Cross-checked against libargon2 + pyca/cryptography
    /// by `core/tests/crosscheck_vectors.py`.
    #[test]
    fn password_derivation_vector() {
        let pk = derive_password_keys("correct horse battery staple", &[7u8; 16], FAST).unwrap();
        assert_eq!(pk.auth_key.to_b64(), AUTH_VECTOR);
        assert_eq!(pk.kek.to_b64(), KEK_VECTOR);
    }
    const AUTH_VECTOR: &str = "ZjVrzyMIgnbbuqQG6FKTf4kmPiWkBlJ/ym96OwKkovs=";
    const KEK_VECTOR: &str = "zOwTiE8vVTiBb1XhqiM37Ea9xemIiwWPP10/Cub+nhE=";

    #[test]
    fn register_login_unlock_roundtrip() {
        let (reg, _rk, u) =
            register(" Alice@Example.com ", "a long enough password", FAST).unwrap();
        assert_eq!(reg.email, "alice@example.com");
        let pk = derive_password_keys_checked("a long enough password", &reg.salt, FAST);
        // FAST is below the network minimum, so the checked path must refuse it.
        assert!(matches!(pk, Err(Error::WeakKdf)));
        let pk = derive_password_keys("a long enough password", &unb64(&reg.salt).unwrap(), FAST)
            .unwrap();
        assert_eq!(pk.auth_key.to_b64(), *reg.auth_key);
        let u2 = unlock(&pk.kek, &bundle(&reg)).unwrap();
        assert_eq!(u2.account_key, u.account_key);
        assert_eq!(u2.private_key, u.private_key);
        assert_eq!(u2.public_key, u.public_key);
    }

    #[test]
    fn wrong_password_fails_to_unlock() {
        let (reg, _, _) = register("a@b.c", "a long enough password", FAST).unwrap();
        let pk =
            derive_password_keys("wrong password!!", &unb64(&reg.salt).unwrap(), FAST).unwrap();
        assert!(matches!(
            unlock(&pk.kek, &bundle(&reg)),
            Err(Error::Decrypt)
        ));
    }

    #[test]
    fn recovery_then_password_change() {
        let (reg, rk_str, u) = register("a@b.c", "a long enough password", FAST).unwrap();
        // User types it lowercase with spaces.
        let typed = rk_str.replace('-', " ").to_lowercase();
        let rk = derive_recovery_keys(&parse_recovery_key(&typed).unwrap());
        assert_eq!(rk.auth.to_b64(), *reg.recovery_auth);
        let u2 = unlock_with_recovery(&rk.kek, &reg.wrapped_by_recovery, &bundle(&reg)).unwrap();
        assert_eq!(u2.account_key, u.account_key);

        let change = change_password(&u2.account_key, "a brand new password", FAST).unwrap();
        let pk = derive_password_keys("a brand new password", &unb64(&change.salt).unwrap(), FAST)
            .unwrap();
        let mut b = bundle(&reg);
        b.wrapped_by_password = change.wrapped_by_password;
        assert_eq!(unlock(&pk.kek, &b).unwrap().account_key, u.account_key);
    }

    #[test]
    fn debug_output_hides_server_credentials() {
        let (reg, _, u) = register("a@b.c", "a long enough password", FAST).unwrap();
        let change = change_password(&u.account_key, "a brand new password", FAST).unwrap();
        let shown = format!("{reg:?} {change:?}");
        for secret in [&reg.auth_key, &reg.recovery_auth, &change.auth_key] {
            assert!(!shown.contains(secret.as_str()));
        }
    }

    #[test]
    fn swapped_public_key_is_refused() {
        let (reg, _, _) = register("a@b.c", "a long enough password", FAST).unwrap();
        let pk = derive_password_keys("a long enough password", &unb64(&reg.salt).unwrap(), FAST)
            .unwrap();
        let mut b = bundle(&reg);
        b.public_key = b64(&KeyPair::generate().public);
        assert!(matches!(unlock(&pk.kek, &b), Err(Error::Decrypt)));
    }

    #[test]
    fn recovery_key_format() {
        let k = Key::random();
        let s = format_recovery_key(&k);
        assert_eq!(s.chars().filter(|c| *c != '-').count(), 52);
        assert_eq!(parse_recovery_key(&s).unwrap(), k);
        assert!(parse_recovery_key("AAAA-BBBB").is_err());
    }

    #[test]
    fn short_password_rejected() {
        assert!(matches!(
            register("a@b.c", "short", FAST),
            Err(Error::WeakPassword)
        ));
    }
}
