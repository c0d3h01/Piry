//! Local vault: the primary mode (docs/decisions.md D26). A vault is created and
//! unlocked on the device with no server and no account. Sync is optional and can be
//! turned on later, either by creating a sync account from the local vault or by
//! signing in to an existing account and merging the local items into it.
//!
//! The key hierarchy is the same as a synced account (design.md §1.1): Argon2id over
//! the master password gives a KEK that wraps a random account key, which wraps item
//! keys. The header written to disk holds only wrapped keys, the salt and public values.

use serde::{Deserialize, Serialize};

use crate::account::{self, AccountBundle, Registration, Unlocked};
use crate::client::{Client, Prelogin};
use crate::crypto::{self, b64, unb64, KdfParams, Key, KeyPair};
use crate::Error;

pub const HEADER_VERSION: u32 = 1;

/// Everything needed to unlock a vault offline. Safe to store unencrypted:
/// it holds no plaintext key and nothing that authenticates to a server.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalHeader {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt: String,
    pub bundle: AccountBundle,
    /// The account key wrapped by the recovery key. Present for vaults created on
    /// this device; absent after signing in to an existing sync account, whose
    /// recovery goes through the server.
    #[serde(default)]
    pub wrapped_by_recovery: Option<String>,
}

impl LocalHeader {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("header serializes")
    }

    pub fn from_json(s: &str) -> Result<Self, Error> {
        let h: LocalHeader = serde_json::from_str(s).map_err(|_| Error::Format)?;
        if h.version != HEADER_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        Ok(h)
    }

    /// Header for a device that signed in to an existing sync account.
    pub fn from_login(prelogin: &Prelogin, bundle: AccountBundle) -> Self {
        LocalHeader {
            version: HEADER_VERSION,
            kdf: prelogin.kdf,
            salt: prelogin.salt.clone(),
            bundle,
            wrapped_by_recovery: None,
        }
    }
}

/// Body for `POST /v1/register` built from a local vault, plus the updated header
/// and the new recovery key to show once.
pub struct SyncSignup {
    pub registration: Registration,
    pub header: LocalHeader,
    pub recovery_key: String,
}

/// Create a vault on this device. Returns the unlocked client, the header to
/// store, and the recovery key to show once.
pub fn create(password: &str) -> Result<(Client, LocalHeader, String), Error> {
    create_with(password, KdfParams::default())
}

fn create_with(password: &str, kdf: KdfParams) -> Result<(Client, LocalHeader, String), Error> {
    account::check_password(password)?;
    let salt = crypto::random_bytes::<16>();
    let pk = account::derive_password_keys(password, &salt, kdf)?;
    let account_key = Key::random();
    let pair = KeyPair::generate();
    let (recovery_key, _recovery_auth, wrapped_by_recovery) = account::new_recovery(&account_key);
    let header = LocalHeader {
        version: HEADER_VERSION,
        kdf,
        salt: b64(&salt),
        bundle: AccountBundle {
            wrapped_by_password: b64(&crypto::wrap_key(
                &pk.kek,
                &account_key,
                account::AAD_ACCOUNT_KEY,
            )),
            public_key: b64(&pair.public),
            wrapped_private_key: b64(&crypto::wrap_key(
                &account_key,
                &pair.secret,
                account::AAD_PRIVATE_KEY,
            )),
        },
        wrapped_by_recovery: Some(wrapped_by_recovery),
    };
    let client = Client::from_keys(
        Unlocked {
            account_key,
            private_key: pair.secret.clone(),
            public_key: pair.public,
        },
        None,
    )?;
    Ok((client, header, recovery_key))
}

/// Unlock with the master password. Refuses KDF parameters below the minimum, so an
/// edited header cannot make the password cheap to guess.
pub fn unlock(header: &LocalHeader, password: &str, cache: Option<&str>) -> Result<Client, Error> {
    header.kdf.check()?;
    unlock_unchecked(header, password, cache)
}

fn unlock_unchecked(
    header: &LocalHeader,
    password: &str,
    cache: Option<&str>,
) -> Result<Client, Error> {
    let salt = unb64(&header.salt)?;
    if salt.len() < 16 {
        return Err(Error::Format);
    }
    let pk = account::derive_password_keys(password, &salt, header.kdf)?;
    Client::open(&pk.kek, &header.bundle, cache)
}

/// Unlock with the recovery key. Follow with [`change_password`] so the user
/// picks a new master password.
pub fn unlock_with_recovery(
    header: &LocalHeader,
    recovery_key: &str,
    cache: Option<&str>,
) -> Result<Client, Error> {
    let wrapped = header
        .wrapped_by_recovery
        .as_deref()
        .ok_or(Error::NotFound)?;
    let rk = account::derive_recovery_keys(&account::parse_recovery_key(recovery_key)?);
    Client::from_keys(
        account::unlock_with_recovery(&rk.kek, wrapped, &header.bundle)?,
        cache,
    )
}

/// Rewrap the account key under a new master password. Items are untouched.
/// Only for vaults without sync: a synced account changes its password through
/// the server so other devices keep working.
pub fn change_password(
    client: &Client,
    header: &LocalHeader,
    new_password: &str,
) -> Result<LocalHeader, Error> {
    change_password_with(client, header, new_password, KdfParams::default())
}

fn change_password_with(
    client: &Client,
    header: &LocalHeader,
    new_password: &str,
    kdf: KdfParams,
) -> Result<LocalHeader, Error> {
    let change = account::change_password(
        &Key::from_slice(&client.account_key_for_keystore())?,
        new_password,
        kdf,
    )?;
    let mut out = header.clone();
    out.kdf = change.kdf;
    out.salt = change.salt;
    out.bundle.wrapped_by_password = change.wrapped_by_password;
    Ok(out)
}

/// Turn on sync by creating a new sync account that holds this local vault.
///
/// The master password must be the vault's current one: it is checked against the
/// header, then used to derive the server login key with the stored salt. A new
/// recovery key is made, because the server must store its hash and the old one
/// may have been written down next to a local-only vault. Nothing changes until
/// the platform stores the returned header; once the server accepts the
/// registration, call [`Client::detach_sync`] so every local item uploads.
pub fn sync_signup(
    client: &Client,
    header: &LocalHeader,
    email: &str,
    password: &str,
) -> Result<SyncSignup, Error> {
    let salt = unb64(&header.salt)?;
    let pk = account::derive_password_keys(password, &salt, header.kdf)?;
    let check = Client::open(&pk.kek, &header.bundle, None)?;
    if !check.same_account(client) {
        return Err(Error::Decrypt);
    }
    let account_key = Key::from_slice(&client.account_key_for_keystore())?;
    let (recovery_key, recovery_auth, wrapped_by_recovery) = account::new_recovery(&account_key);
    let registration = Registration {
        email: account::normalize_email(email),
        kdf: header.kdf,
        salt: header.salt.clone(),
        auth_key: zeroize::Zeroizing::new(pk.auth_key.to_b64()),
        recovery_auth,
        wrapped_by_password: header.bundle.wrapped_by_password.clone(),
        wrapped_by_recovery: wrapped_by_recovery.clone(),
        public_key: header.bundle.public_key.clone(),
        wrapped_private_key: header.bundle.wrapped_private_key.clone(),
    };
    let mut header = header.clone();
    header.wrapped_by_recovery = Some(wrapped_by_recovery);
    Ok(SyncSignup {
        registration,
        header,
        recovery_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{Item, ItemKind};

    const FAST: KdfParams = KdfParams { m: 256, t: 1, p: 1 };
    const PW: &str = "a long enough password";

    fn note(name: &str) -> Item {
        serde_json::from_value(serde_json::json!({"type": "note", "name": name, "notes": "secret"}))
            .unwrap()
    }

    #[test]
    fn create_save_unlock_roundtrip() {
        let (mut c, h, rk) = create_with(PW, FAST).unwrap();
        assert_eq!(rk.chars().filter(|c| *c != '-').count(), 52);
        let id = c.upsert(None, None, &note("Bank")).unwrap();
        let cache = c.cache();
        let h = LocalHeader::from_json(&h.to_json()).unwrap();
        let c2 = unlock_unchecked(&h, PW, Some(&cache)).unwrap();
        assert_eq!(c2.get(&id).unwrap().name, "Bank");
        assert_eq!(c2.get(&id).unwrap().kind, ItemKind::Note);
        // Nothing on disk is plaintext.
        assert!(!cache.contains("Bank") && !h.to_json().contains("Bank"));
    }

    #[test]
    fn wrong_password_and_weak_kdf_refused() {
        let (_, h, _) = create_with(PW, FAST).unwrap();
        assert!(matches!(
            unlock_unchecked(&h, "not the password!", None),
            Err(Error::Decrypt)
        ));
        assert!(matches!(unlock(&h, PW, None), Err(Error::WeakKdf)));
        assert!(matches!(create("short"), Err(Error::WeakPassword)));
    }

    #[test]
    fn recovery_then_new_password() {
        let (mut c, h, rk) = create_with(PW, FAST).unwrap();
        let id = c.upsert(None, None, &note("Mail")).unwrap();
        let cache = c.cache();
        let r = unlock_with_recovery(&h, &rk.to_lowercase(), Some(&cache)).unwrap();
        assert_eq!(r.get(&id).unwrap().name, "Mail");
        let h2 = change_password_with(&r, &h, "a brand new password", FAST).unwrap();
        assert!(unlock_unchecked(&h2, PW, None).is_err());
        let c2 = unlock_unchecked(&h2, "a brand new password", Some(&cache)).unwrap();
        assert_eq!(c2.get(&id).unwrap().name, "Mail");
        // The recovery key keeps working after the password change.
        assert!(unlock_with_recovery(&h2, &rk, None).is_ok());
        // A header from a sync login has no local recovery.
        let mut no_rec = h2.clone();
        no_rec.wrapped_by_recovery = None;
        assert!(matches!(
            unlock_with_recovery(&no_rec, &rk, None),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn sync_signup_registers_the_same_vault() {
        let (mut c, h, old_rk) = create_with(PW, FAST).unwrap();
        let id = c.upsert(None, None, &note("Wifi")).unwrap();
        c.ack_push(&id, 3); // pretend an earlier server saw it
        assert!(matches!(
            sync_signup(&c, &h, "a@b.c", "wrong password!!"),
            Err(Error::Decrypt)
        ));
        let s = sync_signup(&c, &h, " A@B.c ", PW).unwrap();
        c.detach_sync();
        assert_eq!(s.registration.email, "a@b.c");
        assert_ne!(s.recovery_key, old_rk);
        // The server login derives the same keys from the stored salt.
        let pk =
            account::derive_password_keys(PW, &unb64(&s.registration.salt).unwrap(), FAST).unwrap();
        assert_eq!(pk.auth_key.to_b64(), *s.registration.auth_key);
        // The new recovery key opens the vault; the old one no longer matches the header.
        assert!(unlock_with_recovery(&s.header, &s.recovery_key, None).is_ok());
        assert!(unlock_with_recovery(&s.header, &old_rk, None).is_err());
        // Every own item is pending upload from rev 0.
        let ops = c.push_ops();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].1.base_rev, 0);
        assert_eq!(c.cursor(), 0);
    }

    #[test]
    fn merge_into_other_account_and_same_account() {
        let (mut local, h, _) = create_with(PW, FAST).unwrap();
        local.upsert(None, None, &note("One")).unwrap();
        local.upsert(None, None, &note("Two")).unwrap();

        let (mut other, _, _) = create_with(PW, FAST).unwrap();
        other.upsert(None, None, &note("Server item")).unwrap();
        assert_eq!(other.merge_local(&local).unwrap(), 2);
        let names: Vec<_> = other.summaries().0.into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["One", "Server item", "Two"]);

        let mut same = unlock_unchecked(&h, PW, None).unwrap();
        assert_eq!(same.merge_local(&local).unwrap(), 0);
        assert_eq!(same.summaries().0.len(), 2);
    }
}
