//! UniFFI surface over `pity_core::client`. Complex values cross as JSON so the
//! FFI stays small; keys and KEKs never cross except the account key for
//! keystore wrapping (see `PityClient::account_key_for_keystore`).
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use pity_core::account::{AccountBundle, PasswordKeys};
use pity_core::client::{self, Client, Prelogin};
use pity_core::item::Item;
use pity_core::sync::{RemoteItem, SyncResponse};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PityError {
    #[error("{reason}")]
    Core { reason: String },
}

impl From<pity_core::Error> for PityError {
    fn from(e: pity_core::Error) -> Self {
        PityError::Core {
            reason: e.to_string(),
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, PityError> {
    serde_json::from_str(s).map_err(|_| pity_core::Error::Format.into())
}

#[derive(uniffi::Record)]
pub struct Summary {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub subtitle: String,
    pub share_id: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
}

impl From<client::Summary> for Summary {
    fn from(s: client::Summary) -> Self {
        Summary {
            id: s.id,
            kind: serde_json::to_value(s.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            name: s.name,
            subtitle: s.subtitle,
            share_id: s.share_id,
            favorite: s.favorite,
            has_totp: s.has_totp,
        }
    }
}

#[derive(uniffi::Record)]
pub struct PushOp {
    pub id: String,
    /// "PUT" or "DELETE" on `/v1/items/{id}`.
    pub method: String,
    pub body_json: String,
}

#[derive(uniffi::Record)]
pub struct PullReport {
    pub updated: u32,
    pub removed: u32,
    pub rollback_suspected: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u64,
}

/// Keys derived from the password; the KEK stays inside Rust.
#[derive(uniffi::Object)]
pub struct LoginKeys(PasswordKeys);

#[uniffi::export]
impl LoginKeys {
    /// Send this to `POST /v1/login` as `auth_key`.
    pub fn auth_key(&self) -> String {
        self.0.auth_key.to_b64()
    }

    /// Unlock with the bundle from the login response.
    pub fn open(
        &self,
        bundle_json: String,
        cache_json: Option<String>,
    ) -> Result<Arc<PityClient>, PityError> {
        let bundle: AccountBundle = parse(&bundle_json)?;
        Ok(PityClient::wrap(Client::open(
            &self.0.kek,
            &bundle,
            cache_json.as_deref(),
        )?))
    }
}

/// `prelogin_json` is the `POST /v1/prelogin` response.
#[uniffi::export]
pub fn derive_login(password: String, prelogin_json: String) -> Result<Arc<LoginKeys>, PityError> {
    let p: Prelogin = parse(&prelogin_json)?;
    Ok(Arc::new(LoginKeys(client::derive_login(&password, &p)?)))
}

#[derive(uniffi::Record)]
pub struct Registered {
    pub client: Arc<PityClient>,
    /// Body for `POST /v1/register`.
    pub registration_json: String,
    /// Show once; the user must store it offline.
    pub recovery_key: String,
}

#[uniffi::export]
pub fn register(email: String, password: String) -> Result<Registered, PityError> {
    let (c, reg, recovery_key) = Client::register(&email, &password)?;
    Ok(Registered {
        client: PityClient::wrap(c),
        registration_json: serde_json::to_string(&reg).expect("Registration serializes"),
        recovery_key,
    })
}

#[uniffi::export]
pub fn open_with_account_key(
    account_key: Vec<u8>,
    bundle_json: String,
    cache_json: Option<String>,
) -> Result<Arc<PityClient>, PityError> {
    let account_key = zeroize::Zeroizing::new(account_key);
    let bundle: AccountBundle = parse(&bundle_json)?;
    Ok(PityClient::wrap(Client::open_with_account_key(
        &account_key,
        &bundle,
        cache_json.as_deref(),
    )?))
}

/// `recover_json` is the `POST /v1/recover` response.
#[uniffi::export]
pub fn open_with_recovery(
    recovery_key: String,
    recover_json: String,
    cache_json: Option<String>,
) -> Result<Arc<PityClient>, PityError> {
    let v: serde_json::Value = parse(&recover_json)?;
    let wrapped = v["wrapped_by_recovery"]
        .as_str()
        .ok_or(pity_core::Error::Format)?;
    let bundle: AccountBundle =
        serde_json::from_value(v["bundle"].clone()).map_err(|_| pity_core::Error::Format)?;
    Ok(PityClient::wrap(Client::open_with_recovery(
        &recovery_key,
        wrapped,
        &bundle,
        cache_json.as_deref(),
    )?))
}

#[uniffi::export]
pub fn totp(uri: String, unix_secs: u64) -> Result<TotpCode, PityError> {
    let t = pity_core::totp::Totp::parse(&uri)?;
    Ok(TotpCode {
        code: t.code_at(unix_secs),
        remaining: t.remaining(unix_secs),
    })
}

#[uniffi::export]
pub fn generate_password(length: u32, symbols: bool) -> String {
    pity_core::generator::generate_password(length as usize, symbols)
}

#[uniffi::export]
pub fn fingerprint(public_key_b64: String) -> Result<String, PityError> {
    let pk: [u8; 32] = pity_core::crypto::unb64(&public_key_b64)?
        .try_into()
        .map_err(|_| pity_core::Error::Format)?;
    Ok(pity_core::crypto::fingerprint(&pk))
}

#[derive(uniffi::Object)]
pub struct PityClient(Mutex<Client>);

impl PityClient {
    fn wrap(c: Client) -> Arc<Self> {
        Arc::new(PityClient(Mutex::new(c)))
    }
    fn lock(&self) -> MutexGuard<'_, Client> {
        // A panic while holding the lock cannot leave the vault half-written
        // (all mutations are single map inserts), so recover from poisoning.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[uniffi::export]
impl PityClient {
    pub fn cache_json(&self) -> String {
        self.lock().cache()
    }

    pub fn summaries(&self) -> Vec<Summary> {
        self.lock()
            .summaries()
            .0
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn get_json(&self, id: String) -> Result<String, PityError> {
        Ok(serde_json::to_string(&self.lock().get(&id)?).expect("Item serializes"))
    }

    pub fn upsert_json(
        &self,
        id: Option<String>,
        share_id: Option<String>,
        item_json: String,
    ) -> Result<String, PityError> {
        let item: Item = parse(&item_json)?;
        Ok(self
            .lock()
            .upsert(id.as_deref(), share_id.as_deref(), &item)?)
    }

    pub fn delete(&self, id: String) -> Result<(), PityError> {
        Ok(self.lock().delete(&id)?)
    }

    pub fn cursor(&self) -> i64 {
        self.lock().cursor()
    }

    pub fn apply_pull(&self, sync_json: String) -> Result<PullReport, PityError> {
        let resp: SyncResponse = parse(&sync_json)?;
        let r = self.lock().apply_pull(resp);
        Ok(PullReport {
            updated: r.updated as u32,
            removed: r.removed as u32,
            rollback_suspected: r.rollback_suspected,
        })
    }

    pub fn push_ops(&self) -> Vec<PushOp> {
        self.lock()
            .push_ops()
            .into_iter()
            .map(|(id, op)| PushOp {
                id,
                method: if op.deleted { "DELETE" } else { "PUT" }.into(),
                body_json: serde_json::to_string(&op).expect("PushOp serializes"),
            })
            .collect()
    }

    pub fn ack_push(&self, id: String, rev: i64) {
        self.lock().ack_push(&id, rev)
    }

    /// `current_json` is the `current` field of a 409 response.
    pub fn resolve_conflict(
        &self,
        id: String,
        current_json: String,
    ) -> Result<Option<String>, PityError> {
        let current: RemoteItem = parse(&current_json)?;
        Ok(self.lock().resolve_conflict(&id, current)?)
    }

    pub fn matching_logins(&self, page_url: String) -> Vec<Summary> {
        self.lock()
            .matching_logins(&page_url)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// For wrapping with a hardware-backed key only. Callers must wipe the array after use.
    pub fn account_key_for_keystore(&self) -> Vec<u8> {
        self.lock().account_key_for_keystore().to_vec()
    }

    /// Body for `POST /v1/password` (add `current_auth_key` from `derive_login`).
    pub fn change_password_json(&self, new_password: String) -> Result<String, PityError> {
        Ok(
            serde_json::to_string(&self.lock().change_password(&new_password)?)
                .expect("serializes"),
        )
    }

    /// `format`: bitwarden_json, chrome_csv, firefox_csv, onepassword_csv or lastpass_csv.
    pub fn import_items(&self, format: String, data: String) -> Result<u32, PityError> {
        Ok(self.lock().import(&format, &data)? as u32)
    }

    /// Plaintext. Warn the user before writing it anywhere.
    pub fn export_bitwarden(&self) -> String {
        self.lock().export_bitwarden()
    }

    pub fn create_backup(&self, password: String) -> Result<String, PityError> {
        Ok(self.lock().create_backup(&password)?)
    }

    pub fn restore_backup(&self, data: String, password: String) -> Result<u32, PityError> {
        Ok(self.lock().restore_backup(&data, &password)? as u32)
    }

    pub fn own_fingerprint(&self) -> String {
        pity_core::crypto::fingerprint(&self.lock().public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_surface_roundtrip() {
        // Production KDF params make this the slowest test (~0.3 s); it proves the FFI uses them.
        let r = register("a@b.c".into(), "a long enough password".into()).unwrap();
        let id = r.client.upsert_json(None, None, r#"{"type":"login","name":"X","login":{"username":"u","password":"p","uris":["https://x.com"]}}"#.into()).unwrap();
        assert_eq!(r.client.summaries()[0].kind, "login");
        assert_eq!(r.client.matching_logins("https://x.com/a".into()).len(), 1);
        let ops = r.client.push_ops();
        assert_eq!(ops[0].method, "PUT");
        r.client.ack_push(id.clone(), 1);

        let reg: serde_json::Value = serde_json::from_str(&r.registration_json).unwrap();
        let prelogin = serde_json::json!({"kdf": reg["kdf"], "salt": reg["salt"]}).to_string();
        let keys = derive_login("a long enough password".into(), prelogin).unwrap();
        assert_eq!(keys.auth_key(), reg["auth_key"].as_str().unwrap());
        let bundle = serde_json::json!({
            "wrapped_by_password": reg["wrapped_by_password"],
            "public_key": reg["public_key"],
            "wrapped_private_key": reg["wrapped_private_key"],
        })
        .to_string();
        let c2 = keys.open(bundle, Some(r.client.cache_json())).unwrap();
        assert!(c2.get_json(id).unwrap().contains("\"username\":\"u\""));
        assert!(matches!(
            c2.upsert_json(None, None, "nope".into()),
            Err(PityError::Core { .. })
        ));
        assert_eq!(
            totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59)
                .unwrap()
                .code,
            "287082"
        );
    }
}
