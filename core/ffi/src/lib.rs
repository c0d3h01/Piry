//! UniFFI surface over `piry_core::client`. Complex values cross as JSON so the
//! FFI stays small; keys and KEKs never cross except the account key for
//! keystore wrapping (see `PiryClient::account_key_for_keystore`).
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use piry_core::account::{AccountBundle, PasswordKeys};
use piry_core::client::{self, Client, Prelogin};
use piry_core::item::{Item, ItemKind};
use piry_core::local::{self, LocalHeader};
use piry_core::schema;
use piry_core::sync::{RemoteItem, SyncResponse};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PiryError {
    #[error("{reason}")]
    Core { reason: String },
}

impl From<piry_core::Error> for PiryError {
    fn from(e: piry_core::Error) -> Self {
        PiryError::Core {
            reason: e.to_string(),
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, PiryError> {
    serde_json::from_str(s).map_err(|_| piry_core::Error::Format.into())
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

/// The item type as it appears in item JSON, such as `api_key`.
fn kind_name(kind: ItemKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

impl From<client::Summary> for Summary {
    fn from(s: client::Summary) -> Self {
        Summary {
            id: s.id,
            kind: kind_name(s.kind),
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
    ) -> Result<Arc<PiryClient>, PiryError> {
        let bundle: AccountBundle = parse(&bundle_json)?;
        Ok(PiryClient::wrap(Client::open(
            &self.0.kek,
            &bundle,
            cache_json.as_deref(),
        )?))
    }
}

/// `prelogin_json` is the `POST /v1/prelogin` response.
#[uniffi::export]
pub fn derive_login(password: String, prelogin_json: String) -> Result<Arc<LoginKeys>, PiryError> {
    let p: Prelogin = parse(&prelogin_json)?;
    Ok(Arc::new(LoginKeys(client::derive_login(&password, &p)?)))
}

#[uniffi::export]
pub fn open_with_account_key(
    account_key: Vec<u8>,
    bundle_json: String,
    cache_json: Option<String>,
) -> Result<Arc<PiryClient>, PiryError> {
    let account_key = zeroize::Zeroizing::new(account_key);
    let bundle: AccountBundle = parse(&bundle_json)?;
    Ok(PiryClient::wrap(Client::open_with_account_key(
        &account_key,
        &bundle,
        cache_json.as_deref(),
    )?))
}

/// A vault created on this device. Store `header_json`; show `recovery_key` once.
#[derive(uniffi::Record)]
pub struct LocalCreated {
    pub client: Arc<PiryClient>,
    pub header_json: String,
    pub recovery_key: String,
}

/// Create a local vault. No server or account is involved.
#[uniffi::export]
pub fn create_local_vault(password: String) -> Result<LocalCreated, PiryError> {
    let (c, header, recovery_key) = local::create(&password)?;
    Ok(LocalCreated {
        client: PiryClient::wrap(c),
        header_json: header.to_json(),
        recovery_key,
    })
}

/// Offline unlock with the master password.
#[uniffi::export]
pub fn unlock_local(
    header_json: String,
    password: String,
    cache_json: Option<String>,
) -> Result<Arc<PiryClient>, PiryError> {
    let h = LocalHeader::from_json(&header_json)?;
    Ok(PiryClient::wrap(local::unlock(
        &h,
        &password,
        cache_json.as_deref(),
    )?))
}

/// Offline unlock with the recovery key; follow with `local_change_password`.
#[uniffi::export]
pub fn unlock_local_with_recovery(
    header_json: String,
    recovery_key: String,
    cache_json: Option<String>,
) -> Result<Arc<PiryClient>, PiryError> {
    let h = LocalHeader::from_json(&header_json)?;
    Ok(PiryClient::wrap(local::unlock_with_recovery(
        &h,
        &recovery_key,
        cache_json.as_deref(),
    )?))
}

/// Header for a device that signed in to an existing sync account.
/// `prelogin_json` is the prelogin response, `bundle_json` the login response's `bundle`.
#[uniffi::export]
pub fn header_from_login(prelogin_json: String, bundle_json: String) -> Result<String, PiryError> {
    let p: Prelogin = parse(&prelogin_json)?;
    let b: AccountBundle = parse(&bundle_json)?;
    Ok(LocalHeader::from_login(&p, b).to_json())
}

/// Result of turning on sync with a new account.
#[derive(uniffi::Record)]
pub struct SyncSignup {
    /// Body for `POST /v1/register`.
    pub registration_json: String,
    /// Store in place of the old header once the server accepted the registration.
    pub header_json: String,
    /// The new recovery key; show once. The old one stops working.
    pub recovery_key: String,
}

/// How a field is entered and shown (core `schema::Input`).
#[derive(uniffi::Enum)]
pub enum FieldInput {
    Text,
    Generated,
    List,
    Totp,
}

#[derive(uniffi::Record)]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    pub secret: bool,
    pub input: FieldInput,
}

#[derive(uniffi::Record)]
pub struct KindSpec {
    pub kind: String,
    pub label: String,
    pub fields: Vec<FieldSpec>,
}

#[derive(uniffi::Record)]
pub struct Defaults {
    pub password_length: u32,
    pub password_symbols: bool,
    pub auto_lock_secs: u64,
    pub clipboard_clear_secs: u64,
}

#[derive(uniffi::Record)]
pub struct ItemSchema {
    pub kinds: Vec<KindSpec>,
    pub defaults: Defaults,
}

/// Each item type's fields and the shared defaults (core `schema`).
#[uniffi::export]
pub fn item_schema() -> ItemSchema {
    let field = |f: &schema::FieldSpec| FieldSpec {
        key: f.key.into(),
        label: f.label.into(),
        secret: f.secret,
        input: match f.input {
            schema::Input::Text => FieldInput::Text,
            schema::Input::Generated => FieldInput::Generated,
            schema::Input::List => FieldInput::List,
            schema::Input::Totp => FieldInput::Totp,
        },
    };
    let d = schema::DEFAULTS;
    ItemSchema {
        kinds: schema::KINDS
            .iter()
            .map(|k| KindSpec {
                kind: kind_name(k.kind),
                label: k.label.into(),
                fields: k.fields.iter().map(field).collect(),
            })
            .collect(),
        defaults: Defaults {
            password_length: d.password_length,
            password_symbols: d.password_symbols,
            auto_lock_secs: d.auto_lock_secs,
            clipboard_clear_secs: d.clipboard_clear_secs,
        },
    }
}

#[uniffi::export]
pub fn totp(uri: String, unix_secs: u64) -> Result<TotpCode, PiryError> {
    let t = piry_core::totp::Totp::parse(&uri)?;
    Ok(TotpCode {
        code: t.code_at(unix_secs),
        remaining: t.remaining(unix_secs),
    })
}

#[uniffi::export]
pub fn generate_password(length: u32, symbols: bool) -> String {
    piry_core::generator::generate_password(length as usize, symbols)
}

#[uniffi::export]
pub fn fingerprint(public_key_b64: String) -> Result<String, PiryError> {
    let pk: [u8; 32] = piry_core::crypto::unb64(&public_key_b64)?
        .try_into()
        .map_err(|_| piry_core::Error::Format)?;
    Ok(piry_core::crypto::fingerprint(&pk))
}

#[derive(uniffi::Object)]
pub struct PiryClient(Mutex<Client>);

impl PiryClient {
    fn wrap(c: Client) -> Arc<Self> {
        Arc::new(PiryClient(Mutex::new(c)))
    }
    fn lock(&self) -> MutexGuard<'_, Client> {
        // A panic while holding the lock cannot leave the vault half-written
        // (all mutations are single map inserts), so recover from poisoning.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Locks `self` and `other`, always the lower address first, so two calls that
    /// take the same pair in opposite roles cannot deadlock. `None` when both are
    /// the same client, which cannot be locked twice.
    fn lock_pair<'a>(
        &'a self,
        other: &'a PiryClient,
    ) -> Option<(MutexGuard<'a, Client>, MutexGuard<'a, Client>)> {
        if std::ptr::eq(self, other) {
            return None;
        }
        Some(if std::ptr::from_ref(self) < std::ptr::from_ref(other) {
            let mine = self.lock();
            (mine, other.lock())
        } else {
            let theirs = other.lock();
            (self.lock(), theirs)
        })
    }
}

#[uniffi::export]
impl PiryClient {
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

    pub fn get_json(&self, id: String) -> Result<String, PiryError> {
        Ok(serde_json::to_string(&self.lock().get(&id)?).expect("Item serializes"))
    }

    pub fn upsert_json(
        &self,
        id: Option<String>,
        share_id: Option<String>,
        item_json: String,
    ) -> Result<String, PiryError> {
        let item: Item = parse(&item_json)?;
        Ok(self
            .lock()
            .upsert(id.as_deref(), share_id.as_deref(), &item)?)
    }

    pub fn delete(&self, id: String) -> Result<(), PiryError> {
        Ok(self.lock().delete(&id)?)
    }

    pub fn cursor(&self) -> i64 {
        self.lock().cursor()
    }

    pub fn apply_pull(&self, sync_json: String) -> Result<PullReport, PiryError> {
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
    ) -> Result<Option<String>, PiryError> {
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

    /// `format`: bitwarden_json, chrome_csv, firefox_csv, onepassword_csv or lastpass_csv.
    pub fn import_items(&self, format: String, data: String) -> Result<u32, PiryError> {
        Ok(self.lock().import(&format, &data)? as u32)
    }

    /// Plaintext. Warn the user before writing it anywhere.
    pub fn export_bitwarden(&self) -> String {
        self.lock().export_bitwarden()
    }

    pub fn create_backup(&self, password: String) -> Result<String, PiryError> {
        Ok(self.lock().create_backup(&password)?)
    }

    pub fn restore_backup(&self, data: String, password: String) -> Result<u32, PiryError> {
        Ok(self.lock().restore_backup(&data, &password)? as u32)
    }

    /// Turn on sync with a new account holding this vault. `password` must be the
    /// current master password. Changes nothing: once the server accepted the
    /// registration, store the new header and call `detach_sync`.
    pub fn sync_signup(
        &self,
        header_json: String,
        email: String,
        password: String,
    ) -> Result<SyncSignup, PiryError> {
        let h = LocalHeader::from_json(&header_json)?;
        let s = local::sync_signup(&self.lock(), &h, &email, &password)?;
        Ok(SyncSignup {
            registration_json: serde_json::to_string(&s.registration).expect("serializes"),
            header_json: s.header.to_json(),
            recovery_key: s.recovery_key,
        })
    }

    /// After signing in to a sync account: bring a local vault's items into this client.
    /// Returns how many items were copied (0 when it is the same account).
    pub fn merge_local(&self, local: Arc<PiryClient>) -> Result<u32, PiryError> {
        let Some((mut this, local)) = self.lock_pair(&local) else {
            return Ok(0);
        };
        Ok(this.merge_local(&local)? as u32)
    }

    /// Forget server state and mark every own item for upload (after a new sync signup).
    pub fn detach_sync(&self) {
        self.lock().detach_sync()
    }

    /// True when `other` holds the same account key.
    pub fn same_account(&self, other: Arc<PiryClient>) -> bool {
        self.lock_pair(&other)
            .is_none_or(|(this, other)| this.same_account(&other))
    }

    /// New header with the account key rewrapped under `new_password` (local-only vaults).
    pub fn local_change_password(
        &self,
        header_json: String,
        new_password: String,
    ) -> Result<String, PiryError> {
        let h = LocalHeader::from_json(&header_json)?;
        Ok(local::change_password(&self.lock(), &h, &new_password)?.to_json())
    }

    pub fn own_fingerprint(&self) -> String {
        piry_core::crypto::fingerprint(&self.lock().public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_vault_then_sync_signup() {
        let created = create_local_vault("a long enough password".into()).unwrap();
        let id = created
            .client
            .upsert_json(None, None, r#"{"type":"note","name":"N"}"#.into())
            .unwrap();
        let cache = created.client.cache_json();
        let c2 = unlock_local(
            created.header_json.clone(),
            "a long enough password".into(),
            Some(cache),
        )
        .unwrap();
        assert!(c2.same_account(created.client.clone()));
        assert!(c2.get_json(id).unwrap().contains("\"N\""));
        let s = c2
            .sync_signup(
                created.header_json,
                "a@b.c".into(),
                "a long enough password".into(),
            )
            .unwrap();
        assert!(s.registration_json.contains("\"a@b.c\""));
        c2.detach_sync();
        assert_eq!(c2.push_ops().len(), 1);
    }

    #[test]
    fn two_client_calls_in_opposite_roles_do_not_deadlock() {
        let a = create_local_vault("a long enough password".into())
            .unwrap()
            .client;
        let b = create_local_vault("another long password".into())
            .unwrap()
            .client;
        assert_eq!(a.merge_local(a.clone()).unwrap(), 0);
        assert!(a.same_account(a.clone()));
        assert!(!a.same_account(b.clone()));

        // merge_local and same_account on the same pair, from two threads at once.
        let (done, finished) = std::sync::mpsc::channel();
        for merge in [true, false] {
            let (a, b, done) = (a.clone(), b.clone(), done.clone());
            std::thread::spawn(move || {
                for _ in 0..20_000 {
                    if merge {
                        a.merge_local(b.clone()).unwrap();
                    } else {
                        a.same_account(b.clone());
                    }
                }
                done.send(()).unwrap();
            });
        }
        for _ in 0..2 {
            finished
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("deadlock");
        }
    }

    #[test]
    fn json_surface_roundtrip() {
        // Production KDF params make this the slowest test; it proves the FFI uses them.
        let r = create_local_vault("a long enough password".into()).unwrap();
        let id = r.client.upsert_json(None, None, r#"{"type":"login","name":"X","login":{"username":"u","password":"p","uris":["https://x.com"]}}"#.into()).unwrap();
        assert_eq!(r.client.summaries()[0].kind, "login");
        assert_eq!(r.client.matching_logins("https://x.com/a".into()).len(), 1);
        let ops = r.client.push_ops();
        assert_eq!(ops[0].method, "PUT");
        r.client.ack_push(id.clone(), 1);

        let s = r
            .client
            .sync_signup(
                r.header_json.clone(),
                "a@b.c".into(),
                "a long enough password".into(),
            )
            .unwrap();
        let reg: serde_json::Value = serde_json::from_str(&s.registration_json).unwrap();
        assert_eq!(reg["kdf"], serde_json::json!({"m": 65536, "t": 3, "p": 4}));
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
            Err(PiryError::Core { .. })
        ));
        let api_key = item_schema()
            .kinds
            .into_iter()
            .find(|k| k.kind == "api_key");
        assert!(api_key.unwrap().fields[0].secret);
        assert_eq!(
            totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59)
                .unwrap()
                .code,
            "287082"
        );
    }
}
