//! wasm-bindgen surface over `piry_core::client` for the browser extension.
//! Values cross as JSON strings; errors cross as plain messages without secrets.
#![forbid(unsafe_code)]

use piry_core::account::{AccountBundle, PasswordKeys};
use piry_core::client::{self, Client, Prelogin};
use piry_core::item::Item;
use piry_core::local::{self, LocalHeader};
use piry_core::sync::{RemoteItem, SyncResponse};
use wasm_bindgen::prelude::*;

fn err(e: piry_core::Error) -> JsError {
    JsError::new(&e.to_string())
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, JsError> {
    serde_json::from_str(s).map_err(|_| err(piry_core::Error::Format))
}

fn to_json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializes")
}

/// Keys from the master password. The KEK stays inside wasm memory.
#[wasm_bindgen]
pub struct LoginKeys(PasswordKeys);

#[wasm_bindgen]
impl LoginKeys {
    #[wasm_bindgen(js_name = authKey)]
    pub fn auth_key(&self) -> String {
        self.0.auth_key.to_b64()
    }

    pub fn open(
        &self,
        bundle_json: &str,
        cache_json: Option<String>,
    ) -> Result<WasmClient, JsError> {
        let bundle: AccountBundle = parse(bundle_json)?;
        Ok(WasmClient(
            Client::open(&self.0.kek, &bundle, cache_json.as_deref()).map_err(err)?,
        ))
    }
}

#[wasm_bindgen(js_name = deriveLogin)]
pub fn derive_login(password: &str, prelogin_json: &str) -> Result<LoginKeys, JsError> {
    let p: Prelogin = parse(prelogin_json)?;
    Ok(LoginKeys(client::derive_login(password, &p).map_err(err)?))
}

/// Returns `{registration, recoveryKey}` as JSON plus the client via `takeClient`.
#[wasm_bindgen]
pub struct Registered {
    client: Option<Client>,
    registration: String,
    recovery_key: String,
}

#[wasm_bindgen]
impl Registered {
    #[wasm_bindgen(getter)]
    pub fn registration(&self) -> String {
        self.registration.clone()
    }
    #[wasm_bindgen(getter, js_name = recoveryKey)]
    pub fn recovery_key(&self) -> String {
        self.recovery_key.clone()
    }
    #[wasm_bindgen(js_name = takeClient)]
    pub fn take_client(&mut self) -> Option<WasmClient> {
        self.client.take().map(WasmClient)
    }
}

#[wasm_bindgen]
pub fn register(email: &str, password: &str) -> Result<Registered, JsError> {
    let (c, reg, recovery_key) = Client::register(email, password).map_err(err)?;
    Ok(Registered {
        client: Some(c),
        registration: to_json(&reg),
        recovery_key,
    })
}

/// Re-open after a service worker restart with the account key kept in session storage.
#[wasm_bindgen(js_name = openWithAccountKey)]
pub fn open_with_account_key(
    account_key: Vec<u8>,
    bundle_json: &str,
    cache_json: Option<String>,
) -> Result<WasmClient, JsError> {
    let key = zeroize::Zeroizing::new(account_key);
    let bundle: AccountBundle = parse(bundle_json)?;
    Ok(WasmClient(
        Client::open_with_account_key(&key, &bundle, cache_json.as_deref()).map_err(err)?,
    ))
}

/// A vault created on this device: store `header`, show `recoveryKey` once, `takeClient`.
#[wasm_bindgen]
pub struct LocalCreated {
    client: Option<Client>,
    header: String,
    recovery_key: String,
}

#[wasm_bindgen]
impl LocalCreated {
    #[wasm_bindgen(getter)]
    pub fn header(&self) -> String {
        self.header.clone()
    }
    #[wasm_bindgen(getter, js_name = recoveryKey)]
    pub fn recovery_key(&self) -> String {
        self.recovery_key.clone()
    }
    #[wasm_bindgen(js_name = takeClient)]
    pub fn take_client(&mut self) -> Option<WasmClient> {
        self.client.take().map(WasmClient)
    }
}

/// Create a local vault. No server or account is involved.
#[wasm_bindgen(js_name = createLocalVault)]
pub fn create_local_vault(password: &str) -> Result<LocalCreated, JsError> {
    let (c, header, recovery_key) = local::create(password).map_err(err)?;
    Ok(LocalCreated {
        client: Some(c),
        header: header.to_json(),
        recovery_key,
    })
}

/// Offline unlock with the master password.
#[wasm_bindgen(js_name = unlockLocal)]
pub fn unlock_local(
    header_json: &str,
    password: &str,
    cache_json: Option<String>,
) -> Result<WasmClient, JsError> {
    let h = LocalHeader::from_json(header_json).map_err(err)?;
    Ok(WasmClient(
        local::unlock(&h, password, cache_json.as_deref()).map_err(err)?,
    ))
}

/// Header for a device that signed in to an existing sync account.
#[wasm_bindgen(js_name = headerFromLogin)]
pub fn header_from_login(prelogin_json: &str, bundle_json: &str) -> Result<String, JsError> {
    let p: Prelogin = parse(prelogin_json)?;
    let b: AccountBundle = parse(bundle_json)?;
    Ok(LocalHeader::from_login(&p, b).to_json())
}

#[wasm_bindgen]
pub fn totp(uri: &str, unix_secs: f64) -> Result<String, JsError> {
    let t = piry_core::totp::Totp::parse(uri).map_err(err)?;
    let now = unix_secs as u64;
    Ok(format!(
        r#"{{"code":"{}","remaining":{}}}"#,
        t.code_at(now),
        t.remaining(now)
    ))
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(length: usize, symbols: bool) -> String {
    piry_core::generator::generate_password(length, symbols)
}

#[wasm_bindgen(js_name = uriMatches)]
pub fn uri_matches(saved: &str, page: &str) -> bool {
    client::uri_matches(saved, page)
}

#[wasm_bindgen]
pub struct WasmClient(Client);

#[wasm_bindgen]
impl WasmClient {
    pub fn cache(&self) -> String {
        self.0.cache()
    }

    /// For `chrome.storage.session` only (memory, cleared when the browser closes).
    #[wasm_bindgen(js_name = accountKey)]
    pub fn account_key(&self) -> Vec<u8> {
        self.0.account_key_for_keystore().to_vec()
    }

    pub fn summaries(&self) -> String {
        to_json(&self.0.summaries().0)
    }

    pub fn get(&self, id: &str) -> Result<String, JsError> {
        Ok(to_json(&self.0.get(id).map_err(err)?))
    }

    pub fn upsert(&mut self, id: Option<String>, item_json: &str) -> Result<String, JsError> {
        let item: Item = parse(item_json)?;
        self.0.upsert(id.as_deref(), None, &item).map_err(err)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), JsError> {
        self.0.delete(id).map_err(err)
    }

    pub fn cursor(&self) -> f64 {
        self.0.cursor() as f64
    }

    /// Returns ids whose revision went backwards.
    #[wasm_bindgen(js_name = applyPull)]
    pub fn apply_pull(&mut self, sync_json: &str) -> Result<Vec<String>, JsError> {
        let resp: SyncResponse = parse(sync_json)?;
        Ok(self.0.apply_pull(resp).rollback_suspected)
    }

    /// `[{id, method, body}]` to send to `/v1/items/{id}`.
    #[wasm_bindgen(js_name = pushOps)]
    pub fn push_ops(&self) -> String {
        let ops: Vec<_> = self
            .0
            .push_ops()
            .into_iter()
            .map(|(id, op)| serde_json::json!({"id": id, "method": if op.deleted { "DELETE" } else { "PUT" }, "body": to_json(&op)}))
            .collect();
        to_json(&ops)
    }

    #[wasm_bindgen(js_name = ackPush)]
    pub fn ack_push(&mut self, id: &str, rev: f64) {
        self.0.ack_push(id, rev as i64)
    }

    #[wasm_bindgen(js_name = resolveConflict)]
    pub fn resolve_conflict(
        &mut self,
        id: &str,
        current_json: &str,
    ) -> Result<Option<String>, JsError> {
        let current: RemoteItem = parse(current_json)?;
        self.0.resolve_conflict(id, current).map_err(err)
    }

    #[wasm_bindgen(js_name = importItems)]
    pub fn import_items(&mut self, format: &str, data: &str) -> Result<u32, JsError> {
        Ok(self.0.import(format, data).map_err(err)? as u32)
    }

    #[wasm_bindgen(js_name = exportBitwarden)]
    pub fn export_bitwarden(&self) -> String {
        self.0.export_bitwarden()
    }

    #[wasm_bindgen(js_name = createBackup)]
    pub fn create_backup(&self, password: &str) -> Result<String, JsError> {
        self.0.create_backup(password).map_err(err)
    }

    #[wasm_bindgen(js_name = restoreBackup)]
    pub fn restore_backup(&mut self, data: &str, password: &str) -> Result<u32, JsError> {
        Ok(self.0.restore_backup(data, password).map_err(err)? as u32)
    }

    /// Turn on sync with a new account holding this vault. `password` must be the
    /// current master password. Returns `{registration, header, recoveryKey}` as JSON.
    /// Changes nothing: once the server accepted it, store the header and call `detachSync`.
    #[wasm_bindgen(js_name = syncSignup)]
    pub fn sync_signup(
        &self,
        header_json: &str,
        email: &str,
        password: &str,
    ) -> Result<String, JsError> {
        let h = LocalHeader::from_json(header_json).map_err(err)?;
        let s = local::sync_signup(&self.0, &h, email, password).map_err(err)?;
        Ok(serde_json::json!({
            "registration": to_json(&s.registration),
            "header": s.header.to_json(),
            "recoveryKey": s.recovery_key,
        })
        .to_string())
    }

    /// Forget server state and mark every own item for upload (after a new sync signup).
    #[wasm_bindgen(js_name = detachSync)]
    pub fn detach_sync(&mut self) {
        self.0.detach_sync()
    }

    /// After signing in to a sync account: bring a local vault's items into this client.
    #[wasm_bindgen(js_name = mergeLocal)]
    pub fn merge_local(&mut self, local: &WasmClient) -> Result<u32, JsError> {
        Ok(self.0.merge_local(&local.0).map_err(err)? as u32)
    }

    /// Matching logins for a page URL, as summary JSON.
    #[wasm_bindgen(js_name = matchingLogins)]
    pub fn matching_logins(&self, page_url: &str) -> String {
        to_json(&self.0.matching_logins(page_url))
    }
}
