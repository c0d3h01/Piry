//! wasm-bindgen surface over `piry_core::client` for the browser extension.
//! Values cross as JSON strings; errors cross as plain messages without secrets.
#![forbid(unsafe_code)]

use piry_core::account::AccountBundle;
use piry_core::client::{self, Client, Prelogin};
use piry_core::flow::{self, FlowError, Response, Step, SyncAccount};
use piry_core::item::Item;
use piry_core::local::{self, LocalHeader};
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

/// A local vault whose master password was reset: store `header`, then `takeClient`.
#[wasm_bindgen]
pub struct LocalReset {
    client: Option<Client>,
    header: String,
}

#[wasm_bindgen]
impl LocalReset {
    #[wasm_bindgen(getter)]
    pub fn header(&self) -> String {
        self.header.clone()
    }
    #[wasm_bindgen(js_name = takeClient)]
    pub fn take_client(&mut self) -> Option<WasmClient> {
        self.client.take().map(WasmClient)
    }
}

/// Forgotten master password: unlock with the recovery key and rewrap the account key
/// under `new_password`. Items are untouched. Only for vaults without sync.
#[wasm_bindgen(js_name = resetLocalPassword)]
pub fn reset_local_password(
    header_json: &str,
    recovery_key: &str,
    new_password: &str,
    cache_json: Option<String>,
) -> Result<LocalReset, JsError> {
    let h = LocalHeader::from_json(header_json).map_err(err)?;
    let c = local::unlock_with_recovery(&h, recovery_key, cache_json.as_deref()).map_err(err)?;
    let header = local::change_password(&c, &h, new_password).map_err(err)?;
    Ok(LocalReset {
        client: Some(c),
        header: header.to_json(),
    })
}

/// `{score, acceptable, warning, suggestions}` for a new master password (core `strength`).
#[wasm_bindgen(js_name = passwordStrength)]
pub fn password_strength(password: &str) -> String {
    to_json(&piry_core::strength::estimate(password))
}

/// Header for a device that signed in to an existing sync account.
#[wasm_bindgen(js_name = headerFromLogin)]
pub fn header_from_login(prelogin_json: &str, bundle_json: &str) -> Result<String, JsError> {
    let p: Prelogin = parse(prelogin_json)?;
    let b: AccountBundle = parse(bundle_json)?;
    Ok(LocalHeader::from_login(&p, b).to_json())
}

/// `{code, remaining, period}` at `unix_secs`.
#[wasm_bindgen]
pub fn totp(uri: &str, unix_secs: f64) -> Result<String, JsError> {
    let t = piry_core::totp::Totp::parse(uri).map_err(err)?;
    let now = unix_secs as u64;
    Ok(format!(
        r#"{{"code":"{}","remaining":{},"period":{}}}"#,
        t.code_at(now),
        t.remaining(now),
        t.period
    ))
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(length: usize, symbols: bool) -> String {
    piry_core::generator::generate_password(length, symbols)
}

/// `{kinds, defaults}`: each item type's fields and the shared defaults (core `schema`).
#[wasm_bindgen(js_name = itemSchema)]
pub fn item_schema() -> String {
    to_json(&piry_core::schema::SCHEMA)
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

fn response(status: Option<u16>, body: &Option<String>) -> Option<Response<'_>> {
    status.map(|status| Response {
        status,
        body: body.as_deref().unwrap_or(""),
    })
}

/// The request a flow names next, as `{method, path, body}` JSON, or `None` once it
/// is done, after `done` took its result. Errors read as the server's error code, or
/// `server error <status>`.
fn step<T>(
    next: Result<Step<T>, FlowError>,
    done: impl FnOnce(T),
) -> Result<Option<String>, JsError> {
    match next.map_err(|e| JsError::new(&e.to_string()))? {
        Step::Send(req) => Ok(Some(to_json(&req))),
        Step::Done(out) => {
            done(out);
            Ok(None)
        }
    }
}

/// `{header, email, token}`: what the extension stores while sync is on.
fn account_json(a: &SyncAccount) -> serde_json::Value {
    serde_json::json!({"header": a.header, "email": a.email, "token": a.token})
}

/// One sync round (design.md §4.1). Call `next(client)` to start, then
/// `next(client, status, body)` with the answer to each request it returns, until it
/// returns undefined.
#[wasm_bindgen]
#[derive(Default)]
pub struct SyncFlow {
    flow: flow::SyncFlow,
    warnings: Vec<String>,
}

#[wasm_bindgen]
impl SyncFlow {
    #[wasm_bindgen(constructor)]
    pub fn new() -> SyncFlow {
        SyncFlow::default()
    }

    pub fn next(
        &mut self,
        client: &mut WasmClient,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<String>, JsError> {
        let warnings = &mut self.warnings;
        step(
            self.flow.next(&mut client.0, response(status, &body)),
            |w| *warnings = w,
        )
    }

    /// Once done: ids whose revision went backwards (possible server rollback).
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }
}

/// Turn on sync with a new account holding this vault. Driven like [`SyncFlow`].
#[wasm_bindgen]
pub struct SignUpFlow {
    flow: flow::SignUpFlow,
    done: Option<flow::SignedUp>,
}

#[wasm_bindgen]
impl SignUpFlow {
    /// `password` must be the vault's master password (checked with Argon2id).
    #[wasm_bindgen(constructor)]
    pub fn new(
        client: &WasmClient,
        header_json: &str,
        email: &str,
        password: &str,
    ) -> Result<SignUpFlow, JsError> {
        let h = LocalHeader::from_json(header_json).map_err(err)?;
        Ok(SignUpFlow {
            flow: flow::SignUpFlow::new(&client.0, &h, email, password).map_err(err)?,
            done: None,
        })
    }

    pub fn next(
        &mut self,
        client: &mut WasmClient,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<String>, JsError> {
        let done = &mut self.done;
        step(
            self.flow.next(&mut client.0, response(status, &body)),
            |up| *done = Some(up),
        )
    }

    /// Once done: `{header, email, token, recoveryKey}` as JSON. Show the recovery key
    /// once; the old one stops working.
    pub fn result(&self) -> Option<String> {
        self.done.as_ref().map(|up| {
            let mut v = account_json(&up.account);
            v["recoveryKey"] = up.recovery_key.clone().into();
            v.to_string()
        })
    }
}

/// Turn on sync by signing in to an existing account. Driven like [`SyncFlow`], without
/// a client.
#[wasm_bindgen]
pub struct SignInFlow {
    flow: flow::SignInFlow,
    account: Option<SyncAccount>,
    client: Option<Client>,
}

#[wasm_bindgen]
impl SignInFlow {
    #[wasm_bindgen(constructor)]
    pub fn new(email: &str, password: &str) -> SignInFlow {
        SignInFlow {
            flow: flow::SignInFlow::new(email, password),
            account: None,
            client: None,
        }
    }

    pub fn next(
        &mut self,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<String>, JsError> {
        let (account, client) = (&mut self.account, &mut self.client);
        step(self.flow.next(response(status, &body)), |signed| {
            *account = Some(signed.account);
            *client = Some(signed.client);
        })
    }

    /// Once done: `{header, email, token}` as JSON.
    pub fn result(&self) -> Option<String> {
        self.account.as_ref().map(|a| account_json(a).to_string())
    }

    /// Once done: the account's client, without the local vault's items. Bring those
    /// in with `mergeLocal`. Returns it once.
    #[wasm_bindgen(js_name = takeClient)]
    pub fn take_client(&mut self) -> Option<WasmClient> {
        self.client.take().map(WasmClient)
    }
}
