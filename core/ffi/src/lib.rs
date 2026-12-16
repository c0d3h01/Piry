//! UniFFI surface over `piry_core::client`. Complex values cross as JSON so the
//! FFI stays small; keys and KEKs never cross except the account key for
//! keystore wrapping (see `PiryClient::account_key_for_keystore`).
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use piry_core::account::AccountBundle;
use piry_core::client::{self, Client, Prelogin};
use piry_core::flow::{self, FlowError, Response, Step};
use piry_core::item::{Item, ItemKind};
use piry_core::local::{self, LocalHeader};
use piry_core::schema;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PiryError {
    #[error("{reason}")]
    Core { reason: String },
    /// The server refused a request. `code` is its `{"error": ...}` value, if any.
    #[error("server error {status}")]
    Server { status: u16, code: Option<String> },
}

impl From<FlowError> for PiryError {
    fn from(e: FlowError) -> Self {
        match e {
            FlowError::Server { status, code } => PiryError::Server { status, code },
            FlowError::Core(e) => e.into(),
        }
    }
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
pub struct TotpCode {
    pub code: String,
    /// Seconds until the code changes.
    pub remaining: u64,
    /// Seconds each code lasts, usually 30.
    pub period: u64,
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
    /// The label for a list of them, such as a filter: "Logins".
    pub plural: String,
    pub fields: Vec<FieldSpec>,
}

#[derive(uniffi::Record)]
pub struct Defaults {
    pub min_password_chars: u32,
    pub password_length: u32,
    pub password_symbols: bool,
    pub auto_lock_secs: u64,
    /// The auto-lock intervals a user can pick from, shortest first.
    pub auto_lock_choices_secs: Vec<u64>,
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
                plural: k.plural.into(),
                fields: k.fields.iter().map(field).collect(),
            })
            .collect(),
        defaults: Defaults {
            min_password_chars: d.min_password_chars as u32,
            password_length: d.password_length,
            password_symbols: d.password_symbols,
            auto_lock_secs: d.auto_lock_secs,
            auto_lock_choices_secs: d.auto_lock_choices_secs.to_vec(),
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
        period: t.period,
    })
}

/// How guessable a new master password is (core `strength`, zxcvbn).
#[derive(uniffi::Record)]
pub struct Strength {
    /// 0 (found within 10^3 guesses) to 4 (needs more than 10^10).
    pub score: u8,
    /// Long enough and scores at least 3: accept it as a new master password.
    pub acceptable: bool,
    /// What makes it weak, or empty.
    pub warning: String,
    /// How to make it stronger. Empty for a strong password.
    pub suggestions: Vec<String>,
}

#[uniffi::export]
pub fn strength(password: String) -> Strength {
    let s = piry_core::strength::estimate(&zeroize::Zeroizing::new(password));
    Strength {
        score: s.score,
        acceptable: s.acceptable,
        warning: s.warning,
        suggestions: s.suggestions,
    }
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

    /// After signing in to a sync account: bring a local vault's items into this client.
    /// Returns how many items were copied (0 when it is the same account).
    pub fn merge_local(&self, local: Arc<PiryClient>) -> Result<u32, PiryError> {
        let Some((mut this, local)) = self.lock_pair(&local) else {
            return Ok(0);
        };
        Ok(this.merge_local(&local)? as u32)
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

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A request a flow names. Send it to the server URL followed by `path`.
#[derive(uniffi::Record)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    /// JSON, sent with `Content-Type: application/json`.
    pub body: Option<String>,
}

/// What a device stores to stay signed in to a sync account.
#[derive(uniffi::Record)]
pub struct SyncAccount {
    /// Store in place of the old header.
    pub header_json: String,
    /// Normalized.
    pub email: String,
    /// Send as `Authorization: Bearer <token>`.
    pub token: String,
}

impl From<flow::SyncAccount> for SyncAccount {
    fn from(a: flow::SyncAccount) -> Self {
        SyncAccount {
            header_json: a.header.to_json(),
            email: a.email,
            token: a.token.as_str().into(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct SignedUp {
    pub account: SyncAccount,
    /// The new recovery key; show once. The old one stops working.
    pub recovery_key: String,
}

#[derive(uniffi::Record)]
pub struct SignedIn {
    pub account: SyncAccount,
    /// The account's vault, without the local items. Bring those in with `merge_local`.
    pub client: Arc<PiryClient>,
}

fn response(status: Option<u16>, body: &Option<String>) -> Option<Response<'_>> {
    status.map(|status| Response {
        status,
        body: body.as_deref().unwrap_or(""),
    })
}

/// The request a flow names next, or `None` once it is done, after `done` kept its result.
fn step<T>(
    next: Result<Step<T>, FlowError>,
    done: impl FnOnce(T),
) -> Result<Option<HttpRequest>, PiryError> {
    match next? {
        Step::Send(req) => Ok(Some(HttpRequest {
            method: req.method.into(),
            path: req.path,
            body: req.body.map(|b| b.as_str().into()),
        })),
        Step::Done(out) => {
            done(out);
            Ok(None)
        }
    }
}

/// One sync round (design.md §4.1). Call `next(client, null, null)` to start, then
/// `next(client, status, body)` with the answer to each request it returns, until it
/// returns null.
#[derive(uniffi::Object, Default)]
pub struct SyncFlow(Mutex<(flow::SyncFlow, Vec<String>)>);

#[uniffi::export]
impl SyncFlow {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next(
        &self,
        client: Arc<PiryClient>,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<HttpRequest>, PiryError> {
        let (flow, warnings) = &mut *locked(&self.0);
        let next = flow.next(&mut client.lock(), response(status, &body));
        step(next, |w| *warnings = w)
    }

    /// Once done: ids whose revision went backwards (possible server rollback).
    pub fn warnings(&self) -> Vec<String> {
        locked(&self.0).1.clone()
    }
}

/// Turn on sync with a new account holding this vault. Driven like [`SyncFlow`].
#[derive(uniffi::Object)]
pub struct SignUpFlow(Mutex<(flow::SignUpFlow, Option<SignedUp>)>);

#[uniffi::export]
impl SignUpFlow {
    /// `password` must be the vault's master password (checked with Argon2id).
    #[uniffi::constructor]
    pub fn new(
        client: Arc<PiryClient>,
        header_json: String,
        email: String,
        password: String,
    ) -> Result<Self, PiryError> {
        let h = LocalHeader::from_json(&header_json)?;
        let flow = flow::SignUpFlow::new(&client.lock(), &h, &email, &password)?;
        Ok(SignUpFlow(Mutex::new((flow, None))))
    }

    pub fn next(
        &self,
        client: Arc<PiryClient>,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<HttpRequest>, PiryError> {
        let (flow, done) = &mut *locked(&self.0);
        let next = flow.next(&mut client.lock(), response(status, &body));
        step(next, |up| {
            *done = Some(SignedUp {
                account: up.account.into(),
                recovery_key: up.recovery_key,
            })
        })
    }

    /// Once done, the new account. Returns it once.
    pub fn result(&self) -> Option<SignedUp> {
        locked(&self.0).1.take()
    }
}

/// Turn on sync by signing in to an existing account. Driven like [`SyncFlow`], without
/// a client.
#[derive(uniffi::Object)]
pub struct SignInFlow(Mutex<(flow::SignInFlow, Option<SignedIn>)>);

#[uniffi::export]
impl SignInFlow {
    #[uniffi::constructor]
    pub fn new(email: String, password: String) -> Self {
        SignInFlow(Mutex::new((flow::SignInFlow::new(&email, &password), None)))
    }

    pub fn next(
        &self,
        status: Option<u16>,
        body: Option<String>,
    ) -> Result<Option<HttpRequest>, PiryError> {
        let (flow, done) = &mut *locked(&self.0);
        step(flow.next(response(status, &body)), |signed| {
            *done = Some(SignedIn {
                account: signed.account.into(),
                client: PiryClient::wrap(signed.client),
            })
        })
    }

    /// Once done, the account and its client. Returns them once.
    pub fn result(&self) -> Option<SignedIn> {
        locked(&self.0).1.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const PW: &str = "a long enough password";

    /// Run a flow, answering each request with `answer`. Returns the requests sent.
    fn drive(
        next: impl Fn(Option<u16>, Option<String>) -> Result<Option<HttpRequest>, PiryError>,
        mut answer: impl FnMut(&HttpRequest) -> (u16, Value),
    ) -> Result<Vec<HttpRequest>, PiryError> {
        let mut sent = vec![];
        let mut req = next(None, None)?;
        while let Some(r) = req {
            let (status, body) = answer(&r);
            sent.push(r);
            req = next(Some(status), Some(body.to_string()))?;
        }
        Ok(sent)
    }

    fn body(r: &HttpRequest) -> Value {
        serde_json::from_str(r.body.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn local_vault_then_turn_on_sync() {
        let created = create_local_vault(PW.into()).unwrap();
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

        // A new account: register, log in, then the next round uploads the item.
        let up =
            SignUpFlow::new(c2.clone(), created.header_json, " A@b.c".into(), PW.into()).unwrap();
        let sent = drive(
            |s, b| up.next(c2.clone(), s, b),
            |r| match r.path.as_str() {
                "/v1/register" => (201, json!({"account_id": "a"})),
                _ => (200, json!({"token": "t"})),
            },
        )
        .unwrap();
        assert_eq!(body(&sent[0])["email"], "a@b.c");
        assert_eq!(body(&sent[1])["auth_key"], body(&sent[0])["auth_key"]);
        let up = up.result().unwrap();
        assert_eq!(
            (up.account.email.as_str(), up.account.token.as_str()),
            ("a@b.c", "t")
        );

        let round = SyncFlow::new();
        let sent = drive(
            |s, b| round.next(c2.clone(), s, b),
            |r| match r.method.as_str() {
                "GET" => (200, json!({"cursor": 0, "items": [], "shares": []})),
                _ => (200, json!({"rev": 1})),
            },
        )
        .unwrap();
        let sent: Vec<_> = sent.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(sent, ["GET", "PUT", "GET"]);
        assert!(round.warnings().is_empty());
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
    fn schema_strength_and_totp_carry_what_the_clients_show() {
        let s = item_schema();
        assert_eq!(s.defaults.min_password_chars, 12);
        assert_eq!(
            s.defaults.auto_lock_choices_secs,
            [60, 300, 900, 1800, 3600]
        );
        assert!(s
            .defaults
            .auto_lock_choices_secs
            .contains(&s.defaults.auto_lock_secs));
        assert_eq!(s.kinds[0].plural, "Logins");

        let weak = strength("password1234".into());
        assert!(!weak.acceptable && weak.score < 3);
        assert!(!weak.warning.is_empty());
        let good = strength("quarry tundra mantle sorrel".into());
        assert!(good.acceptable && good.score == 4);

        let t = totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59).unwrap();
        assert_eq!((t.remaining, t.period), (1, 30));
    }

    #[test]
    fn json_surface_roundtrip() {
        // Production KDF params make this the slowest test; it proves the FFI uses them.
        let r = create_local_vault(PW.into()).unwrap();
        let id = r.client.upsert_json(None, None, r#"{"type":"login","name":"X","login":{"username":"u","password":"p","uris":["https://x.com"]}}"#.into()).unwrap();
        assert_eq!(r.client.summaries()[0].kind, "login");
        assert_eq!(r.client.matching_logins("https://x.com/a".into()).len(), 1);

        let up = SignUpFlow::new(
            r.client.clone(),
            r.header_json.clone(),
            "a@b.c".into(),
            PW.into(),
        )
        .unwrap();
        let reg = body(&up.next(r.client.clone(), None, None).unwrap().unwrap());
        assert_eq!(reg["kdf"], json!({"m": 65536, "t": 3, "p": 4}));

        // Sign in as another device would, with the registered keys.
        let bundle = json!({
            "wrapped_by_password": reg["wrapped_by_password"],
            "public_key": reg["public_key"],
            "wrapped_private_key": reg["wrapped_private_key"],
        });
        let server = |pw: &str| {
            let f = SignInFlow::new("a@b.c".into(), pw.into());
            let sent = drive(
                |s, b| f.next(s, b),
                |r| match r.path.as_str() {
                    "/v1/prelogin" => (200, json!({"kdf": reg["kdf"], "salt": reg["salt"]})),
                    _ if body(r)["auth_key"] == reg["auth_key"] => {
                        (200, json!({"token": "t", "bundle": bundle}))
                    }
                    _ => (401, json!({"error": "bad_credentials"})),
                },
            );
            sent.map(|_| f.result().unwrap())
        };
        let signed = server(PW).unwrap();
        assert_eq!(signed.client.merge_local(r.client.clone()).unwrap(), 0);
        assert!(signed
            .client
            .get_json(id)
            .unwrap()
            .contains("\"username\":\"u\""));
        assert!(matches!(
            server("the wrong password"),
            Err(PiryError::Server { status: 401, code: Some(c) }) if c == "bad_credentials"
        ));
        let c2 = signed.client;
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
