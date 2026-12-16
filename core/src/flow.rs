//! Everything that talks to the sync server, as state machines that do no I/O
//! (design.md §4.1). A flow names the next request; the platform sends it and hands the
//! status and body back; the flow applies the answer and names the next request, until
//! it is done. Platforms only move bytes, so the request order and the handling of every
//! answer live here once.
//!
//! - [`SyncFlow`]: one sync round.
//! - [`SignUpFlow`]: turn on sync with a new account that holds this vault.
//! - [`SignInFlow`]: turn on sync by signing in to an existing account.

use std::collections::VecDeque;

use serde::Serialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::account::{self, AccountBundle, PasswordKeys, Registration};
use crate::client::{Client, Prelogin};
use crate::local::{self, LocalHeader};
use crate::sync::{PushOp, RemoteItem, SyncResponse};
use crate::Error;

/// A request for the platform to send to the sync server.
#[derive(Serialize)]
pub struct Request {
    pub method: &'static str,
    /// Starts with `/v1/`; the platform puts the server URL in front.
    pub path: String,
    /// JSON. Sign-in bodies carry the login key, so this is wiped on drop and left
    /// out of `Debug`.
    pub body: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}

impl Request {
    fn get(path: String) -> Self {
        Request {
            method: "GET",
            path,
            body: None,
        }
    }

    fn json(method: &'static str, path: String, body: &impl Serialize) -> Self {
        Request {
            method,
            path,
            body: Some(Zeroizing::new(
                serde_json::to_string(body).expect("request body serializes"),
            )),
        }
    }
}

/// The server's answer to the last request.
#[derive(Clone, Copy, Debug)]
pub struct Response<'a> {
    pub status: u16,
    pub body: &'a str,
}

/// What a flow wants next.
#[derive(Debug)]
pub enum Step<T> {
    Send(Request),
    Done(T),
}

#[derive(Debug, PartialEq, Eq)]
pub enum FlowError {
    /// The server refused a request. `code` is its `{"error": ...}` value, if any.
    Server {
        status: u16,
        code: Option<String>,
    },
    Core(Error),
}

impl From<Error> for FlowError {
    fn from(e: Error) -> Self {
        FlowError::Core(e)
    }
}

/// The server's error code, or `server error <status>`; for a core error, its message.
impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlowError::Server {
                code: Some(code), ..
            } => f.write_str(code),
            FlowError::Server { status, .. } => write!(f, "server error {status}"),
            FlowError::Core(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for FlowError {}

/// What a device keeps to stay signed in to a sync account.
pub struct SyncAccount {
    /// Store in place of the old header.
    pub header: LocalHeader,
    /// The account's email, normalized.
    pub email: String,
    /// Session token, sent as `Authorization: Bearer <token>`.
    pub token: Zeroizing<String>,
}

fn body(r: Response) -> Value {
    serde_json::from_str(r.body).unwrap_or(Value::Null)
}

fn refused(r: Response) -> FlowError {
    FlowError::Server {
        status: r.status,
        code: body(r)["error"].as_str().map(str::to_string),
    }
}

/// The body of an answer with a status below 400, or the server's refusal.
fn accepted(r: Response) -> Result<Value, FlowError> {
    if r.status >= 400 {
        return Err(refused(r));
    }
    Ok(body(r))
}

fn field<T: serde::de::DeserializeOwned>(v: &Value, key: &str) -> Result<T, Error> {
    serde_json::from_value(v[key].clone()).map_err(|_| Error::Format)
}

/// A flow fed a response it did not ask for, or none when it did.
fn out_of_order() -> FlowError {
    Error::Format.into()
}

fn login(email: &str, auth_key: &str) -> Request {
    #[derive(Serialize)]
    struct Login<'a> {
        email: &'a str,
        auth_key: &'a str,
    }
    Request::json("POST", "/v1/login".into(), &Login { email, auth_key })
}

/// One sync round: pull, push every pending edit, push again (to upload the conflict
/// copies the first pass made), pull again. Edits rejected with 409 are kept as
/// "<name> (conflict)" copies (decisions.md D6). An answer applied before a later
/// request fails stays applied, so the next round does not send it again.
#[derive(Default)]
pub struct SyncFlow {
    stage: SyncStage,
    /// Ids whose revision went backwards in either pull (possible server rollback).
    rollback_suspected: Vec<String>,
}

#[derive(Default)]
enum SyncStage {
    #[default]
    Start,
    Pull {
        last: bool,
    },
    /// `pass` 0 or 1. `queue` holds the pass's remaining ops; `sent` is in flight.
    Push {
        pass: u8,
        sent: (String, PushOp),
        queue: VecDeque<(String, PushOp)>,
    },
    Done,
}

impl SyncFlow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pass `None` to start, then the answer to each request. Ends with the ids whose
    /// revision went backwards.
    pub fn next(
        &mut self,
        client: &mut Client,
        response: Option<Response>,
    ) -> Result<Step<Vec<String>>, FlowError> {
        match (
            std::mem::replace(&mut self.stage, SyncStage::Done),
            response,
        ) {
            (SyncStage::Start, None) => Ok(self.pull(client, false)),
            (SyncStage::Pull { last }, Some(r)) => {
                if r.status != 200 {
                    return Err(refused(r));
                }
                let resp: SyncResponse = serde_json::from_str(r.body).map_err(|_| Error::Format)?;
                let report = client.vault.apply_pull(resp);
                self.rollback_suspected.extend(report.rollback_suspected);
                if last {
                    return Ok(Step::Done(std::mem::take(&mut self.rollback_suspected)));
                }
                Ok(self.push(client, 0, client.vault.push_ops().into()))
            }
            (
                SyncStage::Push {
                    pass,
                    sent: (id, op),
                    queue,
                },
                Some(r),
            ) => {
                match r.status {
                    200 => {
                        let rev = body(r)["rev"].as_i64().ok_or(Error::Format)?;
                        client.vault.ack_push(&id, op, rev);
                    }
                    409 => {
                        let current: RemoteItem = field(&body(r), "current")?;
                        client.resolve_conflict(&id, current)?;
                    }
                    _ => return Err(refused(r)),
                }
                Ok(self.push(client, pass, queue))
            }
            _ => Err(out_of_order()),
        }
    }

    fn pull(&mut self, client: &Client, last: bool) -> Step<Vec<String>> {
        self.stage = SyncStage::Pull { last };
        Step::Send(Request::get(format!(
            "/v1/sync?since={}",
            client.vault.cursor
        )))
    }

    /// Send the next op of this pass, or start the next pass, or the last pull.
    fn push(
        &mut self,
        client: &Client,
        mut pass: u8,
        mut queue: VecDeque<(String, PushOp)>,
    ) -> Step<Vec<String>> {
        loop {
            if let Some((id, op)) = queue.pop_front() {
                let method = if op.deleted { "DELETE" } else { "PUT" };
                let req = Request::json(method, format!("/v1/items/{id}"), &op);
                self.stage = SyncStage::Push {
                    pass,
                    sent: (id, op),
                    queue,
                };
                return Step::Send(req);
            }
            if pass == 1 {
                return self.pull(client, true);
            }
            pass = 1;
            queue = client.vault.push_ops().into();
        }
    }
}

/// Turn on sync with a new account that holds this vault: register it, then sign in.
/// When it is done the client's server state is reset so every item uploads on the
/// next sync, and the platform stores the returned header, email and token.
pub struct SignUpFlow {
    registration: Registration,
    header: LocalHeader,
    recovery_key: String,
    stage: SignUpStage,
}

enum SignUpStage {
    Start,
    Register,
    Login,
    Done,
}

/// A new sync account holding this vault.
pub struct SignedUp {
    pub account: SyncAccount,
    /// The new recovery key; show it once. The old one stops working.
    pub recovery_key: String,
}

impl SignUpFlow {
    /// `password` must be the vault's current master password (runs Argon2id).
    pub fn new(
        client: &Client,
        header: &LocalHeader,
        email: &str,
        password: &str,
    ) -> Result<Self, Error> {
        let s = local::sync_signup(client, header, email, password)?;
        Ok(SignUpFlow {
            registration: s.registration,
            header: s.header,
            recovery_key: s.recovery_key,
            stage: SignUpStage::Start,
        })
    }

    pub fn next(
        &mut self,
        client: &mut Client,
        response: Option<Response>,
    ) -> Result<Step<SignedUp>, FlowError> {
        match (
            std::mem::replace(&mut self.stage, SignUpStage::Done),
            response,
        ) {
            (SignUpStage::Start, None) => {
                self.stage = SignUpStage::Register;
                Ok(Step::Send(Request::json(
                    "POST",
                    "/v1/register".into(),
                    &self.registration,
                )))
            }
            (SignUpStage::Register, Some(r)) => {
                accepted(r)?;
                self.stage = SignUpStage::Login;
                let reg = &self.registration;
                Ok(Step::Send(login(&reg.email, &reg.auth_key)))
            }
            (SignUpStage::Login, Some(r)) => {
                let token: String = field(&accepted(r)?, "token")?;
                client.vault.detach();
                Ok(Step::Done(SignedUp {
                    account: SyncAccount {
                        header: self.header.clone(),
                        email: self.registration.email.clone(),
                        token: Zeroizing::new(token),
                    },
                    recovery_key: std::mem::take(&mut self.recovery_key),
                }))
            }
            _ => Err(out_of_order()),
        }
    }
}

/// Turn on sync by signing in to an existing account: prelogin, derive the keys from
/// the password (Argon2id), log in, open the account's vault. Ends with a new client
/// for that account, which starts empty; bring a local vault's items in with
/// [`Client::merge_local`], then sync.
pub struct SignInFlow {
    email: String,
    stage: SignInStage,
}

enum SignInStage {
    Start {
        password: Zeroizing<String>,
    },
    Prelogin {
        password: Zeroizing<String>,
    },
    Login {
        prelogin: Prelogin,
        keys: PasswordKeys,
    },
    Done,
}

/// Signed in to an existing account.
pub struct SignedIn {
    pub account: SyncAccount,
    pub client: Client,
}

impl SignInFlow {
    pub fn new(email: &str, password: &str) -> Self {
        SignInFlow {
            email: account::normalize_email(email),
            stage: SignInStage::Start {
                password: Zeroizing::new(password.to_string()),
            },
        }
    }

    pub fn next(&mut self, response: Option<Response>) -> Result<Step<SignedIn>, FlowError> {
        match (
            std::mem::replace(&mut self.stage, SignInStage::Done),
            response,
        ) {
            (SignInStage::Start { password }, None) => {
                self.stage = SignInStage::Prelogin { password };
                Ok(Step::Send(Request::json(
                    "POST",
                    "/v1/prelogin".into(),
                    &json!({"email": self.email}),
                )))
            }
            (SignInStage::Prelogin { password }, Some(r)) => {
                let prelogin: Prelogin =
                    serde_json::from_value(accepted(r)?).map_err(|_| Error::Format)?;
                let keys =
                    account::derive_password_keys_checked(&password, &prelogin.salt, prelogin.kdf)?;
                let req = login(&self.email, &Zeroizing::new(keys.auth_key.to_b64()));
                self.stage = SignInStage::Login { prelogin, keys };
                Ok(Step::Send(req))
            }
            (SignInStage::Login { prelogin, keys }, Some(r)) => {
                let v = accepted(r)?;
                let token: String = field(&v, "token")?;
                let bundle: AccountBundle = field(&v, "bundle")?;
                let client = Client::open(&keys.kek, &bundle, None)?;
                Ok(Step::Done(SignedIn {
                    account: SyncAccount {
                        header: LocalHeader::from_login(&prelogin, bundle),
                        email: std::mem::take(&mut self.email),
                        token: Zeroizing::new(token),
                    },
                    client,
                }))
            }
            _ => Err(out_of_order()),
        }
    }
}

/// Run a flow to the end over a blocking `send`, for platforms that can block.
/// `next` is the flow's `next` with its client bound.
pub fn run<T, E>(
    mut next: impl FnMut(Option<Response>) -> Result<Step<T>, FlowError>,
    mut send: impl FnMut(&Request) -> Result<(u16, String), E>,
) -> Result<T, RunError<E>> {
    let mut step = next(None).map_err(RunError::Flow)?;
    loop {
        match step {
            Step::Done(out) => return Ok(out),
            Step::Send(req) => {
                let (status, body) = send(&req).map_err(RunError::Transport)?;
                step = next(Some(Response {
                    status,
                    body: &body,
                }))
                .map_err(RunError::Flow)?;
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError<E> {
    #[error("transport error")]
    Transport(E),
    #[error(transparent)]
    Flow(FlowError),
}
