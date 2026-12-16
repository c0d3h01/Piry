//! The requests the sync flows send, recorded against an in-memory server that follows
//! the backend's rules (design.md §4). These transcripts pin the wire protocol: a
//! change to the requests, their order or their bodies shows up here.

use std::collections::BTreeMap;

use piry_core::client::Client;
use piry_core::flow::{self, FlowError, Request, Response, SignInFlow, SignUpFlow, Step, SyncFlow};
use piry_core::item::{Item, ItemKind};
use piry_core::local::{self, LocalHeader};
use serde_json::{json, Value};

const PW: &str = "a long enough password";

/// The backend's rules. Accounts: register once per email, log in with the auth key.
/// Items: one revision counter, `base_rev` must match, 409 with the current item
/// otherwise. Every request is logged with item ids replaced by `item1`, `item2`, ...
/// in order of first use, and every string but the email replaced by `<b64>`.
#[derive(Default)]
struct Server {
    accounts: BTreeMap<String, Value>,
    rev: i64,
    items: BTreeMap<String, Value>,
    ids: Vec<String>,
    log: Vec<String>,
    /// Answer requests whose logged line starts with this prefix with this status.
    refuse: Option<(&'static str, u16)>,
    /// Sent with every pull: an old copy of an item, as a server rolling back would.
    stale: Option<Value>,
}

impl Server {
    fn alias(&mut self, id: &str) -> String {
        if !self.ids.iter().any(|i| i == id) {
            self.ids.push(id.to_string());
        }
        format!("item{}", self.ids.iter().position(|i| i == id).unwrap() + 1)
    }

    fn handle(&mut self, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let id = path.strip_prefix("/v1/items/").map(str::to_string);
        let shown_path = match &id {
            Some(id) => format!("/v1/items/{}", self.alias(id)),
            None => path.to_string(),
        };
        let shown_body = body.map(|b| {
            let v: BTreeMap<String, Value> = serde_json::from_str(b).unwrap();
            let v: BTreeMap<_, _> = v
                .into_iter()
                .map(|(k, v)| match (k.as_str(), &v) {
                    ("email", _) => (k, v),
                    (_, Value::String(_)) => (k, json!("<b64>")),
                    _ => (k, v),
                })
                .collect();
            serde_json::to_string(&v).unwrap()
        });
        let line = format!("{method} {shown_path} {}", shown_body.unwrap_or_default());
        let line = line.trim_end().to_string();
        self.log.push(line.clone());
        if let Some((_, status)) = self.refuse.filter(|(p, _)| line.starts_with(p)) {
            // A proxy in front of the server answers 5xx without an error code.
            let body = if status >= 500 {
                "upstream failure".into()
            } else {
                json!({"error": "refused"}).to_string()
            };
            return (status, body);
        }
        if let Some(answer) = self.auth(path, body) {
            return answer;
        }
        if method == "GET" {
            let since: i64 = path.rsplit('=').next().unwrap().parse().unwrap();
            let mut items: Vec<Value> = self
                .items
                .values()
                .filter(|r| r["rev"].as_i64().unwrap() > since)
                .cloned()
                .collect();
            items.extend(self.stale.clone());
            let resp = json!({"cursor": self.rev, "items": items, "shares": []});
            return (200, resp.to_string());
        }
        let id = id.unwrap();
        let op: Value = serde_json::from_str(body.unwrap()).unwrap();
        let current = self
            .items
            .get(&id)
            .map_or(0, |r| r["rev"].as_i64().unwrap());
        if op["base_rev"].as_i64().unwrap() != current {
            let resp = json!({"error": "conflict", "current": self.items[&id]});
            return (409, resp.to_string());
        }
        self.rev += 1;
        let deleted = method == "DELETE";
        self.items.insert(
            id.clone(),
            json!({"id": id, "share_id": null, "rev": self.rev, "deleted": deleted,
                "wrapped_key": if deleted { Value::Null } else { op["wrapped_key"].clone() },
                "ciphertext": if deleted { Value::Null } else { op["ciphertext"].clone() }}),
        );
        (200, json!({"rev": self.rev}).to_string())
    }

    fn auth(&mut self, path: &str, body: Option<&str>) -> Option<(u16, String)> {
        let b: Value = serde_json::from_str(body.unwrap_or("null")).unwrap();
        let email = b["email"].as_str().unwrap_or_default().to_string();
        let account = self.accounts.get(&email);
        Some(match (path, account) {
            ("/v1/register", Some(_)) => (409, json!({"error": "email_taken"}).to_string()),
            ("/v1/register", None) => {
                self.accounts.insert(email, b);
                (201, json!({"account_id": "acct1"}).to_string())
            }
            ("/v1/prelogin", Some(a)) => {
                (200, json!({"kdf": a["kdf"], "salt": a["salt"]}).to_string())
            }
            ("/v1/login", Some(a)) if a["auth_key"] == b["auth_key"] => {
                let bundle = json!({"wrapped_by_password": a["wrapped_by_password"],
                    "public_key": a["public_key"], "wrapped_private_key": a["wrapped_private_key"]});
                let resp = json!({"token": "session", "account_id": "acct1", "bundle": bundle});
                (200, resp.to_string())
            }
            ("/v1/login", _) => (401, json!({"error": "bad_credentials"}).to_string()),
            _ => return None,
        })
    }

    fn send(&mut self, req: &Request) -> Result<(u16, String), ()> {
        let body = req.body.as_deref().map(String::as_str);
        Ok(self.handle(req.method, &req.path, body))
    }

    fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}

/// One sync round. Returns the rollback warnings, or the error as text.
fn sync(c: &mut Client, s: &mut Server) -> Result<Vec<String>, String> {
    let mut f = SyncFlow::new();
    flow::run(|r| f.next(c, r), |req| s.send(req)).map_err(|e| e.to_string())
}

/// One sync round in which `edit` runs once, on the first item push, after the server
/// handled it and before its answer comes back, as a save made while a push is in flight
/// would. `edit` gets the id of the item in flight.
fn sync_editing_in_flight(c: &mut Client, s: &mut Server, edit: impl FnOnce(&mut Client, &str)) {
    let mut f = SyncFlow::new();
    let mut edit = Some(edit);
    let mut step = f.next(c, None).unwrap();
    while let Step::Send(req) = step {
        let (status, body) = s.send(&req).unwrap();
        if let Some(id) = req.path.strip_prefix("/v1/items/") {
            if let Some(edit) = edit.take() {
                edit(c, id);
            }
        }
        step = f
            .next(
                c,
                Some(Response {
                    status,
                    body: &body,
                }),
            )
            .unwrap();
    }
}

fn note(name: &str) -> Item {
    let mut it = Item::new(ItemKind::Note, name);
    it.notes = "secret".into();
    it
}

fn names(c: &Client) -> Vec<String> {
    let mut n: Vec<_> = c.summaries().0.into_iter().map(|s| s.name).collect();
    n.sort();
    n
}

#[test]
fn sync_rounds_send_the_pinned_requests() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let mut b = local::unlock(&header, PW, None).unwrap();
    let mut s = Server::default();

    // A new item goes up with base_rev 0; the round starts and ends with a pull.
    let x = a.upsert(None, None, &note("X")).unwrap();
    assert_eq!(sync(&mut a, &mut s).unwrap(), Vec::<String>::new());
    assert_eq!(
        s.take_log(),
        [
            "GET /v1/sync?since=0",
            r#"PUT /v1/items/item1 {"base_rev":0,"ciphertext":"<b64>","deleted":false,"share_id":null,"wrapped_key":"<b64>"}"#,
            "GET /v1/sync?since=0",
        ]
    );
    sync(&mut b, &mut s).unwrap();
    assert_eq!(
        s.take_log(),
        ["GET /v1/sync?since=0", "GET /v1/sync?since=1"]
    );

    // Both edit the item. A wins; B's edit gets a 409 and comes back as a conflict
    // copy, which the second pass of the same round uploads.
    a.upsert(Some(&x), None, &note("X from A")).unwrap();
    b.upsert(Some(&x), None, &note("X from B")).unwrap();
    sync(&mut a, &mut s).unwrap();
    assert_eq!(
        s.take_log(),
        [
            "GET /v1/sync?since=1",
            r#"PUT /v1/items/item1 {"base_rev":1,"ciphertext":"<b64>","deleted":false,"share_id":null,"wrapped_key":"<b64>"}"#,
            "GET /v1/sync?since=1",
        ]
    );
    sync(&mut b, &mut s).unwrap();
    assert_eq!(
        s.take_log(),
        [
            "GET /v1/sync?since=1",
            r#"PUT /v1/items/item1 {"base_rev":1,"ciphertext":"<b64>","deleted":false,"share_id":null,"wrapped_key":"<b64>"}"#,
            r#"PUT /v1/items/item2 {"base_rev":0,"ciphertext":"<b64>","deleted":false,"share_id":null,"wrapped_key":"<b64>"}"#,
            "GET /v1/sync?since=2",
        ]
    );
    assert_eq!(names(&b), ["X from A", "X from B (conflict)"]);
    assert!(b.vault.push_ops().is_empty());

    // A delete is a DELETE with the item's revision and no ciphertext.
    let copy = b
        .summaries()
        .0
        .into_iter()
        .find(|i| i.name.ends_with("(conflict)"));
    b.delete(&copy.unwrap().id).unwrap();
    sync(&mut b, &mut s).unwrap();
    assert_eq!(
        s.take_log(),
        [
            "GET /v1/sync?since=3",
            r#"DELETE /v1/items/item2 {"base_rev":3,"ciphertext":null,"deleted":true,"share_id":null,"wrapped_key":null}"#,
            "GET /v1/sync?since=3",
        ]
    );
    sync(&mut a, &mut s).unwrap();
    assert_eq!(names(&a), ["X from A"]);
    assert_eq!(names(&b), ["X from A"]);
}

#[test]
fn rollback_warnings_come_from_both_pulls() {
    let (mut a, _, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let x = a.upsert(None, None, &note("X")).unwrap();
    sync(&mut a, &mut s).unwrap();
    a.upsert(Some(&x), None, &note("X2")).unwrap();
    sync(&mut a, &mut s).unwrap();
    s.take_log();

    let mut old = s.items[&x].clone();
    old["rev"] = json!(1);
    s.stale = Some(old);
    assert_eq!(sync(&mut a, &mut s).unwrap(), [x.clone(), x]);
    assert_eq!(a.summaries().0[0].name, "X2");
}

#[test]
fn a_refused_request_ends_the_round_and_keeps_what_was_accepted() {
    let (mut a, _, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let first = a.upsert(None, None, &note("First")).unwrap();
    let second = a.upsert(None, None, &note("Second")).unwrap();
    let (early, late) = if first < second {
        (first, second)
    } else {
        (second, first)
    };

    // Pending edits go up in id order. The server takes the first and refuses the second.
    s.refuse = Some(("PUT /v1/items/item2", 403));
    assert_eq!(sync(&mut a, &mut s).unwrap_err(), "refused");
    assert_eq!(s.take_log().len(), 3);
    let pending: Vec<_> = a.vault.push_ops().into_iter().map(|(id, _)| id).collect();
    assert_eq!(pending, std::slice::from_ref(&late));
    assert_eq!(s.ids, [early, late]);

    // A refused pull sends nothing else.
    s.refuse = Some(("GET", 500));
    assert_eq!(sync(&mut a, &mut s).unwrap_err(), "server error 500");
    assert_eq!(s.take_log(), ["GET /v1/sync?since=0"]);
}

/// After one more round on `a`, `a` and a fresh device on the same vault both show
/// `expected`, and `a` has nothing left to upload.
fn assert_delivered(a: &mut Client, header: &LocalHeader, s: &mut Server, expected: &[&str]) {
    sync(a, s).unwrap();
    let mut b = local::unlock(header, PW, None).unwrap();
    sync(&mut b, s).unwrap();
    assert_eq!(names(a), expected);
    assert_eq!(names(&b), expected);
    assert!(a.vault.push_ops().is_empty());
}

#[test]
fn a_save_made_while_the_item_is_in_flight_is_kept_and_uploaded() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let x = a.upsert(None, None, &note("X")).unwrap();
    sync(&mut a, &mut s).unwrap();

    a.upsert(Some(&x), None, &note("X v2")).unwrap();
    sync_editing_in_flight(&mut a, &mut s, |c, _| {
        c.upsert(Some(&x), None, &note("X v3")).unwrap();
    });
    assert_eq!(names(&a), ["X v3"]);
    assert_delivered(&mut a, &header, &mut s, &["X v3"]);
}

#[test]
fn a_save_to_a_queued_item_made_during_a_push_is_kept_and_uploaded() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let mut ids = [
        a.upsert(None, None, &note("")).unwrap(),
        a.upsert(None, None, &note("")).unwrap(),
    ];
    // Pending edits go up in id order.
    ids.sort();
    let [first, second] = ids;
    a.upsert(Some(&first), None, &note("First")).unwrap();
    a.upsert(Some(&second), None, &note("Second")).unwrap();

    sync_editing_in_flight(&mut a, &mut s, |c, sent| {
        assert_eq!(sent, first);
        c.upsert(Some(&second), None, &note("Second v2")).unwrap();
    });
    assert_eq!(names(&a), ["First", "Second v2"]);
    assert_delivered(&mut a, &header, &mut s, &["First", "Second v2"]);
}

#[test]
fn a_delete_made_while_the_item_is_in_flight_reaches_the_server() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let x = a.upsert(None, None, &note("X")).unwrap();
    sync(&mut a, &mut s).unwrap();

    a.upsert(Some(&x), None, &note("X v2")).unwrap();
    sync_editing_in_flight(&mut a, &mut s, |c, _| c.delete(&x).unwrap());
    assert!(names(&a).is_empty());
    assert_delivered(&mut a, &header, &mut s, &[]);
}

#[test]
fn a_new_item_deleted_during_its_first_upload_is_deleted_on_the_server() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let mut s = Server::default();
    let x = a.upsert(None, None, &note("X")).unwrap();
    sync_editing_in_flight(&mut a, &mut s, |c, _| c.delete(&x).unwrap());
    assert!(names(&a).is_empty());
    assert_delivered(&mut a, &header, &mut s, &[]);
}

#[test]
fn turning_on_sync_sends_the_pinned_requests() {
    let (mut a, header, _) = local::create(PW).unwrap();
    let x = a.upsert(None, None, &note("X")).unwrap();
    let mut s = Server::default();

    // A new account: register the vault's keys, then log in. The email is normalized.
    let mut up = SignUpFlow::new(&a, &header, " Me@Example.com ", PW).unwrap();
    let up = flow::run(|r| up.next(&mut a, r), |req| s.send(req)).unwrap();
    assert_eq!(
        s.take_log(),
        [
            r#"POST /v1/register {"auth_key":"<b64>","email":"me@example.com","kdf":{"m":65536,"p":4,"t":3},"public_key":"<b64>","recovery_auth":"<b64>","salt":"<b64>","wrapped_by_password":"<b64>","wrapped_by_recovery":"<b64>","wrapped_private_key":"<b64>"}"#,
            r#"POST /v1/login {"auth_key":"<b64>","email":"me@example.com"}"#,
        ]
    );
    assert_eq!(up.account.email, "me@example.com");
    assert_eq!(*up.account.token, "session");
    local::unlock(&up.account.header, PW, None).unwrap();
    local::unlock_with_recovery(&up.account.header, &up.recovery_key, None).unwrap();

    // The vault's items upload on the next round.
    sync(&mut a, &mut s).unwrap();
    assert_eq!(
        s.take_log()[1],
        r#"PUT /v1/items/item1 {"base_rev":0,"ciphertext":"<b64>","deleted":false,"share_id":null,"wrapped_key":"<b64>"}"#
    );

    // An existing account: prelogin for the KDF parameters, then log in.
    let mut f = SignInFlow::new("ME@example.com", PW);
    let mut b = flow::run(|r| f.next(r), |req| s.send(req)).unwrap();
    assert_eq!(
        s.take_log(),
        [
            r#"POST /v1/prelogin {"email":"me@example.com"}"#,
            r#"POST /v1/login {"auth_key":"<b64>","email":"me@example.com"}"#,
        ]
    );
    assert_eq!(b.account.email, "me@example.com");
    assert!(b.client.same_account(&a));
    local::unlock(&b.account.header, PW, None).unwrap();
    sync(&mut b.client, &mut s).unwrap();
    assert_eq!(b.client.get(&x).unwrap().name, "X");
}

#[test]
fn turning_on_sync_stops_at_the_first_refusal() {
    let (mut a, header, _) = local::create(PW).unwrap();
    a.upsert(None, None, &note("X")).unwrap();
    let mut s = Server::default();
    let mut up = SignUpFlow::new(&a, &header, "me@example.com", PW).unwrap();
    flow::run(|r| up.next(&mut a, r), |req| s.send(req)).unwrap();
    s.take_log();

    // A wrong password fails at login, before anything is decrypted.
    let mut f = SignInFlow::new("me@example.com", "the wrong password");
    let err = flow::run(|r| f.next(r), |req| s.send(req)).err().unwrap();
    assert_eq!(err.to_string(), "bad_credentials");
    assert!(matches!(
        err,
        flow::RunError::Flow(FlowError::Server { status: 401, .. })
    ));
    assert_eq!(s.take_log().len(), 2);

    // A taken email ends the sign-up before it logs in, and the vault stays as it was.
    let (mut c, header, _) = local::create(PW).unwrap();
    c.upsert(None, None, &note("Y")).unwrap();
    sync(&mut c, &mut s).unwrap();
    s.take_log();
    let mut up = SignUpFlow::new(&c, &header, "me@example.com", PW).unwrap();
    let err = flow::run(|r| up.next(&mut c, r), |req| s.send(req))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "email_taken");
    assert_eq!(s.take_log().len(), 1);
    assert!(c.vault.push_ops().is_empty());
}
