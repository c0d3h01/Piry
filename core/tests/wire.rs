//! The requests a sync round sends, recorded against an in-memory server that follows
//! the backend's rules (design.md §4). These transcripts pin the wire protocol: a
//! change to the requests, their order or their bodies shows up here.

use std::collections::BTreeMap;

use piry_core::client::Client;
use piry_core::item::{Item, ItemKind};
use piry_core::local;
use serde_json::{json, Value};

const PW: &str = "a long enough password";

/// The backend's item rules: one revision counter, `base_rev` must match, 409 with the
/// current item otherwise. Every request is logged with item ids replaced by
/// `item1`, `item2`, ... in order of first use, and ciphertext replaced by `<b64>`.
#[derive(Default)]
struct Server {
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
                    ("wrapped_key" | "ciphertext", Value::String(_)) => (k, json!("<b64>")),
                    _ => (k, v),
                })
                .collect();
            serde_json::to_string(&v).unwrap()
        });
        let line = format!("{method} {shown_path} {}", shown_body.unwrap_or_default());
        let line = line.trim_end().to_string();
        self.log.push(line.clone());
        if let Some((prefix, status)) = self.refuse {
            if line.starts_with(prefix) {
                return (status, json!({"error": "refused"}).to_string());
            }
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

    fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}

/// One sync round. Returns the rollback warnings, or the error as text.
fn sync(c: &mut Client, s: &mut Server) -> Result<Vec<String>, String> {
    let mut http =
        |m: &str, p: &str, b: Option<&str>| -> Result<(u16, String), ()> { Ok(s.handle(m, p, b)) };
    c.sync(&mut http).map_err(|e| e.to_string())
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
    assert!(b.push_ops().is_empty());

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
    assert!(sync(&mut a, &mut s).is_err());
    assert_eq!(s.take_log().len(), 3);
    let pending: Vec<_> = a.push_ops().into_iter().map(|(id, _)| id).collect();
    assert_eq!(pending, std::slice::from_ref(&late));
    assert_eq!(s.ids, [early, late]);

    // A refused pull sends nothing else.
    s.refuse = Some(("GET", 500));
    assert!(sync(&mut a, &mut s).is_err());
    assert_eq!(s.take_log(), ["GET /v1/sync?since=0"]);
}
