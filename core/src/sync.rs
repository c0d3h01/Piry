//! Local vault cache and the sync protocol (design.md §4). Transport-agnostic:
//! platforms do the HTTP calls, this module builds requests and applies responses.
//!
//! The cache holds ciphertext only, so it can be written to disk as-is.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::account::Unlocked;
use crate::crypto::{self, b64, unb64, Key};
use crate::item::{self, EncryptedItem, Item};
use crate::Error;

/// An item as the server returns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteItem {
    pub id: String,
    #[serde(default)]
    pub share_id: Option<String>,
    pub rev: i64,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub wrapped_key: Option<String>,
    #[serde(default)]
    pub ciphertext: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareMember {
    pub account_id: String,
    pub email: String,
    pub role: String,
}

/// A share the caller belongs to; `sealed_key` is the share key sealed to the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareInfo {
    pub id: String,
    pub owner_id: String,
    pub sealed_key: String,
    pub members: Vec<ShareMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResponse {
    pub cursor: i64,
    pub items: Vec<RemoteItem>,
    pub shares: Vec<ShareInfo>,
}

/// Body of `PUT /v1/items/:id` (or `DELETE` when `deleted`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushOp {
    pub base_rev: i64,
    pub share_id: Option<String>,
    pub deleted: bool,
    pub wrapped_key: Option<String>,
    pub ciphertext: Option<String>,
}

/// (share_id, deleted, wrapped_key, ciphertext) of an item's latest local state.
type View = (Option<String>, bool, Option<String>, Option<String>);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    pub cursor: i64,
    pub items: BTreeMap<String, RemoteItem>,
    pub shares: BTreeMap<String, ShareInfo>,
    /// Local edits not yet accepted by the server.
    pub pending: BTreeMap<String, PushOp>,
}

/// What a pull changed, for the UI.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PullReport {
    pub updated: usize,
    pub removed: usize,
    /// Items whose revision went backwards: a sign of a rollback by the server.
    pub rollback_suspected: Vec<String>,
}

impl Vault {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("Vault always serializes")
    }

    pub fn from_json(s: &str) -> Result<Self, Error> {
        serde_json::from_str(s).map_err(|_| Error::Format)
    }

    /// The key that wraps item keys in a container.
    pub fn container_key(&self, keys: &Unlocked, share_id: Option<&str>) -> Result<Key, Error> {
        match share_id {
            None => Ok(keys.account_key.clone()),
            Some(id) => {
                let share = self.shares.get(id).ok_or(Error::NotFound)?;
                let raw = crypto::open_sealed(&keys.private_key, &unb64(&share.sealed_key)?)?;
                Key::from_slice(&raw)
            }
        }
    }

    /// Current view: server state overlaid with pending edits.
    fn current(&self, id: &str) -> Option<View> {
        if let Some(p) = self.pending.get(id) {
            return Some((
                p.share_id.clone(),
                p.deleted,
                p.wrapped_key.clone(),
                p.ciphertext.clone(),
            ));
        }
        self.items.get(id).map(|r| {
            (
                r.share_id.clone(),
                r.deleted,
                r.wrapped_key.clone(),
                r.ciphertext.clone(),
            )
        })
    }

    pub fn get(&self, keys: &Unlocked, id: &str) -> Result<Item, Error> {
        match self.current(id) {
            Some((share_id, false, Some(wrapped_key), Some(ciphertext))) => {
                let k = self.container_key(keys, share_id.as_deref())?;
                item::decrypt_item(
                    &k,
                    id,
                    &EncryptedItem {
                        wrapped_key,
                        ciphertext,
                    },
                )
            }
            _ => Err(Error::NotFound),
        }
    }

    /// All live item ids with their share, sorted by id.
    pub fn ids(&self) -> Vec<(String, Option<String>)> {
        let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
        for id in self.items.keys().chain(self.pending.keys()) {
            if let Some((share, false, ..)) = self.current(id) {
                out.insert(id.clone(), share);
            }
        }
        out.into_iter().collect()
    }

    /// Decrypt everything readable. Items that fail to decrypt are skipped and
    /// returned by id so the UI can flag them instead of crashing.
    pub fn list(&self, keys: &Unlocked) -> (Vec<(String, Item)>, Vec<String>) {
        let mut ok = vec![];
        let mut bad = vec![];
        for (id, _) in self.ids() {
            match self.get(keys, &id) {
                Ok(it) => ok.push((id, it)),
                Err(_) => bad.push(id),
            }
        }
        (ok, bad)
    }

    fn base_rev(&self, id: &str) -> i64 {
        self.pending
            .get(id)
            .map(|p| p.base_rev)
            .or_else(|| self.items.get(id).map(|r| r.rev))
            .unwrap_or(0)
    }

    /// Create or update an item. Pass `id = None` to create. Returns the id.
    pub fn upsert(
        &mut self,
        keys: &Unlocked,
        id: Option<&str>,
        share_id: Option<&str>,
        it: &Item,
    ) -> Result<String, Error> {
        if id.is_some_and(|id| !item::is_valid_id(id)) {
            return Err(Error::Format);
        }
        let id = id.map(str::to_string).unwrap_or_else(item::new_id);
        let k = self.container_key(keys, share_id)?;
        let enc = item::encrypt_item(&k, &id, it);
        let op = PushOp {
            base_rev: self.base_rev(&id),
            share_id: share_id.map(str::to_string),
            deleted: false,
            wrapped_key: Some(enc.wrapped_key),
            ciphertext: Some(enc.ciphertext),
        };
        self.pending.insert(id.clone(), op);
        Ok(id)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        let (share_id, deleted, ..) = self.current(id).ok_or(Error::NotFound)?;
        if deleted {
            return Err(Error::NotFound);
        }
        let base_rev = self.base_rev(id);
        if base_rev == 0 {
            // Never reached the server: just drop it.
            self.pending.remove(id);
            return Ok(());
        }
        self.pending.insert(
            id.to_string(),
            PushOp {
                base_rev,
                share_id,
                deleted: true,
                wrapped_key: None,
                ciphertext: None,
            },
        );
        Ok(())
    }

    /// Move an item into or out of a share by rewrapping its item key.
    pub fn move_item(
        &mut self,
        keys: &Unlocked,
        id: &str,
        to_share: Option<&str>,
    ) -> Result<(), Error> {
        let (from_share, deleted, wrapped_key, ciphertext) =
            self.current(id).ok_or(Error::NotFound)?;
        if deleted {
            return Err(Error::NotFound);
        }
        let from = self.container_key(keys, from_share.as_deref())?;
        let to = self.container_key(keys, to_share)?;
        let wrapped =
            item::rewrap_item_key(&from, &to, id, wrapped_key.as_deref().ok_or(Error::Format)?)?;
        let base_rev = self.base_rev(id);
        self.pending.insert(
            id.to_string(),
            PushOp {
                base_rev,
                share_id: to_share.map(str::to_string),
                deleted: false,
                wrapped_key: Some(wrapped),
                ciphertext,
            },
        );
        Ok(())
    }

    /// Apply `GET /v1/sync?since=cursor`. Items with a malformed id are skipped: only
    /// the core makes ids, and one would end up in a request path.
    pub fn apply_pull(&mut self, resp: SyncResponse) -> PullReport {
        let mut report = PullReport::default();
        self.shares = resp.shares.into_iter().map(|s| (s.id.clone(), s)).collect();
        for r in resp.items {
            if !item::is_valid_id(&r.id) {
                continue;
            }
            if let Some(old) = self.items.get(&r.id) {
                if r.rev < old.rev {
                    report.rollback_suspected.push(r.id.clone());
                    continue;
                }
            }
            if r.deleted {
                if self.items.remove(&r.id).is_some() {
                    report.removed += 1;
                }
            } else {
                report.updated += 1;
                self.items.insert(r.id.clone(), r);
            }
        }
        // Removed from a share: purge its items and any pending edits to them.
        let shares = &self.shares;
        let before = self.items.len();
        self.items
            .retain(|_, r| r.share_id.as_ref().is_none_or(|s| shares.contains_key(s)));
        self.pending
            .retain(|_, p| p.share_id.as_ref().is_none_or(|s| shares.contains_key(s)));
        report.removed += before - self.items.len();
        self.cursor = self.cursor.max(resp.cursor);
        report
    }

    /// Forget everything the server told us: the cursor, revisions and shares.
    /// Own items stay, as unsynced local edits, so a later sign-in uploads them.
    /// Items in shares are dropped, since their keys came from the server.
    pub fn detach(&mut self) {
        let mut pending = BTreeMap::new();
        for (id, share) in self.ids() {
            if share.is_some() {
                continue;
            }
            if let Some((None, false, Some(wrapped_key), Some(ciphertext))) = self.current(&id) {
                pending.insert(
                    id,
                    PushOp {
                        base_rev: 0,
                        share_id: None,
                        deleted: false,
                        wrapped_key: Some(wrapped_key),
                        ciphertext: Some(ciphertext),
                    },
                );
            }
        }
        *self = Vault {
            pending,
            ..Vault::default()
        };
    }

    /// Ops to send, in id order.
    pub fn push_ops(&self) -> Vec<(String, PushOp)> {
        self.pending
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// The server accepted `sent`, the op pushed for `id`, and assigned `rev`. An edit
    /// made here while `sent` was in flight stays pending, on top of `rev`.
    pub fn ack_push(&mut self, id: &str, sent: PushOp, rev: i64) {
        match self.pending.get_mut(id) {
            Some(p) if *p == sent => {
                self.pending.remove(id);
            }
            Some(p) => p.base_rev = rev,
            // Another round settled it first.
            None if sent.deleted || self.items.contains_key(id) => return,
            // No copy left here: it was deleted while its upload was in flight.
            None => {
                self.pending.insert(
                    id.to_string(),
                    PushOp {
                        base_rev: rev,
                        share_id: sent.share_id.clone(),
                        deleted: true,
                        wrapped_key: None,
                        ciphertext: None,
                    },
                );
            }
        }
        if sent.deleted {
            self.items.remove(id);
        } else {
            self.items.insert(
                id.to_string(),
                RemoteItem {
                    id: id.to_string(),
                    share_id: sent.share_id,
                    rev,
                    deleted: false,
                    wrapped_key: sent.wrapped_key,
                    ciphertext: sent.ciphertext,
                },
            );
        }
    }

    /// The server answered 409 with its current version. Accept the server's
    /// version and keep the local edit as a new item named "<name> (conflict)".
    /// A local delete that loses a conflict is dropped: the edit wins over the delete.
    /// A `current` for another id, or older than the revision already known, changes nothing.
    pub fn resolve_conflict(
        &mut self,
        keys: &Unlocked,
        id: &str,
        current: RemoteItem,
    ) -> Result<Option<String>, Error> {
        if !item::is_valid_id(id) || current.id != id {
            return Err(Error::Format);
        }
        if self.items.get(id).is_some_and(|old| current.rev < old.rev) {
            return Err(Error::Rollback);
        }
        let local = self.pending.remove(id);
        let mut copy_id = None;
        if let Some(p) = local.filter(|p| !p.deleted) {
            let k = self.container_key(keys, p.share_id.as_deref())?;
            let enc = EncryptedItem {
                wrapped_key: p.wrapped_key.ok_or(Error::Format)?,
                ciphertext: p.ciphertext.ok_or(Error::Format)?,
            };
            let mut it = item::decrypt_item(&k, id, &enc)?;
            it.name = format!("{} (conflict)", it.name);
            copy_id = Some(self.upsert(keys, None, p.share_id.as_deref(), &it)?);
        }
        if current.deleted {
            self.items.remove(id);
        } else {
            self.items.insert(id.to_string(), current);
        }
        Ok(copy_id)
    }
}

/// For share creation: a new share key and its sealed copy for each member's public key.
pub fn new_share_key(member_public_keys: &[[u8; 32]]) -> Result<(Key, Vec<String>), Error> {
    let k = Key::random();
    let sealed = member_public_keys
        .iter()
        .map(|pk| crypto::seal_to(pk, k.as_bytes()).map(|s| b64(&s)))
        .collect::<Result<_, _>>()?;
    Ok((k, sealed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::ItemKind;

    fn keys() -> Unlocked {
        Unlocked::generate()
    }

    /// A tiny in-memory server that implements the same rules as the backend.
    #[derive(Default)]
    struct FakeServer {
        rev: i64,
        items: BTreeMap<String, RemoteItem>,
    }

    impl FakeServer {
        fn push(&mut self, id: &str, op: &PushOp) -> Result<i64, RemoteItem> {
            let cur = self.items.get(id).map(|r| r.rev).unwrap_or(0);
            if cur != op.base_rev {
                return Err(self.items[id].clone());
            }
            self.rev += 1;
            self.items.insert(
                id.into(),
                RemoteItem {
                    id: id.into(),
                    share_id: op.share_id.clone(),
                    rev: self.rev,
                    deleted: op.deleted,
                    wrapped_key: op.wrapped_key.clone(),
                    ciphertext: op.ciphertext.clone(),
                },
            );
            Ok(self.rev)
        }
        fn pull(&self, since: i64) -> SyncResponse {
            SyncResponse {
                cursor: self.rev,
                items: self
                    .items
                    .values()
                    .filter(|r| r.rev > since)
                    .cloned()
                    .collect(),
                shares: vec![],
            }
        }
    }

    fn sync(v: &mut Vault, k: &Unlocked, s: &mut FakeServer) {
        v.apply_pull(s.pull(v.cursor));
        for (id, op) in v.push_ops() {
            match s.push(&id, &op) {
                Ok(rev) => v.ack_push(&id, op, rev),
                Err(cur) => {
                    v.resolve_conflict(k, &id, cur).unwrap();
                }
            }
        }
        // Push conflict copies made above.
        for (id, op) in v.push_ops() {
            let rev = s.push(&id, &op).unwrap();
            v.ack_push(&id, op, rev);
        }
        v.apply_pull(s.pull(v.cursor));
    }

    #[test]
    fn two_devices_converge_and_conflicts_keep_both() {
        let k = keys();
        let mut server = FakeServer::default();
        let mut phone = Vault::default();
        let mut laptop = Vault::default();

        let id = phone
            .upsert(
                &k,
                None,
                None,
                &Item::login("Mail", "me", "pw-one-long", "https://mail.example"),
            )
            .unwrap();
        sync(&mut phone, &k, &mut server);
        sync(&mut laptop, &k, &mut server);
        assert_eq!(laptop.get(&k, &id).unwrap().name, "Mail");

        // Concurrent edits.
        phone
            .upsert(
                &k,
                Some(&id),
                None,
                &Item::login("Mail", "me", "pw-phone", ""),
            )
            .unwrap();
        laptop
            .upsert(
                &k,
                Some(&id),
                None,
                &Item::login("Mail", "me", "pw-laptop", ""),
            )
            .unwrap();
        sync(&mut phone, &k, &mut server);
        sync(&mut laptop, &k, &mut server);
        sync(&mut phone, &k, &mut server);

        let names = |v: &Vault| {
            let mut n: Vec<_> = v.list(&k).0.into_iter().map(|(_, i)| i.name).collect();
            n.sort();
            n
        };
        assert_eq!(names(&phone), vec!["Mail", "Mail (conflict)"]);
        assert_eq!(names(&phone), names(&laptop));
        assert_eq!(
            phone.get(&k, &id).unwrap().login.unwrap().password,
            "pw-phone"
        );

        // Delete propagates.
        phone.delete(&id).unwrap();
        sync(&mut phone, &k, &mut server);
        sync(&mut laptop, &k, &mut server);
        assert_eq!(laptop.get(&k, &id), Err(Error::NotFound));
        assert!(phone.pending.is_empty() && laptop.pending.is_empty());
    }

    #[test]
    fn cache_roundtrips_and_holds_no_plaintext() {
        let k = keys();
        let mut v = Vault::default();
        v.upsert(
            &k,
            None,
            None,
            &Item::login("Bank", "alice", "s3cret-pass-xyz", ""),
        )
        .unwrap();
        let json = v.to_json();
        assert!(!json.contains("s3cret") && !json.contains("Bank") && !json.contains("alice"));
        assert_eq!(Vault::from_json(&json).unwrap(), v);
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn remote(id: &str, rev: i64) -> RemoteItem {
        RemoteItem {
            id: id.into(),
            share_id: None,
            rev,
            deleted: false,
            wrapped_key: Some("a".into()),
            ciphertext: Some("b".into()),
        }
    }

    #[test]
    fn malformed_item_ids_are_refused() {
        let k = keys();
        let note = Item::new(ItemKind::Note, "n");
        let mut v = Vault::default();
        for bad in [
            "",
            "x",
            "../shares/s1",
            &ID.to_uppercase(),
            &ID[1..],
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert_eq!(v.upsert(&k, Some(bad), None, &note), Err(Error::Format));
            let r = v.apply_pull(SyncResponse {
                cursor: 1,
                items: vec![remote(bad, 1)],
                shares: vec![],
            });
            assert_eq!(r.updated, 0);
            assert!(!v.items.contains_key(bad));
        }
        assert!(v.upsert(&k, Some(ID), None, &note).is_ok());
        let r = v.apply_pull(SyncResponse {
            cursor: 1,
            items: vec![remote(ID, 1)],
            shares: vec![],
        });
        assert_eq!(r.updated, 1);
    }

    #[test]
    fn conflict_with_wrong_id_or_older_revision_is_refused() {
        let k = keys();
        let mut v = Vault::default();
        v.apply_pull(SyncResponse {
            cursor: 5,
            items: vec![remote(ID, 5)],
            shares: vec![],
        });
        v.upsert(&k, Some(ID), None, &Item::new(ItemKind::Note, "edit"))
            .unwrap();
        let pending = v.pending.clone();

        let other = "fedcba9876543210fedcba9876543210";
        assert_eq!(
            v.resolve_conflict(&k, ID, remote(other, 6)),
            Err(Error::Format)
        );
        assert_eq!(
            v.resolve_conflict(&k, "../x", remote("../x", 6)),
            Err(Error::Format)
        );
        assert_eq!(
            v.resolve_conflict(&k, ID, remote(ID, 4)),
            Err(Error::Rollback)
        );
        // Nothing changed: the local edit is still pending and the known revision kept.
        assert_eq!(v.pending, pending);
        assert_eq!(v.items[ID].rev, 5);
        assert!(!v.items.contains_key(other));
    }

    #[test]
    fn an_upload_another_round_settled_first_is_not_deleted() {
        // Two rounds at once send the same new item. The server takes the first; the
        // second's 409 is applied here before the first's 200.
        let k = keys();
        let mut server = FakeServer::default();
        let mut v = Vault::default();
        let id = v
            .upsert(&k, None, None, &Item::new(ItemKind::Note, "X"))
            .unwrap();
        let op = v.pending[&id].clone();
        let rev = server.push(&id, &op).unwrap();
        let current = server.push(&id, &op).unwrap_err();
        v.resolve_conflict(&k, &id, current).unwrap();
        v.ack_push(&id, op, rev);

        assert_eq!(v.get(&k, &id).unwrap().name, "X");
        assert!(v.push_ops().iter().all(|(_, p)| !p.deleted));
    }

    #[test]
    fn rollback_is_flagged_and_ignored() {
        let mut v = Vault::default();
        v.apply_pull(SyncResponse {
            cursor: 5,
            items: vec![remote(ID, 5)],
            shares: vec![],
        });
        let r = v.apply_pull(SyncResponse {
            cursor: 5,
            items: vec![remote(ID, 3)],
            shares: vec![],
        });
        assert_eq!(r.rollback_suspected, vec![ID.to_string()]);
        assert_eq!(v.items[ID].rev, 5);
    }

    #[test]
    fn shared_items_readable_by_member_and_purged_on_removal() {
        let alice = keys();
        let bob = keys();
        let (_share_key, sealed) = new_share_key(&[alice.public_key, bob.public_key]).unwrap();
        let share = |sealed_key: &str| ShareInfo {
            id: "s1".into(),
            owner_id: "alice".into(),
            sealed_key: sealed_key.into(),
            members: vec![],
        };

        let mut a = Vault::default();
        a.apply_pull(SyncResponse {
            cursor: 0,
            items: vec![],
            shares: vec![share(&sealed[0])],
        });
        let id = a
            .upsert(&alice, None, None, &Item::new(ItemKind::Note, "wifi"))
            .unwrap();
        a.move_item(&alice, &id, Some("s1")).unwrap();
        let op = a.pending[&id].clone();

        let mut b = Vault::default();
        let remote = RemoteItem {
            id: id.clone(),
            share_id: Some("s1".into()),
            rev: 1,
            deleted: false,
            wrapped_key: op.wrapped_key,
            ciphertext: op.ciphertext,
        };
        b.apply_pull(SyncResponse {
            cursor: 1,
            items: vec![remote],
            shares: vec![share(&sealed[1])],
        });
        assert_eq!(b.get(&bob, &id).unwrap().name, "wifi");

        // Bob is removed: the share disappears from his sync response.
        let r = b.apply_pull(SyncResponse {
            cursor: 2,
            items: vec![],
            shares: vec![],
        });
        assert_eq!(r.removed, 1);
        assert!(b.ids().is_empty());
    }
}
