//! The one API every platform binding wraps: an unlocked vault plus sync steps.
//! Platforms do I/O (HTTP, disk, keystore); this type does everything else.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::{self, AccountBundle, Registration, Unlocked};
use crate::crypto::{KdfParams, Key};
use crate::item::{Item, ItemKind};
use crate::sync::{PullReport, PushOp, RemoteItem, SyncResponse, Vault};
use crate::Error;

/// Blocking HTTP call: `(method, path, body) -> (status, body)`.
pub type Http<'a, E> = dyn FnMut(&str, &str, Option<&str>) -> Result<(u16, String), E> + 'a;

#[derive(Debug, thiserror::Error)]
pub enum SyncError<E> {
    #[error("transport error")]
    Transport(E),
    #[error("server answered {0}")]
    Status(u16),
    #[error(transparent)]
    Core(Error),
}

/// Response of `POST /v1/prelogin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Prelogin {
    pub kdf: KdfParams,
    pub salt: String,
}

/// What a list row needs, without secrets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    pub subtitle: String,
    pub share_id: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
}

/// First login step: derive keys from the password and the server's prelogin answer.
/// Send `auth_key` to `/v1/login`, then call [`Client::open`] with `kek` and the returned bundle.
pub fn derive_login(password: &str, prelogin: &Prelogin) -> Result<account::PasswordKeys, Error> {
    account::derive_password_keys_checked(password, &prelogin.salt, prelogin.kdf)
}

pub struct Client {
    keys: Unlocked,
    pub vault: Vault,
}

impl Client {
    /// Create an account. Returns the client, the registration body, and the recovery key to show once.
    pub fn register(email: &str, password: &str) -> Result<(Client, Registration, String), Error> {
        let (reg, recovery, keys) = account::register(email, password, KdfParams::default())?;
        Ok((
            Client {
                keys,
                vault: Vault::default(),
            },
            reg,
            recovery,
        ))
    }

    /// Unlock with the password KEK. `cache` is a previous [`Client::cache`] output, if any.
    pub fn open(kek: &Key, bundle: &AccountBundle, cache: Option<&str>) -> Result<Client, Error> {
        Self::from_keys(account::unlock(kek, bundle)?, cache)
    }

    /// Unlock with the account key released by the OS keystore after biometrics.
    pub fn open_with_account_key(
        account_key: &[u8],
        bundle: &AccountBundle,
        cache: Option<&str>,
    ) -> Result<Client, Error> {
        let account_key = Key::from_slice(account_key)?;
        let private_key = crate::crypto::unwrap_key(
            &account_key,
            &crate::crypto::unb64(&bundle.wrapped_private_key)?,
            b"piry/v1/private-key",
        )?;
        let public_key = account::checked_public_key(&private_key, bundle)?;
        Self::from_keys(
            Unlocked {
                account_key,
                private_key,
                public_key,
            },
            cache,
        )
    }

    /// Recovery: unlock with the recovery key and the server's `wrapped_by_recovery`.
    pub fn open_with_recovery(
        recovery_key: &str,
        wrapped_by_recovery: &str,
        bundle: &AccountBundle,
        cache: Option<&str>,
    ) -> Result<Client, Error> {
        let rk = account::derive_recovery_keys(&account::parse_recovery_key(recovery_key)?);
        Self::from_keys(
            account::unlock_with_recovery(&rk.kek, wrapped_by_recovery, bundle)?,
            cache,
        )
    }

    pub(crate) fn from_keys(keys: Unlocked, cache: Option<&str>) -> Result<Client, Error> {
        let vault = match cache {
            Some(c) if !c.is_empty() => Vault::from_json(c)?,
            _ => Vault::default(),
        };
        Ok(Client { keys, vault })
    }

    /// Raw account key, only for wrapping with a hardware-backed OS key. Zeroized on drop.
    pub fn account_key_for_keystore(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.keys.account_key.as_bytes().to_vec())
    }

    pub fn change_password(&self, new_password: &str) -> Result<account::PasswordChange, Error> {
        account::change_password(&self.keys.account_key, new_password, KdfParams::default())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.keys.public_key
    }

    /// Ciphertext-only cache to persist between launches.
    pub fn cache(&self) -> String {
        self.vault.to_json()
    }

    pub fn summaries(&self) -> (Vec<Summary>, Vec<String>) {
        let (items, bad) = self.vault.list(&self.keys);
        let shares: std::collections::BTreeMap<_, _> = self.vault.ids().into_iter().collect();
        let mut out: Vec<Summary> = items
            .into_iter()
            .map(|(id, it)| summarize(shares.get(&id).cloned().flatten(), id, &it))
            .collect();
        out.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        (out, bad)
    }

    pub fn get(&self, id: &str) -> Result<Item, Error> {
        self.vault.get(&self.keys, id)
    }

    pub fn upsert(
        &mut self,
        id: Option<&str>,
        share_id: Option<&str>,
        item: &Item,
    ) -> Result<String, Error> {
        self.vault.upsert(&self.keys, id, share_id, item)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        self.vault.delete(id)
    }

    pub fn move_to_share(&mut self, id: &str, share_id: &str) -> Result<(), Error> {
        self.vault.move_item(&self.keys, id, Some(share_id))
    }

    pub fn cursor(&self) -> i64 {
        self.vault.cursor
    }

    pub fn apply_pull(&mut self, resp: SyncResponse) -> PullReport {
        self.vault.apply_pull(resp)
    }

    pub fn push_ops(&self) -> Vec<(String, PushOp)> {
        self.vault.push_ops()
    }

    pub fn ack_push(&mut self, id: &str, rev: i64) {
        self.vault.ack_push(id, rev)
    }

    pub fn resolve_conflict(
        &mut self,
        id: &str,
        current: RemoteItem,
    ) -> Result<Option<String>, Error> {
        self.vault.resolve_conflict(&self.keys, id, current)
    }

    /// Full sync round over a blocking HTTP function `http(method, path, body) -> (status, body)`.
    /// Pull, push pending edits (resolving 409s into conflict copies), push those copies, pull again.
    /// Returns ids whose revision went backwards (possible server rollback).
    pub fn sync<E>(&mut self, http: &mut Http<'_, E>) -> Result<Vec<String>, SyncError<E>> {
        let pull = |c: &mut Client, http: &mut Http<'_, E>| {
            let (status, body) = http("GET", &format!("/v1/sync?since={}", c.cursor()), None)
                .map_err(SyncError::Transport)?;
            if status != 200 {
                return Err(SyncError::Status(status));
            }
            let resp: SyncResponse =
                serde_json::from_str(&body).map_err(|_| SyncError::Core(Error::Format))?;
            Ok(c.apply_pull(resp).rollback_suspected)
        };
        let mut warnings = pull(self, http)?;
        for _ in 0..2 {
            for (id, op) in self.push_ops() {
                let method = if op.deleted { "DELETE" } else { "PUT" };
                let body = serde_json::to_string(&op).expect("PushOp serializes");
                let (status, resp) = http(method, &format!("/v1/items/{id}"), Some(&body))
                    .map_err(SyncError::Transport)?;
                match status {
                    200 => {
                        let v: serde_json::Value = serde_json::from_str(&resp)
                            .map_err(|_| SyncError::Core(Error::Format))?;
                        self.ack_push(
                            &id,
                            v["rev"].as_i64().ok_or(SyncError::Core(Error::Format))?,
                        );
                    }
                    409 => {
                        let v: serde_json::Value = serde_json::from_str(&resp)
                            .map_err(|_| SyncError::Core(Error::Format))?;
                        let current: RemoteItem = serde_json::from_value(v["current"].clone())
                            .map_err(|_| SyncError::Core(Error::Format))?;
                        self.resolve_conflict(&id, current)
                            .map_err(SyncError::Core)?;
                    }
                    s => return Err(SyncError::Status(s)),
                }
            }
        }
        warnings.extend(pull(self, http)?);
        Ok(warnings)
    }

    /// True when both clients hold the same account key (same vault or account).
    pub fn same_account(&self, other: &Client) -> bool {
        self.keys.account_key == other.keys.account_key
    }

    /// After signing in to a sync account from a device that already has a local
    /// vault: bring the local items into this (server) client. If the local vault
    /// already belongs to this account its cache is reused as-is; otherwise the
    /// local vault's own items are re-encrypted here as new items, which the next
    /// sync uploads. Items the local vault held in shares are not copied.
    /// Returns how many items were copied.
    pub fn merge_local(&mut self, local: &Client) -> Result<usize, Error> {
        if self.same_account(local) {
            self.vault = local.vault.clone();
            return Ok(0);
        }
        let own: Vec<Item> = local
            .vault
            .ids()
            .into_iter()
            .filter(|(_, share)| share.is_none())
            .filter_map(|(id, _)| local.get(&id).ok())
            .collect();
        self.add_all(&own)
    }

    /// Drop all server state (cursor, revisions, shares) and keep own items as
    /// unsynced edits, so they upload to a new account.
    pub fn detach_sync(&mut self) {
        self.vault.detach();
    }

    /// Import an export file from another manager as new items. Returns how many were added.
    pub fn import(&mut self, format: &str, data: &str) -> Result<usize, Error> {
        let items = crate::transfer::import(crate::transfer::Format::parse(format)?, data)?;
        self.add_all(&items)
    }

    fn add_all(&mut self, items: &[Item]) -> Result<usize, Error> {
        for it in items {
            self.upsert(None, None, it)?;
        }
        Ok(items.len())
    }

    fn all_items(&self) -> Vec<Item> {
        self.vault
            .list(&self.keys)
            .0
            .into_iter()
            .map(|(_, it)| it)
            .collect()
    }

    /// Plaintext Bitwarden-compatible JSON of every readable item.
    pub fn export_bitwarden(&self) -> String {
        crate::transfer::export_bitwarden(&self.all_items())
    }

    /// Encrypted backup of every readable item under its own password.
    pub fn create_backup(&self, password: &str) -> Result<String, Error> {
        crate::transfer::create_backup(&self.all_items(), password, KdfParams::default())
    }

    /// Restore a backup as new items (existing items are kept). Returns how many were added.
    pub fn restore_backup(&mut self, data: &str, password: &str) -> Result<usize, Error> {
        let items = crate::transfer::open_backup(data, password)?;
        self.add_all(&items)
    }

    /// Logins whose saved URIs match `page_url` (same registrable domain; an
    /// `https` login never matches an `http` page).
    pub fn matching_logins(&self, page_url: &str) -> Vec<Summary> {
        self.summaries()
            .0
            .into_iter()
            .filter(|s| s.kind == ItemKind::Login)
            .filter(|s| {
                self.get(&s.id)
                    .ok()
                    .and_then(|it| it.login)
                    .is_some_and(|l| l.uris.iter().any(|u| uri_matches(u, page_url)))
            })
            .collect()
    }
}

fn summarize(share_id: Option<String>, id: String, it: &Item) -> Summary {
    let subtitle = match it.kind {
        ItemKind::Login => it
            .login
            .as_ref()
            .map(|l| l.username.clone())
            .unwrap_or_default(),
        ItemKind::Card => it
            .card
            .as_ref()
            .map(|c| {
                let n = &c.number;
                let last4 = n.char_indices().rev().nth(3).map_or("", |(i, _)| &n[i..]);
                format!("{} •••• {last4}", c.brand).trim().to_string()
            })
            .unwrap_or_default(),
        ItemKind::ApiKey => it
            .api_key
            .as_ref()
            .map(|a| a.endpoint.clone())
            .unwrap_or_default(),
        _ => String::new(),
    };
    Summary {
        id,
        kind: it.kind,
        name: it.name.clone(),
        subtitle,
        share_id,
        favorite: it.favorite,
        has_totp: it.login.as_ref().is_some_and(|l| !l.totp.is_empty()),
    }
}

fn registrable(host: &str) -> Option<String> {
    psl::domain_str(host).map(str::to_string)
}

/// True when the saved URI and the page share a registrable domain (eTLD+1),
/// and the page is not a downgrade from https to http. IP hosts must match exactly.
/// Android apps are matched by package: `androidapp://<package>` must be equal.
pub fn uri_matches(saved: &str, page: &str) -> bool {
    if let Some(pkg) = page.strip_prefix("androidapp://") {
        return saved.strip_prefix("androidapp://") == Some(pkg);
    }
    let with_scheme = |s: &str| {
        if s.contains("://") {
            s.to_string()
        } else {
            format!("https://{s}")
        }
    };
    let (Ok(saved), Ok(page)) = (url::Url::parse(&with_scheme(saved)), url::Url::parse(page))
    else {
        return false;
    };
    if !matches!(page.scheme(), "http" | "https")
        || (saved.scheme() == "https" && page.scheme() != "https")
    {
        return false;
    }
    match (saved.host(), page.host()) {
        (Some(url::Host::Domain(a)), Some(url::Host::Domain(b))) => {
            match (registrable(a), registrable(b)) {
                (Some(x), Some(y)) => x == y,
                _ => a.eq_ignore_ascii_case(b),
            }
        }
        (Some(a), Some(b)) => {
            a == b && saved.port_or_known_default() == page.port_or_known_default()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_matching_rules() {
        assert!(uri_matches(
            "https://accounts.google.com",
            "https://mail.google.com/x"
        ));
        assert!(uri_matches("github.com", "https://github.com/login"));
        assert!(!uri_matches(
            "https://github.com",
            "http://github.com/login"
        ));
        assert!(!uri_matches(
            "https://github.com",
            "https://github.com.evil.io/"
        ));
        assert!(!uri_matches(
            "https://example.com",
            "https://notexample.com"
        ));
        // Public suffixes are not a shared registrable domain.
        assert!(!uri_matches(
            "https://alice.github.io",
            "https://bob.github.io"
        ));
        assert!(uri_matches(
            "http://192.168.1.1",
            "http://192.168.1.1/admin"
        ));
        assert!(!uri_matches("http://192.168.1.1", "http://192.168.1.2/"));
        assert!(!uri_matches("https://a.com", "javascript:alert(1)"));
        assert!(uri_matches(
            "androidapp://com.example",
            "androidapp://com.example"
        ));
        assert!(!uri_matches(
            "https://example.com",
            "androidapp://com.example"
        ));
        assert!(!uri_matches(
            "androidapp://com.example",
            "https://example.com"
        ));
    }

    #[test]
    fn sync_driver_against_fake_http() {
        use std::collections::BTreeMap;
        let (_, _, keys) = account::register(
            "a@b.c",
            "a long enough password",
            KdfParams { m: 64, t: 1, p: 1 },
        )
        .unwrap();
        let mut c = Client {
            keys,
            vault: Vault::default(),
        };
        let id = c
            .upsert(None, None, &Item::new(ItemKind::Note, "n"))
            .unwrap();
        let mut rev = 0i64;
        let mut store: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut http = |m: &str, p: &str, body: Option<&str>| -> Result<(u16, String), ()> {
            if m == "GET" {
                let items: Vec<_> = store.values().cloned().collect();
                return Ok((
                    200,
                    serde_json::json!({"cursor": rev, "items": items, "shares": []}).to_string(),
                ));
            }
            let op: serde_json::Value = serde_json::from_str(body.unwrap()).unwrap();
            let item_id = p.rsplit('/').next().unwrap().to_string();
            rev += 1;
            store.insert(
                item_id.clone(),
                serde_json::json!({"id": item_id, "rev": rev, "deleted": false,
                "wrapped_key": op["wrapped_key"], "ciphertext": op["ciphertext"]}),
            );
            Ok((200, serde_json::json!({"rev": rev}).to_string()))
        };
        assert!(c.sync(&mut http).unwrap().is_empty());
        assert!(c.push_ops().is_empty());
        assert_eq!(c.cursor(), 1);
        assert_eq!(c.get(&id).unwrap().name, "n");
    }

    #[test]
    fn card_subtitle_counts_characters_not_bytes() {
        let (_, _, keys) = account::register(
            "a@b.c",
            "a long enough password",
            KdfParams { m: 64, t: 1, p: 1 },
        )
        .unwrap();
        let mut c = Client {
            keys,
            vault: Vault::default(),
        };
        let card = |number: &str| {
            let mut it = Item::new(ItemKind::Card, number);
            it.card = Some(crate::item::Card {
                brand: "Visa".into(),
                number: number.into(),
                ..Default::default()
            });
            it
        };
        for (number, subtitle) in [
            ("a€bcd", "Visa •••• €bcd"),
            ("4111111111111111", "Visa •••• 1111"),
            ("12", "Visa ••••"),
        ] {
            c.upsert(None, None, &card(number)).unwrap();
            let s = c.summaries().0.into_iter().find(|s| s.name == number);
            assert_eq!(s.unwrap().subtitle, subtitle);
        }
    }

    #[test]
    fn biometric_reopen_and_matching() {
        // Fast KDF via the lower-level API; Client::register uses production params.
        let (reg, _, keys) = account::register(
            "a@b.c",
            "a long enough password",
            KdfParams { m: 64, t: 1, p: 1 },
        )
        .unwrap();
        let mut c = Client {
            keys,
            vault: Vault::default(),
        };
        let id = c
            .upsert(
                None,
                None,
                &Item::login("GitHub", "octo", "pw-pw-pw-pw", "https://github.com"),
            )
            .unwrap();
        let bundle = AccountBundle {
            wrapped_by_password: reg.wrapped_by_password,
            public_key: reg.public_key,
            wrapped_private_key: reg.wrapped_private_key,
        };
        let c2 =
            Client::open_with_account_key(&c.account_key_for_keystore(), &bundle, Some(&c.cache()))
                .unwrap();
        assert_eq!(c2.get(&id).unwrap().name, "GitHub");
        let m = c2.matching_logins("https://github.com/session");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].subtitle, "octo");
        assert!(c2.matching_logins("https://gitlab.com").is_empty());
    }
}
