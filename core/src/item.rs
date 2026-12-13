//! Vault items and their per-item encryption (design.md §1.1, §2.1).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::crypto::{self, b64, unb64, Key};
use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    Password,
    Card,
    Identity,
    Note,
    ApiKey,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Login {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    /// `otpauth://` URI or a bare base32 secret.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub totp: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A standalone password or passphrase (Wi-Fi, disk encryption, etc.).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Password {
    pub secret: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Card {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cardholder: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub number: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub brand: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exp_month: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exp_year: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ApiKey {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One vault entry. Unknown fields survive a round-trip so older clients never drop data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    #[serde(rename = "type")]
    pub kind: ItemKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<Login>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Password>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<Card>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ApiKey>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Item {
    pub fn new(kind: ItemKind, name: impl Into<String>) -> Self {
        Item {
            kind,
            name: name.into(),
            notes: String::new(),
            favorite: false,
            fields: vec![],
            login: None,
            password: None,
            card: None,
            identity: None,
            api_key: None,
            extra: Map::new(),
        }
    }

    pub fn login(name: &str, username: &str, password: &str, uri: &str) -> Self {
        let mut it = Item::new(ItemKind::Login, name);
        it.login = Some(Login {
            username: username.into(),
            password: password.into(),
            uris: if uri.is_empty() {
                vec![]
            } else {
                vec![uri.into()]
            },
            ..Default::default()
        });
        it
    }
}

/// Item as stored on the server: both fields are base64 envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedItem {
    pub wrapped_key: String,
    pub ciphertext: String,
}

fn aad_key(item_id: &str) -> Vec<u8> {
    [b"piry/v1/item-key|".as_slice(), item_id.as_bytes()].concat()
}

fn aad_item(item_id: &str) -> Vec<u8> {
    [b"piry/v1/item|".as_slice(), item_id.as_bytes()].concat()
}

/// New random item id (128-bit, hex).
pub fn new_id() -> String {
    crypto::random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// True for an id of the form [`new_id`] makes: 32 lowercase hex characters.
pub fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Encrypt with a fresh item key wrapped under `container_key` (account key or share key).
/// The item id is bound into both AADs so the server cannot swap ciphertexts between items.
pub fn encrypt_item(container_key: &Key, item_id: &str, item: &Item) -> EncryptedItem {
    let item_key = Key::random();
    let json = zeroize::Zeroizing::new(serde_json::to_vec(item).expect("Item always serializes"));
    EncryptedItem {
        wrapped_key: b64(&crypto::wrap_key(
            container_key,
            &item_key,
            &aad_key(item_id),
        )),
        ciphertext: b64(&crypto::seal(&item_key, &json, &aad_item(item_id))),
    }
}

pub fn decrypt_item(
    container_key: &Key,
    item_id: &str,
    enc: &EncryptedItem,
) -> Result<Item, Error> {
    let item_key = crypto::unwrap_key(container_key, &unb64(&enc.wrapped_key)?, &aad_key(item_id))?;
    let json = crypto::open(&item_key, &unb64(&enc.ciphertext)?, &aad_item(item_id))?;
    serde_json::from_slice(&json).map_err(|_| Error::Format)
}

/// Move an item between containers (personal ↔ share, or share key rotation)
/// without touching its ciphertext.
pub fn rewrap_item_key(
    from: &Key,
    to: &Key,
    item_id: &str,
    wrapped_key: &str,
) -> Result<String, Error> {
    let item_key = crypto::unwrap_key(from, &unb64(wrapped_key)?, &aad_key(item_id))?;
    Ok(b64(&crypto::wrap_key(to, &item_key, &aad_key(item_id))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_kinds() {
        let k = Key::random();
        let mut login = Item::login("GitHub", "octo", "hunter2hunter2", "https://github.com");
        login.login.as_mut().unwrap().totp = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into();
        let mut card = Item::new(ItemKind::Card, "Visa");
        card.card = Some(Card {
            number: "4111111111111111".into(),
            ..Default::default()
        });
        let mut api = Item::new(ItemKind::ApiKey, "Stripe");
        api.api_key = Some(ApiKey {
            key: "sk_test".into(),
            ..Default::default()
        });
        let mut note = Item::new(ItemKind::Note, "n");
        note.notes = "secret note".into();
        for it in [login, card, api, note] {
            let id = new_id();
            let enc = encrypt_item(&k, &id, &it);
            assert_eq!(decrypt_item(&k, &id, &enc).unwrap(), it);
        }
    }

    #[test]
    fn swapped_ciphertext_fails() {
        let k = Key::random();
        let a = encrypt_item(&k, "a", &Item::new(ItemKind::Note, "a"));
        assert_eq!(decrypt_item(&k, "b", &a), Err(Error::Decrypt));
    }

    #[test]
    fn unknown_fields_survive() {
        let json = r#"{"type":"login","name":"x","future":{"a":1},"login":{"username":"u","passkey":"p"}}"#;
        let it: Item = serde_json::from_str(json).unwrap();
        let back: Value = serde_json::to_value(&it).unwrap();
        assert_eq!(back["future"]["a"], 1);
        assert_eq!(back["login"]["passkey"], "p");
    }

    #[test]
    fn rewrap_moves_between_containers() {
        let personal = Key::random();
        let share = Key::random();
        let mut enc = encrypt_item(&personal, "id", &Item::new(ItemKind::Note, "n"));
        enc.wrapped_key = rewrap_item_key(&personal, &share, "id", &enc.wrapped_key).unwrap();
        assert!(decrypt_item(&personal, "id", &enc).is_err());
        assert_eq!(decrypt_item(&share, "id", &enc).unwrap().name, "n");
    }
}
