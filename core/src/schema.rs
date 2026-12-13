//! What each item type holds and how clients show it, plus the defaults every client
//! shares. Clients build their forms and detail views from this table and keep no copy.

use serde::Serialize;

use crate::item::ItemKind;

/// How a field is entered and shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Input {
    /// One line of text.
    Text,
    /// One line, with a button that fills in a generated password.
    Generated,
    /// Several values, one per line, stored as a JSON array.
    List,
    /// A TOTP secret or `otpauth://` URI. Detail views show the live code instead.
    Totp,
}

/// One field of an item type's sub-object, such as `login.username`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FieldSpec {
    /// Key in the item JSON (design.md §2.1).
    pub key: &'static str,
    pub label: &'static str,
    /// Hidden until the user asks to see it.
    pub secret: bool,
    pub input: Input,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct KindSpec {
    pub kind: ItemKind,
    pub label: &'static str,
    /// The label for a list of them, such as a filter: "Logins".
    pub plural: &'static str,
    /// In display order. A note has none: its text is the item's `notes`.
    pub fields: &'static [FieldSpec],
}

/// Settings every client starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Defaults {
    /// Shortest master password the core accepts.
    pub min_password_chars: usize,
    pub password_length: u32,
    pub password_symbols: bool,
    /// Inactivity before the vault locks.
    pub auto_lock_secs: u64,
    /// The auto-lock intervals a user can pick from, shortest first.
    pub auto_lock_choices_secs: &'static [u64],
    /// How long a copied value stays on the clipboard.
    pub clipboard_clear_secs: u64,
}

pub const DEFAULTS: Defaults = Defaults {
    min_password_chars: crate::account::MIN_PASSWORD_CHARS,
    password_length: 20,
    password_symbols: true,
    auto_lock_secs: 5 * 60,
    auto_lock_choices_secs: &[60, 5 * 60, 15 * 60, 30 * 60, 60 * 60],
    clipboard_clear_secs: 30,
};

const fn text(key: &'static str, label: &'static str) -> FieldSpec {
    FieldSpec {
        key,
        label,
        secret: false,
        input: Input::Text,
    }
}

const fn secret(key: &'static str, label: &'static str, input: Input) -> FieldSpec {
    FieldSpec {
        key,
        label,
        secret: true,
        input,
    }
}

/// Every item type, in the order clients offer them.
pub const KINDS: &[KindSpec] = &[
    KindSpec {
        kind: ItemKind::Login,
        label: "Login",
        plural: "Logins",
        fields: &[
            text("username", "username"),
            secret("password", "password", Input::Generated),
            FieldSpec {
                key: "uris",
                label: "websites",
                secret: false,
                input: Input::List,
            },
            secret("totp", "totp", Input::Totp),
        ],
    },
    KindSpec {
        kind: ItemKind::Password,
        label: "Password",
        plural: "Passwords",
        fields: &[secret("secret", "secret", Input::Generated)],
    },
    KindSpec {
        kind: ItemKind::Card,
        label: "Card",
        plural: "Cards",
        fields: &[
            text("cardholder", "cardholder"),
            secret("number", "number", Input::Text),
            text("brand", "brand"),
            text("exp_month", "exp month"),
            text("exp_year", "exp year"),
            secret("code", "code", Input::Text),
        ],
    },
    KindSpec {
        kind: ItemKind::Identity,
        label: "Identity",
        plural: "Identities",
        fields: &[
            text("title", "title"),
            text("first_name", "first name"),
            text("last_name", "last name"),
            text("email", "email"),
            text("phone", "phone"),
            text("address", "address"),
            text("city", "city"),
            text("postal_code", "postal code"),
            text("country", "country"),
        ],
    },
    KindSpec {
        kind: ItemKind::Note,
        label: "Secure note",
        plural: "Secure notes",
        fields: &[],
    },
    KindSpec {
        kind: ItemKind::ApiKey,
        label: "API key",
        plural: "API keys",
        fields: &[
            secret("key", "key", Input::Text),
            secret("secret", "secret", Input::Generated),
            text("endpoint", "endpoint"),
        ],
    },
];

/// The whole table, as clients receive it.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Schema {
    pub kinds: &'static [KindSpec],
    pub defaults: Defaults,
}

pub const SCHEMA: Schema = Schema {
    kinds: KINDS,
    defaults: DEFAULTS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::Item;
    use serde_json::{json, Value};

    /// The tables the three clients kept before this module, merged: field keys and
    /// order from desktop and Android, secret keys from desktop and Android plus the
    /// API key's `key`, which every client used to show in plain text.
    #[test]
    fn matches_the_tables_clients_kept() {
        let fields = |k: &KindSpec| k.fields.iter().map(|f| f.key).collect::<Vec<_>>();
        let table: Vec<_> = KINDS.iter().map(|k| (k.kind, k.label, fields(k))).collect();
        assert_eq!(
            table,
            [
                (
                    ItemKind::Login,
                    "Login",
                    vec!["username", "password", "uris", "totp"]
                ),
                (ItemKind::Password, "Password", vec!["secret"]),
                (
                    ItemKind::Card,
                    "Card",
                    vec![
                        "cardholder",
                        "number",
                        "brand",
                        "exp_month",
                        "exp_year",
                        "code"
                    ]
                ),
                (
                    ItemKind::Identity,
                    "Identity",
                    vec![
                        "title",
                        "first_name",
                        "last_name",
                        "email",
                        "phone",
                        "address",
                        "city",
                        "postal_code",
                        "country"
                    ]
                ),
                (ItemKind::Note, "Secure note", vec![]),
                (
                    ItemKind::ApiKey,
                    "API key",
                    vec!["key", "secret", "endpoint"]
                ),
            ]
        );
        let secrets: Vec<_> = KINDS
            .iter()
            .flat_map(|k| {
                k.fields
                    .iter()
                    .filter(|f| f.secret)
                    .map(|f| (k.kind, f.key))
            })
            .collect();
        assert_eq!(
            secrets,
            [
                (ItemKind::Login, "password"),
                (ItemKind::Login, "totp"),
                (ItemKind::Password, "secret"),
                (ItemKind::Card, "number"),
                (ItemKind::Card, "code"),
                (ItemKind::ApiKey, "key"),
                (ItemKind::ApiKey, "secret"),
            ]
        );
        // Labels are the keys as clients showed them, except "uris".
        for f in KINDS.iter().flat_map(|k| k.fields) {
            if f.key != "uris" {
                assert_eq!(f.label, f.key.replace('_', " "));
            }
        }
    }

    /// Every field the table names exists on its item type, so a form built from the
    /// table writes fields the core reads back.
    #[test]
    fn every_field_round_trips_through_its_item_type() {
        for k in KINDS {
            let kind = serde_json::to_value(k.kind).unwrap();
            let kind = kind.as_str().unwrap();
            let sub: serde_json::Map<String, Value> = k
                .fields
                .iter()
                .map(|f| match f.input {
                    Input::List => (f.key.to_string(), json!(["x"])),
                    _ => (f.key.to_string(), json!("x")),
                })
                .collect();
            let it: Item =
                serde_json::from_value(json!({"type": kind, "name": "n", kind: sub})).unwrap();
            let back = serde_json::to_value(&it).unwrap();
            for f in k.fields {
                assert!(!back[kind][f.key].is_null(), "{kind}.{}", f.key);
            }
        }
    }

    #[test]
    fn auto_lock_default_is_one_of_the_choices() {
        let c = DEFAULTS.auto_lock_choices_secs;
        assert!(c.contains(&DEFAULTS.auto_lock_secs));
        assert!(c.windows(2).all(|w| w[0] < w[1]), "shortest first");
    }

    #[test]
    fn json_carries_kinds_and_defaults() {
        let v = serde_json::to_value(SCHEMA).unwrap();
        assert_eq!(v["kinds"][0]["kind"], "login");
        assert_eq!(v["kinds"][0]["plural"], "Logins");
        assert_eq!(
            v["kinds"][0]["fields"][1],
            json!({"key": "password", "label": "password", "secret": true, "input": "generated"})
        );
        assert_eq!(
            v["defaults"],
            json!({"min_password_chars": 12, "password_length": 20, "password_symbols": true,
                "auto_lock_secs": 300, "auto_lock_choices_secs": [60, 300, 900, 1800, 3600],
                "clipboard_clear_secs": 30})
        );
    }
}
