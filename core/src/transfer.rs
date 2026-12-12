//! Import from other managers, Bitwarden-compatible export, and encrypted backups
//! (design.md §7). Inputs are untrusted: sizes are capped and errors never echo values.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::crypto::{self, b64, unb64, KdfParams, Key};
use crate::item::{Card, Field, Identity, Item, ItemKind, Login};
use crate::Error;

pub const MAX_INPUT_BYTES: usize = 50 << 20;
pub const MAX_ITEMS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    BitwardenJson,
    ChromeCsv,
    FirefoxCsv,
    OnepasswordCsv,
    LastpassCsv,
}

impl Format {
    pub fn parse(s: &str) -> Result<Format, Error> {
        serde_json::from_value(Value::String(s.into())).map_err(|_| Error::Format)
    }
}

/// Parse an export file into items. Nothing is stored; the caller upserts them.
pub fn import(format: Format, data: &str) -> Result<Vec<Item>, Error> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(Error::Format);
    }
    let items = match format {
        Format::BitwardenJson => bitwarden(data)?,
        _ => csv_logins(format, data)?,
    };
    if items.len() > MAX_ITEMS {
        return Err(Error::Format);
    }
    Ok(items)
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn login_item(
    name: &str,
    url: &str,
    username: &str,
    password: &str,
    totp: &str,
    notes: &str,
) -> Item {
    let fallback = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "Untitled".into());
    let mut it = Item::login(
        if name.trim().is_empty() {
            &fallback
        } else {
            name.trim()
        },
        username,
        password,
        url.trim(),
    );
    if let Some(l) = it.login.as_mut() {
        l.totp = totp.trim().to_string();
    }
    it.notes = notes.to_string();
    it
}

fn bitwarden(data: &str) -> Result<Vec<Item>, Error> {
    let v: Value = serde_json::from_str(data).map_err(|_| Error::Format)?;
    if v["encrypted"].as_bool() == Some(true) {
        // Account-encrypted exports can only be read by Bitwarden itself.
        return Err(Error::UnsupportedVersion);
    }
    let mut out = vec![];
    for i in v["items"].as_array().ok_or(Error::Format)? {
        let name = s(&i["name"]);
        let mut it = match i["type"].as_u64() {
            Some(1) => {
                let l = &i["login"];
                let uris: Vec<String> = l["uris"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|u| s(&u["uri"]))
                            .filter(|u| !u.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let mut it = Item::new(ItemKind::Login, name);
                it.login = Some(Login {
                    username: s(&l["username"]),
                    password: s(&l["password"]),
                    uris,
                    totp: s(&l["totp"]),
                    extra: Map::new(),
                });
                it
            }
            Some(2) => Item::new(ItemKind::Note, name),
            Some(3) => {
                let c = &i["card"];
                let mut it = Item::new(ItemKind::Card, name);
                it.card = Some(Card {
                    cardholder: s(&c["cardholderName"]),
                    number: s(&c["number"]),
                    brand: s(&c["brand"]),
                    exp_month: s(&c["expMonth"]),
                    exp_year: s(&c["expYear"]),
                    code: s(&c["code"]),
                    extra: Map::new(),
                });
                it
            }
            Some(4) => {
                let mut fields = Map::new();
                if let Some(o) = i["identity"].as_object() {
                    for (k, val) in o {
                        let val = s(val);
                        if !val.is_empty() {
                            fields.insert(snake(k), Value::String(val));
                        }
                    }
                }
                let mut it = Item::new(ItemKind::Identity, name);
                it.identity = Some(Identity { fields });
                it
            }
            // Unknown types (e.g. SSH keys) keep their data as a note rather than being dropped.
            _ => {
                let mut it = Item::new(ItemKind::Note, name);
                it.extra.insert("bitwarden".into(), i.clone());
                it
            }
        };
        it.notes = s(&i["notes"]);
        it.favorite = i["favorite"].as_bool().unwrap_or(false);
        it.fields = i["fields"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|f| Field {
                        name: s(&f["name"]),
                        value: s(&f["value"]),
                        hidden: f["type"].as_u64() == Some(1),
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(it);
    }
    Ok(out)
}

fn snake(k: &str) -> String {
    let mut o = String::new();
    for c in k.chars() {
        if c.is_ascii_uppercase() {
            o.push('_');
            o.push(c.to_ascii_lowercase());
        } else {
            o.push(c);
        }
    }
    o
}

/// Header aliases per field, lowercased. First match wins.
const NAME: &[&str] = &["name", "title"];
const URL: &[&str] = &["url", "website", "login_uri", "urls"];
const USER: &[&str] = &["username", "login", "login_username", "email"];
const PASS: &[&str] = &["password", "login_password"];
const TOTP: &[&str] = &["totp", "otpauth", "one-time password", "login_totp"];
const NOTES: &[&str] = &["note", "notes", "extra"];
const FAV: &[&str] = &["fav", "favorite"];

fn csv_logins(format: Format, data: &str) -> Result<Vec<Item>, Error> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(data.trim_start_matches('\u{feff}').as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|_| Error::Format)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let col = |aliases: &[&str]| {
        aliases
            .iter()
            .find_map(|a| headers.iter().position(|h| h == a))
    };
    let (url, pass) = (col(URL), col(PASS));
    // A file without a password or URL column is not a login export.
    if url.is_none() && pass.is_none() {
        return Err(Error::Format);
    }
    let (name, user, totp, notes, fav) = (col(NAME), col(USER), col(TOTP), col(NOTES), col(FAV));
    let mut out = vec![];
    for rec in rdr.records() {
        let rec = rec.map_err(|_| Error::Format)?;
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        let u = get(url);
        // LastPass stores secure notes as rows with url "http://sn".
        if format == Format::LastpassCsv && u == "http://sn" {
            let mut it = Item::new(ItemKind::Note, get(name));
            it.notes = get(notes);
            out.push(it);
            continue;
        }
        let mut it = login_item(
            &get(name),
            &u,
            &get(user),
            &get(pass),
            &get(totp),
            &get(notes),
        );
        it.favorite = matches!(get(fav).as_str(), "1" | "true" | "TRUE");
        out.push(it);
    }
    Ok(out)
}

/// Plaintext Bitwarden-compatible JSON. Callers must warn the user before saving it.
pub fn export_bitwarden(items: &[Item]) -> String {
    let items: Vec<Value> = items
        .iter()
        .map(|it| {
            let mut o = json!({"type": 2, "name": it.name, "notes": it.notes, "favorite": it.favorite,
                "fields": it.fields.iter().map(|f| json!({"name": f.name, "value": f.value, "type": if f.hidden { 1 } else { 0 }})).collect::<Vec<_>>()});
            match it.kind {
                ItemKind::Login => {
                    let l = it.login.clone().unwrap_or_default();
                    o["type"] = 1.into();
                    o["login"] = json!({"username": l.username, "password": l.password, "totp": l.totp,
                        "uris": l.uris.iter().map(|u| json!({"uri": u})).collect::<Vec<_>>()});
                }
                ItemKind::Card => {
                    let c = it.card.clone().unwrap_or_default();
                    o["type"] = 3.into();
                    o["card"] = json!({"cardholderName": c.cardholder, "number": c.number, "brand": c.brand,
                        "expMonth": c.exp_month, "expYear": c.exp_year, "code": c.code});
                }
                ItemKind::Identity => {
                    o["type"] = 4.into();
                    let f = it.identity.clone().unwrap_or_default().fields;
                    o["identity"] = Value::Object(f.into_iter().map(|(k, v)| (camel(&k), v)).collect());
                }
                // Bitwarden has no password or API key types: keep the secrets as hidden fields on a note.
                ItemKind::Password => {
                    let p = it.password.clone().unwrap_or_default();
                    push_field(&mut o, "password", &p.secret);
                }
                ItemKind::ApiKey => {
                    let a = it.api_key.clone().unwrap_or_default();
                    push_field(&mut o, "key", &a.key);
                    push_field(&mut o, "secret", &a.secret);
                    push_field(&mut o, "endpoint", &a.endpoint);
                }
                ItemKind::Note => {}
            }
            o
        })
        .collect();
    serde_json::to_string_pretty(&json!({"encrypted": false, "folders": [], "items": items}))
        .expect("serializes")
}

fn push_field(o: &mut Value, name: &str, value: &str) {
    if !value.is_empty() {
        o["fields"]
            .as_array_mut()
            .expect("fields is an array")
            .push(json!({"name": name, "value": value, "type": 1}));
    }
}

fn camel(k: &str) -> String {
    let mut o = String::new();
    let mut up = false;
    for c in k.chars() {
        if c == '_' {
            up = true;
        } else if up {
            o.push(c.to_ascii_uppercase());
            up = false;
        } else {
            o.push(c);
        }
    }
    o
}

#[derive(Serialize, Deserialize)]
struct BackupFile {
    format: String,
    version: u32,
    kdf: KdfParams,
    salt: String,
    data: String,
}

const BACKUP_AAD: &[u8] = b"pity/v1/backup";

/// Encrypted, portable backup protected by its own password (Argon2id + XChaCha20-Poly1305).
pub fn create_backup(items: &[Item], password: &str, kdf: KdfParams) -> Result<String, Error> {
    crate::account::check_password(password)?;
    let salt = crypto::random_bytes::<16>();
    let key = crypto::argon2id(password, &salt, kdf)?;
    let plain = Zeroizing::new(serde_json::to_vec(items).expect("items serialize"));
    let file = BackupFile {
        format: "pity-backup".into(),
        version: 1,
        kdf,
        salt: b64(&salt),
        data: b64(&crypto::seal(&key, &plain, BACKUP_AAD)),
    };
    Ok(serde_json::to_string(&file).expect("serializes"))
}

pub fn open_backup(data: &str, password: &str) -> Result<Vec<Item>, Error> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(Error::Format);
    }
    let f: BackupFile = serde_json::from_str(data).map_err(|_| Error::Format)?;
    if f.format != "pity-backup" || f.version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    // The file may come from anywhere: refuse absurd KDF params instead of hanging.
    f.kdf.check()?;
    let key: Key = crypto::argon2id(password, &unb64(&f.salt)?, f.kdf)?;
    let plain = crypto::open(&key, &unb64(&f.data)?, BACKUP_AAD)?;
    serde_json::from_slice(&plain).map_err(|_| Error::Format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{ApiKey, Password};

    #[test]
    fn chrome_csv() {
        let d = "name,url,username,password,note\nGitHub,https://github.com/login,octo,pw1,hi\n,https://example.com,,pw2,\n";
        let items = import(Format::ChromeCsv, d).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].login.as_ref().unwrap().username, "octo");
        assert_eq!(items[0].notes, "hi");
        assert_eq!(items[1].name, "example.com");
    }

    #[test]
    fn firefox_csv() {
        let d = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://accounts.firefox.com\",\"me@x.org\",\"p,w\",,\"https://accounts.firefox.com\",\"{abc}\",\"1\",\"2\",\"3\"\n";
        let items = import(Format::FirefoxCsv, d).unwrap();
        let l = items[0].login.as_ref().unwrap();
        assert_eq!(
            (l.username.as_str(), l.password.as_str()),
            ("me@x.org", "p,w")
        );
        assert_eq!(items[0].name, "accounts.firefox.com");
    }

    #[test]
    fn onepassword_csv() {
        let d = "\u{feff}Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nBank,https://bank.example,alice,s3cret,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,true,false,,note\n";
        let it = &import(Format::OnepasswordCsv, d).unwrap()[0];
        assert_eq!(it.name, "Bank");
        assert!(it.favorite);
        assert!(it.login.as_ref().unwrap().totp.starts_with("otpauth://"));
    }

    #[test]
    fn lastpass_csv_with_secure_note() {
        let d = "url,username,password,totp,extra,name,grouping,fav\nhttps://x.com,u,p,,,X,,1\nhttp://sn,,,,Wifi password is hunter2,Wifi,,0\n";
        let items = import(Format::LastpassCsv, d).unwrap();
        assert!(items[0].favorite);
        assert_eq!(items[1].kind, ItemKind::Note);
        assert_eq!(items[1].notes, "Wifi password is hunter2");
    }

    #[test]
    fn bitwarden_json_and_roundtrip() {
        let d = r#"{"encrypted":false,"folders":[],"items":[
          {"type":1,"name":"GH","favorite":true,"notes":"n","fields":[{"name":"pin","value":"1234","type":1}],
           "login":{"username":"u","password":"p","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://github.com","match":null}]}},
          {"type":2,"name":"Note","notes":"secret note","secureNote":{"type":0}},
          {"type":3,"name":"Visa","card":{"cardholderName":"A","brand":"Visa","number":"4111111111111111","expMonth":"1","expYear":"2030","code":"123"}},
          {"type":4,"name":"Me","identity":{"firstName":"Ada","lastName":"L","email":"a@b.c","ssn":null}},
          {"type":5,"name":"SSH","sshKey":{"privateKey":"k"}}]}"#;
        let items = import(Format::BitwardenJson, d).unwrap();
        assert_eq!(items.len(), 5);
        assert!(items[0].fields[0].hidden);
        assert_eq!(items[2].card.as_ref().unwrap().code, "123");
        assert_eq!(
            items[3].identity.as_ref().unwrap().fields["first_name"],
            "Ada"
        );
        assert_eq!(items[4].extra["bitwarden"]["sshKey"]["privateKey"], "k");
        let again = import(Format::BitwardenJson, &export_bitwarden(&items[..4])).unwrap();
        assert_eq!(again, items[..4].to_vec());
        assert_eq!(
            import(Format::BitwardenJson, r#"{"encrypted":true}"#),
            Err(Error::UnsupportedVersion)
        );
    }

    #[test]
    fn export_keeps_password_and_api_key_secrets() {
        let mut p = Item::new(ItemKind::Password, "Disk");
        p.password = Some(Password {
            secret: "s".into(),
            extra: Map::new(),
        });
        let mut a = Item::new(ItemKind::ApiKey, "Stripe");
        a.api_key = Some(ApiKey {
            key: "k".into(),
            secret: "sec".into(),
            ..Default::default()
        });
        let out: Value = serde_json::from_str(&export_bitwarden(&[p, a])).unwrap();
        assert_eq!(out["items"][0]["fields"][0]["value"], "s");
        assert_eq!(out["items"][1]["fields"][1]["value"], "sec");
    }

    #[test]
    fn rejects_garbage_and_non_login_csv() {
        assert!(import(Format::ChromeCsv, "a,b\n1,2\n").is_err());
        assert!(import(Format::BitwardenJson, "{").is_err());
        assert!(Format::parse("chrome_csv").is_ok() && Format::parse("nope").is_err());
    }

    #[test]
    fn backup_roundtrip_wrong_password_and_tamper() {
        let fast = KdfParams::MIN;
        let items = vec![Item::login("A", "u", "p", "https://a.com")];
        let b = create_backup(&items, "backup password 123", fast).unwrap();
        assert!(!b.contains("https://a.com"));
        assert_eq!(open_backup(&b, "backup password 123").unwrap(), items);
        assert_eq!(open_backup(&b, "wrong password 1234"), Err(Error::Decrypt));
        let mut v: Value = serde_json::from_str(&b).unwrap();
        v["kdf"]["m"] = 8.into();
        assert_eq!(
            open_backup(&v.to_string(), "backup password 123"),
            Err(Error::WeakKdf)
        );
    }
}
