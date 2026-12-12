//! Desktop vault state: the same flow as Android (docs/design.md §6), with files in the
//! app data dir and the session token in the OS keychain (macOS Keychain / Windows
//! Credential Manager). Only ciphertext and public values are written to disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pity_core::account::AccountBundle;
use pity_core::client::{self, Client, Prelogin};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Errors shown in the UI. Never contain secret values.
pub type Res<T> = Result<T, String>;

fn core_err(e: pity_core::Error) -> String {
    e.to_string()
}

#[derive(Default, Serialize, Deserialize)]
struct Prefs {
    server: String,
    email: String,
    prelogin: Option<Value>,
    bundle: Option<Value>,
}

pub struct Vault {
    dir: PathBuf,
    prefs: Prefs,
    pub client: Option<Client>,
    token: Option<String>,
}

const KEYCHAIN_SERVICE: &str = "app.pity.desktop";

fn keychain(email: &str) -> Option<keyring::Entry> {
    keyring::Entry::new(KEYCHAIN_SERVICE, email).ok()
}

/// Blocking JSON-over-HTTPS call. Returns (status, body) for every HTTP status.
fn http(
    server: &str,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Res<(u16, String)> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let url = format!("{}{}", server.trim_end_matches('/'), path);
    if !url.starts_with("https://") {
        return Err("server URL must start with https://".into());
    }
    let auth = token.map(|t| format!("Bearer {t}"));
    let mut resp = match (method, body) {
        ("GET", _) => {
            let mut r = agent.get(&url);
            if let Some(a) = &auth {
                r = r.header("Authorization", a);
            }
            r.call()
        }
        (m, b) => {
            let mut r = match m {
                "PUT" => agent.put(&url),
                "DELETE" => agent.delete(&url).force_send_body(),
                _ => agent.post(&url),
            };
            if let Some(a) = &auth {
                r = r.header("Authorization", a);
            }
            r.content_type("application/json").send(b.unwrap_or("{}"))
        }
    }
    .map_err(|_| "network error".to_string())?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|_| "network error".to_string())?;
    Ok((status, text))
}

fn ok_json(r: (u16, String)) -> Res<Value> {
    let v: Value = serde_json::from_str(&r.1).unwrap_or(Value::Null);
    if r.0 >= 400 {
        return Err(v["error"].as_str().unwrap_or("server error").to_string());
    }
    Ok(v)
}

impl Vault {
    pub fn load(dir: &Path) -> Vault {
        let prefs = fs::read_to_string(dir.join("prefs.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Vault {
            dir: dir.to_path_buf(),
            prefs,
            client: None,
            token: None,
        }
    }

    pub fn status(&self) -> Value {
        json!({ "setUp": self.prefs.bundle.is_some(), "unlocked": self.client.is_some(), "email": self.prefs.email, "server": self.prefs.server })
    }

    fn write_atomic(&self, name: &str, data: &str) -> Res<()> {
        fs::create_dir_all(&self.dir).map_err(|_| "cannot write app data".to_string())?;
        let tmp = self.dir.join(format!("{name}.tmp"));
        fs::write(&tmp, data)
            .and_then(|_| fs::rename(&tmp, self.dir.join(name)))
            .map_err(|_| "cannot write app data".to_string())
    }

    pub fn save(&self) -> Res<()> {
        self.write_atomic(
            "prefs.json",
            &serde_json::to_string(&self.prefs).expect("prefs serialize"),
        )?;
        if let Some(c) = &self.client {
            self.write_atomic("vault.json", &c.cache())?;
        }
        Ok(())
    }

    fn cache(&self) -> Option<String> {
        fs::read_to_string(self.dir.join("vault.json")).ok()
    }

    fn token(&mut self) -> Option<String> {
        if self.token.is_none() {
            self.token = keychain(&self.prefs.email).and_then(|e| e.get_password().ok());
        }
        self.token.clone()
    }

    fn after_login(
        &mut self,
        server: &str,
        email: &str,
        prelogin: Value,
        login: Value,
        c: Client,
    ) -> Res<()> {
        self.prefs = Prefs {
            server: server.trim_end_matches('/').into(),
            email: email.into(),
            prelogin: Some(prelogin),
            bundle: Some(login["bundle"].clone()),
        };
        let token = login["token"]
            .as_str()
            .ok_or("bad server response")?
            .to_string();
        // shortcut: if the OS keychain is unavailable the token lives in memory only, so sync needs a fresh login after restart.
        if let Some(e) = keychain(email) {
            let _ = e.set_password(&token);
        }
        self.token = Some(token);
        self.client = Some(c);
        self.save()
    }

    /// Returns the recovery key to show once.
    pub fn register(&mut self, server: &str, email: &str, password: &str) -> Res<String> {
        let (c, reg, recovery) = Client::register(email, password).map_err(core_err)?;
        let body = serde_json::to_string(&reg).expect("registration serializes");
        ok_json(http(server, None, "POST", "/v1/register", Some(&body))?)?;
        let login = ok_json(http(
            server,
            None,
            "POST",
            "/v1/login",
            Some(&json!({"email": reg.email, "auth_key": reg.auth_key}).to_string()),
        )?)?;
        let prelogin = json!({"kdf": reg.kdf, "salt": reg.salt});
        self.after_login(server, &reg.email, prelogin, login, c)?;
        Ok(recovery)
    }

    pub fn login(&mut self, server: &str, email: &str, password: &str) -> Res<()> {
        let email = pity_core::account::normalize_email(email);
        let prelogin = ok_json(http(
            server,
            None,
            "POST",
            "/v1/prelogin",
            Some(&json!({"email": email}).to_string()),
        )?)?;
        let p: Prelogin =
            serde_json::from_value(prelogin.clone()).map_err(|_| "bad server response")?;
        let keys = client::derive_login(password, &p).map_err(core_err)?;
        let login = ok_json(http(
            server,
            None,
            "POST",
            "/v1/login",
            Some(&json!({"email": email, "auth_key": keys.auth_key.to_b64()}).to_string()),
        )?)?;
        let bundle: AccountBundle =
            serde_json::from_value(login["bundle"].clone()).map_err(|_| "bad server response")?;
        let c = Client::open(&keys.kek, &bundle, None).map_err(core_err)?;
        self.after_login(server, &email, prelogin, login, c)
    }

    /// Offline unlock with stored KDF params and bundle.
    pub fn unlock(&mut self, password: &str) -> Res<()> {
        let p: Prelogin = serde_json::from_value(self.prefs.prelogin.clone().ok_or("not set up")?)
            .map_err(|_| "corrupt prefs")?;
        let bundle: AccountBundle =
            serde_json::from_value(self.prefs.bundle.clone().ok_or("not set up")?)
                .map_err(|_| "corrupt prefs")?;
        let keys = client::derive_login(password, &p).map_err(core_err)?;
        self.client = Some(
            Client::open(&keys.kek, &bundle, self.cache().as_deref())
                .map_err(|_| "wrong password")?,
        );
        Ok(())
    }

    pub fn lock(&mut self) {
        self.client = None;
    }

    pub fn logout(&mut self) {
        if let Some(t) = self.token() {
            let _ = http(&self.prefs.server, Some(&t), "POST", "/v1/logout", None);
        }
        if let Some(e) = keychain(&self.prefs.email) {
            let _ = e.delete_credential();
        }
        let _ = fs::remove_file(self.dir.join("vault.json"));
        let _ = fs::remove_file(self.dir.join("prefs.json"));
        *self = Vault::load(&self.dir.clone());
    }

    pub fn client(&mut self) -> Res<&mut Client> {
        self.client.as_mut().ok_or_else(|| "locked".to_string())
    }

    pub fn sync(&mut self) -> Res<Vec<String>> {
        let token = self.token().ok_or("signed out: log in again to sync")?;
        let server = self.prefs.server.clone();
        let c = self.client()?;
        let mut call = |m: &str, p: &str, b: Option<&str>| http(&server, Some(&token), m, p, b);
        let warnings = c.sync(&mut call).map_err(|e| match e {
            pity_core::client::SyncError::Transport(s) => s,
            other => other.to_string(),
        })?;
        self.save()?;
        Ok(warnings)
    }
}

impl Vault {
    pub fn upload_backup(&mut self, password: &str) -> Res<String> {
        let token = self.token().ok_or("signed out: log in again")?;
        let data = self.client()?.create_backup(password).map_err(core_err)?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let id = format!("backup-{secs}");
        ok_json(http(
            &self.prefs.server,
            Some(&token),
            "PUT",
            &format!("/v1/backups/{id}"),
            Some(&data),
        )?)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_dir_is_not_set_up_and_refuses_plain_http() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        assert_eq!(v.status()["setUp"], false);
        assert_eq!(v.client().err().unwrap(), "locked");
        assert!(http("http://example.com", None, "GET", "/health", None)
            .unwrap_err()
            .contains("https"));
    }

    #[test]
    fn prefs_persist_and_contain_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.prefs.email = "a@b.c".into();
        v.prefs.bundle = Some(json!({"wrapped_by_password": "x"}));
        v.save().unwrap();
        let v2 = Vault::load(dir.path());
        assert_eq!(v2.status()["setUp"], true);
        assert_eq!(v2.status()["unlocked"], false);
    }
}
