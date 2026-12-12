//! Desktop vault state. The vault is local first (docs/decisions.md D26): it is created
//! and unlocked on this machine with no account. Sync is optional; when it is on, the
//! session token lives in the OS keychain (macOS Keychain / Windows Credential Manager).
//! Only ciphertext and public values are written to disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use piry_core::account::AccountBundle;
use piry_core::client::{self, Client, Prelogin};
use piry_core::local::{self, LocalHeader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Errors shown in the UI. Never contain secret values.
pub type Res<T> = Result<T, String>;

fn core_err(e: piry_core::Error) -> String {
    e.to_string()
}

#[derive(Default, Serialize, Deserialize)]
struct Prefs {
    /// The local vault. `None` until the first run creates one.
    #[serde(default)]
    header: Option<LocalHeader>,
    /// Sync server; empty while sync is off.
    #[serde(default)]
    server: String,
    #[serde(default)]
    email: String,
}

pub struct Vault {
    dir: PathBuf,
    prefs: Prefs,
    pub client: Option<Client>,
    token: Option<String>,
}

const KEYCHAIN_SERVICE: &str = "app.piry.desktop";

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

    fn sync_on(&self) -> bool {
        !self.prefs.server.is_empty()
    }

    pub fn status(&self) -> Value {
        json!({
            "setUp": self.prefs.header.is_some(),
            "unlocked": self.client.is_some(),
            "syncOn": self.sync_on(),
            "canRecover": self.prefs.header.as_ref().is_some_and(|h| h.wrapped_by_recovery.is_some()),
            "email": self.prefs.email,
            "server": self.prefs.server,
        })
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

    fn header(&self) -> Res<&LocalHeader> {
        self.prefs
            .header
            .as_ref()
            .ok_or_else(|| "no vault yet".to_string())
    }

    fn token(&mut self) -> Option<String> {
        if self.token.is_none() && self.sync_on() {
            self.token = keychain(&self.prefs.email).and_then(|e| e.get_password().ok());
        }
        self.token.clone()
    }

    fn store_token(&mut self, email: &str, login: &Value) -> Res<()> {
        let token = login["token"]
            .as_str()
            .ok_or("bad server response")?
            .to_string();
        // shortcut: if the OS keychain is unavailable the token lives in memory only, so sync needs a fresh sign-in after restart.
        if let Some(e) = keychain(email) {
            let _ = e.set_password(&token);
        }
        self.token = Some(token);
        Ok(())
    }

    /// First run: create the local vault. Returns the recovery key to show once.
    pub fn create(&mut self, password: &str) -> Res<String> {
        if self.prefs.header.is_some() {
            return Err("a vault already exists".into());
        }
        let (c, header, recovery) = local::create(password).map_err(core_err)?;
        self.prefs = Prefs {
            header: Some(header),
            ..Prefs::default()
        };
        self.client = Some(c);
        self.save()?;
        Ok(recovery)
    }

    /// Offline unlock with the stored header.
    pub fn unlock(&mut self, password: &str) -> Res<()> {
        let c = local::unlock(self.header()?, password, self.cache().as_deref())
            .map_err(|_| "wrong password")?;
        self.client = Some(c);
        Ok(())
    }

    /// Forgotten password: unlock with the recovery key and set a new master password.
    /// Only while sync is off; a synced account changes its password through the server.
    pub fn recover(&mut self, recovery_key: &str, new_password: &str) -> Res<()> {
        if self.sync_on() {
            return Err("turn off sync before resetting the password here".into());
        }
        let header = self.header()?.clone();
        let c = local::unlock_with_recovery(&header, recovery_key, self.cache().as_deref())
            .map_err(|_| "wrong recovery key")?;
        self.prefs.header =
            Some(local::change_password(&c, &header, new_password).map_err(core_err)?);
        self.client = Some(c);
        self.save()
    }

    /// Turn on sync by creating a sync account that holds this vault.
    /// Returns the new recovery key to show once (the old one stops working).
    pub fn enable_sync_new(&mut self, server: &str, email: &str, password: &str) -> Res<String> {
        if self.sync_on() {
            return Err("sync is already on".into());
        }
        let header = self.header()?.clone();
        let c = self.client.as_ref().ok_or("locked")?;
        let s = local::sync_signup(c, &header, email, password).map_err(|e| match e {
            piry_core::Error::Decrypt => "wrong master password".to_string(),
            other => other.to_string(),
        })?;
        let body = serde_json::to_string(&s.registration).expect("registration serializes");
        ok_json(http(server, None, "POST", "/v1/register", Some(&body))?)?;
        let login = ok_json(http(
            server,
            None,
            "POST",
            "/v1/login",
            Some(
                &json!({"email": s.registration.email, "auth_key": s.registration.auth_key})
                    .to_string(),
            ),
        )?)?;
        self.store_token(&s.registration.email, &login)?;
        self.client()?.detach_sync();
        self.prefs.header = Some(s.header);
        self.prefs.server = server.trim_end_matches('/').into();
        self.prefs.email = s.registration.email;
        self.save()?;
        Ok(s.recovery_key)
    }

    /// Turn on sync by signing in to an existing account. On first run this is the
    /// whole setup; otherwise the unlocked local vault is merged into the account.
    /// Returns how many local items were copied in.
    pub fn enable_sync_existing(
        &mut self,
        server: &str,
        email: &str,
        password: &str,
    ) -> Res<usize> {
        if self.sync_on() {
            return Err("sync is already on".into());
        }
        if self.prefs.header.is_some() && self.client.is_none() {
            return Err("locked".into());
        }
        let email = piry_core::account::normalize_email(email);
        let prelogin = ok_json(http(
            server,
            None,
            "POST",
            "/v1/prelogin",
            Some(&json!({"email": email}).to_string()),
        )?)?;
        let p: Prelogin = serde_json::from_value(prelogin).map_err(|_| "bad server response")?;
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
        let mut c = Client::open(&keys.kek, &bundle, None).map_err(core_err)?;
        let copied = match &self.client {
            Some(old) => c.merge_local(old).map_err(core_err)?,
            None => 0,
        };
        self.store_token(&email, &login)?;
        self.prefs = Prefs {
            header: Some(LocalHeader::from_login(&p, bundle)),
            server: server.trim_end_matches('/').into(),
            email,
        };
        self.client = Some(c);
        self.save()?;
        Ok(copied)
    }

    /// Stop syncing. The vault and its items stay on this machine.
    pub fn disable_sync(&mut self) -> Res<()> {
        if let Some(t) = self.token() {
            let _ = http(&self.prefs.server, Some(&t), "POST", "/v1/logout", None);
        }
        if let Some(e) = keychain(&self.prefs.email) {
            let _ = e.delete_credential();
        }
        self.token = None;
        self.prefs.server.clear();
        self.prefs.email.clear();
        self.save()
    }

    pub fn lock(&mut self) {
        self.client = None;
    }

    /// Delete the vault from this machine (and sign out of sync if it was on).
    pub fn erase(&mut self) {
        let _ = self.disable_sync();
        let _ = fs::remove_file(self.dir.join("vault.json"));
        let _ = fs::remove_file(self.dir.join("prefs.json"));
        *self = Vault::load(&self.dir.clone());
    }

    pub fn client(&mut self) -> Res<&mut Client> {
        self.client.as_mut().ok_or_else(|| "locked".to_string())
    }

    pub fn sync(&mut self) -> Res<Vec<String>> {
        if !self.sync_on() {
            return Err("sync is off".into());
        }
        let token = self.token().ok_or("signed out: turn sync on again")?;
        let server = self.prefs.server.clone();
        let c = self.client()?;
        let mut call = |m: &str, p: &str, b: Option<&str>| http(&server, Some(&token), m, p, b);
        let warnings = c.sync(&mut call).map_err(|e| match e {
            piry_core::client::SyncError::Transport(s) => s,
            other => other.to_string(),
        })?;
        self.save()?;
        Ok(warnings)
    }
}

impl Vault {
    pub fn upload_backup(&mut self, password: &str) -> Res<String> {
        let token = self.token().ok_or("turn on sync to upload backups")?;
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
    fn local_vault_works_without_a_server() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        let pw = "a long enough password";
        let rk = v.create(pw).unwrap();
        assert!(v.create(pw).is_err());
        let item: piry_core::item::Item =
            serde_json::from_value(json!({"type": "note", "name": "Router", "notes": "hunter2"}))
                .unwrap();
        let id = v.client().unwrap().upsert(None, None, &item).unwrap();
        v.save().unwrap();
        assert_eq!(v.status()["syncOn"], false);
        assert_eq!(v.sync().unwrap_err(), "sync is off");

        let mut v2 = Vault::load(dir.path());
        assert_eq!(v2.status()["setUp"], true);
        assert_eq!(v2.status()["unlocked"], false);
        assert_eq!(v2.unlock("wrong password!!").unwrap_err(), "wrong password");
        v2.unlock(pw).unwrap();
        assert_eq!(v2.client().unwrap().get(&id).unwrap().name, "Router");

        v2.lock();
        v2.recover(&rk, "a brand new password").unwrap();
        let mut v3 = Vault::load(dir.path());
        assert!(v3.unlock(pw).is_err());
        v3.unlock("a brand new password").unwrap();
        assert_eq!(v3.client().unwrap().get(&id).unwrap().name, "Router");

        for f in ["prefs.json", "vault.json"] {
            let raw = fs::read_to_string(dir.path().join(f)).unwrap();
            assert!(!raw.contains("Router") && !raw.contains("hunter2"));
        }
        v3.erase();
        assert_eq!(Vault::load(dir.path()).status()["setUp"], false);
    }
}
