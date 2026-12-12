//! Desktop vault state. The vault is local first (docs/decisions.md D26): it is created
//! and unlocked on this machine with no account. Sync is optional; when it is on, the
//! session token lives in the OS keychain (macOS Keychain / Windows Credential Manager).
//!
//! Only ciphertext and public values are written to disk, all in one file that is
//! replaced atomically, so the header and the items it unlocks always change together.
//! A file Piry cannot read is reported and left alone, never replaced by a new vault.

use std::fs;
use std::io::{self, Write};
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

/// The whole vault on disk: header, sync settings and the encrypted items.
pub const VAULT_FILE: &str = "local-vault.json";
/// v0.1 kept the header and settings in `prefs.json` and the items in `vault.json`.
/// Both are still read, and the first save replaces them with [`VAULT_FILE`].
const LEGACY_PREFS: &str = "prefs.json";
const LEGACY_CACHE: &str = "vault.json";

pub const WRONG_PASSWORD: &str = "wrong password";
pub const DAMAGED: &str = "the vault file is damaged";
const UNSUPPORTED: &str = "this vault was saved by a newer version of Piry";

#[derive(Serialize)]
struct Stored {
    header: LocalHeader,
    /// Sync server; empty while sync is off.
    server: String,
    email: String,
    /// [`Client::cache`] output: ciphertext only. `None` until the first save.
    cache: Option<String>,
}

/// [`Stored`] as read from disk, before the header and items are checked.
#[derive(Deserialize)]
struct RawStored {
    #[serde(default)]
    header: Value,
    #[serde(default)]
    server: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    cache: Option<String>,
}

/// Why files on disk cannot be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Damage {
    Unreadable,
    Unsupported,
}

impl Damage {
    fn code(self) -> &'static str {
        match self {
            Damage::Unreadable => "damaged",
            Damage::Unsupported => "unsupported",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Damage::Unreadable => DAMAGED,
            Damage::Unsupported => UNSUPPORTED,
        }
    }
}

impl From<piry_core::Error> for Damage {
    fn from(e: piry_core::Error) -> Self {
        match e {
            piry_core::Error::UnsupportedVersion => Damage::Unsupported,
            _ => Damage::Unreadable,
        }
    }
}

/// What the data folder holds.
enum Disk {
    /// No vault on this computer yet.
    Empty,
    Ready(Box<Stored>),
    /// Files exist but cannot be opened. Piry never writes over them.
    Damaged(Damage),
}

fn read_opt(path: &Path) -> Result<Option<String>, Damage> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Damage::Unreadable),
    }
}

fn read_disk(dir: &Path) -> Disk {
    let found = match read_opt(&dir.join(VAULT_FILE)) {
        // A newer file wins over v0.1 files a crash left behind during migration.
        Ok(Some(text)) => parse(&text, None),
        Ok(None) => match (
            read_opt(&dir.join(LEGACY_PREFS)),
            read_opt(&dir.join(LEGACY_CACHE)),
        ) {
            (Ok(None), Ok(None)) => return Disk::Empty,
            (Ok(Some(prefs)), Ok(cache)) => parse(&prefs, cache),
            _ => Err(Damage::Unreadable),
        },
        Err(d) => Err(d),
    };
    match found {
        Ok(s) => Disk::Ready(Box::new(s)),
        Err(d) => Disk::Damaged(d),
    }
}

/// Parse [`VAULT_FILE`], or v0.1's `prefs.json` with its separate items file.
fn parse(text: &str, legacy_cache: Option<String>) -> Result<Stored, Damage> {
    let raw: RawStored = serde_json::from_str(text).map_err(|_| Damage::Unreadable)?;
    let header = LocalHeader::from_json(&raw.header.to_string())?;
    let cache = raw.cache.or(legacy_cache);
    if let Some(c) = &cache {
        piry_core::sync::Vault::from_json(c)?;
    }
    Ok(Stored {
        header,
        server: raw.server,
        email: raw.email,
        cache,
    })
}

/// Create the data folder readable only by this user, and tighten one made before.
fn private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        b.mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    b.create(dir)
}

/// Write a new file only this user can read, and flush it to the disk.
/// Fails if `path` exists, so it never changes the mode of someone else's file.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Replace `dir/name` so a crash at any point leaves the old file or the new one,
/// never a mix: write a temporary file, flush it, rename it over the old one, then
/// flush the folder so the rename itself survives a power cut.
fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    private_dir(dir)?;
    let tmp = dir.join(format!("{name}.tmp"));
    // Left over if an earlier write was interrupted; never read.
    let _ = fs::remove_file(&tmp);
    write_private(&tmp, data)?;
    fs::rename(&tmp, dir.join(name))?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// A wrong secret fails decryption. Any other failure means the stored header is bad.
fn unlock_err(e: piry_core::Error, wrong: &str) -> String {
    match e {
        piry_core::Error::Decrypt => wrong.into(),
        e => Damage::from(e).message().into(),
    }
}

pub struct Vault {
    dir: PathBuf,
    disk: Disk,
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
        Vault {
            dir: dir.to_path_buf(),
            disk: read_disk(dir),
            client: None,
            token: None,
        }
    }

    fn stored(&self) -> Res<&Stored> {
        match &self.disk {
            Disk::Ready(s) => Ok(s),
            Disk::Empty => Err("no vault yet".into()),
            Disk::Damaged(d) => Err(d.message().into()),
        }
    }

    fn stored_mut(&mut self) -> Res<&mut Stored> {
        match &mut self.disk {
            Disk::Ready(s) => Ok(s),
            Disk::Empty => Err("no vault yet".into()),
            Disk::Damaged(d) => Err(d.message().into()),
        }
    }

    fn sync_on(&self) -> bool {
        self.stored().is_ok_and(|s| !s.server.is_empty())
    }

    pub fn status(&self) -> Value {
        let s = self.stored().ok();
        json!({
            "setUp": s.is_some(),
            "damaged": match self.disk { Disk::Damaged(d) => Some(d.code()), _ => None },
            "dataDir": self.dir.display().to_string(),
            "unlocked": self.client.is_some(),
            "syncOn": self.sync_on(),
            "canRecover": s.is_some_and(|s| s.header.wrapped_by_recovery.is_some()),
            "email": s.map(|s| s.email.as_str()).unwrap_or_default(),
            "server": s.map(|s| s.server.as_str()).unwrap_or_default(),
        })
    }

    pub fn save(&mut self) -> Res<()> {
        let cache = self.client.as_ref().map(Client::cache);
        let stored = self.stored_mut()?;
        if cache.is_some() {
            stored.cache = cache;
        }
        let data = serde_json::to_string(stored).expect("vault file serializes");
        write_atomic(&self.dir, VAULT_FILE, data.as_bytes())
            .map_err(|_| "cannot write app data".to_string())?;
        // The new file is in place, so v0.1's files are stale. If removing them
        // fails, load still prefers the new file.
        for f in [LEGACY_PREFS, LEGACY_CACHE] {
            let _ = fs::remove_file(self.dir.join(f));
        }
        Ok(())
    }

    /// Refuse to start a vault over one that exists: one this app could not read, or
    /// one another instance wrote after this one loaded.
    fn ensure_new(&self) -> Res<()> {
        let on_disk = [VAULT_FILE, LEGACY_PREFS, LEGACY_CACHE]
            .iter()
            .any(|f| self.dir.join(f).exists());
        if on_disk || !matches!(self.disk, Disk::Empty) {
            return Err("a vault already exists on this computer".into());
        }
        Ok(())
    }

    /// Store a vault made by `create` or a first-run sign-in, all or nothing.
    fn start(&mut self, stored: Stored, client: Client) -> Res<()> {
        self.ensure_new()?;
        self.disk = Disk::Ready(Box::new(stored));
        self.client = Some(client);
        let saved = self.save();
        if saved.is_err() {
            self.disk = Disk::Empty;
            self.client = None;
        }
        saved
    }

    fn token(&mut self) -> Option<String> {
        if self.token.is_none() && self.sync_on() {
            let email = &self.stored().ok()?.email;
            self.token = keychain(email).and_then(|e| e.get_password().ok());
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
        self.ensure_new()?;
        let (c, header, recovery) = local::create(password).map_err(core_err)?;
        let stored = Stored {
            header,
            server: String::new(),
            email: String::new(),
            cache: None,
        };
        self.start(stored, c)?;
        Ok(recovery)
    }

    /// Offline unlock with the stored header.
    pub fn unlock(&mut self, password: &str) -> Res<()> {
        let s = self.stored()?;
        let c = local::unlock(&s.header, password, s.cache.as_deref())
            .map_err(|e| unlock_err(e, WRONG_PASSWORD))?;
        self.client = Some(c);
        Ok(())
    }

    /// Forgotten password: unlock with the recovery key and set a new master password.
    /// Only while sync is off; a synced account changes its password through the server.
    pub fn recover(&mut self, recovery_key: &str, new_password: &str) -> Res<()> {
        if self.sync_on() {
            return Err("turn off sync before resetting the password here".into());
        }
        let s = self.stored()?;
        let c = local::unlock_with_recovery(&s.header, recovery_key, s.cache.as_deref()).map_err(
            |e| match e {
                piry_core::Error::RecoveryKey => "wrong recovery key".into(),
                e => unlock_err(e, "wrong recovery key"),
            },
        )?;
        let header = local::change_password(&c, &s.header, new_password).map_err(core_err)?;
        self.stored_mut()?.header = header;
        self.client = Some(c);
        self.save()
    }

    /// Turn on sync by creating a sync account that holds this vault.
    /// Returns the new recovery key to show once (the old one stops working).
    pub fn enable_sync_new(&mut self, server: &str, email: &str, password: &str) -> Res<String> {
        if self.sync_on() {
            return Err("sync is already on".into());
        }
        let header = self.stored()?.header.clone();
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
        let stored = self.stored_mut()?;
        stored.header = s.header;
        stored.server = server.trim_end_matches('/').into();
        stored.email = s.registration.email;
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
        match self.disk {
            Disk::Empty => self.ensure_new()?,
            Disk::Ready(_) if self.client.is_none() => return Err("locked".into()),
            Disk::Ready(_) => {}
            Disk::Damaged(d) => return Err(d.message().into()),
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
        let stored = Stored {
            header: LocalHeader::from_login(&p, bundle),
            server: server.trim_end_matches('/').into(),
            email,
            cache: None,
        };
        if matches!(self.disk, Disk::Empty) {
            self.start(stored, c)?;
        } else {
            self.disk = Disk::Ready(Box::new(stored));
            self.client = Some(c);
            self.save()?;
        }
        Ok(copied)
    }

    /// Stop syncing. The vault and its items stay on this machine.
    pub fn disable_sync(&mut self) -> Res<()> {
        if let Some(t) = self.token() {
            let _ = http(&self.stored()?.server, Some(&t), "POST", "/v1/logout", None);
        }
        let stored = self.stored_mut()?;
        if let Some(e) = keychain(&stored.email) {
            let _ = e.delete_credential();
        }
        stored.server.clear();
        stored.email.clear();
        self.token = None;
        self.save()
    }

    pub fn lock(&mut self) {
        self.client = None;
    }

    /// Delete the vault from this machine (and sign out of sync if it was on).
    pub fn erase(&mut self) {
        let _ = self.disable_sync();
        for f in [VAULT_FILE, LEGACY_PREFS, LEGACY_CACHE] {
            let _ = fs::remove_file(self.dir.join(f));
        }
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
        let server = self.stored()?.server.clone();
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
            &self.stored()?.server,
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

        let raw = fs::read_to_string(dir.path().join(VAULT_FILE)).unwrap();
        assert!(!raw.contains("Router") && !raw.contains("hunter2"));
        v3.erase();
        assert_eq!(Vault::load(dir.path()).status()["setUp"], false);
    }

    const PW: &str = "a long enough password";

    fn note(name: &str) -> piry_core::item::Item {
        serde_json::from_value(json!({"type": "note", "name": name, "notes": "hunter2"})).unwrap()
    }

    /// The two-file layout written by v0.1: `prefs.json` holds the header, `vault.json` the items.
    fn write_legacy(dir: &Path, header: Value, cache: &str) {
        let prefs = json!({"header": header, "server": "", "email": ""});
        fs::write(dir.join("prefs.json"), prefs.to_string()).unwrap();
        fs::write(dir.join("vault.json"), cache).unwrap();
    }

    fn legacy_vault(dir: &Path, item: &str) -> String {
        let (mut c, header, _) = local::create(PW).unwrap();
        let id = c.upsert(None, None, &note(item)).unwrap();
        write_legacy(dir, serde_json::to_value(&header).unwrap(), &c.cache());
        id
    }

    fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn unreadable_prefs_is_reported_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        legacy_vault(dir.path(), "Bank");
        fs::write(dir.path().join("prefs.json"), "{\"header\": {").unwrap();
        let before = files(dir.path());
        let mut v = Vault::load(dir.path());
        assert_eq!(v.status()["damaged"], "damaged");
        assert!(v.create(PW).is_err());
        assert_eq!(files(dir.path()), before);
    }

    #[test]
    fn items_without_prefs_are_reported_not_treated_as_a_new_install() {
        let dir = tempfile::tempdir().unwrap();
        legacy_vault(dir.path(), "Bank");
        fs::remove_file(dir.path().join("prefs.json")).unwrap();
        let before = files(dir.path());
        let mut v = Vault::load(dir.path());
        assert_eq!(v.status()["damaged"], "damaged");
        assert!(v.create(PW).is_err());
        assert_eq!(files(dir.path()), before);
    }

    #[test]
    fn create_refuses_when_a_vault_appeared_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = Vault::load(dir.path());
        let mut second = Vault::load(dir.path());
        second.create(PW).unwrap();
        let id = second
            .client()
            .unwrap()
            .upsert(None, None, &note("Bank"))
            .unwrap();
        second.save().unwrap();
        assert!(first.create("another long password").is_err());
        let mut again = Vault::load(dir.path());
        again.unlock(PW).unwrap();
        assert_eq!(again.client().unwrap().get(&id).unwrap().name, "Bank");
    }

    #[test]
    fn newer_header_version_is_reported_as_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let (c, header, _) = local::create(PW).unwrap();
        let mut header = serde_json::to_value(&header).unwrap();
        header["version"] = json!(local::HEADER_VERSION + 1);
        write_legacy(dir.path(), header, &c.cache());
        let mut v = Vault::load(dir.path());
        assert_eq!(v.status()["damaged"], "unsupported");
        assert!(v.unlock(PW).is_err());
        assert!(v.create(PW).is_err());
    }

    #[test]
    fn damaged_header_is_not_reported_as_a_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let (c, header, _) = local::create(PW).unwrap();
        let mut header = serde_json::to_value(&header).unwrap();
        header["kdf"]["m"] = json!(8);
        write_legacy(dir.path(), header, &c.cache());
        let mut v = Vault::load(dir.path());
        assert_eq!(v.unlock(PW).unwrap_err(), DAMAGED);
        assert_eq!(v.unlock("not the password!").unwrap_err(), DAMAGED);
    }

    #[test]
    fn one_file_holds_the_whole_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.create(PW).unwrap();
        let id = v
            .client()
            .unwrap()
            .upsert(None, None, &note("Bank"))
            .unwrap();
        v.save().unwrap();
        let names: Vec<_> = files(dir.path()).into_iter().map(|f| f.0).collect();
        assert_eq!(names, [VAULT_FILE]);

        let copy = tempfile::tempdir().unwrap();
        fs::copy(dir.path().join(VAULT_FILE), copy.path().join(VAULT_FILE)).unwrap();
        let mut v2 = Vault::load(copy.path());
        v2.unlock(PW).unwrap();
        assert_eq!(v2.client().unwrap().get(&id).unwrap().name, "Bank");
    }

    #[test]
    fn interrupted_write_keeps_the_previous_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.create(PW).unwrap();
        let id = v
            .client()
            .unwrap()
            .upsert(None, None, &note("Bank"))
            .unwrap();
        v.save().unwrap();
        // A crash while writing the next version leaves a partial temporary file.
        let full = fs::read(dir.path().join(VAULT_FILE)).unwrap();
        let tmp = dir.path().join(format!("{VAULT_FILE}.tmp"));
        fs::write(&tmp, &full[..full.len() / 2]).unwrap();

        let mut v2 = Vault::load(dir.path());
        v2.unlock(PW).unwrap();
        assert_eq!(v2.client().unwrap().get(&id).unwrap().name, "Bank");
        v2.client()
            .unwrap()
            .upsert(None, None, &note("Mail"))
            .unwrap();
        v2.save().unwrap();
        assert!(!tmp.exists());
        let mut v3 = Vault::load(dir.path());
        v3.unlock(PW).unwrap();
        assert_eq!(v3.client().unwrap().summaries().0.len(), 2);
    }

    #[test]
    fn legacy_layout_migrates_on_first_save() {
        let dir = tempfile::tempdir().unwrap();
        let id = legacy_vault(dir.path(), "Bank");
        let mut v = Vault::load(dir.path());
        v.unlock(PW).unwrap();
        assert_eq!(v.client().unwrap().get(&id).unwrap().name, "Bank");
        let mail = v
            .client()
            .unwrap()
            .upsert(None, None, &note("Mail"))
            .unwrap();
        v.save().unwrap();
        let names: Vec<_> = files(dir.path()).into_iter().map(|f| f.0).collect();
        assert_eq!(names, [VAULT_FILE]);

        // A crash after the new file is in place but before the old files are
        // removed leaves stale old files behind; the new file wins.
        legacy_vault(dir.path(), "Stale");
        let mut v2 = Vault::load(dir.path());
        v2.unlock(PW).unwrap();
        let c = v2.client().unwrap();
        assert_eq!(c.get(&id).unwrap().name, "Bank");
        assert_eq!(c.get(&mail).unwrap().name, "Mail");
        assert_eq!(c.summaries().0.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn vault_files_are_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let mut v = Vault::load(&data);
        v.create(PW).unwrap();
        assert_eq!(mode(&data), 0o700);
        assert_eq!(mode(&data.join(VAULT_FILE)), 0o600);

        // An install made before this change: a world-readable folder and files.
        let old = dir.path().join("old");
        fs::create_dir(&old).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        legacy_vault(&old, "Bank");
        let mut v = Vault::load(&old);
        v.unlock(PW).unwrap();
        v.save().unwrap();
        assert_eq!(mode(&old), 0o700);
        assert_eq!(mode(&old.join(VAULT_FILE)), 0o600);
    }
}
