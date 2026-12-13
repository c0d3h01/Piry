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
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use piry_core::client::Client;
use piry_core::flow::{self, Request, RunError, SignInFlow, SignUpFlow, SyncFlow};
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

/// Inactivity before the vault locks, until the user picks another interval.
/// Rust enforces it whatever the UI does.
pub const AUTO_LOCK: Duration = Duration::from_secs(piry_core::schema::DEFAULTS.auto_lock_secs);

/// Settings the user changes in the app. Stored in [`VAULT_FILE`] next to the
/// header, in plain text: none of them is secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Prefs {
    /// Inactivity before the vault locks. One of the core's `auto_lock_choices_secs`.
    pub auto_lock_secs: u64,
    /// Lock as soon as the window loses focus or is minimized. The UI watches the
    /// window and calls `lock`; the inactivity deadline still applies either way.
    pub lock_on_blur: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            auto_lock_secs: AUTO_LOCK.as_secs(),
            lock_on_blur: false,
        }
    }
}

impl Prefs {
    fn valid(&self) -> bool {
        piry_core::schema::DEFAULTS
            .auto_lock_choices_secs
            .contains(&self.auto_lock_secs)
    }
}

#[derive(Serialize)]
struct Stored {
    header: LocalHeader,
    /// Sync server; empty while sync is off.
    server: String,
    email: String,
    prefs: Prefs,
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
    prefs: Prefs,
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
        // An interval the app does not offer (an edited file, say) is not honoured.
        prefs: Some(raw.prefs).filter(Prefs::valid).unwrap_or_default(),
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
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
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
    /// When the vault locks unless there is activity first. Set while unlocked.
    deadline: Option<Instant>,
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

/// Send a request a core flow named.
fn send(server: &str, token: Option<&str>, req: &Request) -> Res<(u16, String)> {
    let body = req.body.as_deref().map(String::as_str);
    http(server, token, req.method, &req.path, body)
}

fn run_err(e: RunError<String>) -> String {
    match e {
        RunError::Transport(e) => e,
        RunError::Flow(e) => e.to_string(),
    }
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
            deadline: None,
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

    fn prefs(&self) -> Prefs {
        self.stored().map(|s| s.prefs).unwrap_or_default()
    }

    /// Change the user's settings. Only while unlocked, and only to an interval the
    /// app offers. The new interval applies from now.
    pub fn set_prefs(&mut self, prefs: Prefs) -> Res<()> {
        self.client()?;
        if !prefs.valid() {
            return Err("unsupported auto-lock interval".into());
        }
        self.stored_mut()?.prefs = prefs;
        self.save()?;
        self.touch(Instant::now());
        Ok(())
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
            "kdfMib": s.map(|s| s.header.kdf.m / 1024),
            "prefs": self.prefs(),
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
        self.set_client(client);
        let saved = self.save();
        if saved.is_err() {
            self.disk = Disk::Empty;
            self.lock();
        }
        saved
    }

    /// First run: create the local vault. Returns the recovery key to show once.
    pub fn create(&mut self, password: &str) -> Res<String> {
        self.ensure_new()?;
        let (c, header, recovery) = local::create(password).map_err(core_err)?;
        let stored = Stored {
            header,
            server: String::new(),
            email: String::new(),
            prefs: Prefs::default(),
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
        self.set_client(c);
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
        self.set_client(c);
        self.save()
    }

    fn set_client(&mut self, c: Client) {
        self.client = Some(c);
        self.touch(Instant::now());
    }

    pub fn lock(&mut self) {
        self.client = None;
        self.deadline = None;
    }

    /// User activity: push the auto-lock deadline back. Does nothing while locked.
    pub fn touch(&mut self, now: Instant) {
        if self.client.is_some() {
            self.deadline = Some(now + Duration::from_secs(self.prefs().auto_lock_secs));
        }
    }

    /// Lock if the auto-lock deadline has passed.
    pub fn expire(&mut self, now: Instant) {
        if self.deadline.is_some_and(|d| now >= d) {
            self.lock();
        }
    }

    pub fn client(&mut self) -> Res<&mut Client> {
        self.client.as_mut().ok_or_else(|| "locked".to_string())
    }

    /// A separate copy of the unlocked client, for work done without the state lock.
    fn client_copy(&self) -> Res<Client> {
        let c = self.client.as_ref().ok_or("locked")?;
        let bundle = &self.stored()?.header.bundle;
        Client::open_with_account_key(&c.account_key_for_keystore(), bundle, Some(&c.cache()))
            .map_err(core_err)
    }

    /// Take back a copy changed without the state lock. A vault locked in the
    /// meantime stays locked; only its stored items change.
    fn finish(&mut self, copy: Client) -> Res<()> {
        self.stored_mut()?.cache = Some(copy.cache());
        if self.client.is_some() {
            self.client = Some(copy);
        }
        self.save()
    }

    fn remote(&self) -> Res<Remote> {
        let s = self.stored()?;
        Ok(Remote {
            server: s.server.clone(),
            email: s.email.clone(),
            token: self.token.clone(),
        })
    }
}

/// What a call to the sync server needs: taken under the state lock, used without it.
struct Remote {
    server: String,
    email: String,
    token: Option<String>,
}

impl Remote {
    /// The session token, read from the OS keychain the first time. Never called
    /// under the state lock, because the keychain can stop and ask the user.
    fn token(&mut self) -> Option<String> {
        if self.token.is_none() && !self.server.is_empty() {
            self.token = keychain(&self.email).and_then(|e| e.get_password().ok());
        }
        self.token.clone()
    }

    /// Best effort: end the server session and forget the token.
    fn sign_out(mut self) {
        if let Some(t) = self.token() {
            let _ = http(&self.server, Some(&t), "POST", "/v1/logout", None);
        }
        if let Some(e) = keychain(&self.email) {
            let _ = e.delete_credential();
        }
    }
}

fn store_token(email: &str, token: &str) -> String {
    // shortcut: if the OS keychain is unavailable the token lives in memory only, so sync needs a fresh sign-in after restart.
    if let Some(e) = keychain(email) {
        let _ = e.set_password(token);
    }
    token.to_string()
}

/// The vault shared by the Tauri commands, behind two locks:
/// - `vault` guards the state. It is held only for local work, never across a
///   network call, so `lock` and the auto-lock deadline never wait on the network.
/// - `writer` lets one change happen at a time. Network operations work on a copy
///   of the client and hold it until they put the copy back, so an edit made in
///   the meantime waits instead of being overwritten.
///
/// Take `writer` before `vault`, never the other way round.
pub struct App {
    vault: Mutex<Vault>,
    writer: Mutex<()>,
}

impl App {
    pub fn load(dir: &Path) -> App {
        App {
            vault: Mutex::new(Vault::load(dir)),
            writer: Mutex::new(()),
        }
    }

    /// Local work on the vault, after locking it if the auto-lock deadline passed.
    pub fn with<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> T {
        let mut v = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        v.expire(Instant::now());
        f(&mut v)
    }

    /// A change to the vault. Waits for a sync or other change in progress.
    pub fn write<T>(&self, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
        let _w = self.writer();
        self.with(f)
    }

    fn writer(&self) -> MutexGuard<'_, ()> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn sync(&self) -> Res<Vec<String>> {
        let _w = self.writer();
        let (mut remote, mut copy) = self.with(|v| -> Res<_> {
            if !v.sync_on() {
                return Err("sync is off".into());
            }
            Ok((v.remote()?, v.client_copy()?))
        })?;
        let token = remote.token().ok_or("signed out: turn sync on again")?;
        let mut f = SyncFlow::new();
        let result = flow::run(
            |r| f.next(&mut copy, r),
            |req| send(&remote.server, Some(&token), req),
        )
        .map_err(run_err);
        // Keep what the server accepted even if a later request failed, so the
        // next sync does not send it again and turn it into a conflict copy.
        self.with(|v| {
            v.token = Some(token);
            v.finish(copy)
        })?;
        result
    }

    /// Turn on sync by creating a sync account that holds this vault.
    /// Returns the new recovery key to show once (the old one stops working).
    pub fn enable_sync_new(&self, server: &str, email: &str, password: &str) -> Res<String> {
        let _w = self.writer();
        let (header, mut copy) = self.with(|v| -> Res<_> {
            if v.sync_on() {
                return Err("sync is already on".into());
            }
            Ok((v.stored()?.header.clone(), v.client_copy()?))
        })?;
        let mut f = SignUpFlow::new(&copy, &header, email, password).map_err(|e| match e {
            piry_core::Error::Decrypt => "wrong master password".to_string(),
            other => other.to_string(),
        })?;
        let up =
            flow::run(|r| f.next(&mut copy, r), |req| send(server, None, req)).map_err(run_err)?;
        let token = store_token(&up.account.email, &up.account.token);
        self.with(|v| {
            let stored = v.stored_mut()?;
            stored.header = up.account.header;
            stored.server = server.trim_end_matches('/').into();
            stored.email = up.account.email;
            v.token = Some(token);
            v.finish(copy)
        })?;
        Ok(up.recovery_key)
    }

    /// Turn on sync by signing in to an existing account. On first run this is the
    /// whole setup; otherwise the unlocked local vault is merged into the account.
    /// Returns how many local items were copied in.
    pub fn enable_sync_existing(&self, server: &str, email: &str, password: &str) -> Res<usize> {
        let _w = self.writer();
        let local = self.with(|v| -> Res<Option<Client>> {
            if v.sync_on() {
                return Err("sync is already on".into());
            }
            match v.disk {
                Disk::Empty => v.ensure_new().map(|_| None),
                Disk::Ready(_) => v.client_copy().map(Some),
                Disk::Damaged(d) => Err(d.message().into()),
            }
        })?;
        let mut f = SignInFlow::new(email, password);
        let flow::SignedIn {
            account,
            client: mut c,
        } = flow::run(|r| f.next(r), |req| send(server, None, req)).map_err(run_err)?;
        let copied = match &local {
            Some(old) => c.merge_local(old).map_err(core_err)?,
            None => 0,
        };
        let token = store_token(&account.email, &account.token);
        let mut stored = Stored {
            header: account.header,
            server: server.trim_end_matches('/').into(),
            email: account.email,
            prefs: Prefs::default(),
            cache: Some(c.cache()),
        };
        self.with(|v| {
            v.token = Some(token);
            if local.is_none() {
                return v.start(stored, c);
            }
            // The account key changed: replace the client rather than keep the
            // old one, and leave the vault locked if it was locked meanwhile.
            stored.prefs = v.prefs();
            v.disk = Disk::Ready(Box::new(stored));
            if v.client.is_some() {
                v.client = Some(c);
            }
            v.save()
        })?;
        Ok(copied)
    }

    /// Stop syncing. The vault and its items stay on this machine.
    pub fn disable_sync(&self) -> Res<()> {
        let _w = self.writer();
        let remote = self.with(|v| -> Res<_> {
            let remote = v.remote()?;
            let stored = v.stored_mut()?;
            stored.server.clear();
            stored.email.clear();
            v.token = None;
            v.save()?;
            Ok(remote)
        })?;
        remote.sign_out();
        Ok(())
    }

    /// Check the master password without the state lock, since it runs Argon2id.
    fn check_password(&self, password: &str) -> Res<()> {
        let header = self.with(|v| v.stored().map(|s| s.header.clone()))?;
        local::unlock(&header, password, None)
            .map(drop)
            .map_err(|e| unlock_err(e, WRONG_PASSWORD))
    }

    /// Delete the vault from this machine (and sign out of sync if it was on).
    /// Asks for the master password, since nothing else stands between an
    /// unlocked window and losing a vault that may exist nowhere else.
    pub fn erase(&self, password: &str) -> Res<()> {
        let _w = self.writer();
        self.check_password(password)?;
        let remote = self.with(|v| -> Res<_> {
            let remote = v.remote()?;
            for f in [VAULT_FILE, LEGACY_PREFS, LEGACY_CACHE] {
                let _ = fs::remove_file(v.dir.join(f));
            }
            *v = Vault::load(&v.dir.clone());
            Ok(remote)
        })?;
        if !remote.server.is_empty() {
            remote.sign_out();
        }
        Ok(())
    }

    /// Encrypt a backup and store it in R2 through the API.
    pub fn upload_backup(&self, password: &str) -> Res<String> {
        let (mut remote, copy) = self.with(|v| -> Res<_> {
            if !v.sync_on() {
                return Err("turn on sync to upload backups".into());
            }
            Ok((v.remote()?, v.client_copy()?))
        })?;
        let token = remote.token().ok_or("signed out: turn sync on again")?;
        let data = copy.create_backup(password).map_err(core_err)?;
        drop(copy);
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let id = format!("backup-{secs}");
        ok_json(http(
            &remote.server,
            Some(&token),
            "PUT",
            &format!("/v1/backups/{id}"),
            Some(&data),
        )?)?;
        Ok(id)
    }

    /// Write an export into `dir`, readable only by this user: "backup" is
    /// encrypted with `password`; "bitwarden" is plaintext, so `password` must be
    /// the master password. Returns the file's path.
    pub fn export(&self, kind: &str, password: &str, dir: &Path) -> Res<PathBuf> {
        if kind == "bitwarden" {
            self.check_password(password)?;
        }
        let c = self.with(|v| v.client_copy())?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (name, data) = match kind {
            "backup" => (
                format!("piry-backup-{secs}.json"),
                c.create_backup(password).map_err(core_err)?,
            ),
            "bitwarden" => (
                format!("piry-export-PLAINTEXT-{secs}.json"),
                c.export_bitwarden(),
            ),
            _ => return Err("unknown export kind".into()),
        };
        let path = dir.join(name);
        write_private(&path, data.as_bytes()).map_err(|_| "cannot write file".to_string())?;
        Ok(path)
    }

    /// Lock if the deadline passed, even when no command arrives.
    pub fn expire(&self) {
        self.with(|_| ())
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
        let app = App::load(dir.path());
        assert_eq!(app.sync().unwrap_err(), "sync is off");
        app.erase("a brand new password").unwrap();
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

    /// Point the vault at a server that accepts the connection and never answers,
    /// start a sync, and return once the request is waiting on that server.
    fn sync_against_a_hung_server(
        app: &std::sync::Arc<App>,
    ) -> (
        std::thread::JoinHandle<Res<Vec<String>>>,
        std::net::TcpStream,
    ) {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        app.with(|v| {
            let s = v.stored_mut().unwrap();
            s.server = format!("https://127.0.0.1:{port}");
            s.email = "me@example.com".into();
            v.token = Some("session".into());
        });
        let a = app.clone();
        let syncing = std::thread::spawn(move || a.sync());
        let (conn, _) = server.accept().unwrap();
        (syncing, conn)
    }

    #[test]
    fn lock_does_not_wait_for_a_slow_server() {
        let dir = tempfile::tempdir().unwrap();
        let app = std::sync::Arc::new(App::load(dir.path()));
        app.write(|v| v.create(PW)).unwrap();
        let (syncing, conn) = sync_against_a_hung_server(&app);

        let started = std::time::Instant::now();
        app.with(|v| v.lock());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(app.with(|v| v.status())["unlocked"], false);

        drop(conn);
        assert!(syncing.join().unwrap().is_err());
        // The sync finishing does not unlock the vault again.
        assert_eq!(app.with(|v| v.status())["unlocked"], false);
    }

    #[test]
    fn an_edit_made_during_a_sync_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let app = std::sync::Arc::new(App::load(dir.path()));
        app.write(|v| v.create(PW)).unwrap();
        let (syncing, conn) = sync_against_a_hung_server(&app);

        let a = app.clone();
        let saving = std::thread::spawn(move || {
            a.write(|v| {
                let id = v
                    .client()?
                    .upsert(None, None, &note("Mail"))
                    .map_err(core_err)?;
                v.save()?;
                Ok(id)
            })
        });
        // Reading the vault does not wait for the sync either.
        let started = std::time::Instant::now();
        assert_eq!(app.with(|v| v.status())["unlocked"], true);
        assert!(started.elapsed() < Duration::from_secs(2));

        drop(conn);
        assert!(syncing.join().unwrap().is_err());
        let id = saving.join().unwrap().unwrap();
        let mut again = Vault::load(dir.path());
        again.unlock(PW).unwrap();
        assert_eq!(again.client().unwrap().get(&id).unwrap().name, "Mail");
    }

    #[test]
    fn auto_lock_is_enforced_without_the_ui() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.create(PW).unwrap();
        let t0 = std::time::Instant::now();
        v.expire(t0 + AUTO_LOCK + Duration::from_secs(1));
        assert_eq!(v.status()["unlocked"], false, "unlocking starts the clock");

        v.unlock(PW).unwrap();
        let t0 = std::time::Instant::now();
        v.touch(t0 + Duration::from_secs(60));
        v.expire(t0 + AUTO_LOCK);
        assert_eq!(
            v.status()["unlocked"],
            true,
            "activity pushes the deadline back"
        );
        v.expire(t0 + Duration::from_secs(60) + AUTO_LOCK);
        assert_eq!(v.status()["unlocked"], false);

        v.touch(t0 + AUTO_LOCK * 3);
        v.expire(t0 + AUTO_LOCK * 3);
        assert_eq!(v.status()["unlocked"], false, "activity does not unlock");
    }

    #[test]
    fn the_chosen_auto_lock_interval_is_kept_and_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.create(PW).unwrap();
        let minute = Prefs {
            auto_lock_secs: 60,
            lock_on_blur: true,
        };
        v.set_prefs(minute).unwrap();

        let mut v = Vault::load(dir.path());
        assert_eq!(
            v.status()["prefs"],
            json!({"autoLockSecs": 60, "lockOnBlur": true})
        );
        v.unlock(PW).unwrap();
        let t0 = Instant::now();
        v.touch(t0);
        v.expire(t0 + Duration::from_secs(59));
        assert_eq!(v.status()["unlocked"], true);
        v.expire(t0 + Duration::from_secs(60));
        assert_eq!(
            v.status()["unlocked"],
            false,
            "locks after the chosen minute"
        );
    }

    #[test]
    fn only_offered_intervals_are_accepted_or_honoured() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::load(dir.path());
        v.create(PW).unwrap();
        let never = Prefs {
            auto_lock_secs: 0,
            lock_on_blur: false,
        };
        assert!(v.set_prefs(never).is_err());
        v.lock();
        assert_eq!(v.set_prefs(Prefs::default()).unwrap_err(), "locked");

        // A file edited to turn auto-lock off falls back to the default.
        let path = dir.path().join(VAULT_FILE);
        let mut raw: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        raw["prefs"]["autoLockSecs"] = json!(u64::MAX);
        fs::write(&path, raw.to_string()).unwrap();
        let v = Vault::load(dir.path());
        assert_eq!(v.status()["prefs"]["autoLockSecs"], AUTO_LOCK.as_secs());
    }

    #[test]
    fn erase_needs_the_master_password() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::load(dir.path());
        app.write(|v| v.create(PW)).unwrap();
        assert_eq!(app.erase("not the password!").unwrap_err(), WRONG_PASSWORD);
        assert!(dir.path().join(VAULT_FILE).exists());
        assert_eq!(app.with(|v| v.status())["setUp"], true);

        app.erase(PW).unwrap();
        assert!(files(dir.path()).is_empty());
        assert_eq!(app.with(|v| v.status())["setUp"], false);
    }

    #[test]
    fn plaintext_export_needs_the_master_password_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let downloads = tempfile::tempdir().unwrap();
        let app = App::load(dir.path());
        app.write(|v| v.create(PW)).unwrap();
        app.write(|v| {
            v.client()?
                .upsert(None, None, &note("Bank"))
                .map_err(core_err)?;
            v.save()
        })
        .unwrap();
        let err = app.export("bitwarden", "not the password!", downloads.path());
        assert_eq!(err.unwrap_err(), WRONG_PASSWORD);
        assert!(files(downloads.path()).is_empty());

        let plain = app.export("bitwarden", PW, downloads.path()).unwrap();
        assert!(fs::read_to_string(&plain).unwrap().contains("Bank"));
        let backup = app.export("backup", "a long backup password", downloads.path());
        #[cfg(unix)]
        for path in [plain, backup.unwrap()] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
