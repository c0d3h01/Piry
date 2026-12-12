//! Tauri commands. The webview never sees keys, tokens or the network: it calls these
//! commands, and plaintext only crosses for the item being viewed or edited.

mod vault;

use std::sync::Mutex;

use piry_core::item::Item;
use serde_json::{json, Value};
use tauri::{Manager, State};
use vault::{Res, Vault};

struct AppState(Mutex<Vault>);

fn with<T>(s: &State<AppState>, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
    let mut v = s.0.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut v)
}

#[tauri::command]
fn status(s: State<AppState>) -> Value {
    s.0.lock().unwrap_or_else(|e| e.into_inner()).status()
}

// Argon2id and network calls block, so these run off the main thread.
#[tauri::command(async)]
fn create(s: State<AppState>, password: String) -> Res<String> {
    with(&s, |v| v.create(&password))
}

#[tauri::command(async)]
fn unlock(s: State<AppState>, password: String) -> Res<()> {
    with(&s, |v| v.unlock(&password))
}

#[tauri::command(async)]
fn recover(s: State<AppState>, recovery_key: String, new_password: String) -> Res<()> {
    with(&s, |v| v.recover(&recovery_key, &new_password))
}

#[tauri::command(async)]
fn enable_sync_new(
    s: State<AppState>,
    server: String,
    email: String,
    password: String,
) -> Res<String> {
    with(&s, |v| v.enable_sync_new(&server, &email, &password))
}

#[tauri::command(async)]
fn enable_sync_existing(
    s: State<AppState>,
    server: String,
    email: String,
    password: String,
) -> Res<usize> {
    with(&s, |v| v.enable_sync_existing(&server, &email, &password))
}

#[tauri::command(async)]
fn disable_sync(s: State<AppState>) -> Res<()> {
    with(&s, |v| v.disable_sync())
}

#[tauri::command]
fn lock(s: State<AppState>) {
    s.0.lock().unwrap_or_else(|e| e.into_inner()).lock()
}

#[tauri::command(async)]
fn erase(s: State<AppState>) {
    s.0.lock().unwrap_or_else(|e| e.into_inner()).erase()
}

#[tauri::command(async)]
fn sync(s: State<AppState>) -> Res<Vec<String>> {
    with(&s, |v| v.sync())
}

#[tauri::command]
fn list(s: State<AppState>) -> Res<Value> {
    with(&s, |v| Ok(json!(v.client()?.summaries().0)))
}

#[tauri::command]
fn get(s: State<AppState>, id: String) -> Res<Item> {
    with(&s, |v| v.client()?.get(&id).map_err(|e| e.to_string()))
}

#[tauri::command]
fn save(s: State<AppState>, id: Option<String>, item: Item) -> Res<String> {
    with(&s, |v| {
        let id = v
            .client()?
            .upsert(id.as_deref(), None, &item)
            .map_err(|e| e.to_string())?;
        v.save()?;
        Ok(id)
    })
}

#[tauri::command]
fn delete(s: State<AppState>, id: String) -> Res<()> {
    with(&s, |v| {
        v.client()?.delete(&id).map_err(|e| e.to_string())?;
        v.save()
    })
}

#[tauri::command(async)]
fn import_items(s: State<AppState>, format: String, data: String) -> Res<usize> {
    with(&s, |v| {
        let n = v
            .client()?
            .import(&format, &data)
            .map_err(|e| e.to_string())?;
        v.save()?;
        Ok(n)
    })
}

#[tauri::command(async)]
fn restore_backup(s: State<AppState>, data: String, password: String) -> Res<usize> {
    with(&s, |v| {
        let n = v
            .client()?
            .restore_backup(&data, &password)
            .map_err(|e| e.to_string())?;
        v.save()?;
        Ok(n)
    })
}

/// Write an export to the Downloads folder (no fs plugin is exposed to the webview).
/// `kind` picks the content: "backup" (encrypted, needs `password`) or "bitwarden" (plaintext).
#[tauri::command(async)]
fn export_to_downloads(
    app: tauri::AppHandle,
    s: State<AppState>,
    kind: String,
    password: Option<String>,
) -> Res<String> {
    let (name, data) = with(&s, |v| {
        let c = v.client()?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match kind.as_str() {
            "backup" => Ok((
                format!("piry-backup-{secs}.json"),
                c.create_backup(password.as_deref().unwrap_or(""))
                    .map_err(|e| e.to_string())?,
            )),
            "bitwarden" => Ok((
                format!("piry-export-PLAINTEXT-{secs}.json"),
                c.export_bitwarden(),
            )),
            _ => Err("unknown export kind".to_string()),
        }
    })?;
    let dir = app
        .path()
        .download_dir()
        .map_err(|_| "no Downloads folder".to_string())?;
    let path = dir.join(name);
    std::fs::write(&path, data).map_err(|_| "cannot write file".to_string())?;
    Ok(path.display().to_string())
}

/// Encrypt a backup and store it in R2 through the API.
#[tauri::command(async)]
fn upload_backup(s: State<AppState>, password: String) -> Res<String> {
    with(&s, |v| v.upload_backup(&password))
}

#[tauri::command]
fn totp(uri: String) -> Res<Value> {
    let t = piry_core::totp::Totp::parse(&uri).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(json!({"code": t.code_at(now), "remaining": t.remaining(now)}))
}

#[tauri::command]
fn generate(length: usize, symbols: bool) -> String {
    piry_core::generator::generate_password(length, symbols)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            app.manage(AppState(Mutex::new(Vault::load(&dir))));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            create,
            unlock,
            recover,
            enable_sync_new,
            enable_sync_existing,
            disable_sync,
            lock,
            erase,
            sync,
            list,
            get,
            save,
            delete,
            totp,
            generate,
            import_items,
            restore_backup,
            upload_backup,
            export_to_downloads
        ])
        .run(tauri::generate_context!())
        .expect("error while running Piry");
}
