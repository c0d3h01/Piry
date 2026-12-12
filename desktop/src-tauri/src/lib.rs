//! Tauri commands. The webview never sees keys, tokens or the network: it calls these
//! commands, and plaintext only crosses for the item being viewed or edited.
//!
//! Every command goes through [`App`], which locks the vault first if the auto-lock
//! deadline has passed. Commands that may wait (Argon2id, the network, or a change
//! queued behind a sync) are `async` so they run off the main thread.

mod vault;

use std::time::{Duration, Instant};

use piry_core::item::Item;
use serde_json::{json, Value};
use tauri::{Manager, State};
use vault::{App, Res};

#[tauri::command]
fn status(s: State<App>) -> Value {
    s.with(|v| v.status())
}

/// User activity in the window: pushes the auto-lock deadline back.
#[tauri::command]
fn touch(s: State<App>) {
    s.with(|v| v.touch(Instant::now()))
}

#[tauri::command(async)]
fn create(s: State<App>, password: String) -> Res<String> {
    s.write(|v| v.create(&password))
}

#[tauri::command(async)]
fn unlock(s: State<App>, password: String) -> Res<()> {
    s.with(|v| v.unlock(&password))
}

#[tauri::command(async)]
fn recover(s: State<App>, recovery_key: String, new_password: String) -> Res<()> {
    s.write(|v| v.recover(&recovery_key, &new_password))
}

#[tauri::command(async)]
fn enable_sync_new(s: State<App>, server: String, email: String, password: String) -> Res<String> {
    s.enable_sync_new(&server, &email, &password)
}

#[tauri::command(async)]
fn enable_sync_existing(
    s: State<App>,
    server: String,
    email: String,
    password: String,
) -> Res<usize> {
    s.enable_sync_existing(&server, &email, &password)
}

#[tauri::command(async)]
fn disable_sync(s: State<App>) -> Res<()> {
    s.disable_sync()
}

#[tauri::command]
fn lock(s: State<App>) {
    s.with(|v| v.lock())
}

#[tauri::command(async)]
fn erase(s: State<App>) -> Res<()> {
    s.erase()
}

#[tauri::command(async)]
fn sync(s: State<App>) -> Res<Vec<String>> {
    s.sync()
}

#[tauri::command]
fn list(s: State<App>) -> Res<Value> {
    s.with(|v| Ok(json!(v.client()?.summaries().0)))
}

#[tauri::command]
fn get(s: State<App>, id: String) -> Res<Item> {
    s.with(|v| v.client()?.get(&id).map_err(|e| e.to_string()))
}

#[tauri::command(async)]
fn save(s: State<App>, id: Option<String>, item: Item) -> Res<String> {
    s.write(|v| {
        let id = v
            .client()?
            .upsert(id.as_deref(), None, &item)
            .map_err(|e| e.to_string())?;
        v.save()?;
        Ok(id)
    })
}

#[tauri::command(async)]
fn delete(s: State<App>, id: String) -> Res<()> {
    s.write(|v| {
        v.client()?.delete(&id).map_err(|e| e.to_string())?;
        v.save()
    })
}

#[tauri::command(async)]
fn import_items(s: State<App>, format: String, data: String) -> Res<usize> {
    s.write(|v| {
        let n = v
            .client()?
            .import(&format, &data)
            .map_err(|e| e.to_string())?;
        v.save()?;
        Ok(n)
    })
}

#[tauri::command(async)]
fn restore_backup(s: State<App>, data: String, password: String) -> Res<usize> {
    s.write(|v| {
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
    s: State<App>,
    kind: String,
    password: Option<String>,
) -> Res<String> {
    let c = s.with(|v| v.client_copy())?;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (name, data) = match kind.as_str() {
        "backup" => (
            format!("piry-backup-{secs}.json"),
            c.create_backup(password.as_deref().unwrap_or(""))
                .map_err(|e| e.to_string())?,
        ),
        "bitwarden" => (
            format!("piry-export-PLAINTEXT-{secs}.json"),
            c.export_bitwarden(),
        ),
        _ => return Err("unknown export kind".to_string()),
    };
    let dir = app
        .path()
        .download_dir()
        .map_err(|_| "no Downloads folder".to_string())?;
    let path = dir.join(name);
    std::fs::write(&path, data).map_err(|_| "cannot write file".to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command(async)]
fn upload_backup(s: State<App>, password: String) -> Res<String> {
    s.upload_backup(&password)
}

#[tauri::command]
fn totp(s: State<App>, uri: String) -> Res<Value> {
    s.with(|v| v.client().map(|_| ()))?;
    let t = piry_core::totp::Totp::parse(&uri).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(json!({"code": t.code_at(now), "remaining": t.remaining(now)}))
}

#[tauri::command]
fn generate(s: State<App>, length: usize, symbols: bool) -> String {
    s.expire();
    piry_core::generator::generate_password(length, symbols)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            app.manage(App::load(&dir));
            // Lock on time even when no command arrives, for example while the
            // webview's timers are paused.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                handle.state::<App>().expire();
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            touch,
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
