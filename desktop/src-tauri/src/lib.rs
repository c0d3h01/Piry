//! Tauri commands. The webview never sees keys, tokens or the network: it calls these
//! commands, and plaintext only crosses for the item being viewed or edited.

mod vault;

use std::sync::Mutex;

use pity_core::item::Item;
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
fn register(s: State<AppState>, server: String, email: String, password: String) -> Res<String> {
    with(&s, |v| v.register(&server, &email, &password))
}

#[tauri::command(async)]
fn login(s: State<AppState>, server: String, email: String, password: String) -> Res<()> {
    with(&s, |v| v.login(&server, &email, &password))
}

#[tauri::command(async)]
fn unlock(s: State<AppState>, password: String) -> Res<()> {
    with(&s, |v| v.unlock(&password))
}

#[tauri::command]
fn lock(s: State<AppState>) {
    s.0.lock().unwrap_or_else(|e| e.into_inner()).lock()
}

#[tauri::command(async)]
fn logout(s: State<AppState>) {
    s.0.lock().unwrap_or_else(|e| e.into_inner()).logout()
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

#[tauri::command]
fn totp(uri: String) -> Res<Value> {
    let t = pity_core::totp::Totp::parse(&uri).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(json!({"code": t.code_at(now), "remaining": t.remaining(now)}))
}

#[tauri::command]
fn generate(length: usize, symbols: bool) -> String {
    pity_core::generator::generate_password(length, symbols)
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
            status, register, login, unlock, lock, logout, sync, list, get, save, delete, totp,
            generate
        ])
        .run(tauri::generate_context!())
        .expect("error while running Pity");
}
