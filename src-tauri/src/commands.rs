use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::Serialize;
use shared_ipc::{Request, Response};
use tauri::{AppHandle, Manager};
use user_tools::cleaner::{self, CleanReport, Target};
use user_tools::generator::{self, GeneratorOptions};
use user_tools::shred::{self, ShredReport};
use user_tools::vault::{Entry, EntrySummary, TotpCode, Vault};
use zeroize::Zeroizing;

use crate::AppState;

const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);

type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Forwards a request to the privileged protection service over local IPC.
#[tauri::command]
pub async fn daemon(request: Request) -> CmdResult<Response> {
    shared_ipc::client::call(&request).await.map_err(err)
}

async fn blocking<T, F>(app: AppHandle, f: F) -> CmdResult<T>
where
    T: Send + 'static,
    F: FnOnce(&AppHandle) -> CmdResult<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || f(&app)).await.map_err(err)?
}

fn with_vault<T>(app: &AppHandle, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
    let state = app.state::<AppState>();
    let mut slot = state.vault.lock().map_err(|_| "vault state unavailable".to_string())?;
    if slot.is_none() {
        let dir = app.path().app_data_dir().map_err(err)?;
        *slot = Some(Vault::open(&dir.join("vault.db")).map_err(err)?);
    }
    if let Ok(mut t) = state.vault_touched.lock() {
        *t = Instant::now();
    }
    match slot.as_mut() {
        Some(v) => f(v),
        None => Err("vault unavailable".into()),
    }
}

pub fn lock_vault(app: &AppHandle) {
    if let Ok(mut slot) = app.state::<AppState>().vault.lock() {
        if let Some(v) = slot.as_mut() {
            v.lock();
        }
    }
}

#[derive(Serialize)]
pub struct VaultStatus {
    initialized: bool,
    unlocked: bool,
}

#[tauri::command]
pub async fn vault_status(app: AppHandle) -> CmdResult<VaultStatus> {
    blocking(app, |app| {
        with_vault(app, |v| {
            Ok(VaultStatus { initialized: v.is_initialized().map_err(err)?, unlocked: v.is_unlocked() })
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_create(app: AppHandle, master: String) -> CmdResult<()> {
    let master = Zeroizing::new(master);
    blocking(app, move |app| with_vault(app, |v| v.initialize(&master).map_err(err))).await
}

#[tauri::command]
pub async fn vault_unlock(app: AppHandle, master: String) -> CmdResult<()> {
    let master = Zeroizing::new(master);
    blocking(app, move |app| with_vault(app, |v| v.unlock(&master).map_err(err))).await
}

#[tauri::command]
pub async fn vault_lock(app: AppHandle) -> CmdResult<()> {
    lock_vault(&app);
    Ok(())
}

#[tauri::command]
pub async fn vault_list(app: AppHandle) -> CmdResult<Vec<EntrySummary>> {
    blocking(app, |app| with_vault(app, |v| v.list().map_err(err))).await
}

#[tauri::command]
pub async fn vault_get(app: AppHandle, id: String) -> CmdResult<Entry> {
    blocking(app, move |app| with_vault(app, |v| v.get(&id).map_err(err))).await
}

#[tauri::command]
pub async fn vault_save(app: AppHandle, entry: Entry) -> CmdResult<String> {
    blocking(app, move |app| with_vault(app, |v| v.upsert(entry).map_err(err))).await
}

#[tauri::command]
pub async fn vault_delete(app: AppHandle, id: String) -> CmdResult<()> {
    blocking(app, move |app| with_vault(app, |v| v.delete(&id).map_err(err))).await
}

#[tauri::command]
pub async fn vault_totp(app: AppHandle, id: String) -> CmdResult<TotpCode> {
    blocking(app, move |app| with_vault(app, |v| v.totp(&id).map_err(err))).await
}

#[tauri::command]
pub async fn vault_change_master(app: AppHandle, old: String, new: String) -> CmdResult<()> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    blocking(app, move |app| with_vault(app, |v| v.change_master(&old, &new).map_err(err))).await
}

/// Copies a secret to the clipboard and wipes it after 30 seconds if it is still there.
#[tauri::command]
pub async fn vault_copy(app: AppHandle, id: String, field: String) -> CmdResult<()> {
    blocking(app, move |app| {
        let secret = with_vault(app, |v| {
            let value = match field.as_str() {
                "password" => v.get(&id).map_err(err)?.password,
                "username" => v.get(&id).map_err(err)?.username,
                "totp" => v.totp(&id).map_err(err)?.code,
                _ => return Err("unknown field".into()),
            };
            Ok(Zeroizing::new(value))
        })?;
        copy_with_expiry(app, &secret, CLIPBOARD_CLEAR)
    })
    .await
}

pub fn copy_with_expiry(app: &AppHandle, text: &str, ttl: Duration) -> CmdResult<()> {
    let state = app.state::<AppState>();
    {
        let mut slot = state.clipboard.lock().map_err(|_| "clipboard unavailable".to_string())?;
        let cb = slot.as_mut().ok_or("clipboard unavailable")?;
        cb.set_text(text.to_string()).map_err(err)?;
    }
    let app = app.clone();
    let expected = Zeroizing::new(text.to_string());
    std::thread::spawn(move || {
        std::thread::sleep(ttl);
        crate::clipboard::clear_if_unchanged(&app, &expected);
    });
    Ok(())
}

#[tauri::command]
pub fn generate_password(options: GeneratorOptions) -> String {
    generator::generate(&options)
}

#[tauri::command]
pub async fn shred_paths(app: AppHandle, paths: Vec<String>, passes: u32) -> CmdResult<ShredReport> {
    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    blocking(app, move |_| Ok(shred::shred_paths(&paths, passes))).await
}

#[tauri::command]
pub fn user_cleaner_targets() -> Vec<Target> {
    cleaner::TARGETS.to_vec()
}

#[tauri::command]
pub async fn user_clean(app: AppHandle, targets: Vec<String>) -> CmdResult<CleanReport> {
    blocking(app, move |_| Ok(cleaner::clean(&targets))).await
}

#[tauri::command]
pub fn clipboard_auto_clear(app: AppHandle, enabled: bool) {
    app.state::<AppState>().auto_clear.store(enabled, Ordering::Relaxed);
}
