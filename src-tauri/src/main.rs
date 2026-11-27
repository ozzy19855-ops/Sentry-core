#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod commands;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};
use user_tools::vault::Vault;

const VAULT_IDLE_LOCK: Duration = Duration::from_secs(5 * 60);

pub struct AppState {
    pub vault: Mutex<Option<Vault>>,
    pub vault_touched: Mutex<Instant>,
    pub clipboard: Mutex<Option<arboard::Clipboard>>,
    pub auto_clear: std::sync::atomic::AtomicBool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            vault: Mutex::new(None),
            vault_touched: Mutex::new(Instant::now()),
            clipboard: Mutex::new(arboard::Clipboard::new().ok()),
            auto_clear: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open SentryCore", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock vault", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit (protection keeps running)", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &lock, &sep, &quit])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("SentryCore")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main(app),
            "lock" => commands::lock_vault(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// Locks the vault after a period without vault activity.
fn spawn_vault_idle_lock(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(15));
        let state = app.state::<AppState>();
        let idle = state.vault_touched.lock().map(|t| t.elapsed() > VAULT_IDLE_LOCK).unwrap_or(false);
        if idle {
            commands::lock_vault(&app);
        }
    });
}

fn main() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .setup(|app| {
            build_tray(app)?;
            clipboard::spawn_watcher(app.handle().clone());
            spawn_vault_idle_lock(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window only hides it; the protection service is independent and
            // the session helpers (clipboard guard, vault auto-lock) keep running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::daemon,
            commands::vault_status,
            commands::vault_create,
            commands::vault_unlock,
            commands::vault_lock,
            commands::vault_list,
            commands::vault_get,
            commands::vault_save,
            commands::vault_delete,
            commands::vault_totp,
            commands::vault_copy,
            commands::vault_change_master,
            commands::generate_password,
            commands::shred_paths,
            commands::user_cleaner_targets,
            commands::user_clean,
            commands::clipboard_auto_clear,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("SentryCore failed to start: {e}");
        std::process::exit(1);
    }
}
