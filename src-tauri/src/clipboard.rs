//! Clipboard hijack guard running in the user's session.
//!
//! Windows: a message-only window registered with `AddClipboardFormatListener` wakes the
//! guard on every change. Linux (X11 / Wayland data-control): the clipboard is sampled
//! twice a second, which costs effectively nothing.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use user_tools::clipboard::{Action, ClipboardAlert, ClipboardGuard};

use crate::AppState;

#[derive(Clone, Serialize)]
struct AlertPayload {
    wallet: String,
    original: String,
    replacement: String,
}

fn read_text(app: &AppHandle) -> Option<String> {
    let state = app.state::<AppState>();
    let mut slot = state.clipboard.lock().ok()?;
    slot.as_mut()?.get_text().ok()
}

pub fn clear_if_unchanged(app: &AppHandle, expected: &str) {
    let state = app.state::<AppState>();
    let Ok(mut slot) = state.clipboard.lock() else { return };
    if let Some(cb) = slot.as_mut() {
        if cb.get_text().ok().as_deref() == Some(expected) {
            let _ = cb.clear();
        }
    }
}

fn handle_change(app: &AppHandle, guard: &mut ClipboardGuard) {
    let Some(text) = read_text(app) else { return };
    guard.set_auto_clear(app.state::<AppState>().auto_clear.load(Ordering::Relaxed));
    match guard.observe(&text, Instant::now()) {
        Action::Alert(ClipboardAlert::AddressSwapped { wallet, original, replacement }) => {
            // Put the address the user actually copied back, then raise the alarm.
            if let Ok(mut slot) = app.state::<AppState>().clipboard.lock() {
                if let Some(cb) = slot.as_mut() {
                    let _ = cb.set_text(original.clone());
                }
            }
            let _ =
                app.emit("clipboard-alert", AlertPayload { wallet: wallet.label().to_string(), original, replacement });
            crate::show_main(app);
        }
        Action::ScheduleClear(at) => {
            let app = app.clone();
            let wait = at.saturating_duration_since(Instant::now());
            std::thread::spawn(move || {
                std::thread::sleep(wait);
                clear_if_unchanged(&app, &text);
            });
        }
        Action::None => {}
    }
}

#[cfg(not(windows))]
pub fn spawn_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let mut guard = ClipboardGuard::new(true);
        let mut last: Option<String> = None;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let current = read_text(&app);
            if current.is_some() && current != last {
                handle_change(&app, &mut guard);
                last = current;
            }
        }
    });
}

#[cfg(windows)]
pub fn spawn_watcher(app: AppHandle) {
    use std::sync::OnceLock;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::DataExchange::AddClipboardFormatListener;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, HWND_MESSAGE, MSG,
        WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLIPBOARDUPDATE, WNDCLASSW,
    };

    static NOTIFY: OnceLock<std::sync::mpsc::SyncSender<()>> = OnceLock::new();

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_CLIPBOARDUPDATE {
            if let Some(tx) = NOTIFY.get() {
                let _ = tx.try_send(());
            }
            return LRESULT(0);
        }
        // SAFETY: default handling for all other messages.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(16);
    if NOTIFY.set(tx).is_err() {
        return;
    }

    std::thread::spawn(move || {
        let mut guard = ClipboardGuard::new(true);
        // Coalesce bursts of notifications (apps often publish several formats).
        while rx.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(60));
            while rx.try_recv().is_ok() {}
            handle_change(&app, &mut guard);
        }
    });

    std::thread::spawn(|| {
        // SAFETY: standard message-only window setup on a dedicated thread.
        unsafe {
            let Ok(instance) = GetModuleHandleW(PCWSTR::null()) else { return };
            let class_name = w!("SentryCoreClipboardGuard");
            let class = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: instance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };
            RegisterClassW(&class);
            let Ok(hwnd) = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!(""),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(instance.into()),
                None,
            ) else {
                return;
            };
            if AddClipboardFormatListener(hwnd).is_err() {
                return;
            }
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                DispatchMessageW(&msg);
            }
        }
    });
}
