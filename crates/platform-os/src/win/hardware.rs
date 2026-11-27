//! Camera / microphone monitor (CapabilityAccessManager consent store) and USB guard
//! (`WM_DEVICECHANGE` on a hidden window registered for every device interface class).

use std::collections::HashSet;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use windows::core::{w, GUID, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostThreadMessageW, RegisterClassW,
    RegisterDeviceNotificationW, TranslateMessage, DBT_DEVICEARRIVAL, DBT_DEVTYP_DEVICEINTERFACE,
    DEVICE_NOTIFY_ALL_INTERFACE_CLASSES, DEVICE_NOTIFY_WINDOW_HANDLE, DEV_BROADCAST_DEVICEINTERFACE_W,
    DEV_BROADCAST_HDR, MSG, REGISTER_NOTIFICATION_FLAGS, WINDOW_EX_STYLE, WM_DEVICECHANGE, WM_QUIT, WNDCLASSW,
    WS_OVERLAPPED,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
use winreg::RegKey;

use crate::{HardwareEvent, HardwareGuard, MediaAccess, MediaKind, Result};

const GUID_DEVINTERFACE_KEYBOARD: GUID = GUID::from_u128(0x884b96c3_56ef_11d1_bc8c_00a0c91e6bf6);
const GUID_DEVINTERFACE_USB_DEVICE: GUID = GUID::from_u128(0xa5dcbf10_6530_11d2_901f_00c04fb951ed);
const CONSENT_STORE: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

static DEVICE_SINK: Mutex<Option<SyncSender<HardwareEvent>>> = Mutex::new(None);
static KNOWN_DRIVES: AtomicU32 = AtomicU32::new(0);

pub struct Hardware {
    approved: Vec<String>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    message_thread: Arc<AtomicU32>,
}

impl Hardware {
    pub fn new(approved: Vec<String>) -> Self {
        Self {
            approved,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            message_thread: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl HardwareGuard for Hardware {
    fn start(&mut self, sink: SyncSender<HardwareEvent>) -> Result<()> {
        HardwareGuard::stop(self);
        self.stop = Arc::new(AtomicBool::new(false));

        let approved = self.approved.clone();
        let stop = self.stop.clone();
        let media_sink = sink.clone();
        self.threads.push(std::thread::spawn(move || {
            let mut active: HashSet<(MediaKind, String)> = HashSet::new();
            while !stop.load(Ordering::Relaxed) {
                let users = consent_store_users(&approved);
                let now: HashSet<(MediaKind, String)> = users.iter().map(|u| (u.kind, u.process.clone())).collect();
                for user in users {
                    if !user.approved && !active.contains(&(user.kind, user.process.clone())) {
                        let _ = media_sink.try_send(HardwareEvent::MediaAccess(user));
                    }
                }
                active = now;
                std::thread::sleep(Duration::from_secs(2));
            }
        }));

        if let Ok(mut slot) = DEVICE_SINK.lock() {
            *slot = Some(sink);
        }
        // SAFETY: no preconditions.
        KNOWN_DRIVES.store(unsafe { GetLogicalDrives() }, Ordering::SeqCst);
        let thread_id = self.message_thread.clone();
        self.threads.push(std::thread::spawn(move || {
            if let Err(e) = device_message_loop(&thread_id) {
                tracing::warn!("USB guard unavailable: {e}");
            }
        }));
        Ok(())
    }

    fn media_users(&self) -> Result<Vec<MediaAccess>> {
        Ok(consent_store_users(&self.approved))
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let tid = self.message_thread.swap(0, Ordering::SeqCst);
        if tid != 0 {
            // SAFETY: posting WM_QUIT to a thread we created.
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        if let Ok(mut slot) = DEVICE_SINK.lock() {
            *slot = None;
        }
    }
}

impl Drop for Hardware {
    fn drop(&mut self) {
        HardwareGuard::stop(self);
    }
}

/// Apps with `LastUsedTimeStop == 0` are using the device right now.
fn consent_store_users(approved: &[String]) -> Vec<MediaAccess> {
    let mut out = Vec::new();
    let mut roots: Vec<(RegKey, String)> = vec![(RegKey::predef(HKEY_LOCAL_MACHINE), CONSENT_STORE.to_string())];
    let hku = RegKey::predef(HKEY_USERS);
    for sid in hku.enum_keys().flatten().filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes")) {
        roots.push((RegKey::predef(HKEY_USERS), format!(r"{sid}\{CONSENT_STORE}")));
    }
    for (root, base) in roots {
        for (capability, kind) in [("webcam", MediaKind::Camera), ("microphone", MediaKind::Microphone)] {
            let Ok(cap) = root.open_subkey(format!(r"{base}\{capability}")) else { continue };
            let mut candidates: Vec<(String, RegKey)> = Vec::new();
            if let Ok(non_packaged) = cap.open_subkey("NonPackaged") {
                for name in non_packaged.enum_keys().flatten() {
                    if let Ok(k) = non_packaged.open_subkey(&name) {
                        candidates.push((name.replace('#', "\\"), k));
                    }
                }
            }
            for name in cap.enum_keys().flatten().filter(|n| n != "NonPackaged") {
                if let Ok(k) = cap.open_subkey(&name) {
                    candidates.push((name, k));
                }
            }
            for (app, key) in candidates {
                let start: u64 = key.get_value("LastUsedTimeStart").unwrap_or(0);
                let stop: u64 = key.get_value("LastUsedTimeStop").unwrap_or(1);
                if start != 0 && stop == 0 {
                    let is_approved = approved.iter().any(|a| a.eq_ignore_ascii_case(&app));
                    out.push(MediaAccess {
                        device: capability.into(),
                        kind,
                        pid: None,
                        process: app,
                        approved: is_approved,
                    });
                }
            }
        }
    }
    out
}

fn emit(event: HardwareEvent) {
    if let Ok(slot) = DEVICE_SINK.lock() {
        if let Some(sink) = slot.as_ref() {
            let _ = sink.try_send(event);
        }
    }
}

fn check_new_drives() {
    std::thread::spawn(|| {
        // Drive letters are assigned shortly after the interface arrives.
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(500));
            // SAFETY: no preconditions.
            let now = unsafe { GetLogicalDrives() };
            let before = KNOWN_DRIVES.swap(now, Ordering::SeqCst);
            let added = now & !before;
            if added != 0 {
                for bit in 0..26u32 {
                    if added & (1 << bit) != 0 {
                        let letter = char::from(b'A' + bit as u8);
                        emit(HardwareEvent::StorageMounted {
                            device: format!("{letter}:"),
                            mount_point: PathBuf::from(format!("{letter}:\\")),
                        });
                    }
                }
                return;
            }
        }
    });
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_DEVICECHANGE && wparam.0 as u32 == DBT_DEVICEARRIVAL && lparam.0 != 0 {
        // SAFETY: for DBT_DEVICEARRIVAL, lparam points to a DEV_BROADCAST_HDR-prefixed structure.
        let header = unsafe { &*(lparam.0 as *const DEV_BROADCAST_HDR) };
        if header.dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE {
            let iface = lparam.0 as *const DEV_BROADCAST_DEVICEINTERFACE_W;
            // SAFETY: the structure is followed by a NUL-terminated UTF-16 device path.
            let (class, name) = unsafe {
                let class = (*iface).dbcc_classguid;
                let name_ptr = std::ptr::addr_of!((*iface).dbcc_name) as *const u16;
                let mut len = 0usize;
                while *name_ptr.add(len) != 0 && len < 1024 {
                    len += 1;
                }
                (class, String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr, len)))
            };
            if class == GUID_DEVINTERFACE_KEYBOARD {
                emit(HardwareEvent::KeyboardAttached { device: name });
            } else if class == GUID_DEVINTERFACE_USB_DEVICE {
                emit(HardwareEvent::UsbDevice { device: name, action: "add".into() });
            }
        }
        check_new_drives();
    }
    // SAFETY: default processing for every message.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn device_message_loop(thread_id: &AtomicU32) -> windows::core::Result<()> {
    // SAFETY: standard Win32 window/message-loop setup on a dedicated thread.
    unsafe {
        thread_id.store(GetCurrentThreadId(), Ordering::SeqCst);
        let instance = GetModuleHandleW(PCWSTR::null())?;
        let class_name = w!("SentryCoreDeviceWatcher");
        let class = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&class);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            w!("SentryCore"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance.into()),
            None,
        )?;
        let filter = DEV_BROADCAST_DEVICEINTERFACE_W {
            dbcc_size: std::mem::size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32,
            dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE.0,
            ..Default::default()
        };
        let flags = REGISTER_NOTIFICATION_FLAGS(DEVICE_NOTIFY_WINDOW_HANDLE.0 | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES.0);
        RegisterDeviceNotificationW(HANDLE(hwnd.0), &filter as *const _ as *const c_void, flags)?;

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
