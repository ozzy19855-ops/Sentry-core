pub mod audit;
pub mod cleaner;

use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::{Arc, Weak};

use platform_os::{HardwareEvent, HardwareGuard};
use shared_ipc::{EventCategory, MediaKind, Severity};

use crate::engine::Engine;
use crate::events::NewEvent;

/// Starts the camera / microphone / USB monitors and routes their events into the journal.
pub fn start_hardware(engine: &Arc<Engine>) -> anyhow::Result<Box<dyn HardwareGuard>> {
    let cfg = engine.config.get();
    let (tx, rx) = mpsc::sync_channel::<HardwareEvent>(256);
    let mut guard = platform_os::new_hardware_guard(cfg.approved_media_apps.clone());
    guard.start(tx)?;
    let weak: Weak<Engine> = Arc::downgrade(engine);
    std::thread::Builder::new().name("hardware-events".into()).spawn(move || {
        while let Ok(ev) = rx.recv() {
            let Some(engine) = weak.upgrade() else { return };
            handle(&engine, ev);
        }
    })?;
    Ok(guard)
}

fn handle(engine: &Arc<Engine>, ev: HardwareEvent) {
    match ev {
        HardwareEvent::MediaAccess(access) => {
            let what = match access.kind {
                MediaKind::Camera => "Camera",
                MediaKind::Microphone => "Microphone",
            };
            engine.events.push(NewEvent {
                severity: Severity::Warning,
                category: EventCategory::Hardware,
                title: &format!("{what} accessed by an unapproved app"),
                detail: format!("{} opened {}", access.process, access.device),
                path: None,
                pid: access.pid,
                action: Some("alerted".into()),
            });
        }
        HardwareEvent::KeyboardAttached { device } => {
            engine.events.push(NewEvent {
                severity: Severity::Warning,
                category: EventCategory::Usb,
                title: "New keyboard device attached",
                detail: format!(
                    "{device} enumerated as a keyboard. If you did not just plug in a keyboard, unplug it: BadUSB devices type commands."
                ),
                path: None,
                pid: None,
                action: Some("alerted".into()),
            });
        }
        HardwareEvent::UsbDevice { device, action } => {
            engine.events.info(EventCategory::Usb, "USB device", format!("{action}: {device}"));
        }
        HardwareEvent::StorageMounted { device, mount_point } => {
            engine.events.info(
                EventCategory::Usb,
                "Removable storage mounted",
                format!("{device} at {}", mount_point.display()),
            );
            if !engine.config.get().usb_autoscan {
                return;
            }
            let engine = engine.clone();
            std::thread::spawn(move || {
                let cancel = AtomicBool::new(false);
                let exclusions = engine.exclusions();
                let report = engine.scanner().scan_tree(&mount_point, &exclusions, &cancel);
                for d in &report.detections {
                    if let Some(verdict) = crate::engine::verdict_from_detection(d) {
                        engine.respond_to_detection(std::path::Path::new(&d.path), &verdict, "USB auto-scan", None);
                    }
                }
                engine.events.info(
                    EventCategory::Usb,
                    "USB scan complete",
                    format!(
                        "{}: {} files, {} detections",
                        mount_point.display(),
                        report.files_scanned,
                        report.detections.len()
                    ),
                );
            });
        }
    }
}
