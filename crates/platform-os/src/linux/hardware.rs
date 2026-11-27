//! Camera / microphone access monitoring and USB guard for Linux.
//!
//! * `inotify` `IN_OPEN` on `/dev/video*` and `/dev/snd/pcm*c` wakes the monitor, which then
//!   resolves the holders by walking `/proc/*/fd` (zero cost while devices are idle).
//! * Kernel uevents (`NETLINK_KOBJECT_UEVENT`) report USB storage and HID keyboards without
//!   depending on libudev.

use std::collections::HashSet;
use std::fs;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};

use super::{proc_pids, process_exe, process_name};
use crate::{HardwareEvent, HardwareGuard, MediaAccess, MediaKind, PlatformError, Result};

pub struct Hardware {
    approved: Vec<String>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Hardware {
    pub fn new(approved: Vec<String>) -> Self {
        Self { approved, stop: Arc::new(AtomicBool::new(false)), threads: Vec::new() }
    }
}

impl HardwareGuard for Hardware {
    fn start(&mut self, sink: SyncSender<HardwareEvent>) -> Result<()> {
        self.stop();
        self.stop = Arc::new(AtomicBool::new(false));

        let ino = Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK)
            .map_err(|e| PlatformError::Os(format!("inotify_init1: {e}")))?;
        let mut watched = 0;
        for dev in media_devices() {
            if ino.add_watch(dev.0.as_path(), AddWatchFlags::IN_OPEN | AddWatchFlags::IN_CLOSE).is_ok() {
                watched += 1;
            }
        }
        // New devices (hot-plugged webcams) appear in /dev; re-scan on creation.
        let _ = ino.add_watch("/dev", AddWatchFlags::IN_CREATE);
        let _ = ino.add_watch("/dev/snd", AddWatchFlags::IN_CREATE);
        tracing::info!(devices = watched, "media access monitor armed");

        let approved = self.approved.clone();
        let stop = self.stop.clone();
        let media_sink = sink.clone();
        self.threads.push(std::thread::spawn(move || media_loop(ino, approved, media_sink, stop)));

        match open_uevent_socket() {
            Ok(sock) => {
                let stop = self.stop.clone();
                self.threads.push(std::thread::spawn(move || uevent_loop(sock, sink, stop)));
            }
            Err(e) => tracing::warn!("USB guard unavailable: {e}"),
        }
        Ok(())
    }

    fn media_users(&self) -> Result<Vec<MediaAccess>> {
        Ok(current_media_users(&self.approved))
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for Hardware {
    fn drop(&mut self) {
        HardwareGuard::stop(self);
    }
}

fn media_devices() -> Vec<(PathBuf, MediaKind)> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("video") {
                out.push((e.path(), MediaKind::Camera));
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/dev/snd") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // pcmC<card>D<device>c = capture endpoint.
            if name.starts_with("pcmC") && name.ends_with('c') {
                out.push((e.path(), MediaKind::Microphone));
            }
        }
    }
    out
}

fn classify(target: &Path) -> Option<MediaKind> {
    let s = target.to_str()?;
    if s.starts_with("/dev/video") {
        Some(MediaKind::Camera)
    } else if s.starts_with("/dev/snd/pcmC") && s.ends_with('c') {
        Some(MediaKind::Microphone)
    } else {
        None
    }
}

fn current_media_users(approved: &[String]) -> Vec<MediaAccess> {
    let mut out = Vec::new();
    for pid in proc_pids() {
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        let mut seen = HashSet::new();
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            let Some(kind) = classify(&target) else { continue };
            if !seen.insert(target.clone()) {
                continue;
            }
            let exe = process_exe(pid).map(|p| p.display().to_string()).unwrap_or_default();
            let name = process_name(pid);
            let is_approved = approved.iter().any(|a| a == &exe || a == &name);
            out.push(MediaAccess {
                device: target.display().to_string(),
                kind,
                pid: Some(pid),
                process: if exe.is_empty() { name } else { exe },
                approved: is_approved,
            });
        }
    }
    out
}

fn media_loop(ino: Inotify, approved: Vec<String>, sink: SyncSender<HardwareEvent>, stop: Arc<AtomicBool>) {
    let mut active: HashSet<(u32, String)> = HashSet::new();
    let mut pending_rescan: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let mut fds = [PollFd::new(ino.as_fd(), PollFlags::POLLIN)];
        let woke = matches!(poll(&mut fds, PollTimeout::from(500u16)), Ok(n) if n > 0);
        if woke {
            if let Ok(events) = ino.read_events() {
                for ev in &events {
                    if ev.mask.contains(AddWatchFlags::IN_CREATE) {
                        let name = ev.name.as_ref().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        if name.starts_with("video") || name.starts_with("pcmC") {
                            let dir = if name.starts_with("video") { "/dev" } else { "/dev/snd" };
                            let _ = ino.add_watch(
                                Path::new(dir).join(&name).as_path(),
                                AddWatchFlags::IN_OPEN | AddWatchFlags::IN_CLOSE,
                            );
                        }
                    }
                }
            }
            // Holders appear in /proc a moment after the open completes.
            pending_rescan = Some(Instant::now() + Duration::from_millis(150));
        }
        if pending_rescan.is_some_and(|t| Instant::now() >= t) {
            pending_rescan = None;
            let users = current_media_users(&approved);
            let now: HashSet<(u32, String)> =
                users.iter().filter_map(|u| u.pid.map(|p| (p, u.device.clone()))).collect();
            for user in users {
                let key = (user.pid.unwrap_or(0), user.device.clone());
                if !active.contains(&key) && !user.approved {
                    let _ = sink.try_send(HardwareEvent::MediaAccess(user));
                }
            }
            active = now;
        }
    }
}

fn open_uevent_socket() -> std::io::Result<OwnedFd> {
    // SAFETY: plain socket(2)/bind(2) calls on a freshly created descriptor.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_KOBJECT_UEVENT);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = 1;
        let rc = libc::bind(
            owned.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        );
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(owned)
    }
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Uevent {
    pub action: String,
    pub subsystem: String,
    pub devtype: String,
    pub devname: String,
    pub interface: String,
    pub product: String,
}

pub(crate) fn parse_uevent(buf: &[u8]) -> Uevent {
    let mut ev = Uevent::default();
    for field in buf.split(|b| *b == 0).filter_map(|f| std::str::from_utf8(f).ok()) {
        if let Some((k, v)) = field.split_once('=') {
            match k {
                "ACTION" => ev.action = v.into(),
                "SUBSYSTEM" => ev.subsystem = v.into(),
                "DEVTYPE" => ev.devtype = v.into(),
                "DEVNAME" => ev.devname = v.into(),
                "INTERFACE" => ev.interface = v.into(),
                "PRODUCT" => ev.product = v.into(),
                _ => {}
            }
        }
    }
    ev
}

fn uevent_loop(sock: OwnedFd, sink: SyncSender<HardwareEvent>, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        let mut fds = [PollFd::new(sock.as_fd(), PollFlags::POLLIN)];
        if !matches!(poll(&mut fds, PollTimeout::from(500u16)), Ok(n) if n > 0) {
            continue;
        }
        // SAFETY: buffer is valid for `buf.len()` bytes.
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        let ev = parse_uevent(&buf[..n as usize]);
        if ev.action != "add" {
            continue;
        }
        match ev.subsystem.as_str() {
            // bInterfaceClass 3 (HID), subclass 1 (boot), protocol 1 (keyboard).
            "usb" if ev.devtype == "usb_interface" && ev.interface == "3/1/1" => {
                let _ = sink.try_send(HardwareEvent::KeyboardAttached { device: ev.product.clone() });
            }
            "usb" if ev.devtype == "usb_device" => {
                let _ =
                    sink.try_send(HardwareEvent::UsbDevice { device: ev.product.clone(), action: ev.action.clone() });
            }
            "block" if ev.devtype == "partition" || ev.devtype == "disk" => {
                let devnode = format!("/dev/{}", ev.devname);
                let sink = sink.clone();
                let stop = stop.clone();
                std::thread::spawn(move || {
                    // Desktop automounters mount a few seconds after the uevent.
                    let deadline = Instant::now() + Duration::from_secs(30);
                    while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                        if let Some(mp) = mount_point_of(&devnode) {
                            let _ = sink.try_send(HardwareEvent::StorageMounted { device: devnode, mount_point: mp });
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                });
            }
            _ => {}
        }
    }
}

fn mount_point_of(devnode: &str) -> Option<PathBuf> {
    fs::read_to_string("/proc/self/mounts").ok()?.lines().find_map(|l| {
        let mut parts = l.split_whitespace();
        let dev = parts.next()?;
        let mp = parts.next()?;
        (dev == devnode).then(|| PathBuf::from(mp.replace("\\040", " ")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keyboard_uevent() {
        let raw = b"add@/devices/pci/usb1/1-1/1-1:1.0\0ACTION=add\0SUBSYSTEM=usb\0DEVTYPE=usb_interface\0INTERFACE=3/1/1\0PRODUCT=1234/5678/100\0";
        let ev = parse_uevent(raw);
        assert_eq!(ev.action, "add");
        assert_eq!(ev.interface, "3/1/1");
        assert_eq!(ev.devtype, "usb_interface");
    }

    #[test]
    fn classifies_capture_nodes() {
        assert_eq!(classify(Path::new("/dev/video0")), Some(MediaKind::Camera));
        assert_eq!(classify(Path::new("/dev/snd/pcmC0D0c")), Some(MediaKind::Microphone));
        assert_eq!(classify(Path::new("/dev/snd/pcmC0D0p")), None);
    }
}
