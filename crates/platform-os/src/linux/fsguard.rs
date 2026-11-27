//! Real-time file system guard for Linux.
//!
//! * `fanotify` (`FAN_OPEN_EXEC_PERM`) on the mounts backing the watched roots gives
//!   pre-execution blocking for every binary launched from them.
//! * `fanotify` inode marks on canary files give exact PID attribution for tampering.
//! * `inotify` covers file creation / rename / write notifications under the watched roots
//!   and is the fallback for canaries on kernels or sandboxes without fanotify.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;

use nix::fcntl::AT_FDCWD;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags, Response,
};
use nix::sys::inotify::{AddWatchFlags, InitFlags as InoInit, Inotify, WatchDescriptor};

use crate::{
    ExecDecision, ExecGate, FileGuard, FsEvent, FsEventKind, GuardCapabilities, PlatformError, Result, WatchSpec,
};

const MAX_WATCHES: usize = 16_384;
const MAX_DEPTH: usize = 6;
const SKIP_DIRS: &[&str] = &["node_modules", ".git", "target", ".cache", "__pycache__"];
const EXEC_WORKERS: usize = 2;
/// Hard upper bound on how long any process can be held at exec. If the scanners have not
/// answered by then, the guard fails open so a slow or wedged scan can never freeze the system.
const EXEC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);

struct Pending {
    deadline: std::time::Instant,
    answered: Arc<AtomicBool>,
    path: Option<PathBuf>,
}

type Registry = Arc<std::sync::Mutex<HashMap<std::os::fd::RawFd, Pending>>>;

struct Job {
    event: FanotifyEvent,
    answered: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct FsGuard {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl FileGuard for FsGuard {
    fn start(
        &mut self,
        spec: WatchSpec,
        sink: SyncSender<FsEvent>,
        gate: Option<Arc<dyn ExecGate>>,
    ) -> Result<GuardCapabilities> {
        self.stop();
        self.stop = Arc::new(AtomicBool::new(false));
        let mut caps = GuardCapabilities::default();

        let mut inotify_canaries = spec.canaries.clone();
        match Fanotify::init(
            InitFlags::FAN_CLOEXEC | InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_NONBLOCK,
            EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
        ) {
            Ok(fan) => {
                let fan = Arc::new(fan);
                let mut marked_any = false;

                if spec.exec_gate && gate.is_some() {
                    let mut exec_marked = false;
                    for mount in mount_targets(&spec.roots) {
                        match fan.mark(
                            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
                            MaskFlags::FAN_OPEN_EXEC_PERM,
                            AT_FDCWD,
                            Some(mount.as_path()),
                        ) {
                            Ok(()) => exec_marked = true,
                            Err(e) => tracing::warn!("fanotify exec mark on {} failed: {e}", mount.display()),
                        }
                    }
                    caps.pre_exec_blocking = exec_marked;
                    marked_any |= exec_marked;
                }

                let mut canary_marked = Vec::new();
                for canary in &spec.canaries {
                    let res = fan.mark(
                        MarkFlags::FAN_MARK_ADD,
                        MaskFlags::FAN_MODIFY | MaskFlags::FAN_CLOSE_WRITE,
                        AT_FDCWD,
                        Some(canary.as_path()),
                    );
                    match res {
                        Ok(()) => canary_marked.push(canary.clone()),
                        Err(e) => tracing::warn!("fanotify canary mark on {} failed: {e}", canary.display()),
                    }
                }
                if !canary_marked.is_empty() {
                    caps.canary_pid_attribution = true;
                    marked_any = true;
                    inotify_canaries.retain(|c| !canary_marked.contains(c));
                }

                if marked_any {
                    self.spawn_fanotify(fan, sink.clone(), gate, canary_marked);
                }
            }
            Err(e) => tracing::warn!("fanotify unavailable ({e}); using inotify only"),
        }

        let inotify = Inotify::init(InoInit::IN_CLOEXEC | InoInit::IN_NONBLOCK)
            .map_err(|e| PlatformError::Os(format!("inotify_init1: {e}")))?;
        let mut tree = WatchTree::default();
        for root in &spec.roots {
            tree.add_recursive(&inotify, root, 0);
        }
        for canary in &inotify_canaries {
            let flags = AddWatchFlags::IN_MODIFY
                | AddWatchFlags::IN_ATTRIB
                | AddWatchFlags::IN_CLOSE_WRITE
                | AddWatchFlags::IN_DELETE_SELF
                | AddWatchFlags::IN_MOVE_SELF;
            match inotify.add_watch(canary.as_path(), flags) {
                Ok(wd) => {
                    tree.canaries.insert(wd, canary.clone());
                }
                Err(e) => tracing::warn!("inotify canary watch {} failed: {e}", canary.display()),
            }
        }
        tracing::info!(
            watches = tree.dirs.len(),
            pre_exec = caps.pre_exec_blocking,
            canary_pid = caps.canary_pid_attribution,
            "file guard armed"
        );

        let stop = self.stop.clone();
        self.threads.push(std::thread::spawn(move || inotify_loop(inotify, tree, sink, stop)));
        Ok(caps)
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for FsGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

impl FsGuard {
    fn spawn_fanotify(
        &mut self,
        fan: Arc<Fanotify>,
        sink: SyncSender<FsEvent>,
        gate: Option<Arc<dyn ExecGate>>,
        canaries: Vec<PathBuf>,
    ) {
        let (work_tx, work_rx) = mpsc::sync_channel::<Job>(256);
        let work_rx = Arc::new(std::sync::Mutex::new(work_rx));
        let self_pid = std::process::id() as i32;
        let registry: Registry = Arc::new(std::sync::Mutex::new(HashMap::new()));

        {
            let fan = fan.clone();
            let registry = registry.clone();
            let stop = self.stop.clone();
            self.threads.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    let now = std::time::Instant::now();
                    let Ok(pending) = registry.lock() else { return };
                    for (raw, p) in pending.iter() {
                        if now >= p.deadline && !p.answered.swap(true, Ordering::SeqCst) {
                            // SAFETY: the event (and its fd) stays alive until its worker removes
                            // the entry under this same lock.
                            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(*raw) };
                            tracing::warn!("exec decision for {:?} exceeded {:?}; allowing", p.path, EXEC_DEADLINE);
                            let _ = fan.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
                        }
                    }
                }
            }));
        }

        if let Some(gate) = gate.clone() {
            for _ in 0..EXEC_WORKERS {
                let fan = fan.clone();
                let rx = work_rx.clone();
                let gate = gate.clone();
                let stop = self.stop.clone();
                let registry = registry.clone();
                self.threads.push(std::thread::spawn(move || loop {
                    let next = match rx.lock() {
                        Ok(guard) => guard.recv_timeout(std::time::Duration::from_millis(500)),
                        Err(_) => return,
                    };
                    match next {
                        Ok(job) => {
                            if !job.answered.load(Ordering::SeqCst) {
                                answer_exec(&fan, &job.event, &job.answered, gate.as_ref());
                            }
                            if let (Some(fd), Ok(mut pending)) = (job.event.fd(), registry.lock()) {
                                pending.remove(&fd.as_raw_fd());
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) if !stop.load(Ordering::Relaxed) => continue,
                        Err(_) => return,
                    }
                }));
            }
        }

        let stop = self.stop.clone();
        let canary_set: HashSet<PathBuf> = canaries.into_iter().collect();
        // Executions by this service and its children (scan workers, nft, ip — including the ELF
        // interpreter the kernel loads for them) are approved on the reader thread itself:
        // routing them through the gate workers could deadlock a worker waiting on that spawn.
        let self_exe = std::fs::read_link("/proc/self/exe").ok();
        self.threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let mut fds = [PollFd::new(fan.as_fd(), PollFlags::POLLIN)];
                match poll(&mut fds, PollTimeout::from(500u16)) {
                    Ok(0) => continue,
                    Ok(_) => {}
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => {
                        tracing::error!("fanotify poll failed: {e}");
                        return;
                    }
                }
                let events = match fan.read_events() {
                    Ok(ev) => ev,
                    Err(nix::errno::Errno::EAGAIN) => continue,
                    Err(e) => {
                        tracing::error!("fanotify read failed: {e}");
                        continue;
                    }
                };
                for event in events {
                    let mask = event.mask();
                    if mask.contains(MaskFlags::FAN_OPEN_EXEC_PERM) {
                        let own = event.pid() == self_pid
                            || parent_pid(event.pid()) == Some(self_pid)
                            || (self_exe.is_some() && event_path(&event) == self_exe);
                        if own || gate.is_none() {
                            allow(&fan, &event);
                            continue;
                        }
                        let Some(raw) = event.fd().map(|fd| fd.as_raw_fd()) else { continue };
                        let answered = Arc::new(AtomicBool::new(false));
                        if let Ok(mut pending) = registry.lock() {
                            pending.insert(
                                raw,
                                Pending {
                                    deadline: std::time::Instant::now() + EXEC_DEADLINE,
                                    answered: answered.clone(),
                                    path: event_path(&event),
                                },
                            );
                        }
                        match work_tx.try_send(Job { event, answered }) {
                            Ok(()) => {}
                            // Never stall the system: if the scanners are saturated, let it run.
                            Err(TrySendError::Full(job)) | Err(TrySendError::Disconnected(job)) => {
                                if let Ok(mut pending) = registry.lock() {
                                    pending.remove(&raw);
                                }
                                if !job.answered.swap(true, Ordering::SeqCst) {
                                    allow(&fan, &job.event);
                                }
                            }
                        }
                        continue;
                    }
                    if mask.intersects(MaskFlags::FAN_MODIFY | MaskFlags::FAN_CLOSE_WRITE) {
                        let Some(path) = event_path(&event) else { continue };
                        if event.pid() == self_pid {
                            continue;
                        }
                        let kind =
                            if canary_set.contains(&path) { FsEventKind::CanaryTouched } else { FsEventKind::Written };
                        let _ = sink.try_send(FsEvent { kind, path, pid: u32::try_from(event.pid()).ok() });
                    }
                }
            }
        }));
    }
}

fn answer_exec(fan: &Fanotify, event: &FanotifyEvent, answered: &AtomicBool, gate: &dyn ExecGate) {
    let Some(fd) = event.fd() else { return };
    let decision = match (event_path(event), fd.try_clone_to_owned()) {
        (Some(path), Ok(owned)) => {
            let file = File::from(owned);
            let pid = u32::try_from(event.pid()).unwrap_or(0);
            gate.decide(&path, &file, pid)
        }
        _ => ExecDecision::Allow,
    };
    let response = match decision {
        ExecDecision::Allow => Response::FAN_ALLOW,
        ExecDecision::Deny => Response::FAN_DENY,
    };
    if answered.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Err(e) = fan.write_response(FanotifyResponse::new(fd, response)) {
        tracing::error!("fanotify response failed: {e}");
    }
}

fn allow(fan: &Fanotify, event: &FanotifyEvent) {
    if let Some(fd) = event.fd() {
        if let Err(e) = fan.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW)) {
            tracing::error!("fanotify allow failed: {e}");
        }
    }
}

/// Parent PID from /proc/<pid>/stat (the field after the parenthesised command name).
fn parent_pid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn event_path(event: &FanotifyEvent) -> Option<PathBuf> {
    let fd = event.fd()?;
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()
}

/// Distinct mount points that back the watched roots (plus `/`), for `FAN_MARK_MOUNT`.
fn mount_targets(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mounts: Vec<PathBuf> = std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().nth(4).map(unescape_mount))
        .collect();
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut candidates: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    candidates.push(Path::new("/"));
    for path in candidates {
        let best = mounts.iter().filter(|m| path.starts_with(m)).max_by_key(|m| m.as_os_str().len()).cloned();
        if let Some(m) = best {
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
    }
    targets
}

fn unescape_mount(raw: &str) -> PathBuf {
    PathBuf::from(raw.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\"))
}

#[derive(Default)]
struct WatchTree {
    dirs: HashMap<WatchDescriptor, (PathBuf, usize)>,
    canaries: HashMap<WatchDescriptor, PathBuf>,
}

impl WatchTree {
    fn add_recursive(&mut self, ino: &Inotify, dir: &Path, depth: usize) {
        if depth > MAX_DEPTH || self.dirs.len() >= MAX_WATCHES {
            return;
        }
        let flags = AddWatchFlags::IN_CLOSE_WRITE
            | AddWatchFlags::IN_MOVED_TO
            | AddWatchFlags::IN_MOVED_FROM
            | AddWatchFlags::IN_CREATE
            | AddWatchFlags::IN_DELETE
            | AddWatchFlags::IN_ONLYDIR
            | AddWatchFlags::IN_DONT_FOLLOW;
        let wd = match ino.add_watch(dir, flags) {
            Ok(wd) => wd,
            Err(e) => {
                tracing::debug!("inotify watch {} failed: {e}", dir.display());
                return;
            }
        };
        self.dirs.insert(wd, (dir.to_path_buf(), depth));
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() && !ft.is_symlink() && !skip_dir(&entry.file_name()) {
                self.add_recursive(ino, &entry.path(), depth + 1);
            }
        }
    }
}

fn skip_dir(name: &OsStr) -> bool {
    name.to_str().is_some_and(|n| SKIP_DIRS.contains(&n))
}

fn inotify_loop(ino: Inotify, mut tree: WatchTree, sink: SyncSender<FsEvent>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let mut fds = [PollFd::new(ino.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(500u16)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                tracing::error!("inotify poll failed: {e}");
                return;
            }
        }
        let events = match ino.read_events() {
            Ok(ev) => ev,
            Err(nix::errno::Errno::EAGAIN) => continue,
            Err(e) => {
                tracing::error!("inotify read failed: {e}");
                continue;
            }
        };
        for ev in events {
            if let Some(canary) = tree.canaries.get(&ev.wd) {
                let _ = sink.try_send(FsEvent { kind: FsEventKind::CanaryTouched, path: canary.clone(), pid: None });
                continue;
            }
            if ev.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
                tracing::warn!("inotify queue overflow; some events were dropped");
                continue;
            }
            let Some((dir, depth)) = tree.dirs.get(&ev.wd).cloned() else { continue };
            let Some(name) = ev.name else { continue };
            let path = dir.join(&name);
            if ev.mask.contains(AddWatchFlags::IN_ISDIR) {
                if ev.mask.intersects(AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO) && !skip_dir(&name) {
                    tree.add_recursive(&ino, &path, depth + 1);
                }
                continue;
            }
            let kind = if ev.mask.contains(AddWatchFlags::IN_CLOSE_WRITE) {
                FsEventKind::Written
            } else if ev.mask.intersects(AddWatchFlags::IN_MOVED_TO | AddWatchFlags::IN_MOVED_FROM) {
                FsEventKind::Renamed
            } else if ev.mask.contains(AddWatchFlags::IN_CREATE) {
                FsEventKind::Created
            } else if ev.mask.contains(AddWatchFlags::IN_DELETE) {
                FsEventKind::Removed
            } else {
                continue;
            };
            if sink.try_send(FsEvent { kind, path, pid: None }).is_err() {
                tracing::debug!("file event queue full; dropping event");
            }
        }
    }
}
