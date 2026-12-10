//! Real-time protection: wires the platform file guard to the scanner, the ransomware
//! tripwires and the pre-execution gate.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use platform_os::{ExecDecision, ExecGate, FileGuard, FsEvent, FsEventKind, GuardCapabilities, WatchSpec};
use shared_ipc::{EventCategory, Severity};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::canary::CanarySet;
use crate::engine::Engine;
use crate::events::NewEvent;

const DEBOUNCE: Duration = Duration::from_millis(750);
const CANARY_SUPPRESS: Duration = Duration::from_secs(3);
const RANSOMWARE_COOLDOWN: Duration = Duration::from_secs(10);
const MIN_ATTRIBUTED_WRITE_BYTES: u64 = 256 * 1024;
pub const GUESSED_ATTRIBUTION: &str = "heaviest disk writer";
const EXEC_CACHE_LIMIT: usize = 4096;

const INTERESTING_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "msi", "cpl", "ocx", "lnk", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf",
    "hta", "bat", "cmd", "jar", "so", "elf", "bin", "run", "appimage", "sh", "py", "pl", "docm", "xlsm", "pptm", "iso",
    "img",
];

/// Extensions that legitimate bulk renames produce; anything else counts toward the
/// ransomware rename heuristic.
const COMMON_EXTENSIONS: &[&str] = &[
    "txt",
    "md",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "odt",
    "ods",
    "odp",
    "rtf",
    "csv",
    "json",
    "xml",
    "yaml",
    "yml",
    "toml",
    "html",
    "htm",
    "css",
    "js",
    "ts",
    "tsx",
    "jsx",
    "rs",
    "c",
    "h",
    "cpp",
    "hpp",
    "py",
    "go",
    "java",
    "kt",
    "cs",
    "rb",
    "php",
    "sh",
    "lock",
    "log",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "webp",
    "bmp",
    "svg",
    "heic",
    "tif",
    "tiff",
    "raw",
    "mp3",
    "flac",
    "wav",
    "ogg",
    "m4a",
    "mp4",
    "mkv",
    "mov",
    "avi",
    "webm",
    "zip",
    "7z",
    "rar",
    "gz",
    "xz",
    "zst",
    "tar",
    "iso",
    "exe",
    "dll",
    "so",
    "bin",
    "tmp",
    "part",
    "crdownload",
    "bak",
    "old",
    "orig",
    "o",
    "rlib",
    "rmeta",
    "d",
    "pdb",
    "obj",
    "class",
    "jar",
    "wasm",
    "db",
    "sqlite",
    "ini",
    "cfg",
    "conf",
];

#[derive(Default)]
pub struct GuardRuntime {
    file_guard: Option<Box<dyn FileGuard>>,
    pub caps: GuardCapabilities,
    pub canaries: Arc<CanarySet>,
    pub running: bool,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl GuardRuntime {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut g) = self.file_guard.take() {
            g.stop();
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        self.running = false;
    }
}

pub fn start(engine: &Arc<Engine>) -> anyhow::Result<()> {
    let mut rt = engine.guard.lock().map_err(|_| anyhow::anyhow!("guard lock poisoned"))?;
    rt.stop();
    let cfg = engine.config.get();
    if !cfg.realtime_enabled {
        return Ok(());
    }

    let mut roots = engine.storage.default_watch_roots();
    roots.extend(cfg.extra_watch_paths.iter().map(PathBuf::from).filter(|p| p.is_dir()));
    roots.sort();
    roots.dedup();

    let canary_roots: Vec<PathBuf> = roots.iter().filter(|p| !is_temp_root(p)).cloned().collect();
    let canaries = Arc::new(if cfg.canary_enabled { CanarySet::deploy(&canary_roots) } else { CanarySet::default() });

    let (tx, rx) = mpsc::sync_channel::<FsEvent>(4096);
    let gate: Option<Arc<dyn ExecGate>> = cfg.exec_gate_enabled.then(|| {
        Arc::new(ExecGuard { engine: Arc::downgrade(engine), cache: Mutex::new(HashMap::new()) }) as Arc<dyn ExecGate>
    });

    let mut file_guard = platform_os::new_file_guard();
    let spec = WatchSpec { roots: roots.clone(), canaries: canaries.paths(), exec_gate: cfg.exec_gate_enabled };
    let caps = file_guard.start(spec, tx, gate)?;

    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let engine = Arc::downgrade(engine);
        let canaries = canaries.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("realtime-guard".into())
            .spawn(move || event_loop(engine, rx, canaries, stop))?
    };

    engine.events.info(
        EventCategory::System,
        "Real-time protection active",
        format!(
            "{} folders watched, {} canaries, pre-execution blocking {}",
            roots.len(),
            canaries.paths().len(),
            if caps.pre_exec_blocking { "on" } else { "unavailable" }
        ),
    );
    *rt = GuardRuntime { file_guard: Some(file_guard), caps, canaries, running: true, stop, worker: Some(worker) };
    Ok(())
}

fn is_temp_root(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    s.starts_with("/tmp")
        || s.starts_with("/dev/shm")
        || s.starts_with("/var/tmp")
        || s.ends_with("\\temp")
        || s.contains("\\appdata\\")
}

struct LoopState {
    pending: HashMap<PathBuf, Instant>,
    renames: VecDeque<Instant>,
    suppressed: HashMap<PathBuf, Instant>,
    last_ransomware: Option<Instant>,
}

fn event_loop(engine: Weak<Engine>, rx: Receiver<FsEvent>, canaries: Arc<CanarySet>, stop: Arc<AtomicBool>) {
    let mut st = LoopState {
        pending: HashMap::new(),
        renames: VecDeque::new(),
        suppressed: HashMap::new(),
        last_ransomware: None,
    };
    loop {
        let next = rx.recv_timeout(Duration::from_millis(250));
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Some(engine) = engine.upgrade() else { return };
        match next {
            Ok(ev) => handle_event(&engine, &canaries, &mut st, ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let now = Instant::now();
        st.suppressed.retain(|_, until| *until > now);
        let due: Vec<PathBuf> =
            st.pending.iter().filter(|(_, t)| now.duration_since(**t) >= DEBOUNCE).map(|(p, _)| p.clone()).collect();
        let scanned = !due.is_empty();
        for path in due {
            st.pending.remove(&path);
            scan_and_respond(&engine, &path);
        }
        if scanned && st.pending.is_empty() {
            platform_os::trim_memory();
        }
    }
}

fn handle_event(engine: &Arc<Engine>, canaries: &CanarySet, st: &mut LoopState, ev: FsEvent) {
    let canary_hit = ev.kind == FsEventKind::CanaryTouched
        || canaries.contains(&ev.path)
        || (matches!(ev.kind, FsEventKind::Renamed | FsEventKind::Removed) && CanarySet::is_canary_name(&ev.path));
    if canary_hit {
        if st.suppressed.contains_key(&ev.path) {
            return;
        }
        if std::fs::symlink_metadata(&ev.path).is_ok_and(|m| m.is_file() && m.len() == 0) {
            return;
        }
        if st.last_ransomware.is_none_or(|t| t.elapsed() > RANSOMWARE_COOLDOWN) || ev.pid.is_some() {
            st.last_ransomware = Some(Instant::now());
            ransomware_response(engine, &ev.path, ev.pid, "canary file was tampered with");
        }
        st.suppressed.insert(ev.path.clone(), Instant::now() + CANARY_SUPPRESS);
        canaries.rearm(&ev.path);
        return;
    }

    if engine.is_excluded(&ev.path) {
        return;
    }
    match ev.kind {
        FsEventKind::Renamed => {
            if unusual_extension(&ev.path) {
                let cfg = engine.config.get();
                let window = Duration::from_secs(u64::from(cfg.bulk_rename_window_secs));
                let now = Instant::now();
                st.renames.push_back(now);
                while st.renames.front().is_some_and(|t| now.duration_since(*t) > window) {
                    st.renames.pop_front();
                }
                if st.renames.len() as u32 >= cfg.bulk_rename_threshold {
                    st.renames.clear();
                    if st.last_ransomware.is_none_or(|t| t.elapsed() > RANSOMWARE_COOLDOWN) {
                        st.last_ransomware = Some(Instant::now());
                        ransomware_response(engine, &ev.path, ev.pid, "rapid bulk renames to unknown extensions");
                    }
                }
            }
            if is_interesting(&ev.path) {
                st.pending.insert(ev.path, Instant::now());
            }
        }
        FsEventKind::Written | FsEventKind::Created => {
            if is_interesting(&ev.path) {
                st.pending.insert(ev.path, Instant::now());
            }
        }
        FsEventKind::Removed => {
            st.pending.remove(&ev.path);
        }
        FsEventKind::CanaryTouched => {}
    }
}

fn unusual_extension(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => !COMMON_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()),
        None => false,
    }
}

fn is_interesting(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if INTERESTING_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    let mut magic = [0u8; 4];
    match File::open(path).and_then(|mut f| f.read_exact(&mut magic)) {
        Ok(()) => magic.starts_with(b"MZ") || magic == *b"\x7fELF" || magic.starts_with(b"#!"),
        Err(_) => false,
    }
}

fn scan_and_respond(engine: &Arc<Engine>, path: &Path) {
    if !path.is_file() {
        return;
    }
    let scanner = engine.scanner();
    match scanner.scan_path(path) {
        Ok(Some(verdict)) if verdict.is_suspicious() => {
            engine.respond_to_detection(path, &verdict, "Real-time guard", None);
        }
        Ok(_) => {}
        Err(e) => tracing::debug!("real-time scan of {} failed: {e}", path.display()),
    }
}

/// Ranks the processes most likely responsible for tampering with `path`:
/// kernel-attributed PID, then processes holding the file open, then the heaviest writer.
pub fn attribute(
    processes: &dyn platform_os::ProcessMonitor,
    path: &Path,
    pid_hint: Option<u32>,
) -> (Vec<u32>, &'static str) {
    if let Some(pid) = pid_hint {
        return (vec![pid], "exact (kernel attribution)");
    }
    let holders = processes.file_holders(path);
    if holders.len() > 1 {
        return (rank_by_writes(holders), "open file handle");
    }
    if !holders.is_empty() {
        return (holders, "open file handle");
    }
    (top_writer().into_iter().collect(), GUESSED_ATTRIBUTION)
}

/// Kills the process responsible for tripping a canary or bulk-renaming files.
fn ransomware_response(engine: &Arc<Engine>, path: &Path, pid_hint: Option<u32>, reason: &str) {
    let cfg = engine.config.get();
    let self_pid = std::process::id();
    let allowed = |pid: u32| -> bool {
        let sys_name = process_identity(pid);
        cfg.process_allowlist.iter().any(|a| sys_name.iter().any(|n| n.eq_ignore_ascii_case(a)))
    };

    let (mut candidates, attribution) = attribute(engine.processes.as_ref(), path, pid_hint);
    candidates.retain(|&p| p != self_pid && p > 4 && !allowed(p));

    let detail_path = path.display().to_string();
    let Some(&pid) = candidates.first() else {
        engine.events.push(NewEvent {
            severity: Severity::Critical,
            category: EventCategory::Ransomware,
            title: "Ransomware behaviour detected",
            detail: format!("{reason}; no responsible process could be attributed"),
            path: Some(detail_path),
            pid: None,
            action: Some("alerted".into()),
        });
        return;
    };
    let name = process_identity(pid).into_iter().next().unwrap_or_else(|| format!("pid {pid}"));
    if attribution == GUESSED_ATTRIBUTION {
        engine.events.push(NewEvent {
            severity: Severity::Critical,
            category: EventCategory::Ransomware,
            title: "Ransomware behaviour detected",
            detail: format!(
                "{reason}; likely {name} ({pid}), the heaviest disk writer. Not terminated because no process was seen touching the file"
            ),
            path: Some(detail_path),
            pid: Some(pid),
            action: Some("alerted".into()),
        });
        return;
    }
    let action = if engine.shadow_mode() {
        format!("shadow mode: would terminate {name} ({pid})")
    } else {
        match engine.processes.kill(pid) {
            Ok(()) => format!("terminated {name} ({pid})"),
            Err(e) => format!("failed to terminate {name} ({pid}): {e}"),
        }
    };
    engine.events.push(NewEvent {
        severity: Severity::Critical,
        category: EventCategory::Ransomware,
        title: "Ransomware behaviour blocked",
        detail: format!("{reason}; attribution: {attribution}"),
        path: Some(detail_path),
        pid: Some(pid),
        action: Some(action),
    });
}

fn process_identity(pid: u32) -> Vec<String> {
    let mut sys = System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[spid]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let mut out = Vec::new();
    if let Some(p) = sys.process(spid) {
        out.push(p.name().to_string_lossy().into_owned());
        if let Some(exe) = p.exe() {
            out.push(exe.display().to_string());
        }
    }
    out
}

fn sample_writes() -> Vec<(u32, u64)> {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_disk_usage();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(Duration::from_millis(400));
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    sys.processes().iter().map(|(pid, p)| (pid.as_u32(), p.disk_usage().written_bytes)).collect()
}

fn top_writer() -> Option<u32> {
    sample_writes()
        .into_iter()
        .filter(|(_, written)| *written >= MIN_ATTRIBUTED_WRITE_BYTES)
        .max_by_key(|(_, written)| *written)
        .map(|(pid, _)| pid)
}

fn rank_by_writes(mut holders: Vec<u32>) -> Vec<u32> {
    let writes: HashMap<u32, u64> = sample_writes().into_iter().collect();
    holders.sort_by_key(|pid| std::cmp::Reverse(writes.get(pid).copied().unwrap_or(0)));
    holders
}

type CacheKey = (u64, u64, i64, u64);

struct ExecGuard {
    engine: Weak<Engine>,
    cache: Mutex<HashMap<CacheKey, bool>>,
}

fn cache_key(meta: &std::fs::Metadata) -> CacheKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.mtime(), meta.size())
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        (0, 0, mtime, meta.len())
    }
}

impl ExecGate for ExecGuard {
    fn decide(&self, path: &Path, file: &File, pid: u32) -> ExecDecision {
        let Some(engine) = self.engine.upgrade() else { return ExecDecision::Allow };
        if engine.is_excluded(path) {
            return ExecDecision::Allow;
        }
        let Ok(meta) = file.metadata() else { return ExecDecision::Allow };
        let key = cache_key(&meta);
        let cached = self.cache.lock().ok().and_then(|c| c.get(&key).copied());
        let malicious = match cached {
            Some(m) => m,
            None => {
                let verdict = match file.try_clone().map(|f| engine.scanner().scan_file(f)) {
                    Ok(Ok(Some(v))) => v,
                    _ => return ExecDecision::Allow,
                };
                let malicious = verdict.is_malicious();
                if let Ok(mut c) = self.cache.lock() {
                    if c.len() >= EXEC_CACHE_LIMIT {
                        c.clear();
                    }
                    c.insert(key, malicious);
                }
                if malicious {
                    let engine = engine.clone();
                    let path = path.to_path_buf();
                    // Remediate off the permission path so the blocked process is released immediately.
                    std::thread::spawn(move || {
                        engine.respond_to_detection(&path, &verdict, "Execution blocked", Some(pid));
                    });
                } else if verdict.is_suspicious() {
                    engine.events.push(NewEvent {
                        severity: Severity::Warning,
                        category: EventCategory::Malware,
                        title: "Suspicious program launched",
                        detail: verdict.summary(),
                        path: Some(path.display().to_string()),
                        pid: Some(pid),
                        action: Some("allowed".into()),
                    });
                }
                malicious
            }
        };
        if malicious && !engine.shadow_mode() {
            ExecDecision::Deny
        } else {
            ExecDecision::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_heuristic_ignores_common_extensions() {
        assert!(!unusual_extension(Path::new("/home/u/report.docx")));
        assert!(unusual_extension(Path::new("/home/u/report.docx.lockbit")));
        assert!(unusual_extension(Path::new("/home/u/photo.jpg.x7k2q9")));
        assert!(!unusual_extension(Path::new("/home/u/Makefile")));
    }
}
