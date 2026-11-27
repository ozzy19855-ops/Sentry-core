//! YARA matching.
//!
//! In the service, matching runs in short-lived `sentry-core yara-worker` child processes:
//! yara-x keeps ~30 MB resident once it has scanned anything, and a parser fault on a hostile
//! file must never take the protection service down. Workers are spawned on demand, fed file
//! contents over a pipe, and exit after a period without scans so the service returns to its
//! idle footprint. Tests and the CLI can match in-process instead.

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const MAX_FRAME: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
}

#[derive(Debug, Clone)]
pub enum Mode {
    /// Match inside short-lived child processes running `<exe> yara-worker <rules dir>`.
    Worker(PathBuf),
    InProcess,
}

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Worker {
    fn spawn(exe: &Path, dir: &Path) -> std::io::Result<Self> {
        let mut child = Command::new(exe)
            .arg("yara-worker")
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("worker stdin unavailable"))?;
        let stdout = child.stdout.take().ok_or_else(|| std::io::Error::other("worker stdout unavailable"))?;
        let mut worker = Self { child, stdin, stdout: BufReader::new(stdout) };
        // The worker announces its compiled rule count once ready.
        let mut ready = [0u8; 8];
        worker.stdout.read_exact(&mut ready)?;
        Ok(worker)
    }

    fn scan(&mut self, data: &[u8]) -> std::io::Result<Vec<YaraMatch>> {
        self.stdin.write_all(&(data.len() as u64).to_le_bytes())?;
        self.stdin.write_all(data)?;
        self.stdin.flush()?;
        let mut len = [0u8; 8];
        self.stdout.read_exact(&mut len)?;
        let len = u64::from_le_bytes(len) as usize;
        if len > MAX_FRAME {
            return Err(std::io::Error::other("oversized worker reply"));
        }
        let mut body = vec![0u8; len];
        self.stdout.read_exact(&mut body)?;
        serde_json::from_slice(&body).map_err(std::io::Error::other)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct YaraEngine {
    dir: Option<PathBuf>,
    mode: Mode,
    count: AtomicU64,
    workers: Vec<Mutex<Option<Worker>>>,
    #[cfg(feature = "yara")]
    in_process: Mutex<Option<std::sync::Arc<yara_x::Rules>>>,
    last_used: Mutex<Option<Instant>>,
}

impl YaraEngine {
    pub fn empty() -> Self {
        Self {
            dir: None,
            mode: Mode::InProcess,
            count: AtomicU64::new(0),
            workers: Vec::new(),
            #[cfg(feature = "yara")]
            in_process: Mutex::new(None),
            last_used: Mutex::new(None),
        }
    }

    pub fn rule_count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Validates and counts the rules under `dir`. `parallelism` bounds concurrent workers.
    pub fn load(dir: &Path, mode: Mode, parallelism: usize) -> Self {
        let mut engine = Self { dir: Some(dir.to_path_buf()), mode, ..Self::empty() };
        engine.workers = (0..parallelism.max(1)).map(|_| Mutex::new(None)).collect();
        #[cfg(feature = "yara")]
        {
            if let Some(rules) = compile_rules(dir) {
                engine.count.store(rules.iter().count() as u64, Ordering::Relaxed);
            }
        }
        #[cfg(not(feature = "yara"))]
        tracing::warn!("built without YARA support");
        engine
    }

    pub fn scan(&self, data: &[u8]) -> Vec<YaraMatch> {
        if self.rule_count() == 0 {
            return Vec::new();
        }
        if let Ok(mut t) = self.last_used.lock() {
            *t = Some(Instant::now());
        }
        match &self.mode {
            Mode::Worker(exe) => self.scan_in_worker(exe, data),
            Mode::InProcess => self.scan_in_process(data),
        }
    }

    fn scan_in_worker(&self, exe: &Path, data: &[u8]) -> Vec<YaraMatch> {
        let Some(dir) = &self.dir else { return Vec::new() };
        // Prefer an idle worker; otherwise wait for the first one.
        let slot = self
            .workers
            .iter()
            .find_map(|w| w.try_lock().ok())
            .or_else(|| self.workers.first().and_then(|w| w.lock().ok()));
        let Some(mut slot) = slot else { return Vec::new() };
        for attempt in 0..2 {
            if slot.is_none() {
                match Worker::spawn(exe, dir) {
                    Ok(w) => *slot = Some(w),
                    Err(e) => {
                        tracing::warn!("YARA worker unavailable ({e}); matching in-process");
                        drop(slot);
                        return self.scan_in_process(data);
                    }
                }
            }
            let Some(worker) = slot.as_mut() else { break };
            match worker.scan(data) {
                Ok(matches) => return matches,
                Err(e) => {
                    // A crashed worker (e.g. a parser fault on hostile input) is replaced once.
                    tracing::warn!("YARA worker failed (attempt {}): {e}", attempt + 1);
                    *slot = None;
                }
            }
        }
        Vec::new()
    }

    #[cfg(feature = "yara")]
    fn scan_in_process(&self, data: &[u8]) -> Vec<YaraMatch> {
        let rules = {
            let Ok(mut slot) = self.in_process.lock() else { return Vec::new() };
            if slot.is_none() {
                *slot = self.dir.as_deref().and_then(compile_rules).map(std::sync::Arc::new);
            }
            slot.clone()
        };
        match rules {
            Some(r) => match_rules(&r, data),
            None => Vec::new(),
        }
    }

    #[cfg(not(feature = "yara"))]
    fn scan_in_process(&self, _data: &[u8]) -> Vec<YaraMatch> {
        Vec::new()
    }

    /// Stops idle workers (and drops in-process rules) after `max_idle` without scans.
    pub fn release_if_idle(&self, max_idle: Duration) -> bool {
        let idle = self.last_used.lock().map(|t| t.is_some_and(|t| t.elapsed() >= max_idle)).unwrap_or(false);
        if !idle {
            return false;
        }
        let mut released = false;
        for w in &self.workers {
            if let Ok(mut slot) = w.try_lock() {
                released |= slot.take().is_some();
            }
        }
        #[cfg(feature = "yara")]
        if let Ok(mut slot) = self.in_process.lock() {
            released |= slot.take().is_some();
        }
        if let Ok(mut t) = self.last_used.lock() {
            *t = None;
        }
        released
    }
}

#[cfg(feature = "yara")]
pub fn compile_rules(dir: &Path) -> Option<yara_x::Rules> {
    let mut files: Vec<_> = walkdir::WalkDir::new(dir)
        .max_depth(4)
        .into_iter()
        .flatten()
        .map(|e| e.into_path())
        .filter(|p| p.extension().is_some_and(|e| e == "yar" || e == "yara"))
        .collect();
    files.sort();

    let mut compiler = yara_x::Compiler::new();
    let mut loaded = 0;
    for file in &files {
        let Ok(source) = std::fs::read_to_string(file) else { continue };
        let ns = file.file_stem().map(|s| s.to_string_lossy().replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
        compiler.new_namespace(ns.as_deref().unwrap_or("default"));
        match compiler.add_source(source.as_str()) {
            Ok(_) => loaded += 1,
            Err(e) => tracing::warn!("skipping YARA file {}: {e}", file.display()),
        }
    }
    (loaded > 0).then(|| compiler.build())
}

#[cfg(feature = "yara")]
fn match_rules(rules: &yara_x::Rules, data: &[u8]) -> Vec<YaraMatch> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(Duration::from_secs(10));
    match scanner.scan(data) {
        Ok(results) => results
            .matching_rules()
            .map(|r| YaraMatch { rule: r.identifier().to_string(), namespace: r.namespace().to_string() })
            .collect(),
        Err(e) => {
            tracing::debug!("YARA scan error: {e}");
            Vec::new()
        }
    }
}

/// Entry point of `sentry-core yara-worker <rules dir>`: length-prefixed contents in on
/// stdin, JSON matches out on stdout, until stdin closes.
pub fn worker_main(dir: &Path) -> anyhow::Result<()> {
    #[cfg(feature = "yara")]
    {
        let rules = compile_rules(dir);
        let count = rules.as_ref().map(|r| r.iter().count() as u64).unwrap_or(0);
        let mut stdin = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&count.to_le_bytes())?;
        stdout.flush()?;
        loop {
            let mut len = [0u8; 8];
            if stdin.read_exact(&mut len).is_err() {
                return Ok(());
            }
            let len = u64::from_le_bytes(len) as usize;
            anyhow::ensure!(len <= MAX_FRAME, "oversized scan request");
            let mut data = vec![0u8; len];
            stdin.read_exact(&mut data)?;
            let matches = rules.as_ref().map(|r| match_rules(r, &data)).unwrap_or_default();
            let body = serde_json::to_vec(&matches)?;
            stdout.write_all(&(body.len() as u64).to_le_bytes())?;
            stdout.write_all(&body)?;
            stdout.flush()?;
        }
    }
    #[cfg(not(feature = "yara"))]
    {
        let _ = dir;
        anyhow::bail!("built without YARA support")
    }
}

#[cfg(all(test, feature = "yara"))]
mod tests {
    use super::*;

    #[test]
    fn in_process_rules_are_released_when_idle() {
        let dir = std::env::temp_dir().join(format!("yara-idle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("t.yar"), "rule T { strings: $a = \"needle\" condition: $a }").unwrap();
        let engine = YaraEngine::load(&dir, Mode::InProcess, 1);
        assert_eq!(engine.rule_count(), 1);
        assert!(!engine.release_if_idle(Duration::ZERO), "nothing resident before first use");
        assert_eq!(engine.scan(b"hay needle hay").len(), 1);
        assert!(engine.release_if_idle(Duration::ZERO));
        assert_eq!(engine.scan(b"needle").len(), 1, "recompiles transparently");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
