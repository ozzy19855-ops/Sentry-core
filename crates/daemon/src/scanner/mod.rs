pub mod binary;
pub mod hashdb;
pub mod yara;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use shared_ipc::{Detection, Finding, ScanReport};

use crate::exclusions::Exclusions;
use hashdb::HashDb;
use yara::YaraEngine;

/// Files above this size are hashed but not parsed or pattern-matched.
const MAX_ANALYSIS_BYTES: u64 = 64 * 1024 * 1024;

pub const MALICIOUS_SCORE: u32 = 70;
pub const SUSPICIOUS_SCORE: u32 = 40;

#[derive(Debug, Clone)]
pub struct Verdict {
    pub sha256: String,
    pub findings: Vec<Finding>,
    pub score: u32,
}

impl Verdict {
    pub fn is_malicious(&self) -> bool {
        self.score >= MALICIOUS_SCORE
    }

    pub fn is_suspicious(&self) -> bool {
        self.score >= SUSPICIOUS_SCORE
    }

    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = self
            .findings
            .iter()
            .map(|f| match f {
                Finding::KnownHash { source } => format!("known malware hash ({source})"),
                Finding::Yara { rule, .. } => format!("YARA {rule}"),
                Finding::HighEntropy { section, entropy } => format!("packed section {section} ({entropy:.2})"),
                Finding::AnomalousEntryPoint { detail } => detail.clone(),
                Finding::SuspiciousImport { name } => format!("imports {name}"),
                Finding::SuspiciousString { value } => format!("contains {value}"),
            })
            .collect();
        parts.dedup();
        parts.join(", ")
    }
}

pub struct ScannerConfig {
    pub entropy_threshold: f64,
    pub max_file_bytes: u64,
}

pub struct Scanner {
    hashes: HashDb,
    yara: YaraEngine,
    entropy_bits: AtomicU64,
    max_file_bytes: AtomicU64,
    pool: Option<rayon::ThreadPool>,
}

impl Scanner {
    pub fn new(hashes: HashDb, yara: YaraEngine, cfg: ScannerConfig) -> Self {
        // Use at most half the cores so on-demand scans never starve interactive work.
        let threads = std::thread::available_parallelism().map(|n| (n.get() / 2).max(1)).unwrap_or(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("scan-{i}"))
            .build()
            .map_err(|e| tracing::warn!("dedicated scan pool unavailable: {e}"))
            .ok();
        Self {
            hashes,
            yara,
            entropy_bits: AtomicU64::new(cfg.entropy_threshold.to_bits()),
            max_file_bytes: AtomicU64::new(cfg.max_file_bytes),
            pool,
        }
    }

    /// Applies new tuning without reloading signatures or rules.
    pub fn set_limits(&self, entropy_threshold: f64, max_file_bytes: u64) {
        self.entropy_bits.store(entropy_threshold.to_bits(), Ordering::Relaxed);
        self.max_file_bytes.store(max_file_bytes, Ordering::Relaxed);
    }

    pub fn signature_count(&self) -> u64 {
        self.hashes.len()
    }

    pub fn rule_count(&self) -> u64 {
        self.yara.rule_count()
    }

    /// Releases JIT-compiled YARA code after `max_idle` without scans.
    pub fn release_idle(&self, max_idle: std::time::Duration) -> bool {
        self.yara.release_if_idle(max_idle)
    }

    pub fn scan_path(&self, path: &Path) -> std::io::Result<Option<Verdict>> {
        let file = File::open(path)?;
        self.scan_file(file)
    }

    /// Scans an already-open file (used by the pre-execution gate, which receives an fd).
    pub fn scan_file(&self, mut file: File) -> std::io::Result<Option<Verdict>> {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > self.max_file_bytes.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let analyse = meta.len() <= MAX_ANALYSIS_BYTES;
        let mut hasher = Sha256::new();
        let mut content = Vec::new();
        if analyse {
            content.reserve(meta.len() as usize);
            file.read_to_end(&mut content)?;
            hasher.update(&content);
        } else {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(Some(self.evaluate(&digest, analyse.then_some(content.as_slice()))))
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Verdict {
        let digest: [u8; 32] = Sha256::digest(data).into();
        self.evaluate(&digest, Some(data))
    }

    fn evaluate(&self, digest: &[u8; 32], content: Option<&[u8]>) -> Verdict {
        let mut findings = Vec::new();
        if self.hashes.contains(digest) {
            findings.push(Finding::KnownHash { source: "signature database".into() });
        }
        if let Some(data) = content {
            for m in self.yara.scan(data) {
                findings.push(Finding::Yara { rule: m.rule, namespace: m.namespace });
            }
            if binary::is_executable(data) {
                findings.extend(binary::analyze(data, f64::from_bits(self.entropy_bits.load(Ordering::Relaxed))));
            }
        }
        let score = score(&findings);
        Verdict { sha256: hex::encode(digest), findings, score }
    }

    /// Recursively scans `root` on the scanner's bounded thread pool.
    pub fn scan_tree(&self, root: &Path, exclusions: &Exclusions, cancel: &AtomicBool) -> ScanReport {
        let started = Instant::now();
        let files_scanned = AtomicU64::new(0);
        let bytes_scanned = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);

        let paths: Vec<PathBuf> = walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !exclusions.is_excluded(e.path()))
            .flatten()
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect();

        let run = || -> Vec<Detection> {
            paths
                .par_iter()
                .filter_map(|path| {
                    if cancel.load(Ordering::Relaxed) {
                        return None;
                    }
                    match self.scan_path(path) {
                        Ok(Some(v)) => {
                            files_scanned.fetch_add(1, Ordering::Relaxed);
                            if let Ok(m) = std::fs::metadata(path) {
                                bytes_scanned.fetch_add(m.len(), Ordering::Relaxed);
                            }
                            v.is_suspicious().then(|| Detection {
                                path: path.display().to_string(),
                                sha256: v.sha256.clone(),
                                score: v.score,
                                findings: v.findings,
                                action: String::new(),
                            })
                        }
                        Ok(None) | Err(_) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            None
                        }
                    }
                })
                .collect()
        };
        let detections = match &self.pool {
            Some(pool) => pool.install(run),
            None => run(),
        };

        ScanReport {
            files_scanned: files_scanned.into_inner(),
            bytes_scanned: bytes_scanned.into_inner(),
            skipped: skipped.into_inner(),
            detections,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    }
}

pub fn score(findings: &[Finding]) -> u32 {
    let mut total = 0u32;
    let mut entropy = false;
    let mut entry = false;
    let mut imports = 0u32;
    let mut strings = 0u32;
    let mut injection = std::collections::HashSet::new();
    for f in findings {
        match f {
            Finding::KnownHash { .. } => total += 100,
            Finding::Yara { .. } => total += 80,
            Finding::HighEntropy { .. } if !entropy => {
                entropy = true;
                total += 30;
            }
            Finding::AnomalousEntryPoint { .. } if !entry => {
                entry = true;
                total += 25;
            }
            Finding::SuspiciousImport { name } => {
                imports += 10;
                let base = name.rsplit('!').next().unwrap_or(name);
                if [
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                    "CreateRemoteThreadEx",
                    "NtCreateThreadEx",
                ]
                .contains(&base)
                {
                    injection.insert(base.trim_end_matches("Ex").to_string());
                }
            }
            Finding::SuspiciousString { .. } => strings += 10,
            _ => {}
        }
    }
    // Imports and strings are weak on their own (debuggers, sudo and loaders use them
    // legitimately); they only tip the balance together with structural evidence.
    total += imports.min(20) + strings.min(10);
    // Allocate + write + execute in another process is the classic injection triad.
    if injection.len() >= 3 {
        total += 30;
    }
    total.min(200)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_thresholds() {
        assert!(score(&[Finding::KnownHash { source: "x".into() }]) >= MALICIOUS_SCORE);
        let packed = [
            Finding::HighEntropy { section: ".text".into(), entropy: 7.9 },
            Finding::AnomalousEntryPoint { detail: "x".into() },
        ];
        let s = score(&packed);
        assert!((SUSPICIOUS_SCORE..MALICIOUS_SCORE).contains(&s));
        let injector = [
            Finding::SuspiciousImport { name: "KERNEL32.dll!VirtualAllocEx".into() },
            Finding::SuspiciousImport { name: "KERNEL32.dll!WriteProcessMemory".into() },
            Finding::SuspiciousImport { name: "KERNEL32.dll!CreateRemoteThread".into() },
            Finding::HighEntropy { section: ".rsrc".into(), entropy: 7.7 },
        ];
        assert!(score(&injector) >= MALICIOUS_SCORE);
    }
}
