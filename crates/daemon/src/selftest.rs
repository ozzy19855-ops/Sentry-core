//! End-to-end harness (`sentry-core selftest`): exercises YARA, the hash database, PE/ELF
//! static analysis, the quarantine vault, the ransomware canary kill path and, where the
//! kernel allows it, the pre-execution gate. Everything runs inside a throwaway sandbox.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use platform_os::{ExecDecision, ExecGate};
use platform_os::{FsEventKind, VaultStorage, WatchSpec};
use rand::RngCore;
use sha2::{Digest, Sha256};
use shared_ipc::Finding;

use crate::canary::CanarySet;
use crate::quarantine::Quarantine;
use crate::scanner::hashdb::HashDb;
use crate::scanner::yara::YaraEngine;
use crate::scanner::{Scanner, ScannerConfig};

const MARKER: &str = "SENTRY-SELFTEST-MALWARE-MARKER-7f3a";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
}

pub struct Report {
    pub results: Vec<(String, Outcome, String)>,
}

impl Report {
    fn record(&mut self, name: &str, outcome: Outcome, detail: impl Into<String>) {
        let detail = detail.into();
        let tag = match outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Skip => "SKIP",
        };
        println!("[{tag}] {name}: {detail}");
        self.results.push((name.to_string(), outcome, detail));
    }

    fn check(&mut self, name: &str, result: anyhow::Result<String>) {
        match result {
            Ok(d) => self.record(name, Outcome::Pass, d),
            Err(e) => self.record(name, Outcome::Fail, format!("{e:#}")),
        }
    }

    pub fn failed(&self) -> bool {
        self.results.iter().any(|(_, o, _)| *o == Outcome::Fail)
    }
}

/// Storage rooted in a temporary directory, delegating permission handling to the real platform.
struct SandboxStorage {
    root: PathBuf,
    inner: Arc<dyn VaultStorage>,
}

impl VaultStorage for SandboxStorage {
    fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }
    fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }
    fn secure_path(&self, path: &Path) -> platform_os::Result<()> {
        self.inner.secure_path(path)
    }
    fn lock_down(&self, path: &Path) -> platform_os::Result<Option<u32>> {
        self.inner.lock_down(path)
    }
    fn restore_mode(&self, path: &Path, mode: Option<u32>) -> platform_os::Result<()> {
        self.inner.restore_mode(path, mode)
    }
    fn default_watch_roots(&self) -> Vec<PathBuf> {
        vec![self.root.join("watch")]
    }
}

pub fn run() -> Report {
    let mut report = Report { results: Vec::new() };
    let root = std::env::temp_dir().join(format!("sentry-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for sub in ["data", "config/rules", "config/signatures", "watch", "samples"] {
        if let Err(e) = fs::create_dir_all(root.join(sub)) {
            report.record("sandbox", Outcome::Fail, format!("cannot create sandbox: {e}"));
            return report;
        }
    }
    println!("sandbox: {}", root.display());

    let platform = platform_os::current();
    let storage: Arc<dyn VaultStorage> =
        Arc::new(SandboxStorage { root: root.clone(), inner: platform.storage.clone() });
    let samples = root.join("samples");

    report.check("yara: rule compiles and matches marker", test_yara(&root, &samples));
    report.check("signatures: SHA-256 list lookup", test_hashdb(&root, &samples));
    report.check("static analysis: packed PE flagged", test_pe(&samples));
    report.check("static analysis: clean PE not flagged", test_clean_pe(&samples));
    report.check("static analysis: packed ELF flagged", test_elf(&samples));
    report.check("quarantine: encrypt, remove, restore", test_quarantine(storage.clone(), &samples));
    match test_canary(&root, platform.processes.as_ref()) {
        Ok(d) => report.record("ransomware canary: tamper terminates writer", Outcome::Pass, d),
        Err(e) => report.record("ransomware canary: tamper terminates writer", Outcome::Fail, format!("{e:#}")),
    }
    match test_exec_gate(&root) {
        Ok(Some(d)) => report.record("exec gate: blocks flagged binary pre-execution", Outcome::Pass, d),
        Ok(None) => report.record(
            "exec gate: blocks flagged binary pre-execution",
            Outcome::Skip,
            "pre-execution interception unavailable here (needs root + fanotify on Linux; Windows uses post-write scanning)",
        ),
        Err(e) => report.record("exec gate: blocks flagged binary pre-execution", Outcome::Fail, format!("{e:#}")),
    }

    let _ = fs::remove_dir_all(&root);
    let passed = report.results.iter().filter(|r| r.1 == Outcome::Pass).count();
    let skipped = report.results.iter().filter(|r| r.1 == Outcome::Skip).count();
    println!("\n{passed} passed, {skipped} skipped, {} failed", report.results.len() - passed - skipped);
    report
}

fn scanner_with(hashes: HashDb, yara: YaraEngine) -> Scanner {
    Scanner::new(hashes, yara, ScannerConfig { entropy_threshold: 7.2, max_file_bytes: 64 * 1024 * 1024 })
}

fn test_yara(root: &Path, samples: &Path) -> anyhow::Result<String> {
    if cfg!(not(feature = "yara")) {
        anyhow::bail!("built without the `yara` feature");
    }
    let rules = root.join("config/rules");
    fs::write(
        rules.join("selftest.yar"),
        format!("rule SentrySelftest_Marker {{\n  strings:\n    $m = \"{MARKER}\"\n  condition:\n    $m\n}}\n"),
    )?;
    fs::write(rules.join("broken.yar"), "rule Broken { condition: undefined_identifier }")?;
    let exe = std::env::current_exe()?;
    let yara = YaraEngine::load(&rules, crate::scanner::yara::Mode::Worker(exe), 1);
    anyhow::ensure!(
        yara.rule_count() == 1,
        "expected 1 compiled rule (broken file skipped), got {}",
        yara.rule_count()
    );
    let scanner = scanner_with(HashDb::empty(), yara);

    let sample = samples.join("dropper.bin");
    fs::write(&sample, format!("header...{MARKER}...trailer"))?;
    let verdict = scanner.scan_path(&sample)?.ok_or_else(|| anyhow::anyhow!("sample was skipped"))?;
    anyhow::ensure!(
        verdict.findings.iter().any(|f| matches!(f, Finding::Yara { rule, .. } if rule == "SentrySelftest_Marker")),
        "rule did not match"
    );
    anyhow::ensure!(verdict.is_malicious(), "score {} below malicious threshold", verdict.score);

    let clean = samples.join("clean.txt");
    fs::write(&clean, "nothing to see here")?;
    let clean_verdict = scanner.scan_path(&clean)?.ok_or_else(|| anyhow::anyhow!("clean sample skipped"))?;
    anyhow::ensure!(clean_verdict.findings.is_empty(), "false positive on clean file");
    Ok(format!("matched in isolated worker process with score {}, broken rule file isolated", verdict.score))
}

fn test_hashdb(root: &Path, samples: &Path) -> anyhow::Result<String> {
    let sample = samples.join("known.bin");
    let mut payload = vec![0u8; 4096];
    rand::thread_rng().fill_bytes(&mut payload);
    fs::write(&sample, &payload)?;
    let digest = hex::encode(Sha256::digest(&payload));
    let sigdir = root.join("config/signatures");
    fs::write(sigdir.join("full_sha256.txt"), format!("# MalwareBazaar export\n{}\n{digest}\n", "b".repeat(64)))?;
    let db = HashDb::load(&sigdir, &root.join("data/signatures.bin"))?;
    anyhow::ensure!(db.len() == 2, "expected 2 signatures, got {}", db.len());
    let scanner = scanner_with(db, YaraEngine::empty());
    let verdict = scanner.scan_path(&sample)?.ok_or_else(|| anyhow::anyhow!("sample skipped"))?;
    anyhow::ensure!(verdict.findings.iter().any(|f| matches!(f, Finding::KnownHash { .. })), "hash not matched");
    anyhow::ensure!(verdict.is_malicious(), "known hash not treated as malicious");
    Ok(format!("{digest} matched"))
}

fn test_pe(samples: &Path) -> anyhow::Result<String> {
    let path = samples.join("packed.exe");
    fs::write(&path, fixtures::pe(true))?;
    let scanner = scanner_with(HashDb::empty(), YaraEngine::empty());
    let v = scanner.scan_path(&path)?.ok_or_else(|| anyhow::anyhow!("sample skipped"))?;
    let entropy = v.findings.iter().find_map(|f| match f {
        Finding::HighEntropy { entropy, .. } => Some(*entropy),
        _ => None,
    });
    let entropy = entropy.ok_or_else(|| anyhow::anyhow!("high entropy not flagged: {:?}", v.findings))?;
    anyhow::ensure!(
        v.findings.iter().any(|f| matches!(f, Finding::AnomalousEntryPoint { .. })),
        "entry point anomaly not flagged"
    );
    anyhow::ensure!(v.is_suspicious(), "score {} below suspicious threshold", v.score);
    Ok(format!("entropy {entropy:.2}, score {} ({})", v.score, v.summary()))
}

fn test_clean_pe(samples: &Path) -> anyhow::Result<String> {
    let path = samples.join("plain.exe");
    fs::write(&path, fixtures::pe(false))?;
    let scanner = scanner_with(HashDb::empty(), YaraEngine::empty());
    let v = scanner.scan_path(&path)?.ok_or_else(|| anyhow::anyhow!("sample skipped"))?;
    anyhow::ensure!(!v.is_suspicious(), "false positive: {:?}", v.findings);
    Ok(format!("score {}", v.score))
}

fn test_elf(samples: &Path) -> anyhow::Result<String> {
    let path = samples.join("packed.elf");
    fs::write(&path, fixtures::elf())?;
    let scanner = scanner_with(HashDb::empty(), YaraEngine::empty());
    let v = scanner.scan_path(&path)?.ok_or_else(|| anyhow::anyhow!("sample skipped"))?;
    anyhow::ensure!(
        v.findings.iter().any(|f| matches!(f, Finding::HighEntropy { .. })),
        "entropy not flagged: {:?}",
        v.findings
    );
    anyhow::ensure!(
        v.findings.iter().any(|f| matches!(f, Finding::AnomalousEntryPoint { .. })),
        "entry anomaly not flagged"
    );
    anyhow::ensure!(
        v.findings.iter().any(|f| matches!(f, Finding::SuspiciousString { value } if value == "LD_PRELOAD")),
        "LD_PRELOAD reference not flagged"
    );
    Ok(format!("score {} ({})", v.score, v.summary()))
}

fn test_quarantine(storage: Arc<dyn VaultStorage>, samples: &Path) -> anyhow::Result<String> {
    let q = Quarantine::open(storage.clone())?;
    let path = samples.join("evil.exe");
    let content = format!("MZ fake payload {MARKER}");
    fs::write(&path, &content)?;
    let sha = hex::encode(Sha256::digest(content.as_bytes()));

    let outcome = q.quarantine(&path, &sha, "selftest")?;
    anyhow::ensure!(!path.exists(), "original still present after quarantine");
    let blob = storage.quarantine_dir().join(format!("{}.vault", outcome.entry.id));
    let sealed = fs::read(&blob)?;
    anyhow::ensure!(!sealed.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()), "vault blob contains plaintext");
    anyhow::ensure!(q.list()?.len() == 1, "index does not list the item");

    let restored = q.restore(&outcome.entry.id, None)?;
    let back = fs::read(&restored)?;
    anyhow::ensure!(hex::encode(Sha256::digest(&back)) == sha, "restored content differs");
    anyhow::ensure!(!blob.exists() && q.list()?.is_empty(), "vault not cleaned after restore");
    anyhow::ensure!(q.restore(&outcome.entry.id, None).is_err(), "double restore should fail");
    Ok(format!("{} bytes sealed with AES-256-GCM and restored intact", content.len()))
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn test_canary(root: &Path, processes: &dyn platform_os::ProcessMonitor) -> anyhow::Result<String> {
    let watch = root.join("watch");
    let canaries = CanarySet::deploy(std::slice::from_ref(&watch));
    let canary = canaries.paths().into_iter().next().ok_or_else(|| anyhow::anyhow!("no canary planted"))?;

    let (tx, rx) = mpsc::sync_channel(1024);
    let mut guard = platform_os::new_file_guard();
    let caps = guard.start(
        WatchSpec { roots: vec![watch.clone()], canaries: canaries.paths(), exec_gate: false },
        tx,
        None,
    )?;
    std::thread::sleep(Duration::from_millis(300));

    let exe = std::env::current_exe()?;
    let child =
        Command::new(exe).arg("selftest-writer").arg(&canary).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let mut child = ChildGuard(child);
    let child_pid = child.0.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut hit = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(ev) if ev.kind == FsEventKind::CanaryTouched || canaries.contains(&ev.path) => {
                hit = Some(ev);
                break;
            }
            _ => {}
        }
    }
    let ev = hit.ok_or_else(|| anyhow::anyhow!("canary modification was not observed"))?;

    let (candidates, how) = crate::guard::attribute(processes, &ev.path, ev.pid);
    let target = candidates
        .into_iter()
        .find(|p| *p != std::process::id())
        .ok_or_else(|| anyhow::anyhow!("no process attributed"))?;
    anyhow::ensure!(target == child_pid, "attributed pid {target} but writer is {child_pid} ({how})");
    processes.kill(target)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = child.0.try_wait()? {
            guard.stop();
            return Ok(format!(
                "writer pid {child_pid} attributed via {how} and terminated ({status}); kernel attribution {}",
                if caps.canary_pid_attribution { "available" } else { "unavailable" }
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    guard.stop();
    anyhow::bail!("writer survived termination")
}

/// Denies anything under the sandbox that carries the marker.
#[cfg(unix)]
struct MarkerGate {
    root: PathBuf,
}

#[cfg(unix)]
impl ExecGate for MarkerGate {
    fn decide(&self, path: &Path, file: &fs::File, _pid: u32) -> ExecDecision {
        if !path.starts_with(&self.root) {
            return ExecDecision::Allow;
        }
        let mut buf = Vec::new();
        let flagged = std::io::Read::read_to_end(&mut &*file, &mut buf).is_ok()
            && buf.windows(MARKER.len()).any(|w| w == MARKER.as_bytes());
        if flagged {
            ExecDecision::Deny
        } else {
            ExecDecision::Allow
        }
    }
}

#[cfg(unix)]
fn test_exec_gate(root: &Path) -> anyhow::Result<Option<String>> {
    use std::os::unix::fs::PermissionsExt;
    if !platform_os::is_elevated() {
        return Ok(None);
    }
    let watch = root.join("watch");
    let (tx, _rx) = mpsc::sync_channel(64);
    let mut guard = platform_os::new_file_guard();
    let gate: Arc<dyn ExecGate> = Arc::new(MarkerGate { root: root.to_path_buf() });
    let caps =
        guard.start(WatchSpec { roots: vec![watch.clone()], canaries: vec![], exec_gate: true }, tx, Some(gate))?;
    if !caps.pre_exec_blocking {
        guard.stop();
        return Ok(None);
    }

    let write_script = |name: &str, body: &str| -> anyhow::Result<PathBuf> {
        let p = watch.join(name);
        let mut f = fs::File::create(&p)?;
        f.write_all(body.as_bytes())?;
        drop(f);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
        Ok(p)
    };
    let bad = write_script("flagged.sh", &format!("#!/bin/sh\n# {MARKER}\nexit 0\n"))?;
    let good = write_script("benign.sh", "#!/bin/sh\nexit 0\n")?;

    // The guard trusts the service's own children, so launch through a grandchild exactly as
    // an unrelated process would: the shell forks before exec'ing the script.
    let run = |script: &Path| {
        Command::new("/bin/sh").arg("-c").arg("\"$0\"; rc=$?; exit $rc").arg(script).stderr(Stdio::null()).status()
    };
    let bad_result = run(&bad);
    let good_result = run(&good);
    guard.stop();

    // 126 = "found but cannot execute": the kernel returned EPERM from the gate.
    let blocked = bad_result.as_ref().is_ok_and(|s| s.code() == Some(126));
    anyhow::ensure!(blocked, "flagged script was not blocked: {bad_result:?}");
    anyhow::ensure!(good_result.as_ref().is_ok_and(|s| s.success()), "benign script failed: {good_result:?}");
    Ok(Some("flagged script denied with EPERM, benign script ran".into()))
}

#[cfg(not(unix))]
fn test_exec_gate(_root: &Path) -> anyhow::Result<Option<String>> {
    Ok(None)
}

/// Child process for the canary test: keeps appending to the target like an encryptor would.
pub fn writer(target: &Path) -> anyhow::Result<()> {
    let mut f = fs::OpenOptions::new().append(true).open(target)?;
    let chunk = vec![0x5Au8; 64 * 1024];
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        f.write_all(&chunk)?;
        f.flush()?;
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

pub mod fixtures {
    //! Minimal but well-formed PE32+ and ELF64 images for exercising the analyser.

    use rand::RngCore;

    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn payload(random: bool, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        if random {
            rand::thread_rng().fill_bytes(&mut v);
        } else {
            for (i, b) in v.iter_mut().enumerate() {
                *b = [0x90, 0x48, 0x89, 0xC3, 0x00, 0x00][i % 6];
            }
        }
        v
    }

    /// `packed = true`: random `.text` and entry point inside a writable+executable `.sxdata`.
    pub fn pe(packed: bool) -> Vec<u8> {
        const HEADERS: usize = 0x400;
        const RAW: usize = 0x2000;
        let mut b = vec![0u8; HEADERS + RAW * 2];
        b[0..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3C, 0x40);
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        put16(&mut b, coff, 0x8664);
        put16(&mut b, coff + 2, 2);
        put16(&mut b, coff + 16, 240);
        put16(&mut b, coff + 18, 0x0022);
        let opt = coff + 20;
        put16(&mut b, opt, 0x20B);
        b[opt + 2] = 14;
        put32(&mut b, opt + 4, RAW as u32);
        put32(&mut b, opt + 8, RAW as u32);
        let entry = if packed { 0x3000 } else { 0x1000 };
        put32(&mut b, opt + 16, entry);
        put32(&mut b, opt + 20, 0x1000);
        put64(&mut b, opt + 24, 0x1_4000_0000);
        put32(&mut b, opt + 32, 0x1000);
        put32(&mut b, opt + 36, 0x200);
        put16(&mut b, opt + 40, 6);
        put16(&mut b, opt + 48, 6);
        put32(&mut b, opt + 56, 0x5000);
        put32(&mut b, opt + 60, HEADERS as u32);
        put16(&mut b, opt + 68, 3);
        put16(&mut b, opt + 70, 0x8160);
        put64(&mut b, opt + 72, 0x10_0000);
        put64(&mut b, opt + 80, 0x1000);
        put64(&mut b, opt + 88, 0x10_0000);
        put64(&mut b, opt + 96, 0x1000);
        put32(&mut b, opt + 108, 16);

        let sections = opt + 240;
        let specs: [(&[u8; 8], u32, u32); 2] = [
            (b".text\0\0\0", 0x1000, 0x6000_0020),
            (if packed { b".sxdata\0" } else { b".rdata\0\0" }, 0x3000, if packed { 0xE000_0020 } else { 0x4000_0040 }),
        ];
        for (i, (name, rva, characteristics)) in specs.iter().enumerate() {
            let sh = sections + i * 40;
            b[sh..sh + 8].copy_from_slice(*name);
            put32(&mut b, sh + 8, RAW as u32);
            put32(&mut b, sh + 12, *rva);
            put32(&mut b, sh + 16, RAW as u32);
            put32(&mut b, sh + 20, (HEADERS + i * RAW) as u32);
            put32(&mut b, sh + 36, *characteristics);
        }
        let text = payload(packed, RAW);
        b[HEADERS..HEADERS + RAW].copy_from_slice(&text);
        let data = payload(false, RAW);
        b[HEADERS + RAW..].copy_from_slice(&data);
        b
    }

    /// Random `.text`, entry point outside every executable segment, LD_PRELOAD reference.
    pub fn elf() -> Vec<u8> {
        const TEXT_OFF: usize = 0x1000;
        const TEXT_LEN: usize = 0x2000;
        let strtab: &[u8] = b"\0.text\0.shstrtab\0";
        let note: &[u8] = b"LD_PRELOAD=/dev/shm/.x.so\0";
        let strtab_off = TEXT_OFF + TEXT_LEN;
        let note_off = strtab_off + strtab.len();
        let shoff = (note_off + note.len() + 7) & !7;
        let total = shoff + 3 * 64;
        let mut b = vec![0u8; total];

        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 2);
        put16(&mut b, 18, 0x3E);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, 0x90_0000);
        put64(&mut b, 32, 64);
        put64(&mut b, 40, shoff as u64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 1);
        put16(&mut b, 58, 64);
        put16(&mut b, 60, 3);
        put16(&mut b, 62, 2);

        let ph = 64;
        put32(&mut b, ph, 1);
        put32(&mut b, ph + 4, 5);
        put64(&mut b, ph + 8, 0);
        put64(&mut b, ph + 16, 0x40_0000);
        put64(&mut b, ph + 24, 0x40_0000);
        put64(&mut b, ph + 32, total as u64);
        put64(&mut b, ph + 40, total as u64);
        put64(&mut b, ph + 48, 0x1000);

        let text = payload(true, TEXT_LEN);
        b[TEXT_OFF..TEXT_OFF + TEXT_LEN].copy_from_slice(&text);
        b[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);
        b[note_off..note_off + note.len()].copy_from_slice(note);

        let text_sh = shoff + 64;
        put32(&mut b, text_sh, 1);
        put32(&mut b, text_sh + 4, 1);
        put64(&mut b, text_sh + 8, 6);
        put64(&mut b, text_sh + 16, 0x40_0000 + TEXT_OFF as u64);
        put64(&mut b, text_sh + 24, TEXT_OFF as u64);
        put64(&mut b, text_sh + 32, TEXT_LEN as u64);
        put64(&mut b, text_sh + 48, 16);

        let str_sh = shoff + 128;
        put32(&mut b, str_sh, 7);
        put32(&mut b, str_sh + 4, 3);
        put64(&mut b, str_sh + 24, strtab_off as u64);
        put64(&mut b, str_sh + 32, strtab.len() as u64);
        put64(&mut b, str_sh + 48, 1);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::binary;

    #[test]
    fn fixtures_parse_and_flag() {
        let packed = binary::analyze(&fixtures::pe(true), 7.2);
        assert!(packed.iter().any(|f| matches!(f, Finding::HighEntropy { .. })), "{packed:?}");
        assert!(binary::analyze(&fixtures::pe(false), 7.2).is_empty());
        let elf = binary::analyze(&fixtures::elf(), 7.2);
        assert!(elf.iter().any(|f| matches!(f, Finding::AnomalousEntryPoint { .. })), "{elf:?}");
    }
}
