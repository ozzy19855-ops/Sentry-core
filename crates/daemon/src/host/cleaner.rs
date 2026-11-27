//! System-level privacy cleaner (runs with service privileges). Per-user browser data is
//! cleaned by the desktop app in the user's own session.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use platform_os::ProcessMonitor;
use shared_ipc::{CleanReport, CleanerTarget};

const STALE_AFTER: Duration = Duration::from_secs(7 * 24 * 3600);

struct Target {
    id: &'static str,
    label: &'static str,
    description: &'static str,
    default_selected: bool,
}

#[cfg(target_os = "linux")]
const TARGETS: &[Target] = &[
    Target {
        id: "dns-cache",
        label: "DNS cache",
        description: "Flush the system resolver cache.",
        default_selected: true,
    },
    Target {
        id: "crash-reports",
        label: "Crash reports",
        description: "Core dumps and crash reports in /var/crash and systemd-coredump.",
        default_selected: true,
    },
    Target {
        id: "stale-temp",
        label: "Stale temporary files",
        description: "Files in /tmp and /var/tmp untouched for 7 days.",
        default_selected: true,
    },
    Target {
        id: "journal",
        label: "System journal",
        description: "Vacuum the systemd journal to the last 2 days. Removes diagnostic history.",
        default_selected: false,
    },
];

#[cfg(windows)]
const TARGETS: &[Target] = &[
    Target {
        id: "dns-cache",
        label: "DNS cache",
        description: "Flush the Windows DNS client cache.",
        default_selected: true,
    },
    Target {
        id: "error-reports",
        label: "Error reports",
        description: "Queued and archived Windows Error Reporting data.",
        default_selected: true,
    },
    Target {
        id: "telemetry-logs",
        label: "Telemetry trace logs",
        description: "Diagnostic tracking ETL logs under ProgramData\\Microsoft\\Diagnosis.",
        default_selected: true,
    },
    Target {
        id: "stale-temp",
        label: "Stale temporary files",
        description: "Files in Windows\\Temp untouched for 7 days.",
        default_selected: true,
    },
];

pub fn targets() -> Vec<CleanerTarget> {
    TARGETS
        .iter()
        .map(|t| CleanerTarget {
            id: t.id.into(),
            label: t.label.into(),
            description: t.description.into(),
            default_selected: t.default_selected,
        })
        .collect()
}

pub fn clean(ids: &[String], processes: &dyn ProcessMonitor) -> CleanReport {
    let mut report = CleanReport::default();
    for id in ids {
        if !TARGETS.iter().any(|t| t.id == id) {
            report.errors.push(format!("unknown target {id}"));
            continue;
        }
        match id.as_str() {
            "dns-cache" => {
                if let Err(e) = processes.flush_dns_cache() {
                    report.errors.push(format!("DNS cache: {e}"));
                }
            }
            "stale-temp" => {
                for dir in temp_dirs() {
                    purge(&dir, Some(STALE_AFTER), &mut report);
                }
            }
            #[cfg(target_os = "linux")]
            "crash-reports" => {
                purge(Path::new("/var/crash"), None, &mut report);
                purge(Path::new("/var/lib/systemd/coredump"), None, &mut report);
            }
            #[cfg(target_os = "linux")]
            "journal" => {
                if let Err(e) = std::process::Command::new("journalctl").args(["--vacuum-time=2d"]).output() {
                    report.errors.push(format!("journal: {e}"));
                }
            }
            #[cfg(windows)]
            "error-reports" => {
                let base = program_data().join(r"Microsoft\Windows\WER");
                purge(&base.join("ReportArchive"), None, &mut report);
                purge(&base.join("ReportQueue"), None, &mut report);
            }
            #[cfg(windows)]
            "telemetry-logs" => {
                purge(&program_data().join(r"Microsoft\Diagnosis\ETLLogs"), None, &mut report);
            }
            _ => {}
        }
    }
    report
}

#[cfg(windows)]
fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn temp_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
    }
    #[cfg(windows)]
    {
        std::env::var_os("SystemRoot").map(|r| vec![PathBuf::from(r).join("Temp")]).unwrap_or_default()
    }
}

/// Deletes regular files under `dir` (optionally only those older than `older_than`).
/// Files that are locked or in use are skipped silently.
fn purge(dir: &Path, older_than: Option<Duration>, report: &mut CleanReport) {
    let now = SystemTime::now();
    for entry in walkdir::WalkDir::new(dir).follow_links(false).min_depth(1).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if let Some(age) = older_than {
            let newest = meta.modified().ok().max(meta.accessed().ok());
            if newest.is_some_and(|t| now.duration_since(t).unwrap_or_default() < age) {
                continue;
            }
        }
        if std::fs::remove_file(entry.path()).is_ok() {
            report.files_removed += 1;
            report.bytes_freed += meta.len();
        }
    }
}
