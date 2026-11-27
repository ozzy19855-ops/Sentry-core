//! Process tree snapshot and offline vulnerable-software audit.

use std::cmp::Ordering;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use shared_ipc::{InstalledPackage, PackageFinding, ProcessInfo, Severity};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub const DEFAULT_ADVISORIES: &str = include_str!("../../../../advisories/manifest.json");

pub fn processes() -> Vec<ProcessInfo> {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_cpu().with_memory().with_exe(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    // CPU usage is a delta between two refreshes.
    std::thread::sleep(Duration::from_millis(250));
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let mut out: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, p)| ProcessInfo {
            pid: pid.as_u32(),
            parent: p.parent().map(|pp| pp.as_u32()),
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(|e| e.display().to_string()),
            cpu: p.cpu_usage(),
            memory: p.memory(),
        })
        .collect();
    out.sort_by_key(|p| p.pid);
    out
}

#[derive(Debug, Clone, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    #[serde(default)]
    pub match_mode: MatchMode,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    pub severity: Severity,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    #[default]
    Exact,
    Prefix,
    Contains,
}

pub fn load_advisories(path: &Path) -> Vec<Advisory> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| DEFAULT_ADVISORIES.to_string());
    match serde_json::from_str::<Vec<Advisory>>(&text) {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!("invalid advisory manifest {}: {e}; using built-in list", path.display());
            serde_json::from_str(DEFAULT_ADVISORIES).unwrap_or_default()
        }
    }
}

pub fn audit(packages: &[InstalledPackage], advisories: &[Advisory]) -> Vec<PackageFinding> {
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let mut out = Vec::new();
    for adv in advisories.iter().filter(|a| a.platforms.is_empty() || a.platforms.iter().any(|p| p == platform)) {
        let needle = adv.package.to_lowercase();
        for pkg in packages {
            let name = pkg.name.to_lowercase();
            let matched = match adv.match_mode {
                MatchMode::Exact => name == needle,
                MatchMode::Prefix => name.starts_with(&needle),
                MatchMode::Contains => name.contains(&needle),
            };
            if !matched {
                continue;
            }
            let upstream = upstream_version(&pkg.version);
            if is_affected(upstream, adv) {
                let backport_note = if pkg.source == "dpkg" || pkg.source == "rpm" {
                    " Version-based match: your distribution may already ship a backported fix."
                } else {
                    ""
                };
                out.push(PackageFinding {
                    package: pkg.clone(),
                    advisory: adv.id.clone(),
                    severity: adv.severity,
                    summary: format!("{}{backport_note}", adv.summary),
                    fixed_in: adv.fixed.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.package.name.cmp(&b.package.name)));
    out
}

fn is_affected(version: &str, adv: &Advisory) -> bool {
    if !adv.versions.is_empty() {
        return adv.versions.iter().any(|v| compare_versions(version, v) == Ordering::Equal);
    }
    let after_intro = adv.introduced.as_deref().is_none_or(|i| compare_versions(version, i) != Ordering::Less);
    let before_fix = adv.fixed.as_deref().is_none_or(|f| compare_versions(version, f) == Ordering::Less);
    after_intro && before_fix && (adv.introduced.is_some() || adv.fixed.is_some())
}

/// Strips a Debian/RPM epoch and packaging revision: `1:9.6p1-3ubuntu13` -> `9.6p1`.
pub fn upstream_version(v: &str) -> &str {
    let v = v.split_once(':').map_or(v, |(_, rest)| rest);
    match v.rfind('-') {
        Some(i) if i > 0 && v[..i].chars().any(|c| c.is_ascii_digit()) => &v[..i],
        _ => v,
    }
}

/// Segment-wise comparison: numeric runs compare numerically, alphabetic runs lexically,
/// and a release (`9.8`) sorts after its own pre-releases/patch letters (`9.8p1` > `9.8`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let sa = segments(a);
    let sb = segments(b);
    for i in 0..sa.len().max(sb.len()) {
        match (sa.get(i), sb.get(i)) {
            (Some(Seg::Num(x)), Some(Seg::Num(y))) => match x.cmp(y) {
                Ordering::Equal => continue,
                o => return o,
            },
            (Some(Seg::Alpha(x)), Some(Seg::Alpha(y))) => match x.cmp(y) {
                Ordering::Equal => continue,
                o => return o,
            },
            (Some(Seg::Num(_)), Some(Seg::Alpha(_))) => return Ordering::Greater,
            (Some(Seg::Alpha(_)), Some(Seg::Num(_))) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => break,
        }
    }
    Ordering::Equal
}

#[derive(Debug, PartialEq, Eq)]
enum Seg {
    Num(u64),
    Alpha(String),
}

fn segments(v: &str) -> Vec<Seg> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut numeric = false;
    let flush = |cur: &mut String, numeric: bool, out: &mut Vec<Seg>| {
        if !cur.is_empty() {
            out.push(if numeric { Seg::Num(cur.parse().unwrap_or(u64::MAX)) } else { Seg::Alpha(cur.to_lowercase()) });
            cur.clear();
        }
    };
    for c in v.chars() {
        if c.is_ascii_digit() {
            if !numeric {
                flush(&mut cur, numeric, &mut out);
                numeric = true;
            }
            cur.push(c);
        } else if c.is_ascii_alphabetic() {
            if numeric {
                flush(&mut cur, numeric, &mut out);
                numeric = false;
            }
            cur.push(c);
        } else {
            flush(&mut cur, numeric, &mut out);
        }
    }
    flush(&mut cur, numeric, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_ordering() {
        assert_eq!(compare_versions("9.7p1", "9.8p1"), Ordering::Less);
        assert_eq!(compare_versions("24.09", "24.08"), Ordering::Greater);
        assert_eq!(compare_versions("5.6.1", "5.6.1"), Ordering::Equal);
        assert_eq!(compare_versions("1.9.5p2", "1.9.5"), Ordering::Greater);
        assert_eq!(upstream_version("1:9.6p1-3ubuntu13.5"), "9.6p1");
        assert_eq!(upstream_version("5.6.1"), "5.6.1");
    }

    #[test]
    fn manifest_matches() {
        let advisories: Vec<Advisory> = serde_json::from_str(DEFAULT_ADVISORIES).unwrap();
        assert!(!advisories.is_empty());
        let pkgs = vec![
            InstalledPackage { name: "xz-utils".into(), version: "5.6.1-1".into(), source: "dpkg".into() },
            InstalledPackage { name: "xz-utils".into(), version: "5.4.5-0.3".into(), source: "dpkg".into() },
        ];
        let findings = audit(&pkgs, &advisories);
        if cfg!(target_os = "linux") {
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].advisory, "CVE-2024-3094");
        }
    }
}
