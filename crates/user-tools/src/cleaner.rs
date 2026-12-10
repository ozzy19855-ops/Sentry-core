//! Per-user privacy cleaner (browser caches, tracking storage, recent-file lists).
//! Runs in the user's own session so it only ever touches that user's data.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub default_selected: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct CleanReport {
    pub files_removed: u64,
    pub bytes_freed: u64,
    pub errors: Vec<String>,
}

pub const TARGETS: &[Target] = &[
    Target {
        id: "browser-cache",
        label: "Browser caches",
        description: "Cached pages, scripts and images for Chrome, Edge, Brave, Vivaldi, Chromium and Firefox.",
        default_selected: true,
    },
    Target {
        id: "browser-tracking",
        label: "Cookies & site storage",
        description: "Cookies, local storage, IndexedDB and service-worker caches. Signs you out of websites.",
        default_selected: false,
    },
    Target {
        id: "browser-history",
        label: "Browsing history",
        description: "History, visited links and session restore data.",
        default_selected: false,
    },
    Target {
        id: "recent-files",
        label: "Recent documents",
        description: "The desktop's recently-opened files list.",
        default_selected: true,
    },
    Target {
        id: "thumbnails",
        label: "Thumbnail cache",
        description: "Image previews that can reveal deleted pictures.",
        default_selected: true,
    },
    Target { id: "user-temp", label: "Temporary files", description: "Your temporary folder.", default_selected: true },
];

fn home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir).map(|it| it.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default()
}

/// Chromium-family profile folders ("Default", "Profile 1", …) across installed browsers.
fn chromium_profiles(h: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    let roots: Vec<PathBuf> = {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| h.join(r"AppData\Local"));
        [
            r"Google\Chrome\User Data",
            r"Microsoft\Edge\User Data",
            r"BraveSoftware\Brave-Browser\User Data",
            r"Vivaldi\User Data",
            r"Chromium\User Data",
        ]
        .iter()
        .map(|p| local.join(p))
        .collect()
    };
    #[cfg(not(windows))]
    let roots: Vec<PathBuf> = ["google-chrome", "chromium", "microsoft-edge", "BraveSoftware/Brave-Browser", "vivaldi"]
        .iter()
        .flat_map(|p| [h.join(".config").join(p), h.join(".cache").join(p)])
        .collect();
    roots
        .iter()
        .flat_map(|r| children(r))
        .filter(|p| {
            let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            n == "Default" || n.starts_with("Profile ")
        })
        .collect()
}

fn firefox_profiles(h: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    let roots: Vec<PathBuf> = {
        let roaming = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| h.join(r"AppData\Roaming"));
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| h.join(r"AppData\Local"));
        vec![roaming.join(r"Mozilla\Firefox\Profiles"), local.join(r"Mozilla\Firefox\Profiles")]
    };
    #[cfg(not(windows))]
    let roots: Vec<PathBuf> = vec![h.join(".mozilla/firefox"), h.join(".cache/mozilla/firefox")];
    roots.iter().flat_map(|r| children(r)).collect()
}

fn paths_for(id: &str, h: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match id {
        "browser-cache" => {
            for p in chromium_profiles(h) {
                for sub in ["Cache", "Code Cache", "GPUCache", "DawnCache", "Media Cache"] {
                    out.push(p.join(sub));
                }
            }
            for p in firefox_profiles(h) {
                out.push(p.join("cache2"));
                out.push(p.join("startupCache"));
            }
        }
        "browser-tracking" => {
            for p in chromium_profiles(h) {
                for sub in [
                    "Cookies",
                    "Cookies-journal",
                    "Network/Cookies",
                    "Network/Cookies-journal",
                    "Local Storage",
                    "Session Storage",
                    "IndexedDB",
                    "Service Worker/CacheStorage",
                    "Trust Tokens",
                ] {
                    out.push(p.join(sub));
                }
            }
            for p in firefox_profiles(h) {
                for sub in ["cookies.sqlite", "cookies.sqlite-wal", "webappsstore.sqlite", "storage/default"] {
                    out.push(p.join(sub));
                }
            }
        }
        "browser-history" => {
            for p in chromium_profiles(h) {
                for sub in ["History", "History-journal", "Visited Links", "Top Sites", "Sessions"] {
                    out.push(p.join(sub));
                }
            }
            for p in firefox_profiles(h) {
                for sub in ["places.sqlite", "places.sqlite-wal", "sessionstore.jsonlz4", "sessionstore-backups"] {
                    out.push(p.join(sub));
                }
            }
        }
        "recent-files" => {
            #[cfg(windows)]
            if let Some(r) = std::env::var_os("APPDATA") {
                out.push(PathBuf::from(r).join(r"Microsoft\Windows\Recent"));
            }
            #[cfg(not(windows))]
            out.push(h.join(".local/share/recently-used.xbel"));
        }
        "thumbnails" => {
            #[cfg(windows)]
            if let Some(l) = std::env::var_os("LOCALAPPDATA") {
                out.push(PathBuf::from(l).join(r"Microsoft\Windows\Explorer"));
            }
            #[cfg(not(windows))]
            out.push(h.join(".cache/thumbnails"));
        }
        "user-temp" => {
            #[cfg(windows)]
            out.push(std::env::temp_dir());
            #[cfg(not(windows))]
            out.push(h.join(".cache/tmp"));
        }
        _ => {}
    }
    out
}

fn remove(path: &Path, report: &mut CleanReport, filter: &dyn Fn(&Path) -> bool) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                remove(&e.path(), report, filter);
            }
        }
        let _ = fs::remove_dir(path);
    } else if filter(path) {
        match fs::remove_file(path) {
            Ok(()) => {
                report.files_removed += 1;
                report.bytes_freed += meta.len();
            }
            // Files held open by a running browser are skipped, not fatal.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(_) => {}
        }
    }
}

pub fn clean(ids: &[String]) -> CleanReport {
    let mut report = CleanReport::default();
    let Some(h) = home() else {
        report.errors.push("home folder not found".into());
        return report;
    };
    for id in ids {
        if !TARGETS.iter().any(|t| t.id == id) {
            report.errors.push(format!("unknown target {id}"));
            continue;
        }
        let only_thumbs = |p: &Path| -> bool {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !cfg!(windows) || n.starts_with("thumbcache_") || n.starts_with("iconcache_"))
        };
        let only_links = |p: &Path| -> bool { !cfg!(windows) || p.extension().is_some_and(|e| e == "lnk") };
        for path in paths_for(id, &h) {
            match id.as_str() {
                "thumbnails" => remove(&path, &mut report, &only_thumbs),
                "recent-files" => remove(&path, &mut report, &only_links),
                _ => remove(&path, &mut report, &|_| true),
            }
        }
    }
    report
}
