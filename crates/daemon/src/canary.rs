//! Ransomware tripwires: hidden zero-byte decoy documents planted in user folders.
//! Names sort to the very start and end of a directory listing so that bulk encryptors
//! walking a folder alphabetically hit a canary first.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

#[cfg(unix)]
const NAMES: &[&str] = &[".!sentry-ledger.docx", ".~~sentry-archive.xlsx"];
#[cfg(windows)]
const NAMES: &[&str] = &["!sentry-ledger.docx", "~~sentry-archive.xlsx"];

#[derive(Default)]
pub struct CanarySet {
    paths: HashSet<PathBuf>,
}

impl CanarySet {
    pub fn deploy(roots: &[PathBuf]) -> Self {
        let mut paths = HashSet::new();
        for root in roots {
            if !root.is_dir() {
                continue;
            }
            for name in NAMES {
                let path = root.join(name);
                match plant(&path) {
                    Ok(()) => {
                        paths.insert(path);
                    }
                    Err(e) => tracing::debug!("could not plant canary {}: {e}", path.display()),
                }
            }
        }
        tracing::info!(count = paths.len(), "ransomware canaries deployed");
        Self { paths }
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.paths.contains(path)
    }

    pub fn is_canary_name(path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()).is_some_and(|n| NAMES.contains(&n))
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        self.paths.iter().cloned().collect()
    }

    /// Re-creates a canary after it was tampered with so the tripwire stays armed.
    pub fn rearm(&self, path: &Path) {
        if self.paths.contains(path) {
            let _ = std::fs::remove_file(path);
            if let Err(e) = plant(path) {
                tracing::warn!("could not re-arm canary {}: {e}", path.display());
            }
        }
    }
}

fn plant(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.is_file() && meta.len() == 0 {
            return Ok(());
        }
        std::fs::remove_file(path)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        opts.attributes(FILE_ATTRIBUTE_HIDDEN);
    }
    opts.open(path)?;
    // Owned by the folder's owner: a canary the user's processes cannot write would never trip.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(parent) = path.parent() {
            if let Ok(meta) = std::fs::metadata(parent) {
                let _ = std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid()));
            }
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}
