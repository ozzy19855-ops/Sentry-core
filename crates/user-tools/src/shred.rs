//! Secure file shredder: random passes, a zero pass, fsync after each pass, then repeated
//! renames to scrub the original name from the directory before unlinking.
//!
//! On SSDs (wear levelling), copy-on-write file systems (btrfs, ZFS, APFS) and journaled
//! data modes, overwriting in place cannot guarantee the old blocks are gone; full-disk
//! encryption is the only complete answer there. The UI states this next to the tool.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;

const CHUNK: usize = 1024 * 1024;

#[derive(Debug, Default, Serialize)]
pub struct ShredReport {
    pub files: u64,
    pub bytes: u64,
    pub errors: Vec<String>,
}

pub fn shred_paths(paths: &[PathBuf], random_passes: u32) -> ShredReport {
    let mut report = ShredReport::default();
    for path in paths {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                report.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if meta.is_dir() {
            let mut files: Vec<PathBuf> = walk(path);
            files.sort();
            for f in files {
                shred_one(&f, random_passes, &mut report);
            }
            // Remove the now-empty directory tree, deepest first.
            let mut dirs: Vec<PathBuf> = walk_dirs(path);
            dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
            for d in dirs {
                let _ = fs::remove_dir(&d);
            }
            if let Err(e) = fs::remove_dir(path) {
                report.errors.push(format!("{}: {e}", path.display()));
            }
        } else {
            shred_one(path, random_passes, &mut report);
        }
    }
    report
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else { return out };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            out.extend(walk(&e.path()));
        } else {
            out.push(e.path());
        }
    }
    out
}

fn walk_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else { return out };
    for e in entries.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            out.push(e.path());
            out.extend(walk_dirs(&e.path()));
        }
    }
    out
}

fn shred_one(path: &Path, random_passes: u32, report: &mut ShredReport) {
    match shred_file(path, random_passes) {
        Ok(bytes) => {
            report.files += 1;
            report.bytes += bytes;
        }
        Err(e) => report.errors.push(format!("{}: {e}", path.display())),
    }
}

pub fn shred_file(path: &Path, random_passes: u32) -> std::io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        // Never follow links: remove the link itself, not its target.
        fs::remove_file(path)?;
        return Ok(0);
    }
    let len = meta.len();
    {
        let mut f = OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; CHUNK];
        for pass in 0..=random_passes.clamp(1, 7) {
            let zero_pass = pass == random_passes.clamp(1, 7);
            f.seek(SeekFrom::Start(0))?;
            let mut remaining = len;
            while remaining > 0 {
                let n = remaining.min(CHUNK as u64) as usize;
                if zero_pass {
                    buf[..n].fill(0);
                } else {
                    OsRng.fill_bytes(&mut buf[..n]);
                }
                f.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            f.flush()?;
            f.sync_all()?;
        }
        f.set_len(0)?;
        f.sync_all()?;
    }

    let mut current = path.to_path_buf();
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    for _ in 0..3 {
        let mut name = [0u8; 12];
        OsRng.fill_bytes(&mut name);
        let next = parent.join(hex_name(&name));
        if fs::rename(&current, &next).is_ok() {
            current = next;
        }
    }
    fs::remove_file(&current)?;
    if let Ok(dir) = fs::File::open(&parent) {
        let _ = dir.sync_all();
    }
    Ok(len)
}

fn hex_name(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shreds_files_and_folders() {
        let root = std::env::temp_dir().join(format!("shred-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), vec![7u8; 3 * CHUNK + 17]).unwrap();
        fs::write(root.join("sub/b.txt"), b"secret").unwrap();
        let report = shred_paths(std::slice::from_ref(&root), 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.files, 2);
        assert_eq!(report.bytes, (3 * CHUNK + 17 + 6) as u64);
        assert!(!root.exists());
    }
}
