//! SHA-256 signature database.
//!
//! Plain-text hash lists (MalwareBazaar `full_sha256.txt`, one hash per line, `#` comments,
//! CSV exports) are compiled into a sorted array of 32-byte records that is memory-mapped
//! and binary-searched. Only the handful of pages touched by a lookup become resident, so
//! a multi-million entry list costs almost nothing in RSS.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use memmap2::Mmap;

const MAGIC: &[u8; 8] = b"SCHASH01";
const RECORD: usize = 32;

pub struct HashDb {
    map: Option<Mmap>,
    count: u64,
}

impl HashDb {
    pub fn empty() -> Self {
        Self { map: None, count: 0 }
    }

    /// Loads every `*.txt` / `*.csv` list in `source_dir`, recompiling `compiled` when stale.
    pub fn load(source_dir: &Path, compiled: &Path) -> anyhow::Result<Self> {
        let sources = list_sources(source_dir);
        let newest_source = sources.iter().filter_map(|p| modified(p)).max();
        let stale = match (modified(compiled), newest_source) {
            (None, Some(_)) => true,
            (Some(c), Some(s)) => s > c,
            (_, None) => false,
        };
        if stale {
            compile(&sources, compiled)?;
        }
        if !compiled.exists() {
            return Ok(Self::empty());
        }
        let file = File::open(compiled)?;
        // SAFETY: the compiled database is owned by the service and replaced atomically via rename,
        // so the mapped file is never truncated underneath us.
        let map = unsafe { Mmap::map(&file)? };
        if map.len() < MAGIC.len() || &map[..MAGIC.len()] != MAGIC || !(map.len() - MAGIC.len()).is_multiple_of(RECORD)
        {
            anyhow::bail!("corrupt hash database {}", compiled.display());
        }
        let count = ((map.len() - MAGIC.len()) / RECORD) as u64;
        Ok(Self { map: Some(map), count })
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        let Some(map) = &self.map else { return false };
        let records = &map[MAGIC.len()..];
        let (mut lo, mut hi) = (0usize, records.len() / RECORD);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let rec = &records[mid * RECORD..(mid + 1) * RECORD];
            match rec.cmp(digest.as_slice()) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }
}

fn modified(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn list_sources(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "txt" || e == "csv"))
        .collect();
    out.sort();
    out
}

/// Extracts the first 64-hex-digit token from a line (handles quoted CSV columns).
pub(crate) fn parse_line(line: &str) -> Option<[u8; 32]> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    for token in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim_matches('"');
        if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = [0u8; 32];
            hex::decode_to_slice(token, &mut out).ok()?;
            return Some(out);
        }
    }
    None
}

fn compile(sources: &[PathBuf], compiled: &Path) -> anyhow::Result<()> {
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    for src in sources {
        let reader = BufReader::new(File::open(src)?);
        for line in reader.lines() {
            let line = line?;
            if let Some(h) = parse_line(&line) {
                hashes.push(h);
            }
        }
    }
    hashes.sort_unstable();
    hashes.dedup();
    if let Some(parent) = compiled.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = compiled.with_extension("tmp");
    {
        let mut w = BufWriter::new(File::create(&tmp)?);
        w.write_all(MAGIC)?;
        for h in &hashes {
            w.write_all(h)?;
        }
        w.flush()?;
        w.get_ref().sync_all()?;
    }
    fs::rename(&tmp, compiled)?;
    tracing::info!(hashes = hashes.len(), "compiled signature database");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_looks_up() {
        let dir = std::env::temp_dir().join(format!("sc-hashdb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = "a".repeat(64);
        let b = "0123456789abcdef".repeat(4);
        fs::write(dir.join("full_sha256.txt"), format!("# MalwareBazaar\n{a}\n\"{b}\",\"exe\"\nnot-a-hash\n")).unwrap();
        let db = HashDb::load(&dir, &dir.join("db.bin")).unwrap();
        assert_eq!(db.len(), 2);
        let mut needle = [0u8; 32];
        hex::decode_to_slice(&b, &mut needle).unwrap();
        assert!(db.contains(&needle));
        assert!(!db.contains(&[0u8; 32]));
        fs::remove_dir_all(&dir).unwrap();
    }
}
