//! Encrypted quarantine vault.
//!
//! A detected file is first locked down in place (mode 000 / SYSTEM-only ACL), then read,
//! sealed with AES-256-GCM under a per-installation key (the record id is bound as AAD so
//! blobs cannot be swapped between records), written to the vault and finally unlinked.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context};
use platform_os::VaultStorage;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use shared_ipc::QuarantineEntry;

const BLOB_MAGIC: &[u8; 4] = b"SCQ1";
const NONCE_LEN: usize = 12;
const MAX_QUARANTINE_BYTES: u64 = 512 * 1024 * 1024;

pub struct Quarantine {
    dir: PathBuf,
    cipher: Aes256Gcm,
    db: Mutex<Connection>,
    storage: Arc<dyn VaultStorage>,
}

#[derive(Debug)]
pub struct QuarantineOutcome {
    pub entry: QuarantineEntry,
    /// The original could not be removed (e.g. an executable image still mapped on Windows);
    /// it remains locked down in place.
    pub original_left_locked: bool,
}

impl Quarantine {
    pub fn open(storage: Arc<dyn VaultStorage>) -> anyhow::Result<Self> {
        let dir = storage.quarantine_dir();
        fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        if let Err(e) = storage.secure_path(&dir) {
            tracing::warn!("could not restrict quarantine folder: {e}");
        }
        let key = load_or_create_key(&dir.join("vault.key"), storage.as_ref())?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("invalid vault key length"))?;

        let db = Connection::open(dir.join("quarantine.db")).context("open quarantine index")?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS items (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                reason TEXT NOT NULL,
                mode INTEGER,
                quarantined_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self { dir, cipher, db: Mutex::new(db), storage })
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.vault"))
    }

    pub fn quarantine(&self, path: &Path, sha256: &str, reason: &str) -> anyhow::Result<QuarantineOutcome> {
        let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            bail!("{} is too large to quarantine ({} bytes)", path.display(), meta.len());
        }
        let previous_mode = match self.storage.lock_down(path) {
            Ok(mode) => mode,
            Err(e) => {
                tracing::warn!("could not strip permissions from {}: {e}", path.display());
                None
            }
        };

        let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let sealed = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &data, aad: id.as_bytes() })
            .map_err(|_| anyhow!("encryption failed"))?;

        let blob = self.blob_path(&id);
        {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&blob)?;
            f.write_all(BLOB_MAGIC)?;
            f.write_all(&nonce)?;
            f.write_all(&sealed)?;
            f.sync_all()?;
        }
        if let Err(e) = self.storage.secure_path(&blob) {
            tracing::warn!("could not restrict {}: {e}", blob.display());
        }

        let now = crate::now_secs();
        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: path.display().to_string(),
            sha256: sha256.to_string(),
            size: data.len() as u64,
            reason: reason.to_string(),
            quarantined_at: now,
        };
        self.lock_db()?.execute(
            "INSERT INTO items (id, original_path, sha256, size, reason, mode, quarantined_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![entry.id, entry.original_path, entry.sha256, entry.size as i64, entry.reason, previous_mode, now as i64],
        )?;

        let original_left_locked = match fs::remove_file(path) {
            Ok(()) => false,
            Err(e) => {
                tracing::warn!("{} sealed but could not be removed: {e}", path.display());
                true
            }
        };
        Ok(QuarantineOutcome { entry, original_left_locked })
    }

    pub fn list(&self) -> anyhow::Result<Vec<QuarantineEntry>> {
        let db = self.lock_db()?;
        let mut stmt = db.prepare(
            "SELECT id, original_path, sha256, size, reason, quarantined_at FROM items ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(QuarantineEntry {
                id: r.get(0)?,
                original_path: r.get(1)?,
                sha256: r.get(2)?,
                size: r.get::<_, i64>(3)? as u64,
                reason: r.get(4)?,
                quarantined_at: r.get::<_, i64>(5)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn count(&self) -> u64 {
        self.lock_db()
            .ok()
            .and_then(|db| db.query_row("SELECT COUNT(*) FROM items", [], |r| r.get::<_, i64>(0)).ok())
            .unwrap_or(0) as u64
    }

    /// Decrypts an item back to its original location (or `destination`). Never overwrites.
    pub fn restore(&self, id: &str, destination: Option<&Path>) -> anyhow::Result<PathBuf> {
        validate_id(id)?;
        let (original, mode): (String, Option<u32>) = self
            .lock_db()?
            .query_row("SELECT original_path, mode FROM items WHERE id = ?1", params![id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .ok_or_else(|| anyhow!("no quarantined item {id}"))?;
        let target = destination.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(&original));

        let raw = fs::read(self.blob_path(id)).context("read sealed item")?;
        if raw.len() < BLOB_MAGIC.len() + NONCE_LEN || &raw[..4] != BLOB_MAGIC {
            bail!("sealed item {id} is corrupt");
        }
        let nonce = &raw[4..4 + NONCE_LEN];
        let plain = self
            .cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: &raw[4 + NONCE_LEN..], aad: id.as_bytes() })
            .map_err(|_| anyhow!("sealed item {id} failed authentication"))?;

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        {
            let mut f: File = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .with_context(|| format!("{} already exists or is not writable", target.display()))?;
            f.write_all(&plain)?;
            f.sync_all()?;
        }
        if let Err(e) = self.storage.restore_mode(&target, mode) {
            tracing::warn!("restored {} but could not reset permissions: {e}", target.display());
        }
        self.remove_record(id)?;
        Ok(target)
    }

    pub fn delete(&self, id: &str) -> anyhow::Result<()> {
        validate_id(id)?;
        self.remove_record(id)
    }

    fn remove_record(&self, id: &str) -> anyhow::Result<()> {
        let blob = self.blob_path(id);
        if blob.exists() {
            fs::remove_file(&blob)?;
        }
        self.lock_db()?.execute("DELETE FROM items WHERE id = ?1", params![id])?;
        Ok(())
    }

    fn lock_db(&self) -> anyhow::Result<std::sync::MutexGuard<'_, Connection>> {
        self.db.lock().map_err(|_| anyhow!("quarantine index lock poisoned"))
    }
}

fn validate_id(id: &str) -> anyhow::Result<()> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        bail!("invalid quarantine id")
    }
}

fn load_or_create_key(path: &Path, storage: &dyn VaultStorage) -> anyhow::Result<[u8; 32]> {
    if let Ok(bytes) = fs::read(path) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        bail!("vault key {} is corrupt", path.display());
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
        f.write_all(&key)?;
        f.sync_all()?;
    }
    if let Err(e) = storage.secure_path(path) {
        tracing::warn!("could not restrict vault key: {e}");
    }
    Ok(key)
}
