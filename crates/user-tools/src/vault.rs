//! Zero-knowledge password & 2FA vault.
//!
//! The master password never leaves memory: Argon2id derives a 256-bit key, every record
//! (titles included) is sealed with AES-256-GCM using the record id as associated data,
//! and only ciphertext reaches the SQLite file.

use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use totp_rs::{Secret, TOTP};
use zeroize::Zeroizing;

const VERIFIER: &[u8] = b"sentry-vault-verifier-v1";
const NONCE_LEN: usize = 12;
const DEFAULT_M_COST: u32 = 64 * 1024;
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,
    #[error("vault has not been created yet")]
    NotInitialized,
    #[error("vault already exists")]
    AlreadyInitialized,
    #[error("wrong master password")]
    WrongPassword,
    #[error("master password must be at least 10 characters")]
    WeakPassword,
    #[error("entry not found")]
    NotFound,
    #[error("stored data failed authentication (corrupted or tampered)")]
    Corrupt,
    #[error("invalid 2FA secret: {0}")]
    Totp(String),
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error(transparent)]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    #[serde(default)]
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    /// `otpauth://totp/...` URI or a bare base32 secret.
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub updated: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub has_totp: bool,
    pub updated: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u64,
}

pub struct Vault {
    conn: Connection,
    key: Option<Zeroizing<[u8; 32]>>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn derive(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password.as_bytes(), salt, key.as_mut()).map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| VaultError::Corrupt)?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut out = nonce.to_vec();
    out.extend(
        cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad }).map_err(|_| VaultError::Corrupt)?,
    );
    Ok(out)
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(VaultError::Corrupt);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| VaultError::Corrupt)?;
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Corrupt)
}

impl Vault {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, sealed BLOB NOT NULL);",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self { conn, key: None })
    }

    fn meta(&self, k: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0)).optional()?)
    }

    fn meta_u32(&self, k: &str, default: u32) -> Result<u32> {
        Ok(self.meta(k)?.and_then(|v| v.try_into().ok()).map(u32::from_le_bytes).unwrap_or(default))
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.meta("verifier")?.is_some())
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    fn key(&self) -> Result<&[u8; 32]> {
        self.key.as_deref().ok_or(VaultError::Locked)
    }

    pub fn initialize(&mut self, master: &str) -> Result<()> {
        if self.is_initialized()? {
            return Err(VaultError::AlreadyInitialized);
        }
        if master.chars().count() < 10 {
            return Err(VaultError::WeakPassword);
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let key = derive(master, &salt, DEFAULT_M_COST, DEFAULT_T_COST, DEFAULT_P_COST)?;
        let verifier = seal(&key, b"verifier", VERIFIER)?;
        let tx = self.conn.transaction()?;
        for (k, v) in [
            ("salt", salt.to_vec()),
            ("m_cost", DEFAULT_M_COST.to_le_bytes().to_vec()),
            ("t_cost", DEFAULT_T_COST.to_le_bytes().to_vec()),
            ("p_cost", DEFAULT_P_COST.to_le_bytes().to_vec()),
            ("verifier", verifier),
        ] {
            tx.execute("INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)", params![k, v])?;
        }
        tx.commit()?;
        self.key = Some(key);
        Ok(())
    }

    pub fn unlock(&mut self, master: &str) -> Result<()> {
        let salt = self.meta("salt")?.ok_or(VaultError::NotInitialized)?;
        let verifier = self.meta("verifier")?.ok_or(VaultError::NotInitialized)?;
        let key = derive(
            master,
            &salt,
            self.meta_u32("m_cost", DEFAULT_M_COST)?,
            self.meta_u32("t_cost", DEFAULT_T_COST)?,
            self.meta_u32("p_cost", DEFAULT_P_COST)?,
        )?;
        match open(&key, b"verifier", &verifier) {
            Ok(plain) if plain.as_slice() == VERIFIER => {
                self.key = Some(key);
                Ok(())
            }
            _ => Err(VaultError::WrongPassword),
        }
    }

    pub fn lock(&mut self) {
        self.key = None;
    }

    pub fn list(&self) -> Result<Vec<EntrySummary>> {
        let key = self.key()?;
        let mut stmt = self.conn.prepare("SELECT id, sealed FROM items")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, sealed) = row?;
            let plain = open(key, id.as_bytes(), &sealed)?;
            let e: Entry = serde_json::from_slice(&plain)?;
            out.push(EntrySummary {
                id: id.clone(),
                title: e.title.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                has_totp: !e.totp.trim().is_empty(),
                updated: e.updated,
            });
        }
        out.sort_by_key(|e| e.title.to_lowercase());
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<Entry> {
        let key = self.key()?;
        let sealed: Vec<u8> = self
            .conn
            .query_row("SELECT sealed FROM items WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?
            .ok_or(VaultError::NotFound)?;
        let plain = open(key, id.as_bytes(), &sealed)?;
        let mut e: Entry = serde_json::from_slice(&plain)?;
        e.id = id.to_string();
        Ok(e)
    }

    pub fn upsert(&self, mut entry: Entry) -> Result<String> {
        let key = self.key()?;
        if !entry.totp.trim().is_empty() {
            build_totp(&entry.totp)?;
        }
        if entry.id.is_empty() {
            entry.id = uuid::Uuid::new_v4().simple().to_string();
        }
        entry.updated = now();
        let plain = Zeroizing::new(serde_json::to_vec(&entry)?);
        let sealed = seal(key, entry.id.as_bytes(), &plain)?;
        self.conn.execute("INSERT OR REPLACE INTO items (id, sealed) VALUES (?1, ?2)", params![entry.id, sealed])?;
        Ok(entry.id.clone())
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        self.key()?;
        let n = self.conn.execute("DELETE FROM items WHERE id = ?1", params![id])?;
        if n == 0 {
            return Err(VaultError::NotFound);
        }
        Ok(())
    }

    pub fn totp(&self, id: &str) -> Result<TotpCode> {
        let entry = self.get(id)?;
        let totp = build_totp(&entry.totp)?;
        let code = totp.generate_current().map_err(|e| VaultError::Totp(e.to_string()))?;
        let remaining = totp.ttl().map_err(|e| VaultError::Totp(e.to_string()))?;
        Ok(TotpCode { code, remaining })
    }

    /// Re-encrypts every record under a key derived from `new_master`, atomically.
    pub fn change_master(&mut self, old: &str, new_master: &str) -> Result<()> {
        if new_master.chars().count() < 10 {
            return Err(VaultError::WeakPassword);
        }
        self.unlock(old)?;
        let old_key = self.key()?.to_owned();
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let new_key = derive(new_master, &salt, DEFAULT_M_COST, DEFAULT_T_COST, DEFAULT_P_COST)?;

        let rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = self.conn.prepare("SELECT id, sealed FROM items")?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            mapped.collect::<std::result::Result<_, _>>()?
        };
        let tx = self.conn.transaction()?;
        for (id, sealed) in rows {
            let plain = open(&old_key, id.as_bytes(), &sealed)?;
            let resealed = seal(&new_key, id.as_bytes(), &plain)?;
            tx.execute("UPDATE items SET sealed = ?2 WHERE id = ?1", params![id, resealed])?;
        }
        tx.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('salt', ?1)", params![salt.to_vec()])?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('verifier', ?1)",
            params![seal(&new_key, b"verifier", VERIFIER)?],
        )?;
        tx.commit()?;
        self.key = Some(new_key);
        Ok(())
    }
}

/// Accepts `otpauth://` URIs or bare base32 secrets (spaces and lowercase tolerated).
pub fn build_totp(spec: &str) -> Result<TOTP> {
    let spec = spec.trim();
    if spec.starts_with("otpauth://") {
        return TOTP::from_url_unchecked(spec).map_err(|e| VaultError::Totp(format!("{e:?}")));
    }
    let cleaned: String = spec.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase();
    let cleaned = cleaned.trim_end_matches('=').to_string();
    let bytes = Secret::Encoded(cleaned).to_bytes().map_err(|e| VaultError::Totp(format!("{e:?}")))?;
    if bytes.len() < 10 {
        return Err(VaultError::Totp("secret is too short".into()));
    }
    Ok(TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, bytes, None, String::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault() -> (Vault, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "vault-test-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        (Vault::open(&path).unwrap(), path)
    }

    #[test]
    fn lifecycle() {
        let (mut v, path) = temp_vault();
        assert!(matches!(v.initialize("short"), Err(VaultError::WeakPassword)));
        v.initialize("correct horse battery").unwrap();
        let id = v
            .upsert(Entry {
                title: "Mail".into(),
                username: "me@example.com".into(),
                password: "s3cret!".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.list().unwrap().len(), 1);
        let code = v.totp(&id).unwrap();
        assert_eq!(code.code.len(), 6);
        assert!(code.remaining <= 30);

        // Nothing readable on disk.
        drop(v);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"s3cret!"));
        assert!(!raw.windows(4).any(|w| w == b"Mail"));

        let mut v = Vault::open(&path).unwrap();
        assert!(matches!(v.list(), Err(VaultError::Locked)));
        assert!(matches!(v.unlock("wrong password!!"), Err(VaultError::WrongPassword)));
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.get(&id).unwrap().password, "s3cret!");

        v.change_master("correct horse battery", "new master passphrase").unwrap();
        v.lock();
        assert!(v.unlock("correct horse battery").is_err());
        v.unlock("new master passphrase").unwrap();
        assert_eq!(v.get(&id).unwrap().username, "me@example.com");
        v.delete(&id).unwrap();
        assert!(v.list().unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rfc6238_vector() {
        // RFC 6238 SHA-1 secret "12345678901234567890", T = 59 -> 94287082 (8 digits).
        let t = TOTP::new_unchecked(
            totp_rs::Algorithm::SHA1,
            8,
            0,
            30,
            b"12345678901234567890".to_vec(),
            None,
            String::new(),
        );
        assert_eq!(t.generate(59), "94287082");
        assert!(build_totp("otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example").is_ok());
        assert!(build_totp("jbsw y3dp ehpk 3pxp").is_ok());
        assert!(build_totp("!!!").is_err());
    }
}
