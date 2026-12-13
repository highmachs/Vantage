use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("artifact not found: {0}")]
    NotFound(String),
    #[error("hash mismatch for {expected}: got {actual}")]
    HashMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    CallTrace = 1,
    Witness = 2,
    RawBlock = 3,
    RawReceipts = 4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub hash: String,
    pub kind: ArtifactKind,
    pub uncompressed_len: u64,
    pub compressed_len: u64,
    pub last_access_unix: i64,
    pub cold_repacked: bool,
}

/// Content-addressed BLAKE3 + zstd artifact vault with atomic writes (PRD §1, §4, §12).
pub struct Vault {
    root: PathBuf,
}

impl Vault {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path_for(&self, hash: &str) -> PathBuf {
        let p1 = &hash[..2.min(hash.len())];
        let p2 = &hash[2.min(hash.len())..4.min(hash.len())];
        self.root.join(p1).join(p2).join(format!("{hash}.zst"))
    }

    /// Compresses at zstd level 3 and commits atomically via temp file + sync + rename (PRD §4, §12).
    pub fn put(&self, kind: ArtifactKind, raw: &[u8]) -> Result<VaultEntry, VaultError> {
        let hash = blake3::hash(raw).to_hex().to_string();
        let dest = self.path_for(&hash);
        if dest.exists() {
            let meta = fs::metadata(&dest)?;
            return Ok(VaultEntry {
                hash,
                kind,
                uncompressed_len: raw.len() as u64,
                compressed_len: meta.len(),
                last_access_unix: chrono_now(),
                cold_repacked: false,
            });
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let compressed = zstd::bulk::compress(raw, 3)?;
        let nonce: u64 = rand::random();
        let tmp = dest.with_extension(format!("tmp.{}.{nonce}", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
        }
        // On Windows rename fails if dest exists concurrently; handle benign race
        if let Err(e) = fs::rename(&tmp, &dest) {
            if dest.exists() {
                let _ = fs::remove_file(&tmp);
            } else {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
        }
        Ok(VaultEntry {
            hash,
            kind,
            uncompressed_len: raw.len() as u64,
            compressed_len: compressed.len() as u64,
            last_access_unix: chrono_now(),
            cold_repacked: false,
        })
    }

    pub fn get(&self, hash: &str) -> Result<Vec<u8>, VaultError> {
        let path = self.path_for(hash);
        if !path.exists() {
            return Err(VaultError::NotFound(hash.to_string()));
        }
        let mut buf = Vec::new();
        File::open(&path)?.read_to_end(&mut buf)?;
        let raw = zstd::stream::decode_all(buf.as_slice())?;
        let actual = blake3::hash(&raw).to_hex().to_string();
        if actual != hash {
            return Err(VaultError::HashMismatch {
                expected: hash.to_string(),
                actual,
            });
        }
        Ok(raw)
    }

    /// Repacks an existing vault file at zstd level 9 for cold storage (PRD §12).
    pub fn repack_cold(&self, hash: &str) -> Result<u64, VaultError> {
        let raw = self.get(hash)?;
        let compressed = zstd::bulk::compress(&raw, 9)?;
        let dest = self.path_for(hash);
        let nonce: u64 = rand::random();
        let tmp = dest.with_extension(format!("cold.{}.{nonce}", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
        }
        #[cfg(windows)]
        {
            // Replace existing atomically via remove + rename on Windows
            let _ = fs::remove_file(&dest);
        }
        fs::rename(&tmp, &dest)?;
        Ok(compressed.len() as u64)
    }

    pub fn delete(&self, hash: &str) -> Result<u64, VaultError> {
        let path = self.path_for(hash);
        if !path.exists() {
            return Ok(0);
        }
        let len = fs::metadata(&path)?.len();
        fs::remove_file(&path)?;
        Ok(len)
    }

    pub fn total_bytes(&self) -> Result<u64, VaultError> {
        dir_size(&self.root)
    }
}

fn dir_size(dir: &Path) -> Result<u64, VaultError> {
    let mut sum = 0u64;
    if !dir.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            sum += dir_size(&entry.path())?;
        } else {
            sum += meta.len();
        }
    }
    Ok(sum)
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
