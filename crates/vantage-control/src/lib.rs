use fs2::FileExt;
use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamilyDescriptor, DB, Options, WriteBatch, WriteOptions,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use vantage_types::{RunManifest, Stage};

const CF_MANIFEST: &str = "manifest";
const CF_CHECKPOINT: &str = "checkpoint";
const CF_ARTIFACT: &str = "artifact";
const CF_CODE: &str = "code";
const CF_STATE: &str = "state";

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("control store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("rocksdb error: {0}")]
    Db(#[from] rocksdb::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("data directory already locked by another vantage process")]
    Locked,
    #[error("control store opened in read-only mode")]
    ReadOnly,
    #[error("manifest mismatch on resume: {0}")]
    ManifestMismatch(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub status: String, // "done" | "retry" | "quarantined"
    pub stage_version: u32,
    pub artifact_hashes: Vec<String>,
    pub attempts: u32,
    pub next_at_unix: i64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub hash: String,
    pub path: String,
    pub size: u64,
    pub tier: u8, // 1=CallTrace, 2=Witness, 3=RawBlock
    pub ref_count: u32,
    pub last_used_unix: i64,
}

/// RocksDB-backed control store with single-process file lock and sync WriteBatch commits (PRD §4, §12).
pub struct ControlStore {
    db: DB,
    _lock_file: Option<File>,
    _lock_path: PathBuf,
}

impl ControlStore {
    pub fn open(dir: impl AsRef<Path>, block_cache_bytes: usize) -> Result<Self, ControlError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let lock_path = dir.join("vantage.lock");
        let lock_file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file
            .try_lock_exclusive()
            .map_err(|_| ControlError::Locked)?;

        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        // PRD §12: WAL capped at 256 MiB, memtables bounded
        opts.set_max_total_wal_size(256 * 1024 * 1024);
        opts.set_write_buffer_size(64 * 1024 * 1024);
        opts.set_max_write_buffer_number(4);

        let mut bb = BlockBasedOptions::default();
        let cache = Cache::new_lru_cache(block_cache_bytes.max(16 * 1024 * 1024));
        bb.set_block_cache(&cache);
        opts.set_block_based_table_factory(&bb);

        let cfs = [CF_MANIFEST, CF_CHECKPOINT, CF_ARTIFACT, CF_CODE, CF_STATE]
            .into_iter()
            .map(|name| ColumnFamilyDescriptor::new(name, opts.clone()))
            .collect::<Vec<_>>();
        let db = DB::open_cf_descriptors(&opts, dir.join("rocksdb"), cfs)?;
        Ok(Self {
            db,
            _lock_file: Some(lock_file),
            _lock_path: lock_path,
        })
    }

    /// Opens an existing RocksDB control store in read-only mode without holding the write lock.
    pub fn open_read_only(dir: impl AsRef<Path>) -> Result<Self, ControlError> {
        let dir = dir.as_ref();
        let lock_path = dir.join("vantage.lock");
        let opts = Options::default();
        let cfs = [CF_MANIFEST, CF_CHECKPOINT, CF_ARTIFACT, CF_CODE, CF_STATE];
        let db = DB::open_cf_for_read_only(&opts, dir.join("rocksdb"), cfs, false)?;
        Ok(Self {
            db,
            _lock_file: None,
            _lock_path: lock_path,
        })
    }

    fn ensure_writable(&self) -> Result<(), ControlError> {
        if self._lock_file.is_none() {
            return Err(ControlError::ReadOnly);
        }
        Ok(())
    }

    pub fn save_manifest(&self, manifest: &RunManifest) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_MANIFEST).unwrap();
        let key = manifest.run_id.as_bytes();
        if let Some(existing) = self.db.get_cf(cf, key)? {
            let prev: RunManifest = serde_json::from_slice(&existing)?;
            if prev.config_hash != manifest.config_hash
                || prev.block_hashes != manifest.block_hashes
            {
                return Err(ControlError::ManifestMismatch(format!(
                    "run {} existing manifest differs in config_hash or block_hashes",
                    manifest.run_id
                )));
            }
            return Ok(());
        }
        let val = serde_json::to_vec(manifest)?;
        let mut wo = WriteOptions::default();
        wo.set_sync(true);
        self.db.put_cf_opt(cf, key, val, &wo)?;
        Ok(())
    }

    pub fn get_manifest(&self, run_id: Uuid) -> Result<Option<RunManifest>, ControlError> {
        let cf = self.db.cf_handle(CF_MANIFEST).unwrap();
        match self.db.get_cf(cf, run_id.as_bytes())? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn list_manifests(&self) -> Result<Vec<RunManifest>, ControlError> {
        let cf = self.db.cf_handle(CF_MANIFEST).unwrap();
        let mut out = Vec::new();
        for item in self.db.iterator_cf(cf, rocksdb::IteratorMode::Start) {
            let (_, v) = item?;
            out.push(serde_json::from_slice(&v)?);
        }
        Ok(out)
    }

    fn checkpoint_key(run_id: Uuid, block: u64, stage: Stage) -> [u8; 25] {
        let mut k = [0u8; 25];
        k[..16].copy_from_slice(run_id.as_bytes());
        k[16..24].copy_from_slice(&block.to_be_bytes());
        k[24] = stage as u8;
        k
    }

    pub fn get_checkpoint(
        &self,
        run_id: Uuid,
        block: u64,
        stage: Stage,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let cf = self.db.cf_handle(CF_CHECKPOINT).unwrap();
        let key = Self::checkpoint_key(run_id, block, stage);
        match self.db.get_cf(cf, key)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Commits a batch of block stage checkpoints atomically with sync enabled (PRD §4).
    pub fn commit_checkpoints(
        &self,
        entries: &[(Uuid, u64, Stage, CheckpointRecord)],
    ) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_CHECKPOINT).unwrap();
        let mut batch = WriteBatch::default();
        for (run_id, block, stage, rec) in entries {
            let key = Self::checkpoint_key(*run_id, *block, *stage);
            batch.put_cf(cf, key, serde_json::to_vec(rec)?);
        }
        let mut wo = WriteOptions::default();
        wo.set_sync(true);
        self.db.write_opt(batch, &wo)?;
        Ok(())
    }

    /// Returns true if stage is complete at >= `required_version` (PRD §4 stage_version resume rule).
    pub fn is_stage_complete(
        &self,
        run_id: Uuid,
        block: u64,
        stage: Stage,
        required_version: u32,
    ) -> Result<bool, ControlError> {
        if let Some(cp) = self.get_checkpoint(run_id, block, stage)? {
            Ok(cp.status == "done" && cp.stage_version >= required_version)
        } else {
            Ok(false)
        }
    }

    pub fn is_quarantined(&self, run_id: Uuid, block: u64) -> Result<Option<String>, ControlError> {
        for st in [
            Stage::Fetched,
            Stage::Verified,
            Stage::Decoded,
            Stage::Stored,
            Stage::Witnessed,
            Stage::Replayed,
            Stage::Analyzed,
        ] {
            if let Some(cp) = self.get_checkpoint(run_id, block, st)?
                && cp.status == "quarantined"
            {
                return Ok(Some(cp.reason.unwrap_or_else(|| "quarantined".into())));
            }
        }
        Ok(None)
    }

    pub fn put_artifact_meta(&self, meta: &ArtifactMeta) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_ARTIFACT).unwrap();
        self.db
            .put_cf(cf, meta.hash.as_bytes(), serde_json::to_vec(meta)?)?;
        Ok(())
    }

    pub fn list_artifacts_by_eviction_order(&self) -> Result<Vec<ArtifactMeta>, ControlError> {
        let cf = self.db.cf_handle(CF_ARTIFACT).unwrap();
        let mut list = Vec::new();
        for item in self.db.iterator_cf(cf, rocksdb::IteratorMode::Start) {
            let (_, v) = item?;
            list.push(serde_json::from_slice::<ArtifactMeta>(&v)?);
        }
        // PRD §12: Eviction order 1=CallTrace, 2=Witness, 3=RawBlock; LRU within tier
        list.sort_by_key(|a| (a.tier, a.last_used_unix));
        Ok(list)
    }

    pub fn remove_artifact_meta(&self, hash: &str) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_ARTIFACT).unwrap();
        self.db.delete_cf(cf, hash.as_bytes())?;
        Ok(())
    }

    pub fn put_code(&self, code_hash: &[u8; 32], bytecode: &[u8]) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_CODE).unwrap();
        if self.db.get_cf(cf, code_hash)?.is_none() {
            self.db.put_cf(cf, code_hash, bytecode)?;
        }
        Ok(())
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, ControlError> {
        let cf = self.db.cf_handle(CF_CODE).unwrap();
        Ok(self.db.get_cf(cf, code_hash)?)
    }

    pub fn put_state(
        &self,
        block_hash: &[u8; 32],
        address: &[u8; 20],
        slot: &[u8; 32],
        value: &[u8],
    ) -> Result<(), ControlError> {
        self.ensure_writable()?;
        let cf = self.db.cf_handle(CF_STATE).unwrap();
        let mut key = [0u8; 84];
        key[..32].copy_from_slice(block_hash);
        key[32..52].copy_from_slice(address);
        key[52..84].copy_from_slice(slot);
        self.db.put_cf(cf, key, value)?;
        Ok(())
    }

    pub fn get_state(
        &self,
        block_hash: &[u8; 32],
        address: &[u8; 20],
        slot: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, ControlError> {
        let cf = self.db.cf_handle(CF_STATE).unwrap();
        let mut key = [0u8; 84];
        key[..32].copy_from_slice(block_hash);
        key[32..52].copy_from_slice(address);
        key[52..84].copy_from_slice(slot);
        Ok(self.db.get_cf(cf, key)?)
    }
}
