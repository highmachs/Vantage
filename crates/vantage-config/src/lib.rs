use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vantage_types::ChainProfile;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid TOML in {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("invalid configuration: {0}")]
    Validation(String),
}

/// Redacts endpoint URLs and embedded credentials in Debug/Display logs (PRD §2, §14).
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct SecretUrl(String);

impl SecretUrl {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for SecretUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("SecretUrl(<empty>)")
        } else {
            f.write_str("SecretUrl(<redacted>)")
        }
    }
}

impl fmt::Display for SecretUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSection {
    pub profile: PathBuf,
    #[serde(default = "default_scale_factor")]
    pub scale_factor: u32,
}

fn default_scale_factor() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathsSection {
    pub data_dir: PathBuf,
    #[serde(default = "default_labels_file")]
    pub labels_file: PathBuf,
}

fn default_labels_file() -> PathBuf {
    PathBuf::from("labels/mainnet_routers_pools_builders.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClickHouseSection {
    pub url: String,
    pub database: String,
    pub user: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsSection {
    pub disk_quota_gib: u64,
    pub memory_budget_gib: u64,
    pub queue_bytes_mib: u64,
    pub replay_workers: usize,
    pub store_max_write_mib_s: u64,
    pub batch_blocks: usize,
    pub batch_bytes_mib: usize,
    pub retention_slack: f64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            disk_quota_gib: 300,
            memory_budget_gib: 8,
            queue_bytes_mib: 2048,
            replay_workers: 8,
            store_max_write_mib_s: 80,
            batch_blocks: 100,
            batch_bytes_mib: 64,
            retention_slack: 0.10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySection {
    pub max_blocks_per_run: usize,
    pub max_tx_per_block: usize,
    pub max_wall_seconds_per_block: u64,
    pub memory_per_worker_mib: usize,
    pub rpc_miss_budget: usize,
    pub threads: usize,
}

impl Default for ReplaySection {
    fn default() -> Self {
        Self {
            max_blocks_per_run: 5_000,
            max_tx_per_block: 1_000,
            max_wall_seconds_per_block: 30,
            memory_per_worker_mib: 512,
            rpc_miss_budget: 50,
            threads: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSection {
    pub bind: String,
    pub bearer_token: String,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".to_string(),
            bearer_token: "vantage-local-dev-token".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VantageConfig {
    pub chain: ChainSection,
    pub paths: PathsSection,
    pub clickhouse: ClickHouseSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub replay: ReplaySection,
    #[serde(default)]
    pub api: ApiSection,
    #[serde(skip)]
    pub rpc_url: SecretUrl,
    #[serde(skip)]
    pub secondary_rpc_url: SecretUrl,
    #[serde(skip)]
    pub beacon_url: SecretUrl,
    #[serde(skip)]
    pub relay_urls: Vec<SecretUrl>,
    #[serde(skip)]
    pub seed: u64,
}

impl VantageConfig {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|source| ConfigError::Toml {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
        cfg.seed = 20261212;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_chain_profile(&self, base_dir: &Path) -> Result<ChainProfile, ConfigError> {
        let p = if self.chain.profile.is_absolute() {
            self.chain.profile.clone()
        } else {
            base_dir.join(&self.chain.profile)
        };
        let raw = std::fs::read_to_string(&p).map_err(|source| ConfigError::Io {
            path: p.clone(),
            source,
        })?;
        toml::from_str(&raw).map_err(|source| ConfigError::Toml {
            path: p,
            source: Box::new(source),
        })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.limits.disk_quota_gib == 0 {
            return Err(ConfigError::Validation("disk_quota_gib must be > 0".into()));
        }
        if self.limits.memory_budget_gib == 0 || self.limits.queue_bytes_mib == 0 {
            return Err(ConfigError::Validation(
                "memory_budget_gib and queue_bytes_mib must be > 0".into(),
            ));
        }
        if self.limits.batch_blocks == 0 || self.limits.batch_bytes_mib == 0 {
            return Err(ConfigError::Validation(
                "batch_blocks and batch_bytes_mib must be > 0".into(),
            ));
        }
        if !(0.0..=1.0).contains(&self.limits.retention_slack) {
            return Err(ConfigError::Validation(
                "retention_slack must be within [0.0, 1.0]".into(),
            ));
        }
        if self.replay.threads == 0 || self.replay.max_tx_per_block == 0 {
            return Err(ConfigError::Validation(
                "replay threads and max_tx_per_block must be > 0".into(),
            ));
        }
        if !self.api.bind.starts_with("127.0.0.1:") && !self.api.bind.starts_with("localhost:") {
            return Err(ConfigError::Validation(
                "api.bind must be localhost-only (127.0.0.1:* or localhost:*)".into(),
            ));
        }
        Ok(())
    }

    pub fn config_hash(&self) -> String {
        let serialized = toml::to_string(self).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(serialized.as_bytes());
        hex::encode(h.finalize())
    }

    /// Collects secret strings so loggers and tests can verify zero secret leakage (AC17).
    pub fn secret_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for u in [
            self.rpc_url.expose(),
            self.secondary_rpc_url.expose(),
            self.beacon_url.expose(),
        ] {
            if !u.is_empty() {
                out.push(u);
            }
        }
        for r in &self.relay_urls {
            if !r.is_empty() {
                out.push(r.expose());
            }
        }
        if !self.clickhouse.password.is_empty() {
            out.push(&self.clickhouse.password);
        }
        if !self.api.bearer_token.is_empty() {
            out.push(&self.api.bearer_token);
        }
        out
    }
}
