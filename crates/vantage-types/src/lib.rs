use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

/// Evidence classification required on every published research value (PRD §0, §3, §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub enum Evidence {
    /// Observed and consensus committed.
    #[serde(rename = "O")]
    Observed,
    /// Derived by deterministic execution.
    #[serde(rename = "D")]
    Derived,
    /// Attributed from a third party source.
    #[serde(rename = "A")]
    Attributed,
    /// Inferred by a heuristic or statistical model.
    #[serde(rename = "I")]
    Inferred,
}

impl Evidence {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Observed => "O",
            Self::Derived => "D",
            Self::Attributed => "A",
            Self::Inferred => "I",
        }
    }
}

/// Evidence-tagged value boundary wrapper (PRD §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tagged<T> {
    pub value: T,
    pub class: Evidence,
    pub source: String,
}

impl<T> Tagged<T> {
    pub fn new(value: T, class: Evidence, source: impl Into<String>) -> Self {
        Self {
            value,
            class,
            source: source.into(),
        }
    }
}

/// Canonical transaction key (PRD §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxKey {
    pub chain_id: u64,
    pub block_hash: B256,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockRef {
    pub chain_id: u64,
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PayloadStatus {
    Full,
    Empty,
    Skipped,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BuilderModelKind {
    MevBoost,
    EnshrinedPbs,
    SingleSequencer,
}

/// Fork rules keyed by `(chain_id, timestamp)` (PRD §3, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ForkRules {
    pub fork_id: u16,
    pub name: String,
    pub timestamp: u64,
    pub tx_gas_cap: u64,
    pub has_blob_fields: bool,
    pub has_bal_hash: bool,
    pub has_slot_number: bool,
    pub eth_transfer_logs: bool,
    pub state_gas_split: bool,
    pub new_account_transfer_gas: u64,
}

impl ForkRules {
    pub fn osaka_default() -> Self {
        Self {
            fork_id: 1,
            name: "osaka".to_string(),
            timestamp: 0,
            tx_gas_cap: 16_777_216,
            has_blob_fields: true,
            has_bal_hash: false,
            has_slot_number: false,
            eth_transfer_logs: false,
            state_gas_split: false,
            new_account_transfer_gas: 21_000,
        }
    }

    pub fn amsterdam_default() -> Self {
        Self {
            fork_id: 2,
            name: "amsterdam".to_string(),
            timestamp: 1_798_761_600,
            tx_gas_cap: 16_777_216,
            has_blob_fields: true,
            has_bal_hash: true,
            has_slot_number: true,
            eth_transfer_logs: true,
            state_gas_split: true,
            new_account_transfer_gas: 204_600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainProfile {
    pub chain_id: u64,
    pub name: String,
    pub block_time_secs: u64,
    pub builder_model: BuilderModelKind,
    pub forks: Vec<ForkRules>,
}

impl ChainProfile {
    /// Selects active `ForkRules` purely by `(chain_id, timestamp)` (PRD §0, §13).
    pub fn rules_at(&self, timestamp: u64) -> ForkRules {
        self.forks
            .iter()
            .filter(|f| f.timestamp <= timestamp)
            .max_by_key(|f| f.timestamp)
            .cloned()
            .unwrap_or_else(ForkRules::osaka_default)
    }
}

/// Glamsterdam EIP-7708 ETH transfer log emitter sentinel address (PRD §3, §15).
pub const ETH_TRANSFER_LOG_EMITTER: Address = Address::new([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotRecord {
    pub chain_id: u64,
    pub slot: u64,
    pub proposer_index: Option<u64>,
    pub beacon_root: Option<B256>,
    pub payload_status: PayloadStatus,
    pub builder_index: Option<u64>,
    pub bid_value_wei: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockRecord {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256,
    pub parent_hash: B256,
    pub state_root: B256,
    pub transactions_root: B256,
    pub receipts_root: B256,
    pub withdrawals_root: Option<B256>,
    pub timestamp: u64,
    pub slot: Option<u64>,
    pub fee_recipient: Address,
    pub prev_randao: B256,
    pub base_fee: u128,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub tx_count: u32,
    pub extra_data: Bytes,
    pub requests_hash: Option<B256>,
    pub bal_hash: Option<B256>,
    pub fork: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationRecord {
    pub chain_id: u64,
    pub block_number: u64,
    pub tx_index: u32,
    pub auth_index: u32,
    pub auth_chain_id: u64,
    pub address: Address,
    pub nonce: u64,
    pub recovered_authority: Option<Address>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxRecord {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256,
    pub tx_index: u32,
    pub tx_hash: B256,
    pub tx_type: u8,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub nonce: u64,
    pub value: U256,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub gas_price: u128,
    pub max_fee: u128,
    pub max_priority_fee: u128,
    pub max_blob_fee: u128,
    pub effective_gas_price: u128,
    pub priority_fee_per_gas: u128,
    pub coinbase_transfer: u128,
    pub builder_value: u128,
    pub status: u8,
    pub selector: FixedBytes<4>,
    pub input_size: u32,
    pub input: Bytes,
    pub blob_count: u8,
    pub blob_hashes: Vec<B256>,
    pub access_list: Vec<(Address, Vec<B256>)>,
    pub authorizations: Vec<AuthorizationRecord>,
    pub rlp_size: u32,
}

/// Computes derived fee metrics identically across decoders, simulator, and analytics (PRD §3).
pub fn compute_derived_fees(
    tx_type: u8,
    gas_price: u128,
    max_fee: u128,
    max_priority_fee: u128,
    base_fee: u128,
    receipt_gas_used: u64,
    coinbase_transfer: u128,
) -> (u128, u128, u128, u128) {
    let effective = match tx_type {
        2..=4 => max_fee.min(base_fee.saturating_add(max_priority_fee)),
        _ => gas_price,
    };
    let priority = effective.saturating_sub(base_fee);
    let tip_total = (receipt_gas_used as u128).saturating_mul(priority);
    let builder_value = tip_total.saturating_add(coinbase_transfer);
    (effective, priority, tip_total, builder_value)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRecord {
    pub chain_id: u64,
    pub address: Address,
    pub block_number: u64,
    pub tx_index: u32,
    pub log_index: u32,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallFrameRecord {
    pub chain_id: u64,
    pub block_number: u64,
    pub tx_index: u32,
    pub path: String,
    pub frame_type: String,
    pub from_addr: Address,
    pub to_addr: Option<Address>,
    pub value: u128,
    pub gas_used: u64,
    pub selector: FixedBytes<4>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SightingRecord {
    pub tx_hash: B256,
    pub source_id: String,
    pub first_seen_ms: i64,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Planned = 0,
    Fetched = 1,
    Verified = 2,
    Decoded = 3,
    Stored = 4,
    Witnessed = 5,
    Replayed = 6,
    Analyzed = 7,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Fetched => "fetched",
            Self::Verified => "verified",
            Self::Decoded => "decoded",
            Self::Stored => "stored",
            Self::Witnessed => "witnessed",
            Self::Replayed => "replayed",
            Self::Analyzed => "analyzed",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
pub enum FidelityLevel {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReplayMode {
    R0,
    R1,
    R2,
    R3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MevClass {
    Arb,
    Backrun,
    Sandwich,
    SandwichWide,
    Jit,
    Liquidation,
    Onelegged,
    FailedAttempt,
    Unclassified,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
pub enum ConfidenceTier {
    T1 = 1,
    T2 = 2,
    T3 = 3,
    T4 = 4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MevFinding {
    pub finding_id: Uuid,
    pub run_id: Uuid,
    pub rule_version: String,
    pub class: MevClass,
    pub tier: ConfidenceTier,
    pub probability: f32,
    pub block_number: u64,
    pub tx_keys: Vec<(u64, u32)>,
    pub actor_ids: Vec<u64>,
    pub profit_numeraire_wei: Option<i128>,
    pub victim_loss_numeraire_wei: Option<i128>,
    pub replay_proof: bool,
    pub valuation_unreliable: bool,
    pub features: serde_json::Value,
    pub evidence: BTreeMap<String, Evidence>,
}

/// Window profiles defined in PRD §1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowProfile {
    Smoke,
    W10k,
    W25k,
    W50k,
    Custom(u64),
}

impl WindowProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "smoke" => Ok(Self::Smoke),
            "w10k" => Ok(Self::W10k),
            "w25k" => Ok(Self::W25k),
            "w50k" => Ok(Self::W50k),
            other => other
                .parse::<u64>()
                .map(Self::Custom)
                .map_err(|_| format!("invalid window profile: {other}")),
        }
    }

    pub fn block_count(self) -> u64 {
        match self {
            Self::Smoke => 100,
            Self::W10k => 10_000,
            Self::W25k => 25_000,
            Self::W50k => 50_000,
            Self::Custom(n) => n,
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            Self::Smoke => "smoke".to_string(),
            Self::W10k => "w10k".to_string(),
            Self::W25k => "w25k".to_string(),
            Self::W50k => "w50k".to_string(),
            Self::Custom(n) => format!("custom_{n}"),
        }
    }
}

/// CLI exit codes (PRD §14).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Success = 0,
    UsageError = 2,
    InvalidConfig = 3,
    MissingCapability = 4,
    QuotaExceeded = 5,
    VerificationFailed = 6,
    Interrupted = 7,
    CompletedWithQuarantined = 8,
}

/// RFC 9457 Problem Details payload for HTTP API errors (PRD §14).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub instance: Option<String>,
}

/// Run manifest persisted for full reproducibility (PRD §0, §4, §14).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunManifest {
    pub run_id: Uuid,
    pub chain_id: u64,
    pub window_profile: String,
    pub start_block: u64,
    pub end_block: u64,
    pub block_hashes: BTreeMap<u64, B256>,
    pub config_hash: String,
    pub ruleset_version: String,
    pub seed: u64,
    pub tool_versions: BTreeMap<String, String>,
    pub created_at_unix: i64,
}
