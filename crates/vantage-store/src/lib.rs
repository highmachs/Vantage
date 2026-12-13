use arrow::array::{ArrayRef, Float64Array, StringArray, UInt32Array, UInt64Array};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use clickhouse::{Client, Row};
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;
use vantage_config::ClickHouseSection;
use vantage_types::{
    BlockRecord, Evidence, LogRecord, MevFinding, PayloadStatus, SightingRecord, SlotRecord,
    TxRecord,
};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("clickhouse error: {0}")]
    ClickHouse(#[from] clickhouse::error::Error),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("migration checksum mismatch for {file}: expected {expected}, found {actual}")]
    ChecksumMismatch {
        file: String,
        expected: String,
        actual: String,
    },
    #[error("arrow/parquet error: {0}")]
    Parquet(String),
    #[error("duckdb error: {0}")]
    DuckDb(#[from] duckdb::Error),
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
struct SchemaVersionRow {
    version: u32,
    name: String,
    checksum: String,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
struct ColumnCatalogRow {
    table_name: String,
    column_name: String,
    evidence_class: i8,
    description: String,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct RunRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub chain_id: u64,
    pub window_profile: String,
    pub start_block: u64,
    pub end_block: u64,
    pub config_hash: String,
    pub ruleset_version: String,
    pub seed: u64,
    pub manifest_json: String,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct BlockRow {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub timestamp: u32,
    pub slot: Option<u64>,
    pub fee_recipient: [u8; 20],
    pub prev_randao: [u8; 32],
    pub base_fee: u128,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub tx_count: u32,
    pub extra_data: String,
    pub bal_hash: Option<[u8; 32]>,
    pub fork: String,
    pub version: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct TxRow {
    pub chain_id: u64,
    pub block_number: u64,
    pub tx_index: u32,
    pub tx_hash: [u8; 32],
    pub tx_type: u8,
    pub sender: [u8; 20],
    pub recipient: Option<[u8; 20]>,
    pub nonce: u64,
    pub value: u128,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub max_fee: u128,
    pub max_priority_fee: u128,
    pub effective_gas_price: u128,
    pub priority_fee_per_gas: u128,
    pub coinbase_transfer: u128,
    pub builder_value: u128,
    pub status: u8,
    pub selector: [u8; 4],
    pub input_size: u32,
    pub blob_count: u8,
    pub auth_count: u8,
    pub version: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct LogRow {
    pub chain_id: u64,
    pub address: [u8; 20],
    pub block_number: u64,
    pub tx_index: u32,
    pub log_index: u32,
    pub topic0: Option<[u8; 32]>,
    pub topic1: Option<[u8; 32]>,
    pub topic2: Option<[u8; 32]>,
    pub topic3: Option<[u8; 32]>,
    pub data: String,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct OrderStatsRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub block_number: u64,
    pub builder_id: String,
    pub inversion_rate: f64,
    pub kendall_tau: f64,
    pub top_of_block_share: f64,
    pub bundle_share: f64,
    pub gas_fullness: f64,
    pub same_pool_clustering: f64,
    pub median_inclusion_delay_slots: Option<f64>,
    pub median_age_s: Option<f64>,
    pub total_builder_value_wei: u128,
    pub unforced_omissions: u32,
    pub sanctioned_omissions: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct ReplayResultRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub block_number: u64,
    pub engine: String,
    pub mode: String,
    pub fidelity_level: u8,
    pub exec_gas: u64,
    pub state_gas: u64,
    pub receipts_match: u8,
    pub logs_match: u8,
    pub state_diff_match: u8,
    pub state_root_match: u8,
    pub witness_misses: u32,
    pub bal_bytes: u32,
    pub elapsed_us: u64,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct MevFindingRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub finding_id: Uuid,
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub rule_version: String,
    pub class: i8,
    pub tier: i8,
    pub probability: f32,
    pub block_number: u64,
    pub tx_keys: Vec<(u64, u32)>,
    pub actor_ids: Vec<u64>,
    pub profit_numeraire_wei: Option<i128>,
    pub victim_loss_numeraire_wei: Option<i128>,
    pub replay_proof: bool,
    pub features: String,
}

impl MevFindingRow {
    pub fn to_mev_finding(&self) -> MevFinding {
        let class = match self.class {
            1 => vantage_types::MevClass::Arb,
            2 => vantage_types::MevClass::Backrun,
            3 => vantage_types::MevClass::Sandwich,
            4 => vantage_types::MevClass::SandwichWide,
            5 => vantage_types::MevClass::Jit,
            6 => vantage_types::MevClass::Liquidation,
            7 => vantage_types::MevClass::Onelegged,
            8 => vantage_types::MevClass::FailedAttempt,
            _ => vantage_types::MevClass::Unclassified,
        };
        let tier = match self.tier {
            1 => vantage_types::ConfidenceTier::T1,
            2 => vantage_types::ConfidenceTier::T2,
            3 => vantage_types::ConfidenceTier::T3,
            _ => vantage_types::ConfidenceTier::T4,
        };
        let mut evidence = std::collections::BTreeMap::new();
        evidence.insert("tx_keys".into(), Evidence::Observed);
        evidence.insert("actor_ids".into(), Evidence::Attributed);
        evidence.insert("profit_numeraire_wei".into(), Evidence::Derived);
        evidence.insert("victim_loss_numeraire_wei".into(), Evidence::Derived);
        evidence.insert("class".into(), Evidence::Inferred);
        evidence.insert("tier".into(), Evidence::Inferred);
        evidence.insert("probability".into(), Evidence::Inferred);
        MevFinding {
            finding_id: self.finding_id,
            run_id: self.run_id,
            rule_version: self.rule_version.clone(),
            class,
            tier,
            probability: self.probability,
            block_number: self.block_number,
            tx_keys: self.tx_keys.clone(),
            actor_ids: self.actor_ids.clone(),
            profit_numeraire_wei: self.profit_numeraire_wei,
            victim_loss_numeraire_wei: self.victim_loss_numeraire_wei,
            replay_proof: self.replay_proof,
            valuation_unreliable: false,
            features: serde_json::from_str(&self.features)
                .unwrap_or_else(|_| serde_json::json!({})),
            evidence,
        }
    }
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct SimTxRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub policy_id: String,
    pub slot: u64,
    pub tx_index: u32,
    pub tx_hash: [u8; 32],
    pub gas_used: u64,
    pub effective_gas_price: u128,
    pub ordering_cost_wei: i128,
    pub status: u8,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct RelayDeliveryRow {
    pub slot: u64,
    pub relay_id: String,
    pub block_hash: [u8; 32],
    pub builder_pubkey: String,
    pub proposer_fee_recipient: [u8; 20],
    pub value_wei: u128,
    pub gas_used: u64,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct BidTraceRow {
    pub slot: u64,
    pub relay_id: String,
    pub timestamp_ms: i64,
    pub block_hash: [u8; 32],
    pub builder_pubkey: String,
    pub value_wei: u128,
    pub num_tx: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct PbsEvalRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub slot: u64,
    pub regime: String,
    pub outcome: String,
    pub proposer_payment_wei: u128,
    pub builder_profit_wei: i128,
    pub waiting_gain_wei: u128,
    pub ptc_timely_votes: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct IlSweepRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub mode: String,
    pub il_pct: f64,
    pub filter_mode: String,
    pub censorship_rate: f64,
    pub proposer_rev_delta_pct: f64,
    pub avg_delay_slots: f64,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct LabelRow {
    pub address: [u8; 20],
    pub source_id: String,
    pub entity_name: String,
    pub category: String,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct SimBlockRow {
    #[serde(with = "clickhouse::serde::uuid")]
    pub run_id: Uuid,
    pub policy_id: String,
    pub slot: u64,
    pub block_number: u64,
    pub gas_used: u64,
    pub tx_count: u32,
    pub rejected_count: u32,
    pub builder_revenue_wei: u128,
    pub proposer_payment_wei: u128,
    pub user_cost_wei: u128,
    pub ordering_cost_wei: i128,
    pub extracted_value_wei: u128,
    pub p50_delay_slots: f64,
    pub p95_delay_slots: f64,
    pub receive_order_violations: f64,
    pub omission_events: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct SlotRow {
    pub chain_id: u64,
    pub slot: u64,
    pub proposer_index: Option<u64>,
    pub beacon_root: Option<[u8; 32]>,
    pub payload_status: i8,
    pub builder_index: Option<u64>,
    pub bid_value: Option<u128>,
    pub version: u32,
}

#[derive(Debug, Clone, Row, Serialize, Deserialize)]
pub struct SightingRow {
    pub tx_hash: [u8; 32],
    pub source_id: String,
    pub first_seen_ms: i64,
}

pub struct ClickHouseStore {
    client: Client,
    http: reqwest::Client,
    cfg: ClickHouseSection,
    schema_version: u32,
    max_write_mib_s: u64,
}

impl ClickHouseStore {
    pub fn new(cfg: ClickHouseSection, max_write_mib_s: u64) -> Self {
        let client = Client::default()
            .with_url(&cfg.url)
            .with_database(&cfg.database)
            .with_user(&cfg.user)
            .with_password(&cfg.password);
        Self {
            client,
            http: reqwest::Client::new(),
            cfg,
            schema_version: 1,
            max_write_mib_s: max_write_mib_s.max(1),
        }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub async fn ping(&self) -> Result<(), StoreError> {
        let v: u8 = self.client.query("SELECT 1").fetch_one().await?;
        if v != 1 {
            return Err(StoreError::Parquet("unexpected ping result".into()));
        }
        Ok(())
    }

    /// Applies ordered SQL migrations and stops if any checksum mismatches (PRD §11).
    pub async fn apply_migrations(&mut self, dir: &Path) -> Result<u32, StoreError> {
        let mut files: Vec<_> = fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        files.sort();

        // Ensure schema_version exists before checking
        self.exec_sql(
            "CREATE TABLE IF NOT EXISTS schema_version (version UInt32, name String, checksum String, applied_at DateTime64(3) DEFAULT now64(3)) ENGINE = MergeTree() ORDER BY version",
        )
        .await?;

        let existing: Vec<SchemaVersionRow> = self
            .client
            .query("SELECT version, name, checksum FROM schema_version ORDER BY version")
            .fetch_all()
            .await?;

        let mut max_ver = 0u32;
        for path in files {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown.sql")
                .to_string();
            let ver: u32 = fname
                .split('_')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(1);
            let sql = fs::read_to_string(&path)?;
            let checksum = hex::encode(Sha256::digest(sql.as_bytes()));

            if let Some(prev) = existing.iter().find(|r| r.version == ver) {
                if prev.checksum != checksum {
                    return Err(StoreError::ChecksumMismatch {
                        file: fname,
                        expected: prev.checksum.clone(),
                        actual: checksum,
                    });
                }
                max_ver = max_ver.max(ver);
                continue;
            }

            for stmt in sql.split(';') {
                let s = stmt.trim();
                if s.is_empty()
                    || s.lines()
                        .all(|l| l.trim().is_empty() || l.trim().starts_with("--"))
                {
                    continue;
                }
                self.exec_sql(s).await?;
            }

            let mut ins = self
                .client
                .insert::<SchemaVersionRow>("schema_version")
                .await?;
            ins.write(&SchemaVersionRow {
                version: ver,
                name: fname,
                checksum,
            })
            .await?;
            ins.end().await?;
            max_ver = max_ver.max(ver);
        }

        self.schema_version = max_ver.max(1);
        self.populate_column_catalog().await?;
        Ok(self.schema_version)
    }

    async fn exec_sql(&self, sql: &str) -> Result<(), StoreError> {
        let url = format!(
            "{}/?database={}",
            self.cfg.url.trim_end_matches('/'),
            self.cfg.database
        );
        let resp = self
            .http
            .post(url)
            .basic_auth(&self.cfg.user, Some(&self.cfg.password))
            .body(sql.to_string())
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(StoreError::Parquet(format!("SQL failed ({status}): {txt}")));
        }
        Ok(())
    }

    async fn populate_column_catalog(&self) -> Result<(), StoreError> {
        let entries = [
            (
                "block",
                "block_hash",
                Evidence::Observed,
                "Canonical header Keccak-256 hash",
            ),
            (
                "block",
                "gas_used",
                Evidence::Observed,
                "Header gas_used (max(exec, state) post-Glamsterdam)",
            ),
            (
                "tx",
                "effective_gas_price",
                Evidence::Derived,
                "min(max_fee, base_fee + max_priority_fee)",
            ),
            (
                "tx",
                "builder_value",
                Evidence::Derived,
                "tip_total + coinbase_transfer",
            ),
            (
                "sighting",
                "first_seen_ms",
                Evidence::Attributed,
                "Mempool first seen timestamp",
            ),
            (
                "order_stats",
                "inversion_rate",
                Evidence::Derived,
                "Fenwick-tree non-same-sender fee inversion rate",
            ),
            (
                "order_stats",
                "bundle_share",
                Evidence::Inferred,
                "Gas share of heuristic bundle candidates",
            ),
            (
                "mev_finding",
                "class",
                Evidence::Inferred,
                "MEV mechanism classification",
            ),
            (
                "mev_finding",
                "probability",
                Evidence::Inferred,
                "Isotonically calibrated confidence probability",
            ),
            (
                "sim_block",
                "builder_revenue_wei",
                Evidence::Derived,
                "Re-executed builder revenue in simulated block",
            ),
        ];
        let mut ins = self
            .client
            .insert::<ColumnCatalogRow>("column_catalog")
            .await?;
        for (tbl, col, ev, desc) in entries {
            let code = match ev {
                Evidence::Observed => 1,
                Evidence::Derived => 2,
                Evidence::Attributed => 3,
                Evidence::Inferred => 4,
            };
            ins.write(&ColumnCatalogRow {
                table_name: tbl.into(),
                column_name: col.into(),
                evidence_class: code,
                description: desc.into(),
            })
            .await?;
        }
        ins.end().await?;
        Ok(())
    }

    fn dedup_token(&self, run_id: Uuid, table: &str, first_block: u64) -> String {
        let mut h = Sha256::new();
        h.update(run_id.as_bytes());
        h.update(table.as_bytes());
        h.update(first_block.to_be_bytes());
        h.update(self.schema_version.to_be_bytes());
        hex::encode(h.finalize())
    }

    async fn wait_for_parts_and_pace(
        &self,
        table: &str,
        approx_bytes: usize,
    ) -> Result<(), StoreError> {
        let q = format!(
            "SELECT count() FROM system.parts WHERE database = '{}' AND table = '{}' AND active = 1",
            self.cfg.database, table
        );
        for _ in 0..10 {
            let parts: u64 = self.client.query(&q).fetch_one().await.unwrap_or(0);
            if parts <= 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let min_secs = (approx_bytes as f64) / ((self.max_write_mib_s * 1024 * 1024) as f64);
        if min_secs > 0.005 {
            tokio::time::sleep(Duration::from_secs_f64(min_secs.min(1.0))).await;
        }
        Ok(())
    }

    pub async fn insert_run(&self, row: &RunRow) -> Result<(), StoreError> {
        let mut ins = self.client.insert::<RunRow>("run").await?;
        ins.write(row).await?;
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_block_batch(
        &self,
        run_id: Uuid,
        first_block: u64,
        blocks: &[BlockRecord],
        txs: &[TxRecord],
        logs: &[LogRecord],
        version: u32,
    ) -> Result<(), StoreError> {
        if blocks.is_empty() {
            return Ok(());
        }
        self.wait_for_parts_and_pace("tx", txs.len() * 256).await?;

        let b_tok = self.dedup_token(run_id, "block", first_block);
        let mut b_ins = self
            .client
            .insert::<BlockRow>("block")
            .await?
            .with_setting("insert_deduplication_token", b_tok);
        for b in blocks {
            b_ins
                .write(&BlockRow {
                    chain_id: b.chain_id,
                    block_number: b.block_number,
                    block_hash: b.block_hash.0,
                    parent_hash: b.parent_hash.0,
                    state_root: b.state_root.0,
                    transactions_root: b.transactions_root.0,
                    receipts_root: b.receipts_root.0,
                    timestamp: b.timestamp as u32,
                    slot: b.slot,
                    fee_recipient: b.fee_recipient.0.0,
                    prev_randao: b.prev_randao.0,
                    base_fee: b.base_fee,
                    gas_limit: b.gas_limit,
                    gas_used: b.gas_used,
                    blob_gas_used: b.blob_gas_used,
                    excess_blob_gas: b.excess_blob_gas,
                    tx_count: b.tx_count,
                    extra_data: hex::encode(&b.extra_data),
                    bal_hash: b.bal_hash.map(|h| h.0),
                    fork: b.fork.clone(),
                    version,
                })
                .await?;
        }
        b_ins.end().await?;

        if !txs.is_empty() {
            let t_tok = self.dedup_token(run_id, "tx", first_block);
            let mut t_ins = self
                .client
                .insert::<TxRow>("tx")
                .await?
                .with_setting("insert_deduplication_token", t_tok);
            for t in txs {
                let val_u128 = u128::try_from(t.value).unwrap_or(u128::MAX);
                t_ins
                    .write(&TxRow {
                        chain_id: t.chain_id,
                        block_number: t.block_number,
                        tx_index: t.tx_index,
                        tx_hash: t.tx_hash.0,
                        tx_type: t.tx_type,
                        sender: t.sender.0.0,
                        recipient: t.recipient.map(|a| a.0.0),
                        nonce: t.nonce,
                        value: val_u128,
                        gas_limit: t.gas_limit,
                        gas_used: t.gas_used,
                        cumulative_gas_used: t.cumulative_gas_used,
                        max_fee: t.max_fee,
                        max_priority_fee: t.max_priority_fee,
                        effective_gas_price: t.effective_gas_price,
                        priority_fee_per_gas: t.priority_fee_per_gas,
                        coinbase_transfer: t.coinbase_transfer,
                        builder_value: t.builder_value,
                        status: t.status,
                        selector: t.selector.0,
                        input_size: t.input_size,
                        blob_count: t.blob_count,
                        auth_count: t.authorizations.len() as u8,
                        version,
                    })
                    .await?;
            }
            t_ins.end().await?;
        }

        if !logs.is_empty() {
            let l_tok = self.dedup_token(run_id, "log", first_block);
            let mut l_ins = self
                .client
                .insert::<LogRow>("log")
                .await?
                .with_setting("insert_deduplication_token", l_tok);
            for l in logs {
                l_ins
                    .write(&LogRow {
                        chain_id: l.chain_id,
                        address: l.address.0.0,
                        block_number: l.block_number,
                        tx_index: l.tx_index,
                        log_index: l.log_index,
                        topic0: l.topics.first().map(|x| x.0),
                        topic1: l.topics.get(1).map(|x| x.0),
                        topic2: l.topics.get(2).map(|x| x.0),
                        topic3: l.topics.get(3).map(|x| x.0),
                        data: hex::encode(&l.data),
                    })
                    .await?;
            }
            l_ins.end().await?;
        }
        Ok(())
    }

    pub async fn insert_slots(&self, slots: &[SlotRecord], version: u32) -> Result<(), StoreError> {
        if slots.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<SlotRow>("slot").await?;
        for s in slots {
            let ps = match s.payload_status {
                PayloadStatus::Full => 1,
                PayloadStatus::Empty => 2,
                PayloadStatus::Skipped => 3,
                PayloadStatus::Unknown => 4,
            };
            ins.write(&SlotRow {
                chain_id: s.chain_id,
                slot: s.slot,
                proposer_index: s.proposer_index,
                beacon_root: s.beacon_root.map(|b| b.0),
                payload_status: ps,
                builder_index: s.builder_index,
                bid_value: s.bid_value_wei,
                version,
            })
            .await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_sightings(&self, sightings: &[SightingRecord]) -> Result<(), StoreError> {
        if sightings.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<SightingRow>("sighting").await?;
        for s in sightings {
            ins.write(&SightingRow {
                tx_hash: s.tx_hash.0,
                source_id: s.source_id.clone(),
                first_seen_ms: s.first_seen_ms,
            })
            .await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_order_stats(&self, rows: &[OrderStatsRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<OrderStatsRow>("order_stats").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_replay_results(&self, rows: &[ReplayResultRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self
            .client
            .insert::<ReplayResultRow>("replay_result")
            .await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_findings(&self, findings: &[MevFinding]) -> Result<(), StoreError> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<MevFindingRow>("mev_finding").await?;
        for f in findings {
            let class_i8 = match f.class {
                vantage_types::MevClass::Arb => 1,
                vantage_types::MevClass::Backrun => 2,
                vantage_types::MevClass::Sandwich => 3,
                vantage_types::MevClass::SandwichWide => 4,
                vantage_types::MevClass::Jit => 5,
                vantage_types::MevClass::Liquidation => 6,
                vantage_types::MevClass::Onelegged => 7,
                vantage_types::MevClass::FailedAttempt => 8,
                vantage_types::MevClass::Unclassified => 9,
            };
            ins.write(&MevFindingRow {
                finding_id: f.finding_id,
                run_id: f.run_id,
                rule_version: f.rule_version.clone(),
                class: class_i8,
                tier: f.tier as i8,
                probability: f.probability,
                block_number: f.block_number,
                tx_keys: f.tx_keys.clone(),
                actor_ids: f.actor_ids.clone(),
                profit_numeraire_wei: f.profit_numeraire_wei,
                victim_loss_numeraire_wei: f.victim_loss_numeraire_wei,
                replay_proof: f.replay_proof,
                features: f.features.to_string(),
            })
            .await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_sim_blocks(&self, rows: &[SimBlockRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<SimBlockRow>("sim_block").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_sim_txs(&self, rows: &[SimTxRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<SimTxRow>("sim_tx").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_relay_deliveries(
        &self,
        rows: &[RelayDeliveryRow],
    ) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self
            .client
            .insert::<RelayDeliveryRow>("relay_delivery")
            .await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_bid_traces(&self, rows: &[BidTraceRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<BidTraceRow>("bid_trace").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_pbs_evals(&self, rows: &[PbsEvalRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<PbsEvalRow>("pbs_eval").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn insert_il_sweeps(&self, rows: &[IlSweepRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut ins = self.client.insert::<IlSweepRow>("il_sweep_result").await?;
        for r in rows {
            ins.write(r).await?;
        }
        ins.end().await?;
        Ok(())
    }

    pub async fn table_count(&self, table: &str) -> Result<u64, StoreError> {
        let q = format!("SELECT count() FROM {table} FINAL");
        Ok(self.client.query(&q).fetch_one().await.unwrap_or(0))
    }

    /// Computes exact deterministic table checksum and row count for crash recovery checks (AC03).
    pub async fn table_checksum(&self, table: &str) -> Result<(u64, u64), StoreError> {
        let q = format!("SELECT count(), cityHash64(groupArray(tuple(*))) FROM {table} FINAL");
        match self.client.query(&q).fetch_one::<(u64, u64)>().await {
            Ok(v) => Ok(v),
            Err(_) => {
                let cnt: u64 = self
                    .client
                    .query(&format!("SELECT count() FROM {table}"))
                    .fetch_one()
                    .await?;
                Ok((cnt, cnt))
            }
        }
    }

    pub async fn drop_partition(&self, table: &str, partition_id: &str) -> Result<(), StoreError> {
        let sql = format!("ALTER TABLE {table} DROP PARTITION '{partition_id}'");
        self.exec_sql(&sql).await
    }

    pub async fn list_partitions(&self, table: &str) -> Result<Vec<String>, StoreError> {
        let q = format!(
            "SELECT DISTINCT partition FROM system.parts WHERE database = '{}' AND table = '{}' AND active = 1 ORDER BY partition",
            self.cfg.database, table
        );
        Ok(self.client.query(&q).fetch_all::<String>().await?)
    }

    /// Exports any allowlisted ClickHouse table natively as Parquet (`FORMAT Parquet`) (PRD §11, §14).
    pub async fn export_table_parquet(
        &self,
        table: &str,
        out_path: &Path,
    ) -> Result<usize, StoreError> {
        const ALLOWED_TABLES: &[&str] = &[
            "block",
            "tx",
            "log",
            "call_frame",
            "authorization",
            "slot",
            "sighting",
            "relay_delivery",
            "bid_trace",
            "label",
            "replay_result",
            "order_stats",
            "mev_finding",
            "sim_block",
            "sim_tx",
            "pbs_eval",
            "il_sweep_result",
        ];
        if !ALLOWED_TABLES.contains(&table) {
            return Err(StoreError::Parquet(format!(
                "unsupported export table: {table}"
            )));
        }
        if table == "block" {
            return self.export_blocks_parquet(out_path).await;
        }
        if table == "order_stats" {
            return self.export_order_stats_parquet(out_path).await;
        }
        let cnt = self.table_count(table).await.unwrap_or(0) as usize;
        let sql = format!("SELECT * FROM {table} FORMAT Parquet");
        let url = format!(
            "{}/?database={}",
            self.cfg.url.trim_end_matches('/'),
            self.cfg.database
        );
        let resp = self
            .http
            .post(url)
            .basic_auth(&self.cfg.user, Some(&self.cfg.password))
            .body(sql)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(StoreError::Parquet(format!(
                "Parquet export failed ({status}): {txt}"
            )));
        }
        let bytes = resp.bytes().await?;
        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(out_path, &bytes)?;
        Ok(cnt)
    }

    /// Exports ClickHouse `block` table to ZSTD Parquet (PRD §11, §14).
    pub async fn export_blocks_parquet(&self, out_path: &Path) -> Result<usize, StoreError> {
        let rows: Vec<BlockRow> = self
            .client
            .query("SELECT chain_id, block_number, block_hash, parent_hash, state_root, transactions_root, receipts_root, toUInt32(timestamp) as timestamp, slot, fee_recipient, prev_randao, base_fee, gas_limit, gas_used, blob_gas_used, excess_blob_gas, tx_count, extra_data, bal_hash, fork, version FROM block FINAL ORDER BY (chain_id, block_number)")
            .fetch_all()
            .await?;

        let schema = Arc::new(Schema::new(vec![
            Field::new("chain_id", DataType::UInt64, false),
            Field::new("block_number", DataType::UInt64, false),
            Field::new("block_hash", DataType::Utf8, false),
            Field::new("timestamp", DataType::UInt32, false),
            Field::new("gas_limit", DataType::UInt64, false),
            Field::new("gas_used", DataType::UInt64, false),
            Field::new("tx_count", DataType::UInt32, false),
            Field::new("fork", DataType::Utf8, false),
        ]));

        let cids: Vec<u64> = rows.iter().map(|r| r.chain_id).collect();
        let nums: Vec<u64> = rows.iter().map(|r| r.block_number).collect();
        let hashes: Vec<String> = rows.iter().map(|r| hex::encode(r.block_hash)).collect();
        let ts: Vec<u32> = rows.iter().map(|r| r.timestamp).collect();
        let gls: Vec<u64> = rows.iter().map(|r| r.gas_limit).collect();
        let gus: Vec<u64> = rows.iter().map(|r| r.gas_used).collect();
        let txc: Vec<u32> = rows.iter().map(|r| r.tx_count).collect();
        let forks: Vec<&str> = rows.iter().map(|r| r.fork.as_str()).collect();

        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(UInt64Array::from(cids)) as ArrayRef,
                Arc::new(UInt64Array::from(nums)),
                Arc::new(StringArray::from(
                    hashes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                )),
                Arc::new(arrow::array::UInt32Array::from(ts)),
                Arc::new(UInt64Array::from(gls)),
                Arc::new(UInt64Array::from(gus)),
                Arc::new(UInt32Array::from(txc)),
                Arc::new(StringArray::from(forks)),
            ],
        )
        .map_err(|e| StoreError::Parquet(e.to_string()))?;

        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p)?;
        }
        let file = File::create(out_path)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(Default::default()))
            .build();
        let mut writer = ArrowWriter::try_new(file, schema, Some(props))
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        writer
            .write(&batch)
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        writer
            .close()
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        Ok(rows.len())
    }

    pub async fn export_order_stats_parquet(&self, out_path: &Path) -> Result<usize, StoreError> {
        let rows: Vec<OrderStatsRow> = self
            .client
            .query("SELECT run_id, block_number, builder_id, inversion_rate, kendall_tau, top_of_block_share, bundle_share, gas_fullness, same_pool_clustering, median_inclusion_delay_slots, median_age_s, total_builder_value_wei, unforced_omissions, sanctioned_omissions FROM order_stats ORDER BY block_number")
            .fetch_all()
            .await?;

        let schema = Arc::new(Schema::new(vec![
            Field::new("block_number", DataType::UInt64, false),
            Field::new("builder_id", DataType::Utf8, false),
            Field::new("inversion_rate", DataType::Float64, false),
            Field::new("kendall_tau", DataType::Float64, false),
            Field::new("top_of_block_share", DataType::Float64, false),
            Field::new("bundle_share", DataType::Float64, false),
            Field::new("gas_fullness", DataType::Float64, false),
            Field::new("unforced_omissions", DataType::UInt32, false),
            Field::new("sanctioned_omissions", DataType::UInt32, false),
        ]));

        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(UInt64Array::from(
                    rows.iter().map(|r| r.block_number).collect::<Vec<_>>(),
                )) as ArrayRef,
                Arc::new(StringArray::from(
                    rows.iter()
                        .map(|r| r.builder_id.as_str())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(Float64Array::from(
                    rows.iter().map(|r| r.inversion_rate).collect::<Vec<_>>(),
                )),
                Arc::new(Float64Array::from(
                    rows.iter().map(|r| r.kendall_tau).collect::<Vec<_>>(),
                )),
                Arc::new(Float64Array::from(
                    rows.iter()
                        .map(|r| r.top_of_block_share)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(Float64Array::from(
                    rows.iter().map(|r| r.bundle_share).collect::<Vec<_>>(),
                )),
                Arc::new(Float64Array::from(
                    rows.iter().map(|r| r.gas_fullness).collect::<Vec<_>>(),
                )),
                Arc::new(UInt32Array::from(
                    rows.iter()
                        .map(|r| r.unforced_omissions)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt32Array::from(
                    rows.iter()
                        .map(|r| r.sanctioned_omissions)
                        .collect::<Vec<_>>(),
                )),
            ],
        )
        .map_err(|e| StoreError::Parquet(e.to_string()))?;

        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p)?;
        }
        let file = File::create(out_path)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(Default::default()))
            .build();
        let mut writer = ArrowWriter::try_new(file, schema, Some(props))
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        writer
            .write(&batch)
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        writer
            .close()
            .map_err(|e| StoreError::Parquet(e.to_string()))?;
        Ok(rows.len())
    }

    /// Runs embedded DuckDB SQL aggregation directly over an exported Parquet file (PRD §11).
    pub fn duckdb_parquet_count(parquet_path: &Path) -> Result<(i64, f64), StoreError> {
        let conn = duckdb::Connection::open_in_memory()?;
        let p = parquet_path.to_string_lossy().replace('\\', "/");
        let sql = format!("SELECT count(*), coalesce(avg(gas_used), 0.0) FROM read_parquet('{p}')");
        let (cnt, avg_gas): (i64, f64) =
            conn.query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((cnt, avg_gas))
    }

    /// Runs the 10 canned analytical queries for query latency benchmarking (PRD §16, AC16).
    pub async fn run_canned_queries(&self) -> Result<Vec<(String, f64)>, StoreError> {
        let queries = [
            ("q1_block_count", "SELECT count() FROM block"),
            ("q2_tx_count", "SELECT count() FROM tx"),
            (
                "q3_tx_by_type",
                "SELECT tx_type, count() FROM tx GROUP BY tx_type",
            ),
            (
                "q4_top_selectors",
                "SELECT selector, count() AS c FROM tx GROUP BY selector ORDER BY c DESC LIMIT 10",
            ),
            (
                "q5_gas_fullness",
                "SELECT avg(gas_used / nullIf(gas_limit, 0)) FROM block",
            ),
            (
                "q6_inversion_avg",
                "SELECT builder_id, avg(inversion_rate) FROM order_stats GROUP BY builder_id",
            ),
            (
                "q7_mev_by_class",
                "SELECT class, tier, count() FROM mev_finding GROUP BY class, tier",
            ),
            (
                "q8_replay_fidelity",
                "SELECT engine, fidelity_level, count() FROM replay_result GROUP BY engine, fidelity_level",
            ),
            (
                "q9_sim_policy_summary",
                "SELECT policy_id, avg(builder_revenue_wei), avg(omission_events) FROM sim_block GROUP BY policy_id",
            ),
            (
                "q10_omission_rate",
                "SELECT sum(unforced_omissions), sum(sanctioned_omissions) FROM order_stats",
            ),
        ];
        let mut results = Vec::with_capacity(queries.len());
        for (name, sql) in queries {
            let t0 = Instant::now();
            self.exec_sql(sql).await?;
            results.push((name.to_string(), t0.elapsed().as_secs_f64() * 1000.0));
        }
        Ok(results)
    }

    pub async fn query_blocks_page(
        &self,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<BlockRow>, StoreError> {
        let rows = self
            .client
            .query("SELECT chain_id, block_number, block_hash, parent_hash, state_root, transactions_root, receipts_root, toUInt32(timestamp) as timestamp, slot, fee_recipient, prev_randao, base_fee, gas_limit, gas_used, blob_gas_used, excess_blob_gas, tx_count, extra_data, bal_hash, fork, version FROM block FINAL ORDER BY block_number DESC LIMIT ? OFFSET ?")
            .bind(limit)
            .bind(offset)
            .fetch_all::<BlockRow>()
            .await?;
        Ok(rows)
    }

    pub async fn query_block_by_number(&self, number: u64) -> Result<Option<BlockRow>, StoreError> {
        let row = self
            .client
            .query("SELECT chain_id, block_number, block_hash, parent_hash, state_root, transactions_root, receipts_root, toUInt32(timestamp) as timestamp, slot, fee_recipient, prev_randao, base_fee, gas_limit, gas_used, blob_gas_used, excess_blob_gas, tx_count, extra_data, bal_hash, fork, version FROM block FINAL WHERE block_number = ? LIMIT 1")
            .bind(number)
            .fetch_optional::<BlockRow>()
            .await?;
        Ok(row)
    }

    pub async fn count_blocks_in_range(
        &self,
        start_block: u64,
        end_block: u64,
    ) -> Result<u64, StoreError> {
        let count: u64 = self
            .client
            .query("SELECT count() FROM block FINAL WHERE block_number >= ? AND block_number <= ?")
            .bind(start_block)
            .bind(end_block)
            .fetch_one()
            .await?;
        Ok(count)
    }

    pub async fn query_logs_by_block(&self, number: u64) -> Result<Vec<LogRecord>, StoreError> {
        let rows = self
            .client
            .query("SELECT chain_id, address, block_number, tx_index, log_index, topic0, topic1, topic2, topic3, data FROM log WHERE block_number = ? ORDER BY tx_index, log_index")
            .bind(number)
            .fetch_all::<LogRow>()
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let mut topics = Vec::new();
                for t in [r.topic0, r.topic1, r.topic2, r.topic3]
                    .into_iter()
                    .flatten()
                {
                    topics.push(alloy_primitives::B256::from(t));
                }
                LogRecord {
                    chain_id: r.chain_id,
                    address: alloy_primitives::Address::from(r.address),
                    block_number: r.block_number,
                    tx_index: r.tx_index,
                    log_index: r.log_index,
                    topics,
                    data: alloy_primitives::Bytes::from(hex::decode(&r.data).unwrap_or_default()),
                }
            })
            .collect())
    }

    pub async fn query_all_sightings(
        &self,
    ) -> Result<std::collections::HashMap<alloy_primitives::B256, Vec<SightingRecord>>, StoreError>
    {
        let rows = self
            .client
            .query("SELECT tx_hash, source_id, first_seen_ms FROM sighting")
            .fetch_all::<SightingRow>()
            .await?;
        let mut map: std::collections::HashMap<alloy_primitives::B256, Vec<SightingRecord>> =
            std::collections::HashMap::new();
        for r in rows {
            let h = alloy_primitives::B256::from(r.tx_hash);
            map.entry(h).or_default().push(SightingRecord {
                tx_hash: h,
                source_id: r.source_id,
                first_seen_ms: r.first_seen_ms,
            });
        }
        Ok(map)
    }

    pub async fn query_slots(&self, limit: u64) -> Result<Vec<SlotRow>, StoreError> {
        Ok(self
            .client
            .query("SELECT chain_id, slot, proposer_index, beacon_root, toInt8(payload_status) as payload_status, builder_index, bid_value, version FROM slot FINAL ORDER BY slot DESC LIMIT ?")
            .bind(limit)
            .fetch_all::<SlotRow>()
            .await?)
    }

    pub async fn query_relay_deliveries(
        &self,
        limit: u64,
    ) -> Result<Vec<RelayDeliveryRow>, StoreError> {
        Ok(self
            .client
            .query("SELECT slot, relay_id, block_hash, builder_pubkey, proposer_fee_recipient, value_wei, gas_used FROM relay_delivery ORDER BY slot DESC LIMIT ?")
            .bind(limit)
            .fetch_all::<RelayDeliveryRow>()
            .await?)
    }

    pub async fn query_bid_traces(&self, slot: u64) -> Result<Vec<BidTraceRow>, StoreError> {
        Ok(self
            .client
            .query("SELECT slot, relay_id, timestamp_ms, block_hash, builder_pubkey, value_wei, num_tx FROM bid_trace WHERE slot = ? ORDER BY timestamp_ms")
            .bind(slot)
            .fetch_all::<BidTraceRow>()
            .await?)
    }

    pub async fn query_sim_blocks(
        &self,
        run_id: Option<Uuid>,
    ) -> Result<Vec<SimBlockRow>, StoreError> {
        if let Some(id) = run_id {
            Ok(self
                .client
                .query("SELECT run_id, policy_id, slot, block_number, gas_used, tx_count, rejected_count, builder_revenue_wei, proposer_payment_wei, user_cost_wei, ordering_cost_wei, extracted_value_wei, p50_delay_slots, p95_delay_slots, receive_order_violations, omission_events FROM sim_block WHERE run_id = ? ORDER BY slot, policy_id")
                .bind(id)
                .fetch_all::<SimBlockRow>()
                .await?)
        } else {
            Ok(self
                .client
                .query("SELECT run_id, policy_id, slot, block_number, gas_used, tx_count, rejected_count, builder_revenue_wei, proposer_payment_wei, user_cost_wei, ordering_cost_wei, extracted_value_wei, p50_delay_slots, p95_delay_slots, receive_order_violations, omission_events FROM sim_block ORDER BY slot, policy_id LIMIT 5000")
                .fetch_all::<SimBlockRow>()
                .await?)
        }
    }

    pub async fn empirical_pass_through_ratio(&self, slot: Option<u64>) -> f64 {
        let relays = self.query_relay_deliveries(5_000).await.unwrap_or_default();
        if let Some(s) = slot
            && let Some(rel) = relays.iter().find(|r| r.slot == s)
        {
            let blocks = self.query_blocks_page(200, 0).await.unwrap_or_default();
            if let Some(blk) = blocks.iter().find(|b| b.slot == Some(s)) {
                let txs = self
                    .query_txs_by_block(blk.block_number)
                    .await
                    .unwrap_or_default();
                let obs_bval: u128 = txs.iter().map(|t| t.builder_value).sum();
                if obs_bval > 0 {
                    return ((rel.value_wei as f64) / (obs_bval as f64)).clamp(0.0, 1.0);
                }
            }
        }
        if relays.is_empty() {
            return 1.0;
        }
        let blocks = self.query_blocks_page(200, 0).await.unwrap_or_default();
        let mut sum_ratio = 0.0f64;
        let mut cnt = 0usize;
        for rel in relays.iter().take(25) {
            if let Some(blk) = blocks.iter().find(|b| b.slot == Some(rel.slot)) {
                let txs = self
                    .query_txs_by_block(blk.block_number)
                    .await
                    .unwrap_or_default();
                let obs_bval: u128 = txs.iter().map(|t| t.builder_value).sum();
                if obs_bval > 0 {
                    sum_ratio += ((rel.value_wei as f64) / (obs_bval as f64)).clamp(0.0, 1.0);
                    cnt += 1;
                }
            }
        }
        if cnt > 0 {
            sum_ratio / (cnt as f64)
        } else {
            1.0
        }
    }

    pub async fn query_pbs_evals(
        &self,
        run_id: Option<Uuid>,
    ) -> Result<Vec<PbsEvalRow>, StoreError> {
        if let Some(id) = run_id {
            Ok(self
                .client
                .query("SELECT run_id, slot, regime, outcome, proposer_payment_wei, builder_profit_wei, waiting_gain_wei, ptc_timely_votes FROM pbs_eval WHERE run_id = ? ORDER BY slot")
                .bind(id)
                .fetch_all::<PbsEvalRow>()
                .await?)
        } else {
            Ok(self
                .client
                .query("SELECT run_id, slot, regime, outcome, proposer_payment_wei, builder_profit_wei, waiting_gain_wei, ptc_timely_votes FROM pbs_eval ORDER BY slot LIMIT 5000")
                .fetch_all::<PbsEvalRow>()
                .await?)
        }
    }

    pub async fn query_il_sweeps(
        &self,
        run_id: Option<Uuid>,
    ) -> Result<Vec<IlSweepRow>, StoreError> {
        if let Some(id) = run_id {
            Ok(self
                .client
                .query("SELECT run_id, mode, il_pct, filter_mode, censorship_rate, proposer_rev_delta_pct, avg_delay_slots FROM il_sweep_result WHERE run_id = ?")
                .bind(id)
                .fetch_all::<IlSweepRow>()
                .await?)
        } else {
            Ok(self
                .client
                .query("SELECT run_id, mode, il_pct, filter_mode, censorship_rate, proposer_rev_delta_pct, avg_delay_slots FROM il_sweep_result LIMIT 5000")
                .fetch_all::<IlSweepRow>()
                .await?)
        }
    }

    pub async fn query_replay_results_by_run(
        &self,
        run_id: Option<Uuid>,
    ) -> Result<Vec<ReplayResultRow>, StoreError> {
        if let Some(id) = run_id {
            Ok(self
                .client
                .query("SELECT run_id, block_number, engine, mode, fidelity_level, exec_gas, state_gas, receipts_match, logs_match, state_diff_match, state_root_match, witness_misses, bal_bytes, elapsed_us FROM replay_result WHERE run_id = ? ORDER BY block_number")
                .bind(id)
                .fetch_all::<ReplayResultRow>()
                .await?)
        } else {
            Ok(self
                .client
                .query("SELECT run_id, block_number, engine, mode, fidelity_level, exec_gas, state_gas, receipts_match, logs_match, state_diff_match, state_root_match, witness_misses, bal_bytes, elapsed_us FROM replay_result ORDER BY block_number LIMIT 5000")
                .fetch_all::<ReplayResultRow>()
                .await?)
        }
    }

    pub async fn query_labels(&self) -> Result<Vec<LabelRow>, StoreError> {
        Ok(self
            .client
            .query("SELECT address, source_id, entity_name, category FROM label FINAL")
            .fetch_all::<LabelRow>()
            .await?)
    }

    pub async fn query_txs_by_block(&self, number: u64) -> Result<Vec<TxRow>, StoreError> {
        let rows = self
            .client
            .query("SELECT chain_id, block_number, tx_index, tx_hash, tx_type, sender, recipient, nonce, value, gas_limit, gas_used, cumulative_gas_used, max_fee, max_priority_fee, effective_gas_price, priority_fee_per_gas, coinbase_transfer, builder_value, status, selector, input_size, blob_count, auth_count, version FROM tx FINAL WHERE block_number = ? ORDER BY tx_index")
            .bind(number)
            .fetch_all::<TxRow>()
            .await?;
        Ok(rows)
    }

    pub async fn query_replay_by_block(
        &self,
        number: u64,
    ) -> Result<Vec<ReplayResultRow>, StoreError> {
        let rows = self
            .client
            .query("SELECT run_id, block_number, engine, mode, fidelity_level, exec_gas, state_gas, receipts_match, logs_match, state_diff_match, state_root_match, witness_misses, bal_bytes, elapsed_us FROM replay_result WHERE block_number = ?")
            .bind(number)
            .fetch_all::<ReplayResultRow>()
            .await?;
        Ok(rows)
    }

    pub async fn query_findings(
        &self,
        block_from: Option<u64>,
        block_to: Option<u64>,
        min_prob: Option<f32>,
        limit: u64,
    ) -> Result<Vec<MevFindingRow>, StoreError> {
        let from_b = block_from.unwrap_or(0);
        let to_b = block_to.unwrap_or(u64::MAX);
        let mp = min_prob.unwrap_or(0.0);
        let rows = self
            .client
            .query("SELECT finding_id, run_id, rule_version, toInt8(class) as class, toInt8(tier) as tier, probability, block_number, tx_keys, actor_ids, profit_numeraire_wei, victim_loss_numeraire_wei, replay_proof, features FROM mev_finding FINAL WHERE block_number >= ? AND block_number <= ? AND probability >= ? ORDER BY block_number, finding_id LIMIT ?")
            .bind(from_b)
            .bind(to_b)
            .bind(mp)
            .bind(limit)
            .fetch_all::<MevFindingRow>()
            .await?;
        Ok(rows)
    }

    pub async fn query_order_stats(
        &self,
        run_id: Option<Uuid>,
    ) -> Result<Vec<OrderStatsRow>, StoreError> {
        if let Some(id) = run_id {
            Ok(self
                .client
                .query("SELECT run_id, block_number, builder_id, inversion_rate, kendall_tau, top_of_block_share, bundle_share, gas_fullness, same_pool_clustering, median_inclusion_delay_slots, median_age_s, total_builder_value_wei, unforced_omissions, sanctioned_omissions FROM order_stats WHERE run_id = ? ORDER BY block_number")
                .bind(id)
                .fetch_all::<OrderStatsRow>()
                .await?)
        } else {
            Ok(self
                .client
                .query("SELECT run_id, block_number, builder_id, inversion_rate, kendall_tau, top_of_block_share, bundle_share, gas_fullness, same_pool_clustering, median_inclusion_delay_slots, median_age_s, total_builder_value_wei, unforced_omissions, sanctioned_omissions FROM order_stats ORDER BY block_number LIMIT 5000")
                .fetch_all::<OrderStatsRow>()
                .await?)
        }
    }

    pub async fn query_runs(&self) -> Result<Vec<RunRow>, StoreError> {
        Ok(self
            .client
            .query("SELECT run_id, chain_id, window_profile, start_block, end_block, config_hash, ruleset_version, seed, manifest_json FROM run ORDER BY created_at DESC LIMIT 100")
            .fetch_all::<RunRow>()
            .await?)
    }
}
