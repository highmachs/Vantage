use alloy_primitives::{B256, Bytes};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;
use vantage_config::VantageConfig;
use vantage_control::{ArtifactMeta, CheckpointRecord, ControlError, ControlStore};
use vantage_decode::{DecodedBlock, GateReceiptInput, decode_block, verify_block_gate};
use vantage_source::{ChainSource, RpcReceipt, SideIngester};
use vantage_store::{BidTraceRow, ClickHouseStore, RelayDeliveryRow, RunRow, StoreError};
use vantage_types::{
    BlockRecord, BlockRef, ChainProfile, ExitCode, LogRecord, RunManifest, Stage, TxRecord,
    compute_derived_fees,
};
use vantage_vault::{ArtifactKind, Vault, VaultError};
use vantage_witness::save_witness_to_vault;

pub const STAGE_VERSION_DECODE: u32 = 1;
pub const STAGE_VERSION_FETCH: u32 = 1;
pub const STAGE_VERSION_STORE: u32 = 1;
pub const STAGE_VERSION_WITNESS: u32 = 1;

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("source error: {0}")]
    Source(#[from] vantage_source::SourceError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("control error: {0}")]
    Control(#[from] ControlError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("decode error: {0}")]
    Decode(#[from] vantage_decode::DecodeError),
    #[error("disk quota exceeded")]
    QuotaExceeded,
    #[error("interrupted by cancellation")]
    Interrupted,
    #[error("parent hash linkage broken at block {block}: expected {expected}, got {actual}")]
    ParentLinkage {
        block: u64,
        expected: B256,
        actual: B256,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStats {
    pub run_id: Uuid,
    pub planned_blocks: u64,
    pub fetched: u64,
    pub verified: u64,
    pub decoded: u64,
    pub stored: u64,
    pub witnessed: u64,
    pub quarantined: u64,
    pub bytes_stored_vault: u64,
    pub elapsed_ms: u64,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationCoeffs {
    pub raw_bytes_per_block: f64,
    pub decoded_bytes_per_block: f64,
    pub witness_bytes_per_block: f64,
    pub trace_bytes_per_block: f64,
    pub index_bytes_per_block: f64,
    pub blocks_per_sec: f64,
}

impl Default for CalibrationCoeffs {
    fn default() -> Self {
        Self {
            raw_bytes_per_block: 110_000.0,
            decoded_bytes_per_block: 95_000.0,
            witness_bytes_per_block: 180_000.0,
            trace_bytes_per_block: 0.0,
            index_bytes_per_block: 20_000.0,
            blocks_per_sec: 15.0,
        }
    }
}

impl CalibrationCoeffs {
    /// Disk model `disk(N) = N * (r + d + w + t + i) * (1 + s)` (PRD §12).
    pub fn predict_disk_bytes(&self, blocks: u64, slack: f64, scale_factor: u32) -> u64 {
        let per_blk = (self.raw_bytes_per_block
            + self.decoded_bytes_per_block
            + self.witness_bytes_per_block
            + self.trace_bytes_per_block
            + self.index_bytes_per_block)
            * (scale_factor.max(1) as f64);
        ((blocks as f64) * per_blk * (1.0 + slack)).ceil() as u64
    }
}

/// Plans a frozen manifest from finalized head backward `block_count` blocks (PRD §1).
pub async fn plan_window<S: ChainSource>(
    source: &S,
    cfg: &VantageConfig,
    profile: &ChainProfile,
    window_name: &str,
    block_count: u64,
    end_block_opt: Option<u64>,
) -> Result<RunManifest, PipelineError> {
    let end_block = match end_block_opt {
        Some(n) => n,
        None => source.finalized_head().await?.number,
    };
    let actual_count = block_count.min(end_block + 1);
    let block_hashes = source.block_hashes_window(end_block, actual_count).await?;
    let start_block = *block_hashes.keys().next().unwrap_or(&end_block);

    let mut tools = BTreeMap::new();
    tools.insert("vantage".into(), env!("CARGO_PKG_VERSION").into());
    tools.insert("chain".into(), profile.name.clone());

    Ok(RunManifest {
        run_id: Uuid::now_v7(),
        chain_id: profile.chain_id,
        window_profile: window_name.to_string(),
        start_block,
        end_block,
        block_hashes,
        config_hash: cfg.config_hash(),
        ruleset_version: "ruleset-2026.12".to_string(),
        seed: cfg.seed,
        tool_versions: tools,
        created_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    })
}

/// Checks disk usage against `disk_quota_gib` and enforces 90%/95%/100% shedding (PRD §12).
pub fn enforce_disk_quota(
    vault: &Vault,
    control: &ControlStore,
    quota_gib: u64,
) -> Result<bool, PipelineError> {
    let quota_bytes = quota_gib * 1024 * 1024 * 1024;
    let used = vault.total_bytes()?;
    if used >= quota_bytes {
        return Err(PipelineError::QuotaExceeded);
    }
    let ratio = (used as f64) / (quota_bytes as f64);
    if ratio >= 0.95 {
        warn!(
            used_bytes = used,
            quota_bytes, "disk usage >=95%, evicting LRU artifacts"
        );
        let target = (quota_bytes as f64 * 0.88) as u64;
        let mut cur = used;
        for art in control.list_artifacts_by_eviction_order()? {
            if cur <= target {
                break;
            }
            let freed = vault.delete(&art.hash).unwrap_or(0);
            let _ = control.remove_artifact_meta(&art.hash);
            cur = cur.saturating_sub(freed);
        }
        return Ok(true);
    }
    if ratio >= 0.90 {
        warn!(
            used_bytes = used,
            quota_bytes, "disk usage >=90%, skipping optional traces"
        );
        return Ok(true);
    }
    Ok(false)
}

#[derive(Debug, Clone, Default)]
pub struct SideIngestConfig {
    pub beacon_url: Option<vantage_config::SecretUrl>,
    pub relay_urls: Vec<vantage_config::SecretUrl>,
    pub mempool_parquet: Option<std::path::PathBuf>,
    pub slots: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct IngestOptions {
    pub fetch_witness: bool,
    pub recover_senders: bool,
    pub stages_mask: Vec<String>,
    pub side: Option<SideIngestConfig>,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            fetch_witness: true,
            recover_senders: true,
            stages_mask: vec![
                "fetch".into(),
                "verify".into(),
                "decode".into(),
                "store".into(),
                "witness".into(),
            ],
            side: None,
        }
    }
}

fn has_stage(mask: &[String], name: &str) -> bool {
    mask.is_empty() || mask.iter().any(|s| s.eq_ignore_ascii_case(name))
}

/// Runs the byte-bounded, resumable multi-stage ingestion pipeline (PRD §1, §4, §12).
#[allow(clippy::too_many_arguments)]
pub async fn run_ingestion<S: ChainSource + 'static>(
    manifest: &RunManifest,
    cfg: &VantageConfig,
    profile: &ChainProfile,
    source: Arc<S>,
    vault: Arc<Vault>,
    control: Arc<ControlStore>,
    store: &ClickHouseStore,
    opts: IngestOptions,
    cancel: CancellationToken,
) -> Result<PipelineStats, PipelineError> {
    let t_start = Instant::now();
    control.save_manifest(manifest)?;

    store
        .insert_run(&RunRow {
            run_id: manifest.run_id,
            chain_id: manifest.chain_id,
            window_profile: manifest.window_profile.clone(),
            start_block: manifest.start_block,
            end_block: manifest.end_block,
            config_hash: manifest.config_hash.clone(),
            ruleset_version: manifest.ruleset_version.clone(),
            seed: manifest.seed,
            manifest_json: serde_json::to_string(manifest).unwrap_or_default(),
        })
        .await?;

    // Byte-bounded queue permits (PRD §1)
    let queue_bytes = (cfg.limits.queue_bytes_mib * 1024 * 1024).min(u32::MAX as u64) as usize;
    let queue_sem = Arc::new(Semaphore::new(queue_bytes));
    let cpu_pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(cfg.replay.threads.max(1))
            .build()
            .expect("rayon pool"),
    );

    let mut stats = PipelineStats {
        run_id: manifest.run_id,
        planned_blocks: manifest.block_hashes.len() as u64,
        fetched: 0,
        verified: 0,
        decoded: 0,
        stored: 0,
        witnessed: 0,
        quarantined: 0,
        bytes_stored_vault: 0,
        elapsed_ms: 0,
        exit_code: ExitCode::Success as i32,
    };

    let mut batch_blocks: Vec<BlockRecord> = Vec::with_capacity(cfg.limits.batch_blocks);
    let mut batch_txs: Vec<TxRecord> = Vec::new();
    let mut batch_logs: Vec<LogRecord> = Vec::new();
    let mut batch_checkpoints: Vec<(Uuid, u64, Stage, CheckpointRecord)> = Vec::new();
    let mut batch_bytes = 0usize;
    let mut last_flush = Instant::now();
    let mut prev_hash: Option<B256> = None;
    let vault_bytes_counter = Arc::new(AtomicU64::new(0));

    let do_fetch = has_stage(&opts.stages_mask, "fetch");
    let do_decode =
        has_stage(&opts.stages_mask, "decode") || has_stage(&opts.stages_mask, "verify");
    let do_verify = has_stage(&opts.stages_mask, "verify");
    let do_witness = opts.fetch_witness && has_stage(&opts.stages_mask, "witness");
    let do_store = has_stage(&opts.stages_mask, "store");
    let do_side = has_stage(&opts.stages_mask, "side") || opts.side.is_some();

    let block_list: Vec<(u64, B256)> = manifest
        .block_hashes
        .iter()
        .map(|(&n, &h)| (n, h))
        .collect();

    if let Err(PipelineError::QuotaExceeded) =
        enforce_disk_quota(&vault, &control, cfg.limits.disk_quota_gib)
    {
        stats.exit_code = ExitCode::QuotaExceeded as i32;
        stats.elapsed_ms = t_start.elapsed().as_millis() as u64;
        return Ok(stats);
    }

    for (chunk_idx, chunk) in block_list.chunks(32).enumerate() {
        if cancel.is_cancelled() {
            stats.exit_code = ExitCode::Interrupted as i32;
            break;
        }
        if chunk_idx > 0
            && chunk_idx % 4 == 0
            && let Err(PipelineError::QuotaExceeded) =
                enforce_disk_quota(&vault, &control, cfg.limits.disk_quota_gib)
        {
            stats.exit_code = ExitCode::QuotaExceeded as i32;
            break;
        }

        // Concurrently pre-fetch missing blocks in this chunk (bounded 32-way)
        let mut prefetched: HashMap<u64, (Bytes, Vec<RpcReceipt>)> = HashMap::new();
        if do_fetch {
            let mut js = tokio::task::JoinSet::new();
            for &(bnum, _) in chunk {
                if control.is_quarantined(manifest.run_id, bnum)?.is_some() {
                    continue;
                }
                let cached = matches!(
                    control.get_checkpoint(manifest.run_id, bnum, Stage::Fetched)?,
                    Some(ref cp) if cp.status == "done" && cp.artifact_hashes.len() >= 2
                );
                if !cached {
                    let s = Arc::clone(&source);
                    js.spawn(async move {
                        let (rb, recs) = tokio::try_join!(s.raw_block(bnum), s.receipts(bnum))?;
                        Ok::<(u64, Bytes, Vec<RpcReceipt>), PipelineError>((bnum, rb, recs))
                    });
                }
            }
            while let Some(joined) = js.join_next().await {
                let (bnum, rb, recs) = joined.map_err(|e| {
                    PipelineError::Source(vantage_source::SourceError::Decode(e.to_string()))
                })??;
                prefetched.insert(bnum, (rb, recs));
            }
        }

        for &(block_num, expected_hash) in chunk {
            if cancel.is_cancelled() {
                stats.exit_code = ExitCode::Interrupted as i32;
                break;
            }

            if control
                .is_quarantined(manifest.run_id, block_num)?
                .is_some()
            {
                stats.quarantined += 1;
                continue;
            }

            let stored_done = !do_store
                || control.is_stage_complete(
                    manifest.run_id,
                    block_num,
                    Stage::Stored,
                    STAGE_VERSION_STORE,
                )?;
            let witness_done = !do_witness
                || control.is_stage_complete(
                    manifest.run_id,
                    block_num,
                    Stage::Witnessed,
                    STAGE_VERSION_WITNESS,
                )?;

            if stored_done && witness_done && !do_fetch && !do_decode {
                continue;
            }
            if stored_done && witness_done {
                stats.stored += 1;
                if do_witness {
                    stats.witnessed += 1;
                }
                continue;
            }

            // 1. FETCH or load from vault
            let (raw_block, rpc_receipts, raw_hash, rec_hash) = if let Some(cp) =
                control.get_checkpoint(manifest.run_id, block_num, Stage::Fetched)?
                && cp.status == "done"
                && cp.artifact_hashes.len() >= 2
                && let (Ok(rb), Ok(rr)) = (
                    vault.get(&cp.artifact_hashes[0]),
                    vault.get(&cp.artifact_hashes[1]),
                ) {
                let receipts: Vec<RpcReceipt> = serde_json::from_slice(&rr).unwrap_or_default();
                (
                    Bytes::from(rb),
                    receipts,
                    cp.artifact_hashes[0].clone(),
                    cp.artifact_hashes[1].clone(),
                )
            } else if !do_fetch {
                continue;
            } else {
                let (raw_b, recs) = if let Some(pair) = prefetched.remove(&block_num) {
                    pair
                } else {
                    (
                        source.raw_block(block_num).await?,
                        source.receipts(block_num).await?,
                    )
                };
                let recs_json = serde_json::to_vec(&recs).unwrap_or_default();

                let e_blk = vault.put(ArtifactKind::RawBlock, &raw_b)?;
                let e_rec = vault.put(ArtifactKind::RawReceipts, &recs_json)?;
                let now = manifest.created_at_unix;
                control.put_artifact_meta(&ArtifactMeta {
                    hash: e_blk.hash.clone(),
                    path: e_blk.hash.clone(),
                    size: e_blk.compressed_len,
                    tier: ArtifactKind::RawBlock as u8,
                    ref_count: 1,
                    last_used_unix: now,
                })?;
                control.put_artifact_meta(&ArtifactMeta {
                    hash: e_rec.hash.clone(),
                    path: e_rec.hash.clone(),
                    size: e_rec.compressed_len,
                    tier: ArtifactKind::RawReceipts as u8,
                    ref_count: 1,
                    last_used_unix: now,
                })?;
                vault_bytes_counter.fetch_add(
                    e_blk.compressed_len + e_rec.compressed_len,
                    Ordering::Relaxed,
                );

                control.commit_checkpoints(&[(
                    manifest.run_id,
                    block_num,
                    Stage::Fetched,
                    CheckpointRecord {
                        status: "done".into(),
                        stage_version: STAGE_VERSION_FETCH,
                        artifact_hashes: vec![e_blk.hash.clone(), e_rec.hash.clone()],
                        attempts: 1,
                        next_at_unix: 0,
                        reason: None,
                    },
                )])?;
                (raw_b, recs, e_blk.hash, e_rec.hash)
            };
            stats.fetched += 1;

            let permit_bytes =
                (raw_block.len() + rpc_receipts.len() * 512).clamp(1, 32 * 1024 * 1024) as u32;
            let _permit = queue_sem.acquire_many(permit_bytes).await.ok();

            if !do_decode {
                continue;
            }

            // 2. DECODE + VERIFY on dedicated Rayon CPU pool (PRD §1, §5)
            let recover = opts.recover_senders;
            let prof_clone = profile.clone();
            let raw_clone = raw_block.clone();
            let recs_clone = rpc_receipts.clone();

            let pool_clone = cpu_pool.clone();
            let decode_res: Result<DecodedBlock, String> = tokio::task::spawn_blocking(move || {
                pool_clone.install(|| {
                    // Probe rules with timestamp 0 first, then re-decode if fork timestamp differs
                    let initial_rules = prof_clone.rules_at(0);
                    let mut decoded =
                        decode_block(prof_clone.chain_id, &raw_clone, &initial_rules, recover)
                            .map_err(|e| e.to_string())?;
                    let actual_rules = prof_clone.rules_at(decoded.block.timestamp);
                    if actual_rules.fork_id != initial_rules.fork_id {
                        decoded =
                            decode_block(prof_clone.chain_id, &raw_clone, &actual_rules, recover)
                                .map_err(|e| e.to_string())?;
                    }

                    if do_verify {
                        let gate_recs: Vec<GateReceiptInput> = recs_clone
                            .iter()
                            .map(|r| GateReceiptInput {
                                tx_type: r.tx_type,
                                status: r.status,
                                cumulative_gas_used: r.cumulative_gas_used,
                                logs_bloom: r.logs_bloom.0.0,
                                logs: r.logs.clone(),
                                deposit_nonce: r.deposit_nonce,
                                deposit_receipt_version: r.deposit_receipt_version,
                            })
                            .collect();
                        let rpc_senders: Vec<_> = recs_clone.iter().map(|r| r.from).collect();

                        verify_block_gate(&decoded, expected_hash, &gate_recs, None, &rpc_senders)
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(decoded)
                })
            })
            .await
            .map_err(|e| PipelineError::Decode(vantage_decode::DecodeError::Ffi(e.to_string())))?;

            let mut decoded = match decode_res {
                Ok(d) => d,
                Err(reason) => {
                    warn!(block = block_num, %reason, "block failed verification gate -> quarantined");
                    control.commit_checkpoints(&[(
                        manifest.run_id,
                        block_num,
                        Stage::Verified,
                        CheckpointRecord {
                            status: "quarantined".into(),
                            stage_version: STAGE_VERSION_DECODE,
                            artifact_hashes: vec![raw_hash, rec_hash],
                            attempts: 1,
                            next_at_unix: 0,
                            reason: Some(reason),
                        },
                    )])?;
                    stats.quarantined += 1;
                    prev_hash = Some(expected_hash);
                    continue;
                }
            };

            if let Some(ph) = prev_hash
                && decoded.block.parent_hash != ph
            {
                return Err(PipelineError::ParentLinkage {
                    block: block_num,
                    expected: ph,
                    actual: decoded.block.parent_hash,
                });
            }
            prev_hash = Some(decoded.block.block_hash);

            // Merge receipt gas/status & derived fees into decoded TxRecords
            let mut all_logs = Vec::new();
            for (i, tx) in decoded.txs.iter_mut().enumerate() {
                if let Some(rr) = rpc_receipts.get(i) {
                    tx.gas_used = rr.gas_used;
                    tx.cumulative_gas_used = rr.cumulative_gas_used;
                    tx.status = rr.status;
                    let (eff, prio, _tip, bval) = compute_derived_fees(
                        tx.tx_type,
                        tx.gas_price,
                        tx.max_fee,
                        tx.max_priority_fee,
                        decoded.block.base_fee,
                        rr.gas_used,
                        tx.coinbase_transfer,
                    );
                    tx.effective_gas_price = eff;
                    tx.priority_fee_per_gas = prio;
                    tx.builder_value = bval;
                    all_logs.extend(rr.logs.clone());
                }
            }

            stats.verified += 1;
            stats.decoded += 1;

            // 3. WITNESS stage if enabled
            if do_witness
                && !control.is_stage_complete(
                    manifest.run_id,
                    block_num,
                    Stage::Witnessed,
                    STAGE_VERSION_WITNESS,
                )?
            {
                let blk_ref = BlockRef {
                    chain_id: profile.chain_id,
                    number: decoded.block.block_number,
                    hash: decoded.block.block_hash,
                    parent_hash: decoded.block.parent_hash,
                    timestamp: decoded.block.timestamp,
                };
                if let Ok(raw_w) = source.witness(blk_ref).await
                    && let Ok((whash, wsize)) = save_witness_to_vault(&raw_w, &vault, &control)
                {
                    vault_bytes_counter.fetch_add(wsize, Ordering::Relaxed);
                    control.put_artifact_meta(&ArtifactMeta {
                        hash: whash.clone(),
                        path: whash.clone(),
                        size: wsize,
                        tier: ArtifactKind::Witness as u8,
                        ref_count: 1,
                        last_used_unix: manifest.created_at_unix,
                    })?;
                    control.commit_checkpoints(&[(
                        manifest.run_id,
                        block_num,
                        Stage::Witnessed,
                        CheckpointRecord {
                            status: "done".into(),
                            stage_version: STAGE_VERSION_WITNESS,
                            artifact_hashes: vec![whash],
                            attempts: 1,
                            next_at_unix: 0,
                            reason: None,
                        },
                    )])?;
                    stats.witnessed += 1;
                }
            }

            // 4. STORE batch accumulation (100 blocks or 64 MiB or 5s) (PRD §4, §12)
            if !stored_done {
                batch_bytes += raw_block.len() + decoded.txs.len() * 256;
                batch_blocks.push(decoded.block);
                batch_txs.extend(decoded.txs);
                batch_logs.extend(all_logs);
                batch_checkpoints.push((
                    manifest.run_id,
                    block_num,
                    Stage::Decoded,
                    CheckpointRecord {
                        status: "done".into(),
                        stage_version: STAGE_VERSION_DECODE,
                        artifact_hashes: vec![raw_hash.clone()],
                        attempts: 1,
                        next_at_unix: 0,
                        reason: None,
                    },
                ));
                batch_checkpoints.push((
                    manifest.run_id,
                    block_num,
                    Stage::Stored,
                    CheckpointRecord {
                        status: "done".into(),
                        stage_version: STAGE_VERSION_STORE,
                        artifact_hashes: vec![raw_hash],
                        attempts: 1,
                        next_at_unix: 0,
                        reason: None,
                    },
                ));

                if batch_blocks.len() >= cfg.limits.batch_blocks
                    || batch_bytes >= cfg.limits.batch_bytes_mib * 1024 * 1024
                    || last_flush.elapsed() >= Duration::from_secs(5)
                {
                    let first_b = batch_blocks[0].block_number;
                    let cnt = batch_blocks.len() as u64;
                    store
                        .insert_block_batch(
                            manifest.run_id,
                            first_b,
                            &batch_blocks,
                            &batch_txs,
                            &batch_logs,
                            STAGE_VERSION_STORE,
                        )
                        .await?;
                    control.commit_checkpoints(&batch_checkpoints)?;
                    stats.stored += cnt;
                    batch_blocks.clear();
                    batch_txs.clear();
                    batch_logs.clear();
                    batch_checkpoints.clear();
                    batch_bytes = 0;
                    last_flush = Instant::now();
                }
            } else {
                stats.stored += 1;
            }
        }
        if cancel.is_cancelled() {
            break;
        }
    }

    // Drain any buffered rows cleanly on completion or cancellation (PRD §1, §4)
    if do_store && !batch_blocks.is_empty() {
        let first_b = batch_blocks[0].block_number;
        let cnt = batch_blocks.len() as u64;
        store
            .insert_block_batch(
                manifest.run_id,
                first_b,
                &batch_blocks,
                &batch_txs,
                &batch_logs,
                STAGE_VERSION_STORE,
            )
            .await?;
        control.commit_checkpoints(&batch_checkpoints)?;
        stats.stored += cnt;
    }

    // 5. SIDE-CAR stage (Beacon slots, Relay delivered/bids, Mempool Parquet sightings) (PRD §2, §10)
    if do_side && let Some(side_cfg) = &opts.side {
        let ing = SideIngester::new();
        if let Some(pq_path) = &side_cfg.mempool_parquet
            && pq_path.exists()
            && let Ok(sightings) = SideIngester::read_mempool_parquet(pq_path)
        {
            store.insert_sightings(&sightings).await?;
        }
        let mut slot_rows = Vec::new();
        let mut deliv_rows = Vec::new();
        let mut bid_rows = Vec::new();
        for &slot in &side_cfg.slots {
            if let Some(b_url) = &side_cfg.beacon_url
                && let Ok(srec) = ing.fetch_beacon_slot(b_url, profile.chain_id, slot).await
            {
                slot_rows.push(srec);
            }
            for (r_idx, r_url) in side_cfg.relay_urls.iter().enumerate() {
                let relay_id = format!("relay_{r_idx}");
                if let Ok(items) = ing.fetch_relay_delivered(r_url, slot).await {
                    for v in items {
                        if let (Ok(bh), Ok(fr)) = (
                            v["block_hash"].as_str().unwrap_or_default().parse::<B256>(),
                            v["proposer_fee_recipient"]
                                .as_str()
                                .unwrap_or_default()
                                .parse::<alloy_primitives::Address>(),
                        ) {
                            deliv_rows.push(RelayDeliveryRow {
                                slot,
                                relay_id: relay_id.clone(),
                                block_hash: bh.0,
                                builder_pubkey: v["builder_pubkey"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .into(),
                                proposer_fee_recipient: fr.0.0,
                                value_wei: v["value"]
                                    .as_str()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0),
                                gas_used: v["gas_used"]
                                    .as_str()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0),
                            });
                        }
                    }
                }
                if let Ok(bids) = ing.fetch_relay_bids(r_url, slot).await {
                    for v in bids {
                        if let Ok(bh) = v["block_hash"].as_str().unwrap_or_default().parse::<B256>()
                        {
                            bid_rows.push(BidTraceRow {
                                slot,
                                relay_id: relay_id.clone(),
                                timestamp_ms: v["timestamp_ms"]
                                    .as_str()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0),
                                block_hash: bh.0,
                                builder_pubkey: v["builder_pubkey"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .into(),
                                value_wei: v["value"]
                                    .as_str()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0),
                                num_tx: v["num_tx"]
                                    .as_str()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0),
                            });
                        }
                    }
                }
            }
        }
        store.insert_slots(&slot_rows, STAGE_VERSION_STORE).await?;
        store.insert_relay_deliveries(&deliv_rows).await?;
        store.insert_bid_traces(&bid_rows).await?;
    }

    if stats.exit_code == ExitCode::Success as i32 && stats.quarantined > 0 {
        stats.exit_code = ExitCode::CompletedWithQuarantined as i32;
    }

    stats.bytes_stored_vault = vault_bytes_counter.load(Ordering::Relaxed);
    stats.elapsed_ms = t_start.elapsed().as_millis() as u64;
    info!(
        run_id = %manifest.run_id,
        stored = stats.stored,
        quarantined = stats.quarantined,
        elapsed_ms = stats.elapsed_ms,
        "pipeline run finished"
    );
    Ok(stats)
}
