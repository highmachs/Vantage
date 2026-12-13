use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use vantage_decode::{PoolTrustRegistry, SemanticEvent, decode_semantic_logs};
use vantage_types::{
    BlockRecord, Evidence, LogRecord, SightingRecord, SlotRecord, Tagged, TxRecord,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructedTx {
    pub tx_index: u32,
    pub tx_hash: B256,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub nonce: u64,
    pub gas_used: u64,
    pub priority_fee_per_gas: u128,
    pub builder_value: u128,
    pub tx_type: u8,
    pub is_bundle_candidate: bool,
    pub is_public: bool,
    pub first_seen_ms: Option<i64>,
    pub pools_touched: Vec<Address>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockOrderMetrics {
    pub block_number: u64,
    pub builder_id: Tagged<String>,
    pub inversion_rate: Tagged<f64>,
    pub kendall_tau: Tagged<f64>,
    pub top_of_block_share: Tagged<f64>,
    pub bundle_share: Tagged<f64>,
    pub gas_fullness: Tagged<f64>,
    pub same_pool_clustering: Tagged<f64>,
    pub median_inclusion_delay_slots: Option<Tagged<f64>>,
    pub median_age_s: Option<Tagged<f64>>,
    pub total_builder_value_wei: Tagged<u128>,
    pub unforced_omissions: Tagged<u32>,
    pub sanctioned_omissions: Tagged<u32>,
}

/// Fenwick tree (Binary Indexed Tree) for O(n log n) inversion counting (PRD §8).
struct Fenwick {
    tree: Vec<u64>,
}

impl Fenwick {
    fn new(n: usize) -> Self {
        Self {
            tree: vec![0; n + 1],
        }
    }

    fn add(&mut self, mut idx: usize, delta: u64) {
        idx += 1;
        while idx < self.tree.len() {
            self.tree[idx] += delta;
            idx += idx & (!idx + 1);
        }
    }

    fn prefix_sum(&self, mut idx: usize) -> u64 {
        let mut s = 0u64;
        while idx > 0 {
            s += self.tree[idx];
            idx -= idx & (!idx + 1);
        }
        s
    }
}

/// Computes exact inversion rate per PRD §8 formula:
/// `inv(b) = |{(i,j) : i < j, s_i != s_j, tau_i < tau_j}| / |{(i,j) : i < j, s_i != s_j}|`
/// in O(n log n) using coordinate compression + Fenwick tree (subtracting same-sender pairs).
pub fn compute_inversion_rate_fenwick(items: &[(Address, u128)]) -> f64 {
    let n = items.len();
    if n < 2 {
        return 0.0;
    }

    // Coordinate compress tau values (1..=k)
    let mut sorted_taus: Vec<u128> = items.iter().map(|x| x.1).collect();
    sorted_taus.sort_unstable();
    sorted_taus.dedup();
    let rank_of = |tau: u128| -> usize { sorted_taus.binary_search(&tau).unwrap() };

    let total_inv = count_strict_increasing_pairs(
        &items.iter().map(|x| rank_of(x.1)).collect::<Vec<_>>(),
        sorted_taus.len(),
    );

    // Group by sender to subtract same-sender pairs (nonce ordering constraint, PRD §8)
    let mut by_sender: HashMap<Address, Vec<usize>> = HashMap::new();
    for (s, tau) in items {
        by_sender.entry(*s).or_default().push(rank_of(*tau));
    }

    let mut same_sender_pairs = 0u64;
    let mut same_sender_inv = 0u64;
    for ranks in by_sender.values() {
        let m = ranks.len() as u64;
        if m >= 2 {
            same_sender_pairs += m * (m - 1) / 2;
            same_sender_inv += count_strict_increasing_pairs(ranks, sorted_taus.len());
        }
    }

    let total_pairs = (n as u64) * ((n - 1) as u64) / 2;
    let denom = total_pairs.saturating_sub(same_sender_pairs);
    if denom == 0 {
        return 0.0;
    }
    let num = total_inv.saturating_sub(same_sender_inv);
    (num as f64) / (denom as f64)
}

fn count_strict_increasing_pairs(ranks: &[usize], universe: usize) -> u64 {
    if ranks.len() < 2 {
        return 0;
    }
    let mut bit = Fenwick::new(universe);
    let mut count = 0u64;
    for &r in ranks {
        // Number of prior elements j < i with rank[j] < rank[i]
        count += bit.prefix_sum(r);
        bit.add(r, 1);
    }
    count
}

/// Computes Kendall tau rank correlation between position and descending tip (PRD §8).
pub fn compute_kendall_tau(tips: &[u128]) -> f64 {
    let n = tips.len();
    if n < 2 {
        return 1.0;
    }
    let mut concordant = 0i64;
    let mut discordant = 0i64;
    for i in 0..n {
        for j in (i + 1)..n {
            if tips[i] > tips[j] {
                concordant += 1;
            } else if tips[i] < tips[j] {
                discordant += 1;
            }
        }
    }
    let denom = concordant + discordant;
    if denom == 0 {
        1.0
    } else {
        ((concordant - discordant) as f64) / (denom as f64)
    }
}

#[derive(Debug, Clone)]
pub struct PendingTxCandidate {
    pub tx_hash: B256,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub nonce: u64,
    pub max_fee: u128,
    pub gas_limit: u64,
    pub value: U256,
    pub sightings: Vec<SightingRecord>,
}

/// Evaluates censorship omission rules for a block (PRD §8):
/// k >= 2 sources, Delta >= 4s before slot, parent valid, fits in unused gas, not included.
#[allow(clippy::too_many_arguments)]
pub fn detect_omissions(
    block: &BlockRecord,
    included_hashes: &HashSet<B256>,
    pending: &[PendingTxCandidate],
    parent_nonces: &HashMap<Address, u64>,
    parent_balances: &HashMap<Address, U256>,
    sanctions_list: &HashSet<Address>,
    min_sources: usize,
    min_delta_ms: i64,
) -> (u32, u32) {
    let slot_ms = (block.timestamp as i64) * 1000;
    let unused_gas = block.gas_limit.saturating_sub(block.gas_used);
    let mut unforced = 0u32;
    let mut sanctioned = 0u32;

    for cand in pending {
        if included_hashes.contains(&cand.tx_hash) {
            continue;
        }
        if cand.gas_limit > unused_gas {
            continue;
        }
        if cand.max_fee < block.base_fee {
            continue;
        }
        let valid_nonce = parent_nonces
            .get(&cand.sender)
            .map(|&n| n == cand.nonce)
            .unwrap_or(true);
        let max_cost = U256::from(cand.gas_limit) * U256::from(cand.max_fee) + cand.value;
        let valid_bal = parent_balances
            .get(&cand.sender)
            .map(|&b| b >= max_cost)
            .unwrap_or(true);
        if !valid_nonce || !valid_bal {
            continue;
        }

        let early_sources = cand
            .sightings
            .iter()
            .filter(|s| s.tx_hash == cand.tx_hash && slot_ms - s.first_seen_ms >= min_delta_ms)
            .map(|s| s.source_id.as_str())
            .collect::<HashSet<_>>()
            .len();

        if early_sources >= min_sources {
            unforced += 1;
            let touches_sanctioned = sanctions_list.contains(&cand.sender)
                || cand.recipient.is_some_and(|r| sanctions_list.contains(&r));
            if touches_sanctioned {
                sanctioned += 1;
            }
        }
    }

    (unforced, sanctioned)
}

/// Reconstructs ordered block sequence and computes all PRD §8 metrics.
#[allow(clippy::too_many_arguments)]
pub fn analyze_block_ordering(
    block: &BlockRecord,
    txs: &[TxRecord],
    logs: &[LogRecord],
    sightings_by_tx: &HashMap<B256, Vec<SightingRecord>>,
    slot: Option<&SlotRecord>,
    builder_labels: &HashMap<Address, String>,
    registry: &PoolTrustRegistry,
    eth_transfer_logs_active: bool,
    unforced_omissions: u32,
    sanctioned_omissions: u32,
) -> (Vec<ReconstructedTx>, BlockOrderMetrics) {
    let mut logs_by_tx: BTreeMap<u32, Vec<LogRecord>> = BTreeMap::new();
    for l in logs {
        logs_by_tx.entry(l.tx_index).or_default().push(l.clone());
    }

    let mut reconstructed = Vec::with_capacity(txs.len());
    let mut items_for_inv = Vec::with_capacity(txs.len());
    let mut tips = Vec::with_capacity(txs.len());
    let mut total_builder_val = 0u128;

    for tx in txs {
        let tx_logs = logs_by_tx
            .get(&tx.tx_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (events, _) = decode_semantic_logs(tx_logs, registry, eth_transfer_logs_active);
        let pools_touched: Vec<Address> = events
            .into_iter()
            .filter_map(|ev| match ev {
                SemanticEvent::DexSwap { pool, .. }
                | SemanticEvent::LiquidityDelta { pool, .. } => Some(pool),
                _ => None,
            })
            .collect();

        let first_seen_ms = sightings_by_tx
            .get(&tx.tx_hash)
            .and_then(|s| s.iter().map(|x| x.first_seen_ms).min());

        items_for_inv.push((tx.sender, tx.priority_fee_per_gas));
        tips.push(tx.priority_fee_per_gas);
        total_builder_val = total_builder_val.saturating_add(tx.builder_value);

        reconstructed.push(ReconstructedTx {
            tx_index: tx.tx_index,
            tx_hash: tx.tx_hash,
            sender: tx.sender,
            recipient: tx.recipient,
            nonce: tx.nonce,
            gas_used: tx.gas_used,
            priority_fee_per_gas: tx.priority_fee_per_gas,
            builder_value: tx.builder_value,
            tx_type: tx.tx_type,
            is_bundle_candidate: false,
            is_public: first_seen_ms.is_some(),
            first_seen_ms,
            pools_touched,
        });
    }

    // Heuristic bundle candidate detection (PRD §8 step 3):
    // contiguous low/zero-tip run or run ending in coinbase transfer
    let median_tip = {
        let mut sorted = tips.clone();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied().unwrap_or(0)
    };
    let mut bundle_gas = 0u64;
    for (idx, rtx) in reconstructed.iter_mut().enumerate() {
        let coinbase_paid = txs[idx].coinbase_transfer > 0;
        let zero_or_low_tip =
            rtx.priority_fee_per_gas == 0 || rtx.priority_fee_per_gas * 10 < median_tip;
        if coinbase_paid || zero_or_low_tip {
            rtx.is_bundle_candidate = true;
            bundle_gas = bundle_gas.saturating_add(rtx.gas_used);
        }
    }

    // Top-of-block share: builder value in first 10% of block gas (PRD §8)
    let tob_gas_limit = (block.gas_used / 10).max(1);
    let mut cum_gas = 0u64;
    let mut tob_val = 0u128;
    for rtx in &reconstructed {
        if cum_gas < tob_gas_limit {
            tob_val = tob_val.saturating_add(rtx.builder_value);
        }
        cum_gas = cum_gas.saturating_add(rtx.gas_used);
    }
    let top_of_block_share = if total_builder_val > 0 {
        (tob_val as f64) / (total_builder_val as f64)
    } else {
        0.0
    };

    let bundle_share = if block.gas_used > 0 {
        (bundle_gas as f64) / (block.gas_used as f64)
    } else {
        0.0
    };

    // Same-pool clustering: fraction of txs touching a pool also touched within 5 positions (PRD §8)
    let mut clustered = 0usize;
    let mut pool_txs = 0usize;
    for i in 0..reconstructed.len() {
        if reconstructed[i].pools_touched.is_empty() {
            continue;
        }
        pool_txs += 1;
        let lo = i.saturating_sub(5);
        let hi = (i + 5).min(reconstructed.len() - 1);
        let mut found = false;
        for j in lo..=hi {
            if i == j {
                continue;
            }
            if reconstructed[i]
                .pools_touched
                .iter()
                .any(|p| reconstructed[j].pools_touched.contains(p))
            {
                found = true;
                break;
            }
        }
        if found {
            clustered += 1;
        }
    }
    let same_pool_clustering = if pool_txs > 0 {
        (clustered as f64) / (pool_txs as f64)
    } else {
        0.0
    };

    // Inclusion delay & age for public txs
    let slot_ms = (block.timestamp as i64) * 1000;
    let mut ages_s: Vec<f64> = reconstructed
        .iter()
        .filter_map(|r| {
            r.first_seen_ms
                .map(|ms| ((slot_ms - ms).max(0) as f64) / 1000.0)
        })
        .collect();
    ages_s.sort_by(|a, b| a.total_cmp(b));
    let median_age_s = ages_s.get(ages_s.len() / 2).copied();
    let median_inclusion_delay_slots = median_age_s.map(|s| s / 12.0);

    let builder_id = if let Some(s) = slot
        && let Some(bi) = s.builder_index
    {
        Tagged::new(format!("builder_{bi}"), Evidence::Observed, "beacon_slot")
    } else if let Some(name) = builder_labels.get(&block.fee_recipient) {
        Tagged::new(name.clone(), Evidence::Attributed, "builder_labels")
    } else {
        let extra = String::from_utf8_lossy(&block.extra_data)
            .trim_matches('\0')
            .trim()
            .to_string();
        if !extra.is_empty() {
            Tagged::new(extra, Evidence::Attributed, "extra_data")
        } else {
            Tagged::new(
                format!("{:#x}", block.fee_recipient),
                Evidence::Observed,
                "fee_recipient",
            )
        }
    };

    let gas_fullness = if block.gas_limit > 0 {
        (block.gas_used as f64) / (block.gas_limit as f64)
    } else {
        0.0
    };

    let metrics = BlockOrderMetrics {
        block_number: block.block_number,
        builder_id,
        inversion_rate: Tagged::new(
            compute_inversion_rate_fenwick(&items_for_inv),
            Evidence::Derived,
            "fenwick_v1",
        ),
        kendall_tau: Tagged::new(compute_kendall_tau(&tips), Evidence::Derived, "kendall_v1"),
        top_of_block_share: Tagged::new(top_of_block_share, Evidence::Derived, "tob_v1"),
        bundle_share: Tagged::new(bundle_share, Evidence::Inferred, "bundle_heuristic_v1"),
        gas_fullness: Tagged::new(gas_fullness, Evidence::Observed, "header"),
        same_pool_clustering: Tagged::new(
            same_pool_clustering,
            Evidence::Derived,
            "pool_cluster_v1",
        ),
        median_inclusion_delay_slots: median_inclusion_delay_slots
            .map(|v| Tagged::new(v, Evidence::Attributed, "mempool_sightings")),
        median_age_s: median_age_s
            .map(|v| Tagged::new(v, Evidence::Attributed, "mempool_sightings")),
        total_builder_value_wei: Tagged::new(
            total_builder_val,
            Evidence::Derived,
            "fee_plus_coinbase",
        ),
        unforced_omissions: Tagged::new(
            unforced_omissions,
            Evidence::Derived,
            "omission_detector_v1",
        ),
        sanctioned_omissions: Tagged::new(
            sanctioned_omissions,
            Evidence::Derived,
            "omission_detector_v1",
        ),
    };

    (reconstructed, metrics)
}

/// Computes Herfindahl-Hirschman Index (HHI) and builder market shares over a window (PRD §10).
pub fn compute_builder_herfindahl(metrics: &[BlockOrderMetrics]) -> (f64, BTreeMap<String, f64>) {
    if metrics.is_empty() {
        return (0.0, BTreeMap::new());
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for m in metrics {
        *counts.entry(m.builder_id.value.clone()).or_default() += 1;
    }
    let total = metrics.len() as f64;
    let mut shares = BTreeMap::new();
    let mut hhi = 0.0f64;
    for (k, c) in counts {
        let s = (c as f64) / total;
        hhi += s * s;
        shares.insert(k, s);
    }
    (hhi, shares)
}
