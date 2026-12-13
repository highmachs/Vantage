use alloy_primitives::{Address, B256, keccak256};
use rand::SeedableRng;
use rand::seq::SliceRandom;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;
use vantage_classify::classify_block;
use vantage_decode::PoolTrustRegistry;
use vantage_engine::{
    AccountStateSnap, BlockEnv, Engine, ExecOpts, InMemoryStateView, SimReceipt, TxEnv,
};
use vantage_order::{PendingTxCandidate, detect_omissions};
use vantage_types::{
    BlockRecord, Evidence, ForkRules, LogRecord, SightingRecord, Tagged, TxRecord,
    compute_derived_fees,
};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("execution error: {0}")]
    Execution(String),
    #[error("invalid policy config: {0}")]
    Config(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateFlowMode {
    KeepAsBundles,
    Drop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentConfig {
    pub experiment: ExperimentSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentSpec {
    pub name: String,
    pub window: String,
    pub policies: Vec<String>,
    #[serde(default)]
    pub builder_cutoff_ms: i64,
    #[serde(default = "default_priv")]
    pub private_flow: PrivateFlowMode,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_batch_ms")]
    pub batch_ms: i64,
    #[serde(default = "default_lane_pct")]
    pub lane_pct: f64,
    #[serde(default)]
    pub pass_through_ratio: Option<f64>,
    #[serde(default)]
    pub bootstrap: BootstrapSpec,
}

fn default_priv() -> PrivateFlowMode {
    PrivateFlowMode::KeepAsBundles
}
fn default_seed() -> u64 {
    20261212
}
fn default_batch_ms() -> i64 {
    500
}
fn default_lane_pct() -> f64 {
    0.25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSpec {
    pub resamples: usize,
    pub block: String,
}

impl Default for BootstrapSpec {
    fn default() -> Self {
        Self {
            resamples: 2000,
            block: "day".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CandidateTx {
    pub tx: TxRecord,
    pub sightings: Vec<SightingRecord>,
    pub median_seen_ms: Option<i64>,
    pub is_private: bool,
    pub is_blob: bool,
    pub real_index: Option<usize>,
    pub pools_touched: Vec<Address>,
}

#[derive(Debug, Clone)]
pub struct CandidateBundle {
    pub txs: Vec<CandidateTx>,
    pub observed_builder_value: u128,
}

#[derive(Debug, Clone)]
pub struct CandidatePool {
    pub public_txs: Vec<CandidateTx>,
    pub private_bundles: Vec<CandidateBundle>,
    pub inclusion_list: Vec<B256>,
    pub filter_addresses: HashSet<Address>,
    pub cutoff_ms: i64,
}

impl CandidatePool {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        slot_start_ms: i64,
        cutoff_offset_ms: i64,
        real_txs: &[TxRecord],
        extra_pending: &[CandidateTx],
        sightings: &HashMap<B256, Vec<SightingRecord>>,
        private_mode: PrivateFlowMode,
        inclusion_list: Vec<B256>,
        filter_addresses: HashSet<Address>,
    ) -> Self {
        let cutoff_ms = slot_start_ms + cutoff_offset_ms;
        let mut public_txs = Vec::new();
        let mut private_bundles = Vec::new();
        let mut seen_hashes = HashSet::new();

        for (idx, tx) in real_txs.iter().enumerate() {
            seen_hashes.insert(tx.tx_hash);
            let s_list = sightings.get(&tx.tx_hash).cloned().unwrap_or_default();
            let mut times: Vec<i64> = s_list
                .iter()
                .filter(|s| s.first_seen_ms <= cutoff_ms)
                .map(|s| s.first_seen_ms)
                .collect();
            times.sort_unstable();
            let median = (!times.is_empty()).then(|| times[times.len() / 2]);
            let is_actually_private = s_list.is_empty();
            if is_actually_private {
                let cand = CandidateTx {
                    tx: tx.clone(),
                    sightings: s_list,
                    median_seen_ms: None,
                    is_private: true,
                    is_blob: tx.tx_type == 3,
                    real_index: Some(idx),
                    pools_touched: Vec::new(),
                };
                if private_mode == PrivateFlowMode::KeepAsBundles {
                    private_bundles.push(CandidateBundle {
                        observed_builder_value: tx.builder_value,
                        txs: vec![cand],
                    });
                }
            } else if median.is_some() {
                public_txs.push(CandidateTx {
                    tx: tx.clone(),
                    sightings: s_list,
                    median_seen_ms: median,
                    is_private: false,
                    is_blob: tx.tx_type == 3,
                    real_index: Some(idx),
                    pools_touched: Vec::new(),
                });
            }
        }

        for ext in extra_pending {
            if seen_hashes.contains(&ext.tx.tx_hash) {
                continue;
            }
            if let Some(m) = ext.median_seen_ms
                && m <= cutoff_ms
            {
                public_txs.push(ext.clone());
            }
        }

        Self {
            public_txs,
            private_bundles,
            inclusion_list,
            filter_addresses,
            cutoff_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SlotContext {
    pub slot: u64,
    pub slot_start_ms: i64,
    pub block: BlockRecord,
    pub seed: u64,
    pub rules: ForkRules,
    pub pass_through_ratio: f64,
    pub batch_ms: i64,
    pub lane_pct: f64,
}

#[derive(Debug, Clone)]
pub struct ExecutedCandidate {
    pub tx: TxRecord,
    pub receipt: SimReceipt,
    pub effective_gas_price: u128,
    pub builder_value: u128,
    pub median_seen_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct BuiltBlock {
    pub policy_id: String,
    pub executed: Vec<ExecutedCandidate>,
    pub rejected_count: u32,
    pub gas_used: u64,
}

pub trait BlockExecutor {
    fn try_append(&mut self, cand: &CandidateTx) -> Result<ExecutedCandidate, PolicyError>;
    fn try_append_bundle(
        &mut self,
        bundle: &CandidateBundle,
    ) -> Result<Vec<ExecutedCandidate>, PolicyError>;
    fn remaining_gas(&self) -> u64;
    fn gas_used(&self) -> u64;
    fn executed(&self) -> &[ExecutedCandidate];
    fn rejected_count(&self) -> u32;
    fn record_rejection(&mut self);
    fn checkpoint(&self) -> usize;
    fn rollback(&mut self, cp: usize);
}

/// Real EVM-backed block executor using `Engine` with O(touched) undo-log rollback (PRD §9).
pub struct RealBlockExecutor<'a> {
    engine: &'a dyn Engine,
    env: BlockEnv,
    current_state: InMemoryStateView,
    accepted: Vec<ExecutedCandidate>,
    snapshots: Vec<Vec<(Address, Option<AccountStateSnap>)>>,
    rejected: u32,
    gas_used: u64,
    next_expected_nonce: HashMap<Address, u64>,
}

impl<'a> RealBlockExecutor<'a> {
    pub fn new(engine: &'a dyn Engine, env: BlockEnv, base_state: InMemoryStateView) -> Self {
        let mut next_expected_nonce = HashMap::new();
        for (addr, acct) in &base_state.accounts {
            next_expected_nonce.insert(*addr, acct.nonce);
        }
        Self {
            engine,
            env,
            current_state: base_state,
            accepted: Vec::new(),
            snapshots: Vec::new(),
            rejected: 0,
            gas_used: 0,
            next_expected_nonce,
        }
    }

    fn execute_one(
        &mut self,
        tx: &TxRecord,
    ) -> Result<(SimReceipt, u128, u128, BTreeMap<Address, AccountStateSnap>), PolicyError> {
        let tx_env = TxEnv {
            tx_hash: tx.tx_hash,
            tx_type: tx.tx_type,
            sender: tx.sender,
            recipient: tx.recipient,
            nonce: tx.nonce,
            value: tx.value,
            gas_limit: tx.gas_limit,
            gas_price: tx.gas_price,
            max_fee: tx.max_fee,
            max_priority_fee: tx.max_priority_fee,
            data: tx.input.clone(),
            access_list: tx.access_list.clone(),
        };
        let res = self
            .engine
            .execute_tx_lazy(
                &self.env,
                tx_env,
                &mut self.current_state,
                &ExecOpts::default(),
            )
            .map_err(|e| PolicyError::Execution(e.to_string()))?;
        let receipt = res
            .receipts
            .into_iter()
            .next()
            .ok_or_else(|| PolicyError::Execution("missing receipt".into()))?;
        let (eff, _prio, _tip, bval) = compute_derived_fees(
            tx.tx_type,
            tx.gas_price,
            tx.max_fee,
            tx.max_priority_fee,
            self.env.base_fee,
            receipt.gas_used,
            tx.coinbase_transfer,
        );
        Ok((receipt, eff, bval, res.state_diff.accounts))
    }
}

impl<'a> BlockExecutor for RealBlockExecutor<'a> {
    fn try_append(&mut self, cand: &CandidateTx) -> Result<ExecutedCandidate, PolicyError> {
        if cand.tx.gas_limit > self.remaining_gas() {
            self.rejected += 1;
            return Err(PolicyError::Execution("exceeds remaining block gas".into()));
        }
        let expected_nonce = self
            .next_expected_nonce
            .get(&cand.tx.sender)
            .copied()
            .unwrap_or(cand.tx.nonce);
        if cand.tx.nonce != expected_nonce {
            self.rejected += 1;
            return Err(PolicyError::Execution("nonce mismatch".into()));
        }

        let (receipt, eff, bval, diff_accounts) = match self.execute_one(&cand.tx) {
            Ok(v) => v,
            Err(e) => {
                self.rejected += 1;
                return Err(e);
            }
        };
        if self.gas_used + receipt.gas_used > self.env.gas_limit {
            self.rejected += 1;
            return Err(PolicyError::Execution(
                "gas limit exceeded after execution".into(),
            ));
        }

        let mut undo = Vec::with_capacity(diff_accounts.len());
        for (addr, acct) in diff_accounts {
            let prev = self.current_state.accounts.insert(addr, acct);
            undo.push((addr, prev));
        }
        self.snapshots.push(undo);
        self.gas_used += receipt.gas_used;
        self.next_expected_nonce
            .insert(cand.tx.sender, cand.tx.nonce + 1);

        let mut tx_done = cand.tx.clone();
        tx_done.gas_used = receipt.gas_used;
        tx_done.status = receipt.status;
        tx_done.effective_gas_price = eff;
        tx_done.builder_value = bval;

        let ex = ExecutedCandidate {
            tx: tx_done,
            receipt,
            effective_gas_price: eff,
            builder_value: bval,
            median_seen_ms: cand.median_seen_ms,
        };
        self.accepted.push(ex.clone());
        Ok(ex)
    }

    fn try_append_bundle(
        &mut self,
        bundle: &CandidateBundle,
    ) -> Result<Vec<ExecutedCandidate>, PolicyError> {
        let cp = self.checkpoint();
        let mut out = Vec::with_capacity(bundle.txs.len());
        for c in &bundle.txs {
            match self.try_append(c) {
                Ok(ex) => out.push(ex),
                Err(e) => {
                    self.rollback(cp);
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    fn remaining_gas(&self) -> u64 {
        self.env.gas_limit.saturating_sub(self.gas_used)
    }

    fn gas_used(&self) -> u64 {
        self.gas_used
    }

    fn executed(&self) -> &[ExecutedCandidate] {
        &self.accepted
    }

    fn rejected_count(&self) -> u32 {
        self.rejected
    }

    fn record_rejection(&mut self) {
        self.rejected += 1;
    }

    fn checkpoint(&self) -> usize {
        self.accepted.len()
    }

    fn rollback(&mut self, cp: usize) {
        if cp >= self.accepted.len() {
            return;
        }
        while self.snapshots.len() > cp {
            if let Some(undo) = self.snapshots.pop() {
                for (addr, prev) in undo.into_iter().rev() {
                    match prev {
                        Some(a) => {
                            self.current_state.accounts.insert(addr, a);
                        }
                        None => {
                            self.current_state.accounts.remove(&addr);
                        }
                    }
                }
            }
        }
        self.accepted.truncate(cp);
        self.gas_used = self.accepted.iter().map(|e| e.receipt.gas_used).sum();
        self.next_expected_nonce.clear();
        for (addr, acct) in &self.current_state.accounts {
            self.next_expected_nonce.insert(*addr, acct.nonce);
        }
    }
}

/// Extensible ordering policy trait (PRD §9, AC19).
pub trait OrderingPolicy: Send + Sync {
    fn id(&self) -> &'static str;
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError>;
}

pub struct P0Actual;
pub struct P1FeeGreedy;
pub struct P2ValueGreedy;
pub struct P3Fcfs;
pub struct P4Random;
pub struct P5BatchHash;
pub struct P6PairwiseMajority;
pub struct P7SandwichGuard;
pub struct P8InclusionList;
pub struct P9Filtered;
pub struct P10PriorityLane;

fn append_candidates_nonce_respecting(ordered: &[CandidateTx], exec: &mut dyn BlockExecutor) {
    let mut pending: Vec<CandidateTx> = ordered.to_vec();
    // Multi-pass greedy scan respecting sender nonce queues and skipping oversized txs
    for _ in 0..8 {
        if pending.is_empty() || exec.remaining_gas() < 21_000 {
            break;
        }
        let mut next_pending = Vec::new();
        let mut progressed = false;
        for c in pending {
            if c.tx.gas_limit > exec.remaining_gas() {
                exec.record_rejection();
                continue;
            }
            if exec.try_append(&c).is_ok() {
                progressed = true;
            } else {
                next_pending.push(c);
            }
        }
        pending = next_pending;
        if !progressed {
            break;
        }
    }
}

fn fee_sorted(pool: &CandidatePool, base_fee: u128) -> Vec<CandidateTx> {
    let mut all = pool.public_txs.clone();
    for b in &pool.private_bundles {
        all.extend(b.txs.clone());
    }
    all.retain(|c| c.tx.max_fee >= base_fee || c.tx.tx_type <= 1);
    all.sort_by(|a, b| {
        let ta = a.tx.priority_fee_per_gas;
        let tb = b.tx.priority_fee_per_gas;
        tb.cmp(&ta)
            .then_with(|| a.tx.sender.cmp(&b.tx.sender))
            .then_with(|| a.tx.nonce.cmp(&b.tx.nonce))
    });
    all
}

fn finalize_built(id: &str, exec: &dyn BlockExecutor) -> BuiltBlock {
    BuiltBlock {
        policy_id: id.to_string(),
        executed: exec.executed().to_vec(),
        rejected_count: exec.rejected_count(),
        gas_used: exec.gas_used(),
    }
}

impl OrderingPolicy for P0Actual {
    fn id(&self) -> &'static str {
        "p0_actual"
    }
    fn build(
        &self,
        _ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all = pool.public_txs.clone();
        for b in &pool.private_bundles {
            all.extend(b.txs.clone());
        }
        all.retain(|c| c.real_index.is_some());
        all.sort_by_key(|c| c.real_index.unwrap_or(usize::MAX));
        for c in &all {
            let _ = exec.try_append(c);
        }
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P1FeeGreedy {
    fn id(&self) -> &'static str {
        "p1_fee_greedy"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let ordered = fee_sorted(pool, ctx.block.base_fee);
        append_candidates_nonce_respecting(&ordered, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P2ValueGreedy {
    fn id(&self) -> &'static str {
        "p2_value_greedy"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        // Pass 1: fee order
        let mut ordered = fee_sorted(pool, ctx.block.base_fee);
        let cp = exec.checkpoint();
        append_candidates_nonce_respecting(&ordered, exec);
        let realized: HashMap<B256, u128> = exec
            .executed()
            .iter()
            .map(|e| {
                (
                    e.tx.tx_hash,
                    e.builder_value / e.receipt.gas_used.max(1) as u128,
                )
            })
            .collect();
        exec.rollback(cp);

        // Pass 2: reorder by realized builder value per gas
        ordered.sort_by(|a, b| {
            let va = realized
                .get(&a.tx.tx_hash)
                .copied()
                .unwrap_or(a.tx.priority_fee_per_gas);
            let vb = realized
                .get(&b.tx.tx_hash)
                .copied()
                .unwrap_or(b.tx.priority_fee_per_gas);
            vb.cmp(&va).then_with(|| a.tx.nonce.cmp(&b.tx.nonce))
        });
        append_candidates_nonce_respecting(&ordered, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P3Fcfs {
    fn id(&self) -> &'static str {
        "p3_fcfs"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all = pool.public_txs.clone();
        for b in &pool.private_bundles {
            all.extend(b.txs.clone());
        }
        all.retain(|c| c.tx.max_fee >= ctx.block.base_fee || c.tx.tx_type <= 1);
        all.sort_by(|a, b| {
            a.median_seen_ms
                .unwrap_or(i64::MAX)
                .cmp(&b.median_seen_ms.unwrap_or(i64::MAX))
                .then_with(|| a.tx.nonce.cmp(&b.tx.nonce))
                .then_with(|| a.tx.tx_hash.cmp(&b.tx.tx_hash))
        });
        append_candidates_nonce_respecting(&all, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P4Random {
    fn id(&self) -> &'static str {
        "p4_random"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all = fee_sorted(pool, ctx.block.base_fee);
        let mut rng = ChaCha8Rng::seed_from_u64(ctx.seed ^ ctx.slot);
        all.shuffle(&mut rng);
        // Preserve per-sender nonce order after shuffle
        let mut by_sender: BTreeMap<Address, Vec<CandidateTx>> = BTreeMap::new();
        let mut order = Vec::new();
        for c in all {
            if !by_sender.contains_key(&c.tx.sender) {
                order.push(c.tx.sender);
            }
            by_sender.entry(c.tx.sender).or_default().push(c);
        }
        for v in by_sender.values_mut() {
            v.sort_by_key(|c| c.tx.nonce);
        }
        let mut final_list = Vec::new();
        for s in order {
            if let Some(v) = by_sender.remove(&s) {
                final_list.extend(v);
            }
        }
        append_candidates_nonce_respecting(&final_list, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P5BatchHash {
    fn id(&self) -> &'static str {
        "p5_batch_hash"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let batch_ms = ctx.batch_ms.max(1);
        let mut all = fee_sorted(pool, ctx.block.base_fee);
        let seed_bytes = (ctx.seed ^ ctx.slot).to_be_bytes();
        all.sort_by(|a, b| {
            let ba = a.median_seen_ms.unwrap_or(ctx.slot_start_ms) / batch_ms;
            let bb = b.median_seen_ms.unwrap_or(ctx.slot_start_ms) / batch_ms;
            ba.cmp(&bb).then_with(|| {
                let mut ha_in = [0u8; 40];
                ha_in[..32].copy_from_slice(a.tx.tx_hash.as_slice());
                ha_in[32..40].copy_from_slice(&seed_bytes);
                let mut hb_in = [0u8; 40];
                hb_in[..32].copy_from_slice(b.tx.tx_hash.as_slice());
                hb_in[32..40].copy_from_slice(&seed_bytes);
                keccak256(ha_in).cmp(&keccak256(hb_in))
            })
        });
        append_candidates_nonce_respecting(&all, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P6PairwiseMajority {
    fn id(&self) -> &'static str {
        "p6_pairwise_majority"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all = fee_sorted(pool, ctx.block.base_fee);
        let n = all.len();
        if n <= 1 {
            append_candidates_nonce_respecting(&all, exec);
            return Ok(finalize_built(self.id(), exec));
        }

        // Build source -> (tx_hash -> first_seen_ms) map and Condorcet pairwise wins
        let mut sources: HashSet<&str> = HashSet::new();
        for c in &all {
            for s in &c.sightings {
                sources.insert(s.source_id.as_str());
            }
        }
        let mut wins = vec![0i64; n];
        for i in 0..n {
            for j in (i + 1)..n {
                let mut i_before_j = 0i64;
                for &src in &sources {
                    let ti = all[i]
                        .sightings
                        .iter()
                        .find(|s| s.source_id == src)
                        .map(|s| s.first_seen_ms);
                    let tj = all[j]
                        .sightings
                        .iter()
                        .find(|s| s.source_id == src)
                        .map(|s| s.first_seen_ms);
                    if let (Some(a), Some(b)) = (ti, tj) {
                        if a < b {
                            i_before_j += 1;
                        } else if b < a {
                            i_before_j -= 1;
                        }
                    }
                }
                if i_before_j > 0 {
                    wins[i] += 1;
                } else if i_before_j < 0 {
                    wins[j] += 1;
                }
            }
        }
        let mut indices: Vec<usize> = (0..n).collect();
        indices.sort_by(|&a, &b| {
            wins[b]
                .cmp(&wins[a])
                .then_with(|| all[a].tx.tx_hash.cmp(&all[b].tx.tx_hash))
        });
        let ordered: Vec<CandidateTx> = indices.into_iter().map(|i| all[i].clone()).collect();
        all = ordered;
        append_candidates_nonce_respecting(&all, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P7SandwichGuard {
    fn id(&self) -> &'static str {
        "p7_sandwich_guard"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let ordered = fee_sorted(pool, ctx.block.base_fee);
        // Build greedily while preventing any actor from bracketing a different sender on the same pool/recipient
        for c in &ordered {
            if c.tx.gas_limit > exec.remaining_gas() {
                exec.record_rejection();
                continue;
            }
            let executed = exec.executed();
            let would_sandwich = executed.iter().enumerate().any(|(fi, f)| {
                f.tx.sender == c.tx.sender
                    && f.tx.recipient == c.tx.recipient
                    && c.tx.recipient.is_some()
                    && executed[(fi + 1)..]
                        .iter()
                        .any(|v| v.tx.sender != c.tx.sender && v.tx.recipient == c.tx.recipient)
            });
            if would_sandwich {
                exec.record_rejection();
                continue;
            }
            let _ = exec.try_append(c);
        }
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P8InclusionList {
    fn id(&self) -> &'static str {
        "p8_inclusion_list"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let il_set: HashSet<B256> = pool.inclusion_list.iter().copied().collect();
        let all = fee_sorted(pool, ctx.block.base_fee);
        let (il_txs, rest): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|c| il_set.contains(&c.tx.tx_hash));
        append_candidates_nonce_respecting(&il_txs, exec);
        append_candidates_nonce_respecting(&rest, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P9Filtered {
    fn id(&self) -> &'static str {
        "p9_filtered"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all = fee_sorted(pool, ctx.block.base_fee);
        all.retain(|c| {
            !pool.filter_addresses.contains(&c.tx.sender)
                && c.tx
                    .recipient
                    .is_none_or(|r| !pool.filter_addresses.contains(&r))
        });
        append_candidates_nonce_respecting(&all, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

impl OrderingPolicy for P10PriorityLane {
    fn id(&self) -> &'static str {
        "p10_priority_lane"
    }
    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let lane_cap = ((ctx.block.gas_limit as f64) * ctx.lane_pct.clamp(0.0, 1.0)) as u64;
        let by_fee = fee_sorted(pool, ctx.block.base_fee);
        let mut used_hashes = HashSet::new();
        for c in &by_fee {
            if exec.gas_used() >= lane_cap {
                break;
            }
            if exec.try_append(c).is_ok() {
                used_hashes.insert(c.tx.tx_hash);
            }
        }
        let mut fcfs: Vec<CandidateTx> = by_fee
            .into_iter()
            .filter(|c| !used_hashes.contains(&c.tx.tx_hash))
            .collect();
        fcfs.sort_by_key(|c| c.median_seen_ms.unwrap_or(i64::MAX));
        append_candidates_nonce_respecting(&fcfs, exec);
        Ok(finalize_built(self.id(), exec))
    }
}

pub fn builtin_policy(id: &str) -> Option<Box<dyn OrderingPolicy>> {
    match id {
        "p0_actual" => Some(Box::new(P0Actual)),
        "p1_fee_greedy" => Some(Box::new(P1FeeGreedy)),
        "p2_value_greedy" => Some(Box::new(P2ValueGreedy)),
        "p3_fcfs" => Some(Box::new(P3Fcfs)),
        "p4_random" => Some(Box::new(P4Random)),
        "p5_batch_hash" => Some(Box::new(P5BatchHash)),
        "p6_pairwise_majority" => Some(Box::new(P6PairwiseMajority)),
        "p7_sandwich_guard" => Some(Box::new(P7SandwichGuard)),
        "p8_inclusion_list" => Some(Box::new(P8InclusionList)),
        "p9_filtered" => Some(Box::new(P9Filtered)),
        "p10_priority_lane" => Some(Box::new(P10PriorityLane)),
        _ => None,
    }
}

/// Complete Section 9 metric bundle for one simulated `(slot, policy)` (PRD §9, AC12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotSimMetrics {
    pub slot: u64,
    pub block_number: u64,
    pub policy_id: String,
    pub builder_revenue_wei: Tagged<u128>,
    pub proposer_payment_wei: Tagged<u128>,
    pub user_cost_wei: Tagged<u128>,
    pub ordering_cost_wei: Tagged<i128>,
    pub extracted_value_wei: Tagged<u128>,
    pub p50_delay_slots: Tagged<f64>,
    pub p95_delay_slots: Tagged<f64>,
    pub receive_order_violations: Tagged<f64>,
    pub omission_events: Tagged<u32>,
    pub gas_fullness: Tagged<f64>,
    pub rejected_count: Tagged<u32>,
    #[serde(default)]
    pub tx_ordering_costs_wei: Vec<i128>,
}

pub fn evaluate_built_block(
    ctx: &SlotContext,
    built: &BuiltBlock,
    pool: &CandidatePool,
    engine: &dyn Engine,
    base_state: &InMemoryStateView,
) -> SlotSimMetrics {
    let builder_revenue: u128 = built.executed.iter().map(|e| e.builder_value).sum();
    let proposer_payment =
        ((builder_revenue as f64) * ctx.pass_through_ratio.clamp(0.0, 1.0)) as u128;

    let mut gas_cost_total: u128 = 0;
    let mut ordering_cost_total: i128 = 0;
    let mut tx_ordering_costs = vec![0i128; built.executed.len()];
    let mut logs: Vec<LogRecord> = Vec::new();
    let mut txs: Vec<TxRecord> = Vec::new();
    let registry = PoolTrustRegistry::with_defaults();

    // Compute swap ordering cost by running each tx alone on parent state when it emitted logs (PRD §9)
    let solo_env = BlockEnv {
        chain_id: ctx.block.chain_id,
        number: ctx.block.block_number,
        timestamp: ctx.block.timestamp,
        gas_limit: ctx.block.gas_limit,
        fee_recipient: ctx.block.fee_recipient,
        prev_randao: ctx.block.prev_randao,
        base_fee: ctx.block.base_fee,
        blob_base_fee: 1,
        slot_number: ctx.block.slot,
        rules: ctx.rules.clone(),
    };

    for (idx, ex) in built.executed.iter().enumerate() {
        let tx_fee = (ex.receipt.gas_used as u128).saturating_mul(ex.effective_gas_price);
        gas_cost_total = gas_cost_total.saturating_add(tx_fee);
        let mut tx_copy = ex.tx.clone();
        tx_copy.tx_index = idx as u32;
        txs.push(tx_copy);
        for l in &ex.receipt.logs {
            let mut l2 = l.clone();
            l2.tx_index = idx as u32;
            logs.push(l2);
        }
        if !ex.receipt.logs.is_empty() {
            struct RefStateView<'s>(&'s InMemoryStateView);
            impl vantage_engine::StateView for RefStateView<'_> {
                fn account(&mut self, addr: Address) -> Option<vantage_engine::AccountStateSnap> {
                    self.0.accounts.get(&addr).cloned()
                }
                fn storage(&mut self, addr: Address, slot: B256) -> B256 {
                    self.0
                        .accounts
                        .get(&addr)
                        .and_then(|a| a.storage.get(&slot).copied())
                        .unwrap_or(B256::ZERO)
                }
                fn block_hash(&mut self, number: u64) -> B256 {
                    self.0
                        .block_hashes
                        .get(&number)
                        .copied()
                        .unwrap_or(B256::ZERO)
                }
                fn miss_count(&self) -> usize {
                    0
                }
                fn all_accounts(&self) -> BTreeMap<Address, vantage_engine::AccountStateSnap> {
                    self.0.accounts.clone()
                }
                fn all_block_hashes(&self) -> BTreeMap<u64, B256> {
                    self.0.block_hashes.clone()
                }
            }
            let mut s = RefStateView(base_state);
            let tx_env = TxEnv {
                tx_hash: ex.tx.tx_hash,
                tx_type: ex.tx.tx_type,
                sender: ex.tx.sender,
                recipient: ex.tx.recipient,
                nonce: ex.tx.nonce,
                value: ex.tx.value,
                gas_limit: ex.tx.gas_limit,
                gas_price: ex.tx.gas_price,
                max_fee: ex.tx.max_fee,
                max_priority_fee: ex.tx.max_priority_fee,
                data: ex.tx.input.clone(),
                access_list: ex.tx.access_list.clone(),
            };
            if let Ok(solo_res) =
                engine.execute_tx_lazy(&solo_env, tx_env, &mut s, &ExecOpts::default())
                && let Some(sr) = solo_res.receipts.first()
            {
                let solo_swap_out: i128 = vantage_decode::decode_semantic_logs(
                    &sr.logs,
                    &registry,
                    ctx.rules.eth_transfer_logs,
                )
                .0
                .iter()
                .filter_map(|e| match e {
                    vantage_decode::SemanticEvent::DexSwap {
                        amount0_delta,
                        amount1_delta,
                        ..
                    } => Some(
                        (-*amount0_delta)
                            .max(0)
                            .saturating_add((-*amount1_delta).max(0)),
                    ),
                    _ => None,
                })
                .sum();
                let block_swap_out: i128 = vantage_decode::decode_semantic_logs(
                    &ex.receipt.logs,
                    &registry,
                    ctx.rules.eth_transfer_logs,
                )
                .0
                .iter()
                .filter_map(|e| match e {
                    vantage_decode::SemanticEvent::DexSwap {
                        amount0_delta,
                        amount1_delta,
                        ..
                    } => Some(
                        (-*amount0_delta)
                            .max(0)
                            .saturating_add((-*amount1_delta).max(0)),
                    ),
                    _ => None,
                })
                .sum();
                let cost = if solo_swap_out > 0 || block_swap_out > 0 {
                    solo_swap_out.saturating_sub(block_swap_out)
                } else {
                    let solo_gas = sr.gas_used as i128;
                    let block_gas = ex.receipt.gas_used as i128;
                    (block_gas - solo_gas).abs() * (ex.effective_gas_price as i128)
                };
                tx_ordering_costs[idx] = cost;
                ordering_cost_total = ordering_cost_total.saturating_add(cost);
            }
        }
    }

    let findings = classify_block(
        uuid::Uuid::nil(),
        &ctx.block,
        &txs,
        &logs,
        &registry,
        ctx.rules.eth_transfer_logs,
        &HashSet::new(),
        None,
    );
    let extracted_value: u128 = findings
        .iter()
        .filter_map(|f| f.profit_numeraire_wei.filter(|&v| v > 0).map(|v| v as u128))
        .sum();

    // Inclusion delays (slots)
    let mut delays: Vec<f64> = built
        .executed
        .iter()
        .filter_map(|e| {
            e.median_seen_ms
                .map(|m| ((ctx.slot_start_ms - m).max(0) as f64) / 12_000.0)
        })
        .collect();
    delays.sort_by(|a, b| a.total_cmp(b));
    let p50_delay = delays.get(delays.len() / 2).copied().unwrap_or(0.0);
    let p95_delay = if delays.is_empty() {
        0.0
    } else {
        delays[((delays.len() - 1) * 95) / 100]
    };

    // Normalized Kendall distance between sighting order and block order
    let seen_order: Vec<i64> = built
        .executed
        .iter()
        .filter_map(|e| e.median_seen_ms)
        .collect();
    let receive_order_violations = if seen_order.len() < 2 {
        0.0
    } else {
        let mut inv = 0u64;
        let m = seen_order.len();
        for i in 0..m {
            for j in (i + 1)..m {
                if seen_order[i] > seen_order[j] {
                    inv += 1;
                }
            }
        }
        (inv as f64) / ((m * (m - 1) / 2) as f64)
    };

    let included: HashSet<B256> = built.executed.iter().map(|e| e.tx.tx_hash).collect();
    let pending: Vec<PendingTxCandidate> = pool
        .public_txs
        .iter()
        .map(|c| PendingTxCandidate {
            tx_hash: c.tx.tx_hash,
            sender: c.tx.sender,
            recipient: c.tx.recipient,
            nonce: c.tx.nonce,
            max_fee: c.tx.max_fee,
            gas_limit: c.tx.gas_limit,
            value: c.tx.value,
            sightings: c.sightings.clone(),
        })
        .collect();
    let mut sim_block = ctx.block.clone();
    sim_block.gas_used = built.gas_used;
    let (omissions, _) = detect_omissions(
        &sim_block,
        &included,
        &pending,
        &HashMap::new(),
        &HashMap::new(),
        &pool.filter_addresses,
        2,
        4000,
    );

    let fullness = if ctx.block.gas_limit > 0 {
        (built.gas_used as f64) / (ctx.block.gas_limit as f64)
    } else {
        0.0
    };

    SlotSimMetrics {
        slot: ctx.slot,
        block_number: ctx.block.block_number,
        policy_id: built.policy_id.clone(),
        builder_revenue_wei: Tagged::new(builder_revenue, Evidence::Derived, "sim_exec"),
        proposer_payment_wei: Tagged::new(proposer_payment, Evidence::Inferred, "pass_through"),
        user_cost_wei: Tagged::new(
            gas_cost_total.saturating_add(ordering_cost_total.max(0) as u128),
            Evidence::Derived,
            "sim_exec",
        ),
        ordering_cost_wei: Tagged::new(ordering_cost_total, Evidence::Derived, "solo_vs_block"),
        extracted_value_wei: Tagged::new(extracted_value, Evidence::Inferred, "classifier"),
        p50_delay_slots: Tagged::new(p50_delay, Evidence::Attributed, "mempool_sightings"),
        p95_delay_slots: Tagged::new(p95_delay, Evidence::Attributed, "mempool_sightings"),
        receive_order_violations: Tagged::new(
            receive_order_violations,
            Evidence::Derived,
            "kendall_distance",
        ),
        omission_events: Tagged::new(omissions, Evidence::Derived, "omission_rule"),
        gas_fullness: Tagged::new(fullness, Evidence::Derived, "sim_exec"),
        rejected_count: Tagged::new(built.rejected_count, Evidence::Derived, "sim_exec"),
        tx_ordering_costs_wei: tx_ordering_costs,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeltaSummary {
    pub policy_id: String,
    pub metric: String,
    pub mean_delta: f64,
    pub median_delta: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
    pub raw_p_value: f64,
    pub holm_adjusted_p: f64,
}

type PolicyDayDeltas = (String, String, Vec<(u64, f64)>);

/// Day-block bootstrap (2,000 resamples) + Holm-Bonferroni correction over paired slot deltas (PRD §9).
pub fn paired_bootstrap_holm(
    deltas_by_policy: &[PolicyDayDeltas],
    resamples: usize,
    seed: u64,
) -> Vec<PairedDeltaSummary> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut summaries = Vec::with_capacity(deltas_by_policy.len());

    for (policy_id, metric, pairs) in deltas_by_policy {
        if pairs.is_empty() {
            summaries.push(PairedDeltaSummary {
                policy_id: policy_id.clone(),
                metric: metric.clone(),
                mean_delta: 0.0,
                median_delta: 0.0,
                ci95_low: 0.0,
                ci95_high: 0.0,
                raw_p_value: 1.0,
                holm_adjusted_p: 1.0,
            });
            continue;
        }
        let mut vals: Vec<f64> = pairs.iter().map(|x| x.1).collect();
        let mean_delta = vals.iter().sum::<f64>() / (vals.len() as f64);
        vals.sort_by(|a, b| a.total_cmp(b));
        let median_delta = vals[vals.len() / 2];

        let mut by_day: BTreeMap<u64, Vec<f64>> = BTreeMap::new();
        for &(day, d) in pairs {
            by_day.entry(day).or_default().push(d);
        }
        let day_blocks: Vec<Vec<f64>> = by_day.into_values().collect();
        let k = day_blocks.len();

        let mut boot_means = Vec::with_capacity(resamples.max(1));
        for _ in 0..resamples.max(1) {
            let mut sum = 0.0;
            let mut cnt = 0usize;
            for _ in 0..k {
                let pick = rand::Rng::random_range(&mut rng, 0..k);
                for &v in &day_blocks[pick] {
                    sum += v;
                    cnt += 1;
                }
            }
            boot_means.push(if cnt > 0 { sum / (cnt as f64) } else { 0.0 });
        }
        boot_means.sort_by(|a, b| a.total_cmp(b));
        let lo = boot_means[(boot_means.len() * 25) / 1000];
        let hi = boot_means[((boot_means.len() * 975) / 1000).min(boot_means.len() - 1)];
        let neg = boot_means.iter().filter(|&&m| m <= 0.0).count() as f64;
        let pos = boot_means.iter().filter(|&&m| m >= 0.0).count() as f64;
        let p_two = (2.0 * (neg.min(pos) / (boot_means.len() as f64))).clamp(0.0, 1.0);

        summaries.push(PairedDeltaSummary {
            policy_id: policy_id.clone(),
            metric: metric.clone(),
            mean_delta,
            median_delta,
            ci95_low: lo,
            ci95_high: hi,
            raw_p_value: p_two,
            holm_adjusted_p: p_two,
        });
    }

    // Holm-Bonferroni correction when comparing > 3 policies (PRD §9)
    let m = summaries.len();
    if m > 3 {
        let mut idx: Vec<usize> = (0..m).collect();
        idx.sort_by(|&a, &b| {
            summaries[a]
                .raw_p_value
                .total_cmp(&summaries[b].raw_p_value)
        });
        let mut running_max = 0.0f64;
        for (rank, &i) in idx.iter().enumerate() {
            let mult = (m - rank) as f64;
            let adj = (summaries[i].raw_p_value * mult).min(1.0);
            running_max = running_max.max(adj);
            summaries[i].holm_adjusted_p = running_max;
        }
    }

    summaries
}
