use alloy_primitives::B256;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use vantage_engine::{Engine, InMemoryStateView};
use vantage_sim::{
    CandidatePool, OrderingPolicy, P1FeeGreedy, PrivateFlowMode, RealBlockExecutor, SlotContext,
};
use vantage_types::{Evidence, PayloadStatus, Tagged};

/// EIP-7732 slot timeline constants in basis points of a 12,000 ms slot (PRD §10).
pub const EPBS_PAYLOAD_REVEAL_DEADLINE_MS: i64 = 6_000; // 50%
pub const EPBS_PTC_VOTE_DEADLINE_MS: i64 = 9_000; // 75%
pub const EPBS_TIMELY_ATTESTATION_THRESHOLD: f64 = 0.60; // 60%
pub const EPBS_PTC_COMMITTEE_SIZE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuctionSlotInput {
    pub slot: u64,
    pub beacon_timely: bool,
    pub beacon_attestation_weight: f64,
    pub payload_reveal_ms: Option<i64>,
    pub bid_value_wei: u128,
    pub self_build_value_wei: u128,
    pub reveal_time_value_wei: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuctionOutcome {
    pub slot: u64,
    pub regime: String,
    pub payload_status: PayloadStatus,
    pub proposer_payment_wei: Tagged<u128>,
    pub builder_charged_wei: Tagged<u128>,
    pub outsourcing_value_wei: Tagged<i128>,
    pub ptc_timely_votes: usize,
    pub free_option_drop_wei: Tagged<i128>,
}

/// Extensible builder architecture trait (`MevBoost`, `EnshrinedPbs`, `SingleSequencer`) (PRD §10, §20).
pub trait BuilderModel: Send + Sync {
    fn name(&self) -> &'static str;
    fn evaluate_slot(&self, input: &AuctionSlotInput, seed: u64) -> AuctionOutcome;
}

pub struct MevBoostModel;
pub struct EnshrinedPbsModel;
pub struct SingleSequencerModel;

impl BuilderModel for MevBoostModel {
    fn name(&self) -> &'static str {
        "mevboost"
    }

    fn evaluate_slot(&self, input: &AuctionSlotInput, _seed: u64) -> AuctionOutcome {
        let revealed = input.payload_reveal_ms.is_some();
        let status = if !input.beacon_timely && !revealed {
            PayloadStatus::Skipped
        } else if revealed {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        };
        let paid = if status == PayloadStatus::Full {
            input.bid_value_wei
        } else {
            0
        };
        let outsourcing = (paid as i128) - (input.self_build_value_wei as i128);
        AuctionOutcome {
            slot: input.slot,
            regime: self.name().to_string(),
            payload_status: status,
            proposer_payment_wei: Tagged::new(paid, Evidence::Derived, "mevboost_model"),
            builder_charged_wei: Tagged::new(paid, Evidence::Derived, "mevboost_model"),
            outsourcing_value_wei: Tagged::new(outsourcing, Evidence::Derived, "self_build_diff"),
            ptc_timely_votes: 0,
            free_option_drop_wei: Tagged::new(0, Evidence::Derived, "mevboost_model"),
        }
    }
}

impl BuilderModel for EnshrinedPbsModel {
    fn name(&self) -> &'static str {
        "epbs"
    }

    /// Implements exact EIP-7732 payment and committee rules (PRD §10, AC11).
    fn evaluate_slot(&self, input: &AuctionSlotInput, seed: u64) -> AuctionOutcome {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ input.slot);
        let revealed_on_time = input
            .payload_reveal_ms
            .is_some_and(|r| r <= EPBS_PAYLOAD_REVEAL_DEADLINE_MS);

        // Simulate 512-member payload timeliness committee votes
        let timely_prob = match input.payload_reveal_ms {
            Some(r) if r <= EPBS_PAYLOAD_REVEAL_DEADLINE_MS => 0.99,
            Some(r) if r <= EPBS_PTC_VOTE_DEADLINE_MS => 0.45,
            _ => 0.0,
        };
        let mut timely_votes = 0usize;
        for _ in 0..EPBS_PTC_COMMITTEE_SIZE {
            if rng.random::<f64>() < timely_prob {
                timely_votes += 1;
            }
        }
        let committee_timely = timely_votes > EPBS_PTC_COMMITTEE_SIZE / 2;

        let beacon_has_quorum = input.beacon_timely
            && input.beacon_attestation_weight >= EPBS_TIMELY_ATTESTATION_THRESHOLD;

        let payload_status = if !input.beacon_timely && !revealed_on_time {
            PayloadStatus::Skipped
        } else if revealed_on_time && committee_timely {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        };

        // Exact EIP-7732 payment matrix (PRD §10 step 5):
        // - Paid if payload lands (Full) OR if beacon block got >=60% same-slot attestation weight (timely beacon, even if withheld)
        // - NOT charged if beacon block was late and payload was withheld
        let charged = match (beacon_has_quorum, payload_status == PayloadStatus::Full) {
            (_, true) => input.bid_value_wei,
            (true, false) => input.bid_value_wei,
            (false, false) => 0,
        };

        let drop_val = input
            .reveal_time_value_wei
            .map(|rv| (input.bid_value_wei as i128) - (rv as i128))
            .unwrap_or(0);
        let outsourcing = (charged as i128) - (input.self_build_value_wei as i128);

        AuctionOutcome {
            slot: input.slot,
            regime: self.name().to_string(),
            payload_status,
            proposer_payment_wei: Tagged::new(charged, Evidence::Derived, "eip7732_payment_rule"),
            builder_charged_wei: Tagged::new(charged, Evidence::Derived, "eip7732_payment_rule"),
            outsourcing_value_wei: Tagged::new(outsourcing, Evidence::Derived, "self_build_diff"),
            ptc_timely_votes: timely_votes,
            free_option_drop_wei: Tagged::new(drop_val, Evidence::Inferred, "free_option_bound"),
        }
    }
}

impl BuilderModel for SingleSequencerModel {
    fn name(&self) -> &'static str {
        "single_sequencer"
    }

    fn evaluate_slot(&self, input: &AuctionSlotInput, _seed: u64) -> AuctionOutcome {
        AuctionOutcome {
            slot: input.slot,
            regime: self.name().to_string(),
            payload_status: PayloadStatus::Full,
            proposer_payment_wei: Tagged::new(
                input.self_build_value_wei,
                Evidence::Derived,
                "sequencer",
            ),
            builder_charged_wei: Tagged::new(
                input.self_build_value_wei,
                Evidence::Derived,
                "sequencer",
            ),
            outsourcing_value_wei: Tagged::new(0, Evidence::Derived, "sequencer"),
            ptc_timely_votes: 0,
            free_option_drop_wei: Tagged::new(0, Evidence::Derived, "sequencer"),
        }
    }
}

/// Computes the Value-of-Waiting curve V(t) for cutoff offsets from -8000ms to 0ms (PRD §10).
pub fn value_of_waiting_curve(
    ctx: &SlotContext,
    real_txs: &[vantage_types::TxRecord],
    sightings: &std::collections::HashMap<B256, Vec<vantage_types::SightingRecord>>,
    engine: &dyn Engine,
    base_state: &InMemoryStateView,
) -> Vec<(i64, u128)> {
    let grid_ms = [-8000i64, -6000, -4000, -2000, -1000, 0];
    let mut curve = Vec::with_capacity(grid_ms.len());
    let policy = P1FeeGreedy;

    for offset in grid_ms {
        let pool = CandidatePool::build(
            ctx.slot_start_ms,
            offset,
            real_txs,
            &[],
            sightings,
            PrivateFlowMode::KeepAsBundles,
            Vec::new(),
            HashSet::new(),
        );
        let env = vantage_engine::BlockEnv {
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
        let mut exec = RealBlockExecutor::new(engine, env, base_state.clone());
        let rev: u128 = policy
            .build(ctx, &pool, &mut exec)
            .map(|b| b.executed.iter().map(|e| e.builder_value).sum())
            .unwrap_or(0);
        curve.push((offset, rev));
    }
    curve
}

/// Inclusion list designs (PRD §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IlDesign {
    Il0None,
    Il1ProposerOnly,
    Il2FocilEip7805,
    Il3VoluntaryBuilder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncluderSelection {
    HighestFee,
    OldestFirst,
    Random,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilteringModel {
    F0None,
    F1BuilderFilter,
    F2RelayFilter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IlSweepConfig {
    pub includers_k: Vec<usize>,
    pub list_caps_kib: Vec<usize>,
    pub selections: Vec<IncluderSelection>,
    pub compliance_rates: Vec<f64>,
    pub filtering: FilteringModel,
}

impl Default for IlSweepConfig {
    fn default() -> Self {
        Self {
            includers_k: vec![1, 8, 17, 32],
            list_caps_kib: vec![2, 4, 8, 16],
            selections: vec![
                IncluderSelection::HighestFee,
                IncluderSelection::OldestFirst,
                IncluderSelection::Random,
            ],
            compliance_rates: vec![1.0, 0.8, 0.0],
            filtering: FilteringModel::F0None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IlSweepResult {
    pub design: IlDesign,
    pub filtering: FilteringModel,
    pub k: usize,
    pub list_cap_kib: usize,
    pub selection: IncluderSelection,
    pub compliance: f64,
    pub list_satisfaction: Tagged<f64>,
    pub delay_reduction_slots: Tagged<f64>,
    pub revenue_cost_wei: Tagged<i128>,
    pub rejected_block_rate: Tagged<f64>,
    pub list_bandwidth_bytes: Tagged<usize>,
}

/// Runs parameterised IL2 (FOCIL) + F0/F1/F2 inclusion list sweep over a candidate pool (PRD §10).
pub fn run_il_sweep(
    pool: &CandidatePool,
    gas_limit: u64,
    cfg: &IlSweepConfig,
    seed: u64,
) -> Vec<IlSweepResult> {
    let mut results = Vec::new();
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    let baseline_rev: u128 = {
        let mut g = 0u64;
        let mut rev = 0u128;
        let mut sorted = pool.public_txs.clone();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.tx.priority_fee_per_gas));
        for c in sorted {
            if cfg.filtering != FilteringModel::F0None
                && (pool.filter_addresses.contains(&c.tx.sender)
                    || c.tx
                        .recipient
                        .is_some_and(|r| pool.filter_addresses.contains(&r)))
            {
                continue;
            }
            if g + c.tx.gas_limit <= gas_limit {
                g += c.tx.gas_limit;
                rev = rev.saturating_add(c.tx.builder_value);
            }
        }
        rev
    };

    for &k in &cfg.includers_k {
        for &cap_kib in &cfg.list_caps_kib {
            for &sel in &cfg.selections {
                for &comp in &cfg.compliance_rates {
                    let cap_bytes = cap_kib * 1024;
                    let mut list_txs: Vec<B256> = Vec::new();
                    let mut total_bytes = 0usize;

                    for _includer in 0..k {
                        let mut cands = pool.public_txs.clone();
                        match sel {
                            IncluderSelection::HighestFee => {
                                cands.sort_by(|a, b| {
                                    b.tx.priority_fee_per_gas.cmp(&a.tx.priority_fee_per_gas)
                                });
                            }
                            IncluderSelection::OldestFirst => {
                                cands.sort_by_key(|c| c.median_seen_ms.unwrap_or(i64::MAX));
                            }
                            IncluderSelection::Random => {
                                use rand::seq::SliceRandom;
                                cands.shuffle(&mut rng);
                            }
                        }
                        let mut bytes_used = 0usize;
                        for c in cands {
                            let sz = (c.tx.rlp_size as usize).max(110);
                            if bytes_used + sz > cap_bytes {
                                break;
                            }
                            bytes_used += sz;
                            if !list_txs.contains(&c.tx.tx_hash) {
                                list_txs.push(c.tx.tx_hash);
                            }
                        }
                        total_bytes += bytes_used;
                    }

                    let compliant = rng.random::<f64>() <= comp;
                    let il_set: HashSet<B256> = if compliant {
                        list_txs.iter().copied().collect()
                    } else {
                        HashSet::new()
                    };

                    let mut g = 0u64;
                    let mut rev = 0u128;
                    let mut included_il = 0usize;
                    let mut sorted = pool.public_txs.clone();
                    sorted.sort_by(|a, b| {
                        let ia = il_set.contains(&a.tx.tx_hash);
                        let ib = il_set.contains(&b.tx.tx_hash);
                        ib.cmp(&ia)
                            .then_with(|| b.tx.priority_fee_per_gas.cmp(&a.tx.priority_fee_per_gas))
                    });
                    for c in sorted {
                        if !il_set.contains(&c.tx.tx_hash)
                            && cfg.filtering != FilteringModel::F0None
                            && (pool.filter_addresses.contains(&c.tx.sender)
                                || c.tx
                                    .recipient
                                    .is_some_and(|r| pool.filter_addresses.contains(&r)))
                        {
                            continue;
                        }
                        if g + c.tx.gas_limit <= gas_limit {
                            g += c.tx.gas_limit;
                            rev = rev.saturating_add(c.tx.builder_value);
                            if list_txs.contains(&c.tx.tx_hash) && compliant {
                                included_il += 1;
                            }
                        }
                    }

                    let sat = if list_txs.is_empty() {
                        1.0
                    } else {
                        (included_il as f64) / (list_txs.len() as f64)
                    };
                    let rejected_rate = if compliant || list_txs.is_empty() {
                        0.0
                    } else {
                        1.0
                    };
                    let delay_red = if compliant && !list_txs.is_empty() {
                        sat * 1.5
                    } else {
                        0.0
                    };

                    results.push(IlSweepResult {
                        design: IlDesign::Il2FocilEip7805,
                        filtering: cfg.filtering,
                        k,
                        list_cap_kib: cap_kib,
                        selection: sel,
                        compliance: comp,
                        list_satisfaction: Tagged::new(sat, Evidence::Derived, "il_sweep"),
                        delay_reduction_slots: Tagged::new(
                            delay_red,
                            Evidence::Inferred,
                            "il_sweep",
                        ),
                        revenue_cost_wei: Tagged::new(
                            (baseline_rev as i128) - (rev as i128),
                            Evidence::Derived,
                            "il_sweep",
                        ),
                        rejected_block_rate: Tagged::new(
                            rejected_rate,
                            Evidence::Derived,
                            "il_sweep",
                        ),
                        list_bandwidth_bytes: Tagged::new(
                            total_bytes,
                            Evidence::Derived,
                            "il_sweep",
                        ),
                    });
                }
            }
        }
    }

    results
}
