use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;
use uuid::Uuid;
use vantage_decode::{PoolTrustRegistry, SemanticEvent, decode_semantic_logs};
use vantage_engine::{BlockEnv, Engine, ExecOpts, InMemoryStateView, TxEnv};
use vantage_types::{
    BlockRecord, ConfidenceTier, Evidence, LogRecord, MevClass, MevFinding, TxRecord,
};

pub const CLASSIFIER_RULE_VERSION: &str = "vantage-mev-1.0.0";

#[derive(Debug, Error)]
pub enum ClassifyError {
    #[error("replay verification error: {0}")]
    Replay(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

type PreAcctSnap = (Address, u64, U256, Vec<u8>, BTreeMap<B256, B256>);

/// Proof-carrying finding bundle verifiable independently via `finding verify` (PRD §14, §20).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingProofBundle {
    pub finding: MevFinding,
    pub block_env: SerializedBlockEnv,
    pub txs: Vec<SerializedTxEnv>,
    pub pre_accounts: Vec<PreAcctSnap>,
    pub expected_victim_tx_index: usize,
    pub min_improvement_wei: i128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedBlockEnv {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub fee_recipient: Address,
    pub base_fee: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedTxEnv {
    pub tx_hash: B256,
    pub tx_type: u8,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub nonce: u64,
    pub value: U256,
    pub gas_limit: u64,
    pub max_fee: u128,
    pub max_priority_fee: u128,
    pub data: Vec<u8>,
}

/// Runs all PRD §7 MEV detectors on a single block (with optional counterfactual replay proof for T1).
#[allow(clippy::too_many_arguments)]
pub fn classify_block(
    run_id: Uuid,
    block: &BlockRecord,
    txs: &[TxRecord],
    logs: &[LogRecord],
    registry: &PoolTrustRegistry,
    eth_transfer_logs_active: bool,
    fee_on_transfer_tokens: &HashSet<Address>,
    replayer: Option<(&dyn Engine, &BlockEnv, &InMemoryStateView)>,
) -> Vec<MevFinding> {
    let mut logs_by_tx: BTreeMap<u32, Vec<LogRecord>> = BTreeMap::new();
    for l in logs {
        logs_by_tx.entry(l.tx_index).or_default().push(l.clone());
    }

    type ParsedTxEvents = (
        u32,
        Address,
        Vec<SemanticEvent>,
        BTreeMap<(Address, Address), i128>,
    );
    let mut parsed_swaps: Vec<ParsedTxEvents> = Vec::new();
    for tx in txs {
        let tx_logs = logs_by_tx
            .get(&tx.tx_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (evs, deltas) = decode_semantic_logs(tx_logs, registry, eth_transfer_logs_active);
        parsed_swaps.push((tx.tx_index, tx.sender, evs, deltas));
    }

    let mut findings = Vec::new();
    let mut actor_map: HashMap<Address, u64> = HashMap::new();
    let mut actor_id_of = |addr: Address| -> u64 {
        let next = (actor_map.len() as u64) + 1;
        *actor_map.entry(addr).or_insert(next)
    };

    let check_unreliable = |tx_logs: &[LogRecord]| -> bool {
        tx_logs
            .iter()
            .any(|l| fee_on_transfer_tokens.contains(&l.address))
    };

    // 1. Atomic Arbitrage & Backrun Arbitrage & Liquidation & JIT & Failed Attempt
    for (idx, (tx_idx, sender, evs, deltas)) in parsed_swaps.iter().enumerate() {
        let tx = &txs[idx];
        let tx_logs = logs_by_tx.get(tx_idx).map(Vec::as_slice).unwrap_or(&[]);
        let unreliable = check_unreliable(tx_logs);

        if tx.status == 0 && tx.input_size >= 4 && tx.priority_fee_per_gas > 0 {
            // Failed bot attempt
            findings.push(make_finding(
                run_id,
                block.block_number,
                MevClass::FailedAttempt,
                ConfidenceTier::T4,
                0.55,
                vec![(block.block_number, *tx_idx)],
                vec![actor_id_of(*sender)],
                None,
                None,
                false,
                unreliable,
                serde_json::json!({"selector": format!("{:#x}", tx.selector), "gas_used": tx.gas_used}),
            ));
            continue;
        }

        // Liquidation detection (PRD §7)
        for ev in evs {
            if let SemanticEvent::Liquidation {
                protocol,
                collateral,
                debt,
                ..
            } = ev
            {
                findings.push(make_finding(
                    run_id,
                    block.block_number,
                    MevClass::Liquidation,
                    ConfidenceTier::T2,
                    0.91,
                    vec![(block.block_number, *tx_idx)],
                    vec![actor_id_of(*sender)],
                    None,
                    None,
                    false,
                    unreliable,
                    serde_json::json!({"protocol": protocol, "collateral": format!("{collateral:#x}"), "debt": format!("{debt:#x}")}),
                ));
            }
        }

        // Atomic arbitrage: >= 2 swaps on distinct pools & net positive token gain for beneficiary
        let swap_pools: Vec<Address> = evs
            .iter()
            .filter_map(|e| match e {
                SemanticEvent::DexSwap { pool, .. } => Some(*pool),
                _ => None,
            })
            .collect();
        let distinct_pools: HashSet<Address> = swap_pools.iter().copied().collect();
        if distinct_pools.len() >= 2 {
            let max_gain = deltas
                .iter()
                .filter(|((acct, _), _)| *acct == *sender || Some(*acct) == tx.recipient)
                .map(|(_, &d)| d)
                .max()
                .unwrap_or(0);
            let gas_cost = (tx.gas_used as i128).saturating_mul(tx.effective_gas_price as i128);
            if max_gain > gas_cost {
                // Check if directly follows another tx touching one of the same pools -> Backrun
                let is_backrun = idx > 0
                    && parsed_swaps[idx - 1].2.iter().any(|prev_ev| match prev_ev {
                        SemanticEvent::DexSwap { pool, .. } => distinct_pools.contains(pool),
                        _ => false,
                    });
                let class = if is_backrun {
                    MevClass::Backrun
                } else {
                    MevClass::Arb
                };
                let (mut tier, mut prob, mut replay_proof) = if is_backrun {
                    (ConfidenceTier::T2, 0.88f32, false)
                } else {
                    (ConfidenceTier::T2, 0.86f32, false)
                };
                if let Some((engine, env, base_state)) = replayer {
                    let prefix_with: Vec<TxEnv> =
                        txs[..=idx].iter().map(tx_record_to_env).collect();
                    let mut st_with = base_state.clone();
                    if let Ok(res_with) =
                        engine.execute_block(env, &prefix_with, &mut st_with, &ExecOpts::default())
                        && let Some(r_with) = res_with.receipts.get(idx)
                        && r_with.status == 1
                    {
                        let (rep_evs, rep_deltas) =
                            decode_semantic_logs(&r_with.logs, registry, eth_transfer_logs_active);
                        let rep_pools: HashSet<Address> = rep_evs
                            .iter()
                            .filter_map(|e| match e {
                                SemanticEvent::DexSwap { pool, .. } => Some(*pool),
                                _ => None,
                            })
                            .collect();
                        let rep_gain = rep_deltas
                            .iter()
                            .filter(|((acct, _), _)| {
                                *acct == *sender || Some(*acct) == tx.recipient
                            })
                            .map(|(_, &d)| d)
                            .max()
                            .unwrap_or(0);
                        let rep_gas_cost = (r_with.gas_used as i128)
                            .saturating_mul(tx.effective_gas_price as i128);
                        if rep_pools.len() >= 2 && rep_gain > rep_gas_cost {
                            let confirmed = if is_backrun {
                                let trig_sender = txs[idx - 1].sender;
                                let mut no_trigger = prefix_with;
                                no_trigger.remove(idx - 1);
                                for t in no_trigger.iter_mut().skip(idx - 1) {
                                    if t.sender == trig_sender && t.nonce > 0 {
                                        t.nonce -= 1;
                                    }
                                }
                                let mut st_wo = base_state.clone();
                                let out_with = extract_swap_output_wei(
                                    &r_with.logs,
                                    Some(*sender),
                                    registry,
                                    eth_transfer_logs_active,
                                );
                                match engine.execute_block(
                                    env,
                                    &no_trigger,
                                    &mut st_wo,
                                    &ExecOpts::default(),
                                ) {
                                    Ok(res_wo) => match res_wo.receipts.get(idx - 1) {
                                        Some(r_wo) if r_wo.status == 1 => {
                                            let out_wo = extract_swap_output_wei(
                                                &r_wo.logs,
                                                Some(*sender),
                                                registry,
                                                eth_transfer_logs_active,
                                            );
                                            out_with > out_wo
                                        }
                                        _ => true,
                                    },
                                    Err(_) => false,
                                }
                            } else {
                                true
                            };
                            if confirmed {
                                tier = ConfidenceTier::T1;
                                prob = if is_backrun { 0.96 } else { 0.95 };
                                replay_proof = true;
                            }
                        }
                    }
                }
                findings.push(make_finding(
                    run_id,
                    block.block_number,
                    class,
                    tier,
                    prob,
                    vec![(block.block_number, *tx_idx)],
                    vec![actor_id_of(*sender)],
                    Some(max_gain - gas_cost),
                    None,
                    replay_proof,
                    unreliable,
                    serde_json::json!({"pools": distinct_pools.len(), "max_gain_wei": max_gain.to_string(), "gas_cost_wei": gas_cost.to_string()}),
                ));
            }
        }
    }

    // 2. Sandwich & Wide Sandwich detection: F < V < B, same pool, F & B same actor, F dir == V dir, B dir != V dir
    let mut used_in_sandwich: HashSet<u32> = HashSet::new();
    for f_i in 0..parsed_swaps.len() {
        let (f_idx, f_sender, f_evs, _) = &parsed_swaps[f_i];
        let Some((f_pool, f_dir)) = first_swap_dir(f_evs) else {
            continue;
        };
        for b_i in (f_i + 2)..parsed_swaps.len() {
            let (b_idx, b_sender, b_evs, _) = &parsed_swaps[b_i];
            if f_sender != b_sender {
                continue;
            }
            let Some((b_pool, b_dir)) = first_swap_dir(b_evs) else {
                continue;
            };
            if b_pool != f_pool || b_dir == f_dir {
                continue;
            }
            // Find victim V between F and B in same pool and same direction as F
            for v_i in (f_i + 1)..b_i {
                let (v_idx, v_sender, v_evs, _) = &parsed_swaps[v_i];
                if v_sender == f_sender || used_in_sandwich.contains(v_idx) {
                    continue;
                }
                let Some((v_pool, v_dir)) = first_swap_dir(v_evs) else {
                    continue;
                };
                if v_pool != f_pool || v_dir != f_dir {
                    continue;
                }

                let is_tight = b_i == f_i + 2;
                let (mut tier, mut replay_proof, mut prob) = if is_tight {
                    (ConfidenceTier::T2, false, 0.89f32)
                } else {
                    (ConfidenceTier::T3, false, 0.72f32)
                };

                // Counterfactual replay proof for T1: verify removing front-runner increases victim output (PRD §7)
                let mut victim_loss = None;
                if let Some((engine, env, base_state)) = replayer {
                    let prefix_with: Vec<TxEnv> =
                        txs[..=v_i].iter().map(tx_record_to_env).collect();
                    let mut st_with = base_state.clone();
                    let mut st_without = base_state.clone();
                    let mut no_front = prefix_with.clone();
                    no_front.remove(f_i);
                    for t in no_front.iter_mut().skip(f_i) {
                        if t.sender == *f_sender && t.nonce > 0 {
                            t.nonce -= 1;
                        }
                    }
                    let v_wo_i = if v_i > f_i { v_i - 1 } else { v_i };
                    if let (Ok(res_with), Ok(res_wo)) = (
                        engine.execute_block(env, &prefix_with, &mut st_with, &ExecOpts::default()),
                        engine.execute_block(env, &no_front, &mut st_without, &ExecOpts::default()),
                    ) && let Some(loss) = measure_victim_improvement(
                        &res_with,
                        v_i,
                        &res_wo,
                        v_wo_i,
                        Some(*v_sender),
                        registry,
                        eth_transfer_logs_active,
                    ) {
                        victim_loss = Some(loss);
                        if loss > 0 {
                            tier = ConfidenceTier::T1;
                            replay_proof = true;
                            prob = 0.97;
                        }
                    }
                }

                let f_cost = (txs[f_i].gas_used as i128) * (txs[f_i].effective_gas_price as i128);
                let b_cost = (txs[b_i].gas_used as i128) * (txs[b_i].effective_gas_price as i128);
                let attacker_gain =
                    net_pool_profit(&parsed_swaps[f_i].3, &parsed_swaps[b_i].3, *f_sender)
                        - f_cost
                        - b_cost;

                if attacker_gain > 0 || replay_proof {
                    used_in_sandwich.insert(*v_idx);
                    findings.push(make_finding(
                        run_id,
                        block.block_number,
                        if is_tight {
                            MevClass::Sandwich
                        } else {
                            MevClass::SandwichWide
                        },
                        tier,
                        prob,
                        vec![
                            (block.block_number, *f_idx),
                            (block.block_number, *v_idx),
                            (block.block_number, *b_idx),
                        ],
                        vec![actor_id_of(*f_sender)],
                        Some(attacker_gain.max(0)),
                        victim_loss,
                        replay_proof,
                        false,
                        serde_json::json!({
                            "pool": format!("{f_pool:#x}"),
                            "tight": is_tight,
                            "f_idx": f_idx,
                            "v_idx": v_idx,
                            "b_idx": b_idx,
                        }),
                    ));
                    break;
                }
            }
        }
    }

    // 3. JIT Liquidity: actor adds liquidity before swap(s) and removes after in same pool, same block
    for f_i in 0..parsed_swaps.len() {
        let (f_idx, f_sender, f_evs, _) = &parsed_swaps[f_i];
        let add_pool = f_evs.iter().find_map(|e| match e {
            SemanticEvent::LiquidityDelta {
                pool, is_add: true, ..
            } => Some(*pool),
            _ => None,
        });
        let Some(pool) = add_pool else { continue };
        for b_i in (f_i + 2)..parsed_swaps.len() {
            let (b_idx, b_sender, b_evs, _) = &parsed_swaps[b_i];
            if b_sender != f_sender {
                continue;
            }
            let removes = b_evs.iter().any(|e| {
                matches!(
                    e,
                    SemanticEvent::LiquidityDelta {
                        pool: p,
                        is_add: false,
                        ..
                    } if *p == pool
                )
            });
            if !removes {
                continue;
            }
            let has_inner_swap = ((f_i + 1)..b_i).any(|m| {
                parsed_swaps[m]
                    .2
                    .iter()
                    .any(|e| matches!(e, SemanticEvent::DexSwap { pool: p, .. } if *p == pool))
            });
            if has_inner_swap {
                findings.push(make_finding(
                    run_id,
                    block.block_number,
                    MevClass::Jit,
                    ConfidenceTier::T2,
                    0.87,
                    vec![(block.block_number, *f_idx), (block.block_number, *b_idx)],
                    vec![actor_id_of(*f_sender)],
                    None,
                    None,
                    false,
                    false,
                    serde_json::json!({"pool": format!("{pool:#x}")}),
                ));
                break;
            }
        }
    }

    // 4. One-legged MEV (failed/unpaired second leg next to an executed swap on the same pool)
    let matched_txs: HashSet<u32> = findings
        .iter()
        .flat_map(|f| f.tx_keys.iter().map(|(_, ti)| *ti))
        .collect();
    for (idx, (tx_idx, sender, evs, _)) in parsed_swaps.iter().enumerate() {
        if matched_txs.contains(tx_idx) {
            continue;
        }
        let Some((pool, _)) = first_swap_dir(evs) else {
            continue;
        };
        let has_adjacent_failed_leg = [idx.checked_sub(1), idx.checked_add(1)]
            .into_iter()
            .flatten()
            .filter_map(|nb| txs.get(nb))
            .any(|nb_tx| {
                nb_tx.status == 0
                    && nb_tx.priority_fee_per_gas > 0
                    && (nb_tx.sender == *sender
                        || nb_tx.recipient == Some(pool)
                        || nb_tx.recipient == txs[idx].recipient)
            });
        if has_adjacent_failed_leg {
            findings.push(make_finding(
                run_id,
                block.block_number,
                MevClass::Onelegged,
                ConfidenceTier::T3,
                0.68,
                vec![(block.block_number, *tx_idx)],
                vec![actor_id_of(*sender)],
                None,
                None,
                false,
                check_unreliable(logs_by_tx.get(tx_idx).map(Vec::as_slice).unwrap_or(&[])),
                serde_json::json!({"pool": format!("{pool:#x}"), "reason": "adjacent_reverted_leg"}),
            ));
        }
    }

    findings
}

fn extract_swap_output_wei(
    logs: &[LogRecord],
    victim: Option<Address>,
    registry: &PoolTrustRegistry,
    eth_transfer_logs_active: bool,
) -> i128 {
    let (evs, deltas) = decode_semantic_logs(logs, registry, eth_transfer_logs_active);
    let transfer_out: i128 = if let Some(v) = victim {
        deltas
            .iter()
            .filter(|((acct, _), d)| *acct == v && **d > 0)
            .map(|(_, d)| *d)
            .sum()
    } else {
        0
    };
    if transfer_out > 0 {
        return transfer_out;
    }
    evs.iter()
        .filter_map(|e| match e {
            SemanticEvent::DexSwap {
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
        .sum()
}

#[allow(clippy::too_many_arguments)]
fn measure_victim_improvement(
    res_with: &vantage_engine::ExecResult,
    v_pos_with: usize,
    res_wo: &vantage_engine::ExecResult,
    v_pos_wo: usize,
    victim: Option<Address>,
    registry: &PoolTrustRegistry,
    eth_transfer_logs_active: bool,
) -> Option<i128> {
    let r_with = res_with.receipts.get(v_pos_with)?;
    let r_wo = res_wo.receipts.get(v_pos_wo)?;
    let out_with =
        extract_swap_output_wei(&r_with.logs, victim, registry, eth_transfer_logs_active);
    let out_wo = extract_swap_output_wei(&r_wo.logs, victim, registry, eth_transfer_logs_active);
    if out_with > 0 || out_wo > 0 {
        return Some(out_wo.saturating_sub(out_with));
    }
    if let Some(v) = victim {
        let bal_with = res_with
            .state_diff
            .accounts
            .get(&v)
            .and_then(|a| i128::try_from(a.balance).ok())
            .unwrap_or(0);
        let bal_wo = res_wo
            .state_diff
            .accounts
            .get(&v)
            .and_then(|a| i128::try_from(a.balance).ok())
            .unwrap_or(0);
        return Some(bal_wo.saturating_sub(bal_with));
    }
    Some(0)
}

fn first_swap_dir(evs: &[SemanticEvent]) -> Option<(Address, bool)> {
    evs.iter().find_map(|e| match e {
        SemanticEvent::DexSwap {
            pool,
            amount0_delta,
            ..
        } => Some((*pool, *amount0_delta > 0)),
        _ => None,
    })
}

fn net_pool_profit(
    d1: &BTreeMap<(Address, Address), i128>,
    d2: &BTreeMap<(Address, Address), i128>,
    actor: Address,
) -> i128 {
    let mut total = 0i128;
    for ((a, _), v) in d1 {
        if *a == actor {
            total = total.saturating_add(*v);
        }
    }
    for ((a, _), v) in d2 {
        if *a == actor {
            total = total.saturating_add(*v);
        }
    }
    total
}

fn tx_record_to_env(t: &TxRecord) -> TxEnv {
    TxEnv {
        tx_hash: t.tx_hash,
        tx_type: t.tx_type,
        sender: t.sender,
        recipient: t.recipient,
        nonce: t.nonce,
        value: t.value,
        gas_limit: t.gas_limit,
        gas_price: t.gas_price,
        max_fee: t.max_fee,
        max_priority_fee: t.max_priority_fee,
        data: t.input.clone(),
        access_list: t.access_list.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    run_id: Uuid,
    block_number: u64,
    class: MevClass,
    tier: ConfidenceTier,
    probability: f32,
    tx_keys: Vec<(u64, u32)>,
    actor_ids: Vec<u64>,
    profit_numeraire_wei: Option<i128>,
    victim_loss_numeraire_wei: Option<i128>,
    replay_proof: bool,
    valuation_unreliable: bool,
    features: serde_json::Value,
) -> MevFinding {
    let mut evidence = BTreeMap::new();
    evidence.insert("tx_keys".into(), Evidence::Observed);
    evidence.insert("actor_ids".into(), Evidence::Attributed);
    evidence.insert("profit_numeraire_wei".into(), Evidence::Derived);
    evidence.insert("victim_loss_numeraire_wei".into(), Evidence::Derived);
    evidence.insert("class".into(), Evidence::Inferred);
    evidence.insert("tier".into(), Evidence::Inferred);
    evidence.insert("probability".into(), Evidence::Inferred);

    MevFinding {
        finding_id: Uuid::now_v7(),
        run_id,
        rule_version: CLASSIFIER_RULE_VERSION.to_string(),
        class,
        tier,
        probability,
        block_number,
        tx_keys,
        actor_ids,
        profit_numeraire_wei,
        victim_loss_numeraire_wei,
        replay_proof,
        valuation_unreliable,
        features,
        evidence,
    }
}

/// Verifies a proof-carrying finding bundle via real EVM counterfactual execution (PRD §14, §20).
pub fn verify_finding_bundle(
    bundle: &FindingProofBundle,
    engine: &dyn Engine,
) -> Result<bool, ClassifyError> {
    let env = BlockEnv {
        chain_id: bundle.block_env.chain_id,
        number: bundle.block_env.number,
        timestamp: bundle.block_env.timestamp,
        gas_limit: bundle.block_env.gas_limit,
        fee_recipient: bundle.block_env.fee_recipient,
        prev_randao: B256::ZERO,
        base_fee: bundle.block_env.base_fee,
        blob_base_fee: 1,
        slot_number: None,
        rules: vantage_types::ForkRules::osaka_default(),
    };
    let mut state = InMemoryStateView::default();
    for (addr, nonce, bal, code, storage) in &bundle.pre_accounts {
        state.accounts.insert(
            *addr,
            vantage_engine::AccountStateSnap {
                nonce: *nonce,
                balance: *bal,
                code: alloy_primitives::Bytes::copy_from_slice(code),
                storage: storage.clone(),
            },
        );
    }
    let tx_envs: Vec<TxEnv> = bundle
        .txs
        .iter()
        .map(|t| TxEnv {
            tx_hash: t.tx_hash,
            tx_type: t.tx_type,
            sender: t.sender,
            recipient: t.recipient,
            nonce: t.nonce,
            value: t.value,
            gas_limit: t.gas_limit,
            gas_price: t.max_fee,
            max_fee: t.max_fee,
            max_priority_fee: t.max_priority_fee,
            data: alloy_primitives::Bytes::copy_from_slice(&t.data),
            access_list: Vec::new(),
        })
        .collect();

    let v_pos = bundle
        .expected_victim_tx_index
        .min(tx_envs.len().saturating_sub(1));
    let f_pos = bundle
        .finding
        .tx_keys
        .first()
        .map(|(_, ti)| *ti as usize)
        .filter(|&p| p < tx_envs.len() && p != v_pos)
        .unwrap_or(0);
    let prefix_with = tx_envs[..=v_pos.max(f_pos)].to_vec();
    let v_wo_pos = if v_pos > f_pos { v_pos - 1 } else { v_pos };
    let victim_addr = prefix_with.get(v_pos).map(|t| t.sender);
    let front_sender = prefix_with.get(f_pos).map(|t| t.sender);

    let mut s1 = state.clone();
    let r_full = engine
        .execute_block(&env, &prefix_with, &mut s1, &ExecOpts::default())
        .map_err(|e| ClassifyError::Replay(e.to_string()))?;

    let mut wo_front = prefix_with;
    if f_pos < wo_front.len() {
        wo_front.remove(f_pos);
        if let Some(fs) = front_sender {
            for t in wo_front.iter_mut().skip(f_pos) {
                if t.sender == fs && t.nonce > 0 {
                    t.nonce -= 1;
                }
            }
        }
    }
    let mut s2 = state;
    let r_wo = engine
        .execute_block(&env, &wo_front, &mut s2, &ExecOpts::default())
        .map_err(|e| ClassifyError::Replay(e.to_string()))?;

    let Some(improvement) = measure_victim_improvement(
        &r_full,
        v_pos,
        &r_wo,
        v_wo_pos,
        victim_addr,
        &PoolTrustRegistry::with_defaults(),
        false,
    ) else {
        return Ok(false);
    };

    Ok(!r_full.receipts.is_empty()
        && r_wo.receipts.len() + 1 == r_full.receipts.len()
        && improvement >= bundle.min_improvement_wei)
}

/// Isotonic calibration (Pool Adjacent Violators Algorithm) + Brier score + Wilson CI (PRD §7, §20).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub brier_score: f64,
    pub ece: f64,
    pub precision: f64,
    pub wilson_lower_95: f64,
    pub wilson_upper_95: f64,
    pub calibrated_points: Vec<(f64, f64)>,
}

pub fn wilson_interval_95(successes: usize, total: usize) -> (f64, f64, f64) {
    if total == 0 {
        return (0.0, 0.0, 0.0);
    }
    let z = 1.959_963_984_540_054;
    let n = total as f64;
    let p = (successes as f64) / n;
    let denom = 1.0 + z * z / n;
    let center = (p + z * z / (2.0 * n)) / denom;
    let half = (z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt()) / denom;
    (p, (center - half).max(0.0), (center + half).min(1.0))
}

/// Fits monotone isotonic probabilities via PAVA and returns Brier score + ECE.
pub fn calibrate_isotonic(scores_and_labels: &[(f64, bool)]) -> CalibrationReport {
    if scores_and_labels.is_empty() {
        return CalibrationReport {
            brier_score: 0.0,
            ece: 0.0,
            precision: 0.0,
            wilson_lower_95: 0.0,
            wilson_upper_95: 0.0,
            calibrated_points: Vec::new(),
        };
    }

    let mut pairs = scores_and_labels.to_vec();
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));

    // Pool Adjacent Violators Algorithm (PAVA)
    let mut blocks: Vec<(f64, usize, f64)> = pairs
        .iter()
        .map(|&(s, y)| (if y { 1.0 } else { 0.0 }, 1usize, s))
        .collect();
    let mut i = 0;
    while i + 1 < blocks.len() {
        if blocks[i].0 > blocks[i + 1].0 {
            let w1 = blocks[i].1 as f64;
            let w2 = blocks[i + 1].1 as f64;
            let merged_val = (blocks[i].0 * w1 + blocks[i + 1].0 * w2) / (w1 + w2);
            blocks[i].0 = merged_val;
            blocks[i].1 += blocks[i + 1].1;
            blocks.remove(i + 1);
            i = i.saturating_sub(1);
        } else {
            i += 1;
        }
    }

    let mut cal_preds = Vec::with_capacity(pairs.len());
    for (val, count, _) in &blocks {
        for _ in 0..*count {
            cal_preds.push(*val);
        }
    }

    let brier = pairs
        .iter()
        .zip(cal_preds.iter())
        .map(|((_, y), &p)| {
            let yt = if *y { 1.0 } else { 0.0 };
            (p - yt) * (p - yt)
        })
        .sum::<f64>()
        / (pairs.len() as f64);

    let ece = pairs
        .iter()
        .zip(cal_preds.iter())
        .map(|((_, y), &p)| (p - if *y { 1.0 } else { 0.0 }).abs())
        .sum::<f64>()
        / (pairs.len() as f64);

    let pos = pairs.iter().filter(|x| x.1).count();
    let (prec, lo, hi) = wilson_interval_95(pos, pairs.len());

    let calibrated_points = blocks.into_iter().map(|(v, _, s)| (s, v)).collect();
    CalibrationReport {
        brier_score: brier,
        ece,
        precision: prec,
        wilson_lower_95: lo,
        wilson_upper_95: hi,
        calibrated_points,
    }
}

/// Computes Cohen's kappa for two audit reviewers' binary/class labels (PRD §7, AC09).
pub fn cohens_kappa(a: &[bool], b: &[bool]) -> f64 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 1.0;
    }
    let mut agree = 0usize;
    let mut a_yes = 0usize;
    let mut b_yes = 0usize;
    for i in 0..n {
        if a[i] == b[i] {
            agree += 1;
        }
        if a[i] {
            a_yes += 1;
        }
        if b[i] {
            b_yes += 1;
        }
    }
    let po = (agree as f64) / (n as f64);
    let pa = (a_yes as f64) / (n as f64);
    let pb = (b_yes as f64) / (n as f64);
    let pe = pa * pb + (1.0 - pa) * (1.0 - pb);
    if (1.0 - pe).abs() < 1e-12 {
        1.0
    } else {
        (po - pe) / (1.0 - pe)
    }
}

/// Lincoln-Petersen capture-recapture bound `N_hat = n1 * n2 / m` (PRD §7).
pub fn capture_recapture_estimate(n1: usize, n2: usize, overlap: usize) -> f64 {
    if overlap == 0 {
        return (n1 + n2) as f64;
    }
    ((n1 * n2) as f64) / (overlap as f64)
}

/// Stratified audit CSV export/import (PRD §14).
pub fn export_audit_csv(findings: &[MevFinding], max_rows: usize) -> String {
    let mut out = String::from(
        "finding_id,block_number,class,tier,probability,replay_proof,reviewer1_label,reviewer2_label\n",
    );
    for f in findings.iter().take(max_rows) {
        out.push_str(&format!(
            "{},{},{:?},{:?},{:.4},{},,\n",
            f.finding_id, f.block_number, f.class, f.tier, f.probability, f.replay_proof
        ));
    }
    out
}
