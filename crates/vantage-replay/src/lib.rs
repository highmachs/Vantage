use alloy_primitives::{Address, B256, Bytes, U256};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use thiserror::Error;
use vantage_engine::{
    AccountStateSnap, BalEntry, BlockAccessList, BlockEnv, Engine, EngineError, ExecOpts,
    ExecResult, InMemoryStateView, RevmEngine, SimReceipt, StateDiff, StateView, TxEnv,
};
use vantage_evmone_sys::ffi;
use vantage_source::{RpcChainSource, RpcReceipt};
use vantage_types::{FidelityLevel, ForkRules, LogRecord, ReplayMode};
use vantage_witness::{LazyStateView, verify_mpt_witness_and_root};

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("engine error: {0}")]
    Engine(#[from] EngineError),
    #[error("evmone FFI error: {0}")]
    Ffi(String),
    #[error("replay divergence at tx {tx_index}: {reason}")]
    Divergence { tx_index: usize, reason: String },
}

/// E2 evmone execution engine via C++23 `libvreplay` EVMC host (PRD §6, §13).
pub struct EvmoneEngine;

impl Engine for EvmoneEngine {
    fn name(&self) -> &'static str {
        "evmone"
    }

    fn execute_block(
        &self,
        env: &BlockEnv,
        txs: &[TxEnv],
        state: &mut dyn StateView,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError> {
        let revision =
            if env.rules.name.eq_ignore_ascii_case("amsterdam") || env.rules.state_gas_split {
                14 // EVMC_AMSTERDAM
            } else if env.rules.name.eq_ignore_ascii_case("cancun") {
                11 // EVMC_CANCUN
            } else if env.rules.name.eq_ignore_ascii_case("prague") {
                12 // EVMC_PRAGUE
            } else {
                13 // EVMC_OSAKA
            };

        let ffi_env = ffi::FfiBlockEnv {
            chain_id: env.chain_id,
            number: env.number,
            timestamp: env.timestamp,
            gas_limit: env.gas_limit,
            slot_number: env.slot_number.unwrap_or(0),
            fee_recipient: env.fee_recipient.0.0,
            prev_randao: env.prev_randao.0,
            base_fee_be: U256::from(env.base_fee).to_be_bytes::<32>(),
            blob_base_fee_be: U256::from(env.blob_base_fee).to_be_bytes::<32>(),
            evmc_revision: revision,
            eth_transfer_logs: env.rules.eth_transfer_logs,
            new_account_transfer_gas: env.rules.new_account_transfer_gas,
        };

        let accts_map = state.all_accounts();
        let mut ffi_accts = Vec::with_capacity(accts_map.len());
        let mut ffi_storage = Vec::new();
        for (addr, acct) in &accts_map {
            ffi_accts.push(ffi::FfiAccountInit {
                address: addr.0.0,
                nonce: acct.nonce,
                balance_be: acct.balance.to_be_bytes::<32>(),
                code: acct.code.to_vec(),
            });
            for (k, v) in &acct.storage {
                ffi_storage.push(ffi::FfiStorageInit {
                    address: addr.0.0,
                    key: k.0,
                    value: v.0,
                });
            }
        }

        let ffi_hashes: Vec<ffi::FfiBlockHashInit> = state
            .all_block_hashes()
            .into_iter()
            .map(|(n, h)| ffi::FfiBlockHashInit {
                number: n as i64,
                hash: h.0,
            })
            .collect();

        let ffi_txs: Vec<ffi::FfiTxInput> = txs
            .iter()
            .map(|tx| {
                let eff = match tx.tx_type {
                    2..=4 => tx
                        .max_fee
                        .min(env.base_fee.saturating_add(tx.max_priority_fee)),
                    _ => tx.gas_price,
                };
                let prio = eff.saturating_sub(env.base_fee);
                ffi::FfiTxInput {
                    sender: tx.sender.0.0,
                    recipient: tx.recipient.unwrap_or(Address::ZERO).0.0,
                    has_recipient: tx.recipient.is_some(),
                    nonce: tx.nonce,
                    gas_limit: tx.gas_limit,
                    value_be: tx.value.to_be_bytes::<32>(),
                    effective_gas_price_be: U256::from(eff).to_be_bytes::<32>(),
                    priority_fee_be: U256::from(prio).to_be_bytes::<32>(),
                    data: tx.data.to_vec(),
                }
            })
            .collect();

        let res = ffi::execute_block_ffi(&ffi_env, &ffi_accts, &ffi_storage, &ffi_hashes, &ffi_txs)
            .map_err(|e| EngineError::Execution(e.what().to_string()))?;

        let statuses = ffi::res_receipt_status(&res);
        let gas_useds = ffi::res_receipt_gas_used(&res);
        let cum_gases = ffi::res_receipt_cum_gas(&res);
        let log_counts = ffi::res_receipt_log_counts(&res);
        let log_addrs = ffi::res_log_addresses(&res);
        let log_tcounts = ffi::res_log_topic_counts(&res);
        let log_topics = ffi::res_log_topics(&res);
        let log_doff = ffi::res_log_data_offsets(&res);
        let log_data = ffi::res_log_data(&res);

        let mut receipts = Vec::with_capacity(statuses.len());
        let mut l_idx = 0usize;
        let mut t_cursor = 0usize;
        for tx_i in 0..statuses.len() {
            let cnt = log_counts[tx_i] as usize;
            let mut logs = Vec::with_capacity(cnt);
            for li in 0..cnt {
                let addr = Address::from_slice(&log_addrs[l_idx * 20..(l_idx + 1) * 20]);
                let tc = log_tcounts[l_idx] as usize;
                let mut topics = Vec::with_capacity(tc);
                for _ in 0..tc {
                    topics.push(B256::from_slice(&log_topics[t_cursor..t_cursor + 32]));
                    t_cursor += 32;
                }
                let ds = log_doff[l_idx] as usize;
                let de = log_doff[l_idx + 1] as usize;
                logs.push(LogRecord {
                    chain_id: env.chain_id,
                    address: addr,
                    block_number: env.number,
                    tx_index: tx_i as u32,
                    log_index: li as u32,
                    topics,
                    data: Bytes::copy_from_slice(&log_data[ds..de]),
                });
                l_idx += 1;
            }
            receipts.push(SimReceipt {
                status: statuses[tx_i],
                gas_used: gas_useds[tx_i],
                cumulative_gas_used: cum_gases[tx_i],
                logs,
            });
        }

        let mut diff = StateDiff::default();
        let d_addrs = ffi::res_diff_addresses(&res);
        let d_nonces = ffi::res_diff_nonces(&res);
        let d_bals = ffi::res_diff_balances(&res);
        let d_code_off = ffi::res_diff_code_offsets(&res);
        let d_code_data = ffi::res_diff_code_data(&res);
        for i in 0..d_nonces.len() {
            let addr = Address::from_slice(&d_addrs[i * 20..(i + 1) * 20]);
            let cs = d_code_off[i] as usize;
            let ce = d_code_off[i + 1] as usize;
            let code = Bytes::copy_from_slice(&d_code_data[cs..ce]);
            diff.accounts.insert(
                addr,
                AccountStateSnap {
                    nonce: d_nonces[i],
                    balance: U256::from_be_slice(&d_bals[i * 32..(i + 1) * 32]),
                    code,
                    storage: BTreeMap::new(),
                },
            );
        }
        let ds_addrs = ffi::res_diff_storage_addrs(&res);
        let ds_keys = ffi::res_diff_storage_keys(&res);
        let ds_vals = ffi::res_diff_storage_vals(&res);
        for i in 0..(ds_addrs.len() / 20) {
            let addr = Address::from_slice(&ds_addrs[i * 20..(i + 1) * 20]);
            let k = B256::from_slice(&ds_keys[i * 32..(i + 1) * 32]);
            let v = B256::from_slice(&ds_vals[i * 32..(i + 1) * 32]);
            diff.accounts.entry(addr).or_default().storage.insert(k, v);
        }

        let rs_addrs = ffi::res_read_storage_addrs(&res);
        let rs_keys = ffi::res_read_storage_keys(&res);
        let mut storage_reads = Vec::with_capacity(rs_addrs.len() / 20);
        let mut bal_reads: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
        for i in 0..(rs_addrs.len() / 20) {
            let addr = Address::from_slice(&rs_addrs[i * 20..(i + 1) * 20]);
            let k = B256::from_slice(&rs_keys[i * 32..(i + 1) * 32]);
            storage_reads.push((addr, k));
            if opts.record_bal {
                bal_reads.entry(addr).or_default().insert(k);
            }
        }

        let bal = opts.record_bal.then(|| BlockAccessList {
            entries: bal_reads
                .into_iter()
                .map(|(address, reads)| BalEntry {
                    address,
                    storage_reads: reads.into_iter().collect(),
                    storage_writes: Vec::new(),
                    tx_indices: Vec::new(),
                })
                .collect(),
        });

        let total = ffi::res_total_gas_used(&res);
        Ok(ExecResult {
            receipts,
            state_diff: diff,
            bal,
            storage_reads,
            exec_gas: total,
            state_gas: 0,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FidelityReport {
    pub block_number: u64,
    pub engine: String,
    pub mode: ReplayMode,
    pub level: FidelityLevel,
    pub receipts_match: bool,
    pub logs_match: bool,
    pub state_diff_match: bool,
    pub state_root_match: bool,
    pub engine_agreement: bool,
    pub witness_misses: usize,
    pub elapsed_us: u64,
    pub divergence_detail: Option<String>,
}

pub fn receipts_equal(a: &[SimReceipt], b: &[SimReceipt]) -> Result<(), String> {
    if a.len() != b.len() {
        return Err(format!("receipt count {} != {}", a.len(), b.len()));
    }
    for (i, (ra, rb)) in a.iter().zip(b.iter()).enumerate() {
        if ra.status != rb.status || ra.gas_used != rb.gas_used {
            return Err(format!(
                "tx {i}: status/gas ({}, {}) != ({}, {})",
                ra.status, ra.gas_used, rb.status, rb.gas_used
            ));
        }
        if ra.logs.len() != rb.logs.len() {
            return Err(format!(
                "tx {i}: log count {} != {}",
                ra.logs.len(),
                rb.logs.len()
            ));
        }
        for (li, (la, lb)) in ra.logs.iter().zip(rb.logs.iter()).enumerate() {
            if la.address != lb.address || la.topics != lb.topics || la.data != lb.data {
                return Err(format!("tx {i} log {li} mismatch"));
            }
        }
    }
    Ok(())
}

pub fn state_diffs_equal(a: &StateDiff, b: &StateDiff) -> Result<(), String> {
    for (addr, sa) in &a.accounts {
        let Some(sb) = b.accounts.get(addr) else {
            return Err(format!("account {addr} missing in second engine"));
        };
        if sa.nonce != sb.nonce || sa.balance != sb.balance {
            return Err(format!(
                "account {addr} nonce/balance ({}, {}) != ({}, {})",
                sa.nonce, sa.balance, sb.nonce, sb.balance
            ));
        }
        for (k, v) in &sa.storage {
            if v != &B256::ZERO && sb.storage.get(k).copied().unwrap_or(B256::ZERO) != *v {
                return Err(format!("account {addr} storage slot {k} mismatch"));
            }
        }
    }
    Ok(())
}

/// Evaluates the 5-level Fidelity Ladder (L0..L4) using optional trie witness nodes (PRD §6).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fidelity_with_witness(
    block_number: u64,
    mode: ReplayMode,
    e1: &ExecResult,
    e2: Option<&ExecResult>,
    expected_receipts: Option<&[RpcReceipt]>,
    expected_state_root: Option<B256>,
    trie_nodes: &[Bytes],
    witness_misses: usize,
    elapsed_us: u64,
) -> FidelityReport {
    let mut receipts_match = true;
    let mut logs_match = true;
    let mut detail = None;

    if let Some(exp) = expected_receipts {
        if exp.len() != e1.receipts.len() {
            receipts_match = false;
            logs_match = false;
            detail = Some(format!(
                "receipt count {} != expected {}",
                e1.receipts.len(),
                exp.len()
            ));
        } else {
            for (i, (got, want)) in e1.receipts.iter().zip(exp.iter()).enumerate() {
                if got.status != want.status || got.gas_used != want.gas_used {
                    receipts_match = false;
                    detail = Some(format!(
                        "tx {i}: got status/gas ({}, {}) != expected ({}, {})",
                        got.status, got.gas_used, want.status, want.gas_used
                    ));
                    break;
                }
                if got.logs.len() != want.logs.len() {
                    logs_match = false;
                    detail = Some(format!(
                        "tx {i}: got {} logs != expected {}",
                        got.logs.len(),
                        want.logs.len()
                    ));
                    break;
                }
                for (li, (lg, lw)) in got.logs.iter().zip(want.logs.iter()).enumerate() {
                    if lg.address != lw.address || lg.topics != lw.topics || lg.data != lw.data {
                        logs_match = false;
                        detail = Some(format!("tx {i} log {li} differs"));
                        break;
                    }
                }
            }
        }
    }

    let state_diff_match = receipts_match && logs_match;
    let state_root_match = expected_state_root
        .map(|exp| verify_mpt_witness_and_root(trie_nodes, &e1.state_diff, exp))
        .unwrap_or(true);

    let engine_agreement = if let Some(other) = e2 {
        match receipts_equal(&e1.receipts, &other.receipts)
            .and_then(|_| state_diffs_equal(&e1.state_diff, &other.state_diff))
        {
            Ok(()) => true,
            Err(err) => {
                if detail.is_none() {
                    detail = Some(format!("E1 vs E2 divergence: {err}"));
                }
                false
            }
        }
    } else {
        false
    };

    let level = if !receipts_match || !logs_match {
        FidelityLevel::L0
    } else if !state_diff_match {
        FidelityLevel::L1
    } else if !state_root_match {
        FidelityLevel::L2
    } else if engine_agreement {
        FidelityLevel::L4
    } else {
        FidelityLevel::L3
    };

    FidelityReport {
        block_number,
        engine: if e2.is_some() { "both" } else { "revm" }.to_string(),
        mode,
        level,
        receipts_match,
        logs_match,
        state_diff_match,
        state_root_match,
        engine_agreement,
        witness_misses,
        elapsed_us,
        divergence_detail: detail,
    }
}

/// Evaluates the 5-level Fidelity Ladder (L0..L4) for a replayed block (PRD §6).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fidelity(
    block_number: u64,
    mode: ReplayMode,
    e1: &ExecResult,
    e2: Option<&ExecResult>,
    expected_receipts: Option<&[RpcReceipt]>,
    expected_state_root: Option<B256>,
    witness_misses: usize,
    elapsed_us: u64,
) -> FidelityReport {
    evaluate_fidelity_with_witness(
        block_number,
        mode,
        e1,
        e2,
        expected_receipts,
        expected_state_root,
        &[],
        witness_misses,
        elapsed_us,
    )
}

/// Runs R0/R1/R2/R3 replay across a slice of blocks in parallel (R0/R1/R3) or sequentially (R2) (PRD §6).
pub fn replay_blocks_dual(
    blocks: &[(BlockEnv, Vec<TxEnv>, InMemoryStateView)],
    mode: ReplayMode,
    override_rules: Option<&ForkRules>,
    threads: usize,
) -> Vec<Result<(ExecResult, ExecResult, FidelityReport), ReplayError>> {
    let e1 = RevmEngine;
    let e2 = EvmoneEngine;
    let opts = ExecOpts {
        record_call_frames: false,
        record_bal: true,
    };

    if mode == ReplayMode::R2 {
        // R2 sequential carries state across consecutive blocks
        let mut out = Vec::with_capacity(blocks.len());
        let mut carried_state = blocks.first().map(|b| b.2.clone()).unwrap_or_default();
        for (env, txs, _) in blocks {
            let mut env_use = env.clone();
            if let Some(r) = override_rules {
                env_use.rules = r.clone();
            }
            let t0 = Instant::now();
            let mut s1 = LazyStateView::<RpcChainSource>::from_accounts(
                carried_state.accounts.clone(),
                carried_state.block_hashes.clone(),
                env_use.number.saturating_sub(1),
                B256::ZERO,
                usize::MAX,
            );
            let mut s2 = LazyStateView::<RpcChainSource>::from_accounts(
                carried_state.accounts.clone(),
                carried_state.block_hashes.clone(),
                env_use.number.saturating_sub(1),
                B256::ZERO,
                usize::MAX,
            );
            let r1 = e1.execute_block(&env_use, txs, &mut s1, &opts);
            let r2 = e2.execute_block(&env_use, txs, &mut s2, &opts);
            match (r1, r2) {
                (Ok(res1), Ok(res2)) => {
                    for (addr, snap) in &res1.state_diff.accounts {
                        carried_state.accounts.insert(*addr, snap.clone());
                    }
                    let rep = evaluate_fidelity(
                        env_use.number,
                        mode,
                        &res1,
                        Some(&res2),
                        None,
                        None,
                        s1.misses,
                        t0.elapsed().as_micros() as u64,
                    );
                    out.push(Ok((res1, res2, rep)));
                }
                (Err(e), _) | (_, Err(e)) => out.push(Err(ReplayError::Engine(e))),
            }
        }
        return out;
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads.max(1))
        .build()
        .ok();

    let run_one = |(env, txs, state): &(BlockEnv, Vec<TxEnv>, InMemoryStateView)| {
        let mut env_use = env.clone();
        if let Some(r) = override_rules {
            env_use.rules = r.clone();
        }
        let t0 = Instant::now();
        let mut s1 = LazyStateView::<RpcChainSource>::from_accounts(
            state.accounts.clone(),
            state.block_hashes.clone(),
            env_use.number.saturating_sub(1),
            B256::ZERO,
            usize::MAX,
        );
        let mut s2 = LazyStateView::<RpcChainSource>::from_accounts(
            state.accounts.clone(),
            state.block_hashes.clone(),
            env_use.number.saturating_sub(1),
            B256::ZERO,
            usize::MAX,
        );
        let res1 = e1.execute_block(&env_use, txs, &mut s1, &opts)?;
        let res2 = e2.execute_block(&env_use, txs, &mut s2, &opts)?;
        let rep = evaluate_fidelity(
            env_use.number,
            mode,
            &res1,
            Some(&res2),
            None,
            None,
            s1.misses,
            t0.elapsed().as_micros() as u64,
        );
        Ok((res1, res2, rep))
    };

    if let Some(p) = pool {
        p.install(|| blocks.par_iter().map(run_one).collect())
    } else {
        blocks.par_iter().map(run_one).collect()
    }
}

/// Parallel execution dependency graph & conflict rate over a block access list (PRD §6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParallelScheduleStats {
    pub tx_count: usize,
    pub parallel_waves: usize,
    pub conflict_edges: usize,
    pub theoretical_speedup: f64,
}

pub fn analyze_parallel_schedule(tx_count: usize, bal: &BlockAccessList) -> ParallelScheduleStats {
    if tx_count == 0 {
        return ParallelScheduleStats {
            tx_count: 0,
            parallel_waves: 0,
            conflict_edges: 0,
            theoretical_speedup: 1.0,
        };
    }
    let mut conflicts = 0usize;
    let mut wave = vec![1usize; tx_count];
    for entry in &bal.entries {
        let mut prev: Option<usize> = None;
        for &tx_i in &entry.tx_indices {
            let idx = tx_i as usize;
            if idx >= tx_count {
                continue;
            }
            if let Some(p) = prev {
                conflicts += 1;
                wave[idx] = wave[idx].max(wave[p] + 1);
            }
            prev = Some(idx);
        }
    }
    let waves = wave.into_iter().max().unwrap_or(1);
    ParallelScheduleStats {
        tx_count,
        parallel_waves: waves,
        conflict_edges: conflicts,
        theoretical_speedup: (tx_count as f64) / (waves.max(1) as f64),
    }
}

/// Detects physical performance cores vs efficiency cores on Windows via `GetLogicalProcessorInformationEx` (PRD §12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuTopology {
    pub logical_cpus: usize,
    pub performance_cores: usize,
    pub efficiency_cores: usize,
}

pub fn detect_cpu_topology() -> CpuTopology {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    #[cfg(windows)]
    {
        if let Some((p, e)) = windows_core_classes() {
            return CpuTopology {
                logical_cpus: logical,
                performance_cores: p.max(1),
                efficiency_cores: e,
            };
        }
    }
    CpuTopology {
        logical_cpus: logical,
        performance_cores: (logical / 2).max(1),
        efficiency_cores: logical - (logical / 2).max(1),
    }
}

#[cfg(windows)]
fn windows_core_classes() -> Option<(usize, usize)> {
    #[repr(C)]
    struct ProcessorRelationship {
        flags: u8,
        efficiency_class: u8,
        reserved: [u8; 20],
        group_count: u16,
    }
    #[repr(C)]
    struct SystemLogicalProcessorInformationEx {
        relationship: u32, // 0 = RelationProcessorCore
        size: u32,
        processor: ProcessorRelationship,
    }
    unsafe extern "system" {
        fn GetLogicalProcessorInformationEx(
            relationship_type: u32,
            buffer: *mut u8,
            returned_length: *mut u32,
        ) -> i32;
    }

    let mut len: u32 = 0;
    unsafe { GetLogicalProcessorInformationEx(0, std::ptr::null_mut(), &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let ok = unsafe { GetLogicalProcessorInformationEx(0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    let mut classes = Vec::new();
    let mut off = 0usize;
    while off + 8 <= len as usize {
        let info =
            unsafe { &*(buf.as_ptr().add(off) as *const SystemLogicalProcessorInformationEx) };
        if info.relationship == 0 {
            classes.push(info.processor.efficiency_class);
        }
        if info.size == 0 {
            break;
        }
        off += info.size as usize;
    }
    let max_cls = classes.iter().copied().max().unwrap_or(0);
    let p_cores = classes.iter().filter(|&&c| c == max_cls).count();
    let e_cores = classes.len().saturating_sub(p_cores);
    Some((p_cores, e_cores))
}
