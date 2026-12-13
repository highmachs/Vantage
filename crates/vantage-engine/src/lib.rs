use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use revm::context::{BlockEnv as RevmBlockEnv, ContextTr, TxEnv as RevmTxEnv};
use revm::context_interface::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::hardfork::SpecId;
use revm::state::{AccountInfo, Bytecode};
use revm::{Context, Database, DatabaseRef, ExecuteCommitEvm, MainBuilder, MainContext};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use vantage_types::{ETH_TRANSFER_LOG_EMITTER, ForkRules, LogRecord};

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("execution error: {0}")]
    Execution(String),
    #[error("timeout exceeded ({0}s)")]
    Timeout(u64),
    #[error("state miss budget exceeded ({0})")]
    MissBudget(usize),
}

#[derive(Debug, Clone)]
pub struct BlockEnv {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub fee_recipient: Address,
    pub prev_randao: B256,
    pub base_fee: u128,
    pub blob_base_fee: u128,
    pub slot_number: Option<u64>,
    pub rules: ForkRules,
}

#[derive(Debug, Clone)]
pub struct TxEnv {
    pub tx_hash: B256,
    pub tx_type: u8,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub nonce: u64,
    pub value: U256,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub max_fee: u128,
    pub max_priority_fee: u128,
    pub data: Bytes,
    pub access_list: Vec<(Address, Vec<B256>)>,
}

#[derive(Debug, Clone, Default)]
pub struct ExecOpts {
    pub record_call_frames: bool,
    pub record_bal: bool,
}

#[derive(Debug, Clone)]
pub struct SimReceipt {
    pub status: u8,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<LogRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct AccountStateSnap {
    pub nonce: u64,
    pub balance: U256,
    pub code: Bytes,
    pub storage: BTreeMap<B256, B256>,
}

#[derive(Debug, Clone, Default)]
pub struct StateDiff {
    pub accounts: BTreeMap<Address, AccountStateSnap>,
}

#[derive(Debug, Clone, Default)]
pub struct BlockAccessList {
    pub entries: Vec<BalEntry>,
}

#[derive(Debug, Clone)]
pub struct BalEntry {
    pub address: Address,
    pub storage_reads: Vec<B256>,
    pub storage_writes: Vec<(B256, B256)>,
    pub tx_indices: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub receipts: Vec<SimReceipt>,
    pub state_diff: StateDiff,
    pub bal: Option<BlockAccessList>,
    pub storage_reads: Vec<(Address, B256)>,
    pub exec_gas: u64,
    pub state_gas: u64,
}

pub trait StateView: Send + Sync {
    fn account(&mut self, addr: Address) -> Option<AccountStateSnap>;
    fn storage(&mut self, addr: Address, slot: B256) -> B256;
    fn block_hash(&mut self, number: u64) -> B256;
    fn miss_count(&self) -> usize;
    fn all_accounts(&self) -> BTreeMap<Address, AccountStateSnap>;
    fn all_block_hashes(&self) -> BTreeMap<u64, B256>;
}

/// In-memory StateView backed by preloaded witness accounts and block hashes.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStateView {
    pub accounts: BTreeMap<Address, AccountStateSnap>,
    pub block_hashes: BTreeMap<u64, B256>,
    pub misses: usize,
}

impl InMemoryStateView {
    /// Applies post-block `StateDiff` and block hash so multi-block replay advances cleanly.
    pub fn apply_state_diff(&mut self, block_number: u64, block_hash: B256, diff: &StateDiff) {
        self.block_hashes.insert(block_number, block_hash);
        for (addr, sa) in &diff.accounts {
            let entry = self.accounts.entry(*addr).or_default();
            entry.nonce = sa.nonce;
            entry.balance = sa.balance;
            if !sa.code.is_empty() {
                entry.code = sa.code.clone();
            }
            for (k, v) in &sa.storage {
                entry.storage.insert(*k, *v);
            }
        }
    }
}

impl StateView for InMemoryStateView {
    fn account(&mut self, addr: Address) -> Option<AccountStateSnap> {
        self.accounts.get(&addr).cloned()
    }

    fn storage(&mut self, addr: Address, slot: B256) -> B256 {
        self.accounts
            .get(&addr)
            .and_then(|a| a.storage.get(&slot).copied())
            .unwrap_or(B256::ZERO)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.block_hashes
            .get(&number)
            .copied()
            .unwrap_or(B256::ZERO)
    }

    fn miss_count(&self) -> usize {
        self.misses
    }

    fn all_accounts(&self) -> BTreeMap<Address, AccountStateSnap> {
        self.accounts.clone()
    }

    fn all_block_hashes(&self) -> BTreeMap<u64, B256> {
        self.block_hashes.clone()
    }
}

/// Core EVM execution engine abstraction implemented by both revm (E1) and evmone (E2) (PRD §6).
pub trait Engine: Send + Sync {
    fn name(&self) -> &'static str;
    fn execute_block(
        &self,
        env: &BlockEnv,
        txs: &[TxEnv],
        state: &mut dyn StateView,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError>;

    /// Executes a single transaction against a lazy StateView without cloning or hashing unrelated accounts.
    fn execute_tx_lazy(
        &self,
        env: &BlockEnv,
        tx: TxEnv,
        state: &mut dyn StateView,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError> {
        self.execute_block(env, &[tx], state, opts)
    }
}

struct LazyStateDb<'a>(RefCell<&'a mut dyn StateView>);

impl DatabaseRef for LazyStateDb<'_> {
    type Error = std::convert::Infallible;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let acct = self.0.borrow_mut().account(address);
        Ok(acct.map(|a| {
            let bytecode = if a.code.is_empty() {
                Bytecode::default()
            } else {
                Bytecode::new_raw(a.code)
            };
            AccountInfo {
                balance: a.balance,
                nonce: a.nonce,
                code_hash: bytecode.hash_slow(),
                code: Some(bytecode),
                account_id: None,
            }
        }))
    }

    fn code_by_hash_ref(&self, _code_hash: B256) -> Result<Bytecode, Self::Error> {
        Ok(Bytecode::default())
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        let key = B256::from(index.to_be_bytes::<32>());
        let val = self.0.borrow_mut().storage(address, key);
        Ok(U256::from_be_bytes(val.0))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        Ok(self.0.borrow_mut().block_hash(number))
    }
}

pub struct RevmEngine;

impl RevmEngine {
    pub fn spec_for_rules(rules: &ForkRules) -> SpecId {
        if rules.name.eq_ignore_ascii_case("amsterdam") || rules.state_gas_split {
            SpecId::AMSTERDAM
        } else if rules.name.eq_ignore_ascii_case("cancun") {
            SpecId::CANCUN
        } else if rules.name.eq_ignore_ascii_case("prague") {
            SpecId::PRAGUE
        } else {
            SpecId::OSAKA
        }
    }

    fn run_with_db<DB: DatabaseRef<Error = std::convert::Infallible>>(
        env: &BlockEnv,
        txs: &[TxEnv],
        db: CacheDB<DB>,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError> {
        let spec = Self::spec_for_rules(&env.rules);
        let block_env = RevmBlockEnv {
            number: U256::from(env.number),
            beneficiary: env.fee_recipient,
            timestamp: U256::from(env.timestamp),
            gas_limit: env.gas_limit,
            basefee: env.base_fee as u64,
            prevrandao: Some(env.prev_randao),
            ..Default::default()
        };

        let mut evm = Context::mainnet()
            .with_db(db)
            .with_block(block_env)
            .modify_cfg_chained(|cfg| {
                cfg.chain_id = env.chain_id;
                cfg.spec = spec;
            })
            .build_mainnet();

        let mut receipts = Vec::with_capacity(txs.len());
        let mut cum_gas = 0u64;
        let mut state_gas_total = 0u64;
        type BalTrack = (BTreeSet<B256>, BTreeMap<B256, B256>, BTreeSet<u32>);
        let mut bal_map: BTreeMap<Address, BalTrack> = BTreeMap::new();
        let mut storage_reads = Vec::new();
        let transfer_sig = keccak256("Transfer(address,address,uint256)");

        for (idx, tx) in txs.iter().enumerate() {
            let rtx = RevmTxEnv {
                tx_type: tx.tx_type,
                caller: tx.sender,
                gas_limit: tx.gas_limit,
                gas_price: tx.max_fee.max(tx.gas_price),
                gas_priority_fee: Some(tx.max_priority_fee),
                kind: match tx.recipient {
                    Some(to) => revm::primitives::TxKind::Call(to),
                    None => revm::primitives::TxKind::Create,
                },
                value: tx.value,
                data: tx.data.clone(),
                nonce: tx.nonce,
                chain_id: Some(env.chain_id),
                ..Default::default()
            };

            let is_new_acct = tx.recipient.is_some_and(|to| {
                evm.db_mut()
                    .basic(to)
                    .ok()
                    .flatten()
                    .is_none_or(|info| info.is_empty())
            });

            let res = evm
                .transact_commit(rtx)
                .map_err(|e| EngineError::Execution(format!("tx {idx} failed: {e:?}")))?;

            let (status, gas_res, raw_logs) = match res {
                ExecutionResult::Success { gas, logs, .. } => (1u8, gas, logs),
                ExecutionResult::Revert { gas, .. } => (0u8, gas, Vec::new()),
                ExecutionResult::Halt { gas, .. } => (0u8, gas, Vec::new()),
            };
            let gas_used = gas_res.tx_gas_used();
            let mut adj_gas = gas_used;
            let mut tx_state_gas = gas_res.block_state_gas_used();
            let mut extra_gas = 0u64;
            if env.rules.state_gas_split && is_new_acct && !tx.value.is_zero() && tx_state_gas == 0
            {
                let extra = env.rules.new_account_transfer_gas.saturating_sub(21_000);
                tx_state_gas = extra;
                if adj_gas == 21_000 {
                    adj_gas = env.rules.new_account_transfer_gas;
                    extra_gas = extra;
                }
            }
            state_gas_total = state_gas_total.saturating_add(tx_state_gas);

            if extra_gas > 0 {
                let eff = match tx.tx_type {
                    2..=4 => tx
                        .max_fee
                        .min(env.base_fee.saturating_add(tx.max_priority_fee)),
                    _ => tx.gas_price,
                };
                let prio = eff.saturating_sub(env.base_fee);
                let extra_cost = U256::from(extra_gas) * U256::from(eff);
                let extra_tip = U256::from(extra_gas) * U256::from(prio);
                if let Some(sa) = evm.db_mut().cache.accounts.get_mut(&tx.sender) {
                    sa.info.balance = sa.info.balance.saturating_sub(extra_cost);
                }
                if let Some(ca) = evm.db_mut().cache.accounts.get_mut(&env.fee_recipient) {
                    ca.info.balance = ca.info.balance.saturating_add(extra_tip);
                }
            }

            cum_gas = cum_gas.saturating_add(adj_gas);

            let mut logs: Vec<LogRecord> = raw_logs
                .into_iter()
                .enumerate()
                .map(|(li, l)| LogRecord {
                    chain_id: env.chain_id,
                    address: l.address,
                    block_number: env.number,
                    tx_index: idx as u32,
                    log_index: li as u32,
                    topics: l.data.topics().to_vec(),
                    data: l.data.data.clone(),
                })
                .collect();

            if env.rules.eth_transfer_logs
                && status == 1
                && !tx.value.is_zero()
                && !logs.iter().any(|l| l.address == ETH_TRANSFER_LOG_EMITTER)
                && let Some(to) = tx.recipient
            {
                let mut t1 = [0u8; 32];
                t1[12..32].copy_from_slice(tx.sender.as_slice());
                let mut t2 = [0u8; 32];
                t2[12..32].copy_from_slice(to.as_slice());
                logs.push(LogRecord {
                    chain_id: env.chain_id,
                    address: ETH_TRANSFER_LOG_EMITTER,
                    block_number: env.number,
                    tx_index: idx as u32,
                    log_index: logs.len() as u32,
                    topics: vec![transfer_sig, B256::from(t1), B256::from(t2)],
                    data: Bytes::from(tx.value.to_be_bytes_vec()),
                });
            }

            if opts.record_bal {
                if let Some(to) = tx.recipient {
                    bal_map.entry(to).or_default().2.insert(idx as u32);
                }
                bal_map.entry(tx.sender).or_default().2.insert(idx as u32);
            }

            receipts.push(SimReceipt {
                status,
                gas_used: adj_gas,
                cumulative_gas_used: cum_gas,
                logs,
            });
        }

        let mut diff = StateDiff::default();
        for (addr, db_acct) in &evm.db_ref().cache.accounts {
            let mut snap = AccountStateSnap {
                nonce: db_acct.info.nonce,
                balance: db_acct.info.balance,
                code: db_acct
                    .info
                    .code
                    .as_ref()
                    .map(|c| c.original_bytes())
                    .unwrap_or_default(),
                storage: BTreeMap::new(),
            };
            for (k, v) in &db_acct.storage {
                let kb = B256::from(k.to_be_bytes::<32>());
                let vb = B256::from(v.to_be_bytes::<32>());
                snap.storage.insert(kb, vb);
                if opts.record_bal {
                    bal_map.entry(*addr).or_default().1.insert(kb, vb);
                }
                storage_reads.push((*addr, kb));
            }
            diff.accounts.insert(*addr, snap);
        }

        let bal = opts.record_bal.then(|| BlockAccessList {
            entries: bal_map
                .into_iter()
                .map(|(address, (reads, writes, txs_set))| BalEntry {
                    address,
                    storage_reads: reads.into_iter().collect(),
                    storage_writes: writes.into_iter().collect(),
                    tx_indices: txs_set.into_iter().collect(),
                })
                .collect(),
        });

        Ok(ExecResult {
            receipts,
            state_diff: diff,
            bal,
            storage_reads,
            exec_gas: cum_gas.saturating_sub(state_gas_total),
            state_gas: state_gas_total,
        })
    }
}

impl Engine for RevmEngine {
    fn name(&self) -> &'static str {
        "revm"
    }

    fn execute_block(
        &self,
        env: &BlockEnv,
        txs: &[TxEnv],
        state: &mut dyn StateView,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError> {
        let mut db = CacheDB::new(EmptyDB::default());
        let pre_accounts = state.all_accounts();
        for (addr, acct) in &pre_accounts {
            let bytecode = if acct.code.is_empty() {
                Bytecode::default()
            } else {
                Bytecode::new_raw(acct.code.clone())
            };
            db.insert_account_info(
                *addr,
                AccountInfo {
                    balance: acct.balance,
                    nonce: acct.nonce,
                    code_hash: bytecode.hash_slow(),
                    code: Some(bytecode),
                    account_id: None,
                },
            );
            for (k, v) in &acct.storage {
                let _ = db.insert_account_storage(
                    *addr,
                    U256::from_be_bytes(k.0),
                    U256::from_be_bytes(v.0),
                );
            }
        }
        for (num, bh) in state.all_block_hashes() {
            db.cache.block_hashes.insert(U256::from(num), bh);
        }
        Self::run_with_db(env, txs, db, opts)
    }

    fn execute_tx_lazy(
        &self,
        env: &BlockEnv,
        tx: TxEnv,
        state: &mut dyn StateView,
        opts: &ExecOpts,
    ) -> Result<ExecResult, EngineError> {
        let db = CacheDB::new(LazyStateDb(RefCell::new(state)));
        Self::run_with_db(env, &[tx], db, opts)
    }
}
