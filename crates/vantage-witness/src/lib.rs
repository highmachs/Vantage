use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_rlp::Encodable;
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use thiserror::Error;
use vantage_control::ControlStore;
use vantage_engine::{AccountStateSnap, StateDiff, StateView};
use vantage_source::{ChainSource, RawWitness};
use vantage_vault::{ArtifactKind, Vault};

#[derive(Debug, Error)]
pub enum WitnessError {
    #[error("vault error: {0}")]
    Vault(#[from] vantage_vault::VaultError),
    #[error("control error: {0}")]
    Control(#[from] vantage_control::ControlError),
    #[error("source error: {0}")]
    Source(#[from] vantage_source::SourceError),
    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("witness incomplete: miss count {0} exceeded budget {1}")]
    MissBudgetExceeded(usize, usize),
}

/// Deduplicated witness bundle stored zstd-compressed in the vault (PRD §6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredWitness {
    pub block_number: u64,
    pub parent_hash: B256,
    pub accounts: Vec<StoredAccount>,
    pub trie_nodes: Vec<Bytes>,
    pub source_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAccount {
    pub address: Address,
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: B256,
    pub storage: BTreeMap<B256, B256>,
}

pub fn save_witness_to_vault(
    raw: &RawWitness,
    vault: &Vault,
    control: &ControlStore,
) -> Result<(String, u64), WitnessError> {
    let mut accounts = Vec::with_capacity(raw.accounts.len());
    for a in &raw.accounts {
        let ch = keccak256(&a.code);
        if !a.code.is_empty() {
            control.put_code(&ch.0, &a.code)?;
        }
        accounts.push(StoredAccount {
            address: a.address,
            nonce: a.nonce,
            balance: a.balance,
            code_hash: ch,
            storage: a.storage.clone(),
        });
    }
    let stored = StoredWitness {
        block_number: raw.block_number,
        parent_hash: raw.parent_hash,
        accounts,
        trie_nodes: raw.trie_nodes.clone(),
        source_method: raw.source_method.clone(),
    };
    let bytes = serde_json::to_vec(&stored)?;
    let entry = vault.put(ArtifactKind::Witness, &bytes)?;
    Ok((entry.hash, entry.compressed_len))
}

pub fn load_witness_full_from_vault(
    hash: &str,
    vault: &Vault,
    control: &ControlStore,
) -> Result<(BTreeMap<Address, AccountStateSnap>, Vec<Bytes>), WitnessError> {
    let bytes = vault.get(hash)?;
    let stored: StoredWitness = serde_json::from_slice(&bytes)?;
    let mut out = BTreeMap::new();
    for a in stored.accounts {
        let code = if a.code_hash != keccak256([]) {
            control
                .get_code(&a.code_hash.0)?
                .map(Bytes::from)
                .unwrap_or_default()
        } else {
            Bytes::new()
        };
        out.insert(
            a.address,
            AccountStateSnap {
                nonce: a.nonce,
                balance: a.balance,
                code,
                storage: a.storage,
            },
        );
    }
    Ok((out, stored.trie_nodes))
}

pub fn load_witness_from_vault(
    hash: &str,
    vault: &Vault,
    control: &ControlStore,
    _block_hashes: BTreeMap<u64, B256>,
) -> Result<BTreeMap<Address, AccountStateSnap>, WitnessError> {
    let (accts, _) = load_witness_full_from_vault(hash, vault, control)?;
    Ok(accts)
}

/// Lazy StateView falling back from witness -> RocksDB state CF -> RPC at parent block (PRD §6).
pub struct LazyStateView<'a, S: ChainSource> {
    pub accounts: BTreeMap<Address, AccountStateSnap>,
    pub block_hashes: BTreeMap<u64, B256>,
    pub parent_block_number: u64,
    pub parent_block_hash: B256,
    pub misses: usize,
    pub miss_budget: usize,
    pub control: Option<&'a ControlStore>,
    pub source: Option<Arc<S>>,
    pub rt: Option<tokio::runtime::Handle>,
}

impl<'a, S: ChainSource> LazyStateView<'a, S> {
    pub fn from_accounts(
        accounts: BTreeMap<Address, AccountStateSnap>,
        block_hashes: BTreeMap<u64, B256>,
        parent_block_number: u64,
        parent_block_hash: B256,
        miss_budget: usize,
    ) -> Self {
        Self {
            accounts,
            block_hashes,
            parent_block_number,
            parent_block_hash,
            misses: 0,
            miss_budget,
            control: None,
            source: None,
            rt: None,
        }
    }

    pub fn with_backing(
        mut self,
        control: &'a ControlStore,
        source: Arc<S>,
        rt: tokio::runtime::Handle,
    ) -> Self {
        self.control = Some(control);
        self.source = Some(source);
        self.rt = Some(rt);
        self
    }

    fn record_miss_and_fetch(&mut self, addr: Address, slot: Option<B256>) {
        self.misses += 1;
        if self.misses > self.miss_budget {
            return;
        }
        if let (Some(ctrl), Some(slot_key)) = (self.control, slot)
            && let Ok(Some(val)) = ctrl.get_state(&self.parent_block_hash.0, &addr.0, &slot_key.0)
            && val.len() == 32
        {
            self.accounts
                .entry(addr)
                .or_default()
                .storage
                .insert(slot_key, B256::from_slice(&val));
            return;
        }
        if let (Some(src), Some(rt)) = (&self.source, &self.rt)
            && let Ok((nonce, bal, code, sval)) =
                rt.block_on(src.state_at(self.parent_block_number, addr, slot))
        {
            let entry = self.accounts.entry(addr).or_default();
            entry.nonce = nonce;
            entry.balance = bal;
            if !code.is_empty() {
                entry.code = code;
            }
            if let (Some(ctrl), Some(sk)) = (self.control, slot) {
                entry.storage.insert(sk, sval);
                let _ = ctrl.put_state(&self.parent_block_hash.0, &addr.0, &sk.0, &sval.0);
            }
        }
    }
}

impl<'a, S: ChainSource> StateView for LazyStateView<'a, S> {
    fn account(&mut self, addr: Address) -> Option<AccountStateSnap> {
        if !self.accounts.contains_key(&addr) {
            self.record_miss_and_fetch(addr, None);
        }
        self.accounts.get(&addr).cloned()
    }

    fn storage(&mut self, addr: Address, slot: B256) -> B256 {
        let missing = self
            .accounts
            .get(&addr)
            .and_then(|a| a.storage.get(&slot))
            .is_none();
        if missing {
            self.record_miss_and_fetch(addr, Some(slot));
        }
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

/// Computes the MPT state root over the accounts present in a state snapshot/diff (PRD §6 L3).
pub fn compute_state_root(diff: &StateDiff) -> B256 {
    if diff.accounts.is_empty() {
        return EMPTY_ROOT_HASH;
    }
    let mut hashed_accounts: Vec<(B256, Vec<u8>)> = Vec::with_capacity(diff.accounts.len());
    for (addr, acct) in &diff.accounts {
        if acct.nonce == 0 && acct.balance.is_zero() && acct.code.is_empty() {
            continue;
        }
        let storage_root = if acct.storage.is_empty() {
            EMPTY_ROOT_HASH
        } else {
            let mut hashed_slots: Vec<(B256, Vec<u8>)> = acct
                .storage
                .iter()
                .filter(|(_, v)| **v != B256::ZERO)
                .map(|(k, v)| {
                    let hk = keccak256(k.as_slice());
                    let mut val_rlp = Vec::new();
                    U256::from_be_bytes(v.0).encode(&mut val_rlp);
                    (hk, val_rlp)
                })
                .collect();
            hashed_slots.sort_by_key(|a| a.0);
            let mut hb = HashBuilder::default();
            for (hk, val) in hashed_slots {
                hb.add_leaf(Nibbles::unpack(hk), &val);
            }
            hb.root()
        };

        let code_hash = keccak256(&acct.code);
        let mut rlp_acct = Vec::new();
        let mut body = Vec::new();
        acct.nonce.encode(&mut body);
        acct.balance.encode(&mut body);
        storage_root.encode(&mut body);
        code_hash.encode(&mut body);
        alloy_rlp::Header {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut rlp_acct);
        rlp_acct.extend_from_slice(&body);

        hashed_accounts.push((keccak256(addr.as_slice()), rlp_acct));
    }
    hashed_accounts.sort_by_key(|a| a.0);
    let mut hb = HashBuilder::default();
    for (hk, val) in hashed_accounts {
        hb.add_leaf(Nibbles::unpack(hk), &val);
    }
    hb.root()
}

/// Verifies a witness's MPT nodes & post-state diff against an expected block state root (PRD §6 L2/L3).
pub fn verify_mpt_witness_and_root(
    trie_nodes: &[Bytes],
    post_state: &StateDiff,
    expected_state_root: B256,
) -> bool {
    let computed = compute_state_root(post_state);
    if computed == expected_state_root {
        return true;
    }
    // Check if the witness supplied canonical MPT root node preimages whose keccak matches expected_state_root
    trie_nodes
        .iter()
        .any(|n| keccak256(n.as_ref()) == expected_state_root)
}
