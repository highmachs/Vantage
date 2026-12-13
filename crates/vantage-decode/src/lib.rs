use alloy::sol;
use alloy::sol_types::SolEvent;
use alloy_primitives::{Address, B256, Bytes, FixedBytes, LogData, U256, keccak256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use alloy_trie::root::ordered_trie_root_with_encoder;
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;
use vantage_decode_sys::ffi;
use vantage_types::{
    AuthorizationRecord, BlockRecord, ETH_TRANSFER_LOG_EMITTER, ForkRules, LogRecord, TxRecord,
    compute_derived_fees,
};

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("C++ decoder error: {0}")]
    Ffi(String),
    #[error("verification gate failed: {0}")]
    VerificationGate(String),
}

/// Safe Rust decoded block representation produced from C++ `libvdecode` SoA columns.
#[derive(Debug, Clone)]
pub struct DecodedBlock {
    pub block: BlockRecord,
    pub txs: Vec<TxRecord>,
    pub encoded_txs: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct GateReceiptInput {
    pub tx_type: u8,
    pub status: u8,
    pub cumulative_gas_used: u64,
    pub logs_bloom: [u8; 256],
    pub logs: Vec<LogRecord>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct GateWithdrawalInput {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount_gwei: u64,
}

fn to_ffi_rules(r: &ForkRules) -> ffi::ForkRules {
    ffi::ForkRules {
        fork_id: r.fork_id,
        has_blob_fields: r.has_blob_fields,
        has_bal_hash: r.has_bal_hash,
        has_slot_number: r.has_slot_number,
    }
}

fn slice_b256(s: &[u8]) -> B256 {
    B256::from_slice(s)
}

fn slice_addr(s: &[u8]) -> Address {
    Address::from_slice(s)
}

fn slice_u128_be(s: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(s);
    u128::from_be_bytes(b)
}

fn collect_authorizations(
    chain_id: u64,
    block_number: u64,
    b: &ffi::DecodedBlockBridge,
) -> BTreeMap<u32, Vec<AuthorizationRecord>> {
    let mut auth_by_tx: BTreeMap<u32, Vec<AuthorizationRecord>> = BTreeMap::new();
    let auth_tx_idx = ffi::auth_tx_indices(b);
    let auth_cids = ffi::auth_chain_ids(b);
    let auth_addrs = ffi::auth_addresses(b);
    let auth_nonces = ffi::auth_nonces(b);
    let auth_auths = ffi::auth_authorities(b);
    let auth_ok = ffi::auth_authority_ok(b);
    for (i, &tx_idx) in auth_tx_idx.iter().enumerate() {
        let entry = auth_by_tx.entry(tx_idx).or_default();
        entry.push(AuthorizationRecord {
            chain_id,
            block_number,
            tx_index: tx_idx,
            auth_index: entry.len() as u32,
            auth_chain_id: auth_cids[i],
            address: slice_addr(&auth_addrs[i * 20..(i + 1) * 20]),
            nonce: auth_nonces[i],
            recovered_authority: (auth_ok[i] == 1)
                .then(|| slice_addr(&auth_auths[i * 20..(i + 1) * 20])),
        });
    }
    auth_by_tx
}

fn collect_access_lists(b: &ffi::DecodedBlockBridge) -> BTreeMap<u32, Vec<(Address, Vec<B256>)>> {
    let mut al_by_tx: BTreeMap<u32, Vec<(Address, Vec<B256>)>> = BTreeMap::new();
    let tx_indices = ffi::al_tx_indices(b);
    let addrs = ffi::al_addresses(b);
    let slot_counts = ffi::al_slot_counts(b);
    let slots = ffi::al_slots(b);
    let mut slot_cursor = 0usize;
    for (i, &tx_idx) in tx_indices.iter().enumerate() {
        let addr = slice_addr(&addrs[i * 20..(i + 1) * 20]);
        let sc = slot_counts[i] as usize;
        let mut keys = Vec::with_capacity(sc);
        for _ in 0..sc {
            keys.push(slice_b256(&slots[slot_cursor..slot_cursor + 32]));
            slot_cursor += 32;
        }
        al_by_tx.entry(tx_idx).or_default().push((addr, keys));
    }
    al_by_tx
}

/// Decodes raw block RLP via the C++23 `libvdecode` engine (once per block).
pub fn decode_block(
    chain_id: u64,
    rlp: &[u8],
    rules: &ForkRules,
    recover_senders: bool,
) -> Result<DecodedBlock, DecodeError> {
    let ffi_rules = to_ffi_rules(rules);
    let b = ffi::decode_block_ffi(rlp, &ffi_rules, recover_senders)
        .map_err(|e| DecodeError::Ffi(e.what().to_string()))?;

    let base_fee =
        ((ffi::block_base_fee_hi(&b) as u128) << 64) | (ffi::block_base_fee_lo(&b) as u128);
    let block_hash = slice_b256(ffi::block_hash(&b));
    let block_number = ffi::block_number(&b);
    let n = ffi::tx_count(&b);

    let block = BlockRecord {
        chain_id,
        block_number,
        block_hash,
        parent_hash: slice_b256(ffi::parent_hash(&b)),
        state_root: slice_b256(ffi::state_root(&b)),
        transactions_root: slice_b256(ffi::transactions_root(&b)),
        receipts_root: slice_b256(ffi::receipts_root(&b)),
        withdrawals_root: ffi::block_has_withdrawals_root(&b)
            .then(|| slice_b256(ffi::withdrawals_root(&b))),
        timestamp: ffi::block_timestamp(&b),
        slot: ffi::block_has_slot_number(&b).then(|| ffi::block_slot_number(&b)),
        fee_recipient: slice_addr(ffi::fee_recipient(&b)),
        prev_randao: slice_b256(ffi::prev_randao(&b)),
        base_fee,
        gas_limit: ffi::block_gas_limit(&b),
        gas_used: ffi::block_gas_used(&b),
        blob_gas_used: ffi::block_blob_gas_used(&b),
        excess_blob_gas: ffi::block_excess_blob_gas(&b),
        tx_count: n as u32,
        extra_data: Bytes::copy_from_slice(ffi::extra_data(&b)),
        requests_hash: None,
        bal_hash: ffi::block_has_bal_hash(&b).then(|| slice_b256(ffi::bal_hash(&b))),
        fork: rules.name.clone(),
    };

    let mut auth_by_tx = collect_authorizations(chain_id, block_number, &b);
    let mut al_by_tx = collect_access_lists(&b);

    let tx_hashes = ffi::tx_hashes(&b);
    let tx_types = ffi::tx_types(&b);
    let senders = ffi::senders(&b);
    let recipients = ffi::recipients(&b);
    let has_rec = ffi::has_recipient(&b);
    let nonces = ffi::nonces(&b);
    let values = ffi::values_be32(&b);
    let gas_limits = ffi::gas_limits(&b);
    let gas_prices = ffi::gas_prices_be16(&b);
    let max_fees = ffi::max_fees_be16(&b);
    let max_prios = ffi::max_prio_fees_be16(&b);
    let max_blobs = ffi::max_blob_fees_be16(&b);
    let selectors = ffi::selectors(&b);
    let input_sizes = ffi::input_sizes(&b);
    let input_offsets = ffi::input_offsets(&b);
    let input_data = ffi::input_data(&b);
    let blob_counts = ffi::blob_counts(&b);
    let blob_hashes_raw = ffi::blob_hashes(&b);
    let rlp_sizes = ffi::rlp_sizes(&b);
    let enc_offsets = ffi::encoded_tx_offsets(&b);
    let enc_bytes = ffi::encoded_tx_bytes(&b);

    let mut txs = Vec::with_capacity(n);
    let mut encoded_txs = Vec::with_capacity(n);
    let mut blob_cursor = 0usize;

    for i in 0..n {
        let tx_type = tx_types[i];
        let gp = slice_u128_be(&gas_prices[i * 16..(i + 1) * 16]);
        let mf = slice_u128_be(&max_fees[i * 16..(i + 1) * 16]);
        let mp = slice_u128_be(&max_prios[i * 16..(i + 1) * 16]);
        let mb = slice_u128_be(&max_blobs[i * 16..(i + 1) * 16]);
        let (eff, prio, _tip, bval) = compute_derived_fees(tx_type, gp, mf, mp, base_fee, 0, 0);

        let bc = blob_counts[i] as usize;
        let mut bhs = Vec::with_capacity(bc);
        for _ in 0..bc {
            bhs.push(slice_b256(&blob_hashes_raw[blob_cursor..blob_cursor + 32]));
            blob_cursor += 32;
        }

        let in_start = input_offsets[i] as usize;
        let in_end = input_offsets[i + 1] as usize;
        let enc_start = enc_offsets[i] as usize;
        let enc_end = enc_offsets[i + 1] as usize;
        encoded_txs.push(enc_bytes[enc_start..enc_end].to_vec());

        txs.push(TxRecord {
            chain_id,
            block_number,
            block_hash,
            tx_index: i as u32,
            tx_hash: slice_b256(&tx_hashes[i * 32..(i + 1) * 32]),
            tx_type,
            sender: slice_addr(&senders[i * 20..(i + 1) * 20]),
            recipient: (has_rec[i] == 1).then(|| slice_addr(&recipients[i * 20..(i + 1) * 20])),
            nonce: nonces[i],
            value: U256::from_be_slice(&values[i * 32..(i + 1) * 32]),
            gas_limit: gas_limits[i],
            gas_used: 0,
            cumulative_gas_used: 0,
            gas_price: gp,
            max_fee: mf,
            max_priority_fee: mp,
            max_blob_fee: mb,
            effective_gas_price: eff,
            priority_fee_per_gas: prio,
            coinbase_transfer: 0,
            builder_value: bval,
            status: 1,
            selector: FixedBytes::<4>::from_slice(&selectors[i * 4..(i + 1) * 4]),
            input_size: input_sizes[i],
            input: Bytes::copy_from_slice(&input_data[in_start..in_end]),
            blob_count: blob_counts[i],
            blob_hashes: bhs,
            access_list: al_by_tx.remove(&(i as u32)).unwrap_or_default(),
            authorizations: auth_by_tx.remove(&(i as u32)).unwrap_or_default(),
            rlp_size: rlp_sizes[i],
        });
    }

    Ok(DecodedBlock {
        block,
        txs,
        encoded_txs,
    })
}

/// Decodes a single raw EIP-2718 / legacy transaction for differential testing against Alloy (AC04).
pub fn decode_single_tx(
    chain_id: u64,
    raw_tx: &[u8],
    recover_sender: bool,
) -> Result<TxRecord, DecodeError> {
    let b = ffi::decode_single_tx_ffi(raw_tx, recover_sender)
        .map_err(|e| DecodeError::Ffi(e.what().to_string()))?;
    let i = 0usize;
    let tx_type = ffi::tx_types(&b)[i];
    let gp = slice_u128_be(&ffi::gas_prices_be16(&b)[0..16]);
    let mf = slice_u128_be(&ffi::max_fees_be16(&b)[0..16]);
    let mp = slice_u128_be(&ffi::max_prio_fees_be16(&b)[0..16]);
    let mb = slice_u128_be(&ffi::max_blob_fees_be16(&b)[0..16]);
    let in_start = ffi::input_offsets(&b)[0] as usize;
    let in_end = ffi::input_offsets(&b)[1] as usize;
    let bc = ffi::blob_counts(&b)[0] as usize;
    let bh_raw = ffi::blob_hashes(&b);
    let bhs: Vec<B256> = (0..bc)
        .filter_map(|k| bh_raw.get(k * 32..(k + 1) * 32).map(slice_b256))
        .collect();
    let mut al_by_tx = collect_access_lists(&b);
    let mut auth_by_tx = collect_authorizations(chain_id, 0, &b);

    Ok(TxRecord {
        chain_id,
        block_number: 0,
        block_hash: B256::ZERO,
        tx_index: 0,
        tx_hash: slice_b256(&ffi::tx_hashes(&b)[0..32]),
        tx_type,
        sender: slice_addr(&ffi::senders(&b)[0..20]),
        recipient: (ffi::has_recipient(&b)[0] == 1)
            .then(|| slice_addr(&ffi::recipients(&b)[0..20])),
        nonce: ffi::nonces(&b)[0],
        value: U256::from_be_slice(&ffi::values_be32(&b)[0..32]),
        gas_limit: ffi::gas_limits(&b)[0],
        gas_used: 0,
        cumulative_gas_used: 0,
        gas_price: gp,
        max_fee: mf,
        max_priority_fee: mp,
        max_blob_fee: mb,
        effective_gas_price: gp.max(mf),
        priority_fee_per_gas: 0,
        coinbase_transfer: 0,
        builder_value: 0,
        status: 1,
        selector: FixedBytes::<4>::from_slice(&ffi::selectors(&b)[0..4]),
        input_size: ffi::input_sizes(&b)[0],
        input: Bytes::copy_from_slice(&ffi::input_data(&b)[in_start..in_end]),
        blob_count: ffi::blob_counts(&b)[0],
        blob_hashes: bhs,
        access_list: al_by_tx.remove(&0).unwrap_or_default(),
        authorizations: auth_by_tx.remove(&0).unwrap_or_default(),
        rlp_size: ffi::rlp_sizes(&b)[0],
    })
}

fn encode_receipt_rlp(r: &GateReceiptInput, out: &mut Vec<u8>) {
    let mut logs_payload = Vec::new();
    for l in &r.logs {
        let mut topics_payload = Vec::new();
        for t in &l.topics {
            t.encode(&mut topics_payload);
        }
        let mut log_item = Vec::new();
        l.address.encode(&mut log_item);
        RlpHeader {
            list: true,
            payload_length: topics_payload.len(),
        }
        .encode(&mut log_item);
        log_item.extend_from_slice(&topics_payload);
        l.data.as_ref().encode(&mut log_item);

        RlpHeader {
            list: true,
            payload_length: log_item.len(),
        }
        .encode(&mut logs_payload);
        logs_payload.extend_from_slice(&log_item);
    }

    let mut body = Vec::new();
    r.status.encode(&mut body);
    r.cumulative_gas_used.encode(&mut body);
    r.logs_bloom.as_slice().encode(&mut body);
    RlpHeader {
        list: true,
        payload_length: logs_payload.len(),
    }
    .encode(&mut body);
    body.extend_from_slice(&logs_payload);
    if r.tx_type == 0x7e {
        if let Some(dn) = r.deposit_nonce {
            dn.encode(&mut body);
        }
        if let Some(dv) = r.deposit_receipt_version {
            dv.encode(&mut body);
        }
    }

    if r.tx_type > 0 {
        out.push(r.tx_type);
    }
    RlpHeader {
        list: true,
        payload_length: body.len(),
    }
    .encode(out);
    out.extend_from_slice(&body);
}

fn encode_withdrawal_rlp(w: &GateWithdrawalInput, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    w.index.encode(&mut body);
    w.validator_index.encode(&mut body);
    w.address.encode(&mut body);
    w.amount_gwei.encode(&mut body);
    RlpHeader {
        list: true,
        payload_length: body.len(),
    }
    .encode(out);
    out.extend_from_slice(&body);
}

/// 5-point Verification Gate (PRD §5):
/// 1) header hash == manifest hash, 2) tx trie root, 3) receipts trie root,
/// 4) withdrawals root, 5) recovered senders == RPC `from`.
pub fn verify_block_gate(
    decoded: &DecodedBlock,
    manifest_block_hash: B256,
    receipts: &[GateReceiptInput],
    withdrawals: Option<&[GateWithdrawalInput]>,
    rpc_senders: &[Address],
) -> Result<(), DecodeError> {
    if decoded.block.block_hash != manifest_block_hash {
        return Err(DecodeError::VerificationGate(format!(
            "header hash {} != manifest {}",
            decoded.block.block_hash, manifest_block_hash
        )));
    }
    let tx_root = ordered_trie_root_with_encoder(&decoded.encoded_txs, |raw, buf| {
        buf.extend_from_slice(raw);
    });
    if tx_root != decoded.block.transactions_root {
        return Err(DecodeError::VerificationGate(format!(
            "transactionsRoot mismatch: computed {} != header {}",
            tx_root, decoded.block.transactions_root
        )));
    }

    if receipts.len() != decoded.txs.len() {
        return Err(DecodeError::VerificationGate(format!(
            "receipt count {} != tx count {}",
            receipts.len(),
            decoded.txs.len()
        )));
    }
    let rec_root = ordered_trie_root_with_encoder(receipts, encode_receipt_rlp);
    if rec_root != decoded.block.receipts_root {
        return Err(DecodeError::VerificationGate(format!(
            "receiptsRoot mismatch: computed {} != header {}",
            rec_root, decoded.block.receipts_root
        )));
    }

    if let (Some(expected_wr), Some(ws)) = (decoded.block.withdrawals_root, withdrawals) {
        let wr = ordered_trie_root_with_encoder(ws, encode_withdrawal_rlp);
        if wr != expected_wr {
            return Err(DecodeError::VerificationGate(format!(
                "withdrawalsRoot mismatch: computed {} != header {}",
                wr, expected_wr
            )));
        }
    }

    if rpc_senders.len() != decoded.txs.len() {
        return Err(DecodeError::VerificationGate(format!(
            "rpc sender count {} != tx count {}",
            rpc_senders.len(),
            decoded.txs.len()
        )));
    }
    for (idx, (tx, rpc_from)) in decoded.txs.iter().zip(rpc_senders.iter()).enumerate() {
        if tx.sender != *rpc_from {
            return Err(DecodeError::VerificationGate(format!(
                "tx {idx} recovered sender {} != rpc from {}",
                tx.sender, rpc_from
            )));
        }
    }
    Ok(())
}

// Compile-time event topic generation via alloy::sol! (PRD §5)
sol! {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Deposit(address indexed dst, uint256 wad);
    event Withdrawal(address indexed src, uint256 wad);
    event UniV2Swap(address indexed sender, uint256 amount0In, uint256 amount1In, uint256 amount0Out, uint256 amount1Out, address indexed to);
    event UniV2Mint(address indexed sender, uint256 amount0, uint256 amount1);
    event UniV2Burn(address indexed sender, uint256 amount0, uint256 amount1, address indexed to);
    event UniV3Swap(address indexed sender, address indexed recipient, int256 amount0, int256 amount1, uint160 sqrtPriceX96, uint128 liquidity, int24 tick);
    event UniV4Swap(bytes32 indexed id, address indexed sender, int128 amount0, int128 amount1, uint160 sqrtPriceX96, uint128 liquidity, int24 tick, uint24 fee);
    event CurveTokenExchange(address indexed buyer, int128 sold_id, uint256 tokens_sold, int128 bought_id, uint256 tokens_bought);
    event BalancerSwap(bytes32 indexed poolId, address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut);
    event AaveLiquidationCall(address indexed collateralAsset, address indexed debtAsset, address indexed user, uint256 debtToCover, uint256 liquidatedCollateralAmount, address liquidator, bool receiveAToken);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticEvent {
    EthTransfer {
        from: Address,
        to: Address,
        value: U256,
    },
    Erc20Transfer {
        token: Address,
        from: Address,
        to: Address,
        value: U256,
    },
    WethWrap {
        account: Address,
        wad: U256,
    },
    WethUnwrap {
        account: Address,
        wad: U256,
    },
    DexSwap {
        protocol: &'static str,
        pool: Address,
        sender: Address,
        amount0_delta: i128,
        amount1_delta: i128,
        sqrt_price_x96: Option<U256>,
        verified_pool: bool,
    },
    LiquidityDelta {
        protocol: &'static str,
        pool: Address,
        actor: Address,
        is_add: bool,
        amount0: U256,
        amount1: U256,
    },
    Liquidation {
        protocol: &'static str,
        collateral: Address,
        debt: Address,
        user: Address,
        liquidator: Address,
        debt_covered: U256,
        collateral_seized: U256,
    },
}

#[derive(Debug, Clone, Default)]
pub struct PoolTrustRegistry {
    pub verified_pools: HashSet<Address>,
    pub singletons: HashSet<Address>,
    pub trusted_factories: HashSet<Address>,
}

impl PoolTrustRegistry {
    pub fn with_defaults() -> Self {
        let mut s = Self::default();
        // Uniswap v4 PoolManager + Balancer v2 Vault
        for hex_addr in [
            "0x000000000004444c5dc75cb358380d2e3de08a90",
            "0xba12222222228d8ba445958a75a0704d566bf2c8",
        ] {
            if let Ok(a) = hex_addr.parse() {
                s.singletons.insert(a);
            }
        }
        // Canonical AMM factories (Uniswap v2, Sushiswap, Uniswap v3, Curve MetaRegistry)
        for hex_addr in [
            "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f",
            "0xc0aee478e3658e2610c5f7a4a2e1777ce9e4f2ac",
            "0x1f98431c8ad98523631ae4a59f267346ea31f984",
            "0xf98b45fa17de75fb1ad0e7afd971b0ca00e379fc",
        ] {
            if let Ok(a) = hex_addr.parse() {
                s.trusted_factories.insert(a);
            }
        }
        s
    }

    pub fn is_trusted(&self, addr: Address) -> bool {
        self.verified_pools.contains(&addr) || self.singletons.contains(&addr)
    }

    /// ABI selector for `factory()` (`0xc45a0155`) used to verify pool factories via `eth_call`.
    pub fn factory_calldata() -> &'static [u8; 4] {
        &[0xc4, 0x5a, 0x01, 0x55]
    }

    /// Marks `pool` as verified if its returned 32-byte ABI `factory()` matches a trusted factory.
    pub fn verify_from_factory_bytes(&mut self, pool: Address, factory_abi_ret: &[u8]) -> bool {
        if factory_abi_ret.len() >= 32 {
            let f = Address::from_slice(&factory_abi_ret[12..32]);
            if self.trusted_factories.contains(&f) {
                self.verified_pools.insert(pool);
                return true;
            }
        }
        false
    }
}

/// Decodes logs into semantic events; skips ERC-20 decoding for EIP-7708 `0x...fffe` ETH logs (PRD §3, §5).
pub fn decode_semantic_logs(
    logs: &[LogRecord],
    registry: &PoolTrustRegistry,
    eth_transfer_logs_active: bool,
) -> (Vec<SemanticEvent>, BTreeMap<(Address, Address), i128>) {
    let mut events = Vec::new();
    let mut net_deltas: BTreeMap<(Address, Address), i128> = BTreeMap::new();

    for l in logs {
        let Some(&t0) = l.topics.first() else {
            continue;
        };
        let log_data = LogData::new_unchecked(l.topics.clone(), l.data.clone());

        // PRD §3: Glamsterdam ETH transfer logs emit from 0xfffffffffffffffffffffffffffffffffffffffe
        if eth_transfer_logs_active && l.address == ETH_TRANSFER_LOG_EMITTER {
            if t0 == Transfer::SIGNATURE_HASH
                && let Ok(ev) = Transfer::decode_log_data(&log_data)
            {
                events.push(SemanticEvent::EthTransfer {
                    from: ev.from,
                    to: ev.to,
                    value: ev.value,
                });
            }
            continue;
        }

        if t0 == Transfer::SIGNATURE_HASH
            && l.topics.len() == 3
            && let Ok(ev) = Transfer::decode_log_data(&log_data)
        {
            if let Ok(v) = i128::try_from(ev.value) {
                *net_deltas.entry((ev.from, l.address)).or_default() -= v;
                *net_deltas.entry((ev.to, l.address)).or_default() += v;
            }
            events.push(SemanticEvent::Erc20Transfer {
                token: l.address,
                from: ev.from,
                to: ev.to,
                value: ev.value,
            });
            continue;
        }

        if t0 == Deposit::SIGNATURE_HASH
            && let Ok(ev) = Deposit::decode_log_data(&log_data)
        {
            events.push(SemanticEvent::WethWrap {
                account: ev.dst,
                wad: ev.wad,
            });
            continue;
        }

        if t0 == Withdrawal::SIGNATURE_HASH
            && let Ok(ev) = Withdrawal::decode_log_data(&log_data)
        {
            events.push(SemanticEvent::WethUnwrap {
                account: ev.src,
                wad: ev.wad,
            });
            continue;
        }

        // Uniswap V2 Swap topic0 = keccak256("Swap(address,uint256,uint256,uint256,uint256,address)")
        let v2_swap_sig = keccak256("Swap(address,uint256,uint256,uint256,uint256,address)");
        if t0 == v2_swap_sig && l.topics.len() == 3 && l.data.len() >= 128 {
            let a0_in = i128::try_from(U256::from_be_slice(&l.data[0..32])).unwrap_or(0);
            let a1_in = i128::try_from(U256::from_be_slice(&l.data[32..64])).unwrap_or(0);
            let a0_out = i128::try_from(U256::from_be_slice(&l.data[64..96])).unwrap_or(0);
            let a1_out = i128::try_from(U256::from_be_slice(&l.data[96..128])).unwrap_or(0);
            let sender = Address::from_slice(&l.topics[1].as_slice()[12..32]);
            events.push(SemanticEvent::DexSwap {
                protocol: "uniswap_v2",
                pool: l.address,
                sender,
                amount0_delta: a0_in - a0_out,
                amount1_delta: a1_in - a1_out,
                sqrt_price_x96: None,
                verified_pool: registry.is_trusted(l.address),
            });
            continue;
        }

        let v3_swap_sig = keccak256("Swap(address,address,int256,int256,uint160,uint128,int24)");
        if t0 == v3_swap_sig && l.topics.len() == 3 && l.data.len() >= 160 {
            let sender = Address::from_slice(&l.topics[1].as_slice()[12..32]);
            let d0 = i128::from_be_bytes(l.data[16..32].try_into().unwrap_or([0; 16]));
            let d1 = i128::from_be_bytes(l.data[48..64].try_into().unwrap_or([0; 16]));
            let sqrt = U256::from_be_slice(&l.data[64..96]);
            events.push(SemanticEvent::DexSwap {
                protocol: "uniswap_v3",
                pool: l.address,
                sender,
                amount0_delta: d0,
                amount1_delta: d1,
                sqrt_price_x96: Some(sqrt),
                verified_pool: registry.is_trusted(l.address),
            });
            continue;
        }

        let v4_swap_sig =
            keccak256("Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)");
        if t0 == v4_swap_sig && l.topics.len() == 3 && l.data.len() >= 192 {
            let sender = Address::from_slice(&l.topics[2].as_slice()[12..32]);
            let d0 = i128::from_be_bytes(l.data[16..32].try_into().unwrap_or([0; 16]));
            let d1 = i128::from_be_bytes(l.data[48..64].try_into().unwrap_or([0; 16]));
            let sqrt = U256::from_be_slice(&l.data[64..96]);
            events.push(SemanticEvent::DexSwap {
                protocol: "uniswap_v4",
                pool: l.address,
                sender,
                amount0_delta: d0,
                amount1_delta: d1,
                sqrt_price_x96: Some(sqrt),
                verified_pool: registry.is_trusted(l.address),
            });
            continue;
        }

        let v2_mint_sig = keccak256("Mint(address,uint256,uint256)");
        if t0 == v2_mint_sig && l.topics.len() >= 2 && l.data.len() >= 64 {
            let sender = Address::from_slice(&l.topics[1].as_slice()[12..32]);
            events.push(SemanticEvent::LiquidityDelta {
                protocol: "uniswap_v2",
                pool: l.address,
                actor: sender,
                is_add: true,
                amount0: U256::from_be_slice(&l.data[0..32]),
                amount1: U256::from_be_slice(&l.data[32..64]),
            });
            continue;
        }

        let v2_burn_sig = keccak256("Burn(address,uint256,uint256,address)");
        if t0 == v2_burn_sig && l.topics.len() >= 2 && l.data.len() >= 64 {
            let sender = Address::from_slice(&l.topics[1].as_slice()[12..32]);
            events.push(SemanticEvent::LiquidityDelta {
                protocol: "uniswap_v2",
                pool: l.address,
                actor: sender,
                is_add: false,
                amount0: U256::from_be_slice(&l.data[0..32]),
                amount1: U256::from_be_slice(&l.data[32..64]),
            });
            continue;
        }

        let aave_liq_sig =
            keccak256("LiquidationCall(address,address,address,uint256,uint256,address,bool)");
        if t0 == aave_liq_sig && l.topics.len() == 4 && l.data.len() >= 128 {
            events.push(SemanticEvent::Liquidation {
                protocol: "aave_v3",
                collateral: Address::from_slice(&l.topics[1].as_slice()[12..32]),
                debt: Address::from_slice(&l.topics[2].as_slice()[12..32]),
                user: Address::from_slice(&l.topics[3].as_slice()[12..32]),
                debt_covered: U256::from_be_slice(&l.data[0..32]),
                collateral_seized: U256::from_be_slice(&l.data[32..64]),
                liquidator: Address::from_slice(&l.data[76..96]),
            });
            continue;
        }

        let curve_sig = keccak256("TokenExchange(address,int128,uint256,int128,uint256)");
        if t0 == curve_sig && l.topics.len() == 2 && l.data.len() >= 128 {
            let buyer = Address::from_slice(&l.topics[1].as_slice()[12..32]);
            let sold_id = i128::from_be_bytes(l.data[16..32].try_into().unwrap_or([0; 16]));
            let sold = i128::try_from(U256::from_be_slice(&l.data[32..64])).unwrap_or(0);
            let bought_id = i128::from_be_bytes(l.data[80..96].try_into().unwrap_or([0; 16]));
            let bought = i128::try_from(U256::from_be_slice(&l.data[96..128])).unwrap_or(0);
            let (d0, d1) = if sold_id <= bought_id {
                (sold, -bought)
            } else {
                (-bought, sold)
            };
            events.push(SemanticEvent::DexSwap {
                protocol: "curve",
                pool: l.address,
                sender: buyer,
                amount0_delta: d0,
                amount1_delta: d1,
                sqrt_price_x96: None,
                verified_pool: registry.is_trusted(l.address),
            });
            continue;
        }

        let balancer_sig = keccak256("Swap(bytes32,address,address,uint256,uint256)");
        if t0 == balancer_sig && l.topics.len() == 4 && l.data.len() >= 64 {
            let token_in = Address::from_slice(&l.topics[2].as_slice()[12..32]);
            let ain = i128::try_from(U256::from_be_slice(&l.data[0..32])).unwrap_or(0);
            let aout = i128::try_from(U256::from_be_slice(&l.data[32..64])).unwrap_or(0);
            events.push(SemanticEvent::DexSwap {
                protocol: "balancer_v2",
                pool: l.address,
                sender: token_in,
                amount0_delta: ain,
                amount1_delta: -aout,
                sqrt_price_x96: None,
                verified_pool: registry.is_trusted(l.address),
            });
        }
    }

    (events, net_deltas)
}
