use alloy::consensus::{
    Block as AlloyBlock, Transaction, TxEnvelope, transaction::SignerRecoverable,
};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rlp::Decodable;
use criterion::{Criterion, black_box, criterion_group, criterion_main};
use std::collections::BTreeMap;
use std::path::Path;
use vantage_decode::decode_block;
use vantage_engine::{
    AccountStateSnap, BlockEnv, Engine, ExecOpts, InMemoryStateView, RevmEngine, TxEnv,
};
use vantage_order::compute_inversion_rate_fenwick;
use vantage_replay::EvmoneEngine;
use vantage_testkit::{build_valid_rlp_block, make_signed_tx_envelope};
use vantage_types::ForkRules;

fn load_or_build_100tx_rlp() -> Vec<u8> {
    let candidates = [
        Path::new("testdata/bench/block_100tx.rlp"),
        Path::new("../../testdata/bench/block_100tx.rlp"),
    ];
    for p in candidates {
        if let Ok(bytes) = std::fs::read(p) {
            return bytes;
        }
    }
    let txs: Vec<_> = (0..100usize)
        .map(|i| make_signed_tx_envelope(1 + (i % 2) as u8, 0, ((i % 250) + 1) as u8))
        .collect();
    build_valid_rlp_block(1, B256::ZERO, 1_700_000_000, &txs).1
}

fn bench_decode_vs_alloy(c: &mut Criterion) {
    let block_rlp = load_or_build_100tx_rlp();
    let rules = ForkRules::osaka_default();

    c.bench_function("cpp_decode_100tx_with_recovery", |b| {
        b.iter(|| decode_block(1, black_box(&block_rlp), &rules, true).unwrap())
    });
    c.bench_function("alloy_decode_100tx_with_recovery", |b| {
        b.iter(|| {
            let mut slice = black_box(block_rlp.as_slice());
            let blk = AlloyBlock::<TxEnvelope>::decode(&mut slice).unwrap();
            let mut sum = 0u64;
            for tx in &blk.body.transactions {
                let _s = tx.recover_signer().unwrap();
                sum += tx.nonce();
            }
            sum
        })
    });
    c.bench_function("cpp_decode_100tx_no_recovery", |b| {
        b.iter(|| decode_block(1, black_box(&block_rlp), &rules, false).unwrap())
    });
    c.bench_function("alloy_decode_100tx_no_recovery", |b| {
        b.iter(|| {
            let mut slice = black_box(block_rlp.as_slice());
            AlloyBlock::<TxEnvelope>::decode(&mut slice).unwrap()
        })
    });
}

fn bench_replay_revm_vs_evmone(c: &mut Criterion) {
    let block_rlp = load_or_build_100tx_rlp();
    let rules = ForkRules::osaka_default();
    let dec = decode_block(1, &block_rlp, &rules, true).unwrap();
    let mut base_state = InMemoryStateView::default();
    let mut txs = Vec::with_capacity(dec.txs.len());
    for t in &dec.txs {
        base_state
            .accounts
            .entry(t.sender)
            .or_insert_with(|| AccountStateSnap {
                nonce: 0,
                balance: U256::from(10_000_000_000_000_000_000u128),
                code: Bytes::new(),
                storage: BTreeMap::new(),
            });
        txs.push(TxEnv {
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
        });
    }
    let env = BlockEnv {
        chain_id: 1,
        number: dec.block.block_number,
        timestamp: dec.block.timestamp,
        gas_limit: dec.block.gas_limit,
        fee_recipient: dec.block.fee_recipient,
        prev_randao: dec.block.prev_randao,
        base_fee: dec.block.base_fee,
        blob_base_fee: 1,
        slot_number: dec.block.slot,
        rules,
    };

    c.bench_function("revm_replay_100tx", |b| {
        b.iter(|| {
            let mut st = base_state.clone();
            RevmEngine
                .execute_block(&env, black_box(&txs), &mut st, &ExecOpts::default())
                .unwrap()
        })
    });
    c.bench_function("evmone_replay_100tx", |b| {
        b.iter(|| {
            let mut st = base_state.clone();
            EvmoneEngine
                .execute_block(&env, black_box(&txs), &mut st, &ExecOpts::default())
                .unwrap()
        })
    });
}

fn bench_ordering_1000tx(c: &mut Criterion) {
    let items: Vec<(Address, u128)> = (0..1000u64)
        .map(|i| {
            (
                Address::repeat_byte((i % 200) as u8),
                ((i * 7919) % 100) as u128,
            )
        })
        .collect();
    c.bench_function("fenwick_inversion_1000tx", |b| {
        b.iter(|| compute_inversion_rate_fenwick(black_box(&items)))
    });
}

criterion_group!(
    benches,
    bench_decode_vs_alloy,
    bench_replay_revm_vs_evmone,
    bench_ordering_1000tx
);
criterion_main!(benches);
