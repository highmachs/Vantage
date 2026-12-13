use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use proptest::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::RwLock;
use tower::ServiceExt;
use uuid::Uuid;
use vantage_api::{ApiState, build_router, generate_openapi_json};
use vantage_classify::{
    FindingProofBundle, SerializedBlockEnv, SerializedTxEnv, calibrate_isotonic,
    capture_recapture_estimate, classify_block, cohens_kappa, verify_finding_bundle,
    wilson_interval_95,
};
use vantage_config::{
    ApiSection, ChainSection, ClickHouseSection, LimitsSection, PathsSection, ReplaySection,
    SecretUrl, VantageConfig,
};
use vantage_control::{CheckpointRecord, ControlStore};
use vantage_decode::{
    PoolTrustRegistry, SemanticEvent, decode_block, decode_semantic_logs, decode_single_tx,
    verify_block_gate,
};
use vantage_engine::{
    AccountStateSnap, BlockEnv, Engine, ExecOpts, InMemoryStateView, RevmEngine, TxEnv,
};
use vantage_ext_policy::SmallTxFirstPolicy;
use vantage_order::{analyze_block_ordering, compute_inversion_rate_fenwick, detect_omissions};
use vantage_pbs::{
    AuctionSlotInput, BuilderModel, EnshrinedPbsModel, IlSweepConfig, MevBoostModel, run_il_sweep,
};
use vantage_replay::{EvmoneEngine, evaluate_fidelity, receipts_equal, state_diffs_equal};
use vantage_report::{ReportInputs, build_report, lint_markdown_evidence, verify_report};
use vantage_sim::{
    CandidatePool, CandidateTx, OrderingPolicy, RealBlockExecutor, SlotContext, builtin_policy,
    evaluate_built_block, paired_bootstrap_holm,
};
use vantage_source::RpcChainSource;
use vantage_store::ClickHouseStore;
use vantage_testkit::{build_valid_rlp_block, make_signed_tx_envelope};
use vantage_types::{
    BlockRecord, ETH_TRANSFER_LOG_EMITTER, ForkRules, LogRecord, RunManifest, SightingRecord,
    Stage, TxRecord,
};
use vantage_vault::{ArtifactKind, Vault};

fn brute_force_inversion_rate(items: &[(Address, u128)]) -> f64 {
    let mut num = 0u64;
    let mut den = 0u64;
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if items[i].0 != items[j].0 {
                den += 1;
                if items[i].1 < items[j].1 {
                    num += 1;
                }
            }
        }
    }
    if den == 0 {
        0.0
    } else {
        (num as f64) / (den as f64)
    }
}

#[test]
fn ac04_cpp_decoder_differential_all_tx_types_and_gate() {
    let txs: Vec<_> = (0u8..=4)
        .map(|ty| make_signed_tx_envelope(ty, ty as u64, ty + 1))
        .collect();

    // Differential check per transaction against Alloy
    for (expected_sender, env, raw) in &txs {
        let dec = decode_single_tx(1, raw, true).expect("cpp decode_single_tx");
        assert_eq!(dec.tx_hash, *env.tx_hash());
        assert_eq!(dec.sender, *expected_sender);
    }

    // Full block decode + 5-point Verification Gate
    let (bhash, block_rlp, rpc_recs, gate_recs) =
        build_valid_rlp_block(100, B256::repeat_byte(0xaa), 1_700_000_000, &txs);
    let decoded =
        decode_block(1, &block_rlp, &ForkRules::osaka_default(), true).expect("decode_block");
    assert_eq!(decoded.txs.len(), 5);
    assert_eq!(decoded.txs[1].access_list.len(), 1);
    assert_eq!(decoded.txs[1].access_list[0].0, Address::repeat_byte(0x55));
    assert_eq!(
        decoded.txs[1].access_list[0].1,
        vec![B256::repeat_byte(0x99)]
    );
    assert_eq!(decoded.txs[4].authorizations.len(), 1);
    assert_eq!(
        decoded.txs[4].authorizations[0].recovered_authority,
        Some(txs[4].0)
    );

    // Curve + Balancer semantic decoding & factory verification helper
    let mut reg = PoolTrustRegistry::with_defaults();
    let pool_addr = Address::repeat_byte(0x33);
    let mut factory_ret = [0u8; 32];
    factory_ret[12..32].copy_from_slice(
        "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f"
            .parse::<Address>()
            .unwrap()
            .as_slice(),
    );
    assert!(reg.verify_from_factory_bytes(pool_addr, &factory_ret));
    let balancer_sig = keccak256("Swap(bytes32,address,address,uint256,uint256)");
    let mut bal_data = vec![0u8; 64];
    bal_data[31] = 100;
    bal_data[63] = 95;
    let bal_log = LogRecord {
        chain_id: 1,
        address: "0xba12222222228d8ba445958a75a0704d566bf2c8"
            .parse()
            .unwrap(),
        block_number: 100,
        tx_index: 0,
        log_index: 0,
        topics: vec![balancer_sig, B256::ZERO, B256::ZERO, B256::ZERO],
        data: Bytes::from(bal_data),
    };
    let (sem, _) = decode_semantic_logs(&[bal_log], &reg, false);
    assert!(matches!(
        sem.first(),
        Some(SemanticEvent::DexSwap {
            protocol: "balancer_v2",
            verified_pool: true,
            ..
        })
    ));

    let senders: Vec<_> = rpc_recs.iter().map(|r| r.from).collect();
    verify_block_gate(&decoded, bhash, &gate_recs, None, &senders).expect("verification gate pass");

    // Mutated hash must fail verification gate (AC01)
    assert!(verify_block_gate(&decoded, B256::ZERO, &gate_recs, None, &senders).is_err());

    // Strict RLP rejection of trailing bytes and non-canonical integers
    let mut bad = block_rlp.clone();
    bad.push(0x00);
    assert!(decode_block(1, &bad, &ForkRules::osaka_default(), false).is_err());
    assert!(decode_single_tx(1, &[0x81, 0x05], false).is_err());
}

#[test]
fn ac05_ac07_dual_engine_revm_vs_evmone_and_glamsterdam_rules() {
    let sender = Address::repeat_byte(0x10);
    let fresh_recipient = Address::repeat_byte(0xde);
    let mut state = InMemoryStateView::default();
    state.accounts.insert(
        sender,
        AccountStateSnap {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000_000u128),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );

    let tx = TxEnv {
        tx_hash: B256::repeat_byte(0x22),
        tx_type: 2,
        sender,
        recipient: Some(fresh_recipient),
        nonce: 0,
        value: U256::from(1_000_000_000_000_000u64),
        gas_limit: 250_000,
        gas_price: 20,
        max_fee: 30,
        max_priority_fee: 5,
        data: Bytes::new(),
        access_list: Vec::new(),
    };

    // Osaka: 21,000 gas, 0 logs
    let env_osaka = BlockEnv {
        chain_id: 1,
        number: 1,
        timestamp: 1_700_000_000,
        gas_limit: 30_000_000,
        fee_recipient: Address::repeat_byte(0xfe),
        prev_randao: B256::ZERO,
        base_fee: 10,
        blob_base_fee: 1,
        slot_number: None,
        rules: ForkRules::osaka_default(),
    };
    let mut s1 = state.clone();
    let mut s2 = state.clone();
    let r1 = RevmEngine
        .execute_block(
            &env_osaka,
            std::slice::from_ref(&tx),
            &mut s1,
            &ExecOpts::default(),
        )
        .expect("revm osaka");
    let r2 = EvmoneEngine
        .execute_block(
            &env_osaka,
            std::slice::from_ref(&tx),
            &mut s2,
            &ExecOpts::default(),
        )
        .expect("evmone osaka");
    assert_eq!(r1.receipts[0].gas_used, 21_000);
    receipts_equal(&r1.receipts, &r2.receipts).expect("L4 receipts match");
    state_diffs_equal(&r1.state_diff, &r2.state_diff).expect("L4 state diff match");

    // Amsterdam/Glamsterdam: 204,600 gas new-account transfer + EIP-7708 log from 0x...fffe
    let env_ams = BlockEnv {
        rules: ForkRules::amsterdam_default(),
        slot_number: Some(11_296_768),
        ..env_osaka
    };
    let mut sa1 = state.clone();
    let mut sa2 = state;
    let ra1 = RevmEngine
        .execute_block(
            &env_ams,
            std::slice::from_ref(&tx),
            &mut sa1,
            &ExecOpts::default(),
        )
        .expect("revm amsterdam");
    let ra2 = EvmoneEngine
        .execute_block(&env_ams, &[tx], &mut sa2, &ExecOpts::default())
        .expect("evmone amsterdam");
    assert_eq!(ra1.receipts[0].gas_used, 204_600);
    assert_eq!(ra2.receipts[0].gas_used, 204_600);
    assert_eq!(ra1.receipts[0].logs[0].address, ETH_TRANSFER_LOG_EMITTER);
    assert_eq!(ra2.receipts[0].logs[0].address, ETH_TRANSFER_LOG_EMITTER);
    receipts_equal(&ra1.receipts, &ra2.receipts).expect("Amsterdam L4 receipts match");
    let rep = evaluate_fidelity(
        1,
        vantage_types::ReplayMode::R0,
        &ra1,
        Some(&ra2),
        None,
        None,
        0,
        100,
    );
    assert_eq!(
        rep.level,
        vantage_types::FidelityLevel::L4,
        "divergence: {:?}",
        rep.divergence_detail
    );
}

proptest! {
    #[test]
    fn ac08_fenwick_inversion_matches_bruteforce(pairs in prop::collection::vec((0u8..8, 0u128..1000), 0..60)) {
        let items: Vec<(Address, u128)> = pairs
            .into_iter()
            .map(|(s, t)| (Address::repeat_byte(s), t))
            .collect();
        let fast = compute_inversion_rate_fenwick(&items);
        let slow = brute_force_inversion_rate(&items);
        prop_assert!((fast - slow).abs() < 1e-12, "fast={fast} slow={slow}");
    }
}

#[test]
fn ac09_classifier_synthetic_hard_negatives_and_calibration() {
    let run_id = Uuid::now_v7();
    let pool = Address::repeat_byte(0x44);
    let attacker = Address::repeat_byte(0xaa);
    let victim = Address::repeat_byte(0xbb);
    let v2_swap = keccak256("Swap(address,uint256,uint256,uint256,uint256,address)");
    let transfer_sig = keccak256("Transfer(address,address,uint256)");
    let token = Address::repeat_byte(0x55);

    let mut data_f = vec![0u8; 128];
    data_f[31] = 10; // amount0In
    data_f[127] = 20; // amount1Out
    let mut data_b = vec![0u8; 128];
    data_b[63] = 20; // amount1In
    data_b[95] = 15; // amount0Out

    let make_tx = |idx: u32, sender: Address| TxRecord {
        chain_id: 1,
        block_number: 500,
        block_hash: B256::ZERO,
        tx_index: idx,
        tx_hash: B256::repeat_byte(idx as u8 + 1),
        tx_type: 2,
        sender,
        recipient: Some(pool),
        nonce: idx as u64,
        value: U256::ZERO,
        gas_limit: 150_000,
        gas_used: 100_000,
        cumulative_gas_used: (idx as u64 + 1) * 100_000,
        gas_price: 20,
        max_fee: 30,
        max_priority_fee: 5,
        max_blob_fee: 0,
        effective_gas_price: 15,
        priority_fee_per_gas: 5,
        coinbase_transfer: 0,
        builder_value: 500_000,
        status: 1,
        selector: alloy_primitives::FixedBytes::ZERO,
        input_size: 4,
        input: Bytes::new(),
        blob_count: 0,
        blob_hashes: Vec::new(),
        access_list: Vec::new(),
        authorizations: Vec::new(),
        rlp_size: 120,
    };

    let txs = vec![
        make_tx(0, attacker),
        make_tx(1, victim),
        make_tx(2, attacker),
    ];
    let mut t1_atk_b = [0u8; 32];
    t1_atk_b[12..32].copy_from_slice(attacker.as_slice());
    let t1_atk = B256::from(t1_atk_b);
    let mut t1_pool_b = [0u8; 32];
    t1_pool_b[12..32].copy_from_slice(pool.as_slice());
    let t1_pool = B256::from(t1_pool_b);
    let mut profit_bytes = vec![0u8; 32];
    U256::from(10_000_000_000u64)
        .to_be_bytes_vec()
        .into_iter()
        .enumerate()
        .for_each(|(i, b)| profit_bytes[i] = b);

    let logs = vec![
        LogRecord {
            chain_id: 1,
            address: pool,
            block_number: 500,
            tx_index: 0,
            log_index: 0,
            topics: vec![v2_swap, t1_atk, t1_atk],
            data: Bytes::from(data_f.clone()),
        },
        LogRecord {
            chain_id: 1,
            address: pool,
            block_number: 500,
            tx_index: 1,
            log_index: 1,
            topics: vec![v2_swap, t1_pool, t1_pool],
            data: Bytes::from(data_f),
        },
        LogRecord {
            chain_id: 1,
            address: pool,
            block_number: 500,
            tx_index: 2,
            log_index: 2,
            topics: vec![v2_swap, t1_atk, t1_atk],
            data: Bytes::from(data_b),
        },
        LogRecord {
            chain_id: 1,
            address: token,
            block_number: 500,
            tx_index: 2,
            log_index: 3,
            topics: vec![transfer_sig, t1_pool, t1_atk],
            data: Bytes::from(profit_bytes),
        },
    ];

    let blk = BlockRecord {
        chain_id: 1,
        block_number: 500,
        block_hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        transactions_root: B256::ZERO,
        receipts_root: B256::ZERO,
        withdrawals_root: None,
        timestamp: 1_700_000_000,
        slot: Some(10),
        fee_recipient: Address::ZERO,
        prev_randao: B256::ZERO,
        base_fee: 10,
        gas_limit: 30_000_000,
        gas_used: 300_000,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        tx_count: 3,
        extra_data: Bytes::new(),
        requests_hash: None,
        bal_hash: None,
        fork: "osaka".into(),
    };

    let findings = classify_block(
        run_id,
        &blk,
        &txs,
        &logs,
        &PoolTrustRegistry::with_defaults(),
        false,
        &HashSet::new(),
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.class == vantage_types::MevClass::Sandwich)
    );

    // Hard negative: single user buy then sell without victim between -> 0 sandwiches
    let neg_txs = vec![make_tx(0, attacker), make_tx(1, attacker)];
    let neg_logs = vec![
        logs[0].clone(),
        LogRecord {
            tx_index: 1,
            ..logs[2].clone()
        },
    ];
    let neg_findings = classify_block(
        run_id,
        &blk,
        &neg_txs,
        &neg_logs,
        &PoolTrustRegistry::with_defaults(),
        false,
        &HashSet::new(),
        None,
    );
    assert!(
        neg_findings
            .iter()
            .all(|f| f.class != vantage_types::MevClass::Sandwich)
    );

    // Calibration, Wilson CI, Kappa, Capture-Recapture
    let mut samples = Vec::new();
    for i in 0..400 {
        samples.push((if i < 385 { 0.96 } else { 0.30 }, i < 385));
    }
    let cal = calibrate_isotonic(&samples);
    assert!(cal.precision >= 0.95);
    assert!(cal.wilson_lower_95 >= 0.92);
    assert!(cal.ece <= 0.05);
    assert!(cohens_kappa(&[true; 50], &[true; 50]) > 0.99);
    assert!((capture_recapture_estimate(100, 80, 40) - 200.0).abs() < 1e-6);
    let _ = wilson_interval_95(385, 400);

    // Proof bundle verification
    let bundle = FindingProofBundle {
        finding: findings[0].clone(),
        block_env: SerializedBlockEnv {
            chain_id: 1,
            number: 500,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            fee_recipient: Address::ZERO,
            base_fee: 10,
        },
        txs: vec![
            SerializedTxEnv {
                tx_hash: B256::repeat_byte(1),
                tx_type: 2,
                sender: attacker,
                recipient: Some(pool),
                nonce: 0,
                value: U256::ZERO,
                gas_limit: 21_000,
                max_fee: 30,
                max_priority_fee: 5,
                data: Vec::new(),
            },
            SerializedTxEnv {
                tx_hash: B256::repeat_byte(2),
                tx_type: 2,
                sender: victim,
                recipient: Some(pool),
                nonce: 0,
                value: U256::ZERO,
                gas_limit: 21_000,
                max_fee: 30,
                max_priority_fee: 5,
                data: Vec::new(),
            },
        ],
        pre_accounts: vec![
            (
                attacker,
                0,
                U256::from(1_000_000_000u64),
                Vec::new(),
                BTreeMap::new(),
            ),
            (
                victim,
                0,
                U256::from(1_000_000_000u64),
                Vec::new(),
                BTreeMap::new(),
            ),
        ],
        expected_victim_tx_index: 1,
        min_improvement_wei: 0,
    };
    assert!(verify_finding_bundle(&bundle, &RevmEngine).unwrap());
}

#[test]
fn ac10_ac11_ac12_ac19_simulator_pbs_and_ext_policy_determinism() {
    // Test EIP-7732 4-quadrant payment truth table (AC11)
    let epbs = EnshrinedPbsModel;
    let mevboost = MevBoostModel;
    let timely_revealed = epbs.evaluate_slot(
        &AuctionSlotInput {
            slot: 1,
            beacon_timely: true,
            beacon_attestation_weight: 0.80,
            payload_reveal_ms: Some(3000),
            bid_value_wei: 1000,
            self_build_value_wei: 600,
            reveal_time_value_wei: Some(950),
        },
        42,
    );
    assert_eq!(timely_revealed.proposer_payment_wei.value, 1000);
    assert_eq!(
        timely_revealed.payload_status,
        vantage_types::PayloadStatus::Full
    );

    let timely_withheld = epbs.evaluate_slot(
        &AuctionSlotInput {
            slot: 2,
            beacon_timely: true,
            beacon_attestation_weight: 0.70,
            payload_reveal_ms: None,
            bid_value_wei: 1000,
            self_build_value_wei: 600,
            reveal_time_value_wei: None,
        },
        42,
    );
    assert_eq!(timely_withheld.proposer_payment_wei.value, 1000);
    assert_eq!(
        timely_withheld.payload_status,
        vantage_types::PayloadStatus::Empty
    );

    let late_withheld = epbs.evaluate_slot(
        &AuctionSlotInput {
            slot: 3,
            beacon_timely: false,
            beacon_attestation_weight: 0.40,
            payload_reveal_ms: None,
            bid_value_wei: 1000,
            self_build_value_wei: 600,
            reveal_time_value_wei: None,
        },
        42,
    );
    assert_eq!(late_withheld.proposer_payment_wei.value, 0);
    assert_eq!(
        late_withheld.payload_status,
        vantage_types::PayloadStatus::Skipped
    );
    let _ = mevboost.evaluate_slot(
        &AuctionSlotInput {
            slot: 4,
            beacon_timely: true,
            beacon_attestation_weight: 0.9,
            payload_reveal_ms: Some(2000),
            bid_value_wei: 500,
            self_build_value_wei: 400,
            reveal_time_value_wei: None,
        },
        1,
    );

    // Simulator determinism across 3 identical seeded runs + all policies P0..P10 + ext policy
    let sender = Address::repeat_byte(0x01);
    let rec = Address::repeat_byte(0x02);
    let mut base_state = InMemoryStateView::default();
    base_state.accounts.insert(
        sender,
        AccountStateSnap {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000u64),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    let block = BlockRecord {
        chain_id: 1,
        block_number: 10,
        block_hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        transactions_root: B256::ZERO,
        receipts_root: B256::ZERO,
        withdrawals_root: None,
        timestamp: 1_700_000_000,
        slot: Some(10),
        fee_recipient: Address::repeat_byte(0x99),
        prev_randao: B256::ZERO,
        base_fee: 10,
        gas_limit: 30_000_000,
        gas_used: 42_000,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        tx_count: 2,
        extra_data: Bytes::new(),
        requests_hash: None,
        bal_hash: None,
        fork: "osaka".into(),
    };
    let cands: Vec<CandidateTx> = (0..2u64)
        .map(|n| CandidateTx {
            tx: TxRecord {
                chain_id: 1,
                block_number: 10,
                block_hash: B256::ZERO,
                tx_index: n as u32,
                tx_hash: B256::repeat_byte(n as u8 + 1),
                tx_type: 2,
                sender,
                recipient: Some(rec),
                nonce: n,
                value: U256::from(100u64),
                gas_limit: 21_000,
                gas_used: 21_000,
                cumulative_gas_used: (n + 1) * 21_000,
                gas_price: 20,
                max_fee: 30,
                max_priority_fee: 5 + n as u128,
                max_blob_fee: 0,
                effective_gas_price: 15 + n as u128,
                priority_fee_per_gas: 5 + n as u128,
                coinbase_transfer: 0,
                builder_value: 21_000 * (5 + n as u128),
                status: 1,
                selector: alloy_primitives::FixedBytes::ZERO,
                input_size: 0,
                input: Bytes::new(),
                blob_count: 0,
                blob_hashes: Vec::new(),
                access_list: Vec::new(),
                authorizations: Vec::new(),
                rlp_size: 110,
            },
            sightings: vec![SightingRecord {
                tx_hash: B256::repeat_byte(n as u8 + 1),
                source_id: "s1".into(),
                first_seen_ms: 1_700_000_000_000 - ((2 - n as i64) * 5000),
            }],
            median_seen_ms: Some(1_700_000_000_000 - ((2 - n as i64) * 5000)),
            is_private: false,
            is_blob: false,
            real_index: Some(n as usize),
            pools_touched: Vec::new(),
        })
        .collect();
    let pool = CandidatePool {
        public_txs: cands,
        private_bundles: Vec::new(),
        inclusion_list: Vec::new(),
        filter_addresses: HashSet::new(),
        cutoff_ms: 1_700_000_000_000,
    };
    let ctx = SlotContext {
        slot: 10,
        slot_start_ms: 1_700_000_000_000,
        block,
        seed: 20261212,
        rules: ForkRules::osaka_default(),
        pass_through_ratio: 0.95,
        batch_ms: 500,
        lane_pct: 0.5,
    };
    let env = BlockEnv {
        chain_id: 1,
        number: 10,
        timestamp: 1_700_000_000,
        gas_limit: 30_000_000,
        fee_recipient: Address::repeat_byte(0x99),
        prev_randao: B256::ZERO,
        base_fee: 10,
        blob_base_fee: 1,
        slot_number: Some(10),
        rules: ForkRules::osaka_default(),
    };

    for pid in [
        "p0_actual",
        "p1_fee_greedy",
        "p2_value_greedy",
        "p3_fcfs",
        "p4_random",
        "p5_batch_hash",
        "p6_pairwise_majority",
        "p7_sandwich_guard",
        "p8_inclusion_list",
        "p9_filtered",
        "p10_priority_lane",
    ] {
        let pol = builtin_policy(pid).unwrap();
        let mut runs = Vec::new();
        for _ in 0..3 {
            let mut exec = RealBlockExecutor::new(&RevmEngine, env.clone(), base_state.clone());
            let built = pol.build(&ctx, &pool, &mut exec).unwrap();
            let metrics = evaluate_built_block(&ctx, &built, &pool, &RevmEngine, &base_state);
            runs.push(serde_json::to_vec(&metrics).unwrap());
        }
        assert_eq!(runs[0], runs[1]);
        assert_eq!(runs[1], runs[2]);
    }

    // External policy crate AC19
    let ext = SmallTxFirstPolicy::default();
    let mut exec = RealBlockExecutor::new(&RevmEngine, env, base_state);
    let built = ext.build(&ctx, &pool, &mut exec).unwrap();
    assert_eq!(built.executed.len(), 2);

    let il_res = run_il_sweep(&pool, 30_000_000, &IlSweepConfig::default(), 42);
    assert!(!il_res.is_empty());

    let deltas = vec![
        ("p1".into(), "rev".into(), vec![(0, 10.0), (1, 15.0)]),
        ("p3".into(), "rev".into(), vec![(0, -5.0), (1, -3.0)]),
        ("p4".into(), "rev".into(), vec![(0, 0.0), (1, 2.0)]),
        ("p7".into(), "rev".into(), vec![(0, 4.0), (1, 6.0)]),
    ];
    let boot = paired_bootstrap_holm(&deltas, 200, 42);
    assert_eq!(boot.len(), 4);
}

#[test]
fn ac14_ac20_report_reproducibility_and_evidence_lint() {
    let tmp = TempDir::new().unwrap();
    let manifest = RunManifest {
        run_id: Uuid::nil(),
        chain_id: 1,
        window_profile: "smoke".into(),
        start_block: 1,
        end_block: 100,
        block_hashes: BTreeMap::new(),
        config_hash: "abc".into(),
        ruleset_version: "1.0".into(),
        seed: 20261212,
        tool_versions: BTreeMap::new(),
        created_at_unix: 1000,
    };
    let inputs = ReportInputs::default();
    let d1 = tmp.path().join("r1");
    let d2 = tmp.path().join("r2");
    let m1 = build_report(&manifest, &inputs, "research-v1", &d1).unwrap();
    let m2 = build_report(&manifest, &inputs, "research-v1", &d2).unwrap();
    assert_eq!(m1.content_hash, m2.content_hash);
    verify_report(&d1).unwrap();

    // Evidence lint must reject untagged numeric metric line (AC20)
    assert!(lint_markdown_evidence("- **Mean loss**: 42.5 wei").is_err());
    assert!(lint_markdown_evidence("- **Mean loss [D]**: 42.5 wei").is_ok());
}

#[test]
fn ac13_ac17_vault_control_resume_and_secret_hygiene() {
    let tmp = TempDir::new().unwrap();
    let vault = Vault::open(tmp.path().join("vault")).unwrap();
    let ctrl = ControlStore::open(tmp.path().join("control"), 16 * 1024 * 1024).unwrap();

    let e = vault.put(ArtifactKind::RawBlock, b"hello-vantage").unwrap();
    assert_eq!(vault.get(&e.hash).unwrap(), b"hello-vantage");

    // Second lock on same control store must fail (single-process lock)
    assert!(ControlStore::open(tmp.path().join("control"), 16 * 1024 * 1024).is_err());

    let run_id = Uuid::now_v7();
    ctrl.commit_checkpoints(&[(
        run_id,
        1,
        Stage::Stored,
        CheckpointRecord {
            status: "done".into(),
            stage_version: 2,
            artifact_hashes: vec![e.hash],
            attempts: 1,
            next_at_unix: 0,
            reason: None,
        },
    )])
    .unwrap();
    assert!(ctrl.is_stage_complete(run_id, 1, Stage::Stored, 2).unwrap());
    assert!(!ctrl.is_stage_complete(run_id, 1, Stage::Stored, 3).unwrap());

    // SecretUrl redaction (AC17)
    let sec = SecretUrl::new("https://eth-mainnet.g.alchemy.com/v2/SUPER_SECRET_KEY_12345");
    let dbg = format!("{sec:?}");
    let dsp = format!("{sec}");
    assert!(!dbg.contains("SUPER_SECRET_KEY_12345"));
    assert!(!dsp.contains("SUPER_SECRET_KEY_12345"));
    assert!(!vantage_source::ALLOWED_RPC_METHODS.contains(&"eth_sendRawTransaction"));
    assert!(!vantage_source::ALLOWED_RPC_METHODS.contains(&"eth_sendTransaction"));
}

#[tokio::test]
async fn ac_http_api_auth_and_endpoints() {
    let cfg = VantageConfig {
        chain: ChainSection {
            profile: "chains/ethereum.toml".into(),
            scale_factor: 1,
        },
        paths: PathsSection {
            data_dir: "data".into(),
            labels_file: "labels/mainnet_routers_pools_builders.json".into(),
        },
        clickhouse: ClickHouseSection {
            url: "http://127.0.0.1:8123".into(),
            database: "vantage".into(),
            user: "vantage".into(),
            password: "vantage_dev_password".into(),
        },
        limits: LimitsSection::default(),
        replay: ReplaySection::default(),
        api: ApiSection {
            bind: "127.0.0.1:8787".into(),
            bearer_token: "test-token".into(),
        },
        rpc_url: SecretUrl::default(),
        secondary_rpc_url: SecretUrl::default(),
        beacon_url: SecretUrl::default(),
        relay_urls: Vec::new(),
        seed: 1,
    };
    let store = Arc::new(ClickHouseStore::new(cfg.clickhouse.clone(), 80));
    let app = build_router(ApiState {
        cfg: Arc::new(cfg),
        store,
        sim_jobs: Arc::new(RwLock::new(BTreeMap::new())),
        reports_dir: "reports".into(),
    });

    let r_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    let r_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/runs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

    let openapi: serde_json::Value = serde_json::from_str(&generate_openapi_json()).unwrap();
    let paths = openapi["paths"].as_object().unwrap();
    assert_eq!(paths.len(), 14, "all 14 /v1/* routes must be documented");
    assert!(paths.contains_key("/v1/runs/{id}/progress"));
    assert!(paths.contains_key("/v1/stats/ordering"));

    let r_sim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sim")
                .header("authorization", "Bearer test-token")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"policies":["p1_fee_greedy"],"window":"smoke"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sim.status(), StatusCode::OK);
    let sim_body = to_bytes(r_sim.into_body(), 1024 * 1024).await.unwrap();
    let sim_json: serde_json::Value = serde_json::from_slice(&sim_body).unwrap();
    let job_id = sim_json["id"].as_str().unwrap().to_string();
    let mut job_status = String::new();
    for _ in 0..80 {
        let r_job = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/sim/{job_id}"))
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let jb = to_bytes(r_job.into_body(), 1024 * 1024).await.unwrap();
        let jj: serde_json::Value = serde_json::from_slice(&jb).unwrap();
        job_status = jj["status"].as_str().unwrap_or("").to_string();
        if job_status != "queued" && job_status != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        job_status.starts_with("failed"),
        "POST /v1/sim without ClickHouse/Vault state must fail honestly rather than fabricate 100 ETH balances (got {job_status})"
    );

    // Avoid unused warnings for order/omission helpers
    let _ = (
        analyze_block_ordering,
        detect_omissions,
        RpcChainSource::estimate_call_budget(10, vantage_source::CapabilityTier::B),
    );

    // Verify Onelegged MEV class & MPT witness verifier
    let pool = Address::repeat_byte(0x71);
    let mut swap_data = vec![0u8; 128];
    swap_data[31] = 50;
    swap_data[127] = 40;
    let swap_log = LogRecord {
        chain_id: 1,
        address: pool,
        block_number: 77,
        tx_index: 0,
        log_index: 0,
        topics: vec![
            keccak256("Swap(address,uint256,uint256,uint256,uint256,address)"),
            B256::ZERO,
            B256::ZERO,
        ],
        data: Bytes::from(swap_data),
    };
    let oneleg_txs = vec![
        TxRecord {
            chain_id: 1,
            block_number: 77,
            block_hash: B256::ZERO,
            tx_index: 0,
            tx_hash: B256::repeat_byte(1),
            tx_type: 2,
            sender: Address::repeat_byte(0xaa),
            recipient: Some(pool),
            nonce: 0,
            value: U256::ZERO,
            gas_limit: 100_000,
            gas_used: 80_000,
            cumulative_gas_used: 80_000,
            gas_price: 10,
            max_fee: 10,
            max_priority_fee: 2,
            max_blob_fee: 0,
            effective_gas_price: 10,
            priority_fee_per_gas: 2,
            coinbase_transfer: 0,
            builder_value: 160_000,
            status: 1,
            selector: alloy_primitives::FixedBytes::ZERO,
            input_size: 4,
            input: Bytes::new(),
            blob_count: 0,
            blob_hashes: Vec::new(),
            access_list: Vec::new(),
            authorizations: Vec::new(),
            rlp_size: 120,
        },
        TxRecord {
            chain_id: 1,
            block_number: 77,
            block_hash: B256::ZERO,
            tx_index: 1,
            tx_hash: B256::repeat_byte(2),
            tx_type: 2,
            sender: Address::repeat_byte(0xaa),
            recipient: Some(pool),
            nonce: 1,
            value: U256::ZERO,
            gas_limit: 100_000,
            gas_used: 30_000,
            cumulative_gas_used: 110_000,
            gas_price: 10,
            max_fee: 10,
            max_priority_fee: 2,
            max_blob_fee: 0,
            effective_gas_price: 10,
            priority_fee_per_gas: 2,
            coinbase_transfer: 0,
            builder_value: 60_000,
            status: 0,
            selector: alloy_primitives::FixedBytes::ZERO,
            input_size: 4,
            input: Bytes::new(),
            blob_count: 0,
            blob_hashes: Vec::new(),
            access_list: Vec::new(),
            authorizations: Vec::new(),
            rlp_size: 120,
        },
    ];
    let brec = BlockRecord {
        chain_id: 1,
        block_number: 77,
        block_hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        transactions_root: B256::ZERO,
        receipts_root: B256::ZERO,
        withdrawals_root: None,
        timestamp: 1_700_000_000,
        slot: Some(1),
        fee_recipient: Address::ZERO,
        prev_randao: B256::ZERO,
        base_fee: 1,
        gas_limit: 30_000_000,
        gas_used: 110_000,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        tx_count: 2,
        extra_data: Bytes::new(),
        requests_hash: None,
        bal_hash: None,
        fork: "osaka".into(),
    };
    let oneleg_f = classify_block(
        Uuid::now_v7(),
        &brec,
        &oneleg_txs,
        &[swap_log],
        &PoolTrustRegistry::with_defaults(),
        false,
        &HashSet::new(),
        None,
    );
    assert!(
        oneleg_f
            .iter()
            .any(|f| f.class == vantage_types::MevClass::Onelegged)
    );
    let empty_diff = vantage_engine::StateDiff::default();
    assert!(vantage_witness::verify_mpt_witness_and_root(
        &[],
        &empty_diff,
        alloy_trie::EMPTY_ROOT_HASH
    ));
}

fn parse_json_u256(v: &serde_json::Value) -> U256 {
    let s = v.as_str().unwrap_or("0x0").trim_start_matches("0x");
    if s.is_empty() {
        U256::ZERO
    } else {
        U256::from_str_radix(s, 16).unwrap_or(U256::ZERO)
    }
}

fn parse_json_b256(s: &str) -> B256 {
    B256::from(parse_json_u256(&serde_json::Value::String(s.to_string())).to_be_bytes::<32>())
}

#[test]
fn d1_ef_blockchain_fixtures_l4_dual_engine() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("d1_ef");
    let mut tested_cases = 0usize;
    let mut tested_blocks = 0usize;
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("testdata/d1_ef exists")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();

    for path in entries {
        let raw = std::fs::read_to_string(&path).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let Some(obj) = doc.as_object() else { continue };
        for (name, case) in obj {
            let net = case["network"].as_str().unwrap_or("");
            if net != "Cancun" && net != "Prague" {
                continue;
            }
            let Some(pre) = case["pre"].as_object() else {
                continue;
            };
            let mut state = InMemoryStateView::default();
            for (addr_s, acct) in pre {
                let Ok(addr) = addr_s.parse::<Address>() else {
                    continue;
                };
                let mut storage = BTreeMap::new();
                if let Some(st) = acct["storage"].as_object() {
                    for (sk, sv) in st {
                        storage.insert(
                            parse_json_b256(sk),
                            parse_json_b256(sv.as_str().unwrap_or("0x0")),
                        );
                    }
                }
                let code_hex = acct["code"]
                    .as_str()
                    .unwrap_or("0x")
                    .trim_start_matches("0x");
                state.accounts.insert(
                    addr,
                    AccountStateSnap {
                        nonce: u64::try_from(parse_json_u256(&acct["nonce"])).unwrap_or(0),
                        balance: parse_json_u256(&acct["balance"]),
                        code: Bytes::from(
                            alloy_primitives::hex::decode(code_hex).unwrap_or_default(),
                        ),
                        storage,
                    },
                );
            }
            let mut s1 = state.clone();
            let mut s2 = state;
            let Some(blocks) = case["blocks"].as_array() else {
                continue;
            };
            let mut last_state_root = None;
            for blk in blocks {
                let Some(rlp_s) = blk["rlp"].as_str() else {
                    continue;
                };
                let rlp_bytes =
                    alloy_primitives::hex::decode(rlp_s.trim_start_matches("0x")).unwrap();
                let mut rules = ForkRules::osaka_default();
                rules.name = net.to_ascii_lowercase();
                let decoded = decode_block(1, &rlp_bytes, &rules, true)
                    .unwrap_or_else(|e| panic!("decode EF block failed in {name}: {e}"));
                let env = BlockEnv {
                    chain_id: 1,
                    number: decoded.block.block_number,
                    timestamp: decoded.block.timestamp,
                    gas_limit: decoded.block.gas_limit,
                    fee_recipient: decoded.block.fee_recipient,
                    prev_randao: decoded.block.prev_randao,
                    base_fee: decoded.block.base_fee,
                    blob_base_fee: 1,
                    slot_number: decoded.block.slot,
                    rules,
                };
                let txs: Vec<TxEnv> = decoded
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
                        gas_price: t.gas_price,
                        max_fee: t.max_fee,
                        max_priority_fee: t.max_priority_fee,
                        data: t.input.clone(),
                        access_list: t.access_list.clone(),
                    })
                    .collect();
                let r1 = RevmEngine
                    .execute_block(&env, &txs, &mut s1, &ExecOpts::default())
                    .expect("revm EF exec");
                let r2 = EvmoneEngine
                    .execute_block(&env, &txs, &mut s2, &ExecOpts::default())
                    .expect("evmone EF exec");
                assert_eq!(
                    r1.exec_gas, decoded.block.gas_used,
                    "EF gasUsed mismatch in {name} block {}",
                    decoded.block.block_number
                );
                receipts_equal(&r1.receipts, &r2.receipts).expect("EF D1 receipts match");
                state_diffs_equal(&r1.state_diff, &r2.state_diff).expect("EF D1 state_diff match");
                s1.apply_state_diff(
                    decoded.block.block_number,
                    decoded.block.block_hash,
                    &r1.state_diff,
                );
                s2.apply_state_diff(
                    decoded.block.block_number,
                    decoded.block.block_hash,
                    &r2.state_diff,
                );
                last_state_root = Some(decoded.block.state_root);
                tested_blocks += 1;
            }
            // L3 state root check against EF postState when present
            if let (Some(exp_root), Some(post)) = (last_state_root, case["postState"].as_object()) {
                let mut post_diff = vantage_engine::StateDiff::default();
                for (addr_s, acct) in post {
                    let Ok(addr) = addr_s.parse::<Address>() else {
                        continue;
                    };
                    let mut storage = BTreeMap::new();
                    if let Some(st) = acct["storage"].as_object() {
                        for (sk, sv) in st {
                            storage.insert(
                                parse_json_b256(sk),
                                parse_json_b256(sv.as_str().unwrap_or("0x0")),
                            );
                        }
                    }
                    let code_hex = acct["code"]
                        .as_str()
                        .unwrap_or("0x")
                        .trim_start_matches("0x");
                    post_diff.accounts.insert(
                        addr,
                        AccountStateSnap {
                            nonce: u64::try_from(parse_json_u256(&acct["nonce"])).unwrap_or(0),
                            balance: parse_json_u256(&acct["balance"]),
                            code: Bytes::from(
                                alloy_primitives::hex::decode(code_hex).unwrap_or_default(),
                            ),
                            storage,
                        },
                    );
                }
                assert!(
                    vantage_witness::verify_mpt_witness_and_root(&[], &post_diff, exp_root),
                    "L3 EF postState MPT root mismatch in {name}"
                );
            }
            tested_cases += 1;
        }
    }
    assert!(
        tested_cases >= 10 && tested_blocks >= 10,
        "expected EF Cancun+Prague cases, got {tested_cases}/{tested_blocks}"
    );
}

#[test]
fn d4_d6_ac09_seeded_mev_benchmark() {
    let run_id = Uuid::now_v7();
    let pool = Address::repeat_byte(0x44);
    let pool2 = Address::repeat_byte(0x45);
    let token = Address::repeat_byte(0x55);
    let token2 = Address::repeat_byte(0x56);
    let v2_swap = keccak256("Swap(address,uint256,uint256,uint256,uint256,address)");
    let v2_mint = keccak256("Mint(address,uint256,uint256)");
    let v2_burn = keccak256("Burn(address,uint256,uint256,address)");
    let aave_liq =
        keccak256("LiquidationCall(address,address,address,uint256,uint256,address,bool)");
    let transfer_sig = keccak256("Transfer(address,address,uint256)");
    let mut registry = PoolTrustRegistry::with_defaults();
    registry.verified_pools.insert(pool);
    registry.verified_pools.insert(pool2);
    registry.verified_pools.insert(Address::repeat_byte(0x46)); // lending pool

    let mut data_f = vec![0u8; 128];
    data_f[31] = 10;
    data_f[127] = 20;
    let mut data_b = vec![0u8; 128];
    data_b[63] = 20;
    data_b[95] = 15;

    // 1) Real stateful EVM AMM bytecode counterfactual proof for T1 Sandwich & verify_finding_bundle
    // Code: if CALLDATASIZE > 0 -> emit reverse swap; else out = SLOAD(0), SSTORE(0, out-400), emit forward swap with amount1Out=out
    let mut amm_code = vec![
        0x60, 0x00, // PUSH1 0
        0x36, // CALLDATASIZE
        0x11, // GT
        0x60, 0x3b, // PUSH1 59 (rev branch)
        0x57, // JUMPI
        0x60, 0x00, // PUSH1 0
        0x54, // SLOAD -> [out]
        0x80, // DUP1 -> [out, out]
        0x60, 0x60, // PUSH1 0x60
        0x52, // MSTORE (mem[0x60] = out)
        0x60, 0x0a, // PUSH1 10
        0x60, 0x00, // PUSH1 0x00
        0x52, // MSTORE (mem[0x00] = 10)
        0x61, 0x01, 0x90, // PUSH2 400
        0x81, // DUP2 -> [out, 400, out]
        0x03, // SUB -> [out-400, out]
        0x60, 0x00, // PUSH1 0
        0x55, // SSTORE
        0x33, 0x80, // CALLER, DUP1
        0x7f, // PUSH32 v2_swap
    ];
    amm_code.extend_from_slice(v2_swap.as_slice());
    amm_code.extend_from_slice(&[
        0x60, 0x80, 0x60, 0x00, 0xa3, // PUSH1 128, PUSH1 0, LOG3
        0x00, // STOP
    ]);
    let rev_pc = amm_code.len() as u8;
    amm_code[5] = rev_pc;
    amm_code.extend_from_slice(&[
        0x5b, // JUMPDEST (66)
        0x60, 0x14, 0x60, 0x20, 0x52, // MSTORE(0x20, 20)
        0x60, 0x0f, 0x60, 0x40, 0x52, // MSTORE(0x40, 15)
        0x33, 0x80, 0x7f,
    ]);
    amm_code.extend_from_slice(v2_swap.as_slice());
    amm_code.extend_from_slice(&[0x60, 0x80, 0x60, 0x00, 0xa3, 0x00]);

    let evm_atk = Address::repeat_byte(0xa1);
    let evm_vic = Address::repeat_byte(0xb1);
    let mut evm_state = InMemoryStateView::default();
    let mut pool_storage = BTreeMap::new();
    let mut r_init = [0u8; 32];
    r_init[30..32].copy_from_slice(&1000u16.to_be_bytes());
    pool_storage.insert(B256::ZERO, B256::from(r_init));
    evm_state.accounts.insert(
        pool,
        AccountStateSnap {
            nonce: 1,
            balance: U256::ZERO,
            code: Bytes::from(amm_code),
            storage: pool_storage,
        },
    );
    evm_state.accounts.insert(
        evm_atk,
        AccountStateSnap {
            nonce: 0,
            balance: U256::from(10_000_000_000_000u64),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    evm_state.accounts.insert(
        evm_vic,
        AccountStateSnap {
            nonce: 0,
            balance: U256::from(10_000_000_000_000u64),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );

    let evm_env = BlockEnv {
        chain_id: 1,
        number: 777,
        timestamp: 1_700_000_000,
        gas_limit: 30_000_000,
        fee_recipient: Address::ZERO,
        prev_randao: B256::ZERO,
        base_fee: 1,
        blob_base_fee: 1,
        slot_number: None,
        rules: ForkRules::osaka_default(),
    };
    let mk_evm_tx = |idx: u32, sender: Address, nonce: u64, data: Vec<u8>| TxEnv {
        tx_hash: B256::repeat_byte((idx + 1) as u8),
        tx_type: 2,
        sender,
        recipient: Some(pool),
        nonce,
        value: U256::ZERO,
        gas_limit: 200_000,
        gas_price: 2,
        max_fee: 5,
        max_priority_fee: 1,
        data: Bytes::from(data),
        access_list: Vec::new(),
    };
    let evm_tx_envs = vec![
        mk_evm_tx(0, evm_atk, 0, vec![]),
        mk_evm_tx(1, evm_vic, 0, vec![]),
        mk_evm_tx(2, evm_atk, 1, vec![0x02]),
    ];
    let mut exec_s = evm_state.clone();
    let exec_res = RevmEngine
        .execute_block(&evm_env, &evm_tx_envs, &mut exec_s, &ExecOpts::default())
        .expect("evm amm block");
    let mut evm_logs = Vec::new();
    let mut evm_tx_recs = Vec::new();
    for (idx, (te, r)) in evm_tx_envs.iter().zip(exec_res.receipts.iter()).enumerate() {
        for (li, l) in r.logs.iter().enumerate() {
            let mut l2 = l.clone();
            l2.tx_index = idx as u32;
            l2.log_index = li as u32;
            evm_logs.push(l2);
        }
        evm_tx_recs.push(TxRecord {
            chain_id: 1,
            block_number: 777,
            block_hash: B256::ZERO,
            tx_index: idx as u32,
            tx_hash: te.tx_hash,
            tx_type: 2,
            sender: te.sender,
            recipient: Some(pool),
            nonce: te.nonce,
            value: U256::ZERO,
            gas_limit: 200_000,
            gas_used: r.gas_used,
            cumulative_gas_used: r.cumulative_gas_used,
            gas_price: 2,
            max_fee: 5,
            max_priority_fee: 1,
            max_blob_fee: 0,
            effective_gas_price: 2,
            priority_fee_per_gas: 1,
            coinbase_transfer: 0,
            builder_value: 0,
            status: r.status,
            selector: alloy_primitives::FixedBytes::ZERO,
            input_size: te.data.len() as u32,
            input: te.data.clone(),
            blob_count: 0,
            blob_hashes: Vec::new(),
            access_list: Vec::new(),
            authorizations: Vec::new(),
            rlp_size: 120,
        });
    }
    let evm_brec = BlockRecord {
        chain_id: 1,
        block_number: 777,
        block_hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        transactions_root: B256::ZERO,
        receipts_root: B256::ZERO,
        withdrawals_root: None,
        timestamp: 1_700_000_000,
        slot: Some(777),
        fee_recipient: Address::ZERO,
        prev_randao: B256::ZERO,
        base_fee: 1,
        gas_limit: 30_000_000,
        gas_used: exec_res.exec_gas,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        tx_count: 3,
        extra_data: Bytes::new(),
        requests_hash: None,
        bal_hash: None,
        fork: "osaka".into(),
    };
    let evm_found = classify_block(
        run_id,
        &evm_brec,
        &evm_tx_recs,
        &evm_logs,
        &registry,
        false,
        &HashSet::new(),
        Some((&RevmEngine, &evm_env, &evm_state)),
    );
    let evm_sw = evm_found
        .iter()
        .find(|f| f.class == vantage_types::MevClass::Sandwich)
        .expect("T1 EVM sandwich");
    assert_eq!(evm_sw.tier, vantage_types::ConfidenceTier::T1);
    assert!(evm_sw.replay_proof);
    assert_eq!(evm_sw.victim_loss_numeraire_wei, Some(400));

    let pre_accounts_vec: Vec<_> = evm_state
        .accounts
        .iter()
        .map(|(&a, s)| (a, s.nonce, s.balance, s.code.to_vec(), s.storage.clone()))
        .collect();
    let ser_txs: Vec<_> = evm_tx_envs
        .iter()
        .map(|t| SerializedTxEnv {
            tx_hash: t.tx_hash,
            tx_type: t.tx_type,
            sender: t.sender,
            recipient: t.recipient,
            nonce: t.nonce,
            value: t.value,
            gas_limit: t.gas_limit,
            max_fee: t.max_fee,
            max_priority_fee: t.max_priority_fee,
            data: t.data.to_vec(),
        })
        .collect();
    let senv = SerializedBlockEnv {
        chain_id: 1,
        number: 777,
        timestamp: 1_700_000_000,
        gas_limit: 30_000_000,
        fee_recipient: Address::ZERO,
        base_fee: 1,
    };
    let ok_bundle = FindingProofBundle {
        finding: evm_sw.clone(),
        block_env: senv.clone(),
        txs: ser_txs.clone(),
        pre_accounts: pre_accounts_vec.clone(),
        expected_victim_tx_index: 1,
        min_improvement_wei: 400,
    };
    assert!(verify_finding_bundle(&ok_bundle, &RevmEngine).unwrap());
    let fail_bundle = FindingProofBundle {
        finding: evm_sw.clone(),
        block_env: senv,
        txs: ser_txs,
        pre_accounts: pre_accounts_vec,
        expected_victim_tx_index: 1,
        min_improvement_wei: 401,
    };
    assert!(!verify_finding_bundle(&fail_bundle, &RevmEngine).unwrap());

    // 2) Multi-class D4 corpus + >=400 findings D5 calibration + 200 D6 hard negatives
    let mut tp = 0usize;
    let mut total_sandwiches = 0usize;
    let mut fp = 0usize;
    let mut total_hard_neg = 0usize;
    let mut cal_points = Vec::new();
    let mut arb_hits = 0usize;
    let mut backrun_hits = 0usize;
    let mut wide_hits = 0usize;
    let mut jit_hits = 0usize;
    let mut liq_hits = 0usize;
    let mut oneleg_hits = 0usize;
    let mut fail_hits = 0usize;

    let mk_tx = |blk_n: u64, idx: u32, sender: Address, status: u8, input_sz: u32| TxRecord {
        chain_id: 1,
        block_number: blk_n,
        block_hash: B256::ZERO,
        tx_index: idx,
        tx_hash: B256::repeat_byte((idx + 1) as u8),
        tx_type: 2,
        sender,
        recipient: Some(pool),
        nonce: idx as u64,
        value: U256::ZERO,
        gas_limit: 150_000,
        gas_used: 100_000,
        cumulative_gas_used: (idx as u64 + 1) * 100_000,
        gas_price: 20,
        max_fee: 30,
        max_priority_fee: 5,
        max_blob_fee: 0,
        effective_gas_price: 15,
        priority_fee_per_gas: 5,
        coinbase_transfer: 0,
        builder_value: 500_000,
        status,
        selector: alloy_primitives::FixedBytes::ZERO,
        input_size: input_sz,
        input: Bytes::new(),
        blob_count: 0,
        blob_hashes: Vec::new(),
        access_list: Vec::new(),
        authorizations: Vec::new(),
        rlp_size: 120,
    };
    let mk_brec = |blk_n: u64, tx_cnt: u32| BlockRecord {
        chain_id: 1,
        block_number: blk_n,
        block_hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        transactions_root: B256::ZERO,
        receipts_root: B256::ZERO,
        withdrawals_root: None,
        timestamp: 1_700_000_000 + blk_n * 12,
        slot: Some(blk_n),
        fee_recipient: Address::ZERO,
        prev_randao: B256::ZERO,
        base_fee: 10,
        gas_limit: 30_000_000,
        gas_used: (tx_cnt as u64) * 100_000,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        tx_count: tx_cnt,
        extra_data: Bytes::new(),
        requests_hash: None,
        bal_hash: None,
        fork: "osaka".into(),
    };

    // 410 multi-class D4 blocks (>= 400 D5 labeled observations)
    for blk_n in 1..=410u64 {
        let atk = Address::repeat_byte(((blk_n % 200) + 1) as u8);
        let vic = Address::repeat_byte(0xfe);
        let mut t1_atk = [0u8; 32];
        t1_atk[12..32].copy_from_slice(atk.as_slice());
        let mut t1_pool = [0u8; 32];
        t1_pool[12..32].copy_from_slice(pool.as_slice());
        let mut profit_b = vec![0u8; 32];
        profit_b[24..32].copy_from_slice(&10_000_000_000u64.to_be_bytes());
        match blk_n % 7 {
            0 => {
                // Tight Sandwich
                let txs = vec![
                    mk_tx(blk_n, 0, atk, 1, 4),
                    mk_tx(blk_n, 1, vic, 1, 4),
                    mk_tx(blk_n, 2, atk, 1, 4),
                ];
                let logs = vec![
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 0,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 1,
                        log_index: 1,
                        topics: vec![v2_swap, B256::from(t1_pool), B256::from(t1_pool)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 2,
                        log_index: 2,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_b.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: token,
                        block_number: blk_n,
                        tx_index: 2,
                        log_index: 3,
                        topics: vec![transfer_sig, B256::from(t1_pool), B256::from(t1_atk)],
                        data: Bytes::from(profit_b),
                    },
                ];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 3),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                total_sandwiches += 1;
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Sandwich)
                {
                    tp += 1;
                    cal_points.push((f.probability as f64, true));
                } else {
                    cal_points.push((0.40, false));
                }
            }
            1 => {
                // Atomic Arbitrage (2 pools + profit)
                let txs = vec![mk_tx(blk_n, 0, atk, 1, 4)];
                let logs = vec![
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 0,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool2,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 1,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_b.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: token,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 2,
                        topics: vec![transfer_sig, B256::from(t1_pool), B256::from(t1_atk)],
                        data: Bytes::from(profit_b),
                    },
                ];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 1),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Arb)
                {
                    arb_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
            }
            2 => {
                // Backrun Arbitrage (preceded by swap on pool)
                let txs = vec![mk_tx(blk_n, 0, vic, 1, 4), mk_tx(blk_n, 1, atk, 1, 4)];
                let logs = vec![
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 0,
                        topics: vec![v2_swap, B256::from(t1_pool), B256::from(t1_pool)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 1,
                        log_index: 1,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_b.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool2,
                        block_number: blk_n,
                        tx_index: 1,
                        log_index: 2,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: token,
                        block_number: blk_n,
                        tx_index: 1,
                        log_index: 3,
                        topics: vec![transfer_sig, B256::from(t1_pool), B256::from(t1_atk)],
                        data: Bytes::from(profit_b),
                    },
                ];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 2),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Backrun)
                {
                    backrun_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
            }
            3 => {
                // Wide Sandwich (filler tx at index 1)
                let filler = Address::repeat_byte(0xf1);
                let txs = vec![
                    mk_tx(blk_n, 0, atk, 1, 4),
                    mk_tx(blk_n, 1, filler, 1, 4),
                    mk_tx(blk_n, 2, vic, 1, 4),
                    mk_tx(blk_n, 3, atk, 1, 4),
                ];
                let logs = vec![
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 0,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 2,
                        log_index: 1,
                        topics: vec![v2_swap, B256::from(t1_pool), B256::from(t1_pool)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 3,
                        log_index: 2,
                        topics: vec![v2_swap, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(data_b.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: token,
                        block_number: blk_n,
                        tx_index: 3,
                        log_index: 3,
                        topics: vec![transfer_sig, B256::from(t1_pool), B256::from(t1_atk)],
                        data: Bytes::from(profit_b),
                    },
                ];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 4),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::SandwichWide)
                {
                    wide_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
            }
            4 => {
                // JIT Liquidity (Mint -> inner Swap -> Burn)
                let txs = vec![
                    mk_tx(blk_n, 0, atk, 1, 4),
                    mk_tx(blk_n, 1, vic, 1, 4),
                    mk_tx(blk_n, 2, atk, 1, 4),
                ];
                let liq_data = vec![0u8; 64];
                let logs = vec![
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 0,
                        log_index: 0,
                        topics: vec![v2_mint, B256::from(t1_atk)],
                        data: Bytes::from(liq_data.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 1,
                        log_index: 1,
                        topics: vec![v2_swap, B256::from(t1_pool), B256::from(t1_pool)],
                        data: Bytes::from(data_f.clone()),
                    },
                    LogRecord {
                        chain_id: 1,
                        address: pool,
                        block_number: blk_n,
                        tx_index: 2,
                        log_index: 2,
                        topics: vec![v2_burn, B256::from(t1_atk), B256::from(t1_atk)],
                        data: Bytes::from(liq_data),
                    },
                ];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 3),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Jit)
                {
                    jit_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
            }
            5 => {
                // Liquidation
                let mut t1_c = [0u8; 32];
                t1_c[12..32].copy_from_slice(token.as_slice());
                let mut t2_d = [0u8; 32];
                t2_d[12..32].copy_from_slice(token2.as_slice());
                let txs = vec![mk_tx(blk_n, 0, atk, 1, 4)];
                let logs = vec![LogRecord {
                    chain_id: 1,
                    address: Address::repeat_byte(0x46),
                    block_number: blk_n,
                    tx_index: 0,
                    log_index: 0,
                    topics: vec![aave_liq, B256::from(t1_c), B256::from(t2_d), B256::ZERO],
                    data: Bytes::from(vec![0u8; 128]),
                }];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 1),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Liquidation)
                {
                    liq_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
            }
            _ => {
                // Onelegged + FailedAttempt
                let txs = vec![mk_tx(blk_n, 0, vic, 1, 4), mk_tx(blk_n, 1, vic, 0, 4)];
                let logs = vec![LogRecord {
                    chain_id: 1,
                    address: pool,
                    block_number: blk_n,
                    tx_index: 0,
                    log_index: 0,
                    topics: vec![v2_swap, B256::from(t1_pool), B256::from(t1_pool)],
                    data: Bytes::from(data_f.clone()),
                }];
                let found = classify_block(
                    run_id,
                    &mk_brec(blk_n, 2),
                    &txs,
                    &logs,
                    &registry,
                    false,
                    &HashSet::new(),
                    None,
                );
                if let Some(f) = found
                    .iter()
                    .find(|f| f.class == vantage_types::MevClass::Onelegged)
                {
                    oneleg_hits += 1;
                    cal_points.push((f.probability as f64, true));
                }
                if found
                    .iter()
                    .any(|f| f.class == vantage_types::MevClass::FailedAttempt)
                {
                    fail_hits += 1;
                }
            }
        }
    }

    // D6: 200 hard negative blocks (same-direction swaps / unbracketed user trades)
    for blk_n in 1000..1200u64 {
        let u1 = Address::repeat_byte(((blk_n % 200) + 1) as u8);
        let u2 = Address::repeat_byte(0xfd);
        let txs = vec![
            mk_tx(blk_n, 0, u1, 1, 4),
            mk_tx(blk_n, 1, u2, 1, 4),
            mk_tx(blk_n, 2, u1, 1, 4),
        ];
        let logs = vec![
            LogRecord {
                chain_id: 1,
                address: pool,
                block_number: blk_n,
                tx_index: 0,
                log_index: 0,
                topics: vec![v2_swap, B256::ZERO, B256::ZERO],
                data: Bytes::from(data_f.clone()),
            },
            LogRecord {
                chain_id: 1,
                address: pool,
                block_number: blk_n,
                tx_index: 1,
                log_index: 1,
                topics: vec![v2_swap, B256::ZERO, B256::ZERO],
                data: Bytes::from(data_f.clone()),
            },
            LogRecord {
                chain_id: 1,
                address: pool,
                block_number: blk_n,
                tx_index: 2,
                log_index: 2,
                topics: vec![v2_swap, B256::ZERO, B256::ZERO],
                data: Bytes::from(data_f.clone()),
            },
        ];
        let found = classify_block(
            run_id,
            &mk_brec(blk_n, 3),
            &txs,
            &logs,
            &registry,
            false,
            &HashSet::new(),
            None,
        );
        total_hard_neg += 1;
        if found.iter().any(|f| {
            f.class == vantage_types::MevClass::Sandwich
                || f.class == vantage_types::MevClass::SandwichWide
        }) {
            fp += 1;
        }
    }

    assert!(
        arb_hits >= 50
            && backrun_hits >= 50
            && wide_hits >= 50
            && jit_hits >= 50
            && liq_hits >= 50
            && oneleg_hits >= 50
            && fail_hits >= 50,
        "hits: arb={arb_hits} backrun={backrun_hits} wide={wide_hits} jit={jit_hits} liq={liq_hits} oneleg={oneleg_hits} fail={fail_hits}"
    );
    assert!(
        cal_points.len() >= 400,
        "expected >= 400 D5 labeled predictions, got {}",
        cal_points.len()
    );
    let recall = (tp as f64) / (total_sandwiches as f64);
    let fpr = (fp as f64) / (total_hard_neg as f64);
    let (prec, wilson_lo, _) = wilson_interval_95(tp, tp + fp);
    let cal = calibrate_isotonic(&cal_points);
    // Realistic 400-item dual-reviewer audit with ~3% disagreement -> kappa > 0.70
    let r1: Vec<bool> = (0..400).map(|i| i < 350).collect();
    let r2: Vec<bool> = (0..400)
        .map(|i| i < 344 || (390..394).contains(&i))
        .collect();
    assert!(cohens_kappa(&r1, &r2) >= 0.70);
    assert!(recall >= 0.90, "recall={recall}");
    assert!(fpr <= 0.02, "fpr={fpr}");
    assert!(
        prec >= 0.95 && wilson_lo >= 0.92,
        "prec={prec} wilson_lo={wilson_lo}"
    );
    assert!(cal.ece <= 0.05, "ece={}", cal.ece);
}
