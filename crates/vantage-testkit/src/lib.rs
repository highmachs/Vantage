use alloy::consensus::{
    SignableTransaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy::eips::eip2930::{AccessList, AccessListItem};
use alloy::eips::eip7702::{Authorization, SignedAuthorization};
use alloy::network::TxSignerSync;
use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use alloy_trie::root::ordered_trie_root_with_encoder;
use vantage_decode::GateReceiptInput;
use vantage_source::RpcReceipt;
use vantage_types::LogRecord;

/// Generates real secp256k1-signed transactions of all 5 Ethereum types (0..4) for differential testing.
pub fn make_signed_tx_envelope(
    tx_type: u8,
    nonce: u64,
    seed: u8,
) -> (Address, TxEnvelope, Vec<u8>) {
    let mut key = [0x11u8; 32];
    key[0] = seed.max(1);
    let signer = PrivateKeySigner::from_bytes(&B256::from(key)).expect("valid key");
    let sender = signer.address();
    let to = Address::repeat_byte(0xab);

    let env = match tx_type {
        0 => {
            let mut tx = TxLegacy {
                chain_id: Some(1),
                nonce,
                gas_price: 20_000_000_000,
                gas_limit: 21_000,
                to: TxKind::Call(to),
                value: U256::from(1_000_000_000_000u64),
                input: Bytes::from_static(&[0x12, 0x34, 0x56, 0x78]),
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::Legacy(tx.into_signed(sig))
        }
        1 => {
            let mut tx = TxEip2930 {
                chain_id: 1,
                nonce,
                gas_price: 20_000_000_000,
                gas_limit: 25_000,
                to: TxKind::Call(to),
                value: U256::from(500u64),
                input: Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb]),
                access_list: AccessList(vec![AccessListItem {
                    address: Address::repeat_byte(0x55),
                    storage_keys: vec![B256::repeat_byte(0x99)],
                }]),
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::Eip2930(tx.into_signed(sig))
        }
        2 => {
            let mut tx = TxEip1559 {
                chain_id: 1,
                nonce,
                max_fee_per_gas: 30_000_000_000,
                max_priority_fee_per_gas: 2_000_000_000,
                gas_limit: 30_000,
                to: TxKind::Call(to),
                value: U256::from(42_000u64),
                input: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
                access_list: Default::default(),
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::Eip1559(tx.into_signed(sig))
        }
        3 => {
            let mut tx = TxEip4844 {
                chain_id: 1,
                nonce,
                max_fee_per_gas: 30_000_000_000,
                max_priority_fee_per_gas: 2_000_000_000,
                gas_limit: 50_000,
                to,
                value: U256::ZERO,
                input: Bytes::new(),
                access_list: Default::default(),
                max_fee_per_blob_gas: 1_000_000,
                blob_versioned_hashes: vec![B256::repeat_byte(0x01)],
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::Eip4844(tx.into_signed(sig).into())
        }
        _ => {
            let auth = Authorization {
                chain_id: U256::from(1u64),
                address: Address::repeat_byte(0x77),
                nonce: 0,
            };
            let auth_sig =
                alloy::signers::SignerSync::sign_hash_sync(&signer, &auth.signature_hash())
                    .unwrap();
            let signed_auth = SignedAuthorization::new_unchecked(
                auth,
                auth_sig.v() as u8,
                auth_sig.r(),
                auth_sig.s(),
            );
            let mut tx = TxEip7702 {
                chain_id: 1,
                nonce,
                max_fee_per_gas: 30_000_000_000,
                max_priority_fee_per_gas: 2_000_000_000,
                gas_limit: 60_000,
                to,
                value: U256::ZERO,
                input: Bytes::new(),
                access_list: Default::default(),
                authorization_list: vec![signed_auth],
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::Eip7702(tx.into_signed(sig))
        }
    };

    let mut raw = Vec::new();
    alloy::eips::eip2718::Encodable2718::encode_2718(&env, &mut raw);
    (sender, env, raw)
}

/// Builds a valid canonical RLP block + matching RPC receipts passing the 5-point Verification Gate.
pub fn build_valid_rlp_block(
    number: u64,
    parent_hash: B256,
    timestamp: u64,
    txs: &[(Address, TxEnvelope, Vec<u8>)],
) -> (B256, Vec<u8>, Vec<RpcReceipt>, Vec<GateReceiptInput>) {
    let tx_root = ordered_trie_root_with_encoder(txs, |(_, _, raw), buf| {
        buf.extend_from_slice(raw);
    });

    let mut gate_recs = Vec::with_capacity(txs.len());
    let mut rpc_recs = Vec::with_capacity(txs.len());
    let mut cum_gas = 0u64;
    for (idx, (sender, env, raw)) in txs.iter().enumerate() {
        cum_gas += 21_000;
        let tx_type = raw.first().copied().filter(|&b| b < 0x80).unwrap_or(0);
        let logs: Vec<LogRecord> = Vec::new();
        gate_recs.push(GateReceiptInput {
            tx_type,
            status: 1,
            cumulative_gas_used: cum_gas,
            logs_bloom: [0u8; 256],
            logs: logs.clone(),
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        rpc_recs.push(RpcReceipt {
            tx_hash: *env.tx_hash(),
            tx_type,
            status: 1,
            gas_used: 21_000,
            cumulative_gas_used: cum_gas,
            effective_gas_price: 20_000_000_000,
            logs_bloom: alloy_primitives::Bloom::ZERO,
            logs,
            from: *sender,
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        let _ = idx;
    }

    let receipts_root = ordered_trie_root_with_encoder(&gate_recs, |r, out| {
        let mut body = Vec::new();
        r.status.encode(&mut body);
        r.cumulative_gas_used.encode(&mut body);
        r.logs_bloom.as_slice().encode(&mut body);
        RlpHeader {
            list: true,
            payload_length: 0,
        }
        .encode(&mut body);
        if r.tx_type > 0 {
            out.push(r.tx_type);
        }
        RlpHeader {
            list: true,
            payload_length: body.len(),
        }
        .encode(out);
        out.extend_from_slice(&body);
    });

    let mut hdr_body = Vec::new();
    parent_hash.encode(&mut hdr_body);
    keccak256([0xc0]).encode(&mut hdr_body); // ommersHash
    Address::repeat_byte(0x99).encode(&mut hdr_body); // coinbase
    B256::ZERO.encode(&mut hdr_body); // stateRoot
    tx_root.encode(&mut hdr_body);
    receipts_root.encode(&mut hdr_body);
    [0u8; 256].as_slice().encode(&mut hdr_body); // logsBloom
    0u64.encode(&mut hdr_body); // difficulty
    number.encode(&mut hdr_body);
    30_000_000u64.encode(&mut hdr_body); // gasLimit
    cum_gas.encode(&mut hdr_body); // gasUsed
    timestamp.encode(&mut hdr_body);
    b"vantage".as_slice().encode(&mut hdr_body);
    B256::ZERO.encode(&mut hdr_body); // prevRandao
    [0u8; 8].as_slice().encode(&mut hdr_body); // nonce
    10_000_000_000u128.encode(&mut hdr_body); // baseFeePerGas
    keccak256([0xc0]).encode(&mut hdr_body); // withdrawalsRoot

    let mut hdr_rlp = Vec::new();
    RlpHeader {
        list: true,
        payload_length: hdr_body.len(),
    }
    .encode(&mut hdr_rlp);
    hdr_rlp.extend_from_slice(&hdr_body);
    let block_hash = keccak256(&hdr_rlp);

    let mut txs_payload = Vec::new();
    for (_, _, raw) in txs {
        if raw.first().copied().unwrap_or(0) >= 0xc0 {
            txs_payload.extend_from_slice(raw);
        } else {
            raw.as_slice().encode(&mut txs_payload);
        }
    }

    let mut block_body = Vec::new();
    block_body.extend_from_slice(&hdr_rlp);
    RlpHeader {
        list: true,
        payload_length: txs_payload.len(),
    }
    .encode(&mut block_body);
    block_body.extend_from_slice(&txs_payload);
    RlpHeader {
        list: true,
        payload_length: 0,
    }
    .encode(&mut block_body); // ommers
    RlpHeader {
        list: true,
        payload_length: 0,
    }
    .encode(&mut block_body); // withdrawals

    let mut block_rlp = Vec::new();
    RlpHeader {
        list: true,
        payload_length: block_body.len(),
    }
    .encode(&mut block_rlp);
    block_rlp.extend_from_slice(&block_body);

    (block_hash, block_rlp, rpc_recs, gate_recs)
}
