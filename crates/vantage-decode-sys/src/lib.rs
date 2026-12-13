#[cxx::bridge(namespace = "vantage")]
pub mod ffi {
    pub struct ForkRules {
        pub fork_id: u16,
        pub has_blob_fields: bool,
        pub has_bal_hash: bool,
        pub has_slot_number: bool,
    }

    unsafe extern "C++" {
        include!("bridge.hpp");

        type DecodedBlockBridge;

        fn decode_block_ffi(
            rlp: &[u8],
            rules: &ForkRules,
            recover_senders: bool,
        ) -> Result<UniquePtr<DecodedBlockBridge>>;

        fn decode_single_tx_ffi(
            raw_tx: &[u8],
            recover_sender: bool,
        ) -> Result<UniquePtr<DecodedBlockBridge>>;

        fn block_number(b: &DecodedBlockBridge) -> u64;
        fn block_timestamp(b: &DecodedBlockBridge) -> u64;
        fn block_gas_limit(b: &DecodedBlockBridge) -> u64;
        fn block_gas_used(b: &DecodedBlockBridge) -> u64;
        fn block_base_fee_lo(b: &DecodedBlockBridge) -> u64;
        fn block_base_fee_hi(b: &DecodedBlockBridge) -> u64;
        fn block_blob_gas_used(b: &DecodedBlockBridge) -> u64;
        fn block_excess_blob_gas(b: &DecodedBlockBridge) -> u64;
        fn block_slot_number(b: &DecodedBlockBridge) -> u64;
        fn block_has_bal_hash(b: &DecodedBlockBridge) -> bool;
        fn block_has_slot_number(b: &DecodedBlockBridge) -> bool;
        fn block_has_withdrawals_root(b: &DecodedBlockBridge) -> bool;
        fn block_hash(b: &DecodedBlockBridge) -> &[u8];
        fn parent_hash(b: &DecodedBlockBridge) -> &[u8];
        fn fee_recipient(b: &DecodedBlockBridge) -> &[u8];
        fn state_root(b: &DecodedBlockBridge) -> &[u8];
        fn transactions_root(b: &DecodedBlockBridge) -> &[u8];
        fn receipts_root(b: &DecodedBlockBridge) -> &[u8];
        fn withdrawals_root(b: &DecodedBlockBridge) -> &[u8];
        fn prev_randao(b: &DecodedBlockBridge) -> &[u8];
        fn bal_hash(b: &DecodedBlockBridge) -> &[u8];
        fn extra_data(b: &DecodedBlockBridge) -> &[u8];

        fn tx_count(b: &DecodedBlockBridge) -> usize;
        fn tx_hashes(b: &DecodedBlockBridge) -> &[u8];
        fn tx_types(b: &DecodedBlockBridge) -> &[u8];
        fn senders(b: &DecodedBlockBridge) -> &[u8];
        fn recipients(b: &DecodedBlockBridge) -> &[u8];
        fn has_recipient(b: &DecodedBlockBridge) -> &[u8];
        fn nonces(b: &DecodedBlockBridge) -> &[u64];
        fn values_be32(b: &DecodedBlockBridge) -> &[u8];
        fn gas_limits(b: &DecodedBlockBridge) -> &[u64];
        fn gas_prices_be16(b: &DecodedBlockBridge) -> &[u8];
        fn max_fees_be16(b: &DecodedBlockBridge) -> &[u8];
        fn max_prio_fees_be16(b: &DecodedBlockBridge) -> &[u8];
        fn max_blob_fees_be16(b: &DecodedBlockBridge) -> &[u8];
        fn selectors(b: &DecodedBlockBridge) -> &[u8];
        fn input_sizes(b: &DecodedBlockBridge) -> &[u32];
        fn input_offsets(b: &DecodedBlockBridge) -> &[u32];
        fn input_data(b: &DecodedBlockBridge) -> &[u8];
        fn blob_counts(b: &DecodedBlockBridge) -> &[u8];
        fn blob_hashes(b: &DecodedBlockBridge) -> &[u8];
        fn auth_counts(b: &DecodedBlockBridge) -> &[u32];
        fn rlp_sizes(b: &DecodedBlockBridge) -> &[u32];
        fn encoded_tx_offsets(b: &DecodedBlockBridge) -> &[u32];
        fn encoded_tx_bytes(b: &DecodedBlockBridge) -> &[u8];

        fn auth_tx_indices(b: &DecodedBlockBridge) -> &[u32];
        fn auth_chain_ids(b: &DecodedBlockBridge) -> &[u64];
        fn auth_addresses(b: &DecodedBlockBridge) -> &[u8];
        fn auth_nonces(b: &DecodedBlockBridge) -> &[u64];
        fn auth_authorities(b: &DecodedBlockBridge) -> &[u8];
        fn auth_authority_ok(b: &DecodedBlockBridge) -> &[u8];

        fn al_tx_indices(b: &DecodedBlockBridge) -> &[u32];
        fn al_addresses(b: &DecodedBlockBridge) -> &[u8];
        fn al_slot_counts(b: &DecodedBlockBridge) -> &[u32];
        fn al_slots(b: &DecodedBlockBridge) -> &[u8];
    }
}
