#[cxx::bridge(namespace = "vantage")]
pub mod ffi {
    pub struct FfiBlockEnv {
        pub chain_id: u64,
        pub number: u64,
        pub timestamp: u64,
        pub gas_limit: u64,
        pub slot_number: u64,
        pub fee_recipient: [u8; 20],
        pub prev_randao: [u8; 32],
        pub base_fee_be: [u8; 32],
        pub blob_base_fee_be: [u8; 32],
        pub evmc_revision: u16,
        pub eth_transfer_logs: bool,
        pub new_account_transfer_gas: u64,
    }

    pub struct FfiAccountInit {
        pub address: [u8; 20],
        pub nonce: u64,
        pub balance_be: [u8; 32],
        pub code: Vec<u8>,
    }

    pub struct FfiStorageInit {
        pub address: [u8; 20],
        pub key: [u8; 32],
        pub value: [u8; 32],
    }

    pub struct FfiBlockHashInit {
        pub number: i64,
        pub hash: [u8; 32],
    }

    pub struct FfiTxInput {
        pub sender: [u8; 20],
        pub recipient: [u8; 20],
        pub has_recipient: bool,
        pub nonce: u64,
        pub gas_limit: u64,
        pub value_be: [u8; 32],
        pub effective_gas_price_be: [u8; 32],
        pub priority_fee_be: [u8; 32],
        pub data: Vec<u8>,
    }

    unsafe extern "C++" {
        include!("bridge.hpp");

        type EvmResultBridge;

        fn execute_block_ffi(
            env: &FfiBlockEnv,
            accounts: &[FfiAccountInit],
            storage: &[FfiStorageInit],
            block_hashes: &[FfiBlockHashInit],
            txs: &[FfiTxInput],
        ) -> Result<UniquePtr<EvmResultBridge>>;

        fn res_total_gas_used(r: &EvmResultBridge) -> u64;
        fn res_receipt_status(r: &EvmResultBridge) -> &[u8];
        fn res_receipt_gas_used(r: &EvmResultBridge) -> &[u64];
        fn res_receipt_cum_gas(r: &EvmResultBridge) -> &[u64];
        fn res_receipt_log_counts(r: &EvmResultBridge) -> &[u32];
        fn res_log_addresses(r: &EvmResultBridge) -> &[u8];
        fn res_log_topic_counts(r: &EvmResultBridge) -> &[u8];
        fn res_log_topics(r: &EvmResultBridge) -> &[u8];
        fn res_log_data_offsets(r: &EvmResultBridge) -> &[u32];
        fn res_log_data(r: &EvmResultBridge) -> &[u8];
        fn res_diff_addresses(r: &EvmResultBridge) -> &[u8];
        fn res_diff_nonces(r: &EvmResultBridge) -> &[u64];
        fn res_diff_balances(r: &EvmResultBridge) -> &[u8];
        fn res_diff_destroyed(r: &EvmResultBridge) -> &[u8];
        fn res_diff_code_offsets(r: &EvmResultBridge) -> &[u32];
        fn res_diff_code_data(r: &EvmResultBridge) -> &[u8];
        fn res_diff_storage_addrs(r: &EvmResultBridge) -> &[u8];
        fn res_diff_storage_keys(r: &EvmResultBridge) -> &[u8];
        fn res_diff_storage_vals(r: &EvmResultBridge) -> &[u8];
        fn res_read_storage_addrs(r: &EvmResultBridge) -> &[u8];
        fn res_read_storage_keys(r: &EvmResultBridge) -> &[u8];
    }
}
