#pragma once
#include "vantage/replay.hpp"
#include "rust/cxx.h"
#include <memory>

namespace vantage {
struct FfiBlockEnv;
struct FfiAccountInit;
struct FfiStorageInit;
struct FfiBlockHashInit;
struct FfiTxInput;

struct EvmResultBridge {
    uint64_t total_gas_used = 0;
    std::vector<uint8_t> receipt_status;
    std::vector<uint64_t> receipt_gas_used;
    std::vector<uint64_t> receipt_cum_gas;
    std::vector<uint32_t> receipt_log_counts;
    std::vector<uint8_t> log_addresses;      // L * 20
    std::vector<uint8_t> log_topic_counts;   // L
    std::vector<uint8_t> log_topics;         // sum(topics) * 32
    std::vector<uint32_t> log_data_offsets;  // L + 1
    std::vector<uint8_t> log_data;

    std::vector<uint8_t> diff_addresses;     // A * 20
    std::vector<uint64_t> diff_nonces;       // A
    std::vector<uint8_t> diff_balances;      // A * 32
    std::vector<uint8_t> diff_destroyed;     // A
    std::vector<uint32_t> diff_code_offsets; // A + 1
    std::vector<uint8_t> diff_code_data;
    std::vector<uint8_t> diff_storage_addrs; // S * 20
    std::vector<uint8_t> diff_storage_keys;  // S * 32
    std::vector<uint8_t> diff_storage_vals;  // S * 32
    std::vector<uint8_t> read_storage_addrs; // R * 20
    std::vector<uint8_t> read_storage_keys;  // R * 32
};

std::unique_ptr<EvmResultBridge> execute_block_ffi(
    const FfiBlockEnv& env,
    rust::Slice<const FfiAccountInit> accounts,
    rust::Slice<const FfiStorageInit> storage,
    rust::Slice<const FfiBlockHashInit> block_hashes,
    rust::Slice<const FfiTxInput> txs);

uint64_t res_total_gas_used(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_receipt_status(const EvmResultBridge& r);
rust::Slice<const uint64_t> res_receipt_gas_used(const EvmResultBridge& r);
rust::Slice<const uint64_t> res_receipt_cum_gas(const EvmResultBridge& r);
rust::Slice<const uint32_t> res_receipt_log_counts(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_log_addresses(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_log_topic_counts(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_log_topics(const EvmResultBridge& r);
rust::Slice<const uint32_t> res_log_data_offsets(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_log_data(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_addresses(const EvmResultBridge& r);
rust::Slice<const uint64_t> res_diff_nonces(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_balances(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_destroyed(const EvmResultBridge& r);
rust::Slice<const uint32_t> res_diff_code_offsets(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_code_data(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_storage_addrs(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_storage_keys(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_diff_storage_vals(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_read_storage_addrs(const EvmResultBridge& r);
rust::Slice<const uint8_t> res_read_storage_keys(const EvmResultBridge& r);
} // namespace vantage
