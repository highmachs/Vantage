#include "bridge.hpp"
#include "vantage-evmone-sys/src/lib.rs.h"
#include <cstring>
#include <stdexcept>

namespace vantage {

template <size_t N>
static std::array<uint8_t, N> copy_arr(const rust::Slice<const uint8_t>& s) {
    if (s.size() != N) throw std::runtime_error("slice size mismatch in evmone FFI");
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), s.data(), N);
    return out;
}

template <size_t N>
static std::array<uint8_t, N> copy_arr(const std::array<uint8_t, N>& a) {
    return a;
}

std::unique_ptr<EvmResultBridge> execute_block_ffi(
    const FfiBlockEnv& env,
    rust::Slice<const FfiAccountInit> accounts,
    rust::Slice<const FfiStorageInit> storage,
    rust::Slice<const FfiBlockHashInit> block_hashes,
    rust::Slice<const FfiTxInput> txs) {
    EvmBlockEnv c_env;
    c_env.chain_id = env.chain_id;
    c_env.number = env.number;
    c_env.timestamp = env.timestamp;
    c_env.gas_limit = env.gas_limit;
    c_env.slot_number = env.slot_number;
    c_env.fee_recipient = copy_arr<20>(env.fee_recipient);
    c_env.prev_randao = copy_arr<32>(env.prev_randao);
    c_env.base_fee_be = copy_arr<32>(env.base_fee_be);
    c_env.blob_base_fee_be = copy_arr<32>(env.blob_base_fee_be);
    c_env.evmc_revision = env.evmc_revision;
    c_env.eth_transfer_logs = env.eth_transfer_logs;
    c_env.new_account_transfer_gas = env.new_account_transfer_gas;

    std::vector<EvmAccountInit> c_accts;
    c_accts.reserve(accounts.size());
    for (const auto& a : accounts) {
        EvmAccountInit ca;
        ca.address = copy_arr<20>(a.address);
        ca.nonce = a.nonce;
        ca.balance_be = copy_arr<32>(a.balance_be);
        ca.code.assign(a.code.begin(), a.code.end());
        c_accts.push_back(std::move(ca));
    }

    std::vector<EvmStorageInit> c_storage;
    c_storage.reserve(storage.size());
    for (const auto& s : storage) {
        c_storage.push_back(EvmStorageInit{
            copy_arr<20>(s.address),
            copy_arr<32>(s.key),
            copy_arr<32>(s.value),
        });
    }

    std::vector<EvmBlockHashInit> c_hashes;
    c_hashes.reserve(block_hashes.size());
    for (const auto& bh : block_hashes) {
        c_hashes.push_back(EvmBlockHashInit{bh.number, copy_arr<32>(bh.hash)});
    }

    std::vector<EvmTxInput> c_txs;
    c_txs.reserve(txs.size());
    for (const auto& t : txs) {
        EvmTxInput ct;
        ct.sender = copy_arr<20>(t.sender);
        ct.recipient = copy_arr<20>(t.recipient);
        ct.has_recipient = t.has_recipient;
        ct.nonce = t.nonce;
        ct.gas_limit = t.gas_limit;
        ct.value_be = copy_arr<32>(t.value_be);
        ct.effective_gas_price_be = copy_arr<32>(t.effective_gas_price_be);
        ct.priority_fee_be = copy_arr<32>(t.priority_fee_be);
        ct.data.assign(t.data.begin(), t.data.end());
        c_txs.push_back(std::move(ct));
    }

    auto res = execute_block_evmone(c_env, c_accts, c_storage, c_hashes, c_txs);
    if (!res) {
        throw std::runtime_error(res.error().message);
    }

    auto out = std::make_unique<EvmResultBridge>();
    out->total_gas_used = res->total_gas_used;
    for (const auto& r : res->receipts) {
        out->receipt_status.push_back(r.status);
        out->receipt_gas_used.push_back(r.gas_used);
        out->receipt_cum_gas.push_back(r.cumulative_gas_used);
        out->receipt_log_counts.push_back(static_cast<uint32_t>(r.logs.size()));
        for (const auto& l : r.logs) {
            out->log_addresses.insert(out->log_addresses.end(), l.address.begin(), l.address.end());
            out->log_topic_counts.push_back(static_cast<uint8_t>(l.topics.size()));
            for (const auto& tp : l.topics) {
                out->log_topics.insert(out->log_topics.end(), tp.begin(), tp.end());
            }
            out->log_data_offsets.push_back(static_cast<uint32_t>(out->log_data.size()));
            out->log_data.insert(out->log_data.end(), l.data.begin(), l.data.end());
        }
    }
    out->log_data_offsets.push_back(static_cast<uint32_t>(out->log_data.size()));

    for (const auto& ad : res->account_diffs) {
        out->diff_addresses.insert(out->diff_addresses.end(), ad.address.begin(), ad.address.end());
        out->diff_nonces.push_back(ad.nonce);
        out->diff_balances.insert(out->diff_balances.end(), ad.balance_be.begin(), ad.balance_be.end());
        out->diff_destroyed.push_back(ad.destroyed ? 1 : 0);
        out->diff_code_offsets.push_back(static_cast<uint32_t>(out->diff_code_data.size()));
        out->diff_code_data.insert(out->diff_code_data.end(), ad.code.begin(), ad.code.end());
    }
    out->diff_code_offsets.push_back(static_cast<uint32_t>(out->diff_code_data.size()));
    for (const auto& sd : res->storage_diffs) {
        out->diff_storage_addrs.insert(out->diff_storage_addrs.end(), sd.address.begin(), sd.address.end());
        out->diff_storage_keys.insert(out->diff_storage_keys.end(), sd.key.begin(), sd.key.end());
        out->diff_storage_vals.insert(out->diff_storage_vals.end(), sd.value.begin(), sd.value.end());
    }
    for (const auto& [addr, key] : res->storage_reads) {
        out->read_storage_addrs.insert(out->read_storage_addrs.end(), addr.begin(), addr.end());
        out->read_storage_keys.insert(out->read_storage_keys.end(), key.begin(), key.end());
    }
    return out;
}

template <typename T>
static rust::Slice<const T> sl(const std::vector<T>& v) {
    return rust::Slice<const T>(v.data(), v.size());
}

uint64_t res_total_gas_used(const EvmResultBridge& r) { return r.total_gas_used; }
rust::Slice<const uint8_t> res_receipt_status(const EvmResultBridge& r) { return sl(r.receipt_status); }
rust::Slice<const uint64_t> res_receipt_gas_used(const EvmResultBridge& r) { return sl(r.receipt_gas_used); }
rust::Slice<const uint64_t> res_receipt_cum_gas(const EvmResultBridge& r) { return sl(r.receipt_cum_gas); }
rust::Slice<const uint32_t> res_receipt_log_counts(const EvmResultBridge& r) { return sl(r.receipt_log_counts); }
rust::Slice<const uint8_t> res_log_addresses(const EvmResultBridge& r) { return sl(r.log_addresses); }
rust::Slice<const uint8_t> res_log_topic_counts(const EvmResultBridge& r) { return sl(r.log_topic_counts); }
rust::Slice<const uint8_t> res_log_topics(const EvmResultBridge& r) { return sl(r.log_topics); }
rust::Slice<const uint32_t> res_log_data_offsets(const EvmResultBridge& r) { return sl(r.log_data_offsets); }
rust::Slice<const uint8_t> res_log_data(const EvmResultBridge& r) { return sl(r.log_data); }
rust::Slice<const uint8_t> res_diff_addresses(const EvmResultBridge& r) { return sl(r.diff_addresses); }
rust::Slice<const uint64_t> res_diff_nonces(const EvmResultBridge& r) { return sl(r.diff_nonces); }
rust::Slice<const uint8_t> res_diff_balances(const EvmResultBridge& r) { return sl(r.diff_balances); }
rust::Slice<const uint8_t> res_diff_destroyed(const EvmResultBridge& r) { return sl(r.diff_destroyed); }
rust::Slice<const uint32_t> res_diff_code_offsets(const EvmResultBridge& r) { return sl(r.diff_code_offsets); }
rust::Slice<const uint8_t> res_diff_code_data(const EvmResultBridge& r) { return sl(r.diff_code_data); }
rust::Slice<const uint8_t> res_diff_storage_addrs(const EvmResultBridge& r) { return sl(r.diff_storage_addrs); }
rust::Slice<const uint8_t> res_diff_storage_keys(const EvmResultBridge& r) { return sl(r.diff_storage_keys); }
rust::Slice<const uint8_t> res_diff_storage_vals(const EvmResultBridge& r) { return sl(r.diff_storage_vals); }
rust::Slice<const uint8_t> res_read_storage_addrs(const EvmResultBridge& r) { return sl(r.read_storage_addrs); }
rust::Slice<const uint8_t> res_read_storage_keys(const EvmResultBridge& r) { return sl(r.read_storage_keys); }

} // namespace vantage
