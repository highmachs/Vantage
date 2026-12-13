#include "bridge.hpp"
#include "vantage-decode-sys/src/lib.rs.h"
#include <stdexcept>

namespace vantage {

std::unique_ptr<DecodedBlockBridge> decode_block_ffi(
    rust::Slice<const uint8_t> rlp,
    const ForkRules& rules,
    bool recover_senders) {
    CppForkRules cpp_rules{
        rules.fork_id,
        rules.has_blob_fields,
        rules.has_bal_hash,
        rules.has_slot_number,
    };
    std::span<const std::byte> span(reinterpret_cast<const std::byte*>(rlp.data()), rlp.size());
    auto res = decode_block_rlp(span, cpp_rules, recover_senders);
    if (!res) {
        throw std::runtime_error(res.error().message);
    }
    auto out = std::make_unique<DecodedBlockBridge>();
    out->cols = std::move(*res);
    return out;
}

std::unique_ptr<DecodedBlockBridge> decode_single_tx_ffi(
    rust::Slice<const uint8_t> raw_tx,
    bool recover_sender) {
    std::span<const std::byte> span(reinterpret_cast<const std::byte*>(raw_tx.data()), raw_tx.size());
    auto res = decode_single_tx_rlp(span, recover_sender);
    if (!res) {
        throw std::runtime_error(res.error().message);
    }
    auto out = std::make_unique<DecodedBlockBridge>();
    out->cols = std::move(*res);
    return out;
}

template <typename T>
static rust::Slice<const T> to_slice(const std::vector<T>& v) {
    return rust::Slice<const T>(v.data(), v.size());
}

uint64_t block_number(const DecodedBlockBridge& b) { return b.cols.number; }
uint64_t block_timestamp(const DecodedBlockBridge& b) { return b.cols.timestamp; }
uint64_t block_gas_limit(const DecodedBlockBridge& b) { return b.cols.gas_limit; }
uint64_t block_gas_used(const DecodedBlockBridge& b) { return b.cols.gas_used; }
uint64_t block_base_fee_lo(const DecodedBlockBridge& b) { return b.cols.base_fee_lo; }
uint64_t block_base_fee_hi(const DecodedBlockBridge& b) { return b.cols.base_fee_hi; }
uint64_t block_blob_gas_used(const DecodedBlockBridge& b) { return b.cols.blob_gas_used; }
uint64_t block_excess_blob_gas(const DecodedBlockBridge& b) { return b.cols.excess_blob_gas; }
uint64_t block_slot_number(const DecodedBlockBridge& b) { return b.cols.slot_number; }
bool block_has_bal_hash(const DecodedBlockBridge& b) { return b.cols.has_bal_hash; }
bool block_has_slot_number(const DecodedBlockBridge& b) { return b.cols.has_slot_number; }
bool block_has_withdrawals_root(const DecodedBlockBridge& b) { return b.cols.has_withdrawals_root; }
rust::Slice<const uint8_t> block_hash(const DecodedBlockBridge& b) { return {b.cols.block_hash.data(), 32}; }
rust::Slice<const uint8_t> parent_hash(const DecodedBlockBridge& b) { return {b.cols.parent_hash.data(), 32}; }
rust::Slice<const uint8_t> fee_recipient(const DecodedBlockBridge& b) { return {b.cols.fee_recipient.data(), 20}; }
rust::Slice<const uint8_t> state_root(const DecodedBlockBridge& b) { return {b.cols.state_root.data(), 32}; }
rust::Slice<const uint8_t> transactions_root(const DecodedBlockBridge& b) { return {b.cols.transactions_root.data(), 32}; }
rust::Slice<const uint8_t> receipts_root(const DecodedBlockBridge& b) { return {b.cols.receipts_root.data(), 32}; }
rust::Slice<const uint8_t> withdrawals_root(const DecodedBlockBridge& b) { return {b.cols.withdrawals_root.data(), 32}; }
rust::Slice<const uint8_t> prev_randao(const DecodedBlockBridge& b) { return {b.cols.prev_randao.data(), 32}; }
rust::Slice<const uint8_t> bal_hash(const DecodedBlockBridge& b) { return {b.cols.bal_hash.data(), 32}; }
rust::Slice<const uint8_t> extra_data(const DecodedBlockBridge& b) { return to_slice(b.cols.extra_data); }

size_t tx_count(const DecodedBlockBridge& b) { return b.cols.tx_count(); }
rust::Slice<const uint8_t> tx_hashes(const DecodedBlockBridge& b) { return to_slice(b.cols.tx_hashes); }
rust::Slice<const uint8_t> tx_types(const DecodedBlockBridge& b) { return to_slice(b.cols.tx_types); }
rust::Slice<const uint8_t> senders(const DecodedBlockBridge& b) { return to_slice(b.cols.senders); }
rust::Slice<const uint8_t> recipients(const DecodedBlockBridge& b) { return to_slice(b.cols.recipients); }
rust::Slice<const uint8_t> has_recipient(const DecodedBlockBridge& b) { return to_slice(b.cols.has_recipient); }
rust::Slice<const uint64_t> nonces(const DecodedBlockBridge& b) { return to_slice(b.cols.nonces); }
rust::Slice<const uint8_t> values_be32(const DecodedBlockBridge& b) { return to_slice(b.cols.values_be32); }
rust::Slice<const uint64_t> gas_limits(const DecodedBlockBridge& b) { return to_slice(b.cols.gas_limits); }
rust::Slice<const uint8_t> gas_prices_be16(const DecodedBlockBridge& b) { return to_slice(b.cols.gas_prices_be16); }
rust::Slice<const uint8_t> max_fees_be16(const DecodedBlockBridge& b) { return to_slice(b.cols.max_fees_be16); }
rust::Slice<const uint8_t> max_prio_fees_be16(const DecodedBlockBridge& b) { return to_slice(b.cols.max_prio_fees_be16); }
rust::Slice<const uint8_t> max_blob_fees_be16(const DecodedBlockBridge& b) { return to_slice(b.cols.max_blob_fees_be16); }
rust::Slice<const uint8_t> selectors(const DecodedBlockBridge& b) { return to_slice(b.cols.selectors); }
rust::Slice<const uint32_t> input_sizes(const DecodedBlockBridge& b) { return to_slice(b.cols.input_sizes); }
rust::Slice<const uint32_t> input_offsets(const DecodedBlockBridge& b) { return to_slice(b.cols.input_offsets); }
rust::Slice<const uint8_t> input_data(const DecodedBlockBridge& b) { return to_slice(b.cols.input_data); }
rust::Slice<const uint8_t> blob_counts(const DecodedBlockBridge& b) { return to_slice(b.cols.blob_counts); }
rust::Slice<const uint8_t> blob_hashes(const DecodedBlockBridge& b) { return to_slice(b.cols.blob_hashes); }
rust::Slice<const uint32_t> auth_counts(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_counts); }
rust::Slice<const uint32_t> rlp_sizes(const DecodedBlockBridge& b) { return to_slice(b.cols.rlp_sizes); }
rust::Slice<const uint32_t> encoded_tx_offsets(const DecodedBlockBridge& b) { return to_slice(b.cols.encoded_tx_offsets); }
rust::Slice<const uint8_t> encoded_tx_bytes(const DecodedBlockBridge& b) { return to_slice(b.cols.encoded_tx_bytes); }

rust::Slice<const uint32_t> auth_tx_indices(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_tx_indices); }
rust::Slice<const uint64_t> auth_chain_ids(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_chain_ids); }
rust::Slice<const uint8_t> auth_addresses(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_addresses); }
rust::Slice<const uint64_t> auth_nonces(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_nonces); }
rust::Slice<const uint8_t> auth_authorities(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_authorities); }
rust::Slice<const uint8_t> auth_authority_ok(const DecodedBlockBridge& b) { return to_slice(b.cols.auth_authority_ok); }

rust::Slice<const uint32_t> al_tx_indices(const DecodedBlockBridge& b) { return to_slice(b.cols.al_tx_indices); }
rust::Slice<const uint8_t> al_addresses(const DecodedBlockBridge& b) { return to_slice(b.cols.al_addresses); }
rust::Slice<const uint32_t> al_slot_counts(const DecodedBlockBridge& b) { return to_slice(b.cols.al_slot_counts); }
rust::Slice<const uint8_t> al_slots(const DecodedBlockBridge& b) { return to_slice(b.cols.al_slots); }

} // namespace vantage
