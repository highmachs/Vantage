#pragma once
#include "vantage/decode.hpp"
#include "rust/cxx.h"
#include <memory>

namespace vantage {
struct ForkRules;

struct DecodedBlockBridge {
    BlockColumns cols;
};

std::unique_ptr<DecodedBlockBridge> decode_block_ffi(
    rust::Slice<const uint8_t> rlp,
    const ForkRules& rules,
    bool recover_senders);

std::unique_ptr<DecodedBlockBridge> decode_single_tx_ffi(
    rust::Slice<const uint8_t> raw_tx,
    bool recover_sender);

uint64_t block_number(const DecodedBlockBridge& b);
uint64_t block_timestamp(const DecodedBlockBridge& b);
uint64_t block_gas_limit(const DecodedBlockBridge& b);
uint64_t block_gas_used(const DecodedBlockBridge& b);
uint64_t block_base_fee_lo(const DecodedBlockBridge& b);
uint64_t block_base_fee_hi(const DecodedBlockBridge& b);
uint64_t block_blob_gas_used(const DecodedBlockBridge& b);
uint64_t block_excess_blob_gas(const DecodedBlockBridge& b);
uint64_t block_slot_number(const DecodedBlockBridge& b);
bool block_has_bal_hash(const DecodedBlockBridge& b);
bool block_has_slot_number(const DecodedBlockBridge& b);
bool block_has_withdrawals_root(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> block_hash(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> parent_hash(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> fee_recipient(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> state_root(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> transactions_root(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> receipts_root(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> withdrawals_root(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> prev_randao(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> bal_hash(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> extra_data(const DecodedBlockBridge& b);

size_t tx_count(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> tx_hashes(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> tx_types(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> senders(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> recipients(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> has_recipient(const DecodedBlockBridge& b);
rust::Slice<const uint64_t> nonces(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> values_be32(const DecodedBlockBridge& b);
rust::Slice<const uint64_t> gas_limits(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> gas_prices_be16(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> max_fees_be16(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> max_prio_fees_be16(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> max_blob_fees_be16(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> selectors(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> input_sizes(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> input_offsets(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> input_data(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> blob_counts(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> blob_hashes(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> auth_counts(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> rlp_sizes(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> encoded_tx_offsets(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> encoded_tx_bytes(const DecodedBlockBridge& b);

rust::Slice<const uint32_t> auth_tx_indices(const DecodedBlockBridge& b);
rust::Slice<const uint64_t> auth_chain_ids(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> auth_addresses(const DecodedBlockBridge& b);
rust::Slice<const uint64_t> auth_nonces(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> auth_authorities(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> auth_authority_ok(const DecodedBlockBridge& b);

rust::Slice<const uint32_t> al_tx_indices(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> al_addresses(const DecodedBlockBridge& b);
rust::Slice<const uint32_t> al_slot_counts(const DecodedBlockBridge& b);
rust::Slice<const uint8_t> al_slots(const DecodedBlockBridge& b);
} // namespace vantage
