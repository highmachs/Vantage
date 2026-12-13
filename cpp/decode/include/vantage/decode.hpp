#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace vantage {

struct CppForkRules {
    uint16_t fork_id = 1;
    bool has_blob_fields = true;
    bool has_bal_hash = false;
    bool has_slot_number = false;
};

struct DecodeError {
    std::string message;
};

/// Structure-of-Arrays block decode output (PRD §5).
struct BlockColumns {
    // Header fields
    std::array<uint8_t, 32> block_hash{};
    std::array<uint8_t, 32> parent_hash{};
    std::array<uint8_t, 32> ommers_hash{};
    std::array<uint8_t, 20> fee_recipient{};
    std::array<uint8_t, 32> state_root{};
    std::array<uint8_t, 32> transactions_root{};
    std::array<uint8_t, 32> receipts_root{};
    std::array<uint8_t, 32> withdrawals_root{};
    bool has_withdrawals_root = false;
    std::array<uint8_t, 32> prev_randao{};
    std::array<uint8_t, 32> requests_hash{};
    bool has_requests_hash = false;
    std::array<uint8_t, 32> bal_hash{};
    bool has_bal_hash = false;
    uint64_t number = 0;
    uint64_t gas_limit = 0;
    uint64_t gas_used = 0;
    uint64_t timestamp = 0;
    uint64_t blob_gas_used = 0;
    uint64_t excess_blob_gas = 0;
    uint64_t slot_number = 0;
    bool has_slot_number = false;
    uint64_t base_fee_lo = 0;
    uint64_t base_fee_hi = 0;
    std::vector<uint8_t> extra_data;
    std::vector<uint8_t> raw_txs_rlp;

    // Transaction SoA columns
    std::vector<uint8_t> tx_hashes;          // N * 32 bytes
    std::vector<uint8_t> tx_types;           // N bytes
    std::vector<uint8_t> senders;            // N * 20 bytes
    std::vector<uint8_t> recipients;         // N * 20 bytes
    std::vector<uint8_t> has_recipient;      // N bytes (0 or 1)
    std::vector<uint64_t> nonces;            // N
    std::vector<uint8_t> values_be32;        // N * 32 bytes
    std::vector<uint64_t> gas_limits;        // N
    std::vector<uint8_t> gas_prices_be16;    // N * 16 bytes
    std::vector<uint8_t> max_fees_be16;      // N * 16 bytes
    std::vector<uint8_t> max_prio_fees_be16; // N * 16 bytes
    std::vector<uint8_t> max_blob_fees_be16; // N * 16 bytes
    std::vector<uint8_t> selectors;          // N * 4 bytes
    std::vector<uint32_t> input_sizes;       // N
    std::vector<uint32_t> input_offsets;     // N + 1
    std::vector<uint8_t> input_data;         // concatenated calldata
    std::vector<uint8_t> blob_counts;        // N
    std::vector<uint8_t> blob_hashes;        // sum(blob_counts) * 32
    std::vector<uint32_t> auth_counts;       // N
    std::vector<uint32_t> rlp_sizes;         // N
    std::vector<uint32_t> access_list_counts;// N

    // Access list SoA (EIP-2930+)
    std::vector<uint32_t> al_tx_indices;     // A
    std::vector<uint8_t> al_addresses;       // A * 20
    std::vector<uint32_t> al_slot_counts;    // A
    std::vector<uint8_t> al_slots;           // sum(al_slot_counts) * 32

    // Authorization SoA (EIP-7702 type 4)
    std::vector<uint32_t> auth_tx_indices;
    std::vector<uint64_t> auth_chain_ids;
    std::vector<uint8_t> auth_addresses;     // M * 20
    std::vector<uint64_t> auth_nonces;
    std::vector<uint8_t> auth_authorities;   // M * 20
    std::vector<uint8_t> auth_authority_ok;  // M (0 or 1)

    // Raw individual encoded transactions (for trie root verification)
    std::vector<uint32_t> encoded_tx_offsets; // N + 1
    std::vector<uint8_t> encoded_tx_bytes;

    size_t tx_count() const noexcept { return tx_types.size(); }
};

std::expected<BlockColumns, DecodeError> decode_block_rlp(
    std::span<const std::byte> rlp,
    const CppForkRules& rules,
    bool recover_senders = true) noexcept;

std::expected<BlockColumns, DecodeError> decode_single_tx_rlp(
    std::span<const std::byte> raw_tx,
    bool recover_sender = true) noexcept;

void keccak256_bytes(std::span<const std::byte> input, std::span<uint8_t, 32> out) noexcept;

} // namespace vantage
