#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace vantage {

struct ReplayError {
    std::string message;
};

struct EvmAccountInit {
    std::array<uint8_t, 20> address{};
    uint64_t nonce = 0;
    std::array<uint8_t, 32> balance_be{};
    std::vector<uint8_t> code;
};

struct EvmStorageInit {
    std::array<uint8_t, 20> address{};
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 32> value{};
};

struct EvmBlockHashInit {
    int64_t number = 0;
    std::array<uint8_t, 32> hash{};
};

struct EvmTxInput {
    std::array<uint8_t, 20> sender{};
    std::array<uint8_t, 20> recipient{};
    bool has_recipient = true;
    uint64_t nonce = 0;
    uint64_t gas_limit = 0;
    std::array<uint8_t, 32> value_be{};
    std::array<uint8_t, 32> effective_gas_price_be{};
    std::array<uint8_t, 32> priority_fee_be{};
    std::vector<uint8_t> data;
    std::vector<std::array<uint8_t, 20>> access_addresses;
    std::vector<std::pair<std::array<uint8_t, 20>, std::array<uint8_t, 32>>> access_storage;
};

struct EvmBlockEnv {
    uint64_t chain_id = 1;
    uint64_t number = 0;
    uint64_t timestamp = 0;
    uint64_t gas_limit = 30'000'000;
    uint64_t slot_number = 0;
    std::array<uint8_t, 20> fee_recipient{};
    std::array<uint8_t, 32> prev_randao{};
    std::array<uint8_t, 32> base_fee_be{};
    std::array<uint8_t, 32> blob_base_fee_be{};
    uint16_t evmc_revision = 13; // 13 = EVMC_OSAKA, 14 = EVMC_AMSTERDAM
    bool eth_transfer_logs = false;
    uint64_t new_account_transfer_gas = 21'000;
};

struct EvmLogOut {
    std::array<uint8_t, 20> address{};
    std::vector<std::array<uint8_t, 32>> topics;
    std::vector<uint8_t> data;
};

struct EvmReceiptOut {
    uint8_t status = 1;
    uint64_t gas_used = 0;
    uint64_t cumulative_gas_used = 0;
    std::vector<EvmLogOut> logs;
};

struct EvmAccountDiff {
    std::array<uint8_t, 20> address{};
    uint64_t nonce = 0;
    std::array<uint8_t, 32> balance_be{};
    std::vector<uint8_t> code;
    bool destroyed = false;
};

struct EvmStorageDiff {
    std::array<uint8_t, 20> address{};
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 32> value{};
};

struct EvmBlockResult {
    uint64_t total_gas_used = 0;
    std::vector<EvmReceiptOut> receipts;
    std::vector<EvmAccountDiff> account_diffs;
    std::vector<EvmStorageDiff> storage_diffs;
    std::vector<std::pair<std::array<uint8_t, 20>, std::array<uint8_t, 32>>> storage_reads;
};

std::expected<EvmBlockResult, ReplayError> execute_block_evmone(
    const EvmBlockEnv& env,
    std::span<const EvmAccountInit> accounts,
    std::span<const EvmStorageInit> storage,
    std::span<const EvmBlockHashInit> block_hashes,
    std::span<const EvmTxInput> txs) noexcept;

} // namespace vantage
