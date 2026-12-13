#include "vantage/replay.hpp"
#include "../../decode/src/keccak256.hpp"

#include <evmc/evmc.hpp>
#include <evmone/evmone.h>
#include <intx/intx.hpp>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

namespace vantage {
namespace {

struct AddrLess {
    bool operator()(const evmc::address& a, const evmc::address& b) const noexcept {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    }
};

struct Bytes32Less {
    bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const noexcept {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};

struct AccountState {
    uint64_t nonce = 0;
    intx::uint256 balance = 0;
    std::vector<uint8_t> code;
    evmc::bytes32 code_hash{};
    std::map<evmc::bytes32, evmc::bytes32, Bytes32Less> storage;
    std::map<evmc::bytes32, evmc::bytes32, Bytes32Less> original_storage;
    std::map<evmc::bytes32, evmc::bytes32, Bytes32Less> transient_storage;
    bool exists = false;
    bool selfdestructed = false;
    bool created_this_tx = false;
};

inline evmc::address to_evmc_addr(const std::array<uint8_t, 20>& a) noexcept {
    evmc::address out{};
    std::memcpy(out.bytes, a.data(), 20);
    return out;
}

inline evmc::bytes32 to_evmc_b32(const std::array<uint8_t, 32>& b) noexcept {
    evmc::bytes32 out{};
    std::memcpy(out.bytes, b.data(), 32);
    return out;
}

inline std::array<uint8_t, 20> from_evmc_addr(const evmc::address& a) noexcept {
    std::array<uint8_t, 20> out{};
    std::memcpy(out.data(), a.bytes, 20);
    return out;
}

inline std::array<uint8_t, 32> from_evmc_b32(const evmc::bytes32& b) noexcept {
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), b.bytes, 32);
    return out;
}

inline intx::uint256 load_u256_be(const std::array<uint8_t, 32>& b) noexcept {
    return intx::be::load<intx::uint256>(std::span<const uint8_t, 32>(b));
}

inline std::array<uint8_t, 32> store_u256_be(const intx::uint256& v) noexcept {
    std::array<uint8_t, 32> out{};
    intx::be::store(std::span<uint8_t, 32>(out), v);
    return out;
}

inline evmc::bytes32 compute_code_hash(std::span<const uint8_t> code) noexcept {
    evmc::bytes32 h{};
    detail::keccak256_raw(code.data(), code.size(), h.bytes);
    return h;
}

// EIP-7708 sentinel address 0xfffffffffffffffffffffffffffffffffffffffe
constexpr std::array<uint8_t, 20> ETH_TRANSFER_LOG_ADDR = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe
};

// keccak256("Transfer(address,address,uint256)")
constexpr std::array<uint8_t, 32> TRANSFER_TOPIC0 = {
    0xdd,0xf2,0x52,0xad,0x1b,0xe2,0xc8,0x9b,0x69,0xc2,0xb0,0x68,0xfc,0x37,0x8d,0xaa,
    0x95,0x2b,0xa7,0xf1,0x63,0xc4,0xa1,0x16,0x28,0xf5,0x5a,0x4d,0xf5,0x23,0xb3,0xef
};

class VantageHost final : public evmc::Host {
public:
    evmc::VM& vm;
    evmc_revision revision;
    evmc_tx_context tx_ctx{};
    std::map<evmc::address, AccountState, AddrLess> accounts;
    std::map<int64_t, evmc::bytes32> block_hashes;
    std::set<evmc::address, AddrLess> warm_addresses;
    std::set<std::pair<evmc::address, evmc::bytes32>> warm_storage;
    std::vector<std::pair<std::array<uint8_t, 20>, std::array<uint8_t, 32>>> storage_reads;
    std::vector<EvmLogOut> current_logs;
    bool eth_transfer_logs = false;

    VantageHost(evmc::VM& vm_ref, evmc_revision rev, bool eth_logs)
        : vm(vm_ref), revision(rev), eth_transfer_logs(eth_logs) {}

    bool account_exists(const evmc::address& addr) const noexcept override {
        auto it = accounts.find(addr);
        return it != accounts.end() && it->second.exists && !it->second.selfdestructed;
    }

    evmc::bytes32 get_storage(const evmc::address& addr, const evmc::bytes32& key) const noexcept override {
        auto* self = const_cast<VantageHost*>(this);
        self->storage_reads.emplace_back(from_evmc_addr(addr), from_evmc_b32(key));
        auto it = accounts.find(addr);
        if (it == accounts.end()) return {};
        auto sit = it->second.storage.find(key);
        return sit != it->second.storage.end() ? sit->second : evmc::bytes32{};
    }

    evmc_storage_status set_storage(
        const evmc::address& addr,
        const evmc::bytes32& key,
        const evmc::bytes32& value) noexcept override {
        auto& acct = accounts[addr];
        acct.exists = true;
        auto current = acct.storage[key];
        auto orig_it = acct.original_storage.find(key);
        evmc::bytes32 orig = orig_it != acct.original_storage.end() ? orig_it->second : evmc::bytes32{};
        acct.storage[key] = value;

        if (current == value) return EVMC_STORAGE_ASSIGNED;
        const bool orig_zero = (orig == evmc::bytes32{});
        const bool curr_zero = (current == evmc::bytes32{});
        const bool val_zero = (value == evmc::bytes32{});
        if (orig == current) {
            if (orig_zero) return EVMC_STORAGE_ADDED;
            if (val_zero) return EVMC_STORAGE_DELETED;
            return EVMC_STORAGE_MODIFIED;
        }
        if (!orig_zero && curr_zero && !val_zero) return EVMC_STORAGE_DELETED_RESTORED;
        if (orig_zero && !curr_zero && val_zero) return EVMC_STORAGE_ADDED_DELETED;
        if (orig == value) {
            return orig_zero ? EVMC_STORAGE_ADDED_DELETED : EVMC_STORAGE_MODIFIED_RESTORED;
        }
        return EVMC_STORAGE_MODIFIED;
    }

    evmc::uint256be get_balance(const evmc::address& addr) const noexcept override {
        auto it = accounts.find(addr);
        if (it == accounts.end()) return {};
        evmc::uint256be out{};
        intx::be::store(std::span<uint8_t, 32>(out.bytes), it->second.balance);
        return out;
    }

    uint64_t get_nonce(const evmc::address& addr) const noexcept override {
        auto it = accounts.find(addr);
        return it == accounts.end() ? 0 : it->second.nonce;
    }

    size_t get_code_size(const evmc::address& addr) const noexcept override {
        auto it = accounts.find(addr);
        return it == accounts.end() ? 0 : it->second.code.size();
    }

    evmc::bytes32 get_code_hash(const evmc::address& addr) const noexcept override {
        auto it = accounts.find(addr);
        if (it == accounts.end() || !it->second.exists) return {};
        return it->second.code_hash;
    }

    size_t copy_code(
        const evmc::address& addr,
        size_t code_offset,
        uint8_t* buffer_data,
        size_t buffer_size) const noexcept override {
        auto it = accounts.find(addr);
        if (it == accounts.end() || code_offset >= it->second.code.size()) return 0;
        const size_t avail = it->second.code.size() - code_offset;
        const size_t n = std::min(avail, buffer_size);
        std::memcpy(buffer_data, it->second.code.data() + code_offset, n);
        return n;
    }

    bool selfdestruct(const evmc::address& addr, const evmc::address& beneficiary) noexcept override {
        auto& acct = accounts[addr];
        const bool eip6780 = (revision >= EVMC_CANCUN) && !acct.created_this_tx;
        const bool first = !acct.selfdestructed;
        if (!eip6780) {
            acct.selfdestructed = true;
        }
        if (acct.balance > 0) {
            if (eth_transfer_logs) {
                emit_eth_transfer_log(addr, beneficiary, acct.balance);
            }
            const intx::uint256 amt = acct.balance;
            acct.balance = 0;
            accounts[beneficiary].exists = true;
            accounts[beneficiary].balance += amt;
        }
        return first;
    }

    void emit_eth_transfer_log(const evmc::address& from, const evmc::address& to, const intx::uint256& val) {
        if (val == 0) return;
        EvmLogOut log;
        log.address = ETH_TRANSFER_LOG_ADDR;
        log.topics.push_back(TRANSFER_TOPIC0);
        std::array<uint8_t, 32> t1{};
        std::memcpy(t1.data() + 12, from.bytes, 20);
        std::array<uint8_t, 32> t2{};
        std::memcpy(t2.data() + 12, to.bytes, 20);
        log.topics.push_back(t1);
        log.topics.push_back(t2);
        auto vb = store_u256_be(val);
        log.data.assign(vb.begin(), vb.end());
        current_logs.push_back(std::move(log));
    }

    evmc::Result call(const evmc_message& msg) noexcept override {
        // Snapshot for subcall revert
        auto snap_accounts = accounts;
        auto snap_logs_size = current_logs.size();
        auto snap_warm_addr = warm_addresses;
        auto snap_warm_slot = warm_storage;

        if (msg.kind == EVMC_CREATE || msg.kind == EVMC_CREATE2) {
            evmc::address created = msg.recipient;
            if (msg.depth == 0 && created == evmc::address{}) {
                uint64_t n = accounts[msg.sender].nonce > 0 ? accounts[msg.sender].nonce - 1 : 0;
                std::vector<uint8_t> buf;
                buf.push_back(0xd6);
                buf.push_back(0x94);
                buf.insert(buf.end(), msg.sender.bytes, msg.sender.bytes + 20);
                if (n == 0) {
                    buf.push_back(0x80);
                } else if (n < 0x80) {
                    buf.push_back(static_cast<uint8_t>(n));
                } else {
                    uint8_t nb[8]{};
                    size_t k = 0;
                    uint64_t t = n;
                    while (t > 0) { nb[7 - k] = static_cast<uint8_t>(t & 0xff); t >>= 8; ++k; }
                    buf.push_back(static_cast<uint8_t>(0x80 + k));
                    buf.insert(buf.end(), nb + (8 - k), nb + 8);
                }
                buf[0] = static_cast<uint8_t>(0xc0 + buf.size() - 1);
                uint8_t h[32]{};
                detail::keccak256_raw(buf.data(), buf.size(), h);
                std::memcpy(created.bytes, h + 12, 20);
            }

            const intx::uint256 val = intx::be::load<intx::uint256>(msg.value);
            if (val > 0) {
                if (accounts[msg.sender].balance < val) {
                    return evmc::Result{EVMC_FAILURE, msg.gas, 0};
                }
                accounts[msg.sender].balance -= val;
                accounts[created].balance += val;
                if (eth_transfer_logs) emit_eth_transfer_log(msg.sender, created, val);
            }
            accounts[created].exists = true;
            accounts[created].created_this_tx = true;
            accounts[created].nonce = 1;

            evmc_message init_msg = msg;
            init_msg.kind = EVMC_CALL;
            init_msg.recipient = created;
            init_msg.code_address = created;
            auto res = vm.execute(*this, revision, init_msg, msg.input_data, msg.input_size);
            if (res.status_code == EVMC_SUCCESS) {
                const int64_t deposit_gas = static_cast<int64_t>(res.output_size) * 200LL;
                if (res.output_size > 24'576 || res.gas_left < deposit_gas) {
                    accounts = std::move(snap_accounts);
                    current_logs.resize(snap_logs_size);
                    warm_addresses = std::move(snap_warm_addr);
                    warm_storage = std::move(snap_warm_slot);
                    return evmc::Result{EVMC_OUT_OF_GAS, 0, 0};
                }
                if (res.output_size > 0) {
                    accounts[created].code.assign(res.output_data, res.output_data + res.output_size);
                    accounts[created].code_hash = compute_code_hash(accounts[created].code);
                }
                res.gas_left -= deposit_gas;
                return res;
            }
            accounts = std::move(snap_accounts);
            current_logs.resize(snap_logs_size);
            warm_addresses = std::move(snap_warm_addr);
            warm_storage = std::move(snap_warm_slot);
            return res;
        }

        const intx::uint256 val = intx::be::load<intx::uint256>(msg.value.bytes);
        if (msg.kind == EVMC_CALL && val > 0) {
            if (accounts[msg.sender].balance < val) {
                return evmc::Result{EVMC_FAILURE, msg.gas, 0};
            }
            accounts[msg.sender].balance -= val;
            accounts[msg.recipient].exists = true;
            accounts[msg.recipient].balance += val;
            if (eth_transfer_logs) {
                emit_eth_transfer_log(msg.sender, msg.recipient, val);
            }
        }

        const auto& code_acct = accounts[msg.code_address];
        if (code_acct.code.empty()) {
            return evmc::Result{EVMC_SUCCESS, msg.gas, 0};
        }

        auto res = vm.execute(*this, revision, msg, code_acct.code.data(), code_acct.code.size());
        if (res.status_code != EVMC_SUCCESS) {
            accounts = std::move(snap_accounts);
            current_logs.resize(snap_logs_size);
            warm_addresses = std::move(snap_warm_addr);
            warm_storage = std::move(snap_warm_slot);
        }
        return res;
    }

    evmc_tx_context get_tx_context() const noexcept override { return tx_ctx; }

    evmc::bytes32 get_block_hash(int64_t number) const noexcept override {
        auto it = block_hashes.find(number);
        return it != block_hashes.end() ? it->second : evmc::bytes32{};
    }

    void emit_log(
        const evmc::address& addr,
        const uint8_t* data,
        size_t data_size,
        const evmc::bytes32 topics[],
        size_t topics_count) noexcept override {
        EvmLogOut out;
        out.address = from_evmc_addr(addr);
        out.topics.reserve(topics_count);
        for (size_t i = 0; i < topics_count; ++i) {
            out.topics.push_back(from_evmc_b32(topics[i]));
        }
        if (data && data_size > 0) {
            out.data.assign(data, data + data_size);
        }
        current_logs.push_back(std::move(out));
    }

    evmc_access_status access_account(const evmc::address& addr) noexcept override {
        auto [_, inserted] = warm_addresses.insert(addr);
        return inserted ? EVMC_ACCESS_COLD : EVMC_ACCESS_WARM;
    }

    evmc_access_status access_storage(const evmc::address& addr, const evmc::bytes32& key) noexcept override {
        auto [_, inserted] = warm_storage.emplace(addr, key);
        return inserted ? EVMC_ACCESS_COLD : EVMC_ACCESS_WARM;
    }

    evmc::bytes32 get_transient_storage(const evmc::address& addr, const evmc::bytes32& key) const noexcept override {
        auto it = accounts.find(addr);
        if (it == accounts.end()) return {};
        auto sit = it->second.transient_storage.find(key);
        return sit != it->second.transient_storage.end() ? sit->second : evmc::bytes32{};
    }

    void set_transient_storage(
        const evmc::address& addr,
        const evmc::bytes32& key,
        const evmc::bytes32& value) noexcept override {
        accounts[addr].transient_storage[key] = value;
    }
};

uint64_t calc_intrinsic_gas(const EvmTxInput& tx, bool recipient_exists, uint64_t new_acct_gas) noexcept {
    uint64_t gas = 21'000;
    if (!tx.has_recipient) {
        gas += 32'000;
        gas += ((tx.data.size() + 31) / 32) * 2; // EIP-3860 initcode word cost
    } else if (!recipient_exists && load_u256_be(tx.value_be) > 0 && new_acct_gas > 21'000) {
        gas += (new_acct_gas - 21'000);
    }
    for (uint8_t b : tx.data) {
        gas += (b == 0) ? 4 : 16;
    }
    gas += static_cast<uint64_t>(tx.access_addresses.size()) * 2'400;
    gas += static_cast<uint64_t>(tx.access_storage.size()) * 1'900;
    return gas;
}

} // namespace

std::expected<EvmBlockResult, ReplayError> execute_block_evmone(
    const EvmBlockEnv& env,
    std::span<const EvmAccountInit> accounts,
    std::span<const EvmStorageInit> storage,
    std::span<const EvmBlockHashInit> block_hashes,
    std::span<const EvmTxInput> txs) noexcept {
    try {
        thread_local evmc::VM vm{evmc_create_evmone()};
        if (!vm) {
            return std::unexpected(ReplayError{"failed to initialize evmone VM"});
        }

        const auto rev = static_cast<evmc_revision>(env.evmc_revision);
        VantageHost host(vm, rev, env.eth_transfer_logs);

        for (const auto& a : accounts) {
            auto addr = to_evmc_addr(a.address);
            auto& st = host.accounts[addr];
            st.nonce = a.nonce;
            st.balance = load_u256_be(a.balance_be);
            st.code = a.code;
            st.code_hash = compute_code_hash(st.code);
            st.exists = true;
        }
        for (const auto& s : storage) {
            auto addr = to_evmc_addr(s.address);
            auto k = to_evmc_b32(s.key);
            auto v = to_evmc_b32(s.value);
            host.accounts[addr].exists = true;
            host.accounts[addr].storage[k] = v;
            host.accounts[addr].original_storage[k] = v;
        }
        for (const auto& bh : block_hashes) {
            host.block_hashes[bh.number] = to_evmc_b32(bh.hash);
        }

        EvmBlockResult out;
        uint64_t cumulative_gas = 0;
        const auto coinbase = to_evmc_addr(env.fee_recipient);
        const intx::uint256 base_fee = load_u256_be(env.base_fee_be);

        for (const auto& tx : txs) {
            const auto sender = to_evmc_addr(tx.sender);
            const auto recipient = to_evmc_addr(tx.recipient);
            const intx::uint256 eff_price = load_u256_be(tx.effective_gas_price_be);
            const intx::uint256 prio_fee = eff_price > base_fee ? (eff_price - base_fee) : 0;

            const bool rec_exists = tx.has_recipient && host.account_exists(recipient);
            const uint64_t intrinsic = calc_intrinsic_gas(tx, rec_exists, env.new_account_transfer_gas);
            if (tx.gas_limit < intrinsic) {
                return std::unexpected(ReplayError{"tx gas_limit below intrinsic gas"});
            }

            const intx::uint256 max_gas_cost = intx::uint256{tx.gas_limit} * eff_price;
            auto& sender_acct = host.accounts[sender];
            sender_acct.exists = true;
            if (sender_acct.balance < max_gas_cost + load_u256_be(tx.value_be)) {
                return std::unexpected(ReplayError{"insufficient sender balance"});
            }
            sender_acct.balance -= max_gas_cost;
            sender_acct.nonce += 1;

            // Reset per-tx transient storage & warm sets
            for (auto& [_, acct] : host.accounts) {
                acct.transient_storage.clear();
                acct.original_storage = acct.storage;
                acct.created_this_tx = false;
            }
            host.warm_addresses.clear();
            host.warm_storage.clear();
            host.warm_addresses.insert(sender);
            if (tx.has_recipient) host.warm_addresses.insert(recipient);
            host.warm_addresses.insert(coinbase);
            for (const auto& aa : tx.access_addresses) {
                host.warm_addresses.insert(to_evmc_addr(aa));
            }
            for (const auto& [sa, sk] : tx.access_storage) {
                host.warm_storage.emplace(to_evmc_addr(sa), to_evmc_b32(sk));
            }
            host.current_logs.clear();

            host.tx_ctx = evmc_tx_context{};
            std::memcpy(host.tx_ctx.tx_gas_price.bytes, tx.effective_gas_price_be.data(), 32);
            host.tx_ctx.tx_origin = sender;
            host.tx_ctx.block_coinbase = coinbase;
            host.tx_ctx.block_number = static_cast<int64_t>(env.number);
            host.tx_ctx.block_timestamp = static_cast<int64_t>(env.timestamp);
            host.tx_ctx.block_gas_limit = static_cast<int64_t>(env.gas_limit);
            std::memcpy(host.tx_ctx.block_prev_randao.bytes, env.prev_randao.data(), 32);
            intx::be::store(std::span<uint8_t, 32>(host.tx_ctx.chain_id.bytes), intx::uint256{env.chain_id});
            std::memcpy(host.tx_ctx.block_base_fee.bytes, env.base_fee_be.data(), 32);
            std::memcpy(host.tx_ctx.blob_base_fee.bytes, env.blob_base_fee_be.data(), 32);
            host.tx_ctx.block_slot_number = env.slot_number;

            evmc_message msg{};
            msg.kind = tx.has_recipient ? EVMC_CALL : EVMC_CREATE;
            msg.depth = 0;
            msg.gas = static_cast<int64_t>(tx.gas_limit - intrinsic);
            msg.sender = sender;
            msg.recipient = recipient;
            msg.code_address = recipient;
            msg.input_data = tx.data.empty() ? nullptr : tx.data.data();
            msg.input_size = tx.data.size();
            std::memcpy(msg.value.bytes, tx.value_be.data(), 32);

            auto res = host.call(msg);
            const uint64_t exec_gas = static_cast<uint64_t>(msg.gas) - static_cast<uint64_t>(std::max<int64_t>(0, res.gas_left));
            uint64_t used = intrinsic + exec_gas;
            if (res.status_code == EVMC_SUCCESS && res.gas_refund > 0) {
                const uint64_t cap = used / 5;
                used -= std::min<uint64_t>(cap, static_cast<uint64_t>(res.gas_refund));
            }
            const uint64_t unspent = tx.gas_limit - used;
            host.accounts[sender].balance += intx::uint256{unspent} * eff_price;
            host.accounts[coinbase].exists = true;
            host.accounts[coinbase].balance += intx::uint256{used} * prio_fee;

            for (auto& [_, acct] : host.accounts) {
                if (acct.selfdestructed) {
                    acct.nonce = 0;
                    acct.balance = 0;
                    acct.code.clear();
                    acct.code_hash = evmc::bytes32{};
                    acct.storage.clear();
                    acct.exists = false;
                }
            }

            cumulative_gas += used;
            EvmReceiptOut r;
            r.status = (res.status_code == EVMC_SUCCESS) ? 1 : 0;
            r.gas_used = used;
            r.cumulative_gas_used = cumulative_gas;
            r.logs = std::move(host.current_logs);
            out.receipts.push_back(std::move(r));
        }

        out.total_gas_used = cumulative_gas;
        out.storage_reads = std::move(host.storage_reads);
        for (const auto& [addr, st] : host.accounts) {
            EvmAccountDiff ad;
            ad.address = from_evmc_addr(addr);
            ad.nonce = st.nonce;
            ad.balance_be = store_u256_be(st.balance);
            ad.code = st.code;
            ad.destroyed = st.selfdestructed;
            out.account_diffs.push_back(std::move(ad));

            for (const auto& [k, v] : st.storage) {
                EvmStorageDiff sd;
                sd.address = ad.address;
                sd.key = from_evmc_b32(k);
                sd.value = from_evmc_b32(v);
                out.storage_diffs.push_back(std::move(sd));
            }
        }

        return out;
    } catch (const std::exception& e) {
        return std::unexpected(ReplayError{e.what()});
    } catch (...) {
        return std::unexpected(ReplayError{"unknown C++ exception in evmone replay"});
    }
}

} // namespace vantage
