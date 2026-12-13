#include "vantage/decode.hpp"
#include "keccak256.hpp"

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory_resource>
#include <vector>

namespace vantage {

void keccak256_bytes(std::span<const std::byte> input, std::span<uint8_t, 32> out) noexcept {
    detail::keccak256_raw(reinterpret_cast<const uint8_t*>(input.data()), input.size(), out.data());
}

namespace {

struct SecpCtx {
    secp256k1_context* ctx = nullptr;
    SecpCtx() noexcept : ctx(secp256k1_context_create(SECP256K1_CONTEXT_NONE)) {}
    ~SecpCtx() noexcept {
        if (ctx) secp256k1_context_destroy(ctx);
    }
    SecpCtx(const SecpCtx&) = delete;
    SecpCtx& operator=(const SecpCtx&) = delete;
};

inline secp256k1_context* thread_secp_ctx() noexcept {
    thread_local SecpCtx holder;
    return holder.ctx;
}

struct RlpItem {
    bool is_list = false;
    std::span<const uint8_t> payload{};
    std::span<const uint8_t> total{};
};

inline std::expected<RlpItem, DecodeError> decode_rlp_item(std::span<const uint8_t>& cursor) noexcept {
    if (cursor.empty()) {
        return std::unexpected(DecodeError{"unexpected end of RLP input"});
    }
    const uint8_t b0 = cursor[0];
    if (b0 < 0x80) {
        auto total = cursor.subspan(0, 1);
        cursor = cursor.subspan(1);
        return RlpItem{false, total, total};
    }
    if (b0 <= 0xb7) {
        const size_t len = static_cast<size_t>(b0 - 0x80);
        if (cursor.size() < 1 + len) {
            return std::unexpected(DecodeError{"truncated RLP short string"});
        }
        if (len == 1 && cursor[1] < 0x80) {
            return std::unexpected(DecodeError{"non-canonical single-byte RLP string"});
        }
        auto total = cursor.subspan(0, 1 + len);
        auto payload = cursor.subspan(1, len);
        cursor = cursor.subspan(1 + len);
        return RlpItem{false, payload, total};
    }
    if (b0 <= 0xbf) {
        const size_t len_bytes = static_cast<size_t>(b0 - 0xb7);
        if (cursor.size() < 1 + len_bytes) {
            return std::unexpected(DecodeError{"truncated RLP long string length"});
        }
        if (cursor[1] == 0) {
            return std::unexpected(DecodeError{"non-canonical leading zero in RLP string length"});
        }
        if (len_bytes > sizeof(size_t)) {
            return std::unexpected(DecodeError{"RLP string length overflows size_t"});
        }
        size_t len = 0;
        for (size_t i = 0; i < len_bytes; ++i) {
            len = (len << 8) | cursor[1 + i];
        }
        if (len <= 55) {
            return std::unexpected(DecodeError{"non-canonical long RLP string for short length"});
        }
        if (cursor.size() - (1 + len_bytes) < len) {
            return std::unexpected(DecodeError{"truncated RLP long string payload"});
        }
        auto total = cursor.subspan(0, 1 + len_bytes + len);
        auto payload = cursor.subspan(1 + len_bytes, len);
        cursor = cursor.subspan(1 + len_bytes + len);
        return RlpItem{false, payload, total};
    }
    if (b0 <= 0xf7) {
        const size_t len = static_cast<size_t>(b0 - 0xc0);
        if (cursor.size() < 1 + len) {
            return std::unexpected(DecodeError{"truncated RLP short list"});
        }
        auto total = cursor.subspan(0, 1 + len);
        auto payload = cursor.subspan(1, len);
        cursor = cursor.subspan(1 + len);
        return RlpItem{true, payload, total};
    }
    const size_t len_bytes = static_cast<size_t>(b0 - 0xf7);
    if (cursor.size() < 1 + len_bytes) {
        return std::unexpected(DecodeError{"truncated RLP long list length"});
    }
    if (cursor[1] == 0) {
        return std::unexpected(DecodeError{"non-canonical leading zero in RLP list length"});
    }
    if (len_bytes > sizeof(size_t)) {
        return std::unexpected(DecodeError{"RLP list length overflows size_t"});
    }
    size_t len = 0;
    for (size_t i = 0; i < len_bytes; ++i) {
        len = (len << 8) | cursor[1 + i];
    }
    if (len <= 55) {
        return std::unexpected(DecodeError{"non-canonical long RLP list for short length"});
    }
    if (cursor.size() - (1 + len_bytes) < len) {
        return std::unexpected(DecodeError{"truncated RLP long list payload"});
    }
    auto total = cursor.subspan(0, 1 + len_bytes + len);
    auto payload = cursor.subspan(1 + len_bytes, len);
    cursor = cursor.subspan(1 + len_bytes + len);
    return RlpItem{true, payload, total};
}

inline std::expected<std::span<const uint8_t>, DecodeError> next_bytes(std::span<const uint8_t>& list_cursor) noexcept {
    auto item = decode_rlp_item(list_cursor);
    if (!item) return std::unexpected(item.error());
    if (item->is_list) return std::unexpected(DecodeError{"expected RLP string, got list"});
    return item->payload;
}

inline std::expected<std::span<const uint8_t>, DecodeError> next_list(std::span<const uint8_t>& list_cursor) noexcept {
    auto item = decode_rlp_item(list_cursor);
    if (!item) return std::unexpected(item.error());
    if (!item->is_list) return std::unexpected(DecodeError{"expected RLP list, got string"});
    return item->payload;
}

inline std::expected<uint64_t, DecodeError> parse_u64(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() > 8) {
        return std::unexpected(DecodeError{"integer exceeds u64"});
    }
    if (!bytes.empty() && bytes[0] == 0) {
        return std::unexpected(DecodeError{"non-canonical integer with leading zero"});
    }
    uint64_t v = 0;
    for (uint8_t b : bytes) {
        v = (v << 8) | b;
    }
    return v;
}

inline std::expected<std::array<uint8_t, 16>, DecodeError> parse_be16(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() > 16) {
        return std::unexpected(DecodeError{"integer exceeds u128"});
    }
    if (!bytes.empty() && bytes[0] == 0) {
        return std::unexpected(DecodeError{"non-canonical u128 with leading zero"});
    }
    std::array<uint8_t, 16> out{};
    if (!bytes.empty()) {
        std::memcpy(out.data() + (16 - bytes.size()), bytes.data(), bytes.size());
    }
    return out;
}

inline std::expected<std::array<uint8_t, 32>, DecodeError> parse_be32_uint(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() > 32) {
        return std::unexpected(DecodeError{"integer exceeds u256"});
    }
    if (!bytes.empty() && bytes[0] == 0) {
        return std::unexpected(DecodeError{"non-canonical u256 with leading zero"});
    }
    std::array<uint8_t, 32> out{};
    if (!bytes.empty()) {
        std::memcpy(out.data() + (32 - bytes.size()), bytes.data(), bytes.size());
    }
    return out;
}

template <size_t N>
inline std::expected<std::array<uint8_t, N>, DecodeError> parse_fixed(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() != N) {
        return std::unexpected(DecodeError{"fixed-length byte field size mismatch"});
    }
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), bytes.data(), N);
    return out;
}

inline void append_rlp_bytes(std::pmr::vector<uint8_t>& out, std::span<const uint8_t> data) {
    if (data.size() == 1 && data[0] < 0x80) {
        out.push_back(data[0]);
    } else if (data.size() <= 55) {
        out.push_back(static_cast<uint8_t>(0x80 + data.size()));
        out.insert(out.end(), data.begin(), data.end());
    } else {
        uint8_t len_buf[8];
        size_t n = 0;
        size_t len = data.size();
        while (len > 0) {
            len_buf[7 - n] = static_cast<uint8_t>(len & 0xff);
            len >>= 8;
            ++n;
        }
        out.push_back(static_cast<uint8_t>(0xb7 + n));
        out.insert(out.end(), len_buf + (8 - n), len_buf + 8);
        out.insert(out.end(), data.begin(), data.end());
    }
}

inline void wrap_rlp_list(std::pmr::vector<uint8_t>& payload, std::pmr::vector<uint8_t>& out) {
    if (payload.size() <= 55) {
        out.push_back(static_cast<uint8_t>(0xc0 + payload.size()));
    } else {
        uint8_t len_buf[8];
        size_t n = 0;
        size_t len = payload.size();
        while (len > 0) {
            len_buf[7 - n] = static_cast<uint8_t>(len & 0xff);
            len >>= 8;
            ++n;
        }
        out.push_back(static_cast<uint8_t>(0xf7 + n));
        out.insert(out.end(), len_buf + (8 - n), len_buf + 8);
    }
    out.insert(out.end(), payload.begin(), payload.end());
}

inline std::expected<std::array<uint8_t, 20>, DecodeError> recover_address(
    const uint8_t msg32[32],
    int rec_id,
    std::span<const uint8_t> r_bytes,
    std::span<const uint8_t> s_bytes) noexcept {
    if (rec_id < 0 || rec_id > 3) {
        return std::unexpected(DecodeError{"invalid recovery id"});
    }
    if (r_bytes.empty() || s_bytes.empty() || r_bytes.size() > 32 || s_bytes.size() > 32) {
        return std::unexpected(DecodeError{"invalid signature component length"});
    }
    if (r_bytes[0] == 0 || s_bytes[0] == 0) {
        return std::unexpected(DecodeError{"non-canonical signature scalar"});
    }
    uint8_t sig64[64]{};
    std::memcpy(sig64 + (32 - r_bytes.size()), r_bytes.data(), r_bytes.size());
    std::memcpy(sig64 + 32 + (32 - s_bytes.size()), s_bytes.data(), s_bytes.size());

    auto* ctx = thread_secp_ctx();
    secp256k1_ecdsa_recoverable_signature sig{};
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, sig64, rec_id)) {
        return std::unexpected(DecodeError{"invalid compact ECDSA signature"});
    }
    secp256k1_pubkey pubkey{};
    if (!secp256k1_ecdsa_recover(ctx, &pubkey, &sig, msg32)) {
        return std::unexpected(DecodeError{"ECDSA sender recovery failed"});
    }
    uint8_t uncompressed[65]{};
    size_t out_len = 65;
    secp256k1_ec_pubkey_serialize(ctx, uncompressed, &out_len, &pubkey, SECP256K1_EC_UNCOMPRESSED);
    uint8_t hash[32]{};
    detail::keccak256_raw(uncompressed + 1, 64, hash);
    std::array<uint8_t, 20> addr{};
    std::memcpy(addr.data(), hash + 12, 20);
    return addr;
}

inline std::expected<void, DecodeError> decode_tx_into(
    std::span<const uint8_t> raw_tx,
    BlockColumns& cols,
    uint32_t tx_index,
    bool recover_senders,
    std::pmr::memory_resource* arena) noexcept {
    if (raw_tx.empty()) {
        return std::unexpected(DecodeError{"empty transaction bytes"});
    }

    // Record raw encoded tx
    cols.encoded_tx_offsets.push_back(static_cast<uint32_t>(cols.encoded_tx_bytes.size()));
    cols.encoded_tx_bytes.insert(cols.encoded_tx_bytes.end(), raw_tx.begin(), raw_tx.end());
    cols.rlp_sizes.push_back(static_cast<uint32_t>(raw_tx.size()));

    uint8_t tx_hash[32]{};
    detail::keccak256_raw(raw_tx.data(), raw_tx.size(), tx_hash);
    cols.tx_hashes.insert(cols.tx_hashes.end(), tx_hash, tx_hash + 32);

    const uint8_t first = raw_tx[0];
    uint8_t tx_type = 0;
    std::span<const uint8_t> payload{};
    if (first >= 0xc0) {
        tx_type = 0;
        std::span<const uint8_t> cur = raw_tx;
        auto item = decode_rlp_item(cur);
        if (!item || !item->is_list) {
            return std::unexpected(DecodeError{"invalid legacy transaction RLP"});
        }
        if (!cur.empty()) {
            return std::unexpected(DecodeError{"trailing bytes in legacy transaction"});
        }
        payload = item->payload;
    } else if ((first >= 1 && first <= 4) || first == 0x7e) {
        tx_type = first;
        std::span<const uint8_t> cur = raw_tx.subspan(1);
        auto item = decode_rlp_item(cur);
        if (!item || !item->is_list) {
            return std::unexpected(DecodeError{"invalid typed transaction RLP"});
        }
        if (!cur.empty()) {
            return std::unexpected(DecodeError{"trailing bytes in typed transaction"});
        }
        payload = item->payload;
    } else {
        return std::unexpected(DecodeError{"unsupported transaction type"});
    }
    cols.tx_types.push_back(tx_type);

    auto cur = payload;
    uint64_t chain_id = 0;
    uint64_t nonce = 0;
    std::array<uint8_t, 16> gas_price{};
    std::array<uint8_t, 16> max_fee{};
    std::array<uint8_t, 16> max_prio{};
    std::array<uint8_t, 16> max_blob{};
    uint64_t gas_limit = 0;
    std::span<const uint8_t> to_bytes{};
    std::span<const uint8_t> value_bytes{};
    std::span<const uint8_t> data_bytes{};
    std::span<const uint8_t> access_list_raw{};
    std::array<uint8_t, 20> deposit_from{};
    bool has_deposit_from = false;
    uint32_t access_list_count = 0;
    uint8_t blob_count = 0;
    uint32_t auth_count = 0;
    uint64_t v_or_y = 0;
    std::span<const uint8_t> r_bytes{};
    std::span<const uint8_t> s_bytes{};

    // Track signing spans for legacy or typed transactions
    std::span<const uint8_t> pre_sig_start = payload;
    std::span<const uint8_t> pre_sig_end = payload;

    if (tx_type == 0x7e) {
        // OP-Stack Deposit tx: [sourceHash, from, to, mint, value, gasLimit, isSystemTx, data]
        auto src_b = next_bytes(cur);  if (!src_b) return std::unexpected(src_b.error());
        auto from_b = next_bytes(cur); if (!from_b) return std::unexpected(from_b.error());
        auto to_b = next_bytes(cur);   if (!to_b) return std::unexpected(to_b.error());
        auto mint_b = next_bytes(cur); if (!mint_b) return std::unexpected(mint_b.error());
        auto val_b = next_bytes(cur);  if (!val_b) return std::unexpected(val_b.error());
        auto gl_b = next_bytes(cur);   if (!gl_b) return std::unexpected(gl_b.error());
        auto sys_b = next_bytes(cur);  if (!sys_b) return std::unexpected(sys_b.error());
        auto dat_b = next_bytes(cur);  if (!dat_b) return std::unexpected(dat_b.error());
        if (!cur.empty()) return std::unexpected(DecodeError{"extra fields in deposit tx"});
        auto ff = parse_fixed<20>(*from_b); if (!ff) return std::unexpected(ff.error());
        auto gl = parse_u64(*gl_b); if (!gl) return std::unexpected(gl.error());
        (void)src_b; (void)mint_b; (void)sys_b;
        deposit_from = *ff;
        has_deposit_from = true;
        to_bytes = *to_b;
        value_bytes = *val_b;
        gas_limit = *gl;
        data_bytes = *dat_b;
    } else if (tx_type == 0) {
        auto nonce_b = next_bytes(cur); if (!nonce_b) return std::unexpected(nonce_b.error());
        auto gp_b = next_bytes(cur);    if (!gp_b) return std::unexpected(gp_b.error());
        auto gl_b = next_bytes(cur);    if (!gl_b) return std::unexpected(gl_b.error());
        auto to_b = next_bytes(cur);    if (!to_b) return std::unexpected(to_b.error());
        auto val_b = next_bytes(cur);   if (!val_b) return std::unexpected(val_b.error());
        auto dat_b = next_bytes(cur);   if (!dat_b) return std::unexpected(dat_b.error());
        pre_sig_end = cur;
        auto v_b = next_bytes(cur);     if (!v_b) return std::unexpected(v_b.error());
        auto r_b = next_bytes(cur);     if (!r_b) return std::unexpected(r_b.error());
        auto s_b = next_bytes(cur);     if (!s_b) return std::unexpected(s_b.error());
        if (!cur.empty()) return std::unexpected(DecodeError{"extra fields in type 0 tx"});

        auto n = parse_u64(*nonce_b); if (!n) return std::unexpected(n.error());
        auto gp = parse_be16(*gp_b); if (!gp) return std::unexpected(gp.error());
        auto gl = parse_u64(*gl_b); if (!gl) return std::unexpected(gl.error());
        auto v = parse_u64(*v_b); if (!v) return std::unexpected(v.error());
        nonce = *n; gas_price = *gp; max_fee = *gp; gas_limit = *gl;
        to_bytes = *to_b; value_bytes = *val_b; data_bytes = *dat_b;
        v_or_y = *v; r_bytes = *r_b; s_bytes = *s_b;
    } else if (tx_type == 1) {
        auto cid_b = next_bytes(cur);   if (!cid_b) return std::unexpected(cid_b.error());
        auto nonce_b = next_bytes(cur); if (!nonce_b) return std::unexpected(nonce_b.error());
        auto gp_b = next_bytes(cur);    if (!gp_b) return std::unexpected(gp_b.error());
        auto gl_b = next_bytes(cur);    if (!gl_b) return std::unexpected(gl_b.error());
        auto to_b = next_bytes(cur);    if (!to_b) return std::unexpected(to_b.error());
        auto val_b = next_bytes(cur);   if (!val_b) return std::unexpected(val_b.error());
        auto dat_b = next_bytes(cur);   if (!dat_b) return std::unexpected(dat_b.error());
        auto al_b = next_list(cur);     if (!al_b) return std::unexpected(al_b.error());
        pre_sig_end = cur;
        auto y_b = next_bytes(cur);     if (!y_b) return std::unexpected(y_b.error());
        auto r_b = next_bytes(cur);     if (!r_b) return std::unexpected(r_b.error());
        auto s_b = next_bytes(cur);     if (!s_b) return std::unexpected(s_b.error());
        if (!cur.empty()) return std::unexpected(DecodeError{"extra fields in type 1 tx"});

        auto cid = parse_u64(*cid_b); if (!cid) return std::unexpected(cid.error());
        auto n = parse_u64(*nonce_b); if (!n) return std::unexpected(n.error());
        auto gp = parse_be16(*gp_b);  if (!gp) return std::unexpected(gp.error());
        auto gl = parse_u64(*gl_b);   if (!gl) return std::unexpected(gl.error());
        auto y = parse_u64(*y_b);     if (!y) return std::unexpected(y.error());
        chain_id = *cid; nonce = *n; gas_price = *gp; max_fee = *gp; gas_limit = *gl;
        to_bytes = *to_b; value_bytes = *val_b; data_bytes = *dat_b; access_list_raw = *al_b;
        v_or_y = *y; r_bytes = *r_b; s_bytes = *s_b;
    } else {
        // Types 2, 3, 4 share prefix: [chainId, nonce, maxPriorityFee, maxFee, gasLimit, to, value, data, accessList, ...]
        auto cid_b = next_bytes(cur);   if (!cid_b) return std::unexpected(cid_b.error());
        auto nonce_b = next_bytes(cur); if (!nonce_b) return std::unexpected(nonce_b.error());
        auto mp_b = next_bytes(cur);    if (!mp_b) return std::unexpected(mp_b.error());
        auto mf_b = next_bytes(cur);    if (!mf_b) return std::unexpected(mf_b.error());
        auto gl_b = next_bytes(cur);    if (!gl_b) return std::unexpected(gl_b.error());
        auto to_b = next_bytes(cur);    if (!to_b) return std::unexpected(to_b.error());
        auto val_b = next_bytes(cur);   if (!val_b) return std::unexpected(val_b.error());
        auto dat_b = next_bytes(cur);   if (!dat_b) return std::unexpected(dat_b.error());
        auto al_b = next_list(cur);     if (!al_b) return std::unexpected(al_b.error());

        auto cid = parse_u64(*cid_b); if (!cid) return std::unexpected(cid.error());
        auto n = parse_u64(*nonce_b); if (!n) return std::unexpected(n.error());
        auto mp = parse_be16(*mp_b);  if (!mp) return std::unexpected(mp.error());
        auto mf = parse_be16(*mf_b);  if (!mf) return std::unexpected(mf.error());
        auto gl = parse_u64(*gl_b);   if (!gl) return std::unexpected(gl.error());
        chain_id = *cid; nonce = *n; max_prio = *mp; max_fee = *mf; gas_limit = *gl;
        to_bytes = *to_b; value_bytes = *val_b; data_bytes = *dat_b; access_list_raw = *al_b;

        if (tx_type == 3) {
            auto mb_b = next_bytes(cur); if (!mb_b) return std::unexpected(mb_b.error());
            auto bh_b = next_list(cur);  if (!bh_b) return std::unexpected(bh_b.error());
            auto mb = parse_be16(*mb_b); if (!mb) return std::unexpected(mb.error());
            max_blob = *mb;
            auto bh_cur = *bh_b;
            while (!bh_cur.empty()) {
                auto h = next_bytes(bh_cur); if (!h) return std::unexpected(h.error());
                auto fh = parse_fixed<32>(*h); if (!fh) return std::unexpected(fh.error());
                cols.blob_hashes.insert(cols.blob_hashes.end(), fh->begin(), fh->end());
                ++blob_count;
            }
        } else if (tx_type == 4) {
            auto auth_list_b = next_list(cur); if (!auth_list_b) return std::unexpected(auth_list_b.error());
            auto acur = *auth_list_b;
            while (!acur.empty()) {
                auto tup = next_list(acur); if (!tup) return std::unexpected(tup.error());
                auto tc = *tup;
                auto acid_b = next_bytes(tc);  if (!acid_b) return std::unexpected(acid_b.error());
                auto aaddr_b = next_bytes(tc); if (!aaddr_b) return std::unexpected(aaddr_b.error());
                auto anon_b = next_bytes(tc);  if (!anon_b) return std::unexpected(anon_b.error());
                auto ay_b = next_bytes(tc);    if (!ay_b) return std::unexpected(ay_b.error());
                auto ar_b = next_bytes(tc);    if (!ar_b) return std::unexpected(ar_b.error());
                auto as_b = next_bytes(tc);    if (!as_b) return std::unexpected(as_b.error());
                if (!tc.empty()) return std::unexpected(DecodeError{"extra fields in EIP-7702 auth tuple"});

                auto acid = parse_u64(*acid_b); if (!acid) return std::unexpected(acid.error());
                auto aaddr = parse_fixed<20>(*aaddr_b); if (!aaddr) return std::unexpected(aaddr.error());
                auto anon = parse_u64(*anon_b); if (!anon) return std::unexpected(anon.error());
                auto ay = parse_u64(*ay_b); if (!ay) return std::unexpected(ay.error());

                cols.auth_tx_indices.push_back(tx_index);
                cols.auth_chain_ids.push_back(*acid);
                cols.auth_addresses.insert(cols.auth_addresses.end(), aaddr->begin(), aaddr->end());
                cols.auth_nonces.push_back(*anon);

                std::array<uint8_t, 20> auth_signer{};
                uint8_t ok = 0;
                if (recover_senders) {
                    std::pmr::vector<uint8_t> inner(arena);
                    append_rlp_bytes(inner, *acid_b);
                    append_rlp_bytes(inner, *aaddr_b);
                    append_rlp_bytes(inner, *anon_b);
                    std::pmr::vector<uint8_t> msg(arena);
                    msg.push_back(0x05);
                    wrap_rlp_list(inner, msg);
                    uint8_t ahash[32]{};
                    detail::keccak256_raw(msg.data(), msg.size(), ahash);
                    if (*ay <= 1) {
                        if (auto rec = recover_address(ahash, static_cast<int>(*ay), *ar_b, *as_b)) {
                            auth_signer = *rec;
                            ok = 1;
                        }
                    }
                }
                cols.auth_authorities.insert(cols.auth_authorities.end(), auth_signer.begin(), auth_signer.end());
                cols.auth_authority_ok.push_back(ok);
                ++auth_count;
            }
        }

        pre_sig_end = cur;
        auto y_b = next_bytes(cur); if (!y_b) return std::unexpected(y_b.error());
        auto r_b = next_bytes(cur); if (!r_b) return std::unexpected(r_b.error());
        auto s_b = next_bytes(cur); if (!s_b) return std::unexpected(s_b.error());
        if (!cur.empty()) return std::unexpected(DecodeError{"extra fields in typed tx"});
        auto y = parse_u64(*y_b); if (!y) return std::unexpected(y.error());
        v_or_y = *y; r_bytes = *r_b; s_bytes = *s_b;
    }

    // Validate and store access list entries into SoA columns
    if (tx_type >= 1 && tx_type <= 4) {
        auto al_cur = access_list_raw;
        while (!al_cur.empty()) {
            auto entry = next_list(al_cur); if (!entry) return std::unexpected(entry.error());
            auto ec = *entry;
            auto addr_b = next_bytes(ec); if (!addr_b) return std::unexpected(addr_b.error());
            if (addr_b->size() != 20) return std::unexpected(DecodeError{"invalid access list address"});
            auto slots = next_list(ec); if (!slots) return std::unexpected(slots.error());
            if (!ec.empty()) return std::unexpected(DecodeError{"extra fields in access list entry"});
            cols.al_tx_indices.push_back(tx_index);
            cols.al_addresses.insert(cols.al_addresses.end(), addr_b->begin(), addr_b->end());
            uint32_t slot_cnt = 0;
            auto sc = *slots;
            while (!sc.empty()) {
                auto slot = next_bytes(sc); if (!slot) return std::unexpected(slot.error());
                if (slot->size() != 32) return std::unexpected(DecodeError{"invalid access list storage key"});
                cols.al_slots.insert(cols.al_slots.end(), slot->begin(), slot->end());
                ++slot_cnt;
            }
            cols.al_slot_counts.push_back(slot_cnt);
            ++access_list_count;
        }
    }

    // Recipient
    if (to_bytes.empty()) {
        cols.has_recipient.push_back(0);
        cols.recipients.insert(cols.recipients.end(), 20, 0);
    } else if (to_bytes.size() == 20) {
        cols.has_recipient.push_back(1);
        cols.recipients.insert(cols.recipients.end(), to_bytes.begin(), to_bytes.end());
    } else {
        return std::unexpected(DecodeError{"invalid recipient address length"});
    }

    auto val32 = parse_be32_uint(value_bytes);
    if (!val32) return std::unexpected(val32.error());

    cols.nonces.push_back(nonce);
    cols.values_be32.insert(cols.values_be32.end(), val32->begin(), val32->end());
    cols.gas_limits.push_back(gas_limit);
    cols.gas_prices_be16.insert(cols.gas_prices_be16.end(), gas_price.begin(), gas_price.end());
    cols.max_fees_be16.insert(cols.max_fees_be16.end(), max_fee.begin(), max_fee.end());
    cols.max_prio_fees_be16.insert(cols.max_prio_fees_be16.end(), max_prio.begin(), max_prio.end());
    cols.max_blob_fees_be16.insert(cols.max_blob_fees_be16.end(), max_blob.begin(), max_blob.end());
    cols.blob_counts.push_back(blob_count);
    cols.auth_counts.push_back(auth_count);
    cols.access_list_counts.push_back(access_list_count);

    std::array<uint8_t, 4> sel{};
    if (data_bytes.size() >= 4) {
        std::memcpy(sel.data(), data_bytes.data(), 4);
    } else if (!data_bytes.empty()) {
        std::memcpy(sel.data(), data_bytes.data(), data_bytes.size());
    }
    cols.selectors.insert(cols.selectors.end(), sel.begin(), sel.end());
    cols.input_sizes.push_back(static_cast<uint32_t>(data_bytes.size()));
    cols.input_offsets.push_back(static_cast<uint32_t>(cols.input_data.size()));
    cols.input_data.insert(cols.input_data.end(), data_bytes.begin(), data_bytes.end());

    // Sender recovery
    if (has_deposit_from) {
        cols.senders.insert(cols.senders.end(), deposit_from.begin(), deposit_from.end());
    } else if (recover_senders) {
        uint8_t sighash[32]{};
        int rec_id = -1;
        const size_t body_len = static_cast<size_t>(pre_sig_end.data() - pre_sig_start.data());
        std::span<const uint8_t> body(pre_sig_start.data(), body_len);

        if (tx_type == 0) {
            if (v_or_y == 27 || v_or_y == 28) {
                rec_id = static_cast<int>(v_or_y - 27);
                std::pmr::vector<uint8_t> tmp_payload(body.begin(), body.end(), arena);
                std::pmr::vector<uint8_t> msg(arena);
                wrap_rlp_list(tmp_payload, msg);
                detail::keccak256_raw(msg.data(), msg.size(), sighash);
            } else if (v_or_y >= 35) {
                chain_id = (v_or_y - 35) / 2;
                rec_id = static_cast<int>((v_or_y - 35) % 2);
                uint8_t cid_be[8]{};
                size_t cn = 0;
                uint64_t tmp = chain_id;
                while (tmp > 0) { cid_be[7 - cn] = static_cast<uint8_t>(tmp & 0xff); tmp >>= 8; ++cn; }
                std::pmr::vector<uint8_t> tmp_payload(body.begin(), body.end(), arena);
                append_rlp_bytes(tmp_payload, std::span<const uint8_t>(cid_be + (8 - cn), cn));
                append_rlp_bytes(tmp_payload, {});
                append_rlp_bytes(tmp_payload, {});
                std::pmr::vector<uint8_t> msg(arena);
                wrap_rlp_list(tmp_payload, msg);
                detail::keccak256_raw(msg.data(), msg.size(), sighash);
            } else {
                return std::unexpected(DecodeError{"invalid legacy v value"});
            }
        } else {
            if (v_or_y > 1) return std::unexpected(DecodeError{"invalid typed yParity"});
            rec_id = static_cast<int>(v_or_y);
            std::pmr::vector<uint8_t> tmp_payload(body.begin(), body.end(), arena);
            std::pmr::vector<uint8_t> msg(arena);
            msg.push_back(tx_type);
            wrap_rlp_list(tmp_payload, msg);
            detail::keccak256_raw(msg.data(), msg.size(), sighash);
        }

        auto sender = recover_address(sighash, rec_id, r_bytes, s_bytes);
        if (!sender) return std::unexpected(sender.error());
        cols.senders.insert(cols.senders.end(), sender->begin(), sender->end());
    } else {
        cols.senders.insert(cols.senders.end(), 20, 0);
    }

    return {};
}

} // namespace

std::expected<BlockColumns, DecodeError> decode_block_rlp(
    std::span<const std::byte> rlp,
    const CppForkRules& rules,
    bool recover_senders) noexcept {
    std::array<std::byte, 65536> stack_buf;
    std::pmr::monotonic_buffer_resource arena(stack_buf.data(), stack_buf.size());

    std::span<const uint8_t> cursor(reinterpret_cast<const uint8_t*>(rlp.data()), rlp.size());
    auto outer = decode_rlp_item(cursor);
    if (!outer || !outer->is_list) {
        return std::unexpected(DecodeError{"block RLP must be an RLP list"});
    }
    if (!cursor.empty()) {
        return std::unexpected(DecodeError{"trailing bytes after block RLP"});
    }

    auto bcur = outer->payload;
    auto hdr_item = decode_rlp_item(bcur);
    if (!hdr_item || !hdr_item->is_list) {
        return std::unexpected(DecodeError{"block header must be an RLP list"});
    }

    BlockColumns cols;
    detail::keccak256_raw(hdr_item->total.data(), hdr_item->total.size(), cols.block_hash.data());

    auto hcur = hdr_item->payload;
    auto f0 = next_bytes(hcur); if (!f0) return std::unexpected(f0.error());
    auto ph = parse_fixed<32>(*f0); if (!ph) return std::unexpected(ph.error());
    cols.parent_hash = *ph;

    auto f1 = next_bytes(hcur); if (!f1) return std::unexpected(f1.error());
    auto oh = parse_fixed<32>(*f1); if (!oh) return std::unexpected(oh.error());
    cols.ommers_hash = *oh;

    auto f2 = next_bytes(hcur); if (!f2) return std::unexpected(f2.error());
    auto fr = parse_fixed<20>(*f2); if (!fr) return std::unexpected(fr.error());
    cols.fee_recipient = *fr;

    auto f3 = next_bytes(hcur); if (!f3) return std::unexpected(f3.error());
    auto sr = parse_fixed<32>(*f3); if (!sr) return std::unexpected(sr.error());
    cols.state_root = *sr;

    auto f4 = next_bytes(hcur); if (!f4) return std::unexpected(f4.error());
    auto tr = parse_fixed<32>(*f4); if (!tr) return std::unexpected(tr.error());
    cols.transactions_root = *tr;

    auto f5 = next_bytes(hcur); if (!f5) return std::unexpected(f5.error());
    auto rr = parse_fixed<32>(*f5); if (!rr) return std::unexpected(rr.error());
    cols.receipts_root = *rr;

    auto f6 = next_bytes(hcur); if (!f6) return std::unexpected(f6.error());
    if (f6->size() != 256) return std::unexpected(DecodeError{"invalid logsBloom size"});

    auto f7 = next_bytes(hcur); if (!f7) return std::unexpected(f7.error()); // difficulty
    if (!parse_u64(*f7)) return std::unexpected(DecodeError{"invalid difficulty"});

    auto f8 = next_bytes(hcur); if (!f8) return std::unexpected(f8.error());
    auto num = parse_u64(*f8); if (!num) return std::unexpected(num.error());
    cols.number = *num;

    auto f9 = next_bytes(hcur); if (!f9) return std::unexpected(f9.error());
    auto gl = parse_u64(*f9); if (!gl) return std::unexpected(gl.error());
    cols.gas_limit = *gl;

    auto f10 = next_bytes(hcur); if (!f10) return std::unexpected(f10.error());
    auto gu = parse_u64(*f10); if (!gu) return std::unexpected(gu.error());
    cols.gas_used = *gu;

    auto f11 = next_bytes(hcur); if (!f11) return std::unexpected(f11.error());
    auto ts = parse_u64(*f11); if (!ts) return std::unexpected(ts.error());
    cols.timestamp = *ts;

    auto f12 = next_bytes(hcur); if (!f12) return std::unexpected(f12.error());
    cols.extra_data.assign(f12->begin(), f12->end());

    auto f13 = next_bytes(hcur); if (!f13) return std::unexpected(f13.error());
    auto pr = parse_fixed<32>(*f13); if (!pr) return std::unexpected(pr.error());
    cols.prev_randao = *pr;

    auto f14 = next_bytes(hcur); if (!f14) return std::unexpected(f14.error());
    if (f14->size() != 8) return std::unexpected(DecodeError{"invalid header nonce size"});

    // EIP-1559 baseFeePerGas
    if (!hcur.empty()) {
        auto bf_b = next_bytes(hcur); if (!bf_b) return std::unexpected(bf_b.error());
        auto bf = parse_be16(*bf_b); if (!bf) return std::unexpected(bf.error());
        uint64_t hi = 0, lo = 0;
        for (int i = 0; i < 8; ++i) hi = (hi << 8) | (*bf)[i];
        for (int i = 8; i < 16; ++i) lo = (lo << 8) | (*bf)[i];
        cols.base_fee_hi = hi;
        cols.base_fee_lo = lo;
    }
    // EIP-4895 withdrawalsRoot
    if (!hcur.empty()) {
        auto wr_b = next_bytes(hcur); if (!wr_b) return std::unexpected(wr_b.error());
        auto wr = parse_fixed<32>(*wr_b); if (!wr) return std::unexpected(wr.error());
        cols.withdrawals_root = *wr;
        cols.has_withdrawals_root = true;
    }
    // EIP-4844 / Cancun fields
    if (rules.has_blob_fields && !hcur.empty()) {
        auto bgu_b = next_bytes(hcur); if (!bgu_b) return std::unexpected(bgu_b.error());
        auto bgu = parse_u64(*bgu_b); if (!bgu) return std::unexpected(bgu.error());
        cols.blob_gas_used = *bgu;
        if (!hcur.empty()) {
            auto ebg_b = next_bytes(hcur); if (!ebg_b) return std::unexpected(ebg_b.error());
            auto ebg = parse_u64(*ebg_b); if (!ebg) return std::unexpected(ebg.error());
            cols.excess_blob_gas = *ebg;
        }
        if (!hcur.empty()) {
            auto pbr_b = next_bytes(hcur); if (!pbr_b) return std::unexpected(pbr_b.error());
            if (pbr_b->size() != 32) return std::unexpected(DecodeError{"invalid parentBeaconBlockRoot"});
        }
    }
    // EIP-7685 requestsHash (Prague+)
    if (!hcur.empty()) {
        auto req_b = next_bytes(hcur); if (!req_b) return std::unexpected(req_b.error());
        auto req = parse_fixed<32>(*req_b); if (!req) return std::unexpected(req.error());
        cols.requests_hash = *req;
        cols.has_requests_hash = true;
    }
    // EIP-7928 balHash & EIP-7843 slotNumber (Amsterdam/Glamsterdam)
    if (rules.has_bal_hash && !hcur.empty()) {
        auto bal_b = next_bytes(hcur); if (!bal_b) return std::unexpected(bal_b.error());
        auto bal = parse_fixed<32>(*bal_b); if (!bal) return std::unexpected(bal.error());
        cols.bal_hash = *bal;
        cols.has_bal_hash = true;
    }
    if (rules.has_slot_number && !hcur.empty()) {
        auto slot_b = next_bytes(hcur); if (!slot_b) return std::unexpected(slot_b.error());
        auto slot = parse_u64(*slot_b); if (!slot) return std::unexpected(slot.error());
        cols.slot_number = *slot;
        cols.has_slot_number = true;
    }

    // Transactions list
    auto txs_item = decode_rlp_item(bcur);
    if (!txs_item || !txs_item->is_list) {
        return std::unexpected(DecodeError{"block transactions must be an RLP list"});
    }
    cols.raw_txs_rlp.assign(txs_item->total.begin(), txs_item->total.end());

    auto tcur = txs_item->payload;
    uint32_t tx_idx = 0;
    while (!tcur.empty()) {
        auto tx_item = decode_rlp_item(tcur);
        if (!tx_item) return std::unexpected(tx_item.error());
        // In block RLP, legacy tx is an RLP list, typed tx (1..4) is an RLP byte string!
        std::span<const uint8_t> raw_tx = tx_item->is_list ? tx_item->total : tx_item->payload;
        auto res = decode_tx_into(raw_tx, cols, tx_idx, recover_senders, &arena);
        if (!res) return std::unexpected(res.error());
        ++tx_idx;
    }
    cols.input_offsets.push_back(static_cast<uint32_t>(cols.input_data.size()));
    cols.encoded_tx_offsets.push_back(static_cast<uint32_t>(cols.encoded_tx_bytes.size()));

    // Ommers list (must exist)
    auto ommers = next_list(bcur);
    if (!ommers) return std::unexpected(ommers.error());
    // Optional withdrawals list (and optional requests) allowed cleanly
    while (!bcur.empty()) {
        auto item = decode_rlp_item(bcur);
        if (!item) return std::unexpected(item.error());
    }

    return cols;
}

std::expected<BlockColumns, DecodeError> decode_single_tx_rlp(
    std::span<const std::byte> raw_tx,
    bool recover_sender) noexcept {
    std::array<std::byte, 16384> stack_buf;
    std::pmr::monotonic_buffer_resource arena(stack_buf.data(), stack_buf.size());
    BlockColumns cols;
    std::span<const uint8_t> bytes(reinterpret_cast<const uint8_t*>(raw_tx.data()), raw_tx.size());
    auto res = decode_tx_into(bytes, cols, 0, recover_sender, &arena);
    if (!res) return std::unexpected(res.error());
    cols.input_offsets.push_back(static_cast<uint32_t>(cols.input_data.size()));
    cols.encoded_tx_offsets.push_back(static_cast<uint32_t>(cols.encoded_tx_bytes.size()));
    return cols;
}

} // namespace vantage
