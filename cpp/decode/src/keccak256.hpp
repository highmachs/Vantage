#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <span>

namespace vantage::detail {

inline uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64 - n));
}

inline void keccak_f1600(uint64_t st[25]) noexcept {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned R[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static constexpr unsigned PILN[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5];
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            const uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = PILN[i];
            const uint64_t tmp = st[j];
            st[j] = rotl64(t, R[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= RC[round];
    }
}

inline void keccak256_raw(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    constexpr size_t rate = 136; // 1088 bits for Keccak-256
    uint64_t st[25]{};
    uint8_t block[rate]{};

    while (len >= rate) {
        for (size_t i = 0; i < rate / 8; ++i) {
            uint64_t v = 0;
            std::memcpy(&v, data + i * 8, 8);
            st[i] ^= v;
        }
        keccak_f1600(st);
        data += rate;
        len -= rate;
    }

    std::memcpy(block, data, len);
    block[len] = 0x01; // Ethereum Keccak-256 domain separator (NOT 0x06 SHA3)
    block[rate - 1] |= 0x80;
    for (size_t i = 0; i < rate / 8; ++i) {
        uint64_t v = 0;
        std::memcpy(&v, block + i * 8, 8);
        st[i] ^= v;
    }
    keccak_f1600(st);
    std::memcpy(out, st, 32);
}

} // namespace vantage::detail
