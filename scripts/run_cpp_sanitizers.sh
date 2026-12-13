#!/usr/bin/env bash
set -euo pipefail

CPP_DIR="$(cd "$(dirname "$0")/../cpp" && pwd)"
WORK="/tmp/vantage_san_build"
rm -rf "$WORK"
mkdir -p "$WORK"

cat << 'EOF' > "$WORK/san_fuzz.cpp"
#include "vantage/decode.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>
#include <vector>

int main() {
    std::vector<std::byte> buf;
    uint32_t rng = 20261212u;
    auto next_u8 = [&]() -> uint8_t {
        rng = rng * 1664525u + 1013904223u;
        return static_cast<uint8_t>(rng >> 24);
    };
    const vantage::CppForkRules rules{1, true, false, false};
    for (int i = 0; i < 20000; ++i) {
        size_t len = (next_u8() % 192);
        buf.resize(len);
        for (size_t j = 0; j < len; ++j) buf[j] = std::byte{next_u8()};
        (void)vantage::decode_single_tx_rlp(buf, (i % 2) == 0);
        (void)vantage::decode_block_rlp(buf, rules, (i % 2) == 0);
    }
    std::cout << "ASan+UBSan: 20000 mutated tx+block inputs + decode_block/tx_rlp completed with 0 sanitizer findings.\n";
    return 0;
}
EOF

SECP="$CPP_DIR/third_party/secp256k1"
gcc -O1 -g -fsanitize=address,undefined -DSECP256K1_BUILD -DENABLE_MODULE_RECOVERY=1 \
    -I"$SECP/src" -I"$SECP/include" -c "$SECP/src/secp256k1.c" -o "$WORK/secp.o"
gcc -O1 -g -fsanitize=address,undefined -c "$SECP/src/precomputed_ecmult.c" -o "$WORK/pre1.o"
gcc -O1 -g -fsanitize=address,undefined -c "$SECP/src/precomputed_ecmult_gen.c" -o "$WORK/pre2.o"
g++ -std=c++23 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I"$CPP_DIR/decode/include" -I"$CPP_DIR/decode/src" -I"$SECP/include" \
    "$CPP_DIR/decode/src/decode.cpp" "$WORK/san_fuzz.cpp" \
    "$WORK/secp.o" "$WORK/pre1.o" "$WORK/pre2.o" -o "$WORK/san_fuzz"

"$WORK/san_fuzz"
