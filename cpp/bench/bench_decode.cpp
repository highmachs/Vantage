#include "vantage/decode.hpp"
#include <benchmark/benchmark.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <vector>

static std::vector<std::byte> load_shared_fixture(const char* rel_path) {
    const std::filesystem::path candidates[] = {
        std::filesystem::path(rel_path),
        std::filesystem::path("..") / rel_path,
        std::filesystem::path("..") / ".." / rel_path,
        std::filesystem::path("..") / ".." / ".." / rel_path,
    };
    for (const auto& p : candidates) {
        if (std::filesystem::exists(p)) {
            std::ifstream in(p, std::ios::binary | std::ios::ate);
            if (!in) continue;
            const auto sz = in.tellg();
            in.seekg(0, std::ios::beg);
            std::vector<std::byte> buf(static_cast<size_t>(sz));
            if (in.read(reinterpret_cast<char*>(buf.data()), sz)) {
                return buf;
            }
        }
    }
    throw std::runtime_error(std::string("missing shared benchmark fixture: ") + rel_path);
}

static void BM_Decode100Tx_WithRecovery(benchmark::State& state) {
    const auto rlp = load_shared_fixture("testdata/bench/block_100tx.rlp");
    const vantage::CppForkRules rules{1, true, false, false};
    for (auto _ : state) {
        auto res = vantage::decode_block_rlp(rlp, rules, true);
        if (!res) state.SkipWithError(res.error().message.c_str());
        benchmark::DoNotOptimize(res);
    }
}

static void BM_Decode100Tx_NoRecovery(benchmark::State& state) {
    const auto rlp = load_shared_fixture("testdata/bench/block_100tx.rlp");
    const vantage::CppForkRules rules{1, true, false, false};
    for (auto _ : state) {
        auto res = vantage::decode_block_rlp(rlp, rules, false);
        if (!res) state.SkipWithError(res.error().message.c_str());
        benchmark::DoNotOptimize(res);
    }
}

BENCHMARK(BM_Decode100Tx_WithRecovery);
BENCHMARK(BM_Decode100Tx_NoRecovery);
BENCHMARK_MAIN();
