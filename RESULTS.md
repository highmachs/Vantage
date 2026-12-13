# Empirical Results & Benchmarks

All measurements below are extracted directly from recorded benchmark outputs (`bench-results/reference/`, Criterion `estimates.json`), ASan/UBSan sanitizer runs, local Anvil Amsterdam studies (`reports/research-v1/`), and live Ethereum Mainnet, Sepolia, Beacon CL, and Flashbots Relay runs (`reports/mainnet-research-v1/`).

---

## 1. Native Engine & Microbenchmark Throughput

| Component | Workload / Harness | Measured Outcome | Scope |
| --- | --- | --- | --- |
| **C++23 `vdecode` + `libsecp256k1` vs `alloy`** | Criterion `100`-tx block RLP decode + `ecrecover` (`cpp_decode_100tx_with_recovery`) | **`34.21 ms`** vs **`130.46 ms`** (**`3.81×` faster**) | In-memory Criterion microbenchmark |
| **Raw RLP Scan (no recovery)** | Criterion `100`-tx block without `ecrecover` (`cpp_decode_100tx_no_recovery`) | `601.81 µs` (C++/CXX FFI copy) vs `110.06 µs` (`alloy`) | In-memory Criterion microbenchmark |
| **CLI Decode Suite** | `2,000`-block pipeline decode (`bench-results/reference/decode.json`) | **`5,157.93 tx/s`** (w/ recovery), **`16,329.30 tx/s`** (no recovery) | Debug CLI build (`vantage bench run --suite decode`) |
| **Dual EVM Execution (Microbenchmark)** | Criterion `100`-tx `21k`-gas workload (`revm_replay_100tx` vs `evmone_replay_100tx`) | **`464.43 µs`** (`revm`) vs **`16.98 ms`** (`evmone` EVMC host) | In-memory synthetic block |
| **Dual EVM Execution (Multi-Block)** | `20` blocks × `100` txs/block (`bench-results/reference/replay.json`) | **`698.87 MGas/s`** (`revm`, `60.55 ms`) vs **`386.62 MGas/s`** (`evmone`, `108.96 ms`) | Debug CLI dual replay |
| **Fenwick Priority-Fee Inversions** | Coordinate-compressed BIT (`fenwick_inversion_1000tx` & `order.json`) | **`439.58 µs`** / `1,000` txs; `100` blocks in **`153.81 ms`** | Exact match against $O(n^2)$ reference (`100/100` blocks) |
| **Policy Simulator Dispatch** | `220` funded EVM txs (`4,620,000` gas) across `11` ordering policies (`sim.json`) | **`167.94 ms`** total (`11` policies evaluated) | Debug CLI funded EVM workload |

---

## 2. Large-Scale Ingestion, Memory & ClickHouse Latency (`w10k`)

Executed on `10,000` sequential Anvil Amsterdam blocks (`1..=10,000`) with RocksDB checkpointing, BLAKE3 + zstd Vault storage, and ClickHouse `MergeTree` + `PROJECTION by_block`:

- **Plan generation**: `2.33 s` (`10,000` blocks)
- **End-to-end ingest throughput**: `400.08 s` (`25.0 blocks/s`), **`10,000`** rows committed in ClickHouse `block`
- **Peak memory RSS**: **`53.09 MiB`** (ingest), **`45.68 MiB`** (`11`-block `L3+` dual replay in `2.03 s`)
- **ClickHouse compressed on-disk size (`w10k`)**: **`15.97 MiB`**
- **Analytical query latency (`q1..q10`)**: **`6.29 ms` – `45.56 ms`** (`p95 = 45.56 ms`)
- **`PROJECTION by_block` impact** ([`docs/query-log.md`](docs/query-log.md)): Single-block `tx` aggregation dropped from **`343.98 ms`** (`optimize_use_projections=0`) to **`20.33 ms`** (`optimize_use_projections=1`, **`16.9×` speedup**).

---

## 3. Protocol Forensics: Live Mainnet, Sepolia & Anvil Experiments

### Live Ethereum Mainnet + Flashbots Relay + Beacon CL ([`reports/mainnet-research-v1`](reports/mainnet-research-v1/report.md))

- **Window**: Mainnet blocks `26618848..=26618849` (`510` transactions, `885` builder bids in `bid_trace`, builders `titanbuilder.xyz` & `quasar.win`)
- **MEV-Boost verification**: `25/25` (`100.0%`) sampled Flashbots `proposer_payload_delivered` block hashes matched canonical Mainnet RPC; slot `15859249` verified delivered proposer payment of **`5,509,415,458,616,579` wei**.
- **Fee inversion & bundle gas**: Mean priority-fee inversion rate **`0.312826`** (`0.465189` Titan, `0.160463` Quasar); inferred bundle gas share **`0.157939`**.
- **MEV findings & audit bounds**: `18` findings (`5` atomic `arb` at `T2`, `3` `backrun` at `T2`, `10` `failed_attempt` at `T4`; `kappa = 1.0`, `precision = 0.4444`, Wilson 95% CI `[0.2456, 0.6628]`).
- **Counterfactual policy & FOCIL sweep**: `p7_sandwich_guard` changed mean builder revenue by **`-253,617,715,190,449.5` wei** vs `p0_actual` (Holm-adjusted `p = 0.0`); `144`-point EIP-7805 sweep yielded **`0.5668`** mean `IL2` satisfaction.

### Local Anvil Amsterdam Stateful AMM Study ([`reports/research-v1`](reports/research-v1/report.md))

- **Counterfactual MEV verification**: **`6` `T1` counterfactual sandwiches** proved via EVM prefix replay (`victim_loss_numeraire_wei = 400`, `kappa = 1.0`, Wilson 95% CI `[0.6097, 1.0000]`).
- **EIP-8037 / Amsterdam vs Osaka state gas (`R7`)**: Measured empty-account ETH transfer gas jump from **`21,000`** (`Osaka`) to **`204,600`** (`Amsterdam`, **`+183,600` gas**).
- **EIP-7732 ePBS & parent-hydrated omissions**: `7` slots evaluated under `--regime epbs` (`V(-8s..0s) = 1,743,612,000,000,000` wei); parent nonce/balance hydration isolated **`2`** unforced omissions (`0` sanctioned), and the `144`-point FOCIL sweep measured `0.5903` mean `IL2` satisfaction.

### Live Sepolia Glamsterdam Block Verification

- Verified live Sepolia blocks `11856337`, `12267482` (`19` EIP-7708 ETH transfer logs), and `12267483` (`gasUsed = 143,122,320` vs `last_cum_gas = 226,286,837`, demonstrating EIP-8037 multidimensional gas divergence).

---

## 4. Safety, Determinism & Sanitizer Verification

- **Cross-OS report reproducibility**: Canonical SHA-256 manifest digest `0863a50d3a9634ee691a412c622a6b5b4426fd67ffa0c7ef70cd53843f803552` matched bit-for-bit across Windows MSVC and WSL2 Ubuntu Linux (`vantage-report`).
- **Native parser memory safety (`Clang ASan + UBSan`)**: `scripts/run_cpp_sanitizers.sh` executed `20,000` mutated RLP transaction and block inputs against `decode_block_rlp` and `decode_tx_rlp` with **`0` sanitizer findings**.
