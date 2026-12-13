<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0F172A,50:1E3A8A,100:06B6D4&height=210&section=header&text=VANTAGE&fontSize=72&fontColor=F8FAFC&fontAlignY=38&animation=fadeIn&desc=Deterministic%20Ethereum%20Ordering%2C%20MEV%20%26%20Block%20Building%20Engine&descSize=18&descAlignY=62" width="100%" alt="Vantage Banner" />

[![Rust](https://img.shields.io/badge/Rust-2024%20Workspace-EA580C?style=for-the-badge&logo=rust&logoColor=white)](Cargo.toml)
[![C++23](https://img.shields.io/badge/C%2B%2B23-vdecode%20%7C%20evmone-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](cpp/CMakeLists.txt)
[![EVM](https://img.shields.io/badge/Dual%20EVM-revm%20%2B%20evmone-10B981?style=for-the-badge)](crates/vantage-replay/src/lib.rs)
[![ClickHouse](https://img.shields.io/badge/Analytics-ClickHouse%20%2B%20Parquet-FACC15?style=for-the-badge&logo=clickhouse&logoColor=black)](migrations/0001_init.sql)
[![License](https://img.shields.io/badge/License-Apache--2.0-3B82F6?style=for-the-badge)](LICENSE)

<p>
  <strong>23-crate Rust &amp; C++23 forensic research engine</strong> for Ethereum block decoding, dual-engine EVM parity replay, <em>O(n log n)</em> fee-inversion analytics, counterfactual MEV proof verification, and EIP-7732 / EIP-7805 protocol simulations.
</p>

[Architecture](docs/architecture.md) • [Empirical Results](RESULTS.md) • [Learning Modules](docs/learning-modules.md) • [OpenAPI Spec](docs/openapi.json) • [Security](SECURITY.md)

</div>

---

## Why Vantage

Understanding block building, MEV extraction, and censorship resistance requires deterministic ground truth rather than heuristic guesswork. Vantage ingests raw RLP execution blocks alongside Beacon consensus commitments, Flashbots relay bids, and multi-vantage mempool sightings, then executes deterministic counterfactuals across two independent EVM implementations (`revm` and `evmone`) with typed evidence provenance (`[O]` Observed, `[D]` Derived, `[A]` Attributed, `[I]` Inferred).

### Core Engineering Capabilities

- **Zero-Copy C++23 RLP Decoder (`libvdecode` + `libsecp256k1`)**: Structure-of-Arrays (SoA) block parser across Legacy (`0x00`), EIP-2930 (`0x01`), EIP-1559 (`0x02`), EIP-4844 (`0x03`), and EIP-7702 (`0x04`) bridged via `cxx`—**3.81x faster** full-block decode + sender recovery than `alloy` (`34.21 ms` vs `130.46 ms` per 100-tx block), hardened with Clang ASan + UBSan across 20,000 mutated RLP inputs.
- **Dual-Engine EVM Parity (`RevmEngine` vs C++23 `EvmoneEngine`)**: Side-by-side execution across `Cancun`, `Prague`, `Osaka`, and `Amsterdam` (`EIP-7708`, `EIP-8037` state gas split, `EIP-8038`), backed by BLAKE3 + zstd content-addressed MPT witnesses (`vantage-vault`).
- **Exact Ordering Forensics & Parent-Hydrated Omissions**: Coordinate-compressed Fenwick tree inversion counter ($O(n \log n)$, exact match against $O(n^2)$ reference) plus parent nonce/balance hydration distinguishing invalid vs unforced/sanctioned mempool omissions.
- **Proof-Carrying MEV Classification & Calibration**: Stateful EVM counterfactual replay verifying `T1` sandwiches, arbitrages, and backruns (`victim_loss_numeraire_wei`), paired with PAVA isotonic calibration and 95% Wilson bounds.
- **Deterministic Counterfactual Policies, ePBS & FOCIL**: Seeded (`ChaCha8Rng`) block-building simulator (`P0`–`P10` + plugin policy crate) with Holm-Bonferroni paired bootstrap CIs, exact 4-branch EIP-7732 payment evaluation (`Full`/`Empty`/`Skipped`/`Unknown`), and 144-point EIP-7805 inclusion-list sweeps.
- **Columnar Storage & Reproducible Reports**: ClickHouse `MergeTree` + `PROJECTION by_block` (`343.98 ms` -> `20.33 ms`), RocksDB checkpoints, Apache Parquet export, Axum REST/SSE API, and canonical cross-OS SHA-256 report manifests.

---

## Architecture Pipeline

```mermaid
flowchart LR
    A[RPC / Beacon CL / Flashbots / Parquet] --> B[vantage-source & pipeline]
    B --> C[C++23 libvdecode + Gate Root Check]
    C --> D[(BLAKE3 Vault + RocksDB + ClickHouse)]
    D --> E[Dual EVM: revm + C++23 evmone]
    E --> F[Fenwick Ordering & Counterfactual MEV]
    F --> G[Policies P0..P10 / EIP-7732 / EIP-7805]
    G --> H[Canonical SHA-256 Report & Axum SSE API]
```

See [docs/architecture.md](docs/architecture.md) for enforced crate boundary invariants (`scripts/check_boundaries.py`), schema migrations, and state-witness verification.

---

## Verified Benchmark Snapshot

| Benchmark / Study | Scope | Measured Result |
| --- | --- | --- |
| **100-Tx Decode + `ecrecover`** | `cpp_decode_100tx_with_recovery` vs `alloy` (Criterion) | **`34.21 ms`** vs `130.46 ms` (**`3.81x` speedup**) |
| **Dual EVM Multi-Block Replay** | `20` blocks × `100` txs (`vantage bench`) | **`698.87 MGas/s`** (`revm`) vs **`386.62 MGas/s`** (`evmone`) |
| **10k-Block Scale Ingest (`w10k`)** | Anvil Amsterdam + ClickHouse + Vault + RocksDB | **`10,000` blocks** @ **`53.09 MiB`** peak RSS, **`15.97 MiB`** disk |
| **ClickHouse Analytical Queries** | `q1..q10` + `PROJECTION by_block` optimization | **`6.29–45.56 ms`** (`p95 = 45.56 ms`); single-block `343.98 ms -> 20.33 ms` |
| **Live Mainnet + Flashbots Study** | Mainnet `26618848..=26618849` (`510` txs, `885` bids) | `25/25` relay hash match, `18` MEV findings, `p7_sandwich_guard` Holm `p = 0.0` |
| **Cross-OS Report Hash Determinism** | Windows MSVC vs WSL2 Ubuntu Linux (`vantage-report`) | Bit-identical SHA-256 `content_hash` (`0863a50d...f803552`) |

Full empirical metrics, Sepolia EIP-8037 observations, and Anvil AMM studies are documented in [RESULTS.md](RESULTS.md) and [docs/learning-modules.md](docs/learning-modules.md).

---

## Quickstart

### Prerequisites

- **Rust** (`rust-toolchain.toml`, edition `2024`)
- **C++23 toolchain** (MSVC BuildTools on Windows or Clang/GCC on Linux) + **CMake >= 3.25** + **Ninja**
- **Docker** (for ClickHouse `26.8`) & **Foundry** (`anvil`, `cast`) for local EVM chain studies
- **Python 3.10+** (`rich` for live interactive terminal walkthrough)

### Automated Windows Setup

1. Run the setup helper in the project root:
   ```bat
   setup.bat
   ```
2. Edit `.env` (copied from [`.env.example`](.env.example)) and [`vantage.toml.example`](vantage.toml.example) -> `vantage.toml` with your tool paths and RPC URLs.
3. Launch the interactive multi-stage live terminal demonstration:
   ```bat
   demo.bat
   ```

### Manual CLI Workflow

```bash
# 1. Start ClickHouse and initialize schema
docker compose up -d clickhouse
cargo run --release --bin vantage -- init

# 2. Plan, ingest, dual-replay, analyze ordering & MEV, and simulate policies
cargo run --release --bin vantage -- plan --window 10 --end latest --out target/plan.json
cargo run --release --bin vantage -- ingest run --plan target/plan.json
cargo run --release --bin vantage -- replay run --plan target/plan.json --engines revm,evmone
cargo run --release --bin vantage -- order stats --run <RUN_ID>
cargo run --release --bin vantage -- classify run --run <RUN_ID>
cargo run --release --bin vantage -- sim run --config experiment.toml
cargo run --release --bin vantage -- pbs run --regime epbs
cargo run --release --bin vantage -- report build --run <RUN_ID> --out reports/custom
```

---

## Repository Layout

```text
├── cpp/                   # C++23 vdecode (libsecp256k1 SoA RLP) & vreplay (evmone EVMC host)
├── crates/                # 23 isolated Rust crates (engine, replay, order, classify, sim, pbs, store, api)
├── chains/                # Fork & gas rule profiles (ethereum, sepolia, base)
├── migrations/            # ClickHouse MergeTree + PROJECTION SQL schemas
├── docs/                  # Architecture, L1-L9 learning modules, query optimization log, OpenAPI JSON
├── reports/               # Verified research-v1 (Anvil AMM) & mainnet-research-v1 manifests + reports
├── scripts/               # Boundary checker, ASan/UBSan harness, benchmarks, and Rich terminal demo
├── .env.example           # Environment template for tool binaries, RPCs, and ClickHouse credentials
└── setup.bat / demo.bat   # Windows environment bootstrap and live demonstration launcher
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
