# Vantage Architecture

Vantage is a modular Rust (`edition = 2024`) and C++23 research engine built for verifiable Ethereum transaction ordering forensics, dual-engine EVM execution, MEV counterfactual analysis, and protocol-level PBS/FOCIL simulation.

## System Topology

```mermaid
flowchart LR
    RPC[Execution RPC / Beacon CL / Relays / Parquet] --> SRC[vantage-source]
    SRC --> PIPE[vantage-pipeline]
    PIPE --> VDEC[vantage-decode-sys / C++23 libvdecode + secp256k1]
    VDEC --> GATE[Gate Verification: Tx Root / Receipt Root / Linkage]
    GATE --> VAULT[vantage-vault: BLAKE3 + zstd CAS]
    GATE --> CTRL[vantage-control: RocksDB Checkpoints & Quarantine]
    GATE --> CH[vantage-store: ClickHouse MergeTree + PROJECTION by_block]

    VAULT --> WIT[vantage-witness: MPT State Root & LazyStateView]
    CH --> ORD[vantage-order: Fenwick Inversions + Parent-Hydrated Omissions]
    WIT --> REP[vantage-replay: revm E1 + C++23 evmone E2 Parity]
    REP --> CLS[vantage-classify: T1 Counterfactual MEV + PAVA + Wilson 95%]
    REP --> SIM[vantage-sim: P0..P10 Policies + Paired Bootstrap Holm CI]
    SIM --> PBS[vantage-pbs: EIP-7732 ePBS & EIP-7805 144-pt IL Sweep]

    CLS --> RPT[vantage-report: Canonical SHA-256 Reproducible Artifacts]
    SIM --> RPT
    PBS --> RPT
    CH --> API[vantage-api: Axum REST + OpenAPI + SSE Progress]
```

## Workspace Crate Boundaries

Crate isolation is automatically enforced on every build/CI run by `scripts/check_boundaries.py`:

| Layer | Crates | Responsibility & Strict Boundary |
| --- | --- | --- |
| **Core Types & Config** | `vantage-types`, `vantage-config` | Fork schedules (`Cancun`, `Prague`, `Osaka`, `Amsterdam`), EIP-7708/8037/8038 rules, evidence provenance tags (`[O]/[D]/[A]/[I]`), schema-validated TOML loading. |
| **Native C++23 & FFI** | `cpp/decode` (`vdecode`), `cpp/replay` (`vreplay`), `vantage-decode-sys`, `vantage-evmone-sys` | Structure-of-Arrays (SoA) zero-copy RLP block/tx decoding with `libsecp256k1` sender recovery, plus C++23 EVMC host binding `evmone` (`EVMC_AMSTERDAM` rev 14). Bridged cleanly via `cxx`. |
| **Storage & Control** | `vantage-vault`, `vantage-control`, `vantage-store` | Atomic temp-write + `sync_all` + rename BLAKE3/zstd CAS (`ArtifactKind::{RawBlock, RawReceipts, Witness, CallTrace}`), RocksDB run checkpoints, and ClickHouse `MergeTree` + `PROJECTION by_block`. Only `vantage-store` imports `clickhouse::`. |
| **Ingestion & Witness** | `vantage-source`, `vantage-pipeline`, `vantage-decode`, `vantage-witness` | Retry/rate-limited RPC & Beacon/Flashbots relay clients (`vantage-source` only), multi-stage concurrent ingest, Merkle-Patricia Trie account/storage verification (`alloy-trie`), and lazy `DatabaseRef` loading. |
| **Dual-Engine Replay** | `vantage-engine`, `vantage-replay` | `RevmEngine` (`revm 43.0`, SpecId `CANCUN..AMSTERDAM`) and `EvmoneEngine` (`evmone`) side-by-side differential execution with per-tx gas/receipt/state-root convergence checks (`L0`–`L4` fidelity). |
| **Analytics & Policy Sim** | `vantage-order`, `vantage-classify`, `vantage-sim`, `vantage-ext-policy`, `vantage-pbs` | $O(n \log n)$ coordinate-compressed Fenwick inversion counter, parent-hydrated omission detector, counterfactual sandwich/arb/backrun replay proofs (`T1`–`T4`), isotonic PAVA calibration, paired bootstrap + Holm-Bonferroni policy deltas, EIP-7732 4-branch truth table, and 144-point EIP-7805 FOCIL sweep. |
| **Delivery & Tooling** | `vantage-report`, `vantage-api`, `vantage-cli`, `vantage-bench`, `vantage-testkit` | Deterministic cross-OS SHA-256 report manifests (`LF` normalized, `vantage-report`), Axum bearer-authenticated REST + SSE API (`docs/openapi.json`), CLI, Criterion microbenchmarks, and E2E acceptance harness. Only `vantage-cli` and `vantage-api` read `std::env::var`. |

## Determinism & Evidence Provenance Invariants

Every stored metric and generated report claim carries a typed `Evidence` classification:

- **`[O]` Observed**: Consensus-committed headers, receipts, logs, and Beacon payload hashes.
- **`[D]` Derived**: Bit-deterministic local calculations (`fenwick_v1`, `RevmEngine`/`EvmoneEngine` counterfactual replay, EIP-7732 slot truth table).
- **`[A]` Attributed**: External builder labels (`labels/mainnet_routers_pools_builders.json`) and Flashbots relay bid traces.
- **`[I]` Inferred**: Heuristic classifications, bundle gas shares, and calibrated probability scores (`PAVA` + Wilson 95% confidence bounds).

Report manifests (`reports/*/manifest.json`) compute canonical SHA-256 hashes over normalized LF line endings with sorted maps (`BTreeMap`), guaranteeing bit-identical report outputs across Windows MSVC and Linux.
