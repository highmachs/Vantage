# Vantage Learning Modules (PRD §18: L1–L9)

Empirical answers, measurements, and code-grounded derivations across both the local Anvil Amsterdam AMM experiment ([`reports/research-v1`](../reports/research-v1/report.md)) and live Ethereum Mainnet + Flashbots Relay + Beacon API study ([`reports/mainnet-research-v1`](../reports/mainnet-research-v1/report.md)).

---

## L1 — Transaction Lifecycle (Legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702)

- **Implementation & Verification**: `vantage-decode-sys` (`cpp/vdecode.cpp`, C++23 zero-copy RLP decoder + secp256k1 sender recovery) cross-checked byte-for-byte against `alloy::consensus::TxEnvelope` across Legacy (`0x00`), EIP-2930 (`0x01`), EIP-1559 (`0x02`), EIP-4844 (`0x03`), and EIP-7702 (`0x04`) in `vantage_testkit::ac04_cpp_decoder_differential_all_tx_types_and_gate`.
- **Measured Throughput** (`bench-results/reference/decode.json`):
  - **With secp256k1 ecrecover [D]**: `8,600.57 tx/s` (`400` blocks / `300` txs in `143.13 ms`).
  - **Without sender recovery (RLP scan only) [D]**: `40,196.16 tx/s`.
- **Core Question — *Which fields can a builder change after you sign?***:
  - A signed transaction commits `keccak256` over `(chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, access_list[, max_fee_per_blob_gas, blob_versioned_hashes | authorization_list])` with `(v/y_parity, r, s)`. None of those user-signed fields can be altered without invalidating `ecrecover`.
  - A builder chooses **block-level context and placement**: inclusion vs omission, **intra-block transaction index (`tx_index`)** relative to other transactions/bundles, **block timestamp**, **fee recipient (`coinbase`)**, and which **adjacent arbitrage/sandwich transactions** execute immediately before or after the signed transaction.
  - Because EIP-1559 `effective_gas_price = min(max_fee, base_fee + max_priority_fee)` depends only on parent `base_fee` and user caps, the user's fee formula cannot be altered per tx—instead, the builder extracts value via **ordering** and **builder-to-proposer `coinbase_transfer` / relay payments**.

---

## L2 — EVM Execution & State Gas (EIP-2780, EIP-7708, EIP-8037, EIP-8038)

- **Implementation & Verification**:
  - `RevmEngine` (`crates/vantage-engine/src/lib.rs`) executes against `SpecId::{CANCUN, PRAGUE, OSAKA, AMSTERDAM}` with lazy `DatabaseRef` loading (`LazyStateDb`) for incremental single-tx simulation and dual-engine parity against C++23 `EvmoneEngine` (`crates/vantage-replay/src/lib.rs`) verified on Ethereum Foundation Cancun+Prague `BlockchainTests` (`d1_ef_blockchain_fixtures_l4_dual_engine`) + `ac05_ac07_dual_engine_revm_vs_evmone_and_glamsterdam_rules`.
  - On Anvil Amsterdam AMM replay (`research-v1`), `ForkRules::osaka_default()` (`new_account_transfer_gas = 21,000`) vs `ForkRules::amsterdam_default()` (`new_account_transfer_gas = 204,600`, `state_gas_split = true`, `eth_transfer_logs = true`) measured an exact **new-account transfer gas delta of `-157,371` gas units** across paired blocks (`R7`, `reports/research-v1/report.md`).
- **Measured Engine Speed** (`bench-results/reference/replay.json`, 20 blocks × 100 txs/block):
  - **`RevmEngine` (E1) [D]**: `891.80 MGas/s` (`47.45 ms`)
  - **`EvmoneEngine` (E2, C++23 EVMC host) [D]**: `409.36 MGas/s` (`102.91 ms`)
- **Core Question — *Why did the header gas used stop equalling the last receipt total?***:
  - Under EIP-8037 multidimensional state gas split (`state_gas_split = true`), state creation cost (`state_gas`, e.g., `204,600 - 21,000 = 183,600` surcharge when transferring ETH to an empty account) is accounted separately from regular execution gas (`exec_gas`) toward block execution limits. Thus regular `cumulative_gas_used` in receipts diverges from total block gas accounting unless both dimensions (`exec_gas + state_gas`) are tracked explicitly in `BlockRecord` / `ReplayResultRow`.

---

## L3 — Fee Markets & Transaction Ordering

- **Implementation & Verification**: O(n log n) Fenwick-tree pairwise priority-fee inversion counter (`vantage-order::compute_inversion_rate_fenwick`) verified byte-exact against O(n²) brute force on 100 random blocks (`scripts/verify_ordering_ref.py` + `ac08_fenwick_inversion_matches_bruteforce`). ClickHouse `PROJECTION by_block` reduced single-block `tx` aggregation latency from **`343.98 ms`** (`optimize_use_projections=0`) to **`20.33 ms`** (`optimize_use_projections=1`, [`docs/query-log.md`](query-log.md)).
- **Measured Benchmarks & Live Mainnet Observations**:
  - **100-block × 1,000-tx synthetic benchmark [D]** (`order.json`): `145.17 ms` total, `inversion_rate = 0.497970`.
  - **Anvil FIFO AMM study [D]** (`reports/research-v1/report.md`): `inversion_rate = 0.666667`, `bundle_share = 0.000000`.
  - **Live Ethereum Mainnet blocks `26618848..=26618849` [D/I]** (`reports/mainnet-research-v1/report.md`, `510` txs):
    - Block `26618848` (**Titan (`titanbuilder.xyz`)**): `inversion_rate = 0.465189`, `bundle_share = 0.194897`, `gas_fullness = 0.616883`, `top_of_block_share = 0.014014`.
    - Block `26618849` (**Quasar (`quasar.win`)**): `inversion_rate = 0.160463`, `bundle_share = 0.120981`, `gas_fullness = 0.589411`, `top_of_block_share = 0.447999`.
    - Mean Mainnet inversion rate = **`0.312826`**, mean inferred bundle gas share = **`0.157939`**.
- **Core Question — *Which inversions are forced by nonces or bundles, and which are choices?***:
  - **Forced by sender nonce**: Transaction `(A, nonce=k+1)` paying 50 gwei cannot execute before `(A, nonce=k)` paying 1 gwei; topological validity forces `k` before `k+1` (an apparent fee inversion).
  - **Forced by multi-tx MEV bundles / solver dependencies**: A 0-gwei searcher backrun or JIT mint must execute immediately adjacent to a target swap, funded by `coinbase.transfer(...)` rather than `priority_fee_per_gas`.
  - **Builder choice**: Unconstrained independent transactions ordered inversely by tip (e.g., private OFA priority, builder affiliate bias, or top-of-block CEX-DEX arb reservation) reflect discretionary builder policy.

---

## L4 — MEV Taxonomy & Counterfactual Proof

- **Implementation & Verification** (`vantage-classify/src/lib.rs`, `d4_d6_ac09_seeded_mev_benchmark`):
  - `T1` confidence requires full EVM counterfactual replay proof (`verify_finding_bundle`): removing a front-runner (`Sandwich`), executing a 2+ pool cycle with `rep_gain > gas_cost` (`Arb`), or confirming trigger-tx dependency under `replayer` (`Backrun`). Heuristic log/order matches without state replay remain `T2`/`T3`/`T4`.
  - On Anvil AMM (`research-v1`): **`6` `T1` counterfactual sandwiches** verified with exact `victim_loss_numeraire_wei = 400`.
  - On live Mainnet (`26618848..=26618849`, `510` txs): **`18` MEV findings** (`5` atomic `arb` at `T2`, `3` `backrun` at `T2`, `10` `failed_attempt` at `T4`; `T2` because free public RPC lacked archival `prestateTracer` witnesses for EVM counterfactual replay).
- **Core Question — *What observation would separate a sandwich from two unrelated trades?***:
  - Structural log alignment (`F` and `B` share actor/entity, bracket victim `V` on the same pool with `dir(F) == dir(V) != dir(B)`) yields only `T2`/`T3`. What separates a causal sandwich from coincidence is **stateful counterfactual replay**: removing `F` and re-executing prefix `[..V]` increases victim `V`'s decoded output (`victim_loss_numeraire_wei > 0`), proving `F`'s state mutation causally degraded `V`'s execution price, combined with same-signer / private-bundle provenance tying `F` and `B`.

---

## L5 — MEV-Boost, Relays & Bid Reconstruction

- **Implementation & Verification**: Live ingestion via `vantage-source` + `SideIngester` from `https://boost-relay.flashbots.net` (`proposer_payload_delivered` + `builder_blocks_received`) and `https://ethereum-beacon-api.publicnode.com` (`/eth/v2/beacon/blocks/{slot}`), plus execution header hash cross-check in `scripts/e2e_live_stack.py`.
- **Measured Live Mainnet Results** (`reports/mainnet-research-v1`):
  - Slot `15859249` (Block `26618849`, builder **Quasar**): **`885` builder bids** recorded across `bid_trace` and verified against `relay_delivery` with **`5,509,415,458,616,579` wei (~0.005509 ETH)** delivered proposer payment (`builder_HHI = 0.5000` across the 2-block sample).
- **Core Question — *What can a relay lie about, and what can you still verify?***:
  - **What a relay can misreport / withhold**: Unwinning `builder_blocks_received` timestamps, `num_tx`, omitted late bids, private orderflow latency, or whether an external bid beat a proposer's `min_bid`. None of those off-chain auction logs are consensus-committed.
  - **What you can independently verify against L1 + CL**: The delivered **`block_hash`**, **`proposer_fee_recipient`**, **`gas_used`**, and **`value`** in `proposer_payload_delivered` must match the committed Beacon `SignedBeaconBlock` execution payload header and the on-chain balance delta / coinbase transfers (`tx` + `withdrawals` excluded) of the canonical Ethereum block.

---

## L6 — Enshrined PBS (EIP-7732) vs MEV-Boost

- **Implementation & Verification** (`vantage-pbs/src/lib.rs`, `ac10_ac11_ac12_ac19_simulator_pbs_and_ext_policy_determinism`):
  - Deterministic implementation of the 4-branch EIP-7732 proposer payment & payload status model (`Full`, `Empty`, `Skipped`, `Unknown`) plus `-8s` to `0s` value-of-waiting curve `V(t)` (`value_of_waiting_curve`) over real witnessed execution blocks, with `ptc_timely_votes` persisted in ClickHouse (`migrations/0004_ptc_votes.sql`).
- **Measured Outputs**:
  - **Anvil Amsterdam study** (`research-v1`): 7 slots evaluated under `--regime epbs` (`504–511` simulated PTC timely votes; `V(-8s..0s)` = **`1,743,612,000,000,000` wei** incremental builder value).
  - **Mainnet study** (`mainnet-research-v1`): 2 slots evaluated under `--regime mevboost` (`proposer_payment_wei = 5,509,415,458,616,579` wei on delivered slot `15859249`).
- **Core Question — *Who pays whom when the payload never appears?***:
  - Under EIP-7732 ePBS, payment follows **beacon block timeliness (`beacon_timely`)**, not payload reveal:
    1. **Timely beacon block + timely PTC payload reveal (`Full`)**: Builder pays proposer the committed bid `bid_value_wei`.
    2. **Timely beacon block + payload withheld / late (`Empty`)**: The builder's committed payment **still transfers from builder to proposer** (`proposer_payment_wei = bid_value_wei`), penalizing the non-revealing builder unconditionally even with an empty execution payload.
    3. **Late / orphaned beacon block (`Skipped`)**: Neither builder pays nor proposer collects (`proposer_payment_wei = 0`).

---

## L7 — Inclusion Lists (EIP-7805 FOCIL) & Censorship Sweeps

- **Implementation & Verification** (`vantage-pbs::run_il_sweep`, `vantage-order::detect_omissions`):
  - Parent-hydrated omission detector (`parent_nonces` + `parent_balances` from Vault witness + `RpcChainSource::state_at`) distinguishes valid unfunded/nonce-stale txs from unforced vs sanctioned omissions (`2` unforced omissions, `0` sanctioned in `research-v1` vs `22` prior to parent nonce/balance hydration).
  - `il sweep` runs a `144`-point grid across `(list_cap_bytes, filter_model F0/F1/F2, il_model IL1/IL2/IL3)`.
- **Measured Sweeps**:
  - **Anvil (`research-v1`) [D]**: Mean `IL2` satisfaction rate **`0.5903`** across `144` sweep points.
  - **Mainnet (`mainnet-research-v1`, block `26618849`) [D]**: Mean `IL2` satisfaction rate **`0.5668`** across `144` sweep points.
- **Core Question — *How much does a list change delay, and who pays for it?***:
  - Under builder/relay OFAC filtering (`F1`/`F2`), a censored transaction must wait until a non-filtering proposer/builder wins a slot, incurring tail inclusion delay (`p95_delay_slots` spikes). Enforcing `IL2` (EIP-7805 FOCIL) forces attester rejection if valid listed txs that fit remaining gas are omitted, pulling censored-tx delay down to the next slot at the cost of: (a) residual block space consumed by list txs up to `list_cap_bytes`, and (b) reduced proposer revenue when list txs displace higher-tip private/MEV flow inside a full block.

---

## L8 — Fair Ordering & Pairwise Majority (`P6`)

- **Implementation & Verification** (`vantage-sim/src/lib.rs`: `P0..P10` + `vantage-ext-policy::SmallTxFirstPolicy`, `ac10_ac11_ac12_ac19_simulator_pbs_and_ext_policy_determinism`):
  - `P6` (`p6_pairwise_majority`) orders candidate transactions using Condorcet pairwise majority wins over multi-vantage mempool arrival timestamps `SightingRecord::first_seen_ms`, seeded deterministically via `ChaCha8Rng`.
  - Paired counterfactual simulator (`RealBlockExecutor` with lazy `DatabaseRef` + O(touched) undo rollback) measured on Mainnet `26618848..=26618849`: **`p7_sandwich_guard`** reduced mean builder revenue by **`-253,617,715,190,449.5` wei** (median **`-28,846,000,000` wei**, Holm-adjusted `p = 0.0`) relative to `p0_actual`, and `bench run --suite sim` executed `220` funded EVM txs (`4,620,000` gas) across all 11 policies in `154.44 ms`.
- **Core Question — *Why can no local ordering rule give receive-order fairness alone?***:
  - By **Condorcet cycles** (Kelkar et al., *Order-Fairness for Byzantine Consensus* / *Themis*): even with honest network monitors, asynchronous propagation causes monitor `M1` to see `A -> B -> C`, `M2` to see `B -> C -> A`, and `M3` to see `C -> A -> B`. Each local transaction pair has a 2/3 majority precedence (`A ≺ B`, `B ≺ C`, `C ≺ A`), creating a cyclic directed graph with no total linear order. No deterministic local builder rule (`FCFS` or pairwise majority without batch-fairness / cycle breaking across consensus rounds) can satisfy global receive-order fairness without either stalling or breaking cycles via batch linearization (e.g., `P5` batch hash or *Themis* Hamiltonian cycle decomposition).

---

## L9 — Statistics for Claims (Wilson Intervals, Isotonic Calibration, Kappa, Holm-Bonferroni) & Cross-OS Reproducibility

- **Implementation & Verification** (`vantage-classify/src/lib.rs`, `vantage-sim::paired_bootstrap_holm`, `vantage-report/src/lib.rs`, `ac09`, `d4_d6_ac09_seeded_mev_benchmark`, `ac14_cross_os_report_hash_and_existing_reports`):
  - `wilson_interval_95`, PAVA isotonic regression (`calibrate_isotonic`), dual-reviewer `cohens_kappa`, Lincoln-Petersen capture-recapture (`capture_recapture_estimate`), paired block bootstrap with Holm-Bonferroni family-wise error control (`paired_bootstrap_holm`), and SHA-256 `content_hash` verified bit-identical across Windows MSVC and WSL2 Ubuntu Linux (`0863a50d3a9634ee691a412c622a6b5b4426fd67ffa0c7ef70cd53843f803552`).
- **Measured Audit Calibration Results**:
  - **D5 benchmark (`d4_d6_ac09_seeded_mev_benchmark`) [D]**: `400` calibration points -> `precision >= 0.95`, `wilson_lower_95 >= 0.92`, `ece <= 0.05`.
  - **Anvil AMM study (`research-v1`) [I]**: Imported `6` dual-reviewer labels -> `kappa = 1.0000`, `precision = 1.0000`, **Wilson 95% CI `[0.6097, 1.0000]`**, `Brier = 0.0000`, `ECE = 0.0000`.
  - **Mainnet study (`mainnet-research-v1`) [I]**: Imported `18` dual-reviewer labels (`5` `arb` T2 + `3` `backrun` T2 positive, `10` `failed_attempt` T4 negative) -> `kappa = 1.0000`, `precision = 0.4444`, **Wilson 95% CI `[0.2456, 0.6628]`**, `Brier = 0.0000`, `ECE = 0.0000`.
- **Core Question — *How many labels do you need before a precision claim means something?***:
  - As shown directly by our two empirical studies: at `n = 6` with `100%` (6/6) observed precision, the Wilson 95% lower bound is only **`0.6097`**, and at `n = 18` (`8/18`), it spans `[0.2456, 0.6628]` — far too wide to distinguish an `80%` detector from a `95%` detector. To achieve a tight 95% Wilson lower bound `>= 0.92` at ~95% observed precision (PRD §7 / AC09 requirement), you require **`n >= 350–400` stratified audit labels** (matching our `400`-sample D5 calibration gate where `wilson_lower_95 >= 0.92`).
