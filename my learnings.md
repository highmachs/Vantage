# My Learnings Building Vantage

Writing Vantage pushed me across C++23, Rust, EVM internals, storage systems, and live Ethereum Mainnet data. Most of the real lessons came from things breaking when I stopped testing small toy inputs and ran the code against real blocks, multiple compilers, and live RPC endpoints.

## 1. Signed Transactions, RLP, and Builder Control

Before writing the C++23 RLP decoder (`vantage-decode-sys`), I mostly treated Ethereum transactions as JSON objects from an RPC response. Decoding raw typed envelopes (`0x00` Legacy, `0x01` EIP-2930, `0x02` EIP-1559, `0x03` EIP-4844, `0x04` EIP-7702) by hand and checking every field byte-for-byte against Alloy made it clear what a signature actually locks down.

A user signature commits to the chain ID, nonce, gas limit, fee caps, destination, value, calldata, access list, blob hashes, or authorization list. None of that can be edited after signing without breaking `ecrecover`. What stays open is placement: whether the tx gets included or dropped, which `tx_index` it lands at, who sits directly before and after it, and side payments to the coinbase address.

Building the C++ decoder with `libsecp256k1` showed the exact cost of sender recovery. Scanning raw RLP bytes ran at around 16,300 to 40,200 tx/s in debug CLI runs (and ~251 us per 100 txs in release Google Benchmark), while turning on `ecrecover` dropped debug throughput to roughly 5,150 to 8,600 tx/s. Running 20,000 mutated transaction and block inputs through `ASan` and `UBSan` in WSL2 Linux caught bounds assumptions early without hiding memory errors behind Rust safe wrappers.

## 2. Dual-Engine EVM Replay and Post-Fork Gas Changes

Integrating `revm` alongside a custom C++23 `evmone` EVMC host taught me why cross-engine parity matters. Single-engine replay only proves your own interpreter runs consistently. Comparing receipts, logs, and state diffs between `RevmEngine` and `EvmoneEngine` against Ethereum Foundation Cancun and Prague `BlockchainTests` forced both engines to agree on edge cases, while checking the reconstructed MPT `state_root` kept sparse witnesses honest.

Testing Osaka against Amsterdam rules (`R3`) also cleared up a subtle accounting change from EIP-8037 and EIP-7708. Before Amsterdam, checking the last receipt's `cumulativeGasUsed` matched block `gas_used`. With state gas split (`state_gas_split = true`) and the 204,600 gas charge for ETH transfers to empty accounts (up from 21,000 in Osaka, an extra 183,600 state gas), regular execution gas and state gas separate. Checking live Sepolia blocks (`12267482` and `12267483`) confirmed this in real chain data: block `12267483` reported `gasUsed = 143,122,320` against `last_cum_gas = 226,286,837`, and block `12267482` emitted 19 `EIP-7708` transfer logs from `0xfffffffffffffffffffffffffffffffffffffffe`.

## 3. Performance Bottlenecks Only Show Up on Mainnet Data

The biggest code lesson in the entire project happened when running our policy simulator (`vantage-sim`) on real Ethereum Mainnet blocks (`26618383` and `26618384`, ~416 txs across ~150 smart contracts). On local 5-tx test blocks, `RealBlockExecutor` finished almost instantly. On Mainnet, it stalled for minutes burning 100% CPU.

Inspecting `vantage-engine` and `vantage-sim` showed two mistakes:
1. `RevmEngine::execute_block` copied `state.all_accounts()` and called `bytecode.hash_slow()` (keccak256 over megabytes of unrelated Mainnet contract bytecode) before executing each single transaction inside the simulator loop.
2. `RealBlockExecutor::try_append` cloned the entire `InMemoryStateView` `BTreeMap` twice per candidate transaction to maintain rollback snapshots.

Fixing both with a lazy `DatabaseRef` adapter (`execute_tx_lazy`, loading and hashing only the 2 to 10 accounts a transaction actually reads) and an `O(touched)` undo log in `RealBlockExecutor` made the simulator fast without changing any execution semantics (`220` funded EVM txs across 11 policies in `154` to `168 ms`).

Another real-world bug surfaced only on Mainnet: `serde_json::json!` in `vantage-classify` panicked with `"number out of range"` because real 18-decimal ERC-20 arbitrage gains stored as `i128` overflowed `serde_json`'s 64-bit integer limit. Small local integers never hit that code path, so stringifying `i128` feature values was required for real Mainnet blocks.

## 4. Ordering Metrics, Omissions, and Counterfactual MEV Proofs

Computing pairwise priority-fee inversions naively takes `O(n^2)`. Implementing a Fenwick tree over sorted fee ranks brought it down to `O(n log n)` and let us verify 100 blocks of 1,000 transactions in ~145 to 154 ms, checked against an exact brute-force Python script on 100 random blocks.

On omissions (`detect_omissions`), passing empty parent state maps gave bad numbers. On our local AMM run, omission counts dropped from 22 down to 2 unforced omissions once we hydrated `parent_nonces` and `parent_balances` from Vault witnesses and parent-block RPC lookups, filtering out transactions that were simply invalid or unfunded at that parent block.

Working on `vantage-classify` clarified the line between spotting a pattern and proving causality. Seeing `[attacker swap, victim swap, attacker reverse swap]` in logs only gives a `T2`/`T3` label because two unrelated trades can occasionally look aligned. Proving a `T1` sandwich requires removing the front-runner, re-executing the block prefix up to the victim in EVM, and measuring higher output for the victim (`victim_loss_numeraire_wei = 400` in our AMM contract). The same applies to backruns (`Arb` / `Backrun`), where `replayer` now has to verify execution status, pool swaps, and trigger dependency rather than assuming `replayer.is_some()` equals proof.

Running Wilson confidence intervals and isotonic calibration (`calibrate_isotonic`, `cohens_kappa`) also made sample sizes concrete. At `6/6` (`100%` precision) on the local AMM study, the 95% Wilson lower bound was only `0.6097`. On Mainnet with `18` findings (`8/18` positive), the interval spanned `[0.2456, 0.6628]`. Small samples cannot back high-precision claims; hitting a `>= 0.92` lower bound needed the ~400-sample `D5` calibration set.

## 5. Relays, ePBS Payment Rules, Inclusion Lists, and Fair Ordering

Querying `boost-relay.flashbots.net` alongside live Ethereum Mainnet blocks showed how MEV-Boost auctions actually clear: 633 to 885 competing `bid_trace` submissions in single slots, matching `25/25` (`100%`) delivered hashes against Mainnet execution headers, with blocks from builders like Titan and Quasar carrying ~12% to 54% inferred bundle gas share. It also showed what relays cannot hide vs what stays off-chain: delivered `block_hash`, `gas_used`, `proposer_fee_recipient`, and coinbase payments are verifiable on L1/CL, while losing bids and arrival timestamps remain relay-reported (`Evidence::Attributed`).

Building the `EIP-7732` ePBS 4-branch model side-by-side with `MevBoostModel` highlighted why beacon timeliness drives payments: when a beacon block achieves quorum (`>= 60%` same-slot attestation weight) and the builder withholds the payload (`Empty`), the builder still pays the proposer the bid, unlike MEV-Boost where non-delivery pays nothing. Simulating `EIP-7805` FOCIL (`IL2`) across a 144-point sweep showed the throughput-vs-censorship tradeoff directly (roughly `56.7%` to `59.0%` satisfaction under gas/size caps), and running `P6` pairwise majority ordering demonstrated why Condorcet cycles mean local arrival-order comparisons cannot provide global receive-order fairness without batching or consensus-level cycle breaking.

## 6. Storage, Query Optimization, and Cross-OS Determinism

Separating immutable raw blocks and witnesses (content-addressed zstd files in `Vault` plus RocksDB checkpoints and single-process lock files, with read-only opens for `vantage-api`) from analytical queries (ClickHouse `ReplacingMergeTree(version)`) made crash recovery clean. Killing `vantage ingest` mid-flight three times across 20 blocks and resuming produced exactly 20 unique blocks in ClickHouse with zero duplicates, and scaling to `10,000` Anvil blocks (`w10k`) kept peak memory around `53.1 MiB` and on-disk storage at `15.97 MiB`.

One query check (`docs/query-log.md`) proved the value of ClickHouse projections with real numbers: querying `tx` by `block_number` dropped from `343.98 ms` (`optimize_use_projections=0`) to `20.33 ms` (`optimize_use_projections=1`), and running all 10 analytical queries across the 10k-block dataset finished with a `p95` latency of `45.56 ms`.

Finally, compiling `vantage-report` and running report verification on both Windows MSVC and WSL2 Ubuntu Linux produced the exact same SHA-256 `content_hash` (`0863a50d3a9634ee691a412c622a6b5b4426fd67ffa0c7ef70cd53843f803552`). Knowing that determinism held across two different compilers, OSes, and standard libraries was a good sanity check on how cleanly the serialization and hashing layers were isolated.
