# Vantage Research Report (research-v1)

Run `01a26d98-1870-75ad-82dd-eaa8e3bcf05a` · Chain `31337` · Window `7` (1..=7) · Seed `20261212`

## Evidence Key

- **[O]** Observed & consensus committed
- **[D]** Derived by deterministic execution
- **[A]** Attributed from third-party source
- **[I]** Inferred by heuristic/model

## Findings Summary (R1–R7)

- **R1 (Mean block fee inversion rate) [D]**: 0.666667 (`vantage-order::fenwick_v1`) — *Breaking test:* Python reference script on 100 random blocks diverges
- **R1 (Mean inferred bundle gas share) [I]**: 0.000000 (`vantage-order::bundle_heuristic_v1`) — *Breaking test:* Audit sample shows >20% misclassified zero-tip user txs
- **R2 (Classifier precision and 95% Wilson lower bound) [I]**: 1.0000 (CI95 [0.6097, 1.0000], Brier 0.0000, ECE 0.0000) (`vantage-classify::pava_calibration`) — *Breaking test:* T1 Wilson lower bound falls below 0.92 on 400-sample audit
- **R3 (Findings detected and mean paired ordering cost delta) [D]**: 6 findings, delta -48.98 wei (`vantage-sim::solo_vs_block`) — *Breaking test:* Replay counterfactual fails L3 state root match
- **R4 (Simulated counterfactual policy comparisons) [D]**: 7 policy-metric deltas evaluated (`vantage-sim::bootstrap_holm`) — *Breaking test:* 3 seeded runs fail byte-identical output check
- **R5 (Value of waiting (-8s to 0s) and builder HHI) [D]**: 1743612000000000 wei incremental value, HHI 1.0000, 7 slots (`vantage-pbs::eip7732_model`) — *Breaking test:* EIP-7732 payment rule fails 4-branch truth table
- **R6 (Omission counts and IL2 FOCIL satisfaction) [D]**: 2 unforced (0 sanctioned), IL2 sat 0.5903 (`vantage-pbs::il_sweep`) — *Breaking test:* Mempool sighting coverage < 50% invalidates omission bound
- **R7 (Osaka vs Amsterdam new-account transfer gas delta) [D]**: -157371 gas units (`vantage-replay::r3_rules_swap`) — *Breaking test:* Anvil --hardfork amsterdam transfer gas != 204600

## Mandatory Limitations (PRD §7)

- A transaction missing from mempool data is not proven private; mempool archive coverage is partial.
- Intent cannot be observed; two transactions from one actor can be a coincidence.
- Entity clustering has errors; addresses are aggregated by class/tier unless a public attribution source is cited.
- Fee-on-transfer, rebasing, and fake tokens break valuation and are marked `valuation_unreliable`.
- Failed bundles never included on-chain are invisible, so extracted totals are lower bounds.
- Counterfactual simulations are static: searchers do not adapt and users do not switch routing.
- Unknown routers, v4 hooks, and custom pools remain `unclassified`.
