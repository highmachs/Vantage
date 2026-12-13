-- Vantage Migration 0002: Preserve block header roots & research result tables (PBS / IL)

ALTER TABLE block ADD COLUMN IF NOT EXISTS state_root FixedString(32) DEFAULT toFixedString('', 32) AFTER parent_hash;
ALTER TABLE block ADD COLUMN IF NOT EXISTS transactions_root FixedString(32) DEFAULT toFixedString('', 32) AFTER state_root;
ALTER TABLE block ADD COLUMN IF NOT EXISTS receipts_root FixedString(32) DEFAULT toFixedString('', 32) AFTER transactions_root;
ALTER TABLE block ADD COLUMN IF NOT EXISTS prev_randao FixedString(32) DEFAULT toFixedString('', 32) AFTER fee_recipient;

CREATE TABLE IF NOT EXISTS pbs_eval (
    run_id UUID,
    slot UInt64,
    regime LowCardinality(String),
    outcome LowCardinality(String),
    proposer_payment_wei UInt128,
    builder_profit_wei Int128,
    waiting_gain_wei UInt128
) ENGINE = MergeTree()
ORDER BY (run_id, slot, regime)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS il_sweep_result (
    run_id UUID,
    mode LowCardinality(String),
    il_pct Float64,
    filter_mode LowCardinality(String),
    censorship_rate Float64,
    proposer_rev_delta_pct Float64,
    avg_delay_slots Float64
) ENGINE = MergeTree()
ORDER BY (run_id, mode, il_pct, filter_mode)
SETTINGS non_replicated_deduplication_window = 1000;
