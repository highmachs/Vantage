-- Vantage ClickHouse Schema Migration 0001
-- Evidence classes: O=Observed, D=Derived, A=Attributed, I=Inferred

CREATE TABLE IF NOT EXISTS schema_version (
    version UInt32,
    name String,
    checksum String,
    applied_at DateTime64(3) DEFAULT now64(3)
) ENGINE = MergeTree()
ORDER BY version;

CREATE TABLE IF NOT EXISTS column_catalog (
    table_name LowCardinality(String),
    column_name LowCardinality(String),
    evidence_class Enum8('O'=1, 'D'=2, 'A'=3, 'I'=4),
    description String
) ENGINE = ReplacingMergeTree()
ORDER BY (table_name, column_name);

CREATE TABLE IF NOT EXISTS run (
    run_id UUID,
    chain_id UInt64,
    window_profile LowCardinality(String),
    start_block UInt64,
    end_block UInt64,
    config_hash String,
    ruleset_version LowCardinality(String),
    seed UInt64,
    manifest_json String,
    created_at DateTime64(3) DEFAULT now64(3)
) ENGINE = MergeTree()
ORDER BY run_id;

CREATE TABLE IF NOT EXISTS slot (
    chain_id UInt64,
    slot UInt64,
    proposer_index Nullable(UInt64),
    beacon_root Nullable(FixedString(32)),
    payload_status Enum8('full'=1, 'empty'=2, 'skipped'=3, 'unknown'=4),
    builder_index Nullable(UInt64),
    bid_value Nullable(UInt128),
    version UInt32
) ENGINE = ReplacingMergeTree(version)
ORDER BY (chain_id, slot)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS block (
    chain_id UInt64,
    block_number UInt64,
    block_hash FixedString(32),
    parent_hash FixedString(32),
    timestamp DateTime,
    slot Nullable(UInt64),
    fee_recipient FixedString(20),
    base_fee UInt128,
    gas_limit UInt64,
    gas_used UInt64,
    blob_gas_used UInt64,
    excess_blob_gas UInt64,
    tx_count UInt32,
    extra_data String,
    bal_hash Nullable(FixedString(32)),
    fork LowCardinality(String),
    version UInt32
) ENGINE = ReplacingMergeTree(version)
PARTITION BY intDiv(block_number, 100000)
ORDER BY (chain_id, block_number)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS tx (
    chain_id UInt64,
    block_number UInt64,
    tx_index UInt32,
    tx_hash FixedString(32),
    tx_type UInt8,
    sender FixedString(20),
    recipient Nullable(FixedString(20)),
    nonce UInt64,
    value UInt128 CODEC(ZSTD(3)),
    gas_limit UInt64,
    gas_used UInt64,
    cumulative_gas_used UInt64,
    max_fee UInt128,
    max_priority_fee UInt128,
    effective_gas_price UInt128,
    priority_fee_per_gas UInt128,
    coinbase_transfer UInt128,
    builder_value UInt128,
    status UInt8,
    selector FixedString(4),
    input_size UInt32,
    blob_count UInt8,
    auth_count UInt8,
    version UInt32,
    INDEX idx_hash tx_hash TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_sender sender TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_selector selector TYPE set(1000) GRANULARITY 4
) ENGINE = ReplacingMergeTree(version)
PARTITION BY intDiv(block_number, 100000)
ORDER BY (chain_id, block_number, tx_index)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS log (
    chain_id UInt64,
    address FixedString(20),
    block_number UInt64,
    tx_index UInt32,
    log_index UInt32,
    topic0 Nullable(FixedString(32)),
    topic1 Nullable(FixedString(32)),
    topic2 Nullable(FixedString(32)),
    topic3 Nullable(FixedString(32)),
    data String CODEC(ZSTD(3)),
    PROJECTION by_block (
        SELECT * ORDER BY (chain_id, block_number, tx_index, log_index)
    )
) ENGINE = MergeTree()
PARTITION BY intDiv(block_number, 100000)
ORDER BY (chain_id, address, block_number, log_index)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS call_frame (
    chain_id UInt64,
    block_number UInt64,
    tx_index UInt32,
    path String,
    frame_type LowCardinality(String),
    from_addr FixedString(20),
    to_addr Nullable(FixedString(20)),
    value UInt128,
    gas_used UInt64,
    selector FixedString(4),
    error Nullable(String)
) ENGINE = MergeTree()
PARTITION BY intDiv(block_number, 100000)
ORDER BY (chain_id, block_number, tx_index, path)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS authorization (
    chain_id UInt64,
    block_number UInt64,
    tx_index UInt32,
    auth_index UInt32,
    auth_chain_id UInt64,
    address FixedString(20),
    nonce UInt64,
    recovered_authority Nullable(FixedString(20))
) ENGINE = MergeTree()
PARTITION BY intDiv(block_number, 100000)
ORDER BY (chain_id, block_number, tx_index, auth_index)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS sighting (
    tx_hash FixedString(32),
    source_id LowCardinality(String),
    first_seen_ms Int64
) ENGINE = MergeTree()
ORDER BY (tx_hash, source_id)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS relay_delivery (
    slot UInt64,
    relay_id LowCardinality(String),
    block_hash FixedString(32),
    builder_pubkey String,
    proposer_fee_recipient FixedString(20),
    value_wei UInt128,
    gas_used UInt64
) ENGINE = MergeTree()
ORDER BY (slot, relay_id)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS bid_trace (
    slot UInt64,
    relay_id LowCardinality(String),
    timestamp_ms Int64,
    block_hash FixedString(32),
    builder_pubkey String,
    value_wei UInt128,
    num_tx UInt32
) ENGINE = MergeTree()
ORDER BY (slot, relay_id, timestamp_ms)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS label (
    address FixedString(20),
    source_id LowCardinality(String),
    entity_name String,
    category LowCardinality(String),
    source_date Date,
    version UInt32
) ENGINE = ReplacingMergeTree(version)
ORDER BY (address, source_id);

CREATE TABLE IF NOT EXISTS replay_result (
    run_id UUID,
    block_number UInt64,
    engine LowCardinality(String),
    mode LowCardinality(String),
    fidelity_level UInt8,
    exec_gas UInt64,
    state_gas UInt64,
    receipts_match UInt8,
    logs_match UInt8,
    state_diff_match UInt8,
    state_root_match UInt8,
    witness_misses UInt32,
    bal_bytes UInt32,
    elapsed_us UInt64
) ENGINE = MergeTree()
ORDER BY (run_id, block_number, engine, mode)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS order_stats (
    run_id UUID,
    block_number UInt64,
    builder_id LowCardinality(String),
    inversion_rate Float64,
    kendall_tau Float64,
    top_of_block_share Float64,
    bundle_share Float64,
    gas_fullness Float64,
    same_pool_clustering Float64,
    median_inclusion_delay_slots Nullable(Float64),
    median_age_s Nullable(Float64),
    total_builder_value_wei UInt128,
    unforced_omissions UInt32,
    sanctioned_omissions UInt32
) ENGINE = MergeTree()
ORDER BY (run_id, block_number)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS mev_finding (
    finding_id UUID,
    run_id UUID,
    rule_version LowCardinality(String),
    class Enum8('arb'=1,'backrun'=2,'sandwich'=3,'sandwich_wide'=4,'jit'=5,'liquidation'=6,'onelegged'=7,'failed_attempt'=8,'unclassified'=9),
    tier Enum8('T1'=1,'T2'=2,'T3'=3,'T4'=4),
    probability Float32,
    block_number UInt64,
    tx_keys Array(Tuple(UInt64, UInt32)),
    actor_ids Array(UInt64),
    profit_numeraire_wei Nullable(Int256),
    victim_loss_numeraire_wei Nullable(Int256),
    replay_proof Bool,
    features String
) ENGINE = ReplacingMergeTree()
ORDER BY (run_id, finding_id)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS sim_block (
    run_id UUID,
    policy_id LowCardinality(String),
    slot UInt64,
    block_number UInt64,
    gas_used UInt64,
    tx_count UInt32,
    rejected_count UInt32,
    builder_revenue_wei UInt128,
    proposer_payment_wei UInt128,
    user_cost_wei UInt128,
    ordering_cost_wei Int128,
    extracted_value_wei UInt128,
    p50_delay_slots Float64,
    p95_delay_slots Float64,
    receive_order_violations Float64,
    omission_events UInt32
) ENGINE = MergeTree()
ORDER BY (run_id, policy_id, slot)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS sim_tx (
    run_id UUID,
    policy_id LowCardinality(String),
    slot UInt64,
    tx_index UInt32,
    tx_hash FixedString(32),
    gas_used UInt64,
    effective_gas_price UInt128,
    ordering_cost_wei Int128,
    status UInt8
) ENGINE = MergeTree()
ORDER BY (run_id, policy_id, slot, tx_index)
SETTINGS non_replicated_deduplication_window = 1000;
