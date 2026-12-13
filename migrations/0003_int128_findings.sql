-- Align mev_finding Wei columns with Rust Option<i128> serialization in clickhouse 0.15
ALTER TABLE mev_finding
    MODIFY COLUMN IF EXISTS profit_numeraire_wei Nullable(Int128),
    MODIFY COLUMN IF EXISTS victim_loss_numeraire_wei Nullable(Int128);
