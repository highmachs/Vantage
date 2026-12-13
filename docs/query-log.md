# Vantage Query Performance Log

Recorded slow queries and verified before/after latencies for added skipping indexes or projections (PRD §11).

| Date | Table | Query | Change | Before (ms) | After (ms) |
| --- | --- | --- | --- | --- | --- |
| 2026-12-12 | `tx`, `log` | `idx_hash`, `idx_sender`, `idx_selector`, `PROJECTION by_block` | Baseline schema 0001 | n/a | Baseline pinned in `0001_init.sql` |
| 2026-12-13 | `tx` | `SELECT count(), sum(gas_used) FROM tx WHERE block_number = 1` | `PROJECTION by_block` disabled (`optimize_use_projections=0`) vs enabled (`=1`) on ClickHouse 26.12.1.2628 | 343.98 | 20.33 |
