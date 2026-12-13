use vantage_sim::{
    BlockExecutor, BuiltBlock, CandidatePool, CandidateTx, OrderingPolicy, PolicyError, SlotContext,
};

/// External ordering policy plugin crate (<=150 lines) proving AC19 extensibility
/// without modifying `vantage-sim`: prioritizes low-gas-limit high-tip transactions first.
pub struct SmallTxFirstPolicy {
    pub small_gas_threshold: u64,
}

impl Default for SmallTxFirstPolicy {
    fn default() -> Self {
        Self {
            small_gas_threshold: 100_000,
        }
    }
}

impl OrderingPolicy for SmallTxFirstPolicy {
    fn id(&self) -> &'static str {
        "ext_small_tx_first"
    }

    fn build(
        &self,
        ctx: &SlotContext,
        pool: &CandidatePool,
        exec: &mut dyn BlockExecutor,
    ) -> Result<BuiltBlock, PolicyError> {
        let mut all: Vec<CandidateTx> = pool.public_txs.clone();
        for b in &pool.private_bundles {
            all.extend(b.txs.clone());
        }
        all.retain(|c| c.tx.max_fee >= ctx.block.base_fee || c.tx.tx_type <= 1);
        all.sort_by(|a, b| {
            let a_small = a.tx.gas_limit <= self.small_gas_threshold;
            let b_small = b.tx.gas_limit <= self.small_gas_threshold;
            b_small
                .cmp(&a_small)
                .then_with(|| b.tx.priority_fee_per_gas.cmp(&a.tx.priority_fee_per_gas))
                .then_with(|| a.tx.nonce.cmp(&b.tx.nonce))
        });

        let mut pending = all;
        for _ in 0..8 {
            if pending.is_empty() || exec.remaining_gas() < 21_000 {
                break;
            }
            let mut next = Vec::new();
            let mut progressed = false;
            for cand in pending {
                if cand.tx.gas_limit > exec.remaining_gas() {
                    exec.record_rejection();
                    continue;
                }
                if exec.try_append(&cand).is_ok() {
                    progressed = true;
                } else {
                    next.push(cand);
                }
            }
            pending = next;
            if !progressed {
                break;
            }
        }

        Ok(BuiltBlock {
            policy_id: self.id().to_string(),
            executed: exec.executed().to_vec(),
            rejected_count: exec.rejected_count(),
            gas_used: exec.gas_used(),
        })
    }
}
