use alloy_primitives::B256;
use vantage_testkit::{build_valid_rlp_block, make_signed_tx_envelope};

fn main() {
    let out_dir = std::path::Path::new("testdata/bench");
    std::fs::create_dir_all(out_dir).expect("create testdata/bench");

    for count in [10usize, 100usize] {
        let txs: Vec<_> = (0..count)
            .map(|i| make_signed_tx_envelope(1 + (i % 2) as u8, 0, ((i % 250) + 1) as u8))
            .collect();
        let (_, block_rlp, _, _) = build_valid_rlp_block(1, B256::ZERO, 1_700_000_000, &txs);
        let p = out_dir.join(format!("block_{count}tx.rlp"));
        std::fs::write(&p, &block_rlp).expect("write rlp fixture");
        println!("Wrote {} ({} bytes)", p.display(), block_rlp.len());
    }
}
