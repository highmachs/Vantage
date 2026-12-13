use std::collections::BTreeMap;
use uuid::Uuid;
use vantage_report::{ReportInputs, build_report};
use vantage_types::RunManifest;

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "target/cross_os_report_tmp".to_string());
    let manifest = RunManifest {
        run_id: Uuid::nil(),
        chain_id: 1,
        window_profile: "w10k".into(),
        start_block: 1,
        end_block: 10000,
        block_hashes: BTreeMap::new(),
        config_hash: "cross-os-cfg".into(),
        ruleset_version: "ruleset-2026.12".into(),
        seed: 20261212,
        tool_versions: BTreeMap::new(),
        created_at_unix: 1_700_000_000,
    };
    let inputs = ReportInputs {
        r7_osaka_vs_amsterdam_cost_delta: Some(183_600),
        ..Default::default()
    };
    let rep = build_report(
        &manifest,
        &inputs,
        "research-v1",
        std::path::Path::new(&out),
    )
    .expect("build cross-os report");
    println!("{}", rep.content_hash);
}
