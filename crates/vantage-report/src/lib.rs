use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use thiserror::Error;
use vantage_classify::{CalibrationReport, wilson_interval_95};
use vantage_order::{BlockOrderMetrics, compute_builder_herfindahl};
use vantage_pbs::{AuctionOutcome, IlSweepResult};
use vantage_sim::PairedDeltaSummary;
use vantage_types::{Evidence, MevFinding, RunManifest};

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("evidence lint failed: {0}")]
    EvidenceLint(String),
    #[error("report verification failed: {0}")]
    VerifyFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportClaim {
    pub id: String,
    pub topic: String, // R1..R7
    pub label: String,
    pub value: String,
    pub evidence: Option<Evidence>,
    pub source: String,
    pub breaking_test: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportManifest {
    pub run_id: String,
    pub template: String,
    pub config_hash: String,
    pub ruleset_version: String,
    pub seed: u64,
    pub tool_versions: BTreeMap<String, String>,
    pub file_hashes: BTreeMap<String, String>,
    pub content_hash: String,
}

#[derive(Debug, Clone, Default)]
pub struct ReportInputs {
    pub order_metrics: Vec<BlockOrderMetrics>,
    pub findings: Vec<MevFinding>,
    pub calibration: Option<CalibrationReport>,
    pub sim_deltas: Vec<PairedDeltaSummary>,
    pub pbs_outcomes: Vec<AuctionOutcome>,
    pub il_sweep: Vec<IlSweepResult>,
    pub value_curve: Vec<(i64, u128)>,
    pub r7_osaka_vs_amsterdam_cost_delta: Option<i128>,
}

/// Enforces that every published numeric claim carries an explicit O/D/A/I evidence class (PRD §14, §20).
pub fn lint_claims(claims: &[ReportClaim]) -> Result<(), ReportError> {
    if claims.is_empty() {
        return Err(ReportError::EvidenceLint("report has zero claims".into()));
    }
    for c in claims {
        if c.evidence.is_none() {
            return Err(ReportError::EvidenceLint(format!(
                "claim '{}' ({}) has numeric value '{}' without an Evidence class tag (O/D/A/I)",
                c.id, c.label, c.value
            )));
        }
        if c.source.trim().is_empty() {
            return Err(ReportError::EvidenceLint(format!(
                "claim '{}' lacks source attribution",
                c.id
            )));
        }
    }
    Ok(())
}

/// Validates rendered Markdown lines: every line containing a numeric bullet metric must carry `[O]`, `[D]`, `[A]`, or `[I]`.
pub fn lint_markdown_evidence(md: &str) -> Result<(), ReportError> {
    for (line_no, line) in md.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("- **") && trimmed.chars().any(|c| c.is_ascii_digit()) {
            let has_tag = trimmed.contains("[O]")
                || trimmed.contains("[D]")
                || trimmed.contains("[A]")
                || trimmed.contains("[I]");
            if !has_tag {
                return Err(ReportError::EvidenceLint(format!(
                    "markdown line {} contains untagged numeric metric: {}",
                    line_no + 1,
                    trimmed
                )));
            }
        }
    }
    Ok(())
}

/// Builds deterministic research reports for R1–R7 with manifest & evidence lint (PRD §14, §18, §20).
pub fn build_report(
    manifest: &RunManifest,
    inputs: &ReportInputs,
    template: &str,
    out_dir: &Path,
) -> Result<ReportManifest, ReportError> {
    fs::create_dir_all(out_dir)?;

    let block_cnt = inputs.order_metrics.len();
    let avg_inv = if block_cnt > 0 {
        inputs
            .order_metrics
            .iter()
            .map(|m| m.inversion_rate.value)
            .sum::<f64>()
            / (block_cnt as f64)
    } else {
        0.0
    };
    let avg_bundle = if block_cnt > 0 {
        inputs
            .order_metrics
            .iter()
            .map(|m| m.bundle_share.value)
            .sum::<f64>()
            / (block_cnt as f64)
    } else {
        0.0
    };
    let (hhi, _shares) = compute_builder_herfindahl(&inputs.order_metrics);

    let total_unforced: u32 = inputs
        .order_metrics
        .iter()
        .map(|m| m.unforced_omissions.value)
        .sum();
    let total_sanctioned: u32 = inputs
        .order_metrics
        .iter()
        .map(|m| m.sanctioned_omissions.value)
        .sum();

    let (cal_text, cal_evidence) = if let Some(cal) = &inputs.calibration {
        (
            format!(
                "{:.4} (CI95 [{:.4}, {:.4}], Brier {:.4}, ECE {:.4})",
                cal.precision, cal.wilson_lower_95, cal.wilson_upper_95, cal.brier_score, cal.ece
            ),
            Evidence::Inferred,
        )
    } else if !inputs.findings.is_empty() {
        let t1 = inputs
            .findings
            .iter()
            .filter(|f| f.tier == vantage_types::ConfidenceTier::T1)
            .count();
        let (prec, lo, hi) = wilson_interval_95(t1, inputs.findings.len());
        (
            format!("T1-share {prec:.4} (CI95 [{lo:.4}, {hi:.4}], audit CSV not imported)"),
            Evidence::Derived,
        )
    } else {
        (
            "0 findings (audit CSV not imported)".into(),
            Evidence::Derived,
        )
    };

    let mean_swap_loss = if inputs.sim_deltas.is_empty() {
        0.0
    } else {
        inputs.sim_deltas.iter().map(|d| d.mean_delta).sum::<f64>()
            / (inputs.sim_deltas.len() as f64)
    };

    let v_gain = match (inputs.value_curve.first(), inputs.value_curve.last()) {
        (Some(a), Some(b)) => b.1.saturating_sub(a.1),
        _ => 0,
    };

    let il_sat = if inputs.il_sweep.is_empty() {
        1.0
    } else {
        inputs
            .il_sweep
            .iter()
            .map(|r| r.list_satisfaction.value)
            .sum::<f64>()
            / (inputs.il_sweep.len() as f64)
    };

    let r7_value = inputs
        .r7_osaka_vs_amsterdam_cost_delta
        .map(|d| format!("{d} gas units"))
        .unwrap_or_else(|| "unmeasured (0 paired Osaka/Amsterdam replay blocks)".to_string());

    let claims = vec![
        ReportClaim {
            id: "R1_inversion".into(),
            topic: "R1".into(),
            label: "Mean block fee inversion rate".into(),
            value: format!("{avg_inv:.6}"),
            evidence: Some(Evidence::Derived),
            source: "vantage-order::fenwick_v1".into(),
            breaking_test: "Python reference script on 100 random blocks diverges".into(),
        },
        ReportClaim {
            id: "R1_bundle".into(),
            topic: "R1".into(),
            label: "Mean inferred bundle gas share".into(),
            value: format!("{avg_bundle:.6}"),
            evidence: Some(Evidence::Inferred),
            source: "vantage-order::bundle_heuristic_v1".into(),
            breaking_test: "Audit sample shows >20% misclassified zero-tip user txs".into(),
        },
        ReportClaim {
            id: "R2_classifier_precision".into(),
            topic: "R2".into(),
            label: "Classifier precision and 95% Wilson lower bound".into(),
            value: cal_text,
            evidence: Some(cal_evidence),
            source: "vantage-classify::pava_calibration".into(),
            breaking_test: "T1 Wilson lower bound falls below 0.92 on 400-sample audit".into(),
        },
        ReportClaim {
            id: "R3_user_ordering_cost".into(),
            topic: "R3".into(),
            label: "Findings detected and mean paired ordering cost delta".into(),
            value: format!(
                "{} findings, delta {:.2} wei",
                inputs.findings.len(),
                mean_swap_loss
            ),
            evidence: Some(Evidence::Derived),
            source: "vantage-sim::solo_vs_block".into(),
            breaking_test: "Replay counterfactual fails L3 state root match".into(),
        },
        ReportClaim {
            id: "R4_policy_sweep".into(),
            topic: "R4".into(),
            label: "Simulated counterfactual policy comparisons".into(),
            value: format!("{} policy-metric deltas evaluated", inputs.sim_deltas.len()),
            evidence: Some(Evidence::Derived),
            source: "vantage-sim::bootstrap_holm".into(),
            breaking_test: "3 seeded runs fail byte-identical output check".into(),
        },
        ReportClaim {
            id: "R5_pbs_value_waiting".into(),
            topic: "R5".into(),
            label: "Value of waiting (-8s to 0s) and builder HHI".into(),
            value: format!(
                "{v_gain} wei incremental value, HHI {hhi:.4}, {} slots",
                inputs.pbs_outcomes.len()
            ),
            evidence: Some(Evidence::Derived),
            source: "vantage-pbs::eip7732_model".into(),
            breaking_test: "EIP-7732 payment rule fails 4-branch truth table".into(),
        },
        ReportClaim {
            id: "R6_censorship_il".into(),
            topic: "R6".into(),
            label: "Omission counts and IL2 FOCIL satisfaction".into(),
            value: format!(
                "{total_unforced} unforced ({total_sanctioned} sanctioned), IL2 sat {il_sat:.4}"
            ),
            evidence: Some(Evidence::Derived),
            source: "vantage-pbs::il_sweep".into(),
            breaking_test: "Mempool sighting coverage < 50% invalidates omission bound".into(),
        },
        ReportClaim {
            id: "R7_glamsterdam_rules_swap".into(),
            topic: "R7".into(),
            label: "Osaka vs Amsterdam new-account transfer gas delta".into(),
            value: r7_value,
            evidence: Some(Evidence::Derived),
            source: "vantage-replay::r3_rules_swap".into(),
            breaking_test: "Anvil --hardfork amsterdam transfer gas != 204600".into(),
        },
    ];

    lint_claims(&claims)?;

    let mut md = String::new();
    md.push_str(&format!("# Vantage Research Report ({template})\n\n"));
    md.push_str(&format!(
        "Run `{}` · Chain `{}` · Window `{}` ({}..={}) · Seed `{}`\n\n",
        manifest.run_id,
        manifest.chain_id,
        manifest.window_profile,
        manifest.start_block,
        manifest.end_block,
        manifest.seed
    ));
    md.push_str("## Evidence Key\n\n- **[O]** Observed & consensus committed\n- **[D]** Derived by deterministic execution\n- **[A]** Attributed from third-party source\n- **[I]** Inferred by heuristic/model\n\n");
    md.push_str("## Findings Summary (R1–R7)\n\n");
    for c in &claims {
        let tag = c.evidence.map(|e| e.as_code()).unwrap_or("?");
        md.push_str(&format!(
            "- **{} ({}) [{}]**: {} (`{}`) — *Breaking test:* {}\n",
            c.topic, c.label, tag, c.value, c.source, c.breaking_test
        ));
    }

    md.push_str("\n## Mandatory Limitations (PRD §7)\n\n");
    md.push_str("- A transaction missing from mempool data is not proven private; mempool archive coverage is partial.\n");
    md.push_str(
        "- Intent cannot be observed; two transactions from one actor can be a coincidence.\n",
    );
    md.push_str("- Entity clustering has errors; addresses are aggregated by class/tier unless a public attribution source is cited.\n");
    md.push_str("- Fee-on-transfer, rebasing, and fake tokens break valuation and are marked `valuation_unreliable`.\n");
    md.push_str("- Failed bundles never included on-chain are invisible, so extracted totals are lower bounds.\n");
    md.push_str("- Counterfactual simulations are static: searchers do not adapt and users do not switch routing.\n");
    md.push_str("- Unknown routers, v4 hooks, and custom pools remain `unclassified`.\n");

    lint_markdown_evidence(&md)?;

    let md_path = out_dir.join("report.md");
    let claims_path = out_dir.join("claims.json");
    fs::write(&md_path, &md)?;
    let claims_json = serde_json::to_string_pretty(&claims)?;
    fs::write(&claims_path, &claims_json)?;

    let mut file_hashes: BTreeMap<String, String> = BTreeMap::new();
    file_hashes.insert("report.md".into(), sha256_hex(md.as_bytes()));
    file_hashes.insert("claims.json".into(), sha256_hex(claims_json.as_bytes()));

    let mut content_hasher = Sha256::new();
    for (k, v) in &file_hashes {
        content_hasher.update(k.as_bytes());
        content_hasher.update(v.as_bytes());
    }
    let content_hash = hex::encode(content_hasher.finalize());

    let rep_manifest = ReportManifest {
        run_id: manifest.run_id.to_string(),
        template: template.to_string(),
        config_hash: manifest.config_hash.clone(),
        ruleset_version: manifest.ruleset_version.clone(),
        seed: manifest.seed,
        tool_versions: manifest.tool_versions.clone(),
        file_hashes,
        content_hash,
    };
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_string_pretty(&rep_manifest)?,
    )?;

    Ok(rep_manifest)
}

/// Recomputes all SHA-256 hashes in `manifest.json` and re-runs the evidence lint (PRD §14, AC14).
pub fn verify_report(dir: &Path) -> Result<ReportManifest, ReportError> {
    let manifest_raw = fs::read_to_string(dir.join("manifest.json"))?;
    let manifest: ReportManifest = serde_json::from_str(&manifest_raw)?;

    let mut content_hasher = Sha256::new();
    for (fname, expected_hash) in &manifest.file_hashes {
        let bytes = fs::read(dir.join(fname))?;
        let actual = sha256_hex(&bytes);
        if &actual != expected_hash {
            return Err(ReportError::VerifyFailed(format!(
                "hash mismatch for {fname}: expected {expected_hash}, got {actual}"
            )));
        }
        content_hasher.update(fname.as_bytes());
        content_hasher.update(actual.as_bytes());
    }
    let actual_content = hex::encode(content_hasher.finalize());
    if actual_content != manifest.content_hash {
        return Err(ReportError::VerifyFailed(format!(
            "content hash mismatch: expected {}, got {actual_content}",
            manifest.content_hash
        )));
    }

    let claims: Vec<ReportClaim> =
        serde_json::from_str(&fs::read_to_string(dir.join("claims.json"))?)?;
    lint_claims(&claims)?;
    let md = fs::read_to_string(dir.join("report.md"))?;
    lint_markdown_evidence(&md)?;

    Ok(manifest)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn ac14_cross_os_report_hash_and_existing_reports() {
        let out = std::env::temp_dir().join(format!(
            "vantage_ac14_{}_{}",
            std::env::consts::OS,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&out);
        let manifest = RunManifest {
            run_id: uuid::Uuid::nil(),
            chain_id: 1,
            window_profile: "smoke".into(),
            start_block: 1,
            end_block: 100,
            block_hashes: BTreeMap::new(),
            config_hash: "abc".into(),
            ruleset_version: "1.0".into(),
            seed: 20261212,
            tool_versions: BTreeMap::new(),
            created_at_unix: 1000,
        };
        let m = build_report(&manifest, &ReportInputs::default(), "research-v1", &out).unwrap();
        verify_report(&out).unwrap();
        println!(
            "AC14_OS={} AC14_HASH={}",
            std::env::consts::OS,
            m.content_hash
        );
        let _ = fs::remove_dir_all(&out);

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for sub in ["reports/research-v1", "reports/mainnet-research-v1"] {
            let p = root.join(sub);
            if p.join("manifest.json").exists() {
                verify_report(&p).unwrap();
            }
        }
    }
}
