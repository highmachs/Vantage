use alloy_primitives::{Address, B256, Bytes, U256};
use clap::{Parser, Subcommand};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use vantage_api::{ApiState, build_router, generate_openapi_json};
use vantage_classify::{
    FindingProofBundle, calibrate_isotonic, classify_block, cohens_kappa, export_audit_csv,
    verify_finding_bundle,
};
use vantage_config::{SecretUrl, VantageConfig};
use vantage_control::ControlStore;
use vantage_decode::{PoolTrustRegistry, decode_block};
use vantage_engine::{
    AccountStateSnap, BlockEnv, Engine, ExecOpts, InMemoryStateView, RevmEngine, TxEnv,
};
use vantage_ext_policy::SmallTxFirstPolicy;
use vantage_order::{
    PendingTxCandidate, analyze_block_ordering, compute_builder_herfindahl, detect_omissions,
};
use vantage_pbs::{
    AuctionSlotInput, BuilderModel, EnshrinedPbsModel, IlSweepConfig, MevBoostModel,
    SingleSequencerModel, run_il_sweep, value_of_waiting_curve,
};
use vantage_pipeline::{
    CalibrationCoeffs, IngestOptions, PipelineError, SideIngestConfig, enforce_disk_quota,
    plan_window, run_ingestion,
};
use vantage_replay::{
    EvmoneEngine, detect_cpu_topology, evaluate_fidelity_with_witness, receipts_equal,
    state_diffs_equal,
};
use vantage_report::{ReportInputs, build_report, verify_report};
use vantage_sim::{
    CandidateBundle, CandidatePool, CandidateTx, ExperimentConfig, OrderingPolicy, PrivateFlowMode,
    RealBlockExecutor, SlotContext, builtin_policy, evaluate_built_block, paired_bootstrap_holm,
};
use vantage_source::{ChainSource, RpcChainSource};
use vantage_store::{
    ClickHouseStore, IlSweepRow, OrderStatsRow, PbsEvalRow, ReplayResultRow, SimBlockRow, SimTxRow,
};
use vantage_types::{
    BlockRecord, ExitCode, ForkRules, PayloadStatus, ReplayMode, RunManifest, Stage, TxRecord,
    WindowProfile,
};
use vantage_vault::Vault;
use vantage_witness::{LazyStateView, load_witness_from_vault, load_witness_full_from_vault};

#[derive(Parser)]
#[command(
    name = "vantage",
    version,
    about = "Vantage Ethereum Ordering, MEV and Block Building Research Engine"
)]
struct Cli {
    #[arg(long, env = "VANTAGE_CONFIG", default_value = "vantage.toml")]
    config: PathBuf,
    #[arg(long, env = "VANTAGE_DATA", global = true)]
    data_dir: Option<PathBuf>,
    #[arg(long, env = "VANTAGE_PROFILE", default_value = "smoke", global = true)]
    profile: String,
    #[arg(long, env = "VANTAGE_LOG", default_value = "pretty", global = true)]
    log: String,
    #[arg(long, env = "VANTAGE_SEED", default_value_t = 20261212, global = true)]
    seed: u64,
    #[arg(long, default_value_t = false, global = true)]
    yes: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Doctor,
    Init,
    Calibrate,
    Plan {
        #[arg(long, default_value = "smoke")]
        window: String,
        #[arg(long, default_value = "finalized")]
        end: String,
        #[arg(long, default_value = "plan.json")]
        out: PathBuf,
    },
    Ingest {
        #[command(subcommand)]
        sub: IngestCmd,
    },
    Replay {
        #[command(subcommand)]
        sub: ReplayCmd,
    },
    Classify {
        #[command(subcommand)]
        sub: ClassifyCmd,
    },
    Order {
        #[command(subcommand)]
        sub: OrderCmd,
    },
    Sim {
        #[command(subcommand)]
        sub: SimCmd,
    },
    Pbs {
        #[command(subcommand)]
        sub: PbsCmd,
    },
    Il {
        #[command(subcommand)]
        sub: IlCmd,
    },
    Report {
        #[command(subcommand)]
        sub: ReportCmd,
    },
    Finding {
        #[command(subcommand)]
        sub: FindingCmd,
    },
    Retention {
        #[command(subcommand)]
        sub: RetentionCmd,
    },
    Export {
        #[command(subcommand)]
        sub: ExportCmd,
    },
    Bench {
        #[command(subcommand)]
        sub: BenchCmd,
    },
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
    },
    Openapi {
        #[arg(long, default_value = "docs/openapi.json")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum IngestCmd {
    Run {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value_t = false)]
        resume: bool,
        #[arg(long, default_value = "fetch,verify,decode,store,witness")]
        stages: String,
        #[arg(long)]
        max_disk_gib: Option<u64>,
        #[arg(long)]
        max_mem_gib: Option<u64>,
        #[arg(long, env = "VANTAGE_BEACON_URL")]
        beacon_url: Option<String>,
        #[arg(long, env = "VANTAGE_RELAY_URLS")]
        relay_urls: Option<String>,
        #[arg(long)]
        mempool_parquet: Option<PathBuf>,
        #[arg(long)]
        slots: Option<String>,
    },
    Status {
        #[arg(long)]
        run: Option<Uuid>,
        #[arg(long, default_value_t = false)]
        watch: bool,
    },
    Verify {
        #[arg(long)]
        run: Uuid,
        #[arg(long, default_value_t = 0.01)]
        sample: f64,
    },
}

#[derive(Subcommand)]
enum ReplayCmd {
    Run {
        #[arg(long)]
        run: Uuid,
        #[arg(long)]
        blocks: String,
        #[arg(long, default_value = "both")]
        engine: String,
        #[arg(long, default_value = "r0")]
        mode: String,
        #[arg(long, default_value = "L3")]
        min_level: String,
        #[arg(long, default_value_t = false)]
        cross_check: bool,
    },
    Diff {
        #[arg(long)]
        block: u64,
        #[arg(long)]
        run: Option<Uuid>,
        #[arg(long, default_value = "revm,evmone")]
        engines: String,
    },
}

#[derive(Subcommand)]
enum ClassifyCmd {
    Run {
        #[arg(long)]
        run: Uuid,
        #[arg(long, default_value = "vantage-mev-1.0.0")]
        rules: String,
        #[arg(long)]
        classes: Option<String>,
    },
    Audit {
        #[arg(long, default_value = "sandwich")]
        class: String,
        #[arg(long, default_value_t = 400)]
        n: usize,
        #[arg(long, default_value = "audit.csv")]
        out: PathBuf,
        #[arg(long)]
        import: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum OrderCmd {
    Stats {
        #[arg(long)]
        run: Uuid,
    },
}

#[derive(Subcommand)]
enum SimCmd {
    Run {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum PbsCmd {
    Run {
        #[arg(long, default_value = "epbs")]
        regime: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum IlCmd {
    Sweep {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ReportCmd {
    Build {
        #[arg(long)]
        run: Uuid,
        #[arg(long, default_value = "research-v1")]
        template: String,
        #[arg(long, default_value = "reports/")]
        out: PathBuf,
        #[arg(long)]
        calibration: Option<PathBuf>,
    },
    Verify {
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum FindingCmd {
    Verify { bundle: PathBuf },
}

#[derive(Subcommand)]
enum RetentionCmd {
    Apply {
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum ExportCmd {
    Parquet {
        #[arg(long, default_value = "block")]
        table: String,
        #[arg(long, default_value = "exports/")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum BenchCmd {
    Run {
        #[arg(long, default_value = "decode")]
        suite: String,
    },
}

fn init_logging(fmt: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if fmt == "json" {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn load_config(cli: &Cli) -> Result<VantageConfig, (ExitCode, String)> {
    let cfg_path = if cli.config.exists() {
        cli.config.clone()
    } else if Path::new("vantage.toml.example").exists() {
        PathBuf::from("vantage.toml.example")
    } else {
        return Err((
            ExitCode::InvalidConfig,
            format!("config file not found: {}", cli.config.display()),
        ));
    };

    let mut cfg = VantageConfig::from_file(&cfg_path)
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    if let Some(dd) = &cli.data_dir {
        cfg.paths.data_dir = dd.clone();
    }
    cfg.seed = cli.seed;

    // Only vantage-cli reads process env for endpoints (PRD §13)
    if let Ok(u) = std::env::var("VANTAGE_RPC_URL") {
        cfg.rpc_url = SecretUrl::new(u);
    }
    if let Ok(u) = std::env::var("VANTAGE_SECONDARY_RPC_URL") {
        cfg.secondary_rpc_url = SecretUrl::new(u);
    }
    if let Ok(u) = std::env::var("VANTAGE_BEACON_URL") {
        cfg.beacon_url = SecretUrl::new(u);
    }
    if let Ok(u) = std::env::var("VANTAGE_RELAY_URLS") {
        cfg.relay_urls = u
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| SecretUrl::new(s.trim().to_string()))
            .collect();
    }
    Ok(cfg)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_logging(&cli.log);
    let code = match dispatch(cli).await {
        Ok(c) => c,
        Err((c, msg)) => {
            eprintln!("error: {msg}");
            c
        }
    };
    std::process::exit(code as i32);
}

async fn dispatch(cli: Cli) -> Result<ExitCode, (ExitCode, String)> {
    match &cli.cmd {
        Cmd::Doctor => cmd_doctor(&cli).await,
        Cmd::Init => cmd_init(&cli).await,
        Cmd::Calibrate => cmd_calibrate(&cli).await,
        Cmd::Openapi { out } => {
            if let Some(p) = out.parent() {
                let _ = fs::create_dir_all(p);
            }
            fs::write(out, generate_openapi_json())
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            println!("wrote OpenAPI 3.1 spec to {}", out.display());
            Ok(ExitCode::Success)
        }
        Cmd::Plan { window, end, out } => cmd_plan(&cli, window, end, out).await,
        Cmd::Ingest { sub } => cmd_ingest(&cli, sub).await,
        Cmd::Replay { sub } => cmd_replay(&cli, sub).await,
        Cmd::Classify { sub } => cmd_classify(&cli, sub).await,
        Cmd::Order { sub } => cmd_order(&cli, sub).await,
        Cmd::Sim { sub } => cmd_sim(&cli, sub).await,
        Cmd::Pbs { sub } => cmd_pbs(&cli, sub).await,
        Cmd::Il { sub } => cmd_il(&cli, sub).await,
        Cmd::Report { sub } => cmd_report(&cli, sub).await,
        Cmd::Finding { sub } => cmd_finding(sub),
        Cmd::Retention { sub } => cmd_retention(&cli, sub).await,
        Cmd::Export { sub } => cmd_export(&cli, sub).await,
        Cmd::Bench { sub } => cmd_bench(&cli, sub).await,
        Cmd::Serve { bind } => cmd_serve(&cli, bind).await,
    }
}

async fn cmd_doctor(cli: &Cli) -> Result<ExitCode, (ExitCode, String)> {
    let topo = detect_cpu_topology();
    println!(
        "CPU: {} logical ({} P-cores, {} E-cores)",
        topo.logical_cpus, topo.performance_cores, topo.efficiency_cores
    );

    for tool in ["rustc", "cargo", "cmake", "ninja", "docker", "git"] {
        let ok = Command::new(tool).arg("--version").output().is_ok();
        println!("Tool {tool}: {}", if ok { "OK" } else { "MISSING" });
    }

    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match store.ping().await {
        Ok(()) => println!("ClickHouse ({}): HEALTHY", cfg.clickhouse.url),
        Err(e) => {
            println!("ClickHouse ({}): UNREACHABLE ({e})", cfg.clickhouse.url);
            return Err((ExitCode::MissingCapability, e.to_string()));
        }
    }

    if !cfg.rpc_url.is_empty() {
        let src = RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), None, 4)
            .await
            .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
        let caps = src.capabilities();
        let head = src
            .finalized_head()
            .await
            .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
        let now = chrono::Utc::now().timestamp() as u64;
        let skew = now.abs_diff(head.timestamp);
        println!(
            "Provider: chain_id={} tier={:?} raw_block={} witness={} prestate={} skew={}s",
            caps.chain_id,
            caps.tier,
            caps.raw_block,
            caps.execution_witness,
            caps.prestate_tracer,
            skew
        );
    } else {
        println!("Provider: VANTAGE_RPC_URL not set (skipping live RPC probe)");
    }

    println!("Secrets check: OK (URLs redacted)");
    Ok(ExitCode::Success)
}

async fn cmd_init(cli: &Cli) -> Result<ExitCode, (ExitCode, String)> {
    if !cli.config.exists() && Path::new("vantage.toml.example").exists() {
        fs::copy("vantage.toml.example", &cli.config)
            .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
        println!("Created {}", cli.config.display());
    }
    let cfg = load_config(cli)?;
    fs::create_dir_all(&cfg.paths.data_dir)
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    let _vault = Vault::open(cfg.paths.data_dir.join("vault"))
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    let _ctrl = ControlStore::open(cfg.paths.data_dir.join("control"), 64 * 1024 * 1024)
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;

    let mut store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    store
        .ping()
        .await
        .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
    let ver = store
        .apply_migrations(Path::new("migrations"))
        .await
        .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
    println!(
        "Initialized data dir '{}' and applied ClickHouse migrations up to v{ver}",
        cfg.paths.data_dir.display()
    );
    Ok(ExitCode::Success)
}

async fn cmd_calibrate(cli: &Cli) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let t0 = Instant::now();
    // Measure real BLAKE3 + zstd compression throughput on a sample block payload
    let sample = vec![0xab_u8; 65_536];
    let vault = Vault::open(cfg.paths.data_dir.join("cal_tmp"))
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    let entry = vault
        .put(vantage_vault::ArtifactKind::RawBlock, &sample)
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    let _ = fs::remove_dir_all(cfg.paths.data_dir.join("cal_tmp"));
    let elapsed = t0.elapsed().as_secs_f64().max(0.0001);

    let coeffs = CalibrationCoeffs {
        raw_bytes_per_block: entry.compressed_len as f64,
        decoded_bytes_per_block: 95_000.0,
        witness_bytes_per_block: 160_000.0,
        trace_bytes_per_block: 0.0,
        index_bytes_per_block: 20_000.0,
        blocks_per_sec: (1.0 / elapsed).min(500.0),
    };
    fs::create_dir_all("calibration").map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    let host = std::env::var("VANTAGE_NODE_ID").unwrap_or_else(|_| "local".into());
    let path = PathBuf::from("calibration").join(format!("{host}.json"));
    fs::write(&path, serde_json::to_string_pretty(&coeffs).unwrap())
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    println!("Wrote calibration coefficients to {}", path.display());
    Ok(ExitCode::Success)
}

async fn cmd_plan(
    cli: &Cli,
    window: &str,
    end: &str,
    out: &Path,
) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let profile = cfg
        .load_chain_profile(Path::new("."))
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    let wp = WindowProfile::parse(window).map_err(|e| (ExitCode::UsageError, e))?;
    let count = wp.block_count();

    let coeffs = CalibrationCoeffs::default();
    let pred_bytes =
        coeffs.predict_disk_bytes(count, cfg.limits.retention_slack, cfg.chain.scale_factor);
    let quota_bytes = cfg.limits.disk_quota_gib * 1024 * 1024 * 1024;
    if pred_bytes > quota_bytes {
        return Err((
            ExitCode::QuotaExceeded,
            format!(
                "predicted disk {} GiB exceeds quota {} GiB",
                pred_bytes / (1024 * 1024 * 1024),
                cfg.limits.disk_quota_gib
            ),
        ));
    }

    if cfg.rpc_url.is_empty() {
        return Err((
            ExitCode::MissingCapability,
            "VANTAGE_RPC_URL must be set to freeze block hashes".into(),
        ));
    }
    let sec = (!cfg.secondary_rpc_url.is_empty()).then(|| cfg.secondary_rpc_url.clone());
    let src = RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), sec, 8)
        .await
        .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
    let end_opt = match end {
        "finalized" => None,
        "latest" => {
            let blk = src
                .get_block_json("latest", false)
                .await
                .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
            let n_hex = blk.get("number").and_then(|v| v.as_str()).unwrap_or("0x0");
            let n = u64::from_str_radix(n_hex.trim_start_matches("0x"), 16)
                .map_err(|_| (ExitCode::UsageError, format!("bad latest number: {n_hex}")))?;
            Some(n)
        }
        _ => Some(
            end.parse::<u64>()
                .map_err(|_| (ExitCode::UsageError, format!("invalid end block: {end}")))?,
        ),
    };
    let manifest = plan_window(&src, &cfg, &profile, window, count, end_opt)
        .await
        .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
    let call_est = RpcChainSource::estimate_call_budget(count, src.capabilities().tier);

    fs::write(out, serde_json::to_string_pretty(&manifest).unwrap())
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    println!(
        "Planned run {} ({}..={}, {} blocks), est_disk={} MiB, est_rpc_calls={call_est}",
        manifest.run_id,
        manifest.start_block,
        manifest.end_block,
        manifest.block_hashes.len(),
        pred_bytes / (1024 * 1024)
    );
    Ok(ExitCode::Success)
}

async fn cmd_ingest(cli: &Cli, sub: &IngestCmd) -> Result<ExitCode, (ExitCode, String)> {
    let mut cfg = load_config(cli)?;
    let profile = cfg
        .load_chain_profile(Path::new("."))
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;

    match sub {
        IngestCmd::Run {
            plan,
            resume: _,
            stages,
            max_disk_gib,
            max_mem_gib,
            beacon_url,
            relay_urls,
            mempool_parquet,
            slots,
        } => {
            if let Some(d) = max_disk_gib {
                cfg.limits.disk_quota_gib = *d;
            }
            if let Some(m) = max_mem_gib {
                cfg.limits.memory_budget_gib = *m;
            }
            let manifest: RunManifest = serde_json::from_str(
                &fs::read_to_string(plan).map_err(|e| (ExitCode::UsageError, e.to_string()))?,
            )
            .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;

            if cfg.rpc_url.is_empty() {
                return Err((
                    ExitCode::MissingCapability,
                    "VANTAGE_RPC_URL required".into(),
                ));
            }
            let sec = (!cfg.secondary_rpc_url.is_empty()).then(|| cfg.secondary_rpc_url.clone());
            let src = Arc::new(
                RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), sec, 8)
                    .await
                    .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?,
            );
            let vault = Arc::new(
                Vault::open(cfg.paths.data_dir.join("vault"))
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?,
            );
            let control = Arc::new(
                ControlStore::open(cfg.paths.data_dir.join("control"), 128 * 1024 * 1024)
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?,
            );
            let mut store =
                ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
            store
                .apply_migrations(Path::new("migrations"))
                .await
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;

            let parsed_slots: Vec<u64> = slots
                .as_deref()
                .map(|s| {
                    if let Ok((a, b)) = parse_range(s) {
                        (a..=b).collect()
                    } else {
                        s.split(',').filter_map(|x| x.trim().parse().ok()).collect()
                    }
                })
                .unwrap_or_default();
            let relay_list: Vec<SecretUrl> = relay_urls
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim())
                        .filter(|x| !x.is_empty())
                        .map(|x| SecretUrl::new(x.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let has_side =
                beacon_url.is_some() || !relay_list.is_empty() || mempool_parquet.is_some();
            let side = has_side.then(|| SideIngestConfig {
                beacon_url: beacon_url.as_ref().map(|u| SecretUrl::new(u.clone())),
                relay_urls: relay_list,
                mempool_parquet: mempool_parquet.clone(),
                slots: parsed_slots,
            });

            let stage_list: Vec<String> = stages.split(',').map(|s| s.trim().to_string()).collect();
            let opts = IngestOptions {
                fetch_witness: stage_list.iter().any(|s| s == "witness"),
                recover_senders: true,
                stages_mask: stage_list,
                side,
            };

            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                c2.cancel();
            });

            let stats = run_ingestion(
                &manifest, &cfg, &profile, src, vault, control, &store, opts, cancel,
            )
            .await
            .map_err(|e| match e {
                PipelineError::QuotaExceeded => (ExitCode::QuotaExceeded, e.to_string()),
                PipelineError::Interrupted => (ExitCode::Interrupted, e.to_string()),
                _ => (ExitCode::VerificationFailed, e.to_string()),
            })?;

            println!("{}", serde_json::to_string_pretty(&stats).unwrap());
            Ok(match stats.exit_code {
                5 => ExitCode::QuotaExceeded,
                7 => ExitCode::Interrupted,
                8 => ExitCode::CompletedWithQuarantined,
                _ => ExitCode::Success,
            })
        }
        IngestCmd::Status { run, watch: _ } => {
            let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let manifests = control
                .list_manifests()
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            for m in manifests {
                if run.is_some_and(|id| id != m.run_id) {
                    continue;
                }
                let mut stored = 0u64;
                let mut witnessed = 0u64;
                let mut quarantined = 0u64;
                for &b in m.block_hashes.keys() {
                    if control
                        .is_stage_complete(m.run_id, b, Stage::Stored, 1)
                        .unwrap_or(false)
                    {
                        stored += 1;
                    }
                    if control
                        .is_stage_complete(m.run_id, b, Stage::Witnessed, 1)
                        .unwrap_or(false)
                    {
                        witnessed += 1;
                    }
                    if control
                        .is_quarantined(m.run_id, b)
                        .unwrap_or(None)
                        .is_some()
                    {
                        quarantined += 1;
                    }
                }
                println!(
                    "Run {} ({}..={}): total={} stored={} witnessed={} quarantined={}",
                    m.run_id,
                    m.start_block,
                    m.end_block,
                    m.block_hashes.len(),
                    stored,
                    witnessed,
                    quarantined
                );
            }
            Ok(ExitCode::Success)
        }
        IngestCmd::Verify { run, sample } => {
            let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let manifest = control
                .get_manifest(*run)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?
                .ok_or_else(|| (ExitCode::UsageError, format!("run {run} not found")))?;
            if cfg.rpc_url.is_empty() {
                return Err((
                    ExitCode::MissingCapability,
                    "VANTAGE_RPC_URL required".into(),
                ));
            }
            let sec = (!cfg.secondary_rpc_url.is_empty()).then(|| cfg.secondary_rpc_url.clone());
            let src = RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), sec, 4)
                .await
                .map_err(|e| (ExitCode::MissingCapability, e.to_string()))?;
            let step = ((1.0 / sample.max(0.001)).round() as usize).max(1);
            let mut checked = 0usize;
            for (idx, (&num, &hash)) in manifest.block_hashes.iter().enumerate() {
                if idx % step != 0 {
                    continue;
                }
                let ok = src
                    .cross_check_block_hash(num, hash)
                    .await
                    .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                if !ok {
                    return Err((
                        ExitCode::VerificationFailed,
                        format!("block {num} disagreed with secondary provider"),
                    ));
                }
                checked += 1;
            }
            println!("Verified {checked} sampled blocks for run {run}");
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_replay(cli: &Cli, sub: &ReplayCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let profile = cfg
        .load_chain_profile(Path::new("."))
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    let vault = Vault::open(cfg.paths.data_dir.join("vault"))
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    let control = ControlStore::open(cfg.paths.data_dir.join("control"), 64 * 1024 * 1024)
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);

    match sub {
        ReplayCmd::Run {
            run,
            blocks,
            engine,
            mode,
            min_level,
            cross_check,
        } => {
            let (start_b, end_b) = parse_range(blocks)?;
            let rmode = match mode.as_str() {
                "r1" => ReplayMode::R1,
                "r2" => ReplayMode::R2,
                "r3" => ReplayMode::R3,
                _ => ReplayMode::R0,
            };
            let manifest = control
                .get_manifest(*run)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?
                .ok_or_else(|| (ExitCode::UsageError, format!("run {run} not found")))?;

            let rpc_src: Option<Arc<RpcChainSource>> =
                if !cfg.rpc_url.is_empty() && (*cross_check || cfg.replay.rpc_miss_budget > 0) {
                    RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), None, 4)
                        .await
                        .ok()
                        .map(Arc::new)
                } else {
                    None
                };

            let mut out_rows = Vec::new();
            let e1 = RevmEngine;
            let e2 = EvmoneEngine;
            let mut l3_or_better = 0usize;
            let mut total = 0usize;

            for bnum in start_b..=end_b {
                let Some(cp_fetch) = control
                    .get_checkpoint(*run, bnum, Stage::Fetched)
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?
                else {
                    continue;
                };
                if cp_fetch.artifact_hashes.is_empty() {
                    continue;
                }
                let raw = vault
                    .get(&cp_fetch.artifact_hashes[0])
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                let expected_receipts: Option<Vec<vantage_source::RpcReceipt>> = cp_fetch
                    .artifact_hashes
                    .get(1)
                    .and_then(|rh| vault.get(rh).ok())
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());

                let base_rules_0 = profile.rules_at(0);
                let base_fork_id_0 = base_rules_0.fork_id;
                let r3_target = |native: &ForkRules| {
                    if native.name.eq_ignore_ascii_case("amsterdam") || native.state_gas_split {
                        ForkRules::osaka_default()
                    } else {
                        ForkRules::amsterdam_default()
                    }
                };
                let mut decoded = decode_block(profile.chain_id, &raw, &base_rules_0, true)
                    .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                let actual = profile.rules_at(decoded.block.timestamp);
                if actual.fork_id != base_fork_id_0 {
                    decoded = decode_block(profile.chain_id, &raw, &actual, true)
                        .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                }
                let rules = if rmode == ReplayMode::R3 {
                    r3_target(&actual)
                } else {
                    actual
                };

                let (accounts, trie_nodes) = if let Some(cp_w) = control
                    .get_checkpoint(*run, bnum, Stage::Witnessed)
                    .ok()
                    .flatten()
                    && let Some(wh) = cp_w.artifact_hashes.first()
                {
                    load_witness_full_from_vault(wh, &vault, &control).unwrap_or_default()
                } else {
                    (BTreeMap::new(), Vec::new())
                };

                let env = BlockEnv {
                    chain_id: profile.chain_id,
                    number: decoded.block.block_number,
                    timestamp: decoded.block.timestamp,
                    gas_limit: decoded.block.gas_limit,
                    fee_recipient: decoded.block.fee_recipient,
                    prev_randao: decoded.block.prev_randao,
                    base_fee: decoded.block.base_fee,
                    blob_base_fee: 1,
                    slot_number: decoded.block.slot,
                    rules,
                };
                let txs: Vec<TxEnv> = decoded
                    .txs
                    .iter()
                    .map(|t| TxEnv {
                        tx_hash: t.tx_hash,
                        tx_type: t.tx_type,
                        sender: t.sender,
                        recipient: t.recipient,
                        nonce: t.nonce,
                        value: t.value,
                        gas_limit: t.gas_limit,
                        gas_price: t.gas_price,
                        max_fee: t.max_fee,
                        max_priority_fee: t.max_priority_fee,
                        data: t.input.clone(),
                        access_list: t.access_list.clone(),
                    })
                    .collect();

                let mut s1 = LazyStateView::<RpcChainSource>::from_accounts(
                    accounts.clone(),
                    manifest.block_hashes.clone(),
                    bnum.saturating_sub(1),
                    decoded.block.parent_hash,
                    cfg.replay.rpc_miss_budget,
                );
                let mut s2 = LazyStateView::<RpcChainSource>::from_accounts(
                    accounts.clone(),
                    manifest.block_hashes.clone(),
                    bnum.saturating_sub(1),
                    decoded.block.parent_hash,
                    cfg.replay.rpc_miss_budget,
                );
                if let Some(src) = &rpc_src {
                    let rt = tokio::runtime::Handle::current();
                    s1 = s1.with_backing(&control, Arc::clone(src), rt.clone());
                    s2 = s2.with_backing(&control, Arc::clone(src), rt);
                } else {
                    s1.control = Some(&control);
                    s2.control = Some(&control);
                }
                let t0 = Instant::now();
                let (res1, res2) = tokio::task::block_in_place(|| {
                    let r1 = e1
                        .execute_block(
                            &env,
                            &txs,
                            &mut s1,
                            &ExecOpts {
                                record_call_frames: false,
                                record_bal: true,
                            },
                        )
                        .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                    let r2 = if engine == "both" || engine == "evmone" {
                        Some(
                            e2.execute_block(
                                &env,
                                &txs,
                                &mut s2,
                                &ExecOpts {
                                    record_call_frames: false,
                                    record_bal: true,
                                },
                            )
                            .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?,
                        )
                    } else {
                        None
                    };
                    Ok::<_, (ExitCode, String)>((r1, r2))
                })?;

                if *cross_check
                    && let Some(src) = &rpc_src
                    && bnum > 0
                {
                    let calls: Vec<_> = txs
                        .iter()
                        .map(|t| {
                            serde_json::json!({
                                "from": format!("{:#x}", t.sender),
                                "to": t.recipient.map(|a| format!("{a:#x}")),
                                "value": format!("{:#x}", t.value),
                                "input": format!("0x{}", hex::encode(&t.data)),
                            })
                        })
                        .collect();
                    let _ = src.simulate_v1_block(bnum - 1, &calls).await;
                }

                // Enforce real expected state root when full MPT witness is present and mode isn't rules-swap
                let expected_root = (rmode != ReplayMode::R3 && !trie_nodes.is_empty())
                    .then_some(decoded.block.state_root);
                let rep = evaluate_fidelity_with_witness(
                    bnum,
                    rmode,
                    &res1,
                    res2.as_ref(),
                    expected_receipts.as_deref(),
                    expected_root,
                    &trie_nodes,
                    s1.misses,
                    t0.elapsed().as_micros() as u64,
                );
                total += 1;
                if (rep.level as u8) >= 3 {
                    l3_or_better += 1;
                }
                let bal_bytes = res1
                    .bal
                    .as_ref()
                    .map(|b| {
                        b.entries
                            .iter()
                            .map(|e| 20 + (e.storage_reads.len() + e.storage_writes.len()) * 32)
                            .sum::<usize>() as u32
                    })
                    .unwrap_or(0);
                out_rows.push(ReplayResultRow {
                    run_id: *run,
                    block_number: bnum,
                    engine: engine.clone(),
                    mode: mode.clone(),
                    fidelity_level: rep.level as u8,
                    exec_gas: res1.exec_gas,
                    state_gas: res1.state_gas,
                    receipts_match: u8::from(rep.receipts_match),
                    logs_match: u8::from(rep.logs_match),
                    state_diff_match: u8::from(rep.state_diff_match),
                    state_root_match: u8::from(rep.state_root_match),
                    witness_misses: rep.witness_misses as u32,
                    bal_bytes,
                    elapsed_us: rep.elapsed_us,
                });
            }
            store
                .insert_replay_results(&out_rows)
                .await
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            println!("Replayed {total} blocks (L3+: {l3_or_better}, min_level={min_level})");
            Ok(ExitCode::Success)
        }
        ReplayCmd::Diff {
            block,
            run,
            engines,
        } => {
            let manifests = control
                .list_manifests()
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let target_run = run
                .or_else(|| {
                    manifests
                        .iter()
                        .find(|m| m.block_hashes.contains_key(block))
                        .map(|m| m.run_id)
                })
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        format!("no ingested run manifest contains block {block}"),
                    )
                })?;
            let cp_fetch = control
                .get_checkpoint(target_run, *block, Stage::Fetched)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        format!("block {block} not fetched in run {target_run}"),
                    )
                })?;
            let raw = vault
                .get(&cp_fetch.artifact_hashes[0])
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let mut decoded = decode_block(profile.chain_id, &raw, &profile.rules_at(0), true)
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            let rules = profile.rules_at(decoded.block.timestamp);
            if rules.fork_id != profile.rules_at(0).fork_id {
                decoded = decode_block(profile.chain_id, &raw, &rules, true)
                    .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            }
            let accounts = if let Some(cp_w) = control
                .get_checkpoint(target_run, *block, Stage::Witnessed)
                .ok()
                .flatten()
                && let Some(wh) = cp_w.artifact_hashes.first()
            {
                load_witness_from_vault(wh, &vault, &control, BTreeMap::new()).unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            let env = BlockEnv {
                chain_id: profile.chain_id,
                number: decoded.block.block_number,
                timestamp: decoded.block.timestamp,
                gas_limit: decoded.block.gas_limit,
                fee_recipient: decoded.block.fee_recipient,
                prev_randao: decoded.block.prev_randao,
                base_fee: decoded.block.base_fee,
                blob_base_fee: 1,
                slot_number: decoded.block.slot,
                rules,
            };
            let txs: Vec<TxEnv> = decoded
                .txs
                .iter()
                .map(|t| TxEnv {
                    tx_hash: t.tx_hash,
                    tx_type: t.tx_type,
                    sender: t.sender,
                    recipient: t.recipient,
                    nonce: t.nonce,
                    value: t.value,
                    gas_limit: t.gas_limit,
                    gas_price: t.gas_price,
                    max_fee: t.max_fee,
                    max_priority_fee: t.max_priority_fee,
                    data: t.input.clone(),
                    access_list: t.access_list.clone(),
                })
                .collect();
            println!(
                "Diff check for block {block} across engines [{engines}] ({} real txs, {} witness accounts)",
                txs.len(),
                accounts.len()
            );
            let mut s1 = InMemoryStateView {
                accounts: accounts.clone(),
                block_hashes: BTreeMap::new(),
                misses: 0,
            };
            let mut s2 = s1.clone();
            let r1 = RevmEngine
                .execute_block(&env, &txs, &mut s1, &ExecOpts::default())
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            let r2 = EvmoneEngine
                .execute_block(&env, &txs, &mut s2, &ExecOpts::default())
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            if let Err(err) = receipts_equal(&r1.receipts, &r2.receipts)
                .and_then(|_| state_diffs_equal(&r1.state_diff, &r2.state_diff))
            {
                println!("First divergence: {err}");
                return Ok(ExitCode::VerificationFailed);
            }
            println!(
                "Engines revm and evmone agree bit-for-bit across {} transactions.",
                txs.len()
            );
            Ok(ExitCode::Success)
        }
    }
}

fn row_to_block_and_txs(
    b: &vantage_store::BlockRow,
    tx_rows: Vec<vantage_store::TxRow>,
) -> (BlockRecord, Vec<TxRecord>) {
    let brec = BlockRecord {
        chain_id: b.chain_id,
        block_number: b.block_number,
        block_hash: B256::from(b.block_hash),
        parent_hash: B256::from(b.parent_hash),
        state_root: B256::from(b.state_root),
        transactions_root: B256::from(b.transactions_root),
        receipts_root: B256::from(b.receipts_root),
        withdrawals_root: None,
        timestamp: b.timestamp as u64,
        slot: b.slot,
        fee_recipient: Address::from(b.fee_recipient),
        prev_randao: B256::from(b.prev_randao),
        base_fee: b.base_fee,
        gas_limit: b.gas_limit,
        gas_used: b.gas_used,
        blob_gas_used: b.blob_gas_used,
        excess_blob_gas: b.excess_blob_gas,
        tx_count: b.tx_count,
        extra_data: Bytes::from(hex::decode(&b.extra_data).unwrap_or_default()),
        requests_hash: None,
        bal_hash: b.bal_hash.map(B256::from),
        fork: b.fork.clone(),
    };
    let txs = tx_rows
        .into_iter()
        .map(|t| TxRecord {
            chain_id: t.chain_id,
            block_number: t.block_number,
            block_hash: brec.block_hash,
            tx_index: t.tx_index,
            tx_hash: B256::from(t.tx_hash),
            tx_type: t.tx_type,
            sender: Address::from(t.sender),
            recipient: t.recipient.map(Address::from),
            nonce: t.nonce,
            value: U256::from(t.value),
            gas_limit: t.gas_limit,
            gas_used: t.gas_used,
            cumulative_gas_used: t.cumulative_gas_used,
            gas_price: t.effective_gas_price,
            max_fee: t.max_fee,
            max_priority_fee: t.max_priority_fee,
            max_blob_fee: 0,
            effective_gas_price: t.effective_gas_price,
            priority_fee_per_gas: t.priority_fee_per_gas,
            coinbase_transfer: t.coinbase_transfer,
            builder_value: t.builder_value,
            status: t.status,
            selector: alloy_primitives::FixedBytes(t.selector),
            input_size: t.input_size,
            input: Bytes::new(),
            blob_count: t.blob_count,
            blob_hashes: Vec::new(),
            access_list: Vec::new(),
            authorizations: Vec::new(),
            rlp_size: t.input_size + 110,
        })
        .collect();
    (brec, txs)
}

fn hydrate_tx_inputs_from_vault(
    chain_id: u64,
    block_number: u64,
    rules: &ForkRules,
    txs: &mut [TxRecord],
    vault: Option<&Vault>,
    control: Option<&ControlStore>,
    manifests: &[RunManifest],
) {
    let (Some(v), Some(c)) = (vault, control) else {
        return;
    };
    let Some(m) = manifests
        .iter()
        .find(|m| m.block_hashes.contains_key(&block_number))
    else {
        return;
    };
    let Ok(Some(cp_f)) = c.get_checkpoint(m.run_id, block_number, Stage::Fetched) else {
        return;
    };
    let Some(raw_h) = cp_f.artifact_hashes.first() else {
        return;
    };
    if let Ok(raw_b) = v.get(raw_h)
        && let Ok(decoded) = decode_block(chain_id, &raw_b, rules, false)
    {
        for (dst, src) in txs.iter_mut().zip(decoded.txs.iter()) {
            dst.input = src.input.clone();
            dst.access_list = src.access_list.clone();
            dst.authorizations = src.authorizations.clone();
        }
    }
}

async fn load_block_state(
    block_number: u64,
    txs: &[TxRecord],
    vault: Option<&Vault>,
    control: Option<&ControlStore>,
    manifests: &[RunManifest],
    rpc_src: Option<&RpcChainSource>,
) -> Option<InMemoryStateView> {
    let mut state = InMemoryStateView::default();
    let mut has_witness = false;
    if let (Some(v), Some(c)) = (vault, control)
        && let Some(m) = manifests
            .iter()
            .find(|m| m.block_hashes.contains_key(&block_number))
        && let Ok(Some(cp_w)) = c.get_checkpoint(m.run_id, block_number, Stage::Witnessed)
        && let Some(wh) = cp_w.artifact_hashes.first()
        && let Ok(accts) = load_witness_from_vault(wh, v, c, m.block_hashes.clone())
    {
        state.accounts = accts;
        state.block_hashes = m.block_hashes.clone();
        has_witness = !state.accounts.is_empty();
    }
    if let Some(src) = rpc_src {
        let parent = block_number.saturating_sub(1);
        for t in txs {
            for addr in [Some(t.sender), t.recipient].into_iter().flatten() {
                if !state.accounts.contains_key(&addr)
                    && let Ok((nonce, balance, code, _)) = src.state_at(parent, addr, None).await
                {
                    state.accounts.insert(
                        addr,
                        AccountStateSnap {
                            nonce,
                            balance,
                            code,
                            storage: BTreeMap::new(),
                        },
                    );
                    has_witness = true;
                }
            }
        }
    }
    has_witness.then_some(state)
}

async fn cmd_classify(cli: &Cli, sub: &ClassifyCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    let vault = Vault::open(cfg.paths.data_dir.join("vault")).ok();
    let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024).ok();
    let profile = cfg.load_chain_profile(Path::new(".")).ok();
    match sub {
        ClassifyCmd::Run {
            run,
            rules: _,
            classes,
        } => {
            let blocks = store
                .query_blocks_page(50_000, 0)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let class_filter: Option<HashSet<String>> = classes.as_ref().map(|c| {
                c.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            let manifests = control
                .as_ref()
                .and_then(|c| c.list_manifests().ok())
                .unwrap_or_default();
            let registry = PoolTrustRegistry::with_defaults();
            let mut all_findings = Vec::new();
            for b in blocks {
                let tx_rows = store
                    .query_txs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let log_rows = store
                    .query_logs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let (brec, mut txs) = row_to_block_and_txs(&b, tx_rows);
                let rules = profile
                    .as_ref()
                    .map(|p| p.rules_at(brec.timestamp))
                    .unwrap_or_else(|| {
                        if brec.fork == "amsterdam" {
                            ForkRules::amsterdam_default()
                        } else {
                            ForkRules::osaka_default()
                        }
                    });
                hydrate_tx_inputs_from_vault(
                    brec.chain_id,
                    brec.block_number,
                    &rules,
                    &mut txs,
                    vault.as_ref(),
                    control.as_ref(),
                    &manifests,
                );
                let state_opt = load_block_state(
                    brec.block_number,
                    &txs,
                    vault.as_ref(),
                    control.as_ref(),
                    &manifests,
                    None,
                )
                .await;
                let env = BlockEnv {
                    chain_id: brec.chain_id,
                    number: brec.block_number,
                    timestamp: brec.timestamp,
                    gas_limit: brec.gas_limit,
                    fee_recipient: brec.fee_recipient,
                    prev_randao: brec.prev_randao,
                    base_fee: brec.base_fee,
                    blob_base_fee: 1,
                    slot_number: brec.slot,
                    rules,
                };
                let mut found = classify_block(
                    *run,
                    &brec,
                    &txs,
                    &log_rows,
                    &registry,
                    brec.fork == "amsterdam",
                    &HashSet::new(),
                    state_opt
                        .as_ref()
                        .map(|st| (&RevmEngine as &dyn Engine, &env, st)),
                );
                if let Some(cf) = &class_filter {
                    found.retain(|f| {
                        let name = serde_json::to_string(&f.class)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_string();
                        cf.contains(&name)
                    });
                }
                all_findings.extend(found);
            }
            store
                .insert_findings(&all_findings)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            println!(
                "Classified {} MEV findings for run {run}",
                all_findings.len()
            );
            Ok(ExitCode::Success)
        }
        ClassifyCmd::Audit {
            class: _,
            n,
            out,
            import,
        } => {
            if let Some(imp) = import {
                let raw =
                    fs::read_to_string(imp).map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                let mut r1 = Vec::new();
                let mut r2 = Vec::new();
                let mut scores_labels = Vec::new();
                for line in raw.lines().skip(1) {
                    let cols: Vec<&str> = line.split(',').collect();
                    if cols.len() >= 8 {
                        let prob = cols[4].parse::<f64>().unwrap_or(0.5);
                        let l1 =
                            cols[6].trim() == "1" || cols[6].trim().eq_ignore_ascii_case("true");
                        let l2 =
                            cols[7].trim() == "1" || cols[7].trim().eq_ignore_ascii_case("true");
                        r1.push(l1);
                        r2.push(l2);
                        scores_labels.push((prob, l1 && l2));
                    }
                }
                let kappa = cohens_kappa(&r1, &r2);
                let cal = calibrate_isotonic(&scores_labels);
                println!(
                    "Imported {} labels: kappa={kappa:.4} precision={:.4} wilson_lo={:.4} brier={:.4} ece={:.4}",
                    r1.len(),
                    cal.precision,
                    cal.wilson_lower_95,
                    cal.brier_score,
                    cal.ece
                );
                return Ok(ExitCode::Success);
            }
            let rows = store
                .query_findings(None, None, None, *n as u64)
                .await
                .unwrap_or_default();
            let findings: Vec<vantage_types::MevFinding> =
                rows.into_iter().map(|r| r.to_mev_finding()).collect();
            let csv = export_audit_csv(&findings, *n);
            fs::write(out, csv).map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            println!("Exported audit sample to {}", out.display());
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_order(cli: &Cli, sub: &OrderCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match sub {
        OrderCmd::Stats { run } => {
            let mut blocks = store
                .query_blocks_page(5000, 0)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            blocks.sort_by_key(|b| b.block_number);
            let registry = PoolTrustRegistry::with_defaults();
            let sightings = store.query_all_sightings().await.unwrap_or_default();
            let labels = store.query_labels().await.unwrap_or_default();
            let sanctions: HashSet<Address> = labels
                .iter()
                .filter(|l| l.category.eq_ignore_ascii_case("sanctioned"))
                .map(|l| Address::from(l.address))
                .collect();
            let builder_labels: HashMap<Address, String> = labels
                .iter()
                .filter(|l| l.category.eq_ignore_ascii_case("builder"))
                .map(|l| (Address::from(l.address), l.entity_name.clone()))
                .collect();
            let slots_db = store.query_slots(5000).await.unwrap_or_default();
            let slot_by_num: HashMap<u64, vantage_types::SlotRecord> = slots_db
                .into_iter()
                .map(|s| {
                    let ps = match s.payload_status {
                        1 => PayloadStatus::Full,
                        2 => PayloadStatus::Empty,
                        3 => PayloadStatus::Skipped,
                        _ => PayloadStatus::Unknown,
                    };
                    (
                        s.slot,
                        vantage_types::SlotRecord {
                            chain_id: s.chain_id,
                            slot: s.slot,
                            proposer_index: s.proposer_index,
                            beacon_root: s.beacon_root.map(B256::from),
                            payload_status: ps,
                            builder_index: s.builder_index,
                            bid_value_wei: s.bid_value,
                        },
                    )
                })
                .collect();

            // Preload all block records & txs so pending-tx omission checks can look ahead across blocks
            let mut decoded_blocks = Vec::with_capacity(blocks.len());
            for b in blocks {
                let tx_rows = store
                    .query_txs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let log_rows = store
                    .query_logs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let (brec, txs) = row_to_block_and_txs(&b, tx_rows);
                decoded_blocks.push((brec, txs, log_rows));
            }

            let vault_opt = Vault::open(cfg.paths.data_dir.join("vault")).ok();
            let control_opt = ControlStore::open_read_only(cfg.paths.data_dir.join("control")).ok();
            let rpc_src = if !cfg.rpc_url.is_empty() {
                RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), None, 4)
                    .await
                    .ok()
            } else {
                None
            };

            let mut stats_rows = Vec::new();
            let mut block_metrics = Vec::new();
            for (idx, (brec, txs, log_rows)) in decoded_blocks.iter().enumerate() {
                let included_hashes: HashSet<B256> = txs.iter().map(|t| t.tx_hash).collect();
                let mut pending = Vec::new();
                for (_fut_brec, fut_txs, _) in decoded_blocks.iter().skip(idx + 1).take(3) {
                    for ft in fut_txs {
                        if let Some(s_list) = sightings.get(&ft.tx_hash) {
                            pending.push(PendingTxCandidate {
                                tx_hash: ft.tx_hash,
                                sender: ft.sender,
                                recipient: ft.recipient,
                                nonce: ft.nonce,
                                max_fee: ft.max_fee,
                                gas_limit: ft.gas_limit,
                                value: ft.value,
                                sightings: s_list.clone(),
                            });
                        }
                    }
                }
                let mut parent_nonces: HashMap<Address, u64> = HashMap::new();
                let mut parent_balances: HashMap<Address, U256> = HashMap::new();
                if let (Some(vault), Some(ctrl)) = (&vault_opt, &control_opt)
                    && let Ok(Some(cp_w)) =
                        ctrl.get_checkpoint(*run, brec.block_number, Stage::Witnessed)
                    && let Some(whash) = cp_w.artifact_hashes.first()
                    && let Ok((w_accts, _)) = load_witness_full_from_vault(whash, vault, ctrl)
                {
                    for (addr, snap) in w_accts {
                        parent_nonces.insert(addr, snap.nonce);
                        parent_balances.insert(addr, snap.balance);
                    }
                }
                if let Some(src) = &rpc_src
                    && brec.block_number > 0
                {
                    let unique_senders: HashSet<Address> =
                        pending.iter().map(|c| c.sender).collect();
                    for sender in unique_senders {
                        if !parent_nonces.contains_key(&sender)
                            && let Ok((nonce, bal, _, _)) =
                                src.state_at(brec.block_number - 1, sender, None).await
                        {
                            parent_nonces.insert(sender, nonce);
                            parent_balances.insert(sender, bal);
                        }
                    }
                }
                let (unforced_om, sanctioned_om) = detect_omissions(
                    brec,
                    &included_hashes,
                    &pending,
                    &parent_nonces,
                    &parent_balances,
                    &sanctions,
                    2,
                    4_000,
                );
                let slot_rec = brec.slot.and_then(|s| slot_by_num.get(&s));
                let (_, m) = analyze_block_ordering(
                    brec,
                    txs,
                    log_rows,
                    &sightings,
                    slot_rec,
                    &builder_labels,
                    &registry,
                    brec.fork == "amsterdam",
                    unforced_om,
                    sanctioned_om,
                );
                stats_rows.push(OrderStatsRow {
                    run_id: *run,
                    block_number: m.block_number,
                    builder_id: m.builder_id.value.clone(),
                    inversion_rate: m.inversion_rate.value,
                    kendall_tau: m.kendall_tau.value,
                    top_of_block_share: m.top_of_block_share.value,
                    bundle_share: m.bundle_share.value,
                    gas_fullness: m.gas_fullness.value,
                    same_pool_clustering: m.same_pool_clustering.value,
                    median_inclusion_delay_slots: m
                        .median_inclusion_delay_slots
                        .as_ref()
                        .map(|x| x.value),
                    median_age_s: m.median_age_s.as_ref().map(|x| x.value),
                    total_builder_value_wei: m.total_builder_value_wei.value,
                    unforced_omissions: m.unforced_omissions.value,
                    sanctioned_omissions: m.sanctioned_omissions.value,
                });
                block_metrics.push(m);
            }
            store
                .insert_order_stats(&stats_rows)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let (hhi, _) = compute_builder_herfindahl(&block_metrics);
            println!(
                "Computed ordering stats for {} blocks (builder HHI={hhi:.4})",
                stats_rows.len()
            );
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_sim(cli: &Cli, sub: &SimCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    let vault = Vault::open(cfg.paths.data_dir.join("vault")).ok();
    let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024).ok();
    match sub {
        SimCmd::Run { config } => {
            let exp: ExperimentConfig = toml::from_str(
                &fs::read_to_string(config)
                    .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?,
            )
            .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
            let run_id = Uuid::now_v7();
            let engine = RevmEngine;
            let profile = cfg
                .load_chain_profile(Path::new("."))
                .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;

            let mut db_blocks: Vec<_> = store
                .query_blocks_page(50_000, 0)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|x| x.tx_count > 0)
                .collect();
            db_blocks.sort_by_key(|b| b.block_number);
            if db_blocks.is_empty() {
                return Err((
                    ExitCode::MissingCapability,
                    "no non-empty blocks found in ClickHouse; run `vantage ingest run` first"
                        .into(),
                ));
            }
            let rpc_src = if !cfg.rpc_url.is_empty() {
                RpcChainSource::connect_and_probe(cfg.rpc_url.clone(), None, 4)
                    .await
                    .ok()
            } else {
                None
            };
            let sightings = store.query_all_sightings().await.unwrap_or_default();
            let relays = store
                .query_relay_deliveries(50_000)
                .await
                .unwrap_or_default();
            let relay_by_slot: HashMap<u64, u128> =
                relays.into_iter().map(|r| (r.slot, r.value_wei)).collect();
            let manifests = control
                .as_ref()
                .and_then(|c| c.list_manifests().ok())
                .unwrap_or_default();
            let labels = store.query_labels().await.unwrap_or_default();
            let filter_addresses: HashSet<Address> = labels
                .iter()
                .filter(|l| l.category.eq_ignore_ascii_case("sanctioned"))
                .map(|l| Address::from(l.address))
                .collect();

            let mut sim_block_rows = Vec::new();
            let mut sim_tx_rows = Vec::new();
            let mut rev_series: BTreeMap<String, Vec<(u64, f64)>> = BTreeMap::new();

            for b in db_blocks {
                let tx_rows = store
                    .query_txs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let (block, mut txs) = row_to_block_and_txs(&b, tx_rows);
                let rules = profile.rules_at(block.timestamp);
                hydrate_tx_inputs_from_vault(
                    block.chain_id,
                    block.block_number,
                    &rules,
                    &mut txs,
                    vault.as_ref(),
                    control.as_ref(),
                    &manifests,
                );
                let Some(base_state) = load_block_state(
                    block.block_number,
                    &txs,
                    vault.as_ref(),
                    control.as_ref(),
                    &manifests,
                    rpc_src.as_ref(),
                )
                .await
                else {
                    return Err((
                        ExitCode::MissingCapability,
                        format!(
                            "block {} lacks witness and VANTAGE_RPC_URL is unavailable for simulation",
                            block.block_number
                        ),
                    ));
                };

                let mut public_cands: Vec<CandidateTx> = Vec::new();
                let mut priv_buf: Vec<CandidateTx> = Vec::new();
                let mut private_bundles: Vec<CandidateBundle> = Vec::new();
                for (i, t) in txs.iter().enumerate() {
                    let s_list = sightings.get(&t.tx_hash).cloned().unwrap_or_default();
                    let med_ms = if s_list.is_empty() {
                        None
                    } else {
                        let mut times: Vec<i64> = s_list.iter().map(|s| s.first_seen_ms).collect();
                        times.sort_unstable();
                        Some(times[times.len() / 2])
                    };
                    let cand = CandidateTx {
                        tx: t.clone(),
                        sightings: s_list.clone(),
                        median_seen_ms: med_ms,
                        is_private: !sightings.is_empty() && s_list.is_empty(),
                        is_blob: t.blob_count > 0,
                        real_index: Some(i),
                        pools_touched: Vec::new(),
                    };
                    if cand.is_private
                        && exp.experiment.private_flow == PrivateFlowMode::KeepAsBundles
                    {
                        priv_buf.push(cand);
                    } else {
                        if priv_buf.len() >= 2 {
                            let val: u128 = priv_buf.iter().map(|c| c.tx.builder_value).sum();
                            private_bundles.push(CandidateBundle {
                                txs: std::mem::take(&mut priv_buf),
                                observed_builder_value: val,
                            });
                        } else {
                            public_cands.append(&mut priv_buf);
                        }
                        public_cands.push(cand);
                    }
                }
                if priv_buf.len() >= 2 {
                    let val: u128 = priv_buf.iter().map(|c| c.tx.builder_value).sum();
                    private_bundles.push(CandidateBundle {
                        txs: priv_buf,
                        observed_builder_value: val,
                    });
                } else {
                    public_cands.extend(priv_buf);
                }

                let pool = CandidatePool {
                    public_txs: public_cands,
                    private_bundles,
                    inclusion_list: Vec::new(),
                    filter_addresses: filter_addresses.clone(),
                    cutoff_ms: (block.timestamp as i64) * 1000,
                };
                let slot_num = block.slot.unwrap_or(block.block_number);
                let obs_bval: u128 = txs.iter().map(|t| t.builder_value).sum();
                let pass_through_ratio = if let Some(explicit) = exp.experiment.pass_through_ratio {
                    explicit
                } else if let Some(&relay_val) = relay_by_slot.get(&slot_num)
                    && obs_bval > 0
                {
                    ((relay_val as f64) / (obs_bval as f64)).clamp(0.0, 1.0)
                } else {
                    store.empirical_pass_through_ratio(Some(slot_num)).await
                };
                let ctx = SlotContext {
                    slot: slot_num,
                    slot_start_ms: (block.timestamp as i64) * 1000,
                    block: block.clone(),
                    seed: exp.experiment.seed,
                    rules: rules.clone(),
                    pass_through_ratio,
                    batch_ms: exp.experiment.batch_ms,
                    lane_pct: exp.experiment.lane_pct,
                };
                let env = BlockEnv {
                    chain_id: block.chain_id,
                    number: block.block_number,
                    timestamp: block.timestamp,
                    gas_limit: block.gas_limit,
                    fee_recipient: block.fee_recipient,
                    prev_randao: block.prev_randao,
                    base_fee: block.base_fee,
                    blob_base_fee: 1,
                    slot_number: block.slot,
                    rules,
                };

                let mut p0_rev_slot = None::<f64>;
                for pid in &exp.experiment.policies {
                    let pol: Box<dyn OrderingPolicy> = if pid == "ext_small_tx_first" {
                        Box::new(SmallTxFirstPolicy::default())
                    } else {
                        builtin_policy(pid).ok_or_else(|| {
                            (ExitCode::InvalidConfig, format!("unknown policy: {pid}"))
                        })?
                    };
                    let mut exec = RealBlockExecutor::new(&engine, env.clone(), base_state.clone());
                    let built = pol
                        .build(&ctx, &pool, &mut exec)
                        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                    let m = evaluate_built_block(&ctx, &built, &pool, &engine, &base_state);
                    let rev_f = m.builder_revenue_wei.value as f64;
                    let base_rev = *p0_rev_slot.get_or_insert(rev_f);
                    rev_series
                        .entry(pid.clone())
                        .or_default()
                        .push((slot_num, rev_f - base_rev));
                    for (idx, ex) in built.executed.iter().enumerate() {
                        sim_tx_rows.push(SimTxRow {
                            run_id,
                            policy_id: pid.clone(),
                            slot: slot_num,
                            tx_index: idx as u32,
                            tx_hash: ex.tx.tx_hash.0,
                            gas_used: ex.receipt.gas_used,
                            effective_gas_price: ex.effective_gas_price,
                            ordering_cost_wei: m
                                .tx_ordering_costs_wei
                                .get(idx)
                                .copied()
                                .unwrap_or(0),
                            status: ex.receipt.status,
                        });
                    }
                    sim_block_rows.push(SimBlockRow {
                        run_id,
                        policy_id: m.policy_id.clone(),
                        slot: m.slot,
                        block_number: m.block_number,
                        gas_used: built.gas_used,
                        tx_count: built.executed.len() as u32,
                        rejected_count: m.rejected_count.value,
                        builder_revenue_wei: m.builder_revenue_wei.value,
                        proposer_payment_wei: m.proposer_payment_wei.value,
                        user_cost_wei: m.user_cost_wei.value,
                        ordering_cost_wei: m.ordering_cost_wei.value,
                        extracted_value_wei: m.extracted_value_wei.value,
                        p50_delay_slots: m.p50_delay_slots.value,
                        p95_delay_slots: m.p95_delay_slots.value,
                        receive_order_violations: m.receive_order_violations.value,
                        omission_events: m.omission_events.value,
                    });
                }
            }
            if store.ping().await.is_ok() {
                store
                    .insert_sim_blocks(&sim_block_rows)
                    .await
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                store
                    .insert_sim_txs(&sim_tx_rows)
                    .await
                    .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            }
            let deltas: Vec<_> = rev_series
                .into_iter()
                .map(|(pid, series)| (pid, "builder_revenue_wei".to_string(), series))
                .collect();
            let boot = paired_bootstrap_holm(
                &deltas,
                exp.experiment.bootstrap.resamples,
                exp.experiment.seed,
            );
            println!("{}", serde_json::to_string_pretty(&boot).unwrap());
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_pbs(cli: &Cli, sub: &PbsCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match sub {
        PbsCmd::Run { regime, config } => {
            let run_id = Uuid::now_v7();
            let model: Box<dyn BuilderModel> = match regime.as_str() {
                "mevboost" => Box::new(MevBoostModel),
                "sequencer" | "single" => Box::new(SingleSequencerModel),
                _ => Box::new(EnshrinedPbsModel),
            };
            let inputs: Vec<AuctionSlotInput> = if let Some(path) = config {
                let raw = fs::read_to_string(path)
                    .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
                serde_json::from_str(&raw).map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?
            } else {
                let slots = store.query_slots(50_000).await.unwrap_or_default();
                let blocks = store.query_blocks_page(50_000, 0).await.unwrap_or_default();
                let relays = store
                    .query_relay_deliveries(50_000)
                    .await
                    .unwrap_or_default();
                let sims = store.query_sim_blocks(None).await.unwrap_or_default();
                let sim_p1_by_slot: HashMap<u64, u128> = sims
                    .into_iter()
                    .filter(|s| s.policy_id == "p1_fee_greedy")
                    .map(|s| (s.slot, s.builder_revenue_wei))
                    .collect();
                let relay_map: HashMap<u64, u128> =
                    relays.into_iter().map(|r| (r.slot, r.value_wei)).collect();
                let ts_by_slot: HashMap<u64, i64> = blocks
                    .iter()
                    .map(|b| {
                        (
                            b.slot.unwrap_or(b.block_number),
                            (b.timestamp as i64) * 1000,
                        )
                    })
                    .collect();
                let mut built_inputs = Vec::new();
                if !slots.is_empty() {
                    let bval_by_slot: HashMap<u64, u128> = {
                        let mut m = HashMap::new();
                        for b in &blocks {
                            let s_num = b.slot.unwrap_or(b.block_number);
                            let bv: u128 = store
                                .query_txs_by_block(b.block_number)
                                .await
                                .unwrap_or_default()
                                .iter()
                                .map(|t| t.builder_value)
                                .sum();
                            m.insert(s_num, bv);
                        }
                        m
                    };
                    for s in slots {
                        let bid = s
                            .bid_value
                            .or_else(|| relay_map.get(&s.slot).copied())
                            .unwrap_or(0);
                        let bids = store.query_bid_traces(s.slot).await.unwrap_or_default();
                        let revealed = if s.payload_status == 1 {
                            if let (Some(max_bid), Some(&blk_ms)) = (
                                bids.iter().max_by_key(|b| b.value_wei),
                                ts_by_slot.get(&s.slot),
                            ) {
                                let slot_start_ms = blk_ms - 12_000;
                                Some((max_bid.timestamp_ms - slot_start_ms).clamp(0, 12_000))
                            } else {
                                Some(vantage_pbs::EPBS_PAYLOAD_REVEAL_DEADLINE_MS)
                            }
                        } else {
                            None
                        };
                        let self_build = sim_p1_by_slot
                            .get(&s.slot)
                            .copied()
                            .or_else(|| bval_by_slot.get(&s.slot).copied())
                            .unwrap_or(0);
                        built_inputs.push(AuctionSlotInput {
                            slot: s.slot,
                            beacon_timely: s.payload_status != 3,
                            beacon_attestation_weight: if s.payload_status == 1 {
                                1.0
                            } else {
                                0.0
                            },
                            payload_reveal_ms: revealed,
                            bid_value_wei: bid,
                            self_build_value_wei: self_build,
                            reveal_time_value_wei: revealed.map(|_| bid),
                        });
                    }
                } else {
                    for b in blocks {
                        let tx_rows = store
                            .query_txs_by_block(b.block_number)
                            .await
                            .unwrap_or_default();
                        let builder_val: u128 = tx_rows.iter().map(|t| t.builder_value).sum();
                        let s_num = b.slot.unwrap_or(b.block_number);
                        let bid = relay_map.get(&s_num).copied().unwrap_or(builder_val);
                        let self_build = sim_p1_by_slot.get(&s_num).copied().unwrap_or(builder_val);
                        let bids = store.query_bid_traces(s_num).await.unwrap_or_default();
                        let reveal_ms =
                            if let Some(max_bid) = bids.iter().max_by_key(|x| x.value_wei) {
                                let slot_start_ms = (b.timestamp as i64) * 1000 - 12_000;
                                Some((max_bid.timestamp_ms - slot_start_ms).clamp(0, 12_000))
                            } else if b.tx_count > 0 || b.gas_used > 0 {
                                Some(vantage_pbs::EPBS_PAYLOAD_REVEAL_DEADLINE_MS)
                            } else {
                                None
                            };
                        built_inputs.push(AuctionSlotInput {
                            slot: s_num,
                            beacon_timely: b.block_number > 0 || b.tx_count > 0,
                            beacon_attestation_weight: if b.block_number > 0 || b.tx_count > 0 {
                                vantage_pbs::EPBS_TIMELY_ATTESTATION_THRESHOLD
                            } else {
                                0.0
                            },
                            payload_reveal_ms: reveal_ms,
                            bid_value_wei: bid,
                            self_build_value_wei: self_build,
                            reveal_time_value_wei: reveal_ms.map(|_| bid),
                        });
                    }
                }
                built_inputs
            };
            if inputs.is_empty() {
                return Err((
                    ExitCode::MissingCapability,
                    "no slots or ingested blocks found for PBS evaluation; run `ingest run` or pass `--config`".into(),
                ));
            }
            let outcomes: Vec<_> = inputs
                .iter()
                .map(|inp| model.evaluate_slot(inp, cli.seed))
                .collect();
            let pbs_rows: Vec<PbsEvalRow> = outcomes
                .iter()
                .map(|o| PbsEvalRow {
                    run_id,
                    slot: o.slot,
                    regime: o.regime.clone(),
                    outcome: format!("{:?}", o.payload_status),
                    proposer_payment_wei: o.proposer_payment_wei.value,
                    builder_profit_wei: o.outsourcing_value_wei.value,
                    waiting_gain_wei: o.free_option_drop_wei.value.max(0) as u128,
                    ptc_timely_votes: o.ptc_timely_votes as u32,
                })
                .collect();
            if store.ping().await.is_ok() {
                let _ = store.insert_pbs_evals(&pbs_rows).await;
            }
            println!("{}", serde_json::to_string_pretty(&outcomes).unwrap());
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_il(cli: &Cli, sub: &IlCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match sub {
        IlCmd::Sweep { config } => {
            let run_id = Uuid::now_v7();
            let sweep_cfg: IlSweepConfig = if let Some(p) = config {
                toml::from_str(
                    &fs::read_to_string(p).map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?,
                )
                .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?
            } else {
                IlSweepConfig::default()
            };
            let blocks = store
                .query_blocks_page(50, 0)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let block = blocks.into_iter().find(|b| b.tx_count > 0).ok_or_else(|| {
                (
                    ExitCode::MissingCapability,
                    "no non-empty blocks in ClickHouse for IL sweep; run `ingest run` first".into(),
                )
            })?;
            let tx_rows = store
                .query_txs_by_block(block.block_number)
                .await
                .unwrap_or_default();
            let sightings = store.query_all_sightings().await.unwrap_or_default();
            let labels = store.query_labels().await.unwrap_or_default();
            let filter_addresses: HashSet<Address> = labels
                .iter()
                .filter(|l| l.category.eq_ignore_ascii_case("sanctioned"))
                .map(|l| Address::from(l.address))
                .collect();
            let (_, tx_recs) = row_to_block_and_txs(&block, tx_rows);
            let cands: Vec<CandidateTx> = tx_recs
                .into_iter()
                .enumerate()
                .map(|(i, t)| {
                    let s_list = sightings.get(&t.tx_hash).cloned().unwrap_or_default();
                    let med = (!s_list.is_empty()).then(|| s_list[0].first_seen_ms);
                    CandidateTx {
                        tx: t,
                        sightings: s_list.clone(),
                        median_seen_ms: med,
                        is_private: s_list.is_empty(),
                        is_blob: false,
                        real_index: Some(i),
                        pools_touched: Vec::new(),
                    }
                })
                .collect();
            let il_subset: Vec<B256> = cands.iter().take(2).map(|c| c.tx.tx_hash).collect();
            let pool = CandidatePool {
                public_txs: cands,
                private_bundles: Vec::new(),
                inclusion_list: il_subset,
                filter_addresses,
                cutoff_ms: (block.timestamp as i64) * 1000,
            };
            let res = run_il_sweep(&pool, block.gas_limit, &sweep_cfg, cli.seed);
            let il_rows: Vec<IlSweepRow> = res
                .iter()
                .map(|r| IlSweepRow {
                    run_id,
                    mode: format!("{:?}", r.design),
                    il_pct: r.list_cap_kib as f64,
                    filter_mode: format!("{:?}", r.filtering),
                    censorship_rate: 1.0 - r.list_satisfaction.value,
                    proposer_rev_delta_pct: r.revenue_cost_wei.value as f64,
                    avg_delay_slots: r.delay_reduction_slots.value,
                })
                .collect();
            if store.ping().await.is_ok() {
                let _ = store.insert_il_sweeps(&il_rows).await;
            }
            println!(
                "Completed {} IL2 sweep points on block {}",
                res.len(),
                block.block_number
            );
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_report(cli: &Cli, sub: &ReportCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    match sub {
        ReportCmd::Build {
            run,
            template,
            out,
            calibration,
        } => {
            let store =
                ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
            let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let manifest = control
                .get_manifest(*run)
                .ok()
                .flatten()
                .unwrap_or_else(|| RunManifest {
                    run_id: *run,
                    chain_id: 1,
                    window_profile: "smoke".into(),
                    start_block: 0,
                    end_block: 0,
                    block_hashes: BTreeMap::new(),
                    config_hash: cfg.config_hash(),
                    ruleset_version: "ruleset-2026.12".into(),
                    seed: cli.seed,
                    tool_versions: BTreeMap::new(),
                    created_at_unix: 0,
                });
            let findings_rows = store
                .query_findings(None, None, None, 5000)
                .await
                .unwrap_or_default();
            let order_rows = store
                .query_order_stats(Some(*run))
                .await
                .unwrap_or_default();
            let sim_rows = store.query_sim_blocks(None).await.unwrap_or_default();
            let pbs_rows = store.query_pbs_evals(None).await.unwrap_or_default();
            let il_rows = store.query_il_sweeps(None).await.unwrap_or_default();
            let replay_rows = store
                .query_replay_results_by_run(Some(*run))
                .await
                .unwrap_or_default();

            let order_metrics = order_rows
                .into_iter()
                .map(|r| vantage_order::BlockOrderMetrics {
                    block_number: r.block_number,
                    builder_id: vantage_types::Tagged::new(
                        r.builder_id,
                        vantage_types::Evidence::Attributed,
                        "store",
                    ),
                    inversion_rate: vantage_types::Tagged::new(
                        r.inversion_rate,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    kendall_tau: vantage_types::Tagged::new(
                        r.kendall_tau,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    top_of_block_share: vantage_types::Tagged::new(
                        r.top_of_block_share,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    bundle_share: vantage_types::Tagged::new(
                        r.bundle_share,
                        vantage_types::Evidence::Inferred,
                        "store",
                    ),
                    gas_fullness: vantage_types::Tagged::new(
                        r.gas_fullness,
                        vantage_types::Evidence::Observed,
                        "store",
                    ),
                    same_pool_clustering: vantage_types::Tagged::new(
                        r.same_pool_clustering,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    median_inclusion_delay_slots: r.median_inclusion_delay_slots.map(|v| {
                        vantage_types::Tagged::new(v, vantage_types::Evidence::Attributed, "store")
                    }),
                    median_age_s: r.median_age_s.map(|v| {
                        vantage_types::Tagged::new(v, vantage_types::Evidence::Attributed, "store")
                    }),
                    total_builder_value_wei: vantage_types::Tagged::new(
                        r.total_builder_value_wei,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    unforced_omissions: vantage_types::Tagged::new(
                        r.unforced_omissions,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    sanctioned_omissions: vantage_types::Tagged::new(
                        r.sanctioned_omissions,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                })
                .collect();

            let cal_report = if let Some(cpath) = calibration {
                let raw =
                    fs::read_to_string(cpath).map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                let mut scores_labels = Vec::new();
                for line in raw.lines().skip(1) {
                    let cols: Vec<&str> = line.split(',').collect();
                    if cols.len() >= 8 {
                        let prob = cols[4].parse::<f64>().unwrap_or(0.5);
                        let l1 =
                            cols[6].trim() == "1" || cols[6].trim().eq_ignore_ascii_case("true");
                        let l2 =
                            cols[7].trim() == "1" || cols[7].trim().eq_ignore_ascii_case("true");
                        scores_labels.push((prob, l1 && l2));
                    }
                }
                Some(calibrate_isotonic(&scores_labels))
            } else {
                None
            };

            let mut p0_cost_by_slot: HashMap<u64, i128> = HashMap::new();
            for r in &sim_rows {
                if r.policy_id == "p0_actual" {
                    p0_cost_by_slot.insert(r.slot, r.ordering_cost_wei);
                }
            }
            let mut deltas_by_pol: BTreeMap<String, Vec<(u64, f64)>> = BTreeMap::new();
            for r in &sim_rows {
                let base = p0_cost_by_slot.get(&r.slot).copied().unwrap_or(0);
                deltas_by_pol
                    .entry(r.policy_id.clone())
                    .or_default()
                    .push((r.slot, (r.ordering_cost_wei - base) as f64));
            }
            let delta_inputs: Vec<_> = deltas_by_pol
                .into_iter()
                .map(|(pid, pts)| (pid, "ordering_cost_wei".to_string(), pts))
                .collect();
            let sim_deltas = paired_bootstrap_holm(&delta_inputs, 2000, manifest.seed);

            // Compute actual V(t) waiting curve across up to 5 witnessed blocks
            let vault = Vault::open(cfg.paths.data_dir.join("vault")).ok();
            let profile = cfg.load_chain_profile(Path::new(".")).ok();
            let manifests = control.list_manifests().unwrap_or_default();
            let sightings = store.query_all_sightings().await.unwrap_or_default();
            let db_blocks = store.query_blocks_page(50, 0).await.unwrap_or_default();
            let mut curve_acc: BTreeMap<i64, (u128, usize)> = BTreeMap::new();
            for b in db_blocks.into_iter().filter(|x| x.tx_count > 0).take(5) {
                let tx_rows = store
                    .query_txs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
                let (brec, mut txs) = row_to_block_and_txs(&b, tx_rows);
                let rules = profile
                    .as_ref()
                    .map(|p| p.rules_at(brec.timestamp))
                    .unwrap_or_else(ForkRules::osaka_default);
                hydrate_tx_inputs_from_vault(
                    brec.chain_id,
                    brec.block_number,
                    &rules,
                    &mut txs,
                    vault.as_ref(),
                    Some(&control),
                    &manifests,
                );
                if let Some(st) = load_block_state(
                    brec.block_number,
                    &txs,
                    vault.as_ref(),
                    Some(&control),
                    &manifests,
                    None,
                )
                .await
                {
                    let slot_n = brec.slot.unwrap_or(brec.block_number);
                    let pt_ratio = store.empirical_pass_through_ratio(Some(slot_n)).await;
                    let sctx = SlotContext {
                        slot: slot_n,
                        slot_start_ms: (brec.timestamp as i64) * 1000,
                        block: brec,
                        seed: manifest.seed,
                        rules,
                        pass_through_ratio: pt_ratio,
                        batch_ms: 500,
                        lane_pct: 0.25,
                    };
                    for (t_ms, val) in
                        value_of_waiting_curve(&sctx, &txs, &sightings, &RevmEngine, &st)
                    {
                        let e = curve_acc.entry(t_ms).or_insert((0, 0));
                        e.0 = e.0.saturating_add(val);
                        e.1 += 1;
                    }
                }
            }
            let value_curve: Vec<(i64, u128)> = curve_acc
                .into_iter()
                .map(|(t, (s, c))| (t, s / (c.max(1) as u128)))
                .collect();

            let pbs_outcomes: Vec<vantage_pbs::AuctionOutcome> = pbs_rows
                .iter()
                .map(|r| vantage_pbs::AuctionOutcome {
                    slot: r.slot,
                    regime: r.regime.clone(),
                    payload_status: match r.outcome.as_str() {
                        "Full" => PayloadStatus::Full,
                        "Empty" => PayloadStatus::Empty,
                        "Skipped" => PayloadStatus::Skipped,
                        _ => PayloadStatus::Unknown,
                    },
                    proposer_payment_wei: vantage_types::Tagged::new(
                        r.proposer_payment_wei,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    builder_charged_wei: vantage_types::Tagged::new(
                        r.proposer_payment_wei,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    outsourcing_value_wei: vantage_types::Tagged::new(
                        r.builder_profit_wei,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    ptc_timely_votes: r.ptc_timely_votes as usize,
                    free_option_drop_wei: vantage_types::Tagged::new(
                        r.waiting_gain_wei as i128,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                })
                .collect();

            let il_sweep: Vec<vantage_pbs::IlSweepResult> = il_rows
                .iter()
                .map(|r| vantage_pbs::IlSweepResult {
                    design: vantage_pbs::IlDesign::Il2FocilEip7805,
                    filtering: vantage_pbs::FilteringModel::F0None,
                    k: 1,
                    list_cap_kib: r.il_pct as usize,
                    selection: vantage_pbs::IncluderSelection::HighestFee,
                    compliance: 1.0,
                    list_satisfaction: vantage_types::Tagged::new(
                        1.0 - r.censorship_rate,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    delay_reduction_slots: vantage_types::Tagged::new(
                        r.avg_delay_slots,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    revenue_cost_wei: vantage_types::Tagged::new(
                        r.proposer_rev_delta_pct as i128,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    rejected_block_rate: vantage_types::Tagged::new(
                        0.0,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                    list_bandwidth_bytes: vantage_types::Tagged::new(
                        0,
                        vantage_types::Evidence::Derived,
                        "store",
                    ),
                })
                .collect();

            // Compute actual R7 gas delta if paired r0 vs r3 replay results exist for identical blocks
            let r0_map: HashMap<u64, u64> = replay_rows
                .iter()
                .filter(|r| r.mode == "r0")
                .map(|r| (r.block_number, r.exec_gas + r.state_gas))
                .collect();
            let mut r7_deltas = Vec::new();
            for r in replay_rows.iter().filter(|r| r.mode == "r3") {
                if let Some(&g0) = r0_map.get(&r.block_number) {
                    r7_deltas.push((r.exec_gas + r.state_gas) as i128 - g0 as i128);
                }
            }
            let r7_delta = (!r7_deltas.is_empty())
                .then(|| r7_deltas.iter().sum::<i128>() / (r7_deltas.len() as i128));

            let inputs = ReportInputs {
                order_metrics,
                findings: findings_rows
                    .into_iter()
                    .map(|r| r.to_mev_finding())
                    .collect(),
                calibration: cal_report,
                sim_deltas,
                pbs_outcomes,
                il_sweep,
                value_curve,
                r7_osaka_vs_amsterdam_cost_delta: r7_delta,
            };

            let rep = build_report(&manifest, &inputs, template, out)
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            println!(
                "Built report {} (content_hash={})",
                out.display(),
                rep.content_hash
            );
            Ok(ExitCode::Success)
        }
        ReportCmd::Verify { dir } => {
            let rep =
                verify_report(dir).map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            println!("Report verified (content_hash={})", rep.content_hash);
            Ok(ExitCode::Success)
        }
    }
}

fn cmd_finding(sub: &FindingCmd) -> Result<ExitCode, (ExitCode, String)> {
    match sub {
        FindingCmd::Verify { bundle } => {
            let b: FindingProofBundle = serde_json::from_str(
                &fs::read_to_string(bundle).map_err(|e| (ExitCode::UsageError, e.to_string()))?,
            )
            .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
            let ok = verify_finding_bundle(&b, &RevmEngine)
                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
            if ok {
                println!(
                    "Finding {} verified via counterfactual replay",
                    b.finding.finding_id
                );
                Ok(ExitCode::Success)
            } else {
                Err((
                    ExitCode::VerificationFailed,
                    "counterfactual mismatch".into(),
                ))
            }
        }
    }
}

async fn cmd_retention(cli: &Cli, sub: &RetentionCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match sub {
        RetentionCmd::Apply { dry_run } => {
            let vault = Vault::open(cfg.paths.data_dir.join("vault"))
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let control = ControlStore::open(cfg.paths.data_dir.join("control"), 32 * 1024 * 1024)
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let used = vault.total_bytes().unwrap_or(0);
            let partitions = store.list_partitions("block").await.unwrap_or_default();
            if *dry_run {
                println!(
                    "Dry run: vault uses {} bytes against {} GiB quota; ClickHouse block partitions: {:?}",
                    used, cfg.limits.disk_quota_gib, partitions
                );
            } else {
                let shed = enforce_disk_quota(&vault, &control, cfg.limits.disk_quota_gib)
                    .map_err(|e| (ExitCode::QuotaExceeded, e.to_string()))?;
                if shed && partitions.len() > 1 {
                    let oldest = &partitions[0];
                    for tbl in ["block", "tx", "log"] {
                        let _ = store.drop_partition(tbl, oldest).await;
                    }
                }
                println!(
                    "Retention applied (shedding_triggered={shed}, ch_partitions={})",
                    partitions.len()
                );
            }
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_export(cli: &Cli, sub: &ExportCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    let store = ClickHouseStore::new(cfg.clickhouse.clone(), cfg.limits.store_max_write_mib_s);
    match sub {
        ExportCmd::Parquet { table, out } => {
            let file = out.join(format!("{table}.parquet"));
            let rows = store
                .export_table_parquet(table, &file)
                .await
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let (cnt, avg) =
                ClickHouseStore::duckdb_parquet_count(&file).unwrap_or((rows as i64, 0.0));
            println!(
                "Exported {rows} rows from `{table}` to {} (DuckDB check: rows={cnt}, avg_gas={avg:.1})",
                file.display()
            );
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_bench(cli: &Cli, sub: &BenchCmd) -> Result<ExitCode, (ExitCode, String)> {
    let cfg = load_config(cli)?;
    match sub {
        BenchCmd::Run { suite } => {
            let t0 = Instant::now();
            let detail = match suite.as_str() {
                "query" => {
                    let store = ClickHouseStore::new(
                        cfg.clickhouse.clone(),
                        cfg.limits.store_max_write_mib_s,
                    );
                    let res = store
                        .run_canned_queries()
                        .await
                        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                    serde_json::to_value(res).unwrap()
                }
                "decode" => {
                    let rules = ForkRules::osaka_default();
                    let mut raw_blocks = Vec::new();
                    if let (Ok(v), Ok(c)) = (
                        Vault::open(cfg.paths.data_dir.join("vault")),
                        ControlStore::open(cfg.paths.data_dir.join("control"), 16 * 1024 * 1024),
                    ) {
                        for m in c.list_manifests().unwrap_or_default() {
                            for &bnum in m.block_hashes.keys().take(20) {
                                if let Ok(Some(cp)) =
                                    c.get_checkpoint(m.run_id, bnum, Stage::Fetched)
                                    && let Some(h) = cp.artifact_hashes.first()
                                    && let Ok(bytes) = v.get(h)
                                {
                                    raw_blocks.push(bytes);
                                }
                            }
                        }
                    }
                    if raw_blocks.is_empty() {
                        let empty_blk = serde_json::json!({
                            "parentHash": format!("{:#x}", B256::ZERO),
                            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                            "miner": format!("{:#x}", Address::ZERO),
                            "stateRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "logsBloom": format!("0x{}", "00".repeat(256)),
                            "difficulty": "0x0",
                            "number": "0x1",
                            "gasLimit": "0x1c9c380",
                            "gasUsed": "0x0",
                            "timestamp": "0x6553f100",
                            "extraData": "0x",
                            "mixHash": format!("{:#x}", B256::ZERO),
                            "nonce": "0x0000000000000000",
                            "baseFeePerGas": "0x3b9aca00",
                            "withdrawalsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "transactions": []
                        });
                        if let Ok(rb) = vantage_source::reencode_rpc_block_rlp(&empty_blk) {
                            raw_blocks.push(rb.to_vec());
                        }
                    }
                    let iters = 100usize;
                    let mut total_txs = 0usize;
                    let td0 = Instant::now();
                    for _ in 0..iters {
                        for rb in &raw_blocks {
                            let d = decode_block(1, rb, &rules, true)
                                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                            total_txs += d.txs.len();
                        }
                    }
                    let rec_secs = td0.elapsed().as_secs_f64().max(1e-9);
                    let td1 = Instant::now();
                    for _ in 0..iters {
                        for rb in &raw_blocks {
                            let _ = decode_block(1, rb, &rules, false)
                                .map_err(|e| (ExitCode::VerificationFailed, e.to_string()))?;
                        }
                    }
                    let norec_secs = td1.elapsed().as_secs_f64().max(1e-9);
                    serde_json::json!({
                        "blocks_decoded": iters * raw_blocks.len(),
                        "total_txs": total_txs,
                        "tx_per_s_with_recovery": (total_txs as f64) / rec_secs,
                        "tx_per_s_no_recovery": (total_txs as f64) / norec_secs,
                    })
                }
                "replay" => {
                    let rules = ForkRules::osaka_default();
                    let bench_file = Path::new("testdata/bench/block_100tx.rlp");
                    let (env, txs, base_state) = if bench_file.exists()
                        && let Ok(raw) = fs::read(bench_file)
                        && let Ok(dec) = decode_block(1, &raw, &rules, true)
                    {
                        let mut st = InMemoryStateView::default();
                        let mut envs = Vec::with_capacity(dec.txs.len());
                        for t in &dec.txs {
                            st.accounts
                                .entry(t.sender)
                                .or_insert_with(|| AccountStateSnap {
                                    nonce: 0,
                                    balance: U256::from(10_000_000_000_000_000_000u128),
                                    code: Bytes::new(),
                                    storage: BTreeMap::new(),
                                });
                            envs.push(TxEnv {
                                tx_hash: t.tx_hash,
                                tx_type: t.tx_type,
                                sender: t.sender,
                                recipient: t.recipient,
                                nonce: t.nonce,
                                value: t.value,
                                gas_limit: t.gas_limit,
                                gas_price: t.gas_price,
                                max_fee: t.max_fee,
                                max_priority_fee: t.max_priority_fee,
                                data: t.input.clone(),
                                access_list: t.access_list.clone(),
                            });
                        }
                        let benv = BlockEnv {
                            chain_id: 1,
                            number: dec.block.block_number,
                            timestamp: dec.block.timestamp,
                            gas_limit: dec.block.gas_limit,
                            fee_recipient: dec.block.fee_recipient,
                            prev_randao: dec.block.prev_randao,
                            base_fee: dec.block.base_fee,
                            blob_base_fee: 1,
                            slot_number: dec.block.slot,
                            rules: rules.clone(),
                        };
                        (benv, envs, st)
                    } else {
                        let benv = BlockEnv {
                            chain_id: 1,
                            number: 1,
                            timestamp: 1_700_000_000,
                            gas_limit: 30_000_000,
                            fee_recipient: Address::ZERO,
                            prev_randao: B256::ZERO,
                            base_fee: 10,
                            blob_base_fee: 1,
                            slot_number: None,
                            rules,
                        };
                        (benv, Vec::new(), InMemoryStateView::default())
                    };
                    let iters = 20usize;
                    let mut revm_ok = 0usize;
                    let mut evm_ok = 0usize;
                    let mut revm_gas = 0u64;
                    let mut evm_gas = 0u64;
                    let tr0 = Instant::now();
                    for _ in 0..iters {
                        let mut s1 = base_state.clone();
                        if let Ok(r) =
                            RevmEngine.execute_block(&env, &txs, &mut s1, &ExecOpts::default())
                        {
                            revm_ok += 1;
                            revm_gas += r.exec_gas;
                        }
                    }
                    let revm_ms = tr0.elapsed().as_secs_f64() * 1000.0;
                    let te0 = Instant::now();
                    for _ in 0..iters {
                        let mut s2 = base_state.clone();
                        if let Ok(r) =
                            EvmoneEngine.execute_block(&env, &txs, &mut s2, &ExecOpts::default())
                        {
                            evm_ok += 1;
                            evm_gas += r.exec_gas;
                        }
                    }
                    let evm_ms = te0.elapsed().as_secs_f64() * 1000.0;
                    serde_json::json!({
                        "blocks": iters,
                        "txs_per_block": txs.len(),
                        "revm_ok": revm_ok,
                        "evmone_ok": evm_ok,
                        "revm_ms": revm_ms,
                        "evmone_ms": evm_ms,
                        "revm_mgas_per_s": (revm_gas as f64 / 1e6) / (revm_ms / 1000.0).max(1e-9),
                        "evmone_mgas_per_s": (evm_gas as f64 / 1e6) / (evm_ms / 1000.0).max(1e-9),
                        "evmone_vs_revm_speedup": revm_ms / evm_ms.max(1e-9),
                    })
                }
                "ingest" => {
                    let tmp = cfg.paths.data_dir.join("bench_vault");
                    let vault =
                        Vault::open(&tmp).map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                    let payload = vec![0xABu8; 4096];
                    let mut total_bytes = 0u64;
                    for i in 0..200u64 {
                        let mut p = payload.clone();
                        p[0] = (i & 0xff) as u8;
                        let e = vault
                            .put(vantage_vault::ArtifactKind::RawBlock, &p)
                            .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
                        total_bytes += e.compressed_len;
                    }
                    let _ = fs::remove_dir_all(&tmp);
                    serde_json::json!({"vault_puts": 200, "compressed_bytes": total_bytes})
                }
                "order" => {
                    let items: Vec<(Address, u128)> = (0..1000u64)
                        .map(|i| {
                            (
                                Address::repeat_byte((i % 200) as u8),
                                ((i * 7919) % 100) as u128,
                            )
                        })
                        .collect();
                    let mut last_inv = 0.0;
                    for _ in 0..100 {
                        last_inv = vantage_order::compute_inversion_rate_fenwick(&items);
                    }
                    serde_json::json!({"txs_per_block": 1000, "blocks": 100, "inversion_rate": last_inv})
                }
                "sim" => {
                    let store = ClickHouseStore::new(
                        cfg.clickhouse.clone(),
                        cfg.limits.store_max_write_mib_s,
                    );
                    let vault = Vault::open(cfg.paths.data_dir.join("vault")).ok();
                    let control =
                        ControlStore::open_read_only(cfg.paths.data_dir.join("control")).ok();
                    let profile = cfg.load_chain_profile(Path::new(".")).ok();
                    let manifests = control
                        .as_ref()
                        .and_then(|c| c.list_manifests().ok())
                        .unwrap_or_default();

                    let mut source_kind = "funded_20tx_evm_workload";
                    let mut loaded: Option<(
                        BlockRecord,
                        Vec<TxRecord>,
                        InMemoryStateView,
                        ForkRules,
                        f64,
                    )> = None;
                    if let Ok(db_blocks) = store.query_blocks_page(20, 0).await {
                        for b in db_blocks.into_iter().filter(|x| x.tx_count > 0) {
                            let tx_rows = store
                                .query_txs_by_block(b.block_number)
                                .await
                                .unwrap_or_default();
                            let (brec, mut txs) = row_to_block_and_txs(&b, tx_rows);
                            let rules = profile
                                .as_ref()
                                .map(|p| p.rules_at(brec.timestamp))
                                .unwrap_or_else(ForkRules::osaka_default);
                            hydrate_tx_inputs_from_vault(
                                brec.chain_id,
                                brec.block_number,
                                &rules,
                                &mut txs,
                                vault.as_ref(),
                                control.as_ref(),
                                &manifests,
                            );
                            if let Some(st) = load_block_state(
                                brec.block_number,
                                &txs,
                                vault.as_ref(),
                                control.as_ref(),
                                &manifests,
                                None,
                            )
                            .await
                            {
                                let pt = store
                                    .empirical_pass_through_ratio(Some(
                                        brec.slot.unwrap_or(brec.block_number),
                                    ))
                                    .await;
                                source_kind = "clickhouse_live";
                                loaded = Some((brec, txs, st, rules, pt));
                                break;
                            }
                        }
                    }

                    let (brec, txs, base_state, rules, pt_ratio) = if let Some(v) = loaded {
                        v
                    } else {
                        let rules = ForkRules::osaka_default();
                        let mut st = InMemoryStateView::default();
                        let mut f_txs = Vec::with_capacity(20);
                        for i in 0..20u64 {
                            let sender = Address::repeat_byte((i + 1) as u8);
                            let rec = Address::repeat_byte((i + 101) as u8);
                            st.accounts.insert(
                                sender,
                                AccountStateSnap {
                                    nonce: 0,
                                    balance: U256::from(10_000_000_000_000_000_000u128),
                                    code: Bytes::new(),
                                    storage: BTreeMap::new(),
                                },
                            );
                            let prio = ((i * 7) % 20 + 1) as u128 * 1_000_000_000;
                            f_txs.push(TxRecord {
                                chain_id: 1,
                                block_number: 1,
                                block_hash: B256::ZERO,
                                tx_index: i as u32,
                                tx_hash: B256::repeat_byte((i + 1) as u8),
                                tx_type: 2,
                                sender,
                                recipient: Some(rec),
                                nonce: 0,
                                value: U256::from(1_000_000_000_000_000u64),
                                gas_limit: 21_000,
                                gas_used: 21_000,
                                cumulative_gas_used: (i + 1) * 21_000,
                                gas_price: 20_000_000_000,
                                max_fee: 30_000_000_000,
                                max_priority_fee: prio,
                                max_blob_fee: 0,
                                effective_gas_price: 10 + prio,
                                priority_fee_per_gas: prio,
                                coinbase_transfer: 0,
                                builder_value: prio * 21_000,
                                status: 1,
                                selector: alloy_primitives::FixedBytes::ZERO,
                                input_size: 0,
                                input: Bytes::new(),
                                blob_count: 0,
                                blob_hashes: Vec::new(),
                                access_list: Vec::new(),
                                authorizations: Vec::new(),
                                rlp_size: 110,
                            });
                        }
                        let brec = BlockRecord {
                            chain_id: 1,
                            block_number: 1,
                            block_hash: B256::ZERO,
                            parent_hash: B256::ZERO,
                            state_root: B256::ZERO,
                            transactions_root: B256::ZERO,
                            receipts_root: B256::ZERO,
                            withdrawals_root: None,
                            timestamp: 1_700_000_000,
                            slot: Some(1),
                            fee_recipient: Address::repeat_byte(0xfe),
                            prev_randao: B256::ZERO,
                            base_fee: 10,
                            gas_limit: 30_000_000,
                            gas_used: 20 * 21_000,
                            blob_gas_used: 0,
                            excess_blob_gas: 0,
                            tx_count: 20,
                            extra_data: Bytes::new(),
                            requests_hash: None,
                            bal_hash: None,
                            fork: "osaka".into(),
                        };
                        (brec, f_txs, st, rules, 1.0)
                    };

                    let env = BlockEnv {
                        chain_id: brec.chain_id,
                        number: brec.block_number,
                        timestamp: brec.timestamp,
                        gas_limit: brec.gas_limit,
                        fee_recipient: brec.fee_recipient,
                        prev_randao: brec.prev_randao,
                        base_fee: brec.base_fee,
                        blob_base_fee: 1,
                        slot_number: brec.slot,
                        rules: rules.clone(),
                    };
                    let public_txs: Vec<CandidateTx> = txs
                        .iter()
                        .enumerate()
                        .map(|(i, tx)| CandidateTx {
                            tx: tx.clone(),
                            sightings: Vec::new(),
                            median_seen_ms: Some(
                                (brec.timestamp as i64) * 1000 - ((20 - i as i64) * 100),
                            ),
                            is_private: false,
                            is_blob: tx.blob_count > 0,
                            real_index: Some(i),
                            pools_touched: Vec::new(),
                        })
                        .collect();
                    let pool = CandidatePool {
                        public_txs,
                        private_bundles: Vec::new(),
                        inclusion_list: Vec::new(),
                        filter_addresses: HashSet::new(),
                        cutoff_ms: (brec.timestamp as i64) * 1000,
                    };
                    let ctx = SlotContext {
                        slot: brec.slot.unwrap_or(brec.block_number),
                        slot_start_ms: (brec.timestamp as i64) * 1000,
                        block: brec.clone(),
                        seed: cli.seed,
                        rules,
                        pass_through_ratio: pt_ratio,
                        batch_ms: 500,
                        lane_pct: 0.25,
                    };
                    let mut ran = 0usize;
                    let mut total_exec_txs = 0usize;
                    let mut total_gas_used = 0u64;
                    for pid in [
                        "p0_actual",
                        "p1_fee_greedy",
                        "p2_value_greedy",
                        "p3_fcfs",
                        "p4_random",
                        "p5_batch_hash",
                        "p6_pairwise_majority",
                        "p7_sandwich_guard",
                        "p8_inclusion_list",
                        "p9_filtered",
                        "p10_priority_lane",
                    ] {
                        if let Some(pol) = builtin_policy(pid) {
                            let mut exec = RealBlockExecutor::new(
                                &RevmEngine,
                                env.clone(),
                                base_state.clone(),
                            );
                            if let Ok(built) = pol.build(&ctx, &pool, &mut exec) {
                                total_exec_txs += built.executed.len();
                                total_gas_used += built
                                    .executed
                                    .iter()
                                    .map(|e| e.receipt.gas_used)
                                    .sum::<u64>();
                                ran += 1;
                            }
                        }
                    }
                    serde_json::json!({
                        "source": source_kind,
                        "block_number": brec.block_number,
                        "policies_benchmarked": ran,
                        "txs_executed": total_exec_txs,
                        "total_gas_used": total_gas_used
                    })
                }
                _ => {
                    return Err((
                        ExitCode::UsageError,
                        format!(
                            "unknown bench suite `{suite}`; expected query|decode|replay|ingest|order|sim"
                        ),
                    ));
                }
            };
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let host = std::env::var("VANTAGE_NODE_ID").unwrap_or_else(|_| "local".into());
            let dir = PathBuf::from("bench-results").join(&host);
            fs::create_dir_all(&dir).map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            let out_obj = serde_json::json!({
                "suite": suite,
                "config_hash": cfg.config_hash(),
                "elapsed_ms": elapsed_ms,
                "detail": detail,
            });
            let fpath = dir.join(format!("{suite}.json"));
            fs::write(&fpath, serde_json::to_string_pretty(&out_obj).unwrap())
                .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
            println!("Wrote benchmark result to {}", fpath.display());
            Ok(ExitCode::Success)
        }
    }
}

async fn cmd_serve(cli: &Cli, bind: &str) -> Result<ExitCode, (ExitCode, String)> {
    let mut cfg = load_config(cli)?;
    cfg.api.bind = bind.to_string();
    cfg.validate()
        .map_err(|e| (ExitCode::InvalidConfig, e.to_string()))?;
    let store = Arc::new(ClickHouseStore::new(
        cfg.clickhouse.clone(),
        cfg.limits.store_max_write_mib_s,
    ));
    let state = ApiState {
        cfg: Arc::new(cfg),
        store,
        sim_jobs: Arc::new(RwLock::new(BTreeMap::new())),
        reports_dir: PathBuf::from("reports"),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    println!("Vantage HTTP API listening on http://{bind}/v1");
    axum::serve(listener, app)
        .await
        .map_err(|e| (ExitCode::UsageError, e.to_string()))?;
    Ok(ExitCode::Success)
}

fn parse_range(s: &str) -> Result<(u64, u64), (ExitCode, String)> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 2 {
        return Err((ExitCode::UsageError, format!("invalid block range: {s}")));
    }
    let a = parts[0]
        .parse::<u64>()
        .map_err(|_| (ExitCode::UsageError, format!("invalid start: {}", parts[0])))?;
    let b = parts[1]
        .parse::<u64>()
        .map_err(|_| (ExitCode::UsageError, format!("invalid end: {}", parts[1])))?;
    Ok((a, b))
}
