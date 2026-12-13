use alloy_primitives::{Address, B256, Bytes, U256};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;
use vantage_config::VantageConfig;
use vantage_control::ControlStore;
use vantage_decode::decode_block;
use vantage_engine::RevmEngine;
use vantage_engine::{AccountStateSnap, BlockEnv, InMemoryStateView};
use vantage_ext_policy::SmallTxFirstPolicy;
use vantage_sim::{
    CandidateBundle, CandidatePool, CandidateTx, OrderingPolicy, RealBlockExecutor, SlotContext,
    builtin_policy, evaluate_built_block,
};
use vantage_source::{ChainSource, RpcChainSource};
use vantage_store::{ClickHouseStore, SimBlockRow, SimTxRow};
use vantage_types::{BlockRecord, Evidence, ForkRules, ProblemDetails, Stage, TxRecord};
use vantage_vault::Vault;
use vantage_witness::load_witness_from_vault;

#[derive(Clone)]
pub struct ApiState {
    pub cfg: Arc<VantageConfig>,
    pub store: Arc<ClickHouseStore>,
    pub sim_jobs: Arc<RwLock<BTreeMap<Uuid, SimJobStatus>>>,
    pub reports_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthResp {
    pub status: String,
    pub evidence: BTreeMap<String, Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SimSubmitReq {
    pub policies: Vec<String>,
    pub window: String,
    pub seed: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SimJobStatus {
    pub id: Uuid,
    pub status: String,
    pub policies: Vec<String>,
    pub window: String,
    pub evidence: BTreeMap<String, Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FindingApiDto {
    pub finding_id: Uuid,
    pub run_id: Uuid,
    pub class: i8,
    pub tier: i8,
    pub probability: f32,
    pub block_number: u64,
    pub replay_proof: bool,
    pub rule_version: String,
    pub evidence: BTreeMap<String, Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PagedResponse<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<u64>,
    pub evidence: BTreeMap<String, Evidence>,
}

#[derive(Debug, Deserialize)]
pub struct FindingsQuery {
    pub min_prob: Option<f32>,
    pub block_from: Option<u64>,
    pub block_to: Option<u64>,
    pub limit: Option<u64>,
    pub cursor: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct GroupQuery {
    pub group: Option<String>,
}

struct ApiErr(ProblemDetails);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.0.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            code,
            [("content-type", "application/problem+json")],
            Json(self.0),
        )
            .into_response()
    }
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), ApiErr> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {expected}") {
        return Err(ApiErr(ProblemDetails {
            kind: "https://vantage.local/errors/unauthorized".into(),
            title: "Unauthorized".into(),
            status: 401,
            detail: "missing or invalid bearer token".into(),
            instance: None,
        }));
    }
    Ok(())
}

#[utoipa::path(get, path = "/v1/healthz", responses((status = 200, body = HealthResp)))]
async fn healthz() -> Json<HealthResp> {
    let mut ev = BTreeMap::new();
    ev.insert("status".into(), Evidence::Observed);
    Json(HealthResp {
        status: "ok".into(),
        evidence: ev,
    })
}

#[utoipa::path(get, path = "/v1/metrics", responses((status = 200, description = "Prometheus metrics", content_type = "text/plain")))]
async fn metrics_handler(State(st): State<ApiState>) -> String {
    let runs = st.store.table_count("run").await.unwrap_or(0);
    let blocks = st.store.table_count("block").await.unwrap_or(0);
    let txs = st.store.table_count("tx").await.unwrap_or(0);
    let findings = st.store.table_count("mev_finding").await.unwrap_or(0);
    format!(
        "# TYPE vantage_runs_total gauge\nvantage_runs_total {runs}\n# TYPE vantage_blocks_total gauge\nvantage_blocks_total {blocks}\n# TYPE vantage_txs_total gauge\nvantage_txs_total {txs}\n# TYPE vantage_findings_total gauge\nvantage_findings_total {findings}\n"
    )
}

#[utoipa::path(get, path = "/v1/runs", responses((status = 200, description = "Run catalog")))]
async fn list_runs(
    headers: HeaderMap,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let runs = st.store.query_runs().await.map_err(|e| {
        ApiErr(ProblemDetails {
            kind: "https://vantage.local/errors/store".into(),
            title: "Store Query Failed".into(),
            status: 500,
            detail: e.to_string(),
            instance: Some("/v1/runs".into()),
        })
    })?;
    Ok(Json(serde_json::json!({
        "runs": runs,
        "evidence": { "runs": "O" }
    })))
}

#[utoipa::path(get, path = "/v1/runs/{id}", params(("id" = Uuid, Path, description = "Run UUID")), responses((status = 200, description = "Run details"), (status = 404, body = ProblemDetails)))]
async fn get_run(
    headers: HeaderMap,
    AxumPath(id): AxumPath<Uuid>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let runs = st.store.query_runs().await.unwrap_or_default();
    let found = runs.into_iter().find(|r| r.run_id == id).ok_or_else(|| {
        ApiErr(ProblemDetails {
            kind: "https://vantage.local/errors/not_found".into(),
            title: "Run Not Found".into(),
            status: 404,
            detail: format!("run {id} not found"),
            instance: Some(format!("/v1/runs/{id}")),
        })
    })?;
    Ok(Json(serde_json::json!({
        "run": found,
        "evidence": { "run": "O" }
    })))
}

#[utoipa::path(get, path = "/v1/runs/{id}/progress", params(("id" = Uuid, Path, description = "Run UUID")), responses((status = 200, description = "Server-sent stage progress events")))]
async fn run_progress_sse(
    headers: HeaderMap,
    AxumPath(id): AxumPath<Uuid>,
    State(st): State<ApiState>,
) -> Result<Sse<impl futures::Stream<Item = Result<Event, Infallible>>>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let stream = futures::stream::unfold((st, id, 0usize), |(st, id, tick)| async move {
        if tick > 10 {
            return None;
        }
        if tick > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let run_opt = st
            .store
            .query_runs()
            .await
            .ok()
            .and_then(|runs| runs.into_iter().find(|r| r.run_id == id));
        let blocks = if let Some(ref run) = run_opt {
            st.store
                .count_blocks_in_range(run.start_block, run.end_block)
                .await
                .unwrap_or(0)
        } else {
            0
        };
        let planned = run_opt
            .as_ref()
            .map(|r| r.end_block.saturating_sub(r.start_block) + 1)
            .unwrap_or(0);
        let replayed = st
            .store
            .query_replay_results_by_run(Some(id))
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let findings = st
            .store
            .query_findings(None, None, None, 5000)
            .await
            .map(|v| v.into_iter().filter(|f| f.run_id == id).count())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "run_id": id,
            "tick": tick,
            "planned_blocks": planned,
            "blocks_stored": blocks,
            "replayed_rows": replayed,
            "findings_for_run": findings,
            "evidence": { "blocks_stored": "O", "replayed_rows": "D", "findings_for_run": "I" }
        })
        .to_string();
        Some((Ok(Event::default().data(payload)), (st, id, tick + 1)))
    });
    Ok(Sse::new(stream))
}

#[utoipa::path(get, path = "/v1/blocks/{n}", params(("n" = u64, Path, description = "Block number")), responses((status = 200, description = "Block summary"), (status = 404, body = ProblemDetails)))]
async fn get_block(
    headers: HeaderMap,
    AxumPath(n): AxumPath<u64>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let blk = st
        .store
        .query_block_by_number(n)
        .await
        .map_err(|e| {
            ApiErr(ProblemDetails {
                kind: "https://vantage.local/errors/store".into(),
                title: "Store Query Failed".into(),
                status: 500,
                detail: e.to_string(),
                instance: None,
            })
        })?
        .ok_or_else(|| {
            ApiErr(ProblemDetails {
                kind: "https://vantage.local/errors/not_found".into(),
                title: "Block Not Found".into(),
                status: 404,
                detail: format!("block {n} not found"),
                instance: None,
            })
        })?;
    let order = st
        .store
        .query_order_stats(None)
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|o| o.block_number == n);
    Ok(Json(serde_json::json!({
        "block": {
            "block_number": blk.block_number,
            "gas_limit": blk.gas_limit,
            "gas_used": blk.gas_used,
            "tx_count": blk.tx_count,
            "fork": blk.fork,
        },
        "ordering": order,
        "evidence": { "block": "O", "ordering": "D" }
    })))
}

#[utoipa::path(get, path = "/v1/blocks/{n}/txs", params(("n" = u64, Path, description = "Block number")), responses((status = 200, description = "Block transactions")))]
async fn get_block_txs(
    headers: HeaderMap,
    AxumPath(n): AxumPath<u64>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let txs = st.store.query_txs_by_block(n).await.unwrap_or_default();
    Ok(Json(serde_json::json!({
        "block_number": n,
        "txs": txs,
        "evidence": { "txs": "O", "builder_value": "D" }
    })))
}

#[utoipa::path(get, path = "/v1/blocks/{n}/replay", params(("n" = u64, Path, description = "Block number")), responses((status = 200, description = "Replay fidelity results")))]
async fn get_block_replay(
    headers: HeaderMap,
    AxumPath(n): AxumPath<u64>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let rows = st.store.query_replay_by_block(n).await.unwrap_or_default();
    Ok(Json(serde_json::json!({
        "block_number": n,
        "replay_results": rows,
        "evidence": { "replay_results": "D" }
    })))
}

#[utoipa::path(get, path = "/v1/findings", responses((status = 200, body = PagedResponse<FindingApiDto>)))]
async fn get_findings(
    headers: HeaderMap,
    Query(q): Query<FindingsQuery>,
    State(st): State<ApiState>,
) -> Result<Json<PagedResponse<FindingApiDto>>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let limit = q.limit.unwrap_or(100).min(1000);
    let rows = st
        .store
        .query_findings(q.block_from.or(q.cursor), q.block_to, q.min_prob, limit)
        .await
        .unwrap_or_default();
    let next_cursor = rows.last().map(|r| r.block_number + 1);
    let items: Vec<FindingApiDto> = rows
        .into_iter()
        .map(|r| {
            let mut ev = BTreeMap::new();
            ev.insert("tx_keys".into(), Evidence::Observed);
            ev.insert("actor_ids".into(), Evidence::Attributed);
            ev.insert("class".into(), Evidence::Inferred);
            ev.insert("tier".into(), Evidence::Inferred);
            FindingApiDto {
                finding_id: r.finding_id,
                run_id: r.run_id,
                class: r.class,
                tier: r.tier,
                probability: r.probability,
                block_number: r.block_number,
                replay_proof: r.replay_proof,
                rule_version: r.rule_version,
                evidence: ev,
            }
        })
        .collect();
    let mut ev = BTreeMap::new();
    ev.insert("items".into(), Evidence::Inferred);
    Ok(Json(PagedResponse {
        items,
        next_cursor,
        evidence: ev,
    }))
}

#[utoipa::path(get, path = "/v1/stats/ordering", responses((status = 200, description = "Ordering aggregates")))]
async fn stats_ordering(
    headers: HeaderMap,
    Query(q): Query<GroupQuery>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let grp = q.group.unwrap_or_else(|| "builder".into());
    let rows = st.store.query_order_stats(None).await.unwrap_or_default();
    let mut groups: BTreeMap<String, (usize, f64)> = BTreeMap::new();
    for r in &rows {
        let key = if grp == "day" {
            format!("block_bucket_{}", r.block_number / 7200)
        } else {
            r.builder_id.clone()
        };
        let entry = groups.entry(key).or_default();
        entry.0 += 1;
        entry.1 += r.inversion_rate;
    }
    let summary: BTreeMap<String, f64> = groups
        .into_iter()
        .map(|(k, (c, s))| (k, s / (c.max(1) as f64)))
        .collect();
    Ok(Json(serde_json::json!({
        "group": grp,
        "mean_inversion_rate": summary,
        "evidence": { "mean_inversion_rate": "D" }
    })))
}

#[utoipa::path(get, path = "/v1/stats/censorship", responses((status = 200, description = "Censorship omission aggregates")))]
async fn stats_censorship(
    headers: HeaderMap,
    Query(q): Query<GroupQuery>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let grp = q.group.unwrap_or_else(|| "builder".into());
    let rows = st.store.query_order_stats(None).await.unwrap_or_default();
    let mut groups: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    for r in &rows {
        let e = groups.entry(r.builder_id.clone()).or_default();
        e.0 += r.unforced_omissions;
        e.1 += r.sanctioned_omissions;
    }
    Ok(Json(serde_json::json!({
        "group": grp,
        "omissions_by_group": groups,
        "coverage_note": "bounds depend on mempool sighting coverage",
        "evidence": { "omissions_by_group": "D" }
    })))
}

#[utoipa::path(post, path = "/v1/sim", request_body = SimSubmitReq, responses((status = 200, body = SimJobStatus)))]
async fn submit_sim(
    headers: HeaderMap,
    State(st): State<ApiState>,
    Json(req): Json<SimSubmitReq>,
) -> Result<Json<SimJobStatus>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let id = Uuid::now_v7();
    let mut ev = BTreeMap::new();
    ev.insert("status".into(), Evidence::Derived);
    let job = SimJobStatus {
        id,
        status: "queued".into(),
        policies: req.policies.clone(),
        window: req.window.clone(),
        evidence: ev,
    };
    st.sim_jobs.write().await.insert(id, job.clone());

    let st_bg = st.clone();
    let seed = req.seed.unwrap_or(st.cfg.seed);
    let policies = req.policies;
    tokio::spawn(async move {
        if let Some(j) = st_bg.sim_jobs.write().await.get_mut(&id) {
            j.status = "running".into();
        }
        let run_res: Result<usize, String> = async {
            if st_bg.store.ping().await.is_err() {
                return Err("clickhouse unreachable".into());
            }
            let blocks: Vec<_> = st_bg
                .store
                .query_blocks_page(50_000, 0)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|b| b.tx_count > 0)
                .collect();
            if blocks.is_empty() {
                return Err("no non-empty blocks in store".into());
            }
            let engine = RevmEngine;
            let sightings = st_bg.store.query_all_sightings().await.unwrap_or_default();
            let relays = st_bg
                .store
                .query_relay_deliveries(50_000)
                .await
                .unwrap_or_default();
            let relay_by_slot: HashMap<u64, u128> =
                relays.into_iter().map(|r| (r.slot, r.value_wei)).collect();
            let vault = Vault::open(st_bg.cfg.paths.data_dir.join("vault")).ok();
            let control =
                ControlStore::open_read_only(st_bg.cfg.paths.data_dir.join("control")).ok();
            let manifests = control
                .as_ref()
                .and_then(|c| c.list_manifests().ok())
                .unwrap_or_default();
            let profile = st_bg.cfg.load_chain_profile(Path::new(".")).ok();
            let rpc_src = if !st_bg.cfg.rpc_url.is_empty() {
                RpcChainSource::connect_and_probe(st_bg.cfg.rpc_url.clone(), None, 4)
                    .await
                    .ok()
            } else {
                None
            };
            let mut sim_blocks = Vec::new();
            let mut sim_txs = Vec::new();
            for b in &blocks {
                let tx_rows = st_bg
                    .store
                    .query_txs_by_block(b.block_number)
                    .await
                    .unwrap_or_default();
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
                    extra_data: Bytes::new(),
                    requests_hash: None,
                    bal_hash: b.bal_hash.map(B256::from),
                    fork: b.fork.clone(),
                };
                let rules = profile
                    .as_ref()
                    .map(|p| p.rules_at(brec.timestamp))
                    .unwrap_or_else(|| {
                        if b.fork == "amsterdam" {
                            ForkRules::amsterdam_default()
                        } else {
                            ForkRules::osaka_default()
                        }
                    });
                let mut txs: Vec<TxRecord> = tx_rows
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
                if let (Some(v), Some(c)) = (&vault, &control)
                    && let Some(m) = manifests
                        .iter()
                        .find(|m| m.block_hashes.contains_key(&b.block_number))
                    && let Ok(Some(cp_f)) =
                        c.get_checkpoint(m.run_id, b.block_number, Stage::Fetched)
                    && let Some(raw_h) = cp_f.artifact_hashes.first()
                    && let Ok(raw_b) = v.get(raw_h)
                    && let Ok(dec) = decode_block(brec.chain_id, &raw_b, &rules, false)
                {
                    for (dst, src) in txs.iter_mut().zip(dec.txs.iter()) {
                        dst.input = src.input.clone();
                        dst.access_list = src.access_list.clone();
                        dst.authorizations = src.authorizations.clone();
                    }
                }
                let mut state = InMemoryStateView::default();
                let mut has_state = false;
                if let (Some(v), Some(c)) = (&vault, &control)
                    && let Some(m) = manifests
                        .iter()
                        .find(|m| m.block_hashes.contains_key(&b.block_number))
                    && let Ok(Some(cp_w)) =
                        c.get_checkpoint(m.run_id, b.block_number, Stage::Witnessed)
                    && let Some(wh) = cp_w.artifact_hashes.first()
                    && let Ok(accts) = load_witness_from_vault(wh, v, c, m.block_hashes.clone())
                {
                    state.accounts = accts;
                    state.block_hashes = m.block_hashes.clone();
                    has_state = !state.accounts.is_empty();
                }
                if let Some(src) = &rpc_src {
                    let parent = brec.block_number.saturating_sub(1);
                    for t in &txs {
                        for addr in [Some(t.sender), t.recipient].into_iter().flatten() {
                            if !state.accounts.contains_key(&addr)
                                && let Ok((nonce, balance, code, _)) =
                                    src.state_at(parent, addr, None).await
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
                                has_state = true;
                            }
                        }
                    }
                }
                if !has_state {
                    return Err(format!(
                        "block {} lacks witness in vault and VANTAGE_RPC_URL for API simulation",
                        brec.block_number
                    ));
                }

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
                    if cand.is_private {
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
                    public_cands.append(&mut priv_buf);
                }

                let slot_num = brec.slot.unwrap_or(brec.block_number);
                let obs_bval: u128 = txs.iter().map(|t| t.builder_value).sum();
                let pass_through_ratio = if let Some(&relay_val) = relay_by_slot.get(&slot_num)
                    && obs_bval > 0
                {
                    ((relay_val as f64) / (obs_bval as f64)).clamp(0.0, 1.0)
                } else {
                    st_bg
                        .store
                        .empirical_pass_through_ratio(Some(slot_num))
                        .await
                };
                let pool = CandidatePool {
                    public_txs: public_cands,
                    private_bundles,
                    inclusion_list: Vec::new(),
                    filter_addresses: HashSet::new(),
                    cutoff_ms: (brec.timestamp as i64) * 1000,
                };
                let ctx = SlotContext {
                    slot: slot_num,
                    slot_start_ms: (brec.timestamp as i64) * 1000,
                    block: brec.clone(),
                    seed,
                    rules: rules.clone(),
                    pass_through_ratio,
                    batch_ms: 500,
                    lane_pct: 0.25,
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
                    rules,
                };
                for pid in &policies {
                    let pol: Box<dyn OrderingPolicy> = if pid == "ext_small_tx_first" {
                        Box::new(SmallTxFirstPolicy::default())
                    } else if let Some(p) = builtin_policy(pid) {
                        p
                    } else {
                        return Err(format!("unknown policy: {pid}"));
                    };
                    let mut exec = RealBlockExecutor::new(&engine, env.clone(), state.clone());
                    let built = pol
                        .build(&ctx, &pool, &mut exec)
                        .map_err(|e| e.to_string())?;
                    let m = evaluate_built_block(&ctx, &built, &pool, &engine, &state);
                    for (idx, ex) in built.executed.iter().enumerate() {
                        sim_txs.push(SimTxRow {
                            run_id: id,
                            policy_id: pid.clone(),
                            slot: ctx.slot,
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
                    sim_blocks.push(SimBlockRow {
                        run_id: id,
                        policy_id: m.policy_id,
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
            st_bg
                .store
                .insert_sim_blocks(&sim_blocks)
                .await
                .map_err(|e| e.to_string())?;
            st_bg
                .store
                .insert_sim_txs(&sim_txs)
                .await
                .map_err(|e| e.to_string())?;
            Ok(sim_blocks.len())
        }
        .await;

        if let Some(j) = st_bg.sim_jobs.write().await.get_mut(&id) {
            j.status = match run_res {
                Ok(n) => format!("completed ({n} sim_blocks)"),
                Err(e) => format!("failed: {e}"),
            };
        }
    });
    Ok(Json(job))
}

#[utoipa::path(get, path = "/v1/sim/{id}", params(("id" = Uuid, Path, description = "Sim job UUID")), responses((status = 200, body = SimJobStatus), (status = 404, body = ProblemDetails)))]
async fn get_sim(
    headers: HeaderMap,
    AxumPath(id): AxumPath<Uuid>,
    State(st): State<ApiState>,
) -> Result<Json<SimJobStatus>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let jobs = st.sim_jobs.read().await;
    jobs.get(&id).cloned().map(Json).ok_or_else(|| {
        ApiErr(ProblemDetails {
            kind: "https://vantage.local/errors/not_found".into(),
            title: "Sim Job Not Found".into(),
            status: 404,
            detail: format!("sim job {id} not found"),
            instance: None,
        })
    })
}

#[utoipa::path(get, path = "/v1/reports/{id}", params(("id" = String, Path, description = "Report directory ID")), responses((status = 200, description = "Verified report manifest & claims"), (status = 404, body = ProblemDetails)))]
async fn get_report(
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    State(st): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_auth(&headers, &st.cfg.api.bearer_token)?;
    let dir = st.reports_dir.join(&id);
    let verified = vantage_report::verify_report(&dir).map_err(|e| {
        ApiErr(ProblemDetails {
            kind: "https://vantage.local/errors/not_found".into(),
            title: "Report Not Found or Invalid".into(),
            status: 404,
            detail: e.to_string(),
            instance: None,
        })
    })?;
    let claims: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("claims.json")).unwrap_or_else(|_| "[]".into()),
    )
    .unwrap_or(serde_json::Value::Array(vec![]));
    Ok(Json(serde_json::json!({
        "manifest": verified,
        "claims": claims,
        "evidence": { "claims": "D" }
    })))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        healthz,
        metrics_handler,
        list_runs,
        get_run,
        run_progress_sse,
        get_block,
        get_block_txs,
        get_block_replay,
        get_findings,
        stats_ordering,
        stats_censorship,
        submit_sim,
        get_sim,
        get_report
    ),
    components(schemas(
        HealthResp,
        SimSubmitReq,
        SimJobStatus,
        FindingApiDto,
        Evidence,
        ProblemDetails
    ))
)]
pub struct VantageApiDoc;

pub fn generate_openapi_json() -> String {
    VantageApiDoc::openapi()
        .to_pretty_json()
        .unwrap_or_default()
}

pub fn build_router(state: ApiState) -> Router {
    let v1 = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/runs", get(list_runs))
        .route("/runs/{id}", get(get_run))
        .route("/runs/{id}/progress", get(run_progress_sse))
        .route("/blocks/{n}", get(get_block))
        .route("/blocks/{n}/txs", get(get_block_txs))
        .route("/blocks/{n}/replay", get(get_block_replay))
        .route("/findings", get(get_findings))
        .route("/stats/ordering", get(stats_ordering))
        .route("/stats/censorship", get(stats_censorship))
        .route("/sim", post(submit_sim))
        .route("/sim/{id}", get(get_sim))
        .route("/reports/{id}", get(get_report));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .nest("/v1", v1)
        .with_state(state)
}
