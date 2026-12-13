use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use parquet::file::reader::{FileReader, SerializedFileReader};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use tower::{ServiceBuilder, ServiceExt};
use vantage_config::SecretUrl;
use vantage_types::{BlockRef, LogRecord, PayloadStatus, SightingRecord, SlotRecord};

/// Strict RPC method allowlist: zero transaction submission or signing methods (PRD §0, §2, AC17).
pub const ALLOWED_RPC_METHODS: &[&str] = &[
    "eth_chainId",
    "eth_blockNumber",
    "eth_call",
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_getBlockReceipts",
    "eth_getTransactionReceipt",
    "eth_getStorageAt",
    "eth_getCode",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getProof",
    "eth_getBlockAccessList",
    "eth_simulateV1",
    "debug_getRawBlock",
    "debug_traceBlockByNumber",
    "debug_executionWitness",
];

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("disallowed RPC method: {0}")]
    DisallowedMethod(String),
    #[error("missing required provider capability: {0}")]
    MissingCapability(String),
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("decode error: {0}")]
    Decode(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityTier {
    A,
    APlus,
    B,
    C,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capabilities {
    pub chain_id: u64,
    pub tier: CapabilityTier,
    pub raw_block: bool,
    pub block_receipts: bool,
    pub call_tracer: bool,
    pub prestate_tracer: bool,
    pub execution_witness: bool,
    pub block_access_list: bool,
    pub simulate_v1: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcReceipt {
    pub tx_hash: B256,
    pub tx_type: u8,
    pub status: u8,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: u128,
    pub logs_bloom: Bloom,
    pub logs: Vec<LogRecord>,
    pub from: Address,
    #[serde(default)]
    pub deposit_nonce: Option<u64>,
    #[serde(default)]
    pub deposit_receipt_version: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawWitness {
    pub block_number: u64,
    pub parent_hash: B256,
    pub accounts: Vec<WitnessAccount>,
    pub trie_nodes: Vec<Bytes>,
    pub source_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessAccount {
    pub address: Address,
    pub nonce: u64,
    pub balance: U256,
    pub code: Bytes,
    pub storage: BTreeMap<B256, B256>,
}

/// Core chain data source interface (PRD §2).
pub trait ChainSource: Send + Sync {
    fn capabilities(&self) -> Capabilities;
    fn finalized_head(&self) -> impl Future<Output = Result<BlockRef, SourceError>> + Send;
    fn raw_block(&self, n: u64) -> impl Future<Output = Result<Bytes, SourceError>> + Send;
    fn receipts(&self, n: u64)
    -> impl Future<Output = Result<Vec<RpcReceipt>, SourceError>> + Send;
    fn witness(
        &self,
        block: BlockRef,
    ) -> impl Future<Output = Result<RawWitness, SourceError>> + Send;
    fn block_hashes_window(
        &self,
        end_block: u64,
        count: u64,
    ) -> impl Future<Output = Result<BTreeMap<u64, B256>, SourceError>> + Send;
    fn state_at(
        &self,
        block: u64,
        addr: Address,
        slot: Option<B256>,
    ) -> impl Future<Output = Result<(u64, U256, Bytes, B256), SourceError>> + Send;
}

/// Adaptive concurrency + retry + allowlist JSON-RPC client (PRD §2, AC17).
pub struct RpcChainSource {
    client: reqwest::Client,
    url: SecretUrl,
    secondary_url: Option<SecretUrl>,
    caps: Capabilities,
    allowlist: HashSet<&'static str>,
    sem: Arc<Semaphore>,
    max_permits: AtomicUsize,
    calls_made: AtomicUsize,
    retries: AtomicUsize,
    throttles: AtomicUsize,
}

impl RpcChainSource {
    pub async fn connect_and_probe(
        url: SecretUrl,
        secondary_url: Option<SecretUrl>,
        initial_concurrency: usize,
    ) -> Result<Self, SourceError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        let allowlist: HashSet<&'static str> = ALLOWED_RPC_METHODS.iter().copied().collect();
        let mut src = Self {
            client,
            url,
            secondary_url,
            caps: Capabilities {
                chain_id: 1,
                tier: CapabilityTier::A,
                raw_block: false,
                block_receipts: false,
                call_tracer: false,
                prestate_tracer: false,
                execution_witness: false,
                block_access_list: false,
                simulate_v1: false,
            },
            allowlist,
            sem: Arc::new(Semaphore::new(initial_concurrency.max(1))),
            max_permits: AtomicUsize::new(initial_concurrency.max(1)),
            calls_made: AtomicUsize::new(0),
            retries: AtomicUsize::new(0),
            throttles: AtomicUsize::new(0),
        };
        src.caps = src.probe_capabilities().await?;
        Ok(src)
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        (
            self.calls_made.load(Ordering::Relaxed),
            self.retries.load(Ordering::Relaxed),
            self.throttles.load(Ordering::Relaxed),
        )
    }

    pub fn estimate_call_budget(block_count: u64, tier: CapabilityTier) -> u64 {
        match tier {
            CapabilityTier::A | CapabilityTier::APlus => block_count * 2,
            CapabilityTier::B | CapabilityTier::C => block_count * 5,
        }
    }

    /// Executes an allowlisted JSON-RPC call with exponential backoff, jitter, and Retry-After.
    pub async fn rpc_call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, SourceError> {
        self.rpc_call_url(&self.url, method, params).await
    }

    async fn rpc_call_url(
        &self,
        target: &SecretUrl,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, SourceError> {
        if !self.allowlist.contains(method) {
            return Err(SourceError::DisallowedMethod(method.to_string()));
        }
        let _permit = self
            .sem
            .acquire()
            .await
            .map_err(|_| SourceError::Decode("rpc semaphore closed".to_string()))?;
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1
        });

        let mut attempt = 0u32;
        loop {
            self.calls_made.fetch_add(1, Ordering::Relaxed);
            let client = self.client.clone();
            let endpoint = target.expose().to_string();
            let payload = body.clone();
            let max_inflight = self.max_permits.load(Ordering::Relaxed).max(1);
            let svc = ServiceBuilder::new()
                .concurrency_limit(max_inflight)
                .timeout(Duration::from_secs(20))
                .service_fn(move |req_body: serde_json::Value| {
                    let c = client.clone();
                    let u = endpoint.clone();
                    async move { c.post(&u).json(&req_body).send().await }
                });
            let resp = svc.oneshot(payload).await;

            match resp {
                Ok(r) => {
                    let status = r.status();
                    let retry_after = r
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());

                    if status.as_u16() == 429 || status.is_server_error() {
                        self.throttles.fetch_add(1, Ordering::Relaxed);
                        self.halve_concurrency();
                        if attempt >= 5 {
                            return Err(SourceError::Rpc {
                                code: status.as_u16() as i64,
                                message: format!("HTTP {status} after retries"),
                            });
                        }
                        attempt += 1;
                        self.retries.fetch_add(1, Ordering::Relaxed);
                        let backoff_ms = retry_after.map(|s| s * 1000).unwrap_or_else(|| {
                            let base = 100u64 << attempt.min(6);
                            let jitter: u64 = rand::rng().random_range(0..=base / 2);
                            base + jitter
                        });
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }

                    let val: serde_json::Value = r.json().await?;
                    if let Some(err) = val.get("error") {
                        let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
                        let msg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("unknown rpc error")
                            .to_string();
                        // PRD §2: Never retry invalid parameter errors (-32602 / -32600 / -32601)
                        return Err(SourceError::Rpc { code, message: msg });
                    }
                    self.grow_concurrency();
                    return Ok(val
                        .get("result")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null));
                }
                Err(e) => {
                    if attempt >= 4 {
                        return Err(SourceError::Decode(format!("tower transport error: {e}")));
                    }
                    attempt += 1;
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    let base = 100u64 << attempt;
                    let jitter: u64 = rand::rng().random_range(0..=base / 2);
                    tokio::time::sleep(Duration::from_millis(base + jitter)).await;
                }
            }
        }
    }

    fn halve_concurrency(&self) {
        let cur = self.max_permits.load(Ordering::Relaxed);
        let next = (cur / 2).max(1);
        self.max_permits.store(next, Ordering::Relaxed);
    }

    fn grow_concurrency(&self) {
        let cur = self.max_permits.load(Ordering::Relaxed);
        if cur < 32 {
            self.max_permits.store(cur + 1, Ordering::Relaxed);
        }
    }

    pub async fn probe_capabilities(&self) -> Result<Capabilities, SourceError> {
        let cid_v = self.rpc_call("eth_chainId", serde_json::json!([])).await?;
        let chain_id = parse_hex_u64(cid_v.as_str().unwrap_or("0x1"))?;
        let blk_v = self
            .rpc_call("eth_getBlockByNumber", serde_json::json!(["latest", false]))
            .await?;
        let latest_num = blk_v
            .get("number")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let hex_num = format!("0x{latest_num:x}");

        let raw_block = self
            .rpc_call("debug_getRawBlock", serde_json::json!([&hex_num]))
            .await
            .is_ok();
        let block_receipts = self
            .rpc_call("eth_getBlockReceipts", serde_json::json!([&hex_num]))
            .await
            .is_ok();
        let call_tracer = self
            .rpc_call(
                "debug_traceBlockByNumber",
                serde_json::json!([&hex_num, {"tracer": "callTracer"}]),
            )
            .await
            .is_ok();
        let prestate_tracer = self
            .rpc_call(
                "debug_traceBlockByNumber",
                serde_json::json!([&hex_num, {"tracer": "prestateTracer"}]),
            )
            .await
            .is_ok();
        let execution_witness = self
            .rpc_call("debug_executionWitness", serde_json::json!([&hex_num]))
            .await
            .is_ok();
        let block_access_list = self
            .rpc_call("eth_getBlockAccessList", serde_json::json!([&hex_num]))
            .await
            .is_ok();
        let simulate_v1 = self
            .rpc_call(
                "eth_simulateV1",
                serde_json::json!([{"blockStateCalls": []}, &hex_num]),
            )
            .await
            .is_ok();

        let tier = if execution_witness || prestate_tracer {
            CapabilityTier::B
        } else if raw_block {
            CapabilityTier::APlus
        } else {
            CapabilityTier::A
        };

        Ok(Capabilities {
            chain_id,
            tier,
            raw_block,
            block_receipts,
            call_tracer,
            prestate_tracer,
            execution_witness,
            block_access_list,
            simulate_v1,
        })
    }

    /// Cross-checks a block hash against a second configured RPC provider (PRD §2: 1% check).
    pub async fn cross_check_block_hash(
        &self,
        block_number: u64,
        primary_hash: B256,
    ) -> Result<bool, SourceError> {
        let Some(sec) = &self.secondary_url else {
            return Ok(true);
        };
        let hex_num = format!("0x{block_number:x}");
        let v = self
            .rpc_call_url(
                sec,
                "eth_getBlockByNumber",
                serde_json::json!([hex_num, false]),
            )
            .await?;
        let sec_hash_str = v.get("hash").and_then(|s| s.as_str()).unwrap_or_default();
        let sec_hash: B256 = sec_hash_str
            .parse()
            .map_err(|_| SourceError::Decode("invalid secondary block hash".into()))?;
        Ok(sec_hash == primary_hash)
    }

    pub async fn get_block_json(
        &self,
        tag_or_num: &str,
        full_txs: bool,
    ) -> Result<serde_json::Value, SourceError> {
        self.rpc_call(
            "eth_getBlockByNumber",
            serde_json::json!([tag_or_num, full_txs]),
        )
        .await
    }

    /// Executes a read-only `eth_call` (e.g. AMM factory verification) at a historical block.
    pub async fn eth_call(
        &self,
        to: Address,
        data: &[u8],
        block_number: u64,
    ) -> Result<Bytes, SourceError> {
        let hex_num = format!("0x{block_number:x}");
        let v = self
            .rpc_call(
                "eth_call",
                serde_json::json!([{"to": format!("{to:#x}"), "data": format!("0x{}", hex::encode(data))}, hex_num]),
            )
            .await?;
        let s = v.as_str().unwrap_or("0x");
        let raw = hex::decode(s.strip_prefix("0x").unwrap_or(s))
            .map_err(|e| SourceError::Decode(e.to_string()))?;
        Ok(Bytes::from(raw))
    }

    /// Executes E3 `eth_simulateV1` cross-check against a block's calls on capable RPC nodes.
    pub async fn simulate_v1_block(
        &self,
        parent_block_number: u64,
        calls: &[serde_json::Value],
    ) -> Result<serde_json::Value, SourceError> {
        if !self.caps.simulate_v1 {
            return Err(SourceError::MissingCapability("eth_simulateV1".into()));
        }
        let hex_num = format!("0x{parent_block_number:x}");
        self.rpc_call(
            "eth_simulateV1",
            serde_json::json!([
                {"blockStateCalls": [{"calls": calls}], "validation": false},
                hex_num
            ]),
        )
        .await
    }
}

impl ChainSource for RpcChainSource {
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn finalized_head(&self) -> Result<BlockRef, SourceError> {
        // Fallback cleanly to latest if finalized isn't supported (e.g. local dev chain)
        let v = match self
            .rpc_call(
                "eth_getBlockByNumber",
                serde_json::json!(["finalized", false]),
            )
            .await
        {
            Ok(val) if !val.is_null() => val,
            _ => {
                self.rpc_call("eth_getBlockByNumber", serde_json::json!(["latest", false]))
                    .await?
            }
        };
        parse_block_ref(self.caps.chain_id, &v)
    }

    async fn raw_block(&self, n: u64) -> Result<Bytes, SourceError> {
        let hex_num = format!("0x{n:x}");
        if self.caps.raw_block
            && let Ok(val) = self
                .rpc_call("debug_getRawBlock", serde_json::json!([&hex_num]))
                .await
            && let Some(hex_str) = val.as_str()
        {
            let bytes = hex::decode(hex_str.trim_start_matches("0x"))
                .map_err(|e| SourceError::Decode(e.to_string()))?;
            return Ok(Bytes::from(bytes));
        }
        // Fallback: eth_getBlockByNumber(n, true) + local canonical RLP re-encoding (PRD §2)
        let blk = self.get_block_json(&hex_num, true).await?;
        reencode_rpc_block_rlp(&blk)
    }

    async fn receipts(&self, n: u64) -> Result<Vec<RpcReceipt>, SourceError> {
        let hex_num = format!("0x{n:x}");
        let raw_list = if self.caps.block_receipts {
            let v = self
                .rpc_call("eth_getBlockReceipts", serde_json::json!([&hex_num]))
                .await?;
            v.as_array().cloned().unwrap_or_default()
        } else {
            let blk = self.get_block_json(&hex_num, false).await?;
            let hashes = blk
                .get("transactions")
                .and_then(|t| t.as_array())
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(hashes.len());
            for h in hashes {
                if let Some(hs) = h.as_str() {
                    let r = self
                        .rpc_call("eth_getTransactionReceipt", serde_json::json!([hs]))
                        .await?;
                    out.push(r);
                }
            }
            out
        };

        let mut out = Vec::with_capacity(raw_list.len());
        for item in raw_list {
            out.push(parse_rpc_receipt(self.caps.chain_id, n, &item)?);
        }
        Ok(out)
    }

    async fn witness(&self, block: BlockRef) -> Result<RawWitness, SourceError> {
        let hex_num = format!("0x{:x}", block.number);
        let mut out = RawWitness {
            block_number: block.number,
            parent_hash: block.parent_hash,
            accounts: Vec::new(),
            trie_nodes: Vec::new(),
            source_method: "lazy_rpc".to_string(),
        };

        if self.caps.execution_witness
            && let Ok(w) = self
                .rpc_call("debug_executionWitness", serde_json::json!([&hex_num]))
                .await
            && let Ok(ew) = parse_execution_witness(block, w, "debug_executionWitness")
        {
            out.trie_nodes = ew.trie_nodes;
            out.source_method = ew.source_method;
        }

        if self.caps.prestate_tracer
            && let Ok(w) = self
                .rpc_call(
                    "debug_traceBlockByNumber",
                    serde_json::json!([&hex_num, {"tracer": "prestateTracer"}]),
                )
                .await
            && let Ok(pw) = parse_prestate_witness(block, w)
        {
            out.accounts = pw.accounts;
            if out.trie_nodes.is_empty() {
                out.source_method = pw.source_method;
            }
        }

        // If neither witness nor prestateTracer populated accounts for a non-empty block, fetch parent state via state_at
        if out.accounts.is_empty()
            && block.number > 0
            && let Ok(blk) = self.get_block_json(&hex_num, true).await
            && let Some(txs) = blk.get("transactions").and_then(|t| t.as_array())
        {
            let parent = block.number - 1;
            let mut seen = HashSet::new();
            for t in txs {
                for key in ["from", "to"] {
                    if let Some(addr) = t
                        .get(key)
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<Address>().ok())
                        && seen.insert(addr)
                        && let Ok((nonce, balance, code, _)) =
                            self.state_at(parent, addr, None).await
                    {
                        out.accounts.push(WitnessAccount {
                            address: addr,
                            nonce,
                            balance,
                            code,
                            storage: BTreeMap::new(),
                        });
                    }
                }
            }
        }

        Ok(out)
    }

    async fn block_hashes_window(
        &self,
        end_block: u64,
        count: u64,
    ) -> Result<BTreeMap<u64, B256>, SourceError> {
        let start = end_block.saturating_sub(count.saturating_sub(1));
        let mut map = BTreeMap::new();
        let nums: Vec<u64> = (start..=end_block).collect();
        for chunk in nums.chunks(100) {
            let batch: Vec<serde_json::Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "eth_getBlockByNumber",
                        "params": [format!("0x{n:x}"), false],
                        "id": i
                    })
                })
                .collect();
            self.calls_made.fetch_add(1, Ordering::Relaxed);
            if let Ok(resp) = self
                .client
                .post(self.url.expose())
                .json(&batch)
                .send()
                .await
                && resp.status().is_success()
                && let Ok(serde_json::Value::Array(items)) = resp.json::<serde_json::Value>().await
                && items.len() == chunk.len()
            {
                let mut ok = true;
                for item in &items {
                    if let (Some(id), Some(blk)) =
                        (item.get("id").and_then(|v| v.as_u64()), item.get("result"))
                        && !blk.is_null()
                        && let Some(&n) = chunk.get(id as usize)
                        && let Ok(r) = parse_block_ref(self.caps.chain_id, blk)
                    {
                        map.insert(n, r.hash);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    continue;
                }
            }
            for &n in chunk {
                let hex_num = format!("0x{n:x}");
                let blk = self.get_block_json(&hex_num, false).await?;
                let r = parse_block_ref(self.caps.chain_id, &blk)?;
                map.insert(n, r.hash);
            }
        }
        Ok(map)
    }

    async fn state_at(
        &self,
        block: u64,
        addr: Address,
        slot: Option<B256>,
    ) -> Result<(u64, U256, Bytes, B256), SourceError> {
        let tag = format!("0x{block:x}");
        let addr_s = format!("{addr:#x}");
        let nonce_v = self
            .rpc_call(
                "eth_getTransactionCount",
                serde_json::json!([&addr_s, &tag]),
            )
            .await?;
        let bal_v = self
            .rpc_call("eth_getBalance", serde_json::json!([&addr_s, &tag]))
            .await?;
        let code_v = self
            .rpc_call("eth_getCode", serde_json::json!([&addr_s, &tag]))
            .await?;
        let slot_val = if let Some(sk) = slot {
            let sv = self
                .rpc_call(
                    "eth_getStorageAt",
                    serde_json::json!([&addr_s, format!("{sk:#x}"), &tag]),
                )
                .await?;
            sv.as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(B256::ZERO)
        } else {
            B256::ZERO
        };

        let nonce = parse_hex_u64(nonce_v.as_str().unwrap_or("0x0"))?;
        let bal = parse_hex_u256(bal_v.as_str().unwrap_or("0x0"))?;
        let code_hex = code_v.as_str().unwrap_or("0x").trim_start_matches("0x");
        let code = Bytes::from(hex::decode(code_hex).unwrap_or_default());
        Ok((nonce, bal, code, slot_val))
    }
}

fn parse_hex_u64(s: &str) -> Result<u64, SourceError> {
    let trimmed = s.trim_start_matches("0x");
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 16).map_err(|e| SourceError::Decode(e.to_string()))
}

fn parse_hex_u128(s: &str) -> Result<u128, SourceError> {
    let trimmed = s.trim_start_matches("0x");
    if trimmed.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(trimmed, 16).map_err(|e| SourceError::Decode(e.to_string()))
}

fn parse_hex_u256(s: &str) -> Result<U256, SourceError> {
    let trimmed = s.trim_start_matches("0x");
    if trimmed.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str_radix(trimmed, 16).map_err(|e| SourceError::Decode(e.to_string()))
}

fn parse_block_ref(chain_id: u64, v: &serde_json::Value) -> Result<BlockRef, SourceError> {
    let num = parse_hex_u64(v.get("number").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let hash: B256 = v
        .get("hash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| SourceError::Decode("missing block hash".into()))?
        .parse()
        .map_err(|_| SourceError::Decode("invalid block hash".into()))?;
    let parent_hash: B256 = v
        .get("parentHash")
        .and_then(|x| x.as_str())
        .unwrap_or("0x0000000000000000000000000000000000000000000000000000000000000000")
        .parse()
        .map_err(|_| SourceError::Decode("invalid parentHash".into()))?;
    let timestamp = parse_hex_u64(v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    Ok(BlockRef {
        chain_id,
        number: num,
        hash,
        parent_hash,
        timestamp,
    })
}

fn parse_rpc_receipt(
    chain_id: u64,
    block_number: u64,
    v: &serde_json::Value,
) -> Result<RpcReceipt, SourceError> {
    let tx_hash: B256 = v
        .get("transactionHash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| SourceError::Decode("missing receipt transactionHash".into()))?
        .parse()
        .map_err(|_| SourceError::Decode("invalid receipt tx hash".into()))?;
    let tx_type = parse_hex_u64(v.get("type").and_then(|x| x.as_str()).unwrap_or("0x0"))? as u8;
    let status = parse_hex_u64(v.get("status").and_then(|x| x.as_str()).unwrap_or("0x1"))? as u8;
    let gas_used = parse_hex_u64(v.get("gasUsed").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let cumulative_gas_used = parse_hex_u64(
        v.get("cumulativeGasUsed")
            .and_then(|x| x.as_str())
            .unwrap_or("0x0"),
    )?;
    let effective_gas_price = parse_hex_u128(
        v.get("effectiveGasPrice")
            .and_then(|x| x.as_str())
            .unwrap_or("0x0"),
    )?;
    let from: Address = v
        .get("from")
        .and_then(|x| x.as_str())
        .unwrap_or("0x0000000000000000000000000000000000000000")
        .parse()
        .unwrap_or(Address::ZERO);
    let bloom_hex = v
        .get("logsBloom")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim_start_matches("0x");
    let mut logs_bloom = Bloom::ZERO;
    if let Ok(b) = hex::decode(bloom_hex)
        && b.len() == 256
    {
        logs_bloom.0.0.copy_from_slice(&b);
    }

    let mut logs = Vec::new();
    if let Some(arr) = v.get("logs").and_then(|x| x.as_array()) {
        for item in arr {
            let addr: Address = item
                .get("address")
                .and_then(|x| x.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(Address::ZERO);
            let tx_index = parse_hex_u64(
                item.get("transactionIndex")
                    .and_then(|x| x.as_str())
                    .unwrap_or("0x0"),
            )? as u32;
            let log_index = parse_hex_u64(
                item.get("logIndex")
                    .and_then(|x| x.as_str())
                    .unwrap_or("0x0"),
            )? as u32;
            let topics = item
                .get("topics")
                .and_then(|t| t.as_array())
                .map(|ts| {
                    ts.iter()
                        .filter_map(|t| t.as_str().and_then(|s| s.parse::<B256>().ok()))
                        .collect()
                })
                .unwrap_or_default();
            let data_hex = item
                .get("data")
                .and_then(|x| x.as_str())
                .unwrap_or("0x")
                .trim_start_matches("0x");
            let data = Bytes::from(hex::decode(data_hex).unwrap_or_default());
            logs.push(LogRecord {
                chain_id,
                address: addr,
                block_number,
                tx_index,
                log_index,
                topics,
                data,
            });
        }
    }

    let deposit_nonce = v
        .get("depositNonce")
        .and_then(|x| x.as_str())
        .and_then(|s| parse_hex_u64(s).ok());
    let deposit_receipt_version = v
        .get("depositReceiptVersion")
        .and_then(|x| x.as_str())
        .and_then(|s| parse_hex_u64(s).ok());

    Ok(RpcReceipt {
        tx_hash,
        tx_type,
        status,
        gas_used,
        cumulative_gas_used,
        effective_gas_price,
        logs_bloom,
        logs,
        from,
        deposit_nonce,
        deposit_receipt_version,
    })
}

/// Re-encodes a JSON-RPC block (with full transactions) into canonical RLP for C++ decode fallback (PRD §2).
pub fn reencode_rpc_block_rlp(blk: &serde_json::Value) -> Result<Bytes, SourceError> {
    let mut hdr_body = Vec::new();
    let push_b32 = |key: &str, out: &mut Vec<u8>| -> Result<(), SourceError> {
        let s = blk
            .get(key)
            .and_then(|x| x.as_str())
            .ok_or_else(|| SourceError::Decode(format!("missing header field {key}")))?;
        let b: B256 = s
            .parse()
            .map_err(|_| SourceError::Decode(format!("bad {key}")))?;
        b.encode(out);
        Ok(())
    };
    let push_addr = |key: &str, out: &mut Vec<u8>| -> Result<(), SourceError> {
        let s = blk
            .get(key)
            .and_then(|x| x.as_str())
            .unwrap_or("0x0000000000000000000000000000000000000000");
        let a: Address = s
            .parse()
            .map_err(|_| SourceError::Decode(format!("bad {key}")))?;
        a.encode(out);
        Ok(())
    };
    let push_u64 = |key: &str, out: &mut Vec<u8>| -> Result<(), SourceError> {
        let s = blk.get(key).and_then(|x| x.as_str()).unwrap_or("0x0");
        let v = parse_hex_u64(s)?;
        v.encode(out);
        Ok(())
    };

    push_b32("parentHash", &mut hdr_body)?;
    push_b32("sha3Uncles", &mut hdr_body)?;
    push_addr("miner", &mut hdr_body)?;
    push_b32("stateRoot", &mut hdr_body)?;
    push_b32("transactionsRoot", &mut hdr_body)?;
    push_b32("receiptsRoot", &mut hdr_body)?;

    let bloom_hex = blk
        .get("logsBloom")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim_start_matches("0x");
    let bloom_bytes = hex::decode(bloom_hex).unwrap_or_else(|_| vec![0u8; 256]);
    bloom_bytes.as_slice().encode(&mut hdr_body);

    push_u64("difficulty", &mut hdr_body)?;
    push_u64("number", &mut hdr_body)?;
    push_u64("gasLimit", &mut hdr_body)?;
    push_u64("gasUsed", &mut hdr_body)?;
    push_u64("timestamp", &mut hdr_body)?;

    let extra_hex = blk
        .get("extraData")
        .and_then(|x| x.as_str())
        .unwrap_or("0x")
        .trim_start_matches("0x");
    let extra = hex::decode(extra_hex).unwrap_or_default();
    extra.as_slice().encode(&mut hdr_body);

    push_b32("mixHash", &mut hdr_body)?;
    let nonce_hex = blk
        .get("nonce")
        .and_then(|x| x.as_str())
        .unwrap_or("0x0000000000000000")
        .trim_start_matches("0x");
    let mut nonce8 = [0u8; 8];
    if let Ok(nb) = hex::decode(nonce_hex)
        && nb.len() <= 8
    {
        nonce8[8 - nb.len()..].copy_from_slice(&nb);
    }
    nonce8.as_slice().encode(&mut hdr_body);

    if let Some(bf) = blk.get("baseFeePerGas").and_then(|x| x.as_str()) {
        parse_hex_u128(bf)?.encode(&mut hdr_body);
    }
    if let Some(wr) = blk.get("withdrawalsRoot").and_then(|x| x.as_str()) {
        let w: B256 = wr
            .parse()
            .map_err(|_| SourceError::Decode("bad withdrawalsRoot".into()))?;
        w.encode(&mut hdr_body);
    }
    if let Some(bgu) = blk.get("blobGasUsed").and_then(|x| x.as_str()) {
        parse_hex_u64(bgu)?.encode(&mut hdr_body);
    }
    if let Some(ebg) = blk.get("excessBlobGas").and_then(|x| x.as_str()) {
        parse_hex_u64(ebg)?.encode(&mut hdr_body);
    }
    if let Some(pbr) = blk.get("parentBeaconBlockRoot").and_then(|x| x.as_str()) {
        let p: B256 = pbr
            .parse()
            .map_err(|_| SourceError::Decode("bad parentBeaconBlockRoot".into()))?;
        p.encode(&mut hdr_body);
    }
    if let Some(req) = blk.get("requestsHash").and_then(|x| x.as_str()) {
        let r: B256 = req
            .parse()
            .map_err(|_| SourceError::Decode("bad requestsHash".into()))?;
        r.encode(&mut hdr_body);
    }
    if let Some(bal) = blk.get("blockAccessListHash").and_then(|x| x.as_str()) {
        let b: B256 = bal
            .parse()
            .map_err(|_| SourceError::Decode("bad blockAccessListHash".into()))?;
        b.encode(&mut hdr_body);
    }
    if let Some(slot) = blk.get("slotNumber").and_then(|x| x.as_str()) {
        parse_hex_u64(slot)?.encode(&mut hdr_body);
    }

    // Encode transactions list
    let mut txs_payload = Vec::new();
    if let Some(arr) = blk.get("transactions").and_then(|x| x.as_array()) {
        for tx_val in arr {
            let raw_tx = encode_rpc_tx_rlp(tx_val)?;
            if raw_tx.first().copied().unwrap_or(0) >= 0xc0 {
                txs_payload.extend_from_slice(&raw_tx);
            } else {
                raw_tx.as_slice().encode(&mut txs_payload);
            }
        }
    }

    let mut block_body = Vec::new();
    RlpHeader {
        list: true,
        payload_length: hdr_body.len(),
    }
    .encode(&mut block_body);
    block_body.extend_from_slice(&hdr_body);

    RlpHeader {
        list: true,
        payload_length: txs_payload.len(),
    }
    .encode(&mut block_body);
    block_body.extend_from_slice(&txs_payload);

    // empty ommers
    RlpHeader {
        list: true,
        payload_length: 0,
    }
    .encode(&mut block_body);

    // withdrawals list if present
    if blk.get("withdrawals").and_then(|w| w.as_array()).is_some() {
        let mut ws_payload = Vec::new();
        for w in blk["withdrawals"].as_array().unwrap() {
            let mut item = Vec::new();
            parse_hex_u64(w.get("index").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                .encode(&mut item);
            parse_hex_u64(
                w.get("validatorIndex")
                    .and_then(|x| x.as_str())
                    .unwrap_or("0x0"),
            )?
            .encode(&mut item);
            let addr: Address = w
                .get("address")
                .and_then(|x| x.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(Address::ZERO);
            addr.encode(&mut item);
            parse_hex_u64(w.get("amount").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                .encode(&mut item);
            RlpHeader {
                list: true,
                payload_length: item.len(),
            }
            .encode(&mut ws_payload);
            ws_payload.extend_from_slice(&item);
        }
        RlpHeader {
            list: true,
            payload_length: ws_payload.len(),
        }
        .encode(&mut block_body);
        block_body.extend_from_slice(&ws_payload);
    }

    let mut out = Vec::new();
    RlpHeader {
        list: true,
        payload_length: block_body.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&block_body);
    Ok(Bytes::from(out))
}

fn encode_rpc_tx_rlp(v: &serde_json::Value) -> Result<Vec<u8>, SourceError> {
    let tx_type = parse_hex_u64(v.get("type").and_then(|x| x.as_str()).unwrap_or("0x0"))? as u8;
    if tx_type == 0x7e {
        // OP-Stack Deposit tx: 0x7e || RLP([sourceHash, from, to, mint, value, gas, isSystemTx, input])
        let src_h: B256 = v
            .get("sourceHash")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(B256::ZERO);
        let from_a: Address = v
            .get("from")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(Address::ZERO);
        let to_opt: Option<Address> = v
            .get("to")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok());
        let mint = parse_hex_u128(v.get("mint").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        let val = parse_hex_u256(v.get("value").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        let gl = parse_hex_u64(v.get("gas").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        let is_sys = v
            .get("isSystemTx")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let data = hex::decode(
            v.get("input")
                .and_then(|x| x.as_str())
                .unwrap_or("0x")
                .trim_start_matches("0x"),
        )
        .unwrap_or_default();
        let mut body = Vec::new();
        src_h.encode(&mut body);
        from_a.encode(&mut body);
        if let Some(to) = to_opt {
            to.encode(&mut body);
        } else {
            b"".as_slice().encode(&mut body);
        }
        mint.encode(&mut body);
        val.encode(&mut body);
        gl.encode(&mut body);
        is_sys.encode(&mut body);
        data.as_slice().encode(&mut body);
        let mut out = vec![0x7e];
        RlpHeader {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&body);
        return Ok(out);
    }

    let nonce = parse_hex_u64(v.get("nonce").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let gas_limit = parse_hex_u64(v.get("gas").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let value = parse_hex_u256(v.get("value").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let data = hex::decode(
        v.get("input")
            .and_then(|x| x.as_str())
            .unwrap_or("0x")
            .trim_start_matches("0x"),
    )
    .unwrap_or_default();
    let to_opt: Option<Address> = v
        .get("to")
        .and_then(|x| x.as_str())
        .and_then(|s| s.parse().ok());
    let r = parse_hex_u256(v.get("r").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let s = parse_hex_u256(v.get("s").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
    let y_or_v = parse_hex_u64(
        v.get("yParity")
            .or_else(|| v.get("v"))
            .and_then(|x| x.as_str())
            .unwrap_or("0x0"),
    )?;
    let chain_id = parse_hex_u64(v.get("chainId").and_then(|x| x.as_str()).unwrap_or("0x1"))?;

    let mut body = Vec::new();
    if tx_type == 0 {
        let gp = parse_hex_u128(v.get("gasPrice").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        nonce.encode(&mut body);
        gp.encode(&mut body);
        gas_limit.encode(&mut body);
        if let Some(to) = to_opt {
            to.encode(&mut body);
        } else {
            b"".as_slice().encode(&mut body);
        }
        value.encode(&mut body);
        data.as_slice().encode(&mut body);
        y_or_v.encode(&mut body);
        r.encode(&mut body);
        s.encode(&mut body);
        let mut out = Vec::new();
        RlpHeader {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&body);
        return Ok(out);
    }

    chain_id.encode(&mut body);
    nonce.encode(&mut body);
    if tx_type == 1 {
        let gp = parse_hex_u128(v.get("gasPrice").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        gp.encode(&mut body);
    } else {
        let mp = parse_hex_u128(
            v.get("maxPriorityFeePerGas")
                .and_then(|x| x.as_str())
                .unwrap_or("0x0"),
        )?;
        let mf = parse_hex_u128(
            v.get("maxFeePerGas")
                .and_then(|x| x.as_str())
                .unwrap_or("0x0"),
        )?;
        mp.encode(&mut body);
        mf.encode(&mut body);
    }
    gas_limit.encode(&mut body);
    if let Some(to) = to_opt {
        to.encode(&mut body);
    } else {
        b"".as_slice().encode(&mut body);
    }
    value.encode(&mut body);
    data.as_slice().encode(&mut body);

    // Encode actual accessList entries when present
    let mut al_payload = Vec::new();
    if let Some(al) = v.get("accessList").and_then(|x| x.as_array()) {
        for item in al {
            let mut item_body = Vec::new();
            let addr: Address = item
                .get("address")
                .and_then(|x| x.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(Address::ZERO);
            addr.encode(&mut item_body);
            let mut keys_payload = Vec::new();
            if let Some(keys) = item.get("storageKeys").and_then(|x| x.as_array()) {
                for k in keys {
                    if let Some(ks) = k.as_str()
                        && let Ok(kb) = ks.parse::<B256>()
                    {
                        kb.encode(&mut keys_payload);
                    }
                }
            }
            RlpHeader {
                list: true,
                payload_length: keys_payload.len(),
            }
            .encode(&mut item_body);
            item_body.extend_from_slice(&keys_payload);
            RlpHeader {
                list: true,
                payload_length: item_body.len(),
            }
            .encode(&mut al_payload);
            al_payload.extend_from_slice(&item_body);
        }
    }
    RlpHeader {
        list: true,
        payload_length: al_payload.len(),
    }
    .encode(&mut body);
    body.extend_from_slice(&al_payload);

    if tx_type == 3 {
        let mb = parse_hex_u128(
            v.get("maxFeePerBlobGas")
                .and_then(|x| x.as_str())
                .unwrap_or("0x0"),
        )?;
        mb.encode(&mut body);
        let mut bh_payload = Vec::new();
        if let Some(bhs) = v.get("blobVersionedHashes").and_then(|x| x.as_array()) {
            for h in bhs {
                if let Some(hs) = h.as_str()
                    && let Ok(hb) = hs.parse::<B256>()
                {
                    hb.encode(&mut bh_payload);
                }
            }
        }
        RlpHeader {
            list: true,
            payload_length: bh_payload.len(),
        }
        .encode(&mut body);
        body.extend_from_slice(&bh_payload);
    } else if tx_type == 4 {
        let mut auth_payload = Vec::new();
        if let Some(auths) = v.get("authorizationList").and_then(|x| x.as_array()) {
            for a in auths {
                let mut ab = Vec::new();
                parse_hex_u64(a.get("chainId").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                    .encode(&mut ab);
                let addr: Address = a
                    .get("address")
                    .and_then(|x| x.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(Address::ZERO);
                addr.encode(&mut ab);
                parse_hex_u64(a.get("nonce").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                    .encode(&mut ab);
                parse_hex_u64(a.get("yParity").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                    .encode(&mut ab);
                parse_hex_u256(a.get("r").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                    .encode(&mut ab);
                parse_hex_u256(a.get("s").and_then(|x| x.as_str()).unwrap_or("0x0"))?
                    .encode(&mut ab);
                RlpHeader {
                    list: true,
                    payload_length: ab.len(),
                }
                .encode(&mut auth_payload);
                auth_payload.extend_from_slice(&ab);
            }
        }
        RlpHeader {
            list: true,
            payload_length: auth_payload.len(),
        }
        .encode(&mut body);
        body.extend_from_slice(&auth_payload);
    }

    y_or_v.encode(&mut body);
    r.encode(&mut body);
    s.encode(&mut body);

    let mut out = vec![tx_type];
    RlpHeader {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&body);
    Ok(out)
}

fn parse_execution_witness(
    block: BlockRef,
    v: serde_json::Value,
    method: &str,
) -> Result<RawWitness, SourceError> {
    let mut nodes = Vec::new();
    if let Some(arr) = v.get("state").and_then(|s| s.as_array()) {
        for item in arr {
            if let Some(hex_s) = item.as_str()
                && let Ok(bytes) = hex::decode(hex_s.trim_start_matches("0x"))
            {
                nodes.push(Bytes::from(bytes));
            }
        }
    }
    Ok(RawWitness {
        block_number: block.number,
        parent_hash: block.parent_hash,
        accounts: Vec::new(),
        trie_nodes: nodes,
        source_method: method.to_string(),
    })
}

fn parse_prestate_witness(
    block: BlockRef,
    v: serde_json::Value,
) -> Result<RawWitness, SourceError> {
    let mut accts = BTreeMap::<Address, WitnessAccount>::new();
    if let Some(arr) = v.as_array() {
        for tx_trace in arr {
            if let Some(obj) = tx_trace.get("result").and_then(|r| r.as_object()) {
                for (addr_s, state_v) in obj {
                    let Ok(addr) = addr_s.parse::<Address>() else {
                        continue;
                    };
                    let nonce = state_v
                        .get("nonce")
                        .and_then(|n| {
                            n.as_u64()
                                .or_else(|| n.as_str().and_then(|s| parse_hex_u64(s).ok()))
                        })
                        .unwrap_or(0);
                    let entry = accts.entry(addr).or_insert_with(|| WitnessAccount {
                        address: addr,
                        nonce,
                        balance: state_v
                            .get("balance")
                            .and_then(|b| b.as_str())
                            .and_then(|s| parse_hex_u256(s).ok())
                            .unwrap_or(U256::ZERO),
                        code: state_v
                            .get("code")
                            .and_then(|c| c.as_str())
                            .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
                            .map(Bytes::from)
                            .unwrap_or_default(),
                        storage: BTreeMap::new(),
                    });
                    if let Some(st) = state_v.get("storage").and_then(|s| s.as_object()) {
                        for (k, val) in st {
                            if let (Ok(kb), Some(vs)) = (k.parse::<B256>(), val.as_str())
                                && let Ok(vb) = vs.parse::<B256>()
                            {
                                entry.storage.entry(kb).or_insert(vb);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(RawWitness {
        block_number: block.number,
        parent_hash: block.parent_hash,
        accounts: accts.into_values().collect(),
        trie_nodes: Vec::new(),
        source_method: "prestateTracer".to_string(),
    })
}

/// Beacon API & MEV-Boost Relay side ingester (PRD §2, §10).
pub struct SideIngester {
    http: reqwest::Client,
}

impl SideIngester {
    pub fn new() -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("reqwest client"),
        }
    }

    pub async fn fetch_beacon_slot(
        &self,
        beacon_url: &SecretUrl,
        chain_id: u64,
        slot: u64,
    ) -> Result<SlotRecord, SourceError> {
        let url = format!(
            "{}/eth/v2/beacon/blocks/{slot}",
            beacon_url.expose().trim_end_matches('/')
        );
        let resp = self.http.get(url).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(SlotRecord {
                chain_id,
                slot,
                proposer_index: None,
                beacon_root: None,
                payload_status: PayloadStatus::Skipped,
                builder_index: None,
                bid_value_wei: None,
            });
        }
        let v: serde_json::Value = resp.json().await?;
        let msg = &v["data"]["message"];
        let proposer_index = msg["proposer_index"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok());
        let has_payload = msg["body"]["execution_payload"].is_object()
            || msg["body"]["execution_payload_header"].is_object();
        let builder_index = msg["body"]["signed_execution_payload_bid"]["message"]["builder_index"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok());
        let bid_value_wei = msg["body"]["signed_execution_payload_bid"]["message"]["value"]
            .as_str()
            .and_then(|s| s.parse::<u128>().ok());

        Ok(SlotRecord {
            chain_id,
            slot,
            proposer_index,
            beacon_root: None,
            payload_status: if has_payload {
                PayloadStatus::Full
            } else {
                PayloadStatus::Empty
            },
            builder_index,
            bid_value_wei,
        })
    }

    pub async fn fetch_relay_delivered(
        &self,
        relay_url: &SecretUrl,
        slot: u64,
    ) -> Result<Vec<serde_json::Value>, SourceError> {
        let url = format!(
            "{}/relay/v1/data/bidtraces/proposer_payload_delivered?slot={slot}",
            relay_url.expose().trim_end_matches('/')
        );
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        Ok(resp.json().await.unwrap_or_default())
    }

    pub async fn fetch_relay_bids(
        &self,
        relay_url: &SecretUrl,
        slot: u64,
    ) -> Result<Vec<serde_json::Value>, SourceError> {
        let url = format!(
            "{}/relay/v1/data/bidtraces/builder_blocks_received?slot={slot}",
            relay_url.expose().trim_end_matches('/')
        );
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        Ok(resp.json().await.unwrap_or_default())
    }

    /// Reads Flashbots Mempool Dumpster / Xatu Parquet sighting files (PRD §2).
    pub fn read_mempool_parquet(path: &Path) -> Result<Vec<SightingRecord>, SourceError> {
        let file = File::open(path)?;
        let reader =
            SerializedFileReader::new(file).map_err(|e| SourceError::Decode(e.to_string()))?;
        let mut out = Vec::new();
        for row_res in reader
            .get_row_iter(None)
            .map_err(|e| SourceError::Decode(e.to_string()))?
        {
            let row = row_res.map_err(|e| SourceError::Decode(e.to_string()))?;
            let mut hash_str = None::<String>;
            let mut source_str = "mempool_dumpster".to_string();
            let mut ts_ms = 0i64;
            for (name, field) in row.get_column_iter() {
                match name.as_str() {
                    "hash" | "tx_hash" => {
                        hash_str = Some(field.to_string().trim_matches('"').to_string());
                    }
                    "source" | "source_id" | "sources" => {
                        source_str = field.to_string().trim_matches('"').to_string();
                    }
                    "timestamp_ms" | "first_seen_ms" | "timestamp" => {
                        if let Ok(v) = field.to_string().parse::<i64>() {
                            ts_ms = v;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(hs) = hash_str
                && let Ok(tx_hash) = hs.parse::<B256>()
            {
                out.push(SightingRecord {
                    tx_hash,
                    source_id: source_str,
                    first_seen_ms: ts_ms,
                });
            }
        }
        Ok(out)
    }
}

impl Default for SideIngester {
    fn default() -> Self {
        Self::new()
    }
}

/// Measures fetch latency histogram summary for benchmarking (PRD §16).
pub async fn measure_rpc_latency_ms(src: &RpcChainSource, samples: usize) -> Vec<f64> {
    let mut out = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let _ = src.rpc_call("eth_blockNumber", serde_json::json!([])).await;
        out.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    out
}
