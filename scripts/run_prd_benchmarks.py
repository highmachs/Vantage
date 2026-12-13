"""Real empirical verification of Vantage PRD acceptance criteria:
- w10k (10,000 blocks) on Anvil Amsterdam: AC01, AC02, AC05, AC06, AC13, AC15, AC16
- R7 Osaka vs Amsterdam gas delta (21,000 vs 204,600 = +183,600)
- Live Sepolia D3/AC07 verification (EIP-7843 slotNumber, EIP-7708 logs, EIP-8037 gas)
- Live Flashbots Relay D7/AC11 25-slot block_hash agreement vs Ethereum Mainnet
"""
import ctypes
from ctypes import wintypes
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from env_loader import require_env

ROOT = Path(__file__).resolve().parent.parent
VANTAGE = ROOT / "target" / "debug" / ("vantage.exe" if os.name == "nt" else "vantage")
ANVIL = require_env("VANTAGE_ANVIL_BIN")
CAST = require_env("VANTAGE_CAST_BIN")
PK0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
FRESH_ADDR = "0x000000000000000000000000000000000000bEEF"
PK_TARGET = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]

def ch_query(sql: str) -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:8123/?database=vantage&user=vantage&password=vantage_dev_password",
        data=sql.encode("utf-8"),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8").strip()

def rpc(url: str, method: str, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": params or [], "id": 1}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "vantage-bench/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.loads(r.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]

def get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "vantage-bench/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

def wait_rpc(url: str):
    for _ in range(50):
        try:
            rpc(url, "eth_blockNumber")
            return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"RPC did not come up at {url}")

def run_with_peak_rss(cmd, env):
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    peak_rss = 0
    if os.name == "nt":
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        handle = int(proc._handle)
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        while proc.poll() is None:
            if psapi.GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(pmc), pmc.cb):
                peak_rss = max(peak_rss, pmc.PeakWorkingSetSize)
            time.sleep(0.1)
        if psapi.GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(pmc), pmc.cb):
            peak_rss = max(peak_rss, pmc.PeakWorkingSetSize)
    out, err = proc.communicate()
    dt = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(map(str, cmd))}\nSTDOUT:\n{out}\nSTDERR:\n{err}")
    return out, err, peak_rss, dt

def dir_bytes(p: Path) -> int:
    if not p.exists():
        return 0
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())

def main():
    assert VANTAGE.exists(), f"missing {VANTAGE}"
    tmp = ROOT / "target" / "bench_10k_tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)

    chain_cfg = tmp / "anvil_amsterdam.toml"
    chain_cfg.write_text("""chain_id = 31337
name = "anvil_amsterdam"
block_time_secs = 12
builder_model = "mev_boost"

[[forks]]
fork_id = 2
name = "amsterdam"
timestamp = 0
tx_gas_cap = 16777216
has_blob_fields = true
has_bal_hash = true
has_slot_number = true
eth_transfer_logs = true
state_gas_split = true
new_account_transfer_gas = 204600
""", encoding="utf-8")

    cfg_path = tmp / "vantage.toml"
    cfg_path.write_text(f"""[chain]
profile = "{str(chain_cfg).replace(chr(92), '/')}"
scale_factor = 1

[paths]
data_dir = "{str(tmp / 'data').replace(chr(92), '/')}"
labels_file = "labels/mainnet_routers_pools_builders.json"

[clickhouse]
url = "http://127.0.0.1:8123"
database = "vantage"
user = "vantage"
password = "vantage_dev_password"

[limits]
disk_quota_gib = 50
memory_budget_gib = 8
queue_bytes_mib = 512
replay_workers = 4
store_max_write_mib_s = 80
batch_blocks = 250
batch_bytes_mib = 32
retention_slack = 0.10

[replay]
max_blocks_per_run = 100
max_tx_per_block = 500
max_wall_seconds_per_block = 30
memory_per_worker_mib = 512
rpc_miss_budget = 50
threads = 4

[api]
bind = "127.0.0.1:18789"
bearer_token = "bench-token"
""", encoding="utf-8")

    for tbl in [
        "run", "block", "tx", "log", "slot", "sighting", "relay_delivery", "bid_trace",
        "replay_result", "order_stats", "mev_finding", "sim_block", "sim_tx", "pbs_eval", "il_sweep_result"
    ]:
        ch_query(f"TRUNCATE TABLE IF EXISTS vantage.{tbl}")

    anvil_ams = subprocess.Popen(
        [ANVIL, "--hardfork", "amsterdam", "--port", "18547", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    anvil_osaka = subprocess.Popen(
        [ANVIL, "--hardfork", "osaka", "--port", "18548", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    results = {}
    try:
        rpc_ams = "http://127.0.0.1:18547"
        rpc_osaka = "http://127.0.0.1:18548"
        wait_rpc(rpc_ams)
        wait_rpc(rpc_osaka)

        # R7 live fork test: Osaka vs Amsterdam transfer to empty account
        out_osaka = subprocess.check_output(
            [CAST, "send", FRESH_ADDR, "--value", "1wei", "--private-key", PK0, "--rpc-url", rpc_osaka, "--json"],
            text=True
        )
        out_ams0 = subprocess.check_output(
            [CAST, "send", FRESH_ADDR, "--value", "1wei", "--private-key", PK0, "--rpc-url", rpc_ams, "--json"],
            text=True
        )
        gas_osaka = int(json.loads(out_osaka)["gasUsed"], 16) if str(json.loads(out_osaka)["gasUsed"]).startswith("0x") else int(json.loads(out_osaka)["gasUsed"])
        gas_ams = int(json.loads(out_ams0)["gasUsed"], 16) if str(json.loads(out_ams0)["gasUsed"]).startswith("0x") else int(json.loads(out_ams0)["gasUsed"])
        results["r7_osaka_vs_amsterdam"] = {
            "osaka_gas": gas_osaka,
            "amsterdam_gas": gas_ams,
            "delta": gas_ams - gas_osaka,
        }
        assert gas_osaka == 21_000 and gas_ams == 204_600, f"R7 mismatch: {results['r7_osaka_vs_amsterdam']}"

        # Seed 4 more real txs + fast-mine 9995 blocks => 10,000 blocks total (1..=10000)
        for _ in range(4):
            subprocess.check_call(
                [CAST, "send", PK_TARGET, "--value", "1000wei", "--private-key", PK0, "--rpc-url", rpc_ams],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        rpc(rpc_ams, "anvil_mine", [9995, 12])
        head = int(rpc(rpc_ams, "eth_blockNumber"), 16)
        assert head == 10000, f"expected head 10000, got {head}"

        env = os.environ.copy()
        env["VANTAGE_RPC_URL"] = rpc_ams

        base = [str(VANTAGE), "--config", str(cfg_path)]
        subprocess.check_call(base + ["init"], cwd=ROOT, env=env)
        subprocess.check_call(base + ["doctor"], cwd=ROOT, env=env)

        plan_file = tmp / "plan_10k.json"
        out_plan, _, _, dt_plan = run_with_peak_rss(
            base + ["plan", "--window", "w10k", "--end", "10000", "--out", str(plan_file)], env
        )
        manifest = json.loads(plan_file.read_text(encoding="utf-8"))
        assert len(manifest["block_hashes"]) == 10000

        out_ing, _, peak_rss_ing, dt_ing = run_with_peak_rss(
            base + ["ingest", "run", "--plan", str(plan_file), "--stages", "fetch,verify,decode,store"], env
        )
        disk_actual = dir_bytes(tmp / "data")
        results["w10k_ingest"] = {
            "blocks": 10000,
            "plan_secs": round(dt_plan, 2),
            "ingest_secs": round(dt_ing, 2),
            "blocks_per_sec": round(10000.0 / dt_ing, 2),
            "peak_rss_mib": round(peak_rss_ing / (1024 * 1024), 2),
            "disk_data_mib": round(disk_actual / (1024 * 1024), 2),
            "stdout": out_ing.strip().splitlines()[-1] if out_ing.strip() else "",
        }
        assert peak_rss_ing <= 8 * 1024 * 1024 * 1024, "Peak RSS exceeded 8 GiB!"

        # Verify ClickHouse row count == 10,000
        ch_cnt = ch_query("SELECT count() FROM vantage.block FINAL")
        results["w10k_clickhouse_block_count"] = int(ch_cnt)
        assert int(ch_cnt) == 10000, f"expected 10000 blocks in CH, got {ch_cnt}"

        # Replay last 11 blocks (9990..=10000) with both engines
        out_rep, _, peak_rss_rep, dt_rep = run_with_peak_rss(
            base + ["replay", "run", "--run", manifest["run_id"], "--blocks", "9990-10000", "--engine", "both", "--min-level", "L3"],
            env
        )
        results["w10k_replay_sample"] = {
            "secs": round(dt_rep, 2),
            "peak_rss_mib": round(peak_rss_rep / (1024 * 1024), 2),
            "stdout": out_rep.strip().splitlines()[-1] if out_rep.strip() else "",
        }

        # Run all CLI benchmark suites against the 10k ClickHouse dataset
        benches = {}
        for suite in ["query", "decode", "replay", "ingest", "order", "sim"]:
            bout, _, _, _ = run_with_peak_rss(base + ["bench", "run", "--suite", suite], env)
            last_line = bout.strip().splitlines()[-1]
            marker = "Wrote benchmark result to "
            fpath = Path(last_line.split(marker, 1)[1].strip()) if marker in last_line else Path(last_line)
            if not fpath.is_absolute():
                fpath = ROOT / fpath
            benches[suite] = json.loads(fpath.read_text(encoding="utf-8"))
        results["cli_benches"] = benches
        q_times = sorted(float(ms) for _, ms in benches["query"]["detail"])
        q_p95 = q_times[min(len(q_times) - 1, int(0.95 * len(q_times)))]
        results["query_p95_ms"] = round(q_p95, 2)
        assert q_p95 <= 2000.0, f"Query p95 exceeded 2s: {q_p95}"

        # Live Sepolia D3/AC07 verification (publicnode)
        sepolia_url = "https://ethereum-sepolia-rpc.publicnode.com"
        sep_blocks = {}
        for bn in [11856337, 12267482, 12267483]:
            b = rpc(sepolia_url, "eth_getBlockByNumber", [hex(bn), True])
            recs = rpc(sepolia_url, "eth_getBlockReceipts", [hex(bn)])
            sep_blocks[str(bn)] = {
                "hash": b["hash"],
                "slotNumber": b.get("slotNumber"),
                "gasUsed": int(b["gasUsed"], 16),
                "tx_count": len(b["transactions"]),
                "receipt_count": len(recs),
                "last_cum_gas": int(recs[-1]["cumulativeGasUsed"], 16) if recs else 0,
            }
        # Verify EIP-7708 transfer log in 12267482 tx 77
        recs_482 = rpc(sepolia_url, "eth_getBlockReceipts", [hex(12267482)])
        fffe_logs = [
            lg for r in recs_482 for lg in r["logs"]
            if lg["address"].lower() == "0xfffffffffffffffffffffffffffffffffffffffe"
        ]
        sep_blocks["12267482"]["eip7708_log_count"] = len(fffe_logs)
        results["live_sepolia_d3_ac07"] = sep_blocks
        assert sep_blocks["11856337"]["slotNumber"] is not None
        assert sep_blocks["12267482"]["eip7708_log_count"] > 0

        # Live Flashbots Relay 25-slot D7 / AC11 agreement vs Mainnet RPC
        delivered = get_json("https://boost-relay.flashbots.net/relay/v1/data/bidtraces/proposer_payload_delivered?limit=25")
        mainnet_url = "https://ethereum-rpc.publicnode.com"
        matched = 0
        checked = 0
        for item in delivered[:25]:
            bn = int(item["block_number"])
            relay_hash = item["block_hash"].lower()
            blk = rpc(mainnet_url, "eth_getBlockByNumber", [hex(bn), False])
            if blk and blk["hash"].lower() == relay_hash:
                matched += 1
            checked += 1
        agreement = matched / max(1, checked)
        results["live_flashbots_d7_ac11"] = {
            "checked": checked,
            "matched": matched,
            "agreement_pct": round(agreement * 100.0, 2),
        }
        assert agreement >= 0.99, f"Flashbots agreement below 99%: {results['live_flashbots_d7_ac11']}"

        out_path = ROOT / "target" / "prd_benchmarks_results.json"
        out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(json.dumps(results, indent=2))
    finally:
        anvil_ams.terminate()
        anvil_osaka.terminate()

if __name__ == "__main__":
    main()
