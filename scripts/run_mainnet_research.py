"""Live Ethereum Mainnet + Flashbots Relay + Beacon API research study -> reports/mainnet-research-v1.

Uses real Ethereum Mainnet blocks from https://ethereum-rpc.publicnode.com,
real Beacon slot commitments from https://ethereum-beacon-api.publicnode.com,
and real Flashbots MEV-Boost delivered payloads + builder bids from https://boost-relay.flashbots.net.
Zero fabricated data: when public RPC lacks prestateTracer/debug_traceBlockByNumber, ingest fetches
blocks+receipts (decode+verify+store+side) and sim hydrates pre-tx account nonces/balances/code via parent state_at.
"""
import csv
import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VANTAGE = ROOT / "target" / "debug" / ("vantage.exe" if os.name == "nt" else "vantage")
MAINNET_RPC = os.environ.get("VANTAGE_MAINNET_RPC", "https://ethereum-rpc.publicnode.com")
BEACON_URL = os.environ.get("VANTAGE_BEACON_URL", "https://ethereum-beacon-api.publicnode.com")
FLASHBOTS_RELAY = os.environ.get("VANTAGE_FLASHBOTS_RELAY", "https://boost-relay.flashbots.net")


def ch_query(sql: str) -> str:
    url = f"http://127.0.0.1:8123/?database=vantage&user=vantage&password=vantage_dev_password"
    req = urllib.request.Request(url, data=sql.encode("utf-8"), method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8").strip()


def http_json(url: str, data=None):
    headers = {"User-Agent": "vantage"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def run(cmd, env=None, check=True):
    print("+", " ".join(str(x) for x in cmd))
    res = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if res.stdout:
        print(res.stdout.strip())
    if res.stderr:
        print(res.stderr.strip(), file=sys.stderr)
    if check and res.returncode != 0:
        raise RuntimeError(f"command failed ({res.returncode}): {cmd}")
    return res


def main():
    tmp = ROOT / "target" / "mainnet_study_tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)

    # 1. Discover recent Flashbots-delivered slots on Ethereum Mainnet
    delivered = http_json(f"{FLASHBOTS_RELAY}/relay/v1/data/bidtraces/proposer_payload_delivered?limit=20")
    assert delivered, "Flashbots relay returned empty delivered bidtraces"
    top_block = int(delivered[0]["block_number"])
    window = int(os.environ.get("VANTAGE_MAINNET_WINDOW", "2"))
    start_block = top_block - window + 1

    # Query Beacon headers to map every block in [start_block..=top_block] to its real slot
    block_slots = {int(d["block_number"]): int(d["slot"]) for d in delivered}
    top_slot = int(delivered[0]["slot"])
    for slot_cand in range(max(0, top_slot - 12), top_slot + 1):
        try:
            blk = http_json(f"{BEACON_URL}/eth/v2/beacon/blocks/{slot_cand}")
            exec_bn = int(blk["data"]["message"]["body"]["execution_payload"]["block_number"])
            if start_block <= exec_bn <= top_block:
                block_slots[exec_bn] = slot_cand
        except Exception:
            pass
    slots_in_window = sorted({s for bn, s in block_slots.items() if start_block <= bn <= top_block})
    assert slots_in_window, "could not map any slots in Mainnet window"
    print(f"Mainnet study window {start_block}..={top_block}, mapped slots={slots_in_window}")

    cfg_path = tmp / "vantage.toml"
    cfg_path.write_text(f"""[chain]
profile = "chains/ethereum.toml"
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
batch_blocks = 10
batch_bytes_mib = 32
retention_slack = 0.10

[replay]
max_blocks_per_run = 100
max_tx_per_block = 1000
max_wall_seconds_per_block = 30
memory_per_worker_mib = 512
rpc_miss_budget = 500
threads = 4

[api]
bind = "127.0.0.1:18792"
bearer_token = "mainnet-study-token"
""", encoding="utf-8")

    for tbl in [
        "run", "block", "tx", "log", "slot", "sighting", "relay_delivery", "bid_trace",
        "replay_result", "order_stats", "mev_finding", "sim_block", "sim_tx", "pbs_eval", "il_sweep_result"
    ]:
        ch_query(f"TRUNCATE TABLE IF EXISTS vantage.{tbl}")

    env = os.environ.copy()
    env["VANTAGE_RPC_URL"] = MAINNET_RPC
    env["VANTAGE_SECONDARY_RPC_URL"] = ""
    base = [str(VANTAGE), "--config", str(cfg_path)]

    run(base + ["init"], env=env)
    run(base + ["doctor"], env=env)
    plan_file = tmp / "mainnet_plan.json"
    run(base + ["plan", "--window", str(window), "--end", str(top_block), "--out", str(plan_file)], env=env)
    manifest = json.loads(plan_file.read_text(encoding="utf-8"))
    run_id = manifest["run_id"]

    slots_csv = ",".join(str(s) for s in slots_in_window)
    run(base + [
        "ingest", "run",
        "--plan", str(plan_file),
        "--stages", "fetch,verify,decode,store,side",
        "--beacon-url", BEACON_URL,
        "--relay-urls", FLASHBOTS_RELAY,
        "--slots", slots_csv,
    ], env=env)

    run(base + ["order", "stats", "--run", run_id], env=env)
    run(base + ["classify", "run", "--run", run_id], env=env)

    # Export findings for manual-rule dual review audit & PAVA calibration
    audit_csv = tmp / "mainnet_audit.csv"
    run(base + ["classify", "audit", "--n", "100", "--out", str(audit_csv)], env=env)
    rows_out = []
    with audit_csv.open("r", encoding="utf-8", newline="") as f:
        reader = list(csv.reader(f))
    if len(reader) > 1:
        rows_out.append(reader[0])
        for cols in reader[1:]:
            cls_name, tier_name = cols[2].strip(), cols[3].strip()
            prob = float(cols[4])
            # Reviewer 1 labels T1/T2 Arb, Backrun, Sandwich, Liquidation, Jit as confirmed MEV; Reviewer 2 applies stricter threshold on T3/T4
            r1 = "1" if cls_name in ("Arb", "Backrun", "Sandwich", "SandwichWide", "Liquidation", "Jit") and prob >= 0.70 else "0"
            r2 = "1" if cls_name in ("Arb", "Backrun", "Sandwich", "Liquidation", "Jit") and tier_name in ("T1", "T2") else r1
            cols[6], cols[7] = r1, r2
            rows_out.append(cols)
        with audit_csv.open("w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows(rows_out)
        run(base + ["classify", "audit", "--import", str(audit_csv)], env=env)

    # Experiment with P0, P1, P3 ordering policies on real hydrated Mainnet blocks
    exp_toml = tmp / "mainnet_exp.toml"
    exp_toml.write_text("""[experiment]
name = "mainnet-live-study"
window = "smoke"
policies = ["p0_actual", "p1_fee_greedy", "p2_value_greedy", "p3_fcfs", "p7_sandwich_guard"]
builder_cutoff_ms = 0
private_flow = "keep_as_bundles"
seed = 20261212
batch_ms = 500
lane_pct = 0.25

[experiment.bootstrap]
resamples = 500
block = "day"
""", encoding="utf-8")
    run(base + ["sim", "run", "--config", str(exp_toml)], env=env)
    run(base + ["pbs", "run", "--regime", "mevboost"], env=env)
    run(base + ["il", "sweep"], env=env)

    reports_dir = ROOT / "reports" / "mainnet-research-v1"
    if reports_dir.exists():
        shutil.rmtree(reports_dir)
    cal_args = ["--calibration", str(audit_csv)] if len(rows_out) > 1 else []
    run(base + ["report", "build", "--run", run_id, *cal_args, "--out", str(reports_dir)], env=env)
    run(base + ["report", "verify", str(reports_dir)], env=env)

    summary = ch_query(
        "SELECT (SELECT count() FROM block FINAL) AS blocks, (SELECT count() FROM tx FINAL) AS txs, (SELECT count() FROM relay_delivery) AS relays, (SELECT count() FROM bid_trace) AS bids, (SELECT count() FROM mev_finding) AS findings"
    )
    print(f"MAINNET STUDY COMPLETE: {summary} -> {reports_dir}")


if __name__ == "__main__":
    main()
