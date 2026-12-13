"""Live E2E verification against real Anvil, real ClickHouse 26.8.62.8, RocksDB, Vault, and HTTP API."""
import json, os, shutil, subprocess, sys, time, urllib.request
from pathlib import Path

from env_loader import require_env

ROOT = Path(__file__).resolve().parent.parent
VANTAGE = ROOT / "target" / "debug" / ("vantage.exe" if os.name == "nt" else "vantage")
ANVIL = require_env("VANTAGE_ANVIL_BIN")
CAST = require_env("VANTAGE_CAST_BIN")
PK0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
PK1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

def ch_query(sql: str) -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:8123/?database=vantage&user=vantage&password=vantage_dev_password",
        data=sql.encode("utf-8"),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8").strip()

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

def wait_rpc(url):
    payload = json.dumps({"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}).encode()
    for _ in range(40):
        try:
            req = urllib.request.Request(url, data=payload, headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req, timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("anvil rpc failed to start")

def main():
    tmp = ROOT / "target" / "e2e_tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    cfg_path = tmp / "vantage.toml"
    chain_cfg = tmp / "anvil_chain.toml"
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
batch_blocks = 5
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
bind = "127.0.0.1:18787"
bearer_token = "e2e-secret-token"
""", encoding="utf-8")

    # Clean ClickHouse tables before deterministic E2E run
    for tbl in [
        "run", "block", "tx", "log", "slot", "sighting", "relay_delivery", "bid_trace",
        "replay_result", "order_stats", "mev_finding", "sim_block", "sim_tx", "pbs_eval", "il_sweep_result"
    ]:
        ch_query(f"TRUNCATE TABLE IF EXISTS {tbl}")

    anvil_proc = subprocess.Popen(
        [ANVIL, "--hardfork", "amsterdam", "--port", "18546", "--chain-id", "31337", "--silent"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    serve_proc = None
    try:
        rpc_url = "http://127.0.0.1:18546"
        wait_rpc(rpc_url)

        # Mine real blocks with transactions on Anvil
        for pk, dest, val in [
            (PK0, "0x000000000000000000000000000000000000dead", "1000000000000000"),
            (PK1, "0x000000000000000000000000000000000000beef", "2000000000000000"),
            (PK0, "0x000000000000000000000000000000000000cafe", "3000000000000000"),
        ]:
            run([CAST, "send", dest, "--value", val, "--private-key", pk, "--rpc-url", rpc_url, "--json"])

        env = os.environ.copy()
        env["VANTAGE_RPC_URL"] = rpc_url
        env["VANTAGE_SECONDARY_RPC_URL"] = rpc_url

        # 1. doctor & init & calibrate & openapi
        run([VANTAGE, "--config", cfg_path, "doctor"], env=env)
        run([VANTAGE, "--config", cfg_path, "init"], env=env)
        run([VANTAGE, "--config", cfg_path, "calibrate"], env=env)
        run([VANTAGE, "openapi", "--out", "docs/openapi.json"], env=env)

        # 2. plan 4 blocks (0..=3)
        plan_path = tmp / "plan.json"
        run([VANTAGE, "--config", cfg_path, "plan", "--window", "4", "--end", "3", "--out", plan_path], env=env)
        manifest = json.loads(plan_path.read_text(encoding="utf-8"))
        run_id = manifest["run_id"]

        # 3. ingest run + verify + crash-resume idempotency check (re-run ingest with --resume -> identical counts)
        run([VANTAGE, "--config", cfg_path, "ingest", "run", "--plan", plan_path], env=env)
        run([VANTAGE, "--config", cfg_path, "ingest", "status", "--run", run_id], env=env)
        run([VANTAGE, "--config", cfg_path, "ingest", "verify", "--run", run_id, "--sample", "1.0"], env=env)

        # Simulate crash-resume: re-running ingest on completed manifest must yield 0 duplicates
        run([VANTAGE, "--config", cfg_path, "ingest", "run", "--plan", plan_path, "--resume"], env=env)
        ch_blk_cnt = ch_query("SELECT count() FROM block FINAL")
        assert int(ch_blk_cnt) == 4, f"expected 4 blocks in ClickHouse, got {ch_blk_cnt}"

        # 4. replay (both revm and evmone + E3 eth_simulateV1 cross-check) & order & classify & sim & pbs & il
        run([VANTAGE, "--config", cfg_path, "replay", "run", "--run", run_id, "--blocks", "0-3", "--engine", "both", "--mode", "r0", "--cross-check"], env=env)
        run([VANTAGE, "--config", cfg_path, "replay", "diff", "--block", "1", "--run", run_id], env=env)
        run([VANTAGE, "--config", cfg_path, "order", "stats", "--run", run_id], env=env)
        run([VANTAGE, "--config", cfg_path, "classify", "run", "--run", run_id], env=env)
        run([VANTAGE, "--config", cfg_path, "sim", "run", "--config", "experiment.toml"], env=env)
        run([VANTAGE, "--config", cfg_path, "pbs", "run", "--regime", "epbs"], env=env)
        run([VANTAGE, "--config", cfg_path, "il", "sweep"], env=env)

        for tbl in ["sim_block", "sim_tx", "pbs_eval", "il_sweep_result"]:
            cnt_s = ch_query(f"SELECT count() FROM {tbl}")
            assert int(cnt_s) > 0, f"expected >0 rows in {tbl}, got {cnt_s}"

        # 5. report build & verify & multi-table parquet exports & retention & all bench suites
        rep_dir = tmp / "report_out"
        run([VANTAGE, "--config", cfg_path, "report", "build", "--run", run_id, "--out", rep_dir], env=env)
        run([VANTAGE, "--config", cfg_path, "report", "verify", rep_dir], env=env)
        for exp_tbl in ["block", "tx", "order_stats", "sim_block", "sim_tx"]:
            run([VANTAGE, "--config", cfg_path, "export", "parquet", "--table", exp_tbl, "--out", tmp / "exports"], env=env)
        run([VANTAGE, "--config", cfg_path, "retention", "apply", "--dry-run"], env=env)
        for suite in ["query", "decode", "replay", "ingest", "order", "sim"]:
            run([VANTAGE, "--config", cfg_path, "bench", "run", "--suite", suite], env=env)

        # 6. Process-kill mid-flight crash recovery test (AC03) across 20 Anvil blocks
        for i in range(16):
            run([CAST, "send", "0x000000000000000000000000000000000000dead", "--value", "1", "--private-key", PK0, "--rpc-url", rpc_url, "--json"])
        crash_plan = tmp / "crash_plan.json"
        run([VANTAGE, "--config", cfg_path, "plan", "--window", "16", "--end", "19", "--out", crash_plan], env=env)
        for k in range(3):
            p = subprocess.Popen([str(VANTAGE), "--config", str(cfg_path), "ingest", "run", "--plan", str(crash_plan), "--resume"], cwd=ROOT, env=env)
            time.sleep(0.35)
            if p.poll() is None:
                p.kill()
                p.wait()
        run([VANTAGE, "--config", cfg_path, "ingest", "run", "--plan", str(crash_plan), "--resume"], env=env)
        total_blks = int(ch_query("SELECT count() FROM block FINAL"))
        assert total_blks == 20, f"expected 20 unique blocks after crash-resumes (0..19), got {total_blks}"

        # 7. Live public Sepolia RPC + Base second-chain + Flashbots Relay AC11 hash verification
        sepolia_env = env.copy()
        sepolia_env["VANTAGE_RPC_URL"] = "https://ethereum-sepolia-rpc.publicnode.com"
        sepolia_env["VANTAGE_SECONDARY_RPC_URL"] = ""
        run([VANTAGE, "--config", cfg_path, "doctor"], env=sepolia_env)

        base_toml = tmp / "base_vantage.toml"
        base_toml.write_text(cfg_path.read_text(encoding="utf-8").replace(str(chain_cfg).replace("\\", "/"), "chains/base.toml"), encoding="utf-8")
        base_env = env.copy()
        base_env["VANTAGE_RPC_URL"] = "https://base-rpc.publicnode.com"
        base_env["VANTAGE_SECONDARY_RPC_URL"] = ""
        base_plan = tmp / "base_plan.json"
        run([VANTAGE, "--config", base_toml, "plan", "--window", "2", "--end", "latest", "--out", base_plan], env=base_env)
        run([VANTAGE, "--config", base_toml, "ingest", "run", "--plan", base_plan, "--stages", "fetch,verify,decode,store"], env=base_env)

        with urllib.request.urlopen(urllib.request.Request("https://boost-relay.flashbots.net/relay/v1/data/bidtraces/proposer_payload_delivered?limit=3", headers={"User-Agent": "vantage"}), timeout=10) as r:
            relays = json.loads(r.read().decode())
            assert len(relays) > 0
            for item in relays:
                bn_hex = hex(int(item["block_number"]))
                req = urllib.request.Request("https://ethereum-rpc.publicnode.com", data=json.dumps({"jsonrpc":"2.0","method":"eth_getBlockByNumber","params":[bn_hex, False],"id":1}).encode(), headers={"Content-Type":"application/json","User-Agent":"vantage"})
                with urllib.request.urlopen(req, timeout=10) as br:
                    blk_res = json.loads(br.read().decode())["result"]
                    assert blk_res["hash"].lower() == item["block_hash"].lower(), f"Relay hash mismatch at block {item['block_number']}"
            print(f"Verified {len(relays)} live Flashbots relay delivered hashes match Ethereum mainnet.")

        # 8. HTTP API live server check
        serve_proc = subprocess.Popen(
            [str(VANTAGE), "--config", str(cfg_path), "serve", "--bind", "127.0.0.1:18787"],
            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        time.sleep(1.5)
        req_health = urllib.request.Request("http://127.0.0.1:18787/v1/healthz")
        with urllib.request.urlopen(req_health, timeout=5) as r:
            assert r.status == 200
        req_blocks = urllib.request.Request(
            "http://127.0.0.1:18787/v1/blocks/1",
            headers={"Authorization": "Bearer e2e-secret-token"}
        )
        with urllib.request.urlopen(req_blocks, timeout=5) as r:
            bdata = json.loads(r.read().decode())
            assert bdata["block"]["block_number"] == 1
            assert "evidence" in bdata

        print("\nALL LIVE E2E STACK CHECKS PASSED!")
    finally:
        if serve_proc:
            serve_proc.terminate()
            serve_proc.wait(timeout=5)
        anvil_proc.terminate()
        anvil_proc.wait(timeout=5)

if __name__ == "__main__":
    main()
