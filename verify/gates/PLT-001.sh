#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNNER="$REPO_ROOT/verify/oracle/runner.py"
BASELINE_JSON="$REPO_ROOT/verify/oracle/baseline_v8_sansha249.json"
BENCH_DIR="$REPO_ROOT/benchmarks/v8"

echo "=== PLT-001 Gate: VURO Full-Spectrum Frozen Oracle Harness (W1-W8) ==="

# 1. Verify required owned files exist and stay within budget (loc < 3500).
echo "[1/5] Checking owned files & LOC budget (< 3500)..."
REQUIRED_FILES=(
  "$RUNNER"
  "$BASELINE_JSON"
  "$BENCH_DIR/common.mjs"
  "$BENCH_DIR/W1_cold_start.mjs"
  "$BENCH_DIR/W2_memory_density.mjs"
  "$BENCH_DIR/W3_json_http.mjs"
  "$BENCH_DIR/W4_ecs_soa.mjs"
  "$BENCH_DIR/W5_utf8_hash.mjs"
  "$BENCH_DIR/W6_multicore_graph.mjs"
  "$BENCH_DIR/W7_gpu_compute.mjs"
  "$BENCH_DIR/W8_self_compile.mjs"
)
for f in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done

TOTAL_LOC="$(wc -l "$RUNNER" "$REPO_ROOT/verify/gates/PLT-001.sh" "$BENCH_DIR"/*.mjs | tail -n 1 | awk '{print $1}')"
echo "  Code LOC (runner.py + PLT-001.sh + benchmarks/v8/*.mjs): $TOTAL_LOC / 3500"
if (( TOTAL_LOC >= 3500 )); then
  echo "FAIL: LOC budget exceeded ($TOTAL_LOC >= 3500)" >&2
  exit 1
fi

# 2. Validate runner.py syntax and execute built-in unit/subprocess self-tests.
echo "[2/5] Running runner.py syntax check and --self-test..."
python3 -m py_compile "$RUNNER"
python3 "$RUNNER" --self-test

# 3. Validate baseline_v8_sansha249.json schema, identity, real numbers & raw-row recomputation.
echo "[3/5] Validating baseline_v8_sansha249.json schema, identity, and raw-row stats..."
python3 - "$REPO_ROOT" "$BASELINE_JSON" <<'PY'
import hashlib
import importlib.util
import json
import math
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
receipt_path = Path(sys.argv[2])

spec = importlib.util.spec_from_file_location("vuro_runner", repo_root / "verify/oracle/runner.py")
runner = importlib.util.module_from_spec(spec)
sys.modules["vuro_runner"] = runner
spec.loader.exec_module(runner)

data = json.loads(receipt_path.read_text(encoding="utf-8"))
assert data.get("schema_version") == "vuro-oracle-receipt/v1", "bad schema_version"
assert data.get("b3_stats") == "on", "b3_stats must be on"
assert data.get("run_kind") == "baseline_only", "expected baseline_only receipt"
assert data.get("pairs", 0) >= 3, f"too few pairs: {data.get('pairs')}"
assert data.get("warmups", 0) >= 1, f"expected >= 1 recorded warmup"

ident = data.get("identity", {})
for req_k in (
    "source_rev", "cpu_model", "governor", "gpu_model", "gpu_driver",
    "node_ver", "bun_ver", "kernel", "oracle_contract_sha256", "identity_hash"
):
    val = ident.get(req_k)
    assert isinstance(val, str) and len(val) > 0 and val != "missing", f"missing identity.{req_k}: {val!r}"

assert "9950X3D2" in ident["cpu_model"], f"expected sansha-249 9950X3D2 CPU, got {ident['cpu_model']}"
assert "3090" in ident["gpu_model"], f"expected sansha-249 RTX 3090 GPU, got {ident['gpu_model']}"
assert "v22.14.0" in ident["node_ver"], f"expected pinned Node v22.14.0, got {ident['node_ver']}"
assert "1.3.14" in ident["bun_ver"], f"expected pinned Bun 1.3.14, got {ident['bun_ver']}"
assert len(ident["identity_hash"]) == 64, "identity_hash must be 64-char sha256"

contract_sha = hashlib.sha256((repo_root / "docs/oracle_contract.md").read_bytes()).hexdigest()
assert ident["oracle_contract_sha256"] == contract_sha, (
    f"oracle_contract_sha256 mismatch: receipt={ident['oracle_contract_sha256']} vs disk={contract_sha}"
)

required_wids = ["W1", "W2", "W3", "W4", "W5", "W6", "W6_pool", "W7", "W8"]
workloads = data.get("workloads", {})
for wid in required_wids:
    assert wid in workloads, f"missing workload {wid} in baseline receipt"
    w = workloads[wid]
    st = w["stats"]
    assert st["correctness_passed"] is True, f"{wid} correctness_passed is not True"
    assert st["discarded_identity_mismatch"] == 0, f"{wid} had identity mismatches"
    assert st["n_valid_pairs"] == data["pairs"], f"{wid} valid pairs mismatch"
    assert len(w["raw_pairs"]) == data["pairs"], f"{wid} raw_pairs length mismatch"
    assert len(w["warmup_trials"]) == data["warmups"], f"{wid} warmup_trials length mismatch"

    for arm_k in ("baseline_stats", "candidate_stats"):
        m = st[arm_k]["mean"]
        ci = st[arm_k]["ci95"]
        assert isinstance(m, (int, float)) and math.isfinite(m) and m > 0, f"{wid} {arm_k}.mean invalid: {m}"
        assert ci[0] <= ci[1], f"{wid} {arm_k}.ci95 inverted: {ci}"

    sp = st["speedup"]
    assert sp["geomean"] > 0 and sp["ci95"][0] <= sp["geomean"] <= sp["ci95"][1], f"{wid} speedup CI invalid"

    # Recompute paired stats directly from raw_pairs to confirm zero fabrication/drift.
    arm_a = w["arm_a"]
    arm_b = w["arm_b"]
    raw_tuples = [(p[arm_a], p[arm_b]) for p in w["raw_pairs"]]
    recomputed = runner.compute_paired_stats(
        paired_rows=raw_tuples,
        metric_key=w["primary_metric"],
        threshold=st["threshold"],
        contract_target=st["contract_target"],
    )
    assert abs(recomputed["speedup"]["geomean"] - sp["geomean"]) < 1e-4, f"{wid} geomean drift on recompute"
    assert abs(recomputed["paired_diff"]["mean"] - st["paired_diff"]["mean"]) < 1e-3, f"{wid} diff drift on recompute"
    assert recomputed["verdict"] == st["verdict"], f"{wid} verdict drift on recompute"

assert data["aggregate"]["all_correctness_passed"] is True
print(f"  Receipt OK: mode={data['mode']}, pairs={data['pairs']}, workloads={len(required_wids)}, "
      f"identity={ident['identity_hash'][:16]}...")
PY

# 4. Verify all W1-W8 scripts execute cleanly under Node and emit valid canonical JSON.
echo "[4/5] Verifying W1-W8 workload scripts execute cleanly (--mode fast --seed 1337)..."
NODE_BIN="$HOME/opt/node22/bin/node"
if [[ ! -x "$NODE_BIN" ]]; then
  NODE_BIN="$(command -v node)"
fi
echo "  Using Node: $NODE_BIN ($("$NODE_BIN" --version))"

for script in \
  W1_cold_start.mjs \
  W2_memory_density.mjs \
  W3_json_http.mjs \
  W4_ecs_soa.mjs \
  W5_utf8_hash.mjs \
  W6_multicore_graph.mjs \
  W7_gpu_compute.mjs \
  W8_self_compile.mjs
do
  OUT="$("$NODE_BIN" "$BENCH_DIR/$script" --mode fast --seed 1337)"
  python3 - "$script" "$OUT" <<'PY'
import json, math, sys
name, raw = sys.argv[1], sys.argv[2].strip()
lines = [ln for ln in raw.splitlines() if ln.strip()]
assert len(lines) == 1, f"{name}: expected single canonical JSON line, got {len(lines)} lines"
obj = json.loads(lines[0])
for k in ("checksum", "elapsed_ms", "rss_kb"):
    assert k in obj, f"{name}: missing key {k}"
assert isinstance(obj["elapsed_ms"], (int, float)) and math.isfinite(obj["elapsed_ms"]) and obj["elapsed_ms"] > 0
assert isinstance(obj["rss_kb"], (int, float)) and math.isfinite(obj["rss_kb"]) and obj["rss_kb"] > 0
print(f"  OK {name:<24} elapsed_ms={obj['elapsed_ms']:<10} rss_kb={obj['rss_kb']:<8} checksum={str(obj['checksum'])[:24]}")
PY
done

# 5. Verify runner.py --compare CLI path end-to-end with a temporary mock VURO binary.
echo "[5/5] Verifying runner.py --compare CLI path..."
TMP_VURO_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_VURO_DIR"' EXIT
cat > "$TMP_VURO_DIR/W1" <<EOF
#!/usr/bin/env bash
exec "$NODE_BIN" "$BENCH_DIR/W1_cold_start.mjs" "\$@"
EOF
chmod +x "$TMP_VURO_DIR/W1"
python3 "$RUNNER" --compare "$TMP_VURO_DIR" --workloads W1 --mode fast --pairs 2 --warmups 0 --w1-runs 3 --pin-cores none --node-bin "$NODE_BIN" >/dev/null
echo "  OK runner.py --compare W1 smoke passed"

echo "=== PLT-001 GATE PASSED ==="
