#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLUG_DIR="$REPO_ROOT/targets/cpu_io/napi_plug"
HARD_DIR="$REPO_ROOT/platform/hardening"
GATE_PATH="$REPO_ROOT/verify/gates/CIO-005.sh"
RECEIPT_LOCAL="$PLUG_DIR/napi_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [CIO-005] Zero-Copy Node-API v8 Hot-Plug Addon Gate ==="

# 1. Verify all required files exist
for f in \
  "$PLUG_DIR/include/vuro_node_api.h" \
  "$PLUG_DIR/src/kernels.h" \
  "$PLUG_DIR/src/kernels.c" \
  "$PLUG_DIR/src/vuro_napi_addon.c" \
  "$PLUG_DIR/tools/vuro-napi.mjs" \
  "$PLUG_DIR/vuro-napi" \
  "$PLUG_DIR/tests/js_reference.mjs" \
  "$PLUG_DIR/tests/napi_test.mjs" \
  "$PLUG_DIR/bench/bench_napi.mjs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required napi_plug headers, C11 kernels, N-API bridge, CLI, tests, and bench present"

# 2. Verify zero external Node-API headers / zero node-gyp / zero npm deps
if grep -rnE '#include\s*<node_api\.h>|#include\s*"node_api\.h"' "$PLUG_DIR/src" "$PLUG_DIR/include" >/dev/null 2>&1; then
  echo "FAIL: must use self-contained include/vuro_node_api.h, not external node_api.h" >&2
  exit 1
fi
if [[ -f "$PLUG_DIR/binding.gyp" || -d "$PLUG_DIR/node_modules" ]]; then
  echo "FAIL: node-gyp / node_modules forbidden in targets/cpu_io/napi_plug/" >&2
  exit 1
fi
echo "[OK] Zero external headers, zero node-gyp, zero npm packages verified"

# 3. Strict Boundary Law check inside targets/cpu_io/napi_plug/
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude='*.node' --exclude='*.json' "$forbidden" "$PLUG_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/napi_plug/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/cpu_io/napi_plug/"

# 4. LOC budget check (< 4000 LOC across targets/cpu_io/napi_plug/ + verify/gates/CIO-005.sh)
PLUG_LOC="$(
  find "$PLUG_DIR" -type f \
    \( -name '*.c' -o -name '*.h' -o -name '*.mjs' -o -name '*.ts' -o -name '*.sh' -o -name 'vuro-napi' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((PLUG_LOC + GATE_LOC))"
echo "[INFO] CIO-005 LOC: targets/cpu_io/napi_plug=$PLUG_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4000)"
if (( TOTAL_LOC >= 4000 )); then
  echo "FAIL: CIO-005 exceeds 4000 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 5. Ensure local libvuro_hardening.a exists, compile local vuro_addon.node & run Node v22 tests
export PATH="$HOME/.cargo/bin:$PATH"
if [[ ! -f "$HARD_DIR/target/release/libvuro_hardening.a" ]]; then
  echo "[INFO] Building platform/hardening release staticlib locally..."
  cargo build --manifest-path "$HARD_DIR/Cargo.toml" --release
fi

LOCAL_NODE="${HOME}/opt/node22/bin/node"
[[ -x "$LOCAL_NODE" ]] || LOCAL_NODE="$(command -v node)"
echo "[INFO] Local host: $(uname -s) $(uname -m) | node $($LOCAL_NODE --version)"

VURO_NODE_BIN="$LOCAL_NODE" "$PLUG_DIR/vuro-napi" build
test -f "$PLUG_DIR/vuro_addon.node"
test -f "$PLUG_DIR/dist/vuro_addon.d.ts"
test -f "$PLUG_DIR/dist/index.mjs"
"$LOCAL_NODE" "$PLUG_DIR/tests/napi_test.mjs"
echo "[OK] Local build + dist/{vuro_addon.d.ts,index.mjs} + live Node tests passed"

# 6. Native Linux x86_64 verification + dual-host Node v22 & Bun 1.3 tests + paired ABBA/BAAB N=7 bench on sansha-249
sync_dir() {
  local src="$1"
  local rel="$2"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/$rel"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' --exclude '*.node' --exclude 'dist/' --exclude '*.json' \
      "$src/" "$REMOTE_HOST:~/$REMOTE_ROOT/$rel/"
  else
    tar -C "$src" --exclude='target' --exclude='Cargo.lock' --exclude='*.node' --exclude='dist' --exclude='*.json' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_ROOT/$rel/* && tar -C ~/$REMOTE_ROOT/$rel -xf -"
  fi
}

read -r -d '' LINUX_GATE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
RECEIPT_OUT="$2"

export PATH="$HOME/opt/node22/bin:$HOME/.bun/bin:/usr/lib/llvm-20/bin:$HOME/.cargo/bin:$PATH"
NODE_BIN="$HOME/opt/node22/bin/node"
BUN_BIN="$HOME/.bun/bin/bun"
CLANG_BIN="/usr/lib/llvm-20/bin/clang-20"
HARD_DIR="$WORK_ROOT/platform/hardening"
PLUG_DIR="$WORK_ROOT/targets/cpu_io/napi_plug"

test -x "$NODE_BIN"
test -x "$BUN_BIN"
test -x "$CLANG_BIN"

echo "[LINUX] $(uname -srm) | $($CLANG_BIN --version | head -n 1) | node $($NODE_BIN --version) | bun $($BUN_BIN --version)"

if [[ ! -f "$HARD_DIR/target/release/libvuro_hardening.a" ]]; then
  echo "[LINUX] Building libvuro_hardening.a..."
  cargo build --manifest-path "$HARD_DIR/Cargo.toml" --release
fi

cd "$PLUG_DIR"
VURO_CC="$CLANG_BIN" VURO_NODE_BIN="$NODE_BIN" ./vuro-napi build
ls -lh "$PLUG_DIR/vuro_addon.node" "$PLUG_DIR/dist/vuro_addon.d.ts" "$PLUG_DIR/dist/index.mjs"

echo "=== [LINUX] Live Node v22.14.0 Safety & Parity Suite ==="
"$NODE_BIN" "$PLUG_DIR/tests/napi_test.mjs"

echo "=== [LINUX] Live Bun 1.3.14 Safety & Parity Suite ==="
"$BUN_BIN" "$PLUG_DIR/tests/napi_test.mjs"

BUN_TMP="/tmp/vuro_napi_bun_smoke.json"
echo "=== [LINUX] Live Paired ABBA/BAAB Benchmark under flock /tmp/vuro_bench.lock ==="
flock /tmp/vuro_bench.lock bash -lc "
  set -euo pipefail
  '$BUN_BIN' '$PLUG_DIR/bench/bench_napi.mjs' --mode quick --output '$BUN_TMP'
  '$NODE_BIN' '$PLUG_DIR/bench/bench_napi.mjs' --pairs 7 --warmups 2 --merge-bun '$BUN_TMP' --output '$RECEIPT_OUT'
"
rm -f "$BUN_TMP"
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$RECEIPT_LOCAL" <<<"$LINUX_GATE_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-005] Syncing platform/hardening + targets/cpu_io/napi_plug to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$HARD_DIR" "platform/hardening"
  sync_dir "$PLUG_DIR" "targets/cpu_io/napi_plug"

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  RECEIPT_REM="$REMOTE_ABS/targets/cpu_io/napi_plug/napi_receipt_sansha249.json"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$RECEIPT_REM'" <<<"$LINUX_GATE_SCRIPT"

  scp -q "$REMOTE_HOST:$RECEIPT_REM" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 N-API receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot run sansha-249 Node + Bun verification" >&2
  exit 1
fi

# 7. Strictly verify napi_receipt_sansha249.json schema, dual-host parity, and live >= 5x compute/scan speedups
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    r = json.load(f)

assert r["schema"] == "vuro.napi_plug.receipt.v1", f"unexpected schema: {r.get('schema')}"
assert r["item"] == "cio#CIO-005", f"unexpected item: {r.get('item')}"
assert r["all_parity_passed"] is True, "all_parity_passed must be True"
assert r["host"]["runtime"] == "node", f"expected node primary host, got {r['host']['runtime']}"
assert r["host"]["addon_info"]["abiVersion"] == 8, "abiVersion must be 8"
assert r["host"]["addon_info"]["hardeningLinked"] is True, "hardeningLinked must be True"

targets = {
    "W4_napi": 5.0,
    "W5_napi": 5.0,
    "W3_json_napi": 1.5,
}
for wid, min_ci_lo in targets.items():
    w = r["workloads"][wid]
    assert w["parity_passed"] is True, f"{wid}: parity failed"
    assert w["n_pairs"] >= 7, f"{wid}: expected n_pairs >= 7, got {w['n_pairs']}"
    assert w["paired_diff_excludes_zero"] is True, f"{wid}: paired diff CI includes 0"
    ci_lo, ci_hi = w["speedup_ci95"]
    assert ci_lo >= min_ci_lo, f"{wid}: 95% CI lower bound {ci_lo:.3f}x < {min_ci_lo:.1f}x"
    print(
        f"[VERIFIED Node] {wid}: JS={w['js_median_ms']:.2f} ms -> VURO(.node)={w['vuro_median_ms']:.2f} ms "
        f"| Geomean={w['speedup_geomean']:.2f}x 95% CI=[{ci_lo:.2f}x, {ci_hi:.2f}x] (>= {min_ci_lo:.1f}x)"
    )

bun = r.get("bun_dual_host")
assert bun is not None, "missing bun_dual_host receipt block"
assert bun["runtime"] == "bun", f"expected bun dual host, got {bun.get('runtime')}"
assert bun["all_parity_passed"] is True, "bun_dual_host parity failed"
for wid in ("W4_napi", "W5_napi", "W3_json_napi"):
    bw = bun["workloads"][wid]
    nw = r["workloads"][wid]
    assert bw["checksum"] == nw["checksum"], f"{wid}: Bun vs Node checksum divergence!"
    print(
        f"[VERIFIED Bun {bun['runtime_version']}] {wid}: JS={bw['js_median_ms']:.2f} ms -> "
        f"VURO(.node)={bw['vuro_median_ms']:.2f} ms | Geomean={bw['speedup_geomean']:.2f}x | checksum match"
    )
PY

echo "=== [CIO-005] PASS ==="
