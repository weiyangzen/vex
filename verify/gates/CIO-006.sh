#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VX_DIR="$REPO_ROOT/targets/cpu_io/napi_plug/vuro_src"
EDGE_DIR="$REPO_ROOT/targets/cpu_io/edge_runner"
PLUG_DIR="$REPO_ROOT/targets/cpu_io/napi_plug"
HARD_DIR="$REPO_ROOT/platform/hardening"
TV_BIN="$REPO_ROOT/formal/.lake/build/bin/vuro_hir_tv"
GATE_PATH="$REPO_ROOT/verify/gates/CIO-006.sh"
RECEIPT_LOCAL="$EDGE_DIR/cio006_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [CIO-006] Dogfood Phase 1: .vuro -> N-API v8 Addon & Multi-Tenant Edge Sandbox Gate ==="

# 1. Boundary Law audit across targets/cpu_io/edge_runner/ and targets/cpu_io/napi_plug/vuro_src/
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target --exclude='Cargo.lock' --exclude='*.node' --exclude='*.so' --exclude='*.dylib' --exclude='*.json' \
      "$forbidden" "$EDGE_DIR" "$VX_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean across targets/cpu_io/edge_runner/ and targets/cpu_io/napi_plug/vuro_src/"

# 2. Strict vuro_src purity: ONLY .vuro files (zero .c/.h/.mjs/.ts/.sh, keeping CIO-005 LOC untouched)
for req_vx in w4_bodies.vuro w5_scan_hash.vuro w3_json_edge.vuro; do
  if [[ ! -s "$VX_DIR/$req_vx" ]]; then
    echo "FAIL: missing required VURO source $VX_DIR/$req_vx" >&2
    exit 1
  fi
done
BAD_VX_FILES="$(find "$VX_DIR" -type f ! -name '*.vuro')"
if [[ -n "$BAD_VX_FILES" ]]; then
  echo "FAIL: non-.vuro files found in targets/cpu_io/napi_plug/vuro_src/: $BAD_VX_FILES" >&2
  exit 1
fi
echo "[OK] targets/cpu_io/napi_plug/vuro_src/ contains ONLY authentic .vuro files (3/3)"

# 3. Zero external crates.io / npm / node-gyp / <node_api.h> / kernels.c audit
python3 - "$EDGE_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
for line in (r.strip() for r in deps.splitlines()):
    if line and not line.startswith("#"):
        assert re.search(r'path\s*=\s*"\.\./\.\./\.\./platform/(vuro_v12|c11_backend|hardening|frontend)"', line), \
            f"external or disallowed dep in Cargo.toml: {line}"
print("[OK] Zero external crates.io dependencies verified in edge_runner/Cargo.toml")
PY

if [[ -f "$EDGE_DIR/binding.gyp" || -f "$EDGE_DIR/package.json" || -d "$EDGE_DIR/node_modules" ]]; then
  echo "FAIL: npm/node-gyp files forbidden in targets/cpu_io/edge_runner/" >&2
  exit 1
fi
if grep -rnE --exclude-dir=target --exclude='*.json' '#include\s*<node_api\.h>|#include\s*"node_api\.h"|kernels\.c' "$EDGE_DIR" >/dev/null 2>&1; then
  echo "FAIL: forbidden <node_api.h> or kernels.c reference detected in targets/cpu_io/edge_runner/" >&2
  exit 1
fi
echo "[OK] Zero npm, zero node-gyp, zero <node_api.h>, and zero kernels.c verified"

# 4. Total LOC budget check (< 4,500 LOC across vuro_src/, edge_runner/, and CIO-006.sh)
python3 - "$VX_DIR" "$EDGE_DIR" "$GATE_PATH" <<'PY'
import pathlib, sys
skip_exts = {".node", ".so", ".dylib", ".json", ".o", ".a"}
def count_dir(d):
    total = 0
    for p in pathlib.Path(d).rglob("*"):
        if not p.is_file():
            continue
        if "target" in p.parts or p.name == "Cargo.lock" or p.suffix in skip_exts:
            continue
        total += len(p.read_text(encoding="utf-8").splitlines())
    return total
vx_loc = count_dir(sys.argv[1])
edge_loc = count_dir(sys.argv[2])
gate_loc = len(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines())
total = vx_loc + edge_loc + gate_loc
print(f"[INFO] CIO-006 LOC: vuro_src={vx_loc}, edge_runner={edge_loc}, gate={gate_loc}, total={total} (budget < 4500)")
assert total < 4500, f"CIO-006 LOC budget exceeded: {total} >= 4500"
PY

# 5. Local build, unit tests, Lean 4 TV build-napi, live Node v22 9/9 parity, and serve --self-test
export PATH="$HOME/.cargo/bin:$HOME/opt/node22/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
LOCAL_NODE="${HOME}/opt/node22/bin/node"
[[ -x "$LOCAL_NODE" ]] || LOCAL_NODE="$(command -v node)"
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version) | node $($LOCAL_NODE --version)"

if [[ ! -f "$HARD_DIR/target/release/libvuro_hardening.a" ]]; then
  echo "[INFO] Building platform/hardening release staticlib locally..."
  cargo build --manifest-path "$HARD_DIR/Cargo.toml" --release
fi
if [[ ! -x "$TV_BIN" ]]; then
  echo "FAIL: missing Lean 4 vuro_hir_tv binary at $TV_BIN" >&2
  exit 1
fi

RUSTFLAGS="-D warnings" cargo test --manifest-path "$EDGE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$EDGE_DIR/Cargo.toml" --release
EDGE_BIN="$EDGE_DIR/target/release/vuro-edge-serve"

TMP_LOCAL="$(mktemp -d)"
trap 'rm -rf "$TMP_LOCAL"' EXIT

"$EDGE_BIN" build-napi --vuro-dir "$VX_DIR" --out-dir "$TMP_LOCAL/napi_out" --tv-bin "$TV_BIN" \
  > "$TMP_LOCAL/local_manifest.json"
test -f "$TMP_LOCAL/napi_out/vuro_addon_vx.node"
test -f "$TMP_LOCAL/napi_out/build_manifest.json"
"$LOCAL_NODE" "$EDGE_DIR/bench/verify_vuro_napi.mjs" --addon "$TMP_LOCAL/napi_out/vuro_addon_vx.node"
"$EDGE_BIN" serve "$VX_DIR/w3_json_edge.vuro" --bind 127.0.0.1:0 --quota-bytes 65536 --timeout-ms 50 --max-depth 64 --self-test \
  > "$TMP_LOCAL/local_serve.json"
echo "[OK] Local macOS build-napi (100% Lean 4 TV_PASS), Node 9/9 parity+safety, and serve --self-test passed"

# 6. Sync to sansha-249, build from .vuro natively on Linux x86_64, run Node+Bun paired ABBA/BAAB N=7 + Edge + 100-tenant PSS
sync_dir() {
  local src="$1"
  local rel="$2"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/$rel"
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' --exclude '*.node' --exclude '*.so' \
    --exclude '*.dylib' --exclude 'dist/' --exclude 'out/' --exclude '*.json' \
    "$src/" "$REMOTE_HOST:~/$REMOTE_ROOT/$rel/"
}

read -r -d '' LINUX_GATE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
OUT_JSON="$2"

export PATH="$HOME/opt/node22/bin:$HOME/.bun/bin:/usr/lib/llvm-20/bin:$HOME/.cargo/bin:$PATH"
NODE_BIN="$HOME/opt/node22/bin/node"
BUN_BIN="$HOME/.bun/bin/bun"
CLANG_BIN="/usr/lib/llvm-20/bin/clang-20"
HARD_DIR="$WORK_ROOT/platform/hardening"
VX_DIR="$WORK_ROOT/targets/cpu_io/napi_plug/vuro_src"
EDGE_DIR="$WORK_ROOT/targets/cpu_io/edge_runner"

test -x "$NODE_BIN"
test -x "$BUN_BIN"
test -x "$CLANG_BIN"
echo "[LINUX] $(uname -srm) | $($CLANG_BIN --version | head -n 1) | $(rustc --version) | node $($NODE_BIN --version) | bun $($BUN_BIN --version)"

if [[ ! -f "$HARD_DIR/target/release/libvuro_hardening.a" ]]; then
  echo "[LINUX] Building libvuro_hardening.a..."
  cargo build --manifest-path "$HARD_DIR/Cargo.toml" --release
fi

RUSTFLAGS="-D warnings" cargo test --manifest-path "$EDGE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$EDGE_DIR/Cargo.toml" --release
EDGE_BIN="$EDGE_DIR/target/release/vuro-edge-serve"

TMP_REM="$(mktemp -d)"
trap 'rm -rf "$TMP_REM"' EXIT

VURO_CC="$CLANG_BIN" "$EDGE_BIN" build-napi --vuro-dir "$VX_DIR" --out-dir "$TMP_REM/napi_out" --cc "$CLANG_BIN" \
  > "$TMP_REM/remote_manifest.json"
ADDON_PATH="$TMP_REM/napi_out/vuro_addon_vx.node"
ls -lh "$ADDON_PATH"

echo "=== [LINUX] Running Node v22 + Bun 1.3 Paired ABBA/BAAB (N=7) + Edge + Density under flock ==="
flock /tmp/vuro_bench.lock bash -lc "
  set -euo pipefail
  '$NODE_BIN' '$EDGE_DIR/bench/verify_vuro_napi.mjs' --addon '$ADDON_PATH' --bench --pairs 7 --warmups 2 --workloads W4,W5,W3 --out '$TMP_REM/node_bench.json'
  '$BUN_BIN' '$EDGE_DIR/bench/verify_vuro_napi.mjs' --addon '$ADDON_PATH' --bench --pairs 7 --warmups 2 --workloads W5 --out '$TMP_REM/bun_bench.json'
  VURO_CC='$CLANG_BIN' '$EDGE_BIN' serve '$VX_DIR/w3_json_edge.vuro' --bind 127.0.0.1:0 --quota-bytes 65536 --timeout-ms 50 --max-depth 64 --self-test > '$TMP_REM/edge_serve.json'
  VURO_CC='$CLANG_BIN' '$EDGE_BIN' density --tenants 100 --handler '$VX_DIR/w3_json_edge.vuro' --quota-bytes 65536 > '$TMP_REM/density.json'
"

python3 - "$TMP_REM/remote_manifest.json" "$TMP_REM/node_bench.json" "$TMP_REM/bun_bench.json" "$TMP_REM/edge_serve.json" "$TMP_REM/density.json" "$OUT_JSON" <<'PY'
import json, sys, datetime
manifest = json.loads(open(sys.argv[1]).read())
node_b = json.loads(open(sys.argv[2]).read())
bun_b = json.loads(open(sys.argv[3]).read())
serve = json.loads(open(sys.argv[4]).read())
dens = json.loads(open(sys.argv[5]).read())

w4 = node_b["workloads"]["W4_vx"]
w5_node = node_b["workloads"]["W5_vx"]
w5_bun = bun_b["workloads"]["W5_vx"]
w3 = node_b["workloads"]["W3_vx"]

out = {
    "schema": "vuro.cio006.dogfood_receipt.v1",
    "item": "cio#CIO-006",
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "host": {
        "hostname": node_b["hostname"],
        "platform": node_b["platform"],
        "arch": node_b["arch"],
        "node_version": node_b["runtime_version"],
        "bun_version": bun_b["runtime_version"],
        "compiler": manifest["compiler"],
    },
    "retired_handwritten_kernels_c": manifest["retired_handwritten_kernels_c"],
    "parity_safety_passed": bool(node_b["parity_safety_passed"] and bun_b["parity_safety_passed"]),
    "node_parity_checks": node_b["parity_checks_passed"],
    "bun_parity_checks": bun_b["parity_checks_passed"],
    "edge_hostile_isolation": serve["attacks_isolated"],
    "w4_speedup_geomean": w4["speedup_geomean"],
    "w4_speedup_ci95": w4["speedup_ci95"],
    "w5_node_speedup_geomean": w5_node["speedup_geomean"],
    "w5_node_speedup_ci95": w5_node["speedup_ci95"],
    "w5_bun_speedup_geomean": w5_bun["speedup_geomean"],
    "w5_bun_speedup_ci95": w5_bun["speedup_ci95"],
    "w3_speedup_geomean": w3["speedup_geomean"],
    "w3_speedup_ci95": w3["speedup_ci95"],
    "density_100_pss_mib": dens["pss_mib"],
    "density_100_pss_kib": dens["pss_kib"],
    "density_metric": dens["metric"],
    "remote_build_manifest": manifest,
    "node_bench": node_b,
    "bun_bench": bun_b,
    "edge_serve_self_test": serve,
    "density_100": dens,
}
with open(sys.argv[6], "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
    f.write("\n")
PY
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$TMP_LOCAL/remote_receipt.json" <<<"$LINUX_GATE_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-006] Syncing platform + targets/cpu_io/{napi_plug,edge_runner} to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  for sub in frontend hir hardening runtime_mem vuro_v12 c11_backend; do
    sync_dir "$REPO_ROOT/platform/$sub" "platform/$sub"
  done
  sync_dir "$PLUG_DIR" "targets/cpu_io/napi_plug"
  sync_dir "$EDGE_DIR" "targets/cpu_io/edge_runner"

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  RECEIPT_REM="$REMOTE_ABS/targets/cpu_io/edge_runner/cio006_receipt_sansha249.json"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$RECEIPT_REM'" <<<"$LINUX_GATE_SCRIPT"
  scp -q "$REMOTE_HOST:$RECEIPT_REM" "$TMP_LOCAL/remote_receipt.json"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable" >&2
  exit 1
fi

# 7. Merge Lean 4 TV proof certificate (asserting identical .vuro SHA-256 digests!) and verify all receipt assertions
python3 - "$TMP_LOCAL/local_manifest.json" "$TMP_LOCAL/remote_receipt.json" "$RECEIPT_LOCAL" <<'PY'
import json, sys

local_m = json.loads(open(sys.argv[1], encoding="utf-8").read())
rec = json.loads(open(sys.argv[2], encoding="utf-8").read())

local_hashes = {m["name"]: m["vx_sha256"] for m in local_m["modules"]}
remote_hashes = {m["name"]: m["vx_sha256"] for m in rec["remote_build_manifest"]["modules"]}
assert local_hashes == remote_hashes, f".vuro SHA-256 mismatch between local Lean TV and sansha-249: {local_hashes} vs {remote_hashes}"

rec["lean_tv_passed"] = bool(local_m["lean_tv_checked"] and local_m["lean_tv_passed"] and local_m["lean_tv_count"] >= 7)
rec["lean_tv_count"] = local_m["lean_tv_count"]
rec["lean_tv_results"] = local_m["lean_tv_results"]
rec["vx_source_sha256"] = local_hashes

with open(sys.argv[3], "w", encoding="utf-8") as f:
    json.dump(rec, f, indent=2)
    f.write("\n")

assert rec["retired_handwritten_kernels_c"] is True
assert rec["lean_tv_passed"] is True, f"lean_tv_passed={rec['lean_tv_passed']}"
assert rec["parity_safety_passed"] is True
assert rec["node_parity_checks"] == 9 and rec["bun_parity_checks"] == 9
assert rec["edge_hostile_isolation"] == "3/3"
assert rec["edge_serve_self_test"]["self_test_passed"] is True
assert rec["density_100"]["all_ok"] is True
assert rec["density_metric"] == "linux_smaps_rollup_pss_mib"
assert rec["w4_speedup_geomean"] >= 2.0, f"W4 speedup {rec['w4_speedup_geomean']} < 2.0"
assert rec["w5_node_speedup_geomean"] >= 5.0, f"W5 Node speedup {rec['w5_node_speedup_geomean']} < 5.0"
assert rec["w5_bun_speedup_geomean"] >= 5.0, f"W5 Bun speedup {rec['w5_bun_speedup_geomean']} < 5.0"
assert rec["w3_speedup_geomean"] >= 1.5, f"W3 speedup {rec['w3_speedup_geomean']} < 1.5"
assert rec["density_100_pss_mib"] < 25.0, f"100-tenant PSS {rec['density_100_pss_mib']} MiB >= 25.0"

print(f"[VERIFIED] Lean 4 TV: {rec['lean_tv_count']}/{rec['lean_tv_count']} TV_PASS (exact .vuro SHA-256 match)")
print(f"[VERIFIED] W4 Node:  {rec['w4_speedup_geomean']:.2f}x 95% CI={rec['w4_speedup_ci95']} (>= 2.0x)")
print(f"[VERIFIED] W5 Node:  {rec['w5_node_speedup_geomean']:.2f}x 95% CI={rec['w5_node_speedup_ci95']} (>= 5.0x)")
print(f"[VERIFIED] W5 Bun:   {rec['w5_bun_speedup_geomean']:.2f}x 95% CI={rec['w5_bun_speedup_ci95']} (>= 5.0x)")
print(f"[VERIFIED] W3 Node:  {rec['w3_speedup_geomean']:.2f}x 95% CI={rec['w3_speedup_ci95']} (>= 1.5x)")
print(f"[VERIFIED] Edge:     hostile_isolation={rec['edge_hostile_isolation']} | 100-tenant Linux PSS={rec['density_100_pss_mib']:.2f} MiB (< 25.0 MiB)")
print(f"[OK] Wrote verified receipt -> {sys.argv[3]}")
PY

echo "=== [CIO-006] PASS ==="
