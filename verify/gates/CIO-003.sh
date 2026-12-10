#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EDGE_DIR="$REPO_ROOT/targets/cpu_io/edge_pack"
GATE_PATH="$REPO_ROOT/verify/gates/CIO-003.sh"
RECEIPT_LOCAL="$EDGE_DIR/w1_w2_w4_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"
SOURCE_REV="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"

echo "=== [CIO-003] Cold-Start Binary Layout, Dead-Strip Packaging & 1,000-Sandbox RSS Density Gate ==="

# 1. Verify required modules, C edge sources, packer CLI, and tests exist
for f in \
  "$EDGE_DIR/Cargo.toml" \
  "$EDGE_DIR/pack.sh" \
  "$EDGE_DIR/src/lib.rs" \
  "$EDGE_DIR/src/elf_audit.rs" \
  "$EDGE_DIR/src/builder.rs" \
  "$EDGE_DIR/src/main.rs" \
  "$EDGE_DIR/c_src/vuro_edge_rt.h" \
  "$EDGE_DIR/c_src/w1_cold_start.c" \
  "$EDGE_DIR/c_src/w2_worker.c" \
  "$EDGE_DIR/c_src/w2_memory_density.c" \
  "$EDGE_DIR/c_src/w4_ecs_soa.c" \
  "$EDGE_DIR/tests/edge_pack_tests.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required edge_pack C sources, Rust packer modules, and tests present"

# 2. Boundary Law check inside targets/cpu_io/edge_pack/
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$EDGE_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/edge_pack/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/cpu_io/edge_pack/"

# 3. LOC budget check (< 2500 LOC across owned paths)
EDGE_LOC="$(
  find "$EDGE_DIR" -path "$EDGE_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name '*.c' -o -name '*.h' -o -name '*.sh' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((EDGE_LOC + GATE_LOC))"
echo "[INFO] CIO-003 LOC: targets/cpu_io/edge_pack=$EDGE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 2500)"
if (( TOTAL_LOC >= 2500 )); then
  echo "FAIL: CIO-003 exceeds 2500 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 4. Select working local Cargo/rustc toolchain
export PATH="$HOME/.cargo/bin:$PATH"
if ! rustc --version >/dev/null 2>&1 || ! cargo --version >/dev/null 2>&1; then
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1 && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin cargo --version >/dev/null 2>&1; then
    export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
  else
    echo "FAIL: no working rustc/cargo toolchain found locally" >&2
    exit 1
  fi
fi
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version)"

# 5. Local unit/integration tests + local smoke build & Node checksum parity for W1 and W2
RUSTFLAGS="-D warnings" cargo test --manifest-path "$EDGE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$EDGE_DIR/Cargo.toml" --release
LOCAL_PACKER="$EDGE_DIR/target/release/vuro-edge-pack"
LOCAL_BINS="$EDGE_DIR/target/edge_bins"
"$LOCAL_PACKER" pack --repo-root "$REPO_ROOT" --out-dir "$LOCAL_BINS" --skip-w4

LOCAL_NODE="${HOME}/opt/node22/bin/node"
if [[ ! -x "$LOCAL_NODE" ]]; then
  LOCAL_NODE="$(command -v node || true)"
fi
if [[ -n "$LOCAL_NODE" && -x "$LOCAL_NODE" ]]; then
  "$LOCAL_PACKER" verify-parity --repo-root "$REPO_ROOT" --bin-dir "$LOCAL_BINS" --node-bin "$LOCAL_NODE"
else
  echo "FAIL: node binary not found locally for W1/W2 parity smoke test" >&2
  exit 1
fi
echo "[OK] Local build, ELF/Mach-O audit, and W1/W2 exact Node checksum parity passed"

# 6. Native Ryzen 9 9950X3D2 dead-strip W1/W2 + MLIR-20 W4 build & full ABBA/BAAB oracle
sync_dir() {
  local src="$1"
  local rel="$2"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/$rel"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$src/" "$REMOTE_HOST:~/$REMOTE_ROOT/$rel/"
  else
    tar -C "$src" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_ROOT/$rel/* && tar -C ~/$REMOTE_ROOT/$rel -xf -"
  fi
}

read -r -d '' LINUX_ORACLE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
SOURCE_REV="$2"
RECEIPT_OUT="$3"

export PATH="$HOME/.cargo/bin:/usr/lib/llvm-20/bin:$PATH"
EDGE="$WORK_ROOT/targets/cpu_io/edge_pack"
PLAT="$WORK_ROOT/platform"
BINS="$WORK_ROOT/edge_bins"
NODE_BIN="$HOME/opt/node22/bin/node"
[[ -x "$NODE_BIN" ]] || NODE_BIN="$(command -v node)"

echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version) | $(clang --version | head -n 1) | node $($NODE_BIN --version)"

# Ensure platform staticlibs and `vuro` compiler exist for REAL MLIR-20 W4 compilation.
if [[ ! -f "$PLAT/runtime_mem/target/release/libvuro_runtime_mem.a" ]]; then
  cargo build --manifest-path "$PLAT/runtime_mem/Cargo.toml" --release --quiet
fi
if [[ ! -f "$PLAT/pal/target/release/libvuro_pal.a" ]]; then
  cargo build --manifest-path "$PLAT/pal/Cargo.toml" --release --quiet
fi
if [[ ! -x "$PLAT/mlir_backend/target/release/vuro" ]]; then
  cargo build --manifest-path "$PLAT/mlir_backend/Cargo.toml" --release --bin vuro --quiet
fi

# Test and build vuro-edge-pack on Linux.
RUSTFLAGS="-D warnings" cargo test --manifest-path "$EDGE/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$EDGE/Cargo.toml" --release

# Pack stripped W1_cold_start, W2_worker, W2_memory_density, and REAL MLIR-20 W4_ecs_soa.
rm -rf "$BINS"
mkdir -p "$BINS"
"$EDGE/target/release/vuro-edge-pack" pack \
  --repo-root "$WORK_ROOT" \
  --out-dir "$BINS" \
  --with-w4 \
  --audit-json "$BINS/edge_pack_audit.json"

echo "=== [LINUX] Stripped ELF size & section audit ==="
ls -lh "$BINS/W1_cold_start" "$BINS/W2_worker" "$BINS/W2_memory_density" "$BINS/W4_ecs_soa"
size "$BINS/W1_cold_start" "$BINS/W2_worker" "$BINS/W2_memory_density" "$BINS/W4_ecs_soa"
readelf -S -W "$BINS/W1_cold_start"
readelf -S -W "$BINS/W2_worker"

# Quick parity smoke on Linux before full N=7 paired ABBA/BAAB oracle.
"$EDGE/target/release/vuro-edge-pack" verify-parity \
  --repo-root "$WORK_ROOT" \
  --bin-dir "$BINS" \
  --node-bin "$NODE_BIN"

# Execute serialized B3_STATS=on paired ABBA/BAAB full oracle (N=7 pairs) under flock.
flock /tmp/vuro_bench.lock python3 "$WORK_ROOT/verify/oracle/runner.py" \
  --compare "$BINS" \
  --workloads W1,W2,W4 \
  --mode full \
  --pairs 7 \
  --warmups 1 \
  --start-order ABBA \
  --node-bin "$NODE_BIN" \
  --build-flags "clang20-O3-march-native-gc-sections-strip-mlir20" \
  --source-rev "$SOURCE_REV" \
  --output "$RECEIPT_OUT" \
  --strict
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$SOURCE_REV" "$RECEIPT_LOCAL" <<<"$LINUX_ORACLE_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-003] Syncing edge_pack, platform, benchmarks & oracle harness to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$EDGE_DIR" "targets/cpu_io/edge_pack"
  sync_dir "$REPO_ROOT/benchmarks/v8" "benchmarks/v8"
  sync_dir "$REPO_ROOT/verify/oracle" "verify/oracle"
  for sub in mlir_backend frontend hir runtime_mem pal; do
    sync_dir "$REPO_ROOT/platform/$sub" "platform/$sub"
  done
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/docs"
  scp -q "$REPO_ROOT/docs/oracle_contract.md" "$REMOTE_HOST:~/$REMOTE_ROOT/docs/oracle_contract.md"

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  RECEIPT_REM="$REMOTE_ABS/targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$SOURCE_REV' '$RECEIPT_REM'" <<<"$LINUX_ORACLE_SCRIPT"

  scp -q "$REMOTE_HOST:$RECEIPT_REM" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 oracle receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot run sansha-249 oracle" >&2
  exit 1
fi

# 7. Strictly verify receipt parity, statistical significance, and contract targets (W1 >= 20x, W2 >= 15x, W4 >= 20x)
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    r = json.load(f)

assert r["aggregate"]["all_correctness_passed"] is True, "all_correctness_passed must be True"
targets = {"W1": (20.0, "ms"), "W2": (15.0, "KiB"), "W4": (20.0, "ms")}

for wid, (req, unit) in targets.items():
    w = r["workloads"][wid]
    st = w["stats"]
    sp = st["speedup"]
    ci_lo, ci_hi = sp["ci95"]
    gm = sp["geomean"]
    assert st["correctness_passed"] is True, f"{wid}: correctness failed: {st['correctness_failures']}"
    assert st["n_valid_pairs"] >= 7, f"{wid}: expected >= 7 valid pairs, got {st['n_valid_pairs']}"
    assert st["paired_diff"]["excludes_zero"] is True, f"{wid}: paired diff 95% CI includes 0"
    assert ci_lo >= req, f"{wid}: 95% CI lower bound {ci_lo:.3f}x < target {req:.1f}x"
    assert st["clears_contract_target"] is True, f"{wid}: clears_contract_target is False"
    assert st["verdict"] == "VALID_GAIN", f"{wid}: unexpected verdict {st['verdict']}"
    extra = ""
    if wid == "W2":
        sec = w.get("secondary_metrics", {})
        if "per_instance_pss_kb" in sec:
            vp = sec["per_instance_pss_kb"]["vuro_candidate"]["mean"]
            np = sec["per_instance_pss_kb"]["v8_node"]["mean"]
            extra = f" | per-worker PSS: VURO={vp:.1f} KiB vs V8={np:.1f} KiB (1k proj={vp*1000/1024:.1f} MiB)"
    print(
        f"[VERIFIED] {wid}: V8={st['baseline_stats']['mean']:.2f} {unit} -> "
        f"VURO={st['candidate_stats']['mean']:.2f} {unit} "
        f"| Geomean={gm:.3f}x 95% CI=[{ci_lo:.3f}x, {ci_hi:.3f}x] >= {req:.1f}x{extra}"
    )
PY

echo "=== [CIO-003] PASS ==="
