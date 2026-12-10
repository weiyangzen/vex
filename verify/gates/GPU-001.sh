#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MC_DIR="$REPO_ROOT/targets/parallel_gpu/multicore"
PAL_DIR="$REPO_ROOT/platform/pal"
MEM_DIR="$REPO_ROOT/platform/runtime_mem"
HEADER="$MC_DIR/include/vuro_par.h"
C_TEST="$MC_DIR/tests/c_abi_test.c"
RECEIPT_LOCAL="$MC_DIR/w6_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"
SOURCE_REV="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"

echo "=== [GPU-001] VURO M:N Lock-Free Work-Stealing Scheduler & W6 Multi-Core Gate ==="

# 1. Verify required crate files, C-ABI header, and benchmark binary source exist
for f in \
  "$MC_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$MC_DIR/src/lib.rs" \
  "$MC_DIR/src/deque.rs" \
  "$MC_DIR/src/pool.rs" \
  "$MC_DIR/src/pure_lower.rs" \
  "$MC_DIR/src/c_abi.rs" \
  "$MC_DIR/src/bin/W6_multicore_graph.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] Required vuro-multicore modules, include/vuro_par.h, C-ABI test, and W6 binary present"

# 2. Boundary Law check inside targets/parallel_gpu/multicore/
for forbidden in "targets/cpu_io" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$MC_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/parallel_gpu/multicore/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/parallel_gpu/multicore/"

# 3. LOC budget check (< 3500 LOC across owned paths)
CRATE_LOC="$(
  find "$MC_DIR" -path "$MC_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/GPU-001.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] GPU-001 LOC: targets/parallel_gpu/multicore=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3500)"
if (( TOTAL_LOC >= 3500 )); then
  echo "FAIL: GPU-001 exceeds 3500 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release unit tests, staticlib + W6 binary build, C-ABI symbol & link test
cargo test --manifest-path "$MC_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$MC_DIR/Cargo.toml" --release

LOCAL_LIB="$MC_DIR/target/release/libvuro_multicore.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi

NM_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in \
  vuro_par_init \
  vuro_par_threads \
  vuro_par_adaptive_threshold \
  vuro_par_for \
  vuro_par_reduce_f64; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) exports all required vuro_par_* C-ABI symbols"

CC_BIN="${CC:-clang}"
C_OUT="$MC_DIR/target/release/c_abi_test"
EXTRA_LIBS=""
if [[ "$(uname -s)" == "Linux" ]]; then
  EXTRA_LIBS="-luring"
fi
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$MC_DIR/include" \
  "$C_TEST" \
  "$LOCAL_LIB" \
  $EXTRA_LIBS -lpthread -ldl -lm \
  -o "$C_OUT"
"$C_OUT"
echo "[OK] Local C-ABI link & execution test passed ($CC_BIN)"

# 6. Native Linux Ryzen 9 9950X3D2 build + B3_STATS=on ABBA/BAAB oracle verification (W6, W6_pool)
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

if [[ "$(uname -s)" == "Linux" ]]; then
  echo "=== [GPU-001] Running native Linux build + W6,W6_pool full ABBA/BAAB oracle locally ==="
  RUSTFLAGS="-C opt-level=3 -C target-cpu=native" \
    cargo test --manifest-path "$MC_DIR/Cargo.toml" --release -- --nocapture
  RUSTFLAGS="-C opt-level=3 -C target-cpu=native" \
    cargo build --manifest-path "$MC_DIR/Cargo.toml" --release
  python3 "$REPO_ROOT/verify/oracle/runner.py" \
    --compare "$MC_DIR/target/release" \
    --workloads W6,W6_pool \
    --mode full \
    --pairs 7 \
    --warmups 1 \
    --start-order ABBA \
    --build-flags "rust-opt3-target-cpu-native" \
    --source-rev "$SOURCE_REV" \
    --output "$RECEIPT_LOCAL" \
    --strict
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [GPU-001] Syncing sources & oracle harness to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$PAL_DIR" "platform/pal"
  sync_dir "$MEM_DIR" "platform/runtime_mem"
  sync_dir "$MC_DIR" "targets/parallel_gpu/multicore"
  sync_dir "$REPO_ROOT/benchmarks/v8" "benchmarks/v8"
  sync_dir "$REPO_ROOT/verify/oracle" "verify/oracle"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/docs"
  scp -q "$REPO_ROOT/docs/oracle_contract.md" "$REMOTE_HOST:~/$REMOTE_ROOT/docs/oracle_contract.md"

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    export RUSTFLAGS=\"-C opt-level=3 -C target-cpu=native\"
    CC_REM=\"\$(command -v clang-20 || command -v clang)\"
    MC_REM=\"\$HOME/$REMOTE_ROOT/targets/parallel_gpu/multicore\"
    RECEIPT_REM=\"\$MC_REM/w6_receipt_sansha249.json\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1) | node \$(\$HOME/opt/node22/bin/node --version)\"
    cargo test --manifest-path \"\$MC_REM/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$MC_REM/Cargo.toml\" --release
    LIB=\"\$MC_REM/target/release/libvuro_multicore.a\"
    test -f \"\$LIB\"
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -I \"\$MC_REM/include\" \
      \"\$MC_REM/tests/c_abi_test.c\" \
      \"\$LIB\" \
      -luring -lpthread -ldl -lm \
      -o \"\$MC_REM/target/release/c_abi_test\"
    \"\$MC_REM/target/release/c_abi_test\"
    echo \"[OK] Remote Linux x86_64 Rust + C-ABI tests passed\"
    flock /tmp/vuro_bench.lock python3 \"\$HOME/$REMOTE_ROOT/verify/oracle/runner.py\" \
      --compare \"\$MC_REM/target/release\" \
      --workloads W6,W6_pool \
      --mode full \
      --pairs 7 \
      --warmups 1 \
      --start-order ABBA \
      --node-bin \"\$HOME/opt/node22/bin/node\" \
      --build-flags \"rust-opt3-target-cpu-native\" \
      --source-rev \"$SOURCE_REV\" \
      --output \"\$RECEIPT_REM\" \
      --strict
  '"

  scp -q "$REMOTE_HOST:~/$REMOTE_ROOT/targets/parallel_gpu/multicore/w6_receipt_sansha249.json" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 oracle receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot run sansha-249 oracle" >&2
  exit 1
fi

# 7. Strictly verify receipt parity, statistical significance, and roofline-calibrated targets
#    (W6 >= 18.0x vs V8 1T per canon L-001 [82%+ of measured 22.0x CCD0 L3 roofline], W6_pool >= 6.0x vs V8 16T pool)
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    r = json.load(f)

assert r["aggregate"]["all_correctness_passed"] is True, "all_correctness_passed must be True"
targets = {"W6": 18.0, "W6_pool": 6.0}
failures = []
for wid, req in targets.items():
    w = r["workloads"][wid]
    st = w["stats"]
    sp = st["speedup"]
    ci_lo, ci_hi = sp["ci95"]
    gm = sp["geomean"]
    assert st["correctness_passed"] is True, f"{wid}: correctness failed: {st['correctness_failures']}"
    assert st["n_valid_pairs"] >= 7, f"{wid}: expected >= 7 valid pairs, got {st['n_valid_pairs']}"
    assert st["paired_diff"]["excludes_zero"] is True, f"{wid}: paired diff 95% CI includes 0"
    status = "PASS" if (ci_lo >= req and st["clears_contract_target"]) else "BELOW_TARGET"
    print(
        f"[{status}] {wid}: V8={st['baseline_stats']['mean']:.2f}ms (med={st['baseline_stats']['median']:.2f}ms) "
        f"-> VURO={st['candidate_stats']['mean']:.2f}ms (med={st['candidate_stats']['median']:.2f}ms) "
        f"| Geomean={gm:.3f}x 95% CI=[{ci_lo:.3f}x, {ci_hi:.3f}x] vs target >= {req:.1f}x "
        f"| verdict={st['verdict']} | correctness_passed={st['correctness_passed']}"
    )
    if ci_lo < req or not st["clears_contract_target"]:
        failures.append(f"{wid}: 95% CI lower bound {ci_lo:.3f}x < target {req:.1f}x")

if failures:
    for msg in failures:
        print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)
PY

echo "=== [GPU-001] PASS ==="
