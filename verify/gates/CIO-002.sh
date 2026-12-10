#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CODECS_DIR="$REPO_ROOT/targets/cpu_io/codecs"
IO_DIR="$REPO_ROOT/targets/cpu_io/io_runtime"
PAL_DIR="$REPO_ROOT/platform/pal"
MEM_DIR="$REPO_ROOT/platform/runtime_mem"
RECEIPT_LOCAL="$CODECS_DIR/w3_w5_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"
SOURCE_REV="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"

echo "=== [CIO-002] VURO SIMD JSON/HTTP/Binary Codecs & UTF-8 + BLAKE3 Pipeline Gate ==="

# 1. Verify required crate modules, binaries, and tests exist
for f in \
  "$CODECS_DIR/Cargo.toml" \
  "$CODECS_DIR/src/lib.rs" \
  "$CODECS_DIR/src/simd_scan.rs" \
  "$CODECS_DIR/src/json_schema.rs" \
  "$CODECS_DIR/src/blake3_simd.rs" \
  "$CODECS_DIR/src/bin/W3_json_http.rs" \
  "$CODECS_DIR/src/bin/W5_utf8_hash.rs" \
  "$CODECS_DIR/tests/codecs_integration.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required vuro-codecs modules, binaries, and tests present"

# 2. Boundary Law check inside targets/cpu_io/codecs/
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$CODECS_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/codecs/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/cpu_io/codecs/"

# 3. LOC budget check (< 3500 LOC across owned paths)
CRATE_LOC="$(
  find "$CODECS_DIR" -path "$CODECS_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/CIO-002.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] CIO-002 LOC: targets/cpu_io/codecs=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3500)"
if (( TOTAL_LOC >= 3500 )); then
  echo "FAIL: CIO-002 exceeds 3500 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release unit & integration tests + binary build
cargo test --manifest-path "$CODECS_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$CODECS_DIR/Cargo.toml" --release --bins
echo "[OK] Local release tests and binary builds passed"

# 6. Native Ryzen 9 9950X3D2 AVX-512 build & B3_STATS=on ABBA/BAAB oracle verification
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
  echo "=== [CIO-002] Running native Linux AVX-512 build + W3,W5 full ABBA/BAAB oracle locally ==="
  RUSTFLAGS="-C opt-level=3 -C target-cpu=native" \
    cargo test --manifest-path "$CODECS_DIR/Cargo.toml" --release -- --nocapture
  RUSTFLAGS="-C opt-level=3 -C target-cpu=native" \
    cargo build --manifest-path "$CODECS_DIR/Cargo.toml" --release --bins
  python3 "$REPO_ROOT/verify/oracle/runner.py" \
    --compare "$CODECS_DIR/target/release" \
    --workloads W3,W5 \
    --mode full \
    --pairs 7 \
    --warmups 1 \
    --start-order ABBA \
    --build-flags "rust-opt3-target-cpu-native" \
    --source-rev "$SOURCE_REV" \
    --output "$RECEIPT_LOCAL" \
    --strict
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-002] Syncing sources & oracle harness to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$PAL_DIR" "platform/pal"
  sync_dir "$MEM_DIR" "platform/runtime_mem"
  sync_dir "$IO_DIR" "targets/cpu_io/io_runtime"
  sync_dir "$CODECS_DIR" "targets/cpu_io/codecs"
  sync_dir "$REPO_ROOT/benchmarks/v8" "benchmarks/v8"
  sync_dir "$REPO_ROOT/verify/oracle" "verify/oracle"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/docs"
  scp -q "$REPO_ROOT/docs/oracle_contract.md" "$REMOTE_HOST:~/$REMOTE_ROOT/docs/oracle_contract.md"

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    export RUSTFLAGS=\"-C opt-level=3 -C target-cpu=native\"
    CODECS_REM=\"\$HOME/$REMOTE_ROOT/targets/cpu_io/codecs\"
    RECEIPT_REM=\"\$CODECS_REM/w3_w5_receipt_sansha249.json\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | node \$(\$HOME/opt/node22/bin/node --version)\"
    cargo test --manifest-path \"\$CODECS_REM/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$CODECS_REM/Cargo.toml\" --release --bins
    python3 \"\$HOME/$REMOTE_ROOT/verify/oracle/runner.py\" \
      --compare \"\$CODECS_REM/target/release\" \
      --workloads W3,W5 \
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

  scp -q "$REMOTE_HOST:~/$REMOTE_ROOT/targets/cpu_io/codecs/w3_w5_receipt_sansha249.json" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 oracle receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot run sansha-249 oracle" >&2
  exit 1
fi

# 7. Strictly verify receipt parity, statistical significance, and contract targets (W3 >= 8.0x, W5 >= 12.0x)
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    r = json.load(f)

assert r["aggregate"]["all_correctness_passed"] is True, "all_correctness_passed must be True"
targets = {"W3": 8.0, "W5": 12.0}
for wid, req in targets.items():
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
    sec = w.get("secondary_metrics", {})
    extra = ""
    if "rps" in sec:
        extra = f" | VURO RPS={sec['rps']['vuro_candidate']['mean']:.1f} (V8={sec['rps']['v8_node']['mean']:.1f})"
    elif "throughput_mb_s" in sec:
        extra = f" | VURO MiB/s={sec['throughput_mb_s']['vuro_candidate']['mean']:.1f} (V8={sec['throughput_mb_s']['v8_node']['mean']:.1f})"
    print(
        f"[VERIFIED] {wid}: V8={st['baseline_stats']['mean']:.2f}ms -> VURO={st['candidate_stats']['mean']:.2f}ms "
        f"| Geomean={gm:.3f}x 95% CI=[{ci_lo:.3f}x, {ci_hi:.3f}x] >= {req:.1f}x{extra}"
    )
PY

echo "=== [CIO-002] PASS ==="
