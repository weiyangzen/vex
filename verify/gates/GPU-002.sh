#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIMD_DIR="$REPO_ROOT/targets/parallel_gpu/simd_tiling"
GATE_PATH="$REPO_ROOT/verify/gates/GPU-002.sh"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [GPU-002] MLIR linalg/vector Auto-Tiling & AVX-512/NEON/SVE2 Micro-Kernel Gate ==="

# 1. Verify required files exist
for f in \
  "$SIMD_DIR/Cargo.toml" \
  "$SIMD_DIR/src/lib.rs" \
  "$SIMD_DIR/src/tiling.rs" \
  "$SIMD_DIR/src/emit_vector_mlir.rs" \
  "$SIMD_DIR/src/pipeline.rs" \
  "$SIMD_DIR/tests/simd_tiling_suite.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required vuro-simd-tiling modules and tests present"

# 2. Boundary Law audit inside targets/parallel_gpu/simd_tiling/
for forbidden in "targets/cpu_io" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$SIMD_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/parallel_gpu/simd_tiling/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/parallel_gpu/simd_tiling/"

# 3. Zero external crate dependencies & package metadata audit
python3 - "$SIMD_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-simd-tiling"' in txt, 'Cargo.toml must declare name = "vuro-simd-tiling"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {
    "../../../platform/frontend",
    "../../../platform/hir",
    "../../../platform/mlir_backend",
    "../../../platform/runtime_mem",
}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external dependencies verified (only 4 platform path deps)")
PY

# 4. LOC budget check (< 3000 LOC across owned paths)
CRATE_LOC="$(
  find "$SIMD_DIR" -path "$SIMD_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] GPU-002 LOC: targets/parallel_gpu/simd_tiling=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3000)"
if (( TOTAL_LOC >= 3000 )); then
  echo "FAIL: GPU-002 exceeds 3000 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 5. Select working local Cargo + rustc toolchain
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

# 6. Local release test suite (zero warnings enforced)
RUSTFLAGS="-D warnings" cargo test --manifest-path "$SIMD_DIR/Cargo.toml" --release -- --nocapture
echo "[OK] Local host tiling planner, HIR lowering, and textual MLIR verification passed"

# 7. Remote sansha-249 MLIR-20 + clang-20 + objdump + llvm-mca + native AVX-512 GFLOP/s verification
read -r -d '' LINUX_E2E_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
SIMD_REM="$WORK_ROOT/targets/parallel_gpu/simd_tiling"
export PATH="$HOME/.cargo/bin:/usr/lib/llvm-20/bin:$PATH"
echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version)"
echo "[LINUX] mlir-opt: $(/usr/lib/llvm-20/bin/mlir-opt --version | head -n 1)"
echo "[LINUX] llvm-mca: $(/usr/lib/llvm-20/bin/llvm-mca --version | head -n 1)"

LOG_FILE="/tmp/vuro_gpu002_test_$$.log"
trap 'rm -f "$LOG_FILE"' EXIT
RUSTFLAGS="-D warnings" cargo test --manifest-path "$SIMD_REM/Cargo.toml" --release -- --nocapture --test-threads=1 | tee "$LOG_FILE"

python3 - "$LOG_FILE" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert "[SKIP]" not in txt, "unexpected [SKIP] on sansha-249; full MLIR-20 toolchain required"
assert "ALL_KERNELS_VERIFIED_OK" in txt, "missing ALL_KERNELS_VERIFIED_OK from native AVX-512 harness"
m_dis = re.search(r"\[AVX-512 Disasm\] main: vfmadd_ps_zmm=(\d+) vfmadd_pd_zmm=(\d+) total_vfmadd_zmm=(\d+) total_zmm=(\d+)", txt)
assert m_dis, "missing [AVX-512 Disasm] report"
ps_cnt, pd_cnt, tot_fma, tot_zmm = map(int, m_dis.groups())
assert ps_cnt >= 16 and pd_cnt >= 4, f"insufficient AVX-512 FMA instructions: ps={ps_cnt} pd={pd_cnt}"
mcas = re.findall(r"\[llvm-mca (\S+)\] cpu=(\S+) hot_loop=\S+ fmas_in_block=(\d+) IPC=([0-9.]+)", txt)
assert len(mcas) >= 5, f"expected >= 5 llvm-mca kernel reports, got {len(mcas)}"
m_gemm = re.search(r"\[BENCH gemm_512x512x512\] vec4x32=([0-9.]+) GFLOP/s .* vec4x16=([0-9.]+) GFLOP/s .* linalg\.matmul=([0-9.]+) GFLOP/s", txt)
assert m_gemm, "missing [BENCH gemm_512x512x512] report"
print(f"[VERIFIED] AVX-512 objdump: vfmadd_ps_zmm={ps_cnt} vfmadd_pd_zmm={pd_cnt} total_vfmadd_zmm={tot_fma} total_zmm={tot_zmm}")
print(f"[VERIFIED] llvm-mca reports ({len(mcas)} kernels): " + ", ".join(f"{k}={ipc}({cpu})" for k, cpu, _, ipc in mcas))
print(f"[VERIFIED] GEMM 512^3 single-core GFLOP/s: 4x32={m_gemm.group(1)} | 4x16={m_gemm.group(2)} | linalg.matmul={m_gemm.group(3)}")
PY
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" <<<"$LINUX_E2E_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [GPU-002] Syncing platform/ & targets/parallel_gpu/simd_tiling/ to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{frontend,hir,mlir_backend,runtime_mem,pal} ~/$REMOTE_ROOT/targets/parallel_gpu/simd_tiling"
  for sub in frontend hir mlir_backend runtime_mem pal; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
    "$SIMD_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/parallel_gpu/simd_tiling/"
  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS'" <<<"$LINUX_E2E_SCRIPT"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 MLIR-20 + llvm-mca verification required" >&2
  exit 1
fi

echo "=== [GPU-002] PASS ==="
