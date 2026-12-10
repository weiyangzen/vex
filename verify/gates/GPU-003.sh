#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GPU_DIR="$REPO_ROOT/targets/parallel_gpu/gpu_offload"
GATE_PATH="$REPO_ROOT/verify/gates/GPU-003.sh"
RECEIPT_LOCAL="$GPU_DIR/w7_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"
SOURCE_REV="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"

echo "=== [GPU-003] VURO Unified Heterogeneous GPU Offload Gate (MLIR-20 NVVM/PTX + SPIR-V/MSL/HLSL + RTX 3090 W7) ==="

# 1. Verify required crate files, shaders, CUDA runtime, and example VURO kernels exist
for f in \
  "$GPU_DIR/Cargo.toml" \
  "$GPU_DIR/src/lib.rs" \
  "$GPU_DIR/src/kernel_ir.rs" \
  "$GPU_DIR/src/mlir_gpu.rs" \
  "$GPU_DIR/src/shader_emit.rs" \
  "$GPU_DIR/src/bin/vuro_gpu_driver.rs" \
  "$GPU_DIR/src/cuda_rt/mlir_ptx_runner.c" \
  "$GPU_DIR/src/cuda_rt/w7_cuda.cu" \
  "$GPU_DIR/examples/saxpy_kernel.vuro" \
  "$GPU_DIR/tests/gpu_offload_tests.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] Required vuro-gpu-offload modules, CUDA runtime, and VURO GPU kernel examples present"

# 2. Boundary Law audit inside targets/parallel_gpu/gpu_offload/
for forbidden in "targets/cpu_io" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$GPU_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/parallel_gpu/gpu_offload/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/parallel_gpu/gpu_offload/"

# 3. Zero external crate dependencies & package metadata audit
python3 - "$GPU_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-gpu-offload"' in txt, 'Cargo.toml must declare name = "vuro-gpu-offload"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {"../../../platform/frontend", "../../../platform/hir", "../../../platform/mlir_backend"}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external dependencies verified (frontend, hir, mlir_backend only)")
PY

# 4. LOC budget check (< 4500 LOC across owned paths)
CRATE_LOC="$(
  find "$GPU_DIR" -path "$GPU_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.cu' -o -name '*.c' -o -name '*.h' -o -name '*.toml' -o -name '*.vuro' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] GPU-003 LOC: targets/parallel_gpu/gpu_offload=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4500)"
if (( TOTAL_LOC >= 4500 )); then
  echo "FAIL: GPU-003 exceeds 4500 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 5. Select working local Cargo/rustc toolchain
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

# 6. Local release unit tests + cross-OS shader emission smoke test
RUSTFLAGS="-D warnings" cargo test --manifest-path "$GPU_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$GPU_DIR/Cargo.toml" --release --bin vuro-gpu-driver
LOCAL_OUT="$GPU_DIR/target/local_shader_smoke"
rm -rf "$LOCAL_OUT"
"$GPU_DIR/target/release/vuro-gpu-driver" "$GPU_DIR/examples/saxpy_kernel.vuro" --out-dir "$LOCAL_OUT" --sm sm_86
test -s "$LOCAL_OUT/vuro_gpu.mlir"
test -s "$LOCAL_OUT/vuro_gpu_launch.mlir"
test -s "$LOCAL_OUT/vuro_gpu.metal"
test -s "$LOCAL_OUT/vuro_gpu.hlsl"
test -s "$LOCAL_OUT/vuro_gpu.cu"
echo "[OK] Local MLIR GPU + SPIR-V + Metal MSL + DX12 HLSL + CUDA emission tests passed"

# 7. Remote Linux + RTX 3090 (sm_86) + MLIR-20 verification & W7 ABBA/BAAB oracle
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

read -r -d '' REMOTE_GPU_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
ROOT="$1"
SOURCE_REV="$2"
GPU_REM="$ROOT/targets/parallel_gpu/gpu_offload"
OUT_DIR="$GPU_REM/target/mlir_artifacts"
CUDA_BIN_DIR="$GPU_REM/target/cuda_bin"
RECEIPT_REM="$GPU_REM/w7_receipt_sansha249.json"

export PATH="$HOME/.cargo/bin:/usr/local/cuda/bin:/usr/lib/llvm-20/bin:$PATH"
mkdir -p "$OUT_DIR" "$CUDA_BIN_DIR"

# Auto-select the RTX 3090 with the most free VRAM if CUDA_VISIBLE_DEVICES is unset
if [[ -z "${CUDA_VISIBLE_DEVICES:-}" ]] && command -v nvidia-smi >/dev/null 2>&1; then
  BEST_GPU="$(nvidia-smi --query-gpu=index,memory.free --format=csv,noheader,nounits \
    | sort -t',' -k2 -nr | head -n 1 | cut -d',' -f1 | tr -d ' ')"
  if [[ -n "$BEST_GPU" ]]; then
    export CUDA_VISIBLE_DEVICES="$BEST_GPU"
  fi
fi

echo "[REMOTE] $(uname -srm) | $(rustc --version) | $(mlir-opt-20 --version | head -n 1)"
echo "[REMOTE] GPU: $(nvidia-smi --query-gpu=index,name,compute_cap,memory.free,driver_version --format=csv,noheader | tr '\n' ';' ) | CUDA_VISIBLE_DEVICES=${CUDA_VISIBLE_DEVICES:-all}"
echo "[REMOTE] nvcc: $(nvcc --version | tail -n 1)"

# 7a. Full Rust + live MLIR-20 NVVM/PTX + SPIR-V + Rust-SPV deserialize test suite
RUSTFLAGS="-D warnings" cargo test --manifest-path "$GPU_REM/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$GPU_REM/Cargo.toml" --release --bin vuro-gpu-driver

# 7b. Run vuro-gpu-driver on examples/saxpy_kernel.vuro -> real MLIR-20 NVVM->PTX (sm_86) + SPIR-V (.spv)
"$GPU_REM/target/release/vuro-gpu-driver" \
  "$GPU_REM/examples/saxpy_kernel.vuro" \
  --out-dir "$OUT_DIR" \
  --sm sm_86 \
  --require-mlir

test -s "$OUT_DIR/vuro_gpu.ptx"
test -s "$OUT_DIR/vuro_gpu_outlined.ptx"
test -s "$OUT_DIR/vuro_gpu.mlir.spv"
test -s "$OUT_DIR/vuro_gpu.metal"
test -s "$OUT_DIR/vuro_gpu.hlsl"

# 7c. Compile & execute MLIR-20 generated PTX live on physical RTX 3090 via libcuda.so (cuModuleLoadData + cuLaunchKernel)
CC_BIN="$(command -v clang-20 || command -v clang || command -v gcc)"
"$CC_BIN" -O2 -Wall -Wextra \
  -I/usr/local/cuda/include \
  "$GPU_REM/src/cuda_rt/mlir_ptx_runner.c" \
  -L/usr/lib/x86_64-linux-gnu -lcuda -lm \
  -o "$CUDA_BIN_DIR/mlir_ptx_runner"

PTX_PROOF="$("$CUDA_BIN_DIR/mlir_ptx_runner" --ptx "$OUT_DIR/vuro_gpu.ptx" --n 1048576 --alpha 0.625)"
echo "[MLIR->PTX->RTX3090 PROOF] $PTX_PROOF"
python3 - "$PTX_PROOF" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "PASS", f"MLIR PTX execution failed: {d}"
assert d["rel_l2"] <= 1e-6, f"MLIR PTX rel_l2 too high: {d['rel_l2']}"
assert d["sm"] == "sm_86", f"expected sm_86, got {d['sm']}"
print(f"[OK] End-to-end Vuro .vuro -> HIR -> MLIR-20 -> NVVM -> PTX -> RTX 3090 verified: rel_l2={d['rel_l2']:.2e}, bw={d['gb_s']} GB/s")
PY

# 7d. Compile W7_gpu_compute native CUDA binary targeting sm_86 Ampere
/usr/local/cuda/bin/nvcc -O3 -arch=sm_86 -Xcompiler -O3 \
  "$GPU_REM/src/cuda_rt/w7_cuda.cu" \
  -o "$CUDA_BIN_DIR/W7_gpu_compute"

# 7e. Quick GPU telemetry capture (CUDA event BW + occupancy; plus nsys quick trace if permitted)
"$CUDA_BIN_DIR/W7_gpu_compute" --mode full --seed 1337 --profile
if command -v nsys >/dev/null 2>&1; then
  NSYS_OUT="/tmp/vuro_w7_nsys_$$"
  if nsys profile --stats=true --force-overwrite=true -o "$NSYS_OUT" \
      "$CUDA_BIN_DIR/W7_gpu_compute" --mode full --seed 1337 >/tmp/vuro_w7_nsys_log_$$.txt 2>&1; then
    grep -E "w7_fused|w7_final|CUDA Kernel Statistics|Time \(%\)" /tmp/vuro_w7_nsys_log_$$.txt | head -n 12 || true
  else
    echo "[INFO] nsys non-root trace skipped (hardware perf counter permissions); CUDA event telemetry captured above"
  fi
  rm -f "${NSYS_OUT}".* /tmp/vuro_w7_nsys_log_$$.txt
fi

# 7f. Run locked B3_STATS=on ABBA/BAAB oracle comparison (W7 full, 7 pairs vs pinned Node v22.14.0)
flock /tmp/vuro_bench.lock python3 "$ROOT/verify/oracle/runner.py" \
  --compare "$CUDA_BIN_DIR" \
  --workloads W7 \
  --mode full \
  --pairs 7 \
  --warmups 1 \
  --start-order ABBA \
  --node-bin "$HOME/opt/node22/bin/node" \
  --build-flags "nvcc-O3-sm86-mlir20-gpu" \
  --source-rev "$SOURCE_REV" \
  --output "$RECEIPT_REM" \
  --strict
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$SOURCE_REV" <<<"$REMOTE_GPU_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [GPU-003] Syncing crates & oracle harness to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  for sub in pal runtime_mem frontend hir mlir_backend; do
    sync_dir "$REPO_ROOT/platform/$sub" "platform/$sub"
  done
  sync_dir "$GPU_DIR" "targets/parallel_gpu/gpu_offload"
  sync_dir "$REPO_ROOT/benchmarks/v8" "benchmarks/v8"
  sync_dir "$REPO_ROOT/verify/oracle" "verify/oracle"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/docs"
  scp -q "$REPO_ROOT/docs/oracle_contract.md" "$REMOTE_HOST:~/$REMOTE_ROOT/docs/oracle_contract.md"

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$SOURCE_REV'" <<<"$REMOTE_GPU_SCRIPT"

  scp -q "$REMOTE_HOST:~/$REMOTE_ROOT/targets/parallel_gpu/gpu_offload/w7_receipt_sansha249.json" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 W7 oracle receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote Linux GPU host '$REMOTE_HOST' unreachable; sansha-249 RTX 3090 verification required" >&2
  exit 1
fi

# 8. Strictly verify W7 receipt parity (rel_l2 <= 1e-5) and speedup (>= 150.0x 95% CI lower bound vs V8)
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    r = json.load(f)

assert r["aggregate"]["all_correctness_passed"] is True, "all_correctness_passed must be True"
w = r["workloads"]["W7"]
st = w["stats"]
sp = st["speedup"]
ci_lo, ci_hi = sp["ci95"]
gm = sp["geomean"]
assert st["correctness_passed"] is True, f"W7 correctness failed: {st['correctness_failures']}"
assert st["n_valid_pairs"] >= 7, f"W7 expected >= 7 valid pairs, got {st['n_valid_pairs']}"
assert st["paired_diff"]["excludes_zero"] is True, "W7 paired diff 95% CI includes 0"
print(
    f"[W7 ORACLE] V8={st['baseline_stats']['mean']:.2f}ms (med={st['baseline_stats']['median']:.2f}ms) "
    f"-> VURO RTX3090={st['candidate_stats']['mean']:.4f}ms (med={st['candidate_stats']['median']:.4f}ms) "
    f"| Geomean={gm:.2f}x 95% CI=[{ci_lo:.2f}x, {ci_hi:.2f}x] vs target >= 150.0x "
    f"| verdict={st['verdict']} | correctness_passed={st['correctness_passed']}"
)
assert ci_lo >= 150.0 and st["clears_contract_target"], (
    f"W7 95% CI lower bound {ci_lo:.2f}x < contract target 150.0x"
)
PY

echo "=== [GPU-003] PASS ==="
