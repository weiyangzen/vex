#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FUZZ_DIR="$REPO_ROOT/targets/migrate/diff_fuzz"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-002.sh"
LOCAL_RECEIPT="$FUZZ_DIR/diff_fuzz_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [MIG-002] Automated V8 (Node v22) vs VURO MLIR-20 Differential Fuzzer Gate ==="

# 1. Boundary Law audit inside targets/migrate/diff_fuzz/
for forbidden in "targets/cpu_io" "targets/parallel_gpu"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$FUZZ_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/migrate/diff_fuzz/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/migrate/diff_fuzz/"

# 2. Zero external crate dependency & package metadata audit
python3 - "$FUZZ_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-diff-fuzz"' in txt, 'Cargo.toml must declare name = "vuro-diff-fuzz"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {"../ts_to_vuro", "../../../platform/frontend", "../../../platform/hir", "../../../platform/mlir_backend"}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external dependencies verified (only ts_to_vuro, frontend, hir, mlir_backend)")
PY

# 3. LOC budget check (< 2500 LOC across owned code paths)
FUZZ_LOC="$(
  find "$FUZZ_DIR" -path "$FUZZ_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((FUZZ_LOC + GATE_LOC))"
echo "[INFO] MIG-002 LOC: targets/migrate/diff_fuzz=$FUZZ_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 2500)"
if (( TOTAL_LOC >= 2500 )); then
  echo "FAIL: MIG-002 exceeds 2500 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 4. Select working local Cargo + rustc toolchain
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

# 5. Local release test suite + 60-seed TS -> VURO -> HIR -> MLIR structural fuzz
RUSTFLAGS="-D warnings" cargo test --manifest-path "$FUZZ_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$FUZZ_DIR/Cargo.toml" --release --bin vuro-diff-fuzz
LOCAL_BIN="$FUZZ_DIR/target/release/vuro-diff-fuzz"
"$LOCAL_BIN" --mode structural --seeds 60 --start-seed 1
echo "[OK] Local 60-seed TS -> VURO -> HIR -> MLIR structural fuzz passed"

# 6. Native 60-seed Node v22.14.0 (V8) vs compiled VURO ELF differential fuzzing on Linux / sansha-249
read -r -d '' LINUX_FUZZ_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
RECEIPT_OUT="$2"
export PATH="$HOME/.cargo/bin:$PATH"

NODE22=""
for cand in "${VURO_NODE:-}" "$HOME/opt/node22/bin/node" "$(command -v node || true)"; do
  if [[ -n "$cand" && -x "$cand" ]]; then
    ver="$("$cand" --version 2>/dev/null || true)"
    if [[ "$ver" == v22.* || "$ver" == v2[3-9].* ]]; then
      NODE22="$cand"
      break
    fi
  fi
done
if [[ -z "$NODE22" ]]; then
  echo "FAIL: Node.js v22+ not found on Linux host" >&2
  exit 1
fi
export VURO_NODE="$NODE22"

echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version)"
echo "[LINUX] node: $("$VURO_NODE" --version) ($VURO_NODE)"
echo "[LINUX] mlir-opt: $(/usr/lib/llvm-20/bin/mlir-opt --version | head -n 1)"

cargo build --manifest-path "$WORK_ROOT/platform/runtime_mem/Cargo.toml" --release --quiet
cargo build --manifest-path "$WORK_ROOT/platform/pal/Cargo.toml" --release --quiet

FUZZ_MANIFEST="$WORK_ROOT/targets/migrate/diff_fuzz/Cargo.toml"
RUSTFLAGS="-D warnings" cargo test --manifest-path "$FUZZ_MANIFEST" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$FUZZ_MANIFEST" --release --bin vuro-diff-fuzz

BIN="$WORK_ROOT/targets/migrate/diff_fuzz/target/release/vuro-diff-fuzz"
"$BIN" --mode native --seeds 60 --start-seed 1 --require-speedup --receipt "$RECEIPT_OUT"
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$LOCAL_RECEIPT" <<<"$LINUX_FUZZ_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [MIG-002] Syncing workspace deps to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{frontend,hir,runtime_mem,pal,mlir_backend} ~/$REMOTE_ROOT/targets/migrate/{ts_to_vuro,diff_fuzz}"
  for sub in frontend hir runtime_mem pal mlir_backend; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  for sub in ts_to_vuro diff_fuzz; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' --exclude 'diff_fuzz_receipt_*.json' \
      "$REPO_ROOT/targets/migrate/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/$sub/"
  done

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  REMOTE_RECEIPT="$REMOTE_ABS/targets/migrate/diff_fuzz/diff_fuzz_receipt_sansha249.json"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$REMOTE_RECEIPT'" <<<"$LINUX_FUZZ_SCRIPT"
  rsync -az "$REMOTE_HOST:$REMOTE_RECEIPT" "$LOCAL_RECEIPT"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 native V8 vs VURO verification required" >&2
  exit 1
fi

# 7. Validate structured sansha-249 JSON receipt invariants
python3 - "$LOCAL_RECEIPT" <<'PY'
import json, pathlib, sys

rep = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert rep["schema_version"] == "vuro-diff-fuzz-receipt/v1", rep["schema_version"]
assert rep["execution_mode"] == "native_v8_vs_vuro_elf", rep["execution_mode"]
assert str(rep["node_version"]).startswith("v22."), rep["node_version"]
assert rep["total_cases"] >= 60, rep["total_cases"]
assert rep["passed_cases"] == rep["total_cases"], (rep["passed_cases"], rep["total_cases"])
assert rep["mismatch_count"] == 0, rep["mismatch_count"]

fams = rep["family_counts"]
for expected in ("scalar_control_flow", "soa_pipeline", "multi_step_update", "edge_cases"):
    assert fams.get(expected, 0) >= 15, f"missing/low family {expected}: {fams}"

for c in rep["cases"]:
    assert c["structural_ok"] and c["native_executed"] and c["parity_ok"], c
    if c["output_kind"] == "int_exact":
        assert c["abs_err"] == 0.0, c
    else:
        assert c["rel_err"] <= 1e-10, c

sp = rep["speedup_summary"]
assert sp["compute_cases"] >= 40, sp
assert sp["median_speedup"] > 1.0 and sp["geomean_speedup"] > 1.0, sp
print(
    f'[OK] sansha-249 receipt verified: {rep["passed_cases"]}/{rep["total_cases"]} parity PASS (0 mismatches) | '
    f'node={rep["node_version"]} | compute={sp["compute_cases"]} | '
    f'median={sp["median_speedup"]:.2f}x | geomean={sp["geomean_speedup"]:.2f}x | '
    f'total_v8={sp["total_v8_ms"]:.2f}ms vs total_vuro={sp["total_vuro_ms"]:.2f}ms'
)
PY

echo "=== [MIG-002] PASS ==="
