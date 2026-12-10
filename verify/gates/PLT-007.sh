#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BE_DIR="$REPO_ROOT/platform/mlir_backend"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-007.sh"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_PLATFORM_DIR:-vuro-work/platform}"

echo "=== [PLT-007] Decoupled Typed MLIR 20 Backend + Parallel LLVM-20/LLD-20 Driver Gate ==="

# 1. Boundary Law audit inside platform/mlir_backend/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$BE_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/mlir_backend/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/mlir_backend/"

# 2. Zero external crate dependencies & package metadata audit
python3 - "$BE_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-mlir-backend"' in txt, 'Cargo.toml must declare name = "vuro-mlir-backend"'
assert 'name = "vuro"' in txt, 'Cargo.toml must declare [[bin]] name = "vuro"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {"../frontend", "../hir", "../runtime_mem", "../pal"}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external dependencies verified (only ../frontend, ../hir, ../runtime_mem, ../pal)")
PY

# 3. LOC budget check (< 4500 LOC across owned paths)
BE_LOC="$(
  find "$BE_DIR" -path "$BE_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name '*.vuro' -o -name '*.c' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((BE_LOC + GATE_LOC))"
echo "[INFO] PLT-007 LOC: platform/mlir_backend=$BE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4500)"
if (( TOTAL_LOC >= 4500 )); then
  echo "FAIL: PLT-007 exceeds 4500 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release build + test suite + CLI smoke (zero warnings enforced)
RUSTFLAGS="-D warnings" cargo test --manifest-path "$BE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$BE_DIR/Cargo.toml" --release --bin vuro
LOCAL_VURO="$BE_DIR/target/release/vuro"
"$LOCAL_VURO" check "$BE_DIR/examples/fib_loop.vuro"
"$LOCAL_VURO" check "$BE_DIR/examples/w4_kernel.vuro"
"$LOCAL_VURO" emit-mlir "$BE_DIR/examples/w4_kernel.vuro" >/dev/null
"$LOCAL_VURO" emit-mlir "$BE_DIR/examples/w4_kernel.vuro" --gpu >/dev/null
echo "[OK] Local macOS/host MLIR emission, GPU dialect emission, SSA verify, and vuro CLI passed"

# 6. Remote end-to-end MLIR-20 + LLVM-20 + LLD-20 verification on sansha-249 (9950X3D2 32-thread)
read -r -d '' LINUX_E2E_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
PLAT_ROOT="$1"
BE="$PLAT_ROOT/mlir_backend"
VURO="$BE/target/release/vuro"
export PATH="$HOME/.cargo/bin:$PATH"
echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version)"
echo "[LINUX] mlir-opt: $(/usr/lib/llvm-20/bin/mlir-opt --version | head -n 1)"

# Ensure runtime staticlibs exist for linking.
cargo build --manifest-path "$PLAT_ROOT/runtime_mem/Cargo.toml" --release --quiet
cargo build --manifest-path "$PLAT_ROOT/pal/Cargo.toml" --release --quiet

# Full release test suite (zero warnings, real mlir-opt-20, mlir-translate-20, clang-20, lld-20, W4 & GPU verify).
RUSTFLAGS="-D warnings" cargo test --manifest-path "$BE/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$BE/Cargo.toml" --release --bin vuro

# Real `vuro run` (Dev & Release) on examples/fib_loop.vuro.
"$VURO" run "$BE/examples/fib_loop.vuro"
"$VURO" run "$BE/examples/fib_loop.vuro" --release
echo "[OK] vuro run examples/fib_loop.vuro passed (Dev + Release)"

# Real `vuro build` + execution of W4 1M-Body 20-step MLIR-compiled kernel.
W4_BIN="/tmp/vuro_plt007_w4_$$"
"$VURO" build "$BE/examples/w4_kernel.vuro" --release --extra-c "$BE/examples/w4_harness.c" -o "$W4_BIN"
W4_JSON="$("$W4_BIN" --full --seed 1337 --runs 3)"
rm -f "$W4_BIN"
echo "[W4 E2E] $W4_JSON"

# Real `vuro bench-w8` 100k-LOC 32-thread parallel Dev (< 1.5s) and Release (< 6.0s).
W8_DEV="$("$VURO" bench-w8 --modules 100 --loc 100000)"
echo "$W8_DEV"
W8_REL="$("$VURO" bench-w8 --release --modules 100 --loc 100000)"
echo "$W8_REL"

python3 - "$W4_JSON" "$W8_DEV" "$W8_REL" <<'PY'
import json, re, sys

w4 = json.loads(sys.argv[1])
v8_checksum = 185361692.4556469
diff = abs(w4["checksum"] - v8_checksum)
assert diff <= 1e-12, f"W4 checksum mismatch: vuro={w4['checksum']} v8={v8_checksum} diff={diff:.3e}"
assert w4["speedup_vs_v8"] >= 20.0, f"W4 speedup {w4['speedup_vs_v8']}x < 20x ({w4['elapsed_ms']}ms)"
print(f"[OK] W4 MLIR verified: elapsed={w4['elapsed_ms']:.4f}ms speedup={w4['speedup_vs_v8']:.2f}x (>=20x) diff={diff:.3e} (<=1e-12)")

m_dev = re.search(r"\[W8 dev\].*loc=(\d+).*total_s=([0-9.]+)", sys.argv[2])
assert m_dev, f"missing [W8 dev] output: {sys.argv[2]}"
dev_loc, dev_s = int(m_dev.group(1)), float(m_dev.group(2))
assert dev_loc >= 100_000 and dev_s < 1.5, f"W8 Dev failed: loc={dev_loc} total_s={dev_s:.3f}s (budget < 1.5s)"

m_rel = re.search(r"\[W8 release\].*loc=(\d+).*total_s=([0-9.]+)", sys.argv[3])
assert m_rel, f"missing [W8 release] output: {sys.argv[3]}"
rel_loc, rel_s = int(m_rel.group(1)), float(m_rel.group(2))
assert rel_loc >= 100_000 and rel_s < 6.0, f"W8 Release failed: loc={rel_loc} total_s={rel_s:.3f}s (budget < 6.0s)"

print(f"[OK] W8 100k-LOC verified: Dev={dev_s:.3f}s (<1.5s), Release={rel_s:.3f}s (<6.0s)")
PY
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT/platform" <<<"$LINUX_E2E_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-007] Syncing platform/ crates to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/{mlir_backend,frontend,hir,runtime_mem,pal}"
  for sub in mlir_backend frontend hir runtime_mem pal; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/$sub/"
  done
  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS'" <<<"$LINUX_E2E_SCRIPT"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 MLIR-20 verification required" >&2
  exit 1
fi

echo "=== [PLT-007] PASS ==="
