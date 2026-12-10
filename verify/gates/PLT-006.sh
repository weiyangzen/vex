#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HIR_DIR="$REPO_ROOT/platform/hir"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-006.sh"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_DIR="${VURO_REMOTE_HIR_DIR:-vuro-work/platform/hir}"

echo "=== [PLT-006] VuroHIR Semantic Mid-End Optimizer Gate ==="

# 1. Boundary Law audit inside platform/hir/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$HIR_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/hir/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/hir/"

# 2. Zero external crate dependencies audit
python3 - "$HIR_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-hir"' in txt, "Cargo.toml must declare name = \"vuro-hir\""
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    assert re.search(r'path\s*=\s*"\.\./(frontend|runtime_mem)"', line), f"unexpected dependency: {line}"
print("[OK] Zero external dependencies verified (only ../frontend and ../runtime_mem)")
PY

# 3. LOC budget check (< 5000 LOC across owned paths)
HIR_LOC="$(
  find "$HIR_DIR" -path "$HIR_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((HIR_LOC + GATE_LOC))"
echo "[INFO] PLT-006 LOC: platform/hir=$HIR_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 5000)"
if (( TOTAL_LOC >= 5000 )); then
  echo "FAIL: PLT-006 exceeds 5000 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release test suite (zero warnings enforced)
LOCAL_OUT="$(RUSTFLAGS="-D warnings" cargo test --manifest-path "$HIR_DIR/Cargo.toml" --release -- --nocapture 2>&1)"
printf '%s\n' "$LOCAL_OUT"
python3 - "$LOCAL_OUT" <<'PY'
import re, sys
out = sys.argv[1]
m = re.search(r"\[100k-LOC HIR\].*loc=(\d+).*hir_ms=([0-9.]+).*e2e_ms=([0-9.]+)", out)
assert m, "missing [100k-LOC HIR] benchmark line in local output"
loc, hir_ms, e2e_ms = int(m.group(1)), float(m.group(2)), float(m.group(3))
assert loc >= 100_000, f"expected >=100k LOC, got {loc}"
assert e2e_ms < 100.0, f"local 100k-LOC frontend->HIR exceeded 100ms: {e2e_ms:.2f}ms"
print(f"[OK] Local 100k-LOC verified: {loc} LOC, hir={hir_ms:.2f}ms, e2e={e2e_ms:.2f}ms (< 100ms)")
PY

# 6. Remote 32-thread verification on sansha-249 (9950X3D2)
if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[OK] Already running natively on Linux ($(nproc) threads)"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-006] Syncing platform/hir to $REMOTE_HOST:~/$REMOTE_DIR for 32-thread 9950X3D2 tests ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_DIR ~/vuro-work/platform/frontend ~/vuro-work/platform/runtime_mem"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$HIR_DIR/" "$REMOTE_HOST:~/$REMOTE_DIR/"
    rsync -az --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/frontend/" "$REMOTE_HOST:~/vuro-work/platform/frontend/"
    rsync -az --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/runtime_mem/" "$REMOTE_HOST:~/vuro-work/platform/runtime_mem/"
  else
    tar -C "$HIR_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_DIR/* && tar -C ~/$REMOTE_DIR -xf -"
  fi

  REMOTE_OUT="$(ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:\$PATH\"
    echo \"[REMOTE] \$(uname -srm) | nproc=\$(nproc) | \$(rustc --version)\"
    RUSTFLAGS=\"-D warnings\" cargo test --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release -- --nocapture
  '" 2>&1)"
  printf '%s\n' "$REMOTE_OUT"
  python3 - "$REMOTE_OUT" <<'PY'
import re, sys
out = sys.argv[1]
m = re.search(r"\[100k-LOC HIR\].*loc=(\d+).*hir_ms=([0-9.]+).*e2e_ms=([0-9.]+)", out)
assert m, "missing [100k-LOC HIR] benchmark line in remote output"
loc, hir_ms, e2e_ms = int(m.group(1)), float(m.group(2)), float(m.group(3))
assert loc >= 100_000, f"expected >=100k LOC, got {loc}"
assert e2e_ms < 100.0, f"remote 100k-LOC frontend->HIR exceeded 100ms: {e2e_ms:.2f}ms"
print(f"[OK] Remote 9950X3D2 32-thread 100k-LOC verified: {loc} LOC, hir={hir_ms:.2f}ms, e2e={e2e_ms:.2f}ms (< 100ms)")
PY
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 verification required" >&2
  exit 1
fi

echo "=== [PLT-006] PASS ==="
