#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PAL_DIR="$REPO_ROOT/platform/pal"
TARGETS_TOML="$PAL_DIR/targets.toml"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_DIR="${VURO_REMOTE_PAL_DIR:-vuro-work/platform/pal}"

echo "=== [PLT-003] VURO Cross-OS PAL Gate ==="

# 1. Verify targets.toml exists and contains required matrix + LLVM 20 drivers
if [[ ! -f "$TARGETS_TOML" ]]; then
  echo "FAIL: missing $TARGETS_TOML" >&2
  exit 1
fi

for token in \
  "x86_64-unknown-linux-gnu" \
  "aarch64-unknown-linux-gnu" \
  "riscv64-unknown-linux-gnu" \
  "x86_64-pc-windows-gnu" \
  "aarch64-apple-darwin" \
  "aarch64-apple-ios" \
  "aarch64-linux-android" \
  "wasm32-wasip2" \
  "clang-20" \
  "ld.lld" \
  "lld-link" \
  "ld64.lld" \
  "wasm-ld"; do
  if ! grep -Fq "$token" "$TARGETS_TOML"; then
    echo "FAIL: $TARGETS_TOML missing required entry '$token'" >&2
    exit 1
  fi
done
echo "[OK] targets.toml verified (8 cross-OS targets + LLVM 20 / lld drivers)"

# 2. Boundary Law check inside platform/pal/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$PAL_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/pal/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/pal/"

# 3. LOC budget check (< 3000 LOC across owned paths)
LOC_COUNT="$(
  find "$PAL_DIR" -path "$PAL_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/PLT-003.sh" | tr -d ' ')"
TOTAL_LOC="$((LOC_COUNT + GATE_LOC))"
echo "[INFO] PLT-003 LOC: platform/pal=$LOC_COUNT, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3000)"
if (( TOTAL_LOC >= 3000 )); then
  echo "FAIL: PLT-003 exceeds 3000 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release build, C-ABI staticlib symbol check, and full test suite
cargo test --manifest-path "$PAL_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$PAL_DIR/Cargo.toml" --release

LOCAL_LIB="$PAL_DIR/target/release/libvuro_pal.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi
LOCAL_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in vuro_pal_alloc_aligned vuro_pal_free_aligned vuro_pal_now_ns vuro_pal_cpu_count; do
  if ! grep -q "$sym" <<< "$LOCAL_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) verified with all C-ABI exports"

# 6. Native Linux io_uring verification (direct on Linux or synced to sansha-249)
if [[ "$(uname -s)" == "Linux" ]]; then
  if ! grep -q "pal_uring_init" <<< "$LOCAL_SYMS"; then
    echo "FAIL: Linux build missing compiled pal_uring_init shim" >&2
    exit 1
  fi
  echo "[OK] Native Linux io_uring verification passed locally"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-003] Syncing platform/pal to $REMOTE_HOST:~/$REMOTE_DIR for native Linux io_uring tests ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$PAL_DIR/" "$REMOTE_HOST:~/$REMOTE_DIR/"
  else
    tar -C "$PAL_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_DIR/* && tar -C ~/$REMOTE_DIR -xf -"
  fi

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(clang-20 --version | head -n 1)\"
    for drv in clang-20 ld.lld lld-link ld64.lld wasm-ld; do
      test -x \"/usr/lib/llvm-20/bin/\$drv\" || test -x \"\$(command -v \$drv)\"
    done
    cargo test --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release
    LIB=\"\$HOME/$REMOTE_DIR/target/release/libvuro_pal.a\"
    test -f \"\$LIB\"
    SYMS=\"\$(nm -g \"\$LIB\" 2>/dev/null || true)\"
    for sym in vuro_pal_alloc_aligned vuro_pal_free_aligned vuro_pal_now_ns vuro_pal_cpu_count pal_uring_init; do
      grep -q \"\$sym\" <<< \"\$SYMS\" || { echo \"FAIL: missing symbol \$sym in \$LIB\" >&2; exit 1; }
    done
    echo \"[OK] Remote Linux io_uring + LLVM 20 drivers + libvuro_pal.a verified\"
  '"
else
  echo "[WARN] Remote Linux host '$REMOTE_HOST' unreachable; skipped remote io_uring test"
fi

echo "=== [PLT-003] PASS ==="
