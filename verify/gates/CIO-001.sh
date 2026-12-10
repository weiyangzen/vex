#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IO_DIR="$REPO_ROOT/targets/cpu_io/io_runtime"
PAL_DIR="$REPO_ROOT/platform/pal"
MEM_DIR="$REPO_ROOT/platform/runtime_mem"
HEADER="$IO_DIR/include/vuro_io.h"
C_TEST="$IO_DIR/tests/c_abi_test.c"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [CIO-001] VURO Zero-Copy Completion Async Runtime & DST Oracle Gate ==="

# 1. Verify required crate modules, tests, and C-ABI header exist
for f in \
  "$IO_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$IO_DIR/src/lib.rs" \
  "$IO_DIR/src/ring.rs" \
  "$IO_DIR/src/tcp.rs" \
  "$IO_DIR/src/dst.rs" \
  "$IO_DIR/src/c_abi.rs" \
  "$IO_DIR/tests/loopback_tcp_and_dst.rs" \
  "$IO_DIR/tests/zero_alloc_steady_state.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] Required crate modules, tests, and include/vuro_io.h present"

# 2. Boundary Law check inside targets/cpu_io/io_runtime/ (no sibling leaf references)
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$IO_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/io_runtime/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/cpu_io/io_runtime/"

# 3. LOC budget check (< 4000 LOC across owned paths)
CRATE_LOC="$(
  find "$IO_DIR" -path "$IO_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/CIO-001.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] CIO-001 LOC: targets/cpu_io/io_runtime=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4000)"
if (( TOTAL_LOC >= 4000 )); then
  echo "FAIL: CIO-001 exceeds 4000 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release tests & staticlib build
cargo test --manifest-path "$IO_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$IO_DIR/Cargo.toml" --release

LOCAL_LIB="$IO_DIR/target/release/libvuro_io_runtime.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi

NM_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in \
  vuro_io_reactor_create \
  vuro_io_reactor_tick \
  vuro_io_reactor_destroy \
  vuro_io_reactor_acquire_buf \
  vuro_io_reactor_release_buf \
  vuro_io_reactor_submit_nop \
  vuro_io_reactor_submit_read \
  vuro_io_reactor_submit_write \
  vuro_io_reactor_backend_kind \
  vuro_io_reactor_in_flight \
  vuro_io_reactor_completed_total; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) exports all required C-ABI symbols"

# 6. Local C11 link & execution test against include/vuro_io.h + libvuro_io_runtime.a
CC_BIN="${CC:-clang}"
C_OUT="$IO_DIR/target/release/c_abi_test"
EXTRA_LIBS=""
if [[ "$(uname -s)" == "Linux" ]]; then
  EXTRA_LIBS="-luring"
fi
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$IO_DIR/include" \
  "$C_TEST" \
  "$LOCAL_LIB" \
  $EXTRA_LIBS -lpthread -ldl -lm \
  -o "$C_OUT"
"$C_OUT"
echo "[OK] Local C-ABI link & execution test passed ($CC_BIN)"

# 7. Native Linux 7.0 io_uring verification on sansha-249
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
  if ! grep -Fq "pal_uring_init" <<< "$NM_SYMS"; then
    echo "FAIL: Linux staticlib missing compiled pal_uring_init shim" >&2
    exit 1
  fi
  echo "[OK] Native Linux io_uring verification passed locally"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-001] Syncing platform/pal, platform/runtime_mem, targets/cpu_io/io_runtime to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$PAL_DIR" "platform/pal"
  sync_dir "$MEM_DIR" "platform/runtime_mem"
  sync_dir "$IO_DIR" "targets/cpu_io/io_runtime"

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    CC_REM=\"\$(command -v clang-20 || command -v clang)\"
    IO_REM=\"\$HOME/$REMOTE_ROOT/targets/cpu_io/io_runtime\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1)\"
    cargo test --manifest-path \"\$IO_REM/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$IO_REM/Cargo.toml\" --release
    LIB=\"\$IO_REM/target/release/libvuro_io_runtime.a\"
    test -f \"\$LIB\"
    SYMS=\"\$(nm -g \"\$LIB\" 2>/dev/null || true)\"
    for sym in vuro_io_reactor_create vuro_io_reactor_tick vuro_io_reactor_destroy pal_uring_init; do
      grep -Fq \"\$sym\" <<< \"\$SYMS\" || { echo \"FAIL: missing symbol \$sym in \$LIB\" >&2; exit 1; }
    done
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -I \"\$IO_REM/include\" \
      \"\$IO_REM/tests/c_abi_test.c\" \
      \"\$LIB\" \
      -luring -lpthread -ldl -lm \
      -o \"\$IO_REM/target/release/c_abi_test\"
    \"\$IO_REM/target/release/c_abi_test\"
    echo \"[OK] Remote Linux 7.0 io_uring + DST 500-seed + C-ABI link tests passed\"
  '"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot verify native io_uring" >&2
  exit 1
fi

echo "=== [CIO-001] PASS ==="
