#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MEM_DIR="$REPO_ROOT/platform/runtime_mem"
HEADER="$MEM_DIR/include/vuro_rt.h"
C_TEST="$MEM_DIR/tests/c_abi_test.c"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_DIR="${VURO_REMOTE_MEM_DIR:-vuro-work/platform/runtime_mem}"

echo "=== [PLT-004] VURO Zero-GC Memory Substrate Gate ==="

# 1. Verify required crate files and C-ABI header exist
for f in \
  "$MEM_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$MEM_DIR/src/lib.rs" \
  "$MEM_DIR/src/arena.rs" \
  "$MEM_DIR/src/pool.rs" \
  "$MEM_DIR/src/table.rs" \
  "$MEM_DIR/src/perceus.rs" \
  "$MEM_DIR/src/utf8.rs" \
  "$MEM_DIR/src/c_abi.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] Required crate modules & include/vuro_rt.h present"

# 2. Boundary Law check inside platform/runtime_mem/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$MEM_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/runtime_mem/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/runtime_mem/"

# 3. LOC budget check (< 4500 LOC across owned paths)
CRATE_LOC="$(
  find "$MEM_DIR" -path "$MEM_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/PLT-004.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] PLT-004 LOC: platform/runtime_mem=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4500)"
if (( TOTAL_LOC >= 4500 )); then
  echo "FAIL: PLT-004 exceeds 4500 LOC budget ($TOTAL_LOC)" >&2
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
cargo test --manifest-path "$MEM_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$MEM_DIR/Cargo.toml" --release

LOCAL_LIB="$MEM_DIR/target/release/libvuro_runtime_mem.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi

NM_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in \
  vuro_arena_create \
  vuro_arena_alloc \
  vuro_arena_reset \
  vuro_arena_destroy \
  vuro_soa_alloc_col_f32 \
  vuro_soa_alloc_col_f64 \
  vuro_soa_alloc_col_i64 \
  vuro_soa_alloc_col_u8 \
  vuro_soa_free_col \
  vuro_pool_create \
  vuro_pool_alloc \
  vuro_pool_get \
  vuro_pool_free \
  vuro_perceus_alloc \
  vuro_perceus_drop_reuse \
  vuro_perceus_alloc_at \
  vuro_str_from_utf8; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) exports all required C-ABI symbols"

# 6. Local C11 clang link & execution test against include/vuro_rt.h + libvuro_runtime_mem.a
CC_BIN="${CC:-clang}"
C_OUT="$MEM_DIR/target/release/c_abi_test"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$MEM_DIR/include" \
  "$C_TEST" \
  "$LOCAL_LIB" \
  -lpthread -ldl -lm \
  -o "$C_OUT"
"$C_OUT"
echo "[OK] Local C-ABI link & execution test passed ($CC_BIN)"

# 7. Native Linux x86_64 verification on sansha-249 (if reachable and not already on Linux)
if [[ "$(uname -s)" != "Linux" ]] && ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-004] Syncing platform/runtime_mem to $REMOTE_HOST:~/$REMOTE_DIR for Linux x86_64 tests ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$MEM_DIR/" "$REMOTE_HOST:~/$REMOTE_DIR/"
  else
    tar -C "$MEM_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_DIR/* && tar -C ~/$REMOTE_DIR -xf -"
  fi

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    CC_REM=\"\$(command -v clang-20 || command -v clang)\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1)\"
    cargo test --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release
    LIB=\"\$HOME/$REMOTE_DIR/target/release/libvuro_runtime_mem.a\"
    test -f \"\$LIB\"
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -I \"\$HOME/$REMOTE_DIR/include\" \
      \"\$HOME/$REMOTE_DIR/tests/c_abi_test.c\" \
      \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$HOME/$REMOTE_DIR/target/release/c_abi_test\"
    \"\$HOME/$REMOTE_DIR/target/release/c_abi_test\"
    echo \"[OK] Remote Linux x86_64 Rust + C-ABI link tests passed\"
  '"
elif [[ "$(uname -s)" != "Linux" ]]; then
  echo "[WARN] Remote Linux host '$REMOTE_HOST' unreachable; skipped remote verification"
fi

echo "=== [PLT-004] PASS ==="
