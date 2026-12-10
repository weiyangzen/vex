#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FFI_DIR="$REPO_ROOT/targets/cpu_io/ffi_wasm"
IO_DIR="$REPO_ROOT/targets/cpu_io/io_runtime"
PAL_DIR="$REPO_ROOT/platform/pal"
MEM_DIR="$REPO_ROOT/platform/runtime_mem"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [CIO-004] VURO Zero-Copy C-ABI & Wasm Component Model Interop Gate ==="

# 1. Verify required files exist
for f in \
  "$FFI_DIR/Cargo.toml" \
  "$FFI_DIR/include/vuro_ffi.h" \
  "$FFI_DIR/src/lib.rs" \
  "$FFI_DIR/src/c_abi_bridge.rs" \
  "$FFI_DIR/src/wit.rs" \
  "$FFI_DIR/src/canonical_abi.rs" \
  "$FFI_DIR/src/wasm_module.rs" \
  "$FFI_DIR/tests/native_plugin.c" \
  "$FFI_DIR/tests/ffi_wasm_suite.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required vuro-ffi-wasm modules, C11 header, plugin, and tests present"

# 2. Boundary Law check inside targets/cpu_io/ffi_wasm/ (no sibling leaf references)
for forbidden in "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$FFI_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/cpu_io/ffi_wasm/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/cpu_io/ffi_wasm/"

# 3. LOC budget check (< 3000 LOC across owned paths)
CRATE_LOC="$(
  find "$FFI_DIR" -path "$FFI_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/CIO-004.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] CIO-004 LOC: targets/cpu_io/ffi_wasm=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3000)"
if (( TOTAL_LOC >= 3000 )); then
  echo "FAIL: CIO-004 exceeds 3000 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release tests, staticlib build, symbol export & C11 staticlib roundtrip
cargo test --manifest-path "$FFI_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$FFI_DIR/Cargo.toml" --release

LOCAL_LIB="$FFI_DIR/target/release/libvuro_ffi_wasm.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi

NM_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in \
  vuro_ffi_abi_layout_check \
  vuro_ffi_slice_f64_validate \
  vuro_ffi_slice_u8_validate \
  vuro_ffi_table_view_validate \
  vuro_ffi_str_validate_zero_copy \
  vuro_ffi_table_column_f64 \
  vuro_ffi_f64_axpy_zero_copy \
  vuro_ffi_table_masked_sum_f64 \
  vuro_ffi_handle_pack_roundtrip \
  vuro_ffi_io_fixed_slice_roundtrip \
  vuro_ffi_monotonic_now_ns; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) exports all required C-ABI symbols"

CC_BIN="${CC:-clang}"
C_OUT="$FFI_DIR/target/release/native_plugin_main"
EXTRA_LIBS=""
if [[ "$(uname -s)" == "Linux" ]]; then
  EXTRA_LIBS="-luring"
fi
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -DVURO_NATIVE_PLUGIN_MAIN \
  -I "$FFI_DIR/include" \
  "$FFI_DIR/tests/native_plugin.c" \
  "$LOCAL_LIB" \
  $EXTRA_LIBS -lpthread -ldl -lm \
  -o "$C_OUT"
"$C_OUT"
echo "[OK] Local C11 staticlib link & roundtrip passed ($CC_BIN)"

# 6. Native Linux + real `clang-20 --target=wasm32 -nostdlib` + `wasm-ld` verification on sansha-249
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
  VURO_REQUIRE_WASM32=1 cargo test --manifest-path "$FFI_DIR/Cargo.toml" --release -- --nocapture
  echo "[OK] Native Linux + wasm32 verification passed locally"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [CIO-004] Syncing sources to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  sync_dir "$PAL_DIR" "platform/pal"
  sync_dir "$MEM_DIR" "platform/runtime_mem"
  sync_dir "$IO_DIR" "targets/cpu_io/io_runtime"
  sync_dir "$FFI_DIR" "targets/cpu_io/ffi_wasm"

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    CC_REM=\"\$(command -v clang-20)\"
    FFI_REM=\"\$HOME/$REMOTE_ROOT/targets/cpu_io/ffi_wasm\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1)\"
    VURO_REQUIRE_WASM32=1 cargo test --manifest-path \"\$FFI_REM/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$FFI_REM/Cargo.toml\" --release
    LIB=\"\$FFI_REM/target/release/libvuro_ffi_wasm.a\"
    test -f \"\$LIB\"
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -DVURO_NATIVE_PLUGIN_MAIN \
      -I \"\$FFI_REM/include\" \
      \"\$FFI_REM/tests/native_plugin.c\" \
      \"\$LIB\" \
      -luring -lpthread -ldl -lm \
      -o \"\$FFI_REM/target/release/native_plugin_main\"
    \"\$FFI_REM/target/release/native_plugin_main\"
    echo \"[OK] Remote Linux + real clang-20 --target=wasm32 + wasm-ld + C11 staticlib tests passed\"
  '"
else
  echo "FAIL: Remote Linux host '$REMOTE_HOST' unreachable; cannot verify wasm32 build" >&2
  exit 1
fi

echo "=== [CIO-004] PASS ==="
