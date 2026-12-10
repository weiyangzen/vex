#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HARD_DIR="$REPO_ROOT/platform/hardening"
HEADER="$HARD_DIR/include/vuro_hardening.h"
C_TEST="$HARD_DIR/tests/c_abi_smoke.c"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_DIR="${VURO_REMOTE_HARDENING_DIR:-vuro-work/platform/hardening}"

echo "=== [PLT-009] VURO Runtime Hardening Substrate Gate ==="

# 1. Verify all required files exist
for f in \
  "$HARD_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$HARD_DIR/src/lib.rs" \
  "$HARD_DIR/src/cage.rs" \
  "$HARD_DIR/src/tagged_handle.rs" \
  "$HARD_DIR/src/stack_guard.rs" \
  "$HARD_DIR/src/quota.rs" \
  "$HARD_DIR/src/buffer_lease.rs" \
  "$HARD_DIR/src/numerics.rs" \
  "$HARD_DIR/src/json_sec.rs" \
  "$HARD_DIR/src/futex_queue.rs" \
  "$HARD_DIR/src/seeded_hash.rs" \
  "$HARD_DIR/src/c_abi.rs"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: missing required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required modules, C11 header, and smoke test present"

# 2. Verify zero external crate dependencies in Cargo.toml
DEPS_SECTION="$(awk '/^\[dependencies\]/{f=1;next} /^\[/{f=0} f && NF && $1 !~ /^#/' "$HARD_DIR/Cargo.toml")"
if [[ -n "$DEPS_SECTION" ]]; then
  echo "FAIL: platform/hardening/Cargo.toml must have zero external dependencies, found: $DEPS_SECTION" >&2
  exit 1
fi
echo "[OK] Zero external Rust crate dependencies verified"

# 3. Strict Boundary Law check inside platform/hardening/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$HARD_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/hardening/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/hardening/"

# 4. LOC budget check (< 4500 LOC across platform/hardening/ + verify/gates/PLT-009.sh)
CRATE_LOC="$(
  find "$HARD_DIR" -path "$HARD_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/PLT-009.sh" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] PLT-009 LOC: platform/hardening=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4500)"
if (( TOTAL_LOC >= 4500 )); then
  echo "FAIL: PLT-009 exceeds 4500 LOC budget ($TOTAL_LOC)" >&2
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

# 6. Local release unit + adversarial tests & staticlib build
cargo test --manifest-path "$HARD_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$HARD_DIR/Cargo.toml" --release

LOCAL_LIB="$HARD_DIR/target/release/libvuro_hardening.a"
if [[ ! -f "$LOCAL_LIB" ]]; then
  echo "FAIL: static archive missing: $LOCAL_LIB" >&2
  exit 1
fi

NM_SYMS="$(nm -g "$LOCAL_LIB" 2>/dev/null || true)"
for sym in \
  vuro_quota_create \
  vuro_quota_reserve \
  vuro_quota_arm_oom_countdown \
  vuro_stack_guard_create \
  vuro_stack_guard_poll \
  vuro_buffer_create_attached \
  vuro_buffer_acquire_lease \
  vuro_buffer_detach \
  vuro_buffer_wasm_grow \
  vuro_buffer_atomic_load_u8 \
  vuro_double_to_i32 \
  vuro_double_to_u32 \
  vuro_to_uint8_clamp \
  vuro_f64_to_f16 \
  vuro_checked_div_i64 \
  vuro_json_validate_strict \
  vuro_validate_typed_array \
  vuro_seeded_hash64; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $LOCAL_LIB missing exported C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Local staticlib ($LOCAL_LIB) exports all required C-ABI symbols"

# 7. Local C11 strict compile, link & execution test
CC_BIN="${CC:-cc}"
C_OUT="$HARD_DIR/target/release/c_abi_smoke"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$HARD_DIR/include" \
  "$C_TEST" \
  "$LOCAL_LIB" \
  -lpthread -ldl -lm \
  -o "$C_OUT"
"$C_OUT"
echo "[OK] Local C11 ABI smoke passed ($CC_BIN)"

# 8. Native Linux x86_64 verification on sansha-249 (if reachable and not already on Linux)
if [[ "$(uname -s)" != "Linux" ]] && ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-009] Syncing platform/hardening to $REMOTE_HOST:~/$REMOTE_DIR for Linux x86_64 verification ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$HARD_DIR/" "$REMOTE_HOST:~/$REMOTE_DIR/"
  else
    tar -C "$HARD_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_DIR/* && tar -C ~/$REMOTE_DIR -xf -"
  fi

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    CC_REM=\"\$(command -v clang-20 || command -v clang || command -v cc)\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1)\"
    cargo test --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release
    LIB=\"\$HOME/$REMOTE_DIR/target/release/libvuro_hardening.a\"
    test -f \"\$LIB\"
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -I \"\$HOME/$REMOTE_DIR/include\" \
      \"\$HOME/$REMOTE_DIR/tests/c_abi_smoke.c\" \
      \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$HOME/$REMOTE_DIR/target/release/c_abi_smoke\"
    \"\$HOME/$REMOTE_DIR/target/release/c_abi_smoke\"
    echo \"[OK] Remote Linux x86_64 Rust + C11 ABI smoke passed (\$CC_REM)\"
  '"
elif [[ "$(uname -s)" != "Linux" ]]; then
  echo "[WARN] Remote Linux host '$REMOTE_HOST' unreachable; skipped remote verification"
fi

echo "=== [PLT-009] PASS ==="
