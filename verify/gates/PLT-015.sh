#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/host_abi_v2"
HEADER="$CRATE_DIR/include/vuro_host_abi_v2.h"
C_TEST="$CRATE_DIR/tests/c11_host_abi_v2_test.c"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-015.sh"

echo "=== [PLT-015] VuroHostABI v2 Shared-Memory Ring IPC & ExternalBufferLeaseV2 Gate ==="

# 1. Verify required deliverables exist and are non-empty
for req in \
  "$CRATE_DIR/Cargo.toml" \
  "$HEADER" \
  "$CRATE_DIR/src/lib.rs" \
  "$CRATE_DIR/src/shm.rs" \
  "$CRATE_DIR/src/arena_slab.rs" \
  "$CRATE_DIR/src/ring.rs" \
  "$CRATE_DIR/src/lease_v2.rs" \
  "$CRATE_DIR/src/idl_bridge.rs" \
  "$CRATE_DIR/src/crc32.rs" \
  "$CRATE_DIR/src/c_abi.rs" \
  "$CRATE_DIR/src/main.rs" \
  "$CRATE_DIR/tests/unit_and_adversarial.rs" \
  "$CRATE_DIR/tests/fork_multiprocess.rs" \
  "$C_TEST"; do
  if [[ ! -s "$req" ]]; then
    echo "FAIL: missing or empty required file: $req" >&2
    exit 1
  fi
done
echo "[OK] All required Rust modules, ISO C11 header, and test suites present"

# 2. Boundary Law, Proprietary-Token Purity, Zero External Deps & LOC Budget (< 4000)
python3 - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

crate_files = sorted(
    p for p in crate_dir.rglob("*")
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
)
all_owned = [*crate_files, gate_path]

# Boundary Law: platform/host_abi_v2 must never reference targets/
target_prefix = "targets" + "/"
for p in crate_files:
    txt = p.read_text(encoding="utf-8")
    if target_prefix in txt:
        raise SystemExit(f"FAIL: Boundary Law violation ('{target_prefix}') in {p}")

# Zero proprietary tokens (decoded from hex so gate file itself remains 100% pure)
banned_words = [bytes.fromhex(h).decode() for h in ("766d6174", "7a656e6d61696c", "7a6d61696c")]
banned_re = re.compile("|".join(re.escape(w) for w in banned_words), re.IGNORECASE)
for p in all_owned:
    txt = p.read_text(encoding="utf-8")
    m = banned_re.search(txt)
    if m:
        raise SystemExit(f"FAIL: prohibited proprietary reference '{m.group(0)}' in {p}")

# Zero external crates.io dependencies in Cargo.toml
cargo_txt = (crate_dir / "Cargo.toml").read_text(encoding="utf-8")
assert 'name = "vuro-host-abi-v2"' in cargo_txt, "Cargo.toml must set name = 'vuro-host-abi-v2'"
assert 'license = "Apache-2.0"' in cargo_txt, "Cargo.toml must set license = 'Apache-2.0'"
for forbidden_sec in ("[dev-dependencies]", "[build-dependencies]"):
    assert forbidden_sec not in cargo_txt, f"Cargo.toml must not declare {forbidden_sec}"
deps_sec = cargo_txt.split("[dependencies]", 1)[1].split("[", 1)[0]
for raw in deps_sec.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if not re.search(r'path\s*=\s*"\.\./(hardening|runtime_mem)"', line):
        raise SystemExit(f"FAIL: external or unauthorized dependency in Cargo.toml: {line}")

# Total LOC budget check (< 4000 across all owned_paths excluding target/ and Cargo.lock)
crate_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in crate_files)
gate_loc = len(gate_path.read_text(encoding="utf-8").splitlines())
total_loc = crate_loc + gate_loc
print(f"[OK] Boundary Law & token purity clean; zero external crates.io dependencies verified")
print(f"[INFO] PLT-015 LOC: platform/host_abi_v2={crate_loc}, gate={gate_loc}, total={total_loc} (budget < 4000)")
if total_loc >= 4000:
    raise SystemExit(f"FAIL: PLT-015 total LOC {total_loc} >= 4000 budget")
PY

# 3. Toolchain activation (Darwin arm64 + standard POSIX PATH)
export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 4. Zero-warning release tests & release binary/staticlib build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release

STATIC_LIB="$CRATE_DIR/target/release/libvuro_host_abi_v2.a"
BENCH_BIN="$CRATE_DIR/target/release/vuro-shm-bench"
if [[ ! -f "$STATIC_LIB" || ! -x "$BENCH_BIN" ]]; then
  echo "FAIL: missing release artifacts ($STATIC_LIB or $BENCH_BIN)" >&2
  exit 1
fi

# 5. Verify exported C-ABI symbols in libvuro_host_abi_v2.a
NM_SYMS="$(nm -g "$STATIC_LIB" 2>/dev/null || true)"
for sym in \
  vuro_abi_v2_sizeof_ring_hdr \
  vuro_abi_v2_sizeof_frame_desc \
  vuro_abi_v2_sizeof_lease_v2 \
  vuro_abi_v2_crc32_ieee \
  vuro_shm_create_anon \
  vuro_shm_open_file \
  vuro_ring_init_in_shm \
  vuro_ring_try_send \
  vuro_ring_try_recv \
  vuro_lease_v2_init_in_shm \
  vuro_lease_v2_acquire_read \
  vuro_lease_v2_acquire_write \
  vuro_lease_v2_release \
  vuro_lease_v2_resize \
  vuro_lease_v2_wasm_grow \
  vuro_lease_v2_detach \
  vuro_lease_v2_sab_atomic_add_u32; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $STATIC_LIB missing exported C11 ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Staticlib exports all required VuroHostABI v2 C11 symbols"

# 6. Strict ISO C11 header + consumer + WIT->C11 generated header compilation & execution
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CC_BIN="${CC:-cc}"

"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$CRATE_DIR/include" \
  "$C_TEST" \
  "$STATIC_LIB" \
  -lpthread -ldl -lm \
  -o "$TMP_DIR/c11_host_abi_v2_test"
"$TMP_DIR/c11_host_abi_v2_test"

"$BENCH_BIN" --emit-c11-idl "$TMP_DIR/generated_wit_abi.h"
cat > "$TMP_DIR/idl_smoke.c" <<'EOF'
#include "generated_wit_abi.h"
int main(void) {
    return (VURO_OP_TELEMETRY_STREAM_PUSH_BATCH != 0u) ? 0 : 1;
}
EOF
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$CRATE_DIR/include" -I "$TMP_DIR" \
  "$TMP_DIR/idl_smoke.c" "$STATIC_LIB" \
  -lpthread -ldl -lm \
  -o "$TMP_DIR/idl_smoke"
"$TMP_DIR/idl_smoke"
echo "[OK] Strict cc -std=c11 -Wall -Wextra -Wpedantic -Werror passed for ABI header, C11 <stdatomic.h> test, and WIT->C11 generated header"

# 7. Live 100,000-frame fork() IPC benchmark (SPSC, 4-process MPSC+CRC32, file-backed mmap) & adversarial CLI check
OUT_SPSC="$("$BENCH_BIN" --frames 100000)"
echo "$OUT_SPSC"
grep -Fq "vuro-shm-bench PASS: mode=SPSC producers=1 backing=MAP_SHARED|MAP_ANON frames=100000" <<< "$OUT_SPSC"
grep -Fq "millions of msgs/sec" <<< "$OUT_SPSC"

OUT_MPSC="$("$BENCH_BIN" --mode mpsc --producers 4 --frames 100000 --crc32)"
echo "$OUT_MPSC"
grep -Fq "vuro-shm-bench PASS: mode=MPSC producers=4 backing=MAP_SHARED|MAP_ANON frames=100000" <<< "$OUT_MPSC"

SHM_FILE="$TMP_DIR/vuro_file_ipc.shm"
OUT_FILE="$("$BENCH_BIN" --frames 20000 --crc32 --file "$SHM_FILE")"
echo "$OUT_FILE"
grep -Fq "vuro-shm-bench PASS: mode=SPSC producers=1 backing=MAP_SHARED(file) frames=20000" <<< "$OUT_FILE"
if [[ -e "$SHM_FILE" ]]; then
  echo "FAIL: file-backed shared memory file was not unlinked on close: $SHM_FILE" >&2
  exit 1
fi

set +e
"$BENCH_BIN" --mode spsc --producers 2 >/dev/null 2>&1
BAD_RC=$?
set -e
if [[ "$BAD_RC" -eq 0 ]]; then
  echo "FAIL: expected non-zero exit for invalid SPSC multi-producer invocation" >&2
  exit 1
fi

echo "=== [PLT-015] PASS ==="
