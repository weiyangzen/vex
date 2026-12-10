#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/soa_store"
HEADER="$CRATE_DIR/include/vuro_soa_store.h"
C_TEST="$CRATE_DIR/tests/c11_soa_store_test.c"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-016.sh"

echo "=== [PLT-016] Persistent mmap-Backed SoaStore<T> Columnar Bridge Gate ==="

# 1. Verify required deliverables exist and are non-empty
for req in \
  "$CRATE_DIR/Cargo.toml" \
  "$HEADER" \
  "$CRATE_DIR/src/lib.rs" \
  "$CRATE_DIR/src/crc32c.rs" \
  "$CRATE_DIR/src/mmap_seg.rs" \
  "$CRATE_DIR/src/wal.rs" \
  "$CRATE_DIR/src/fts.rs" \
  "$CRATE_DIR/src/vector.rs" \
  "$CRATE_DIR/src/store.rs" \
  "$CRATE_DIR/src/c_abi.rs" \
  "$CRATE_DIR/src/main.rs" \
  "$CRATE_DIR/tests/integration_and_faults.rs" \
  "$C_TEST"; do
  if [[ ! -s "$req" ]]; then
    echo "FAIL: missing or empty required file: $req" >&2
    exit 1
  fi
done
echo "[OK] All required Rust modules, ISO C11 header, CLI benchmark, and test suites present"

# 2. Boundary Law, Proprietary-Token Purity, Zero External Deps & LOC Budget (< 4500)
python3 - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

crate_files = sorted(
    p for p in crate_dir.rglob("*")
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
)
all_owned = [*crate_files, gate_path]

# Boundary Law: platform/soa_store must never reference targets/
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
assert 'name = "vuro-soa-store"' in cargo_txt, "Cargo.toml must set name = 'vuro-soa-store'"
assert 'license = "Apache-2.0"' in cargo_txt, "Cargo.toml must set license = 'Apache-2.0'"
for forbidden_sec in ("[dev-dependencies]", "[build-dependencies]"):
    assert forbidden_sec not in cargo_txt, f"Cargo.toml must not declare {forbidden_sec}"
deps_sec = cargo_txt.split("[dependencies]", 1)[1].split("[", 1)[0]
for raw in deps_sec.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if not re.search(r'path\s*=\s*"\.\./(runtime_mem|hardening|host_abi_v2)"', line):
        raise SystemExit(f"FAIL: external or unauthorized dependency in Cargo.toml: {line}")

# Total LOC budget check (< 4500 across all owned_paths excluding target/ and Cargo.lock)
crate_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in crate_files)
gate_loc = len(gate_path.read_text(encoding="utf-8").splitlines())
total_loc = crate_loc + gate_loc
print("[OK] Boundary Law & token purity clean; zero external crates.io dependencies verified")
print(f"[INFO] PLT-016 LOC: platform/soa_store={crate_loc}, gate={gate_loc}, total={total_loc} (budget < 4500)")
if total_loc >= 4500:
    raise SystemExit(f"FAIL: PLT-016 total LOC {total_loc} >= 4500 budget")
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

STATIC_LIB="$CRATE_DIR/target/release/libvuro_soa_store.a"
BENCH_BIN="$CRATE_DIR/target/release/vuro-soa-bench"
if [[ ! -f "$STATIC_LIB" || ! -x "$BENCH_BIN" ]]; then
  echo "FAIL: missing release artifacts ($STATIC_LIB or $BENCH_BIN)" >&2
  exit 1
fi

# 5. Verify exported C-ABI symbols in libvuro_soa_store.a
NM_SYMS="$(nm -g "$STATIC_LIB" 2>/dev/null || true)"
for sym in \
  vuro_soa_crc32c \
  vuro_soa_dot_i8_simd \
  vuro_soa_open \
  vuro_soa_close \
  vuro_soa_row_count \
  vuro_soa_active_pins \
  vuro_soa_state_crc32c \
  vuro_soa_append_doc32 \
  vuro_soa_truncate \
  vuro_soa_checkpoint \
  vuro_soa_pin_column \
  vuro_soa_pin_vectors \
  vuro_soa_pin_fts_postings \
  vuro_soa_pin_wal \
  vuro_soa_unpin_slice \
  vuro_soa_query_hybrid_rrf32; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $STATIC_LIB missing exported C11 ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Staticlib exports all required VURO SoaStore C11 ABI symbols"

# 6. Strict ISO C11 header + consumer compilation & execution
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CC_BIN="${CC:-cc}"

"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$CRATE_DIR/include" \
  "$C_TEST" \
  "$STATIC_LIB" \
  -lpthread -ldl -lm \
  -o "$TMP_DIR/c11_soa_store_test"
"$TMP_DIR/c11_soa_store_test" "$TMP_DIR/c11_store"
echo "[OK] Strict cc -std=c11 -Wall -Wextra -Wpedantic -Werror passed for ABI header & consumer"

# 7. Live 250,000-record indexing + torn-WAL recovery + 1,000,000-row scan & Hybrid RRF P99 (< 3.0 ms)
OUT_BENCH="$("$BENCH_BIN" --records 250000 --scan-rows 1000000 --queries 200 --top-k 10 --max-p99-ms 3.0)"
echo "$OUT_BENCH"
grep -Fq "vuro-soa-bench PASS: records=250000 scan_rows=1000000" <<< "$OUT_BENCH"

# 8. Adversarial CLI invocation check (invalid --scan-rows < --records must fail cleanly)
set +e
"$BENCH_BIN" --records 5000 --scan-rows 1000 >/dev/null 2>&1
BAD_RC=$?
set -e
if [[ "$BAD_RC" -eq 0 ]]; then
  echo "FAIL: expected non-zero exit for invalid --scan-rows < --records invocation" >&2
  exit 1
fi

echo "=== [PLT-016] PASS ==="
