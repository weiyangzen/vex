#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/vuro_v13_bytes"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-014.sh"
VX_KERNEL="$CRATE_DIR/vuro_src/byte_scanner.vuro"
TV_BIN="$REPO_ROOT/formal/.lake/build/bin/vuro_hir_tv"

echo "=== [PLT-014] Vuro v1.3 Streaming ByteCursor & Zero-Copy SIMD Protocol Scanners Gate ==="

# 0. Toolchain activation (Apple Silicon / Linux)
export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 1. Required deliverable files check
for req in \
  "$CRATE_DIR/Cargo.toml" \
  "$VX_KERNEL" \
  "$CRATE_DIR/include/vuro_v13_bytes.h" \
  "$CRATE_DIR/tests/c_abi_smoke.c" \
  "$CRATE_DIR/src/lib.rs" \
  "$CRATE_DIR/src/simd.rs" \
  "$CRATE_DIR/src/cursor.rs" \
  "$CRATE_DIR/src/headers.rs" \
  "$CRATE_DIR/src/mime.rs" \
  "$CRATE_DIR/src/rfc2047.rs" \
  "$CRATE_DIR/src/utf8.rs" \
  "$CRATE_DIR/src/c_abi.rs" \
  "$CRATE_DIR/src/vuro_bridge.rs" \
  "$CRATE_DIR/src/bench_corpus.rs" \
  "$CRATE_DIR/src/main.rs"; do
  if [[ ! -s "$req" ]]; then
    echo "FAIL: missing or empty required file: $req" >&2
    exit 1
  fi
done
echo "[OK] All required Rust, .vuro, and C11 files present"

# 2. Boundary Law & Zero Proprietary Reference audit across owned_paths (hex-encoded patterns avoid self-match)
python3 - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

boundary_tok = bytes.fromhex("746172676574732f").decode("ascii")
prop_words = [
    bytes.fromhex("766d6174").decode("ascii"),
    bytes.fromhex("7a656e6d61696c").decode("ascii"),
    bytes.fromhex("7a6d61696c").decode("ascii"),
]
prop_re = re.compile("|".join(re.escape(w) for w in prop_words), re.IGNORECASE)

files_to_audit = [gate_path]
for p in sorted(crate_dir.rglob("*")):
    if not p.is_file():
        continue
    if "target" in p.relative_to(crate_dir).parts or p.name == "Cargo.lock":
        continue
    files_to_audit.append(p)

for fp in files_to_audit:
    raw = fp.read_bytes()
    txt = raw.decode("utf-8", errors="replace")
    if boundary_tok in txt:
        raise SystemExit(f"FAIL: Boundary Law violation in {fp}")
    m = prop_re.search(txt)
    if m:
        raise SystemExit(f"FAIL: Forbidden proprietary token in {fp} at offset {m.start()}")

print(f"[OK] Boundary Law & Apache-2.0 open-core purity verified across {len(files_to_audit)} owned files")
PY

# 3. Zero external crates.io dependency audit in Cargo.toml
python3 - "$CRATE_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-v13-bytes"' in txt, "Cargo.toml must declare name = \"vuro-v13-bytes\""
assert 'license = "Apache-2.0"' in txt, "Cargo.toml must declare license = \"Apache-2.0\""

for sec in ("dev-dependencies", "build-dependencies"):
    assert f"[{sec}]" not in txt, f"forbidden [{sec}] section in Cargo.toml"

m = re.search(r"^\[dependencies\]\s*$([\s\S]*?)(?=^\[|\Z)", txt, re.M)
assert m is not None, "missing [dependencies] section"
allowed = {"../vuro_v12", "../c11_backend", "../hardening"}
seen = set()
for raw in m.group(1).splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    assert "version" not in line and "git" not in line and "registry" not in line, f"external dep forbidden: {line}"
    pm = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert pm and pm.group(1) in allowed, f"disallowed dependency path in Cargo.toml: {line}"
    seen.add(pm.group(1))

assert seen == allowed, f"expected exact path deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external crates.io dependencies verified (only ../vuro_v12, ../c11_backend, ../hardening)")
PY

# 4. Total LOC budget check (< 4200 LOC across owned_paths excluding target/ and Cargo.lock)
python3 - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, sys

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

crate_loc = 0
file_count = 0
for p in sorted(crate_dir.rglob("*")):
    if not p.is_file():
        continue
    if "target" in p.relative_to(crate_dir).parts or p.name == "Cargo.lock":
        continue
    crate_loc += len(p.read_text(encoding="utf-8").splitlines())
    file_count += 1

gate_loc = len(gate_path.read_text(encoding="utf-8").splitlines())
total_loc = crate_loc + gate_loc
print(f"[INFO] PLT-014 LOC: crate={crate_loc} ({file_count} files), gate={gate_loc}, total={total_loc} (budget < 4200)")
assert total_loc < 4200, f"FAIL: LOC budget exceeded: {total_loc} >= 4200"
print("[OK] LOC budget strictly within limit (< 4200)")
PY

# 5. Zero-warning release tests & release build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release

BENCH_BIN="$CRATE_DIR/target/release/vuro-bytes-bench"
STATIC_LIB="$CRATE_DIR/target/release/libvuro_v13_bytes.a"
test -x "$BENCH_BIN"
test -f "$STATIC_LIB"

# 6. Verify exported C-ABI symbols and run strict ISO C11 smoke + adversarial test
NM_OUT="$(nm -g "$STATIC_LIB" 2>/dev/null || true)"
for sym in \
  vuro_bytes_find_crlf \
  vuro_bytes_find_delimiter \
  vuro_bytes_scan_headers \
  vuro_bytes_scan_mime \
  vuro_bytes_decode_rfc2047 \
  vuro_bytes_validate_utf8; do
  if ! grep -Fq "$sym" <<< "$NM_OUT"; then
    echo "FAIL: missing C-ABI symbol '$sym' in $STATIC_LIB" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CC_BIN="${CC:-cc}"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$CRATE_DIR/include" \
  "$CRATE_DIR/tests/c_abi_smoke.c" \
  "$STATIC_LIB" \
  -lpthread -ldl -lm \
  -o "$TMP_DIR/c_abi_smoke"
"$TMP_DIR/c_abi_smoke"

# 7. Compile vuro_src/byte_scanner.vuro via platform/c11_backend & validate witnesses via Lean 4 vuro_hir_tv
VURO_V12_BIN="$REPO_ROOT/platform/vuro_v12/target/release/vuro-v12"
VURO_CLI_BIN="$REPO_ROOT/platform/c11_backend/target/release/vuro"
if [[ ! -x "$VURO_V12_BIN" ]]; then
  RUSTFLAGS="-D warnings" cargo build --manifest-path "$REPO_ROOT/platform/vuro_v12/Cargo.toml" --release
fi
if [[ ! -x "$VURO_CLI_BIN" ]]; then
  RUSTFLAGS="-D warnings" cargo build --manifest-path "$REPO_ROOT/platform/c11_backend/Cargo.toml" --release
fi
if [[ ! -x "$TV_BIN" ]]; then
  (cd "$REPO_ROOT/formal" && lake build vuro_hir_tv)
fi

for tgt in c11 native napi faas; do
  "$VURO_CLI_BIN" emit-c11 "$VX_KERNEL" --target "$tgt" -o "$TMP_DIR/byte_scanner_${tgt}.c"
  "$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -ffp-contract=off -fno-math-errno \
    -c "$TMP_DIR/byte_scanner_${tgt}.c" -o "$TMP_DIR/byte_scanner_${tgt}.o"
done

"$VURO_CLI_BIN" build "$VX_KERNEL" -o "$TMP_DIR/byte_scanner_bin" --backend c11 --target native --emit-witness "$TMP_DIR/witness"
VX_OUT="$("$TMP_DIR/byte_scanner_bin")"
echo "[INFO] Native compiled byte_scanner.vuro output: $VX_OUT"
test "$VX_OUT" = "2199023256431"

"$VURO_V12_BIN" emit-witness "$VX_KERNEL" --out-dir "$TMP_DIR/witness_v12"
for kind in deforestation auto_soa perceus_30bit; do
  wfile="$TMP_DIR/witness_v12/${kind}.json"
  test -s "$wfile"
  tv_out="$("$TV_BIN" --check "$wfile")"
  echo "  [Lean4 TV] $tv_out"
  if [[ "$tv_out" != TV_PASS:* ]]; then
    echo "FAIL: Lean 4 vuro_hir_tv did not return TV_PASS for $wfile: $tv_out" >&2
    exit 1
  fi
done

"$BENCH_BIN" --verify-vx "$VX_KERNEL" --tv-bin "$TV_BIN"

# 8. Execute N=7 ABBA/BAAB 16 MiB throughput benchmark & assert >= 3.0x speedup + bit-exact token match
"$BENCH_BIN" --rounds 7 --size-mib 16 --min-speedup 3.0
"$BENCH_BIN" --rounds 7 --size-mib 16 --min-speedup 3.0 --json > "$TMP_DIR/bench_report.json"

python3 - "$TMP_DIR/bench_report.json" <<'PY'
import json, pathlib, sys

doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert doc["corpus_bytes"] == 16 * 1024 * 1024, doc["corpus_bytes"]
assert doc["rounds"] == 7, doc["rounds"]
assert doc["schedule"] == "ABBA/BAAB", doc["schedule"]
assert doc["bit_exact_match"] is True, "token digest mismatch"
assert float(doc["median_speedup"]) >= 3.0, f"median speedup {doc['median_speedup']} < 3.0x"
assert doc["tokens"]["parts"] > 3000 and doc["tokens"]["closes"] == 1, doc["tokens"]
print(
    f"[OK] ABBA/BAAB N=7 16 MiB benchmark verified: "
    f"naive={doc['median_naive_mib_s']:.1f} MiB/s -> "
    f"vectorized({doc['engine']})={doc['median_vectorized_mib_s']:.1f} MiB/s "
    f"({doc['median_speedup']:.2f}x >= 3.00x, digest={doc['tokens']['digest_hex']})"
)
PY

echo "=== [PLT-014] PASS ==="
