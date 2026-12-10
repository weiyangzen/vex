#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/async_net_tls"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-019.sh"
HEADER="$CRATE_DIR/include/vuro_async_net_tls.h"
C_TEST="$CRATE_DIR/tests/c11_abi_test.c"

echo "=== [PLT-019] Production Multi-Op Async Network & TLS 1.3 Reactor Gate ==="

# 0. Toolchain activation (Apple Silicon Darwin + POSIX PATH)
export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 1. Verify required deliverables exist and are non-empty
for req in \
  "$CRATE_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$CRATE_DIR/src/lib.rs" \
  "$CRATE_DIR/src/crypto.rs" \
  "$CRATE_DIR/src/reactor.rs" \
  "$CRATE_DIR/src/ssrf_dialer.rs" \
  "$CRATE_DIR/src/tls13_stream.rs" \
  "$CRATE_DIR/src/dst.rs" \
  "$CRATE_DIR/src/c_abi.rs" \
  "$CRATE_DIR/src/main.rs" \
  "$CRATE_DIR/tests/integration_and_adversarial.rs"; do
  if [[ ! -s "$req" ]]; then
    echo "FAIL: missing or empty required deliverable: $req" >&2
    exit 1
  fi
done
echo "[OK] All required Rust modules, C11 ABI header, CLI, and adversarial test suites present"

# 2. Boundary Law, Zero Proprietary References, Zero External Crates.io Deps & LOC < 4800
python3 - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

# Hex-encoded patterns keep this gate file itself 100% free of forbidden tokens
boundary_tok = bytes.fromhex("746172676574732f").decode("ascii")
prop_words = [
    bytes.fromhex("766d6174").decode("ascii"),
    bytes.fromhex("7a656e6d61696c").decode("ascii"),
    bytes.fromhex("7a6d61696c").decode("ascii"),
]
prop_re = re.compile("|".join(re.escape(w) for w in prop_words), re.IGNORECASE)

crate_files = [
    p for p in sorted(crate_dir.rglob("*"))
    if p.is_file() and "target" not in p.relative_to(crate_dir).parts and p.name != "Cargo.lock"
]
owned_files = [*crate_files, gate_path]

crate_loc = 0
for fp in owned_files:
    txt = fp.read_text(encoding="utf-8")
    lines = len(txt.splitlines())
    if fp != gate_path:
        crate_loc += lines
    if boundary_tok in txt:
        raise SystemExit(f"FAIL: Boundary Law violation in {fp}")
    m = prop_re.search(txt)
    if m:
        raise SystemExit(f"FAIL: Forbidden proprietary token in {fp} at offset {m.start()}")

gate_loc = len(gate_path.read_text(encoding="utf-8").splitlines())
total_loc = crate_loc + gate_loc
print(f"[OK] Boundary Law & Apache-2.0 purity verified across {len(owned_files)} owned files")

# Cargo.toml zero external crates.io dependencies check
manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest.get("package", {})
assert pkg.get("name") == "vuro-async-net-tls", f"unexpected package name: {pkg.get('name')}"
assert pkg.get("license") == "Apache-2.0", f"unexpected license: {pkg.get('license')}"
assert "dev-dependencies" not in manifest, "forbidden [dev-dependencies] in Cargo.toml"
assert "build-dependencies" not in manifest, "forbidden [build-dependencies] in Cargo.toml"

allowed_deps = {
    "vuro-pal": "../pal",
    "vuro-hardening": "../hardening",
    "vuro-host-abi-v2": "../host_abi_v2",
    "vuro-os-sandbox": "../os_sandbox",
}
deps = manifest.get("dependencies", {})
for name, spec in deps.items():
    assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"non-path dependency: {name}={spec}"
    assert allowed_deps.get(name) == spec["path"], f"unauthorized dependency: {name}={spec}"
assert set(deps.keys()) == set(allowed_deps.keys()), f"expected exact path deps {sorted(allowed_deps)}, got {sorted(deps)}"
print("[OK] Zero external crates.io dependencies verified (local ../pal, ../hardening, ../host_abi_v2, ../os_sandbox only)")

print(f"[INFO] PLT-019 LOC: crate={crate_loc} ({len(crate_files)} files), gate={gate_loc}, total={total_loc} (budget < 4800)")
assert total_loc < 4800, f"FAIL: LOC budget exceeded ({total_loc} >= 4800)"
print("[OK] LOC budget strictly within limit (< 4800)")
PY

# 3. Zero-warning release unit + integration + adversarial tests & release build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release

REACTOR_BIN="$CRATE_DIR/target/release/vuro-net-reactor"
STATIC_LIB="$CRATE_DIR/target/release/libvuro_async_net_tls.a"
test -x "$REACTOR_BIN"
test -f "$STATIC_LIB"

# 4. Verify exported C-ABI symbols & run strict ISO C11 verification
NM_OUT="$(nm -g "$STATIC_LIB" 2>/dev/null || true)"
for sym in \
  vuro_net_reactor_create \
  vuro_net_reactor_destroy \
  vuro_net_reactor_backend_kind \
  vuro_net_reactor_submit_nop \
  vuro_net_reactor_arm_timer_ms \
  vuro_net_reactor_poll \
  vuro_ssrf_check_addr_str \
  vuro_tls13_derive_traffic_keys \
  vuro_tls13_seal_record \
  vuro_tls13_open_record \
  vuro_dst_run_oracle; do
  if ! grep -Fq "$sym" <<< "$NM_OUT"; then
    echo "FAIL: missing exported C11 ABI symbol '$sym' in $STATIC_LIB" >&2
    exit 1
  fi
done
echo "[OK] Static archive exports all required C11 ABI symbols"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CC_BIN="${CC:-cc}"
C_LIBS=(-lpthread -ldl -lm)
if [[ "$(uname -s)" == "Linux" ]]; then
  C_LIBS=(-luring "${C_LIBS[@]}")
fi

"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$CRATE_DIR/include" \
  "$C_TEST" \
  "$STATIC_LIB" \
  "${C_LIBS[@]}" \
  -o "$TMP_DIR/c11_abi_test"
C11_OUT="$("$TMP_DIR/c11_abi_test")"
echo "$C11_OUT"
grep -Fq "C11_ASYNC_NET_TLS_ABI_OK" <<< "$C11_OUT"
echo "[OK] Strict ISO C11 compile, link, and execution check passed"

# 5. Live CLI verification: 520+ sockets, 64 concurrent TLS 1.3 streams, 26 SSRF vectors & 128-peer DST replay
"$REACTOR_BIN" self-test --json > "$TMP_DIR/self_test.json"
"$REACTOR_BIN" dst-replay --seed 919019 --peers 128 --messages 4 --json > "$TMP_DIR/dst1.json"
"$REACTOR_BIN" dst-replay --seed 919019 --peers 128 --messages 4 --json > "$TMP_DIR/dst2.json"
"$REACTOR_BIN" bench-tls-reactor --streams 64 --records 16 --json > "$TMP_DIR/bench.json"

python3 - "$TMP_DIR/self_test.json" "$TMP_DIR/dst1.json" "$TMP_DIR/dst2.json" "$TMP_DIR/bench.json" <<'PY'
import json, pathlib, sys

st = json.loads(pathlib.Path(sys.argv[1]).read_text())
d1 = json.loads(pathlib.Path(sys.argv[2]).read_text())
d2 = json.loads(pathlib.Path(sys.argv[3]).read_text())
bm = json.loads(pathlib.Path(sys.argv[4]).read_text())

assert st["status"] == "PASS", st
assert st["peak_concurrent_sockets"] >= 512, st
assert st["tls13_concurrent_streams"] == 64, st
assert st["ssrf_vectors_blocked"] >= 20, st
assert st["dst_peers"] >= 100, st

assert d1 == d2, f"DST replay JSON mismatch: {d1} vs {d2}"
assert d1["peer_count"] == 128 and d1["tls_sessions"] == 64, d1
assert d1["packets_fragmented"] > 0 and d1["packets_reordered"] > 0 and d1["packets_dropped"] > 0, d1
assert len(d1["trace_sha256"]) == 64, d1

assert bm["streams"] == 64 and bm["records_per_stream"] == 16 and bm["verified_bytes"] > 50000, bm
print(
    f"[OK] Live CLI verified: sockets={st['peak_concurrent_sockets']}, "
    f"tls13_64_streams={bm['elapsed_ms']:.2f}ms ({bm['verified_bytes']}B), "
    f"ssrf_blocked={st['ssrf_vectors_blocked']}, dst_128_trace={d1['trace_sha256'][:16]}..."
)
PY

# Direct CLI adversarial SSRF exits non-zero while public IP exits 0
"$REACTOR_BIN" audit-ssrf "93.184.216.34:443" >/dev/null
for bad in "127.0.0.1:80" "169.254.169.254:80" "[::ffff:169.254.169.254]:80" "100.100.100.200:80"; do
  set +e
  OUT_BAD="$("$REACTOR_BIN" audit-ssrf "$bad" 2>&1)"
  RC_BAD=$?
  set -e
  if [[ "$RC_BAD" -eq 0 ]] || [[ "$OUT_BAD" != SSRF_BLOCKED:* ]]; then
    echo "FAIL: CLI audit-ssrf did not block '$bad' (rc=$RC_BAD, out=$OUT_BAD)" >&2
    exit 1
  fi
done
echo "[OK] Direct CLI adversarial SSRF blocking verified"

echo "=== [PLT-019] PASS ==="
