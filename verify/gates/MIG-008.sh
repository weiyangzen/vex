#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CRATE_DIR="$ROOT/targets/migrate/showcase_36_oracle"
GATE_PATH="$ROOT/verify/gates/MIG-008.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 with tomllib required" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "FAIL: node binary required" >&2; exit 1; }
NODE_VER="$(node -v)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [MIG-008] 6x6 Showcase Matrix & Test262 Static-Subset Parity Oracle Gate (node $NODE_VER) ==="

# 1. Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, public Apache-2.0 firewall & LOC budget
"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir, gate_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/lib.rs",
    crate_dir / "src/kernels.rs",
    crate_dir / "src/cases.rs",
    crate_dir / "src/test262_oracle.rs",
    crate_dir / "src/runner.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/showcase_oracle_tests.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing/empty required file: {req}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0", "bad Cargo.toml metadata"
allowed_migrate_deps = {"../hybrid_partitioner", "../ts_frontend_v2"}
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and "path" in spec and "version" not in spec and "git" not in spec, (
            f"external dep forbidden: {name}"
        )
        p = spec["path"]
        assert p.startswith("../../../platform/") or p in allowed_migrate_deps, f"DAG violation dep: {name}={p}"

forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "636f6d70617470616e65",
    "6d61696c6465636b", "69666362726f6b6572", "7a656e6b69742d6c616273",
    "6c6963656e73657265662d7a656e6b6974", "6c6962636566", "67707569", "76656c6c6f",
    "746172676574732f6370755f696f", "746172676574732f706172616c6c656c5f677075",
)
forbidden = [bytes.fromhex(h).decode() for h in forbidden_hex]
total = 0
for p in sorted([*crate_dir.rglob("*"), gate_path]):
    if not p.is_file() or "target" in p.parts or p.name == "Cargo.lock":
        continue
    txt = p.read_text(encoding="utf-8")
    low = txt.lower()
    for tok in forbidden:
        assert tok not in low, f"forbidden token `{tok}` in {p}"
    if p.suffix in (".rs", ".sh", ".toml"):
        assert "SPDX-License-Identifier: Apache-2.0" in "\n".join(txt.splitlines()[:3]), f"missing SPDX in {p}"
    if p.suffix == ".rs" and "src" in p.parts:
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)", txt), f"unsafe construct in {p}"
    n = len(txt.splitlines())
    total += n
    print(f"  {p.name:34s} {n:5d} LOC")

for entry in ("src/lib.rs", "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in (crate_dir / entry).read_text(encoding="utf-8")

print(f"[INFO] MIG-008 total LOC = {total} (gate < 4320; blueprint cap < 4800)")
assert total < 4320, f"LOC threshold exceeded: {total} >= 4320"
print("[OK] Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, firewall & LOC checks passed")
PY

# 2. Release build & test suite with -D warnings
TEST_LOG="$TMP_DIR/cargo_test.log"
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release | tee "$TEST_LOG"
"$PY3" - "$TEST_LOG" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
passed = sum(int(m) for m in re.findall(r"(\d+) passed;\s*0 failed", txt))
failed = sum(int(m) for m in re.findall(r"(\d+) failed", txt))
assert failed == 0 and passed >= 16, f"expected >= 16 passed & 0 failed, got {passed} passed, {failed} failed"
print(f"[OK] Cargo release tests passed: {passed} passed, 0 failed")
PY

BIN="$CRATE_DIR/target/release/vuro-showcase-36"
[[ -x "$BIN" ]] || { echo "FAIL: missing release binary $BIN" >&2; exit 1; }

# 3. Live 4-round paired ABBA/BAAB oracle run against Node V8
RECEIPT="$TMP_DIR/showcase_receipt.json"
SUMMARY="$("$BIN" --rounds 4 --out "$RECEIPT")"
echo "[INFO] run summary: $SUMMARY"

"$PY3" - "$RECEIPT" "$NODE_VER" <<'PY'
import json, math, pathlib, sys
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected_node = sys.argv[2]
assert doc["node_version"].startswith("v") and doc["node_version"] == expected_node
assert doc["rounds"] == 4
assert doc["schedule_policy"] == "even:ABBA,odd:BAAB"
assert doc["webabi_domains"] == 9 and doc["webabi_opcodes"] == 543
assert doc["vrb2_verified_count"] == 36

sc = doc["showcase"]
assert sc["total"] == 36 and sc["matched"] == 36 and sc["divergences"] == 0
assert len(sc["domains"]) == 6
assert all(d["total"] == 6 and d["matched"] == 6 and d["divergences"] == 0 and d["geomean_speedup"] > 0 for d in sc["domains"])
cases = sc["cases"]
assert len(cases) == 36 and len({c["id"] for c in cases}) == 36
for idx, c in enumerate(cases):
    assert c["matched"] is True
    assert c["vrb2_verified"] is True
    assert c["vrb2_target_isa"] == "wasm32_mvp_simd"
    assert c["vrb2_sri_sha384"].startswith("sha384-")
    assert c["schedule"] == ("ABBA" if idx % 2 == 0 else "BAAB")
    assert len(c["v8_samples_ns"]) == 8 and len(c["vuro_samples_ns"]) == 8
    assert c["v8_median_ns"] > 0 and c["vuro_median_ns"] >= 0 and c["speedup_ratio"] > 0
recalc_gm = math.exp(sum(math.log(c["speedup_ratio"]) for c in cases) / 36.0)
assert abs(recalc_gm - sc["geomean_speedup"]) / recalc_gm < 1e-4

t262 = doc["test262"]
assert t262["scope"] == "static_subset_36_cases_not_full_tc39_50k_suite"
assert t262["total"] >= 36 and t262["matched"] == t262["total"] and t262["divergences"] == 0
assert len(t262["cases"]) == t262["total"] and all(r["matched"] is True for r in t262["cases"])

print(f"[OK] Receipt verified: showcase={sc['matched']}/{sc['total']} (0 div), test262={t262['matched']}/{t262['total']} (0 div), geomean={sc['geomean_speedup']:.3f}x, median={sc['median_speedup']:.3f}x, range=[{sc['min_speedup']:.3f}x, {sc['max_speedup']:.3f}x]")
for d in sc["domains"]:
    print(f"  domain {d['domain']:14s}: {d['matched']}/{d['total']} matched, geomean={d['geomean_speedup']:.3f}x")
PY

# 4. Live --selftest
SELFTEST="$("$BIN" --selftest)"
echo "[INFO] selftest: $SELFTEST"
"$PY3" -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["status"]=="ok" and d["showcase_matched"]==36 and d["showcase_divergences"]==0 and d["test262_matched"]==36 and d["test262_divergences"]==0 and d["vrb2_verified"]==36 and d["divergence_guard_ok"] is True' "$SELFTEST"

# 5. Live fail-closed divergence guard check (must exit non-zero)
set +e
GUARD_OUT="$("$BIN" --verify-divergence-guard 2>&1)"
GUARD_RC=$?
set -e
if [[ "$GUARD_RC" -eq 0 ]]; then
  echo "FAIL: --verify-divergence-guard unexpectedly exited 0" >&2
  exit 1
fi
echo "[OK] Divergence guard failed closed with exit code $GUARD_RC: $GUARD_OUT"
echo "[OK] PASS: MIG-008 gate verified cleanly"
