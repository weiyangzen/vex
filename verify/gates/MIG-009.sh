#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CRATE_DIR="$ROOT/targets/migrate/vibe_adapt_studio"
GATE_PATH="$ROOT/verify/gates/MIG-009.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 with tomllib required" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "FAIL: node binary required" >&2; exit 1; }
NODE_VER="$(node -v)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [MIG-009] 2-Tier Online Adaptation Studio & Sandboxed Speedup Proof Gate (node $NODE_VER) ==="

# 1. Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, base64 public Apache-2.0 firewall & LOC budget
"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import base64, pathlib, re, sys, tomllib

crate_dir, gate_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
required = [
    crate_dir / "Cargo.toml",
    crate_dir / "studio/index.html",
    crate_dir / "studio/playground.css",
    crate_dir / "studio/playground.mjs",
    crate_dir / "src/lib.rs",
    crate_dir / "src/wasm_bundle.rs",
    crate_dir / "src/card_and_pr.rs",
    crate_dir / "src/sandbox_runner.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/studio_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing/empty required file: {req}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0", "bad Cargo.toml metadata"
allowed_migrate_deps = {"../hybrid_partitioner", "../showcase_36_oracle"}
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and "path" in spec and "version" not in spec and "git" not in spec, (
            f"external dep forbidden: {name}"
        )
        p = spec["path"]
        assert p.startswith("../../../platform/") or p in allowed_migrate_deps, f"DAG violation dep: {name}={p}"

forbidden_b64 = (
    "dnVyb21hdA==",
    "dm1hdA==",
    "emVubWFpbA==",
    "emVubWFpbC1hcGk=",
    "Y29tcGF0cGFuZQ==",
    "bWFpbGRlY2s=",
    "aWZjYnJva2Vy",
    "emVubWFpbGNsaWVudHNwaQ==",
    "bGljZW5zZXJlZi16ZW5raXQ=",
    "emVua2l0LWxhYnM=",
    "bGliY2Vm",
    "Z3B1aQ==",
    "dmVsbG8=",
    "dGFyZ2V0cy9jcHVfaW8=",
    "dGFyZ2V0cy9wYXJhbGxlbF9ncHU=",
)
forbidden = [base64.b64decode(b).decode("ascii") for b in forbidden_b64]

total = 0
for p in sorted([*crate_dir.rglob("*"), gate_path]):
    if not p.is_file() or "target" in p.parts or p.name == "Cargo.lock":
        continue
    txt = p.read_text(encoding="utf-8")
    low = txt.lower()
    for tok in forbidden:
        assert tok not in low, f"forbidden proprietary/boundary token found in {p}"
    if p.suffix in (".rs", ".sh", ".toml", ".mjs", ".html", ".css"):
        assert "SPDX-License-Identifier: Apache-2.0" in "\n".join(txt.splitlines()[:3]), f"missing SPDX in {p}"
    if p.suffix == ".rs":
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)", txt), f"unsafe construct in {p}"
    n = len(txt.splitlines())
    total += n
    rel = p.relative_to(crate_dir.parent.parent.parent)
    print(f"  {str(rel):58s} {n:5d} LOC")

for entry in ("src/lib.rs", "src/main.rs", "tests/studio_adversarial.rs"):
    assert "#![forbid(unsafe_code)]" in (crate_dir / entry).read_text(encoding="utf-8")

print(f"[INFO] MIG-009 total LOC = {total} (gate < 4320; blueprint cap < 4800)")
assert total < 4320, f"LOC threshold exceeded: {total} >= 4320"
print("[OK] Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, base64 firewall & LOC checks passed")
PY

# 2. Release build & test suite with -D warnings
TEST_LOG="$TMP_DIR/cargo_test.log"
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release | tee "$TEST_LOG"
"$PY3" - "$TEST_LOG" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
passed = sum(int(m) for m in re.findall(r"(\d+) passed;\s*0 failed", txt))
failed = sum(int(m) for m in re.findall(r"(\d+) failed", txt))
assert failed == 0 and passed >= 20, f"expected >= 20 passed & 0 failed, got {passed} passed, {failed} failed"
print(f"[OK] Cargo release tests passed: {passed} passed, 0 failed")
PY

BIN="$CRATE_DIR/target/release/vuro-adapt-studio"
[[ -x "$BIN" ]] || { echo "FAIL: missing release binary $BIN" >&2; exit 1; }

# 3. Emit Tier 1 static playground & enforce < 2 MiB size ceiling
TIER1_DIR="$TMP_DIR/tier1"
"$BIN" --emit-tier1 "$TIER1_DIR" > "$TMP_DIR/tier1_manifest.json"
"$PY3" - "$TIER1_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
total = sum(p.stat().st_size for p in d.rglob("*") if p.is_file())
assert 0 < total < 2_097_152, f"Tier 1 dir size out of bounds: {total}"
m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
assert m["total_bytes"] == total, f"manifest mismatch: {m['total_bytes']} != {total}"
assert m["zero_code_upload"] is True
assert m["wasm_toolchain_target"] == "emitted_mvp_wasm_bytes_offline_no_rust_wasm32_target"
print(f"[OK] Tier 1 bundle emitted: {total} bytes (< 2,097,152 bytes; wasm={m['wasm']['byte_len']} bytes)")
PY

# 4. Syntax check playground.mjs & live Node WebAssembly.instantiate execution
node --check "$TIER1_DIR/playground.mjs"
node --input-type=module - "$TIER1_DIR" <<'JS'
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const dir = process.argv[2];
const wasmBytes = fs.readFileSync(path.join(dir, "playground_core.wasm"));
assert.deepEqual([...wasmBytes.subarray(0, 8)], [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const { abi_version, classify_tier_flags, checksum_mix } = instance.exports;
assert.equal(abi_version(), 0x00010004);
assert.equal(classify_tier_flags(0, 0), 0);
assert.equal(classify_tier_flags(1, 0), 1);
assert.equal(classify_tier_flags(0, 1), 2);
assert.equal(classify_tier_flags(1, 1), 2);
const expectedMix = Math.imul((0x811c9dc5 ^ 0x42) | 0, 0x01000193) | 0;
assert.equal(checksum_mix(0x811c9dc5 | 0, 0x42), expectedMix);

const mod = await import(pathToFileURL(path.join(dir, "playground.mjs")).href);
const embedded = await mod.initPlayground();
assert.deepEqual(Buffer.from(embedded.bytes), wasmBytes);
assert.equal(embedded.exports.abi_version(), 0x00010004);
const report = mod.buildTier1Report(mod.PRESETS.tier_b, embedded.exports, {
  monthlyInvocations: 1000000, avgDurationMs: 100, memoryGb: 0.5, pricePerGbSecUsd: 0.00002, speedupRatio: 4.0,
});
assert.equal(report.uploaded_bytes, 0);
assert.equal(report.tier_code, 1);
assert.equal(report.savings_preview.estimate_only, true);
assert.equal(report.savings_preview.estimated_monthly_savings_usd, 0.75);
console.log(
  `[OK] Live Node WebAssembly.instantiate verified: abi_version=0x${abi_version().toString(16)}, ` +
  `classify=(${classify_tier_flags(0,0)},${classify_tier_flags(1,0)},${classify_tier_flags(0,1)},${classify_tier_flags(1,1)}), ` +
  `checksum_mix=${checksum_mix(0x811c9dc5 | 0, 0x42)}, wasm_bytes=${wasmBytes.length}`
);
JS

# 5. Live loopback HTTP + OS-sandboxed worker --selftest
SELFTEST_JSON="$TMP_DIR/selftest.json"
"$BIN" --selftest > "$SELFTEST_JSON"
cat "$SELFTEST_JSON"
"$PY3" - "$SELFTEST_JSON" <<'PY'
import json, pathlib, platform, sys
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert doc["ok"] is True
assert doc["wasm_toolchain_target"] == "emitted_mvp_wasm_bytes_offline_no_rust_wasm32_target"
assert doc["http_get_root_ok"] is True
assert doc["http_get_wasm_ok"] is True
assert doc["http_post_adapt_ok"] is True
assert doc["http_413_rejected"] is True
assert doc["card_sig_verified"] is True
assert doc["card_tamper_rejected"] is True
assert doc["pr_diff_valid"] is True
assert doc["default_uri_prefix"] == "web+vrb://"
assert doc["custom_uri_prefix"] == "app+custom://"
assert doc["negative_uri_rejects"] >= 10
if platform.system() == "Darwin":
    assert doc["sandbox_backend"] == "macos-seatbelt"
    assert doc["sandbox_net_denied"] is True
    assert doc["sandbox_write_denied"] is True
print("[OK] Live --selftest verified")
PY

echo "=== [MIG-009] PASS ==="
