#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for mig#MIG-010: Full-Stack TS+NPM -> Pure Sovereign Vuro Graduation Pipeline & 12 Reference Apps.
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"
export CARGO_TERM_COLOR=never

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/targets/migrate/sovereign_graduation"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-010.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
    if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
        PY3="$c"
        break
    fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "FAIL: node binary required" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [MIG-010] Full-Stack Pure-Sovereign Graduation Pipeline Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version) | node $(node -v) | $("$PY3" --version)"

# 1. Owned inventory, LOC < 4320 (<90% of 4800), SPDX, forbid(unsafe_code), zero external deps, proprietary firewall
"$PY3" - "$REPO_ROOT" "$CRATE_DIR" "$GATE_PATH" <<'PY'
import base64, pathlib, re, sys, tomllib

repo_root = pathlib.Path(sys.argv[1])
crate_dir = pathlib.Path(sys.argv[2])
gate_path = pathlib.Path(sys.argv[3])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/lib.rs",
    crate_dir / "src/codemod.rs",
    crate_dir / "src/apps_12.rs",
    crate_dir / "src/graduate.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/graduation_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

dec = lambda s: base64.b64decode(s).decode("ascii")
forbidden_b64 = (
    "dnVyb21hdA==", "dm1hdA==", "emVubWFpbA==", "em1haWw=",
    "Y29tcGF0cGFuZQ==", "bWFpbGRlY2s=", "aWZjYnJva2Vy",
    "bGljZW5zZXJlZi16ZW5raXQtcHJvcHJpZXRhcnk=", "bGljZW5zZXJlZi16ZW5raXQ=",
    "emVua2l0LWxhYnM=", "bGliY2Vm", "Z3B1aQ==", "dmVsbG8=",
    "emVubWFpbGNsaWVudHNwaQ==",
)
prop_pat = re.compile("|".join(re.escape(dec(b)) for b in forbidden_b64), re.IGNORECASE)

owned = [
    p for p in sorted(crate_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

total_loc = 0
for fp in owned:
    txt = fp.read_text(encoding="utf-8")
    loc = len(txt.splitlines())
    total_loc += loc
    print(f"  [LOC] {loc:4d}  {fp.relative_to(repo_root)}")
    if fp.suffix == ".rs":
        assert "SPDX-License-Identifier: Apache-2.0" in txt.splitlines()[0], f"missing SPDX in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary reference violation in {fp}: {m.group(0)}"

print(f"  [LOC] TOTAL = {total_loc} (watch < 4320, hard budget < 4800)")
assert total_loc < 4320, f"LOC watch threshold exceeded: {total_loc} >= 4320"

for entry_rs in (crate_dir / "src/lib.rs", crate_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in entry_rs.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {entry_rs}"

test_txt = (crate_dir / "tests/graduation_adversarial.rs").read_text(encoding="utf-8")
test_count = len(re.findall(r"(?m)^\s*#\[test\]", test_txt))
assert test_count >= 18, f"expected >= 18 tests, found {test_count}"
print(f"  [OK] {test_count} adversarial integration tests declared")

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0"
assert any(b.get("name") == "vuro-graduate" for b in manifest.get("bin", [])), "missing vuro-graduate bin"

allowed_deps = {
    "../../../platform/sovereign_registry",
    "../../../platform/vuro_pkg_vrb",
    "../../../platform/vuro_v14_core",
    "../../../platform/vuro_v14_stdlib",
    "../../../platform/web_abi_v1",
    "../../../platform/vuroui_protocol",
    "../../../platform/open_idls",
    "../hybrid_partitioner",
}
for section in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(section, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep forbidden: {name} = {spec}"
        assert spec["path"] in allowed_deps, f"disallowed path dep: {name} -> {spec['path']}"
print("  [OK] Apache-2.0 firewall, zero external deps, and DAG boundary verified")
PY

# 2. Release test & build with warnings denied
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-graduate

BIN="$CRATE_DIR/target/release/vuro-graduate"
[[ -x "$BIN" ]] || { echo "FAIL: missing binary $BIN" >&2; exit 1; }

# 3. Full 12-app graduation with 3 paired ABBA/BAAB rounds vs live Node V8
GRAD_OUT="$TMP_DIR/grad"
RECEIPT="$TMP_DIR/receipt.json"
"$BIN" --graduate-all --out "$GRAD_OUT" --rounds 3 > "$RECEIPT"

"$PY3" - "$GRAD_OUT" "$RECEIPT" <<'PY'
import json, math, os, pathlib, sys

grad_out = pathlib.Path(sys.argv[1])
rec = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))

assert rec["status"] == "ok", f"bad status: {rec['status']}"
assert rec["apps_graduated"] == 12
assert rec["total_tier_c_before"] >= 12 and rec["total_tier_c_after"] == 0
assert rec["total_js_bytes"] == 0
assert rec["total_package_json_count"] == 0
assert rec["total_node_modules_entries"] == 0
assert rec["registry_tree_size"] == 12
assert len(rec["merkle_root"]) == 64
assert rec["all_inclusion_proofs_verified"] is True
assert rec["consistency_chain_verified"] is True
assert rec["contracts_verified"] == 12
assert rec["contract_negative_rejects"] == 12
assert rec["v8_matched"] == 12 and rec["v8_divergences"] == 0
assert math.isfinite(rec["geomean_speedup"]) and rec["geomean_speedup"] > 0.0
assert len(rec["apps"]) == 12

banned_ext = {".js", ".mjs", ".cjs", ".jsx", ".node"}
js_files = js_bytes = pkg_json = nm_entries = 0
for i in range(1, 13):
    app_id = f"APP-{i:02d}"
    dist = grad_out / app_id / "dist"
    assert dist.is_dir(), f"missing dist dir for {app_id}"
    for req in ("app.vrb", "vuro.lock", "sovereign_manifest.json", "SHA256SUMS"):
        fp = dist / req
        assert fp.is_file() and fp.stat().st_size > 0, f"missing {fp}"
    sm = json.loads((dist / "sovereign_manifest.json").read_text(encoding="utf-8"))
    assert sm["pure_sovereign_certified"] is True
    assert sm["js_bytes"] == 0 and sm["package_json_count"] == 0 and sm["node_modules_entries"] == 0
    for root, dirs, files in os.walk(dist, followlinks=False):
        for d in dirs:
            if d.lower() == "node_modules":
                nm_entries += 1
        for f in files:
            p = pathlib.Path(root) / f
            if f.lower() == "package.json":
                pkg_json += 1
            if p.suffix.lower() in banned_ext:
                js_files += 1
                js_bytes += p.stat().st_size

assert js_files == 0 and js_bytes == 0, f"found {js_files} JS artifacts ({js_bytes} bytes)"
assert pkg_json == 0, f"found {pkg_json} package.json files"
assert nm_entries == 0, f"found {nm_entries} node_modules entries"
print(
    f"  [OK] 12/12 graduated | js_bytes={js_bytes} package_json={pkg_json} node_modules={nm_entries} "
    f"| tree_size={rec['registry_tree_size']} root={rec['merkle_root'][:16]}... "
    f"| node={rec['node_version']} v8_divergences={rec['v8_divergences']} "
    f"| unclamped_geomean_speedup={rec['geomean_speedup']:.3f}x"
)
for a in rec["apps"]:
    print(
        f"    {a['id']} [{a['pillar']:5s}] {a['slug']:26s} isa={a['target_isa']:16s} "
        f"cm={','.join(a['codemods_applied'])} v8={a['v8_median_ns']:9.0f}ns "
        f"vuro={a['vuro_median_ns']:7.0f}ns ratio={a['speedup_ratio']:6.2f}x match={a['matched']}"
    )
PY

# 4. CLI --selftest
SELF_JSON="$("$BIN" --selftest)"
"$PY3" - "$SELF_JSON" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "ok" and d["apps_graduated"] == 12
assert d["total_js_bytes"] == 0 and d["v8_divergences"] == 0
assert d["registry_tree_size"] == 12 and d["all_inclusion_proofs_verified"] is True
print("  [OK] vuro-graduate --selftest passed")
PY

echo "PASS: mig#MIG-010 pure-sovereign graduation pipeline & 12 reference apps verified"
