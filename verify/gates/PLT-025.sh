#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Gate PLT-025: Vuro v1.4 NPM-evicting batteries-included zero-GC stdlib.
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
export CARGO_TERM_COLOR=never

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
    if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
        PY3="$c"
        break
    fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/vuro_v14_stdlib"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-025.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [PLT-025] Vuro v1.4 Zero-GC Batteries-Included Stdlib Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/collections.rs",
    crate_dir / "src/regex_re2.rs",
    crate_dir / "src/json.rs",
    crate_dir / "src/datetime.rs",
    crate_dir / "src/crypto.rs",
    crate_dir / "src/schema_cli_test.rs",
    crate_dir / "src/lib.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/stdlib_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty file: {req}"

leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "7a6d61696c",
    "636f6d70617470616e65", "6d61696c6465636b", "69666362726f6b6572",
    "7a656e6b69742d6c616273", "6c6963656e73657265662d7a656e6b6974",
    "6c6962636566", "67707569", "76656c6c6f",
)
prop_pat = re.compile("|".join(re.escape(bytes.fromhex(h).decode()) for h in forbidden_hex), re.IGNORECASE)
unsafe_pat = re.compile(r"\bunsafe\s*(?:\{|fn\b|trait\b|impl\b)")

for root_rs in (crate_dir / "src/lib.rs", crate_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in root_rs.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {root_rs}"

owned = [
    p for p in sorted(crate_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

total_loc = 0
for fp in owned:
    txt = fp.read_text(encoding="utf-8")
    loc = len(txt.splitlines())
    total_loc += loc
    rel = fp.relative_to(crate_dir.parent.parent)
    print(f"  {loc:4d}  {rel}")
    if fp.suffix == ".rs":
        assert txt.splitlines()[0].strip() == "// SPDX-License-Identifier: Apache-2.0", f"missing SPDX in {fp}"
        assert not unsafe_pat.search(txt), f"unsafe item found in {fp}"
    assert not leaf_pat.search(txt), f"DAG boundary violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary token violation in {fp}: {m.group(0)}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["name"] == "vuro-v14-stdlib", f"unexpected package name: {pkg['name']}"
assert pkg["edition"] == "2021", f"unexpected edition: {pkg['edition']}"
assert pkg["license"] == "Apache-2.0", f"unexpected license: {pkg['license']}"
assert manifest["lib"]["crate-type"] == ["rlib"], f"unexpected crate-type: {manifest['lib']['crate-type']}"
assert any(b.get("name") == "vuro-stdlib-check" for b in manifest.get("bin", [])), "missing bin target"

for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep}={spec}"
        rel_path = spec["path"]
        assert rel_path.startswith("../") and "/" not in rel_path[3:], f"non-platform dep path: {rel_path}"
        assert (crate_dir / rel_path / "Cargo.toml").is_file(), f"missing sibling crate: {rel_path}"

adv_txt = (crate_dir / "tests/stdlib_adversarial.rs").read_text(encoding="utf-8")
adv_count = len(re.findall(r"(?m)^\s*#\[test\]\s*$", adv_txt))
assert adv_count >= 24, f"expected >= 24 adversarial tests, found {adv_count}"

assert total_loc < 4500, f"LOC budget exceeded: {total_loc} >= 4500"
print(f"[OK] Purity, DAG, SPDX, forbid(unsafe_code), 0 external deps, {adv_count} tests & LOC={total_loc} (< 4500)")
PY

RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-stdlib-check

BIN="$CRATE_DIR/target/release/vuro-stdlib-check"
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] --selftest: $SELFTEST_JSON"

set +e
"$BIN" --unknown-flag >"$TMP_DIR/bad.out" 2>"$TMP_DIR/bad.err"
BAD_RC=$?
set -e
[[ "$BAD_RC" -ne 0 ]] || { echo "FAIL: --unknown-flag unexpectedly succeeded" >&2; exit 1; }

"$BIN" --help >"$TMP_DIR/help.out"
grep -q -- "--selftest" "$TMP_DIR/help.out"

"$PY3" - "$SELFTEST_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
assert r["status"] == "ok" and r["crate_name"] == "vuro-v14-stdlib"
assert r["fbip_in_place_reuses"] >= 15 and r["fbip_cow_clones"] == 3
assert r["fbip_string_reuses"] >= 4 and r["fbip_map_reuses"] >= 6
assert r["redos_25_us"] < 5000, f"redos_25_us too slow: {r['redos_25_us']}"
assert r["redos_500_us"] < 5000, f"redos_500_us too slow: {r['redos_500_us']}"
for key in (
    "chacha20_poly1305_kat_ok",
    "hmac_hkdf_kat_ok",
    "ed25519_ok",
    "json_strict_ok",
    "date_rfc3339_ok",
    "schema_ok",
    "cli_ok",
    "test_suite_ok",
):
    assert r[key] is True, f"selftest check failed: {key}={r[key]}"
assert r["suite_passed"] == 2 and r["suite_failed"] == 0
print(f"[OK] Selftest receipt verified (redos_25_us={r['redos_25_us']}us, redos_500_us={r['redos_500_us']}us)")
PY

echo "=== [PLT-025] PASS ==="
