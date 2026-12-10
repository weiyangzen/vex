#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for plt#PLT-024: Sovereign Capability-Signed VuroRegistry & --pure-sovereign Toolchain.
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"
export CARGO_TERM_COLOR=never

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/sovereign_registry"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-024.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
    if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
        PY3="$c"
        break
    fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [PLT-024] Sovereign Capability-Signed VuroRegistry & --pure-sovereign Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version) | $("$PY3" --version)"

# 1. File inventory, LOC < 4800, SPDX, forbid(unsafe_code), DAG boundary, base64 firewall, zero external deps
"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import base64, pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/error.rs",
    crate_dir / "src/registry.rs",
    crate_dir / "src/sovereign_build.rs",
    crate_dir / "src/lib.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/sovereign_registry_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

dec = lambda s: base64.b64decode(s).decode("ascii")
leaf_pat = re.compile(re.escape(dec("dGFyZ2V0cy8=")))
forbidden_b64 = (
    "dnVyb21hdA==", "dm1hdA==", "emVubWFpbA==", "em1haWw=",
    "Y29tcGF0cGFuZQ==", "bWFpbGRlY2s=", "aWZjYnJva2Vy",
    "bGljZW5zZXJlZi16ZW5raXQtcHJvcHJpZXRhcnk=", "bGljZW5zZXJlZi16ZW5raXQ=",
    "emVua2l0LWxhYnM=", "bGliY2Vm", "Z3B1aQ==", "dmVsbG8=",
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
    print(f"  [LOC] {loc:4d}  {fp.relative_to(crate_dir.parent.parent)}")
    if fp.suffix == ".rs":
        assert "SPDX-License-Identifier: Apache-2.0" in txt.splitlines()[0], f"missing SPDX in {fp}"
    assert not leaf_pat.search(txt), f"DAG leaf import violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary reference violation in {fp}: {m.group(0)}"

print(f"  [LOC] TOTAL = {total_loc} (budget < 4800)")
assert total_loc < 4800, f"LOC budget exceeded: {total_loc} >= 4800"

for entry_rs in (crate_dir / "src/lib.rs", crate_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in entry_rs.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {entry_rs}"

test_txt = (crate_dir / "tests/sovereign_registry_adversarial.rs").read_text(encoding="utf-8")
test_count = len(re.findall(r"(?m)^\s*#\[test\]", test_txt))
assert test_count >= 22, f"expected >= 22 tests, found {test_count}"
print(f"  [OK] {test_count} adversarial integration tests declared")

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021", f"unexpected edition: {pkg['edition']}"
assert pkg["license"] == "Apache-2.0", f"unexpected license: {pkg['license']}"
assert any(b.get("name") == "vuro-registry" for b in manifest.get("bin", [])), "missing vuro-registry binary"

allowed_deps = {
    "../vuro_pkg_vrb", "../vuro_v14_core", "../vuro_v14_stdlib",
    "../web_abi_v1", "../vuroui_protocol", "../open_idls",
}
for section in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(section, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep forbidden: {name} = {spec}"
        assert spec["path"] in allowed_deps, f"disallowed path dep: {name} -> {spec['path']}"
print("  [OK] Apache-2.0 firewall, zero external deps, zero leaf imports verified")
PY

# 2. Release build & tests with warnings denied
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-registry

BIN="$CRATE_DIR/target/release/vuro-registry"
[[ -x "$BIN" ]] || { echo "FAIL: missing release binary $BIN" >&2; exit 1; }

# 3. Live CLI --selftest
SELF_JSON="$("$BIN" --selftest)"
echo "[INFO] selftest: $SELF_JSON"
"$PY3" - "$SELF_JSON" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "ok" and d["mirror_verified"] is True
assert d["js_bytes"] == 0 and d["package_json_count"] == 0 and d["node_modules_entries"] == 0
assert d["leak_rejected"] is True and d["pure_sovereign_certified"] is True
PY

# 4. Live CLI --build-sovereign, --audit-sovereign, and --verify-dist
WS="$TMP_DIR/ws"
OUT="$TMP_DIR/dist"
mkdir -p "$WS/src"
cat <<'TOML' > "$WS/vuro.toml"
[package]
name = "gate-sovereign-app"
version = "2.0.0"
edition = "v1.4"
license = "Apache-2.0"
entry = "src/main.vuro"
effects = ["net"]
TOML
cat <<'VURO' > "$WS/src/main.vuro"
module gate_app::main;
fn start(x: u64) -> u64 effect(pure) { return x; }
VURO

"$BIN" --build-sovereign "$WS" --out "$OUT" --target native_aot_arm64 --webabi Blob.text > "$TMP_DIR/build.json"
for f in app.vrb vuro.lock sovereign_manifest.json SHA256SUMS; do
    [[ -s "$OUT/$f" ]] || { echo "FAIL: missing dist output $f" >&2; exit 1; }
done
"$BIN" --audit-sovereign "$OUT" > /dev/null
"$BIN" --verify-dist "$OUT" > /dev/null

# 5. Fail-closed CLI negative checks: leak.js, package.json, node_modules/x, vurohir_bc
LEAK_JS="$TMP_DIR/leak_js"
mkdir -p "$LEAK_JS"
printf 'x' > "$LEAK_JS/leak.js"
if "$BIN" --audit-sovereign "$LEAK_JS" >/dev/null 2>&1; then
    echo "FAIL: --audit-sovereign accepted 1-byte leak.js" >&2; exit 1
fi

LEAK_PKG="$TMP_DIR/leak_pkg"
mkdir -p "$LEAK_PKG"
printf '{}' > "$LEAK_PKG/package.json"
if "$BIN" --audit-sovereign "$LEAK_PKG" >/dev/null 2>&1; then
    echo "FAIL: --audit-sovereign accepted package.json" >&2; exit 1
fi

LEAK_NM="$TMP_DIR/leak_nm/node_modules/x"
mkdir -p "$LEAK_NM"
printf '1' > "$LEAK_NM/a.txt"
if "$BIN" --audit-sovereign "$TMP_DIR/leak_nm" >/dev/null 2>&1; then
    echo "FAIL: --audit-sovereign accepted node_modules/x" >&2; exit 1
fi

if "$BIN" --build-sovereign "$WS" --out "$TMP_DIR/bad_bc" --target vurohir_bc >/dev/null 2>&1; then
    echo "FAIL: --build-sovereign accepted vurohir_bc" >&2; exit 1
fi

echo "PASS: plt#PLT-024 sovereign registry & pure-sovereign toolchain verified"
