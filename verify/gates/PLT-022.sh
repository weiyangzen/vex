#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for plt#PLT-022: Hermetic Zero-postinstall Package Manager & VRB2 Verified Module Format.
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"
export CARGO_TERM_COLOR=never

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/vuro_pkg_vrb"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-022.sh"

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

echo "=== [PLT-022] Hermetic Package Manager & VRB2 Verified Module Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version) | $("$PY3" --version)"

# 1. File inventory, SPDX purity, forbid(unsafe_code), DAG boundary, zero proprietary tokens, zero external deps & LOC < 4500
"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/error.rs",
    crate_dir / "src/crypto.rs",
    crate_dir / "src/effects.rs",
    crate_dir / "src/manifest.rs",
    crate_dir / "src/lockfile.rs",
    crate_dir / "src/vrb2.rs",
    crate_dir / "src/debug_hmr.rs",
    crate_dir / "src/lib.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/integration_and_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty file: {req}"

leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "7a6d61696c",
    "636f6d70617470616e65", "6d61696c6465636b", "69666362726f6b6572",
    "7a656e6d61696c636c69656e74737069", "7a656e6b69742d6c616273",
    "6c6963656e73657265662d7a656e6b6974", "6c6962636566", "67707569", "76656c6c6f",
)
prop_pat = re.compile("|".join(re.escape(bytes.fromhex(h).decode()) for h in forbidden_hex), re.IGNORECASE)

owned = [
    p for p in sorted(crate_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

total_loc = 0
for fp in owned:
    txt = fp.read_text(encoding="utf-8")
    loc = len(txt.splitlines())
    total_loc += loc
    if fp.suffix == ".rs":
        assert "SPDX-License-Identifier: Apache-2.0" in txt.splitlines()[0], f"missing SPDX in {fp}"
    assert not leaf_pat.search(txt), f"DAG boundary violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary reference violation in {fp}: {m.group(0)}"

for entry_rs in (crate_dir / "src/lib.rs", crate_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in entry_rs.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {entry_rs}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["name"] == "vuro-pkg-vrb", f"unexpected package name: {pkg['name']}"
assert pkg["edition"] == "2021", f"unexpected edition: {pkg['edition']}"
assert pkg["license"] == "Apache-2.0", f"unexpected license: {pkg['license']}"
assert manifest["lib"]["crate-type"] == ["rlib"], f"unexpected crate-type: {manifest['lib']['crate-type']}"
assert any(b.get("name") == "vuro-pkg-vrb" for b in manifest.get("bin", [])), "missing vuro-pkg-vrb bin"

allowed_deps = {"../open_idls", "../vuro_v14_core"}
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep}={spec}"
        assert spec["path"] in allowed_deps, f"unexpected local dep path: {spec['path']}"

assert total_loc < 4500, f"LOC budget exceeded: {total_loc} >= 4500"
print(f"[OK] Inventory, SPDX, forbid(unsafe_code), DAG, purity, 0 external deps & LOC passed: {total_loc} LOC (< 4500)")
PY

# 2. Zero-warning release test suite & binary build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-pkg-vrb

# 3. Live CLI --selftest, --check-manifest, --pack, --verify-vrb & independent Python hashlib SHA-384 parity
BIN="$CRATE_DIR/target/release/vuro-pkg-vrb"
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] --selftest: $SELFTEST_JSON"

mkdir -p "$TMP_DIR/pkg/src"
cat <<'TOML' > "$TMP_DIR/pkg/vuro.toml"
[package]
name = "gate-smoke"
version = "0.1.0"
edition = "v1.4"
license = "Apache-2.0"
entry = "src/main.vuro"
effects = ["alloc"]
TOML
echo 'fn main() -> i64 { return 42; }' > "$TMP_DIR/pkg/src/main.vuro"

cat <<'TOML' > "$TMP_DIR/evil.toml"
[package]
name = "evil-pkg"
version = "0.1.0"
edition = "v1.4"
license = "Apache-2.0"
entry = "src/main.vuro"
postinstall = "sh -c id"
TOML

OK_MAN="$("$BIN" --check-manifest "$TMP_DIR/pkg/vuro.toml")"
set +e
BAD_MAN="$("$BIN" --check-manifest "$TMP_DIR/evil.toml")"
BAD_MAN_RC=$?
set -e
[[ "$BAD_MAN_RC" -ne 0 ]] || { echo "FAIL: evil.toml unexpectedly accepted" >&2; exit 1; }

SEED_HEX="4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
"$BIN" --lock "$TMP_DIR/pkg" --out "$TMP_DIR/pkg/vuro.lock" >/dev/null
"$BIN" --verify-lock "$TMP_DIR/pkg" "$TMP_DIR/pkg/vuro.lock" >/dev/null
PACK_JSON="$("$BIN" --pack "$TMP_DIR/pkg" --isa native_aot_arm64 --out "$TMP_DIR/smoke.vrb" --sign-seed-hex "$SEED_HEX" --sourcemap --dwarf)"
VERIFY_JSON="$("$BIN" --verify-vrb "$TMP_DIR/smoke.vrb")"

cp "$TMP_DIR/smoke.vrb" "$TMP_DIR/tampered.vrb"
"$PY3" - "$TMP_DIR/tampered.vrb" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-1] ^= 0x01
p.write_bytes(b)
PY
set +e
TAMPER_JSON="$("$BIN" --verify-vrb "$TMP_DIR/tampered.vrb")"
TAMPER_RC=$?
set -e
[[ "$TAMPER_RC" -ne 0 ]] || { echo "FAIL: tampered.vrb unexpectedly verified" >&2; exit 1; }

"$PY3" - "$SELFTEST_JSON" "$OK_MAN" "$BAD_MAN" "$PACK_JSON" "$VERIFY_JSON" "$TAMPER_JSON" "$TMP_DIR/smoke.vrb" <<'PY'
import base64, hashlib, json, pathlib, struct, sys

st, ok_m, bad_m, pk, vf, tm = (json.loads(a) for a in sys.argv[1:7])
assert st["status"] == "ok" and st["vrb2_version"] == 2
assert st["nist_sha384_abc_ok"] is True
assert st["sri_sha384"].startswith("sha384-") and len(st["sri_sha384"]) == 7 + 64
assert len(st["merkle_root"]) == 64 and len(st["workspace_merkle_root"]) == 64
assert st["hmr_repack_ms"] < 50.0, f"HMR too slow: {st['hmr_repack_ms']} ms"
assert st["all_4_isas_roundtripped"] is True
assert st["isas"] == ["wasm32_mvp_simd", "native_aot_arm64", "native_aot_x86_64", "vurohir_bc"]
assert st["sourcemap_lookup_ok"] is True and st["dwarf_lookup_ok"] is True
assert st["negative_rejects"] >= 13, f"expected >=13 negative rejects, got {st['negative_rejects']}"

assert ok_m["status"] == "ok" and ok_m["name"] == "gate-smoke"
assert bad_m["status"] == "error" and bad_m["code"] == "E2202"
assert pk["status"] == "ok" and pk["signed"] is True
assert vf["status"] == "ok" and vf["target_isa"] == "native_aot_arm64" and vf["sri_sha384"] == pk["sri_sha384"]
assert tm["status"] == "error" and tm["code"] == "E2217"

raw = pathlib.Path(sys.argv[7]).read_bytes()
assert raw[:4] == b"VRB2"
ver, isa, res, flags, eff_mask, p_len, m_len, s_len = struct.unpack_from("<HBBIQIII", raw, 4)
assert (ver, isa, res) == (2, 2, 0) and flags == 0x0007 and eff_mask == 1
body_end = 112 + p_len + m_len + s_len
py_sri = "sha384-" + base64.b64encode(hashlib.sha384(raw[:64] + raw[112:body_end]).digest()).decode()
assert py_sri == vf["sri_sha384"], f"hashlib SHA-384 mismatch: {py_sri} != {vf['sri_sha384']}"
print("[OK] CLI --selftest, --check-manifest, --lock/--verify-lock, --pack/--verify-vrb & hashlib SHA-384 parity verified")
PY

echo "=== [PLT-022] PASS ==="
