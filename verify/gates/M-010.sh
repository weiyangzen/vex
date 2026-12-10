#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for top#M-010: VURO v1.3 Open-Seam Release Freeze, ABI Manifest & Conformance Bundle.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANIFEST_PATH="$REPO_ROOT/docs/open_seams/abi_manifest_v1_3.json"
CONF_DIR="$REPO_ROOT/verify/open_seam_conformance"
GATE_PATH="$REPO_ROOT/verify/gates/M-010.sh"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export CARGO_TERM_COLOR=never
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
    PY3="$c"
    break
  fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

CC_BIN="${CC:-clang}"
command -v "$CC_BIN" >/dev/null 2>&1 || { echo "FAIL: C11 compiler '$CC_BIN' not found" >&2; exit 1; }

UNAME_S="$(uname -s)"
case "$UNAME_S" in
  Darwin) DYLIB_EXT="dylib" ;;
  Linux)  DYLIB_EXT="so" ;;
  *) echo "FAIL: unsupported POSIX OS: $UNAME_S" >&2; exit 1 ;;
esac

echo "=== [M-010] Open-Seam v1.3 Release Freeze & Wire Conformance Gate ==="
echo "[INFO] Host: $UNAME_S $(uname -m) | $(rustc --version) | $("$CC_BIN" --version | head -n1)"

# 1. Owned files, zero proprietary back-refs, zero external crates, LOC < 2800, manifest SHA-256 sync
TOTAL_LOC="$("$PY3" - "$REPO_ROOT" "$MANIFEST_PATH" "$CONF_DIR" "$GATE_PATH" <<'PY'
import hashlib, json, pathlib, re, sys, tomllib

repo = pathlib.Path(sys.argv[1])
manifest_path = pathlib.Path(sys.argv[2])
conf_dir = pathlib.Path(sys.argv[3])
gate_path = pathlib.Path(sys.argv[4])

required = [
    manifest_path,
    conf_dir / "Cargo.toml",
    conf_dir / "NOTICE",
    conf_dir / "golden_vectors_v1_3.json",
    conf_dir / "export_dist.sh",
    conf_dir / "src/lib.rs",
    conf_dir / "src/main.rs",
    conf_dir / "src/wire_v2.rs",
    conf_dir / "src/vectors.rs",
    conf_dir / "tests/c11_conformance.c",
    conf_dir / "specs_v0_2/AgentCapabilityManifest.wit",
    conf_dir / "specs_v0_2/HitlSignedReceipt.wit",
    conf_dir / "specs_v0_2/SemanticMembrane.wit",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

owned_files = [manifest_path, gate_path] + [
    p for p in sorted(conf_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
]

# Hex-encoded proprietary/boundary patterns so this public Apache-2.0 gate stays pure.
leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174",
    "766d6174",
    "7a656e6d61696c",
    "7a6d61696c",
    "636f6d70617470616e65",
    "6d61696c6465636b",
    "69666362726f6b6572",
    "7a656e6b69742d6c616273",
    "6c6963656e73657265662d7a656e6b6974",
    "6c6962636566",
    "67707569",
    "76656c6c6f",
)
prop_pat = re.compile("|".join(re.escape(bytes.fromhex(h).decode()) for h in forbidden_hex), re.IGNORECASE)

total_loc = 0
for fp in owned_files:
    assert fp.suffix not in {".a", ".dylib", ".so", ".dll", ".lib"}, f"stray binary outside target/: {fp}"
    text = fp.read_text(encoding="utf-8")
    total_loc += len(text.splitlines())
    assert not leaf_pat.search(text), f"layer boundary violation in {fp}"
    m = prop_pat.search(text)
    assert not m, f"proprietary reference violation in {fp}: {m.group(0)}"

assert total_loc < 2800, f"LOC budget exceeded: {total_loc} >= 2800"

cargo = tomllib.loads((conf_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = cargo.get("package", {})
assert pkg.get("edition") == "2021", f"unexpected edition: {pkg.get('edition')}"
assert pkg.get("license") == "Apache-2.0", f"unexpected license: {pkg.get('license')}"
expected_deps = {"vuro-host-abi-v2", "vuro-open-idls", "vuro-os-sandbox", "vuro-async-net-tls"}
assert set(cargo.get("dependencies", {}).keys()) == expected_deps, "unexpected [dependencies] set"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in cargo.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep forbidden: [{sec}] {name}={spec}"
        assert spec["path"].startswith("../../platform/"), f"dep must stay in ../../platform/: {name}={spec}"
        resolved = (conf_dir / spec["path"]).resolve()
        assert resolved.is_relative_to((repo / "platform").resolve()), f"dep escapes repo/platform: {resolved}"

def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
assert manifest["schema"] == "vuro.open_seam_manifest.v1"
assert manifest["target_semver"] == "1.3.0"
assert manifest["spdx"] == "Apache-2.0"
assert manifest["wit_version"] == "0.2.0"
assert manifest["legacy_wit_version_frozen"] == "0.1.0"
assert manifest["external_crates_io_dependencies"] == 0
assert manifest["export_script"] == "verify/open_seam_conformance/export_dist.sh"

hitl_c = manifest["hitl_signing_contract"]
assert hitl_c["algorithm"] == "Ed25519-RFC8032"
assert hitl_c["symmetric_mac_allowed"] is False
assert hitl_c["domain_tag_ascii"] == "vuro.hitl.receipt.v2\\0"
assert bytes.fromhex(hitl_c["domain_tag_hex"]) == b"vuro.hitl.receipt.v2\x00"

man_c = manifest["manifest_signing_contract"]
assert man_c["algorithm"] == "Ed25519-RFC8032"
assert man_c["symmetric_mac_allowed"] is False
assert man_c["domain_tag_ascii"] == "vuro.cap.manifest.v2\\0"
assert bytes.fromhex(man_c["domain_tag_hex"]) == b"vuro.cap.manifest.v2\x00"

assert len(manifest["crates"]) == 4
for c in manifest["crates"]:
    assert c["crate_types"] == ["rlib", "staticlib", "cdylib"]
    hp = repo / c["header_path"]
    assert sha256_file(hp) == c["header_sha256"], f"header sha256 mismatch: {hp}"

assert len(manifest["wit_specs_v0_2"]) == 3
for w in manifest["wit_specs_v0_2"]:
    wp = repo / w["path"]
    txt = wp.read_text(encoding="utf-8")
    assert txt.startswith("// SPDX-License-Identifier: Apache-2.0 OR CC0-1.0\n"), f"bad SPDX in {wp}"
    assert f"package {w['package']};" in txt, f"missing package decl in {wp}"
    assert sha256_file(wp) == w["sha256"], f"WIT v0.2 sha256 mismatch: {wp}"

assert len(manifest["legacy_wit_specs_v0_1_frozen"]) == 3
for w in manifest["legacy_wit_specs_v0_1_frozen"]:
    wp = repo / w["path"]
    assert sha256_file(wp) == w["sha256"], f"frozen WIT v0.1 altered: {wp}"

gv_path = repo / manifest["golden_vectors_path"]
assert sha256_file(gv_path) == manifest["golden_vectors_sha256"], "golden_vectors sha256 mismatch"
gv = json.loads(gv_path.read_text(encoding="utf-8"))
assert manifest["host_abi_v2_layout"] == gv["host_abi_v2_layout"], "layout mismatch vs golden_vectors"

notice_path = repo / manifest["notice_path"]
assert sha256_file(notice_path) == manifest["notice_sha256"], "NOTICE sha256 mismatch"

print(total_loc)
PY
)"
echo "[OK] Policy, zero-proprietary, zero-crates.io, LOC ($TOTAL_LOC < 2800), and manifest SHA-256 checks passed"

# 2. Export staticlib (.a) + cdylib (.dylib/.so) bundle to isolated temp dir & verify dist_sha256.json
TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT
TMP_DIST="$TMP_WORK/dist"
bash "$CONF_DIR/export_dist.sh" "$TMP_DIST"

"$PY3" - "$TMP_DIST" "$DYLIB_EXT" <<'PY'
import hashlib, json, pathlib, sys

dist = pathlib.Path(sys.argv[1])
ext = sys.argv[2]
doc = json.loads((dist / "dist_sha256.json").read_text(encoding="utf-8"))
assert doc["schema"] == "vuro.open_seam_dist_sha256.v1"
assert doc["target_semver"] == "1.3.0"
assert doc["shared_lib_ext"] == ext

by_path = {a["path"]: a for a in doc["artifacts"]}
assert len(by_path) == doc["artifact_count"] == 17, f"expected 17 artifacts, got {len(by_path)}"

for lib in ("vuro_host_abi_v2", "vuro_os_sandbox", "vuro_open_idls", "vuro_async_net_tls"):
    for rel in (f"lib/lib{lib}.a", f"lib/lib{lib}.{ext}", f"include/{lib}.h"):
        assert rel in by_path, f"missing exported artifact {rel}"
for wit in ("AgentCapabilityManifest.wit", "HitlSignedReceipt.wit", "SemanticMembrane.wit"):
    assert f"specs_v0_2/{wit}" in by_path, f"missing exported WIT {wit}"
for extra in ("golden_vectors_v1_3.json", "NOTICE"):
    assert extra in by_path, f"missing exported file {extra}"

for rel, meta in by_path.items():
    fp = dist / rel
    data = fp.read_bytes()
    assert len(data) == meta["bytes"] and len(data) > 0, f"byte size mismatch for {rel}"
    assert hashlib.sha256(data).hexdigest() == meta["sha256"], f"sha256 mismatch for {rel}"
PY

for pair in \
  "vuro_host_abi_v2:vuro_abi_v2_sizeof_ring_hdr" \
  "vuro_os_sandbox:vuro_sandbox_policy_create_strict" \
  "vuro_open_idls:vuro_idl_ed25519_verify" \
  "vuro_async_net_tls:vuro_net_reactor_create"; do
  IFS=":" read -r lib sym <<<"$pair"
  shared="$TMP_DIST/lib/lib${lib}.${DYLIB_EXT}"
  if [[ "$DYLIB_EXT" == "dylib" ]]; then
    nm -gU "$shared" | grep -q "_${sym}$" || { echo "FAIL: missing symbol _${sym} in $shared" >&2; exit 1; }
  else
    nm -D --defined-only "$shared" | grep -q " ${sym}$" || { echo "FAIL: missing symbol ${sym} in $shared" >&2; exit 1; }
  fi
done
echo "[OK] Verified 4 .a + 4 .${DYLIB_EXT} exported libraries, symbols, and all 17 dist_sha256.json digests"

# 3. Release Rust tests with warnings denied
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CONF_DIR/Cargo.toml" --release
echo "[OK] Rust release conformance test suite passed (0 warnings)"

# 4. Release CLI golden-vector & cross-crate seam verification
BIN="$CONF_DIR/target/release/vuro-open-seam-conformance"
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CONF_DIR/Cargo.toml" --release --bin vuro-open-seam-conformance
"$BIN" --verify-vectors "$CONF_DIR/golden_vectors_v1_3.json"
"$BIN" --check-seams

# 5. Strict ISO C11 conformance test linked directly to both libvuro_host_abi_v2.a and libvuro_open_idls.a
C_BIN="$TMP_WORK/c11_conformance"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I"$TMP_DIST/include" \
  "$CONF_DIR/tests/c11_conformance.c" \
  "$TMP_DIST/lib/libvuro_host_abi_v2.a" \
  "$TMP_DIST/lib/libvuro_open_idls.a" \
  -lpthread -ldl -lm \
  -o "$C_BIN"
"$C_BIN" "$CONF_DIR/golden_vectors_v1_3.json"

echo "=== PASS [M-010]: loc=${TOTAL_LOC}/2800, 4 staticlib + 4 cdylib (${DYLIB_EXT}), 3 WIT @0.2.0 specs, frozen @0.1.0, Rust + C11 conformance green ==="
