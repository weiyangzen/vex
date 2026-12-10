#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
export CARGO_TERM_COLOR=never

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$ROOT_DIR/platform/vuroui_protocol"
GATE_PATH="$ROOT_DIR/verify/gates/PLT-026.sh"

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

echo "=== [PLT-026] Columnar VuroUI Dirty-Patch Scene Protocol (VUROSOA1) Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/lib.rs",
    crate_dir / "src/soa_codec.rs",
    crate_dir / "src/lease_frame.rs",
    crate_dir / "src/patch.rs",
    crate_dir / "src/signal.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/protocol_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "7a6d61696c",
    "636f6d70617470616e65", "6d61696c6465636b", "69666362726f6b6572",
    "7a656e6d61696c636c69656e74737069", "7a656e6d61696c2d617069",
    "7a656e6b69742d6c616273", "6c6963656e73657265662d7a656e6b6974",
    "6c6962636566", "67707569", "76656c6c6f",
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
    print(f"  {loc:5d}  {fp.relative_to(crate_dir.parent.parent)}")

for entry in (crate_dir / "src/lib.rs", crate_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in entry.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {entry}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["name"] == "vuro-vuroui-protocol", f"unexpected name: {pkg['name']}"
assert pkg["edition"] == "2021", f"unexpected edition: {pkg['edition']}"
assert pkg["license"] == "Apache-2.0", f"unexpected license: {pkg['license']}"
assert any(b.get("name") == "vuroui-proto-check" for b in manifest.get("bin", [])), "missing vuroui-proto-check bin"

for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep}={spec}"
        resolved = (crate_dir / spec["path"]).resolve()
        assert resolved.parent == crate_dir.parent.resolve(), f"non-platform dep path: {spec['path']}"

assert total_loc < 4000, f"LOC budget exceeded: {total_loc} >= 4000"
print(f"[OK] Purity, DAG, SPDX, forbid(unsafe_code), 0 external deps & LOC passed: {total_loc} LOC (< 4000, {total_loc * 100.0 / 4000.0:.1f}%)")
PY

RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuroui-proto-check

BIN="$CRATE_DIR/target/release/vuroui-proto-check"
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] --selftest: $SELFTEST_JSON"

SAMPLE="$TMP_DIR/sample.vurosoa"
OVERLAP="$TMP_DIR/overlap.vurosoa"
"$BIN" --emit-sample "$SAMPLE" 32 > /dev/null
OK_JSON="$("$BIN" --verify "$SAMPLE")"

"$PY3" - "$SAMPLE" "$OVERLAP" <<'PY'
import pathlib, struct, sys, zlib
buf = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
col0_off = struct.unpack_from("<Q", buf, 40)[0]
struct.pack_into("<Q", buf, 48, col0_off)
buf[32:36] = b"\x00\x00\x00\x00"
crc = zlib.crc32(buf) & 0xFFFFFFFF
struct.pack_into("<I", buf, 32, crc)
pathlib.Path(sys.argv[2]).write_bytes(buf)
PY

set +e
BAD_JSON="$("$BIN" --verify "$OVERLAP")"
BAD_RC=$?
set -e
[[ "$BAD_RC" -ne 0 ]] || { echo "FAIL: overlapping VUROSOA1 file unexpectedly accepted" >&2; exit 1; }

"$PY3" - "$SELFTEST_JSON" "$OK_JSON" "$BAD_JSON" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["status"] == "ok" and st["protocol"] == "VUROSOA1" and st["version"] == 1
assert st["header_bytes"] == 192 and st["cache_line_bytes"] == 64 and st["columns"] == 9
assert st["vls2_struct_bytes"] == 64 and st["vuroring_hdr_bytes"] == 192
assert st["nodes_benchmarked"] == 10000 and 0.0 < st["dirty_patch_ratio"] < 0.05
assert st["diamond_recomputations"] == 1 and st["unsafe_code"] == "forbidden"
for key in (
    "dirty_patch_equivalent", "sparse_delta_equivalent", "overlap_rejected",
    "unaligned_rejected", "overflow_rejected", "nan_rejected", "negative_dim_rejected",
    "cycle_rejected", "crc_flip_rejected", "vls2_roundtrip_ok", "vls2_detached_rejected",
    "vls2_stale_epoch_rejected", "vls2_mutation_crc_rejected", "vuroring_channel_ok",
    "signal_cycle_rejected",
):
    assert st[key] is True, f"expected {key}=true in selftest"
ok = json.loads(sys.argv[2])
assert ok["status"] == "ok" and ok["node_count"] == 32
bad = json.loads(sys.argv[3])
assert bad["status"] == "error" and "OverlappingColumns" in bad["error"]
print("[OK] CLI --selftest and --verify (valid + overlapping-columns adversarial vector) verified")
PY

echo "=== [PLT-026] PASS ==="
