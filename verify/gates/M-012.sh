#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for top#M-012: Vuro Open-Seam v1.4 Spec Freeze & Golden Vectors.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANIFEST="$REPO_ROOT/docs/open_seams/vrb_webabi_vuroui_v1_4.json"
VEC_DIR="$REPO_ROOT/verify/open_seam_v14_vectors"
VECTORS="$VEC_DIR/golden_vectors_v1_4.json"
GATE="$REPO_ROOT/verify/gates/M-012.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
    PY3="$c"
    break
  fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

# 1. Owned paths, LOC < 2800, Apache-2.0 firewall, zero external deps, manifest & crypto vector audit
TOTAL_LOC="$("$PY3" - "$REPO_ROOT" "$MANIFEST" "$VEC_DIR" "$VECTORS" "$GATE" <<'PY'
import base64, hashlib, json, pathlib, struct, sys, tomllib, zlib

repo, manifest_p, vec_dir, vectors_p, gate_p = (pathlib.Path(a) for a in sys.argv[1:6])
for req in (manifest_p, vectors_p, gate_p, vec_dir / "Cargo.toml", vec_dir / "NOTICE", vec_dir / "export_v14_seam.sh"):
    assert req.is_file(), f"missing required owned file: {req}"

owned_files = [manifest_p, gate_p]
for p in sorted(vec_dir.rglob("*")):
    rel = p.relative_to(vec_dir)
    if not p.is_file() or (rel.parts and rel.parts[0] == "target") or p.name == "Cargo.lock":
        continue
    owned_files.append(p)

# Base64-encoded lowercase denylist (proprietary back-references and copyleft tags).
banned = [
    base64.b64decode(tok).decode("ascii") for tok in (
        "dnVyb21hdA==", "dm1hdA==", "emVubWFpbA==", "Y29tcGF0cGFuZQ==", "bWFpbGRlY2s=",
        "aWZjYnJva2Vy", "emVubWFpbGNsaWVudHNwaQ==", "bGljZW5zZXJlZi16ZW5raXQ=",
        "emVua2l0LWxhYnM=", "bGliY2Vm", "Z3B1aQ==", "dmVsbG8=",
        "Z3BsLTMuMA==", "YWdwbC0zLjA=", "bGdwbC0zLjA=", "c3NwbC0xLjA=",
        "YnNsLTEuMQ==", "ZXVwbC0xLjI=", "Y29tbW9ucy1jbGF1c2U=",
    )
]

total_loc = 0
for fp in owned_files:
    txt = fp.read_bytes().decode("utf-8")
    low = txt.lower()
    for word in banned:
        assert word not in low, f"forbidden token matched in {fp.relative_to(repo)}"
    if fp.suffix in (".rs", ".sh"):
        head = "\n".join(txt.splitlines()[:3])
        assert "SPDX-License-Identifier: Apache-2.0" in head, f"missing Apache-2.0 SPDX in {fp}"
    total_loc += len(txt.splitlines())

assert total_loc < 2800, f"LOC budget exceeded: {total_loc} >= 2800"
for entry in (vec_dir / "src/lib.rs", vec_dir / "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in entry.read_text(encoding="utf-8"), f"missing forbid(unsafe_code) in {entry}"

cargo = tomllib.loads((vec_dir / "Cargo.toml").read_text(encoding="utf-8"))
assert cargo["package"]["edition"] == "2021" and cargo["package"]["license"] == "Apache-2.0"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in cargo.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep forbidden: {name}={spec}"
        assert spec["path"].startswith("../../platform/"), f"dep must target platform/*: {name}={spec['path']}"
assert set(cargo["dependencies"].keys()) == {"vuro-pkg-vrb", "vuro-web-abi-v1", "vuro-vuroui-protocol", "vuro-open-idls"}

sha256_file = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
m = json.loads(manifest_p.read_text(encoding="utf-8"))
assert m["schema"] == "vuro.open_seam_v1_4_manifest.v1" and m["target_semver"] == "1.4.0"
assert m["release_tag_status"] == "pending_master_acceptance_tag_v1_4_0"
assert m["spdx"] == "Apache-2.0" and m["external_crates_io_dependencies"] == 0
assert m["vrb2"]["magic"] == "VRB2" and m["vrb2"]["version"] == 2 and m["vrb2"]["header_bytes"] == 112
assert m["vrb2"]["target_isa"] == {"1": "wasm32_mvp_simd", "2": "native_aot_arm64", "3": "native_aot_x86_64", "4": "vurohir_bc"}
assert bytes.fromhex(m["vrb2"]["signing_domain_hex"]) == b"vuro.vrb2.module.v1\x00"
assert m["vrb2"]["capability_trailer"]["veat_magic"] == "VEAT" and m["vrb2"]["capability_trailer"]["min_trailer_bytes"] == 148
assert (m["vuroui"]["vurosoa1"]["header_bytes"], m["vuroui"]["vurosoa1"]["alignment_bytes"], m["vuroui"]["vurosoa1"]["column_count"]) == (192, 64, 9)
assert (m["vuroui"]["vuropat1"]["header_bytes"], m["vuroui"]["vls2scn1"]["envelope_bytes"]) == (48, 64)

wa = m["web_abi_v1"]
assert wa["abi_sha256"] == "4349f0e0c850758d0b172ccb51d0a91f1f716e00f8ed6a127d0e8d90930cde5a"
assert (wa["counts"]["domains"], wa["counts"]["containers"], wa["counts"]["opcodes"], wa["counts"]["secure_context_opcodes"]) == (9, 72, 543, 115)
assert len(wa["webidl_specs"]) == 9
for sp in wa["webidl_specs"]:
    assert sha256_file(repo / sp["path"]) == sp["sha256"], f"spec sha256 mismatch: {sp['path']}"

cn = m["content_negotiation"]
assert cn["primary_binary_mime"] == "application/vnd.vuro.vrb" and cn["source_script_mime"] == "application/vuro"
assert cn["mandatory_response_headers"] == {"Vary": "Accept", "X-Content-Type-Options": "nosniff"}
assert cn["optional_anti_downgrade_header"]["name"] == "Strict-Vuro-Mode" and cn["optional_anti_downgrade_header"]["mode_token"] == "sovereign"
assert m["host_launch_uri_template"]["default_template"] == "web+vrb://open?src={https_url}&sri={sri_sha384}&isa={target_isa}"
assert sha256_file(vectors_p) == m["golden_vectors_sha256"], "golden_vectors_sha256 mismatch"
assert sha256_file(vec_dir / "NOTICE") == m["notice_sha256"], "notice_sha256 mismatch"

# Independent hashlib.sha384 and zlib.crc32 verification of golden vectors
gv = json.loads(vectors_p.read_text(encoding="utf-8"))
assert len(gv["vrb2_positive"]) == 4 and len(gv["vrb2_negative"]) == 7
assert len(gv["vurosoa1_positive"]) == 3 and len(gv["vurosoa1_negative"]) == 9
fmt_sri = lambda d: "sha384-" + base64.b64encode(d).decode("ascii")

for v in gv["vrb2_positive"]:
    raw = bytes.fromhex(v["hex"])
    assert len(raw) == v["byte_len"] and raw[:4] == b"VRB2"
    ver, isa, rsv, flags, _eff, plen, mlen, slen = struct.unpack_from("<HBBIQIII", raw, 4)
    assert (ver, isa, rsv) == (2, v["target_isa_u8"], 0) and (flags & 1) == 1
    body_end = 112 + plen + mlen + slen
    hdr_digest = hashlib.sha384(raw[:64] + raw[112:body_end]).digest()
    assert raw[64:112] == hdr_digest and v["header_sri_sha384"] == fmt_sri(hdr_digest)
    wire_sri = fmt_sri(hashlib.sha384(raw).digest())
    assert len(wire_sri) == 71 and v["sri_sha384"] == wire_sri
    assert raw[body_end:body_end + 4] == b"VEAT"
    tlen = struct.unpack_from("<H", raw, body_end + 50)[0]
    assert body_end + 52 + tlen + 96 == len(raw)

soa_crc = lambda b: zlib.crc32(b[:32] + b"\x00\x00\x00\x00" + b[36:]) & 0xFFFFFFFF
for grp in ("vurosoa1_positive", "vurosoa1_negative"):
    for v in gv[grp]:
        raw = bytes.fromhex(v["hex"])
        assert len(raw) == v["byte_len"] and raw[:8] == b"VUROSOA1"
        stored = struct.unpack_from("<I", raw, 32)[0]
        assert stored == soa_crc(raw) == v["crc32"], f"invalid CRC-32 on {v['id']}"
        if v["id"] == "soa_neg_partial_overlap":
            offs = struct.unpack_from("<9Q", raw, 40)
            lens = struct.unpack_from("<9I", raw, 112)
            assert offs[8] % 64 == 0 and offs[0] % 64 == 0 and offs[8] < offs[0] < offs[8] + lens[8]
        elif v["id"] == "soa_neg_aliased_col_offsets":
            offs = struct.unpack_from("<9Q", raw, 40)
            assert offs[0] == offs[1]

pat = bytes.fromhex(gv["vuropat1_delta"]["hex"])
assert pat[:8] == b"VUROPAT1" and (zlib.crc32(pat[:40] + b"\x00\x00\x00\x00" + pat[44:]) & 0xFFFFFFFF) == struct.unpack_from("<I", pat, 40)[0]
env = bytes.fromhex(gv["vls2scn1_envelope"]["hex"])
assert len(env) == 64 and env[:8] == b"VLS2SCN1" and (zlib.crc32(env[:60]) & 0xFFFFFFFF) == struct.unpack_from("<I", env, 60)[0]
print(total_loc)
PY
)"
echo "[OK] Policy, firewall, zero-crates.io, LOC ($TOTAL_LOC < 2800), manifest SHA-256, and Python SHA-384/CRC-32 audits passed"

# 2. Rust release test suite with warnings denied
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo test --manifest-path "$VEC_DIR/Cargo.toml" --release
echo "[OK] Rust release conformance tests passed (0 warnings)"

# 3. Release CLI --verify-all
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo build --manifest-path "$VEC_DIR/Cargo.toml" --release --bin vuro-v14-seam
"$VEC_DIR/target/release/vuro-v14-seam" --verify-all --manifest "$MANIFEST" --vectors "$VECTORS"

# 4. Isolated export_v14_seam.sh verification
TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT
bash "$VEC_DIR/export_v14_seam.sh" "$TMP_OUT"
"$PY3" - "$TMP_OUT" "$MANIFEST" <<'PY'
import hashlib, json, pathlib, sys
out, manifest = pathlib.Path(sys.argv[1]), json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
dist = json.loads((out / "dist_sha256.json").read_text(encoding="utf-8"))
by_name = {a["path"]: a for a in dist["artifacts"]}
assert dist["artifact_count"] == len(by_name) == 6
for name, meta in by_name.items():
    data = (out / name).read_bytes()
    assert len(data) == meta["bytes"] and hashlib.sha256(data).hexdigest() == meta["sha256"]
for art in manifest["web_abi_v1"]["emitted_artifacts"]:
    assert by_name[art["file"]]["sha256"] == art["sha256"] and by_name[art["file"]]["bytes"] == art["bytes"]
PY
echo "=== PASS [M-012]: loc=${TOTAL_LOC}/2800, VRB2(4+/7-), VUROSOA1(3+/9-), WebABI-v1(543 ops/115 secure), export(6 files) ==="
