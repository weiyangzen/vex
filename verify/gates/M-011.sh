#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Oracle gate for top#M-011: Embedder Runtime C11 ABI Completeness (v1.3.1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOC_PATH="$REPO_ROOT/docs/open_seams/embedder_runtime_abi_v1_3_1.md"
CRATE_DIR="$REPO_ROOT/verify/embedder_abi_conformance"
GATE_PATH="$REPO_ROOT/verify/gates/M-011.sh"
BUDGET_LOC=3800

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export CARGO_TERM_COLOR=never
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }
CC_BIN="${CC:-clang}"
command -v "$CC_BIN" >/dev/null 2>&1 || { echo "FAIL: C11 compiler '$CC_BIN' not found" >&2; exit 1; }
case "$(uname -s)" in
  Darwin) DYLIB_EXT="dylib" ;;
  Linux)  DYLIB_EXT="so" ;;
  *) echo "FAIL: unsupported POSIX OS" >&2; exit 1 ;;
esac

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT
TMP_DIST="$TMP_WORK/dist"
TMP_CERTS="$TMP_WORK/certs"
LOC_JSON="$TMP_WORK/loc.json"

"$PY3" - "$REPO_ROOT" "$DOC_PATH" "$CRATE_DIR" "$GATE_PATH" "$BUDGET_LOC" "$LOC_JSON" <<'PY'
import json, pathlib, sys, tomllib
repo, doc, crate, gate = (pathlib.Path(a).resolve() for a in sys.argv[1:5])
budget, loc_out = int(sys.argv[5]), pathlib.Path(sys.argv[6])
required = [
    doc, gate, crate / "Cargo.toml", crate / "NOTICE", crate / "export_embedder_dist.sh",
    crate / "include/vuro_embedder_abi_v1_3_1.h", crate / "src/lib.rs", crate / "src/worker.rs",
    crate / "src/net_pinned.rs", crate / "src/tls13_pki.rs", crate / "src/x509_builder.rs",
    crate / "src/bin/fixture_gen.rs", crate / "tests/c11_embedder_test.c",
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing/empty: {req}"
owned = [doc, gate] + [p for p in sorted(crate.rglob("*")) if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"]
banned = [bytes.fromhex(h).decode("ascii") for h in (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "636f6d70617470616e65",
    "6d61696c6465636b", "69666362726f6b6572", "6c6963656e73657265662d7a656e6b6974",
    "7a656e6b69742d6c616273", "6c6962636566", "67707569", "76656c6c6f", "746172676574732f",
)]
per_file, total = {}, 0
for p in owned:
    raw = p.read_text(encoding="utf-8")
    low = raw.lower()
    for tok in banned:
        assert tok not in low, f"public firewall violation in {p.relative_to(repo)}"
    if p.suffix in {".rs", ".h", ".c", ".sh", ".toml", ".md"}:
        assert "SPDX-License-Identifier: Apache-2.0" in raw, f"missing SPDX in {p}"
    n = len(raw.splitlines())
    per_file[p.relative_to(repo).as_posix()] = n
    total += n
assert total < budget, f"LOC budget exceeded: {total} >= {budget}"
cargo = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
assert cargo["package"]["edition"] == "2021" and cargo["package"]["license"] == "Apache-2.0"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in cargo.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"} and not spec["path"].startswith("/"), f"forbidden dep: {dep}"
        assert (crate / spec["path"]).resolve().is_relative_to(repo / "platform"), f"dep escapes platform/: {dep}"
loc_out.write_text(json.dumps({"total_loc": total, "budget_loc": budget, "files": per_file}), encoding="utf-8")
PY

RUST_LOG="$TMP_WORK/cargo_test.log"
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release >"$RUST_LOG" 2>&1 || { cat "$RUST_LOG" >&2; exit 1; }
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-embedder-fixture-gen >&2
"$CRATE_DIR/target/release/vuro-embedder-fixture-gen" "$TMP_CERTS"
"$CRATE_DIR/export_embedder_dist.sh" "$TMP_DIST" >&2

"$PY3" - "$TMP_DIST" "$DYLIB_EXT" <<'PY'
import hashlib, json, pathlib, subprocess, sys
dist, ext = pathlib.Path(sys.argv[1]), sys.argv[2]
doc = json.loads((dist / "embedder_abi_manifest_v1_3_1.json").read_text(encoding="utf-8"))
assert doc["abi_version"] == "0x00010301" and doc["target_semver"] == "1.3.1" and doc["spdx"] == "Apache-2.0"
assert doc["platform_matrix"]["windows-x86_64"] == "untested_on_darwin_arm64_requires_windows_runner"
for name in ("libvuro_embedder_abi.a", f"libvuro_embedder_abi.{ext}", "vuro_embedder_abi_v1_3_1.h", "NOTICE"):
    data = (dist / name).read_bytes()
    assert len(data) == doc["artifacts"][name]["bytes"] > 0 and hashlib.sha256(data).hexdigest() == doc["artifacts"][name]["sha256"], name
cmd_a = ["nm", "-gU", "--no-llvm-bc", str(dist / "libvuro_embedder_abi.a")] if ext == "dylib" else ["nm", "-g", "--defined-only", str(dist / "libvuro_embedder_abi.a")]
cmd_s = ["nm", "-gU", str(dist / f"libvuro_embedder_abi.{ext}")] if ext == "dylib" else ["nm", "-D", "--defined-only", str(dist / f"libvuro_embedder_abi.{ext}")]
syms_a = {p[2].lstrip("_") for l in subprocess.check_output(cmd_a, text=True).splitlines() if len(p := l.split()) >= 3 and p[1] == "T"}
syms_s = {p[2].lstrip("_") for l in subprocess.check_output(cmd_s, text=True).splitlines() if len(p := l.split()) >= 3 and p[1] == "T"}
assert len(doc["v1_3_1_symbols"]) == 23
for sym in doc["v1_3_1_symbols"]:
    assert sym in syms_a and sym in syms_s, f"missing symbol: {sym}"
    assert sym in doc["exported_static_symbols"] and sym in doc["exported_shared_symbols"], f"missing manifest symbol: {sym}"
PY

"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -I"$TMP_DIST" \
  "$CRATE_DIR/tests/c11_embedder_test.c" "$TMP_DIST/libvuro_embedder_abi.a" \
  -lpthread -ldl -lm -o "$TMP_WORK/c11_static"
"$TMP_WORK/c11_static" "$TMP_CERTS" >&2

"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -I"$TMP_DIST" \
  "$CRATE_DIR/tests/c11_embedder_test.c" "$TMP_DIST/libvuro_embedder_abi.${DYLIB_EXT}" \
  -Wl,-rpath,"$TMP_DIST" -lpthread -ldl -lm -o "$TMP_WORK/c11_shared"
"$TMP_WORK/c11_shared" "$TMP_CERTS" "$TMP_DIST" >&2

"$PY3" - "$LOC_JSON" "$RUST_LOG" "$TMP_DIST/embedder_abi_manifest_v1_3_1.json" <<'PY'
import json, pathlib, re, sys
loc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
rust_log = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
m = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
passed = sum(int(x.group(1)) for x in re.finditer(r"test result: ok\. (\d+) passed;", rust_log))
print(json.dumps({
    "item": "top#M-011",
    "status": "PASS",
    "abi_version": m["abi_version"],
    "spdx": "Apache-2.0",
    "host_triple": m["host_triple"],
    "total_loc": loc["total_loc"],
    "budget_loc": loc["budget_loc"],
    "files_loc": loc["files"],
    "rust_tests_passed": passed,
    "c11_static_link_passed": True,
    "c11_shared_link_passed": True,
    "v1_3_1_symbol_count": m["v1_3_1_symbol_count"],
    "exported_static_vuro_symbols": m["exported_static_symbol_count"],
    "exported_shared_vuro_symbols": m["exported_shared_symbol_count"],
    "tls_pki_scope": m["tls_pki_scope"],
    "platform_matrix": m["platform_matrix"],
}, indent=2))
PY
