#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/web_abi_v1"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-023.sh"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
export CARGO_TERM_COLOR=never

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 with tomllib required" >&2; exit 1; }
command -v clang >/dev/null 2>&1 || { echo "FAIL: clang required" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [PLT-023] Batch W3C/WHATWG WebIDL -> VuroWebABI v1 Spec Compiler Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version) | $(clang --version | head -n 1)"

"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir, gate_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/lib.rs", crate_dir / "src/main.rs", crate_dir / "src/corpus.rs",
    crate_dir / "src/webidl.rs", crate_dir / "src/ir.rs", crate_dir / "src/dispatch.rs",
    crate_dir / "src/emit.rs", crate_dir / "tests/compiler_and_adversarial.rs", gate_path,
] + [
    crate_dir / "specs" / f"{d}.webidl"
    for d in ("dom_events", "cssom", "canvas2d", "webgpu", "network", "storage", "webcrypto", "webaudio", "clipboard")
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "636f6d70617470616e65",
    "6d61696c6465636b", "69666362726f6b6572", "7a656e6b69742d6c616273",
    "6c6963656e73657265662d7a656e6b6974", "6c6962636566", "67707569", "76656c6c6f",
)
prop_pat = re.compile("|".join(re.escape(bytes.fromhex(h).decode()) for h in forbidden_hex), re.IGNORECASE)
owned = [p for p in sorted(crate_dir.rglob("*")) if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"] + [gate_path]

total_loc = 0
for fp in owned:
    txt = fp.read_text(encoding="utf-8")
    loc = len(txt.splitlines())
    total_loc += loc
    if fp.suffix in (".rs", ".webidl"):
        assert "SPDX-License-Identifier: Apache-2.0" in txt.splitlines()[0], f"missing SPDX in {fp}"
    if fp.name in ("lib.rs", "main.rs"):
        assert "#![forbid(unsafe_code)]" in txt, f"missing #![forbid(unsafe_code)] in {fp}"
    assert not leaf_pat.search(txt), f"DAG boundary violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary reference in {fp}: {m.group(0)}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0", f"bad package metadata: {pkg}"
assert any(b.get("name") == "vuro-webidl-gen" for b in manifest.get("bin", [])), "missing vuro-webidl-gen bin"
platform_root = crate_dir.parent.resolve()
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep}={spec}"
        resolved = (crate_dir / spec["path"]).resolve()
        assert resolved.is_dir() and resolved.parent == platform_root, f"dep escapes platform/*: {dep} -> {resolved}"

assert total_loc < 4500, f"LOC budget exceeded: {total_loc} >= 4500"
print(f"[OK] Purity, #![forbid(unsafe_code)], DAG, SPDX, 0 external deps & LOC passed: {total_loc} LOC (< 4500)")
PY

RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-webidl-gen

BIN="$CRATE_DIR/target/release/vuro-webidl-gen"
"$BIN" --emit-dir "$TMP_DIR/run1" >/dev/null
"$BIN" --emit-dir "$TMP_DIR/run2" >/dev/null

"$PY3" - "$TMP_DIR/run1" "$TMP_DIR/run2" <<'PY'
import hashlib, json, pathlib, sys
r1, r2 = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for name in ("web_abi_v1.vuro", "vuro_web_abi_v1.h", "web_abi_v1_manifest.json"):
    b1, b2 = (r1 / name).read_bytes(), (r2 / name).read_bytes()
    assert b1 == b2 and len(b1) > 0, f"non-deterministic or empty output: {name}"
    print(f"[OK] Reproducible {name}: {len(b1)} bytes sha256={hashlib.sha256(b1).hexdigest()}")
m = json.loads((r1 / "web_abi_v1_manifest.json").read_text(encoding="utf-8"))
assert m["schema"] == "vuro.web_abi.v1" and m["version"] == 1 and len(m["abi_sha256"]) == 64
assert m["counts"]["domains"] == 9 and len(m["opcodes"]) == m["counts"]["opcodes"]
assert len({o["opcode"] for o in m["opcodes"]}) == len(m["opcodes"])
for iface in ("Crypto", "SubtleCrypto", "CryptoKey", "GPU", "GPUDevice", "WebTransport", "Clipboard", "StorageManager", "FileSystemDirectoryHandle"):
    hits = [o for o in m["opcodes"] if o["iface"] == iface]
    assert hits and all(o["secure_context"] for o in hits), f"SecureContext gap on {iface}"
print(f"[OK] Manifest verified: abi_sha256={m['abi_sha256']} domains=9 opcodes={len(m['opcodes'])} secure_ops={m['counts']['secure_context_opcodes']}")
PY

clang -std=c11 -Wall -Wextra -Wpedantic -Werror -x c -fsyntax-only "$TMP_DIR/run1/vuro_web_abi_v1.h"
cat <<'C' > "$TMP_DIR/c11_probe.c"
#include <assert.h>
#define VURO_WEB_ABI_V1_IMPLEMENTATION
#include "vuro_web_abi_v1.h"
int main(void) {
  const vuro_web_dispatch_desc_t *desc = NULL;
  vuro_web_call_frame_t dom_ok = { VURO_WEB_OP_DOCUMENT_CREATE_ELEMENT, 0u, 1u, 1u, VURO_WEB_EFFECT_DOM, NULL, NULL };
  vuro_web_call_frame_t crypto_call = { VURO_WEB_OP_SUBTLE_CRYPTO_DIGEST, 0u, 2u, 2u, VURO_WEB_EFFECT_CRYPTO, NULL, NULL };
  vuro_web_call_frame_t no_eff = { VURO_WEB_OP_GPU_REQUEST_ADAPTER, 0u, 3u, 0u, 0u, NULL, NULL };
  vuro_web_call_frame_t wt_ctor = { VURO_WEB_OP_WEB_TRANSPORT_NEW, 0u, 0u, 1u, VURO_WEB_EFFECT_NET, NULL, NULL };
  vuro_web_call_frame_t bad_op = { 0xdeadbeefu, 0u, 1u, 0u, 0xffffffffu, NULL, NULL };
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &dom_ok, false, &desc) == VURO_WEB_OK && desc != NULL);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &crypto_call, false, NULL) == VURO_WEB_ERR_SECURE_CONTEXT);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &crypto_call, true, NULL) == VURO_WEB_OK);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &no_eff, true, NULL) == VURO_WEB_ERR_MISSING_EFFECT);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &wt_ctor, false, NULL) == VURO_WEB_ERR_SECURE_CONTEXT);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &wt_ctor, true, NULL) == VURO_WEB_OK);
  assert(vuro_web_abi_v1_validate_frame(VURO_WEB_ABI_V1_DISPATCH_TABLE, VURO_WEB_ABI_V1_OPCODE_COUNT, &bad_op, true, NULL) == VURO_WEB_ERR_UNKNOWN_OPCODE);
  return 0;
}
C
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -I"$TMP_DIR/run1" "$TMP_DIR/c11_probe.c" -o "$TMP_DIR/c11_probe"
"$TMP_DIR/c11_probe"
echo "[OK] Strict ISO C11 -Werror syntax-only + live dispatch probe passed"

SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] --selftest: $SELFTEST_JSON"
printf 'typedef B A;\ntypedef A B;\n' > "$TMP_DIR/cycle.webidl"
set +e
BAD_JSON="$("$BIN" --check "$TMP_DIR/cycle.webidl")"
BAD_RC=$?
set -e
[[ "$BAD_RC" -ne 0 ]] || { echo "FAIL: cycle.webidl unexpectedly passed --check" >&2; exit 1; }
"$PY3" - "$SELFTEST_JSON" "$BAD_JSON" <<'PY'
import json, sys
st, bad = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert st["status"] == "ok" and st["domains"] == 9 and st["dispatch_checks"] >= 15 and st["adversarial_rejects"] >= 5
assert bad["status"] == "error" and any(d["code"] == "E2330" for d in bad["diagnostics"])
print("[OK] CLI --selftest and --check rejection verified")
PY

echo "=== [PLT-023] PASS ==="
