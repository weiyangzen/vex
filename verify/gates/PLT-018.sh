#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IDLS_DIR="$REPO_ROOT/platform/open_idls"
V12_DIR="$REPO_ROOT/platform/vuro_v12"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-018.sh"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

echo "=== [PLT-018] Open Protocol WIT IDLs & Multi-Target Bindings Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 1. Required files, Boundary Law, Zero Proprietary Words, Zero External Deps & LOC < 2500
python3 - "$IDLS_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

idls_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    idls_dir / "Cargo.toml",
    idls_dir / "specs/SemanticMembrane.wit",
    idls_dir / "specs/HitlSignedReceipt.wit",
    idls_dir / "specs/AgentCapabilityManifest.wit",
    idls_dir / "include/vuro_open_idls.h",
    idls_dir / "src/lib.rs",
    idls_dir / "src/main.rs",
    idls_dir / "tests/c11_abi_test.c",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

# Verify canonical WIT packages, Apache-2.0/CC0 SPDX headers, and required declarations
wit_checks = {
    "SemanticMembrane.wit": [
        "package vuro:semantic-membrane@0.1.0;", "taint-label", "rect-f32",
        "semantic-node", "semantic-diff", "action-intent", "action-result",
        "snapshot-diff", "dispatch-action",
    ],
    "HitlSignedReceipt.wit": [
        "package vuro:hitl-signed-receipt@0.1.0;", "authenticator-kind", "risk-tier",
        "hitl-proposal", "hitl-signed-receipt", "verify-error", "verify-and-consume",
    ],
    "AgentCapabilityManifest.wit": [
        "package vuro:agent-capability-manifest@0.1.0;", "llm-role", "resource-scope",
        "egress-rule", "resource-quota", "capability-manifest", "validate-manifest",
    ],
}
for fname, tokens in wit_checks.items():
    txt = (idls_dir / "specs" / fname).read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: Apache-2.0 OR CC0-1.0" in txt, f"{fname} missing Apache-2.0/CC0 SPDX"
    for tok in tokens:
        assert tok in txt, f"{fname} missing required declaration '{tok}'"

# Boundary Law & Zero Proprietary Words across ALL owned files (hex-encoded so gate itself stays 100% pure)
leaf_dir_pat = re.compile(bytes.fromhex("746172676574732f").decode())
prop_words = [bytes.fromhex(h).decode() for h in ("766d6174", "7a656e6d61696c", "7a6d61696c")]
prop_pat = re.compile("|".join(prop_words), re.IGNORECASE)

owned_files = [
    p for p in sorted(idls_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

total_loc = 0
for fp in owned_files:
    content = fp.read_text(encoding="utf-8")
    total_loc += len(content.splitlines())
    assert not leaf_dir_pat.search(content), f"Boundary Law violation in {fp}"
    m = prop_pat.search(content)
    assert not m, f"Proprietary reference violation in {fp}: {m.group(0)}"

# Zero external crates.io dependencies in Cargo.toml
manifest = tomllib.loads((idls_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest.get("package", {})
assert pkg.get("name") == "vuro-open-idls", f"unexpected crate name: {pkg.get('name')}"
assert "Apache-2.0" in pkg.get("license", ""), f"unexpected license: {pkg.get('license')}"
assert manifest.get("dependencies", {}) == {}, "runtime [dependencies] must be empty"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep_name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"non-local dep in [{sec}]: {dep_name}={spec}"
        assert spec["path"].startswith("../") and ".." not in spec["path"][3:], f"illegal dep path: {spec['path']}"

assert total_loc < 2500, f"LOC budget exceeded: {total_loc} >= 2500"
print(f"[OK] Boundary Law, Apache-2.0/CC0 SPDX, 0 external deps & LOC budget passed: {total_loc} LOC (< 2500)")
PY

# 2. Zero-warning release unit/adversarial tests & binary/staticlib build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$IDLS_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$IDLS_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$V12_DIR/Cargo.toml" --release

WIT_GEN="$IDLS_DIR/target/release/vuro-wit-gen"
VURO_V12="$V12_DIR/target/release/vuro-v12"
STATIC_LIB="$IDLS_DIR/target/release/libvuro_open_idls.a"
test -x "$WIT_GEN" && test -x "$VURO_V12" && test -f "$STATIC_LIB"

# 3. Live vuro-wit-gen CLI check, self-test, determinism, vuro_v12 typecheck, rustc & strict C11 verification
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

"$WIT_GEN" check --specs-dir "$IDLS_DIR/specs"
"$WIT_GEN" self-test --specs-dir "$IDLS_DIR/specs"
"$WIT_GEN" emit --specs-dir "$IDLS_DIR/specs" --target all --out-dir "$TMP_DIR/run1"
"$WIT_GEN" emit --specs-dir "$IDLS_DIR/specs" --target all --out-dir "$TMP_DIR/run2"

diff -ru "$TMP_DIR/run1" "$TMP_DIR/run2"
cmp -s "$TMP_DIR/run1/vuro_open_idls.h" "$IDLS_DIR/include/vuro_open_idls.h"
echo "[OK] Deterministic multi-target codegen & zero C11 header drift verified"

"$VURO_V12" check \
  "$TMP_DIR/run1/semantic_membrane.vuro" \
  "$TMP_DIR/run1/hitl_signed_receipt.vuro" \
  "$TMP_DIR/run1/agent_capability_manifest.vuro"
echo "[OK] platform/vuro_v12 typechecker verified all 3 generated .vuro modules"

rustc --edition 2021 -D warnings --crate-type lib \
  "$TMP_DIR/run1/vuro_open_idls_gen.rs" \
  -o "$TMP_DIR/libvuro_open_idls_gen.rlib"
echo "[OK] Standalone generated Rust bindings compiled cleanly with -D warnings"

CC_BIN="${CC:-cc}"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$TMP_DIR/run1" \
  "$IDLS_DIR/tests/c11_abi_test.c" \
  "$STATIC_LIB" \
  -lpthread -ldl -lm \
  -o "$TMP_DIR/c11_abi_test"
C11_OUT="$("$TMP_DIR/c11_abi_test")"
echo "$C11_OUT"
[[ "$C11_OUT" == *"C11_ABI_TEST_OK"* ]]
echo "[OK] Strict ISO C11 ABI & adversarial verification passed ($CC_BIN)"

echo "=== [PLT-018] PASS ==="
