#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/platform/vuro_v14_core"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-021.sh"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
export CARGO_TERM_COLOR=never

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
    PY3="$c"
    break
  fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 with tomllib required" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [PLT-021] Vuro v1.4 General-Purpose Zero-GC App Language Core Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 1. File inventory, SPDX purity, zero proprietary refs, zero leaf imports, zero external deps & LOC < 4800
"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    crate_dir / "Cargo.toml",
    crate_dir / "src/types.rs",
    crate_dir / "src/generics.rs",
    crate_dir / "src/adt_match.rs",
    crate_dir / "src/closures.rs",
    crate_dir / "src/async_lower.rs",
    crate_dir / "src/parser.rs",
    crate_dir / "src/lib.rs",
    crate_dir / "src/main.rs",
    crate_dir / "tests/integration_and_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

leaf_pat = re.compile(bytes.fromhex("746172676574732f").decode())
forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "7a6d61696c",
    "636f6d70617470616e65", "6d61696c6465636b", "69666362726f6b6572",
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
    total_loc += len(txt.splitlines())
    if fp.suffix == ".rs":
        assert "SPDX-License-Identifier: Apache-2.0" in txt.splitlines()[0], f"missing Apache-2.0 SPDX in {fp}"
    assert not leaf_pat.search(txt), f"DAG boundary violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"proprietary reference violation in {fp}: {m.group(0)}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["name"] == "vuro-v14-core", f"unexpected crate name: {pkg['name']}"
assert pkg["edition"] == "2021", f"unexpected edition: {pkg['edition']}"
assert pkg["license"] == "Apache-2.0", f"unexpected license: {pkg['license']}"
assert manifest["lib"]["crate-type"] == ["rlib"], f"unexpected crate-type: {manifest['lib']['crate-type']}"
assert any(b.get("name") == "vuro-v14-check" for b in manifest.get("bin", [])), "missing vuro-v14-check bin"

allowed_deps = {"../vuro_v12", "../async_net_tls"}
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep}={spec}"
        assert spec["path"] in allowed_deps, f"unexpected path dep: {spec['path']}"

assert total_loc < 4800, f"LOC budget exceeded: {total_loc} >= 4800"
print(f"[OK] Purity, DAG, SPDX, 0 external deps & LOC budget passed: {total_loc} LOC (< 4800)")
PY

# 2. Zero-warning release tests and CLI build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --bin vuro-v14-check

# 3. Live CLI --selftest and --check (positive + negative JSON fix hints)
BIN="$CRATE_DIR/target/release/vuro-v14-check"
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] --selftest: $SELFTEST_JSON"

cat <<'VURO' > "$TMP_DIR/ok.vuro"
module gate::ok;
enum Choice { Left(u8), Right(bool) }
fn check_choice(c: Choice) -> u8 effect(pure) {
    match c {
        Choice::Left(0..=255) => 1,
        Choice::Right(false) => 2,
        Choice::Right(true) => 3,
    }
    return 0;
}
VURO

cat <<'VURO' > "$TMP_DIR/bad.vuro"
module gate::bad;
enum Choice { Left(u8), Right(bool) }
fn check_choice(c: Choice) -> u8 effect(pure) {
    match c {
        Choice::Left(_) => 1,
    }
    return 0;
}
VURO

OK_JSON="$("$BIN" --check "$TMP_DIR/ok.vuro")"
set +e
BAD_JSON="$("$BIN" --check "$TMP_DIR/bad.vuro")"
BAD_RC=$?
set -e
[[ "$BAD_RC" -ne 0 ]] || { echo "FAIL: bad.vuro unexpectedly passed --check" >&2; exit 1; }

"$PY3" - "$SELFTEST_JSON" "$OK_JSON" "$BAD_JSON" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["status"] == "ok" and st["scalars_verified"] == 12
assert st["reactor_nop_ok"] is True and st["reactor_timer_ok"] is True
assert st["adversarial_rejects"] >= 5 and st["mono_instances"] >= 2
ok = json.loads(sys.argv[2])
assert ok["status"] == "ok" and ok["matches_checked"] == 1
bad = json.loads(sys.argv[3])
assert bad["status"] == "error" and bad["count"] >= 1
assert any(d["code"] == "E1425" and "Choice::Right(_)" in d["message"] and d["fix_hint"] for d in bad["diagnostics"])
print("[OK] CLI --selftest and --check JSON contracts verified")
PY

echo "=== [PLT-021] PASS ==="
