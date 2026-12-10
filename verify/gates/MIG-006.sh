#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/targets/migrate/ts_frontend_v2"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-006.sh"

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

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [MIG-006] ES2024 + TypeScript 5.x + JSX/TSX Frontend Gate ==="

"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir, gate_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
required = [
    crate_dir / "Cargo.toml", crate_dir / "src/ast.rs", crate_dir / "src/lexer.rs",
    crate_dir / "src/parser.rs", crate_dir / "src/parser_types.rs", crate_dir / "src/narrow.rs",
    crate_dir / "src/dts.rs", crate_dir / "src/lib.rs", crate_dir / "src/main.rs",
    crate_dir / "tests/integration_and_adversarial.rs", gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing/empty required file: {req}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0", "bad Cargo.toml metadata"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and "path" in spec and "version" not in spec and "git" not in spec, f"external dep forbidden: {name}"
        assert spec["path"].startswith("../../../platform/"), f"DAG violation dep path: {name}={spec['path']}"

forbidden_hex = (
    "7675726f6d6174", "766d6174", "7a656e6d61696c", "636f6d70617470616e65",
    "6d61696c6465636b", "69666362726f6b6572", "7a656e6b69742d6c616273",
    "6c6963656e73657265662d7a656e6b6974", "6c6962636566", "67707569", "76656c6c6f",
    "746172676574732f6370755f696f", "746172676574732f706172616c6c656c5f677075",
)
forbidden = [bytes.fromhex(h).decode() for h in forbidden_hex]
total = 0
for p in sorted([*crate_dir.rglob("*"), gate_path]):
    if not p.is_file() or "target" in p.parts or p.name == "Cargo.lock":
        continue
    txt = p.read_text(encoding="utf-8")
    low = txt.lower()
    for tok in forbidden:
        assert tok not in low, f"forbidden token `{tok}` in {p}"
    if p.suffix in (".rs", ".sh"):
        assert "SPDX-License-Identifier: Apache-2.0" in "\n".join(txt.splitlines()[:3]), f"missing SPDX in {p}"
    if p.suffix == ".rs" and "src" in p.parts:
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)", txt), f"unsafe block in {p}"
    n = len(txt.splitlines())
    total += n
    print(f"  {p.name:36s} {n:5d} LOC")

for entry in ("src/lib.rs", "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in (crate_dir / entry).read_text(encoding="utf-8")

print(f"[INFO] MIG-006 total LOC = {total} (budget < 4800)")
assert total < 4800, f"LOC budget exceeded: {total} >= 4800"
print("[OK] Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, firewall & LOC checks passed")
PY

TEST_LOG="$TMP_DIR/cargo_test.log"
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release | tee "$TEST_LOG"
"$PY3" - "$TEST_LOG" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
passed = sum(int(m) for m in re.findall(r"(\d+) passed;\s*0 failed", txt))
assert passed >= 24, f"expected >= 24 passing tests, saw {passed}"
print(f"[OK] Cargo release tests passed: {passed} passed, 0 failed")
PY

BIN="$CRATE_DIR/target/release/vuro-ts-v2"
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] selftest: $SELFTEST_JSON"
"$PY3" - "$SELFTEST_JSON" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "ok"
assert d["constructs_parsed"] >= 20
assert d["narrowing_checks_passed"] >= 12
assert d["dts_symbols_resolved"] >= 6
assert d["dts_cycles_guarded"] >= 1
assert d["depth_limit_rejected"] is True
print("[OK] vuro-ts-v2 --selftest receipt verified")
PY

cat <<'TSX' > "$TMP_DIR/sample.d.ts"
declare interface Widget { id: number; label: string; }
TSX
cat <<'TSX' > "$TMP_DIR/sample.tsx"
export const id = <T,>(x: T): T => x;
export const App = (w: Widget) => <section data-id="1">{w.label}</section>;
TSX
CHECK_JSON="$("$BIN" --check "$TMP_DIR/sample.tsx" --dts-root "$TMP_DIR")"
echo "[INFO] --check: $CHECK_JSON"
"$PY3" -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["status"]=="ok" and d["dts_symbols"]>=1' "$CHECK_JSON"

"$PY3" -c 'print("("*500 + "1" + ")"*500)' > "$TMP_DIR/deep.ts"
set +e
"$BIN" --check "$TMP_DIR/deep.ts" >/dev/null 2>"$TMP_DIR/deep.err"
RC=$?
set -e
[[ "$RC" -eq 1 ]] || { echo "FAIL: expected exit 1 on 500-deep input, got $RC" >&2; exit 1; }
grep -q "E_DEPTH" "$TMP_DIR/deep.err" || { echo "FAIL: missing E_DEPTH in stderr" >&2; exit 1; }
echo "[OK] PASS: MIG-006 gate verified cleanly"
