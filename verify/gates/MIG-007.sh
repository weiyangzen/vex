#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable-aarch64-apple-darwin}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CRATE_DIR="$ROOT/targets/migrate/hybrid_partitioner"
GATE_PATH="$ROOT/verify/gates/MIG-007.sh"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 with tomllib required" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "FAIL: node required for ESM syntax check" >&2; exit 1; }
command -v clang >/dev/null 2>&1 || { echo "FAIL: clang required for C11 header check" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [MIG-007] 3-Tier Hybrid JS/TS Partitioner & NPM Evaporator Gate ==="

"$PY3" - "$CRATE_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

crate_dir, gate_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
required = [
    crate_dir / "Cargo.toml", crate_dir / "src/lib.rs", crate_dir / "src/webabi_index.rs",
    crate_dir / "src/partition.rs", crate_dir / "src/glue_emit.rs", crate_dir / "src/absorb.rs",
    crate_dir / "src/main.rs", crate_dir / "tests/partitioner_adversarial.rs", gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing/empty required file: {req}"

manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest["package"]
assert pkg["edition"] == "2021" and pkg["license"] == "Apache-2.0", "bad Cargo.toml metadata"
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and "path" in spec and "version" not in spec and "git" not in spec, f"external dep forbidden: {name}"
        p = spec["path"]
        assert p.startswith("../../../platform/") or p == "../ts_frontend_v2", f"DAG violation dep path: {name}={p}"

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
    if p.suffix in (".rs", ".sh", ".toml"):
        assert "SPDX-License-Identifier: Apache-2.0" in "\n".join(txt.splitlines()[:3]), f"missing SPDX in {p}"
    if p.suffix == ".rs" and "src" in p.parts:
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)", txt), f"unsafe block in {p}"
    n = len(txt.splitlines())
    total += n
    print(f"  {p.name:36s} {n:5d} LOC")

for entry in ("src/lib.rs", "src/main.rs"):
    assert "#![forbid(unsafe_code)]" in (crate_dir / entry).read_text(encoding="utf-8")

print(f"[INFO] MIG-007 total LOC = {total} (strict gate < 4320; blueprint cap < 4800)")
assert total < 4320, f"LOC watch threshold exceeded: {total} >= 4320"
print("[OK] Inventory, SPDX, zero-unsafe, DAG, zero-crates.io, firewall & LOC checks passed")
PY

TEST_LOG="$TMP_DIR/cargo_test.log"
CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release | tee "$TEST_LOG"
"$PY3" - "$TEST_LOG" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
passed = sum(int(m) for m in re.findall(r"(\d+) passed;\s*0 failed", txt))
assert passed >= 20, f"expected >= 20 passing tests, saw {passed}"
print(f"[OK] Cargo release tests passed: {passed} passed, 0 failed")
PY

BIN="$CRATE_DIR/target/release/vuro-adapt"

# 1. Live CLI --adapt verification + Node ESM check + 192B VURORING smoke + Clang C11 check
mkdir -p "$TMP_DIR/app/src"
cat <<'TS' > "$TMP_DIR/app/src/env.d.ts"
declare interface Point { x: number; y: number; }
TS
cat <<'TS' > "$TMP_DIR/app/src/app.ts"
export function distSq(a: Point, b: Point): number {
  const dx = a.x - b.x;
  const dy = a.y - b.y;
  return dx * dx + dy * dy;
}
export async function fetchAndHash(url: string, buf: Uint8Array): Promise<ArrayBuffer> {
  await fetch(url);
  const c = document.createElement("canvas");
  c.getContext("2d").fillRect(0, 0, 8, 8);
  return crypto.subtle.digest("SHA-256", buf);
}
export function evalExpr(expr: string): number { return eval(expr); }
export function proxyWrap(t: object, h: object): object { return new Proxy(t, h); }
export function callEval(expr: string): number { return evalExpr(expr); }
TS
cat <<'JS' > "$TMP_DIR/app/src/legacy.js"
function legacyWith(scope) { with (scope) { return value; } }
JS

"$BIN" --adapt "$TMP_DIR/app" --out "$TMP_DIR/out_adapt" --name "gate-demo" > "$TMP_DIR/adapt_stdout.json"
"$BIN" --adapt "$TMP_DIR/app" --out "$TMP_DIR/out_bridge" --name "gate-demo" --bridge-tier-c > "$TMP_DIR/bridge_stdout.json"
for d in "$TMP_DIR/out_adapt" "$TMP_DIR/out_bridge"; do
  for f in tier_a.vuro tier_b.vuro tier_c_fallback.mjs bridge_glue.mjs napi_stub.h adapted.vrb adapt_report.json; do
    [[ -s "$d/$f" ]] || { echo "FAIL: missing $d/$f" >&2; exit 1; }
  done
  node --check "$d/tier_c_fallback.mjs"
  node --check "$d/bridge_glue.mjs"
  clang -std=c11 -Wall -Wextra -Werror -x c -fsyntax-only "$d/napi_stub.h"
done

node --input-type=module - "$TMP_DIR/out_adapt/bridge_glue.mjs" <<'MJS'
const mod = await import("file://" + process.argv[2]);
const buf = new ArrayBuffer(4096);
const ring = mod.createVuroRingBridge(buf, 8, 256);
if (!ring.verifyHeader() || ring.headerBytes !== 192) throw new Error("bad VURORING header");
const payload = new Uint8Array([1, 2, 3, 4, 5, 42]);
ring.enqueue(7, payload);
const got = ring.dequeue();
if (!got || got.msgType !== 7 || got.view.length !== 6 || got.view[5] !== 42) throw new Error("ring roundtrip failed");
if (mod.invokeTierC("evalExpr", ["2 + 40"]) !== 42) throw new Error("Tier C invoke failed");
let rejected = false;
try { mod.assertTypedArg(() => {}, 0); } catch { rejected = true; }
if (!rejected) throw new Error("expected function arg rejection");
console.log("[OK] Node v22 live ESM import + 192B VURORING roundtrip + Tier C invoke passed");
MJS

# 2. Live CLI --absorb verification (clean elimination + hostile postinstall block)
mkdir -p "$TMP_DIR/npm_clean/src" "$TMP_DIR/npm_clean/node_modules/@scope/math" "$TMP_DIR/npm_clean/node_modules/zod" "$TMP_DIR/npm_clean/node_modules/dayjs"
echo '{"name":"clean-proj","version":"1.0.0","dependencies":{"@scope/math":"1.0.0","zod":"3.23.0","dayjs":"1.11.0"}}' > "$TMP_DIR/npm_clean/package.json"
echo 'export function twice(n: number): number { return n * 2; }' > "$TMP_DIR/npm_clean/src/index.ts"
echo '{"name":"@scope/math","version":"1.0.0"}' > "$TMP_DIR/npm_clean/node_modules/@scope/math/package.json"
echo 'export function triple(n) { return n * 3; }' > "$TMP_DIR/npm_clean/node_modules/@scope/math/index.js"
echo '{"name":"zod","version":"3.23.0"}' > "$TMP_DIR/npm_clean/node_modules/zod/package.json"
echo '{"name":"dayjs","version":"1.11.0"}' > "$TMP_DIR/npm_clean/node_modules/dayjs/package.json"
"$BIN" --absorb "$TMP_DIR/npm_clean" --out "$TMP_DIR/out_absorb_clean" > "$TMP_DIR/absorb_clean.json"
node --check "$TMP_DIR/out_absorb_clean/bridge_glue.mjs"
clang -std=c11 -Wall -Wextra -Werror -x c -fsyntax-only "$TMP_DIR/out_absorb_clean/napi_stub.h"

mkdir -p "$TMP_DIR/npm_bad/node_modules/bad-hook"
echo '{"name":"bad-proj","version":"1.0.0","dependencies":{"bad-hook":"1.0.0"}}' > "$TMP_DIR/npm_bad/package.json"
echo 'export function ok(n) { return n; }' > "$TMP_DIR/npm_bad/index.js"
echo '{"name":"bad-hook","version":"1.0.0","scripts":{"postinstall":"echo blocked"}}' > "$TMP_DIR/npm_bad/node_modules/bad-hook/package.json"
"$BIN" --absorb "$TMP_DIR/npm_bad" --out "$TMP_DIR/out_absorb_bad" > "$TMP_DIR/absorb_bad.json"

"$PY3" - "$TMP_DIR/adapt_stdout.json" "$TMP_DIR/bridge_stdout.json" "$TMP_DIR/absorb_clean.json" "$TMP_DIR/absorb_bad.json" <<'PY'
import json, pathlib, sys
ad, br, ac, ab = [json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:5]]
assert ad["webabi_domain_count"] == 9 and ad["webabi_opcode_catalog_size"] == 543
assert ad["tier_a_count"] >= 1 and ad["tier_b_count"] >= 1 and ad["tier_c_count"] >= 4
assert ad["secure_context_required"] is True and ad["vrb2_sri_sha384"].startswith("sha384-")
assert any(s["name"] == "callEval" and s["tier"] == "tier_b" and "ffi_bridge" in s["effects"] for s in br["symbols"])
assert ac["node_modules_eliminated"] is True and "@scope/math" in ac["evaporated_packages"] and len(ac["stdlib_replaced_packages"]) == 2
assert ab["node_modules_eliminated"] is False and "bad-hook" in ab["postinstall_blocked_packages"]
print("[OK] --adapt (promote + bridge) and --absorb (clean + postinstall firewall) JSON verified")
PY

# 3. Live CLI --selftest
SELFTEST_JSON="$("$BIN" --selftest)"
echo "[INFO] selftest: $SELFTEST_JSON"
"$PY3" -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["status"]=="ok" and d["webabi_opcodes"]==543 and d["adapt_vrb2_verified"] and d["absorb_vrb2_verified"] and d["absorb_clean_eliminated"] and d["absorb_postinstall_blocked"]==1' "$SELFTEST_JSON"
echo "[OK] PASS: MIG-007 gate verified cleanly"
