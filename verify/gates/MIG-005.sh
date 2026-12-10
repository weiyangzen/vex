#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WASM_DIR="$REPO_ROOT/targets/migrate/wasm_backend"
DEMO_DIR="$REPO_ROOT/targets/migrate/web_demo"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-005.sh"
C11_DIR="$REPO_ROOT/platform/c11_backend"
TV_BIN="$REPO_ROOT/formal/.lake/build/bin/vuro_hir_tv"
RECEIPT_LOCAL="$DEMO_DIR/mig005_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [MIG-005] Zero-LLVM VuroHIR v1.2 -> Wasm32 Compiler & 10,000-Node Web Demo Gate ==="

# 1. Boundary Law audit (zero forbidden cross-target substrings in owned dirs)
for forbidden in "targets/cpu_io" "targets/parallel_gpu"; do
  if grep -rnF --exclude-dir=target --exclude-dir=dist --exclude=Cargo.lock "$forbidden" "$WASM_DIR" "$DEMO_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/migrate/{wasm_backend,web_demo}: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean across targets/migrate/wasm_backend/ and targets/migrate/web_demo/"

# 2. Zero external crates.io / npm / LLVM / Emscripten dependencies audit
for bad in "$WASM_DIR/package.json" "$WASM_DIR/node_modules" "$DEMO_DIR/package.json" "$DEMO_DIR/node_modules"; do
  if [[ -e "$bad" ]]; then
    echo "FAIL: npm artifact forbidden: $bad" >&2
    exit 1
  fi
done
python3 - "$WASM_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-wasm32"' in txt, 'Cargo.toml must declare name = "vuro-wasm32"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {
    'vuro-v12 = { path = "../../../platform/vuro_v12" }',
    'vuro-c11 = { path = "../../../platform/c11_backend" }',
    'vuro-frontend = { path = "../../../platform/frontend" }',
}
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    assert re.search(r'path\s*=\s*"\.\./\.\./\.\./platform/(vuro_v12|c11_backend|frontend)"', line), f"forbidden dep: {line}"
print("[OK] Zero external crates.io / npm / LLVM deps verified")
PY

# 3. Total LOC budget check (< 4800 LOC across owned paths, excluding target/, Cargo.lock, dist/, generated outputs & receipts)
python3 - "$WASM_DIR" "$DEMO_DIR" "$GATE_PATH" <<'PY'
import pathlib, sys
def count_dir(d):
    total = 0
    for p in sorted(pathlib.Path(d).rglob("*")):
        if not p.is_file(): continue
        if "target" in p.parts or "dist" in p.parts: continue
        if p.name == "Cargo.lock" or p.suffix in (".wasm", ".json", ".wgsl"): continue
        if p.suffix in (".mjs", ".ts") and p.name != "verify_demo.mjs": continue
        total += len(p.read_text(encoding="utf-8").splitlines())
    return total
w_loc, d_loc = count_dir(sys.argv[1]), count_dir(sys.argv[2])
g_loc = len(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines())
tot = w_loc + d_loc + g_loc
print(f"[INFO] MIG-005 LOC: wasm_backend={w_loc}, web_demo={d_loc}, gate={g_loc}, total={tot} (budget < 4800)")
assert tot < 4800, f"MIG-005 exceeds 4800 LOC budget ({tot})"
PY

# 4. Local Rust toolchain auto-detect (Darwin arm64 quirk) + Node check
export PATH="$HOME/.cargo/bin:$HOME/.elan/bin:$PATH"
if ! rustc --version >/dev/null 2>&1 || ! cargo --version >/dev/null 2>&1; then
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1 && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin cargo --version >/dev/null 2>&1; then
    export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
  else
    echo "FAIL: no working rustc/cargo toolchain found locally" >&2
    exit 1
  fi
fi
NODE_LOCAL="${VURO_LOCAL_NODE:-$(command -v node || true)}"
[[ -n "$NODE_LOCAL" ]] || { echo "FAIL: local node not found" >&2; exit 1; }
[[ -x "$TV_BIN" ]] || { echo "FAIL: Lean 4 TV binary missing at $TV_BIN" >&2; exit 1; }
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version) | node=$($NODE_LOCAL --version)"

# 5. Local release tests & builds (zero warnings enforced)
RUSTFLAGS="-D warnings" cargo test --manifest-path "$WASM_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$WASM_DIR/Cargo.toml" --release --bin vuro-wasm
if [[ ! -x "$C11_DIR/target/release/vuro" ]]; then
  RUSTFLAGS="-D warnings" cargo build --manifest-path "$C11_DIR/Cargo.toml" --release --bin vuro
fi
VURO_WASM_LOCAL="$WASM_DIR/target/release/vuro-wasm"
VURO_C11_LOCAL="$C11_DIR/target/release/vuro"

# 6. Compile scene_grid.vuro -> Wasm32 (with 100% Lean 4 vuro_hir_tv TV_PASS!) + Native C11 binary
rm -rf "$DEMO_DIR/dist"
"$VURO_WASM_LOCAL" build "$DEMO_DIR/scene_grid.vuro" --out-dir "$DEMO_DIR/dist" --tv-bin "$TV_BIN"
"$VURO_WASM_LOCAL" inspect "$DEMO_DIR/dist/scene_grid.wasm"

TMP_LOCAL="$(mktemp -d /tmp/vuro_mig005_local_XXXXXX)"
trap 'rm -rf "$TMP_LOCAL"' EXIT
"$VURO_C11_LOCAL" build "$DEMO_DIR/scene_grid.vuro" -o "$TMP_LOCAL/scene_grid_native" --backend c11 --target native

# 7. Verify local V8 Wasm == C11 Native == JS Reference bit-exact CRC32 + memory.grow guard + index.html
LOCAL_VERIFY="$("$NODE_LOCAL" "$DEMO_DIR/verify_demo.mjs" --dist "$DEMO_DIR/dist" --native-bin "$TMP_LOCAL/scene_grid_native")"
echo "$LOCAL_VERIFY"
LOCAL_CRC="$(python3 -c 'import json,sys; o=json.loads(sys.argv[1]); assert o["bit_exact_crc32_parity"] and o["lean_tv_passed"] and o["memory_grow_epoch_guard_passed"]; print(o["wasm_crc32"])' "$LOCAL_VERIFY")"
WITNESS_HASHES_JSON="$(python3 - "$DEMO_DIR/dist/manifest.json" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert m["retired_hand_assembled_wasm"] is True
assert m["lean_tv"]["passed"] is True and m["lean_tv"]["passed_witnesses"] == m["lean_tv"]["total_witnesses"] == 3
print(json.dumps({v["pass_kind"]: v["witness_sha256"] for v in m["lean_tv"]["verdicts"]}))
PY
)"
python3 - "$DEMO_DIR/index.html" <<'PY'
import pathlib, sys
html = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert "./dist/scene_grid.mjs" in html, "index.html must load ./dist/scene_grid.mjs"
assert 'id="gridCanvas" width="100" height="100"' in html, "index.html missing 100x100 canvas"
assert "http://" not in html and "https://" not in html, "index.html must have zero external CDN links"
assert "vuro_set_signal_brush_x" in html and "vuro_set_signal_brush_y" in html, "index.html missing reactive brush signals"
assert "btnWasm" in html and "btnJs" in html and "growMemory" in html, "index.html missing Wasm/JS toggle & grow control"
print("[OK] index.html integrity check passed (zero CDN, 100x100 canvas, reactive signals, Wasm/JS toggle)")
PY
echo "[OK] Local macOS arm64 parity verified: CRC32=$LOCAL_CRC | Lean 4 TV 3/3 TV_PASS"

# 8. Sync to sansha-249, build both vuro-wasm and vuro (C11), verify Linux x86_64 parity & run flock ABBA/BAAB (N=7)
read -r -d '' REMOTE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
ROOT="$1"
WITNESS_JSON="$2"
NODE22="${VURO_REMOTE_NODE:-$HOME/opt/node22/bin/node}"
export PATH="$HOME/.cargo/bin:$PATH"

WASM_DIR="$ROOT/targets/migrate/wasm_backend"
DEMO_DIR="$ROOT/targets/migrate/web_demo"
C11_DIR="$ROOT/platform/c11_backend"

echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version) | node=$($NODE22 --version)"
RUSTFLAGS="-D warnings" cargo test --manifest-path "$WASM_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$WASM_DIR/Cargo.toml" --release --bin vuro-wasm
if [[ ! -x "$C11_DIR/target/release/vuro" ]]; then
  RUSTFLAGS="-D warnings" cargo build --manifest-path "$C11_DIR/Cargo.toml" --release --bin vuro
fi

TMP_OUT="/tmp/vuro_mig005_remote_$$"
trap 'rm -rf "$TMP_OUT"' EXIT
mkdir -p "$TMP_OUT/dist"

"$WASM_DIR/target/release/vuro-wasm" build "$DEMO_DIR/scene_grid.vuro" --out-dir "$TMP_OUT/dist"
VURO_CC="${VURO_CC:-clang}" "$C11_DIR/target/release/vuro" build "$DEMO_DIR/scene_grid.vuro" -o "$TMP_OUT/scene_grid_native" --backend c11 --target native

echo "=== [MIG-005] Running Linux x86_64 parity + paired ABBA/BAAB (N=7) under flock /tmp/vuro_bench.lock ==="
flock /tmp/vuro_bench.lock "$NODE22" "$DEMO_DIR/verify_demo.mjs" \
  --dist "$TMP_OUT/dist" \
  --native-bin "$TMP_OUT/scene_grid_native" \
  --bench \
  --trials 7 \
  --lean-tv-passed true \
  --expected-witnesses "$WITNESS_JSON" \
  --out "$DEMO_DIR/mig005_receipt_sansha249.json"
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$WITNESS_HASHES_JSON" <<<"$REMOTE_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [MIG-005] Syncing to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{frontend,hir,hardening,runtime_mem,vuro_v12,c11_backend} ~/$REMOTE_ROOT/targets/migrate/{wasm_backend,web_demo}"
  for sub in frontend hir hardening runtime_mem vuro_v12 c11_backend; do
    rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' "$WASM_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/wasm_backend/"
  rsync -az --delete --exclude 'dist/' --exclude 'mig005_receipt_sansha249.json' "$DEMO_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/web_demo/"
  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$WITNESS_HASHES_JSON'" <<<"$REMOTE_SCRIPT"
  rsync -az "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/web_demo/mig005_receipt_sansha249.json" "$RECEIPT_LOCAL"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 benchmark receipt required" >&2
  exit 1
fi

# 9. Strictly audit fetched sansha-249 receipt + cross-architecture macOS == Linux CRC32 parity
python3 - "$RECEIPT_LOCAL" "$LOCAL_CRC" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
local_crc = sys.argv[2]
assert r["schema_version"] == "vuro-mig005-receipt/v1", r["schema_version"]
assert r["retired_hand_assembled_wasm"] is True, r
assert r["lean_tv_passed"] is True, r
assert r["bit_exact_crc32_parity"] is True, r
assert r["wasm_crc32"] == r["c11_native_crc32"] == r["js_ref_crc32"] == local_crc, (
    f"cross-platform CRC32 mismatch: wasm={r['wasm_crc32']} c11={r['c11_native_crc32']} js={r['js_ref_crc32']} local={local_crc}"
)
assert r["memory_grow_epoch_guard_passed"] is True, r
assert r["nodes"] == 10000, r["nodes"]
assert r["protocol"] == "paired_ABBA_BAAB" and r["trials_n"] == 7 and len(r["pairs"]) == 7, r
assert r["speedup_geomean"] >= 3.0, f"speedup_geomean {r['speedup_geomean']} < 3.0"
assert r["speedup_ci95"][0] >= 3.0, f"speedup_ci95[0] {r['speedup_ci95'][0]} < 3.0"
print(
    f"[OK] sansha-249 Receipt Verified (host={r['host']['hostname']} {r['host']['arch']}, node={r['host']['node_version']}):\n"
    f"     wasm={r['bundle']['wasm_bytes']}B (name={r['bundle']['name_section_bytes']}B, dead_stripped={r['bundle']['dead_stripped_funcs']})\n"
    f"     bit-exact CRC32 (macOS arm64 == Linux x86_64 == C11 Native == JS Ref): {r['wasm_crc32']}\n"
    f"     10,000 nodes x {r['frames']} frames: Wasm={r['wasm_mean_ms']:.3f}ms vs JS={r['js_mean_ms']:.3f}ms -> "
    f"speedup={r['speedup_geomean']:.2f}x (95% CI [{r['speedup_ci95'][0]:.2f}x, {r['speedup_ci95'][1]:.2f}x])"
)
PY

echo "=== [MIG-005] PASS ==="
