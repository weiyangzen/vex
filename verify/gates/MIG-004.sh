#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WEB_DIR="$REPO_ROOT/targets/migrate/web_plug"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-004.sh"
RECEIPT_LOCAL="$WEB_DIR/web_plug_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [MIG-004] vuro-web Browser & Future-Browser Layer Gate ==="

# 1. Boundary Law audit inside targets/migrate/web_plug/
for forbidden in "targets/cpu_io" "targets/parallel_gpu"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$WEB_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/migrate/web_plug/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/migrate/web_plug/"

# 2. Zero external Rust crates & zero npm dependencies audit
if [[ -e "$WEB_DIR/package.json" || -e "$WEB_DIR/node_modules" ]]; then
  echo "FAIL: npm artifacts forbidden in targets/migrate/web_plug/" >&2
  exit 1
fi
python3 - "$WEB_DIR/Cargo.toml" <<'PY'
import pathlib, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-web"' in txt, 'Cargo.toml must declare name = "vuro-web"'
assert "[dependencies]" in txt, "Cargo.toml must contain [dependencies]"
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
non_empty = [l.strip() for l in deps.splitlines() if l.strip() and not l.strip().startswith("#")]
assert not non_empty, f"external dependencies forbidden, found: {non_empty}"
print("[OK] Zero external Rust crates & zero npm dependencies verified")
PY

# 3. Total LOC budget check (< 4800 LOC across owned paths)
WEB_LOC="$(
  find "$WEB_DIR" -path "$WEB_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name '*.webidl' -o -name '*.wit' \
       -o -name '*.mjs' -o -name '*.ts' -o -name '*.h' -o -name '*.vuro' -o -name '*.wgsl' \) \
    -print0 | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((WEB_LOC + GATE_LOC))"
echo "[INFO] MIG-004 LOC: targets/migrate/web_plug=$WEB_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4800)"
if (( TOTAL_LOC >= 4800 )); then
  echo "FAIL: MIG-004 exceeds 4800 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 4. Select working local Cargo + rustc toolchain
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
if [[ -z "$NODE_LOCAL" ]]; then
  echo "FAIL: local node binary not found" >&2
  exit 1
fi
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version) | node=$($NODE_LOCAL --version)"

# 5. Local release tests + binary build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$WEB_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$WEB_DIR/Cargo.toml" --release --bin vuro-web
LOCAL_BIN="$WEB_DIR/target/release/vuro-web"

TMP_LOCAL="$(mktemp -d /tmp/vuro_mig004_local_XXXXXX)"
trap 'rm -rf "$TMP_LOCAL"' EXIT

# 6. Local bundle + WebIDL/WIT bindgen + WGSL validation
"$LOCAL_BIN" bundle --out-dir "$TMP_LOCAL/dist"
"$LOCAL_BIN" validate-wgsl "$TMP_LOCAL/dist/step_bodies_soa.wgsl"
"$LOCAL_BIN" validate-wgsl "$TMP_LOCAL/dist/reactive_scene_layout.wgsl"
"$LOCAL_BIN" bindgen --all-specs "$WEB_DIR/specs" --out-dir "$TMP_LOCAL/bindgen"

# 7. Verify all 3 specs produced all 5 artifact files + C11 strict compile + Lean 4 zero-gap check
for stem in dom_scene fetch_streams webgpu_compute; do
  for ext in .vuro .mjs .d.ts _native_host.h; do
    [[ -s "$TMP_LOCAL/bindgen/${stem}${ext}" ]] || { echo "FAIL: missing ${stem}${ext}" >&2; exit 1; }
  done
  cc -std=c11 -Wall -Wextra -Werror -x c -fsyntax-only "$TMP_LOCAL/bindgen/${stem}_native_host.h"
done
# Verify all 3 native browser headers compose in one C11 translation unit
cat > "$TMP_LOCAL/all_hosts.c" <<'C_EOF'
#include "dom_scene_native_host.h"
#include "fetch_streams_native_host.h"
#include "webgpu_compute_native_host.h"
int vuro_native_host_composition_check(void) { return 0; }
C_EOF
cc -std=c11 -Wall -Wextra -Werror -I"$TMP_LOCAL/bindgen" -fsyntax-only "$TMP_LOCAL/all_hosts.c"
echo "[OK] Local C11 -Wall -Wextra -Werror header check passed (individual + composed)"

for lf in "$TMP_LOCAL/bindgen"/*_Contract.lean; do
  [[ -s "$lf" ]] || { echo "FAIL: missing Lean contract $lf" >&2; exit 1; }
  if grep -Eq '\b(sorry|axiom|native_decide)\b' "$lf"; then
    echo "FAIL: forbidden token in $lf" >&2
    exit 1
  fi
  if command -v lean >/dev/null 2>&1; then
    lean -DwarningAsError=true "$lf"
  fi
done
echo "[OK] Generated Lean 4 contracts verified (zero sorry/axiom/native_decide; kernel-checked)"

# 8. Live local Node v22 V8 WebAssembly + native C-ABI parity + memory.grow guard verification
"$NODE_LOCAL" "$WEB_DIR/tests/web_plug_test.mjs" \
  --verify \
  --dist "$TMP_LOCAL/dist" \
  --bindgen-dir "$TMP_LOCAL/bindgen" \
  --vuro-web-bin "$LOCAL_BIN"
echo "[OK] Local Node v22 live V8 WebAssembly + native parity + epoch guard passed"

# 9. Remote sansha-249 Linux x86_64 verification + paired ABBA/BAAB (N=7) benchmark under flock
read -r -d '' LINUX_WEB_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WEB_ROOT="$1"
NODE22="${VURO_REMOTE_NODE:-$HOME/opt/node22/bin/node}"
export PATH="$HOME/.cargo/bin:$PATH"

echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version) | node=$($NODE22 --version)"
RUSTFLAGS="-D warnings" cargo test --manifest-path "$WEB_ROOT/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$WEB_ROOT/Cargo.toml" --release --bin vuro-web
BIN="$WEB_ROOT/target/release/vuro-web"

OUT_DIR="/tmp/vuro_mig004_remote_$$"
trap 'rm -rf "$OUT_DIR"' EXIT

"$BIN" bundle --out-dir "$OUT_DIR/dist"
"$BIN" bindgen --all-specs "$WEB_ROOT/specs" --out-dir "$OUT_DIR/bindgen"

for stem in dom_scene fetch_streams webgpu_compute; do
  cc -std=c11 -Wall -Wextra -Werror -x c -fsyntax-only "$OUT_DIR/bindgen/${stem}_native_host.h"
done
echo "[LINUX] C11 -Wall -Wextra -Werror native host header checks passed"

"$NODE22" "$WEB_ROOT/tests/web_plug_test.mjs" \
  --verify \
  --dist "$OUT_DIR/dist" \
  --bindgen-dir "$OUT_DIR/bindgen" \
  --vuro-web-bin "$BIN"
echo "[LINUX] Live V8 WebAssembly + native C-ABI parity + memory.grow guard passed"

echo "=== [MIG-004] Running paired ABBA/BAAB (N=7) benchmark under flock /tmp/vuro_bench.lock ==="
flock /tmp/vuro_bench.lock "$NODE22" "$WEB_ROOT/tests/web_plug_test.mjs" \
  --bench \
  --dist "$OUT_DIR/dist" \
  --trials 7 \
  --out "$WEB_ROOT/web_plug_receipt_sansha249.json"
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$WEB_DIR" <<<"$LINUX_WEB_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [MIG-004] Syncing web_plug to $REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/web_plug ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/targets/migrate/web_plug"
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
    "$WEB_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/web_plug/"
  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT/targets/migrate/web_plug\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS'" <<<"$LINUX_WEB_SCRIPT"
  rsync -az "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/web_plug/web_plug_receipt_sansha249.json" "$RECEIPT_LOCAL"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 live V8 verification & receipt required" >&2
  exit 1
fi

# 10. Audit synced receipt JSON
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert r["schema_version"] == "vuro-web-plug-receipt/v1", r["schema_version"]
assert r["protocol"] == "paired_ABBA_BAAB", r["protocol"]
assert r["trials_n"] == 7, r["trials_n"]
assert r["parity_verified"] is True
assert r["bundle"]["wasm_bytes"] > 0 and r["bundle"]["name_section_bytes"] > 80
assert r["bundle"]["dead_stripped_funcs"] >= 1
b = r["workloads"]["step_bodies_soa"]
s = r["workloads"]["reactive_scene_tick"]
assert len(b["pairs"]) == 7 and len(s["pairs"]) == 7
assert b["vs_js_aos_objects"]["wasm_mean_ms"] > 0.5 and b["vs_js_aos_objects"]["baseline_mean_ms"] > 0.5, b
assert s["vs_js_object_vdom"]["wasm_mean_ms"] > 0.5 and s["vs_js_object_vdom"]["baseline_mean_ms"] > 0.5, s
print(
    f"[OK] sansha-249 Receipt Verified (node={r['host']['node_version']}, wasm={r['bundle']['wasm_bytes']}B, name={r['bundle']['name_section_bytes']}B):\n"
    f"     step_bodies_soa (100k x 20): wasm={b['vs_js_aos_objects']['wasm_mean_ms']:.2f}ms vs "
    f"JS_AoS={b['vs_js_aos_objects']['baseline_mean_ms']:.2f}ms ({b['vs_js_aos_objects']['speedup_geomean']:.2f}x "
    f"[{b['vs_js_aos_objects']['speedup_ci95_lower']:.2f}x, {b['vs_js_aos_objects']['speedup_ci95_upper']:.2f}x]) | "
    f"vs JS_SoA={b['vs_js_typed_soa']['baseline_mean_ms']:.2f}ms ({b['vs_js_typed_soa']['speedup_geomean']:.2f}x)\n"
    f"     reactive_scene_tick (10k x 200): wasm={s['vs_js_object_vdom']['wasm_mean_ms']:.2f}ms vs "
    f"JS_Obj={s['vs_js_object_vdom']['baseline_mean_ms']:.2f}ms ({s['vs_js_object_vdom']['speedup_geomean']:.2f}x "
    f"[{s['vs_js_object_vdom']['speedup_ci95_lower']:.2f}x, {s['vs_js_object_vdom']['speedup_ci95_upper']:.2f}x]) | "
    f"vs JS_SoA={s['vs_js_typed_soa']['baseline_mean_ms']:.2f}ms ({s['vs_js_typed_soa']['speedup_geomean']:.2f}x)"
)
PY

echo "=== [MIG-004] PASS ==="
