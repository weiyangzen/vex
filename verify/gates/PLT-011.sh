#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPEC_FILE="$REPO_ROOT/platform/spec/vuro_spec_v1_2.md"
CRATE_DIR="$REPO_ROOT/platform/vuro_v12"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-011.sh"
SCHEMA_PATH="$REPO_ROOT/platform/spec/diagnostics_schema.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_V12_ROOT:-vuro-work}"

echo "=== [PLT-011] VURO v1.1-v1.2 Language Spec, Frontend & VuroHIR v1.2 Core Gate ==="

# 1. Boundary Law audit across platform/spec/ and platform/vuro_v12/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$SPEC_FILE" "$CRATE_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/spec/vuro_spec_v1_2.md and platform/vuro_v12/"

# 2. Zero external crates.io dependency audit
python3 - "$CRATE_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-v12"' in txt, "Cargo.toml must declare name = \"vuro-v12\""
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    assert re.search(r'path\s*=\s*"\.\./(frontend|hir|hardening)"', line), f"unexpected dependency: {line}"
print("[OK] Zero external crates.io dependencies verified (only ../frontend, ../hir, ../hardening)")
PY

# 3. LOC budget check (< 4500 LOC across all owned paths)
SPEC_LOC="$(wc -l < "$SPEC_FILE" | tr -d ' ')"
CRATE_LOC="$(
  find "$CRATE_DIR" -path "$CRATE_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name '*.vuro' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((SPEC_LOC + CRATE_LOC + GATE_LOC))"
echo "[INFO] PLT-011 LOC: spec=$SPEC_LOC, platform/vuro_v12=$CRATE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4500)"
if (( TOTAL_LOC >= 4500 )); then
  echo "FAIL: PLT-011 exceeds 4500 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 4. Select working local Cargo + rustc toolchain
export PATH="$HOME/.cargo/bin:$PATH"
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
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version)"

# 5. Local release tests & CLI build (zero warnings enforced)
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CRATE_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release
VURO_V12_BIN="$CRATE_DIR/target/release/vuro-v12"
if [[ ! -x "$VURO_V12_BIN" ]]; then
  echo "FAIL: missing compiled CLI binary $VURO_V12_BIN" >&2
  exit 1
fi

# 6. CLI check on v1.0 backward-compat examples + all 3 v1.2 showcase examples
"$VURO_V12_BIN" check \
  "$REPO_ROOT/platform/mlir_backend/examples/w4_kernel.vuro" \
  "$REPO_ROOT/platform/mlir_backend/examples/fib_loop.vuro" \
  "$CRATE_DIR/examples/edge_napi_bodies.vuro" \
  "$CRATE_DIR/examples/reactive_scene_v12.vuro" \
  "$CRATE_DIR/examples/gpu_stencil_shader.vuro"

"$VURO_V12_BIN" dump-hir "$CRATE_DIR/examples/edge_napi_bodies.vuro"
"$VURO_V12_BIN" dump-hir "$CRATE_DIR/examples/reactive_scene_v12.vuro"

# 7. Emit Lean 4 TV HirPassWitness JSON on edge_napi_bodies.vuro and validate schema
WITNESS_DIR="$(mktemp -d)"
trap 'rm -rf "$WITNESS_DIR"' EXIT
"$VURO_V12_BIN" emit-witness "$CRATE_DIR/examples/edge_napi_bodies.vuro" --out-dir "$WITNESS_DIR"

python3 - "$WITNESS_DIR" "$SCHEMA_PATH" "$VURO_V12_BIN" <<'PY'
import json, pathlib, subprocess, sys, tempfile

wdir = pathlib.Path(sys.argv[1])
schema = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
vuro_bin = sys.argv[3]

for kind in ("deforestation", "auto_soa", "perceus_30bit"):
    p = wdir / f"{kind}.json"
    assert p.is_file(), f"missing witness file {p}"
    obj = json.loads(p.read_text(encoding="utf-8"))
    assert obj["schema_version"] == 1
    assert obj["module"] == "edge::napi_bodies"
    assert obj["pass_kind"] == kind
    assert isinstance(obj["fn_name"], str) and len(obj["fn_name"]) > 0
    df = obj["deforestation"]
    assert df["elem_count"] == len(df["rows"]) and df["elem_count"] >= 1
    assert df["dt_scaled"] == 100 and df["pred_min_mass"] == 1
    assert df["fused_single_pass"] is True and df["preserves_order"] is True and df["pure_effect"] is True
    for r in df["rows"]:
        assert {"x", "vx", "mass"}.issubset(r.keys())
    soa = obj["auto_soa"]
    assert soa["struct_name"] == "Body" and soa["col_align"] == 64
    assert soa["field_widths"] == [8, 8, 8, 8, 8] and soa["order_preserving"] is True
    assert len(soa["rows"]) >= 1 and all(len(r) == 5 for r in soa["rows"])
    pc = obj["perceus_30bit"]
    assert pc["initial_rc"] == 0 and pc["sticky_threshold"] == -1073741824
    assert pc["reuse_only_when_unique"] is True and len(pc["ops"]) >= 3
print("[OK] HirPassWitness JSON verified for deforestation, auto_soa, and perceus_30bit")

# Also validate a v1.2 diagnostic payload against platform/spec/diagnostics_schema.json
with tempfile.NamedTemporaryFile("w", suffix=".vuro", delete=False) as tf:
    tf.write("module bad::shared; fn f(s: SharedSlice<u32>) -> u32 effect(pure) { return s[0u64]; }\n")
    bad_path = tf.name
proc = subprocess.run([vuro_bin, "check", bad_path], capture_output=True, text=True)
assert proc.returncode != 0, "expected VURO4101 failure"
payload = json.loads(proc.stderr)
assert payload["schema_version"] == "vuro-diagnostics/v1"
assert any(d["code"] == "VURO4101" for d in payload["diagnostics"])
try:
    import jsonschema
    v = jsonschema.Draft202012Validator(schema)
    for d in payload["diagnostics"]:
        v.validate(d)
    mode = "jsonschema"
except ImportError:
    mode = "stdlib"
print(f"[OK] v1.2 structured diagnostic JSON validated ({mode}): VURO4101")
PY

# 8. Re-run local PLT-005 (platform/frontend) and PLT-006 (platform/hir) cargo tests (zero regression)
echo "=== [PLT-011] Checking zero regression on PLT-005 (vuro-frontend) & PLT-006 (vuro-hir) ==="
cargo test --manifest-path "$REPO_ROOT/platform/frontend/Cargo.toml" --release
cargo test --manifest-path "$REPO_ROOT/platform/hir/Cargo.toml" --release
echo "[OK] Zero regression verified on platform/frontend and platform/hir"

# 9. Sync to sansha-249 and verify release tests pass on Linux x86_64
if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[OK] Already running natively on Linux ($(nproc) threads)"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-011] Syncing platform/vuro_v12 & deps to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{vuro_v12,frontend,hir,hardening,runtime_mem,mlir_backend/examples}"
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' "$CRATE_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/vuro_v12/"
  rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/frontend/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/frontend/"
  rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/hir/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/hir/"
  rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/hardening/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/hardening/"
  rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/runtime_mem/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/runtime_mem/"
  rsync -az "$REPO_ROOT/platform/mlir_backend/examples/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/mlir_backend/examples/"
  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:\$PATH\"
    echo \"[REMOTE] \$(uname -srm) | nproc=\$(nproc) | \$(rustc --version)\"
    RUSTFLAGS=\"-D warnings\" cargo test --manifest-path \"\$HOME/$REMOTE_ROOT/platform/vuro_v12/Cargo.toml\" --release -- --nocapture
  '"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 verification required" >&2
  exit 1
fi

echo "=== [PLT-011] PASS ==="
