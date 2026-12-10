#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MIG_DIR="$REPO_ROOT/targets/migrate/ts_to_vuro"
FE_DIR="$REPO_ROOT/platform/frontend"
W4_MJS="$REPO_ROOT/benchmarks/v8/W4_ecs_soa.mjs"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [MIG-001] Offline TS/JS -> VURO Codemod & SoA/Pool Analyzer Gate ==="

# 1. Boundary Law audit inside targets/migrate/ts_to_vuro/
for forbidden in "targets/cpu_io" "targets/parallel_gpu"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$MIG_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/migrate/ts_to_vuro/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/migrate/ts_to_vuro/"

# 2. Zero external crate dependency check (only path dep on ../../../platform/frontend)
python3 - "$MIG_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"\[dependencies\]\s*(.*?)(?:\n\[|\Z)", text, re.S)
assert m, "missing [dependencies] section"
deps = [l.strip() for l in m.group(1).splitlines() if l.strip() and not l.strip().startswith("#")]
assert deps == ['vuro-frontend = { path = "../../../platform/frontend" }'], f"unexpected deps: {deps}"
print("[OK] Zero external dependencies verified (only path dep ../../../platform/frontend)")
PY

# 3. LOC budget check (< 3500 LOC across owned paths)
MIG_LOC="$(
  find "$MIG_DIR" -path "$MIG_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/MIG-001.sh" | tr -d ' ')"
TOTAL_LOC="$((MIG_LOC + GATE_LOC))"
echo "[INFO] MIG-001 LOC: targets/migrate/ts_to_vuro=$MIG_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 3500)"
if (( TOTAL_LOC >= 3500 )); then
  echo "FAIL: MIG-001 exceeds 3500 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release test suite and binary build
cargo test --manifest-path "$MIG_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$MIG_DIR/Cargo.toml" --release

LOCAL_BIN="$MIG_DIR/target/release/vuro-migrate"
if [[ ! -x "$LOCAL_BIN" ]]; then
  echo "FAIL: missing compiled CLI binary $LOCAL_BIN" >&2
  exit 1
fi

# 6. End-to-end CLI --verify + MigrationReport JSON validation on real W4_ecs_soa.mjs
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
"$LOCAL_BIN" "$W4_MJS" -o "$TMP_DIR/W4_ecs_soa.vuro" --report "$TMP_DIR/W4_ecs_soa.report.json" --verify
python3 - "$TMP_DIR/W4_ecs_soa.vuro" "$TMP_DIR/W4_ecs_soa.report.json" <<'PY'
import json, pathlib, sys
vx_lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
rep = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
assert rep["schema_version"] == "vuro-migrate-report/v1", rep["schema_version"]
assert rep["verified"] is True and rep["frontend_error_count"] == 0, rep
assert len(rep["soa_promotions"]) >= 1, rep["soa_promotions"]
assert any(".update" in p for s in rep["soa_promotions"] for p in s["fused_pipelines"]), rep["soa_promotions"]
assert rep["unsupported_dynamic_constructs"] == [], rep["unsupported_dynamic_constructs"]
for row in rep["traceability_rows"]:
    line = vx_lines[row["vuro_line"] - 1].lstrip()
    assert line.startswith(f'{row["vuro_kind"]} {row["vuro_symbol"]}'), (row, line)
print(f'[OK] Local CLI W4_ecs_soa.mjs verified: {len(rep["soa_promotions"])} SoA promotion(s), {len(rep["traceability_rows"])} traceability rows, 0 frontend errors')
PY

# 7. Remote verification on sansha-249 if reachable
if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[OK] Already running natively on Linux ($(nproc) threads)"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [MIG-001] Syncing crate & frontend deps to $REMOTE_HOST:~/$REMOTE_ROOT for remote release tests ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/frontend ~/$REMOTE_ROOT/targets/migrate/ts_to_vuro ~/$REMOTE_ROOT/benchmarks/v8"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' "$FE_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/frontend/"
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' "$MIG_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/ts_to_vuro/"
    rsync -az "$W4_MJS" "$REMOTE_HOST:~/$REMOTE_ROOT/benchmarks/v8/W4_ecs_soa.mjs"
  else
    tar -C "$FE_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_ROOT/platform/frontend/* && tar -C ~/$REMOTE_ROOT/platform/frontend -xf -"
    tar -C "$MIG_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_ROOT/targets/migrate/ts_to_vuro/* && tar -C ~/$REMOTE_ROOT/targets/migrate/ts_to_vuro -xf -"
    scp -q "$W4_MJS" "$REMOTE_HOST:~/$REMOTE_ROOT/benchmarks/v8/W4_ecs_soa.mjs"
  fi

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:\$PATH\"
    echo \"[REMOTE] \$(uname -srm) | nproc=\$(nproc) | \$(rustc --version)\"
    cargo test --manifest-path \"\$HOME/$REMOTE_ROOT/targets/migrate/ts_to_vuro/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$HOME/$REMOTE_ROOT/targets/migrate/ts_to_vuro/Cargo.toml\" --release
    BIN=\"\$HOME/$REMOTE_ROOT/targets/migrate/ts_to_vuro/target/release/vuro-migrate\"
    R_TMP=\"\$(mktemp -d)\"
    trap \"rm -rf \$R_TMP\" EXIT
    \"\$BIN\" \"\$HOME/$REMOTE_ROOT/benchmarks/v8/W4_ecs_soa.mjs\" -o \"\$R_TMP/w4.vuro\" --report \"\$R_TMP/w4.json\" --verify
  '"
else
  echo "[WARN] Remote host '$REMOTE_HOST' unreachable; skipped remote release test"
fi

echo "=== [MIG-001] PASS ==="
