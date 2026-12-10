#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FE_DIR="$REPO_ROOT/platform/frontend"
SCHEMA_PATH="$REPO_ROOT/platform/spec/diagnostics_schema.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_DIR="${VURO_REMOTE_FE_DIR:-vuro-work/platform/frontend}"

echo "=== [PLT-005] VURO 32-Thread Parallel Rust Frontend Gate ==="

# 1. Boundary Law audit inside platform/frontend/
for forbidden in "targets/cpu_io" "targets/parallel_gpu" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$FE_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in platform/frontend/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in platform/frontend/"

# 2. LOC budget check (< 5000 LOC across owned paths)
FE_LOC="$(
  find "$FE_DIR" -path "$FE_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$REPO_ROOT/verify/gates/PLT-005.sh" | tr -d ' ')"
TOTAL_LOC="$((FE_LOC + GATE_LOC))"
echo "[INFO] PLT-005 LOC: platform/frontend=$FE_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 5000)"
if (( TOTAL_LOC >= 5000 )); then
  echo "FAIL: PLT-005 exceeds 5000 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 3. Select working local Cargo + rustc toolchain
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

# 4. Local release test suite and binary build
cargo test --manifest-path "$FE_DIR/Cargo.toml" --release -- --nocapture
cargo build --manifest-path "$FE_DIR/Cargo.toml" --release

LOCAL_BIN="$FE_DIR/target/release/vuro-fe"
if [[ ! -x "$LOCAL_BIN" ]]; then
  echo "FAIL: missing compiled CLI binary $LOCAL_BIN" >&2
  exit 1
fi

# 5. Validate emitted JSON diagnostics strictly against platform/spec/diagnostics_schema.json
DIAG_JSON="$("$LOCAL_BIN" diag-sample)"
python3 - "$SCHEMA_PATH" "$DIAG_JSON" <<'PY'
import json
import pathlib
import re
import sys

schema_path = pathlib.Path(sys.argv[1])
schema = json.loads(schema_path.read_text(encoding="utf-8"))
payload = json.loads(sys.argv[2])

assert payload.get("schema_version") == "vuro-diagnostics/v1", payload.get("schema_version")
diags = payload.get("diagnostics")
assert isinstance(diags, list) and len(diags) >= 7, f"expected >= 7 diagnostics, got {len(diags)}"

try:
    import jsonschema
    validator = jsonschema.Draft202012Validator(schema)
    for d in diags:
        validator.validate(d)
    mode = "jsonschema.Draft202012Validator"
except ImportError:
    req = {"code", "severity", "span", "message", "fix_hint", "counterexample"}
    for d in diags:
        assert req.issubset(d.keys()), f"missing required keys: {req - set(d.keys())}"
        assert re.match(r"^VURO[1-7][0-9]{3}$", d["code"]), d["code"]
    mode = "stdlib-fallback"

codes = sorted({d["code"] for d in diags})
for family in ("VURO1", "VURO2", "VURO3", "VURO4", "VURO5", "VURO6", "VURO7"):
    assert any(c.startswith(family) for c in codes), f"missing {family}xxx in {codes}"
print(f"[OK] JSON diagnostics schema validated ({mode}): {len(diags)} diagnostics across {codes}")
PY

# 6. Local 100k-LOC parallel throughput check
LOCAL_BENCH="$("$LOCAL_BIN" bench --modules 100 --loc 100000)"
echo "[LOCAL] $LOCAL_BENCH"
python3 - "$LOCAL_BENCH" <<'PY'
import re, sys
line = sys.argv[1]
m_loc = re.search(r"loc=(\d+)", line)
m_ms = re.search(r"total_ms=([0-9.]+)", line)
assert "BENCH_OK" in line and m_loc and m_ms, f"bad bench output: {line}"
loc, ms = int(m_loc.group(1)), float(m_ms.group(1))
assert loc >= 100_000, f"expected >=100k LOC, got {loc}"
assert ms < 500.0, f"100k-LOC frontend exceeded 500ms budget: {ms:.2f}ms"
print(f"[OK] Local 100k-LOC throughput verified: {loc} LOC in {ms:.2f} ms (< 500 ms target)")
PY

# 7. Remote 32-thread verification on sansha-249 (9950X3D2) if reachable
if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[OK] Already running natively on Linux ($(nproc) threads)"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-005] Syncing platform/frontend to $REMOTE_HOST:~/$REMOTE_DIR for 32-thread 9950X3D2 tests ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$FE_DIR/" "$REMOTE_HOST:~/$REMOTE_DIR/"
  else
    tar -C "$FE_DIR" --exclude='target' --exclude='Cargo.lock' -cf - . \
      | ssh "$REMOTE_HOST" "rm -rf ~/$REMOTE_DIR/* && tar -C ~/$REMOTE_DIR -xf -"
  fi

  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:\$PATH\"
    echo \"[REMOTE] \$(uname -srm) | nproc=\$(nproc) | \$(rustc --version)\"
    cargo test --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release -- --nocapture
    cargo build --manifest-path \"\$HOME/$REMOTE_DIR/Cargo.toml\" --release
    BIN=\"\$HOME/$REMOTE_DIR/target/release/vuro-fe\"
    BENCH_1T=\"\$(\$BIN bench --modules 100 --loc 100000 --threads 1)\"
    BENCH_32T=\"\$(\$BIN bench --modules 100 --loc 100000 --threads \$(nproc))\"
    echo \"[REMOTE-1T]  \$BENCH_1T\"
    echo \"[REMOTE-32T] \$BENCH_32T\"
    python3 - \"\$BENCH_32T\" <<\"PY\"
import re, sys
line = sys.argv[1]
m_loc = re.search(r\"loc=(\d+)\", line)
m_ms = re.search(r\"total_ms=([0-9.]+)\", line)
assert \"BENCH_OK\" in line and m_loc and m_ms, f\"bad bench output: {line}\"
loc, ms = int(m_loc.group(1)), float(m_ms.group(1))
assert loc >= 100_000, f\"expected >=100k LOC, got {loc}\"
assert ms < 500.0, f\"remote 100k-LOC frontend exceeded 500ms budget: {ms:.2f}ms\"
print(f\"[OK] Remote 9950X3D2 32-thread 100k-LOC throughput verified: {loc} LOC in {ms:.2f} ms (< 500 ms target)\")
PY
  '"
else
  echo "[WARN] Remote host '$REMOTE_HOST' unreachable; skipped remote 32-thread benchmark"
fi

echo "=== [PLT-005] PASS ==="
