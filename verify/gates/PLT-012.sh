#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
C11_DIR="$REPO_ROOT/platform/c11_backend"
LSP_DIR="$REPO_ROOT/platform/lsp_lite"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-012.sh"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_V12_ROOT:-vuro-work}"

echo "=== [PLT-012] VuroHIR v1.2 C11 Fallback Backend, Unified vuro CLI & vuro-lsp-lite Gate ==="

# 1. Boundary Law audit (zero targets/ substrings in platform/c11_backend and platform/lsp_lite)
if grep -rnE --exclude-dir=target --exclude=Cargo.lock 'targets(/|/(cpu_io|parallel_gpu|migrate))' "$C11_DIR" "$LSP_DIR" >/dev/null 2>&1; then
  echo "FAIL: Boundary Law violation detected in platform/c11_backend or platform/lsp_lite" >&2
  exit 1
fi
echo "[OK] Boundary Law clean across platform/c11_backend/ and platform/lsp_lite/"

# 2. Zero external crates.io dependency audit
python3 - "$C11_DIR/Cargo.toml" "$LSP_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
for p in sys.argv[1:]:
    deps = pathlib.Path(p).read_text(encoding="utf-8").split("[dependencies]", 1)[1].split("[", 1)[0]
    for line in (r.strip() for r in deps.splitlines()):
        if line and not line.startswith("#"):
            assert re.search(r'path\s*=\s*"\.\./(vuro_v12|frontend|hir|hardening)"', line), f"external dep in {p}: {line}"
print("[OK] Zero external crates.io dependencies verified in both Cargo.toml files")
PY

# 3. Exact LOC budget check (< 3500 total; c11_backend < 2400; lsp_lite < 850; gate < 180)
python3 - "$C11_DIR" "$LSP_DIR" "$GATE_PATH" <<'PY'
import pathlib, sys
cnt = lambda d: sum(len(p.read_text(encoding="utf-8").splitlines()) for p in pathlib.Path(d).rglob("*") if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock")
c11, lsp, gate = cnt(sys.argv[1]), cnt(sys.argv[2]), len(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines())
total = c11 + lsp + gate
print(f"[INFO] PLT-012 LOC: c11_backend={c11} (<2400), lsp_lite={lsp} (<850), gate={gate} (<180), total={total} (<3500)")
assert c11 < 2400 and lsp < 850 and gate < 180 and total < 3500, f"LOC budget exceeded: {c11}/{lsp}/{gate}/{total}"
PY

# 4. Select working local Rust toolchain (Darwin arm64 auto-detect)
export PATH="$HOME/.cargo/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version)"

RUSTFLAGS="-D warnings" cargo test --manifest-path "$C11_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$C11_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo test --manifest-path "$LSP_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$LSP_DIR/Cargo.toml" --release

VURO_BIN="$C11_DIR/target/release/vuro"
LSP_BIN="$LSP_DIR/target/release/vuro-lsp-lite"
HELLO_VX="$C11_DIR/examples/hello_physics.vuro"

# 5. Measure vuro run on hello_physics.vuro (--backend auto) — exit 0, deterministic, median < 300ms
"$VURO_BIN" detect-backend
"$VURO_BIN" check "$HELLO_VX" --json
python3 - "$VURO_BIN" "$HELLO_VX" <<'PY'
import statistics, subprocess, sys, time
vuro, vx = sys.argv[1], sys.argv[2]
times, outs = [], []
for i in range(3):
    t0 = time.perf_counter()
    p = subprocess.run([vuro, "run", vx, "--backend", "auto", "--verbose"], capture_output=True, text=True)
    ms = (time.perf_counter() - t0) * 1000.0
    assert p.returncode == 0, f"vuro run failed: {p.stderr}"
    times.append(ms); outs.append(p.stdout.strip())
    print(f"[INFO] local run {i+1}: {ms:.1f}ms stdout={outs[-1]} | {p.stderr.strip()}")
assert len(set(outs)) == 1 and float(outs[0]) > 100.0, f"non-deterministic output: {outs}"
med = statistics.median(times)
print(f"[OK] local vuro run deterministic={outs[0]} best={min(times):.1f}ms median={med:.1f}ms (<300ms)")
assert med < 300.0, f"median {med:.1f}ms >= 300ms"
PY

# 6. Strict zero-warning C11 compilation across hello_physics.vuro and all 3 v1.2 examples
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
for pair in \
  "$HELLO_VX:native" \
  "$REPO_ROOT/platform/vuro_v12/examples/edge_napi_bodies.vuro:napi" \
  "$REPO_ROOT/platform/vuro_v12/examples/gpu_stencil_shader.vuro:faas" \
  "$REPO_ROOT/platform/vuro_v12/examples/reactive_scene_v12.vuro:c11"; do
  vx="${pair%%:*}"; tgt="${pair##*:}"; base="$(basename "$vx" .vuro)"
  "$VURO_BIN" emit-c11 "$vx" --target "$tgt" -o "$TMP_DIR/${base}.c"
  cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -fno-math-errno -c "$TMP_DIR/${base}.c" -o "$TMP_DIR/${base}.o"
done
"$VURO_BIN" build "$HELLO_VX" -o "$TMP_DIR/hello_bin" --backend auto --target native --emit-witness "$TMP_DIR/witness"
test -x "$TMP_DIR/hello_bin" && test -f "$TMP_DIR/witness/deforestation.json"
echo "[OK] Strict cc -std=c11 -Wall -Wextra -Werror passed for hello_physics + all 3 v1.2 examples + witness build"

# 7. Live stdio JSON-RPC pipe test against vuro-lsp-lite binary + TextMate grammar JSON check
python3 -m json.tool "$LSP_DIR/vuro.tmLanguage.json" >/dev/null
python3 - "$LSP_BIN" <<'PY'
import json, subprocess, sys
frame = lambda o: (lambda b: f"Content-Length: {len(b)}\r\n\r\n".encode() + b)(json.dumps(o).encode())
def read_all(raw):
    i, out = 0, []
    while i < len(raw):
        h = raw.index(b"\r\n\r\n", i); cl = int(raw[i:h].decode().split("Content-Length:")[1].strip())
        out.append(json.loads(raw[h + 4:h + 4 + cl])); i = h + 4 + cl
    return out
payload = b"".join(frame(m) for m in [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
    {"jsonrpc": "2.0", "method": "initialized", "params": {}},
    {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": "file:///p.vuro", "languageId": "vuro", "version": 1, "text": "module p::t;\nfn ok_fn(x: f64) -> f64 effect(pure) { return x; }\n"}}},
    {"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": "file:///p.vuro", "version": 2}, "contentChanges": [{"text": "module p::t;\nfn bad(x: u8) -> u16 effect(pure) {\n    return x;\n}\n"}]}},
    {"jsonrpc": "2.0", "id": 2, "method": "textDocument/codeAction", "params": {"textDocument": {"uri": "file:///p.vuro"}, "range": {"start": {"line": 2, "character": 0}, "end": {"line": 2, "character": 15}}, "context": {"diagnostics": []}}},
    {"jsonrpc": "2.0", "id": 3, "method": "textDocument/hover", "params": {"textDocument": {"uri": "file:///p.vuro"}, "position": {"line": 1, "character": 10}}},
    {"jsonrpc": "2.0", "id": 4, "method": "textDocument/semanticTokens/full", "params": {"textDocument": {"uri": "file:///p.vuro"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "shutdown", "params": None},
    {"jsonrpc": "2.0", "method": "exit", "params": None},
])
proc = subprocess.run([sys.argv[1]], input=payload, capture_output=True)
assert proc.returncode == 0, f"vuro-lsp-lite exit {proc.returncode}: {proc.stderr.decode()}"
msgs = read_all(proc.stdout)
assert len(msgs) == 7 and msgs[2]["params"]["diagnostics"][0]["code"] == "VURO3101"
assert "to_u16" in msgs[3]["result"][0]["title"] and "u8" in msgs[4]["result"]["contents"]["value"]
assert len(msgs[5]["result"]["data"]) >= 5 and len(msgs[5]["result"]["data"]) % 5 == 0
print(f"[OK] Live vuro-lsp-lite stdio JSON-RPC round-trip passed ({len(msgs)} frames, VURO3101 + fix_hint + hover + semanticTokens)")
PY

# 8. Sync to sansha-249:~/vuro-work and verify Linux x86_64 tests, MLIR-20 auto-detect & <300ms c11 run
if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[OK] Already running natively on Linux ($(nproc) threads)"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-012] Syncing platform crates to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{frontend,hir,hardening,runtime_mem,vuro_v12,c11_backend,lsp_lite,mlir_backend/examples}"
  for sub in frontend hir hardening runtime_mem vuro_v12 c11_backend lsp_lite; do
    rsync -az --exclude 'target/' --exclude 'Cargo.lock' "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  rsync -az "$REPO_ROOT/platform/mlir_backend/examples/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/mlir_backend/examples/"
  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:\$PATH\"
    W=\"\$HOME/$REMOTE_ROOT/platform\"
    echo \"[REMOTE] \$(uname -srm) | nproc=\$(nproc) | \$(rustc --version)\"
    RUSTFLAGS=\"-D warnings\" cargo test --manifest-path \"\$W/c11_backend/Cargo.toml\" --release -- --nocapture
    RUSTFLAGS=\"-D warnings\" cargo build --manifest-path \"\$W/c11_backend/Cargo.toml\" --release
    RUSTFLAGS=\"-D warnings\" cargo test --manifest-path \"\$W/lsp_lite/Cargo.toml\" --release -- --nocapture
    VURO=\"\$W/c11_backend/target/release/vuro\"
    EX=\"\$W/c11_backend/examples/hello_physics.vuro\"
    DET=\"\$(\"\$VURO\" detect-backend)\"
    echo \"[REMOTE] \$DET\"
    echo \"\$DET\" | grep -q \"backend=mlir\"
    \"\$VURO\" run \"\$EX\" --backend auto --verbose
    python3 - \"\$VURO\" \"\$EX\" <<\"PY\"
import os, subprocess, sys, time
vuro, ex = sys.argv[1], sys.argv[2]
env = dict(os.environ, VURO_NO_CACHE=\"1\")
t0 = time.perf_counter()
p = subprocess.run([vuro, \"run\", ex, \"--backend\", \"c11\", \"--verbose\"], capture_output=True, text=True, env=env)
ms = (time.perf_counter() - t0) * 1000.0
assert p.returncode == 0, p.stderr
print(f\"[REMOTE OK] cold --backend c11: {ms:.1f}ms (<300ms) stdout={p.stdout.strip()} | {p.stderr.strip()}\")
assert ms < 300.0, f\"remote c11 cold run {ms:.1f}ms >= 300ms\"
PY
  '"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable" >&2
  exit 1
fi

echo "=== [PLT-012] PASS ==="
