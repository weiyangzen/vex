#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PACK_DIR="$REPO_ROOT/platform/dev_compat_pack"
ABI_V2_INC="$REPO_ROOT/platform/host_abi_v2/include"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-020.sh"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

echo "=== [PLT-020] Vibe-Coder & AI-Agent Zero-Friction Pack Gate ==="
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 1. Required files, Boundary Law, Zero Proprietary References, Zero External Deps & LOC < 4500
python3 - "$PACK_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys, tomllib

pack_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

required = [
    pack_dir / "Cargo.toml",
    pack_dir / "include/vuro_napi_v2_async.h",
    pack_dir / "src/lib.rs",
    pack_dir / "src/json_fix.rs",
    pack_dir / "src/corpus.rs",
    pack_dir / "src/mcp_server.rs",
    pack_dir / "src/lsp_v13.rs",
    pack_dir / "src/napi_v2.rs",
    pack_dir / "src/vibe_init.rs",
    pack_dir / "src/main.rs",
    pack_dir / "tests/c11_napi_v2_test.c",
    pack_dir / "tests/integration_and_adversarial.rs",
    gate_path,
]
for req in required:
    assert req.is_file() and req.stat().st_size > 0, f"missing or empty required file: {req}"

leaf_dir_pat = re.compile(bytes.fromhex("746172676574732f").decode())
prop_words = [bytes.fromhex(h).decode() for h in ("766d6174", "7a656e6d61696c", "7a6d61696c")]
prop_pat = re.compile("|".join(prop_words), re.IGNORECASE)

owned_files = [
    p for p in sorted(pack_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

total_loc = 0
for fp in owned_files:
    txt = fp.read_text(encoding="utf-8")
    total_loc += len(txt.splitlines())
    assert not leaf_dir_pat.search(txt), f"Boundary Law violation in {fp}"
    m = prop_pat.search(txt)
    assert not m, f"Proprietary reference violation in {fp}: {m.group(0)}"

manifest = tomllib.loads((pack_dir / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest.get("package", {})
assert pkg.get("name") == "vuro-dev-compat", f"unexpected crate name: {pkg.get('name')}"
assert pkg.get("license") == "Apache-2.0", f"unexpected license: {pkg.get('license')}"
allowed_paths = {
    "../frontend", "../vuro_v12", "../c11_backend", "../lsp_lite",
    "../vuro_v13_bytes", "../host_abi_v2", "../open_idls",
}
for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
    for dep_name, spec in manifest.get(sec, {}).items():
        assert isinstance(spec, dict) and set(spec.keys()) == {"path"}, f"external dep in [{sec}]: {dep_name}={spec}"
        assert spec["path"] in allowed_paths, f"unauthorized path dep in [{sec}]: {spec['path']}"

assert total_loc < 4500, f"LOC budget exceeded: {total_loc} >= 4500"
print(f"[OK] Boundary Law, Apache-2.0 purity, 0 external deps & LOC budget passed: {total_loc} LOC (< 4500)")
PY

# 2. Zero-warning release unit/integration/adversarial tests & release CLI build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$PACK_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$PACK_DIR/Cargo.toml" --release

VIBE_BIN="$PACK_DIR/target/release/vuro-vibe"
test -x "$VIBE_BIN"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 3. Live 50-case broken LLM .vuro auto-heal benchmark (>= 98% SLA)
BENCH_JSON="$("$VIBE_BIN" bench-corpus --json)"
python3 - "$BENCH_JSON" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["total_cases"] == 50, rep
assert rep["initially_broken_cases"] == 50, rep
assert rep["healed_cases"] >= 49 and rep["sla_passed"] is True, rep
assert rep["single_pass_exact_cases"] == rep["healed_cases"], rep
print(f"[OK] 50-case broken LLM .vuro benchmark passed: {rep['healed_cases']}/{rep['total_cases']} ({rep['heal_rate_pct']:.1f}% >= 98.0%) in {rep['elapsed_ms']:.2f} ms")
PY

# 4. Live CLI `check --json-fix` & `--apply-fixes --in-place`
cat > "$TMP_DIR/broken_vibe.vuro" <<'EOF'
extern host fn vuro_print_i64(v: i64) -> void effect(io);
struct BoxVal { n: i64 }
fn bump(b: inout BoxVal, d: i32) {
    b.n += d;
}
pub fn main() -> i32 effect(pure) {
    let b = BoxVal { n: 5 };
    bump(b, 7i32);
    vuro_print_i64(b.n);
    return 0i32;
}
EOF
FIX_JSON="$("$VIBE_BIN" check "$TMP_DIR/broken_vibe.vuro" --json-fix)"
"$VIBE_BIN" check "$TMP_DIR/broken_vibe.vuro" --json-fix --apply-fixes --in-place >/dev/null
AFTER_JSON="$("$VIBE_BIN" check "$TMP_DIR/broken_vibe.vuro" --json-fix)"
python3 - "$FIX_JSON" "$AFTER_JSON" <<'PY'
import json, sys
before, after = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert not before["already_valid"] and before["healed_valid"] and before["fix_count"] >= 5, before
assert after["already_valid"] and after["fix_count"] == 0, after
print(f"[OK] CLI check --json-fix & --apply-fixes healed {before['fix_count']} diagnostics to clean VURO")
PY

# 5. Live stdio JSON-RPC 2.0 `vuro-mcp` boost server round-trip
python3 - "$VIBE_BIN" <<'PY'
import json, subprocess, sys
vibe = sys.argv[1]
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vuro_check_and_fix", "arguments": {"path": "ai.vuro", "source": "fn f(a: i32) -> i64 { return a; }"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vuro_compile_and_run", "arguments": {"path": "run.vuro", "source": "extern host fn vuro_print_i64(v: i64) -> void effect(io);\nfn main() -> i32 effect(pure) { let v = 19i32; vuro_print_i64(v + 23i32); return 0i32; }"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vuro_generate_wit_bindings", "arguments": {"spec_name": "HitlSignedReceipt.wit", "target": "all"}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "vuro_napi_v2_header", "arguments": {}}},
]
stdin_payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
proc = subprocess.run([vibe, "mcp"], input=stdin_payload, capture_output=True, text=True, check=True)
resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
assert len(resps) == 6, resps
tool_names = {t["name"] for t in resps[1]["result"]["tools"]}
assert tool_names == {"vuro_check_and_fix", "vuro_compile_and_run", "vuro_generate_wit_bindings", "vuro_napi_v2_header"}, tool_names
assert resps[2]["result"]["structuredContent"]["healed_valid"] is True
assert resps[3]["result"]["structuredContent"]["stdout"].strip() == "42"
assert "module " in resps[4]["result"]["structuredContent"]["vuro_module"]
assert "napi_create_async_work" in resps[5]["result"]["structuredContent"]["header"]
print("[OK] Live vuro-mcp stdio JSON-RPC 2.0 round-trip passed across all 4 tools")
PY

# 6. Live stdio JSON-RPC 2.0 `vuro-lsp` v1.3 round-trip
python3 - "$VIBE_BIN" <<'PY'
import json, subprocess, sys
frame = lambda o: (lambda b: f"Content-Length: {len(b)}\r\n\r\n".encode() + b)(json.dumps(o).encode())
def parse_frames(raw):
    i, out = 0, []
    while i < len(raw):
        h = raw.index(b"\r\n\r\n", i)
        cl = int(raw[i:h].decode().split("Content-Length:")[1].strip())
        out.append(json.loads(raw[h + 4:h + 4 + cl]))
        i = h + 4 + cl
    return out
payload = b"".join(frame(m) for m in [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
    {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": "file:///v.vuro", "version": 1, "text": "fn k(x: u8) -> u64 { return x; }\n"}}},
    {"jsonrpc": "2.0", "id": 2, "method": "textDocument/codeAction", "params": {"textDocument": {"uri": "file:///v.vuro"}}},
    {"jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": None},
    {"jsonrpc": "2.0", "method": "exit", "params": None},
])
proc = subprocess.run([sys.argv[1], "lsp"], input=payload, capture_output=True)
assert proc.returncode == 0, proc.stderr.decode()
msgs = parse_frames(proc.stdout)
assert msgs[0]["result"]["serverInfo"]["version"] == "1.3.0", msgs[0]
kinds = {a["kind"] for a in msgs[2]["result"]}
assert "source.fixAll.vuro" in kinds and "quickfix" in kinds, kinds
print("[OK] Live vuro-lsp v1.3 stdio JSON-RPC round-trip passed (quickfix + source.fixAll.vuro)")
PY

# 7. Strict ISO C11 verification of vuro_napi_v2_async.h & vuro vibe init <dir>
"$VIBE_BIN" napi-header -o "$TMP_DIR/vuro_napi_v2_async.h"
cmp -s "$TMP_DIR/vuro_napi_v2_async.h" "$PACK_DIR/include/vuro_napi_v2_async.h"

CC_BIN="${CC:-cc}"
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$TMP_DIR" \
  "$PACK_DIR/tests/c11_napi_v2_test.c" \
  -lm -o "$TMP_DIR/c11_napi_v2_test"
C11_OUT="$("$TMP_DIR/c11_napi_v2_test")"
[[ "$C11_OUT" == *"C11_NAPI_V2_ASYNC_TEST_OK"* ]]

cat > "$TMP_DIR/co_abi.c" <<'EOF'
#include "vuro_host_abi_v2.h"
#include "vuro_napi_v2_async.h"
int main(void) { return sizeof(vuro_buffer_lease_v2_t) == 64u ? 0 : 1; }
EOF
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$ABI_V2_INC" -I "$TMP_DIR" \
  "$TMP_DIR/co_abi.c" -o "$TMP_DIR/co_abi"
"$TMP_DIR/co_abi"
echo "[OK] Strict cc -std=c11 -Wall -Wextra -Wpedantic -Werror passed for vuro_napi_v2_async.h + VuroHostABI v2"

"$VIBE_BIN" vibe init "$TMP_DIR/vibe_ws" --bin "$VIBE_BIN" --with-starter
for f in SKILL.md AGENTS.md .cursorrules .windsurfrules .mcp.json starter.vuro; do
  test -s "$TMP_DIR/vibe_ws/$f"
done
python3 -m json.tool "$TMP_DIR/vibe_ws/.mcp.json" >/dev/null
"$VIBE_BIN" check "$TMP_DIR/vibe_ws/starter.vuro" --json-fix >/dev/null
echo "[OK] vuro-vibe vibe init generated SKILL.md, AGENTS.md, .cursorrules, .windsurfrules, .mcp.json & starter.vuro"

echo "=== [PLT-020] PASS ==="
