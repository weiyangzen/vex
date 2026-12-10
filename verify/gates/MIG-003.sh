#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CROSS_DIR="$REPO_ROOT/targets/migrate/cross_dist"
GATE_PATH="$REPO_ROOT/verify/gates/MIG-003.sh"
TARGETS_TOML="$REPO_ROOT/platform/pal/targets.toml"
RECEIPT_LOCAL="$CROSS_DIR/w8_cross_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"

echo "=== [MIG-003] 9950X3D2 Single-Host Cross-OS Release Matrix & W8 Receipt Gate ==="

# 1. Boundary Law audit inside targets/migrate/cross_dist/
for forbidden in "targets/cpu_io" "targets/parallel_gpu"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$CROSS_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/migrate/cross_dist/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/migrate/cross_dist/"

# 2. Zero external crate dependencies & package metadata audit
python3 - "$CROSS_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-cross-dist"' in txt, 'Cargo.toml must declare name = "vuro-cross-dist"'
assert 'name = "vuro-dist"' in txt, 'Cargo.toml must declare [[bin]] name = "vuro-dist"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {
    "../../../platform/pal",
    "../../../platform/mlir_backend",
    "../../../platform/frontend",
    "../../../platform/hir",
}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external dependencies verified (only platform/{pal,mlir_backend,frontend,hir})")
PY

# 3. LOC budget check (< 2500 LOC across owned paths)
CROSS_LOC="$(
  find "$CROSS_DIR" -path "$CROSS_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name '*.vuro' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((CROSS_LOC + GATE_LOC))"
echo "[INFO] MIG-003 LOC: targets/migrate/cross_dist=$CROSS_LOC, gate=$GATE_LOC, total=$TOTAL_LOC (budget < 2500)"
if (( TOTAL_LOC >= 2500 )); then
  echo "FAIL: MIG-003 exceeds 2500 LOC budget ($TOTAL_LOC)" >&2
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

# 5. Local release unit tests + binary build + offline 8-target matrix inspection
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CROSS_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CROSS_DIR/Cargo.toml" --release --bin vuro-dist
"$CROSS_DIR/target/release/vuro-dist" inspect-matrix --targets-toml "$TARGETS_TOML"
echo "[OK] Local host unit tests, release build, and 8-target matrix validation passed"

# 6. Remote end-to-end 8-target cross-OS compilation, header verification, execution, and W8 N=7 receipt on sansha-249
read -r -d '' LINUX_DIST_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
WORK_ROOT="$1"
PLAT_ROOT="$WORK_ROOT/platform"
CROSS_ROOT="$WORK_ROOT/targets/migrate/cross_dist"
export PATH="$HOME/.cargo/bin:$PATH"

echo "[LINUX] $(uname -srm) | nproc=$(nproc) | $(rustc --version)"
echo "[LINUX] clang-20: $(/usr/lib/llvm-20/bin/clang --version | head -n 1)"
echo "[LINUX] mlir-opt-20: $(/usr/lib/llvm-20/bin/mlir-opt --version | head -n 1)"

# Build platform runtime libs & vuro release compiler binary.
cargo build --manifest-path "$PLAT_ROOT/runtime_mem/Cargo.toml" --release --quiet
cargo build --manifest-path "$PLAT_ROOT/pal/Cargo.toml" --release --quiet
cargo build --manifest-path "$PLAT_ROOT/mlir_backend/Cargo.toml" --release --bin vuro --quiet

# Full release test suite (zero warnings, live 8-target LLVM-20 cross compilation test).
RUSTFLAGS="-D warnings" cargo test --manifest-path "$CROSS_ROOT/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$CROSS_ROOT/Cargo.toml" --release --bin vuro-dist

DIST_BIN="$CROSS_ROOT/target/release/vuro-dist"
VURO_BIN="$PLAT_ROOT/mlir_backend/target/release/vuro"
OUT_DIR="/tmp/vuro_mig003_dist_$$"
trap 'rm -rf "$OUT_DIR"' EXIT

# 6a. Full 8-target matrix build on release_probe.vuro + native ELF + standalone WASM execution.
"$DIST_BIN" matrix \
  --targets-toml "$PLAT_ROOT/pal/targets.toml" \
  --source "$CROSS_ROOT/examples/release_probe.vuro" \
  --out-dir "$OUT_DIR/probe" \
  --manifest "$OUT_DIR/probe/dist_manifest.json" \
  --execute-native \
  --execute-wasm

"$DIST_BIN" verify-manifest "$OUT_DIR/probe/dist_manifest.json"

# 6b. Independent llvm-readobj + manifest + Node WASM export verification.
python3 - "$OUT_DIR/probe/dist_manifest.json" <<'PY'
import json, pathlib, subprocess, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert m["schema_version"] == "vuro-cross-dist-manifest/v1", m["schema_version"]
assert m["target_count"] == 8 and len(m["targets"]) == 8, m["target_count"]
assert m["all_headers_verified"] is True
assert m["jit_required"] is False and m["pure_aot"] is True and m["ios_console_embedded_compliant"] is True
assert set(m["lld_flavors_present"]) == {"ld.lld", "lld-link", "ld64.lld", "wasm-ld"}, m["lld_flavors_present"]

expected = {
    "x86_64-unknown-linux-gnu": ("elf64-x86-64", "EM_X86_64", None),
    "aarch64-unknown-linux-gnu": ("elf64-littleaarch64", "EM_AARCH64", None),
    "riscv64-unknown-linux-gnu": ("elf64-littleriscv", "EM_RISCV", None),
    "x86_64-pc-windows-gnu": ("COFF-x86-64", "IMAGE_FILE_MACHINE_AMD64", None),
    "aarch64-apple-darwin": ("Mach-O arm64", "Arm64", "macos"),
    "aarch64-apple-ios": ("Mach-O arm64", "Arm64", "ios"),
    "aarch64-linux-android": ("elf64-littleaarch64", "EM_AARCH64", None),
    "wasm32-wasip2": ("WASM", "WASM", None),
}
by_triple = {t["triple"]: t for t in m["targets"]}
assert set(by_triple.keys()) == set(expected.keys())
for triple, (exp_fmt, exp_mach, exp_plat) in expected.items():
    t = by_triple[triple]
    assert t["object_format"] == exp_fmt, (triple, t["object_format"], exp_fmt)
    assert t["machine_type"] == exp_mach, (triple, t["machine_type"], exp_mach)
    assert t["macho_platform"] == exp_plat, (triple, t["macho_platform"], exp_plat)
    assert t["object_bytes"] > 0 and len(t["object_sha256"]) == 64
    assert t["jit_required"] is False and t["wx_verified"] is True
    out = subprocess.check_output(["/usr/lib/llvm-20/bin/llvm-readobj", "--file-headers", t["object_path"]], text=True)
    assert exp_fmt in out, f"readobj missing {exp_fmt} for {triple}"
    if exp_mach != "WASM":
        assert exp_mach in out, f"readobj missing {exp_mach} for {triple}"

assert by_triple["x86_64-unknown-linux-gnu"]["executed_ok"] is True
assert by_triple["wasm32-wasip2"]["executed_ok"] is True
print("[OK] Independent Python + llvm-readobj-20 audit passed for all 8 targets (jit_required=false)")
PY

# Verify exact computed values exported from standalone .wasm binary via Node.js.
node - "$OUT_DIR/probe/wasm32-wasip2/release_probe.wasm" <<'JS'
const fs = require("fs");
const bytes = fs.readFileSync(process.argv[2]);
WebAssembly.instantiate(bytes).then(({ instance }) => {
  const e = instance.exports;
  const f30 = e.cross_dist__probe__fib_iter(30n);
  const s100 = e.cross_dist__probe__tri_sum(100n);
  const rc = e.main();
  if (f30 !== 832040n || s100 !== 4950n || rc !== 0) {
    console.error("WASM verification mismatch:", { f30, s100, rc });
    process.exit(1);
  }
  console.log(`[OK] Standalone WASM execution verified: fib_iter(30)=${f30}, tri_sum(100)=${s100}, main()=${rc}`);
});
JS

# 6c. Second real .vuro cross-matrix verification on platform/mlir_backend/examples/fib_loop.vuro.
"$DIST_BIN" matrix \
  --targets-toml "$PLAT_ROOT/pal/targets.toml" \
  --source "$PLAT_ROOT/mlir_backend/examples/fib_loop.vuro" \
  --out-dir "$OUT_DIR/fib" \
  --manifest "$OUT_DIR/fib/dist_manifest.json" \
  --execute-native \
  --execute-wasm
"$DIST_BIN" verify-manifest "$OUT_DIR/fib/dist_manifest.json"

# 6d. Timed W8 N=7 trial receipt under flock /tmp/vuro_bench.lock.
echo "=== [MIG-003] Running W8 100k-LOC N=7 Dev & Release trials under flock /tmp/vuro_bench.lock ==="
flock /tmp/vuro_bench.lock "$DIST_BIN" bench-w8 \
  --trials 7 \
  --modules 100 \
  --loc 100000 \
  --vuro-bin "$VURO_BIN" \
  --out "$CROSS_ROOT/w8_cross_receipt_sansha249.json"
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" <<<"$LINUX_DIST_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [MIG-003] Syncing crates to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{mlir_backend,frontend,hir,runtime_mem,pal} ~/$REMOTE_ROOT/targets/migrate/cross_dist"
  for sub in mlir_backend frontend hir runtime_mem pal; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
    "$CROSS_DIR/" "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/cross_dist/"

  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS'" <<<"$LINUX_DIST_SCRIPT"
  rsync -az "$REMOTE_HOST:~/$REMOTE_ROOT/targets/migrate/cross_dist/w8_cross_receipt_sansha249.json" "$RECEIPT_LOCAL"
else
  echo "FAIL: Remote host '$REMOTE_HOST' unreachable; sansha-249 cross-OS & W8 verification required" >&2
  exit 1
fi

# 7. Final local audit of synced w8_cross_receipt_sansha249.json
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert r["schema_version"] == "vuro-w8-cross-receipt/v1", r["schema_version"]
assert r["trials_n"] == 7 and len(r["dev_trials"]) == 7 and len(r["release_trials"]) == 7
assert r["modules"] == 100 and r["loc"] >= 100_000 and r["fns"] >= 5800
dev, rel = r["dev_stats"], r["release_stats"]
assert dev["ci95_upper_s"] < 1.5 and dev["passed"] is True, dev
assert rel["ci95_upper_s"] < 6.0 and rel["passed"] is True, rel
assert r["overall_passed"] is True
print(
    f"[OK] W8 N=7 Receipt Verified ({r['loc']} LOC, {r['modules']} modules, {r['fns']} fns, {r['cpu_threads']} threads): "
    f"Dev={dev['mean_s']:.4f}s ± {dev['ci95_half_width_s']:.4f}s (95%CI upper={dev['ci95_upper_s']:.4f}s < 1.5s), "
    f"Release={rel['mean_s']:.4f}s ± {rel['ci95_half_width_s']:.4f}s (95%CI upper={rel['ci95_upper_s']:.4f}s < 6.0s)"
)
PY

echo "=== [MIG-003] PASS ==="
