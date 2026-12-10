#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MBT_DIR="$REPO_ROOT/verify/formal_mbt"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-010.sh"
RECEIPT_PATH="$MBT_DIR/mbt_coverage_receipt.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_MBT="${VURO_REMOTE_MBT_DIR:-vuro-work/verify/formal_mbt}"
REMOTE_HARD="${VURO_REMOTE_HARDENING_DIR:-vuro-work/platform/hardening}"

echo "=== [PLT-010] Lean 4-Guided Lock-Step MBT, 3-Way Diff & Sanitizer Hardening Gate ==="

# 1. Verify required PLT-010 source artifacts exist and are non-empty.
for f in \
  "$MBT_DIR/Cargo.toml" \
  "$MBT_DIR/src/main.rs" \
  "$MBT_DIR/src/json_mini.rs" \
  "$MBT_DIR/src/oracle.rs" \
  "$MBT_DIR/src/shrinker.rs" \
  "$MBT_DIR/src/m1_pool.rs" \
  "$MBT_DIR/src/m2_perceus.rs" \
  "$MBT_DIR/src/m3_reactor.rs" \
  "$MBT_DIR/src/m4_sandbox.rs" \
  "$MBT_DIR/src/m5_core_sem.rs" \
  "$MBT_DIR/src/diff3.rs" \
  "$MBT_DIR/diff3/vuro_core_sem.mlir" \
  "$MBT_DIR/diff3/diff3_native.c" \
  "$MBT_DIR/diff3/node_wasm_oracle.mjs" \
  "$MBT_DIR/sanitizers/sanitizer_harness.c"; do
  if [[ ! -s "$f" ]]; then
    echo "FAIL: missing or empty PLT-010 artifact: $f" >&2
    exit 1
  fi
done
echo "[OK] All required PLT-010 harness, diff3, and sanitizer files present"

# 2. Enforce zero external crates.io dependencies in verify/formal_mbt/Cargo.toml.
python3 - "$MBT_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
seen = []
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1).startswith("../../"), f"forbidden external dependency: {line}"
    assert "version" not in line, f"crates.io version spec forbidden: {line}"
    seen.append(line.split("=", 1)[0].strip())
assert len(seen) >= 3, f"expected local VURO crate path deps, found {seen}"
print(f"[OK] Zero external crates.io deps verified (local path deps only: {', '.join(seen)})")
PY

# 3. Select working local Rust & Lean 4 toolchains.
export PATH="$HOME/.cargo/bin:$HOME/.elan/bin:$PATH"
if ! rustc --version >/dev/null 2>&1 || ! cargo --version >/dev/null 2>&1; then
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1 && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin cargo --version >/dev/null 2>&1; then
    export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
  else
    echo "FAIL: no working local rustc/cargo toolchain found" >&2
    exit 1
  fi
fi
echo "[INFO] Local host: $(uname -s) $(uname -m) | $(rustc --version) | node $(node -v)"

# 4. Ensure compiled Lean 4 vuro_model_oracle binary exists.
ORACLE_BIN="$REPO_ROOT/formal/.lake/build/bin/vuro_model_oracle"
if [[ ! -x "$ORACLE_BIN" ]]; then
  echo "[INFO] Building Lean 4 vuro_model_oracle..."
  (cd "$REPO_ROOT/formal" && lake build vuro_model_oracle)
fi
test -x "$ORACLE_BIN"
echo "[OK] Lean 4 oracle binary ready: $ORACLE_BIN"

# 5. Detect cargo miri transparently (never fake or force-install).
MIRI_STATUS="not_installed_in_toolchain"
if command -v rustup >/dev/null 2>&1 && rustup component list --installed 2>/dev/null | grep -qi '^miri'; then
  MIRI_STATUS="installed_verified"
fi
echo "[INFO] Miri toolchain status: $MIRI_STATUS"

# 6. Local unit tests (including delta-shrinking synthetic mutant test) + release build.
RUSTFLAGS="-D warnings" cargo test --manifest-path "$MBT_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$MBT_DIR/Cargo.toml" --release --bin formal_mbt
FORMAL_MBT_BIN="$MBT_DIR/target/release/formal_mbt"

# 7. Remote MLIR-20 Native ELF 3-way diff + ASan/UBSan + TSan on sansha-249.
TMP_MLIR_JSON="$(mktemp)"
trap 'rm -f "$TMP_MLIR_JSON"' EXIT
ASAN_STATUS="FAIL"
TSAN_STATUS="FAIL"

if ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-010] Syncing verify/formal_mbt to $REMOTE_HOST:~/$REMOTE_MBT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_MBT ~/$REMOTE_HARD"
  rsync -az --delete \
    --exclude 'target/' --exclude 'build_linux/' --exclude 'Cargo.lock' --exclude 'mbt_coverage_receipt.json' \
    "$MBT_DIR/" "$REMOTE_HOST:~/$REMOTE_MBT/"

  REMOTE_OUT="$(ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    MBT=\"\$HOME/$REMOTE_MBT\"
    HARD=\"\$HOME/$REMOTE_HARD\"
    LIB=\"\$HARD/target/release/libvuro_hardening.a\"
    if [[ ! -f \"\$LIB\" ]]; then
      echo \"[REMOTE] Building libvuro_hardening.a on sansha-249...\" >&2
      cargo build --manifest-path \"\$HARD/Cargo.toml\" --release --quiet
    fi
    test -f \"\$LIB\"
    mkdir -p \"\$MBT/build_linux\"

    # (a) Real MLIR-20 -> LLVM IR -> Clang-20 Native ELF 3-way diff binary
    /usr/lib/llvm-20/bin/mlir-opt \"\$MBT/diff3/vuro_core_sem.mlir\" \
      --convert-scf-to-cf \
      --convert-arith-to-llvm \
      --convert-cf-to-llvm \
      --finalize-memref-to-llvm \
      --convert-func-to-llvm \
      --reconcile-unrealized-casts \
      -o \"\$MBT/build_linux/vuro_core_sem.llvm.mlir\"
    /usr/lib/llvm-20/bin/mlir-translate --mlir-to-llvmir \
      \"\$MBT/build_linux/vuro_core_sem.llvm.mlir\" \
      -o \"\$MBT/build_linux/vuro_core_sem.ll\"
    /usr/lib/llvm-20/bin/clang-20 -O2 -Wno-override-module -c \
      \"\$MBT/build_linux/vuro_core_sem.ll\" \
      -o \"\$MBT/build_linux/vuro_core_sem.o\"
    /usr/lib/llvm-20/bin/clang-20 -std=c11 -O2 -Wall -Wextra -Werror \
      -I \"\$HARD/include\" \
      \"\$MBT/diff3/diff3_native.c\" \
      \"\$MBT/build_linux/vuro_core_sem.o\" \
      \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$MBT/build_linux/diff3_mlir_elf\"
    MLIR_LINE=\"\$(\"\$MBT/build_linux/diff3_mlir_elf\")\"
    NODE_LINE=\"\$(\"\$HOME/opt/node22/bin/node\" \"\$MBT/diff3/node_wasm_oracle.mjs\")\"
    echo \"MLIR_JSON:\$MLIR_LINE\"
    echo \"REMOTE_NODE_JSON:\$NODE_LINE\"

    # (b) Clang-20 UBSan trap check (always available with llvm-20)
    /usr/lib/llvm-20/bin/clang-20 -std=c11 -O1 -g -fsanitize=undefined -fsanitize-trap=undefined \
      -fno-omit-frame-pointer -Wall -Wextra -Werror \
      -I \"\$HARD/include\" \
      \"\$MBT/sanitizers/sanitizer_harness.c\" \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$MBT/build_linux/sanitizer_clang20_ubsan\"
    \"\$MBT/build_linux/sanitizer_clang20_ubsan\"

    # (c) Select Clang with installed compiler-rt sanitizer runtime (prefer clang-20, fallback clang-18)
    SAN_CC=\"/usr/lib/llvm-20/bin/clang-20\"
    if ! printf \"int main(void){return 0;}\\n\" | \"\$SAN_CC\" -x c - -fsanitize=address,undefined -o /tmp/vuro_san_probe_\$\$ 2>/dev/null; then
      SAN_CC=\"\$(command -v clang-18 || command -v clang)\"
    fi
    rm -f /tmp/vuro_san_probe_\$\$
    echo \"[REMOTE] Sanitizer compiler: \$(\$SAN_CC --version | head -n 1)\"

    # (d) ASan + LSan + UBSan
    \"\$SAN_CC\" -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
      -Wall -Wextra -Werror \
      -I \"\$HARD/include\" \
      \"\$MBT/sanitizers/sanitizer_harness.c\" \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$MBT/build_linux/sanitizer_asan_ubsan\"
    ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
      \"\$MBT/build_linux/sanitizer_asan_ubsan\"
    echo \"SANSHA249_ASAN_UBSAN:PASS\"

    # (e) TSan (multi-threaded Quota + StackGuard + SharedArrayBuffer + Perceus atomic RC)
    \"\$SAN_CC\" -std=c11 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
      -Wall -Wextra -Werror \
      -I \"\$HARD/include\" \
      \"\$MBT/sanitizers/sanitizer_harness.c\" \"\$LIB\" \
      -lpthread -ldl -lm \
      -o \"\$MBT/build_linux/sanitizer_tsan\"
    TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
      \"\$MBT/build_linux/sanitizer_tsan\"
    echo \"SANSHA249_TSAN:PASS\"
  '")"
  printf '%s\n' "$REMOTE_OUT"
  grep '^MLIR_JSON:' <<< "$REMOTE_OUT" | sed 's/^MLIR_JSON://' > "$TMP_MLIR_JSON"
  test -s "$TMP_MLIR_JSON"
  grep -q '^SANSHA249_ASAN_UBSAN:PASS$' <<< "$REMOTE_OUT" && ASAN_STATUS="PASS"
  grep -q '^SANSHA249_TSAN:PASS$' <<< "$REMOTE_OUT" && TSAN_STATUS="PASS"
else
  echo "FAIL: remote host '$REMOTE_HOST' unreachable; sansha-249 MLIR-20 + ASan/UBSan + TSan required" >&2
  exit 1
fi

# 8. Execute Lean 4-guided lock-step MBT (>= 12,000 transitions, 89/89 reachable, 0/27 unreachable, 3-way diff).
"$FORMAL_MBT_BIN" \
  --seed 42 \
  --transitions 12500 \
  --node "$(command -v node)" \
  --mlir-diff-json "$TMP_MLIR_JSON" \
  --asan-status "$ASAN_STATUS" \
  --tsan-status "$TSAN_STATUS" \
  --miri-status "$MIRI_STATUS" \
  --receipt "$RECEIPT_PATH"

# 9. Audit receipt JSON invariants and total LOC budget (< 4,800 LOC).
python3 - "$RECEIPT_PATH" "$MBT_DIR" "$GATE_PATH" <<'PY'
import json, pathlib, sys

receipt_p = pathlib.Path(sys.argv[1])
mbt_dir = pathlib.Path(sys.argv[2])
gate_p = pathlib.Path(sys.argv[3])

doc = json.loads(receipt_p.read_text(encoding="utf-8"))
assert doc["total_transitions"] >= 12000, doc["total_transitions"]
assert doc["reachable_cells_total"] == 89, doc["reachable_cells_total"]
assert doc["reachable_cells_hit"] == 89, doc["reachable_cells_hit"]
assert abs(float(doc["reachable_coverage_pct"]) - 100.0) < 1e-9, doc["reachable_coverage_pct"]
assert doc["unreachable_cells_total"] == 27, doc["unreachable_cells_total"]
assert doc["unreachable_cells_triggered"] == 0, doc["unreachable_cells_triggered"]
assert doc["mismatches"] == 0, doc["mismatches"]
assert doc["three_way_diff_vectors_passed"] >= 45, doc["three_way_diff_vectors_passed"]
assert doc["three_way_diff_mlir20_elf_verified"] is True
assert doc["delta_shrinker_verified"] is True
assert doc["asan_ubsan_sansha249"] == "PASS", doc["asan_ubsan_sansha249"]
assert doc["tsan_sansha249"] == "PASS", doc["tsan_sansha249"]
assert set(doc["per_machine"].keys()) == {"PoolU32", "PerceusI32", "IoReactor", "SandboxLease", "VuroCoreSem"}
for m, st in doc["per_machine"].items():
    assert st["reachable_hit"] == st["reachable_total"], f"{m}: {st}"
    assert st["unreachable_triggered"] == 0, f"{m}: {st}"

exts = {".rs", ".c", ".h", ".toml", ".mlir", ".mjs", ".json", ".sh"}
files = [gate_p]
for p in sorted(mbt_dir.rglob("*")):
    if not p.is_file():
        continue
    rel = p.relative_to(mbt_dir)
    if any(part in {"target", "build_linux"} for part in rel.parts) or p.name == "Cargo.lock":
        continue
    if p.suffix in exts:
        files.append(p)
total_loc = sum(len(f.read_text(encoding="utf-8").splitlines()) for f in files)
print(f"[INFO] PLT-010 total LOC across {len(files)} owned files: {total_loc} LOC (budget < 4800)")
assert total_loc < 4800, f"PLT-010 LOC budget exceeded: {total_loc} >= 4800"
print("[OK] Receipt schema, 89/89 (100.0%) coverage, 0/27 unreachable, 3-way MLIR-20+Wasm diff, sanitizers, and LOC budget verified!")
PY

echo "=== [PLT-010] PASS ==="
