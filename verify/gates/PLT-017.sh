#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SBX_DIR="$REPO_ROOT/platform/os_sandbox"
GATE_PATH="$REPO_ROOT/verify/gates/PLT-017.sh"
HEADER="$SBX_DIR/include/vuro_os_sandbox.h"
C_TEST="$SBX_DIR/tests/c_abi_smoke.c"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_PLT017_ROOT:-vuro-work-plt017}"

echo "=== [PLT-017] VURO Real OS-Level Sandbox Substrate Gate ==="

# 1. Verify all required deliverables exist and are non-empty
for f in \
  "$SBX_DIR/Cargo.toml" \
  "$HEADER" \
  "$C_TEST" \
  "$SBX_DIR/src/lib.rs" \
  "$SBX_DIR/src/policy.rs" \
  "$SBX_DIR/src/macos_seatbelt.rs" \
  "$SBX_DIR/src/linux_seccomp.rs" \
  "$SBX_DIR/src/windows_appcontainer.rs" \
  "$SBX_DIR/src/wasm_guard.rs" \
  "$SBX_DIR/src/runner.rs" \
  "$SBX_DIR/src/c_abi.rs" \
  "$SBX_DIR/src/main.rs" \
  "$SBX_DIR/tests/adversarial_os_sandbox.rs"; do
  if [[ ! -s "$f" ]]; then
    echo "FAIL: missing or empty required file $f" >&2
    exit 1
  fi
done
echo "[OK] All required modules, CLI, C11 header, and adversarial tests present"

# 2. Boundary Law, Proprietary Token Audit, Cargo.toml Zero-Crates.io Deps, and LOC < 4800 Budget
python3 - "$SBX_DIR" "$GATE_PATH" <<'PY'
import pathlib, re, sys

sbx_dir = pathlib.Path(sys.argv[1])
gate_path = pathlib.Path(sys.argv[2])

owned_files = [
    p for p in sorted(sbx_dir.rglob("*"))
    if p.is_file() and "target" not in p.parts and p.name != "Cargo.lock"
] + [gate_path]

# Forbidden proprietary words decoded from hex so zero literal tokens appear anywhere
forbidden_words = [
    bytes.fromhex("766d6174").decode(),
    bytes.fromhex("7a656e6d61696c").decode(),
    bytes.fromhex("7a6d61696c").decode(),
]
prop_re = re.compile("|".join(re.escape(w) for w in forbidden_words), re.IGNORECASE)
boundary_re = re.compile(r"targets/")

total_loc = 0
crate_loc = 0
for fp in owned_files:
    text = fp.read_text(encoding="utf-8")
    lines = len(text.splitlines())
    total_loc += lines
    if fp != gate_path:
        crate_loc += lines
        if boundary_re.search(text):
            raise SystemExit(f"FAIL: Boundary Law violation ('targets/' reference) in {fp}")
    m = prop_re.search(text)
    if m:
        raise SystemExit(f"FAIL: forbidden proprietary reference in {fp}")

print("[OK] Boundary Law and zero-proprietary-reference audit clean")

# Zero external crates.io dependencies check
cargo_toml = (sbx_dir / "Cargo.toml").read_text(encoding="utf-8")
for forbidden_sec in ("[dev-dependencies]", "[build-dependencies]"):
    if forbidden_sec in cargo_toml:
        raise SystemExit(f"FAIL: {forbidden_sec} forbidden in Cargo.toml")

deps_block = cargo_toml.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed_dep_re = re.compile(r'^vuro-(pal|hardening)\s*=\s*\{\s*path\s*=\s*"\.\./(pal|hardening)"\s*\}$')
for raw_line in deps_block.splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    if not allowed_dep_re.match(line):
        raise SystemExit(f"FAIL: disallowed dependency in Cargo.toml: {line}")

print("[OK] Zero external crates.io dependencies verified (local ../pal and ../hardening only)")

gate_loc = total_loc - crate_loc
print(f"[INFO] PLT-017 LOC: platform/os_sandbox={crate_loc}, gate={gate_loc}, total={total_loc} (budget < 4800)")
if total_loc >= 4800:
    raise SystemExit(f"FAIL: PLT-017 LOC {total_loc} >= 4800 budget")
PY

# 3. Activate Rust toolchain (Apple Silicon Darwin auto-detect)
export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi
echo "[INFO] Host: $(uname -s) $(uname -m) | $(rustc --version)"

# 4. Zero-warning release unit + adversarial test suite & binary/staticlib build
RUSTFLAGS="-D warnings" cargo test --manifest-path "$SBX_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$SBX_DIR/Cargo.toml" --release

STATIC_LIB="$SBX_DIR/target/release/libvuro_os_sandbox.a"
SANDBOX_BIN="$SBX_DIR/target/release/vuro-sandbox-run"
test -f "$STATIC_LIB"
test -x "$SANDBOX_BIN"

NM_SYMS="$(nm -g "$STATIC_LIB" 2>/dev/null || true)"
for sym in \
  vuro_sandbox_policy_create_strict \
  vuro_sandbox_policy_destroy \
  vuro_sandbox_policy_allow_read \
  vuro_sandbox_policy_allow_write \
  vuro_sandbox_policy_set_network \
  vuro_sandbox_policy_set_limits \
  vuro_sandbox_compile_macos_sbpl \
  vuro_sandbox_emit_appcontainer_manifest \
  vuro_sandbox_exec \
  vuro_wasm_cage_create \
  vuro_wasm_cage_grow \
  vuro_wasm_cage_write \
  vuro_wasm_cage_read; do
  if ! grep -Fq "$sym" <<< "$NM_SYMS"; then
    echo "FAIL: $STATIC_LIB missing C-ABI symbol '$sym'" >&2
    exit 1
  fi
done
echo "[OK] Static archive exports all required C11 ABI symbols"

# 5. Strict C11 compile, link, and execution verification
CC_BIN="${CC:-cc}"
C_OUT="$SBX_DIR/target/release/c_abi_smoke"
C_LIBS=(-lpthread -ldl -lm)
if [[ "$(uname -s)" == "Linux" ]]; then
  C_LIBS=(-luring "${C_LIBS[@]}")
fi
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I "$SBX_DIR/include" \
  "$C_TEST" \
  "$STATIC_LIB" \
  "${C_LIBS[@]}" \
  -o "$C_OUT"
"$C_OUT"

# 6. Live OS-sandboxed hostile & benign self-test verification
"$SANDBOX_BIN" --test-hostile-net
"$SANDBOX_BIN" --test-hostile-fs
"$SANDBOX_BIN" --test-hostile-spin
"$SANDBOX_BIN" --test-benign-compute

# 7. Direct CLI process-isolation & policy emitter checks
TMP_DIR="$(mktemp -d /tmp/vuro_plt017_gate_XXXXXX)"
trap 'rm -rf "$TMP_DIR" /tmp/vuro_sandbox_escape_probe' EXIT
rm -f /tmp/vuro_sandbox_escape_probe

SBPL_OUT="$("$SANDBOX_BIN" --emit-sbpl /usr/bin/true)"
grep -Fq "(version 1)" <<< "$SBPL_OUT"
grep -Fq "(deny default)" <<< "$SBPL_OUT"
grep -Fq "(deny network*)" <<< "$SBPL_OUT"
grep -Fq "(deny file-write*)" <<< "$SBPL_OUT"

AC_OUT="$("$SANDBOX_BIN" --emit-appcontainer Vuro.Gate.Worker)"
grep -Fq "S-1-15-2-" <<< "$AC_OUT"

# Direct hostile TCP connect (1.1.1.1:80) inside OS-sandboxed child MUST fail non-zero
set +e
"$SANDBOX_BIN" --timeout-ms 2500 -- "$SANDBOX_BIN" --payload-net >/dev/null 2>"$TMP_DIR/net.err"
NET_RC=$?
set -e
if [[ "$NET_RC" -eq 0 ]] || ! grep -Fq "KERNEL_BLOCKED_NET" "$TMP_DIR/net.err"; then
  echo "FAIL: direct hostile TCP connect 1.1.1.1:80 was not blocked (rc=$NET_RC)" >&2
  exit 1
fi

# Direct hostile write (/tmp/vuro_sandbox_escape_probe) MUST fail and leave zero file on disk
set +e
"$SANDBOX_BIN" -- "$SANDBOX_BIN" --payload-fs >/dev/null 2>"$TMP_DIR/fs.err"
FS_RC=$?
set -e
if [[ "$FS_RC" -eq 0 ]] || [[ -e /tmp/vuro_sandbox_escape_probe ]] || ! grep -Fq "KERNEL_BLOCKED_FS" "$TMP_DIR/fs.err"; then
  echo "FAIL: hostile filesystem write to /tmp/vuro_sandbox_escape_probe escaped (rc=$FS_RC)" >&2
  exit 1
fi

# Allowlisted directory write MUST succeed while /tmp/vuro_sandbox_escape_probe remains blocked
mkdir -p "$TMP_DIR/allowed"
"$SANDBOX_BIN" --allow-write "$TMP_DIR/allowed" -- "$SANDBOX_BIN" --payload-fs "$TMP_DIR/allowed/ok.txt" >/dev/null
test -f "$TMP_DIR/allowed/ok.txt"

# Direct infinite CPU loop MUST be killed by parent SIGKILL watchdog (rc=124)
SPIN_JSON="$("$SANDBOX_BIN" --timeout-ms 200 --json -- "$SANDBOX_BIN" --payload-spin || true)"
grep -Fq '"timed_out":true' <<< "$SPIN_JSON"
grep -Fq '"signal":9' <<< "$SPIN_JSON"

# Direct pure sandboxed compute MUST exit 0 with deterministic digest
COMP_OUT="$("$SANDBOX_BIN" -- "$SANDBOX_BIN" --payload-compute)"
grep -Fq "VURO_SANDBOX_COMPUTE_OK digest=0x" <<< "$COMP_OUT"
echo "[OK] Direct OS-sandboxed CLI enforcement (TCP deny, FS deny/allowlist, SIGKILL timeout, pure compute) verified"

# 8. Native Linux x86_64 kernel verification (Landlock + seccomp-bpf + NO_NEW_PRIVS + RLIMIT_AS)
if [[ "$(uname -s)" != "Linux" ]] && ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [PLT-017] Syncing pal + hardening + os_sandbox to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/platform/{pal,hardening,os_sandbox}"
  for sub in pal hardening os_sandbox; do
    rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
      "$REPO_ROOT/platform/$sub/" "$REMOTE_HOST:~/$REMOTE_ROOT/platform/$sub/"
  done
  ssh "$REMOTE_HOST" "bash -lc '
    set -euo pipefail
    export PATH=\"\$HOME/.cargo/bin:/usr/lib/llvm-20/bin:\$PATH\"
    W=\"\$HOME/$REMOTE_ROOT/platform/os_sandbox\"
    CC_REM=\"\$(command -v clang-20 || command -v clang || command -v cc)\"
    echo \"[REMOTE] \$(uname -srm) | \$(rustc --version) | \$(\$CC_REM --version | head -n 1)\"
    RUSTFLAGS=\"-D warnings\" cargo test --manifest-path \"\$W/Cargo.toml\" --release -- --nocapture
    RUSTFLAGS=\"-D warnings\" cargo build --manifest-path \"\$W/Cargo.toml\" --release
    \"\$CC_REM\" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
      -I \"\$W/include\" \
      \"\$W/tests/c_abi_smoke.c\" \
      \"\$W/target/release/libvuro_os_sandbox.a\" \
      -luring -lpthread -ldl -lm \
      -o \"\$W/target/release/c_abi_smoke\"
    \"\$W/target/release/c_abi_smoke\"
    BIN=\"\$W/target/release/vuro-sandbox-run\"
    \"\$BIN\" --test-hostile-net
    \"\$BIN\" --test-hostile-fs
    \"\$BIN\" --test-hostile-spin
    \"\$BIN\" --test-benign-compute
    echo \"[OK] Remote Linux x86_64 Landlock + seccomp-bpf + C11 ABI verification passed\"
  '"
elif [[ "$(uname -s)" != "Linux" ]]; then
  echo "[WARN] Remote Linux host '$REMOTE_HOST' unreachable; skipped remote Linux verification"
fi

echo "=== [PLT-017] PASS ==="
