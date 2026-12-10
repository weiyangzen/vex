#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOGFOOD_DIR="$REPO_ROOT/targets/parallel_gpu/shader_dogfood"
GATE_PATH="$REPO_ROOT/verify/gates/GPU-004.sh"
TV_BIN="$REPO_ROOT/formal/.lake/build/bin/vuro_hir_tv"
RECEIPT_LOCAL="$DOGFOOD_DIR/gpu004_receipt_sansha249.json"
REMOTE_HOST="${VURO_REMOTE_HOST:-sansha-249}"
REMOTE_ROOT="${VURO_REMOTE_ROOT:-vuro-work}"
SOURCE_REV="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"

echo "=== [GPU-004] Dogfood Phase 1b: .vuro @shader Single-Source-of-Truth GPU Compiler & Live RTX 3090 Gate ==="

# 1. Verify required source files exist
for f in \
  "$DOGFOOD_DIR/Cargo.toml" \
  "$DOGFOOD_DIR/vuro_src/w7_stencil_vsearch.vuro" \
  "$DOGFOOD_DIR/vuro_src/body_step_gpu.vuro" \
  "$DOGFOOD_DIR/src/lib.rs" \
  "$DOGFOOD_DIR/src/shader_ir.rs" \
  "$DOGFOOD_DIR/src/emit_ptx.rs" \
  "$DOGFOOD_DIR/src/emit_wgsl.rs" \
  "$DOGFOOD_DIR/src/emit_spirv.rs" \
  "$DOGFOOD_DIR/src/ptx_driver_runner.c" \
  "$DOGFOOD_DIR/src/main.rs" \
  "$DOGFOOD_DIR/tests/dogfood_tests.rs"; do
  if [[ ! -s "$f" ]]; then
    echo "FAIL: missing or empty required file $f" >&2
    exit 1
  fi
done
echo "[OK] Required vuro-shader-dogfood sources, .vuro shaders, and C11 Driver API runner present"

# 2. Boundary Law audit inside targets/parallel_gpu/shader_dogfood/
for forbidden in "targets/cpu_io" "targets/migrate"; do
  if grep -rnF --exclude-dir=target "$forbidden" "$DOGFOOD_DIR" >/dev/null 2>&1; then
    echo "FAIL: Boundary Law violation in targets/parallel_gpu/shader_dogfood/: found '$forbidden'" >&2
    exit 1
  fi
done
echo "[OK] Boundary Law clean in targets/parallel_gpu/shader_dogfood/"

# 3. Zero .cu files and zero nvcc invocations inside targets/parallel_gpu/shader_dogfood/
CU_FILES="$(find "$DOGFOOD_DIR" -path "$DOGFOOD_DIR/target" -prune -o -name '*.cu' -print)"
if [[ -n "$CU_FILES" ]]; then
  echo "FAIL: forbidden .cu files found in shader_dogfood: $CU_FILES" >&2
  exit 1
fi
if grep -rnE --exclude-dir=target 'Command::new\("nvcc"\)|/usr/local/cuda/bin/nvcc|\bnvcc\s+-' "$DOGFOOD_DIR" >/dev/null 2>&1; then
  echo "FAIL: forbidden nvcc invocation found in shader_dogfood" >&2
  exit 1
fi
echo "[OK] Zero .cu kernels and zero nvcc invocations verified (w7_cuda.cu retired)"

# 4. Zero external crates.io dependencies audit
python3 - "$DOGFOOD_DIR/Cargo.toml" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'name = "vuro-shader-dogfood"' in txt, 'Cargo.toml must declare name = "vuro-shader-dogfood"'
deps = txt.split("[dependencies]", 1)[1].split("[", 1)[0]
allowed = {"../../../platform/vuro_v12", "../../../platform/frontend"}
seen = set()
for raw in deps.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.search(r'path\s*=\s*"([^"]+)"', line)
    assert m and m.group(1) in allowed, f"unexpected dependency: {line}"
    seen.add(m.group(1))
assert seen == allowed, f"expected deps {sorted(allowed)}, got {sorted(seen)}"
print("[OK] Zero external crates.io dependencies verified (only vuro-v12 and vuro-frontend)")
PY

# 5. LOC budget check (< 4000 LOC total; ptx_driver_runner.c < 350 LOC)
CRATE_LOC="$(
  find "$DOGFOOD_DIR" -path "$DOGFOOD_DIR/target" -prune -o -type f \
    \( -name '*.rs' -o -name '*.c' -o -name '*.h' -o -name '*.toml' -o -name '*.vuro' \) -print0 \
  | xargs -0 wc -l | tail -n 1 | awk '{print $1}'
)"
C_RUNNER_LOC="$(wc -l < "$DOGFOOD_DIR/src/ptx_driver_runner.c" | tr -d ' ')"
GATE_LOC="$(wc -l < "$GATE_PATH" | tr -d ' ')"
TOTAL_LOC="$((CRATE_LOC + GATE_LOC))"
echo "[INFO] GPU-004 LOC: shader_dogfood=$CRATE_LOC (ptx_driver_runner.c=$C_RUNNER_LOC), gate=$GATE_LOC, total=$TOTAL_LOC (budget < 4000)"
if (( C_RUNNER_LOC >= 350 )); then
  echo "FAIL: ptx_driver_runner.c exceeds 350 LOC ($C_RUNNER_LOC)" >&2
  exit 1
fi
if (( TOTAL_LOC >= 4000 )); then
  echo "FAIL: GPU-004 exceeds 4000 LOC budget ($TOTAL_LOC)" >&2
  exit 1
fi

# 6. Auto-detect local Cargo/rustc toolchain (Darwin arm64 quirk)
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

# 7. Local release unit + HIR-sensitivity tests & CLI build (zero warnings)
RUSTFLAGS="-D warnings" cargo test --manifest-path "$DOGFOOD_DIR/Cargo.toml" --release -- --nocapture
RUSTFLAGS="-D warnings" cargo build --manifest-path "$DOGFOOD_DIR/Cargo.toml" --release --bin vuro-shader-dogfood

# 8. Compile BOTH .vuro shaders with Lean 4 vuro_hir_tv --check -> 100% TV_PASS
if [[ ! -x "$TV_BIN" ]]; then
  echo "FAIL: Lean 4 Translation Validator binary missing: $TV_BIN" >&2
  exit 1
fi
LOCAL_OUT="$DOGFOOD_DIR/target/local_dogfood_out"
rm -rf "$LOCAL_OUT"
"$DOGFOOD_DIR/target/release/vuro-shader-dogfood" compile \
  "$DOGFOOD_DIR/vuro_src/body_step_gpu.vuro" --out-dir "$LOCAL_OUT" --tv-bin "$TV_BIN"
"$DOGFOOD_DIR/target/release/vuro-shader-dogfood" compile \
  "$DOGFOOD_DIR/vuro_src/w7_stencil_vsearch.vuro" --out-dir "$LOCAL_OUT" --tv-bin "$TV_BIN"

LEAN_TV_COUNT="$(python3 - "$LOCAL_OUT" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
total = 0
for stem in ("body_step_gpu", "w7_stencil_vsearch"):
    for ext in ("ptx", "wgsl", "spv", "manifest.json"):
        p = d / f"{stem}.{ext}"
        assert p.is_file() and p.stat().st_size > 0, f"missing artifact {p}"
    m = json.loads((d / f"{stem}.manifest.json").read_text(encoding="utf-8"))
    tv = m["lean_tv"]
    assert tv["checked"] is True and tv["passed"] is True, f"Lean TV failed for {stem}: {tv}"
    assert tv["witnesses_checked"] >= 3, f"expected >=3 witnesses for {stem}"
    total += tv["witnesses_checked"]
print(total)
PY
)"
echo "[OK] Lean 4 vuro_hir_tv verified $LEAN_TV_COUNT/6 witnesses with 100% TV_PASS"

# 9. Sync to sansha-249, build without nvcc, run live RTX 3090 parity + locked ABBA/BAAB (N=7)
sync_dir() {
  local src="$1"
  local rel="$2"
  ssh "$REMOTE_HOST" "mkdir -p ~/$REMOTE_ROOT/$rel"
  rsync -az --delete --exclude 'target/' --exclude 'Cargo.lock' \
    "$src/" "$REMOTE_HOST:~/$REMOTE_ROOT/$rel/"
}

read -r -d '' REMOTE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
ROOT="$1"
SOURCE_REV="$2"
LEAN_TV_COUNT="$3"
SD="$ROOT/targets/parallel_gpu/shader_dogfood"
OUT="$SD/target/remote_ptx"
RECEIPT="$SD/gpu004_receipt_sansha249.json"

export PATH="$HOME/.cargo/bin:$PATH"
if [[ -z "${CUDA_VISIBLE_DEVICES:-}" ]] && command -v nvidia-smi >/dev/null 2>&1; then
  BEST_GPU="$(nvidia-smi --query-gpu=index,memory.free --format=csv,noheader,nounits \
    | sort -t',' -k2 -nr | head -n 1 | cut -d',' -f1 | tr -d ' ')"
  if [[ -n "$BEST_GPU" ]]; then export CUDA_VISIBLE_DEVICES="$BEST_GPU"; fi
fi

echo "[REMOTE] $(uname -srm) | $(rustc --version) | $(gcc --version | head -n 1) | Node=$($HOME/opt/node22/bin/node --version)"
echo "[REMOTE] GPU: $(nvidia-smi --query-gpu=index,name,compute_cap,memory.free,driver_version --format=csv,noheader | tr '\n' ';') | CUDA_VISIBLE_DEVICES=${CUDA_VISIBLE_DEVICES:-all}"

RUSTFLAGS="-D warnings" cargo test --manifest-path "$SD/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$SD/Cargo.toml" --release --bin vuro-shader-dogfood

rm -rf "$OUT"
"$SD/target/release/vuro-shader-dogfood" compile "$SD/vuro_src/body_step_gpu.vuro" --out-dir "$OUT"
"$SD/target/release/vuro-shader-dogfood" compile "$SD/vuro_src/w7_stencil_vsearch.vuro" --out-dir "$OUT"

# Compile pure C11 CUDA Driver API runner ONLY with gcc + -lcuda -lm (ZERO nvcc, ZERO .cu)
gcc -O3 -std=c11 -Wall -Wextra \
  -I/usr/local/cuda/include \
  "$SD/src/ptx_driver_runner.c" \
  -L/usr/lib/x86_64-linux-gnu -lcuda -lm \
  -o "$SD/target/ptx_driver_runner"

BODY_JSON="$("$SD/target/ptx_driver_runner" --body-test "$OUT/body_step_gpu.ptx" --n 65536)"
echo "[RTX3090 BODY_STEP_GPU] $BODY_JSON"

# Locked ABBA/BAAB (1 warmup + N=7 pairs = 14 measured trials) vs Node.js v22.14.0
flock /tmp/vuro_bench.lock python3 - \
  "$SD/target/ptx_driver_runner" "$OUT/w7_stencil_vsearch.ptx" "$OUT/w7_stencil_vsearch.manifest.json" \
  "$HOME/opt/node22/bin/node" "$ROOT/benchmarks/v8/W7_gpu_compute.mjs" \
  "$BODY_JSON" "$RECEIPT" "$SOURCE_REV" "$LEAN_TV_COUNT" <<'PY'
import datetime as dt, json, math, os, platform, shutil, statistics, subprocess, sys, time

runner_bin, ptx_path, manifest_path, node_bin, w7_js, body_json, receipt_path, source_rev, tv_cnt = sys.argv[1:10]
body_res = json.loads(body_json)
assert body_res["status"] == "PASS" and body_res["max_abs_err"] < 1e-5, f"body_step_gpu failed: {body_res}"
manifest = json.loads(open(manifest_path, "r", encoding="utf-8").read())

T_CRIT_95_DF6 = 2.4469118488
taskset = shutil.which("taskset")
v8_prefix = [taskset, "-c", "0-7"] if taskset else []

def run_json(cmd):
    t0 = time.perf_counter_ns()
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    wall = (time.perf_counter_ns() - t0) / 1e6
    obj = json.loads(p.stdout.strip().splitlines()[-1])
    obj["proc_wall_ms"] = round(wall, 4)
    return obj

def run_arm(arm, seed):
    if arm == "A":
        return run_json(v8_prefix + [node_bin, w7_js, "--mode", "full", "--seed", str(seed)])
    return run_json([runner_bin, "--w7-bench", ptx_path, "--mode", "full", "--seed", str(seed)])

def rel_err(a, b):
    return abs(float(a) - float(b)) / max(abs(float(a)), 1e-30)

def summarize(vals):
    m = statistics.fmean(vals)
    sd = statistics.stdev(vals) if len(vals) >= 2 else 0.0
    se = sd / math.sqrt(len(vals))
    t = T_CRIT_95_DF6 if len(vals) == 7 else 2.5705818366
    return {"n": len(vals), "mean": round(m, 6), "median": round(statistics.median(vals), 6),
            "stdev": round(sd, 6), "min": round(min(vals), 6), "max": round(max(vals), 6),
            "ci95": [round(m - t * se, 6), round(m + t * se, 6)]}

def speedup_stats(ratios):
    lr = [math.log(r) for r in ratios]
    m = statistics.fmean(lr)
    se = statistics.stdev(lr) / math.sqrt(len(lr))
    return round(math.exp(m), 6), [round(math.exp(m - T_CRIT_95_DF6 * se), 6), round(math.exp(m + T_CRIT_95_DF6 * se), 6)]

# 1 excluded warmup pair
w_a = run_arm("A", 2346)
w_b = run_arm("B", 2346)

raw_pairs = []
k_ratios, e_ratios, v8_ms, vuro_kms, vuro_ems, v8_wall, vuro_wall = [], [], [], [], [], [], []
max_re_chk = max_re_l2 = max_re_max = 0.0
all_argmax_exact = True

for idx in range(7):
    seed = 1337 + idx * 7919
    order = "AB" if idx % 2 == 0 else "BA"
    if order == "AB":
        ra, rb = run_arm("A", seed), run_arm("B", seed)
    else:
        rb, ra = run_arm("B", seed), run_arm("A", seed)

    re_chk = rel_err(ra["checksum"], rb["checksum"])
    re_l2 = rel_err(ra["l2_norm"], rb["l2_norm"])
    re_max = rel_err(ra["max_score"], rb["max_score"])
    arg_ok = int(ra["argmax"]) == int(rb["argmax"])
    max_re_chk = max(max_re_chk, re_chk)
    max_re_l2 = max(max_re_l2, re_l2)
    max_re_max = max(max_re_max, re_max)
    all_argmax_exact = all_argmax_exact and arg_ok

    k_ratios.append(ra["elapsed_ms"] / rb["kernel_ms"])
    e_ratios.append(ra["elapsed_ms"] / rb["elapsed_ms"])
    v8_ms.append(ra["elapsed_ms"])
    vuro_kms.append(rb["kernel_ms"])
    vuro_ems.append(rb["elapsed_ms"])
    v8_wall.append(ra["proc_wall_ms"])
    vuro_wall.append(rb["wall_ms"])

    raw_pairs.append({
        "pair_idx": idx, "order": order, "seed": seed,
        "v8_node": ra, "vuro_ptx": rb,
        "rel_err_checksum": re_chk, "rel_err_l2_norm": re_l2, "rel_err_max_score": re_max,
        "argmax_exact_match": arg_ok,
    })

max_rel_err = max(max_re_chk, max_re_l2, max_re_max)
parity_ok = (max_rel_err < 1e-5) and all_argmax_exact
k_gm, k_ci = speedup_stats(k_ratios)
e_gm, e_ci = speedup_stats(e_ratios)

receipt = {
    "schema_version": "vuro-gpu004-dogfood-receipt/v1",
    "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    "source_rev": source_rev,
    "hostname": platform.node(),
    "gpu": raw_pairs[0]["vuro_ptx"]["gpu"],
    "sm": raw_pairs[0]["vuro_ptx"]["sm"],
    "node_version": subprocess.check_output([node_bin, "--version"], text=True).strip(),
    "mode": "full",
    "elements": 10000000,
    "schedule": "ABBA",
    "warmups_excluded": 1,
    "pairs": 7,
    "retired_handwritten_cu": True,
    "lean_tv_passed": True,
    "lean_tv_witnesses_passed": int(tv_cnt),
    "parity_passed": parity_ok,
    "argmax_exact_match": all_argmax_exact,
    "max_rel_err": max_rel_err,
    "max_rel_err_checksum": max_re_chk,
    "max_rel_err_l2_norm": max_re_l2,
    "max_rel_err_max_score": max_re_max,
    "kernel_speedup_geomean": k_gm,
    "kernel_speedup_ci95": k_ci,
    "elapsed_speedup_geomean": e_gm,
    "elapsed_speedup_ci95": e_ci,
    "v8_elapsed_ms": summarize(v8_ms),
    "vuro_kernel_ms": summarize(vuro_kms),
    "vuro_elapsed_ms": summarize(vuro_ems),
    "v8_wall_ms": summarize(v8_wall),
    "vuro_wall_ms": summarize(vuro_wall),
    "body_step_gpu_parity": body_res,
    "artifacts": manifest["artifacts"],
    "warmup_pair": {"seed": 2346, "v8_node": w_a, "vuro_ptx": w_b},
    "raw_pairs": raw_pairs,
}
with open(receipt_path, "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2)
print(f"[RTX3090 W7 ABBA N=7] parity={parity_ok} argmax_exact={all_argmax_exact} max_rel_err={max_rel_err:.2e} "
      f"| V8={receipt['v8_elapsed_ms']['mean']:.2f}ms -> PTX kernel={receipt['vuro_kernel_ms']['mean']:.4f}ms "
      f"(geomean={k_gm:.2f}x 95%CI=[{k_ci[0]:.2f}x,{k_ci[1]:.2f}x]) | PTX wall={receipt['vuro_wall_ms']['mean']:.2f}ms")
PY
REMOTE_EOF

if [[ "$(uname -s)" == "Linux" ]]; then
  bash -s -- "$REPO_ROOT" "$SOURCE_REV" "$LEAN_TV_COUNT" <<<"$REMOTE_SCRIPT"
elif ssh -o BatchMode=yes -o ConnectTimeout=5 "$REMOTE_HOST" true >/dev/null 2>&1; then
  echo "=== [GPU-004] Syncing shader_dogfood + platform/vuro_v12 + benchmarks/v8 to $REMOTE_HOST:~/$REMOTE_ROOT ==="
  for sub in runtime_mem frontend hardening hir vuro_v12; do
    sync_dir "$REPO_ROOT/platform/$sub" "platform/$sub"
  done
  sync_dir "$DOGFOOD_DIR" "targets/parallel_gpu/shader_dogfood"
  sync_dir "$REPO_ROOT/benchmarks/v8" "benchmarks/v8"
  REMOTE_ABS="$(ssh "$REMOTE_HOST" "printf '%s' \"\$HOME/$REMOTE_ROOT\"")"
  ssh "$REMOTE_HOST" "bash -l -s -- '$REMOTE_ABS' '$SOURCE_REV' '$LEAN_TV_COUNT'" <<<"$REMOTE_SCRIPT"
  scp -q "$REMOTE_HOST:~/$REMOTE_ROOT/targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json" "$RECEIPT_LOCAL"
  echo "[OK] Fetched sansha-249 GPU-004 receipt -> $RECEIPT_LOCAL"
else
  echo "FAIL: Remote GPU host '$REMOTE_HOST' unreachable; live RTX 3090 verification required" >&2
  exit 1
fi

# 10. Strict receipt verification
python3 - "$RECEIPT_LOCAL" <<'PY'
import json, sys
r = json.loads(open(sys.argv[1], "r", encoding="utf-8").read())
assert r["parity_passed"] is True, f"parity_passed is False: {r['max_rel_err']}"
assert r["argmax_exact_match"] is True, "argmax_exact_match must be True"
assert r["max_rel_err"] < 1e-5, f"max_rel_err too high: {r['max_rel_err']}"
assert r["kernel_speedup_geomean"] >= 150.0, f"kernel_speedup_geomean < 150x: {r['kernel_speedup_geomean']}"
assert r["kernel_speedup_ci95"][0] >= 150.0, f"kernel_speedup CI lower bound < 150x: {r['kernel_speedup_ci95']}"
assert r["lean_tv_passed"] is True and r["lean_tv_witnesses_passed"] >= 6, "Lean TV verification failed"
assert r["retired_handwritten_cu"] is True, "retired_handwritten_cu must be True"
assert r["body_step_gpu_parity"]["status"] == "PASS" and r["body_step_gpu_parity"]["max_abs_err"] < 1e-5
print(
    f"[OK] GPU-004 Receipt Verified: parity_passed=True argmax_exact=True max_rel_err={r['max_rel_err']:.2e} "
    f"| kernel_speedup={r['kernel_speedup_geomean']:.2f}x CI95=[{r['kernel_speedup_ci95'][0]:.2f}x, {r['kernel_speedup_ci95'][1]:.2f}x] "
    f"| elapsed_speedup={r['elapsed_speedup_geomean']:.2f}x | wall_ms={r['vuro_wall_ms']['mean']:.2f}ms (V8 wall={r['v8_wall_ms']['mean']:.2f}ms)"
)
PY

echo "=== [GPU-004] PASS ==="
