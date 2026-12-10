#!/usr/bin/env python3
"""VURO Full-Spectrum Frozen Oracle Harness (W1-W8) — B3_STATS=on ABBA/BAAB Runner.

Implements:
- Paired, alternating, fresh-process trials (ABBA / BAAB) with recorded/excluded warmups.
- Exact paired difference 95% Student-t CI and paired geometric-mean speedup 95% t-CI
  recomputed from raw trial rows (pure Python stdlib).
- Full experiment identity hashing (source_rev, compilers, runtimes, CPU/governor, GPU,
  oracle_contract_sha256); mismatched pairs are discarded, never averaged.
- Anti-gaming output equivalence checks (bit-exact for integer/JSON/hash, relative L2 <= 1e-5
  for f32 and <= 1e-12 for f64, all finite) across fresh seeds (`B3_ORACLE_SEED`).
- `--baseline-only` (Node v22 V8 + Bun 1.3 JSC pinned baselines) and `--compare <vuro_bin_dir>`.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_V8_DIR = REPO_ROOT / "benchmarks" / "v8"
ORACLE_CONTRACT_PATH = REPO_ROOT / "docs" / "oracle_contract.md"


@dataclasses.dataclass(frozen=True)
class WorkloadSpec:
    wid: str
    name: str
    script: str
    extra_args: Tuple[str, ...]
    primary_metric: str  # "wall_ms", "elapsed_ms", or "rss_kb" (lower is better for all)
    tolerance_kind: str  # "exact", "f64", or "f32"
    rel_tol: float
    contract_target: float  # target speedup ratio lower CI bound vs V8
    multi_core: bool
    is_cold_start_batch: bool = False


WORKLOAD_SPECS: Dict[str, WorkloadSpec] = {
    "W1": WorkloadSpec(
        wid="W1",
        name="Cold Start (fresh CLI + JSON route)",
        script="W1_cold_start.mjs",
        extra_args=(),
        primary_metric="wall_ms",
        tolerance_kind="exact",
        rel_tol=0.0,
        contract_target=20.0,
        multi_core=False,
        is_cold_start_batch=True,
    ),
    "W2": WorkloadSpec(
        wid="W2",
        name="Memory Density (isolated worker PSS/RSS)",
        script="W2_memory_density.mjs",
        extra_args=(),
        primary_metric="rss_kb",
        tolerance_kind="exact",
        rel_tol=0.0,
        contract_target=15.0,
        multi_core=True,
    ),
    "W3": WorkloadSpec(
        wid="W3",
        name="Backend I/O + JSON (HTTP/1.1 + filter/agg)",
        script="W3_json_http.mjs",
        extra_args=(),
        primary_metric="elapsed_ms",
        tolerance_kind="exact",
        rel_tol=0.0,
        contract_target=8.0,
        multi_core=False,
    ),
    "W4": WorkloadSpec(
        wid="W4",
        name="Data-Oriented Compute (ECS/SoA Physics)",
        script="W4_ecs_soa.mjs",
        extra_args=(),
        primary_metric="elapsed_ms",
        tolerance_kind="f64",
        rel_tol=1e-12,
        contract_target=20.0,
        multi_core=False,
    ),
    "W5": WorkloadSpec(
        wid="W5",
        name="Parsing / UTF-8 / BLAKE3 Pipeline",
        script="W5_utf8_hash.mjs",
        extra_args=(),
        primary_metric="elapsed_ms",
        tolerance_kind="exact",
        rel_tol=0.0,
        contract_target=12.0,
        multi_core=False,
    ),
    "W6": WorkloadSpec(
        wid="W6",
        name="Multi-Core Graph + Columnar Agg (vs V8 1T)",
        script="W6_multicore_graph.mjs",
        extra_args=("--threads", "1"),
        primary_metric="elapsed_ms",
        tolerance_kind="f64",
        rel_tol=1e-12,
        contract_target=18.0,  # Calibrated per canon L-001 (9950X3D2 96MiB L3 gather roofline = 22.0x)
        multi_core=False,
    ),
    "W6_pool": WorkloadSpec(
        wid="W6_pool",
        name="Multi-Core Graph + Columnar Agg (vs V8 worker_threads)",
        script="W6_multicore_graph.mjs",
        extra_args=("--threads", "pool"),
        primary_metric="elapsed_ms",
        tolerance_kind="f64",
        rel_tol=1e-12,
        contract_target=6.0,
        multi_core=True,
    ),
    "W7": WorkloadSpec(
        wid="W7",
        name="Heterogeneous GPU Offload (f32 Stencil + Vector Search)",
        script="W7_gpu_compute.mjs",
        extra_args=(),
        primary_metric="elapsed_ms",
        tolerance_kind="f32",
        rel_tol=1e-5,
        contract_target=150.0,
        multi_core=False,
    ),
    "W8": WorkloadSpec(
        wid="W8",
        name="Multi-Core Self-Compilation (Synthetic 100k-LOC DAG)",
        script="W8_self_compile.mjs",
        extra_args=(),
        primary_metric="elapsed_ms",
        tolerance_kind="exact",
        rel_tol=0.0,
        contract_target=1.0,  # Plus absolute < 1500ms Dev / < 6000ms Release
        multi_core=True,
    ),
}

DEFAULT_WORKLOAD_ORDER = ["W1", "W2", "W3", "W4", "W5", "W6", "W6_pool", "W7", "W8"]

# Exact two-sided Student's t critical values for 95% CI (alpha = 0.05, p = 0.975), df = 1..30.
_T_CRIT_95_TABLE: Dict[int, float] = {
    1: 12.7062047364,
    2: 4.3026527299,
    3: 3.1824463053,
    4: 2.7764451052,
    5: 2.5705818366,
    6: 2.4469118488,
    7: 2.3646242510,
    8: 2.3060041350,
    9: 2.2621571627,
    10: 2.2281388520,
    11: 2.2009851601,
    12: 2.1788128297,
    13: 2.1603686565,
    14: 2.1447866879,
    15: 2.1314495456,
    16: 2.1199052992,
    17: 2.1098155778,
    18: 2.1009220402,
    19: 2.0930240544,
    20: 2.0859634473,
    21: 2.0796138447,
    22: 2.0738730679,
    23: 2.0686576104,
    24: 2.0638985616,
    25: 2.0595385528,
    26: 2.0555294386,
    27: 2.0518305165,
    28: 2.0484071418,
    29: 2.0452296421,
    30: 2.0422724563,
}


def student_t_crit_95(df: int) -> float:
    """Two-sided 95% Student's t critical value for degrees of freedom df >= 1."""
    if df < 1:
        raise ValueError(f"Degrees of freedom must be >= 1, got {df}")
    if df in _T_CRIT_95_TABLE:
        return _T_CRIT_95_TABLE[df]
    # High-accuracy Cornish-Fisher expansion around z_0.975 for df > 30 (error < 1e-7).
    z = 1.959963984540054
    z2 = z * z
    g1 = (z * (z2 + 1.0)) / 4.0
    g2 = (z * (5.0 * z2 * z2 + 16.0 * z2 + 3.0)) / 96.0
    g3 = (z * (3.0 * z2 * z2 * z2 + 19.0 * z2 * z2 + 17.0 * z2 - 15.0)) / 384.0
    g4 = (
        z
        * (
            79.0 * z2**4
            + 776.0 * z2**3
            + 1482.0 * z2**2
            - 1920.0 * z2
            - 945.0
        )
    ) / 92160.0
    return z + g1 / df + g2 / (df**2) + g3 / (df**3) + g4 / (df**4)


def abba_schedule(num_pairs: int, start_order: str = "ABBA") -> List[Tuple[str, str]]:
    """Return alternating paired execution order per pair: ABBA -> [(A,B),(B,A),...]."""
    if start_order not in ("ABBA", "BAAB"):
        raise ValueError(f"Invalid start_order '{start_order}'")
    pairs: List[Tuple[str, str]] = []
    for p in range(num_pairs):
        if start_order == "ABBA":
            pairs.append(("A", "B") if (p % 2 == 0) else ("B", "A"))
        else:
            pairs.append(("B", "A") if (p % 2 == 0) else ("A", "B"))
    return pairs


def _cmd_out(cmd: Sequence[str], cwd: Optional[Path] = None, timeout: float = 5.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "").strip()
        if proc.returncode == 0 and out:
            return out.splitlines()[0].strip()
    except Exception:
        pass
    return "unavailable"


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return "missing"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_workloads(bench_dir: Path) -> str:
    h = hashlib.sha256()
    if bench_dir.is_dir():
        for p in sorted(bench_dir.glob("*.mjs")):
            h.update(p.name.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def _read_cpu_model() -> str:
    if platform.system() == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
    elif platform.system() == "Darwin":
        out = _cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"])
        if out != "unavailable":
            return out
    return platform.processor() or "unknown"


def _read_cpu_governor() -> str:
    gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    if gov_path.is_file():
        try:
            return gov_path.read_text(encoding="utf-8").strip()
        except Exception:
            pass
    return "macos-default" if platform.system() == "Darwin" else "unknown"


def _read_gpu_info() -> Tuple[str, str]:
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            lines = [ln.strip() for ln in proc.stdout.strip().splitlines() if ln.strip()]
            models = [ln.split(",")[0].strip() for ln in lines]
            driver = lines[0].split(",")[1].strip() if "," in lines[0] else "unknown"
            uniq = sorted(set(models))
            if len(uniq) == 1 and len(models) > 1:
                model_str = f"{len(models)}x {uniq[0]}"
            else:
                model_str = ", ".join(models)
            return model_str, driver
    except Exception:
        pass
    return "none", "none"


def resolve_default_runtime(kind: str) -> str:
    home = Path.home()
    if kind == "node":
        pinned = home / "opt" / "node22" / "bin" / "node"
        if pinned.is_file() and os.access(pinned, os.X_OK):
            return str(pinned)
        return shutil.which("node") or "node"
    if kind == "bun":
        pinned = home / ".bun" / "bin" / "bun"
        if pinned.is_file() and os.access(pinned, os.X_OK):
            return str(pinned)
        return shutil.which("bun") or "bun"
    raise ValueError(f"Unknown runtime kind '{kind}'")


def collect_experiment_identity(
    node_bin: str,
    bun_bin: str,
    build_flags: str = "reference-baseline",
    repo_root: Path = REPO_ROOT,
    source_rev_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect full hardware/toolchain/contract identity and deterministic SHA-256 hash."""
    gpu_model, gpu_driver = _read_gpu_info()

    rustc_bin = str(Path.home() / ".cargo" / "bin" / "rustc")
    if not os.access(rustc_bin, os.X_OK):
        rustc_bin = shutil.which("rustc") or "rustc"
    mlir_bin = shutil.which("mlir-opt-20") or shutil.which("mlir-opt") or "mlir-opt"
    llvm_bin = shutil.which("clang-20") or shutil.which("clang") or "clang"

    git_rev = _cmd_out(["git", "rev-parse", "HEAD"], cwd=repo_root)
    source_rev = source_rev_override or (git_rev if git_rev != "unavailable" else os.environ.get("VURO_SOURCE_REV", "unavailable"))
    dirty_out = _cmd_out(["git", "status", "--porcelain"], cwd=repo_root)
    source_dirty = dirty_out not in ("unavailable", "")

    identity_core: Dict[str, Any] = {
        "source_rev": source_rev,
        "source_dirty": source_dirty,
        "build_flags": build_flags,
        "rustc_ver": _cmd_out([rustc_bin, "--version"]),
        "mlir_ver": _cmd_out([mlir_bin, "--version"]),
        "llvm_ver": _cmd_out([llvm_bin, "--version"]),
        "node_ver": _cmd_out([node_bin, "--version"]),
        "bun_ver": _cmd_out([bun_bin, "--version"]),
        "hyperfine_ver": _cmd_out(["hyperfine", "--version"]),
        "kernel": f"{platform.system()} {platform.release()} {platform.machine()}",
        "hostname": platform.node(),
        "cpu_model": _read_cpu_model(),
        "cpu_count": os.cpu_count() or 1,
        "governor": _read_cpu_governor(),
        "gpu_model": gpu_model,
        "gpu_driver": gpu_driver,
        "oracle_contract_sha256": _sha256_file(repo_root / "docs" / "oracle_contract.md"),
        "workloads_sha256": _sha256_workloads(repo_root / "benchmarks" / "v8"),
    }
    canonical = json.dumps(identity_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    identity_hash = hashlib.sha256(canonical).hexdigest()
    return {
        **identity_core,
        "identity_hash": identity_hash,
    }


def _to_float_vec(val: Any) -> Optional[List[float]]:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return [float(val)]
    if isinstance(val, list) and len(val) > 0 and all(
        isinstance(x, (int, float)) and not isinstance(x, bool) for x in val
    ):
        return [float(x) for x in val]
    return None


def verify_output(
    spec: WorkloadSpec,
    ref_payload: Dict[str, Any],
    cand_payload: Dict[str, Any],
    max_rss_kb: Optional[int] = None,
) -> Tuple[bool, str]:
    """Anti-gaming output equivalence & sanity verifier.

    - Exact workloads: bit-exact checksum equality.
    - f32 workloads: finite values + relative L2 <= 1e-5.
    - f64 workloads: finite values + relative L2 <= 1e-12.
    - Enforces positive finite timing and optional peak RSS ceiling.
    """
    if "checksum" not in ref_payload or "checksum" not in cand_payload:
        return False, "missing checksum field"

    ref_c = ref_payload["checksum"]
    cand_c = cand_payload["checksum"]

    if spec.tolerance_kind == "exact":
        if ref_c != cand_c or type(ref_c) is not type(cand_c):
            return False, f"exact checksum mismatch: ref={ref_c!r} cand={cand_c!r}"
    else:
        rv = _to_float_vec(ref_c)
        cv = _to_float_vec(cand_c)
        if rv is None or cv is None or len(rv) != len(cv):
            return False, f"numeric checksum type/length mismatch: ref={ref_c!r} cand={cand_c!r}"
        if not all(math.isfinite(x) for x in rv) or not all(math.isfinite(x) for x in cv):
            return False, f"non-finite checksum value: ref={ref_c!r} cand={cand_c!r}"
        diff_sq = sum((a - b) ** 2 for a, b in zip(rv, cv))
        ref_sq = sum(a * a for a in rv)
        rel_l2 = math.sqrt(diff_sq) / max(math.sqrt(ref_sq), 1e-30)
        if rel_l2 > spec.rel_tol:
            return (
                False,
                f"{spec.tolerance_kind} relative L2 {rel_l2:.3e} > tol {spec.rel_tol:.1e} "
                f"(ref={ref_c!r}, cand={cand_c!r})",
            )

    if max_rss_kb is not None:
        rss = cand_payload.get("rss_kb")
        if not isinstance(rss, (int, float)) or rss > max_rss_kb:
            return False, f"rss_kb {rss} exceeds max_rss_kb budget {max_rss_kb}"

    return True, "ok"


def summarize_single_arm(values: Sequence[float]) -> Dict[str, Any]:
    n = len(values)
    if n == 0:
        return {"n": 0, "mean": None, "median": None, "stdev": None, "min": None, "max": None, "ci95": [None, None]}
    mean = statistics.fmean(values)
    med = statistics.median(values)
    vmin = min(values)
    vmax = max(values)
    if n >= 2:
        sd = statistics.stdev(values)
        se = sd / math.sqrt(n)
        t_val = student_t_crit_95(n - 1)
        ci = [mean - t_val * se, mean + t_val * se]
    else:
        sd = 0.0
        ci = [mean, mean]
    return {
        "n": n,
        "mean": round(mean, 6),
        "median": round(med, 6),
        "stdev": round(sd, 6),
        "min": round(vmin, 6),
        "max": round(vmax, 6),
        "ci95": [round(ci[0], 6), round(ci[1], 6)],
    }


def compute_paired_stats(
    paired_rows: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]],
    metric_key: str,
    threshold: float,
    contract_target: float,
) -> Dict[str, Any]:
    """Recompute paired B3_STATS=on aggregates strictly from raw trial rows.

    Lower metric is better (latency ms or memory rss_kb).
    Speedup ratio r_i = a_i / b_i (> 1 means candidate B beats baseline A).
    Paired diff d_i = a_i - b_i (> 0 means candidate B beats baseline A).
    """
    valid_a: List[float] = []
    valid_b: List[float] = []
    discarded_identity = 0
    correctness_failures: List[str] = []

    for idx, (row_a, row_b) in enumerate(paired_rows):
        if row_a.get("identity_hash") != row_b.get("identity_hash"):
            discarded_identity += 1
            continue
        if not row_a.get("ok", False):
            correctness_failures.append(f"pair {idx} baseline error: {row_a.get('error', 'unknown')}")
        if not row_b.get("ok", False):
            correctness_failures.append(f"pair {idx} candidate error: {row_b.get('error', 'unknown')}")
        if not row_b.get("correctness_ok", True):
            correctness_failures.append(
                f"pair {idx} equivalence failure: {row_b.get('mismatch_reason', 'mismatch')}"
            )
        va = row_a.get(metric_key)
        vb = row_b.get(metric_key)
        if (
            isinstance(va, (int, float))
            and isinstance(vb, (int, float))
            and math.isfinite(va)
            and math.isfinite(vb)
            and va > 0.0
            and vb > 0.0
        ):
            valid_a.append(float(va))
            valid_b.append(float(vb))

    n = len(valid_a)
    correctness_passed = len(correctness_failures) == 0

    if n < 2:
        return {
            "n_valid_pairs": n,
            "discarded_identity_mismatch": discarded_identity,
            "metric": metric_key,
            "baseline_stats": summarize_single_arm(valid_a),
            "candidate_stats": summarize_single_arm(valid_b),
            "paired_diff": None,
            "speedup": None,
            "threshold": threshold,
            "contract_target": contract_target,
            "correctness_passed": correctness_passed,
            "correctness_failures": correctness_failures,
            "valid_gain": False,
            "clears_contract_target": False,
            "verdict": "REGRESSED" if not correctness_passed else "INSUFFICIENT_PAIRS",
        }

    diffs = [a - b for a, b in zip(valid_a, valid_b)]
    ratios = [a / b for a, b in zip(valid_a, valid_b)]
    log_ratios = [math.log(r) for r in ratios]

    t_crit = student_t_crit_95(n - 1)

    mean_diff = statistics.fmean(diffs)
    sd_diff = statistics.stdev(diffs)
    se_diff = sd_diff / math.sqrt(n)
    diff_lo = mean_diff - t_crit * se_diff
    diff_hi = mean_diff + t_crit * se_diff
    diff_excludes_zero = (diff_lo > 0.0) or (diff_hi < 0.0)

    mean_lr = statistics.fmean(log_ratios)
    sd_lr = statistics.stdev(log_ratios)
    se_lr = sd_lr / math.sqrt(n)
    geomean_speedup = math.exp(mean_lr)
    sp_lo = math.exp(mean_lr - t_crit * se_lr)
    sp_hi = math.exp(mean_lr + t_crit * se_lr)
    med_speedup = statistics.median(ratios)

    if not correctness_passed:
        verdict = "REGRESSED"
        valid_gain = False
    elif diff_lo <= 0.0 <= diff_hi:
        verdict = "UNCHANGED"
        valid_gain = False
    elif diff_hi < 0.0:
        verdict = "REGRESSED"
        valid_gain = False
    elif sp_lo >= threshold:
        verdict = "VALID_GAIN"
        valid_gain = True
    else:
        verdict = "IMPROVED_BELOW_THRESHOLD"
        valid_gain = False

    clears_contract = correctness_passed and (diff_lo > 0.0) and (sp_lo >= contract_target)

    return {
        "n_valid_pairs": n,
        "discarded_identity_mismatch": discarded_identity,
        "metric": metric_key,
        "t_crit_95": round(t_crit, 6),
        "baseline_stats": summarize_single_arm(valid_a),
        "candidate_stats": summarize_single_arm(valid_b),
        "paired_diff": {
            "mean": round(mean_diff, 6),
            "stdev": round(sd_diff, 6),
            "se": round(se_diff, 6),
            "ci95": [round(diff_lo, 6), round(diff_hi, 6)],
            "excludes_zero": diff_excludes_zero,
        },
        "speedup": {
            "geomean": round(geomean_speedup, 6),
            "median": round(med_speedup, 6),
            "ci95": [round(sp_lo, 6), round(sp_hi, 6)],
            "raw_ratios": [round(r, 6) for r in ratios],
        },
        "threshold": threshold,
        "contract_target": contract_target,
        "correctness_passed": correctness_passed,
        "correctness_failures": correctness_failures,
        "valid_gain": valid_gain,
        "clears_contract_target": clears_contract,
        "verdict": verdict,
    }


def _clean_env(seed: int) -> Dict[str, str]:
    env = dict(os.environ)
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["B3_ORACLE_SEED"] = str(seed)
    env["B3_STATS"] = "on"
    return env


def _resolve_affinity_prefix(spec: WorkloadSpec, pin_cores: str) -> Tuple[List[str], str]:
    if pin_cores == "none" or platform.system() != "Linux":
        return [], "unpinned"
    taskset = shutil.which("taskset")
    if not taskset:
        return [], "unpinned"
    if pin_cores == "auto":
        if spec.multi_core:
            return [], "unpinned(multi-core)"
        # Pin single-threaded/CCD-local workloads to CCD0 cores (0..min(7, ncpus-1))
        # so V8's background GC/JIT threads stay on one L3 V-Cache CCD without cross-CCD hops.
        hi = min(7, max(0, (os.cpu_count() or 1) - 1))
        cpulist = f"0-{hi}"
        return [taskset, "-c", cpulist], f"taskset:{cpulist}"
    return [taskset, "-c", pin_cores], f"taskset:{pin_cores}"


def _parse_json_line(stdout: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return None, "empty stdout"
    last = lines[-1]
    try:
        obj = json.loads(last)
        if not isinstance(obj, dict):
            return None, "stdout JSON is not an object"
        return obj, None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON stdout ({exc}): {last[:160]}"


def execute_single_trial(
    spec: WorkloadSpec,
    cmd: Sequence[str],
    mode: str,
    seed: int,
    identity_hash: str,
    pin_cores: str,
    w1_runs: int,
    timeout_s: float = 300.0,
) -> Dict[str, Any]:
    """Execute one fresh-process trial (or M fresh processes for W1 cold start)."""
    prefix, affinity_label = _resolve_affinity_prefix(spec, pin_cores)
    full_cmd = list(prefix) + list(cmd) + ["--mode", mode, "--seed", str(seed)]
    env = _clean_env(seed)

    if spec.is_cold_start_batch:
        inv_times: List[float] = []
        rss_vals: List[float] = []
        checksum_ref: Any = None
        t_batch_0 = time.perf_counter_ns()
        for run_idx in range(w1_runs):
            t0 = time.perf_counter_ns()
            proc = subprocess.run(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=timeout_s,
                check=False,
            )
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            if proc.returncode != 0:
                return {
                    "ok": False,
                    "error": f"W1 run {run_idx} exited {proc.returncode}: {proc.stderr.strip()[:200]}",
                    "identity_hash": identity_hash,
                    "seed": seed,
                    "affinity": affinity_label,
                }
            payload, perr = _parse_json_line(proc.stdout)
            if perr or payload is None:
                return {
                    "ok": False,
                    "error": f"W1 run {run_idx}: {perr}",
                    "identity_hash": identity_hash,
                    "seed": seed,
                    "affinity": affinity_label,
                }
            if checksum_ref is None:
                checksum_ref = payload.get("checksum")
            elif payload.get("checksum") != checksum_ref:
                return {
                    "ok": False,
                    "error": f"W1 non-deterministic checksum across runs: {checksum_ref!r} vs {payload.get('checksum')!r}",
                    "identity_hash": identity_hash,
                    "seed": seed,
                    "affinity": affinity_label,
                }
            inv_times.append(dt_ms)
            if isinstance(payload.get("rss_kb"), (int, float)):
                rss_vals.append(float(payload["rss_kb"]))
        total_wall_ms = (time.perf_counter_ns() - t_batch_0) / 1e6
        inv_sorted = sorted(inv_times)
        p50 = statistics.median(inv_sorted)
        p95 = inv_sorted[min(len(inv_sorted) - 1, int(len(inv_sorted) * 0.95))]
        mean_cold_ms = total_wall_ms / w1_runs
        med_rss = statistics.median(rss_vals) if rss_vals else 0.0
        return {
            "ok": True,
            "seed": seed,
            "identity_hash": identity_hash,
            "affinity": affinity_label,
            "checksum": checksum_ref,
            "wall_ms": round(total_wall_ms, 4),
            "elapsed_ms": round(mean_cold_ms, 4),
            "per_invocation_mean_ms": round(mean_cold_ms, 4),
            "per_invocation_p50_ms": round(p50, 4),
            "per_invocation_p95_ms": round(p95, 4),
            "invocations": w1_runs,
            "rss_kb": round(med_rss, 2),
        }

    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        full_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=timeout_s,
        check=False,
    )
    wall_ms = (time.perf_counter_ns() - t0) / 1e6
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": f"exit {proc.returncode}: {proc.stderr.strip()[:240]}",
            "wall_ms": round(wall_ms, 4),
            "identity_hash": identity_hash,
            "seed": seed,
            "affinity": affinity_label,
        }
    payload, perr = _parse_json_line(proc.stdout)
    if perr or payload is None:
        return {
            "ok": False,
            "error": perr,
            "wall_ms": round(wall_ms, 4),
            "identity_hash": identity_hash,
            "seed": seed,
            "affinity": affinity_label,
        }

    elapsed_ms = payload.get("elapsed_ms")
    rss_kb = payload.get("rss_kb")
    if not isinstance(elapsed_ms, (int, float)) or not math.isfinite(elapsed_ms) or elapsed_ms <= 0:
        return {
            "ok": False,
            "error": f"invalid elapsed_ms: {elapsed_ms!r}",
            "wall_ms": round(wall_ms, 4),
            "identity_hash": identity_hash,
            "seed": seed,
            "affinity": affinity_label,
        }
    if elapsed_ms > wall_ms * 1.15 + 15.0:
        return {
            "ok": False,
            "error": f"anti-gaming timing sanity fail: elapsed_ms={elapsed_ms} > wall_ms={wall_ms:.2f}",
            "wall_ms": round(wall_ms, 4),
            "identity_hash": identity_hash,
            "seed": seed,
            "affinity": affinity_label,
        }
    if not isinstance(rss_kb, (int, float)) or not math.isfinite(rss_kb) or rss_kb <= 0:
        return {
            "ok": False,
            "error": f"invalid rss_kb: {rss_kb!r}",
            "wall_ms": round(wall_ms, 4),
            "identity_hash": identity_hash,
            "seed": seed,
            "affinity": affinity_label,
        }

    row: Dict[str, Any] = {
        "ok": True,
        "seed": seed,
        "identity_hash": identity_hash,
        "affinity": affinity_label,
        "checksum": payload["checksum"],
        "elapsed_ms": round(float(elapsed_ms), 4),
        "wall_ms": round(wall_ms, 4),
        "rss_kb": round(float(rss_kb), 2),
    }
    # Preserve informative secondary fields when present (e.g., W2 PSS/RSS, W3 RPS, W5 MB/s, W8 LOC).
    for extra in (
        "total_rss_kb",
        "total_pss_kb",
        "per_instance_rss_kb",
        "per_instance_pss_kb",
        "projected_1000_pss_mb",
        "instances",
        "smaps_source",
        "rps",
        "p99_ms",
        "throughput_mb_s",
        "threads",
        "loc",
        "modules",
        "argmax",
    ):
        if extra in payload:
            row[extra] = payload[extra]
    return row


def find_vuro_candidate_cmd(vuro_bin_dir: Path, spec: WorkloadSpec) -> List[str]:
    base_id = "W6" if spec.wid == "W6_pool" else spec.wid
    stem = Path(spec.script).stem
    candidates = [
        vuro_bin_dir / base_id,
        vuro_bin_dir / f"vuro_{base_id}",
        vuro_bin_dir / base_id.lower(),
        vuro_bin_dir / f"vuro_{base_id.lower()}",
        vuro_bin_dir / stem,
    ]
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return [str(p)]
    raise FileNotFoundError(
        f"No executable VURO candidate binary found for {spec.wid} in {vuro_bin_dir} "
        f"(checked: {[c.name for c in candidates]})"
    )


def run_paired_workload(
    spec: WorkloadSpec,
    arm_a_name: str,
    arm_a_cmd: Sequence[str],
    arm_b_name: str,
    arm_b_cmd: Sequence[str],
    mode: str,
    num_pairs: int,
    warmups: int,
    base_seed: int,
    start_order: str,
    identity_hash: str,
    pin_cores: str,
    w1_runs: int,
    threshold: float,
    max_rss_kb: Optional[int] = None,
) -> Dict[str, Any]:
    """Run warmups (recorded & excluded) + N paired ABBA/BAAB fresh-process trials."""
    warmup_rows: List[Dict[str, Any]] = []
    for w_idx in range(warmups):
        w_seed = (base_seed + 1009 * (w_idx + 1)) & 0x7FFFFFFF
        wa = execute_single_trial(spec, arm_a_cmd, mode, w_seed, identity_hash, pin_cores, w1_runs)
        wb = execute_single_trial(spec, arm_b_cmd, mode, w_seed, identity_hash, pin_cores, w1_runs)
        warmup_rows.append({"warmup_idx": w_idx, "seed": w_seed, arm_a_name: wa, arm_b_name: wb})

    schedule = abba_schedule(num_pairs, start_order)
    paired_rows: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    raw_pairs_out: List[Dict[str, Any]] = []

    for p_idx, (first_arm, second_arm) in enumerate(schedule):
        pair_seed = (base_seed + p_idx * 7919) & 0x7FFFFFFF
        if first_arm == "A":
            row_a = execute_single_trial(spec, arm_a_cmd, mode, pair_seed, identity_hash, pin_cores, w1_runs)
            row_b = execute_single_trial(spec, arm_b_cmd, mode, pair_seed, identity_hash, pin_cores, w1_runs)
        else:
            row_b = execute_single_trial(spec, arm_b_cmd, mode, pair_seed, identity_hash, pin_cores, w1_runs)
            row_a = execute_single_trial(spec, arm_a_cmd, mode, pair_seed, identity_hash, pin_cores, w1_runs)

        if row_a.get("ok") and row_b.get("ok"):
            eq_ok, eq_reason = verify_output(spec, row_a, row_b, max_rss_kb=max_rss_kb)
            row_b["correctness_ok"] = eq_ok
            row_b["mismatch_reason"] = None if eq_ok else eq_reason
        else:
            row_b["correctness_ok"] = False
            row_b["mismatch_reason"] = "trial execution failure"

        paired_rows.append((row_a, row_b))
        raw_pairs_out.append(
            {
                "pair_idx": p_idx,
                "order": f"{first_arm}{second_arm}",
                "seed": pair_seed,
                arm_a_name: row_a,
                arm_b_name: row_b,
            }
        )

    stats = compute_paired_stats(
        paired_rows=paired_rows,
        metric_key=spec.primary_metric,
        threshold=threshold,
        contract_target=spec.contract_target,
    )

    # Also summarize secondary metrics (elapsed_ms, wall_ms, rss_kb) for completeness.
    secondary: Dict[str, Any] = {}
    for mkey in ("elapsed_ms", "wall_ms", "rss_kb", "per_instance_pss_kb", "per_instance_rss_kb", "rps", "throughput_mb_s"):
        vals_a = [r[0][mkey] for r in paired_rows if r[0].get("ok") and isinstance(r[0].get(mkey), (int, float))]
        vals_b = [r[1][mkey] for r in paired_rows if r[1].get("ok") and isinstance(r[1].get(mkey), (int, float))]
        if vals_a and vals_b:
            secondary[mkey] = {
                arm_a_name: summarize_single_arm(vals_a),
                arm_b_name: summarize_single_arm(vals_b),
            }

    return {
        "workload": spec.wid,
        "name": spec.name,
        "mode": mode,
        "primary_metric": spec.primary_metric,
        "tolerance_kind": spec.tolerance_kind,
        "rel_tol": spec.rel_tol,
        "contract_target_speedup": spec.contract_target,
        "arm_a": arm_a_name,
        "arm_b": arm_b_name,
        "schedule": "".join(f"{a}{b}" for a, b in schedule),
        "warmups_excluded": warmups,
        "stats": stats,
        "secondary_metrics": secondary,
        "warmup_trials": warmup_rows,
        "raw_pairs": raw_pairs_out,
    }


def _parse_workloads_arg(arg: str) -> List[WorkloadSpec]:
    if arg.strip().lower() == "all":
        return [WORKLOAD_SPECS[w] for w in DEFAULT_WORKLOAD_ORDER]
    out: List[WorkloadSpec] = []
    for tok in arg.split(","):
        k = tok.strip()
        if not k:
            continue
        if k not in WORKLOAD_SPECS:
            raise ValueError(f"Unknown workload '{k}'; valid: {list(WORKLOAD_SPECS.keys())}")
        out.append(WORKLOAD_SPECS[k])
    if not out:
        raise ValueError("No workloads selected")
    return out


def _print_summary_table(receipt: Dict[str, Any]) -> None:
    arm_a = receipt["arm_a"]
    arm_b = receipt["arm_b"]
    header = (
        f"\n{'ID':<8} {'Metric':<11} {arm_a+' mean':>13} {arm_b+' mean':>13} "
        f"{'Geomean':>9} {'95% CI':>19} {'Eq':>4} {'Verdict':<24}"
    )
    print(header)
    print("-" * len(header))
    for wid, wres in receipt["workloads"].items():
        st = wres["stats"]
        ma = st["baseline_stats"]["mean"]
        mb = st["candidate_stats"]["mean"]
        sp = st.get("speedup")
        gm = f"{sp['geomean']:.3f}x" if sp else "n/a"
        ci = f"[{sp['ci95'][0]:.3f}x, {sp['ci95'][1]:.3f}x]" if sp else "n/a"
        eq = "PASS" if st["correctness_passed"] else "FAIL"
        ma_s = f"{ma:.2f}" if ma is not None else "n/a"
        mb_s = f"{mb:.2f}" if mb is not None else "n/a"
        print(f"{wid:<8} {wres['primary_metric']:<11} {ma_s:>13} {mb_s:>13} {gm:>9} {ci:>19} {eq:>4} {st['verdict']:<24}")
    agg = receipt.get("aggregate", {})
    if agg.get("overall_geomean_speedup") is not None:
        print(f"\nOverall geometric mean speedup ({arm_b} vs {arm_a}): {agg['overall_geomean_speedup']:.3f}x")
    print(f"Identity hash: {receipt['identity']['identity_hash'][:16]}... | All parity OK: {agg.get('all_correctness_passed')}")


def run_self_tests() -> int:
    """Comprehensive unit & integration self-tests for statistics, identity, and anti-gaming."""
    # 1. Exact Student-t critical values
    assert abs(student_t_crit_95(2) - 4.3026527) < 1e-5, "df=2 t-crit wrong"
    assert abs(student_t_crit_95(6) - 2.4469118) < 1e-5, "df=6 t-crit wrong"
    assert abs(student_t_crit_95(10) - 2.2281389) < 1e-5, "df=10 t-crit wrong"
    assert abs(student_t_crit_95(30) - 2.0422725) < 1e-5, "df=30 t-crit wrong"
    assert abs(student_t_crit_95(100) - 1.9839715) < 1e-4, "df=100 Cornish-Fisher t-crit wrong"

    # 2. ABBA / BAAB alternation schedules
    assert abba_schedule(4, "ABBA") == [("A", "B"), ("B", "A"), ("A", "B"), ("B", "A")]
    assert abba_schedule(4, "BAAB") == [("B", "A"), ("A", "B"), ("B", "A"), ("A", "B")]

    # 3. Paired statistics decision rules
    def mk_pair(a: float, b: float, ih: str = "id1", eq: bool = True, ih_b: Optional[str] = None):
        return (
            {"ok": True, "elapsed_ms": a, "identity_hash": ih},
            {"ok": True, "elapsed_ms": b, "identity_hash": ih_b or ih, "correctness_ok": eq},
        )

    # 3a. Valid gain clearing 20x threshold
    pairs_gain = [mk_pair(100.0 + i * 0.3, 4.0 + i * 0.01) for i in range(7)]
    st_gain = compute_paired_stats(pairs_gain, "elapsed_ms", threshold=20.0, contract_target=20.0)
    assert st_gain["verdict"] == "VALID_GAIN" and st_gain["valid_gain"] is True
    assert st_gain["speedup"]["ci95"][0] > 20.0 and st_gain["paired_diff"]["excludes_zero"] is True

    # 3b. Noisy interval crossing 0 -> UNCHANGED
    pairs_noisy = [mk_pair(100.0, 95.0), mk_pair(100.0, 106.0), mk_pair(100.0, 98.0), mk_pair(100.0, 103.0)]
    st_noisy = compute_paired_stats(pairs_noisy, "elapsed_ms", threshold=1.02, contract_target=1.02)
    assert st_noisy["verdict"] == "UNCHANGED" and st_noisy["valid_gain"] is False
    assert st_noisy["paired_diff"]["ci95"][0] <= 0.0 <= st_noisy["paired_diff"]["ci95"][1]

    # 3c. Positive CI below threshold -> IMPROVED_BELOW_THRESHOLD
    pairs_small = [mk_pair(100.0, 50.0 + i * 0.1) for i in range(7)]
    st_small = compute_paired_stats(pairs_small, "elapsed_ms", threshold=20.0, contract_target=20.0)
    assert st_small["verdict"] == "IMPROVED_BELOW_THRESHOLD" and st_small["valid_gain"] is False

    # 3d. Candidate slower -> REGRESSED
    pairs_slow = [mk_pair(100.0, 130.0 + i * 0.2) for i in range(7)]
    st_slow = compute_paired_stats(pairs_slow, "elapsed_ms", threshold=1.02, contract_target=1.02)
    assert st_slow["verdict"] == "REGRESSED" and st_slow["valid_gain"] is False

    # 3e. Output mismatch -> REGRESSED even if 50x faster!
    pairs_cheat = [mk_pair(100.0, 2.0, eq=(i != 3)) for i in range(7)]
    st_cheat = compute_paired_stats(pairs_cheat, "elapsed_ms", threshold=20.0, contract_target=20.0)
    assert st_cheat["verdict"] == "REGRESSED" and st_cheat["correctness_passed"] is False

    # 3f. Identity mismatch pairs are discarded, never averaged
    pairs_mix = [mk_pair(100.0, 4.0)] * 5 + [mk_pair(100.0, 500.0, ih="id1", ih_b="id2")] * 2
    st_mix = compute_paired_stats(pairs_mix, "elapsed_ms", threshold=20.0, contract_target=20.0)
    assert st_mix["discarded_identity_mismatch"] == 2
    assert st_mix["n_valid_pairs"] == 5
    assert st_mix["verdict"] == "VALID_GAIN"

    # 4. Anti-gaming equivalence checks (exact, f64, f32, NaN/Inf, RSS budget)
    ok, _ = verify_output(WORKLOAD_SPECS["W1"], {"checksum": "abcd"}, {"checksum": "abcd", "rss_kb": 100})
    assert ok
    ok, _ = verify_output(WORKLOAD_SPECS["W1"], {"checksum": "abcd"}, {"checksum": "abce", "rss_kb": 100})
    assert not ok
    ok, _ = verify_output(WORKLOAD_SPECS["W4"], {"checksum": 1000.0}, {"checksum": 1000.0 + 1e-10, "rss_kb": 100})
    assert ok
    ok, _ = verify_output(WORKLOAD_SPECS["W4"], {"checksum": 1000.0}, {"checksum": 1000.0 + 1e-6, "rss_kb": 100})
    assert not ok
    ok, _ = verify_output(WORKLOAD_SPECS["W7"], {"checksum": 100.0}, {"checksum": 100.0 + 1e-4, "rss_kb": 100})
    assert ok
    ok, _ = verify_output(WORKLOAD_SPECS["W7"], {"checksum": 100.0}, {"checksum": 100.0 + 1e-2, "rss_kb": 100})
    assert not ok
    ok, _ = verify_output(WORKLOAD_SPECS["W7"], {"checksum": 100.0}, {"checksum": float("nan"), "rss_kb": 100})
    assert not ok
    ok, _ = verify_output(WORKLOAD_SPECS["W7"], {"checksum": 100.0}, {"checksum": 100.0, "rss_kb": 5000}, max_rss_kb=1000)
    assert not ok

    # 5. Subprocess fresh-process ABBA smoke test with mock scripts (validates warmup exclusion & mismatch)
    with tempfile.TemporaryDirectory() as tmp:
        mock_a = Path(tmp) / "mock_a.py"
        mock_b = Path(tmp) / "mock_b.py"
        mock_bad = Path(tmp) / "mock_bad.py"
        mock_a.write_text(
            "import json, sys, time\n"
            "seed = sys.argv[sys.argv.index('--seed')+1]\n"
            "time.sleep(0.025)\n"
            "print(json.dumps({'checksum': f'c_{seed}', 'elapsed_ms': 24.0, 'rss_kb': 4096}))\n",
            encoding="utf-8",
        )
        mock_b.write_text(
            "import json, sys, time\n"
            "seed = sys.argv[sys.argv.index('--seed')+1]\n"
            "time.sleep(0.005)\n"
            "print(json.dumps({'checksum': f'c_{seed}', 'elapsed_ms': 4.0, 'rss_kb': 1024}))\n",
            encoding="utf-8",
        )
        mock_bad.write_text(
            "import json, sys\n"
            "print(json.dumps({'checksum': 'tampered', 'elapsed_ms': 1.0, 'rss_kb': 1024}))\n",
            encoding="utf-8",
        )
        res_ok = run_paired_workload(
            spec=WORKLOAD_SPECS["W3"],
            arm_a_name="mock_a",
            arm_a_cmd=[sys.executable, str(mock_a)],
            arm_b_name="mock_b",
            arm_b_cmd=[sys.executable, str(mock_b)],
            mode="fast",
            num_pairs=3,
            warmups=1,
            base_seed=42,
            start_order="ABBA",
            identity_hash="selftest_id",
            pin_cores="none",
            w1_runs=5,
            threshold=3.0,
        )
        assert len(res_ok["warmup_trials"]) == 1
        assert len(res_ok["raw_pairs"]) == 3
        assert res_ok["schedule"] == "ABBAAB"
        assert res_ok["stats"]["verdict"] == "VALID_GAIN"

        res_bad = run_paired_workload(
            spec=WORKLOAD_SPECS["W3"],
            arm_a_name="mock_a",
            arm_a_cmd=[sys.executable, str(mock_a)],
            arm_b_name="mock_bad",
            arm_b_cmd=[sys.executable, str(mock_bad)],
            mode="fast",
            num_pairs=3,
            warmups=0,
            base_seed=42,
            start_order="BAAB",
            identity_hash="selftest_id",
            pin_cores="none",
            w1_runs=5,
            threshold=3.0,
        )
        assert res_bad["schedule"] == "BAABBA"
        assert res_bad["stats"]["verdict"] == "REGRESSED"
        assert res_bad["stats"]["correctness_passed"] is False

    print("runner.py self-test: ALL PASSED (t-crit, ABBA/BAAB, CI decisions, identity filter, anti-gaming, subprocess)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VURO W1-W8 Frozen Oracle Harness (B3_STATS=on)")
    mode_grp = parser.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--baseline-only", action="store_true", help="Measure pinned Node/V8 & Bun baselines in paired ABBA/BAAB trials")
    mode_grp.add_argument("--compare", metavar="VURO_BIN_DIR", help="Compare Node/V8 baseline against VURO binaries in VURO_BIN_DIR")
    mode_grp.add_argument("--self-test", action="store_true", help="Run built-in unit & subprocess self-tests")

    parser.add_argument("--mode", choices=["fast", "full"], default="fast", help="Oracle workload scale (fast or full)")
    parser.add_argument("--workloads", default="all", help="Comma-separated workload IDs (e.g. W1,W4,W6) or 'all'")
    parser.add_argument("--pairs", type=int, default=None, help="Paired ABBA/BAAB trials (default: 3 for fast, 7 for full)")
    parser.add_argument("--warmups", type=int, default=1, help="Warmup runs per arm (recorded and excluded from stats)")
    parser.add_argument("--seed", type=int, default=int(os.environ.get("B3_ORACLE_SEED", "1337")), help="Base seed (also honors B3_ORACLE_SEED)")
    parser.add_argument("--start-order", choices=["ABBA", "BAAB"], default="ABBA", help="Alternation start order")
    parser.add_argument("--w1-runs", type=int, default=None, help="Fresh invocations per W1 trial (default: 30 fast, 200 full)")
    parser.add_argument("--pin-cores", default="auto", help="Linux taskset core pinning: auto, none, or cpulist e.g. 0-7")
    parser.add_argument("--node-bin", default=None, help="Path to pinned Node.js binary")
    parser.add_argument("--bun-bin", default=None, help="Path to pinned Bun binary")
    parser.add_argument("--build-flags", default=os.environ.get("VURO_BUILD_FLAGS", "reference-baseline"), help="Build flags string for identity key")
    parser.add_argument("--source-rev", default=None, help="Explicit git source revision (useful for remote synced workdirs)")
    parser.add_argument("--min-effect", type=float, default=1.02, help="Min effect threshold when not using contract targets")
    parser.add_argument("--max-rss-kb", type=int, default=None, help="Optional peak RSS budget guardrail in KiB")
    parser.add_argument("--output", default=None, help="Path to write JSON receipt")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any workload fails parity or regresses")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    num_pairs = args.pairs if args.pairs is not None else (7 if args.mode == "full" else 3)
    if num_pairs < 2:
        raise ValueError("--pairs must be >= 2 for paired confidence intervals")
    w1_runs = args.w1_runs if args.w1_runs is not None else (200 if args.mode == "full" else 30)

    node_bin = args.node_bin or resolve_default_runtime("node")
    bun_bin = args.bun_bin or resolve_default_runtime("bun")
    specs = _parse_workloads_arg(args.workloads)

    identity = collect_experiment_identity(
        node_bin=node_bin,
        bun_bin=bun_bin,
        build_flags=args.build_flags,
        repo_root=REPO_ROOT,
        source_rev_override=args.source_rev,
    )

    arm_a_name = "v8_node"
    arm_b_name = "bun_jsc" if args.baseline_only else "vuro_candidate"
    vuro_dir = Path(args.compare).resolve() if args.compare else None

    results: Dict[str, Any] = {}
    speedup_vals: List[float] = []
    all_eq_ok = True
    any_regressed = False

    for spec in specs:
        script_path = BENCH_V8_DIR / spec.script
        if not script_path.is_file():
            raise FileNotFoundError(f"Missing reference workload script: {script_path}")

        arm_a_cmd = [node_bin, str(script_path), *spec.extra_args]
        if args.baseline_only:
            arm_b_cmd = [bun_bin, str(script_path), *spec.extra_args]
            threshold = args.min_effect
        else:
            assert vuro_dir is not None
            arm_b_cmd = find_vuro_candidate_cmd(vuro_dir, spec)
            threshold = spec.contract_target

        print(f"[{spec.wid}] Running {args.mode} ({num_pairs} pairs, {args.warmups} warmup, {args.start_order}): {arm_a_name} vs {arm_b_name} ...", flush=True)
        wres = run_paired_workload(
            spec=spec,
            arm_a_name=arm_a_name,
            arm_a_cmd=arm_a_cmd,
            arm_b_name=arm_b_name,
            arm_b_cmd=arm_b_cmd,
            mode=args.mode,
            num_pairs=num_pairs,
            warmups=args.warmups,
            base_seed=args.seed,
            start_order=args.start_order,
            identity_hash=identity["identity_hash"],
            pin_cores=args.pin_cores,
            w1_runs=w1_runs,
            threshold=threshold,
            max_rss_kb=args.max_rss_kb,
        )
        results[spec.wid] = wres
        st = wres["stats"]
        if not st["correctness_passed"]:
            all_eq_ok = False
        if st["verdict"] == "REGRESSED":
            any_regressed = True
        if st.get("speedup") and st["speedup"]["geomean"] > 0:
            speedup_vals.append(st["speedup"]["geomean"])

    overall_gm = math.exp(statistics.fmean(math.log(v) for v in speedup_vals)) if speedup_vals else None

    receipt: Dict[str, Any] = {
        "schema_version": "vuro-oracle-receipt/v1",
        "b3_stats": "on",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_kind": "baseline_only" if args.baseline_only else "compare",
        "mode": args.mode,
        "pairs": num_pairs,
        "warmups": args.warmups,
        "start_order": args.start_order,
        "base_seed": args.seed,
        "w1_runs_per_trial": w1_runs,
        "arm_a": arm_a_name,
        "arm_b": arm_b_name,
        "identity": identity,
        "workloads": results,
        "aggregate": {
            "workloads_count": len(results),
            "all_correctness_passed": all_eq_ok,
            "any_regressed": any_regressed,
            "overall_geomean_speedup": round(overall_gm, 6) if overall_gm is not None else None,
        },
    }

    _print_summary_table(receipt)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"Saved receipt -> {out_path}")

    if args.strict and (not all_eq_ok or (not args.baseline_only and any_regressed)):
        return 2
    if not all_eq_ok:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
