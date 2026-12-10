//! End-to-end V8 (Node v22) vs VURO MLIR-20 differential fuzzing oracle, C/JS harness
//! synthesis, parallel native ELF compilation, parity verification, and JSON receipt emitter.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use vuro_hir::{HirFunction, HirProgram, HirType};
use vuro_mlir_backend::types::param_is_by_ptr;
use vuro_mlir_backend::{
    compile_sources_to_mlir, compile_workspace_parallel, mangle_fn_name, verify_mlir_syntax,
    BuildMode, DriverConfig, EmitOptions, RuntimeLibs, Toolchain,
};
use vuro_ts_migrate::{migrate_and_verify, MigrationOptions};

use crate::gen::{BoolMaskMode, ColDataKind, FuzzCase, InputArg, OutputKind, ProgramFamily};

/// Maximum relative error tolerated for `f64` differential parity.
pub const DEFAULT_F64_REL_TOL: f64 = 1e-10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerMode { Structural, Native, Auto }

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub mode: RunnerMode,
    pub jobs: usize,
    pub f64_rel_tol: f64,
    pub keep_temps: bool,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        Self { mode: RunnerMode::Auto, jobs: cpus.clamp(1, 16), f64_rel_tol: DEFAULT_F64_REL_TOL, keep_temps: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DiffValue { Int(i128), F64(f64) }
impl DiffValue {
    pub fn display_str(&self) -> String {
        match self { Self::Int(v) => format!("{v}"), Self::F64(v) => format!("{v:.15e}") }
    }
}

#[derive(Debug, Clone)]
pub struct StructuralInfo {
    pub vuro_source: String,
    pub mlir_bytes: usize,
    pub soa_promotions: usize,
    pub mangled_entry: String,
    pub entry_sig_c: EntryAbi,
}

#[derive(Debug, Clone)]
pub struct EntryAbi {
    pub ret_ty: HirType,
    pub params: Vec<(HirType, bool)>,
    pub struct_col_types: BTreeMap<String, Vec<HirType>>,
}

#[derive(Debug, Clone)]
pub struct CaseOutcome {
    pub seed: u64,
    pub family: ProgramFamily,
    pub variant: String,
    pub output_kind: OutputKind,
    pub is_compute: bool,
    pub structural_ok: bool,
    pub native_executed: bool,
    pub parity_ok: bool,
    pub soa_promotions: usize,
    pub mlir_bytes: usize,
    pub compile_ms: f64,
    pub v8_value: Option<DiffValue>,
    pub vuro_value: Option<DiffValue>,
    pub abs_err: Option<f64>,
    pub rel_err: Option<f64>,
    pub v8_ms: Option<f64>,
    pub vuro_ms: Option<f64>,
    pub speedup: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SpeedupStats {
    pub compute_cases: usize,
    pub median_speedup: f64,
    pub geomean_speedup: f64,
    pub mean_speedup: f64,
    pub min_speedup: f64,
    pub max_speedup: f64,
    pub total_v8_ms: f64,
    pub total_vuro_ms: f64,
}

#[derive(Debug, Clone)]
pub struct FuzzReceipt {
    pub schema_version: String,
    pub execution_mode: String,
    pub host_os: String,
    pub host_arch: String,
    pub node_version: Option<String>,
    pub mlir_opt_path: Option<String>,
    pub start_seed: u64,
    pub end_seed_exclusive: u64,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub mismatch_count: usize,
    pub f64_rel_tol: f64,
    pub total_wall_ms: f64,
    pub speedup: SpeedupStats,
    pub family_counts: BTreeMap<String, usize>,
    pub family_geomean_speedup: BTreeMap<String, f64>,
    pub outcomes: Vec<CaseOutcome>,
}

/// Checks exact integer parity (`0` diff required).
pub fn check_int_parity(v8: i128, vuro: i128) -> (bool, u128) {
    let diff = v8.abs_diff(vuro);
    (diff == 0, diff)
}

/// Checks strict `f64` parity (`<= max_rel_err` relative error; finite values required).
pub fn check_f64_parity(v8: f64, vuro: f64, max_rel_err: f64) -> (bool, f64, f64) {
    if !v8.is_finite() || !vuro.is_finite() { return (false, f64::INFINITY, f64::INFINITY); }
    let abs_err = (v8 - vuro).abs();
    let denom = v8.abs().max(vuro.abs());
    let rel_err = if denom <= 1e-12 { abs_err } else { abs_err / denom };
    (rel_err <= max_rel_err, abs_err, rel_err)
}

/// Discovers Node.js v22+ binary, preferring `VURO_NODE`, `~/opt/node22/bin/node`, and `~/.nvm`.
pub fn discover_node() -> Option<(PathBuf, String)> {
    let mut cands = Vec::new();
    if let Ok(v) = env::var("VURO_NODE") {
        let t = v.trim();
        if !t.is_empty() { cands.push(PathBuf::from(t)); }
    }
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        cands.push(h.join("opt/node22/bin/node"));
        cands.push(h.join(".nvm/versions/node/v22.14.0/bin/node"));
    }
    cands.push(PathBuf::from("node"));
    for cand in cands {
        if let Ok(out) = Command::new(&cand).arg("--version").output() {
            if out.status.success() {
                let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let major: u32 = ver.trim_start_matches('v').split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0);
                if major >= 22 { return Some((cand, ver)); }
            }
        }
    }
    None
}

/// Runs TS -> `vuro-ts-migrate` -> `vuro-frontend` -> `vuro-hir` -> `vuro-mlir-backend` structural check.
pub fn run_case_structural(case: &FuzzCase) -> Result<StructuralInfo, String> {
    let opts = MigrationOptions { source_name: format!("seed_{}.ts", case.seed), module_path: case.module_path.clone() };
    let mig = migrate_and_verify(&case.ts_source, &opts);
    if mig.has_unsupported_dynamic() {
        return Err(format!("seed {} unexpected dynamic constructs: {:?}", case.seed, mig.report.unsupported_dynamic_constructs));
    }
    let ver = mig.verification.as_ref().ok_or("missing migration verification")?;
    if !ver.ok || ver.error_count != 0 || !mig.report.verified {
        return Err(format!("seed {} ({}) frontend errors ({}):\n{}\n--- .vuro ---\n{}", case.seed, case.variant, ver.error_count, ver.diagnostics_summary.join("\n"), mig.vuro_source));
    }
    if case.expect_soa_promotion && mig.report.soa_promotions.is_empty() {
        return Err(format!("seed {} ({}) expected Table<T> SoA promotion", case.seed, case.variant));
    }
    let (hir, mlir) = compile_sources_to_mlir(vec![(format!("seed_{}.vuro", case.seed), mig.vuro_source.clone())], &EmitOptions::default())
        .map_err(|e| format!("seed {} HIR/MLIR failed:\n{e}", case.seed))?;
    verify_mlir_syntax(&mlir).map_err(|e| format!("seed {} MLIR verify failed:\n{e}", case.seed))?;
    let (mangled_entry, entry_sig_c) = extract_entry_abi(&hir, &case.entry_fn)?;
    Ok(StructuralInfo { vuro_source: mig.vuro_source, mlir_bytes: mlir.len(), soa_promotions: mig.report.soa_promotions.len(), mangled_entry, entry_sig_c })
}

fn extract_entry_abi(hir: &HirProgram, entry_fn: &str) -> Result<(String, EntryAbi), String> {
    let func: &HirFunction = hir.functions.iter().find(|f| f.name == entry_fn).ok_or_else(|| format!("entry `{entry_fn}` missing in HIR"))?;
    let params = func.params.iter().map(|&pid| { let l = &func.locals[pid.index()]; (l.ty.clone(), l.param_attrs.is_inout) }).collect();
    let struct_col_types = hir.struct_layouts.iter().map(|s| (s.name.clone(), s.fields.iter().map(|f| f.ty.clone()).collect())).collect();
    Ok((mangle_fn_name(func), EntryAbi { ret_ty: func.ret_type.clone(), params, struct_col_types }))
}

/// Runs the full differential fuzzing suite (parallel compile + sequential V8 vs VURO execution).
pub fn run_suite(cases: &[FuzzCase], config: &RunnerConfig) -> Result<FuzzReceipt, String> {
    let wall_t0 = Instant::now();
    let toolchain = Toolchain::discover().ok();
    let node_info = discover_node();
    let run_native = match config.mode {
        RunnerMode::Structural => false,
        RunnerMode::Native => {
            if toolchain.is_none() { return Err("Native mode requires mlir-opt-20 + clang-20 toolchain".into()); }
            if node_info.is_none() { return Err("Native mode requires Node.js v22+ (set VURO_NODE)".into()); }
            true
        }
        RunnerMode::Auto => toolchain.is_some() && node_info.is_some(),
    };
    if run_native { let _ = RuntimeLibs::discover(); }

    let work_root = make_temp_dir("diff_fuzz")?;
    let slots: Vec<Mutex<Option<CompiledSlot>>> = (0..cases.len()).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);
    let workers = config.jobs.max(1).min(cases.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let (cases_r, slots_r, cur_r, root_r) = (cases, &slots, &cursor, &work_root);
            scope.spawn(move || loop {
                let idx = cur_r.fetch_add(1, Ordering::Relaxed);
                if idx >= cases_r.len() { break; }
                *slots_r[idx].lock().unwrap() = Some(prepare_case(&cases_r[idx], root_r, run_native));
            });
        }
    });

    let mut outcomes = Vec::with_capacity(cases.len());
    for (idx, case) in cases.iter().enumerate() {
        let slot = slots[idx].lock().unwrap().take().expect("missing compiled slot");
        let outcome = if !run_native {
            match slot.structural {
                Ok(info) => CaseOutcome {
                    seed: case.seed, family: case.family, variant: case.variant.clone(), output_kind: case.output_kind,
                    is_compute: case.is_compute, structural_ok: true, native_executed: false, parity_ok: true,
                    soa_promotions: info.soa_promotions, mlir_bytes: info.mlir_bytes, compile_ms: slot.compile_ms,
                    v8_value: None, vuro_value: None, abs_err: None, rel_err: None, v8_ms: None, vuro_ms: None, speedup: None, error: None,
                },
                Err(e) => failed_outcome(case, false, false, slot.compile_ms, e),
            }
        } else {
            execute_and_compare(case, slot, &node_info.as_ref().unwrap().0, config.f64_rel_tol)
        };
        outcomes.push(outcome);
    }
    if !config.keep_temps { let _ = fs::remove_dir_all(&work_root); }

    let passed_cases = outcomes.iter().filter(|o| o.structural_ok && o.parity_ok).count();
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut fam_sp: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for o in &outcomes {
        *family_counts.entry(o.family.as_str().into()).or_insert(0) += 1;
        if o.is_compute { if let Some(sp) = o.speedup { fam_sp.entry(o.family.as_str().into()).or_default().push(sp); } }
    }
    let family_geomean_speedup = fam_sp.into_iter().map(|(k, v)| (k, geomean(&v))).collect();
    let start_seed = cases.first().map(|c| c.seed).unwrap_or(0);
    let end_seed_exclusive = cases.last().map(|c| c.seed + 1).unwrap_or(start_seed);

    Ok(FuzzReceipt {
        schema_version: "vuro-diff-fuzz-receipt/v1".into(),
        execution_mode: if run_native { "native_v8_vs_vuro_elf" } else { "structural_ts_vuro_hir_mlir" }.into(),
        host_os: env::consts::OS.into(), host_arch: env::consts::ARCH.into(),
        node_version: node_info.map(|(_, v)| v), mlir_opt_path: toolchain.map(|tc| tc.mlir_opt.display().to_string()),
        start_seed, end_seed_exclusive, total_cases: outcomes.len(), passed_cases,
        mismatch_count: outcomes.len() - passed_cases, f64_rel_tol: config.f64_rel_tol,
        total_wall_ms: wall_t0.elapsed().as_secs_f64() * 1000.0, speedup: compute_speedup_stats(&outcomes),
        family_counts, family_geomean_speedup, outcomes,
    })
}

struct CompiledSlot {
    structural: Result<StructuralInfo, String>,
    compile_ms: f64,
    v8_driver_path: Option<PathBuf>,
    vuro_elf_path: Option<PathBuf>,
    compile_err: Option<String>,
}

fn prepare_case(case: &FuzzCase, root: &Path, compile_native: bool) -> CompiledSlot {
    let t0 = Instant::now();
    let structural = run_case_structural(case);
    if !compile_native {
        return CompiledSlot { structural, compile_ms: t0.elapsed().as_secs_f64() * 1000.0, v8_driver_path: None, vuro_elf_path: None, compile_err: None };
    }
    let info = match structural {
        Ok(i) => i,
        Err(e) => return CompiledSlot { structural: Err(e), compile_ms: t0.elapsed().as_secs_f64() * 1000.0, v8_driver_path: None, vuro_elf_path: None, compile_err: None },
    };
    let case_dir = root.join(format!("seed_{:04}", case.seed));
    let build_step = (|| -> Result<(PathBuf, PathBuf), String> {
        fs::create_dir_all(&case_dir).map_err(|e| format!("mkdir {}: {e}", case_dir.display()))?;
        let (ts_p, drv_p, c_p, elf_p) = (case_dir.join("case.mts"), case_dir.join("driver.mts"), case_dir.join("harness.c"), case_dir.join(format!("seed_{:04}.elf", case.seed)));
        let c_src = generate_c_harness(case, &info.mangled_entry, &info.entry_sig_c)?;
        fs::write(&ts_p, &case.ts_source).and_then(|_| fs::write(&drv_p, generate_v8_driver(case))).and_then(|_| fs::write(&c_p, c_src)).map_err(|e| format!("write harness: {e}"))?;
        let mut drv = DriverConfig::for_executable(elf_p.clone(), BuildMode::Release, None)?;
        drv.threads = 1;
        drv.extra_c_files = vec![c_p];
        compile_workspace_parallel(vec![(format!("seed_{}.vuro", case.seed), info.vuro_source.clone())], &drv)?;
        Ok((drv_p, elf_p))
    })();
    let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match build_step {
        Ok((drv_p, elf_p)) => CompiledSlot { structural: Ok(info), compile_ms, v8_driver_path: Some(drv_p), vuro_elf_path: Some(elf_p), compile_err: None },
        Err(e) => CompiledSlot { structural: Ok(info), compile_ms, v8_driver_path: None, vuro_elf_path: None, compile_err: Some(e) },
    }
}

fn run_oracle_cmd(mut cmd: Command, label: &str, expected: OutputKind) -> Result<(DiffValue, f64), String> {
    let out = cmd.output().map_err(|e| format!("spawn {label}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{label} exited {}: {}", out.status, String::from_utf8_lossy(&out.stderr)));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_oracle_stdout(&stdout, expected).map_err(|e| format!("parse {label} stdout ({e}): `{stdout}`"))
}

fn execute_and_compare(case: &FuzzCase, slot: CompiledSlot, node_bin: &Path, f64_rel_tol: f64) -> CaseOutcome {
    let info = match slot.structural {
        Ok(i) => i,
        Err(e) => return failed_outcome(case, false, false, slot.compile_ms, e),
    };
    if let Some(err) = slot.compile_err { return failed_outcome(case, true, false, slot.compile_ms, err); }
    let (Some(driver_path), Some(elf_path)) = (slot.v8_driver_path, slot.vuro_elf_path) else {
        return failed_outcome(case, true, false, slot.compile_ms, "missing compiled artifacts".into());
    };

    let mut v8_cmd = Command::new(node_bin);
    v8_cmd.args(["--experimental-strip-types", "--no-warnings"]).arg(&driver_path);
    let (v8_val, v8_ms) = match run_oracle_cmd(v8_cmd, "Node.js V8", case.output_kind) {
        Ok(v) => v,
        Err(e) => return failed_outcome(case, true, true, slot.compile_ms, e),
    };
    let (vuro_val, vuro_ms) = match run_oracle_cmd(Command::new(&elf_path), "VURO ELF", case.output_kind) {
        Ok(v) => v,
        Err(e) => return failed_outcome(case, true, true, slot.compile_ms, e),
    };

    let (parity_ok, abs_err, rel_err, err_msg) = match (v8_val, vuro_val) {
        (DiffValue::Int(a), DiffValue::Int(b)) => {
            let (ok, d) = check_int_parity(a, b);
            (ok, d as f64, if ok { 0.0 } else { 1.0 }, if ok { None } else { Some(format!("INT mismatch: v8={a}, vuro={b}, diff={d}")) })
        }
        (DiffValue::F64(a), DiffValue::F64(b)) => {
            let (ok, ae, re) = check_f64_parity(a, b, f64_rel_tol);
            (ok, ae, re, if ok { None } else { Some(format!("F64 mismatch: v8={a:.17e}, vuro={b:.17e}, abs={ae:.3e}, rel={re:.3e} > {f64_rel_tol:.1e}")) })
        }
        _ => (false, f64::INFINITY, f64::INFINITY, Some("output kind mismatch".into())),
    };

    let speedup = Some(if vuro_ms > 0.0 && v8_ms > 0.0 { v8_ms / vuro_ms } else if v8_ms > 0.0 { v8_ms / 1e-6 } else { 1.0 });
    CaseOutcome {
        seed: case.seed, family: case.family, variant: case.variant.clone(), output_kind: case.output_kind,
        is_compute: case.is_compute, structural_ok: true, native_executed: true, parity_ok,
        soa_promotions: info.soa_promotions, mlir_bytes: info.mlir_bytes, compile_ms: slot.compile_ms,
        v8_value: Some(v8_val), vuro_value: Some(vuro_val), abs_err: Some(abs_err), rel_err: Some(rel_err),
        v8_ms: Some(v8_ms), vuro_ms: Some(vuro_ms), speedup, error: err_msg,
    }
}

fn failed_outcome(case: &FuzzCase, structural_ok: bool, native_executed: bool, compile_ms: f64, error: String) -> CaseOutcome {
    CaseOutcome {
        seed: case.seed, family: case.family, variant: case.variant.clone(), output_kind: case.output_kind,
        is_compute: case.is_compute, structural_ok, native_executed, parity_ok: false, soa_promotions: 0,
        mlir_bytes: 0, compile_ms, v8_value: None, vuro_value: None, abs_err: None, rel_err: None,
        v8_ms: None, vuro_ms: None, speedup: None, error: Some(error),
    }
}

fn parse_oracle_stdout(stdout: &str, expected: OutputKind) -> Result<(DiffValue, f64), String> {
    for line in stdout.lines().rev() {
        let (mut val_tok, mut ms_tok) = (None, None);
        for part in line.split_whitespace() {
            if let Some(v) = part.strip_prefix("RESULT_INT=") { if expected == OutputKind::IntExact { val_tok = Some(v); } }
            else if let Some(v) = part.strip_prefix("RESULT_F64=") { if expected == OutputKind::F64 { val_tok = Some(v); } }
            else if let Some(m) = part.strip_prefix("ELAPSED_MS=") { ms_tok = Some(m); }
        }
        if let (Some(vs), Some(ms)) = (val_tok, ms_tok) {
            let elapsed: f64 = ms.parse().map_err(|e| format!("bad ELAPSED_MS `{ms}`: {e}"))?;
            let dv = match expected {
                OutputKind::IntExact => DiffValue::Int(vs.parse().map_err(|e| format!("bad RESULT_INT `{vs}`: {e}"))?),
                OutputKind::F64 => DiffValue::F64(vs.parse().map_err(|e| format!("bad RESULT_F64 `{vs}`: {e}"))?),
            };
            return Ok((dv, elapsed));
        }
    }
    Err("missing RESULT_*/ELAPSED_MS line".into())
}

// ============================================================================
// Bit-Identical Node.js (V8) & C (VURO ELF) Harness Generators
// ============================================================================

fn has_mutated_arg(args: &[InputArg]) -> bool {
    args.iter().any(|a| matches!(a, InputArg::Table { mutated: true, .. } | InputArg::SliceF64 { mutated: true, .. } | InputArg::SliceI32 { mutated: true, .. }))
}

fn generate_v8_driver(case: &FuzzCase) -> String {
    let mut o = String::with_capacity(2048);
    let _ = writeln!(o, "import {{ performance }} from \"node:perf_hooks\";\nimport {{ {} }} from \"./case.mts\";", case.entry_fn);
    o.push_str(
        "function makeRng(seed: number) {\n  let state = (seed >>> 0) || 0x9e3779b9;\n\
         \x20 function nextU32(): number { state = (state + 0x9e3779b9) >>> 0; let z = state; z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0; z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0; return (z ^ (z >>> 16)) >>> 0; }\n\
         \x20 function nextFloat(): number { return (nextU32() >>> 8) * (1 / 16777216); }\n\
         \x20 return { nextU32, nextFloat };\n}\n"
    );
    let mut res_slot = None;
    let _ = writeln!(o, "function buildInputs() {{\n  const rng = makeRng({});", case.input_seed);
    for (idx, arg) in case.args.iter().enumerate() {
        match arg {
            InputArg::Table { len, cols, .. } => {
                let fields: Vec<String> = cols.iter().map(|c| {
                    let e = match c.kind {
                        ColDataKind::Bool(BoolMaskMode::AllFalse) => "false".into(),
                        ColDataKind::Bool(BoolMaskMode::AllTrue) => "true".into(),
                        ColDataKind::Bool(BoolMaskMode::Pct25) => "(rng.nextU32() & 3) === 0".into(),
                        ColDataKind::Bool(BoolMaskMode::Pct50) => "(rng.nextU32() & 1) === 0".into(),
                        ColDataKind::Bool(BoolMaskMode::Pct75) => "(rng.nextU32() & 3) !== 0".into(),
                        ColDataKind::F64Range { min, span } => format!("({min:?} + rng.nextFloat() * {span:?})"),
                    };
                    format!("{}: {e}", c.name)
                }).collect();
                let _ = writeln!(o, "  const arg{idx} = new Array({len});\n  for (let i = 0; i < {len}; i++) arg{idx}[i] = {{ {} }};", fields.join(", "));
            }
            InputArg::SliceF64 { len, min, span, .. } => {
                let _ = writeln!(o, "  const arg{idx} = new Float64Array({len});\n  for (let i = 0; i < {len}; i++) arg{idx}[i] = {min:?} + rng.nextFloat() * {span:?};");
            }
            InputArg::SliceI32 { init_vals, result_slot, .. } => {
                let elems: Vec<String> = init_vals.iter().map(ToString::to_string).collect();
                let _ = writeln!(o, "  const arg{idx} = new Int32Array([{}]);", elems.join(", "));
                if let Some(s) = result_slot { res_slot = Some((idx, *s)); }
            }
            InputArg::ScalarF64(v) => { let _ = writeln!(o, "  const arg{idx} = {v:?};"); }
            InputArg::ScalarI64(v) => { let _ = writeln!(o, "  const arg{idx} = {v};"); }
        }
    }
    let anames: Vec<String> = (0..case.args.len()).map(|i| format!("arg{i}")).collect();
    let cargs: Vec<String> = (0..case.args.len()).map(|i| format!("inp[{i}]")).collect();
    let call = format!("{}({})", case.entry_fn, cargs.join(", "));
    let repop = if has_mutated_arg(&case.args) { "  inp = buildInputs();\n" } else { "" };
    let _ = writeln!(o, "  return [{}] as const;\n}}\nlet inp = buildInputs(); let result = 0;", anames.join(", "));
    if let Some((ai, slot)) = res_slot {
        let _ = writeln!(o, "for (let w = 0; w < 2; w++) {{\n{repop}  {call}; result = inp[{ai}][{slot}];\n}}");
        let _ = writeln!(o, "let bestMs = 1e30;\nfor (let r = 0; r < {}; r++) {{\n{repop}  const t0 = performance.now(); {call}; const t1 = performance.now(); result = inp[{ai}][{slot}]; if (t1 - t0 < bestMs) bestMs = t1 - t0;\n}}", case.runs);
    } else {
        let _ = writeln!(o, "for (let w = 0; w < 2; w++) {{\n{repop}  result = {call};\n}}");
        let _ = writeln!(o, "let bestMs = 1e30;\nfor (let r = 0; r < {}; r++) {{\n{repop}  const t0 = performance.now(); result = {call}; const t1 = performance.now(); if (t1 - t0 < bestMs) bestMs = t1 - t0;\n}}", case.runs);
    }
    match case.output_kind {
        OutputKind::IntExact => { let _ = writeln!(o, "console.log(`RESULT_INT=${{Math.trunc(result)}} ELAPSED_MS=${{bestMs.toFixed(6)}}`);"); }
        OutputKind::F64 => { let _ = writeln!(o, "console.log(`RESULT_F64=${{Number(result).toPrecision(17)}} ELAPSED_MS=${{bestMs.toFixed(6)}}`);"); }
    }
    o
}

fn c_param_type(ty: &HirType, is_inout: bool) -> Result<&'static str, String> {
    let bp = param_is_by_ptr(ty, is_inout);
    Ok(match ty {
        HirType::SoaTable(_) => "VuroSoaTable *",
        HirType::F64 => if bp { "double *" } else { "double" },
        HirType::F32 => if bp { "float *" } else { "float" },
        HirType::I64 => if bp { "int64_t *" } else { "int64_t" },
        HirType::U64 => if bp { "uint64_t *" } else { "uint64_t" },
        HirType::I32 => if bp { "int32_t *" } else { "int32_t" },
        HirType::U32 => if bp { "uint32_t *" } else { "uint32_t" },
        HirType::Bool => if bp { "bool *" } else { "bool" },
        HirType::Slice(i) => match i.as_ref() {
            HirType::F64 => if bp { "VuroSliceF64 *" } else { "VuroSliceF64" },
            HirType::I32 => if bp { "VuroSliceI32 *" } else { "VuroSliceI32" },
            o => return Err(format!("unsupported Slice elem: {o:?}")),
        },
        o => return Err(format!("unsupported param type: {o:?}")),
    })
}

fn c_ret_type(ty: &HirType) -> Result<&'static str, String> {
    Ok(match ty {
        HirType::Void => "void", HirType::F64 => "double", HirType::F32 => "float",
        HirType::I64 => "int64_t", HirType::U64 => "uint64_t", HirType::I32 => "int32_t",
        HirType::U32 => "uint32_t", HirType::Bool => "bool",
        o => return Err(format!("unsupported return type: {o:?}")),
    })
}

fn vuro_col_enum_c(ty: &HirType) -> &'static str {
    match ty {
        HirType::Bool => "VURO_COL_BOOL", HirType::F64 => "VURO_COL_F64", HirType::F32 => "VURO_COL_F32",
        HirType::I64 => "VURO_COL_I64", HirType::I32 => "VURO_COL_I32", HirType::U64 => "VURO_COL_U64",
        HirType::U32 => "VURO_COL_U32", _ => "VURO_COL_F64",
    }
}

fn generate_c_harness(case: &FuzzCase, mangled_entry: &str, abi: &EntryAbi) -> Result<String, String> {
    if abi.params.len() != case.args.len() {
        return Err(format!("seed {} ABI param count mismatch ({} vs {})", case.seed, abi.params.len(), case.args.len()));
    }
    let mut o = String::with_capacity(3072);
    o.push_str(
        "#include <math.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include \"vuro_rt.h\"\n\
         extern uint64_t vuro_pal_now_ns(void);\n\
         typedef struct { double *ptr; int64_t len; } VuroSliceF64;\n\
         typedef struct { int32_t *ptr; int64_t len; } VuroSliceI32;\n\
         typedef struct { uint32_t state; } SplitMix32;\n\
         static inline uint32_t rng_next_u32(SplitMix32 *r) { r->state += 0x9e3779b9u; uint32_t z = r->state; z = (z ^ (z >> 16)) * 0x85ebca6bu; z = (z ^ (z >> 13)) * 0xc2b2ae35u; return z ^ (z >> 16); }\n\
         static inline double rng_next_float(SplitMix32 *r) { return (double)(rng_next_u32(r) >> 8) * (1.0 / 16777216.0); }\n"
    );

    let pdecls: Vec<String> = abi.params.iter().enumerate().map(|(i, (ty, io))| Ok(format!("{} p{i}", c_param_type(ty, *io)?))).collect::<Result<_, String>>()?;
    let _ = writeln!(o, "extern {} {mangled_entry}({});", c_ret_type(&abi.ret_ty)?, pdecls.join(", "));

    let (mut pop_params, mut pop_body) = (Vec::new(), format!("    SplitMix32 rng = {{ {}u ? {}u : 0x9e3779b9u }}; (void)rng;\n", case.input_seed, case.input_seed));
    for (idx, arg) in case.args.iter().enumerate() {
        match arg {
            InputArg::Table { len, cols, .. } => {
                pop_params.push(format!("VuroSoaTable *arg{idx}"));
                if *len > 0 {
                    for (ci, c) in cols.iter().enumerate() {
                        let decl = if matches!(c.kind, ColDataKind::Bool(_)) { format!("uint8_t *a{idx}_c{ci} = (uint8_t *)") } else { format!("double *a{idx}_c{ci} = (double *)") };
                        let _ = writeln!(pop_body, "    {decl}vuro_soa_table_col_ptr(arg{idx}, {ci});");
                    }
                    let _ = writeln!(pop_body, "    for (size_t i = 0; i < {len}u; i++) {{");
                    for (ci, c) in cols.iter().enumerate() {
                        let rhs = match c.kind {
                            ColDataKind::Bool(BoolMaskMode::AllFalse) => "0u".into(),
                            ColDataKind::Bool(BoolMaskMode::AllTrue) => "1u".into(),
                            ColDataKind::Bool(BoolMaskMode::Pct25) => "(uint8_t)((rng_next_u32(&rng) & 3u) == 0u ? 1u : 0u)".into(),
                            ColDataKind::Bool(BoolMaskMode::Pct50) => "(uint8_t)((rng_next_u32(&rng) & 1u) == 0u ? 1u : 0u)".into(),
                            ColDataKind::Bool(BoolMaskMode::Pct75) => "(uint8_t)((rng_next_u32(&rng) & 3u) != 0u ? 1u : 0u)".into(),
                            ColDataKind::F64Range { min, span } => format!("{min:?} + rng_next_float(&rng) * {span:?}"),
                        };
                        let _ = writeln!(pop_body, "        a{idx}_c{ci}[i] = {rhs};");
                    }
                    let _ = writeln!(pop_body, "    }}");
                } else { let _ = writeln!(pop_body, "    (void)arg{idx};"); }
            }
            InputArg::SliceF64 { len, min, span, .. } => {
                pop_params.push(format!("double *arg{idx}_buf"));
                let _ = writeln!(pop_body, "    for (size_t i = 0; i < {len}u; i++) arg{idx}_buf[i] = {min:?} + rng_next_float(&rng) * {span:?};");
            }
            InputArg::SliceI32 { init_vals, .. } => {
                pop_params.push(format!("int32_t *arg{idx}_buf"));
                for (si, &v) in init_vals.iter().enumerate() { let _ = writeln!(pop_body, "    arg{idx}_buf[{si}] = {v};"); }
            }
            InputArg::ScalarF64(_) | InputArg::ScalarI64(_) => {}
        }
    }
    let pop_sig = if pop_params.is_empty() { "void".into() } else { pop_params.join(", ") };
    let _ = writeln!(o, "static void populate_inputs({pop_sig}) {{\n{pop_body}}}\nint main(void) {{");

    let (mut pop_args, mut call_args, mut cleanup, mut res_slot) = (Vec::new(), Vec::new(), String::new(), None);
    for (idx, (arg, (pty, is_inout))) in case.args.iter().zip(&abi.params).enumerate() {
        let bp = param_is_by_ptr(pty, *is_inout);
        match arg {
            InputArg::Table { struct_name, len, cols, .. } => {
                let ce: Vec<&str> = abi.struct_col_types.get(struct_name)
                    .map(|v| v.iter().map(vuro_col_enum_c).collect())
                    .unwrap_or_else(|| cols.iter().map(|c| if matches!(c.kind, ColDataKind::Bool(_)) { "VURO_COL_BOOL" } else { "VURO_COL_F64" }).collect());
                let _ = writeln!(o, "    const uint32_t sch_{idx}[{}] = {{ {} }};", ce.len(), ce.join(", "));
                let _ = writeln!(o, "    VuroSoaTable *arg{idx} = vuro_soa_table_create(sch_{idx}, {}u, {len}u);", ce.len());
                let _ = writeln!(o, "    if (!arg{idx} || !vuro_soa_table_resize(arg{idx}, {len}u)) return 1;");
                pop_args.push(format!("arg{idx}")); call_args.push(format!("arg{idx}"));
                let _ = writeln!(cleanup, "    vuro_soa_table_destroy(arg{idx});");
            }
            InputArg::SliceF64 { len, .. } => {
                let _ = writeln!(o, "    double *arg{idx}_buf = vuro_soa_alloc_col_f64({len}u); if (!arg{idx}_buf) return 1;");
                let _ = writeln!(o, "    VuroSliceF64 arg{idx} = {{ arg{idx}_buf, (int64_t){len}u }};");
                pop_args.push(format!("arg{idx}_buf"));
                call_args.push(if bp { format!("&arg{idx}") } else { format!("arg{idx}") });
                let _ = writeln!(cleanup, "    vuro_soa_free_col(arg{idx}_buf);");
            }
            InputArg::SliceI32 { init_vals, result_slot, .. } => {
                let n = init_vals.len().max(1);
                let _ = writeln!(o, "    int32_t arg{idx}_buf[{n}]; VuroSliceI32 arg{idx} = {{ arg{idx}_buf, (int64_t){n} }};");
                pop_args.push(format!("arg{idx}_buf"));
                call_args.push(if bp { format!("&arg{idx}") } else { format!("arg{idx}") });
                if let Some(s) = result_slot { res_slot = Some((idx, *s)); }
            }
            InputArg::ScalarF64(v) => {
                let _ = writeln!(o, "    double arg{idx} = {v:?};");
                call_args.push(if bp { format!("&arg{idx}") } else { format!("arg{idx}") });
            }
            InputArg::ScalarI64(v) => {
                let _ = writeln!(o, "    int64_t arg{idx} = {v}LL;");
                call_args.push(if bp { format!("&arg{idx}") } else { format!("arg{idx}") });
            }
        }
    }
    let pop_stmt = format!("populate_inputs({});", pop_args.join(", "));
    let repop = if has_mutated_arg(&case.args) { format!("        {pop_stmt}\n") } else { String::new() };
    let call = format!("{mangled_entry}({})", call_args.join(", "));
    let res_decl = match (&abi.ret_ty, res_slot) {
        (HirType::Void, Some(_)) | (HirType::I32, _) => "volatile int32_t result = 0;",
        (HirType::U64, _) => "volatile uint64_t result = 0;",
        (HirType::I64, _) => "volatile int64_t result = 0;",
        _ => "volatile double result = 0.0;",
    };
    let _ = writeln!(o, "    {res_decl}\n    {pop_stmt}");
    if let Some((ai, slot)) = res_slot {
        let _ = writeln!(o, "    for (int w = 0; w < 2; w++) {{\n{repop}        {call}; result = arg{ai}_buf[{slot}];\n    }}");
        let _ = writeln!(o, "    double best_ms = 1e30;\n    for (int r = 0; r < {}; r++) {{\n{repop}        uint64_t t0 = vuro_pal_now_ns(); {call}; uint64_t t1 = vuro_pal_now_ns(); result = arg{ai}_buf[{slot}]; double ms = (double)(t1 - t0) * 1e-6; if (ms < best_ms) best_ms = ms;\n    }}", case.runs);
    } else {
        let _ = writeln!(o, "    for (int w = 0; w < 2; w++) {{\n{repop}        result = {call};\n    }}");
        let _ = writeln!(o, "    double best_ms = 1e30;\n    for (int r = 0; r < {}; r++) {{\n{repop}        uint64_t t0 = vuro_pal_now_ns(); result = {call}; uint64_t t1 = vuro_pal_now_ns(); double ms = (double)(t1 - t0) * 1e-6; if (ms < best_ms) best_ms = ms;\n    }}", case.runs);
    }
    match (&abi.ret_ty, res_slot) {
        (HirType::Void, Some(_)) | (HirType::I32, _) | (HirType::I64, _) => {
            let _ = writeln!(o, "    printf(\"RESULT_INT=%lld ELAPSED_MS=%.6f\\n\", (long long)result, best_ms);");
        }
        (HirType::U64, _) => {
            let _ = writeln!(o, "    printf(\"RESULT_INT=%llu ELAPSED_MS=%.6f\\n\", (unsigned long long)result, best_ms);");
        }
        _ => {
            let _ = writeln!(o, "    printf(\"RESULT_F64=%.17g ELAPSED_MS=%.6f\\n\", (double)result, best_ms);");
        }
    }
    let _ = writeln!(o, "{cleanup}    return 0;\n}}");
    Ok(o)
}

// ============================================================================
// Speedup Aggregation & Structured JSON Receipt Serializer
// ============================================================================

fn geomean(vals: &[f64]) -> f64 {
    if vals.is_empty() { return 0.0; }
    (vals.iter().map(|&v| v.max(1e-9).ln()).sum::<f64>() / vals.len() as f64).exp()
}

fn compute_speedup_stats(outcomes: &[CaseOutcome]) -> SpeedupStats {
    let mut speedups = Vec::new();
    let (mut total_v8, mut total_vuro) = (0.0, 0.0);
    for o in outcomes {
        if o.is_compute && o.native_executed && o.parity_ok {
            if let (Some(v8), Some(vx), Some(sp)) = (o.v8_ms, o.vuro_ms, o.speedup) {
                speedups.push(sp); total_v8 += v8; total_vuro += vx;
            }
        }
    }
    if speedups.is_empty() { return SpeedupStats::default(); }
    speedups.sort_by(|a, b| a.total_cmp(b));
    let n = speedups.len();
    let median = if n % 2 == 1 { speedups[n / 2] } else { 0.5 * (speedups[n / 2 - 1] + speedups[n / 2]) };
    SpeedupStats {
        compute_cases: n, median_speedup: median, geomean_speedup: geomean(&speedups),
        mean_speedup: speedups.iter().sum::<f64>() / n as f64, min_speedup: speedups[0],
        max_speedup: speedups[n - 1], total_v8_ms: total_v8, total_vuro_ms: total_vuro,
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(s: Option<&str>) -> String { s.map(json_str).unwrap_or_else(|| "null".into()) }
fn json_opt_f64(v: Option<f64>) -> String { match v { Some(x) if x.is_finite() => format!("{x:.6}"), _ => "null".into() } }
fn json_opt_sci(v: Option<f64>) -> String { match v { Some(x) if x.is_finite() => format!("{x:.6e}"), _ => "null".into() } }

impl FuzzReceipt {
    pub fn to_json(&self) -> String {
        let sp = &self.speedup;
        let mut o = String::with_capacity(16_384);
        let _ = writeln!(o, "{{\n  \"schema_version\": {},\n  \"execution_mode\": {},\n  \"host_os\": {},\n  \"host_arch\": {},", json_str(&self.schema_version), json_str(&self.execution_mode), json_str(&self.host_os), json_str(&self.host_arch));
        let _ = writeln!(o, "  \"node_version\": {},\n  \"mlir_opt_path\": {},\n  \"seed_range\": [{}, {}],", json_opt_str(self.node_version.as_deref()), json_opt_str(self.mlir_opt_path.as_deref()), self.start_seed, self.end_seed_exclusive);
        let _ = writeln!(o, "  \"total_cases\": {},\n  \"passed_cases\": {},\n  \"mismatch_count\": {},\n  \"f64_rel_tol\": {:.1e},\n  \"total_wall_ms\": {:.2},", self.total_cases, self.passed_cases, self.mismatch_count, self.f64_rel_tol, self.total_wall_ms);
        let _ = writeln!(o, "  \"speedup_summary\": {{\n    \"compute_cases\": {}, \"median_speedup\": {:.4}, \"geomean_speedup\": {:.4}, \"mean_speedup\": {:.4}, \"min_speedup\": {:.4}, \"max_speedup\": {:.4}, \"total_v8_ms\": {:.4}, \"total_vuro_ms\": {:.4}\n  }},", sp.compute_cases, sp.median_speedup, sp.geomean_speedup, sp.mean_speedup, sp.min_speedup, sp.max_speedup, sp.total_v8_ms, sp.total_vuro_ms);
        o.push_str("  \"family_counts\": {");
        for (i, (k, v)) in self.family_counts.iter().enumerate() { let _ = write!(o, "{}{}: {}", if i > 0 { ", " } else { "" }, json_str(k), v); }
        o.push_str("},\n  \"family_geomean_speedup\": {");
        for (i, (k, v)) in self.family_geomean_speedup.iter().enumerate() { let _ = write!(o, "{}{}: {:.4}", if i > 0 { ", " } else { "" }, json_str(k), v); }
        o.push_str("},\n  \"cases\": [\n");
        for (i, c) in self.outcomes.iter().enumerate() {
            let comma = if i + 1 < self.outcomes.len() { "," } else { "" };
            let _ = writeln!(
                o,
                "    {{\"seed\": {}, \"family\": {}, \"variant\": {}, \"output_kind\": {}, \"is_compute\": {}, \"structural_ok\": {}, \"native_executed\": {}, \"parity_ok\": {}, \"soa_promotions\": {}, \"mlir_bytes\": {}, \"compile_ms\": {:.2}, \"v8_value\": {}, \"vuro_value\": {}, \"abs_err\": {}, \"rel_err\": {}, \"v8_ms\": {}, \"vuro_ms\": {}, \"speedup\": {}, \"error\": {}}}{}",
                c.seed, json_str(c.family.as_str()), json_str(&c.variant), json_str(c.output_kind.as_str()), c.is_compute,
                c.structural_ok, c.native_executed, c.parity_ok, c.soa_promotions, c.mlir_bytes, c.compile_ms,
                json_opt_str(c.v8_value.as_ref().map(|v| v.display_str()).as_deref()),
                json_opt_str(c.vuro_value.as_ref().map(|v| v.display_str()).as_deref()),
                json_opt_sci(c.abs_err), json_opt_sci(c.rel_err), json_opt_f64(c.v8_ms), json_opt_f64(c.vuro_ms),
                json_opt_f64(c.speedup), json_opt_str(c.error.as_deref()), comma
            );
        }
        o.push_str("  ]\n}\n");
        o
    }
}

fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { env::temp_dir() };
    let dir = base.join(format!("vuro_{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}
