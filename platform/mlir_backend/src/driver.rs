//! Parallel MLIR-20 + LLVM-20 + LLD-20 Compilation Driver (`C-MLIR`, `C-ZIG`).
//!
//! Invokes external `mlir-opt-20`, `mlir-translate-20`, `clang-20`, and `lld-20`
//! via strict subprocess separation (`C-MLIR` Rule 3), supporting Dev fast path,
//! Release `-O3 -march=native -flto=thin`, and 32-thread sharded compilation (`W8`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use vuro_frontend::{compile_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, HirConfig, HirProgram};

use crate::emit_mlir::{emit_mlir_shard, EmitOptions};
use crate::types::{BuildMode, OutputKind, TargetConfig, TargetOs};
use crate::verify_mlir::{verify_mlir_syntax, verify_no_unrealized_casts};

/// Discovered external LLVM-20 / MLIR-20 toolchain paths.
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub mlir_opt: PathBuf,
    pub mlir_translate: PathBuf,
    pub clang: PathBuf,
    pub lld: PathBuf,
}

impl Toolchain {
    pub fn discover() -> Result<Self, String> {
        let mlir_opt = find_tool("VURO_MLIR_OPT", &[
            "/usr/lib/llvm-20/bin/mlir-opt", "mlir-opt-20", "mlir-opt", "/opt/homebrew/opt/llvm/bin/mlir-opt",
        ]).ok_or_else(|| "could not locate `mlir-opt-20` (set VURO_MLIR_OPT)".to_string())?;
        let mlir_translate = find_tool("VURO_MLIR_TRANSLATE", &[
            "/usr/lib/llvm-20/bin/mlir-translate", "mlir-translate-20", "mlir-translate", "/opt/homebrew/opt/llvm/bin/mlir-translate",
        ]).ok_or_else(|| "could not locate `mlir-translate-20` (set VURO_MLIR_TRANSLATE)".to_string())?;
        let clang = find_tool("VURO_CLANG", &[
            "/usr/lib/llvm-20/bin/clang", "clang-20", "/opt/homebrew/opt/llvm/bin/clang", "clang",
        ]).ok_or_else(|| "could not locate `clang-20` (set VURO_CLANG)".to_string())?;
        let lld = find_tool("VURO_LLD", &[
            "/usr/lib/llvm-20/bin/ld.lld", "ld.lld-20", "/usr/lib/llvm-20/bin/lld", "lld-20", "ld.lld",
        ]).unwrap_or_else(|| PathBuf::from("lld-20"));
        Ok(Self { mlir_opt, mlir_translate, clang, lld })
    }

    pub fn fuse_ld_flag(&self) -> String {
        if self.lld.is_absolute() && self.lld.exists() {
            format!("-fuse-ld={}", self.lld.display())
        } else {
            "-fuse-ld=lld-20".to_string()
        }
    }
}

/// Discovered VURO runtime static libraries (`libvuro_runtime_mem.a`, `libvuro_pal.a`) and C header dir.
#[derive(Debug, Clone, Default)]
pub struct RuntimeLibs {
    pub runtime_mem_a: Option<PathBuf>,
    pub pal_a: Option<PathBuf>,
    pub runtime_include_dir: Option<PathBuf>,
}

impl RuntimeLibs {
    pub fn discover() -> Self {
        let mut libs = Self::default();
        if let Ok(p) = env::var("VURO_RUNTIME_MEM_LIB") {
            let pb = PathBuf::from(p);
            if pb.is_file() { libs.runtime_mem_a = Some(pb); }
        }
        if let Ok(p) = env::var("VURO_PAL_LIB") {
            let pb = PathBuf::from(p);
            if pb.is_file() { libs.pal_a = Some(pb); }
        }
        let roots = candidate_platform_roots();
        for root in &roots {
            if libs.runtime_include_dir.is_none() && root.join("runtime_mem/include/vuro_rt.h").is_file() {
                libs.runtime_include_dir = Some(root.join("runtime_mem/include"));
            }
            if libs.runtime_mem_a.is_none() && root.join("runtime_mem/target/release/libvuro_runtime_mem.a").is_file() {
                libs.runtime_mem_a = Some(root.join("runtime_mem/target/release/libvuro_runtime_mem.a"));
            }
            if libs.pal_a.is_none() && root.join("pal/target/release/libvuro_pal.a").is_file() {
                libs.pal_a = Some(root.join("pal/target/release/libvuro_pal.a"));
            }
        }
        for root in &roots {
            if libs.runtime_mem_a.is_none() {
                let m = root.join("runtime_mem/Cargo.toml");
                if m.is_file() && build_cargo_staticlib(&m) {
                    let p = root.join("runtime_mem/target/release/libvuro_runtime_mem.a");
                    if p.is_file() { libs.runtime_mem_a = Some(p); }
                }
            }
            if libs.pal_a.is_none() {
                let m = root.join("pal/Cargo.toml");
                if m.is_file() && build_cargo_staticlib(&m) {
                    let p = root.join("pal/target/release/libvuro_pal.a");
                    if p.is_file() { libs.pal_a = Some(p); }
                }
            }
        }
        libs
    }
}

/// Configuration for `compile_workspace_parallel`.
#[derive(Debug, Clone)]
pub struct DriverConfig {
    pub mode: BuildMode,
    pub output_kind: OutputKind,
    pub output_path: PathBuf,
    pub target: TargetConfig,
    pub threads: usize,
    pub extra_c_files: Vec<PathBuf>,
    pub synthesize_dummy_main: bool,
    pub export_all_symbols: bool,
    pub emit_contract_asserts: bool,
    pub verify_structural: bool,
    pub keep_temps: bool,
}

impl DriverConfig {
    pub fn for_executable(output_path: PathBuf, mode: BuildMode, target_triple: Option<&str>) -> Result<Self, String> {
        let target = TargetConfig::resolve(target_triple, mode)?;
        let threads = vuro_pal::sync::cpu_count().max(1);
        Ok(Self {
            mode, output_kind: OutputKind::Executable, output_path, target, threads,
            extra_c_files: Vec::new(), synthesize_dummy_main: false, export_all_symbols: false,
            emit_contract_asserts: true, verify_structural: true, keep_temps: false,
        })
    }
}

/// End-to-end compilation report with per-stage timing breakdown.
#[derive(Debug, Clone)]
pub struct BuildReport {
    pub output_path: PathBuf,
    pub output_bytes: u64,
    pub mode: BuildMode,
    pub target_triple: String,
    pub threads_used: usize,
    pub module_count: usize,
    pub total_lines: usize,
    pub functions_compiled: usize,
    pub shards_compiled: usize,
    pub mlir_bytes: usize,
    pub fe_ms: f64,
    pub hir_ms: f64,
    pub backend_ms: f64,
    pub link_ms: f64,
    pub total_ms: f64,
    pub temp_dir: Option<PathBuf>,
}

/// Canonical `mlir-opt` pass pipeline for Dev vs Release (`C-MLIR` Rule 3 & 4).
pub fn mlir_opt_flags(mode: BuildMode) -> &'static [&'static str] {
    match mode {
        BuildMode::Dev => &[
            "--convert-scf-to-cf", "--convert-arith-to-llvm", "--convert-index-to-llvm",
            "--convert-cf-to-llvm", "--convert-func-to-llvm", "--finalize-memref-to-llvm",
            "--reconcile-unrealized-casts",
        ],
        BuildMode::Release => &[
            "--canonicalize", "--cse", "--loop-invariant-code-motion",
            "--convert-scf-to-cf", "--convert-arith-to-llvm", "--convert-index-to-llvm",
            "--convert-cf-to-llvm", "--convert-func-to-llvm", "--finalize-memref-to-llvm",
            "--reconcile-unrealized-casts",
        ],
    }
}

/// Runs `mlir-opt` verification (e.g. on emitted `gpu.module` or CPU `.mlir`).
pub fn verify_mlir_with_opt(tc: &Toolchain, mlir_text: &str, extra_flags: &[&str]) -> Result<String, String> {
    let dir = make_temp_dir("verify")?;
    let (in_p, out_p) = (dir.join("check.mlir"), dir.join("check.out.mlir"));
    fs::write(&in_p, mlir_text).map_err(|e| format!("write {}: {e}", in_p.display()))?;
    let out = Command::new(&tc.mlir_opt).arg(&in_p).args(extra_flags).arg("-o").arg(&out_p)
        .output().map_err(|e| format!("spawn {}: {e}", tc.mlir_opt.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let _ = fs::remove_dir_all(&dir);
        return Err(format!("mlir-opt verification failed:\n{stderr}"));
    }
    let text = fs::read_to_string(&out_p).unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    Ok(text)
}

/// Compiles a multi-module VURO workspace in parallel across up to `config.threads` shards.
pub fn compile_workspace_parallel(
    sources: Vec<(String, String)>,
    config: &DriverConfig,
) -> Result<BuildReport, String> {
    let total_t0 = Instant::now();
    let tc = Toolchain::discover()?;
    let rt_libs = RuntimeLibs::discover();

    let fe_t0 = Instant::now();
    let fe = compile_workspace(sources, &CompileConfig { threads: config.threads });
    let fe_ms = fe_t0.elapsed().as_secs_f64() * 1000.0;
    if fe.has_errors() { return Err(format!("VURO frontend errors:\n{}", fe.diagnostics_json())); }

    let hir_t0 = Instant::now();
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig { threads: config.threads });
    let hir_ms = hir_t0.elapsed().as_secs_f64() * 1000.0;

    let shards = partition_hir_into_shards(&hir, config.threads);
    let shard_count = shards.len();
    let work_dir = make_temp_dir(config.mode.as_str())?;
    let use_thin_lto = config.output_kind == OutputKind::Executable && config.target.supports_thin_lto;

    let emit_c_main = config.output_kind == OutputKind::Executable && config.extra_c_files.is_empty();
    let main_fn_idx = hir.functions.iter().position(|f| f.name == "main" && f.params.is_empty());
    let main_shard = main_fn_idx.and_then(|mi| shards.iter().position(|s| s.contains(&mi))).unwrap_or(0);

    let backend_t0 = Instant::now();
    let worker_threads = config.threads.max(1).min(shard_count.max(1));
    let cursor = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let mlir_bytes = AtomicUsize::new(0);
    let obj_slots: Vec<Mutex<Option<PathBuf>>> = (0..shard_count).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_threads {
            let (hir_r, sh_r, tc_r, cfg_r, dir_r, cur_r, ab_r, err_r, by_r, sl_r) =
                (&hir, &shards, &tc, config, &work_dir, &cursor, &aborted, &first_err, &mlir_bytes, &obj_slots);
            scope.spawn(move || loop {
                if ab_r.load(Ordering::Relaxed) { break; }
                let s_idx = cur_r.fetch_add(1, Ordering::Relaxed);
                if s_idx >= sh_r.len() { break; }
                let is_main = s_idx == main_shard;
                let opts = EmitOptions {
                    emit_c_main: emit_c_main && is_main,
                    synthesize_dummy_main: emit_c_main && is_main && cfg_r.synthesize_dummy_main && main_fn_idx.is_none(),
                    emit_contract_asserts: cfg_r.emit_contract_asserts,
                    module_tag: Some(format!("shard_{s_idx:03}")),
                };
                let mlir = emit_mlir_shard(hir_r, &sh_r[s_idx], &opts);
                by_r.fetch_add(mlir.len(), Ordering::Relaxed);
                if cfg_r.verify_structural {
                    if let Err(e) = verify_mlir_syntax(&mlir) {
                        record_worker_err(ab_r, err_r, format!("shard {s_idx}: {e}"));
                        break;
                    }
                }
                match compile_shard_to_object(tc_r, &mlir, dir_r, s_idx, cfg_r.mode, &cfg_r.target, use_thin_lto) {
                    Ok(obj) => *sl_r[s_idx].lock().unwrap() = Some(obj),
                    Err(e) => { record_worker_err(ab_r, err_r, format!("shard {s_idx}: {e}")); break; }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        if !config.keep_temps { let _ = fs::remove_dir_all(&work_dir); }
        return Err(err);
    }

    let mut objs: Vec<PathBuf> = obj_slots.into_iter().map(|s| s.into_inner().unwrap().expect("missing shard obj")).collect();
    for (ci, c_path) in config.extra_c_files.iter().enumerate() {
        let c_obj = work_dir.join(format!("extra_c_{ci:02}.o"));
        compile_c_file(&tc, c_path, &c_obj, config.mode, &config.target, &rt_libs)?;
        objs.push(c_obj);
    }
    let backend_ms = backend_t0.elapsed().as_secs_f64() * 1000.0;

    let link_t0 = Instant::now();
    if let Some(parent) = config.output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    match config.output_kind {
        OutputKind::ObjectFile if objs.len() == 1 => {
            fs::copy(&objs[0], &config.output_path).map_err(|e| format!("copy obj: {e}"))?;
        }
        OutputKind::ObjectFile => {
            let out = Command::new(&tc.lld).arg("-r").arg("-o").arg(&config.output_path).args(&objs)
                .output().map_err(|e| format!("spawn {}: {e}", tc.lld.display()))?;
            if !out.status.success() { return Err(format!("ld.lld -r failed:\n{}", String::from_utf8_lossy(&out.stderr))); }
        }
        OutputKind::Executable => link_executable(
            &tc, &objs, &config.output_path, config.mode, &config.target, &rt_libs,
            use_thin_lto, config.threads, config.export_all_symbols,
        )?,
    }
    let link_ms = link_t0.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_t0.elapsed().as_secs_f64() * 1000.0;
    let output_bytes = fs::metadata(&config.output_path).map(|m| m.len()).unwrap_or(0);
    let temp_dir = if config.keep_temps { Some(work_dir) } else { let _ = fs::remove_dir_all(&work_dir); None };

    Ok(BuildReport {
        output_path: config.output_path.clone(), output_bytes, mode: config.mode,
        target_triple: config.target.triple.clone(), threads_used: worker_threads,
        module_count: fe.stats.module_count, total_lines: fe.stats.total_lines,
        functions_compiled: hir.functions.len(), shards_compiled: shard_count,
        mlir_bytes: mlir_bytes.load(Ordering::Relaxed), fe_ms, hir_ms, backend_ms, link_ms, total_ms, temp_dir,
    })
}

fn compile_shard_to_object(
    tc: &Toolchain, mlir_text: &str, work_dir: &Path, shard_idx: usize,
    mode: BuildMode, target: &TargetConfig, use_thin_lto: bool,
) -> Result<PathBuf, String> {
    let mlir_in = work_dir.join(format!("shard_{shard_idx:03}.mlir"));
    let llvm_mlir = work_dir.join(format!("shard_{shard_idx:03}.llvm.mlir"));
    let ll_path = work_dir.join(format!("shard_{shard_idx:03}.ll"));
    let obj_path = work_dir.join(format!("shard_{shard_idx:03}.o"));
    fs::write(&mlir_in, mlir_text).map_err(|e| format!("write {}: {e}", mlir_in.display()))?;

    let opt = Command::new(&tc.mlir_opt).arg(&mlir_in).args(mlir_opt_flags(mode)).arg("-o").arg(&llvm_mlir)
        .output().map_err(|e| format!("run {}: {e}", tc.mlir_opt.display()))?;
    if !opt.status.success() {
        return Err(format!("mlir-opt failed:\n{}", String::from_utf8_lossy(&opt.stderr)));
    }
    if shard_idx == 0 {
        if let Ok(txt) = fs::read_to_string(&llvm_mlir) { verify_no_unrealized_casts(&txt)?; }
    }

    let tr = Command::new(&tc.mlir_translate).arg("--mlir-to-llvmir").arg(&llvm_mlir).arg("-o").arg(&ll_path)
        .output().map_err(|e| format!("run {}: {e}", tc.mlir_translate.display()))?;
    if !tr.status.success() {
        return Err(format!("mlir-translate failed:\n{}", String::from_utf8_lossy(&tr.stderr)));
    }

    let mut cc = Command::new(&tc.clang);
    cc.args(["-Wno-override-module", "-ffunction-sections", "-fdata-sections"]);
    match mode {
        BuildMode::Dev => { cc.arg("-O0"); }
        BuildMode::Release => {
            cc.arg("-O3").args(&target.default_cpu_flags);
            if use_thin_lto { cc.arg("-flto=thin"); }
        }
    }
    if !target.is_host { cc.args(["-target", &target.triple]); }
    if target.requires_pic { cc.arg("-fPIC"); }
    cc.arg("-c").arg(&ll_path).arg("-o").arg(&obj_path);
    let out = cc.output().map_err(|e| format!("run {}: {e}", tc.clang.display()))?;
    if !out.status.success() {
        return Err(format!("clang-20 -c failed:\n{}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(obj_path)
}

fn compile_c_file(
    tc: &Toolchain, c_path: &Path, obj_path: &Path, mode: BuildMode,
    target: &TargetConfig, rt_libs: &RuntimeLibs,
) -> Result<(), String> {
    let mut cc = Command::new(&tc.clang);
    cc.args(["-std=c11", "-Wall", "-Wextra", "-ffunction-sections", "-fdata-sections"]);
    if let Some(inc) = &rt_libs.runtime_include_dir { cc.arg("-I").arg(inc); }
    match mode {
        BuildMode::Dev => { cc.arg("-O0"); }
        BuildMode::Release => { cc.arg("-O3").args(&target.default_cpu_flags); }
    }
    if !target.is_host { cc.args(["-target", &target.triple]); }
    if target.requires_pic { cc.arg("-fPIC"); }
    cc.arg("-c").arg(c_path).arg("-o").arg(obj_path);
    let out = cc.output().map_err(|e| format!("compile {}: {e}", c_path.display()))?;
    if !out.status.success() {
        return Err(format!("clang-20 failed on {}:\n{}", c_path.display(), String::from_utf8_lossy(&out.stderr)));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn link_executable(
    tc: &Toolchain, objs: &[PathBuf], out_path: &Path, mode: BuildMode, target: &TargetConfig,
    rt_libs: &RuntimeLibs, use_thin_lto: bool, threads: usize, export_all: bool,
) -> Result<(), String> {
    let mut ld = Command::new(&tc.clang);
    if !target.is_host { ld.args(["-target", &target.triple]); }
    if target.os == TargetOs::Linux { ld.arg(tc.fuse_ld_flag()); }
    if use_thin_lto {
        ld.arg("-O3").args(&target.default_cpu_flags).arg("-flto=thin");
        ld.arg(format!("-Wl,--thinlto-jobs={}", threads.max(1)));
    }
    if target.os == TargetOs::Linux {
        if export_all { ld.args(["-Wl,--export-dynamic", "-Wl,--as-needed"]); }
        else if target.supports_gc_sections { ld.args(["-Wl,--gc-sections", "-Wl,--as-needed"]); }
        if mode == BuildMode::Release && !export_all { ld.arg("-Wl,-s"); }
    }
    ld.args(objs);
    if let Some(rt) = &rt_libs.runtime_mem_a { ld.arg(rt); }
    if let Some(pal) = &rt_libs.pal_a { ld.arg(pal); }
    ld.args(&target.default_link_libs).arg("-o").arg(out_path);
    let out = ld.output().map_err(|e| format!("spawn linker: {e}"))?;
    if !out.status.success() {
        return Err(format!("lld-20 link failed:\n{}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(())
}

/// Groups functions by `module_path` and LPT bin-packs into `<= max_shards` balanced shards.
pub fn partition_hir_into_shards(hir: &HirProgram, max_shards: usize) -> Vec<Vec<usize>> {
    if hir.functions.is_empty() { return vec![Vec::new()]; }
    let mut by_mod: BTreeMap<&str, (usize, Vec<usize>)> = BTreeMap::new();
    for (idx, f) in hir.functions.iter().enumerate() {
        let e = by_mod.entry(f.module_path.as_str()).or_insert((0, Vec::new()));
        e.0 += f.ops.len().max(1);
        e.1.push(idx);
    }
    let mut groups: Vec<(usize, Vec<usize>)> = by_mod.into_values().collect();
    let n = max_shards.max(1).min(groups.len()).max(1);
    if n == 1 { return vec![(0..hir.functions.len()).collect()]; }
    groups.sort_by(|a, b| b.0.cmp(&a.0));
    let (mut loads, mut shards) = (vec![0usize; n], vec![Vec::new(); n]);
    for (cost, fns) in groups {
        let best = loads.iter().enumerate().min_by_key(|(_, &l)| l).map(|(i, _)| i).unwrap_or(0);
        loads[best] += cost;
        shards[best].extend(fns);
    }
    shards.retain(|s| !s.is_empty());
    shards
}

fn record_worker_err(aborted: &AtomicBool, slot: &Mutex<Option<String>>, msg: String) {
    aborted.store(true, Ordering::Relaxed);
    let mut g = slot.lock().unwrap();
    if g.is_none() { *g = Some(msg); }
}

fn find_tool(env_key: &str, candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = env::var(env_key) {
        let t = v.trim();
        if !t.is_empty() && (Path::new(t).is_file() || is_on_path(t)) { return Some(PathBuf::from(t)); }
    }
    for &c in candidates {
        let p = PathBuf::from(c);
        if (p.is_absolute() && p.is_file()) || (!p.is_absolute() && is_on_path(c)) { return Some(p); }
    }
    None
}

fn is_on_path(bin: &str) -> bool {
    env::var_os("PATH").map(|pv| env::split_paths(&pv).any(|d| d.join(bin).is_file())).unwrap_or(false)
}

fn candidate_platform_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(p) = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent() { roots.push(p.to_path_buf()); }
    if let Ok(exe) = env::current_exe() {
        for anc in exe.ancestors() {
            if anc.join("runtime_mem").is_dir() && anc.join("pal").is_dir() { roots.push(anc.to_path_buf()); break; }
            if anc.join("platform/runtime_mem").is_dir() { roots.push(anc.join("platform")); break; }
        }
    }
    if let Ok(home) = env::var("HOME") {
        let r = PathBuf::from(home).join("vuro-work/platform");
        if r.is_dir() { roots.push(r); }
    }
    roots
}

fn build_cargo_staticlib(manifest: &Path) -> bool {
    Command::new("cargo").args(["build", "--release", "--manifest-path"]).arg(manifest)
        .output().map(|o| o.status.success()).unwrap_or(false)
}

fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { env::temp_dir() };
    let dir = base.join(format!("vuro_mlir_{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}
