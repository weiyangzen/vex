//! Toolchain probe, C11 compilation driver, content-addressed run cache, and native runner.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use vuro_v12::{write_witness_dir, HirV12Program};

use crate::{compile_vx_to_c11, BackendChoice, C11EmitOptions, TargetKind};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct RunResult {
    pub stdout: String, pub stderr: String, pub exit_code: i32,
    pub compile_ms: f64, pub run_ms: f64, pub cache_hit: bool,
    pub detected_backend: BackendChoice, pub compiler: String, pub c_source: String,
}

#[derive(Debug, Clone)]
pub struct BuildResult {
    pub output_path: PathBuf, pub detected_backend: BackendChoice, pub active_backend: BackendChoice,
    pub compiler: String, pub compile_ms: f64, pub hir: HirV12Program, pub witness_files: Vec<PathBuf>,
}

fn is_exec(p: &Path) -> bool {
    if !p.is_file() { return false; }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::metadata(p).map_or(false, |m| (m.permissions().mode() & 0o111) != 0) }
    #[cfg(not(unix))]
    { true }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| is_exec(p))
}

/// Probes `mlir-opt-20`, `/usr/lib/llvm-20/bin/mlir-opt`, and `mlir-opt` without spawning processes.
pub fn find_mlir_opt() -> Option<String> {
    let direct = Path::new("/usr/lib/llvm-20/bin/mlir-opt");
    if is_exec(direct) { return Some(direct.to_string_lossy().into_owned()); }
    ["mlir-opt-20", "mlir-opt"].iter().find_map(|c| find_in_path(c).map(|p| p.to_string_lossy().into_owned()))
}

/// Probes the host and returns `Mlir` if MLIR-20 is present, else `C11` (zero error without LLVM).
pub fn detect_best_backend() -> BackendChoice {
    if find_mlir_opt().is_some() { BackendChoice::Mlir } else { BackendChoice::C11 }
}

pub fn select_c_compiler(resolved: BackendChoice) -> String {
    if let Ok(cc) = std::env::var("VURO_CC") { if !cc.trim().is_empty() { return cc; } }
    if resolved == BackendChoice::Mlir {
        let direct = Path::new("/usr/lib/llvm-20/bin/clang");
        if is_exec(direct) { return direct.to_string_lossy().into_owned(); }
        if let Some(p) = find_in_path("clang-20") { return p.to_string_lossy().into_owned(); }
    }
    ["cc", "clang", "gcc"].iter().find(|c| find_in_path(c).is_some()).copied().unwrap_or("cc").into()
}

pub fn resolve_backend(requested: BackendChoice) -> Result<(BackendChoice, BackendChoice), String> {
    let detected = detect_best_backend();
    match requested {
        BackendChoice::Auto => Ok((detected, detected)),
        BackendChoice::C11 => Ok((detected, BackendChoice::C11)),
        BackendChoice::Mlir if detected == BackendChoice::Mlir => Ok((detected, BackendChoice::Mlir)),
        BackendChoice::Mlir => Err("MLIR-20 toolchain (mlir-opt-20 / mlir-opt) not found; use --backend auto or --backend c11".into()),
    }
}

fn fnv1a_64(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in *part { h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01b3); }
        h = (h ^ 0xff).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vuro_c11_{tag}_{}_{}", std::process::id(), TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn compile_c11_source(c_src: &str, out_path: &Path, compiler: &str, compile_only: bool, strict_warnings: bool) -> Result<f64, String> {
    compile_c11_source_opt(c_src, out_path, compiler, "-O3", compile_only, strict_warnings)
}

fn compile_c11_source_opt(c_src: &str, out_path: &Path, compiler: &str, opt_flag: &str, compile_only: bool, strict_warnings: bool) -> Result<f64, String> {
    let tmp = unique_temp_dir("cc");
    let c_path = tmp.join("module.c");
    std::fs::write(&c_path, c_src).map_err(|e| format!("failed to write temp C11 file: {e}"))?;
    let t0 = Instant::now();
    let mut cmd = Command::new(compiler);
    cmd.args(["-std=c11", opt_flag, "-ffp-contract=off", "-fno-math-errno"]);
    if strict_warnings { cmd.args(["-Wall", "-Wextra", "-Werror"]); }
    if compile_only { cmd.arg("-c"); }
    cmd.arg(&c_path).arg("-o").arg(out_path);
    if !compile_only { cmd.arg("-lm"); }
    let output = cmd.output().map_err(|e| format!("failed to invoke C11 compiler '{compiler}': {e}"))?;
    let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let _ = std::fs::remove_dir_all(&tmp);
    if !output.status.success() {
        return Err(format!("C11 compilation failed ({compiler}):\n{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)));
    }
    Ok(compile_ms)
}

pub fn compile_and_run_c11(path: &str, src: &str, backend: BackendChoice, entry_fn: Option<String>) -> Result<RunResult, String> {
    let (detected, active) = resolve_backend(backend)?;
    let opts = C11EmitOptions { target: TargetKind::Native, entry_fn, emit_main_harness: true };
    let (_hir, c_source) = compile_vx_to_c11(path, src, &opts)?;
    let compiler = select_c_compiler(active);
    let opt_flag = "-O2";
    let use_cache = std::env::var("VURO_NO_CACHE").map_or(true, |v| v != "1");

    let (bin_path, compile_ms, cache_hit, cleanup) = if use_cache {
        let cdir = std::env::temp_dir().join("vuro_c11_cache");
        let _ = std::fs::create_dir_all(&cdir);
        let key = fnv1a_64(&[c_source.as_bytes(), compiler.as_bytes(), opt_flag.as_bytes(), b"v1.2"]);
        let cached = cdir.join(format!("vuro_{key:016x}"));
        if is_exec(&cached) {
            (cached, 0.0, true, None)
        } else {
            let tmp_bin = cdir.join(format!("vuro_{key:016x}.{}.{}.tmp", std::process::id(), TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
            let ms = compile_c11_source_opt(&c_source, &tmp_bin, &compiler, opt_flag, false, true)?;
            if std::fs::rename(&tmp_bin, &cached).is_err() { let _ = std::fs::remove_file(&tmp_bin); }
            (if is_exec(&cached) { cached } else { tmp_bin }, ms, false, None)
        }
    } else {
        let tmp = unique_temp_dir("run");
        let bp = tmp.join("vuro_app");
        let ms = compile_c11_source_opt(&c_source, &bp, &compiler, opt_flag, false, true)?;
        (bp, ms, false, Some(tmp))
    };

    let t_run = Instant::now();
    let out = Command::new(&bin_path).output().map_err(|e| format!("failed to execute binary: {e}"))?;
    let run_ms = t_run.elapsed().as_secs_f64() * 1000.0;
    if let Some(d) = cleanup { let _ = std::fs::remove_dir_all(&d); }
    Ok(RunResult {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        exit_code: out.status.code().unwrap_or(-1),
        compile_ms, run_ms, cache_hit, detected_backend: detected, compiler, c_source,
    })
}

pub fn build_vx_source(
    path: &str, src: &str, out_path: &Path, backend: BackendChoice, target: TargetKind, emit_witness_dir: Option<&Path>,
) -> Result<BuildResult, String> {
    let (detected, active) = resolve_backend(backend)?;
    let opts = C11EmitOptions { target, entry_fn: None, emit_main_harness: target == TargetKind::Native };
    let (hir, c_src) = compile_vx_to_c11(path, src, &opts)?;
    let witness_files = if let Some(wdir) = emit_witness_dir {
        write_witness_dir(&hir, wdir).map_err(|e| format!("failed to emit witnesses: {e}"))?
    } else { Vec::new() };
    if let Some(parent) = out_path.parent() { if !parent.as_os_str().is_empty() { let _ = std::fs::create_dir_all(parent); } }
    let compiler = select_c_compiler(active);
    let write_c = target == TargetKind::C11 || (matches!(target, TargetKind::Napi | TargetKind::Faas) && out_path.extension().and_then(|e| e.to_str()) == Some("c"));
    let compile_ms = if write_c {
        let t0 = Instant::now();
        std::fs::write(out_path, &c_src).map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
        t0.elapsed().as_secs_f64() * 1000.0
    } else {
        compile_c11_source(&c_src, out_path, &compiler, target != TargetKind::Native, true)?
    };
    Ok(BuildResult { output_path: out_path.to_path_buf(), detected_backend: detected, active_backend: active, compiler, compile_ms, hir, witness_files })
}
