//! `.vuro` -> `vuro-v12` -> Lean 4 `vuro_hir_tv` -> `vuro-c11` -> `cc -shared` build pipelines
//! for `vuro_addon_vx.node` (pure `.vuro` kernels) and `dlopen`-loadable FaaS Edge handlers.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vuro_c11::{emit_c11, select_c_compiler, BackendChoice, C11EmitOptions, TargetKind};
use vuro_v12::{compile_source, write_witness_dir, ExportTarget};

use crate::bridge_c::{render_faas_edge_shim_c, render_napi_vuro_bridge_c};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct RepoPaths {
    pub repo_root: PathBuf,
    pub napi_include_dir: PathBuf,
    pub hardening_include_dir: PathBuf,
    pub hardening_lib_path: PathBuf,
    pub default_vx_dir: PathBuf,
}

/// Discovers repository include/lib paths from current dir, executable path, or compile-time manifest.
pub fn locate_repo_paths() -> Result<RepoPaths, String> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            candidates.push(p.to_path_buf());
        }
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));

    for start in candidates {
        let mut cur: Option<&Path> = Some(start.as_path());
        while let Some(dir) = cur {
            let napi_h = dir.join("targets/cpu_io/napi_plug/include/vuro_node_api.h");
            let hard_h = dir.join("platform/hardening/include/vuro_hardening.h");
            if napi_h.is_file() && hard_h.is_file() {
                return Ok(RepoPaths {
                    repo_root: dir.to_path_buf(),
                    napi_include_dir: dir.join("targets/cpu_io/napi_plug/include"),
                    hardening_include_dir: dir.join("platform/hardening/include"),
                    hardening_lib_path: dir.join("platform/hardening/target/release/libvuro_hardening.a"),
                    default_vx_dir: dir.join("targets/cpu_io/napi_plug/vuro_src"),
                });
            }
            cur = dir.parent();
        }
    }
    Err("could not locate VURO repository root containing targets/cpu_io/napi_plug/include/vuro_node_api.h".into())
}

pub fn pick_compiler(explicit: Option<&str>) -> String {
    if let Some(cc) = explicit {
        if !cc.trim().is_empty() {
            return cc.to_string();
        }
    }
    if let Ok(cc) = std::env::var("VURO_CC") {
        if !cc.trim().is_empty() {
            return cc;
        }
    }
    #[cfg(target_os = "linux")]
    {
        for p in ["/usr/lib/llvm-20/bin/clang-20", "/usr/lib/llvm-20/bin/clang"] {
            if Path::new(p).is_file() {
                return p.to_string();
            }
        }
    }
    select_c_compiler(BackendChoice::C11)
}

#[derive(Debug, Clone)]
pub struct BuildNapiConfig {
    pub vx_dir: PathBuf,
    pub out_dir: PathBuf,
    pub tv_bin: Option<PathBuf>,
    pub compiler: Option<String>,
    pub hardening_lib: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct BuiltModuleMeta {
    pub name: String,
    pub vx_path: PathBuf,
    pub vx_sha256: String,
    pub c_path: PathBuf,
    pub c_sha256: String,
    pub exports: Vec<String>,
    pub witness_count: usize,
}

#[derive(Debug, Clone)]
pub struct BuildNapiManifest {
    pub addon_path: PathBuf,
    pub manifest_path: PathBuf,
    pub compiler: String,
    pub retired_handwritten_kernels_c: bool,
    pub lean_tv_checked: bool,
    pub lean_tv_passed: bool,
    pub lean_tv_count: usize,
    pub lean_tv_results: Vec<String>,
    pub modules: Vec<BuiltModuleMeta>,
}

impl BuildNapiManifest {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"schema\": \"vuro.dogfood.napi_manifest.v1\",");
        let _ = writeln!(out, "  \"retired_handwritten_kernels_c\": {},", self.retired_handwritten_kernels_c);
        let _ = writeln!(out, "  \"addon_path\": {},", json_str(&self.addon_path.to_string_lossy()));
        let _ = writeln!(out, "  \"compiler\": {},", json_str(&self.compiler));
        let _ = writeln!(out, "  \"lean_tv_checked\": {},", self.lean_tv_checked);
        let _ = writeln!(out, "  \"lean_tv_passed\": {},", self.lean_tv_passed);
        let _ = writeln!(out, "  \"lean_tv_count\": {},", self.lean_tv_count);
        out.push_str("  \"lean_tv_results\": [");
        for (i, line) in self.lean_tv_results.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            out.push_str(&json_str(line));
        }
        out.push_str("],\n  \"modules\": [\n");
        for (i, m) in self.modules.iter().enumerate() {
            let _ = writeln!(out, "    {{");
            let _ = writeln!(out, "      \"name\": {},", json_str(&m.name));
            let _ = writeln!(out, "      \"vx_path\": {},", json_str(&m.vx_path.to_string_lossy()));
            let _ = writeln!(out, "      \"vx_sha256\": {},", json_str(&m.vx_sha256));
            let _ = writeln!(out, "      \"c_path\": {},", json_str(&m.c_path.to_string_lossy()));
            let _ = writeln!(out, "      \"c_sha256\": {},", json_str(&m.c_sha256));
            out.push_str("      \"exports\": [");
            for (j, e) in m.exports.iter().enumerate() {
                if j > 0 { out.push_str(", "); }
                out.push_str(&json_str(e));
            }
            let _ = writeln!(out, "],");
            let _ = writeln!(out, "      \"witness_count\": {}", m.witness_count);
            let comma = if i + 1 < self.modules.len() { "," } else { "" };
            let _ = writeln!(out, "    }}{comma}");
        }
        out.push_str("  ]\n}\n");
        out
    }
}

pub fn build_napi_addon(cfg: &BuildNapiConfig) -> Result<BuildNapiManifest, String> {
    let paths = locate_repo_paths()?;
    let hardening_lib = cfg.hardening_lib.clone().unwrap_or_else(|| paths.hardening_lib_path.clone());
    if !hardening_lib.is_file() {
        return Err(format!("missing libvuro_hardening.a at '{}'; build platform/hardening --release first", hardening_lib.display()));
    }
    let compiler = pick_compiler(cfg.compiler.as_deref());
    let gen_dir = cfg.out_dir.join("gen");
    let wit_root = cfg.out_dir.join("witnesses");
    fs::create_dir_all(&gen_dir).map_err(|e| format!("mkdir {}: {e}", gen_dir.display()))?;
    fs::create_dir_all(&wit_root).map_err(|e| format!("mkdir {}: {e}", wit_root.display()))?;

    let specs: [(&str, &[&str]); 3] = [
        ("w4_bodies", &[]),
        ("w5_scan_hash", &["-Dvuro_seeded_hash64=vuro_vx_seeded_hash64"]),
        (
            "w3_json_edge",
            &[
                "-Dvuro_json_validate_strict=vuro_vx_json_validate_strict",
                "-Dvuro_seeded_hash64=vuro_vx_seeded_hash64",
            ],
        ),
    ];

    let mut modules = Vec::with_capacity(3);
    let mut obj_files = Vec::with_capacity(4);
    let mut tv_results = Vec::new();
    let tv_checked = cfg.tv_bin.is_some();
    if let Some(ref tv) = cfg.tv_bin {
        if !tv.is_file() {
            return Err(format!("Lean 4 vuro_hir_tv binary not found at '{}'", tv.display()));
        }
    }

    for (stem, extra_defs) in specs {
        let vx_path = cfg.vx_dir.join(format!("{stem}.vuro"));
        let vuro_src = fs::read_to_string(&vx_path)
            .map_err(|e| format!("failed to read '{}': {e}", vx_path.display()))?;
        let vx_sha256 = sha256_hex(vuro_src.as_bytes());

        let compiled = compile_source(vx_path.to_string_lossy(), &vuro_src);
        if !compiled.is_ok() {
            return Err(format!("vuro-v12 compile failed for '{}':\n{}", vx_path.display(), compiled.diagnostics_json()));
        }
        let hir = compiled.hir.ok_or_else(|| format!("missing HIR for {stem}"))?;
        let wdir = wit_root.join(stem);
        let witness_files = write_witness_dir(&hir, &wdir)?;
        if witness_files.is_empty() {
            return Err(format!("no Lean 4 TV witnesses emitted for {stem}.vuro"));
        }
        if let Some(ref tv) = cfg.tv_bin {
            for wf in &witness_files {
                let banner = run_lean_tv_check(tv, wf)?;
                tv_results.push(banner);
            }
        }

        let c_src = emit_c11(&hir, &C11EmitOptions {
            target: TargetKind::C11,
            entry_fn: None,
            emit_main_harness: false,
        })?;
        let c_sha256 = sha256_hex(c_src.as_bytes());
        let c_path = gen_dir.join(format!("{stem}.c"));
        let o_path = gen_dir.join(format!("{stem}.o"));
        fs::write(&c_path, &c_src).map_err(|e| format!("write '{}': {e}", c_path.display()))?;
        compile_c_object(&compiler, &c_path, &o_path, &[], extra_defs)?;
        obj_files.push(o_path);

        modules.push(BuiltModuleMeta {
            name: stem.to_string(),
            vx_path,
            vx_sha256,
            c_path,
            c_sha256,
            exports: hir.exports.iter().map(|e| e.fn_name.clone()).collect(),
            witness_count: witness_files.len(),
        });
    }

    // Emit and compile the N-API v8 bridge (uses read-only vuro_node_api.h; pure .vuro objects)
    let bridge_c = gen_dir.join("vuro_napi_vuro_bridge.c");
    let bridge_o = gen_dir.join("vuro_napi_vuro_bridge.o");
    fs::write(&bridge_c, render_napi_vuro_bridge_c())
        .map_err(|e| format!("write '{}': {e}", bridge_c.display()))?;
    compile_c_object(
        &compiler,
        &bridge_c,
        &bridge_o,
        &[paths.napi_include_dir.as_path(), paths.hardening_include_dir.as_path()],
        &[],
    )?;
    obj_files.push(bridge_o);

    let addon_path = cfg.out_dir.join("vuro_addon_vx.node");
    link_shared_lib(&compiler, &obj_files, &hardening_lib, &addon_path, true)?;

    let manifest_path = cfg.out_dir.join("build_manifest.json");
    let manifest = BuildNapiManifest {
        addon_path,
        manifest_path: manifest_path.clone(),
        compiler,
        retired_handwritten_kernels_c: true,
        lean_tv_checked: tv_checked,
        lean_tv_passed: !tv_checked || !tv_results.is_empty(),
        lean_tv_count: tv_results.len(),
        lean_tv_results: tv_results,
        modules,
    };
    fs::write(&manifest_path, manifest.to_json())
        .map_err(|e| format!("write '{}': {e}", manifest_path.display()))?;
    Ok(manifest)
}

#[derive(Debug, Clone)]
pub struct CompiledFaasHandler {
    pub lib_path: PathBuf,
    pub faas_fn_name: String,
    pub hir_max_depth: Option<u32>,
    pub vx_sha256: String,
    pub c_sha256: String,
}

/// Compiles a `@export(faas)` `.vuro` handler via `vuro-v12` + `vuro-c11 (TargetKind::Faas)`
/// + `libvuro_hardening.a` into a `dlopen`-loadable shared library.
pub fn compile_faas_handler(
    handler_vx: &Path,
    out_dir: &Path,
    compiler_opt: Option<&str>,
    hardening_lib_opt: Option<&Path>,
) -> Result<CompiledFaasHandler, String> {
    let paths = locate_repo_paths()?;
    let hardening_lib = hardening_lib_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.hardening_lib_path.clone());
    if !hardening_lib.is_file() {
        return Err(format!("missing libvuro_hardening.a at '{}'", hardening_lib.display()));
    }
    let compiler = pick_compiler(compiler_opt);
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;

    let vuro_src = fs::read_to_string(handler_vx)
        .map_err(|e| format!("failed to read '{}': {e}", handler_vx.display()))?;
    let vx_sha256 = sha256_hex(vuro_src.as_bytes());
    let compiled = compile_source(handler_vx.to_string_lossy(), &vuro_src);
    if !compiled.is_ok() {
        return Err(format!("vuro-v12 compile failed for '{}':\n{}", handler_vx.display(), compiled.diagnostics_json()));
    }
    let hir = compiled.hir.ok_or_else(|| "missing HIR for faas handler".to_string())?;
    let faas_exp = hir
        .exports
        .iter()
        .find(|e| e.target == ExportTarget::Faas)
        .ok_or_else(|| format!("'{}' has no @export(faas) function", handler_vx.display()))?;
    let faas_fn_name = faas_exp.fn_name.clone();
    let hir_max_depth = faas_exp.max_depth;

    let c_src = emit_c11(&hir, &C11EmitOptions {
        target: TargetKind::Faas,
        entry_fn: None,
        emit_main_harness: false,
    })?;
    let c_sha256 = sha256_hex(c_src.as_bytes());
    let faas_c = out_dir.join("handler_faas.c");
    let faas_o = out_dir.join("handler_faas.o");
    fs::write(&faas_c, &c_src).map_err(|e| format!("write '{}': {e}", faas_c.display()))?;
    compile_c_object(
        &compiler,
        &faas_c,
        &faas_o,
        &[],
        &[
            "-Dvuro_json_validate_strict=vuro_vx_json_validate_strict",
            "-Dvuro_seeded_hash64=vuro_vx_seeded_hash64",
        ],
    )?;

    let shim_c = out_dir.join("faas_host_shim.c");
    let shim_o = out_dir.join("faas_host_shim.o");
    fs::write(&shim_c, render_faas_edge_shim_c(&faas_fn_name))
        .map_err(|e| format!("write '{}': {e}", shim_c.display()))?;
    compile_c_object(
        &compiler,
        &shim_c,
        &shim_o,
        &[paths.hardening_include_dir.as_path()],
        &[],
    )?;

    let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
    let lib_path = out_dir.join(format!("libvuro_edge_handler.{ext}"));
    link_shared_lib(&compiler, &[faas_o, shim_o], &hardening_lib, &lib_path, false)?;

    Ok(CompiledFaasHandler { lib_path, faas_fn_name, hir_max_depth, vx_sha256, c_sha256 })
}

pub fn run_lean_tv_check(tv_bin: &Path, witness_json: &Path) -> Result<String, String> {
    let out = Command::new(tv_bin)
        .arg("--check")
        .arg(witness_json)
        .output()
        .map_err(|e| format!("failed to run '{}': {e}", tv_bin.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() || !stdout.starts_with("TV_PASS:") {
        return Err(format!(
            "Lean 4 translation validation FAILED for '{}' (rc={:?}): {} {}",
            witness_json.display(),
            out.status.code(),
            stdout,
            stderr
        ));
    }
    Ok(stdout)
}

fn compile_c_object(
    compiler: &str,
    src_c: &Path,
    out_o: &Path,
    include_dirs: &[&Path],
    extra_defs: &[&str],
) -> Result<(), String> {
    let mut cmd = Command::new(compiler);
    cmd.args([
        "-std=c11",
        "-O3",
        "-fPIC",
        "-ffp-contract=off",
        "-fno-math-errno",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    cmd.arg("-march=native");
    for inc in include_dirs {
        cmd.arg("-I").arg(inc);
    }
    for def in extra_defs {
        cmd.arg(def);
    }
    cmd.arg("-c").arg(src_c).arg("-o").arg(out_o);
    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke C compiler '{compiler}': {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cc failed for '{}':\n{}{}",
            src_c.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn link_shared_lib(
    compiler: &str,
    objs: &[PathBuf],
    hardening_lib: &Path,
    out_lib: &Path,
    is_napi_addon: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(compiler);
    cmd.arg("-shared");
    #[cfg(target_os = "macos")]
    {
        if is_napi_addon {
            cmd.args(["-undefined", "dynamic_lookup"]);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = is_napi_addon;
        cmd.args(["-fPIC", "-Wl,--exclude-libs,ALL"]);
    }
    for o in objs {
        cmd.arg(o);
    }
    cmd.arg(hardening_lib);
    cmd.arg("-lm");
    #[cfg(target_os = "linux")]
    cmd.args(["-lpthread", "-ldl"]);
    cmd.arg("-o").arg(out_lib);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to link '{}': {e}", out_lib.display()))?;
    if !output.status.success() {
        return Err(format!(
            "link failed for '{}':\n{}{}",
            out_lib.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
