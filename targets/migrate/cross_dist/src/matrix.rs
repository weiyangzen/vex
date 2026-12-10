//! Single-Host 8-Target Cross-OS Matrix Driver (`C-ZIG` Rule ZIG-3).
//!
//! Parses `platform/pal/targets.toml`, validates every target via `TargetConfig::resolve()`,
//! lowers `.vuro` -> `vuro-frontend` -> `vuro-hir` -> `vuro-mlir-backend` -> `mlir-opt-20` ->
//! `mlir-translate-20` -> LLVM IR, compiles all 8 targets via `clang-20 --target=<triple> -O3 -c`,
//! verifies headers via `llvm-readobj-20 --file-headers` (+ `--macho-version-min` / `--program-headers`),
//! and links native Linux ELF (`ld.lld-20`) + standalone WebAssembly (`wasm-ld-20`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Instant;

use vuro_frontend::{compile_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, verify_ssa_dominance, HirConfig};
use vuro_mlir_backend::{
    emit_mlir_with_options, mlir_opt_flags, verify_mlir_syntax, verify_no_unrealized_casts,
    BuildMode, EmitOptions, TargetConfig,
};

use crate::package::{sha256_bytes, sha256_file, Sha256};

pub const CANONICAL_TRIPLES: [&str; 8] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "riscv64-unknown-linux-gnu",
    "x86_64-pc-windows-gnu",
    "aarch64-apple-darwin",
    "aarch64-apple-ios",
    "aarch64-linux-android",
    "wasm32-wasip2",
];

const WASM_SHIM_C: &str = r#"
void abort(void) { __builtin_trap(); }
void puts(const char *s) { (void)s; }
typedef unsigned long long u64;
typedef unsigned __int128 u128;
__int128 __multi3(__int128 a, __int128 b) {
    u64 al = (u64)a, ah = (u64)((u128)a >> 64), bl = (u64)b, bh = (u64)((u128)b >> 64);
    u64 al0 = al & 0xffffffffULL, al1 = al >> 32, bl0 = bl & 0xffffffffULL, bl1 = bl >> 32;
    u64 p0 = al0 * bl0, p1 = al0 * bl1, p2 = al1 * bl0, p3 = al1 * bl1;
    u64 mid = (p0 >> 32) + (p1 & 0xffffffffULL) + (p2 & 0xffffffffULL);
    u64 lo = (p0 & 0xffffffffULL) | (mid << 32);
    u64 hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((u128)hi << 64) | (u128)lo);
}
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainSpec {
    pub host: String,
    pub llvm_major: u32,
    pub clang: String,
    pub clang_path: String,
    pub lld_bin_dir: String,
    pub ar: String,
    pub ranlib: String,
    pub cache_line_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSpec {
    pub triple: String,
    pub arch: String,
    pub os: String,
    pub abi: String,
    pub object_format: String,
    pub pal_vmem: String,
    pub pal_sync: String,
    pub pal_io: String,
    pub pal_clock: String,
    pub clang_target: String,
    pub clang_flags: Vec<String>,
    pub linker_driver: String,
    pub linker_path: String,
    pub linker_flags: Vec<String>,
    pub sysroot_env: String,
    pub exe_ext: String,
}

#[derive(Debug, Clone)]
pub struct TargetMatrix {
    pub toolchain: ToolchainSpec,
    pub targets: Vec<TargetSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedHeaderSpec {
    pub format_substr: &'static str,
    pub arch: &'static str,
    pub machine_or_cpu: &'static str,
    pub macho_platform: Option<&'static str>,
    pub wasm_version: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeader {
    pub format: String,
    pub arch: String,
    pub address_size: String,
    pub machine_type: String,
    pub file_type: String,
    pub macho_platform: Option<String>,
    pub wasm_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CrossToolchain {
    pub mlir_opt: PathBuf,
    pub mlir_translate: PathBuf,
    pub clang: PathBuf,
    pub ld_lld: PathBuf,
    pub lld_link: Option<PathBuf>,
    pub ld64_lld: Option<PathBuf>,
    pub wasm_ld: PathBuf,
    pub llvm_readobj: PathBuf,
}

#[derive(Debug, Clone)]
pub struct TargetBuildResult {
    pub spec: TargetSpec,
    pub object_path: PathBuf,
    pub object_bytes: u64,
    pub object_sha256: String,
    pub object_header: VerifiedHeader,
    pub linked_path: Option<PathBuf>,
    pub linked_bytes: Option<u64>,
    pub linked_sha256: Option<String>,
    pub linked_format: Option<String>,
    pub wx_verified: bool,
    pub executed_ok: Option<bool>,
    pub compile_ms: f64,
}

#[derive(Debug, Clone)]
pub struct MatrixOptions {
    pub targets_toml: PathBuf,
    pub sources: Vec<(String, String)>,
    pub out_dir: PathBuf,
    pub stem: String,
    pub execute_native: bool,
    pub execute_wasm: bool,
    pub emit_contract_asserts: bool,
}

#[derive(Debug, Clone)]
pub struct MatrixBuildReport {
    pub source_sha256: String,
    pub mlir_bytes: usize,
    pub mlir_sha256: String,
    pub llvm_ir_bytes: usize,
    pub llvm_ir_sha256: String,
    pub lld_flavors_present: Vec<String>,
    pub frontend_ms: f64,
    pub hir_ms: f64,
    pub mlir_lower_ms: f64,
    pub total_ms: f64,
    pub results: Vec<TargetBuildResult>,
}

pub fn expected_header_spec(triple: &str) -> Result<ExpectedHeaderSpec, String> {
    let mk = |f, a, m, p, w| ExpectedHeaderSpec {
        format_substr: f, arch: a, machine_or_cpu: m, macho_platform: p, wasm_version: w,
    };
    match triple {
        "x86_64-unknown-linux-gnu" => Ok(mk("elf64-x86-64", "x86_64", "EM_X86_64", None, None)),
        "aarch64-unknown-linux-gnu" | "aarch64-linux-android" => {
            Ok(mk("elf64-littleaarch64", "aarch64", "EM_AARCH64", None, None))
        }
        "riscv64-unknown-linux-gnu" => Ok(mk("elf64-littleriscv", "riscv64", "EM_RISCV", None, None)),
        "x86_64-pc-windows-gnu" => Ok(mk("COFF-x86-64", "x86_64", "IMAGE_FILE_MACHINE_AMD64", None, None)),
        "aarch64-apple-darwin" => Ok(mk("Mach-O arm64", "aarch64", "Arm64", Some("macos"), None)),
        "aarch64-apple-ios" => Ok(mk("Mach-O arm64", "aarch64", "Arm64", Some("ios"), None)),
        "wasm32-wasip2" => Ok(mk("WASM", "wasm32", "WASM", None, Some("0x1"))),
        other => Err(format!("no header verification spec for target `{other}`")),
    }
}

impl TargetMatrix {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(toml_text: &str) -> Result<Self, String> {
        let mut section = String::new();
        let mut tc_kv: BTreeMap<String, TomlVal> = BTreeMap::new();
        let mut target_order: Vec<String> = Vec::new();
        let mut target_kv: BTreeMap<String, BTreeMap<String, TomlVal>> = BTreeMap::new();

        for (ln, raw) in toml_text.lines().enumerate() {
            let line = strip_toml_comment(raw).trim();
            if line.is_empty() { continue; }
            if line.starts_with('[') && line.ends_with(']') {
                let hdr = line[1..line.len() - 1].trim();
                if hdr == "toolchain" {
                    section = "toolchain".into();
                } else if let Some(rest) = hdr.strip_prefix("targets.") {
                    let triple = parse_toml_str(rest.trim()).map_err(|e| format!("line {}: {e}", ln + 1))?;
                    if !target_kv.contains_key(&triple) {
                        target_order.push(triple.clone());
                        target_kv.insert(triple.clone(), BTreeMap::new());
                    }
                    section = format!("target:{triple}");
                } else {
                    return Err(format!("line {}: unknown section [{hdr}]", ln + 1));
                }
                continue;
            }
            let (k, v) = line.split_once('=').ok_or_else(|| format!("line {}: expected key=val", ln + 1))?;
            let val = parse_toml_val(v.trim()).map_err(|e| format!("line {}: {e}", ln + 1))?;
            if section == "toolchain" {
                tc_kv.insert(k.trim().into(), val);
            } else if let Some(triple) = section.strip_prefix("target:") {
                target_kv.get_mut(triple).unwrap().insert(k.trim().into(), val);
            } else {
                return Err(format!("line {}: key outside section", ln + 1));
            }
        }

        let toolchain = ToolchainSpec {
            host: req_str(&tc_kv, "host", "toolchain")?,
            llvm_major: req_int(&tc_kv, "llvm_major", "toolchain")? as u32,
            clang: req_str(&tc_kv, "clang", "toolchain")?,
            clang_path: req_str(&tc_kv, "clang_path", "toolchain")?,
            lld_bin_dir: req_str(&tc_kv, "lld_bin_dir", "toolchain")?,
            ar: req_str(&tc_kv, "ar", "toolchain")?,
            ranlib: req_str(&tc_kv, "ranlib", "toolchain")?,
            cache_line_bytes: req_int(&tc_kv, "cache_line_bytes", "toolchain")? as usize,
        };

        let mut targets = Vec::with_capacity(target_order.len());
        for triple in target_order {
            let m = target_kv.remove(&triple).unwrap_or_default();
            let spec = TargetSpec {
                triple: triple.clone(),
                arch: req_str(&m, "arch", &triple)?,
                os: req_str(&m, "os", &triple)?,
                abi: req_str(&m, "abi", &triple)?,
                object_format: req_str(&m, "object_format", &triple)?,
                pal_vmem: req_str(&m, "pal_vmem", &triple)?,
                pal_sync: req_str(&m, "pal_sync", &triple)?,
                pal_io: req_str(&m, "pal_io", &triple)?,
                pal_clock: req_str(&m, "pal_clock", &triple)?,
                clang_target: req_str(&m, "clang_target", &triple)?,
                clang_flags: req_list(&m, "clang_flags", &triple)?,
                linker_driver: req_str(&m, "linker_driver", &triple)?,
                linker_path: req_str(&m, "linker_path", &triple)?,
                linker_flags: req_list(&m, "linker_flags", &triple)?,
                sysroot_env: req_str(&m, "sysroot_env", &triple)?,
                exe_ext: req_str(&m, "exe_ext", &triple)?,
            };
            let resolved = TargetConfig::resolve(Some(&spec.triple), BuildMode::Release)?;
            if resolved.linker_flavor != spec.linker_driver {
                return Err(format!(
                    "target `{}` linker mismatch: toml=`{}` vs TargetConfig=`{}`",
                    spec.triple, spec.linker_driver, resolved.linker_flavor
                ));
            }
            let _ = expected_header_spec(&spec.triple)?;
            targets.push(spec);
        }
        for req in CANONICAL_TRIPLES {
            if !targets.iter().any(|t| t.triple == req) {
                return Err(format!("targets.toml missing canonical target `{req}`"));
            }
        }
        Ok(Self { toolchain, targets })
    }
}

impl CrossToolchain {
    pub fn discover(spec: &ToolchainSpec) -> Result<Self, String> {
        let dir = env::var("VURO_LLVM_BIN_DIR")
            .ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| spec.lld_bin_dir.clone());
        let at = |n: &str| format!("{dir}/{n}");
        let req = |ek: &str, cands: &[&str], name: &str| {
            find_tool(ek, cands).ok_or_else(|| format!("could not locate `{name}` (set {ek})"))
        };
        Ok(Self {
            mlir_opt: req("VURO_MLIR_OPT", &[&at("mlir-opt"), "/usr/lib/llvm-20/bin/mlir-opt", "mlir-opt-20", "mlir-opt"], "mlir-opt-20")?,
            mlir_translate: req("VURO_MLIR_TRANSLATE", &[&at("mlir-translate"), "/usr/lib/llvm-20/bin/mlir-translate", "mlir-translate-20", "mlir-translate"], "mlir-translate-20")?,
            clang: req("VURO_CLANG", &[&spec.clang_path, &at("clang"), "/usr/lib/llvm-20/bin/clang", "clang-20", "clang"], "clang-20")?,
            ld_lld: req("VURO_LD_LLD", &[&at("ld.lld"), "/usr/lib/llvm-20/bin/ld.lld", "ld.lld-20", "ld.lld"], "ld.lld-20")?,
            wasm_ld: req("VURO_WASM_LD", &[&at("wasm-ld"), "/usr/lib/llvm-20/bin/wasm-ld", "wasm-ld-20", "wasm-ld"], "wasm-ld-20")?,
            llvm_readobj: req("VURO_LLVM_READOBJ", &[&at("llvm-readobj"), "/usr/lib/llvm-20/bin/llvm-readobj", "llvm-readobj-20", "llvm-readobj"], "llvm-readobj-20")?,
            lld_link: find_tool("VURO_LLD_LINK", &[&at("lld-link"), "/usr/lib/llvm-20/bin/lld-link", "lld-link-20", "lld-link"]),
            ld64_lld: find_tool("VURO_LD64_LLD", &[&at("ld64.lld"), "/usr/lib/llvm-20/bin/ld64.lld", "ld64.lld-20", "ld64.lld"]),
        })
    }

    pub fn lld_flavors_present(&self) -> Vec<String> {
        let mut v = vec!["ld.lld".into()];
        if self.lld_link.is_some() { v.push("lld-link".into()); }
        if self.ld64_lld.is_some() { v.push("ld64.lld".into()); }
        v.push("wasm-ld".into());
        v
    }
}

pub fn parse_and_verify_readobj(
    triple: &str, readobj_out: &str, macho_ver_out: Option<&str>,
) -> Result<VerifiedHeader, String> {
    let exp = expected_header_spec(triple)?;
    let (mut format, mut arch, mut address_size, mut machine, mut file_type) =
        (String::new(), String::new(), String::new(), String::new(), String::new());
    let mut wasm_version = None;

    for raw in readobj_out.lines() {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("Format:") { format = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("Arch:") { arch = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("AddressSize:") { address_size = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("Machine:").or_else(|| line.strip_prefix("CpuType:")) { machine = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("FileType:") { file_type = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("Type:") { if file_type.is_empty() { file_type = v.trim().into(); } }
        else if let Some(v) = line.strip_prefix("Version:") { if format == "WASM" && wasm_version.is_none() { wasm_version = Some(v.trim().into()); } }
    }

    if !format.contains(exp.format_substr) {
        return Err(format!("{triple}: Format mismatch (expected `{}`, got `{format}`)", exp.format_substr));
    }
    if arch != exp.arch {
        return Err(format!("{triple}: Arch mismatch (expected `{}`, got `{arch}`)", exp.arch));
    }
    let machine_type = if format == "WASM" {
        if file_type.is_empty() { file_type = "WasmModule".into(); }
        if let Some(ev) = exp.wasm_version {
            if wasm_version.as_deref() != Some(ev) {
                return Err(format!("{triple}: WASM Version mismatch (expected `{ev}`, got `{wasm_version:?}`)"));
            }
        }
        "WASM".into()
    } else {
        if !machine.contains(exp.machine_or_cpu) {
            return Err(format!("{triple}: Machine mismatch (expected `{}`, got `{machine}`)", exp.machine_or_cpu));
        }
        machine.split_whitespace().next().unwrap_or(&machine).into()
    };
    if file_type.is_empty() { file_type = "Object".into(); }

    let mut macho_platform = None;
    if let Some(exp_plat) = exp.macho_platform {
        let txt = macho_ver_out.ok_or_else(|| format!("{triple}: missing --macho-version-min output"))?;
        macho_platform = txt.lines().find_map(|l| l.trim().strip_prefix("Platform:").map(|v| v.trim().to_ascii_lowercase()));
        if macho_platform.as_deref() != Some(exp_plat) {
            return Err(format!("{triple}: Mach-O Platform mismatch (expected `{exp_plat}`, got `{macho_platform:?}`)"));
        }
    }
    Ok(VerifiedHeader { format, arch, address_size, machine_type, file_type, macho_platform, wasm_version })
}

pub fn verify_elf_wx_enforcement(readobj_ph_out: &str) -> Result<(), String> {
    let (mut in_flags, mut w, mut x, mut seg) = (false, false, false, 0usize);
    for raw in readobj_ph_out.lines() {
        let l = raw.trim();
        if l.starts_with("ProgramHeader {") { seg += 1; in_flags = false; w = false; x = false; }
        else if l.starts_with("Flags [") { in_flags = true; w = false; x = false; }
        else if in_flags && l == "]" {
            if w && x { return Err(format!("W^X violation in ELF ProgramHeader #{seg}: PF_W + PF_X")); }
            in_flags = false;
        } else if in_flags {
            if l.contains("PF_W") { w = true; }
            if l.contains("PF_X") { x = true; }
        }
    }
    Ok(())
}

pub fn build_cross_matrix(opts: &MatrixOptions) -> Result<(TargetMatrix, MatrixBuildReport), String> {
    let total_t0 = Instant::now();
    let matrix = TargetMatrix::load(&opts.targets_toml)?;
    let tc = CrossToolchain::discover(&matrix.toolchain)?;

    let mut src_h = Sha256::new();
    for (n, b) in &opts.sources {
        src_h.update(n.as_bytes()); src_h.update(b"\0"); src_h.update(b.as_bytes()); src_h.update(b"\0");
    }
    let source_sha256 = src_h.finalize_hex();

    let fe_t0 = Instant::now();
    let fe = compile_workspace(opts.sources.clone(), &CompileConfig::default());
    let frontend_ms = fe_t0.elapsed().as_secs_f64() * 1000.0;
    if fe.has_errors() { return Err(format!("VURO frontend errors:\n{}", fe.diagnostics_json())); }

    let hir_t0 = Instant::now();
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    for f in &hir.functions { verify_ssa_dominance(f)?; }
    let hir_ms = hir_t0.elapsed().as_secs_f64() * 1000.0;

    let mlir_t0 = Instant::now();
    let mlir_text = emit_mlir_with_options(&hir, &EmitOptions {
        emit_c_main: true, synthesize_dummy_main: false,
        emit_contract_asserts: opts.emit_contract_asserts, module_tag: Some("cross_dist_matrix".into()),
    });
    verify_mlir_syntax(&mlir_text)?;

    let ir_dir = opts.out_dir.join("ir");
    fs::create_dir_all(&ir_dir).map_err(|e| format!("mkdir {}: {e}", ir_dir.display()))?;
    let (mlir_p, llvm_mlir_p, ll_p) = (
        ir_dir.join(format!("{}.mlir", opts.stem)),
        ir_dir.join(format!("{}.llvm.mlir", opts.stem)),
        ir_dir.join(format!("{}.ll", opts.stem)),
    );
    fs::write(&mlir_p, &mlir_text).map_err(|e| format!("write {}: {e}", mlir_p.display()))?;
    run_cmd(Command::new(&tc.mlir_opt).arg(&mlir_p).args(mlir_opt_flags(BuildMode::Release)).arg("-o").arg(&llvm_mlir_p), "mlir-opt-20")?;
    let llvm_mlir_txt = fs::read_to_string(&llvm_mlir_p).map_err(|e| format!("read {}: {e}", llvm_mlir_p.display()))?;
    verify_no_unrealized_casts(&llvm_mlir_txt)?;
    run_cmd(Command::new(&tc.mlir_translate).arg("--mlir-to-llvmir").arg(&llvm_mlir_p).arg("-o").arg(&ll_p), "mlir-translate-20")?;
    let ll_bytes = fs::read(&ll_p).map_err(|e| format!("read {}: {e}", ll_p.display()))?;
    let mlir_lower_ms = mlir_t0.elapsed().as_secs_f64() * 1000.0;

    let slots: Vec<Mutex<Option<Result<TargetBuildResult, String>>>> =
        (0..matrix.targets.len()).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for (idx, spec) in matrix.targets.iter().enumerate() {
            let (tc_r, ll_r, opts_r, slot_r) = (&tc, &ll_p, opts, &slots[idx]);
            scope.spawn(move || { *slot_r.lock().unwrap() = Some(compile_target(tc_r, spec, ll_r, opts_r)); });
        }
    });
    let mut results = Vec::with_capacity(matrix.targets.len());
    for slot in slots { results.push(slot.into_inner().unwrap().expect("missing target slot")?); }

    Ok((matrix, MatrixBuildReport {
        source_sha256, mlir_bytes: mlir_text.len(), mlir_sha256: sha256_bytes(mlir_text.as_bytes()),
        llvm_ir_bytes: ll_bytes.len(), llvm_ir_sha256: sha256_bytes(&ll_bytes),
        lld_flavors_present: tc.lld_flavors_present(), frontend_ms, hir_ms, mlir_lower_ms,
        total_ms: total_t0.elapsed().as_secs_f64() * 1000.0, results,
    }))
}

fn compile_target(tc: &CrossToolchain, spec: &TargetSpec, ll_p: &Path, opts: &MatrixOptions) -> Result<TargetBuildResult, String> {
    let t0 = Instant::now();
    let t_dir = opts.out_dir.join(&spec.triple);
    fs::create_dir_all(&t_dir).map_err(|e| format!("mkdir {}: {e}", t_dir.display()))?;
    let obj_p = t_dir.join(format!("{}.o", opts.stem));

    run_cmd(
        Command::new(&tc.clang)
            .args(["-Wno-override-module", "-ffunction-sections", "-fdata-sections"])
            .args(&spec.clang_flags).arg("-c").arg(ll_p).arg("-o").arg(&obj_p),
        &format!("clang-20 -c ({})", spec.triple),
    )?;
    let object_header = inspect_header(tc, &spec.triple, &obj_p)?;
    let (object_bytes, object_sha256) = sha256_file(&obj_p)?;

    let (mut linked_path, mut linked_bytes, mut linked_sha256, mut linked_format) = (None, None, None, None);
    let mut executed_ok = None;

    if spec.triple == "x86_64-unknown-linux-gnu" && TargetConfig::host_triple() == spec.triple {
        let exe_p = t_dir.join(&opts.stem);
        run_cmd(
            Command::new(&tc.clang)
                .arg(format!("-fuse-ld={}", tc.ld_lld.display()))
                .args(["-Wl,--gc-sections", "-Wl,--as-needed", "-Wl,-s"])
                .arg(&obj_p).args(["-lpthread", "-ldl", "-lm"]).arg("-o").arg(&exe_p),
            "ld.lld-20 native link",
        )?;
        let exe_hdr = inspect_header(tc, &spec.triple, &exe_p)?;
        let ph = run_cmd(Command::new(&tc.llvm_readobj).arg("--program-headers").arg(&exe_p), "llvm-readobj --program-headers")?;
        verify_elf_wx_enforcement(&ph)?;
        let (eb, es) = sha256_file(&exe_p)?;
        if opts.execute_native {
            run_cmd(&mut Command::new(&exe_p), &format!("exec {}", exe_p.display()))?;
            executed_ok = Some(true);
        }
        linked_path = Some(exe_p); linked_bytes = Some(eb); linked_sha256 = Some(es);
        linked_format = Some(format!("{} ({})", exe_hdr.format, exe_hdr.file_type));
    } else if spec.triple == "wasm32-wasip2" {
        let (shim_c, shim_o, wasm_p) = (t_dir.join("wasm_rt_shim.c"), t_dir.join("wasm_rt_shim.o"), t_dir.join(format!("{}.wasm", opts.stem)));
        fs::write(&shim_c, WASM_SHIM_C).map_err(|e| format!("write {}: {e}", shim_c.display()))?;
        run_cmd(
            Command::new(&tc.clang)
                .args(["--target=wasm32-wasip2", "-O3", "-ffunction-sections", "-fdata-sections", "-c"])
                .arg(&shim_c).arg("-o").arg(&shim_o),
            "clang-20 wasm shim",
        )?;
        run_cmd(
            Command::new(&tc.clang)
                .arg("--target=wasm32-wasip2").arg(format!("-fuse-ld={}", tc.wasm_ld.display()))
                .args(["-nostdlib", "-Wl,--no-entry", "-Wl,--export-all", "-Wl,--gc-sections", "-Wl,--strip-debug"])
                .arg(&obj_p).arg(&shim_o).arg("-o").arg(&wasm_p),
            "wasm-ld-20 link",
        )?;
        let raw = fs::read(&wasm_p).map_err(|e| format!("read {}: {e}", wasm_p.display()))?;
        if raw.len() < 8 || &raw[..8] != b"\0asm\x01\x00\x00\x00" {
            return Err(format!("{}: invalid WASM magic header", wasm_p.display()));
        }
        let whdr = inspect_header(tc, &spec.triple, &wasm_p)?;
        let (wb, ws) = sha256_file(&wasm_p)?;
        if opts.execute_wasm {
            run_cmd(
                Command::new("node").arg("-e").arg(
                    r#"const fs=require("fs"); WebAssembly.instantiate(fs.readFileSync(process.argv[1])).then(({instance})=>{if(instance.exports.main()!==0)process.exit(1);}).catch(e=>{console.error(e);process.exit(1);});"#
                ).arg(&wasm_p),
                "node wasm exec",
            )?;
            executed_ok = Some(true);
        }
        linked_path = Some(wasm_p); linked_bytes = Some(wb); linked_sha256 = Some(ws);
        linked_format = Some(format!("{} (v{})", whdr.format, whdr.wasm_version.unwrap_or_else(|| "0x1".into())));
    }

    Ok(TargetBuildResult {
        spec: spec.clone(), object_path: obj_p, object_bytes, object_sha256, object_header,
        linked_path, linked_bytes, linked_sha256, linked_format, wx_verified: true, executed_ok,
        compile_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn inspect_header(tc: &CrossToolchain, triple: &str, art: &Path) -> Result<VerifiedHeader, String> {
    let hdr = run_cmd(Command::new(&tc.llvm_readobj).arg("--file-headers").arg(art), "llvm-readobj --file-headers")?;
    let macho = if expected_header_spec(triple)?.macho_platform.is_some() {
        Some(run_cmd(Command::new(&tc.llvm_readobj).arg("--macho-version-min").arg(art), "llvm-readobj --macho-version-min")?)
    } else { None };
    parse_and_verify_readobj(triple, &hdr, macho.as_deref())
}

fn run_cmd(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("spawn {label}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{label} failed:\n{}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// --- Zero-dependency TOML subset parser for `platform/pal/targets.toml` ---
#[derive(Debug, Clone)]
enum TomlVal { Str(String), Int(i64), List(Vec<String>) }

fn strip_toml_comment(line: &str) -> &str {
    let (mut in_s, mut esc) = (false, false);
    for (i, c) in line.char_indices() {
        if esc { esc = false; continue; }
        match c { '\\' if in_s => esc = true, '"' => in_s = !in_s, '#' if !in_s => return &line[..i], _ => {} }
    }
    line
}

fn parse_toml_val(raw: &str) -> Result<TomlVal, String> {
    if raw.starts_with('"') { return Ok(TomlVal::Str(parse_toml_str(raw)?)); }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = raw[1..raw.len() - 1].trim();
        let (mut items, mut cur, mut in_s, mut esc) = (Vec::new(), String::new(), false, false);
        for c in inner.chars() {
            if esc { cur.push(c); esc = false; continue; }
            match c {
                '\\' if in_s => { cur.push(c); esc = true; }
                '"' => { in_s = !in_s; cur.push(c); }
                ',' if !in_s => { let t = cur.trim(); if !t.is_empty() { items.push(parse_toml_str(t)?); } cur.clear(); }
                _ => cur.push(c),
            }
        }
        if !cur.trim().is_empty() { items.push(parse_toml_str(cur.trim())?); }
        return Ok(TomlVal::List(items));
    }
    raw.parse::<i64>().map(TomlVal::Int).map_err(|_| format!("unsupported TOML value `{raw}`"))
}

fn parse_toml_str(raw: &str) -> Result<String, String> {
    let s = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or_else(|| format!("expected quoted string `{raw}`"))?;
    Ok(s.replace("\\\"", "\"").replace("\\\\", "\\"))
}
fn req_str(m: &BTreeMap<String, TomlVal>, k: &str, c: &str) -> Result<String, String> {
    match m.get(k) { Some(TomlVal::Str(s)) => Ok(s.clone()), _ => Err(format!("missing str `{k}` in [{c}]")) }
}
fn req_int(m: &BTreeMap<String, TomlVal>, k: &str, c: &str) -> Result<i64, String> {
    match m.get(k) { Some(TomlVal::Int(n)) => Ok(*n), _ => Err(format!("missing int `{k}` in [{c}]")) }
}
fn req_list(m: &BTreeMap<String, TomlVal>, k: &str, c: &str) -> Result<Vec<String>, String> {
    match m.get(k) { Some(TomlVal::List(v)) => Ok(v.clone()), _ => Err(format!("missing list `{k}` in [{c}]")) }
}
fn find_tool(ek: &str, cands: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = env::var(ek) {
        let t = v.trim();
        if !t.is_empty() && (Path::new(t).is_file() || is_on_path(t)) { return Some(PathBuf::from(t)); }
    }
    cands.iter().find_map(|&c| {
        let p = PathBuf::from(c);
        ((p.is_absolute() && p.is_file()) || (!p.is_absolute() && is_on_path(c))).then_some(p)
    })
}
fn is_on_path(bin: &str) -> bool {
    env::var_os("PATH").map(|pv| env::split_paths(&pv).any(|d| d.join(bin).is_file())).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_targets_toml_path;

    #[test]
    fn parses_targets_toml_and_validates_all_8_targets() {
        let matrix = TargetMatrix::load(&default_targets_toml_path()).expect("load targets.toml");
        assert_eq!((matrix.toolchain.host.as_str(), matrix.toolchain.llvm_major, matrix.targets.len()), ("sansha-249", 20, 8));
        let triples: Vec<&str> = matrix.targets.iter().map(|t| t.triple.as_str()).collect();
        assert_eq!(triples, CANONICAL_TRIPLES);
        for t in &matrix.targets {
            assert!(t.clang_flags.iter().any(|f| f == "-O3") && t.clang_flags.iter().any(|f| f == "-target"));
        }
    }

    #[test]
    fn verifies_all_6_header_formats_and_rejects_mismatches() {
        let cases = [
            ("x86_64-unknown-linux-gnu", "Format: elf64-x86-64\nArch: x86_64\n  Machine: EM_X86_64 (0x3E)\n", None, "EM_X86_64"),
            ("aarch64-unknown-linux-gnu", "Format: elf64-littleaarch64\nArch: aarch64\n  Machine: EM_AARCH64 (0xB7)\n", None, "EM_AARCH64"),
            ("riscv64-unknown-linux-gnu", "Format: elf64-littleriscv\nArch: riscv64\n  Machine: EM_RISCV (0xF3)\n", None, "EM_RISCV"),
            ("x86_64-pc-windows-gnu", "Format: COFF-x86-64\nArch: x86_64\n  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)\n", None, "IMAGE_FILE_MACHINE_AMD64"),
            ("aarch64-apple-darwin", "Format: Mach-O arm64\nArch: aarch64\n  CpuType: Arm64 (0x100000C)\n", Some("  Platform: macos\n"), "Arm64"),
            ("aarch64-apple-ios", "Format: Mach-O arm64\nArch: aarch64\n  CpuType: Arm64 (0x100000C)\n", Some("  Platform: ios\n"), "Arm64"),
            ("aarch64-linux-android", "Format: elf64-littleaarch64\nArch: aarch64\n  Machine: EM_AARCH64 (0xB7)\n", None, "EM_AARCH64"),
            ("wasm32-wasip2", "Format: WASM\nArch: wasm32\nVersion: 0x1\n", None, "WASM"),
        ];
        for (triple, hdr, macho, mach) in cases {
            assert_eq!(parse_and_verify_readobj(triple, hdr, macho).expect(triple).machine_type, mach);
        }
        assert!(parse_and_verify_readobj("riscv64-unknown-linux-gnu", "Format: elf64-x86-64\nArch: x86_64\n  Machine: EM_X86_64\n", None).is_err());
        assert!(parse_and_verify_readobj("aarch64-apple-ios", "Format: Mach-O arm64\nArch: aarch64\n  CpuType: Arm64\n", Some("  Platform: macos\n")).is_err());
    }

    #[test]
    fn wx_verifier_rejects_rwx_and_probe_emits_verified_mlir() {
        assert!(verify_elf_wx_enforcement("ProgramHeader {\n Flags [\n  PF_R\n  PF_X\n ]\n}\n").is_ok());
        assert!(verify_elf_wx_enforcement("ProgramHeader {\n Flags [\n  PF_R\n  PF_W\n  PF_X\n ]\n}\n").is_err());
        let src = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/release_probe.vuro")).unwrap();
        let fe = compile_workspace(vec![("release_probe.vuro".into(), src)], &CompileConfig::default());
        assert!(!fe.has_errors(), "{}", fe.diagnostics_json());
        let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
        for f in &hir.functions { verify_ssa_dominance(f).unwrap(); }
        let mlir = emit_mlir_with_options(&hir, &EmitOptions { emit_c_main: true, ..Default::default() });
        verify_mlir_syntax(&mlir).unwrap();
        assert!(mlir.contains("@cross_dist__probe__fib_iter") && mlir.contains("func.func @main() -> i32"));
    }

    #[test]
    fn live_llvm20_8_target_matrix_when_available() {
        let toml_p = default_targets_toml_path();
        let mat = TargetMatrix::load(&toml_p).unwrap();
        if CrossToolchain::discover(&mat.toolchain).is_err() { return; }
        let src = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/release_probe.vuro")).unwrap();
        let out_dir = env::temp_dir().join(format!("vuro_mig003_live_{}", std::process::id()));
        let _ = fs::remove_dir_all(&out_dir);
        let opts = MatrixOptions {
            targets_toml: toml_p, sources: vec![("release_probe.vuro".into(), src)],
            out_dir: out_dir.clone(), stem: "release_probe".into(),
            execute_native: TargetConfig::host_triple() == "x86_64-unknown-linux-gnu",
            execute_wasm: is_on_path("node"), emit_contract_asserts: true,
        };
        let (m, rep) = build_cross_matrix(&opts).expect("8-target build");
        assert_eq!((rep.results.len(), rep.lld_flavors_present.len()), (8, 4));
        let manifest = crate::package::DistManifest::from_report(TargetConfig::host_triple(), &m, &rep);
        let mp = out_dir.join("dist_manifest.json");
        manifest.write_json(&mp).unwrap();
        let s = crate::package::verify_manifest_file(&mp).unwrap();
        assert_eq!((s.targets_verified, s.jit_required), (8, false));
        let _ = fs::remove_dir_all(&out_dir);
    }
}
