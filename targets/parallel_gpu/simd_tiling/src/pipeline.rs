//! MLIR-20 / LLVM-20 Subprocess Lowering Driver, Disassembly Audit & `llvm-mca` Analyzer (`GPU-002`, `C-MLIR`).

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use vuro_mlir_backend::verify_no_unrealized_casts;

use crate::tiling::ArchProfile;

/// Discovered external LLVM-20 / MLIR-20 toolchain binaries.
#[derive(Debug, Clone)]
pub struct SimdToolchain {
    pub mlir_opt: PathBuf,
    pub mlir_translate: PathBuf,
    pub clang: PathBuf,
    pub llvm_objdump: Option<PathBuf>,
    pub llvm_mca: Option<PathBuf>,
}

impl SimdToolchain {
    pub fn discover() -> Result<Self, String> {
        let mlir_opt = find_tool("VURO_MLIR_OPT", &["/usr/lib/llvm-20/bin/mlir-opt", "mlir-opt-20", "mlir-opt", "/opt/homebrew/opt/llvm/bin/mlir-opt"])
            .ok_or("could not locate `mlir-opt-20` (set VURO_MLIR_OPT)")?;
        let mlir_translate = find_tool("VURO_MLIR_TRANSLATE", &["/usr/lib/llvm-20/bin/mlir-translate", "mlir-translate-20", "mlir-translate", "/opt/homebrew/opt/llvm/bin/mlir-translate"])
            .ok_or("could not locate `mlir-translate-20` (set VURO_MLIR_TRANSLATE)")?;
        let clang = find_tool("VURO_CLANG", &["/usr/lib/llvm-20/bin/clang", "clang-20", "/opt/homebrew/opt/llvm/bin/clang", "clang"])
            .ok_or("could not locate `clang-20` (set VURO_CLANG)")?;
        let llvm_objdump = find_tool("VURO_LLVM_OBJDUMP", &["/usr/lib/llvm-20/bin/llvm-objdump", "llvm-objdump-20", "llvm-objdump", "objdump"]);
        let llvm_mca = find_tool("VURO_LLVM_MCA", &["/usr/lib/llvm-20/bin/llvm-mca", "llvm-mca-20", "llvm-mca"]);
        Ok(Self { mlir_opt, mlir_translate, clang, llvm_objdump, llvm_mca })
    }
}

/// Output paths and intermediate IR produced by [`compile_mlir_to_artifacts`].
#[derive(Debug, Clone)]
pub struct CompileArtifacts {
    pub arch: ArchProfile,
    pub mlir_path: PathBuf,
    pub lowered_mlir_path: PathBuf,
    pub llvm_ir_path: PathBuf,
    pub asm_path: PathBuf,
    pub obj_path: Option<PathBuf>,
    pub shared_lib_path: Option<PathBuf>,
    pub lowered_mlir: String,
    pub llvm_ir: String,
    pub asm_text: String,
}

/// Summary of SIMD instructions observed in native disassembly or cross-compiled assembly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisasmReport {
    pub vfmadd_ps_zmm: usize,
    pub vfmadd_pd_zmm: usize,
    pub total_vfmadd_zmm: usize,
    pub total_zmm_insts: usize,
    pub neon_fmla_count: usize,
    pub sve_fmla_count: usize,
    pub sve_vscale_count: usize,
    pub sample_fma_lines: Vec<String>,
}

/// Parsed microarchitectural throughput report from `llvm-mca`.
#[derive(Debug, Clone)]
pub struct McaReport {
    pub function: String,
    pub mcpu: String,
    pub analyzed_hot_loop: bool,
    pub fma_insts_in_region: usize,
    pub iterations: u64,
    pub instructions: u64,
    pub total_cycles: u64,
    pub total_uops: u64,
    pub dispatch_width: u64,
    pub uops_per_cycle: f64,
    pub ipc: f64,
    pub block_rthroughput: f64,
    pub raw_header: String,
}

/// Local structural verification report for emitted `linalg`/`vector` MLIR.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VectorVerifyReport {
    pub func_count: usize,
    pub linalg_ops: usize,
    pub vector_ops: usize,
    pub vector_fma_ops: usize,
    pub vector_transfer_ops: usize,
    pub vector_reduction_ops: usize,
    pub vector_vscale_ops: usize,
    pub scf_for_ops: usize,
    pub dialects_seen: Vec<String>,
}

/// Strict monotonic `mlir-opt-20` lowering pass pipeline for `arch` (`C-MLIR` Rules 4 & 5).
pub fn mlir_opt_vector_flags(arch: ArchProfile) -> Vec<String> {
    let vec_to_scf = if arch == ArchProfile::Sve2 { "--convert-vector-to-scf=lower-scalable=true" } else { "--convert-vector-to-scf" };
    let vec_to_llvm = format!("--convert-vector-to-llvm={} reassociate-fp-reductions=true", arch.mlir_vector_to_llvm_flag());
    vec![
        "--verify-each".into(), "--canonicalize".into(), "--cse".into(),
        "--convert-linalg-to-loops".into(), vec_to_scf.into(), "--expand-strided-metadata".into(),
        "--lower-affine".into(), "--convert-scf-to-cf".into(), vec_to_llvm,
        "--convert-math-to-llvm".into(), "--convert-arith-to-llvm".into(), "--convert-index-to-llvm".into(),
        "--convert-cf-to-llvm".into(), "--convert-func-to-llvm".into(), "--finalize-memref-to-llvm".into(),
        "--reconcile-unrealized-casts".into(),
    ]
}

/// Verifies lowered LLVM-dialect MLIR contains zero `unrealized_conversion_cast`, `linalg.*`,
/// or unlowered `vector.*` ops (`C-MLIR` Rule 4 & Verification Criterion 1).
pub fn verify_lowered_mlir_clean(lowered_mlir: &str) -> Result<(), String> {
    verify_no_unrealized_casts(lowered_mlir)?;
    for (idx, raw) in lowered_mlir.lines().enumerate() {
        let line = strip_comment(raw).trim();
        for bad in ["linalg.", "vector.transfer_read", "vector.transfer_write", "vector.fma", "vector.load", "vector.store", "vector.reduction"] {
            if line.contains(bad) {
                return Err(format!("lowered MLIR line {} still contains `{bad}`: {line}", idx + 1));
            }
        }
    }
    Ok(())
}

/// Structurally verifies textual `linalg`/`vector` MLIR locally (balanced delimiters, valid dialects,
/// and `C-MLIR` Rule 6 vector-shape discipline).
pub fn verify_vector_mlir_syntax(mlir: &str) -> Result<VectorVerifyReport, String> {
    const DIALECTS: &[&str] = &[
        "func", "arith", "scf", "memref", "cf", "llvm", "builtin", "vector", "linalg", "index",
        "math", "affine", "tensor", "ub", "x86vector", "arm_neon", "arm_sve",
    ];
    let (mut stack, mut rep, mut seen, mut saw_mod) = (Vec::new(), VectorVerifyReport::default(), BTreeSet::new(), false);
    for (idx, raw) in mlir.lines().enumerate() {
        let ln = idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() { continue; }
        let (mut in_s, mut esc) = (false, false);
        for ch in line.chars() {
            if in_s { if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_s = false; } continue; }
            match ch {
                '"' => in_s = true,
                '{' | '(' | '[' => stack.push((ch, ln)),
                '}' | ')' | ']' => {
                    let want = match ch { '}' => '{', ')' => '(', _ => '[' };
                    match stack.pop() {
                        Some((o, _)) if o == want => {}
                        Some((o, l)) => return Err(format!("line {ln}: mismatched `{ch}` closing `{o}` from line {l}")),
                        None => return Err(format!("line {ln}: unexpected `{ch}`")),
                    }
                }
                _ => {}
            }
        }
        if in_s { return Err(format!("line {ln}: unterminated string")); }
        verify_vector_types_on_line(line, ln)?;
        if line == "module {" || line.starts_with("module ") { saw_mod = true; continue; }
        if line.starts_with('}') || line.starts_with('^') || line.starts_with('#') { continue; }
        if line.starts_with("func.func ") {
            seen.insert("func".into());
            if line.ends_with('{') { rep.func_count += 1; }
            continue;
        }
        let rhs = if line.starts_with('%') { line.find(" = ").map(|p| line[p + 3..].trim()).unwrap_or(line) } else { line };
        let clean = rhs.split_whitespace().next().unwrap_or("").split('(').next().unwrap_or("");
        if clean == "return" { seen.insert("func".into()); continue; }
        if let Some((d, op)) = clean.split_once('.') {
            if !DIALECTS.contains(&d) || op.is_empty() { return Err(format!("line {ln}: invalid op `{clean}`")); }
            seen.insert(d.into());
            if d == "linalg" { rep.linalg_ops += 1; }
            if d == "vector" {
                rep.vector_ops += 1;
                match op {
                    "fma" => rep.vector_fma_ops += 1,
                    "transfer_read" | "transfer_write" => rep.vector_transfer_ops += 1,
                    "reduction" => rep.vector_reduction_ops += 1,
                    "vscale" => rep.vector_vscale_ops += 1,
                    _ => {}
                }
            }
            if clean == "scf.for" { rep.scf_for_ops += 1; }
        } else if !clean.is_empty() {
            return Err(format!("line {ln}: unrecognized op `{clean}`"));
        }
    }
    if let Some((o, l)) = stack.pop() { return Err(format!("line {l}: unclosed `{o}`")); }
    if !saw_mod { return Err("MLIR missing top-level `module { ... }`".into()); }
    rep.dialects_seen = seen.into_iter().collect();
    Ok(rep)
}

fn verify_vector_types_on_line(line: &str, ln: usize) -> Result<(), String> {
    let mut rest = line;
    while let Some(pos) = rest.find("vector<") {
        let after = &rest[pos + 7..];
        let Some(end) = after.find('>') else { return Err(format!("line {ln}: unclosed `vector<`")); };
        let dims: Vec<&str> = after[..end].split('x').collect();
        if dims.len() < 2 { return Err(format!("line {ln}: malformed `vector<{}>`", &after[..end])); }
        for (i, &dim) in dims[..dims.len() - 2].iter().enumerate() {
            if dim.starts_with('[') || dim.ends_with(']') {
                return Err(format!("line {ln}: scalable `{dim}` forbidden on outer axis {i} (C-MLIR Rule 6)"));
            }
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

/// Lowers `linalg`/`vector` MLIR through `mlir-opt-20` -> `mlir-translate-20` -> `clang-20 -O3`.
pub fn compile_mlir_to_artifacts(
    tc: &SimdToolchain, mlir_text: &str, arch: ArchProfile, out_dir: &Path, stem: &str, build_shared: bool,
) -> Result<CompileArtifacts, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let mlir_path = out_dir.join(format!("{stem}.mlir"));
    let lowered_mlir_path = out_dir.join(format!("{stem}.lowered.mlir"));
    let llvm_ir_path = out_dir.join(format!("{stem}.ll"));
    let asm_path = out_dir.join(format!("{stem}.s"));
    fs::write(&mlir_path, mlir_text).map_err(|e| format!("write {}: {e}", mlir_path.display()))?;

    run_checked(&mut Command::new(&tc.mlir_opt).arg(&mlir_path).args(mlir_opt_vector_flags(arch)).arg("-o").arg(&lowered_mlir_path), "mlir-opt-20")?;
    let lowered_mlir = fs::read_to_string(&lowered_mlir_path).map_err(|e| format!("read lowered: {e}"))?;
    verify_lowered_mlir_clean(&lowered_mlir)?;

    run_checked(&mut Command::new(&tc.mlir_translate).arg("--mlir-to-llvmir").arg(&lowered_mlir_path).arg("-o").arg(&llvm_ir_path), "mlir-translate-20")?;
    let llvm_ir = fs::read_to_string(&llvm_ir_path).map_err(|e| format!("read llvm ir: {e}"))?;

    let mut asm_cmd = Command::new(&tc.clang);
    asm_cmd.args(["-Wno-override-module", "-O3"]);
    apply_arch_clang_flags(&mut asm_cmd, arch);
    asm_cmd.arg("-S").arg(&llvm_ir_path).arg("-o").arg(&asm_path);
    run_checked(&mut asm_cmd, "clang-20 -S")?;
    let asm_text = fs::read_to_string(&asm_path).map_err(|e| format!("read asm: {e}"))?;

    let (mut obj_path, mut shared_lib_path) = (None, None);
    if arch == ArchProfile::Avx512 && cfg!(target_arch = "x86_64") {
        let obj = out_dir.join(format!("{stem}.o"));
        run_checked(Command::new(&tc.clang).args(["-Wno-override-module", "-O3", "-march=native", "-fPIC", "-c"]).arg(&llvm_ir_path).arg("-o").arg(&obj), "clang-20 -c")?;
        if build_shared {
            let so = out_dir.join(format!("lib{stem}.so"));
            run_checked(Command::new(&tc.clang).args(["-shared", "-O3", "-march=native"]).arg(&obj).arg("-o").arg(&so), "clang-20 -shared")?;
            shared_lib_path = Some(so);
        }
        obj_path = Some(obj);
    }
    Ok(CompileArtifacts { arch, mlir_path, lowered_mlir_path, llvm_ir_path, asm_path, obj_path, shared_lib_path, lowered_mlir, llvm_ir, asm_text })
}

/// Runs `llvm-objdump -d` on a compiled object file and counts AVX-512/NEON/SVE2 vector FMA ops.
pub fn analyze_disassembly(tc: &SimdToolchain, obj_path: &Path) -> Result<DisasmReport, String> {
    let objdump = tc.llvm_objdump.as_ref().ok_or("llvm-objdump / objdump not found")?;
    let out = Command::new(objdump).arg("-d").arg(obj_path).output().map_err(|e| format!("spawn objdump: {e}"))?;
    if !out.status.success() { return Err(format!("objdump failed:\n{}", String::from_utf8_lossy(&out.stderr))); }
    Ok(analyze_asm_text(&String::from_utf8_lossy(&out.stdout)))
}

/// Counts AVX-512 `vfmadd*` `zmm`, NEON `fmla v*`, and SVE2 `fmla z*` instructions in asm/objdump text.
pub fn analyze_asm_text(text: &str) -> DisasmReport {
    let mut r = DisasmReport::default();
    for raw in text.lines() {
        let line = raw.trim();
        let low = line.to_ascii_lowercase();
        if low.contains("zmm") {
            r.total_zmm_insts += 1;
            let ps = low.contains("vfmadd132ps") || low.contains("vfmadd213ps") || low.contains("vfmadd231ps");
            let pd = low.contains("vfmadd132pd") || low.contains("vfmadd213pd") || low.contains("vfmadd231pd");
            if ps { r.vfmadd_ps_zmm += 1; }
            if pd { r.vfmadd_pd_zmm += 1; }
            if ps || pd {
                r.total_vfmadd_zmm += 1;
                if r.sample_fma_lines.len() < 8 { r.sample_fma_lines.push(line.to_string()); }
            }
        }
        if low.contains("fmla") {
            if low.contains(", p") || low.contains("z0.") || low.contains("z1.") || low.contains("z2.") || low.contains("z3.") {
                r.sve_fmla_count += 1;
                if r.sample_fma_lines.len() < 8 { r.sample_fma_lines.push(line.to_string()); }
            } else if low.contains(".4s") || low.contains(".2d") || low.contains("v0.") || low.contains("v1.") {
                r.neon_fmla_count += 1;
                if r.sample_fma_lines.len() < 8 { r.sample_fma_lines.push(line.to_string()); }
            }
        }
        if ["cntw", "cntd", "incw", "incd", "rdvl"].iter().any(|k| low.starts_with(k) || low.contains(&format!("\t{k}"))) {
            r.sve_vscale_count += 1;
        }
    }
    r
}

/// Runs `llvm-mca` on the hottest vector FMA loop block of `fn_symbol` (falling back to `znver4`).
pub fn run_llvm_mca(tc: &SimdToolchain, asm_text: &str, fn_symbol: &str, preferred_mcpu: &str) -> Result<McaReport, String> {
    let mca = tc.llvm_mca.as_ref().ok_or("llvm-mca not found")?;
    let (snippet, hot_loop, fmas) = extract_mca_region(asm_text, fn_symbol)?;
    let cpus = if preferred_mcpu == "znver5" { vec!["znver5", "znver4"] } else { vec![preferred_mcpu, "znver4"] };
    let mut last_err = String::new();
    for cpu in cpus {
        let mut child = Command::new(mca).arg(format!("-mcpu={cpu}")).arg("-iterations=100")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| format!("spawn llvm-mca: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(snippet.as_bytes()); }
        let out = child.wait_with_output().map_err(|e| format!("wait llvm-mca: {e}"))?;
        if out.status.success() {
            return parse_mca_report(fn_symbol, cpu, hot_loop, fmas, &String::from_utf8_lossy(&out.stdout));
        }
        last_err = String::from_utf8_lossy(&out.stderr).into_owned();
    }
    Err(format!("llvm-mca failed on `{fn_symbol}`:\n{last_err}"))
}

/// Links a C harness against compiled MLIR `.o` files with `clang-20 -O3 -march=native` and executes it.
pub fn build_and_run_c_harness(tc: &SimdToolchain, obj_paths: &[&Path], harness_c: &str, out_dir: &Path, bin_name: &str) -> Result<String, String> {
    let (c_path, bin_path) = (out_dir.join(format!("{bin_name}.c")), out_dir.join(bin_name));
    fs::write(&c_path, harness_c).map_err(|e| format!("write harness: {e}"))?;
    let mut cc = Command::new(&tc.clang);
    cc.args(["-std=c11", "-O3", "-march=native", "-Wall", "-Wextra"]).arg(&c_path);
    for p in obj_paths { cc.arg(p); }
    cc.args(["-lm", "-o"]).arg(&bin_path);
    run_checked(&mut cc, "clang harness link")?;
    let run = Command::new(&bin_path).output().map_err(|e| format!("exec {bin_name}: {e}"))?;
    if !run.status.success() {
        return Err(format!("harness `{bin_name}` failed ({:?}):\n{}\n{}", run.status.code(), String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr)));
    }
    Ok(String::from_utf8_lossy(&run.stdout).into_owned())
}

pub fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { env::temp_dir() };
    let dir = base.join(format!("vuro_simd_{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("spawn {label}: {e}"))?;
    if !out.status.success() { return Err(format!("{label} failed:\n{}", String::from_utf8_lossy(&out.stderr))); }
    Ok(())
}

fn apply_arch_clang_flags(cmd: &mut Command, arch: ArchProfile) {
    match arch {
        ArchProfile::Avx512 if cfg!(target_arch = "x86_64") => { cmd.arg("-march=native"); }
        ArchProfile::Avx512 => { cmd.args(["-target", "x86_64-unknown-linux-gnu", "-mcpu=znver5"]); }
        ArchProfile::Neon => { cmd.args(["-target", "aarch64-unknown-linux-gnu", "-march=armv8.4-a"]); }
        ArchProfile::Sve2 => { cmd.args(["-target", "aarch64-unknown-linux-gnu", "-march=armv9-a+sve2"]); }
    }
}

fn extract_mca_region(asm_text: &str, fn_symbol: &str) -> Result<(String, bool, usize), String> {
    let label = format!("{fn_symbol}:");
    let (mut in_fn, mut blocks, mut cur) = (false, Vec::<Vec<String>>::new(), Vec::<String>::new());
    for raw in asm_text.lines() {
        let code = raw.trim().split('#').next().unwrap_or("").trim();
        if !in_fn {
            if code == label || code == format!("_{label}") { in_fn = true; }
            continue;
        }
        if code.starts_with(".Lfunc_end") || (code.starts_with(".size") && code.contains(fn_symbol)) { break; }
        if code.ends_with(':') { if !cur.is_empty() { blocks.push(std::mem::take(&mut cur)); } continue; }
        if !code.is_empty() && !code.starts_with('.') && !code.starts_with("//") { cur.push(code.to_string()); }
    }
    if !cur.is_empty() { blocks.push(cur); }
    if blocks.is_empty() { return Err(format!("symbol `{fn_symbol}` not found in assembly")); }

    let is_fma = |l: &str| { let s = l.to_ascii_lowercase(); s.contains("zmm") && (s.contains("vfmadd") || s.contains("vfmsub")) };
    let best = blocks.iter().enumerate().map(|(i, b)| (i, b.iter().filter(|l| is_fma(l)).count())).max_by_key(|&(_, c)| c);
    if let Some((bi, cnt)) = best.filter(|&(_, c)| c > 0) {
        let lines: Vec<String> = blocks[bi].iter().filter(|l| !l.starts_with("ret") && !l.starts_with('j')).cloned().collect();
        if !lines.is_empty() { return Ok((lines.join("\n") + "\n", true, cnt)); }
    }
    let all: Vec<String> = blocks.into_iter().flatten().filter(|l| !l.starts_with("ret") && !l.starts_with('j')).collect();
    let cnt = all.iter().filter(|l| is_fma(l)).count();
    Ok((all.join("\n") + "\n", false, cnt))
}

fn parse_mca_report(fn_symbol: &str, mcpu: &str, hot_loop: bool, fmas: usize, stdout: &str) -> Result<McaReport, String> {
    let (mut iters, mut insts, mut cycs, mut uops, mut dw) = (0, 0, 0, 0, 0);
    let (mut upc, mut ipc, mut brt, mut hdr) = (0.0, 0.0, 0.0, Vec::new());
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with("Instruction Info:") { break; }
        if !t.is_empty() { hdr.push(t.to_string()); }
        if let Some(v) = t.strip_prefix("Iterations:") { iters = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = t.strip_prefix("Instructions:") { insts = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = t.strip_prefix("Total Cycles:") { cycs = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = t.strip_prefix("Total uOps:") { uops = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = t.strip_prefix("Dispatch Width:") { dw = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = t.strip_prefix("uOps Per Cycle:") { upc = v.trim().parse().unwrap_or(0.0); }
        else if let Some(v) = t.strip_prefix("IPC:") { ipc = v.trim().parse().unwrap_or(0.0); }
        else if let Some(v) = t.strip_prefix("Block RThroughput:") { brt = v.trim().parse().unwrap_or(0.0); }
    }
    if cycs == 0 || ipc <= 0.0 { return Err(format!("failed to parse llvm-mca for `{fn_symbol}`:\n{stdout}")); }
    Ok(McaReport {
        function: fn_symbol.into(), mcpu: mcpu.into(), analyzed_hot_loop: hot_loop, fma_insts_in_region: fmas,
        iterations: iters, instructions: insts, total_cycles: cycs, total_uops: uops, dispatch_width: dw,
        uops_per_cycle: upc, ipc, block_rthroughput: brt, raw_header: hdr.join(" | "),
    })
}

fn strip_comment(line: &str) -> &str {
    let (bytes, mut i, mut in_s, mut esc) = (line.as_bytes(), 0, false, false);
    while i < bytes.len() {
        let b = bytes[i];
        if in_s { if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { in_s = false; } }
        else if b == b'"' { in_s = true; }
        else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' { return &line[..i]; }
        i += 1;
    }
    line
}

fn find_tool(env_key: &str, candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = env::var(env_key) {
        let t = v.trim();
        if !t.is_empty() && (Path::new(t).is_file() || is_on_path(t)) { return Some(PathBuf::from(t)); }
    }
    candidates.iter().find_map(|&c| {
        let p = PathBuf::from(c);
        ((p.is_absolute() && p.is_file()) || (!p.is_absolute() && is_on_path(c))).then_some(p)
    })
}

fn is_on_path(bin: &str) -> bool {
    env::var_os("PATH").map(|pv| env::split_paths(&pv).any(|d| d.join(bin).is_file())).unwrap_or(false)
}
