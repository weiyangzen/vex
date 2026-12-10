//! Dead-Strip Edge Packaging Driver & Node.js Checksum Parity Verifier (`CIO-003`).

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_audit::{audit_binary, json_escape, BinaryAudit};

#[derive(Debug, Clone)]
pub struct EdgeToolchain {
    pub clang: PathBuf,
    pub lld: Option<PathBuf>,
    pub strip: Option<PathBuf>,
    pub vuro_bin: Option<PathBuf>,
    pub runtime_mem_a: Option<PathBuf>,
    pub pal_a: Option<PathBuf>,
    pub runtime_include_dir: Option<PathBuf>,
    pub w4_kernel_vx: Option<PathBuf>,
}

impl EdgeToolchain {
    pub fn discover(repo_root: &Path) -> Result<Self, String> {
        let clang = find_tool("VURO_CLANG", &[
            "/usr/lib/llvm-20/bin/clang", "clang-20", "/opt/homebrew/opt/llvm/bin/clang", "clang",
        ]).ok_or_else(|| "could not locate clang / clang-20".to_string())?;
        let lld = find_tool("VURO_LLD", &["/usr/lib/llvm-20/bin/ld.lld", "ld.lld-20", "lld-20", "ld.lld"]);
        let strip = find_tool("VURO_STRIP", &["/usr/lib/llvm-20/bin/llvm-strip", "llvm-strip-20", "strip"]);
        let plat = repo_root.join("platform");
        Ok(Self {
            clang, lld, strip,
            vuro_bin: env_file("VURO_BIN").or_else(|| ok_file(plat.join("mlir_backend/target/release/vuro"))),
            runtime_mem_a: env_file("VURO_RUNTIME_MEM_LIB").or_else(|| ok_file(plat.join("runtime_mem/target/release/libvuro_runtime_mem.a"))),
            pal_a: env_file("VURO_PAL_LIB").or_else(|| ok_file(plat.join("pal/target/release/libvuro_pal.a"))),
            runtime_include_dir: ok_dir(plat.join("runtime_mem/include")),
            w4_kernel_vx: ok_file(plat.join("mlir_backend/examples/w4_kernel.vuro")),
        })
    }

    pub fn fuse_ld_flag(&self) -> Option<String> {
        self.lld.as_ref().map(|p| if p.is_absolute() && p.exists() { format!("--ld-path={}", p.display()) } else { "-fuse-ld=lld-20".into() })
    }
}

#[derive(Debug, Clone)]
pub struct PackConfig {
    pub repo_root: PathBuf,
    pub c_src_dir: PathBuf,
    pub out_dir: PathBuf,
    pub include_w4: bool,
    pub freestanding_linux: bool,
    pub max_edge_bytes: u64,
}

impl PackConfig {
    pub fn default_for(repo_root: PathBuf, out_dir: PathBuf, include_w4: bool) -> Self {
        Self {
            c_src_dir: repo_root.join("targets/cpu_io/edge_pack/c_src"),
            repo_root, out_dir, include_w4,
            freestanding_linux: cfg!(all(target_os = "linux", target_arch = "x86_64")),
            max_edge_bytes: 20 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackReport { pub out_dir: PathBuf, pub audits: Vec<BinaryAudit> }

impl PackReport {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(1024);
        let _ = write!(s, "{{\"schema_version\":\"vuro-edge-pack-audit/v1\",\"out_dir\":\"{}\",\"binaries\":[", json_escape(&self.out_dir.to_string_lossy()));
        for (i, a) in self.audits.iter().enumerate() { if i > 0 { s.push(','); } s.push_str(&a.to_json()); }
        s.push_str("]}");
        s
    }
}

#[derive(Debug, Clone)]
pub struct ParityResult {
    pub workload: String, pub seed: u32, pub mode: String,
    pub node_checksum: String, pub vuro_checksum: String, pub matched: bool,
}

pub fn pack_edge_binaries(cfg: &PackConfig) -> Result<PackReport, String> {
    let tc = EdgeToolchain::discover(&cfg.repo_root)?;
    fs::create_dir_all(&cfg.out_dir).map_err(|e| format!("mkdir {}: {e}", cfg.out_dir.display()))?;

    let (w1, w2w, w2c) = (cfg.out_dir.join("W1_cold_start"), cfg.out_dir.join("W2_worker"), cfg.out_dir.join("W2_memory_density"));
    compile_edge_c(&tc, &cfg.c_src_dir.join("w1_cold_start.c"), &w1, cfg.freestanding_linux)?;
    compile_edge_c(&tc, &cfg.c_src_dir.join("w2_worker.c"), &w2w, cfg.freestanding_linux)?;
    compile_edge_c(&tc, &cfg.c_src_dir.join("w2_memory_density.c"), &w2c, false)?;

    let mut audits = vec![audit_binary(&w1)?, audit_binary(&w2w)?, audit_binary(&w2c)?];
    if cfg.freestanding_linux {
        for idx in [0usize, 1usize] {
            let a = &audits[idx];
            if !a.meets_edge_budget(cfg.max_edge_bytes, true) {
                return Err(format!("{} failed edge ELF budget: bytes={} stripped={} interp={}", a.name, a.file_bytes, a.is_stripped, a.has_interp));
            }
        }
    }
    if cfg.include_w4 {
        let w4 = cfg.out_dir.join("W4_ecs_soa");
        compile_w4_mlir_binary(&tc, &cfg.c_src_dir.join("w4_ecs_soa.c"), &w4)?;
        let a = audit_binary(&w4)?;
        if cfg!(target_os = "linux") && !a.is_stripped { return Err("W4_ecs_soa must be stripped on Linux".into()); }
        audits.push(a);
    }
    Ok(PackReport { out_dir: cfg.out_dir.clone(), audits })
}

fn compile_edge_c(tc: &EdgeToolchain, src: &Path, out: &Path, freestanding: bool) -> Result<(), String> {
    let mut cmd = Command::new(&tc.clang);
    let opt_flag = if freestanding { "-Os" } else { "-O3" };
    cmd.args(["-std=c11", opt_flag, "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-fdata-sections"]);
    if cfg!(target_os = "linux") {
        cmd.args(["-march=native", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-ident"]);
        if freestanding {
            cmd.args(["-DVURO_LINUX_FREESTANDING", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-nostdlib", "-static"]);
        }
        if let Some(ld) = tc.fuse_ld_flag() { cmd.arg(ld); }
        cmd.args(["-Wl,--gc-sections", "-Wl,-s", "-Wl,--build-id=none", "-Wl,-z,max-page-size=4096", "-Wl,-z,noexecstack"]);
        if !freestanding { cmd.arg("-Wl,--as-needed"); }
    } else if cfg!(target_os = "macos") {
        cmd.arg("-Wl,-dead_strip");
    }
    cmd.arg(src).arg("-o").arg(out);
    run_checked(&mut cmd, &format!("compile {}", src.display()))?;
    if cfg!(target_os = "macos") {
        if let Some(st) = &tc.strip { let _ = Command::new(st).arg(out).output(); }
    }
    Ok(())
}

fn compile_w4_mlir_binary(tc: &EdgeToolchain, driver_c: &Path, out: &Path) -> Result<(), String> {
    let vuro_bin = tc.vuro_bin.as_ref().ok_or("missing compiled `vuro` binary")?;
    let w4_vx = tc.w4_kernel_vx.as_ref().ok_or("missing platform/mlir_backend/examples/w4_kernel.vuro")?;
    let rt_mem = tc.runtime_mem_a.as_ref().ok_or("missing libvuro_runtime_mem.a")?;
    let pal = tc.pal_a.as_ref().ok_or("missing libvuro_pal.a")?;
    let inc = tc.runtime_include_dir.as_ref().ok_or("missing platform/runtime_mem/include")?;

    let tmp = env::temp_dir().join(format!("vuro_edge_w4_{}", std::process::id()));
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {e}", tmp.display()))?;
    let (kernel_o, driver_o) = (tmp.join("w4_kernel.o"), tmp.join("w4_ecs_soa.o"));

    // 1. REAL .vuro -> MLIR-20 -> LLVM-20 native AVX-512 object via `vuro build --release --obj`.
    let mut vc = Command::new(vuro_bin);
    vc.arg("build").arg(w4_vx).args(["--release", "--obj", "-o"]).arg(&kernel_o);
    run_checked(&mut vc, "vuro build w4_kernel.vuro --release --obj")?;

    // 2. Thin C oracle driver.
    let mut cc = Command::new(&tc.clang);
    cc.args(["-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-fdata-sections", "-fPIC"]);
    if cfg!(target_os = "linux") { cc.arg("-march=native"); }
    cc.arg("-I").arg(inc).arg("-c").arg(driver_c).arg("-o").arg(&driver_o);
    run_checked(&mut cc, "clang compile w4_ecs_soa.c")?;

    // 3. Dead-stripped LLD-20 link against libvuro_runtime_mem.a + libvuro_pal.a.
    let mut ld = Command::new(&tc.clang);
    ld.arg("-O3");
    if cfg!(target_os = "linux") {
        ld.arg("-march=native");
        if let Some(f) = tc.fuse_ld_flag() { ld.arg(f); }
        ld.args(["-Wl,--gc-sections", "-Wl,--as-needed", "-Wl,-s"]);
    }
    ld.arg(&kernel_o).arg(&driver_o).arg(rt_mem).arg(pal);
    if cfg!(target_os = "linux") { ld.args(["-luring", "-lpthread", "-ldl", "-lm"]); } else { ld.arg("-lm"); }
    ld.arg("-o").arg(out);
    let res = run_checked(&mut ld, "link W4_ecs_soa");
    let _ = fs::remove_dir_all(&tmp);
    res
}

pub fn verify_node_parity(
    node_bin: &Path, bench_v8_dir: &Path, vuro_bin: &Path,
    workload: &str, script_name: &str, mode: &str, seed: u32, extra_args: &[&str],
) -> Result<ParityResult, String> {
    let seed_str = seed.to_string();
    let node_out = run_stdout(
        Command::new(node_bin).arg(bench_v8_dir.join(script_name)).args(["--mode", mode, "--seed", &seed_str]).args(extra_args),
        &format!("node {script_name}"),
    )?;
    let vuro_out = run_stdout(
        Command::new(vuro_bin).args(["--mode", mode, "--seed", &seed_str]).args(extra_args),
        &format!("vuro {workload}"),
    )?;
    let nc = extract_json_str(&node_out, "checksum").ok_or_else(|| format!("missing node checksum: {node_out}"))?;
    let vc = extract_json_str(&vuro_out, "checksum").ok_or_else(|| format!("missing vuro checksum: {vuro_out}"))?;
    Ok(ParityResult { workload: workload.into(), seed, mode: mode.into(), matched: nc == vc, node_checksum: nc, vuro_checksum: vc })
}

fn extract_json_str(stdout: &str, field: &str) -> Option<String> {
    let line = stdout.lines().rev().find(|l| !l.trim().is_empty())?.trim();
    let needle = format!("\"{field}\":\"");
    let rest = &line[line.find(&needle)? + needle.len()..];
    Some(rest[..rest.find('"')?].to_string())
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("{label}: spawn failed: {e}"))?;
    if !out.status.success() { return Err(format!("{label} failed:\n{}", String::from_utf8_lossy(&out.stderr))); }
    Ok(())
}

fn run_stdout(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{label}: spawn failed: {e}"))?;
    if !out.status.success() { return Err(format!("{label} failed:\n{}", String::from_utf8_lossy(&out.stderr))); }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn env_file(k: &str) -> Option<PathBuf> { ok_file(PathBuf::from(env::var(k).ok()?.trim())) }
fn ok_file(p: PathBuf) -> Option<PathBuf> { if p.is_file() { Some(p) } else { None } }
fn ok_dir(p: PathBuf) -> Option<PathBuf> { if p.is_dir() { Some(p) } else { None } }

fn find_tool(env_key: &str, candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = env::var(env_key) {
        let t = v.trim();
        if !t.is_empty() && (Path::new(t).is_file() || on_path(t)) { return Some(PathBuf::from(t)); }
    }
    candidates.iter().map(PathBuf::from).find(|p| (p.is_absolute() && p.is_file()) || (!p.is_absolute() && on_path(&p.to_string_lossy())))
}

fn on_path(bin: &str) -> bool {
    env::var_os("PATH").map(|pv| env::split_paths(&pv).any(|d| d.join(bin).is_file())).unwrap_or(false)
}
