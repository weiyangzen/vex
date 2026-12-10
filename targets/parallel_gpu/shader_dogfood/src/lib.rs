//! VURO v1.2 `@shader` Single-Source-of-Truth GPU Compiler (`vuro-shader-dogfood`).
//!
//! Compiles real `.vuro` `@shader(workgroup = N)` modules through `vuro-v12` + Lean 4 `vuro_hir_tv`
//! directly into CUDA PTX 8.0 (`sm_86`), WebGPU WGSL, and binary SPIR-V 1.3 (`.spv`).

pub mod emit_ptx;
pub mod emit_spirv;
pub mod emit_wgsl;
pub mod shader_ir;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vuro_v12::{compile_source, write_witness_dir, HirV12Program};

pub use emit_ptx::{emit_ptx, ptx_f32_hex, ptx_f64_hex};
pub use emit_spirv::{emit_spirv, validate_spirv_binary, SpirvInspection, SPIRV_MAGIC, SPIRV_VERSION_1_3};
pub use emit_wgsl::emit_wgsl;
pub use shader_ir::{
    extract_shader_module, BlockPartialReduceSpec, FusedStencilVSearchSpec, KernelKind,
    ShaderKernelIr, ShaderModuleIr, SoaTableUpdateSpec,
};

#[derive(Debug, Clone)]
pub struct CompiledShaderBundle {
    pub source_path: String,
    pub source_sha256: String,
    pub hir: HirV12Program,
    pub ir: ShaderModuleIr,
    pub ptx: String,
    pub wgsl: String,
    pub spv: Vec<u8>,
    pub spv_info: SpirvInspection,
    pub ptx_sha256: String,
    pub wgsl_sha256: String,
    pub spv_sha256: String,
}

#[derive(Debug, Clone)]
pub struct LeanTvReport {
    pub checked: bool,
    pub passed: bool,
    pub witness_paths: Vec<PathBuf>,
    pub results: Vec<String>,
}

/// Compiles VURO `.vuro` source directly to PTX (`sm_86`), WGSL, and validated SPIR-V 1.3.
pub fn compile_vuro_shader(source_path: &str, src: &str) -> Result<CompiledShaderBundle, String> {
    let out = compile_source(source_path, src);
    if !out.is_ok() {
        return Err(format!("vuro-v12 compilation failed:\n{}", out.diagnostics_json()));
    }
    let hir = out.hir.ok_or_else(|| "vuro-v12 produced no HirV12Program".to_string())?;
    let ir = extract_shader_module(&hir)?;
    let ptx = emit_ptx(&ir)?;
    let wgsl = emit_wgsl(&ir)?;
    let spv = emit_spirv(&ir)?;
    let spv_info = validate_spirv_binary(&spv)?;

    Ok(CompiledShaderBundle {
        source_path: source_path.to_string(),
        source_sha256: sha256_hex(src.as_bytes()),
        hir,
        ir,
        ptx_sha256: sha256_hex(ptx.as_bytes()),
        wgsl_sha256: sha256_hex(wgsl.as_bytes()),
        spv_sha256: sha256_hex(&spv),
        ptx,
        wgsl,
        spv,
        spv_info,
    })
}

/// Emits HIR translation validation witnesses and optionally verifies every witness via `vuro_hir_tv`.
pub fn emit_and_verify_witnesses(
    bundle: &CompiledShaderBundle,
    witness_dir: &Path,
    tv_bin: Option<&Path>,
) -> Result<LeanTvReport, String> {
    let witness_paths = write_witness_dir(&bundle.hir, witness_dir)?;
    if witness_paths.is_empty() {
        return Err(format!("no HirPassWitness files emitted for '{}'", bundle.source_path));
    }

    let Some(tv_exe) = tv_bin else {
        return Ok(LeanTvReport { checked: false, passed: false, witness_paths, results: Vec::new() });
    };

    let mut results = Vec::with_capacity(witness_paths.len());
    for wp in &witness_paths {
        let output = Command::new(tv_exe)
            .arg("--check")
            .arg(wp)
            .output()
            .map_err(|e| format!("failed to execute Lean TV binary '{}': {e}", tv_exe.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !output.status.success() || !stdout.starts_with("TV_PASS:") {
            return Err(format!(
                "Lean 4 vuro_hir_tv rejected witness '{}': status={:?} stdout='{}' stderr='{}'",
                wp.display(), output.status.code(), stdout, stderr
            ));
        }
        results.push(stdout);
    }

    Ok(LeanTvReport { checked: true, passed: true, witness_paths, results })
}

/// Writes `<stem>.ptx`, `<stem>.wgsl`, `<stem>.spv`, `<stem>.manifest.json`, and witnesses.
pub fn write_bundle_outputs(
    bundle: &CompiledShaderBundle,
    stem: &str,
    out_dir: &Path,
    tv_bin: Option<&Path>,
) -> Result<(PathBuf, LeanTvReport), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir '{}': {e}", out_dir.display()))?;

    let witness_dir = out_dir.join(format!("{stem}_witnesses"));
    let tv_report = emit_and_verify_witnesses(bundle, &witness_dir, tv_bin)?;

    let ptx_file = format!("{stem}.ptx");
    let wgsl_file = format!("{stem}.wgsl");
    let spv_file = format!("{stem}.spv");
    let manifest_path = out_dir.join(format!("{stem}.manifest.json"));

    fs::write(out_dir.join(&ptx_file), &bundle.ptx)
        .map_err(|e| format!("failed to write {ptx_file}: {e}"))?;
    fs::write(out_dir.join(&wgsl_file), &bundle.wgsl)
        .map_err(|e| format!("failed to write {wgsl_file}: {e}"))?;
    fs::write(out_dir.join(&spv_file), &bundle.spv)
        .map_err(|e| format!("failed to write {spv_file}: {e}"))?;

    let manifest = build_manifest_json(bundle, &ptx_file, &wgsl_file, &spv_file, &tv_report);
    fs::write(&manifest_path, manifest)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;

    Ok((manifest_path, tv_report))
}

fn build_manifest_json(
    b: &CompiledShaderBundle,
    ptx_file: &str,
    wgsl_file: &str,
    spv_file: &str,
    tv: &LeanTvReport,
) -> String {
    let mut s = String::with_capacity(1024);
    writeln!(s, "{{").unwrap();
    writeln!(s, "  \"schema_version\": 1,").unwrap();
    writeln!(s, "  \"compiler\": \"vuro-shader-dogfood/0.1.0\",").unwrap();
    writeln!(s, "  \"source_path\": {},", json_str(&b.source_path)).unwrap();
    writeln!(s, "  \"source_sha256\": {},", json_str(&b.source_sha256)).unwrap();
    writeln!(s, "  \"module\": {},", json_str(&b.ir.module_name)).unwrap();
    writeln!(s, "  \"retired_handwritten_cu\": true,").unwrap();
    writeln!(s, "  \"artifacts\": {{").unwrap();
    writeln!(s, "    \"ptx\": {{\"file\": {}, \"bytes\": {}, \"sha256\": {}}},", json_str(ptx_file), b.ptx.len(), json_str(&b.ptx_sha256)).unwrap();
    writeln!(s, "    \"wgsl\": {{\"file\": {}, \"bytes\": {}, \"sha256\": {}}},", json_str(wgsl_file), b.wgsl.len(), json_str(&b.wgsl_sha256)).unwrap();
    writeln!(
        s,
        "    \"spv\": {{\"file\": {}, \"bytes\": {}, \"sha256\": {}, \"words\": {}, \"instructions\": {}}}",
        json_str(spv_file), b.spv.len(), json_str(&b.spv_sha256), b.spv_info.word_count, b.spv_info.instruction_count
    )
    .unwrap();
    writeln!(s, "  }},").unwrap();
    writeln!(s, "  \"kernels\": [").unwrap();
    for (i, k) in b.ir.kernels.iter().enumerate() {
        let comma = if i + 1 < b.ir.kernels.len() { "," } else { "" };
        writeln!(
            s,
            "    {{\"name\": {}, \"kind\": {}, \"workgroup_size\": {}, \"fast_math_reassoc\": {}}}{comma}",
            json_str(&k.name), json_str(k.kind.tag()), k.workgroup_size, k.fast_math_reassoc
        )
        .unwrap();
    }
    writeln!(s, "  ],").unwrap();
    writeln!(s, "  \"lean_tv\": {{").unwrap();
    writeln!(s, "    \"checked\": {},", tv.checked).unwrap();
    writeln!(s, "    \"passed\": {},", tv.passed).unwrap();
    writeln!(s, "    \"witnesses_checked\": {},", tv.results.len()).unwrap();
    write!(s, "    \"results\": [").unwrap();
    for (i, r) in tv.results.iter().enumerate() {
        if i > 0 { s.push_str(", "); }
        s.push_str(&json_str(r));
    }
    writeln!(s, "]").unwrap();
    writeln!(s, "  }}").unwrap();
    writeln!(s, "}}").unwrap();
    s
}

fn json_str(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for ch in v.chars() {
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

/// Zero-dependency FIPS 180-4 SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(add[i]);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(out, "{word:08x}");
    }
    out
}
