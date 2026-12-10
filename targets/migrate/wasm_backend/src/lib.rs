//! Pure-Rust Zero-LLVM `VuroHIR v1.2 -> Wasm32` Compiler Library (`vuro-wasm32`).
//!
//! Compiles real VURO v1.2 `.vuro` programs directly from `HirV12Program` into
//! WebAssembly 1.0 binaries (`.wasm`), ESM loaders with `memory.grow` buffer-epoch
//! guards (`.mjs`), TypeScript declarations (`.d.ts`), WebGPU compute shaders (`.wgsl`),
//! Lean 4 Translation Validation witnesses, and SHA-256 manifests (`manifest.json`).

pub mod bindgen_emit;
pub mod hir_to_wasm;
pub mod wasm_enc;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vuro_c11::{compile_vx_to_c11, C11EmitOptions, TargetKind};
use vuro_frontend::Severity;
use vuro_v12::{compile_source, write_witness_dir, HirV12Program};

pub use bindgen_emit::{emit_dts, emit_mjs, emit_wgsl, validate_wgsl_output};
pub use hir_to_wasm::{compile_hir_to_wasm, CompiledWasm, WasmCompileOptions};
pub use wasm_enc::{parse_wasm_sections, WASM_MAGIC_HEADER, WASM_MAX_PAGES, WASM_PAGE_BYTES};

#[derive(Debug, Clone)]
pub struct LeanTvVerdict {
    pub pass_kind: String,
    pub witness_file: String,
    pub witness_sha256: String,
    pub verdict: String,
    pub passed: bool,
}

#[derive(Debug, Clone)]
pub struct LeanTvSummary {
    pub checked: bool,
    pub passed: bool,
    pub total_witnesses: usize,
    pub passed_witnesses: usize,
    pub verdicts: Vec<LeanTvVerdict>,
}

#[derive(Debug, Clone)]
pub struct BuildReport {
    pub stem: String,
    pub module_name: String,
    pub out_dir: PathBuf,
    pub wasm_path: PathBuf,
    pub mjs_path: PathBuf,
    pub dts_path: PathBuf,
    pub wgsl_path: PathBuf,
    pub manifest_path: PathBuf,
    pub wasm_bytes: usize,
    pub wasm_sha256: String,
    pub mjs_sha256: String,
    pub dts_sha256: String,
    pub wgsl_sha256: String,
    pub name_section_bytes: usize,
    pub dead_stripped_funcs: usize,
    pub exported_funcs: Vec<String>,
    pub lean_tv: LeanTvSummary,
}

/// Compiles a `.vuro` source string straight to Wasm32 + ESM/TS/WGSL in memory.
pub fn compile_vx_to_wasm(
    path: &str,
    src: &str,
    opts: &WasmCompileOptions,
) -> Result<(HirV12Program, CompiledWasm), String> {
    let out = compile_source(path, src);
    if !out.is_ok() || out.diagnostics.iter().any(|d| d.severity == Severity::Error) {
        return Err(out.diagnostics_json());
    }
    let hir = out.hir.ok_or_else(|| "missing VuroHIR v1.2 program".to_string())?;
    let compiled = compile_hir_to_wasm(&hir, opts)?;
    let secs = parse_wasm_sections(&compiled.encoded.bytes)?;
    if !secs.iter().any(|(id, _, nm)| *id == 0 && nm.as_deref() == Some("name")) {
        return Err("compiled Wasm missing custom `name` section".into());
    }
    Ok((hir, compiled))
}

/// Emits ISO C11 from the exact same `.vuro` source via `vuro-c11` for native parity cross-checks.
pub fn emit_c11_for_parity(path: &str, src: &str) -> Result<String, String> {
    let (_hir, c_src) = compile_vx_to_c11(
        path,
        src,
        &C11EmitOptions { target: TargetKind::Native, entry_fn: None, emit_main_harness: true },
    )?;
    Ok(c_src)
}

/// Builds a `.vuro` file to `.wasm`, `.mjs`, `.d.ts`, `.wgsl`, witnesses, optional Lean 4 TV check, and `manifest.json`.
pub fn build_vx_to_wasm(
    vx_path: &Path,
    out_dir: &Path,
    tv_bin: Option<&Path>,
    opts: &WasmCompileOptions,
) -> Result<BuildReport, String> {
    let src = fs::read_to_string(vx_path)
        .map_err(|e| format!("failed to read '{}': {e}", vx_path.display()))?;
    let stem = vx_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid file stem for '{}'", vx_path.display()))?
        .to_string();

    let (hir, compiled) = compile_vx_to_wasm(&vx_path.to_string_lossy(), &src, opts)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    // Emit Lean 4 Translation Validation witnesses
    let witness_dir = out_dir.join("witnesses");
    let witness_files = write_witness_dir(&hir, &witness_dir)?;
    let lean_tv = verify_witnesses(&witness_files, tv_bin)?;

    // Emit .wasm, .mjs, .d.ts, .wgsl
    let mjs_src = emit_mjs(&hir, &compiled, &stem);
    let dts_src = emit_dts(&hir, &compiled, &stem);
    let wgsl_src = emit_wgsl(&hir);
    validate_wgsl_output(&wgsl_src)?;

    let wasm_path = out_dir.join(format!("{stem}.wasm"));
    let mjs_path = out_dir.join(format!("{stem}.mjs"));
    let dts_path = out_dir.join(format!("{stem}.d.ts"));
    let wgsl_path = out_dir.join(format!("{stem}.wgsl"));
    let manifest_path = out_dir.join("manifest.json");

    fs::write(&wasm_path, &compiled.encoded.bytes)
        .map_err(|e| format!("failed to write '{}': {e}", wasm_path.display()))?;
    fs::write(&mjs_path, &mjs_src)
        .map_err(|e| format!("failed to write '{}': {e}", mjs_path.display()))?;
    fs::write(&dts_path, &dts_src)
        .map_err(|e| format!("failed to write '{}': {e}", dts_path.display()))?;
    fs::write(&wgsl_path, &wgsl_src)
        .map_err(|e| format!("failed to write '{}': {e}", wgsl_path.display()))?;

    let wasm_sha256 = sha256_hex(&compiled.encoded.bytes);
    let mjs_sha256 = sha256_hex(mjs_src.as_bytes());
    let dts_sha256 = sha256_hex(dts_src.as_bytes());
    let wgsl_sha256 = sha256_hex(wgsl_src.as_bytes());

    let report = BuildReport {
        stem: stem.clone(),
        module_name: hir.module_name.clone(),
        out_dir: out_dir.to_path_buf(),
        wasm_path,
        mjs_path,
        dts_path,
        wgsl_path,
        manifest_path: manifest_path.clone(),
        wasm_bytes: compiled.encoded.bytes.len(),
        wasm_sha256,
        mjs_sha256,
        dts_sha256,
        wgsl_sha256,
        name_section_bytes: compiled.encoded.name_section_bytes,
        dead_stripped_funcs: compiled.dead_stripped_funcs,
        exported_funcs: compiled.encoded.exported_funcs.clone(),
        lean_tv,
    };
    let manifest_json = format_manifest_json(&report, &hir, &compiled);
    fs::write(&manifest_path, manifest_json)
        .map_err(|e| format!("failed to write '{}': {e}", manifest_path.display()))?;
    Ok(report)
}

fn verify_witnesses(witness_files: &[PathBuf], tv_bin: Option<&Path>) -> Result<LeanTvSummary, String> {
    let mut verdicts = Vec::with_capacity(witness_files.len());
    let mut passed_count = 0usize;
    for wf in witness_files {
        let bytes = fs::read(wf).map_err(|e| format!("failed to read witness '{}': {e}", wf.display()))?;
        let sha = sha256_hex(&bytes);
        let pass_kind = wf.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown").to_string();
        let file_name = wf.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        if let Some(bin) = tv_bin {
            let out = Command::new(bin)
                .args(["--check"])
                .arg(wf)
                .output()
                .map_err(|e| format!("failed to invoke Lean TV '{}': {e}", bin.display()))?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let ok = out.status.success() && stdout.starts_with("TV_PASS:");
            if !ok {
                return Err(format!(
                    "Lean 4 TV check FAILED for {} (exit={:?}): {} {}",
                    wf.display(), out.status.code(), stdout, stderr
                ));
            }
            passed_count += 1;
            verdicts.push(LeanTvVerdict { pass_kind, witness_file: file_name, witness_sha256: sha, verdict: stdout, passed: true });
        } else {
            verdicts.push(LeanTvVerdict { pass_kind, witness_file: file_name, witness_sha256: sha, verdict: "SKIPPED_NO_TV_BIN".into(), passed: false });
        }
    }
    let checked = tv_bin.is_some();
    let passed = checked && !witness_files.is_empty() && passed_count == witness_files.len();
    Ok(LeanTvSummary {
        checked,
        passed,
        total_witnesses: witness_files.len(),
        passed_witnesses: passed_count,
        verdicts,
    })
}

fn json_str(s: &str) -> String {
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

fn json_str_list(xs: &[String]) -> String {
    let inner: Vec<String> = xs.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn format_manifest_json(r: &BuildReport, hir: &HirV12Program, c: &CompiledWasm) -> String {
    let mut s = String::with_capacity(2048);
    let _ = writeln!(s, "{{");
    let _ = writeln!(s, "  \"schema_version\": \"vuro-wasm32-manifest/v1\",");
    let _ = writeln!(s, "  \"compiler\": \"vuro-wasm32 (pure-rust zero-llvm VuroHIR v1.2 -> Wasm32)\",");
    let _ = writeln!(s, "  \"retired_hand_assembled_wasm\": true,");
    let _ = writeln!(s, "  \"stem\": {},", json_str(&r.stem));
    let _ = writeln!(s, "  \"module\": {},", json_str(&r.module_name));
    let _ = writeln!(s, "  \"artifacts\": {{");
    let _ = writeln!(s, "    \"wasm\": {{ \"file\": {}, \"bytes\": {}, \"sha256\": {} }},", json_str(&format!("{}.wasm", r.stem)), r.wasm_bytes, json_str(&r.wasm_sha256));
    let _ = writeln!(s, "    \"mjs\":  {{ \"file\": {}, \"sha256\": {} }},", json_str(&format!("{}.mjs", r.stem)), json_str(&r.mjs_sha256));
    let _ = writeln!(s, "    \"dts\":  {{ \"file\": {}, \"sha256\": {} }},", json_str(&format!("{}.d.ts", r.stem)), json_str(&r.dts_sha256));
    let _ = writeln!(s, "    \"wgsl\": {{ \"file\": {}, \"sha256\": {} }}", json_str(&format!("{}.wgsl", r.stem)), json_str(&r.wgsl_sha256));
    let _ = writeln!(s, "  }},");
    let _ = writeln!(s, "  \"wasm_bytes\": {},", r.wasm_bytes);
    let _ = writeln!(s, "  \"wasm_sha256\": {},", json_str(&r.wasm_sha256));
    let _ = writeln!(s, "  \"name_section_bytes\": {},", r.name_section_bytes);
    let _ = writeln!(s, "  \"data_section_bytes\": {},", c.encoded.data_bytes);
    let _ = writeln!(s, "  \"initial_pages\": {},", c.encoded.initial_pages);
    let _ = writeln!(s, "  \"max_pages\": {},", c.encoded.max_pages);
    let _ = writeln!(s, "  \"total_hir_funcs\": {},", c.total_hir_funcs);
    let _ = writeln!(s, "  \"live_hir_funcs\": {},", c.live_hir_funcs);
    let _ = writeln!(s, "  \"dead_stripped_funcs\": {},", r.dead_stripped_funcs);
    let _ = writeln!(s, "  \"dead_func_names\": {},", json_str_list(&c.dead_func_names));
    let _ = writeln!(s, "  \"exported_funcs\": {},", json_str_list(&r.exported_funcs));
    let _ = writeln!(s, "  \"imported_funcs\": {},", json_str_list(&c.encoded.imported_funcs));
    let _ = writeln!(s, "  \"hir_stats\": {{ \"soa_tables\": {}, \"fused_pipelines\": {}, \"reactive_nodes\": {}, \"shaders\": {} }},",
        hir.stats.soa_tables, hir.stats.fused_pipelines, hir.stats.reactive_nodes, hir.stats.shaders);
    let _ = writeln!(s, "  \"lean_tv\": {{");
    let _ = writeln!(s, "    \"checked\": {},", r.lean_tv.checked);
    let _ = writeln!(s, "    \"passed\": {},", r.lean_tv.passed);
    let _ = writeln!(s, "    \"total_witnesses\": {},", r.lean_tv.total_witnesses);
    let _ = writeln!(s, "    \"passed_witnesses\": {},", r.lean_tv.passed_witnesses);
    let _ = writeln!(s, "    \"verdicts\": [");
    for (i, v) in r.lean_tv.verdicts.iter().enumerate() {
        let comma = if i + 1 < r.lean_tv.verdicts.len() { "," } else { "" };
        let _ = writeln!(s, "      {{ \"pass_kind\": {}, \"witness_file\": {}, \"witness_sha256\": {}, \"passed\": {}, \"verdict\": {} }}{comma}",
            json_str(&v.pass_kind), json_str(&v.witness_file), json_str(&v.witness_sha256), v.passed, json_str(&v.verdict));
    }
    let _ = writeln!(s, "    ]\n  }}\n}}");
    s
}

/// Pure-Rust zero-dependency FIPS 180-4 SHA-256 hex digest.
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
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn test_hir_sensitivity_constants_formulas_reactives_and_names() {
        let opts = WasmCompileOptions::default();

        // 1. Changing a numeric constant in `.vuro` directly alters compiled `.wasm` bytecode!
        let src_c1 = "module t::c; @export(web) fn scale(x: f32) -> f32 effect(pure) { return x * 2.5f32; }";
        let src_c2 = "module t::c; @export(web) fn scale(x: f32) -> f32 effect(pure) { return x * 7.25f32; }";
        let (_, w1) = compile_vx_to_wasm("c1.vuro", src_c1, &opts).expect("c1");
        let (_, w2) = compile_vx_to_wasm("c2.vuro", src_c2, &opts).expect("c2");
        assert_ne!(w1.encoded.bytes, w2.encoded.bytes, "changing constant must change compiled wasm bytes");
        assert!(w1.encoded.bytes.windows(4).any(|b| b == 2.5f32.to_le_bytes()));
        assert!(w2.encoded.bytes.windows(4).any(|b| b == 7.25f32.to_le_bytes()));

        // 2. Changing formula operator (`+` vs `*`) alters emitted Wasm opcode (`0x92` vs `0x94`)!
        let src_add = "module t::op; @export(web) fn calc(a: f32, b: f32) -> f32 effect(pure) { return a + b; }";
        let src_mul = "module t::op; @export(web) fn calc(a: f32, b: f32) -> f32 effect(pure) { return a * b; }";
        let (_, wa) = compile_vx_to_wasm("add.vuro", src_add, &opts).expect("add");
        let (_, wm) = compile_vx_to_wasm("mul.vuro", src_mul, &opts).expect("mul");
        assert_ne!(wa.encoded.bytes, wm.encoded.bytes);
        assert!(wa.encoded.bytes.windows(3).any(|b| b == [0x20, 0x00, 0x20])); // local.get 0; local.get 1

        // 3. Changing reactive derived expression changes compiled reactive eval bytecode!
        let src_rx1 = "module t::rx; signal s: f32 = 4.0f32; derived d: f32 = s * 3.0f32; @export(web) fn read_d() -> f32 effect(pure) { return d; }";
        let src_rx2 = "module t::rx; signal s: f32 = 4.0f32; derived d: f32 = s + 99.0f32; @export(web) fn read_d() -> f32 effect(pure) { return d; }";
        let (_, wr1) = compile_vx_to_wasm("rx1.vuro", src_rx1, &opts).expect("rx1");
        let (_, wr2) = compile_vx_to_wasm("rx2.vuro", src_rx2, &opts).expect("rx2");
        assert_ne!(wr1.encoded.bytes, wr2.encoded.bytes);
        assert!(wr1.exported_signal_setters.contains(&"vuro_set_signal_s".to_string()));
        assert!(wr1.exported_derived_getters.contains(&"vuro_get_derived_d".to_string()));
        assert!(wr1.encoded.data_bytes >= 24, "CSR tables must be emitted in Wasm Data section");

        // 4. Changing `@export(web)` function name alters export & custom `name` section!
        let src_n1 = "module t::nm; @export(web) fn alpha_kernel(x: u32) -> u32 effect(pure) { return x + 1u32; }";
        let src_n2 = "module t::nm; @export(web) fn beta_kernel(x: u32) -> u32 effect(pure) { return x + 1u32; }";
        let (_, wn1) = compile_vx_to_wasm("n1.vuro", src_n1, &opts).expect("n1");
        let (_, wn2) = compile_vx_to_wasm("n2.vuro", src_n2, &opts).expect("n2");
        assert!(wn1.encoded.exported_funcs.contains(&"alpha_kernel".to_string()));
        assert!(wn2.encoded.exported_funcs.contains(&"beta_kernel".to_string()));
        let s1 = String::from_utf8_lossy(&wn1.encoded.bytes);
        let s2 = String::from_utf8_lossy(&wn2.encoded.bytes);
        assert!(s1.contains("alpha_kernel") && !s1.contains("beta_kernel"));
        assert!(s2.contains("beta_kernel") && !s2.contains("alpha_kernel"));
    }

    #[test]
    fn test_dead_function_elimination_strips_unreachable_helpers() {
        let src = r#"
module t::dce;
fn live_helper(x: u32) -> u32 effect(pure) { return x * 3u32; }
fn unreachable_dead_blob(x: u32) -> u32 effect(pure) { return x ^ 0xCAFEBABEu32; }
@export(web)
fn entry_web(x: u32) -> u32 effect(pure) { return live_helper(x) + 1u32; }
"#;
        let (_, compiled) = compile_vx_to_wasm("dce.vuro", src, &WasmCompileOptions::default()).expect("dce");
        assert_eq!(compiled.dead_stripped_funcs, 1);
        assert_eq!(compiled.dead_func_names, vec!["unreachable_dead_blob"]);
        let raw = String::from_utf8_lossy(&compiled.encoded.bytes);
        assert!(raw.contains("live_helper") && raw.contains("entry_web"));
        assert!(!raw.contains("unreachable_dead_blob"));
    }

    #[test]
    fn test_compiles_repo_v12_examples_to_wasm_and_c11() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().parent().unwrap();
        let rx_path = repo_root.join("platform/vuro_v12/examples/reactive_scene_v12.vuro");
        let rx_src = fs::read_to_string(&rx_path).expect("read reactive_scene_v12.vuro");
        let (hir, wasm) = compile_vx_to_wasm("reactive_scene_v12.vuro", &rx_src, &WasmCompileOptions::default()).expect("wasm");
        assert_eq!(&wasm.encoded.bytes[0..8], &WASM_MAGIC_HEADER);
        assert!(wasm.encoded.name_section_bytes > 50);
        assert!(wasm.encoded.exported_funcs.contains(&"render_grid".to_string()));
        assert!(wasm.encoded.exported_funcs.contains(&"update_viewport".to_string()));
        let mjs = emit_mjs(&hir, &wasm, "reactive_scene_v12");
        assert!(mjs.contains("WasmMemoryEpochGuard") && mjs.contains("cachedBuffer !== current"));
        let dts = emit_dts(&hir, &wasm, "reactive_scene_v12");
        assert!(dts.contains("render_grid") && dts.contains("extern webidl"));

        // Verify the exact same `.vuro` also lowers via vuro-c11!
        let (_, c_src) = compile_vx_to_c11("reactive_scene_v12.vuro", &rx_src, &C11EmitOptions { target: TargetKind::C11, entry_fn: None, emit_main_harness: false }).expect("c11");
        assert!(c_src.contains("vuro_fn_render_grid"));
    }

    #[test]
    fn test_hir_sensitivity_live_v8_execution_values() {
        let node = std::env::var("VURO_LOCAL_NODE")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let home = std::env::var("HOME").unwrap_or_default();
                let cand = format!("{home}/opt/node22/bin/node");
                if Path::new(&cand).is_file() { Some(cand) } else { Some("node".into()) }
            })
            .unwrap();
        if Command::new(&node).arg("--version").output().map_or(true, |o| !o.status.success()) {
            return;
        }
        let opts = WasmCompileOptions::default();
        let cases = [
            ("module t::v1; signal k: f32 = 2.0f32; derived d: f32 = k * 3.0f32; @export(web) fn eval_fn(x: f32) -> f32 effect(pure) { return x + d; }", 5.0f32, 11.0f32),
            ("module t::v2; signal k: f32 = 2.0f32; derived d: f32 = k * 7.0f32; @export(web) fn eval_fn(x: f32) -> f32 effect(pure) { return x * d; }", 5.0f32, 70.0f32),
            ("module t::v3; signal k: f32 = 10.0f32; derived d: f32 = k + 4.0f32; @export(web) fn eval_fn(x: f32) -> f32 effect(pure) { return x * 2.0f32 + d; }", 5.0f32, 24.0f32),
        ];
        let tmp = std::env::temp_dir().join(format!("vuro_wasm_live_hir_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let mut prev_bytes = Vec::new();
        for (idx, (src, arg, expected)) in cases.iter().enumerate() {
            let (_, compiled) = compile_vx_to_wasm(&format!("case{idx}.vuro"), src, &opts).expect("compile");
            assert_ne!(compiled.encoded.bytes, prev_bytes);
            prev_bytes = compiled.encoded.bytes.clone();
            let wp = tmp.join(format!("c{idx}.wasm"));
            fs::write(&wp, &compiled.encoded.bytes).expect("write wasm");
            let js = format!(
                "const fs=require('fs');const b=fs.readFileSync({:?});WebAssembly.instantiate(b,{{}}).then(r=>console.log(r.instance.exports.eval_fn({arg})));",
                wp.to_string_lossy()
            );
            let out = Command::new(&node).args(["-e", &js]).output().expect("run node");
            assert!(out.status.success(), "node failed: {}", String::from_utf8_lossy(&out.stderr));
            let got: f32 = String::from_utf8_lossy(&out.stdout).trim().parse().expect("f32");
            assert!((got - expected).abs() < 1e-5, "case {idx}: got {got}, expected {expected}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
