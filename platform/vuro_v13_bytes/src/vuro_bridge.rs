//! Bridge compiling `vuro_src/byte_scanner.vuro` through `vuro-v12` (`VuroHIR v1.2`),
//! `vuro-c11` (ISO C11 emission + native execution), and Lean 4 `vuro_hir_tv`.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_c11::{
    compile_and_run_c11, compile_c11_source, compile_vx_to_c11, select_c_compiler, BackendChoice,
    C11EmitOptions, TargetKind,
};
use vuro_v12::{compile_source, extract_witnesses, write_witness_dir};

pub const BYTE_SCANNER_VX_SOURCE: &str = include_str!("../vuro_src/byte_scanner.vuro");
static VX_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct VxKernelVerification {
    pub module_name: String,
    pub soa_tables: u32,
    pub fused_pipelines: u32,
    pub perceus_ops: u32,
    pub c11_bytes: usize,
    pub native_stdout: String,
    pub witnesses_emitted: usize,
    pub tv_banners: Vec<String>,
}

pub fn compile_and_verify_vx_kernel(tv_bin: Option<&Path>) -> Result<VxKernelVerification, String> {
    compile_and_verify_vx_source("byte_scanner.vuro", BYTE_SCANNER_VX_SOURCE, tv_bin)
}

pub fn compile_and_verify_vx_source(
    label: &str, vuro_src: &str, tv_bin: Option<&Path>,
) -> Result<VxKernelVerification, String> {
    let compiled = compile_source(label, vuro_src);
    if !compiled.is_ok() {
        return Err(format!("VURO v1.2 check failed on {label}: {}", compiled.diagnostics_json()));
    }
    let hir = compiled.hir.ok_or_else(|| format!("missing VuroHIR v1.2 output for {label}"))?;
    let witnesses = extract_witnesses(&hir);
    if witnesses.len() != 3 {
        return Err(format!("expected 3 HirPassWitness records, got {}", witnesses.len()));
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "vuro_v13_bytes_vx_{}_{}",
        std::process::id(),
        VX_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("failed to create {}: {e}", tmp_dir.display()))?;

    let result = (|| -> Result<VxKernelVerification, String> {
        let (cc, mut c11_len) = (select_c_compiler(BackendChoice::C11), 0usize);
        for target in [TargetKind::C11, TargetKind::Napi, TargetKind::Faas] {
            let (_h, c_src) = compile_vx_to_c11(label, vuro_src, &C11EmitOptions { target, entry_fn: None, emit_main_harness: false })?;
            if target == TargetKind::C11 { c11_len = c_src.len(); }
            compile_c11_source(&c_src, &tmp_dir.join(format!("kernel_{}.o", target.as_str())), &cc, true, true)?;
        }

        let run_res = compile_and_run_c11(label, vuro_src, BackendChoice::C11, None)?;
        if run_res.exit_code != 0 {
            return Err(format!("{label} exited {}: {}", run_res.exit_code, run_res.stderr));
        }

        let paths = write_witness_dir(&hir, &tmp_dir.join("witnesses"))?;
        let mut tv_banners = Vec::new();
        if let Some(tv) = tv_bin {
            for wp in &paths {
                let out = Command::new(tv).arg("--check").arg(wp).output()
                    .map_err(|e| format!("failed to invoke {}: {e}", tv.display()))?;
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !out.status.success() || !stdout.starts_with("TV_PASS:") {
                    return Err(format!("Lean 4 vuro_hir_tv rejected {}: {}", wp.display(), stdout));
                }
                tv_banners.push(stdout);
            }
        }

        Ok(VxKernelVerification {
            module_name: hir.module_name.clone(), soa_tables: hir.stats.soa_tables,
            fused_pipelines: hir.stats.fused_pipelines, perceus_ops: hir.stats.perceus_ops_inserted,
            c11_bytes: c11_len, native_stdout: run_res.stdout.trim().to_string(),
            witnesses_emitted: paths.len(), tv_banners,
        })
    })();

    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}
