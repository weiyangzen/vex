//! Zero-dependency `VuroHIR v1.2 -> ISO C11` fallback backend and unified `vuro` CLI library.

pub mod driver;
pub mod emit;
pub mod runtime_hdr;

pub use driver::{
    build_vx_source, compile_and_run_c11, compile_c11_source, detect_best_backend, find_mlir_opt,
    resolve_backend, select_c_compiler, BuildResult, RunResult,
};
pub use emit::emit_c11;

use vuro_v12::{compile_source, HirV12Program};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind { Native, C11, Napi, Faas }

impl TargetKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "native" => Ok(Self::Native), "c11" => Ok(Self::C11),
            "napi" => Ok(Self::Napi), "faas" => Ok(Self::Faas),
            other => Err(format!("unknown target '{other}' (expected native|c11|napi|faas)")),
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Native => "native", Self::C11 => "c11", Self::Napi => "napi", Self::Faas => "faas" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendChoice { Auto, C11, Mlir }

impl BackendChoice {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto), "c11" => Ok(Self::C11), "mlir" => Ok(Self::Mlir),
            other => Err(format!("unknown backend '{other}' (expected auto|c11|mlir)")),
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Auto => "auto", Self::C11 => "c11", Self::Mlir => "mlir" }
    }
}

#[derive(Debug, Clone)]
pub struct C11EmitOptions { pub target: TargetKind, pub entry_fn: Option<String>, pub emit_main_harness: bool }

impl Default for C11EmitOptions {
    fn default() -> Self { Self { target: TargetKind::C11, entry_fn: None, emit_main_harness: false } }
}

/// Parses, checks, optimizes (`VuroHIR v1.2`), and emits ISO C11 for a `.vuro` source string.
pub fn compile_vx_to_c11(path: &str, src: &str, opts: &C11EmitOptions) -> Result<(HirV12Program, String), String> {
    let out = compile_source(path, src);
    if !out.is_ok() { return Err(out.diagnostics_json()); }
    let hir = out.hir.ok_or_else(|| "missing VuroHIR v1.2 program".to_string())?;
    let c_src = emit_c11(&hir, opts)?;
    Ok((hir, c_src))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_hello_physics_compile_and_run_deterministic() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/hello_physics.vuro");
        let src = std::fs::read_to_string(&ex).expect("read hello_physics.vuro");
        let r1 = compile_and_run_c11("hello_physics.vuro", &src, BackendChoice::C11, None).expect("run 1");
        let r2 = compile_and_run_c11("hello_physics.vuro", &src, BackendChoice::Auto, None).expect("run 2");
        assert_eq!((r1.exit_code, r2.exit_code), (0, 0));
        assert_eq!(r1.stdout, r2.stdout);
        let energy: f64 = r1.stdout.trim().parse().expect("energy");
        let gy_dt = -9.8125f64 * 0.0625f64;
        let expected: f64 = [(2.0, 2.0, 0.0), (4.0, -1.5, 1.0), (1.5, 0.5, -0.5)].iter()
            .map(|&(m, vx, vy0)| { let mut vy = vy0; for _ in 0..10 { vy += gy_dt; } 0.5 * m * (vx * vx + vy * vy) })
            .sum();
        assert!((energy - expected).abs() < 1e-5, "got {energy}, expected {expected}");
    }

    #[test]
    fn test_all_12_scalars_f16_u8_clamp_and_result_try() {
        let src = r#"
module test::all12;
extern host fn vuro_print_f64(v: f64) -> void effect(io);
fn compute_all() -> Result<f64, i32> effect(pure) {
    let a: u8 = 1u8; let b: i8 = -1i8; let c: u16 = 2u16; let d: i16 = -2i16;
    let e: u32 = 3u32; let f: i32 = -3i32; let g: u64 = 4u64; let h: i64 = -4i64;
    let i: f16 = 1.5f16; let j: f32 = 2.5f32; let k: f64 = 3.5f64;
    let l: u8_clamped = to_u8_clamp(300.0);
    let q: i64 = div_checked(20i64, 4i64)?;
    return ok(to_f64(a) + to_f64(b) + to_f64(c) + to_f64(d) + to_f64(e) + to_f64(f)
        + to_f64(g) + to_f64(h) + to_f64(i) + to_f64(j) + k + to_f64(l) + to_f64(q));
}
fn main() -> i32 effect(io) {
    match compute_all() { ok(v) -> { vuro_print_f64(v); return 0i32; }, err(e) -> { return e; }, }
}
"#;
        let run = compile_and_run_c11("all12.vuro", src, BackendChoice::C11, None).expect("all12");
        assert_eq!(run.exit_code, 0);
        let val: f64 = run.stdout.trim().parse().expect("f64");
        assert!((val - 267.5).abs() < 1e-6, "got {val}");
    }

    #[test]
    fn test_reactive_csr_propagation_and_eval_runtime() {
        let src = r#"
module test::rx_run;
extern host fn vuro_print_u64(v: u64) -> void effect(io);
signal w: u32 = 10u32; signal h: u32 = 20u32;
derived area: u64 = to_u64(w) * to_u64(h);
derived doubled: u64 = area * 2u64;
fn main() -> i32 effect(io) { w = 30u32; h.set(40u32); vuro_print_u64(doubled); return 0i32; }
"#;
        let run = compile_and_run_c11("rx_run.vuro", src, BackendChoice::C11, None).expect("rx");
        assert_eq!((run.exit_code, run.stdout.trim()), (0, "2400"));
    }

    #[test]
    fn test_pool_option_lease_bounds_and_v10_fib_loop() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let fib_src = std::fs::read_to_string(repo.join("platform/mlir_backend/examples/fib_loop.vuro")).expect("fib");
        assert_eq!(compile_and_run_c11("fib_loop.vuro", &fib_src, BackendChoice::C11, None).expect("fib").exit_code, 0);
        let pool_src = r#"
module test::pool_lease;
extern host fn vuro_pool_new_Item(cap: u64) -> Pool<Item> effect(io);
extern host fn vuro_buf_new_u8(cap: u64) -> Buffer<u8> effect(io);
extern host fn vuro_print_f64(v: f64) -> void effect(io);
struct Item { v: f64 }
fn run_checks(pool: inout Pool<Item>, buf: inout Buffer<u8>) -> Result<f64, i32> effect(pure) {
    let h: Handle<Item> = pool.alloc(Item { v: 42.5 });
    let mut got: f64 = 0.0;
    match pool.get(h) { some(it) -> { got = it.v; }, none -> { return err(-1i32); }, }
    if !pool.free(h) { return err(-2i32); }
    match pool.get(h) { some(_stale) -> { return err(-3i32); }, none -> { got += 1.0; }, }
    lease(buf) |view| { let sub: Slice<u8> = view.subslice(4u64, 8u64)?; got += to_f64(sub.len()); }
    buf.detach();
    return ok(got);
}
fn main() -> i32 effect(io) {
    let mut pool: Pool<Item> = vuro_pool_new_Item(4u64);
    let mut buf: Buffer<u8> = vuro_buf_new_u8(16u64);
    match run_checks(inout pool, inout buf) { ok(v) -> { vuro_print_f64(v); return 0i32; }, err(e) -> { return e; }, }
}
"#;
        let run2 = compile_and_run_c11("pool_lease.vuro", pool_src, BackendChoice::C11, None).expect("pool");
        assert_eq!(run2.exit_code, 0);
        assert!((run2.stdout.trim().parse::<f64>().unwrap() - 51.5).abs() < 1e-6);
    }

    #[test]
    fn test_v12_examples_compile_zero_warnings_and_export_modes() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let cc = select_c_compiler(BackendChoice::C11);
        let tmp = std::env::temp_dir().join(format!("vuro_c11_ex_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        for (rel, target) in [
            ("vuro_v12/examples/edge_napi_bodies.vuro", TargetKind::Napi),
            ("vuro_v12/examples/gpu_stencil_shader.vuro", TargetKind::Faas),
            ("vuro_v12/examples/reactive_scene_v12.vuro", TargetKind::C11),
            ("mlir_backend/examples/w4_kernel.vuro", TargetKind::C11),
        ] {
            let src = std::fs::read_to_string(repo.join(rel)).expect("read");
            let (_hir, c_src) = compile_vx_to_c11(rel, &src, &C11EmitOptions { target, entry_fn: None, emit_main_harness: false }).expect("emit");
            if target == TargetKind::Napi { assert!(c_src.contains("napi_register_module_v1") && c_src.contains("VURO_ERR_ALIAS")); }
            if target == TargetKind::Faas { assert!(c_src.contains("vuro_faas_invoke")); }
            compile_c11_source(&c_src, &tmp.join(format!("{}.o", rel.replace('/', "_"))), &cc, true, true).expect("strict cc");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_noalias_overlap_and_faas_invoke_runtime() {
        let src = r#"
module test::exports;
@export(faas) fn add_scaled(a: f64, b: f64) -> Result<f64, i32> effect(pure) { return ok(a + b * to_f64(div_checked(10i64, 2i64)?)); }
@export(napi) fn copy_pair(dst: inout Slice<u8>, src: inout Slice<u8>) -> Result<u64, i32> effect(pure) { return ok(dst.len() + src.len()); }
"#;
        let (_hir, mut c_src) = compile_vx_to_c11("exports.vuro", src, &C11EmitOptions { target: TargetKind::Faas, entry_fn: None, emit_main_harness: false }).expect("emit");
        c_src.push_str(r#"
int main(void) {
    uint8_t buf[16] = { 0 };
    vuro_slice_u8_t s1 = { buf, 8u }, s2 = { buf + 4, 8u }, s3 = { buf + 8, 8u }; uint64_t out = 0u;
    if (vuro_export_copy_pair(&s1, &s2, &out) != VURO_ERR_ALIAS) { return 1; }
    if (vuro_export_copy_pair(&s1, &s3, &out) != 0 || out != 16u) { return 2; }
    char resp[128] = { 0 };
    if (vuro_faas_invoke("{\"a\":3.0,\"b\":4.0}", resp, sizeof(resp)) != 0) { return 3; }
    printf("%s\n", resp); return 0;
}
"#);
        let tmp = std::env::temp_dir().join(format!("vuro_c11_exp_run_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let bin = tmp.join("exp_test");
        compile_c11_source(&c_src, &bin, &select_c_compiler(BackendChoice::C11), false, true).expect("compile");
        let out = std::process::Command::new(&bin).output().expect("run");
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(out.status.code(), Some(0));
        let line = String::from_utf8_lossy(&out.stdout);
        assert!(line.contains("\"ok\":true") && line.contains("23.000000"), "resp={line}");
    }

    #[test]
    fn test_shared_slice_atomics_perceus_sticky_and_build_witness() {
        let src = r#"
module test::atomics;
fn sync_step(s: SharedSlice<u32>) -> i32 effect(pure) {
    let cur: u32 = s.atomic_load(0u64);
    if s.cas(0u64, cur, cur + 5u32) { s.atomic_store(1u64, cur + 5u32); }
    let _w: i32 = s.futex_wait(0u64, cur, 100u64);
    return s.futex_wake(0u64, 1i32);
}
"#;
        let (_hir, mut c_src) = compile_vx_to_c11("atomics.vuro", src, &C11EmitOptions::default()).expect("emit");
        c_src.push_str(r#"
int main(void) {
    _Atomic uint32_t mem[2] = { 10u, 0u };
    vuro_shared_u32_t s = { mem, 2u };
    if (vuro_fn_sync_step(s) != 1 || atomic_load(&mem[0]) != 15u || atomic_load(&mem[1]) != 15u) return 1;
    _Atomic int32_t rc = VURO_RC_STICKY;
    vuro_rc_dup_atomic(&rc);
    if (vuro_rc_drop_atomic(&rc) || atomic_load(&rc) != VURO_RC_STICKY) return 2;
    return 0;
}
"#);
        let tmp = std::env::temp_dir().join(format!("vuro_c11_atom_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let bin = tmp.join("atom_test");
        compile_c11_source(&c_src, &bin, &select_c_compiler(BackendChoice::C11), false, true).expect("cc");
        assert_eq!(std::process::Command::new(&bin).output().unwrap().status.code(), Some(0));
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/hello_physics.vuro");
        let wdir = tmp.join("witness");
        let bres = build_vx_source("hello_physics.vuro", &std::fs::read_to_string(&ex).unwrap(), &tmp.join("hp.c"), BackendChoice::C11, TargetKind::C11, Some(&wdir)).expect("build");
        assert_eq!(bres.witness_files.len(), 3);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_detect_best_backend_never_panics() {
        assert!(matches!(detect_best_backend(), BackendChoice::C11 | BackendChoice::Mlir));
    }
}
