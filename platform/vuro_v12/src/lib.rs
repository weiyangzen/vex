//! VURO v1.1–v1.2 Language Frontend, Type/Effect/MVS/Reactive Checker,
//! `VuroHIR v1.2` Mid-End Optimizer, and Lean 4 Translation Validation Witness Emitter.

pub mod ast;
pub mod checker;
pub mod hir_v12;
pub mod lexer;
pub mod parser;
pub mod tv_witness;

pub use ast::{
    AssignOp, BinOp, Block, CallArg, EffectSpec, ElseBranch, ExportTarget, Expr, ExprKind,
    ExternDecl, FieldDecl, FnAttr, FnDecl, MatchArms, ModuleAst, Param, PipelineStage, PostClause,
    PreClause, ReactiveDecl, ScalarType, Stmt, StructDecl, TypeExpr, TypeExprKind, UnaryOp,
};
pub use checker::{check_module, CheckedModule, FnSig, ReactiveInfo, StructInfo, Ty};
pub use hir_v12::{
    lower_and_optimize, simulate_perceus_30bit, ExportSpec, ExternDeclHir, FusedReductionV12,
    FusedTableLoop, HirV12Expr, HirV12Function, HirV12Param, HirV12Program, HirV12Stats,
    HirV12Stmt, HirV12Type, NoAliasPair, PerceusOpKind, PerceusOpRecord, PerceusPlan,
    ReactiveCsrGraph, ReactiveCsrNode, ReductionOp, ShaderKernelSpec, SoaColumnV12, SoaTableV12,
    RC_STICKY, SOA_COL_ALIGN,
};
pub use lexer::{Lexer, NumSuffix, Token, TokenKind};
pub use parser::Parser;
pub use tv_witness::{
    extract_witnesses, write_witness_dir, AutoSoaWitness, DeforestationRow, DeforestationWitness,
    HirPassWitness, Perceus30BitWitness, WitnessPassKind, WITNESS_SCHEMA_VERSION,
};

use vuro_frontend::{diagnostics_to_batch_json, Diagnostic, Severity, SourceFile};

#[derive(Debug)]
pub struct CompileOutput {
    pub source: SourceFile,
    pub ast: Option<ModuleAst>,
    pub checked: Option<CheckedModule>,
    pub hir: Option<HirV12Program>,
    pub diagnostics: Vec<Diagnostic>,
}

impl CompileOutput {
    pub fn is_ok(&self) -> bool { self.hir.is_some() && !self.diagnostics.iter().any(|d| d.severity == Severity::Error) }
    pub fn has_code(&self, code: &str) -> bool { self.diagnostics.iter().any(|d| d.code == code) }
    pub fn diagnostics_json(&self) -> String { diagnostics_to_batch_json(&self.diagnostics, std::slice::from_ref(&self.source)) }
}

pub fn compile_source(path: impl Into<String>, src: &str) -> CompileOutput {
    let source = SourceFile::new(0, path, src);
    let (ast, mut diagnostics) = Parser::parse_source(0, &source.content);
    let has_parse_err = diagnostics.iter().any(|d| d.severity == Severity::Error);
    let (checked, hir) = if let Some(ref module_ast) = ast {
        let checked = check_module(module_ast);
        diagnostics.extend(checked.diagnostics.clone());
        let ok = !has_parse_err && !diagnostics.iter().any(|d| d.severity == Severity::Error);
        let hir = if ok { Some(lower_and_optimize(module_ast, &checked)) } else { None };
        (Some(checked), hir)
    } else { (None, None) };
    CompileOutput { source, ast, checked, hir, diagnostics }
}

/// Verifies overflow-free subtraction/shift bounds parity against `vuro-hardening` for all 12 scalar widths.
pub fn verify_bounds_shift_contract(scalar: ScalarType, byte_offset: u64, count: u64, buf_len: u64) -> bool {
    let shift = scalar.shift_bits();
    let align = scalar.byte_width() as u64;
    let shift_ok = (byte_offset % align == 0) && byte_offset <= buf_len && count <= ((buf_len - byte_offset) >> shift);
    let hardening_ok = vuro_hardening::validate_typed_array_view(scalar.to_typed_array_kind(), byte_offset, count, buf_len).is_ok();
    shift_ok == hardening_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_all_12_scalar_types_and_zero_implicit_coercion() {
        let ok_src = r#"
module test::scalars12;
fn all_twelve() -> f64 effect(pure) {
    let a: u8 = 1u8; let b: i8 = -1i8; let c: u16 = 2u16; let d: i16 = -2i16;
    let e: u32 = 3u32; let f: i32 = -3i32; let g: u64 = 4u64; let h: i64 = -4i64;
    let i: f16 = 1.5f16; let j: f32 = 2.5f32; let k: f64 = 3.5f64;
    let l: u8_clamped = to_u8_clamp(300.0);
    return to_f64(a) + to_f64(b) + to_f64(c) + to_f64(d) + to_f64(e) + to_f64(f)
        + to_f64(g) + to_f64(h) + to_f64(i) + to_f64(j) + k + to_f64(l);
}
"#;
        let out = compile_source("scalars12.vuro", ok_src);
        assert!(out.is_ok(), "unexpected diags: {}", out.diagnostics_json());
        for sc in ScalarType::ALL {
            assert!(verify_bounds_shift_contract(sc, 0, 4, 64));
            assert!(verify_bounds_shift_contract(sc, 64, 1, 64));
            assert!(verify_bounds_shift_contract(sc, 8, u64::MAX, 64));
            assert_eq!(sc.byte_width() as usize, sc.to_typed_array_kind().elem_width());
        }
        for (idx, src) in [
            "module t::b1; fn f(x: u8) -> u16 effect(pure) { return x; }",
            "module t::b2; fn f(x: i32, y: i64) -> i64 effect(pure) { return x + y; }",
            "module t::b3; fn f(x: f32) -> f64 effect(pure) { let y: f64 = x; return y; }",
            "module t::b4; fn f(x: u8) -> u8_clamped effect(pure) { return x; }",
            "module t::b5; fn f(x: f16) -> f32 effect(pure) { return x; }",
        ].iter().enumerate() {
            let res = compile_source(format!("bad_coerce_{idx}.vuro"), src);
            assert!(res.has_code("VURO3101"), "case {idx} missing VURO3101: {}", res.diagnostics_json());
        }
    }

    #[test]
    fn test_result_try_and_uncatchable_terminate() {
        let valid = r#"
module test::res;
fn safe_ratio(a: i64, b: i64) -> Result<i64, i32> effect(pure) {
    let q: i64 = div_checked(a, b)?;
    let r: Result<i64, i32> = ok(q);
    match r { ok(v) -> { return ok(v); }, err(e) -> { return err(e); }, }
}
"#;
        assert!(compile_source("res.vuro", valid).is_ok());
        assert!(compile_source("t1.vuro", "module t::r1; fn f(a: i64, b: i64) -> i64 effect(pure) { let q: i64 = div_checked(a, b)?; return q; }").has_code("VURO5102"));
        assert!(compile_source("t2.vuro", "module t::r2; fn f(a: i64, b: i64) -> Result<i64, u32> effect(pure) { let q: i64 = div_checked(a, b)?; return ok(q); }").has_code("VURO5102"));
        assert!(compile_source("t3.vuro", "module t::r3; fn f(r: Result<i32, i32>) -> i32 effect(pure) { match r { ok(v) -> { return v; }, err(e) -> { return e; }, !Terminate -> { return 0i32; }, } }").has_code("VURO5102"));
    }

    #[test]
    fn test_shared_slice_atomic_only_vuro4101() {
        let valid = r#"
module test::shared_ok;
fn sync_step(s: SharedSlice<u32>) -> i32 effect(pure) {
    let cur: u32 = s.atomic_load(0u64);
    if s.cas(0u64, cur, cur + 1u32) { s.atomic_store(1u64, cur + 1u32); }
    let _w: i32 = s.futex_wait(0u64, cur, 1000u64);
    return s.futex_wake(0u64, 1i32);
}
"#;
        assert!(compile_source("shared_ok.vuro", valid).is_ok());
        for src in [
            "module t::s1; fn f(s: SharedSlice<u32>) -> u32 effect(pure) { return s[0u64]; }",
            "module t::s2; fn f(s: SharedSlice<u32>) -> void effect(pure) { s[0u64] = 1u32; }",
            "module t::s3; fn f(s: inout SharedSlice<u32>) -> u64 effect(pure) { return s.len(); }",
            "module t::s4; fn f(s: SharedSlice<u32>) -> void effect(pure) { lease(s) |v| { let _n: u64 = v.len(); } }",
        ] {
            assert!(compile_source("bad_shared.vuro", src).has_code("VURO4101"));
        }
    }

    #[test]
    fn test_lexical_lease_forbids_detach_resize_grow_vuro4102() {
        let valid = r#"
module test::lease_ok;
fn read_then_detach(buf: inout Buffer<u8>) -> Result<u64, i32> effect(pure) {
    let mut n: u64 = 0u64;
    lease(buf) |view| { let sub: Slice<u8> = view.subslice(0u64, 4u64)?; n = sub.len(); }
    buf.detach();
    return ok(n);
}
"#;
        let out = compile_source("lease_ok.vuro", valid);
        assert!(out.is_ok(), "unexpected: {}", out.diagnostics_json());
        assert_eq!(out.hir.as_ref().unwrap().stats.bounds_checks_shift, 1);
        for src in [
            "module t::l1; fn f(buf: inout Buffer<u8>) -> void effect(pure) { lease(buf) |v| { buf.detach(); } }",
            "module t::l2; fn f(buf: inout Buffer<u8>) -> void effect(pure) { lease(buf) |v| { buf.resize(128u64); } }",
            "module t::l3; fn f(buf: inout Buffer<u8>) -> void effect(pure) { lease(buf) |v| { buf.grow(2u64); } }",
            "module t::l4; fn f(buf: inout Buffer<u8>) -> void effect(pure) { lease(buf) |v| { memory.grow(1u32); } }",
        ] {
            assert!(compile_source("bad_lease.vuro", src).has_code("VURO4102"));
        }
    }

    #[test]
    fn test_effect_pure_and_shader_constraints_vuro5101() {
        for src in [
            "module t::e1; extern host fn log_val(x: i32) -> void effect(io); fn k(x: i32) -> i32 effect(pure) { log_val(x); return x; }",
            "module t::e2; signal count: i32 = 0i32; fn m() -> void effect(pure) { count = 1i32; }",
            "module t::e3; @shader(workgroup = 64) fn sh() -> void effect(io) {}",
            "module t::e4; @shader(workgroup = 96) fn sh() -> void effect(pure) {}",
            "module t::e5; @shader(workgroup = 2048) fn sh() -> void effect(pure) {}",
        ] {
            assert!(compile_source("bad_eff.vuro", src).has_code("VURO5101"));
        }
    }

    #[test]
    fn test_reactive_csr_dag_and_cycle_rejection_vuro6101() {
        let cyc = "module t::cyc; signal b: i32 = 1i32; derived a: i32 = c + b; derived c: i32 = a + 1i32; fn r() -> i32 effect(pure) { return a; }";
        let bad = compile_source("cyc.vuro", cyc);
        assert!(bad.has_code("VURO6101"));
        let dag = "module t::dag; signal x: i32 = 2i32; signal y: i32 = 3i32; derived sum: i32 = x + y; derived dbl: i32 = sum * 2i32; fn r() -> i32 effect(pure) { return dbl; }";
        let good = compile_source("dag.vuro", dag);
        assert!(good.is_ok());
        let csr = &good.hir.as_ref().unwrap().reactive_csr;
        let id = |n: &str| csr.nodes.iter().find(|x| x.name == n).unwrap().id;
        let dirty = csr.propagate_dirty_bitset(id("x"));
        assert!(ReactiveCsrGraph::is_dirty(&dirty, id("x")));
        assert!(!ReactiveCsrGraph::is_dirty(&dirty, id("y")));
        assert!(ReactiveCsrGraph::is_dirty(&dirty, id("sum")));
        assert!(ReactiveCsrGraph::is_dirty(&dirty, id("dbl")));
    }

    #[test]
    fn test_perceus_30bit_sticky_and_local_vs_atomic_reuse() {
        assert_eq!(RC_STICKY, -1_073_741_824);
        let (rc, alive, reuses) = simulate_perceus_30bit(0, &[
            PerceusOpKind::DupLocal, PerceusOpKind::DropLocal, PerceusOpKind::DropReuseLocal,
            PerceusOpKind::PromoteAtomic, PerceusOpKind::DupAtomic, PerceusOpKind::DropAtomic, PerceusOpKind::DropReuseAtomic,
        ]);
        assert!(alive && rc == 0 && reuses == 2);
        let (src, salive, sreuses) = simulate_perceus_30bit(RC_STICKY, &[
            PerceusOpKind::DupAtomic, PerceusOpKind::DropAtomic, PerceusOpKind::DropReuseAtomic, PerceusOpKind::DropLocal,
        ]);
        assert_eq!((src, salive, sreuses), (RC_STICKY, true, 0));
    }

    #[test]
    fn test_mvs_pool_option_no_fma_and_safepoint_elision() {
        let src = r#"
module test::v1_v12;
struct Item { v: f64 }
fn pool_roundtrip(pool: inout Pool<Item>, x: f64) -> f64 effect(pure) {
    let h: Handle<Item> = pool.alloc(Item { v: x });
    let opt: Option<Item> = pool.get(h);
    let mut res: f64 = 0.0;
    match opt { some(it) -> { res = it.v; }, none -> { res = -1.0; }, }
    let _freed: bool = pool.free(h);
    return res;
}
@fast_math(reassoc)
fn fast_dot(n: i64) -> f64 effect(pure) {
    let mut acc: f64 = 0.0;
    for i in 0i64..n { acc += to_f64(i); }
    return acc;
}
"#;
        let out = compile_source("v1_v12.vuro", src);
        assert!(out.is_ok(), "unexpected: {}", out.diagnostics_json());
        let hir = out.hir.unwrap();
        assert!(hir.find_function("pool_roundtrip").unwrap().no_fma);
        assert!(!hir.find_function("fast_dot").unwrap().no_fma);
        assert!(hir.find_function("fast_dot").unwrap().safepoints_elided);

        // Overlapping inout aliasing -> VURO4001
        let alias = "module t::al; fn swap(a: inout i64, b: inout i64) -> void effect(pure) {} fn main() -> void effect(pure) { let mut x: i64 = 1i64; swap(inout x, inout x); }";
        assert!(compile_source("alias.vuro", alias).has_code("VURO4001"));
    }

    #[test]
    fn test_diagnostics_json_contains_fix_hint_and_counterexample() {
        let out = compile_source("diag.vuro", "module t::d; fn f(s: SharedSlice<u32>) -> u32 effect(pure) { return s[0u64]; }");
        let json = out.diagnostics_json();
        assert!(json.contains("\"schema_version\":\"vuro-diagnostics/v1\""));
        assert!(json.contains("\"code\":\"VURO4101\""));
        assert!(json.contains("\"fix_hint\":{"));
        assert!(json.contains("\"counterexample\":{"));
    }

    #[test]
    fn test_v10_backward_compat_real_repo_files() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        for rel in ["platform/mlir_backend/examples/w4_kernel.vuro", "platform/mlir_backend/examples/fib_loop.vuro"] {
            let src = std::fs::read_to_string(repo_root.join(rel)).expect("read v1.0 example");
            let out = compile_source(rel, &src);
            assert!(out.is_ok(), "v1.0 compat failed ({rel}): {}", out.diagnostics_json());
        }
    }

    #[test]
    fn test_v12_examples_and_witness_generation() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for file in ["examples/edge_napi_bodies.vuro", "examples/reactive_scene_v12.vuro", "examples/gpu_stencil_shader.vuro"] {
            let src = std::fs::read_to_string(crate_dir.join(file)).expect("read v1.2 example");
            let out = compile_source(file, &src);
            assert!(out.is_ok(), "v1.2 example failed ({file}): {}", out.diagnostics_json());
            let hir = out.hir.as_ref().unwrap();
            assert!(hir.stats.soa_tables >= 1 && hir.stats.fused_pipelines >= 1 && hir.stats.perceus_ops_inserted >= 1);
            let witnesses = extract_witnesses(hir);
            assert_eq!(witnesses.len(), 3);
            for w in &witnesses {
                let json = w.to_json();
                assert!(json.contains("\"schema_version\": 1") && json.contains("\"sticky_threshold\": -1073741824") && json.contains("\"col_align\": 64"));
            }
        }
        let edge_src = std::fs::read_to_string(crate_dir.join("examples/edge_napi_bodies.vuro")).unwrap();
        let edge_hir = compile_source("examples/edge_napi_bodies.vuro", &edge_src).hir.unwrap();
        let napi = edge_hir.exports.iter().find(|e| e.fn_name == "step_bodies").unwrap();
        assert!(napi.is_batch && napi.max_depth == Some(32) && napi.noalias_pairs.len() == 1);
        assert_eq!((napi.noalias_pairs[0].param_a.as_str(), napi.noalias_pairs[0].param_b.as_str()), ("bodies", "scratch"));
    }
}
