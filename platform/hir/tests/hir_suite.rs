use std::time::Instant;

use vuro_frontend::{
    check_sources, compile_workspace, generate_synthetic_workspace, CompileConfig, Effect,
};
use vuro_hir::{
    can_clone_merge_block, compile_to_hir, compile_to_hir_with_config, dump_hir,
    verify_ssa_dominance, BlockId, GpuOffloadEligible, HirBlock, HirConfig, HirFnId, HirFunction,
    HirOp, HirType, MultiCoreEligible, OpEffects, OpId, ParallelRejectReason, RcStrategy,
    ReductionKind, SimdVectorize, SnapshotTable, Terminator, MAX_CLONE_DOWNSTREAM_PREDS,
    MAX_CLONE_MERGE_PREDS, SOA_COL_ALIGN,
};

fn compile_src(path: &str, src: &str) -> vuro_hir::HirProgram {
    let out = check_sources(vec![(path.into(), src.into())]);
    assert!(!out.has_errors(), "frontend diagnostics in `{}`:\n{}", path, out.diagnostics_json());
    let hir = compile_to_hir(&out.program);
    for f in &hir.functions {
        verify_ssa_dominance(f).unwrap_or_else(|e| panic!("SSA dominance failure: {}", e));
    }
    hir
}

#[test]
fn canonical_physics_step_integrate_full_pipeline() {
    let src = r#"
module physics::step;

struct Body {
    pos_x: f32,
    pos_y: f32,
    vel_x: f32,
    vel_y: f32,
    mass: f32,
    active: bool,
}

fn integrate(bodies: inout Table<Body>, dt: f32) -> f32
    effect(pure)
    pre(dt > 0.0f32)
    post(ke -> ke >= 0.0f32)
{
    bodies.where(b -> b.active).update(b -> {
        b.pos_x += b.vel_x * dt;
        b.pos_y += b.vel_y * dt;
    });
    let ke: f32 = bodies
        .where(b -> b.active)
        .sum(b -> 0.5f32 * b.mass * (b.vel_x * b.vel_x + b.vel_y * b.vel_y));
    return ke;
}
"#;
    let hir = compile_src("physics/step.vuro", src);

    // 1. Auto-SoA: 6 contiguous 64-byte aligned columns for `Body`.
    let body_soa = hir.find_soa_table("Body").expect("expected SoaTableLayout for Body");
    assert_eq!((body_soa.col_align, SOA_COL_ALIGN, body_soa.is_decomposed), (64, 64, true));
    assert_eq!(body_soa.columns.len(), 6);
    let col_names: Vec<&str> = body_soa.columns.iter().map(|c| c.field_name.as_str()).collect();
    assert_eq!(col_names, vec!["pos_x", "pos_y", "vel_x", "vel_y", "mass", "active"]);
    for (idx, col) in body_soa.columns.iter().enumerate() {
        assert_eq!((col.col_index, col.align), (idx as u32, 64));
    }

    // 2. Deforestation fusion stats & preserved contracts / `inout` MVS attributes.
    assert!(hir.stats.fusion.pipelines_fused >= 1);
    assert!(hir.stats.fusion.temp_allocs_eliminated >= 2);
    let func = hir.find_function("physics::step::integrate").expect("missing integrate");
    assert_eq!((func.effect, func.pre_contracts, func.post_contracts), (Effect::Pure, 1, 1));
    let bodies_p = &func.locals[func.params[0].index()];
    assert!(bodies_p.param_attrs.is_inout && bodies_p.param_attrs.no_alias && bodies_p.param_attrs.writable);
    assert_eq!(func.ops.iter().filter(|n| matches!(n.op, HirOp::ContractAssert { is_pre: true, .. })).count(), 1);
    assert_eq!(func.ops.iter().filter(|n| matches!(n.op, HirOp::ContractAssert { is_pre: false, .. })).count(), 1);
    assert!(!func.ops.iter().any(|n| matches!(n.op, HirOp::PipelineChain(_))));

    // 3. Single fused `FusedColumnLoop` with predicate + in-place update + SumF32 reduction.
    let loops: Vec<_> = func.fused_loops().collect();
    assert_eq!(loops.len(), 1, "expected adjacent .where().update() + .where().sum() fused into 1 loop");
    let (_, fl) = loops[0];
    assert!(fl.predicate.is_some() && fl.update_body.is_some() && !fl.has_cross_row_dep);
    assert_eq!(fl.reduction.as_ref().unwrap().kind, ReductionKind::SumF32);
    assert_eq!(fl.read_cols, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(fl.write_cols, vec![0, 1]);
    assert!(fl.temp_allocs_eliminated >= 2);

    // 4. Pass 4 SIMD (16 lanes for f32 AVX-512) / Multi-Core / GPU classification.
    assert_eq!(fl.parallel_plan.simd, Some(SimdVectorize { width_lanes: 16 }));
    assert_eq!(fl.parallel_plan.multicore, Some(MultiCoreEligible { chunk_size: 1024, has_reduction: true }));
    assert_eq!(
        fl.parallel_plan.gpu,
        Some(GpuOffloadEligible { block_size: 256, read_cols: vec![0, 1, 2, 3, 4, 5], write_cols: vec![0, 1], has_reduction: true })
    );
    assert_eq!(fl.parallel_plan.reject_reason, None);

    // 5. Textual printer verification.
    let printed = dump_hir(&hir);
    for needle in ["soa_table #0 @Body (align=64", "fused_col_loop", "SimdVectorize(16)", "MultiCoreEligible", "GpuOffloadEligible(block=256", "reduce(SumF32)"] {
        assert!(printed.contains(needle), "missing `{}` in HIR dump:\n{}", needle, printed);
    }
}

#[test]
fn f64_simd_width_8_and_map_sum_count_deforestation() {
    let src = r#"
module physics::double;

struct Particle { x: f64, y: f64, vx: f64, vy: f64, mass: f64 }

fn step_f64(p: inout Table<Particle>, dt: f64) -> f64 effect(pure) pre(dt > 0.0) {
    let ke: f64 = p.where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v);
    let cnt: u64 = p.where(b -> b.mass > 0.0).count();
    if cnt == 0u64 { return 0.0; }
    return ke;
}
"#;
    let hir = compile_src("physics/double.vuro", src);
    let func = hir.find_function("physics::double::step_f64").unwrap();
    let loops: Vec<_> = func.fused_loops().collect();
    assert_eq!(loops.len(), 2);

    let (_, map_sum) = loops[0];
    assert_eq!(map_sum.temp_allocs_eliminated, 2);
    assert_eq!(map_sum.reduction.as_ref().unwrap().kind, ReductionKind::SumF64);
    assert_eq!(map_sum.parallel_plan.simd, Some(SimdVectorize { width_lanes: 8 }));
    assert!(map_sum.parallel_plan.multicore.is_some() && map_sum.parallel_plan.gpu.is_some());

    let (_, count_loop) = loops[1];
    assert_eq!(count_loop.temp_allocs_eliminated, 1);
    assert_eq!(count_loop.reduction.as_ref().unwrap().kind, ReductionKind::CountU64);
    assert_eq!(count_loop.parallel_plan.simd, Some(SimdVectorize { width_lanes: 8 }));
}

#[test]
fn negative_effect_io_loops_rejected_for_parallel_and_gpu() {
    let src = r#"
module eff_io::negative;

struct Body { pos_x: f32, vel_x: f32, active: bool }
fn log_tick(v: i64) -> i64 effect(io) { return v + 1i64; }

fn impure_table_and_for(bodies: inout Table<Body>, dt: f32, n: i64) -> i64 effect(io) {
    bodies.where(b -> b.active).update(b -> { b.pos_x += b.vel_x * dt; });
    let mut acc: i64 = 0i64;
    for i in 0i64..n { acc += log_tick(i); }
    return acc;
}
"#;
    let hir = compile_src("eff_io/negative.vuro", src);
    let func = hir.find_function("eff_io::negative::impure_table_and_for").unwrap();
    assert_eq!(func.effect, Effect::Io);

    let (_, fl) = func.fused_loops().next().unwrap();
    assert!(fl.parallel_plan.simd.is_none() && fl.parallel_plan.multicore.is_none() && fl.parallel_plan.gpu.is_none());
    assert_eq!(fl.parallel_plan.reject_reason, Some(ParallelRejectReason::ImpureEffect(Effect::Io)));

    let (_, cl) = func.counted_loops().next().unwrap();
    assert!(cl.parallel_plan.simd.is_none() && cl.parallel_plan.multicore.is_none() && cl.parallel_plan.gpu.is_none());
    assert_eq!(cl.parallel_plan.reject_reason, Some(ParallelRejectReason::ImpureEffect(Effect::Io)));
    assert_eq!(hir.stats.parallel.loops_rejected_impure, 2);
}

#[test]
fn negative_cross_row_and_recurrence_dependencies_rejected() {
    let src = r#"
module dep::negative;

struct Cell { val: f32 }

fn prefix_scan_cross_row(cells: inout Table<Cell>, n: u64) -> void effect(pure) {
    for i in 1u64..n { cells[i].val = cells[i - 1u64].val + 1.0f32; }
}
fn recurrence_non_assoc(n: i64) -> i64 effect(pure) {
    let mut x: i64 = 1i64;
    for i in 0i64..n { x = x * 2i64 + i; }
    return x;
}
fn pure_reduction_ok(n: i64) -> i64 effect(pure) {
    let mut total: i64 = 0i64;
    for i in 0i64..n { total += (i & 0xFFi64) + 1i64; }
    return total;
}
"#;
    let hir = compile_src("dep/negative.vuro", src);

    let (_, cl_cross) = hir.find_function("dep::negative::prefix_scan_cross_row").unwrap().counted_loops().next().unwrap();
    assert!(cl_cross.parallel_plan.simd.is_none() && cl_cross.parallel_plan.multicore.is_none() && cl_cross.parallel_plan.gpu.is_none());
    assert_eq!(cl_cross.parallel_plan.reject_reason, Some(ParallelRejectReason::CrossRowDependency));

    let (_, cl_rec) = hir.find_function("dep::negative::recurrence_non_assoc").unwrap().counted_loops().next().unwrap();
    assert!(cl_rec.parallel_plan.multicore.is_none() && cl_rec.parallel_plan.gpu.is_none());
    assert_eq!(cl_rec.parallel_plan.reject_reason, Some(ParallelRejectReason::CrossIterationDependency));

    let (_, cl_ok) = hir.find_function("dep::negative::pure_reduction_ok").unwrap().counted_loops().next().unwrap();
    assert_eq!(cl_ok.parallel_plan.simd, Some(SimdVectorize { width_lanes: 8 }));
    assert_eq!(cl_ok.parallel_plan.multicore, Some(MultiCoreEligible { chunk_size: 1024, has_reduction: true }));
    assert!(cl_ok.parallel_plan.gpu.is_some());
}

#[test]
fn perceus_fbip_reuse_partial_field_skip_and_arena_zero_rc() {
    let src = r#"
module mem::fbip;

struct Node { id: u32, weight: f32, next: Handle<Node> }

fn update_node_inplace(n: Node, delta: f32) -> Node effect(pure) {
    let updated: Node = Node { id: n.id, weight: n.weight + delta, next: n.next };
    return updated;
}

fn pool_free_then_alloc(pool: inout Pool<Node>, h: Handle<Node>, arena: inout Arena, w: f32) -> Handle<Node> effect(pure) {
    let found: Option<Node> = pool.get(h);
    match found {
        some(old) -> {
            let ok: bool = pool.free(h);
            let nh: Handle<Node> = pool.alloc(Node { id: old.id, weight: w, next: old.next });
            if ok { return nh; }
            return nh;
        },
        none -> { return h; },
    }
}

fn no_reuse_when_live_after_alloc(n: Node, delta: f32) -> f32 effect(pure) {
    let other: Node = Node { id: 1u32, weight: delta, next: n.next };
    return n.weight + other.weight;
}
"#;
    let hir = compile_src("mem/fbip.vuro", src);
    assert!(hir.stats.perceus.reuse_tokens_inserted >= 2, "{:?}", hir.stats.perceus);
    assert!(hir.stats.perceus.rc_ops_elided >= 1);
    assert!(hir.stats.perceus.unchanged_fields_skipped >= 2);
    assert!(hir.stats.perceus.arena_zero_rc_elided >= 1);

    let f_upd = hir.find_function("mem::fbip::update_node_inplace").unwrap();
    assert!(f_upd.ops.iter().any(|n| matches!(n.op, HirOp::PerceusDropReuse { byte_size: 16, .. })));
    let (fields, skipped) = f_upd.ops.iter().find_map(|n| match &n.op {
        HirOp::PerceusAllocAt { fields, skipped_fields, .. } => Some((fields, skipped_fields)),
        _ => None,
    }).expect("expected PerceusAllocAt");
    assert_eq!(fields.len(), 1);
    assert_eq!(skipped.as_slice(), &[0, 2]);

    let f_pool = hir.find_function("mem::fbip::pool_free_then_alloc").unwrap();
    assert!(f_pool.ops.iter().any(|n| matches!(n.op, HirOp::ArenaEnter { .. })));
    assert!(f_pool.ops.iter().any(|n| matches!(n.op, HirOp::ArenaExit { .. })));
    assert!(f_pool.locals.iter().any(|l| l.name == "arena" && l.rc_strategy == RcStrategy::ArenaZeroRc));
    assert!(f_pool.ops.iter().any(|n| matches!(n.op, HirOp::PoolAlloc { reuse_token: Some(_), .. })));

    let f_guard = hir.find_function("mem::fbip::no_reuse_when_live_after_alloc").unwrap();
    assert!(!f_guard.ops.iter().any(|n| matches!(n.op, HirOp::PerceusDropReuse { .. })));
}

#[test]
fn scalar_opts_snapshot_table_and_bounded_cfg_cloning() {
    let src = r#"
module opt::scalar;

fn fold_and_dce(x: i64) -> i64 effect(pure) {
    let c1: i64 = 10i64 + 20i64;
    let c2: i64 = c1 * 2i64 + 0i64;
    let dead: i64 = x * 99i64 + 7i64;
    let dup1: i64 = x;
    let dup2: i64 = x;
    return c2 + dup1 + dup2;
}
"#;
    let hir = compile_src("opt/scalar.vuro", src);
    assert!(hir.stats.fusion.scalar_ops_folded >= 3);
    assert!(hir.stats.fusion.redundant_loads_eliminated >= 2);
    assert!(hir.stats.fusion.dead_ops_eliminated >= 1);
    let func = hir.find_function("opt::scalar::fold_and_dce").unwrap();
    assert!(func.ops.iter().any(|n| matches!(n.op, HirOp::ConstInt { bits: 60, ty: HirType::I64 })));

    // `SnapshotTable` O(1) scoped restore.
    let mut st: SnapshotTable<u32, u32> = SnapshotTable::new();
    st.set(1, Some(10));
    st.begin_scope();
    st.set(1, Some(20));
    st.set(2, Some(30));
    assert_eq!((st.get(&1), st.get(&2)), (Some(&20), Some(&30)));
    st.seal_and_restore();
    assert_eq!((st.get(&1), st.get(&2)), (Some(&10), None));

    // `C-V8` Rule V8-1.4 bounded CFG merge cloning (`<= 8` / `<= 32`).
    let mut cfg_fn = HirFunction {
        id: HirFnId(0), module_path: "cfg".into(), name: "bounds".into(), qualified_name: "cfg::bounds".into(),
        params: Vec::new(), ret_type: HirType::Void, effect: Effect::Pure, locals: Vec::new(), ops: Vec::new(),
        blocks: vec![
            HirBlock { id: BlockId(0), label: "ok".into(), ops: Vec::new(), preds: (0..MAX_CLONE_MERGE_PREDS as u32).map(BlockId).collect(), succs: vec![BlockId(2)], terminator: Terminator::Jump(BlockId(2)) },
            HirBlock { id: BlockId(1), label: "bad".into(), ops: Vec::new(), preds: (0..=MAX_CLONE_MERGE_PREDS as u32).map(BlockId).collect(), succs: vec![BlockId(2)], terminator: Terminator::Jump(BlockId(2)) },
            HirBlock { id: BlockId(2), label: "dst".into(), ops: Vec::new(), preds: (0..MAX_CLONE_DOWNSTREAM_PREDS as u32).map(BlockId).collect(), succs: Vec::new(), terminator: Terminator::Return(None) },
        ],
        pre_contracts: 0, post_contracts: 0,
    };
    assert!(can_clone_merge_block(&cfg_fn, BlockId(0)));
    assert!(!can_clone_merge_block(&cfg_fn, BlockId(1)));
    cfg_fn.blocks[2].preds.push(BlockId(99));
    assert!(!can_clone_merge_block(&cfg_fn, BlockId(0)));
    let _ = (OpId::INVALID, OpEffects::PURE);
}

#[test]
fn pure_dep_graph_tracks_independent_kernels_and_column_hazards() {
    let src = r#"
module graph::deps;

struct Item { a: f32, b: f32, c: f32 }

fn disjoint_updates(items: inout Table<Item>, k: f32) -> f32 effect(pure) {
    items.where(r -> r.c > 0.0f32).update(r -> { r.a += k; });
    items.where(r -> r.c > 0.0f32).update(r -> { r.b += k; });
    let total: f32 = items.where(r -> r.c > 0.0f32).sum(r -> r.a);
    return total;
}
"#;
    let hir = compile_src("graph/deps.vuro", src);
    assert!(!hir.pure_dep_graph.kernel_deps.is_empty());
    assert!(hir.pure_dep_graph.fn_nodes.iter().any(|n| n.effect == Effect::Pure && !n.parallel_kernels.is_empty()));
}

#[test]
fn hir_output_byte_deterministic_across_thread_counts() {
    let sources = generate_synthetic_workspace(12, 3_000);
    let fe = compile_workspace(sources, &CompileConfig { threads: 4 });
    assert!(!fe.has_errors());
    let h1 = dump_hir(&compile_to_hir_with_config(&fe.program, &HirConfig { threads: 1 }));
    let h8 = dump_hir(&compile_to_hir_with_config(&fe.program, &HirConfig { threads: 8 }));
    assert_eq!(h1, h8, "VuroHIR textual output must be byte-identical across 1 vs 8 threads");
}

#[test]
fn hundred_k_loc_parallel_frontend_to_hir_throughput() {
    let sources = generate_synthetic_workspace(100, 100_000);
    let e2e_t0 = Instant::now();
    let fe = compile_workspace(sources, &CompileConfig::default());
    assert!(!fe.has_errors(), "100k-LOC frontend errors: {}", fe.diagnostics_json());
    let hir = compile_to_hir(&fe.program);
    let e2e_ms = e2e_t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(hir.soa_tables.len(), 100);
    assert!(hir.stats.fusion.pipelines_fused >= 1_000);
    assert!(hir.stats.fusion.temp_allocs_eliminated >= 2_000);
    assert!(hir.stats.perceus.rc_ops_elided >= 1_000);
    assert!(hir.stats.parallel.simd_loops >= 1_000);
    assert!(hir.stats.parallel.multicore_loops >= 1_000);
    assert!(hir.stats.parallel.gpu_offload_loops >= 1_000);

    for f in &hir.functions {
        assert!(!f.ops.iter().any(|n| matches!(n.op, HirOp::PipelineChain(_))));
        verify_ssa_dominance(f).unwrap_or_else(|e| panic!("100k-LOC SSA error: {}", e));
    }

    println!(
        "[100k-LOC HIR] modules={} loc={} fns={} ops={} threads={} fe_ms={:.2} lower_ms={:.2} opt_ms={:.2} hir_ms={:.2} e2e_ms={:.2} fused={} temp_elided={} gpu_loops={}",
        fe.stats.module_count, fe.stats.total_lines, hir.stats.functions_compiled, hir.stats.total_ops,
        hir.stats.threads_used, fe.stats.total_ms, hir.stats.lower_ms, hir.stats.optimize_ms,
        hir.stats.total_ms, e2e_ms, hir.stats.fusion.pipelines_fused,
        hir.stats.fusion.temp_allocs_eliminated, hir.stats.parallel.gpu_offload_loops,
    );
    assert!(e2e_ms < 100.0, "100k-LOC parallel frontend -> HIR exceeded 100ms budget: {:.2} ms", e2e_ms);
}
