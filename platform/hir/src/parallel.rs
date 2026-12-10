//! Pass 4: Pure-Effect Parallelism & Heterogeneous Dispatch Planner (`EffectSoundness.lean`).
//!
//! Uses `Effect::Pure` + per-row column disjointness to classify every
//! `FusedColumnLoop` and counted `for` loop into `SimdVectorize`,
//! `MultiCoreEligible`, and `GpuOffloadEligible`, rejecting whenever
//! `effect != Pure` or cross-row / loop-carried dependencies exist.

use std::collections::{HashMap, HashSet};

use vuro_frontend::Effect;

use crate::ir::{
    CountedLoop, DepKind, FusedLoop, GpuOffloadEligible, HirBinOp, HirFnId, HirFunction, HirOp,
    HirType, KernelDepEdge, LocalId, MultiCoreEligible, OpId, ParallelPlan, ParallelRejectReason,
    ParallelStats, PureDepGraph, PureDepNode, ReductionKind, SimdVectorize, SubExprRegion,
};

pub const DEFAULT_GPU_BLOCK_SIZE: u32 = 256;
const AVX512_REG_BYTES: u32 = 64;

pub fn run_parallel_pass_on_fn(func: &mut HirFunction) -> ParallelStats {
    let mut stats = ParallelStats::default();
    let fn_effect = func.effect;
    for node in &mut func.ops {
        match &mut node.op {
            HirOp::FusedColumnLoop(fl) => {
                stats.loops_analyzed += 1;
                let plan = classify_fused_loop(fl, fn_effect);
                record_plan_stats(&plan, &mut stats);
                fl.parallel_plan = plan;
            }
            HirOp::CountedLoop(cl) => {
                stats.loops_analyzed += 1;
                let plan = classify_counted_loop(cl, fn_effect);
                record_plan_stats(&plan, &mut stats);
                cl.parallel_plan = plan;
            }
            _ => {}
        }
    }
    stats
}

fn record_plan_stats(plan: &ParallelPlan, stats: &mut ParallelStats) {
    if plan.simd.is_some() { stats.simd_loops += 1; }
    if plan.multicore.is_some() { stats.multicore_loops += 1; }
    if plan.gpu.is_some() { stats.gpu_offload_loops += 1; }
    match plan.reject_reason {
        Some(ParallelRejectReason::ImpureEffect(_)) => stats.loops_rejected_impure += 1,
        Some(ParallelRejectReason::CrossRowDependency | ParallelRejectReason::CrossIterationDependency) => stats.loops_rejected_dep += 1,
        _ => {}
    }
}

fn reject(reason: ParallelRejectReason) -> ParallelPlan {
    ParallelPlan { simd: None, multicore: None, gpu: None, reject_reason: Some(reason) }
}

fn classify_fused_loop(fl: &mut FusedLoop, fn_effect: Effect) -> ParallelPlan {
    let mut eff = Effect::join(fn_effect, fl.effect);
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        eff = Effect::join(eff, region_effect(r));
    }
    fl.effect = eff;
    if eff != Effect::Pure { return reject(ParallelRejectReason::ImpureEffect(eff)); }
    if fl.has_cross_row_dep { return reject(ParallelRejectReason::CrossRowDependency); }
    if fl.col_accesses.iter().any(|a| a.stride != 1 || a.offset != 0) {
        return reject(ParallelRejectReason::NonUnitStride);
    }
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        if let Some(bad) = first_non_gpu_op(r) {
            return ParallelPlan {
                simd: None,
                multicore: Some(MultiCoreEligible { chunk_size: 1024, has_reduction: fl.reduction.is_some() }),
                gpu: None,
                reject_reason: Some(ParallelRejectReason::UnsupportedOp(bad)),
            };
        }
    }

    let simd = compute_fused_simd_plan(fl);
    let has_reduction = fl.reduction.is_some();
    let chunk_size = if fl.col_accesses.len() <= 8 { 1024 } else { 512 };
    ParallelPlan {
        simd,
        multicore: Some(MultiCoreEligible { chunk_size, has_reduction }),
        gpu: Some(GpuOffloadEligible {
            block_size: DEFAULT_GPU_BLOCK_SIZE,
            read_cols: fl.read_cols.clone(),
            write_cols: fl.write_cols.clone(),
            has_reduction,
        }),
        reject_reason: None,
    }
}

fn compute_fused_simd_plan(fl: &FusedLoop) -> Option<SimdVectorize> {
    let mut max_bytes = 0u32;
    for acc in &fl.col_accesses {
        match acc.elem_ty.simd_elem_bytes() {
            Some(1) => {} // `bool` mask lowers to AVX-512 k-mask register
            Some(b) => max_bytes = max_bytes.max(b),
            None => return None,
        }
    }
    if let Some(red) = &fl.reduction {
        if red.kind != ReductionKind::CountU64 {
            let b = red.kind.result_type().simd_elem_bytes()?;
            if b > 1 { max_bytes = max_bytes.max(b); }
        }
    }
    let lane_bytes = if max_bytes >= 8 { 8 } else { 4 };
    Some(SimdVectorize { width_lanes: AVX512_REG_BYTES / lane_bytes })
}

fn first_non_gpu_op(reg: &SubExprRegion) -> Option<String> {
    for n in &reg.ops {
        match &n.op {
            HirOp::PoolAlloc { .. } | HirOp::PoolFree { .. } | HirOp::PoolGet { .. } => return Some("pool_op".into()),
            HirOp::TablePush { .. } | HirOp::TableGet { .. } => return Some("table_mut_op".into()),
            HirOp::ArenaEnter { .. } | HirOp::ArenaExit { .. } | HirOp::ArenaAlloc { .. } => return Some("arena_op".into()),
            HirOp::ConstStr(_) => return Some("string_lit".into()),
            _ => {}
        }
    }
    None
}

fn classify_counted_loop(cl: &mut CountedLoop, fn_effect: Effect) -> ParallelPlan {
    let eff = Effect::join(fn_effect, Effect::join(cl.effect, region_effect(&cl.body)));
    cl.effect = eff;
    if eff != Effect::Pure { return reject(ParallelRejectReason::ImpureEffect(eff)); }

    let (mut read_cols, mut write_cols) = (Vec::new(), Vec::new());
    let (mut written_cols, mut non_iv_col_reads) = (HashSet::new(), HashSet::new());
    let (mut written_slices, mut non_iv_slice_reads) = (HashSet::new(), HashSet::new());
    let (mut local_stores, mut local_loads): (HashMap<LocalId, Vec<OpId>>, HashMap<LocalId, Vec<OpId>>) = (HashMap::new(), HashMap::new());
    let (mut cross_row, mut has_host_call) = (false, false);

    for n in &cl.body.ops {
        match &n.op {
            HirOp::ColLoad { table_local, col_idx, row_idx, .. } => {
                read_cols.push(*col_idx);
                if !is_exact_iv(&cl.body, *row_idx, cl.iv_local) { non_iv_col_reads.insert((*table_local, *col_idx)); }
            }
            HirOp::ColStore { table_local, col_idx, row_idx, .. } => {
                write_cols.push(*col_idx);
                written_cols.insert((*table_local, *col_idx));
                if !is_exact_iv(&cl.body, *row_idx, cl.iv_local) { cross_row = true; }
            }
            HirOp::IndexLoad { base, index } => {
                if let Some(HirOp::LocalLoad(lid)) = cl.body.ops.get(base.index()).map(|x| &x.op) {
                    if !is_exact_iv(&cl.body, *index, cl.iv_local) { non_iv_slice_reads.insert(*lid); }
                }
            }
            HirOp::IndexStore { base_local, index, .. } => {
                written_slices.insert(*base_local);
                if !is_exact_iv(&cl.body, *index, cl.iv_local) { cross_row = true; }
            }
            HirOp::LocalStore { local, val } => local_stores.entry(*local).or_default().push(*val),
            HirOp::LocalLoad(local) => local_loads.entry(*local).or_default().push(n.id),
            HirOp::Call { .. } => has_host_call = true,
            _ => {}
        }
    }

    if written_cols.iter().any(|k| non_iv_col_reads.contains(k))
        || written_slices.iter().any(|k| non_iv_slice_reads.contains(k))
    {
        cross_row = true;
    }
    read_cols.sort_unstable(); read_cols.dedup();
    write_cols.sort_unstable(); write_cols.dedup();
    cl.read_cols = read_cols.clone();
    cl.write_cols = write_cols.clone();
    if cross_row {
        cl.has_cross_iter_dep = true;
        return reject(ParallelRejectReason::CrossRowDependency);
    }

    let (mut has_reduction, mut has_cross_iter) = (false, false);
    for (&loc, stores) in &local_stores {
        if is_iter_private(&cl.body, loc) { continue; }
        let loads = local_loads.get(&loc).map(|v| v.as_slice()).unwrap_or(&[]);
        if stores.len() == 1 && is_assoc_reduction(&cl.body, loc, stores[0], loads) {
            has_reduction = true;
        } else {
            has_cross_iter = true;
        }
    }
    cl.has_reduction = has_reduction;
    cl.has_cross_iter_dep = has_cross_iter;
    if has_cross_iter { return reject(ParallelRejectReason::CrossIterationDependency); }

    let (mut max_bytes, mut simd_ok) = (0u32, !has_host_call);
    for n in &cl.body.ops {
        if n.ty == HirType::Void || matches!(n.op, HirOp::LocalLoad(_) | HirOp::LocalStore { .. }) { continue; }
        match n.ty.simd_elem_bytes() {
            Some(1) => {}
            Some(b) => max_bytes = max_bytes.max(b),
            None => simd_ok = false,
        }
    }
    let simd = simd_ok.then(|| SimdVectorize { width_lanes: AVX512_REG_BYTES / if max_bytes >= 8 { 8 } else { 4 } });
    let gpu = (first_non_gpu_op(&cl.body).is_none() && !has_host_call).then(|| GpuOffloadEligible {
        block_size: DEFAULT_GPU_BLOCK_SIZE, read_cols, write_cols, has_reduction,
    });
    ParallelPlan { simd, multicore: Some(MultiCoreEligible { chunk_size: 1024, has_reduction }), gpu, reject_reason: None }
}

fn is_iter_private(reg: &SubExprRegion, local: LocalId) -> bool {
    for n in &reg.ops {
        match n.op {
            HirOp::LocalLoad(l) if l == local => return false,
            HirOp::LocalStore { local: l, .. } if l == local => return true,
            _ => {}
        }
    }
    false
}

fn is_assoc_reduction(reg: &SubExprRegion, local: LocalId, stored: OpId, loads: &[OpId]) -> bool {
    let Some(n) = reg.ops.get(stored.index()) else { return false };
    let is_assoc = |op: HirBinOp| matches!(op, HirBinOp::Add | HirBinOp::Mul | HirBinOp::BitAnd | HirBinOp::BitOr | HirBinOp::BitXor);
    let is_loc = |id: OpId| matches!(reg.ops.get(id.index()).map(|x| &x.op), Some(HirOp::LocalLoad(l)) if *l == local);
    match n.op {
        HirOp::Binary { op, lhs, rhs } => is_assoc(op) && loads.len() == 1 && ((is_loc(lhs) && loads[0] == lhs) || (is_loc(rhs) && loads[0] == rhs)),
        HirOp::Select { then_val, else_val, .. } if is_loc(else_val) && loads.len() == 1 => {
            matches!(reg.ops.get(then_val.index()).map(|x| &x.op), Some(HirOp::Binary { op, lhs, rhs }) if is_assoc(*op) && (*lhs == else_val || *rhs == else_val))
        }
        _ => false,
    }
}

fn is_exact_iv(reg: &SubExprRegion, op_id: OpId, iv: LocalId) -> bool {
    matches!(reg.ops.get(op_id.index()).map(|n| &n.op), Some(HirOp::LoopVar(l)) if *l == iv)
}

fn region_effect(reg: &SubExprRegion) -> Effect {
    let mut eff = Effect::Pure;
    for n in &reg.ops {
        eff = Effect::join(eff, n.effects.to_effect());
        if let HirOp::Call { effect, .. } = n.op { eff = Effect::join(eff, effect); }
    }
    eff
}

/// Builds the program-wide `PureDepGraph` (`effect(pure)` call graph + kernel RAW/WAR/WAW hazards).
pub fn build_pure_dep_graph(functions: &[HirFunction]) -> PureDepGraph {
    let mut fn_nodes = Vec::with_capacity(functions.len());
    let (mut kernel_deps, mut independent_kernel_pairs) = (Vec::new(), Vec::new());

    for func in functions {
        let (mut pure_callees, mut parallel_kernels, mut footprints): (Vec<HirFnId>, Vec<OpId>, Vec<(OpId, Option<LocalId>, Vec<u32>, Vec<u32>)>) = (Vec::new(), Vec::new(), Vec::new());
        for n in &func.ops {
            match &n.op {
                HirOp::Call { callee, effect: Effect::Pure, .. } => pure_callees.push(*callee),
                HirOp::FusedColumnLoop(fl) => {
                    if fl.parallel_plan.is_parallel() { parallel_kernels.push(n.id); }
                    footprints.push((n.id, Some(fl.table_local), fl.read_cols.clone(), fl.write_cols.clone()));
                }
                HirOp::CountedLoop(cl) => {
                    if cl.parallel_plan.is_parallel() { parallel_kernels.push(n.id); }
                    footprints.push((n.id, None, cl.read_cols.clone(), cl.write_cols.clone()));
                }
                _ => {}
            }
        }
        pure_callees.sort_unstable();
        pure_callees.dedup();

        if func.effect == Effect::Pure && footprints.len() >= 2 {
            for i in 0..footprints.len() {
                for j in (i + 1)..footprints.len() {
                    let ((oa, ta, ref ra, ref wa), (ob, tb, ref rb, ref wb)) = (&footprints[i], &footprints[j]);
                    let same = ta.is_some() && ta == tb;
                    if same && intersects_sorted(wa, wb) {
                        kernel_deps.push(KernelDepEdge { fn_id: func.id, from_op: *oa, to_op: *ob, kind: DepKind::WriteAfterWrite });
                    } else if same && intersects_sorted(wa, rb) {
                        kernel_deps.push(KernelDepEdge { fn_id: func.id, from_op: *oa, to_op: *ob, kind: DepKind::ReadAfterWrite });
                    } else if same && intersects_sorted(ra, wb) {
                        kernel_deps.push(KernelDepEdge { fn_id: func.id, from_op: *oa, to_op: *ob, kind: DepKind::WriteAfterRead });
                    } else if parallel_kernels.contains(oa) && parallel_kernels.contains(ob) {
                        independent_kernel_pairs.push((func.id, *oa, *ob));
                    }
                }
            }
        }
        fn_nodes.push(PureDepNode { fn_id: func.id, effect: func.effect, pure_callees, parallel_kernels });
    }
    PureDepGraph { fn_nodes, kernel_deps, independent_kernel_pairs }
}

fn intersects_sorted(a: &[u32], b: &[u32]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] { return true; }
        if a[i] < b[j] { i += 1; } else { j += 1; }
    }
    false
}
