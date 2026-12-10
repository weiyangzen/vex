//! Pass 2: Deforestation Pipeline Loop Fusion, Scalar Opts, Dominance-Scoped
//! `SnapshotTable` Load Elimination, DCE, and SSA Verification (`C-V8`, `C-MLIR`).

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use vuro_frontend::Effect;

use crate::ir::{
    AffineColAccess, BlockId, ColAccessKind, FusedLoop, FusedReduction, FusionStats, HirBinOp,
    HirFunction, HirOp, HirOpNode, HirPipelineStage, HirType, HirUnaryOp, LocalId, OpEffects,
    OpId, ReductionKind, SoaTableLayout, SubExprRegion, Terminator,
};

/// `C-V8` Rule V8-1.4: hard fan-in caps for CFG merge cloning (`<= 8` / `<= 32` preds).
pub const MAX_CLONE_MERGE_PREDS: usize = 8;
pub const MAX_CLONE_DOWNSTREAM_PREDS: usize = 32;

pub fn can_clone_merge_block(func: &HirFunction, bb: BlockId) -> bool {
    let Some(block) = func.blocks.get(bb.index()) else { return false };
    if block.preds.len() > MAX_CLONE_MERGE_PREDS { return false; }
    block.succs.iter().all(|&s| {
        func.blocks.get(s.index()).map(|sb| sb.preds.len() <= MAX_CLONE_DOWNSTREAM_PREDS).unwrap_or(true)
    })
}

/// Dominance-scoped `SnapshotTable` (`C-V8` Rule V8-1.2): O(1) `get`/`set`, O(delta) `seal_and_restore`.
#[derive(Debug, Clone)]
pub struct SnapshotTable<K: Eq + Hash + Clone, V: Clone> {
    map: HashMap<K, Option<V>>,
    undo: Vec<(K, Option<Option<V>>)>,
    scopes: Vec<usize>,
}

impl<K: Eq + Hash + Clone, V: Clone> Default for SnapshotTable<K, V> {
    fn default() -> Self { Self::new() }
}

impl<K: Eq + Hash + Clone, V: Clone> SnapshotTable<K, V> {
    pub fn new() -> Self { Self { map: HashMap::new(), undo: Vec::new(), scopes: Vec::new() } }
    #[inline] pub fn begin_scope(&mut self) { self.scopes.push(self.undo.len()); }
    #[inline] pub fn get(&self, key: &K) -> Option<&V> { self.map.get(key).and_then(|v| v.as_ref()) }
    #[inline] pub fn set(&mut self, key: K, val: Option<V>) {
        let prev = self.map.insert(key.clone(), val);
        if !self.scopes.is_empty() { self.undo.push((key, prev)); }
    }
    pub fn invalidate_where(&mut self, pred: impl Fn(&K) -> bool) {
        let keys: Vec<K> = self.map.iter().filter(|(k, v)| v.is_some() && pred(k)).map(|(k, _)| k.clone()).collect();
        for k in keys { self.set(k, None); }
    }
    pub fn clear_scoped(&mut self) { self.invalidate_where(|_| true); }
    pub fn seal_and_restore(&mut self) {
        if let Some(mark) = self.scopes.pop() {
            while self.undo.len() > mark {
                let (k, prev) = self.undo.pop().unwrap();
                match prev { Some(v) => { self.map.insert(k, v); } None => { self.map.remove(&k); } }
            }
        }
    }
}

/// Runs Pass 2 (Deforestation Fusion + Adjacent Fusion + Const Fold + Load Elim + DCE).
pub fn run_fusion_pass_on_fn(func: &mut HirFunction, soa_tables: &[SoaTableLayout]) -> FusionStats {
    let mut stats = FusionStats::default();
    fuse_pipeline_chains(func, soa_tables, &mut stats);
    fuse_adjacent_column_loops(func, soa_tables, &mut stats);
    optimize_all_regions(func, soa_tables, &mut stats);
    fold_constants_in_fn(func, &mut stats);
    eliminate_redundant_loads_in_fn(func, &mut stats);
    fold_constants_in_fn(func, &mut stats);
    eliminate_dead_code_in_fn(func, &mut stats);
    stats
}

fn fuse_pipeline_chains(func: &mut HirFunction, soa_tables: &[SoaTableLayout], stats: &mut FusionStats) {
    for bb_idx in 0..func.blocks.len() {
        let old_ops = std::mem::take(&mut func.blocks[bb_idx].ops);
        let mut new_ops = Vec::with_capacity(old_ops.len());
        for oid in old_ops {
            if !matches!(func.ops[oid.index()].op, HirOp::PipelineChain(_)) {
                new_ops.push(oid);
                continue;
            }
            let HirOp::PipelineChain(ch) = std::mem::replace(&mut func.ops[oid.index()].op, HirOp::Nop) else { unreachable!() };
            let bound_len = OpId(func.ops.len() as u32);
            func.ops.push(HirOpNode { id: bound_len, ty: HirType::U64, effects: OpEffects::from_bits(OpEffects::READS_MEM), op: HirOp::TableLen(ch.table_op) });
            new_ops.push(bound_len);

            let fused = build_fused_loop_from_chain(*ch, bound_len, func.effect, soa_tables);
            stats.pipelines_fused += 1;
            stats.temp_allocs_eliminated += fused.temp_allocs_eliminated;
            let eff = OpEffects::from_bits(
                OpEffects::READS_MEM | OpEffects::COMMUTATIVE_PURE
                    | if fused.update_body.is_some() { OpEffects::WRITES_MEM | OpEffects::NO_ALIAS_WRITE } else { 0 },
            ).union(OpEffects::from_effect(fused.effect));
            func.ops[oid.index()].effects = eff;
            func.ops[oid.index()].op = HirOp::FusedColumnLoop(Box::new(fused));
            new_ops.push(oid);
        }
        func.blocks[bb_idx].ops = new_ops;
    }
}

fn build_fused_loop_from_chain(
    chain: crate::ir::PipelineChain,
    bound_len: OpId,
    fn_effect: Effect,
    soa_tables: &[SoaTableLayout],
) -> FusedLoop {
    let stages_fused = chain.stages.len() as u32;
    let (mut predicate, mut update_body, mut pending_map, mut reduction) = (None, None, None, None);
    let mut temp_allocs_eliminated = 0u32;

    for (idx, st) in chain.stages.into_iter().enumerate() {
        let is_last = idx + 1 == stages_fused as usize;
        match st {
            HirPipelineStage::Where { pred, .. } => {
                temp_allocs_eliminated += 1;
                predicate = Some(match predicate { None => pred, Some(p) => conjoin_predicates(p, pred) });
            }
            HirPipelineStage::Update { body, .. } => {
                if !is_last { temp_allocs_eliminated += 1; }
                update_body = Some(match update_body { None => body, Some(p) => append_regions(p, body) });
            }
            HirPipelineStage::Map { elem_bind, expr, .. } => {
                temp_allocs_eliminated += 1;
                pending_map = Some(match pending_map { None => expr, Some(p) => inline_producer_into_consumer(p, elem_bind, expr) });
            }
            HirPipelineStage::Sum { elem_bind, result_ty, expr, .. } => {
                let combined = match pending_map.take() { Some(p) => inline_producer_into_consumer(p, elem_bind, expr), None => expr };
                reduction = Some(FusedReduction { kind: ReductionKind::from_sum_type(&result_ty).unwrap_or(ReductionKind::SumF64), expr: combined });
            }
            HirPipelineStage::Count => {
                pending_map = None;
                let mut reg = SubExprRegion::default();
                let one = reg.push_op(HirType::U64, OpEffects::PURE, HirOp::ConstInt { bits: 1, ty: HirType::U64 });
                reg.yield_val = Some(one);
                reduction = Some(FusedReduction { kind: ReductionKind::CountU64, expr: reg });
            }
        }
    }

    let mut fl = FusedLoop {
        table_local: chain.table_local, soa_table_id: chain.soa_table_id, struct_id: chain.struct_id,
        bound_len, predicate, update_body, reduction, read_cols: Vec::new(), write_cols: Vec::new(),
        col_accesses: Vec::new(), has_cross_row_dep: false, effect: fn_effect, stages_fused,
        temp_allocs_eliminated, parallel_plan: Default::default(),
    };
    recompute_fused_loop_metadata(&mut fl, soa_tables);
    fl
}

fn conjoin_predicates(mut a: SubExprRegion, b: SubExprRegion) -> SubExprRegion {
    let ya = a.yield_val;
    let off = a.ops.len() as u32;
    for mut n in b.ops {
        n.id = OpId(n.id.0 + off);
        n.op.rewrite_operands(|id| if id.is_valid() { OpId(id.0 + off) } else { id });
        a.ops.push(n);
    }
    match (ya, b.yield_val.map(|id| OpId(id.0 + off))) {
        (Some(lhs), Some(rhs)) => a.yield_val = Some(a.push_op(HirType::Bool, OpEffects::PURE, HirOp::Binary { op: HirBinOp::And, lhs, rhs })),
        (None, Some(rhs)) => a.yield_val = Some(rhs),
        _ => {}
    }
    a
}

fn append_regions(mut a: SubExprRegion, b: SubExprRegion) -> SubExprRegion {
    let off = a.ops.len() as u32;
    for mut n in b.ops {
        n.id = OpId(n.id.0 + off);
        n.op.rewrite_operands(|id| if id.is_valid() { OpId(id.0 + off) } else { id });
        a.ops.push(n);
    }
    if let Some(y) = b.yield_val { a.yield_val = Some(OpId(y.0 + off)); }
    a
}

fn inline_producer_into_consumer(mut prod: SubExprRegion, consumer_bind: LocalId, cons: SubExprRegion) -> SubExprRegion {
    let Some(prod_val) = prod.yield_val else { return cons };
    let off = prod.ops.len() as u32;
    let mut repl: Vec<OpId> = (0..cons.ops.len()).map(|i| OpId(i as u32 + off)).collect();
    for (idx, mut n) in cons.ops.into_iter().enumerate() {
        n.id = OpId(idx as u32 + off);
        if matches!(n.op, HirOp::LocalLoad(lid) if lid == consumer_bind) {
            repl[idx] = prod_val;
            n.op = HirOp::Nop;
            n.effects = OpEffects::PURE;
        } else {
            n.op.rewrite_operands(|id| repl.get(id.index()).copied().unwrap_or(id));
        }
        prod.ops.push(n);
    }
    prod.yield_val = cons.yield_val.map(|y| repl.get(y.index()).copied().unwrap_or(y));
    prod
}

/// Fuses consecutive compatible `FusedColumnLoop` ops (`update` followed by `reduce` on same table & pred).
fn fuse_adjacent_column_loops(func: &mut HirFunction, soa_tables: &[SoaTableLayout], stats: &mut FusionStats) {
    for bb_idx in 0..func.blocks.len() {
        while let Some((pos_upd, op_upd, op_red)) = find_adjacent_fusion_pair(func, bb_idx) {
            let HirOp::FusedColumnLoop(l1) = &mut func.ops[op_upd.index()].op else { break };
            let (upd_body, upd_stages, upd_elided) = (l1.update_body.take(), l1.stages_fused, l1.temp_allocs_eliminated);
            if let HirOp::FusedColumnLoop(l2) = &mut func.ops[op_red.index()].op {
                l2.update_body = upd_body;
                l2.stages_fused += upd_stages;
                let bonus = if upd_elided == 0 && l2.temp_allocs_eliminated == 0 { 1 } else { 0 };
                l2.temp_allocs_eliminated += upd_elided + bonus;
                stats.temp_allocs_eliminated += bonus;
                recompute_fused_loop_metadata(l2, soa_tables);
            }
            func.ops[op_red.index()].effects = func.ops[op_red.index()].effects.union(OpEffects::from_bits(OpEffects::WRITES_MEM | OpEffects::NO_ALIAS_WRITE));
            func.ops[op_upd.index()].op = HirOp::Nop;
            func.ops[op_upd.index()].effects = OpEffects::PURE;
            func.blocks[bb_idx].ops.remove(pos_upd);
        }
    }
}

fn find_adjacent_fusion_pair(func: &HirFunction, bb_idx: usize) -> Option<(usize, OpId, OpId)> {
    let bops = &func.blocks[bb_idx].ops;
    for i in 0..bops.len() {
        let op_i = bops[i];
        let HirOp::FusedColumnLoop(l1) = &func.ops[op_i.index()].op else { continue };
        if l1.update_body.is_none() || l1.reduction.is_some() || l1.has_cross_row_dep { continue; }
        let pred_reads_written = l1.predicate.as_ref().map(|p| {
            p.ops.iter().any(|n| matches!(n.op, HirOp::ColLoad { col_idx, .. } if l1.write_cols.contains(&col_idx)))
        }).unwrap_or(false);
        if pred_reads_written { continue; }

        for &op_j in &bops[(i + 1)..] {
            if let HirOp::FusedColumnLoop(l2) = &func.ops[op_j.index()].op {
                if l2.table_local == l1.table_local && l2.soa_table_id == l1.soa_table_id
                    && l2.update_body.is_none() && l2.reduction.is_some() && !l2.has_cross_row_dep
                    && predicates_equivalent(&l1.predicate, &l2.predicate, &func.ops)
                {
                    return Some((i, op_i, op_j));
                }
                if l2.table_local == l1.table_local { break; }
            } else if !is_fusion_transparent(&func.ops[op_j.index()], l1.table_local) {
                break;
            }
        }
    }
    None
}

fn is_fusion_transparent(node: &HirOpNode, table_local: LocalId) -> bool {
    match &node.op {
        HirOp::ConstInt { .. } | HirOp::ConstFloat { .. } | HirOp::ConstBool(_) | HirOp::ConstStr(_)
        | HirOp::ConstNone(_) | HirOp::TableLen(_) | HirOp::LocalLoad(_) | HirOp::Binary { .. }
        | HirOp::Unary { .. } | HirOp::Nop => true,
        HirOp::LocalStore { local, .. } => *local != table_local,
        _ => false,
    }
}

fn predicates_equivalent(p1: &Option<SubExprRegion>, p2: &Option<SubExprRegion>, outer: &[HirOpNode]) -> bool {
    match (p1, p2) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a.yield_val, b.yield_val) {
            (Some(ya), Some(yb)) => region_expr_equiv(a, ya, b, yb, outer),
            _ => false,
        },
        _ => false,
    }
}

fn region_expr_equiv(a: &SubExprRegion, ia: OpId, b: &SubExprRegion, ib: OpId, outer: &[HirOpNode]) -> bool {
    let (Some(na), Some(nb)) = (a.ops.get(ia.index()), b.ops.get(ib.index())) else { return false };
    if na.ty != nb.ty { return false; }
    match (&na.op, &nb.op) {
        (HirOp::ConstInt { bits: x, ty: tx }, HirOp::ConstInt { bits: y, ty }) => x == y && tx == ty,
        (HirOp::ConstFloat { bits: x, ty: tx }, HirOp::ConstFloat { bits: y, ty }) => x == y && tx == ty,
        (HirOp::ConstBool(x), HirOp::ConstBool(y)) => x == y,
        (HirOp::RowIndex, HirOp::RowIndex) => true,
        (HirOp::OuterRef(oa), HirOp::OuterRef(ob)) => oa == ob || match (outer.get(oa.index()).map(|n| &n.op), outer.get(ob.index()).map(|n| &n.op)) {
            (Some(HirOp::LocalLoad(la)), Some(HirOp::LocalLoad(lb))) | (Some(HirOp::ParamRef(la)), Some(HirOp::ParamRef(lb))) => la == lb,
            _ => false,
        },
        (HirOp::ColLoad { table_local: ta, soa_table_id: sa, col_idx: ca, row_idx: ra },
         HirOp::ColLoad { table_local: tb, soa_table_id: sb, col_idx: cb, row_idx: rb }) => {
            ta == tb && sa == sb && ca == cb && region_expr_equiv(a, *ra, b, *rb, outer)
        }
        (HirOp::Binary { op: oa, lhs: la, rhs: ra }, HirOp::Binary { op: ob, lhs: lb, rhs: rb }) => {
            oa == ob && region_expr_equiv(a, *la, b, *lb, outer) && region_expr_equiv(a, *ra, b, *rb, outer)
        }
        (HirOp::Unary { op: oa, operand: xa }, HirOp::Unary { op: ob, operand: xb }) => {
            oa == ob && region_expr_equiv(a, *xa, b, *xb, outer)
        }
        _ => false,
    }
}

pub fn recompute_fused_loop_metadata(fl: &mut FusedLoop, soa_tables: &[SoaTableLayout]) {
    let (mut reads, mut writes, mut cross_row, mut body_eff) = (Vec::new(), Vec::new(), false, Effect::Pure);
    let mut scan = |reg: &SubExprRegion| {
        for n in &reg.ops {
            body_eff = Effect::join(body_eff, n.effects.to_effect());
            match &n.op {
                HirOp::ColLoad { col_idx, row_idx, .. } => {
                    reads.push(*col_idx);
                    if !matches!(reg.ops.get(row_idx.index()).map(|x| &x.op), Some(HirOp::RowIndex)) { cross_row = true; }
                }
                HirOp::ColStore { col_idx, row_idx, .. } => {
                    writes.push(*col_idx);
                    if !matches!(reg.ops.get(row_idx.index()).map(|x| &x.op), Some(HirOp::RowIndex)) { cross_row = true; }
                }
                HirOp::Call { effect, .. } => body_eff = Effect::join(body_eff, *effect),
                _ => {}
            }
        }
    };
    if let Some(p) = &fl.predicate { scan(p); }
    if let Some(u) = &fl.update_body { scan(u); }
    if let Some(r) = &fl.reduction { scan(&r.expr); }
    reads.sort_unstable(); reads.dedup();
    writes.sort_unstable(); writes.dedup();

    let mut all = reads.clone();
    all.extend_from_slice(&writes);
    all.sort_unstable(); all.dedup();
    let soa = soa_tables.get(fl.soa_table_id as usize);
    fl.col_accesses = all.into_iter().map(|col_idx| {
        let kind = match (reads.binary_search(&col_idx).is_ok(), writes.binary_search(&col_idx).is_ok()) {
            (true, true) => ColAccessKind::ReadWrite, (true, false) => ColAccessKind::Read, _ => ColAccessKind::Write,
        };
        let (field_name, elem_ty) = soa.and_then(|s| s.column(col_idx))
            .map(|c| (c.field_name.clone(), c.elem_ty.clone()))
            .unwrap_or_else(|| (format!("col_{}", col_idx), HirType::F64));
        AffineColAccess { col_idx, field_name, elem_ty, stride: 1, offset: if cross_row { 1 } else { 0 }, kind }
    }).collect();
    fl.read_cols = reads;
    fl.write_cols = writes;
    fl.has_cross_row_dep = cross_row;
    fl.effect = Effect::join(fl.effect, body_eff);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LoadKey { Local(LocalId), Col(LocalId, u32, OpId) }

fn optimize_all_regions(func: &mut HirFunction, soa_tables: &[SoaTableLayout], stats: &mut FusionStats) {
    for node in &mut func.ops {
        match &mut node.op {
            HirOp::FusedColumnLoop(fl) => {
                if let Some(p) = &mut fl.predicate { optimize_region(p, stats); }
                if let Some(u) = &mut fl.update_body { optimize_region(u, stats); }
                if let Some(r) = &mut fl.reduction { optimize_region(&mut r.expr, stats); }
                recompute_fused_loop_metadata(fl, soa_tables);
            }
            HirOp::CountedLoop(cl) => optimize_region(&mut cl.body, stats),
            _ => {}
        }
    }
}

fn optimize_region(region: &mut SubExprRegion, stats: &mut FusionStats) {
    if region.ops.is_empty() { return; }
    let mut repl: Vec<OpId> = (0..region.ops.len()).map(|i| OpId(i as u32)).collect();
    let mut snap: SnapshotTable<LoadKey, OpId> = SnapshotTable::new();

    for idx in 0..region.ops.len() {
        region.ops[idx].op.rewrite_operands(|id| resolve_repl(&repl, id));
        if let Some(out) = try_fold_op(&region.ops, idx) {
            stats.scalar_ops_folded += 1;
            match out {
                FoldOutcome::Const(op) => { region.ops[idx].op = op; region.ops[idx].effects = OpEffects::PURE; }
                FoldOutcome::Alias(t) => { repl[idx] = t; region.ops[idx].op = HirOp::Nop; region.ops[idx].effects = OpEffects::PURE; continue; }
            }
        }
        match &region.ops[idx].op {
            HirOp::LocalStore { local, val } => snap.set(LoadKey::Local(*local), Some(*val)),
            HirOp::LocalLoad(l) => if let Some(&k) = snap.get(&LoadKey::Local(*l)) {
                repl[idx] = k; region.ops[idx].op = HirOp::Nop; region.ops[idx].effects = OpEffects::PURE; stats.redundant_loads_eliminated += 1;
            } else { snap.set(LoadKey::Local(*l), Some(OpId(idx as u32))); },
            HirOp::ColStore { table_local, col_idx, row_idx, val, .. } => {
                let (tl, ci, ri, v) = (*table_local, *col_idx, *row_idx, *val);
                snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, c, _) if *t == tl && *c == ci));
                snap.set(LoadKey::Col(tl, ci, ri), Some(v));
            }
            HirOp::ColLoad { table_local, col_idx, row_idx, .. } => {
                let key = LoadKey::Col(*table_local, *col_idx, *row_idx);
                if let Some(&k) = snap.get(&key) {
                    repl[idx] = k; region.ops[idx].op = HirOp::Nop; region.ops[idx].effects = OpEffects::PURE; stats.redundant_loads_eliminated += 1;
                } else { snap.set(key, Some(OpId(idx as u32))); }
            }
            HirOp::Call { effect, args, .. } => {
                if *effect != Effect::Pure { snap.clear_scoped(); }
                else { for a in args { if let Some(l) = a.inout_local { snap.set(LoadKey::Local(l), None); } } }
            }
            _ => {}
        }
    }
    if let Some(y) = &mut region.yield_val { *y = resolve_repl(&repl, *y); }

    let mut live = vec![false; region.ops.len()];
    let mut work = Vec::new();
    if let Some(y) = region.yield_val { if y.index() < live.len() { live[y.index()] = true; work.push(y); } }
    for (idx, n) in region.ops.iter().enumerate() {
        if !matches!(n.op, HirOp::Nop) && n.effects.has_side_effect() && !live[idx] { live[idx] = true; work.push(OpId(idx as u32)); }
    }
    while let Some(id) = work.pop() {
        if let Some(n) = region.ops.get(id.index()) {
            n.op.visit_operands(|o| { if o.index() < live.len() && !live[o.index()] { live[o.index()] = true; work.push(o); } });
        }
    }

    let mut remap = vec![OpId::INVALID; region.ops.len()];
    let mut compacted = Vec::with_capacity(region.ops.len());
    for (idx, mut n) in region.ops.drain(..).enumerate() {
        if !live[idx] { if !matches!(n.op, HirOp::Nop) { stats.dead_ops_eliminated += 1; } continue; }
        let nid = OpId(compacted.len() as u32);
        remap[idx] = nid;
        n.id = nid;
        n.op.rewrite_operands(|id| remap.get(id.index()).copied().unwrap_or(id));
        compacted.push(n);
    }
    region.ops = compacted;
    if let Some(y) = &mut region.yield_val { *y = remap.get(y.index()).copied().unwrap_or(*y); }
}

enum FoldOutcome { Const(HirOp), Alias(OpId) }

fn fold_constants_in_fn(func: &mut HirFunction, stats: &mut FusionStats) {
    let mut repl: Vec<OpId> = (0..func.ops.len()).map(|i| OpId(i as u32)).collect();
    for bb_idx in 0..func.blocks.len() {
        let bops = func.blocks[bb_idx].ops.clone();
        for oid in bops {
            let idx = oid.index();
            func.ops[idx].op.rewrite_operands(|id| resolve_repl(&repl, id));
            if let Some(out) = try_fold_op(&func.ops, idx) {
                stats.scalar_ops_folded += 1;
                match out {
                    FoldOutcome::Const(op) => { func.ops[idx].op = op; func.ops[idx].effects = OpEffects::PURE; }
                    FoldOutcome::Alias(t) => { repl[idx] = t; func.ops[idx].op = HirOp::Nop; func.ops[idx].effects = OpEffects::PURE; }
                }
            }
        }
        rewrite_terminator(&mut func.blocks[bb_idx].terminator, &repl);
    }
}

fn try_fold_op(ops: &[HirOpNode], idx: usize) -> Option<FoldOutcome> {
    let node = &ops[idx];
    match &node.op {
        HirOp::Unary { op, operand } => match (&ops.get(operand.index())?.op, *op) {
            (HirOp::ConstBool(b), HirUnaryOp::Not) => Some(FoldOutcome::Const(HirOp::ConstBool(!b))),
            (HirOp::ConstInt { bits, ty }, HirUnaryOp::Neg) => {
                let v = match ty { HirType::I32 => (-(*bits as i32)) as u32 as u64, HirType::I64 => (-(*bits as i64)) as u64, _ => return None };
                Some(FoldOutcome::Const(HirOp::ConstInt { bits: v, ty: ty.clone() }))
            }
            (HirOp::ConstInt { bits, ty }, HirUnaryOp::BitNot) => {
                let v = match ty { HirType::I32 | HirType::U32 => (!(*bits as u32)) as u64, HirType::I64 | HirType::U64 => !*bits, _ => return None };
                Some(FoldOutcome::Const(HirOp::ConstInt { bits: v, ty: ty.clone() }))
            }
            (HirOp::ConstFloat { bits, ty }, HirUnaryOp::Neg) => Some(FoldOutcome::Const(HirOp::ConstFloat { bits: (-f64::from_bits(*bits)).to_bits(), ty: ty.clone() })),
            _ => None,
        },
        HirOp::Binary { op, lhs, rhs } => {
            let (ln, rn) = (ops.get(lhs.index())?, ops.get(rhs.index())?);
            if let Some(c) = fold_const_binary(*op, &ln.op, &rn.op, &node.ty) { return Some(FoldOutcome::Const(c)); }
            match (*op, &ln.op, &rn.op) {
                (HirBinOp::And, HirOp::ConstBool(true), _) | (HirBinOp::Or, HirOp::ConstBool(false), _) => Some(FoldOutcome::Alias(*rhs)),
                (HirBinOp::And, _, HirOp::ConstBool(true)) | (HirBinOp::Or, _, HirOp::ConstBool(false)) => Some(FoldOutcome::Alias(*lhs)),
                (HirBinOp::And, HirOp::ConstBool(false), _) | (HirBinOp::And, _, HirOp::ConstBool(false)) => Some(FoldOutcome::Const(HirOp::ConstBool(false))),
                (HirBinOp::Or, HirOp::ConstBool(true), _) | (HirBinOp::Or, _, HirOp::ConstBool(true)) => Some(FoldOutcome::Const(HirOp::ConstBool(true))),
                (HirBinOp::Add | HirBinOp::Sub | HirBinOp::BitOr | HirBinOp::BitXor, _, HirOp::ConstInt { bits: 0, .. }) => Some(FoldOutcome::Alias(*lhs)),
                (HirBinOp::Add, HirOp::ConstInt { bits: 0, .. }, _) => Some(FoldOutcome::Alias(*rhs)),
                (HirBinOp::Mul, _, HirOp::ConstInt { bits: 1, .. }) => Some(FoldOutcome::Alias(*lhs)),
                (HirBinOp::Mul, HirOp::ConstInt { bits: 1, .. }, _) => Some(FoldOutcome::Alias(*rhs)),
                (HirBinOp::Mul, _, HirOp::ConstInt { bits: 0, ty }) | (HirBinOp::Mul, HirOp::ConstInt { bits: 0, ty }, _) => {
                    Some(FoldOutcome::Const(HirOp::ConstInt { bits: 0, ty: ty.clone() }))
                }
                _ => None,
            }
        }
        HirOp::Select { cond, then_val, else_val } => match ops.get(cond.index()).map(|n| &n.op) {
            Some(HirOp::ConstBool(true)) => Some(FoldOutcome::Alias(*then_val)),
            Some(HirOp::ConstBool(false)) => Some(FoldOutcome::Alias(*else_val)),
            _ if then_val == else_val => Some(FoldOutcome::Alias(*then_val)),
            _ => None,
        },
        _ => None,
    }
}

macro_rules! fold_int_ty {
    ($op:expr, $x:expr, $y:expr, $out:expr, $to_u64:expr, $div_ok:expr) => {{
        let (x, y) = ($x, $y);
        let res = match $op {
            HirBinOp::Add => x.wrapping_add(y), HirBinOp::Sub => x.wrapping_sub(y), HirBinOp::Mul => x.wrapping_mul(y),
            HirBinOp::Div if $div_ok => x / y, HirBinOp::Mod if $div_ok => x % y,
            HirBinOp::BitAnd => x & y, HirBinOp::BitOr => x | y, HirBinOp::BitXor => x ^ y,
            HirBinOp::Shl => x.wrapping_shl(y as u32), HirBinOp::Shr => x.wrapping_shr(y as u32),
            HirBinOp::Eq => return Some(HirOp::ConstBool(x == y)), HirBinOp::Ne => return Some(HirOp::ConstBool(x != y)),
            HirBinOp::Lt => return Some(HirOp::ConstBool(x < y)), HirBinOp::Le => return Some(HirOp::ConstBool(x <= y)),
            HirBinOp::Gt => return Some(HirOp::ConstBool(x > y)), HirBinOp::Ge => return Some(HirOp::ConstBool(x >= y)),
            _ => return None,
        };
        Some(HirOp::ConstInt { bits: ($to_u64)(res), ty: $out.clone() })
    }};
}

macro_rules! fold_float_ty {
    ($op:expr, $x:expr, $y:expr, $out:expr) => {{
        let (x, y) = ($x, $y);
        let res = match $op {
            HirBinOp::Add => x + y, HirBinOp::Sub => x - y, HirBinOp::Mul => x * y, HirBinOp::Div => x / y,
            HirBinOp::Eq => return Some(HirOp::ConstBool(x == y)), HirBinOp::Ne => return Some(HirOp::ConstBool(x != y)),
            HirBinOp::Lt => return Some(HirOp::ConstBool(x < y)), HirBinOp::Le => return Some(HirOp::ConstBool(x <= y)),
            HirBinOp::Gt => return Some(HirOp::ConstBool(x > y)), HirBinOp::Ge => return Some(HirOp::ConstBool(x >= y)),
            _ => return None,
        };
        Some(HirOp::ConstFloat { bits: (res as f64).to_bits(), ty: $out.clone() })
    }};
}

fn fold_const_binary(op: HirBinOp, l: &HirOp, r: &HirOp, out: &HirType) -> Option<HirOp> {
    match (l, r) {
        (HirOp::ConstBool(a), HirOp::ConstBool(b)) => match op {
            HirBinOp::And => Some(HirOp::ConstBool(*a && *b)), HirBinOp::Or => Some(HirOp::ConstBool(*a || *b)),
            HirBinOp::Eq => Some(HirOp::ConstBool(a == b)), HirBinOp::Ne => Some(HirOp::ConstBool(a != b)),
            _ => None,
        },
        (HirOp::ConstInt { bits: a, ty }, HirOp::ConstInt { bits: b, .. }) => match ty {
            HirType::I32 => { let (x, y) = (*a as i32, *b as i32); fold_int_ty!(op, x, y, out, |v: i32| v as u32 as u64, y != 0 && !(x == i32::MIN && y == -1)) }
            HirType::I64 => { let (x, y) = (*a as i64, *b as i64); fold_int_ty!(op, x, y, out, |v: i64| v as u64, y != 0 && !(x == i64::MIN && y == -1)) }
            HirType::U32 => { let (x, y) = (*a as u32, *b as u32); fold_int_ty!(op, x, y, out, |v: u32| v as u64, y != 0) }
            HirType::U64 => { let (x, y) = (*a, *b); fold_int_ty!(op, x, y, out, |v: u64| v, y != 0) }
            _ => None,
        },
        (HirOp::ConstFloat { bits: a, ty }, HirOp::ConstFloat { bits: b, .. }) => {
            if *ty == HirType::F32 { fold_float_ty!(op, f64::from_bits(*a) as f32, f64::from_bits(*b) as f32, out) }
            else { fold_float_ty!(op, f64::from_bits(*a), f64::from_bits(*b), out) }
        }
        _ => None,
    }
}

/// Computes immediate dominators (`idom[bb]`) via Cooper-Harvey-Kennedy iterative dominance.
pub fn compute_dominators(func: &HirFunction) -> Vec<Option<BlockId>> {
    let n = func.blocks.len();
    if n == 0 { return Vec::new(); }
    let (mut visited, mut rpo) = (vec![false; n], Vec::with_capacity(n));
    fn dfs(bb: usize, func: &HirFunction, vis: &mut [bool], po: &mut Vec<usize>) {
        vis[bb] = true;
        for &s in &func.blocks[bb].succs { if s.index() < vis.len() && !vis[s.index()] { dfs(s.index(), func, vis, po); } }
        po.push(bb);
    }
    dfs(0, func, &mut visited, &mut rpo);
    rpo.reverse();
    let mut rpo_num = vec![usize::MAX; n];
    for (rank, &bb) in rpo.iter().enumerate() { rpo_num[bb] = rank; }
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[0] = Some(0);

    let intersect = |mut b1: usize, mut b2: usize, idom: &[Option<usize>]| -> usize {
        while b1 != b2 {
            while rpo_num[b1] > rpo_num[b2] { b1 = idom[b1].unwrap_or(0); }
            while rpo_num[b2] > rpo_num[b1] { b2 = idom[b2].unwrap_or(0); }
        }
        b1
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &bb in rpo.iter().skip(1) {
            let mut new_idom: Option<usize> = None;
            for &p in &func.blocks[bb].preds {
                let pi = p.index();
                if pi < n && idom[pi].is_some() {
                    new_idom = Some(match new_idom { None => pi, Some(c) => intersect(pi, c, &idom) });
                }
            }
            if new_idom.is_some() && idom[bb] != new_idom { idom[bb] = new_idom; changed = true; }
        }
    }
    idom.into_iter().map(|o| o.map(|i| BlockId(i as u32))).collect()
}

fn eliminate_redundant_loads_in_fn(func: &mut HirFunction, stats: &mut FusionStats) {
    let n = func.blocks.len();
    if n == 0 { return; }
    let idom = compute_dominators(func);
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bb, &dom) in idom.iter().enumerate() {
        if bb != 0 { if let Some(d) = dom { children[d.index()].push(bb); } }
    }
    let mut repl: Vec<OpId> = (0..func.ops.len()).map(|i| OpId(i as u32)).collect();
    let mut snap: SnapshotTable<LoadKey, OpId> = SnapshotTable::new();

    fn walk(bb: usize, func: &mut HirFunction, ch: &[Vec<usize>], repl: &mut [OpId], snap: &mut SnapshotTable<LoadKey, OpId>, stats: &mut FusionStats) {
        snap.begin_scope();
        if func.blocks[bb].preds.len() > 1 { snap.clear_scoped(); }
        let bops = func.blocks[bb].ops.clone();
        for oid in bops {
            let idx = oid.index();
            func.ops[idx].op.rewrite_operands(|id| resolve_repl(repl, id));
            match &func.ops[idx].op {
                HirOp::LocalStore { local, val } => snap.set(LoadKey::Local(*local), Some(*val)),
                HirOp::LocalLoad(l) => if let Some(&k) = snap.get(&LoadKey::Local(*l)) {
                    repl[idx] = k; func.ops[idx].op = HirOp::Nop; func.ops[idx].effects = OpEffects::PURE; stats.redundant_loads_eliminated += 1;
                } else { snap.set(LoadKey::Local(*l), Some(oid)); },
                HirOp::ColStore { table_local, col_idx, row_idx, val, .. } => {
                    let (tl, ci, ri, v) = (*table_local, *col_idx, *row_idx, *val);
                    snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, c, _) if *t == tl && *c == ci));
                    snap.set(LoadKey::Col(tl, ci, ri), Some(v));
                }
                HirOp::ColLoad { table_local, col_idx, row_idx, .. } => {
                    let key = LoadKey::Col(*table_local, *col_idx, *row_idx);
                    if let Some(&k) = snap.get(&key) {
                        repl[idx] = k; func.ops[idx].op = HirOp::Nop; func.ops[idx].effects = OpEffects::PURE; stats.redundant_loads_eliminated += 1;
                    } else { snap.set(key, Some(oid)); }
                }
                HirOp::FieldSet { base_local: l, .. } | HirOp::IndexStore { base_local: l, .. }
                | HirOp::PoolAlloc { pool_local: l, .. } | HirOp::PoolFree { pool_local: l, .. } => snap.set(LoadKey::Local(*l), None),
                HirOp::TablePush { table_local, .. } => {
                    let tl = *table_local;
                    snap.set(LoadKey::Local(tl), None);
                    snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, _, _) if *t == tl));
                }
                HirOp::FusedColumnLoop(fl) => {
                    let (tl, wc) = (fl.table_local, fl.write_cols.clone());
                    snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, c, _) if *t == tl && wc.contains(c)));
                }
                HirOp::CountedLoop(cl) => {
                    let mut wr = Vec::new();
                    for n in &cl.body.ops {
                        match n.op {
                            HirOp::LocalStore { local: l, .. } | HirOp::FieldSet { base_local: l, .. }
                            | HirOp::IndexStore { base_local: l, .. } | HirOp::ColStore { table_local: l, .. } => wr.push(l),
                            _ => {}
                        }
                    }
                    for l in wr {
                        snap.set(LoadKey::Local(l), None);
                        snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, _, _) if *t == l));
                    }
                }
                HirOp::Call { effect, args, .. } => {
                    if *effect != Effect::Pure { snap.clear_scoped(); }
                    else {
                        for a in args {
                            if let Some(l) = a.inout_local {
                                snap.set(LoadKey::Local(l), None);
                                snap.invalidate_where(|k| matches!(k, LoadKey::Col(t, _, _) if *t == l));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        rewrite_terminator(&mut func.blocks[bb].terminator, repl);
        for &c in &ch[bb] { walk(c, func, ch, repl, snap, stats); }
        snap.seal_and_restore();
    }
    walk(0, func, &children, &mut repl, &mut snap, stats);
}

fn eliminate_dead_code_in_fn(func: &mut HirFunction, stats: &mut FusionStats) {
    let mut live = vec![false; func.ops.len()];
    let mut work = Vec::new();
    for bb in &func.blocks {
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = bb.terminator {
            if v.index() < live.len() && !live[v.index()] { live[v.index()] = true; work.push(v); }
        }
        for &oid in &bb.ops {
            let n = &func.ops[oid.index()];
            if !matches!(n.op, HirOp::Nop) && n.effects.has_side_effect() && !live[oid.index()] {
                live[oid.index()] = true; work.push(oid);
            }
        }
    }
    while let Some(oid) = work.pop() {
        if let Some(n) = func.ops.get(oid.index()) {
            n.op.visit_operands(|o| { if o.index() < live.len() && !live[o.index()] { live[o.index()] = true; work.push(o); } });
        }
    }
    for bb in &mut func.blocks {
        bb.ops.retain(|&oid| {
            let keep = live.get(oid.index()).copied().unwrap_or(false) && !matches!(func.ops[oid.index()].op, HirOp::Nop);
            if !keep && !matches!(func.ops[oid.index()].op, HirOp::Nop) {
                func.ops[oid.index()].op = HirOp::Nop;
                func.ops[oid.index()].effects = OpEffects::PURE;
                stats.dead_ops_eliminated += 1;
            }
            keep
        });
    }
}

/// Verifies strict SSA dominance across every reachable basic block and nested `SubExprRegion`.
pub fn verify_ssa_dominance(func: &HirFunction) -> Result<(), String> {
    let n = func.blocks.len();
    if n == 0 { return Ok(()); }
    let idom = compute_dominators(func);
    let mut def_loc: Vec<Option<(BlockId, usize)>> = vec![None; func.ops.len()];
    for bb in &func.blocks {
        for (pos, &oid) in bb.ops.iter().enumerate() {
            if oid.index() >= func.ops.len() { return Err(format!("invalid OpId {:?} in {}", oid, bb.label)); }
            def_loc[oid.index()] = Some((bb.id, pos));
        }
    }
    let dominates = |def_bb: BlockId, use_bb: BlockId| -> bool {
        if def_bb == use_bb { return true; }
        let (mut cur, mut steps) = (use_bb, 0);
        while steps <= n {
            let Some(p) = idom[cur.index()] else { return false };
            if p == def_bb { return true; }
            if p == cur { return false; }
            cur = p; steps += 1;
        }
        false
    };
    let reachable: HashSet<BlockId> = idom.iter().enumerate().filter_map(|(i, d)| d.map(|_| BlockId(i as u32))).collect();

    for bb in &func.blocks {
        if !reachable.contains(&bb.id) { continue; }
        for (pos, &oid) in bb.ops.iter().enumerate() {
            let node = &func.ops[oid.index()];
            let mut err: Option<String> = None;
            if let HirOp::Phi { incoming } = &node.op {
                for &(pbb, v) in incoming {
                    if let Some((dbb, _)) = def_loc.get(v.index()).and_then(|x| *x) {
                        if !dominates(dbb, pbb) { err = Some(format!("fn `{}`: phi {:?} dominance error", func.name, oid)); }
                    }
                }
            } else {
                node.op.visit_operands(|opnd| {
                    if err.is_some() || !opnd.is_valid() { return; }
                    match def_loc.get(opnd.index()).and_then(|x| *x) {
                        Some((dbb, dpos)) if (dbb == bb.id && dpos < pos) || (dbb != bb.id && dominates(dbb, bb.id)) => {}
                        _ => err = Some(format!("fn `{}`: op {:?} in {} uses non-dominating {:?}", func.name, oid, bb.label, opnd)),
                    }
                });
            }
            if let Some(e) = err { return Err(e); }
            match &node.op {
                HirOp::FusedColumnLoop(fl) => {
                    if let Some(p) = &fl.predicate { verify_region_ssa(&func.name, p)?; }
                    if let Some(u) = &fl.update_body { verify_region_ssa(&func.name, u)?; }
                    if let Some(r) = &fl.reduction { verify_region_ssa(&func.name, &r.expr)?; }
                }
                HirOp::CountedLoop(cl) => verify_region_ssa(&func.name, &cl.body)?,
                _ => {}
            }
        }
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = bb.terminator {
            if v.is_valid() && !def_loc.get(v.index()).and_then(|x| *x).map(|(dbb, _)| dominates(dbb, bb.id)).unwrap_or(false) {
                return Err(format!("fn `{}`: terminator in {} uses non-dominating {:?}", func.name, bb.label, v));
            }
        }
    }
    Ok(())
}

fn verify_region_ssa(fn_name: &str, reg: &SubExprRegion) -> Result<(), String> {
    for (idx, n) in reg.ops.iter().enumerate() {
        let mut bad = None;
        n.op.visit_operands(|o| { if o.is_valid() && o.index() >= idx { bad = Some(format!("fn `{}`: region op %{} uses %{}", fn_name, idx, o.0)); } });
        if let Some(e) = bad { return Err(e); }
    }
    if let Some(y) = reg.yield_val { if y.index() >= reg.ops.len() { return Err(format!("fn `{}`: region yield {:?} OOB", fn_name, y)); } }
    Ok(())
}

#[inline]
fn resolve_repl(repl: &[OpId], mut id: OpId) -> OpId {
    if !id.is_valid() { return id; }
    let mut hops = 0;
    while id.index() < repl.len() && repl[id.index()] != id && hops < 64 { id = repl[id.index()]; hops += 1; }
    id
}

fn rewrite_terminator(term: &mut Terminator, repl: &[OpId]) {
    match term {
        Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } => *v = resolve_repl(repl, *v),
        _ => {}
    }
}
