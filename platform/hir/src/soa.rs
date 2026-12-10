//! Pass 1: Auto-SoA Columnar Layout Decomposition (`C-SOA`).
//!
//! Converts every `Table<Struct>` into a 64-byte aligned `SoaTableLayout`
//! where each scalar struct field becomes an independent contiguous column
//! (`ColumnDesc { field_name, col_index, elem_ty, align: 64 }`) and rewrites
//! row field accesses (`b.pos_x`, `b.vel_x`, `b.active`, `tbl[i].f`) into
//! direct `ColLoad` / `ColStore` ops.

use vuro_runtime_mem::ColType;

use crate::ir::{
    ColumnDesc, HirFunction, HirOp, HirOpNode, HirPipelineStage, HirType, LocalId, OpEffects,
    OpId, SoaStats, SoaTableLayout, StructLayout, SubExprRegion, SOA_COL_ALIGN,
};

/// Discovers all `Table<Struct>` instantiations and builds 64B-aligned `SoaTableLayout` descriptors.
pub fn build_soa_table_layouts(
    structs: &[StructLayout],
    functions: &[HirFunction],
) -> (Vec<SoaTableLayout>, Vec<Option<u32>>, SoaStats) {
    let mut used = vec![false; structs.len()];
    for func in functions {
        mark_type_tables(&func.ret_type, &mut used);
        for loc in &func.locals { mark_type_tables(&loc.ty, &mut used); }
        for node in &func.ops {
            mark_type_tables(&node.ty, &mut used);
            if let HirOp::PipelineChain(ch) = &node.op {
                if (ch.struct_id as usize) < used.len() { used[ch.struct_id as usize] = true; }
            }
        }
    }

    let mut soa_tables = Vec::new();
    let mut struct_to_soa = vec![None; structs.len()];
    let mut stats = SoaStats::default();
    for (sid, &is_used) in used.iter().enumerate() {
        if !is_used { continue; }
        let st = &structs[sid];
        let soa_id = soa_tables.len() as u32;
        let columns: Vec<ColumnDesc> = st.fields.iter().enumerate().map(|(col_idx, f)| {
            let col_type = f.ty.to_col_type().unwrap_or(ColType::U64);
            ColumnDesc {
                field_name: f.name.clone(), col_index: col_idx as u32, elem_ty: f.ty.clone(),
                col_type, elem_size: col_type.elem_size() as u32, align: SOA_COL_ALIGN,
            }
        }).collect();
        stats.tables_decomposed += 1;
        stats.columns_created += columns.len() as u32;
        struct_to_soa[sid] = Some(soa_id);
        soa_tables.push(SoaTableLayout {
            id: soa_id, struct_id: st.id, struct_name: st.name.clone(),
            columns, row_stride_aos: st.size, col_align: SOA_COL_ALIGN, is_decomposed: true,
        });
    }
    (soa_tables, struct_to_soa, stats)
}

fn mark_type_tables(ty: &HirType, used: &mut [bool]) {
    match ty {
        HirType::SoaTable(sid) if (*sid as usize) < used.len() => used[*sid as usize] = true,
        HirType::Slice(i) | HirType::Option(i) => mark_type_tables(i, used),
        _ => {}
    }
}

fn remap_type_soa(ty: &mut HirType, struct_to_soa: &[Option<u32>]) {
    match ty {
        HirType::SoaTable(id) => { if let Some(Some(s)) = struct_to_soa.get(*id as usize) { *id = *s; } }
        HirType::Slice(i) | HirType::Option(i) => remap_type_soa(i, struct_to_soa),
        _ => {}
    }
}

/// Runs Pass 1 on a single function (lock-free, parallelizable per function).
pub fn run_soa_pass_on_fn(func: &mut HirFunction, struct_to_soa: &[Option<u32>]) -> SoaStats {
    let mut stats = SoaStats::default();
    remap_type_soa(&mut func.ret_type, struct_to_soa);
    for loc in &mut func.locals { remap_type_soa(&mut loc.ty, struct_to_soa); }
    for node in &mut func.ops { remap_type_soa(&mut node.ty, struct_to_soa); }

    let local_soa: Vec<Option<u32>> = func.locals.iter().map(|l| match l.ty { HirType::SoaTable(id) => Some(id), _ => None }).collect();

    for idx in 0..func.ops.len() {
        match &mut func.ops[idx].op {
            HirOp::ColLoad { soa_table_id, .. } | HirOp::ColStore { soa_table_id, .. } => {
                if let Some(Some(m)) = struct_to_soa.get(*soa_table_id as usize) { *soa_table_id = *m; }
            }
            HirOp::PipelineChain(ch) => {
                let soa_id = struct_to_soa.get(ch.struct_id as usize).and_then(|x| *x).unwrap_or(0);
                ch.soa_table_id = soa_id;
                let (tbl, rsid) = (ch.table_local, ch.struct_id);
                for st in &mut ch.stages {
                    match st {
                        HirPipelineStage::Where { row_bind, pred } => {
                            rewrite_region_types(pred, struct_to_soa);
                            rewrite_pipeline_region_soa(pred, *row_bind, tbl, soa_id, rsid, &mut stats);
                        }
                        HirPipelineStage::Update { row_bind, body } => {
                            rewrite_region_types(body, struct_to_soa);
                            rewrite_pipeline_region_soa(body, *row_bind, tbl, soa_id, rsid, &mut stats);
                        }
                        HirPipelineStage::Map { elem_bind, elem_ty, out_ty, expr } => {
                            remap_type_soa(elem_ty, struct_to_soa);
                            remap_type_soa(out_ty, struct_to_soa);
                            rewrite_region_types(expr, struct_to_soa);
                            if *elem_ty == HirType::Struct(rsid) {
                                rewrite_pipeline_region_soa(expr, *elem_bind, tbl, soa_id, rsid, &mut stats);
                            }
                        }
                        HirPipelineStage::Sum { elem_bind, elem_ty, result_ty, expr } => {
                            remap_type_soa(elem_ty, struct_to_soa);
                            remap_type_soa(result_ty, struct_to_soa);
                            rewrite_region_types(expr, struct_to_soa);
                            if *elem_ty == HirType::Struct(rsid) {
                                rewrite_pipeline_region_soa(expr, *elem_bind, tbl, soa_id, rsid, &mut stats);
                            }
                        }
                        HirPipelineStage::Count => {}
                    }
                }
            }
            HirOp::CountedLoop(cl) => {
                rewrite_region_types(&mut cl.body, struct_to_soa);
                rewrite_indexed_table_accesses(&mut cl.body.ops, &local_soa, struct_to_soa, &mut stats);
            }
            _ => {}
        }
    }
    rewrite_indexed_table_accesses(&mut func.ops, &local_soa, struct_to_soa, &mut stats);
    stats
}

fn rewrite_region_types(region: &mut SubExprRegion, struct_to_soa: &[Option<u32>]) {
    for node in &mut region.ops {
        remap_type_soa(&mut node.ty, struct_to_soa);
        if let HirOp::ColLoad { soa_table_id, .. } | HirOp::ColStore { soa_table_id, .. } = &mut node.op {
            if let Some(Some(m)) = struct_to_soa.get(*soa_table_id as usize) { *soa_table_id = *m; }
        }
    }
}

fn rewrite_pipeline_region_soa(
    region: &mut SubExprRegion,
    row_bind: LocalId,
    table_local: LocalId,
    soa_table_id: u32,
    row_struct_id: u32,
    stats: &mut SoaStats,
) {
    let needs_row_idx = region.ops.iter().any(|n| match &n.op {
        HirOp::FieldGet { base, struct_id, .. } => {
            *struct_id == row_struct_id && matches!(region.ops.get(base.index()).map(|b| &b.op), Some(HirOp::LocalLoad(l)) if *l == row_bind)
        }
        HirOp::FieldSet { base_local, .. } => *base_local == row_bind,
        _ => false,
    });
    if !needs_row_idx { return; }

    let row_idx_op = prepend_row_index(region);
    let is_row_load: Vec<bool> = region.ops.iter().map(|n| matches!(n.op, HirOp::LocalLoad(l) if l == row_bind)).collect();

    for idx in 0..region.ops.len() {
        let repl = match &region.ops[idx].op {
            HirOp::FieldGet { base, struct_id, field_idx }
                if *struct_id == row_struct_id && is_row_load.get(base.index()).copied().unwrap_or(false) =>
            {
                stats.col_loads_rewritten += 1;
                Some((OpEffects::from_bits(OpEffects::READS_MEM | OpEffects::COMMUTATIVE_PURE),
                    HirOp::ColLoad { table_local, soa_table_id, col_idx: *field_idx, row_idx: row_idx_op }))
            }
            HirOp::FieldSet { base_local, field_idx, val } if *base_local == row_bind => {
                stats.col_stores_rewritten += 1;
                Some((OpEffects::from_bits(OpEffects::WRITES_MEM | OpEffects::NO_ALIAS_WRITE | OpEffects::COMMUTATIVE_PURE),
                    HirOp::ColStore { table_local, soa_table_id, col_idx: *field_idx, row_idx: row_idx_op, val: *val }))
            }
            _ => None,
        };
        if let Some((eff, op)) = repl {
            region.ops[idx].effects = eff;
            region.ops[idx].op = op;
        }
    }
}

fn prepend_row_index(region: &mut SubExprRegion) -> OpId {
    if matches!(region.ops.first().map(|n| &n.op), Some(HirOp::RowIndex)) { return OpId(0); }
    let mut new_ops = Vec::with_capacity(region.ops.len() + 1);
    new_ops.push(HirOpNode { id: OpId(0), ty: HirType::U64, effects: OpEffects::PURE, op: HirOp::RowIndex });
    for mut node in region.ops.drain(..) {
        node.id = OpId(node.id.0 + 1);
        node.op.rewrite_operands(|id| if id.is_valid() { OpId(id.0 + 1) } else { id });
        new_ops.push(node);
    }
    region.ops = new_ops;
    if let Some(y) = &mut region.yield_val { if y.is_valid() { *y = OpId(y.0 + 1); } }
    OpId(0)
}

fn rewrite_indexed_table_accesses(
    ops: &mut [HirOpNode],
    local_soa: &[Option<u32>],
    struct_to_soa: &[Option<u32>],
    stats: &mut SoaStats,
) {
    let mut rewrites = Vec::new();
    for (idx, node) in ops.iter().enumerate() {
        if let HirOp::FieldGet { base, struct_id, field_idx } = node.op {
            if let Some(HirOp::IndexLoad { base: tbl_op, index }) = ops.get(base.index()).map(|n| &n.op) {
                if let Some(HirOp::LocalLoad(table_local)) = ops.get(tbl_op.index()).map(|n| &n.op) {
                    let soa_id = local_soa.get(table_local.index()).and_then(|x| *x)
                        .or_else(|| struct_to_soa.get(struct_id as usize).and_then(|x| *x));
                    if let Some(soa_table_id) = soa_id {
                        rewrites.push((idx, *table_local, soa_table_id, field_idx, *index));
                    }
                }
            }
        }
    }
    for (idx, table_local, soa_table_id, col_idx, row_idx) in rewrites {
        ops[idx].effects = OpEffects::from_bits(OpEffects::READS_MEM);
        ops[idx].op = HirOp::ColLoad { table_local, soa_table_id, col_idx, row_idx };
        stats.col_loads_rewritten += 1;
    }
}
