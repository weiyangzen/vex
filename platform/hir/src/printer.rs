//! Deterministic textual `VuroHIR` printer (`dump_hir`).

use std::fmt::Write;

use crate::ir::{
    CountedLoop, FusedLoop, HirFunction, HirOp, HirOpNode, HirProgram, HirType, LocalId,
    ParallelPlan, ParallelRejectReason, RcStrategy, SoaTableLayout, StructLayout, SubExprRegion,
    Terminator, PRIM_TAG_MASK,
};

/// Prints an entire `HirProgram` into a byte-deterministic textual IR string.
pub fn dump_hir(hir: &HirProgram) -> String {
    let mut out = String::with_capacity(4096);
    writeln!(out, "// VuroHIR v1.0 Program").unwrap();
    writeln!(
        out,
        "// stats: fns={} soa_tables={} fused={} temp_elided={} folded={} reuse_tokens={} rc_elided={} simd={} mc={} gpu={}",
        hir.functions.len(), hir.soa_tables.len(), hir.stats.fusion.pipelines_fused,
        hir.stats.fusion.temp_allocs_eliminated, hir.stats.fusion.scalar_ops_folded,
        hir.stats.perceus.reuse_tokens_inserted, hir.stats.perceus.rc_ops_elided,
        hir.stats.parallel.simd_loops, hir.stats.parallel.multicore_loops, hir.stats.parallel.gpu_offload_loops,
    ).unwrap();

    for st in &hir.struct_layouts {
        write!(out, "struct #{} @{} (size={}, align={}, flat={}, stack_val={}) {{ ", st.id, st.name, st.size, st.align, st.is_flat, st.is_stack_value).unwrap();
        for (i, f) in st.fields.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            write!(out, "{}: {} @{}", f.name, fmt_type(&f.ty, &hir.struct_layouts, &hir.soa_tables), f.offset).unwrap();
        }
        writeln!(out, " }}").unwrap();
    }
    for soa in &hir.soa_tables {
        write!(out, "soa_table #{} @{} (align={}, aos_stride={}) {{ ", soa.id, soa.struct_name, soa.col_align, soa.row_stride_aos).unwrap();
        for (i, c) in soa.columns.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            write!(out, "col#{} {}: {} align({})", c.col_index, c.field_name, fmt_type(&c.elem_ty, &hir.struct_layouts, &hir.soa_tables), c.align).unwrap();
        }
        writeln!(out, " }}").unwrap();
    }
    for func in &hir.functions {
        writeln!(out).unwrap();
        dump_function(func, &hir.struct_layouts, &hir.soa_tables, &mut out);
    }
    out
}

fn dump_function(func: &HirFunction, structs: &[StructLayout], soas: &[SoaTableLayout], out: &mut String) {
    write!(out, "fn #{} @{}(", func.id.0, func.qualified_name).unwrap();
    for (i, &pid) in func.params.iter().enumerate() {
        if i > 0 { out.push_str(", "); }
        let loc = &func.locals[pid.index()];
        write!(out, "${}: ", loc.name).unwrap();
        if loc.param_attrs.is_inout { out.push_str(if loc.param_attrs.no_alias { "inout [noalias writable] " } else { "inout " }); }
        else if loc.param_attrs.borrowed { out.push_str("[borrowed] "); }
        write!(out, "{}", fmt_type(&loc.ty, structs, soas)).unwrap();
    }
    writeln!(out, ") -> {} effect({}) {{", fmt_type(&func.ret_type, structs, soas), func.effect.as_str()).unwrap();
    for loc in func.locals.iter().filter(|l| !l.is_param) {
        writeln!(out, "  local l{} ${}: {} [{}]", loc.id.0, loc.name, fmt_type(&loc.ty, structs, soas), fmt_rc(loc.rc_strategy)).unwrap();
    }
    for bb in &func.blocks {
        write!(out, "  bb{} ({})", bb.id.0, bb.label).unwrap();
        if !bb.preds.is_empty() {
            out.push_str(" preds=[");
            for (i, p) in bb.preds.iter().enumerate() { if i > 0 { out.push_str(", "); } write!(out, "bb{}", p.0).unwrap(); }
            out.push(']');
        }
        writeln!(out, ":").unwrap();
        for &oid in &bb.ops {
            let n = &func.ops[oid.index()];
            if !matches!(n.op, HirOp::Nop) { dump_op(n, func, structs, soas, "    ", out); }
        }
        match bb.terminator {
            Terminator::Return(Some(v)) => writeln!(out, "    return %{}", v.0).unwrap(),
            Terminator::Return(None) => writeln!(out, "    return").unwrap(),
            Terminator::Jump(t) => writeln!(out, "    jump bb{}", t.0).unwrap(),
            Terminator::CondBranch { cond, then_bb, else_bb } => writeln!(out, "    br %{}, bb{}, bb{}", cond.0, then_bb.0, else_bb.0).unwrap(),
            Terminator::Unreachable => writeln!(out, "    unreachable").unwrap(),
        }
    }
    writeln!(out, "}}").unwrap();
}

fn dump_op(node: &HirOpNode, func: &HirFunction, structs: &[StructLayout], soas: &[SoaTableLayout], indent: &str, out: &mut String) {
    write!(out, "{}%{} : {} = ", indent, node.id.0, fmt_type(&node.ty, structs, soas)).unwrap();
    match &node.op {
        HirOp::ConstInt { bits, ty } => if ty.is_signed_int() { writeln!(out, "const.int {}", *bits as i64).unwrap() } else { writeln!(out, "const.uint {}", bits).unwrap() },
        HirOp::ConstFloat { bits, .. } => writeln!(out, "const.float {:.6}", f64::from_bits(*bits)).unwrap(),
        HirOp::ConstBool(b) => writeln!(out, "const.bool {}", b).unwrap(),
        HirOp::ConstStr(s) => writeln!(out, "const.str {:?}", s).unwrap(),
        HirOp::ConstNone(_) => writeln!(out, "const.none").unwrap(),
        HirOp::ParamRef(l) => writeln!(out, "param l{} (${})", l.0, lname(func, *l)).unwrap(),
        HirOp::OuterRef(o) => writeln!(out, "outer_ref %{}", o.0).unwrap(),
        HirOp::RowIndex => writeln!(out, "row_index").unwrap(),
        HirOp::LoopVar(l) => writeln!(out, "loop_var l{} (${})", l.0, lname(func, *l)).unwrap(),
        HirOp::LocalLoad(l) => writeln!(out, "load l{} (${})", l.0, lname(func, *l)).unwrap(),
        HirOp::LocalStore { local, val } => writeln!(out, "store l{} (${}), %{}", local.0, lname(func, *local), val.0).unwrap(),
        HirOp::Binary { op, lhs, rhs } => writeln!(out, "{} %{}, %{}", op.symbol(), lhs.0, rhs.0).unwrap(),
        HirOp::Unary { op, operand } => writeln!(out, "{} %{}", op.symbol(), operand.0).unwrap(),
        HirOp::Select { cond, then_val, else_val } => writeln!(out, "select %{}, %{}, %{}", cond.0, then_val.0, else_val.0).unwrap(),
        HirOp::StructInit { struct_id, fields, reuse_token, rc_elided } => {
            write!(out, "struct_init #{} {{ ", struct_id).unwrap();
            for (i, (fi, fv)) in fields.iter().enumerate() { if i > 0 { out.push_str(", "); } write!(out, "#{}: %{}", fi, fv.0).unwrap(); }
            write!(out, " }}").unwrap();
            if let Some(t) = reuse_token { write!(out, " reuse(%{})", t.0).unwrap(); }
            if *rc_elided { write!(out, " [ZeroRcElided]").unwrap(); }
            writeln!(out).unwrap();
        }
        HirOp::FieldGet { base, struct_id, field_idx } => writeln!(out, "field_get %{} (#{}.{})", base.0, struct_id, field_idx).unwrap(),
        HirOp::FieldSet { base_local, field_idx, val } => writeln!(out, "field_set l{}.{}, %{}", base_local.0, field_idx, val.0).unwrap(),
        HirOp::OptionSome(v) => writeln!(out, "option.some %{}", v.0).unwrap(),
        HirOp::OptionIsSome(v) => writeln!(out, "option.is_some %{}", v.0).unwrap(),
        HirOp::OptionUnwrap(v) => writeln!(out, "option.unwrap %{}", v.0).unwrap(),
        HirOp::IndexLoad { base, index } => writeln!(out, "index_load %{}[%{}]", base.0, index.0).unwrap(),
        HirOp::IndexStore { base_local, index, val } => writeln!(out, "index_store l{}[%{}], %{}", base_local.0, index.0, val.0).unwrap(),
        HirOp::SliceLen(v) => writeln!(out, "slice.len %{}", v.0).unwrap(),
        HirOp::PoolAlloc { pool_local, struct_id, val, reuse_token } => {
            write!(out, "pool.alloc l{} (#{}, %{})", pool_local.0, struct_id, val.0).unwrap();
            if let Some(t) = reuse_token { write!(out, " reuse(%{})", t.0).unwrap(); }
            writeln!(out).unwrap();
        }
        HirOp::PoolGet { pool, handle } => writeln!(out, "pool.get %{}, %{}", pool.0, handle.0).unwrap(),
        HirOp::PoolFree { pool_local, handle } => writeln!(out, "pool.free l{}, %{}", pool_local.0, handle.0).unwrap(),
        HirOp::PoolLen(v) => writeln!(out, "pool.len %{}", v.0).unwrap(),
        HirOp::ArenaEnter { arena_local } => writeln!(out, "arena.enter l{}", arena_local.0).unwrap(),
        HirOp::ArenaExit { arena_local } => writeln!(out, "arena.exit l{}", arena_local.0).unwrap(),
        HirOp::ArenaAlloc { arena_local, size, align, .. } => writeln!(out, "arena.alloc l{} (size={}, align={}) [ArenaZeroRc]", arena_local.0, size, align).unwrap(),
        HirOp::TableLen(v) => writeln!(out, "table.len %{}", v.0).unwrap(),
        HirOp::TablePush { table_local, row_val } => writeln!(out, "table.push l{}, %{}", table_local.0, row_val.0).unwrap(),
        HirOp::TableGet { table, row_idx } => writeln!(out, "table.get %{}, %{}", table.0, row_idx.0).unwrap(),
        HirOp::PipelineChain(ch) => writeln!(out, "pipeline_chain l{} (soa#{}, stages={})", ch.table_local.0, ch.soa_table_id, ch.stages.len()).unwrap(),
        HirOp::ColLoad { table_local, soa_table_id, col_idx, row_idx } => writeln!(out, "col_load l{} (soa#{}, col#{})[%{}]", table_local.0, soa_table_id, col_idx, row_idx.0).unwrap(),
        HirOp::ColStore { table_local, soa_table_id, col_idx, row_idx, val } => writeln!(out, "col_store l{} (soa#{}, col#{})[%{}], %{}", table_local.0, soa_table_id, col_idx, row_idx.0, val.0).unwrap(),
        HirOp::FusedColumnLoop(fl) => dump_fused_loop(fl, func, structs, soas, indent, out),
        HirOp::CountedLoop(cl) => dump_counted_loop(cl, func, structs, soas, indent, out),
        HirOp::Call { callee, callee_name, args, effect } => {
            write!(out, "call #{} @{}(", callee.0, callee_name).unwrap();
            for (i, a) in args.iter().enumerate() { if i > 0 { out.push_str(", "); } if a.inout_local.is_some() { out.push_str("inout "); } write!(out, "%{}", a.val.0).unwrap(); }
            writeln!(out, ") effect({})", effect.as_str()).unwrap();
        }
        HirOp::ContractAssert { is_pre, cond, label } => writeln!(out, "contract.assert.{} %{}, {:?}", if *is_pre { "pre" } else { "post" }, cond.0, label).unwrap(),
        HirOp::PerceusDup { value } => writeln!(out, "perceus.dup %{}", value.0).unwrap(),
        HirOp::PerceusDrop { value, .. } => writeln!(out, "perceus.drop %{}", value.0).unwrap(),
        HirOp::PerceusDropReuse { value, reuse_token, byte_size } => writeln!(out, "perceus.drop_reuse %{} -> l{} (bytes={})", value.0, reuse_token.0, byte_size).unwrap(),
        HirOp::PerceusAllocAt { reuse_token, struct_id, fields, skipped_fields } => {
            write!(out, "perceus.alloc_at %{}, #{} {{ ", reuse_token.0, struct_id).unwrap();
            for (i, (fi, fv)) in fields.iter().enumerate() { if i > 0 { out.push_str(", "); } write!(out, "#{}: %{}", fi, fv.0).unwrap(); }
            writeln!(out, " }} skipped_fields={:?}", skipped_fields).unwrap();
        }
        HirOp::Phi { incoming } => {
            write!(out, "phi [").unwrap();
            for (i, (bb, v)) in incoming.iter().enumerate() { if i > 0 { out.push_str(", "); } write!(out, "bb{}: %{}", bb.0, v.0).unwrap(); }
            writeln!(out, "]").unwrap();
        }
        HirOp::Nop => writeln!(out, "nop").unwrap(),
    }
}

fn dump_fused_loop(fl: &FusedLoop, func: &HirFunction, structs: &[StructLayout], soas: &[SoaTableLayout], indent: &str, out: &mut String) {
    writeln!(out, "fused_col_loop l{} (soa#{}, len=%{}, stages={}, temp_elided={}, effect={})",
        fl.table_local.0, fl.soa_table_id, fl.bound_len.0, fl.stages_fused, fl.temp_allocs_eliminated, fl.effect.as_str()).unwrap();
    writeln!(out, "{}  cols read={:?} write={:?} plan=[{}]", indent, fl.read_cols, fl.write_cols, fmt_plan(&fl.parallel_plan)).unwrap();
    let sub = format!("{}    ", indent);
    if let Some(p) = &fl.predicate { writeln!(out, "{}  pred:", indent).unwrap(); dump_region(p, func, structs, soas, &sub, out); }
    if let Some(u) = &fl.update_body { writeln!(out, "{}  update:", indent).unwrap(); dump_region(u, func, structs, soas, &sub, out); }
    if let Some(r) = &fl.reduction { writeln!(out, "{}  reduce({}):", indent, r.kind.as_str()).unwrap(); dump_region(&r.expr, func, structs, soas, &sub, out); }
}

fn dump_counted_loop(cl: &CountedLoop, func: &HirFunction, structs: &[StructLayout], soas: &[SoaTableLayout], indent: &str, out: &mut String) {
    writeln!(out, "counted_loop l{} in %{}..%{} (effect={}, plan=[{}])", cl.iv_local.0, cl.start.0, cl.end.0, cl.effect.as_str(), fmt_plan(&cl.parallel_plan)).unwrap();
    dump_region(&cl.body, func, structs, soas, &format!("{}  ", indent), out);
}

fn dump_region(reg: &SubExprRegion, func: &HirFunction, structs: &[StructLayout], soas: &[SoaTableLayout], indent: &str, out: &mut String) {
    for n in &reg.ops { if !matches!(n.op, HirOp::Nop) { dump_op(n, func, structs, soas, indent, out); } }
    if let Some(y) = reg.yield_val { writeln!(out, "{}yield %{}", indent, y.0).unwrap(); }
}

fn fmt_plan(p: &ParallelPlan) -> String {
    let mut parts = Vec::new();
    if let Some(s) = &p.simd { parts.push(format!("SimdVectorize({})", s.width_lanes)); }
    if let Some(m) = &p.multicore { parts.push(format!("MultiCoreEligible(chunk={}, red={})", m.chunk_size, m.has_reduction)); }
    if let Some(g) = &p.gpu { parts.push(format!("GpuOffloadEligible(block={}, read={:?}, write={:?}, red={})", g.block_size, g.read_cols, g.write_cols, g.has_reduction)); }
    if let Some(rej) = &p.reject_reason {
        parts.push(match rej {
            ParallelRejectReason::ImpureEffect(e) => format!("Rejected(Impure:{})", e.as_str()),
            ParallelRejectReason::CrossRowDependency => "Rejected(CrossRowDep)".into(),
            ParallelRejectReason::CrossIterationDependency => "Rejected(CrossIterDep)".into(),
            ParallelRejectReason::NonUnitStride => "Rejected(NonUnitStride)".into(),
            ParallelRejectReason::UnsupportedOp(s) => format!("Rejected(Unsupported:{})", s),
        });
    }
    if parts.is_empty() { "Sequential".into() } else { parts.join(", ") }
}

fn fmt_rc(s: RcStrategy) -> &'static str {
    match s { RcStrategy::ZeroRcElided => "ZeroRcElided", RcStrategy::ArenaZeroRc => "ArenaZeroRc", RcStrategy::GenerationalPool => "GenerationalPool", RcStrategy::PerceusManaged => "PerceusManaged" }
}
fn lname(func: &HirFunction, id: LocalId) -> &str { func.locals.get(id.index()).map(|l| l.name.as_str()).unwrap_or("_") }

fn fmt_type(ty: &HirType, structs: &[StructLayout], soas: &[SoaTableLayout]) -> String {
    match ty {
        HirType::I32 => "i32".into(), HirType::I64 => "i64".into(), HirType::U32 => "u32".into(), HirType::U64 => "u64".into(),
        HirType::F32 => "f32".into(), HirType::F64 => "f64".into(), HirType::Bool => "bool".into(), HirType::Str => "str".into(),
        HirType::Void => "void".into(), HirType::Arena => "Arena".into(), HirType::ReuseToken => "ReuseToken".into(),
        HirType::Struct(id) => structs.get(*id as usize).map(|s| s.name.clone()).unwrap_or_else(|| format!("Struct#{}", id)),
        HirType::SoaTable(id) => soas.get(*id as usize).map(|s| format!("SoaTable<{}>", s.struct_name)).unwrap_or_else(|| format!("SoaTable#{}", id)),
        HirType::Pool(id) => format!("Pool<{}>", fmt_tag(*id, structs)),
        HirType::Handle(id) => format!("Handle<{}>", fmt_tag(*id, structs)),
        HirType::Slice(i) => format!("Slice<{}>", fmt_type(i, structs, soas)),
        HirType::Option(i) => format!("Option<{}>", fmt_type(i, structs, soas)),
    }
}

fn fmt_tag(tag: u32, structs: &[StructLayout]) -> String {
    if (tag & PRIM_TAG_MASK) != 0 {
        match tag & !PRIM_TAG_MASK { 0 => "i32", 1 => "i64", 2 => "u32", 3 => "u64", 4 => "f32", 5 => "f64", 6 => "bool", 7 => "str", _ => "void" }.into()
    } else {
        structs.get(tag as usize).map(|s| s.name.clone()).unwrap_or_else(|| format!("Struct#{}", tag))
    }
}
