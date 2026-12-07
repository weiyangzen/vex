//! Pass 3: Perceus FBIP Reuse & Allocation Elision (`C-KOKA`).
//!
//! Three-stage Perceus pipeline:
//! 1. Reverse-order exact CFG liveness (`Parc.hs`), preserving guard live variables.
//! 2. Forward size-matched `PerceusDropReuse` -> `PerceusAllocAt`/`PoolAlloc` pairing (`ParcReuse.hs`).
//! 3. Partial-field reuse specialization skipping unchanged field writes (`ParcReuseSpec.hs`),
//!    plus `ZeroRcElided` / `ArenaZeroRc` classification on hot paths.

use std::collections::{HashMap, HashSet};

use crate::ir::{
    HirFunction, HirOp, HirOpNode, HirType, LocalId, OpEffects, OpId, ParamAttrs, PerceusStats,
    RcStrategy, StructLayout, Terminator,
};

pub fn run_perceus_pass_on_fn(func: &mut HirFunction, structs: &[StructLayout]) -> PerceusStats {
    let mut stats = PerceusStats::default();
    classify_zero_rc_elision(func, structs, &mut stats);
    let (_live_in, live_out) = compute_local_liveness(func);
    insert_fbip_reuse_tokens(func, structs, &live_out, &mut stats);
    stats
}

fn classify_zero_rc_elision(func: &mut HirFunction, structs: &[StructLayout], stats: &mut PerceusStats) {
    for loc in &mut func.locals {
        if matches!(loc.ty, HirType::Arena) || loc.arena_scoped {
            loc.rc_strategy = RcStrategy::ArenaZeroRc;
            stats.arena_zero_rc_elided += 1;
            stats.rc_ops_elided += 1;
            continue;
        }
        if loc.is_param && loc.param_attrs.borrowed { stats.rc_ops_elided += 1; }
        match &loc.ty {
            HirType::Struct(sid) if structs.get(*sid as usize).map(|s| s.is_stack_value).unwrap_or(true) => {
                loc.rc_strategy = RcStrategy::ZeroRcElided;
                stats.rc_ops_elided += 1;
            }
            HirType::Pool(_) | HirType::Handle(_) => loc.rc_strategy = RcStrategy::GenerationalPool,
            ty if ty.is_scalar_copy() => loc.rc_strategy = RcStrategy::ZeroRcElided,
            _ => {}
        }
    }
    for node in &mut func.ops {
        match &mut node.op {
            HirOp::StructInit { struct_id, rc_elided, .. } if structs.get(*struct_id as usize).map(|s| s.is_stack_value).unwrap_or(true) => {
                *rc_elided = true;
                stats.rc_ops_elided += 1;
            }
            HirOp::ArenaEnter { .. } | HirOp::ArenaAlloc { .. } => {
                stats.arena_zero_rc_elided += 1;
                stats.rc_ops_elided += 1;
            }
            HirOp::FusedColumnLoop(_) => stats.rc_ops_elided += 1,
            _ => {}
        }
    }
}

fn compute_local_liveness(func: &HirFunction) -> (Vec<HashSet<LocalId>>, Vec<HashSet<LocalId>>) {
    let n = func.blocks.len();
    let (mut use_sets, mut def_sets) = (vec![HashSet::new(); n], vec![HashSet::new(); n]);
    let op_loc: Vec<Option<LocalId>> = func.ops.iter().map(|n| match n.op {
        HirOp::ParamRef(l) | HirOp::LocalLoad(l) => Some(l), _ => None,
    }).collect();

    #[inline]
    fn rec(uses: &mut HashSet<LocalId>, defs: &HashSet<LocalId>, l: LocalId) {
        if !defs.contains(&l) { uses.insert(l); }
    }

    for (bb_idx, bb) in func.blocks.iter().enumerate() {
        let (mut uses, mut defs) = (HashSet::new(), HashSet::new());
        for &oid in &bb.ops {
            let node = &func.ops[oid.index()];
            match &node.op {
                HirOp::LocalLoad(l) | HirOp::FieldSet { base_local: l, .. } | HirOp::IndexStore { base_local: l, .. }
                | HirOp::PoolAlloc { pool_local: l, .. } | HirOp::PoolFree { pool_local: l, .. }
                | HirOp::TablePush { table_local: l, .. } | HirOp::ColLoad { table_local: l, .. }
                | HirOp::ColStore { table_local: l, .. } => rec(&mut uses, &defs, *l),
                HirOp::LocalStore { local, val } => {
                    if let Some(ol) = op_loc.get(val.index()).and_then(|x| *x) { rec(&mut uses, &defs, ol); }
                    defs.insert(*local);
                }
                HirOp::FusedColumnLoop(fl) => rec(&mut uses, &defs, fl.table_local),
                HirOp::CountedLoop(cl) => for rn in &cl.body.ops {
                    match rn.op {
                        HirOp::LocalLoad(l) | HirOp::LocalStore { local: l, .. } | HirOp::FieldSet { base_local: l, .. }
                        | HirOp::IndexStore { base_local: l, .. } | HirOp::ColLoad { table_local: l, .. }
                        | HirOp::ColStore { table_local: l, .. } => rec(&mut uses, &defs, l),
                        _ => {}
                    }
                },
                HirOp::Call { args, .. } => for a in args { if let Some(l) = a.inout_local { rec(&mut uses, &defs, l); } },
                _ => {}
            }
            node.op.visit_operands(|o| { if let Some(ol) = op_loc.get(o.index()).and_then(|x| *x) { rec(&mut uses, &defs, ol); } });
        }
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = bb.terminator {
            if let Some(ol) = op_loc.get(v.index()).and_then(|x| *x) { rec(&mut uses, &defs, ol); }
        }
        use_sets[bb_idx] = uses;
        def_sets[bb_idx] = defs;
    }

    let (mut live_in, mut live_out) = (vec![HashSet::new(); n], vec![HashSet::new(); n]);
    let inouts: Vec<LocalId> = func.params.iter().copied().filter(|&p| func.locals[p.index()].param_attrs.is_inout).collect();
    for (i, bb) in func.blocks.iter().enumerate() {
        if matches!(bb.terminator, Terminator::Return(_)) { for &p in &inouts { live_out[i].insert(p); } }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let mut new_out = live_out[i].clone();
            for &s in &func.blocks[i].succs { if s.index() < n { new_out.extend(&live_in[s.index()]); } }
            let mut new_in = use_sets[i].clone();
            for &l in &new_out { if !def_sets[i].contains(&l) { new_in.insert(l); } }
            if new_out != live_out[i] || new_in != live_in[i] { live_out[i] = new_out; live_in[i] = new_in; changed = true; }
        }
    }
    (live_in, live_out)
}

#[derive(Debug, Clone)]
struct ReuseCandidate {
    dying_op: OpId, dying_local: Option<LocalId>, struct_id: Option<u32>,
    byte_size: u32, align: u32, from_pool: Option<LocalId>,
}

fn insert_fbip_reuse_tokens(
    func: &mut HirFunction,
    structs: &[StructLayout],
    live_out: &[HashSet<LocalId>],
    stats: &mut PerceusStats,
) {
    let mut op_block: Vec<Option<usize>> = vec![None; func.ops.len()];
    for (bi, bb) in func.blocks.iter().enumerate() { for &oid in &bb.ops { op_block[oid.index()] = Some(bi); } }
    let mut cross_block = vec![false; func.ops.len()];
    for (bi, bb) in func.blocks.iter().enumerate() {
        for &oid in &bb.ops {
            func.ops[oid.index()].op.visit_operands(|o| {
                if o.index() < op_block.len() && op_block[o.index()] != Some(bi) { cross_block[o.index()] = true; }
            });
        }
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = bb.terminator {
            if v.index() < op_block.len() && op_block[v.index()] != Some(bi) { cross_block[v.index()] = true; }
        }
    }

    let mut reuse_counter = 0u32;
    for bb_idx in 0..func.blocks.len() {
        let bops = func.blocks[bb_idx].ops.clone();
        if bops.is_empty() { continue; }

        let (mut last_op_use, mut last_loc_use) = (HashMap::new(), HashMap::new());
        let term_pos = bops.len();
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = func.blocks[bb_idx].terminator {
            last_op_use.insert(v, term_pos);
            if let Some(HirOp::LocalLoad(l) | HirOp::ParamRef(l)) = func.ops.get(v.index()).map(|n| &n.op) {
                last_loc_use.insert(*l, term_pos);
            }
        }
        for &l in &live_out[bb_idx] { last_loc_use.insert(l, term_pos + 1); }

        for (pos, &oid) in bops.iter().enumerate().rev() {
            let node = &func.ops[oid.index()];
            node.op.visit_operands(|o| { last_op_use.entry(o).or_insert(pos); });
            match &node.op {
                HirOp::LocalLoad(l) | HirOp::FieldSet { base_local: l, .. } | HirOp::IndexStore { base_local: l, .. }
                | HirOp::PoolAlloc { pool_local: l, .. } | HirOp::PoolFree { pool_local: l, .. }
                | HirOp::TablePush { table_local: l, .. } | HirOp::ColLoad { table_local: l, .. }
                | HirOp::ColStore { table_local: l, .. } => { last_loc_use.entry(*l).or_insert(pos); }
                HirOp::FusedColumnLoop(fl) => { last_loc_use.entry(fl.table_local).or_insert(pos); }
                HirOp::Call { args, .. } => for a in args { if let Some(l) = a.inout_local { last_loc_use.entry(l).or_insert(pos); } },
                _ => {}
            }
        }

        let mut stored_into: HashMap<OpId, Vec<LocalId>> = HashMap::new();
        let mut escaped: HashSet<OpId> = HashSet::new();
        for &oid in &bops {
            match &func.ops[oid.index()].op {
                HirOp::LocalStore { local, val } => stored_into.entry(*val).or_default().push(*local),
                HirOp::Call { args, .. } => for a in args { escaped.insert(a.val); },
                HirOp::PoolAlloc { val, .. } | HirOp::TablePush { row_val: val, .. } | HirOp::OptionSome(val)
                | HirOp::FieldSet { val, .. } | HirOp::IndexStore { val, .. } | HirOp::ColStore { val, .. } => { escaped.insert(*val); }
                HirOp::StructInit { fields, .. } | HirOp::PerceusAllocAt { fields, .. } => for &(_, v) in fields { escaped.insert(v); },
                _ => {}
            }
        }

        let mut available: Vec<ReuseCandidate> = Vec::new();
        let mut tracked: Vec<(OpId, Option<LocalId>, u32, u32, u32)> = Vec::new();
        let mut new_bops = Vec::with_capacity(bops.len() + 4);
        let mut used_once: HashSet<OpId> = HashSet::new();

        for (pos, &oid) in bops.iter().enumerate() {
            for &(val_op, opt_loc, sid, bsz, al) in &tracked {
                if used_once.contains(&val_op) || escaped.contains(&val_op) || cross_block.get(val_op.index()).copied().unwrap_or(false) { continue; }
                let op_dead = last_op_use.get(&val_op).copied().unwrap_or(0) < pos;
                let loc_dead = opt_loc.map(|l| !func.locals[l.index()].param_attrs.is_inout && last_loc_use.get(&l).copied().unwrap_or(0) < pos).unwrap_or(true);
                let stores_dead = stored_into.get(&val_op).map(|ls| ls.iter().all(|&l| !func.locals[l.index()].param_attrs.is_inout && last_loc_use.get(&l).copied().unwrap_or(0) < pos)).unwrap_or(true);
                if op_dead && loc_dead && stores_dead {
                    used_once.insert(val_op);
                    available.push(ReuseCandidate { dying_op: val_op, dying_local: opt_loc, struct_id: Some(sid), byte_size: bsz, align: al, from_pool: None });
                }
            }

            let op_snap = func.ops[oid.index()].op.clone();
            let ty_snap = func.ops[oid.index()].ty.clone();
            match op_snap {
                HirOp::PoolFree { pool_local, handle } => {
                    new_bops.push(oid);
                    if let HirType::Pool(sid) = func.locals[pool_local.index()].ty {
                        if let Some(st) = structs.get(sid as usize).filter(|s| s.size > 0) {
                            available.push(ReuseCandidate { dying_op: handle, dying_local: None, struct_id: Some(sid), byte_size: st.size, align: st.align, from_pool: Some(pool_local) });
                        }
                    }
                    continue;
                }
                HirOp::PoolAlloc { pool_local, struct_id, val, reuse_token: None } => {
                    if let Some(st) = structs.get(struct_id as usize) {
                        let mi = available.iter().position(|c| c.from_pool == Some(pool_local) && c.byte_size == st.size && c.align == st.align)
                            .or_else(|| available.iter().position(|c| c.from_pool.is_none() && c.byte_size == st.size && c.align == st.align && c.dying_op != val));
                        if let Some(i) = mi {
                            let cand = available.remove(i);
                            let tok = emit_drop_reuse(func, &mut new_bops, &mut reuse_counter, cand.dying_op, cand.byte_size);
                            func.ops[oid.index()].op = HirOp::PoolAlloc { pool_local, struct_id, val, reuse_token: Some(tok) };
                            stats.reuse_tokens_inserted += 1;
                            new_bops.push(oid);
                            continue;
                        }
                    }
                }
                HirOp::StructInit { struct_id, fields, reuse_token: None, .. } => {
                    if let Some(st) = structs.get(struct_id as usize).filter(|s| s.size > 0) {
                        if let Some(i) = available.iter().position(|c| c.from_pool.is_none() && c.byte_size == st.size && c.align == st.align) {
                            let cand = available.remove(i);
                            let tok = emit_drop_reuse(func, &mut new_bops, &mut reuse_counter, cand.dying_op, cand.byte_size);
                            let (mut kept, mut skipped) = (Vec::with_capacity(fields.len()), Vec::new());
                            for (fi, fv) in fields {
                                if cand.struct_id == Some(struct_id) && is_unchanged_field(&func.ops, fv, cand.dying_op, cand.dying_local, struct_id, fi) {
                                    skipped.push(fi);
                                    stats.unchanged_fields_skipped += 1;
                                } else { kept.push((fi, fv)); }
                            }
                            func.ops[oid.index()].op = HirOp::PerceusAllocAt { reuse_token: tok, struct_id, fields: kept, skipped_fields: skipped };
                            func.ops[oid.index()].effects = OpEffects::from_bits(OpEffects::WRITES_MEM);
                            stats.reuse_tokens_inserted += 1;
                            new_bops.push(oid);
                            continue;
                        }
                    }
                }
                _ => {}
            }

            if let HirType::Struct(sid) = ty_snap {
                if let Some(st) = structs.get(sid as usize).filter(|s| s.size > 0) {
                    match &func.ops[oid.index()].op {
                        HirOp::OptionUnwrap(_) | HirOp::StructInit { .. } => tracked.push((oid, None, sid, st.size, st.align)),
                        HirOp::ParamRef(l) | HirOp::LocalLoad(l) if !func.locals[l.index()].param_attrs.is_inout => {
                            tracked.push((oid, Some(*l), sid, st.size, st.align));
                        }
                        _ => {}
                    }
                }
            }
            new_bops.push(oid);
        }
        func.blocks[bb_idx].ops = new_bops;
    }
}

fn emit_drop_reuse(func: &mut HirFunction, new_bops: &mut Vec<OpId>, ctr: &mut u32, dying_op: OpId, byte_size: u32) -> OpId {
    let tok_local = func.alloc_local(format!("__reuse_{}", *ctr), HirType::ReuseToken, false, false, ParamAttrs::default());
    *ctr += 1;
    let id = OpId(func.ops.len() as u32);
    func.ops.push(HirOpNode {
        id, ty: HirType::ReuseToken, effects: OpEffects::from_bits(OpEffects::FREES | OpEffects::WRITES_MEM),
        op: HirOp::PerceusDropReuse { value: dying_op, reuse_token: tok_local, byte_size },
    });
    new_bops.push(id);
    id
}

fn is_unchanged_field(ops: &[HirOpNode], val: OpId, dying: OpId, dloc: Option<LocalId>, sid: u32, fidx: u32) -> bool {
    let Some(HirOp::FieldGet { base, struct_id, field_idx }) = ops.get(val.index()).map(|n| &n.op) else { return false };
    if *struct_id != sid || *field_idx != fidx { return false; }
    if *base == dying { return true; }
    dloc.map(|dl| matches!(ops.get(base.index()).map(|n| &n.op), Some(HirOp::LocalLoad(l) | HirOp::ParamRef(l)) if *l == dl)).unwrap_or(false)
}
