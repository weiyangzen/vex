//! Decoupled Typed Textual MLIR 20.1.2 Emitter (`C-MLIR`).
//!
//! Lowers `vuro_hir::HirProgram` into verified textual MLIR 20.1.2 (`func`, `arith`, `scf`,
//! `memref`, `cf`, `llvm`), including `llvm.noalias` columnar kernels, branchless AVX-512
//! predicated updates, register-interchanged temporal SoA loops, and parallel module sharding.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write;

use vuro_frontend::Effect;
use vuro_hir::{
    BlockId, CountedLoop, FusedLoop, HirBinOp, HirFnId, HirFunction, HirOp, HirOpNode, HirProgram,
    HirType, LocalId, OpId, ReductionKind, StructLayout, SubExprRegion, Terminator,
};

use crate::types::{
    emit_unary_inst, fmt_binary_inst, fmt_mlir_float, is_memref_scalar, is_opaque_handle_type,
    mangle_fn_name, mlir_col_memref_elem_type, mlir_struct_type, mlir_type, param_is_by_ptr,
};

/// Options controlling textual MLIR emission.
#[derive(Debug, Clone)]
pub struct EmitOptions {
    pub emit_c_main: bool,
    pub synthesize_dummy_main: bool,
    pub emit_contract_asserts: bool,
    pub module_tag: Option<String>,
}

impl Default for EmitOptions {
    fn default() -> Self {
        Self { emit_c_main: false, synthesize_dummy_main: false, emit_contract_asserts: true, module_tag: None }
    }
}

pub fn emit_mlir(hir: &HirProgram) -> String {
    emit_mlir_with_options(hir, &EmitOptions::default())
}

pub fn emit_mlir_with_options(hir: &HirProgram, opts: &EmitOptions) -> String {
    let all: Vec<usize> = (0..hir.functions.len()).collect();
    emit_mlir_shard(hir, &all, opts)
}

/// Emits a subset of functions as a self-contained MLIR shard with external callee declarations.
pub fn emit_mlir_shard(hir: &HirProgram, fn_indices: &[usize], opts: &EmitOptions) -> String {
    let defined: HashSet<usize> = fn_indices.iter().copied().collect();
    let mut ctx = ModuleEmitCtx::new(hir, &defined, opts);
    for &idx in fn_indices {
        if let Some(f) = hir.functions.get(idx) { ctx.emit_function(f); }
    }
    ctx.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RuntimeDecl {
    SoaTableLen, SoaTableColPtr, SoaTableResize,
    PoolAlloc, PoolGet, PoolFree, PoolLen, ArenaAlloc,
    PerceusDup, PerceusDrop, PerceusDropReuse,
}

impl RuntimeDecl {
    fn mlir_decl(self) -> &'static str {
        match self {
            Self::SoaTableLen => "  func.func private @vuro_soa_table_len(!llvm.ptr) -> i64\n",
            Self::SoaTableColPtr => "  func.func private @vuro_soa_table_col_ptr(!llvm.ptr, i64) -> !llvm.ptr\n",
            Self::SoaTableResize => "  func.func private @vuro_soa_table_resize(!llvm.ptr, i64) -> i1\n",
            Self::PoolAlloc => "  func.func private @vuro_pool_alloc(!llvm.ptr, !llvm.ptr) -> i64\n",
            Self::PoolGet => "  func.func private @vuro_pool_get(!llvm.ptr, i64) -> !llvm.ptr\n",
            Self::PoolFree => "  func.func private @vuro_pool_free(!llvm.ptr, i64) -> i1\n",
            Self::PoolLen => "  func.func private @vuro_pool_len(!llvm.ptr) -> i64\n",
            Self::ArenaAlloc => "  func.func private @vuro_arena_alloc(!llvm.ptr, i64, i64) -> !llvm.ptr\n",
            Self::PerceusDup => "  func.func private @vuro_perceus_dup(!llvm.ptr)\n",
            Self::PerceusDrop => "  func.func private @vuro_perceus_drop(!llvm.ptr) -> i1\n",
            Self::PerceusDropReuse => "  func.func private @vuro_perceus_drop_reuse(!llvm.ptr) -> !llvm.ptr\n",
        }
    }
}

struct ModuleEmitCtx<'a> {
    hir: &'a HirProgram,
    defined_fns: &'a HashSet<usize>,
    opts: &'a EmitOptions,
    runtime_decls: BTreeSet<RuntimeDecl>,
    extern_fns: BTreeSet<usize>,
    str_globals: Vec<(String, String)>,
    str_dedup: HashMap<String, String>,
    outlined_kernels: String,
    functions_body: String,
    main_candidate: Option<(String, HirType)>,
}

impl<'a> ModuleEmitCtx<'a> {
    fn new(hir: &'a HirProgram, defined_fns: &'a HashSet<usize>, opts: &'a EmitOptions) -> Self {
        Self {
            hir, defined_fns, opts, runtime_decls: BTreeSet::new(), extern_fns: BTreeSet::new(),
            str_globals: Vec::new(), str_dedup: HashMap::new(),
            outlined_kernels: String::with_capacity(2048), functions_body: String::with_capacity(8192),
            main_candidate: None,
        }
    }
    fn require_rt(&mut self, d: RuntimeDecl) { self.runtime_decls.insert(d); }
    fn require_callee(&mut self, c: HirFnId) {
        if c.index() < self.hir.functions.len() && !self.defined_fns.contains(&c.index()) {
            self.extern_fns.insert(c.index());
        }
    }
    fn intern_str(&mut self, s: &str) -> String {
        if let Some(sym) = self.str_dedup.get(s) { return sym.clone(); }
        let sym = format!("__vuro_str_{}", self.str_globals.len());
        self.str_globals.push((sym.clone(), s.to_string()));
        self.str_dedup.insert(s.to_string(), sym.clone());
        sym
    }
    fn emit_function(&mut self, func: &'a HirFunction) {
        let sym = mangle_fn_name(func);
        if func.name == "main" && func.params.is_empty() && self.main_candidate.is_none() {
            self.main_candidate = Some((sym.clone(), func.ret_type.clone()));
        }
        FnEmitter::new(self, func, &sym).emit();
    }
    fn finish(mut self) -> String {
        let mut out = String::with_capacity(self.functions_body.len() + self.outlined_kernels.len() + 1024);
        writeln!(out, "// VURO Typed Textual MLIR 20.1.2 (dialects: func, arith, scf, memref, cf, llvm)").unwrap();
        if let Some(tag) = &self.opts.module_tag { writeln!(out, "// shard: {tag}").unwrap(); }
        writeln!(out, "module {{").unwrap();
        for (sym, text) in &self.str_globals {
            writeln!(out, "  llvm.mlir.global internal constant @{sym}(\"{}\") {{addr_space = 0 : i32}}", escape_mlir_bytes(text.as_bytes())).unwrap();
        }
        for d in &self.runtime_decls { out.push_str(d.mlir_decl()); }
        for &idx in &self.extern_fns {
            writeln!(out, "  func.func private {}", format_fn_sig(&self.hir.functions[idx], &self.hir.struct_layouts, false)).unwrap();
        }
        if !self.str_globals.is_empty() || !self.runtime_decls.is_empty() || !self.extern_fns.is_empty() {
            writeln!(out).unwrap();
        }
        out.push_str(&self.outlined_kernels);
        out.push_str(&self.functions_body);
        if self.opts.emit_c_main {
            if let Some((vm, rty)) = self.main_candidate.take() {
                writeln!(out, "  func.func @main() -> i32 {{").unwrap();
                match rty {
                    HirType::Void => writeln!(out, "    func.call @{vm}() : () -> ()\n    %c0 = arith.constant 0 : i32\n    return %c0 : i32").unwrap(),
                    HirType::I32 | HirType::U32 => writeln!(out, "    %rc = func.call @{vm}() : () -> i32\n    return %rc : i32").unwrap(),
                    HirType::I64 | HirType::U64 => writeln!(out, "    %r64 = func.call @{vm}() : () -> i64\n    %rc = arith.trunci %r64 : i64 to i32\n    return %rc : i32").unwrap(),
                    HirType::Bool => writeln!(out, "    %rb = func.call @{vm}() : () -> i1\n    %rc = arith.extui %rb : i1 to i32\n    return %rc : i32").unwrap(),
                    other => writeln!(out, "    %_r = func.call @{vm}() : () -> {}\n    %c0 = arith.constant 0 : i32\n    return %c0 : i32", mlir_type(&other, &self.hir.struct_layouts)).unwrap(),
                }
                writeln!(out, "  }}").unwrap();
            } else if self.opts.synthesize_dummy_main {
                writeln!(out, "  func.func @main() -> i32 {{\n    %c0 = arith.constant 0 : i32\n    return %c0 : i32\n  }}").unwrap();
            }
        } else if self.opts.synthesize_dummy_main {
            writeln!(out, "  func.func @main() -> i32 {{\n    %c0 = arith.constant 0 : i32\n    return %c0 : i32\n  }}").unwrap();
        }
        writeln!(out, "}}").unwrap();
        out
    }
}

fn format_fn_sig(func: &HirFunction, structs: &[StructLayout], named: bool) -> String {
    let mut s = format!("@{}(", mangle_fn_name(func));
    for (i, &pid) in func.params.iter().enumerate() {
        if i > 0 { s.push_str(", "); }
        let loc = &func.locals[pid.index()];
        let by_ptr = param_is_by_ptr(&loc.ty, loc.param_attrs.is_inout);
        let ty = if by_ptr { "!llvm.ptr".into() } else { mlir_type(&loc.ty, structs) };
        let noalias = (by_ptr || is_opaque_handle_type(&loc.ty)) && loc.param_attrs.no_alias;
        if named { write!(s, "%arg{i}: {ty}").unwrap(); } else { s.push_str(&ty); }
        if noalias { s.push_str(" {llvm.noalias}"); }
    }
    s.push(')');
    if func.ret_type != HirType::Void { write!(s, " -> {}", mlir_type(&func.ret_type, structs)).unwrap(); }
    s
}

#[derive(Debug, Clone)]
enum LocalStorage {
    ByPtrParam { ptr: String, ty: String },
    MemrefSlot { slot: String, ty: String },
    LlvmAlloca { ptr: String, ty: String },
    Elided,
}

struct TemporalWhileMatch<'a> {
    hdr: BlockId,
    body: BlockId,
    exit: BlockId,
    iv_local: LocalId,
    bound_const: Option<i64>,
    bound_outer_op: Option<OpId>,
    const_steps: Option<usize>,
    fl_oid: OpId,
    fl: &'a FusedLoop,
}

struct FnEmitter<'m, 'a> {
    mctx: &'m mut ModuleEmitCtx<'a>,
    func: &'a HirFunction,
    sym: String,
    buf: String,
    next_ssa: u32,
    param_arg: HashMap<LocalId, String>,
    storage: Vec<LocalStorage>,
    op_ssa: Vec<Option<String>>,
    reuse_struct_base: HashMap<OpId, String>,
    reachable: HashSet<BlockId>,
    consumed: HashSet<BlockId>,
    op_use_blocks: Vec<HashSet<BlockId>>,
    phi_blocks: HashMap<BlockId, Vec<(OpId, String, String)>>,
}

impl<'m, 'a> FnEmitter<'m, 'a> {
    fn new(mctx: &'m mut ModuleEmitCtx<'a>, func: &'a HirFunction, sym: &str) -> Self {
        let reachable = compute_reachable_blocks(func);
        let op_use_blocks = compute_op_use_blocks(func, &reachable);
        let mut phi_blocks: HashMap<BlockId, Vec<(OpId, String, String)>> = HashMap::new();
        for bb in &func.blocks {
            if !reachable.contains(&bb.id) { continue; }
            for &oid in &bb.ops {
                if matches!(func.ops[oid.index()].op, HirOp::Phi { .. }) {
                    let ty = mlir_type(&func.ops[oid.index()].ty, &mctx.hir.struct_layouts);
                    phi_blocks.entry(bb.id).or_default().push((oid, format!("%phi_{}_{}", bb.id.0, oid.0), ty));
                }
            }
        }
        Self {
            mctx, func, sym: sym.to_string(), buf: String::with_capacity(1024), next_ssa: 0,
            param_arg: HashMap::new(), storage: Vec::new(), op_ssa: vec![None; func.ops.len()],
            reuse_struct_base: HashMap::new(), reachable, consumed: HashSet::new(), op_use_blocks, phi_blocks,
        }
    }

    fn fresh(&mut self, p: &str) -> String { let id = self.next_ssa; self.next_ssa += 1; format!("%{p}{id}") }
    fn structs(&self) -> &'a [StructLayout] { &self.mctx.hir.struct_layouts }
    fn mlir_ty(&self, ty: &HirType) -> String { mlir_type(ty, self.structs()) }
    fn get_op_val(&self, id: OpId) -> String { self.op_ssa.get(id.index()).and_then(|o| o.clone()).unwrap_or_else(|| "%__undef".into()) }

    fn lookup_val(&self, id: OpId, rctx: Option<&RegionEnv<'_>>) -> String {
        if let Some(r) = rctx { r.vals.get(id.index()).and_then(|o| o.clone()).unwrap_or_else(|| "%__undef".into()) }
        else { self.get_op_val(id) }
    }

    fn emit(&mut self) {
        writeln!(self.buf, "  func.func {} {{", format_fn_sig(self.func, self.structs(), true)).unwrap();
        for (i, &pid) in self.func.params.iter().enumerate() { self.param_arg.insert(pid, format!("%arg{i}")); }
        for entries in self.phi_blocks.values() {
            for (oid, arg, _) in entries { self.op_ssa[oid.index()] = Some(arg.clone()); }
        }
        let addr_taken = collect_address_taken_locals(self.func);
        self.init_local_storage(&addr_taken);

        if !self.func.blocks.is_empty() {
            self.emit_block_chain(BlockId::ENTRY, "    ", false);
            for bi in 1..self.func.blocks.len() {
                let bid = BlockId(bi as u32);
                if !self.reachable.contains(&bid) || self.consumed.contains(&bid) { continue; }
                self.emit_cfg_header(bid);
                self.emit_block_chain(bid, "    ", false);
            }
        } else if self.func.ret_type == HirType::Void {
            writeln!(self.buf, "    return").unwrap();
        } else {
            let z = self.emit_zero_val(&self.func.ret_type, "    ");
            writeln!(self.buf, "    return {z} : {}", self.mlir_ty(&self.func.ret_type)).unwrap();
        }
        writeln!(self.buf, "  }}\n").unwrap();
        self.mctx.functions_body.push_str(&self.buf);
    }

    fn init_local_storage(&mut self, addr_taken: &HashSet<LocalId>) {
        let mut need_c1 = false;
        let mut plan = Vec::with_capacity(self.func.locals.len());
        for loc in &self.func.locals {
            if matches!(loc.ty, HirType::Void | HirType::ReuseToken) {
                plan.push(LocalStorage::Elided);
            } else if loc.is_param && param_is_by_ptr(&loc.ty, loc.param_attrs.is_inout) {
                plan.push(LocalStorage::ByPtrParam { ptr: self.param_arg[&loc.id].clone(), ty: self.mlir_ty(&loc.ty) });
            } else if is_memref_scalar(&loc.ty) && !addr_taken.contains(&loc.id) {
                plan.push(LocalStorage::MemrefSlot { slot: format!("%lslot_{}", loc.id.0), ty: self.mlir_ty(&loc.ty) });
            } else {
                need_c1 = true;
                plan.push(LocalStorage::LlvmAlloca { ptr: format!("%lptr_{}", loc.id.0), ty: self.mlir_ty(&loc.ty) });
            }
        }
        if need_c1 { writeln!(self.buf, "    %__c1_alloca = arith.constant 1 : i64").unwrap(); }
        for st in &plan {
            match st {
                LocalStorage::MemrefSlot { slot, ty } => writeln!(self.buf, "    {slot} = memref.alloca() : memref<{ty}>").unwrap(),
                LocalStorage::LlvmAlloca { ptr, ty } => writeln!(self.buf, "    {ptr} = llvm.alloca %__c1_alloca x {ty} : (i64) -> !llvm.ptr").unwrap(),
                _ => {}
            }
        }
        self.storage = plan;
    }

    fn emit_cfg_header(&mut self, bid: BlockId) {
        if let Some(phis) = self.phi_blocks.get(&bid) {
            let args: Vec<String> = phis.iter().map(|(_, a, t)| format!("{a}: {t}")).collect();
            writeln!(self.buf, "  ^bb{}({}):", bid.0, args.join(", ")).unwrap();
        } else {
            writeln!(self.buf, "  ^bb{}:", bid.0).unwrap();
        }
    }

    fn emit_block_chain(&mut self, mut cur: BlockId, ind: &str, stop_at_merge: bool) {
        loop {
            if self.consumed.contains(&cur) { break; }
            self.consumed.insert(cur);
            for &oid in &self.func.blocks[cur.index()].ops {
                if !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. }) {
                    self.emit_top_op(oid, ind);
                }
            }

            // 1. Register-interchanged temporal columnar loop (sound bit-exact loop interchange).
            if let Some(tw) = self.try_match_temporal_fused_while(cur) {
                self.consumed.insert(tw.hdr);
                self.consumed.insert(tw.body);
                self.emit_temporal_fused_while(&tw, ind);
                if !self.consumed.contains(&tw.exit) && self.func.blocks[tw.exit.index()].preds.len() == 1 && !self.phi_blocks.contains_key(&tw.exit) {
                    cur = tw.exit;
                    continue;
                }
                self.emit_jump(cur, tw.exit, ind);
                break;
            }

            // 2. General structured `scf.while` lifting with explicit `scf.condition` value forwarding.
            if let Some((hdr, body, exit, cond_op)) = self.try_match_scf_while(cur) {
                self.consumed.insert(hdr);
                self.consumed.insert(body);
                let forwarded: Vec<OpId> = self.func.blocks[hdr.index()].ops.iter().copied().filter(|&oid| {
                    !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. })
                        && self.func.ops[oid.index()].ty != HirType::Void
                        && self.op_use_blocks.get(oid.index()).map(|u| u.contains(&body)).unwrap_or(false)
                }).collect();
                let fwd_tys: Vec<String> = forwarded.iter().map(|&o| self.mlir_ty(&self.func.ops[o.index()].ty)).collect();
                if fwd_tys.is_empty() {
                    writeln!(self.buf, "{ind}scf.while : () -> () {{").unwrap();
                } else {
                    let w = self.fresh("wres");
                    let lhs = if fwd_tys.len() == 1 { w } else { format!("{w}:{}", fwd_tys.len()) };
                    writeln!(self.buf, "{ind}{lhs} = scf.while : () -> ({}) {{", fwd_tys.join(", ")).unwrap();
                }
                let sub = format!("{ind}  ");
                for &oid in &self.func.blocks[hdr.index()].ops {
                    if !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. }) { self.emit_top_op(oid, &sub); }
                }
                let cv = self.get_op_val(cond_op);
                if forwarded.is_empty() {
                    writeln!(self.buf, "{sub}scf.condition({cv})\n{ind}}} do {{").unwrap();
                } else {
                    let vals: Vec<String> = forwarded.iter().map(|&o| self.get_op_val(o)).collect();
                    writeln!(self.buf, "{sub}scf.condition({cv}) {} : {}\n{ind}}} do {{", vals.join(", "), fwd_tys.join(", ")).unwrap();
                    let mut decls = Vec::with_capacity(forwarded.len());
                    for (oid, ty) in forwarded.iter().zip(&fwd_tys) {
                        let wa = self.fresh("warg");
                        self.op_ssa[oid.index()] = Some(wa.clone());
                        decls.push(format!("{wa}: {ty}"));
                    }
                    writeln!(self.buf, "{ind}^bb0({}):", decls.join(", ")).unwrap();
                }
                for &oid in &self.func.blocks[body.index()].ops {
                    if !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. }) { self.emit_top_op(oid, &sub); }
                }
                writeln!(self.buf, "{sub}scf.yield\n{ind}}}").unwrap();
                if !self.consumed.contains(&exit) && self.func.blocks[exit.index()].preds.len() == 1 && !self.phi_blocks.contains_key(&exit) {
                    cur = exit;
                    continue;
                }
                self.emit_jump(cur, exit, ind);
                break;
            }

            // 3. Structured `scf.if` diamond lifting.
            if let Some((cond_op, then_bb, else_bb, merge_bb)) = self.try_match_scf_if(cur) {
                self.consumed.insert(then_bb);
                self.consumed.insert(else_bb);
                let cv = self.get_op_val(cond_op);
                let sub = format!("{ind}  ");
                let has_else = self.func.blocks[else_bb.index()].ops.iter().any(|&o| !matches!(self.func.ops[o.index()].op, HirOp::Nop));
                writeln!(self.buf, "{ind}scf.if {cv} {{").unwrap();
                for &oid in &self.func.blocks[then_bb.index()].ops {
                    if !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. }) { self.emit_top_op(oid, &sub); }
                }
                if has_else {
                    writeln!(self.buf, "{ind}}} else {{").unwrap();
                    for &oid in &self.func.blocks[else_bb.index()].ops {
                        if !matches!(self.func.ops[oid.index()].op, HirOp::Nop | HirOp::Phi { .. }) { self.emit_top_op(oid, &sub); }
                    }
                }
                writeln!(self.buf, "{ind}}}").unwrap();
                if !stop_at_merge && !self.consumed.contains(&merge_bb) && self.func.blocks[merge_bb.index()].preds.len() == 2 && !self.phi_blocks.contains_key(&merge_bb) {
                    cur = merge_bb;
                    continue;
                }
                self.emit_jump(cur, merge_bb, ind);
                break;
            }

            // 4. Fallback explicit CFG terminator.
            match self.func.blocks[cur.index()].terminator {
                Terminator::Return(Some(v)) => writeln!(self.buf, "{ind}return {} : {}", self.get_op_val(v), self.mlir_ty(&self.func.ret_type)).unwrap(),
                Terminator::Return(None) if self.func.ret_type == HirType::Void => writeln!(self.buf, "{ind}return").unwrap(),
                Terminator::Return(None) => {
                    let z = self.emit_zero_val(&self.func.ret_type, ind);
                    writeln!(self.buf, "{ind}return {z} : {}", self.mlir_ty(&self.func.ret_type)).unwrap();
                }
                Terminator::Jump(t) => self.emit_jump(cur, t, ind),
                Terminator::CondBranch { cond, then_bb, else_bb } => {
                    let cv = self.get_op_val(cond);
                    let (ta, ea) = (self.format_phi_args(cur, then_bb), self.format_phi_args(cur, else_bb));
                    writeln!(self.buf, "{ind}cf.cond_br {cv}, ^bb{}{ta}, ^bb{}{ea}", then_bb.0, else_bb.0).unwrap();
                }
                Terminator::Unreachable => writeln!(self.buf, "{ind}llvm.unreachable").unwrap(),
            }
            break;
        }
    }

    fn emit_jump(&mut self, from: BlockId, target: BlockId, ind: &str) {
        writeln!(self.buf, "{ind}cf.br ^bb{}{}", target.0, self.format_phi_args(from, target)).unwrap();
    }

    fn format_phi_args(&self, from: BlockId, target: BlockId) -> String {
        let Some(phis) = self.phi_blocks.get(&target) else { return String::new(); };
        let mut vals = Vec::with_capacity(phis.len());
        for (oid, _, ty) in phis {
            if let HirOp::Phi { incoming } = &self.func.ops[oid.index()].op {
                if let Some(&(_, v)) = incoming.iter().find(|&&(p, _)| p == from) {
                    vals.push(format!("{}: {ty}", self.get_op_val(v)));
                }
            }
        }
        if vals.is_empty() { String::new() } else { format!("({})", vals.join(", ")) }
    }

    /// Matches a counted `while s < N { FusedColumnLoop(pure, row-independent, step-invariant pred); s += 1; }`
    /// for sound, bit-exact register-interchanged columnar lowering.
    fn try_match_temporal_fused_while(&self, cur: BlockId) -> Option<TemporalWhileMatch<'a>> {
        let (hdr, body, exit, cond_op) = self.try_match_scf_while(cur)?;
        let HirOp::Binary { op: HirBinOp::Lt, lhs, rhs } = self.func.ops[cond_op.index()].op else { return None; };
        let HirOp::LocalLoad(iv_local) = self.func.ops[lhs.index()].op else { return None; };
        if !matches!(self.func.locals[iv_local.index()].ty, HirType::I64 | HirType::I32) { return None; }

        // Ensure all header ops are side-effect free and bound is loop-invariant.
        let hdr_set: HashSet<OpId> = self.func.blocks[hdr.index()].ops.iter().copied().collect();
        let body_set: HashSet<OpId> = self.func.blocks[body.index()].ops.iter().copied().collect();
        for &o in &self.func.blocks[hdr.index()].ops {
            if self.func.ops[o.index()].effects.has_side_effect() { return None; }
        }
        let (bound_const, bound_outer_op) = match self.func.ops[rhs.index()].op {
            HirOp::ConstInt { bits, .. } => (Some(bits as i64), None),
            _ if !hdr_set.contains(&rhs) && !body_set.contains(&rhs) && self.op_ssa[rhs.index()].is_some() => (None, Some(rhs)),
            _ => return None,
        };

        // Scan body: exactly one pure update-only FusedColumnLoop + `iv_local += 1` + pure ops.
        let mut found_fl: Option<(OpId, &'a FusedLoop)> = None;
        let mut found_inc = false;
        for &o in &self.func.blocks[body.index()].ops {
            let n = &self.func.ops[o.index()];
            match &n.op {
                HirOp::Nop | HirOp::ConstInt { .. } | HirOp::LocalLoad(_) | HirOp::TableLen(_) | HirOp::Binary { .. } => {}
                HirOp::FusedColumnLoop(fl) => {
                    if found_fl.is_some() { return None; }
                    found_fl = Some((o, fl.as_ref()));
                }
                HirOp::LocalStore { local, val } if *local == iv_local => {
                    if found_inc { return None; }
                    let HirOp::Binary { op: HirBinOp::Add, lhs: al, rhs: ar } = self.func.ops[val.index()].op else { return None; };
                    let is_iv = |x: OpId| x == lhs || matches!(self.func.ops[x.index()].op, HirOp::LocalLoad(l) if l == iv_local);
                    let is_one = |x: OpId| matches!(self.func.ops[x.index()].op, HirOp::ConstInt { bits: 1, .. });
                    if (is_iv(al) && is_one(ar)) || (is_iv(ar) && is_one(al)) { found_inc = true; } else { return None; }
                }
                _ => return None,
            }
        }
        let (fl_oid, fl) = found_fl?;
        if !found_inc || fl.effect != Effect::Pure || fl.has_cross_row_dep || fl.reduction.is_some()
            || fl.update_body.is_none() || fl.write_cols.is_empty() || !can_speculate_fused(fl)
        {
            return None;
        }
        // Every OuterRef in `fl` must be either already materialized before `{hdr, body}` or
        // a loop-invariant `LocalLoad(l)` (l != iv_local, since only `iv_local` is mutated in body).
        for oid in collect_fused_outer_refs(fl) {
            let already_ready = !hdr_set.contains(&oid) && !body_set.contains(&oid) && self.op_ssa[oid.index()].is_some();
            let invariant_load = matches!(self.func.ops[oid.index()].op, HirOp::LocalLoad(l) if l != iv_local);
            if !already_ready && !invariant_load {
                return None;
            }
        }
        // Check if predicate is step-invariant (reads no written column) and trip count is a small constant (1..=64)
        // enabling full register-resident AVX-512 temporal unrolling (zero memory ops across all steps).
        let pred_invariant = fl.predicate.as_ref().map(|pred| {
            pred.ops.iter().all(|pn| !matches!(pn.op, HirOp::ColLoad { col_idx, .. } if fl.write_cols.contains(&col_idx)))
        }).unwrap_or(true);
        let init_const = self.func.blocks[cur.index()].ops.iter().rev().find_map(|&oid| {
            match self.func.ops[oid.index()].op {
                HirOp::LocalStore { local, val } if local == iv_local => {
                    if let HirOp::ConstInt { bits, .. } = self.func.ops[val.index()].op { Some(bits as i64) } else { None }
                }
                _ => None,
            }
        });
        let const_steps = match (pred_invariant, init_const, bound_const) {
            (true, Some(s0), Some(b)) if b > s0 && (b - s0) <= 64 => Some((b - s0) as usize),
            _ => None,
        };
        Some(TemporalWhileMatch { hdr, body, exit, iv_local, bound_const, bound_outer_op, const_steps, fl_oid, fl })
    }

    fn emit_temporal_fused_while(&mut self, tw: &TemporalWhileMatch<'a>, ind: &str) {
        self.mctx.require_rt(RuntimeDecl::SoaTableLen);
        self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
        let iv_ty = self.func.locals[tw.iv_local.index()].ty.clone();
        let iv_start = self.emit_local_load(tw.iv_local, ind);
        let start_i64 = self.ensure_i64(&iv_start, &iv_ty, ind);
        let bound_i64 = if let Some(c) = tw.bound_const {
            let b = self.fresh("tbnd");
            writeln!(self.buf, "{ind}{b} = arith.constant {c} : i64").unwrap();
            b
        } else {
            let o = tw.bound_outer_op.unwrap();
            let v = self.get_op_val(o);
            self.ensure_i64(&v, &self.func.ops[o.index()].ty, ind)
        };
        let steps_i64 = self.fresh("tsteps");
        writeln!(self.buf, "{ind}{steps_i64} = arith.subi {bound_i64}, {start_i64} : i64").unwrap();

        let tbl_ptr = self.emit_local_load(tw.fl.table_local, ind);
        let len_i64 = self.fresh("tlen");
        writeln!(self.buf, "{ind}{len_i64} = func.call @vuro_soa_table_len({tbl_ptr}) : (!llvm.ptr) -> i64").unwrap();

        let mut cols: Vec<(u32, HirType)> = tw.fl.col_accesses.iter().map(|a| (a.col_idx, a.elem_ty.clone())).collect();
        cols.sort_by_key(|(c, _)| *c);
        cols.dedup_by_key(|(c, _)| *c);
        let outer_ids = collect_fused_outer_refs(tw.fl);

        let mut call_args = vec![len_i64, steps_i64];
        let mut call_tys = vec!["i64".to_string(), "i64".to_string()];
        for &(c, _) in &cols {
            let ci = self.fresh("col");
            let cp = self.fresh("cptr");
            writeln!(self.buf, "{ind}{ci} = arith.constant {c} : i64").unwrap();
            writeln!(self.buf, "{ind}{cp} = func.call @vuro_soa_table_col_ptr({tbl_ptr}, {ci}) : (!llvm.ptr, i64) -> !llvm.ptr").unwrap();
            call_args.push(cp);
            call_tys.push("!llvm.ptr".into());
        }
        for &oid in &outer_ids {
            let val = if let Some(v) = self.op_ssa.get(oid.index()).and_then(|x| x.clone()) {
                v
            } else if let HirOp::LocalLoad(l) = self.func.ops[oid.index()].op {
                self.emit_local_load(l, ind)
            } else {
                self.get_op_val(oid)
            };
            call_args.push(val);
            call_tys.push(self.mlir_ty(&self.func.ops[oid.index()].ty));
        }

        let ksym = format!("__vuro_fused_steps_{}_op{}", self.sym, tw.fl_oid.0);
        let kir = emit_outlined_temporal_kernel(&ksym, tw.fl, &cols, &outer_ids, tw.const_steps, self.func, self.structs());
        self.mctx.outlined_kernels.push_str(&kir);
        writeln!(self.buf, "{ind}func.call @{ksym}({}) : ({}) -> ()", call_args.join(", "), call_tys.join(", ")).unwrap();

        // Advance `iv_local` to `max(start, bound)` to preserve exact post-loop state.
        let done_i64 = self.fresh("tdone");
        writeln!(self.buf, "{ind}{done_i64} = arith.maxsi {start_i64}, {bound_i64} : i64").unwrap();
        let done_iv = if iv_ty == HirType::I32 {
            let t = self.fresh("td32");
            writeln!(self.buf, "{ind}{t} = arith.trunci {done_i64} : i64 to i32").unwrap();
            t
        } else { done_i64 };
        self.emit_local_store(tw.iv_local, &done_iv, ind);
    }

    fn try_match_scf_while(&self, bb: BlockId) -> Option<(BlockId, BlockId, BlockId, OpId)> {
        let Terminator::Jump(hdr) = self.func.blocks[bb.index()].terminator else { return None; };
        if hdr == bb || self.consumed.contains(&hdr) || self.phi_blocks.contains_key(&hdr) { return None; }
        let h_blk = &self.func.blocks[hdr.index()];
        let Terminator::CondBranch { cond, then_bb: body, else_bb: exit } = h_blk.terminator else { return None; };
        if body == hdr || body == exit || self.consumed.contains(&body) { return None; }
        let b_blk = &self.func.blocks[body.index()];
        if b_blk.terminator != Terminator::Jump(hdr) || b_blk.preds.as_slice() != [hdr] { return None; }
        if h_blk.preds.len() != 2 || !h_blk.preds.contains(&bb) || !h_blk.preds.contains(&body) { return None; }
        if self.block_escapes(hdr, &[hdr, body]) || self.block_escapes(body, &[hdr, body]) { return None; }
        Some((hdr, body, exit, cond))
    }

    fn try_match_scf_if(&self, bb: BlockId) -> Option<(OpId, BlockId, BlockId, BlockId)> {
        let Terminator::CondBranch { cond, then_bb, else_bb } = self.func.blocks[bb.index()].terminator else { return None; };
        if then_bb == else_bb || self.consumed.contains(&then_bb) || self.consumed.contains(&else_bb) { return None; }
        let (t_blk, e_blk) = (&self.func.blocks[then_bb.index()], &self.func.blocks[else_bb.index()]);
        if t_blk.preds.as_slice() != [bb] || e_blk.preds.as_slice() != [bb] { return None; }
        let (Terminator::Jump(m1), Terminator::Jump(m2)) = (&t_blk.terminator, &e_blk.terminator) else { return None; };
        if m1 != m2 || self.phi_blocks.contains_key(m1) { return None; }
        if self.block_escapes(then_bb, &[then_bb]) || self.block_escapes(else_bb, &[else_bb]) { return None; }
        Some((cond, then_bb, else_bb, *m1))
    }

    fn block_escapes(&self, bb: BlockId, allowed: &[BlockId]) -> bool {
        self.func.blocks[bb.index()].ops.iter().any(|&o| {
            self.op_use_blocks.get(o.index()).map(|u| u.iter().any(|b| !allowed.contains(b))).unwrap_or(false)
        })
    }

    fn emit_top_op(&mut self, oid: OpId, ind: &str) {
        let v = self.emit_op_node(&self.func.ops[oid.index()], &self.func.ops, None, ind);
        self.op_ssa[oid.index()] = v;
    }

    fn emit_op_node(&mut self, node: &'a HirOpNode, ops: &'a [HirOpNode], rctx: Option<&RegionEnv<'_>>, ind: &str) -> Option<String> {
        match &node.op {
            HirOp::Nop | HirOp::Phi { .. } | HirOp::ArenaEnter { .. } | HirOp::ArenaExit { .. } | HirOp::PipelineChain(_) => None,
            HirOp::ConstInt { bits, ty } => {
                let v = self.fresh("c");
                match ty {
                    HirType::I32 | HirType::U32 => writeln!(self.buf, "{ind}{v} = arith.constant {} : i32", *bits as i32).unwrap(),
                    _ => writeln!(self.buf, "{ind}{v} = arith.constant {} : i64", *bits as i64).unwrap(),
                }
                Some(v)
            }
            HirOp::ConstFloat { bits, ty } => {
                let v = self.fresh("cf");
                let is_f32 = *ty == HirType::F32;
                writeln!(self.buf, "{ind}{v} = arith.constant {} : {}", fmt_mlir_float(*bits, is_f32), if is_f32 { "f32" } else { "f64" }).unwrap();
                Some(v)
            }
            HirOp::ConstBool(b) => { let v = self.fresh("cb"); writeln!(self.buf, "{ind}{v} = arith.constant {b}").unwrap(); Some(v) }
            HirOp::ConstStr(s) => {
                let g = self.mctx.intern_str(s);
                let (p, l, u, s1, s2) = (self.fresh("sp"), self.fresh("sl"), self.fresh("su"), self.fresh("ss"), self.fresh("sv"));
                writeln!(self.buf, "{ind}{p} = llvm.mlir.addressof @{g} : !llvm.ptr").unwrap();
                writeln!(self.buf, "{ind}{l} = arith.constant {} : i64", s.len()).unwrap();
                writeln!(self.buf, "{ind}{u} = llvm.mlir.undef : !llvm.struct<(ptr, i64)>").unwrap();
                writeln!(self.buf, "{ind}{s1} = llvm.insertvalue {p}, {u}[0] : !llvm.struct<(ptr, i64)>").unwrap();
                writeln!(self.buf, "{ind}{s2} = llvm.insertvalue {l}, {s1}[1] : !llvm.struct<(ptr, i64)>").unwrap();
                Some(s2)
            }
            HirOp::ConstNone(ty) => {
                let mt = self.mlir_ty(ty);
                let (u, f, out) = (self.fresh("ou"), self.fresh("of"), self.fresh("on"));
                writeln!(self.buf, "{ind}{u} = llvm.mlir.undef : {mt}\n{ind}{f} = arith.constant false\n{ind}{out} = llvm.insertvalue {f}, {u}[0] : {mt}").unwrap();
                Some(out)
            }
            HirOp::ParamRef(lid) => match self.storage[lid.index()].clone() {
                LocalStorage::ByPtrParam { ptr, ty } => {
                    let v = self.fresh("pl");
                    writeln!(self.buf, "{ind}{v} = llvm.load {ptr} : !llvm.ptr -> {ty}").unwrap();
                    Some(v)
                }
                LocalStorage::Elided => None,
                _ => self.param_arg.get(lid).cloned(),
            },
            HirOp::OuterRef(o) => Some(self.get_op_val(*o)),
            HirOp::RowIndex => rctx.and_then(|r| r.row_idx_i64.clone()),
            HirOp::LoopVar(_) => rctx.and_then(|r| r.loop_iv_val.clone()),
            HirOp::LocalLoad(l) => Some(self.emit_local_load(*l, ind)),
            HirOp::LocalStore { local, val } => {
                if matches!(self.storage[local.index()], LocalStorage::ByPtrParam { .. })
                    && matches!(ops.get(val.index()).map(|n| &n.op), Some(HirOp::ParamRef(p)) if p == local)
                {
                    return None;
                }
                let v = self.lookup_val(*val, rctx);
                self.emit_local_store(*local, &v, ind);
                None
            }
            HirOp::Binary { op, lhs, rhs } => {
                let (lv, rv) = (self.lookup_val(*lhs, rctx), self.lookup_val(*rhs, rctx));
                let out = self.fresh("b");
                let inst = fmt_binary_inst(*op, &ops[lhs.index()].ty, &lv, &rv, self.structs());
                writeln!(self.buf, "{ind}{out} = {inst}").unwrap();
                Some(out)
            }
            HirOp::Unary { op, operand } => {
                let xv = self.lookup_val(*operand, rctx);
                let structs = self.structs();
                let next = &mut self.next_ssa;
                Some(emit_unary_inst(&mut self.buf, *op, &node.ty, &xv, structs, ind, |p| {
                    let id = *next; *next += 1; format!("%{p}{id}")
                }))
            }
            HirOp::Select { cond, then_val, else_val } => {
                let (cv, tv, ev) = (self.lookup_val(*cond, rctx), self.lookup_val(*then_val, rctx), self.lookup_val(*else_val, rctx));
                let out = self.fresh("sel");
                writeln!(self.buf, "{ind}{out} = arith.select {cv}, {tv}, {ev} : {}", self.mlir_ty(&node.ty)).unwrap();
                Some(out)
            }
            HirOp::StructInit { struct_id, fields, .. } => {
                let sty = mlir_struct_type(*struct_id, self.structs());
                let mut cur = self.fresh("st");
                writeln!(self.buf, "{ind}{cur} = llvm.mlir.undef : {sty}").unwrap();
                for &(fi, fv) in fields {
                    let fval = self.lookup_val(fv, rctx);
                    let nxt = self.fresh("st");
                    writeln!(self.buf, "{ind}{nxt} = llvm.insertvalue {fval}, {cur}[{fi}] : {sty}").unwrap();
                    cur = nxt;
                }
                Some(cur)
            }
            HirOp::FieldGet { base, struct_id, field_idx } => {
                let bv = self.lookup_val(*base, rctx);
                let out = self.fresh("fld");
                writeln!(self.buf, "{ind}{out} = llvm.extractvalue {bv}[{field_idx}] : {}", mlir_struct_type(*struct_id, self.structs())).unwrap();
                Some(out)
            }
            HirOp::FieldSet { base_local, field_idx, val } => {
                let vv = self.lookup_val(*val, rctx);
                let vty = self.mlir_ty(&ops[val.index()].ty);
                let (ptr, sty) = self.local_ptr_and_ty(*base_local);
                let fp = self.fresh("fp");
                writeln!(self.buf, "{ind}{fp} = llvm.getelementptr {ptr}[0, {field_idx}] : (!llvm.ptr) -> !llvm.ptr, {sty}").unwrap();
                writeln!(self.buf, "{ind}llvm.store {vv}, {fp} : {vty}, !llvm.ptr").unwrap();
                None
            }
            HirOp::OptionSome(inner) => {
                let iv = self.lookup_val(*inner, rctx);
                let mt = self.mlir_ty(&node.ty);
                let (u, t, s1, s2) = (self.fresh("ou"), self.fresh("ot"), self.fresh("os"), self.fresh("ov"));
                writeln!(self.buf, "{ind}{u} = llvm.mlir.undef : {mt}\n{ind}{t} = arith.constant true\n{ind}{s1} = llvm.insertvalue {t}, {u}[0] : {mt}\n{ind}{s2} = llvm.insertvalue {iv}, {s1}[1] : {mt}").unwrap();
                Some(s2)
            }
            HirOp::OptionIsSome(opt) => {
                let ov = self.lookup_val(*opt, rctx);
                let out = self.fresh("is_some");
                writeln!(self.buf, "{ind}{out} = llvm.extractvalue {ov}[0] : {}", self.mlir_ty(&ops[opt.index()].ty)).unwrap();
                Some(out)
            }
            HirOp::OptionUnwrap(opt) => {
                let ov = self.lookup_val(*opt, rctx);
                let out = self.fresh("unwrap");
                writeln!(self.buf, "{ind}{out} = llvm.extractvalue {ov}[1] : {}", self.mlir_ty(&ops[opt.index()].ty)).unwrap();
                Some(out)
            }
            HirOp::SliceLen(s) => {
                let sv = self.lookup_val(*s, rctx);
                let out = self.fresh("slen");
                writeln!(self.buf, "{ind}{out} = llvm.extractvalue {sv}[1] : !llvm.struct<(ptr, i64)>").unwrap();
                Some(out)
            }
            HirOp::IndexLoad { base, index } => {
                let bv = self.lookup_val(*base, rctx);
                let iv_raw = self.lookup_val(*index, rctx);
                let iv = self.ensure_i64(&iv_raw, &ops[index.index()].ty, ind);
                let ety = self.mlir_ty(&node.ty);
                let (ptr, ep, out) = (self.fresh("sptr"), self.fresh("ep"), self.fresh("ld"));
                writeln!(self.buf, "{ind}{ptr} = llvm.extractvalue {bv}[0] : !llvm.struct<(ptr, i64)>").unwrap();
                writeln!(self.buf, "{ind}{ep} = llvm.getelementptr {ptr}[{iv}] : (!llvm.ptr, i64) -> !llvm.ptr, {ety}").unwrap();
                writeln!(self.buf, "{ind}{out} = llvm.load {ep} : !llvm.ptr -> {ety}").unwrap();
                Some(out)
            }
            HirOp::IndexStore { base_local, index, val } => {
                let sv = self.emit_local_load(*base_local, ind);
                let iv_raw = self.lookup_val(*index, rctx);
                let iv = self.ensure_i64(&iv_raw, &ops[index.index()].ty, ind);
                let vv = self.lookup_val(*val, rctx);
                let ety = self.mlir_ty(&ops[val.index()].ty);
                let (ptr, ep) = (self.fresh("sptr"), self.fresh("ep"));
                writeln!(self.buf, "{ind}{ptr} = llvm.extractvalue {sv}[0] : !llvm.struct<(ptr, i64)>").unwrap();
                writeln!(self.buf, "{ind}{ep} = llvm.getelementptr {ptr}[{iv}] : (!llvm.ptr, i64) -> !llvm.ptr, {ety}").unwrap();
                writeln!(self.buf, "{ind}llvm.store {vv}, {ep} : {ety}, !llvm.ptr").unwrap();
                None
            }
            HirOp::PoolAlloc { pool_local, val, .. } => {
                self.mctx.require_rt(RuntimeDecl::PoolAlloc);
                let (pool, vv, vty) = (self.emit_local_load(*pool_local, ind), self.lookup_val(*val, rctx), self.mlir_ty(&ops[val.index()].ty));
                let (c1, tmp, h) = (self.fresh("c1"), self.fresh("ptmp"), self.fresh("h"));
                writeln!(self.buf, "{ind}{c1} = arith.constant 1 : i64\n{ind}{tmp} = llvm.alloca {c1} x {vty} : (i64) -> !llvm.ptr\n{ind}llvm.store {vv}, {tmp} : {vty}, !llvm.ptr").unwrap();
                writeln!(self.buf, "{ind}{h} = func.call @vuro_pool_alloc({pool}, {tmp}) : (!llvm.ptr, !llvm.ptr) -> i64").unwrap();
                Some(h)
            }
            HirOp::PoolGet { pool, handle } => {
                self.mctx.require_rt(RuntimeDecl::PoolGet);
                let (pv, hv) = (self.lookup_val(*pool, rctx), self.lookup_val(*handle, rctx));
                let (ptr, null, ok, res) = (self.fresh("pg"), self.fresh("null"), self.fresh("nn"), self.fresh("popt"));
                let opt_ty = self.mlir_ty(&node.ty);
                let inner_ty = match &node.ty { HirType::Option(i) => self.mlir_ty(i), _ => "i64".into() };
                writeln!(self.buf, "{ind}{ptr} = func.call @vuro_pool_get({pv}, {hv}) : (!llvm.ptr, i64) -> !llvm.ptr").unwrap();
                writeln!(self.buf, "{ind}{null} = llvm.mlir.zero : !llvm.ptr\n{ind}{ok} = llvm.icmp \"ne\" {ptr}, {null} : !llvm.ptr").unwrap();
                writeln!(self.buf, "{ind}{res} = scf.if {ok} -> ({opt_ty}) {{").unwrap();
                let (lv, u1, tr, s1, s2) = (self.fresh("pv"), self.fresh("pu"), self.fresh("pt"), self.fresh("ps"), self.fresh("ps"));
                writeln!(self.buf, "{ind}  {lv} = llvm.load {ptr} : !llvm.ptr -> {inner_ty}\n{ind}  {u1} = llvm.mlir.undef : {opt_ty}\n{ind}  {tr} = arith.constant true\n{ind}  {s1} = llvm.insertvalue {tr}, {u1}[0] : {opt_ty}\n{ind}  {s2} = llvm.insertvalue {lv}, {s1}[1] : {opt_ty}\n{ind}  scf.yield {s2} : {opt_ty}").unwrap();
                let (u2, fl, n1) = (self.fresh("nu"), self.fresh("nf"), self.fresh("ns"));
                writeln!(self.buf, "{ind}}} else {{\n{ind}  {u2} = llvm.mlir.undef : {opt_ty}\n{ind}  {fl} = arith.constant false\n{ind}  {n1} = llvm.insertvalue {fl}, {u2}[0] : {opt_ty}\n{ind}  scf.yield {n1} : {opt_ty}\n{ind}}}").unwrap();
                Some(res)
            }
            HirOp::PoolFree { pool_local, handle } => {
                self.mctx.require_rt(RuntimeDecl::PoolFree);
                let (pool, hv, out) = (self.emit_local_load(*pool_local, ind), self.lookup_val(*handle, rctx), self.fresh("pf"));
                writeln!(self.buf, "{ind}{out} = func.call @vuro_pool_free({pool}, {hv}) : (!llvm.ptr, i64) -> i1").unwrap();
                Some(out)
            }
            HirOp::PoolLen(p) => {
                self.mctx.require_rt(RuntimeDecl::PoolLen);
                let (pv, out) = (self.lookup_val(*p, rctx), self.fresh("plen"));
                writeln!(self.buf, "{ind}{out} = func.call @vuro_pool_len({pv}) : (!llvm.ptr) -> i64").unwrap();
                Some(out)
            }
            HirOp::ArenaAlloc { arena_local, size, align, .. } => {
                self.mctx.require_rt(RuntimeDecl::ArenaAlloc);
                let (a, sz, al, out) = (self.emit_local_load(*arena_local, ind), self.fresh("asz"), self.fresh("aal"), self.fresh("ap"));
                writeln!(self.buf, "{ind}{sz} = arith.constant {size} : i64\n{ind}{al} = arith.constant {align} : i64").unwrap();
                writeln!(self.buf, "{ind}{out} = func.call @vuro_arena_alloc({a}, {sz}, {al}) : (!llvm.ptr, i64, i64) -> !llvm.ptr").unwrap();
                Some(out)
            }
            HirOp::TableLen(t) => {
                self.mctx.require_rt(RuntimeDecl::SoaTableLen);
                let (tv, out) = (self.lookup_val(*t, rctx), self.fresh("tlen"));
                writeln!(self.buf, "{ind}{out} = func.call @vuro_soa_table_len({tv}) : (!llvm.ptr) -> i64").unwrap();
                Some(out)
            }
            HirOp::TableGet { table, row_idx } => {
                self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
                let (tv, r_raw) = (self.lookup_val(*table, rctx), self.lookup_val(*row_idx, rctx));
                let rv = self.ensure_i64(&r_raw, &ops[row_idx.index()].ty, ind);
                let HirType::Struct(sid) = node.ty else { return Some(self.emit_zero_val(&node.ty, ind)); };
                let sty = mlir_struct_type(sid, self.structs());
                let fields = self.structs()[sid as usize].fields.clone();
                let mut cur = self.fresh("tr");
                writeln!(self.buf, "{ind}{cur} = llvm.mlir.undef : {sty}").unwrap();
                for f in &fields {
                    let v = self.emit_raw_col_load(&tv, f.field_index, &f.ty, &rv, ind);
                    let nxt = self.fresh("tr");
                    writeln!(self.buf, "{ind}{nxt} = llvm.insertvalue {v}, {cur}[{}] : {sty}", f.field_index).unwrap();
                    cur = nxt;
                }
                Some(cur)
            }
            HirOp::TablePush { table_local, row_val } => {
                self.mctx.require_rt(RuntimeDecl::SoaTableLen);
                self.mctx.require_rt(RuntimeDecl::SoaTableResize);
                self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
                let (tv, rv) = (self.emit_local_load(*table_local, ind), self.lookup_val(*row_val, rctx));
                let (len, c1, nlen, ok) = (self.fresh("tl"), self.fresh("c1"), self.fresh("nl"), self.fresh("ok"));
                writeln!(self.buf, "{ind}{len} = func.call @vuro_soa_table_len({tv}) : (!llvm.ptr) -> i64\n{ind}{c1} = arith.constant 1 : i64\n{ind}{nlen} = arith.addi {len}, {c1} : i64\n{ind}{ok} = func.call @vuro_soa_table_resize({tv}, {nlen}) : (!llvm.ptr, i64) -> i1").unwrap();
                if let HirType::Struct(sid) = ops[row_val.index()].ty {
                    let sty = mlir_struct_type(sid, self.structs());
                    for f in self.structs()[sid as usize].fields.clone() {
                        let fv = self.fresh("fv");
                        writeln!(self.buf, "{ind}{fv} = llvm.extractvalue {rv}[{}] : {sty}", f.field_index).unwrap();
                        self.emit_raw_col_store(&tv, f.field_index, &f.ty, &len, &fv, ind);
                    }
                }
                None
            }
            HirOp::ColLoad { table_local, col_idx, row_idx, .. } => {
                self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
                let (tv, r_raw) = (self.emit_local_load(*table_local, ind), self.lookup_val(*row_idx, rctx));
                let rv = self.ensure_i64(&r_raw, &ops[row_idx.index()].ty, ind);
                Some(self.emit_raw_col_load(&tv, *col_idx, &node.ty, &rv, ind))
            }
            HirOp::ColStore { table_local, col_idx, row_idx, val, .. } => {
                self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
                let (tv, r_raw, vv) = (self.emit_local_load(*table_local, ind), self.lookup_val(*row_idx, rctx), self.lookup_val(*val, rctx));
                let rv = self.ensure_i64(&r_raw, &ops[row_idx.index()].ty, ind);
                self.emit_raw_col_store(&tv, *col_idx, &ops[val.index()].ty, &rv, &vv, ind);
                None
            }
            HirOp::FusedColumnLoop(fl) => self.emit_fused_column_loop(node.id, fl, &node.ty, ind),
            HirOp::CountedLoop(cl) => { self.emit_counted_loop(cl, ind); None }
            HirOp::Call { callee, args, .. } => self.emit_call(*callee, args, &node.ty, rctx, ind),
            HirOp::ContractAssert { cond, label, .. } => {
                if self.mctx.opts.emit_contract_asserts {
                    let cv = self.lookup_val(*cond, rctx);
                    writeln!(self.buf, "{ind}cf.assert {cv}, \"VURO contract {}\"", label.replace('"', "'")).unwrap();
                }
                None
            }
            HirOp::PerceusDup { value } => {
                if is_opaque_handle_type(&ops[value.index()].ty) {
                    self.mctx.require_rt(RuntimeDecl::PerceusDup);
                    let vv = self.lookup_val(*value, rctx);
                    writeln!(self.buf, "{ind}func.call @vuro_perceus_dup({vv}) : (!llvm.ptr) -> ()").unwrap();
                }
                None
            }
            HirOp::PerceusDrop { value, .. } => {
                if is_opaque_handle_type(&ops[value.index()].ty) {
                    self.mctx.require_rt(RuntimeDecl::PerceusDrop);
                    let (vv, d) = (self.lookup_val(*value, rctx), self.fresh("dr"));
                    writeln!(self.buf, "{ind}{d} = func.call @vuro_perceus_drop({vv}) : (!llvm.ptr) -> i1").unwrap();
                }
                None
            }
            HirOp::PerceusDropReuse { value, .. } => {
                let (vty, vv) = (&ops[value.index()].ty, self.lookup_val(*value, rctx));
                let tok = self.fresh("rtok");
                if matches!(vty, HirType::Struct(_)) {
                    self.reuse_struct_base.insert(node.id, vv);
                    writeln!(self.buf, "{ind}{tok} = llvm.mlir.zero : !llvm.ptr").unwrap();
                } else if is_opaque_handle_type(vty) {
                    self.mctx.require_rt(RuntimeDecl::PerceusDropReuse);
                    writeln!(self.buf, "{ind}{tok} = func.call @vuro_perceus_drop_reuse({vv}) : (!llvm.ptr) -> !llvm.ptr").unwrap();
                } else {
                    writeln!(self.buf, "{ind}{tok} = llvm.mlir.zero : !llvm.ptr").unwrap();
                }
                Some(tok)
            }
            HirOp::PerceusAllocAt { reuse_token, struct_id, fields, .. } => {
                let sty = mlir_struct_type(*struct_id, self.structs());
                let mut cur = self.reuse_struct_base.get(reuse_token).cloned().unwrap_or_else(|| {
                    let u = self.fresh("st");
                    writeln!(self.buf, "{ind}{u} = llvm.mlir.undef : {sty}").unwrap();
                    u
                });
                for &(fi, fv) in fields {
                    let fval = self.lookup_val(fv, rctx);
                    let nxt = self.fresh("st");
                    writeln!(self.buf, "{ind}{nxt} = llvm.insertvalue {fval}, {cur}[{fi}] : {sty}").unwrap();
                    cur = nxt;
                }
                Some(cur)
            }
        }
    }

    fn emit_local_load(&mut self, lid: LocalId, ind: &str) -> String {
        match self.storage[lid.index()].clone() {
            LocalStorage::MemrefSlot { slot, ty } => { let v = self.fresh("ld"); writeln!(self.buf, "{ind}{v} = memref.load {slot}[] : memref<{ty}>").unwrap(); v }
            LocalStorage::ByPtrParam { ptr, ty } | LocalStorage::LlvmAlloca { ptr, ty } => { let v = self.fresh("ld"); writeln!(self.buf, "{ind}{v} = llvm.load {ptr} : !llvm.ptr -> {ty}").unwrap(); v }
            LocalStorage::Elided => self.emit_zero_val(&self.func.locals[lid.index()].ty, ind),
        }
    }

    fn emit_local_store(&mut self, lid: LocalId, val: &str, ind: &str) {
        match self.storage[lid.index()].clone() {
            LocalStorage::MemrefSlot { slot, ty } => writeln!(self.buf, "{ind}memref.store {val}, {slot}[] : memref<{ty}>").unwrap(),
            LocalStorage::ByPtrParam { ptr, ty } | LocalStorage::LlvmAlloca { ptr, ty } => writeln!(self.buf, "{ind}llvm.store {val}, {ptr} : {ty}, !llvm.ptr").unwrap(),
            LocalStorage::Elided => {}
        }
    }

    fn local_ptr_and_ty(&self, lid: LocalId) -> (String, String) {
        match &self.storage[lid.index()] {
            LocalStorage::ByPtrParam { ptr, ty } | LocalStorage::LlvmAlloca { ptr, ty } => (ptr.clone(), ty.clone()),
            LocalStorage::MemrefSlot { slot, ty } => (slot.clone(), ty.clone()),
            LocalStorage::Elided => ("%__undef".into(), "i8".into()),
        }
    }

    fn emit_zero_val(&mut self, ty: &HirType, ind: &str) -> String {
        let v = self.fresh("z");
        match ty {
            HirType::I32 | HirType::U32 => writeln!(self.buf, "{ind}{v} = arith.constant 0 : i32").unwrap(),
            HirType::I64 | HirType::U64 | HirType::Handle(_) => writeln!(self.buf, "{ind}{v} = arith.constant 0 : i64").unwrap(),
            HirType::F32 => writeln!(self.buf, "{ind}{v} = arith.constant 0.0 : f32").unwrap(),
            HirType::F64 => writeln!(self.buf, "{ind}{v} = arith.constant 0.0 : f64").unwrap(),
            HirType::Bool => writeln!(self.buf, "{ind}{v} = arith.constant false").unwrap(),
            HirType::SoaTable(_) | HirType::Pool(_) | HirType::Arena | HirType::ReuseToken => writeln!(self.buf, "{ind}{v} = llvm.mlir.zero : !llvm.ptr").unwrap(),
            other => writeln!(self.buf, "{ind}{v} = llvm.mlir.undef : {}", self.mlir_ty(other)).unwrap(),
        }
        v
    }

    fn ensure_i64(&mut self, val: &str, ty: &HirType, ind: &str) -> String {
        match ty {
            HirType::I32 => { let o = self.fresh("se"); writeln!(self.buf, "{ind}{o} = arith.extsi {val} : i32 to i64").unwrap(); o }
            HirType::U32 => { let o = self.fresh("ze"); writeln!(self.buf, "{ind}{o} = arith.extui {val} : i32 to i64").unwrap(); o }
            HirType::Bool => { let o = self.fresh("be"); writeln!(self.buf, "{ind}{o} = arith.extui {val} : i1 to i64").unwrap(); o }
            _ => val.to_string(),
        }
    }

    fn emit_raw_col_load(&mut self, tbl: &str, col: u32, ty: &HirType, row: &str, ind: &str) -> String {
        let (ci, cp, ep, raw, rty) = (self.fresh("ci"), self.fresh("cp"), self.fresh("cep"), self.fresh("cl"), mlir_col_memref_elem_type(ty));
        writeln!(self.buf, "{ind}{ci} = arith.constant {col} : i64\n{ind}{cp} = func.call @vuro_soa_table_col_ptr({tbl}, {ci}) : (!llvm.ptr, i64) -> !llvm.ptr\n{ind}{ep} = llvm.getelementptr {cp}[{row}] : (!llvm.ptr, i64) -> !llvm.ptr, {rty}\n{ind}{raw} = llvm.load {ep} : !llvm.ptr -> {rty}").unwrap();
        if *ty == HirType::Bool {
            let (z, b) = (self.fresh("cz"), self.fresh("cb"));
            writeln!(self.buf, "{ind}{z} = arith.constant 0 : i8\n{ind}{b} = arith.cmpi ne, {raw}, {z} : i8").unwrap();
            b
        } else { raw }
    }

    fn emit_raw_col_store(&mut self, tbl: &str, col: u32, ty: &HirType, row: &str, val: &str, ind: &str) {
        let (ci, cp, ep, rty) = (self.fresh("ci"), self.fresh("cp"), self.fresh("cep"), mlir_col_memref_elem_type(ty));
        writeln!(self.buf, "{ind}{ci} = arith.constant {col} : i64\n{ind}{cp} = func.call @vuro_soa_table_col_ptr({tbl}, {ci}) : (!llvm.ptr, i64) -> !llvm.ptr\n{ind}{ep} = llvm.getelementptr {cp}[{row}] : (!llvm.ptr, i64) -> !llvm.ptr, {rty}").unwrap();
        if *ty == HirType::Bool {
            let b8 = self.fresh("b8");
            writeln!(self.buf, "{ind}{b8} = arith.extui {val} : i1 to i8\n{ind}llvm.store {b8}, {ep} : i8, !llvm.ptr").unwrap();
        } else {
            writeln!(self.buf, "{ind}llvm.store {val}, {ep} : {rty}, !llvm.ptr").unwrap();
        }
    }

    fn emit_call(&mut self, callee: HirFnId, args: &[vuro_hir::CallOperand], ret_ty: &HirType, rctx: Option<&RegionEnv<'_>>, ind: &str) -> Option<String> {
        self.mctx.require_callee(callee);
        let tf = &self.mctx.hir.functions[callee.index()];
        let csym = mangle_fn_name(tf);
        let (mut vals, mut tys) = (Vec::with_capacity(args.len()), Vec::with_capacity(args.len()));
        for (i, a) in args.iter().enumerate() {
            let pi = tf.params.get(i).map(|&pid| &tf.locals[pid.index()]);
            let by_ptr = pi.map(|p| param_is_by_ptr(&p.ty, p.param_attrs.is_inout)).unwrap_or(false);
            if by_ptr {
                let pv = if let Some(lid) = a.inout_local {
                    let (bp, bt) = self.local_ptr_and_ty(lid);
                    if let Some(fi) = a.inout_field {
                        let fp = self.fresh("iof");
                        writeln!(self.buf, "{ind}{fp} = llvm.getelementptr {bp}[0, {fi}] : (!llvm.ptr) -> !llvm.ptr, {bt}").unwrap();
                        fp
                    } else { bp }
                } else {
                    let (vv, vty, c1, tmp) = (self.lookup_val(a.val, rctx), pi.map(|p| self.mlir_ty(&p.ty)).unwrap_or_else(|| "i64".into()), self.fresh("c1"), self.fresh("iot"));
                    writeln!(self.buf, "{ind}{c1} = arith.constant 1 : i64\n{ind}{tmp} = llvm.alloca {c1} x {vty} : (i64) -> !llvm.ptr\n{ind}llvm.store {vv}, {tmp} : {vty}, !llvm.ptr").unwrap();
                    tmp
                };
                vals.push(pv);
                tys.push("!llvm.ptr".into());
            } else {
                vals.push(self.lookup_val(a.val, rctx));
                tys.push(pi.map(|p| self.mlir_ty(&p.ty)).unwrap_or_else(|| "i64".into()));
            }
        }
        if *ret_ty == HirType::Void {
            writeln!(self.buf, "{ind}func.call @{csym}({}) : ({}) -> ()", vals.join(", "), tys.join(", ")).unwrap();
            None
        } else {
            let out = self.fresh("call");
            writeln!(self.buf, "{ind}{out} = func.call @{csym}({}) : ({}) -> {}", vals.join(", "), tys.join(", "), self.mlir_ty(ret_ty)).unwrap();
            Some(out)
        }
    }

    fn emit_counted_loop(&mut self, cl: &'a CountedLoop, ind: &str) {
        let (sv, ev, iv_ty) = (self.get_op_val(cl.start), self.get_op_val(cl.end), self.mlir_ty(&cl.iv_ty));
        let cast = if cl.iv_ty.is_signed_int() { "arith.index_cast" } else { "arith.index_castui" };
        let (lb, ub, step, iv, ivv) = (self.fresh("lb"), self.fresh("ub"), self.fresh("st"), self.fresh("iv"), self.fresh("ivv"));
        writeln!(self.buf, "{ind}{lb} = {cast} {sv} : {iv_ty} to index\n{ind}{ub} = {cast} {ev} : {iv_ty} to index\n{ind}{step} = arith.constant 1 : index\n{ind}scf.for {iv} = {lb} to {ub} step {step} {{").unwrap();
        let sub = format!("{ind}  ");
        writeln!(self.buf, "{sub}{ivv} = {cast} {iv} : index to {iv_ty}").unwrap();
        let mut rvals: Vec<Option<String>> = vec![None; cl.body.ops.len()];
        for (idx, rnode) in cl.body.ops.iter().enumerate() {
            let env = RegionEnv { vals: &rvals, row_idx_i64: None, loop_iv_val: Some(ivv.clone()) };
            rvals[idx] = self.emit_op_node(rnode, &cl.body.ops, Some(&env), &sub);
        }
        writeln!(self.buf, "{ind}}}").unwrap();
    }

    fn emit_fused_column_loop(&mut self, op_id: OpId, fl: &'a FusedLoop, ret_ty: &HirType, ind: &str) -> Option<String> {
        self.mctx.require_rt(RuntimeDecl::SoaTableColPtr);
        let ksym = format!("__vuro_fused_{}_op{}", self.sym, op_id.0);
        let (tbl_ptr, len_i64) = (self.emit_local_load(fl.table_local, ind), self.get_op_val(fl.bound_len));
        let mut cols: Vec<(u32, HirType)> = fl.col_accesses.iter().map(|a| (a.col_idx, a.elem_ty.clone())).collect();
        cols.sort_by_key(|(c, _)| *c);
        cols.dedup_by_key(|(c, _)| *c);
        let outer_ids = collect_fused_outer_refs(fl);

        let (mut cargs, mut ctys) = (vec![len_i64], vec!["i64".to_string()]);
        for &(c, _) in &cols {
            let (ci, cp) = (self.fresh("col"), self.fresh("cptr"));
            writeln!(self.buf, "{ind}{ci} = arith.constant {c} : i64\n{ind}{cp} = func.call @vuro_soa_table_col_ptr({tbl_ptr}, {ci}) : (!llvm.ptr, i64) -> !llvm.ptr").unwrap();
            cargs.push(cp);
            ctys.push("!llvm.ptr".into());
        }
        for &oid in &outer_ids {
            cargs.push(self.get_op_val(oid));
            ctys.push(self.mlir_ty(&self.func.ops[oid.index()].ty));
        }

        let kir = emit_outlined_fused_kernel(&ksym, fl, &cols, &outer_ids, self.func, self.structs());
        self.mctx.outlined_kernels.push_str(&kir);
        if fl.reduction.is_some() && *ret_ty != HirType::Void {
            let out = self.fresh("fused");
            writeln!(self.buf, "{ind}{out} = func.call @{ksym}({}) : ({}) -> {}", cargs.join(", "), ctys.join(", "), self.mlir_ty(ret_ty)).unwrap();
            Some(out)
        } else {
            writeln!(self.buf, "{ind}func.call @{ksym}({}) : ({}) -> ()", cargs.join(", "), ctys.join(", ")).unwrap();
            None
        }
    }
}

struct RegionEnv<'a> {
    vals: &'a [Option<String>],
    row_idx_i64: Option<String>,
    loop_iv_val: Option<String>,
}

fn emit_memref_wrappers(k: &mut KernelEmitter<'_>, cols: &[(u32, HirType)]) {
    if cols.is_empty() { return; }
    let dty = "!llvm.struct<(ptr, ptr, i64, array<1 x i64>, array<1 x i64>)>";
    writeln!(k.out, "    %c0_i64 = arith.constant 0 : i64\n    %c1_i64 = arith.constant 1 : i64\n    %du = llvm.mlir.undef : {dty}").unwrap();
    for &(c, ref ty) in cols {
        let (d1, d2, d3, d4, d5) = (k.fresh("d"), k.fresh("d"), k.fresh("d"), k.fresh("d"), k.fresh("d"));
        let mref = format!("%m_col{c}");
        let elem = mlir_col_memref_elem_type(ty);
        writeln!(k.out, "    {d1} = llvm.insertvalue %p_col{c}, %du[0] : {dty}\n    {d2} = llvm.insertvalue %p_col{c}, {d1}[1] : {dty}\n    {d3} = llvm.insertvalue %c0_i64, {d2}[2] : {dty}\n    {d4} = llvm.insertvalue %n_i64, {d3}[3, 0] : {dty}\n    {d5} = llvm.insertvalue %c1_i64, {d4}[4, 0] : {dty}\n    {mref} = builtin.unrealized_conversion_cast {d5} : {dty} to memref<?x{elem}>").unwrap();
        k.col_memrefs.insert(c, mref);
    }
}

fn emit_outlined_fused_kernel(
    ksym: &str,
    fl: &FusedLoop,
    cols: &[(u32, HirType)],
    outer_ids: &[OpId],
    func: &HirFunction,
    structs: &[StructLayout],
) -> String {
    let mut k = KernelEmitter::new(structs);
    let mut params = vec!["%n_i64: i64".to_string()];
    for &(c, ref ty) in cols {
        params.push(format!("%p_col{c}: !llvm.ptr {{llvm.noalias}}"));
        k.col_tys.insert(c, ty.clone());
    }
    for (j, &oid) in outer_ids.iter().enumerate() {
        let arg = format!("%outer{j}");
        params.push(format!("{arg}: {}", mlir_type(&func.ops[oid.index()].ty, structs)));
        k.outer_args.insert(oid, arg);
    }
    let red_info = fl.reduction.as_ref().map(|r| (r, mlir_type(&r.kind.result_type(), structs)));
    let ret_sig = red_info.as_ref().map(|(_, mt)| format!(" -> {mt}")).unwrap_or_default();
    writeln!(k.out, "  func.func private @{ksym}({}){ret_sig} {{", params.join(", ")).unwrap();
    emit_memref_wrappers(&mut k, cols);
    writeln!(k.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %n = arith.index_cast %n_i64 : i64 to index").unwrap();
    if cols.iter().any(|(_, t)| *t == HirType::Bool) { writeln!(k.out, "    %c0_i8 = arith.constant 0 : i8").unwrap(); }

    let loop_res = if let Some((r, mt)) = &red_info {
        let init = match r.kind { ReductionKind::SumF32 | ReductionKind::SumF64 => "0.0", _ => "0" };
        writeln!(k.out, "    %acc_init = arith.constant {init} : {mt}\n    %loop_res = scf.for %i = %c0 to %n step %c1 iter_args(%acc = %acc_init) -> ({mt}) {{").unwrap();
        Some(("%loop_res".to_string(), mt.clone()))
    } else {
        writeln!(k.out, "    scf.for %i = %c0 to %n step %c1 {{").unwrap();
        None
    };

    let branchless = fl.predicate.is_some() && can_speculate_fused(fl);
    let mut cache: HashMap<u32, String> = HashMap::new();
    let pred = fl.predicate.as_ref().and_then(|p| k.emit_region(p, "      ", &mut cache, None));

    match pred {
        None => {
            if let Some(u) = &fl.update_body { k.emit_region(u, "      ", &mut cache, None); }
            if let Some((r, mt)) = &red_info {
                let term = k.emit_region(&r.expr, "      ", &mut cache, None).unwrap_or_else(|| "%acc".into());
                let nxt = k.emit_reduce_add(r.kind, "%acc", &term, mt, "      ");
                writeln!(k.out, "      scf.yield {nxt} : {mt}").unwrap();
            }
        }
        Some(cond) if branchless => {
            let mut origs: BTreeMap<u32, String> = BTreeMap::new();
            for &wc in &fl.write_cols {
                let v = cache.get(&wc).cloned().unwrap_or_else(|| { let x = k.emit_col_load_raw(wc, "      "); cache.insert(wc, x.clone()); x });
                origs.insert(wc, v);
            }
            let mut deferred: BTreeMap<u32, String> = BTreeMap::new();
            if let Some(u) = &fl.update_body { k.emit_region(u, "      ", &mut cache, Some(&mut deferred)); }
            for (wc, nv) in deferred {
                let mt = mlir_type(&k.col_tys[&wc], structs);
                let sel = k.fresh("msel");
                writeln!(k.out, "      {sel} = arith.select {cond}, {nv}, {} : {mt}", origs[&wc]).unwrap();
                k.emit_col_store_raw(wc, &sel, "      ");
                cache.insert(wc, sel);
            }
            if let Some((r, mt)) = &red_info {
                let term = k.emit_region(&r.expr, "      ", &mut cache, None).unwrap_or_else(|| "%acc".into());
                let masked = k.fresh("mterm");
                writeln!(k.out, "      {masked} = arith.select {cond}, {term}, %acc_init : {mt}").unwrap();
                let nxt = k.emit_reduce_add(r.kind, "%acc", &masked, mt, "      ");
                writeln!(k.out, "      scf.yield {nxt} : {mt}").unwrap();
            }
        }
        Some(cond) => {
            if let Some((r, mt)) = &red_info {
                let acc_if = k.fresh("ifacc");
                writeln!(k.out, "      {acc_if} = scf.if {cond} -> ({mt}) {{").unwrap();
                let mut ic = cache.clone();
                if let Some(u) = &fl.update_body { k.emit_region(u, "        ", &mut ic, None); }
                let term = k.emit_region(&r.expr, "        ", &mut ic, None).unwrap_or_else(|| "%acc".into());
                let sum = k.emit_reduce_add(r.kind, "%acc", &term, mt, "        ");
                writeln!(k.out, "        scf.yield {sum} : {mt}\n      }} else {{\n        scf.yield %acc : {mt}\n      }}\n      scf.yield {acc_if} : {mt}").unwrap();
            } else {
                writeln!(k.out, "      scf.if {cond} {{").unwrap();
                let mut ic = cache.clone();
                if let Some(u) = &fl.update_body { k.emit_region(u, "        ", &mut ic, None); }
                writeln!(k.out, "      }}").unwrap();
            }
        }
    }
    writeln!(k.out, "    }}").unwrap();
    if let Some((res, mt)) = loop_res { writeln!(k.out, "    return {res} : {mt}").unwrap(); } else { writeln!(k.out, "    return").unwrap(); }
    writeln!(k.out, "  }}\n").unwrap();
    k.out
}

/// Emits a multi-step SoA columnar kernel:
/// - When `const_steps` is known (1..=64) and predicate is step-invariant: flat single `scf.for %i`
///   keeping all mutated columns 100% in AVX-512 `zmm` registers across all steps (1 load + 1 store per row!).
/// - Otherwise: cache-tiled `tile -> step -> row %i` loop preserving AVX-512 inner vectorization.
fn emit_outlined_temporal_kernel(
    ksym: &str,
    fl: &FusedLoop,
    cols: &[(u32, HirType)],
    outer_ids: &[OpId],
    const_steps: Option<usize>,
    func: &HirFunction,
    structs: &[StructLayout],
) -> String {
    let mut k = KernelEmitter::new(structs);
    let mut params = vec!["%n_i64: i64".to_string(), "%steps_i64: i64".to_string()];
    for &(c, ref ty) in cols {
        params.push(format!("%p_col{c}: !llvm.ptr {{llvm.noalias}}"));
        k.col_tys.insert(c, ty.clone());
    }
    for (j, &oid) in outer_ids.iter().enumerate() {
        let arg = format!("%outer{j}");
        params.push(format!("{arg}: {}", mlir_type(&func.ops[oid.index()].ty, structs)));
        k.outer_args.insert(oid, arg);
    }
    writeln!(k.out, "  func.func private @{ksym}({}) {{", params.join(", ")).unwrap();
    emit_memref_wrappers(&mut k, cols);
    if cols.is_empty() { writeln!(k.out, "    %c0_i64 = arith.constant 0 : i64").unwrap(); }
    writeln!(k.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %n = arith.index_cast %n_i64 : i64 to index").unwrap();
    if cols.iter().any(|(_, t)| *t == HirType::Bool) { writeln!(k.out, "    %c0_i8 = arith.constant 0 : i8").unwrap(); }

    if let Some(steps) = const_steps {
        writeln!(k.out, "    scf.for %i = %c0 to %n step %c1 {{").unwrap();
        let mut cache: HashMap<u32, String> = HashMap::new();
        let pred = fl.predicate.as_ref().and_then(|p| k.emit_region(p, "      ", &mut cache, None));
        let mut origs: BTreeMap<u32, String> = BTreeMap::new();
        for &wc in &fl.write_cols {
            let v = cache.get(&wc).cloned().unwrap_or_else(|| { let x = k.emit_col_load_raw(wc, "      "); cache.insert(wc, x.clone()); x });
            origs.insert(wc, v);
        }
        let mut final_vals: BTreeMap<u32, String> = BTreeMap::new();
        for _ in 0..steps {
            if let Some(u) = &fl.update_body { k.emit_region(u, "      ", &mut cache, Some(&mut final_vals)); }
        }
        for (wc, nv) in final_vals {
            let out_v = if let Some(cond) = &pred {
                let sel = k.fresh("tsel");
                let mt = mlir_type(&k.col_tys[&wc], structs);
                writeln!(k.out, "      {sel} = arith.select {cond}, {nv}, {} : {mt}", origs[&wc]).unwrap();
                sel
            } else { nv };
            k.emit_col_store_raw(wc, &out_v, "      ");
        }
        writeln!(k.out, "    }}\n    return\n  }}\n").unwrap();
        return k.out;
    }

    writeln!(k.out, "    %c512 = arith.constant 512 : index\n    %has_steps = arith.cmpi sgt, %steps_i64, %c0_i64 : i64\n    scf.if %has_steps {{").unwrap();
    writeln!(k.out, "      %steps = arith.index_cast %steps_i64 : i64 to index\n      scf.for %tile = %c0 to %n step %c512 {{").unwrap();
    writeln!(k.out, "        %t_hi = arith.addi %tile, %c512 : index\n        %t_end = arith.minsi %t_hi, %n : index\n        scf.for %step = %c0 to %steps step %c1 {{").unwrap();
    writeln!(k.out, "          scf.for %i = %tile to %t_end step %c1 {{").unwrap();
    let mut cache: HashMap<u32, String> = HashMap::new();
    let pred = fl.predicate.as_ref().and_then(|p| k.emit_region(p, "            ", &mut cache, None));
    if let Some(cond) = pred {
        let mut origs: BTreeMap<u32, String> = BTreeMap::new();
        for &wc in &fl.write_cols {
            let v = cache.get(&wc).cloned().unwrap_or_else(|| { let x = k.emit_col_load_raw(wc, "            "); cache.insert(wc, x.clone()); x });
            origs.insert(wc, v);
        }
        let mut deferred: BTreeMap<u32, String> = BTreeMap::new();
        if let Some(u) = &fl.update_body { k.emit_region(u, "            ", &mut cache, Some(&mut deferred)); }
        for (wc, nv) in deferred {
            let mt = mlir_type(&k.col_tys[&wc], structs);
            let sel = k.fresh("msel");
            writeln!(k.out, "            {sel} = arith.select {cond}, {nv}, {} : {mt}", origs[&wc]).unwrap();
            k.emit_col_store_raw(wc, &sel, "            ");
        }
    } else if let Some(u) = &fl.update_body {
        k.emit_region(u, "            ", &mut cache, None);
    }
    writeln!(k.out, "          }}\n        }}\n      }}\n    }}\n    return\n  }}\n").unwrap();
    k.out
}

struct KernelEmitter<'a> {
    out: String,
    next_ssa: u32,
    structs: &'a [StructLayout],
    col_memrefs: HashMap<u32, String>,
    col_tys: HashMap<u32, HirType>,
    outer_args: HashMap<OpId, String>,
    local_ssa: HashMap<LocalId, String>,
}

impl<'a> KernelEmitter<'a> {
    fn new(structs: &'a [StructLayout]) -> Self {
        Self {
            out: String::with_capacity(1024), next_ssa: 0, structs,
            col_memrefs: HashMap::new(), col_tys: HashMap::new(),
            outer_args: HashMap::new(), local_ssa: HashMap::new(),
        }
    }
    fn fresh(&mut self, p: &str) -> String { let id = self.next_ssa; self.next_ssa += 1; format!("%{p}{id}") }

    fn emit_col_load_raw(&mut self, c: u32, ind: &str) -> String {
        let (mref, ty) = (self.col_memrefs[&c].clone(), self.col_tys[&c].clone());
        let raw = self.fresh("cl");
        writeln!(self.out, "{ind}{raw} = memref.load {mref}[%i] : memref<?x{}>", mlir_col_memref_elem_type(&ty)).unwrap();
        if ty == HirType::Bool {
            let b = self.fresh("cb");
            writeln!(self.out, "{ind}{b} = arith.cmpi ne, {raw}, %c0_i8 : i8").unwrap();
            b
        } else { raw }
    }

    fn emit_col_store_raw(&mut self, c: u32, val: &str, ind: &str) {
        let (mref, ty) = (self.col_memrefs[&c].clone(), self.col_tys[&c].clone());
        if ty == HirType::Bool {
            let b8 = self.fresh("b8");
            writeln!(self.out, "{ind}{b8} = arith.extui {val} : i1 to i8\n{ind}memref.store {b8}, {mref}[%i] : memref<?xi8>").unwrap();
        } else {
            writeln!(self.out, "{ind}memref.store {val}, {mref}[%i] : memref<?x{}>", mlir_col_memref_elem_type(&ty)).unwrap();
        }
    }

    fn emit_reduce_add(&mut self, kind: ReductionKind, acc: &str, term: &str, mt: &str, ind: &str) -> String {
        let nxt = self.fresh("acc");
        let op = match kind { ReductionKind::SumF32 | ReductionKind::SumF64 => "arith.addf", _ => "arith.addi" };
        writeln!(self.out, "{ind}{nxt} = {op} {acc}, {term} : {mt}").unwrap();
        nxt
    }

    fn emit_region(
        &mut self,
        region: &SubExprRegion,
        ind: &str,
        cache: &mut HashMap<u32, String>,
        mut deferred: Option<&mut BTreeMap<u32, String>>,
    ) -> Option<String> {
        let mut vals: Vec<Option<String>> = vec![None; region.ops.len()];
        for (idx, node) in region.ops.iter().enumerate() {
            vals[idx] = match &node.op {
                HirOp::Nop => None,
                HirOp::RowIndex => { let r = self.fresh("ri"); writeln!(self.out, "{ind}{r} = arith.index_cast %i : index to i64").unwrap(); Some(r) }
                HirOp::OuterRef(o) => self.outer_args.get(o).cloned(),
                HirOp::ConstInt { bits, ty } => {
                    let c = self.fresh("kc");
                    match ty {
                        HirType::I32 | HirType::U32 => writeln!(self.out, "{ind}{c} = arith.constant {} : i32", *bits as i32).unwrap(),
                        _ => writeln!(self.out, "{ind}{c} = arith.constant {} : i64", *bits as i64).unwrap(),
                    }
                    Some(c)
                }
                HirOp::ConstFloat { bits, ty } => {
                    let c = self.fresh("kcf");
                    let is_f32 = *ty == HirType::F32;
                    writeln!(self.out, "{ind}{c} = arith.constant {} : {}", fmt_mlir_float(*bits, is_f32), if is_f32 { "f32" } else { "f64" }).unwrap();
                    Some(c)
                }
                HirOp::ConstBool(b) => { let c = self.fresh("kcb"); writeln!(self.out, "{ind}{c} = arith.constant {b}").unwrap(); Some(c) }
                HirOp::LocalLoad(l) => self.local_ssa.get(l).cloned(),
                HirOp::LocalStore { local, val } => { if let Some(v) = vals[val.index()].clone() { self.local_ssa.insert(*local, v); } None }
                HirOp::ColLoad { col_idx, .. } => {
                    let v = cache.get(col_idx).cloned().unwrap_or_else(|| { let x = self.emit_col_load_raw(*col_idx, ind); cache.insert(*col_idx, x.clone()); x });
                    Some(v)
                }
                HirOp::ColStore { col_idx, val, .. } => {
                    let vv = vals[val.index()].clone().unwrap_or_default();
                    cache.insert(*col_idx, vv.clone());
                    if let Some(dw) = deferred.as_deref_mut() { dw.insert(*col_idx, vv); } else { self.emit_col_store_raw(*col_idx, &vv, ind); }
                    None
                }
                HirOp::Binary { op, lhs, rhs } => {
                    let (lv, rv) = (vals[lhs.index()].clone().unwrap_or_default(), vals[rhs.index()].clone().unwrap_or_default());
                    let out = self.fresh("kb");
                    let inst = fmt_binary_inst(*op, &region.ops[lhs.index()].ty, &lv, &rv, self.structs);
                    writeln!(self.out, "{ind}{out} = {inst}").unwrap();
                    Some(out)
                }
                HirOp::Unary { op, operand } => {
                    let xv = vals[operand.index()].clone().unwrap_or_default();
                    let next = &mut self.next_ssa;
                    Some(emit_unary_inst(&mut self.out, *op, &node.ty, &xv, self.structs, ind, |p| {
                        let id = *next; *next += 1; format!("%k{p}{id}")
                    }))
                }
                HirOp::Select { cond, then_val, else_val } => {
                    let (cv, tv, ev) = (vals[cond.index()].clone().unwrap_or_default(), vals[then_val.index()].clone().unwrap_or_default(), vals[else_val.index()].clone().unwrap_or_default());
                    let out = self.fresh("ksel");
                    writeln!(self.out, "{ind}{out} = arith.select {cv}, {tv}, {ev} : {}", mlir_type(&node.ty, self.structs)).unwrap();
                    Some(out)
                }
                _ => None,
            };
        }
        region.yield_val.and_then(|y| vals.get(y.index()).cloned().flatten())
    }
}

fn can_speculate_fused(fl: &FusedLoop) -> bool {
    if fl.has_cross_row_dep { return false; }
    for r in [fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        for n in &r.ops {
            match &n.op {
                HirOp::Binary { op: HirBinOp::Div | HirBinOp::Mod, lhs, .. } if r.ops.get(lhs.index()).map(|x| x.ty.is_int()).unwrap_or(true) => return false,
                HirOp::Call { .. } | HirOp::ContractAssert { .. } | HirOp::PoolAlloc { .. } | HirOp::PoolFree { .. } | HirOp::TablePush { .. } => return false,
                HirOp::ColLoad { row_idx, .. } | HirOp::ColStore { row_idx, .. } if !matches!(r.ops.get(row_idx.index()).map(|x| &x.op), Some(HirOp::RowIndex)) => return false,
                _ => {}
            }
        }
    }
    true
}

fn collect_fused_outer_refs(fl: &FusedLoop) -> Vec<OpId> {
    let mut set = BTreeSet::new();
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        for n in &r.ops { if let HirOp::OuterRef(o) = n.op { set.insert(o); } }
    }
    set.into_iter().collect()
}

fn collect_address_taken_locals(func: &HirFunction) -> HashSet<LocalId> {
    let mut set = HashSet::new();
    for n in &func.ops {
        match &n.op {
            HirOp::FieldSet { base_local: l, .. } | HirOp::IndexStore { base_local: l, .. }
            | HirOp::PoolAlloc { pool_local: l, .. } | HirOp::PoolFree { pool_local: l, .. }
            | HirOp::TablePush { table_local: l, .. } => { set.insert(*l); }
            HirOp::Call { args, .. } => for a in args { if let Some(l) = a.inout_local { set.insert(l); } },
            HirOp::CountedLoop(cl) => for rn in &cl.body.ops {
                if let HirOp::FieldSet { base_local: l, .. } | HirOp::IndexStore { base_local: l, .. } = rn.op { set.insert(l); }
                if let HirOp::Call { args, .. } = &rn.op { for a in args { if let Some(l) = a.inout_local { set.insert(l); } } }
            },
            _ => {}
        }
    }
    set
}

fn compute_reachable_blocks(func: &HirFunction) -> HashSet<BlockId> {
    let mut vis = HashSet::new();
    if func.blocks.is_empty() { return vis; }
    let mut q = VecDeque::from([BlockId::ENTRY]);
    vis.insert(BlockId::ENTRY);
    while let Some(b) = q.pop_front() {
        for s in func.blocks[b.index()].terminator.successors().into_iter().flatten() {
            if s.index() < func.blocks.len() && vis.insert(s) { q.push_back(s); }
        }
    }
    vis
}

fn compute_op_use_blocks(func: &HirFunction, reachable: &HashSet<BlockId>) -> Vec<HashSet<BlockId>> {
    let mut uses: Vec<HashSet<BlockId>> = vec![HashSet::new(); func.ops.len()];
    for bb in &func.blocks {
        if !reachable.contains(&bb.id) { continue; }
        for &oid in &bb.ops {
            func.ops[oid.index()].op.visit_operands(|u| { if u.index() < uses.len() { uses[u.index()].insert(bb.id); } });
        }
        if let Terminator::Return(Some(v)) | Terminator::CondBranch { cond: v, .. } = bb.terminator {
            if v.index() < uses.len() { uses[v.index()].insert(bb.id); }
        }
    }
    uses
}

fn escape_mlir_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_graphic() && b != b'"' && b != b'\\' { out.push(b as char); }
        else if b == b' ' { out.push(' '); }
        else { write!(out, "\\{:02X}", b).unwrap(); }
    }
    out
}
