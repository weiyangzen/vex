//! Parallel AST -> `VuroHIR` lowering (`std::thread::scope`).
//!
//! Lowers `vuro_frontend::TypedProgram` across modules in parallel into dense
//! `HirFunction` arenas, preserving `pre`/`post` contracts, `inout` MVS attributes,
//! `Pool<T>`, `Arena` scopes, counted `for` loops, and `Table<T>` pipeline chains.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use vuro_frontend::{
    AssignOp, BinOp, Block, BuiltinMethod, CallArg, Effect, ElseBranch, Expr, ExprKind, FnDecl,
    PipelineStage, PrimType, Resolution, Span, Stmt, StructInfo, SymId, TypeId, TypeKind,
    TypedFnInfo, TypedModule, TypedProgram, UnaryOp,
};

use crate::ir::{
    BlockId, CallOperand, CountedLoop, FieldLayout, HirBinOp, HirFnId, HirFunction, HirOp,
    HirPipelineStage, HirType, HirUnaryOp, LocalId, OpEffects, OpId, ParamAttrs, PipelineChain,
    StructLayout, SubExprRegion, Terminator, PRIM_TAG_MASK,
};

#[derive(Debug, Clone)]
pub(crate) struct LowerFnMeta { pub hir_id: HirFnId, pub qualified_name: String, pub effect: Effect }

pub(crate) struct LowerShared<'a> {
    pub program: &'a TypedProgram,
    pub struct_layouts: Vec<StructLayout>,
    pub fn_meta_by_fe: Vec<LowerFnMeta>,
    pub module_fn_slots: Vec<Vec<(usize, HirFnId)>>,
    pub total_fns: usize,
}

impl<'a> LowerShared<'a> {
    pub fn new(program: &'a TypedProgram) -> Self {
        let struct_layouts: Vec<StructLayout> = program.structs.iter().map(|s| lower_struct_layout(program, s)).collect();
        let mut fn_meta_by_fe: Vec<Option<LowerFnMeta>> = vec![None; program.functions.len()];
        let mut module_fn_slots = Vec::with_capacity(program.modules.len());
        let mut next_id = 0u32;

        for tm in &program.modules {
            let mod_path = program.interner.format_path(&tm.path);
            let mut slots = Vec::with_capacity(tm.fn_bodies.len());
            for (local_idx, body_info) in tm.fn_bodies.iter().enumerate() {
                let fe_fid = body_info.fn_id.0 as usize;
                let sig = &program.functions[fe_fid];
                let hir_id = HirFnId(next_id);
                next_id += 1;
                let name = program.resolve_sym(sig.name);
                let qualified_name = if mod_path.is_empty() { name.to_string() } else { format!("{}::{}", mod_path, name) };
                fn_meta_by_fe[fe_fid] = Some(LowerFnMeta { hir_id, qualified_name, effect: sig.effect });
                slots.push((local_idx, hir_id));
            }
            module_fn_slots.push(slots);
        }

        let fn_meta_by_fe = fn_meta_by_fe.into_iter().enumerate().map(|(i, m)| {
            m.unwrap_or_else(|| {
                let sig = &program.functions[i];
                LowerFnMeta { hir_id: HirFnId(i as u32), qualified_name: program.resolve_sym(sig.name).to_string(), effect: sig.effect }
            })
        }).collect();

        Self { program, struct_layouts, fn_meta_by_fe, module_fn_slots, total_fns: next_id as usize }
    }
}

/// Lowers `TypedProgram` into `(Vec<StructLayout>, Vec<HirFunction>)` in parallel.
pub fn lower_program_parallel(program: &TypedProgram, threads: usize) -> (Vec<StructLayout>, Vec<HirFunction>) {
    let shared = LowerShared::new(program);
    let num_mods = program.modules.len();
    let num_threads = threads.max(1).min(num_mods.max(1));
    let fn_slots: Vec<Mutex<Option<HirFunction>>> = (0..shared.total_fns).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..num_threads {
            let (shared_r, slots_r, cur_r) = (&shared, &fn_slots, &cursor);
            scope.spawn(move || loop {
                let m_idx = cur_r.fetch_add(1, Ordering::Relaxed);
                if m_idx >= num_mods { break; }
                let tm = &shared_r.program.modules[m_idx];
                let mod_path = shared_r.program.interner.format_path(&tm.path);
                let mut decls: HashMap<SymId, &FnDecl> = HashMap::with_capacity(tm.ast.functions.len());
                for fd in &tm.ast.functions { decls.entry(fd.name).or_insert(fd); }
                for &(body_idx, hir_id) in &shared_r.module_fn_slots[m_idx] {
                    let body_info = &tm.fn_bodies[body_idx];
                    let sig = &shared_r.program.functions[body_info.fn_id.0 as usize];
                    if let Some(&fd) = decls.get(&sig.name) {
                        *slots_r[hir_id.index()].lock().unwrap() = Some(lower_function(shared_r, tm, &mod_path, hir_id, body_info, fd));
                    }
                }
            });
        }
    });

    let functions = fn_slots.into_iter().map(|s| s.into_inner().unwrap().expect("missing lowered fn")).collect();
    (shared.struct_layouts, functions)
}

fn lower_struct_layout(program: &TypedProgram, s: &StructInfo) -> StructLayout {
    let fields = s.fields.iter().enumerate().map(|(idx, f)| {
        let (size, align) = shallow_size_align(program, f.ty);
        FieldLayout { name: program.resolve_sym(f.name).to_string(), field_index: idx as u32, ty: lower_type(program, f.ty), offset: f.offset, size, align }
    }).collect();
    StructLayout { id: s.id.0, name: program.resolve_sym(s.name).to_string(), fields, size: s.size, align: s.align, is_flat: s.is_flat, is_stack_value: true }
}

fn shallow_size_align(program: &TypedProgram, ty: TypeId) -> (u32, u32) {
    match program.type_kind(ty) {
        TypeKind::Prim(p) => p.size_align(),
        TypeKind::Handle(_) => (8, 8),
        TypeKind::Slice(_) | TypeKind::Arena => (16, 8),
        TypeKind::Table(_) | TypeKind::TableView(_) | TypeKind::Stream(_) | TypeKind::Pool(_) => (24, 8),
        TypeKind::Struct(sid) => { let st = program.struct_info(sid); (st.size, st.align) }
        TypeKind::Option(inner) => { let (s, a) = shallow_size_align(program, inner); let al = a.max(1); ((al + s + al - 1) & !(al - 1), al) }
        TypeKind::Error => (0, 1),
    }
}

pub(crate) fn lower_type(program: &TypedProgram, ty: TypeId) -> HirType {
    match program.type_kind(ty) {
        TypeKind::Prim(PrimType::I32) => HirType::I32, TypeKind::Prim(PrimType::I64) => HirType::I64,
        TypeKind::Prim(PrimType::U32) => HirType::U32, TypeKind::Prim(PrimType::U64) => HirType::U64,
        TypeKind::Prim(PrimType::F32) => HirType::F32, TypeKind::Prim(PrimType::F64) => HirType::F64,
        TypeKind::Prim(PrimType::Bool) => HirType::Bool, TypeKind::Prim(PrimType::Str) => HirType::Str,
        TypeKind::Prim(PrimType::Void) | TypeKind::Error => HirType::Void,
        TypeKind::Arena => HirType::Arena,
        TypeKind::Struct(sid) => HirType::Struct(sid.0),
        TypeKind::Table(i) | TypeKind::TableView(i) => match program.type_kind(i) { TypeKind::Struct(sid) => HirType::SoaTable(sid.0), _ => HirType::SoaTable(0) },
        TypeKind::Stream(i) => lower_type(program, i),
        TypeKind::Pool(i) => HirType::Pool(encode_elem_tag(program, i)),
        TypeKind::Handle(i) => HirType::Handle(encode_elem_tag(program, i)),
        TypeKind::Slice(i) => HirType::Slice(Box::new(lower_type(program, i))),
        TypeKind::Option(i) => HirType::Option(Box::new(lower_type(program, i))),
    }
}

fn encode_elem_tag(program: &TypedProgram, inner: TypeId) -> u32 {
    match program.type_kind(inner) {
        TypeKind::Struct(sid) => sid.0,
        TypeKind::Prim(p) => PRIM_TAG_MASK | (p as u32),
        _ => PRIM_TAG_MASK,
    }
}

/// Active lowering target: either top-level CFG blocks or an active nested `SubExprRegion`.
struct RegionState {
    region: SubExprRegion,
    stage_bind: Option<LocalId>,
    loop_iv: Option<LocalId>,
    outer_cache: HashMap<LocalId, OpId>,
    region_locals: Vec<LocalId>,
    accumulated_effect: Effect,
}

struct FnLowerer<'a> {
    shared: &'a LowerShared<'a>,
    tm: &'a TypedModule,
    fn_info: &'a TypedFnInfo,
    fd: &'a FnDecl,
    hir: HirFunction,
    cur_bb: BlockId,
    arena_locals: Vec<LocalId>,
    post_ret_locals: Vec<LocalId>,
    label_counter: u32,
    active_region: Option<RegionState>,
}

fn lower_function(
    shared: &LowerShared<'_>,
    tm: &TypedModule,
    mod_path: &str,
    hir_id: HirFnId,
    fn_info: &TypedFnInfo,
    fd: &FnDecl,
) -> HirFunction {
    let sig = &shared.program.functions[fn_info.fn_id.0 as usize];
    let name = shared.program.resolve_sym(sig.name).to_string();
    let qualified_name = if mod_path.is_empty() { name.clone() } else { format!("{}::{}", mod_path, name) };

    let mut hir = HirFunction {
        id: hir_id, module_path: mod_path.to_string(), name, qualified_name,
        params: Vec::with_capacity(sig.params.len()),
        ret_type: lower_type(shared.program, sig.ret_type),
        effect: sig.effect,
        locals: Vec::with_capacity(fn_info.locals.len()),
        ops: Vec::with_capacity(32),
        blocks: Vec::with_capacity(4),
        pre_contracts: fd.pre_clauses.len() as u32,
        post_contracts: fd.post_clauses.len() as u32,
    };

    let mut arena_locals = Vec::new();
    for (idx, linfo) in fn_info.locals.iter().enumerate() {
        let is_param = idx < sig.params.len();
        let lty = lower_type(shared.program, linfo.ty);
        let param_attrs = if is_param {
            let tp = &sig.params[idx];
            ParamAttrs { is_inout: tp.is_inout, no_alias: tp.is_inout, writable: tp.is_inout, borrowed: !tp.is_inout && !lty.is_scalar_copy() }
        } else { ParamAttrs::default() };
        let lid = hir.alloc_local(shared.program.resolve_sym(linfo.name), lty.clone(), linfo.is_mut || linfo.is_inout || linfo.is_update_row, is_param, param_attrs);
        if is_param {
            hir.params.push(lid);
            if matches!(lty, HirType::Arena) { arena_locals.push(lid); }
        }
    }

    let entry_bb = hir.push_block("entry");
    let mut lo = FnLowerer {
        shared, tm, fn_info, fd, hir, cur_bb: entry_bb, arena_locals,
        post_ret_locals: Vec::with_capacity(fd.post_clauses.len()),
        label_counter: 0, active_region: None,
    };

    let param_ids = lo.hir.params.clone();
    for &pid in &param_ids {
        let pty = lo.hir.locals[pid.index()].ty.clone();
        let pref = lo.emit_top(pty, OpEffects::PURE, HirOp::ParamRef(pid));
        lo.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: pid, val: pref });
    }
    for al in lo.arena_locals.clone() {
        lo.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::ALLOCATES), HirOp::ArenaEnter { arena_local: al });
    }
    for post in &fd.post_clauses {
        lo.post_ret_locals.push(lo.find_local_by_span(post.ret_bind, post.ret_bind_span));
    }
    for (idx, pre) in fd.pre_clauses.iter().enumerate() {
        let cond = lo.lower_expr(&pre.expr);
        lo.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::MAY_TRAP), HirOp::ContractAssert { is_pre: true, cond, label: format!("pre#{}", idx) });
    }

    lo.lower_block(&fd.body);
    if lo.hir.blocks[lo.cur_bb.index()].terminator == Terminator::Unreachable {
        lo.emit_arena_exits();
        if lo.hir.ret_type == HirType::Void {
            lo.hir.blocks[lo.cur_bb.index()].terminator = Terminator::Return(None);
        }
    }
    lo.hir.rebuild_cfg_edges();
    lo.hir
}

impl<'a> FnLowerer<'a> {
    #[inline] fn emit_top(&mut self, ty: HirType, eff: OpEffects, op: HirOp) -> OpId { self.hir.push_op(self.cur_bb, ty, eff, op) }
    #[inline] fn emit(&mut self, ty: HirType, eff: OpEffects, op: HirOp) -> OpId {
        if let Some(r) = &mut self.active_region { r.region.push_op(ty, eff, op) } else { self.hir.push_op(self.cur_bb, ty, eff, op) }
    }
    #[inline] fn in_region(&self) -> bool { self.active_region.is_some() }
    #[inline] fn is_terminated(&self) -> bool { !self.in_region() && self.hir.blocks[self.cur_bb.index()].terminator != Terminator::Unreachable }
    fn next_block(&mut self, prefix: &str) -> BlockId { let i = self.label_counter; self.label_counter += 1; self.hir.push_block(format!("{}_{}", prefix, i)) }

    fn expr_type(&self, expr: &Expr) -> HirType {
        lower_type(self.shared.program, self.tm.expr_types.get(expr.id.0 as usize).copied().unwrap_or(TypeId::VOID))
    }
    fn expr_res(&self, expr: &Expr) -> Resolution {
        self.tm.expr_resolutions.get(expr.id.0 as usize).copied().unwrap_or(Resolution::None)
    }
    fn find_local_by_span(&self, name: SymId, span: Span) -> LocalId {
        self.fn_info.locals.iter().find(|l| l.name == name && l.decl_span == span)
            .or_else(|| self.fn_info.locals.iter().find(|l| l.name == name))
            .map(|l| LocalId(l.id.0)).unwrap_or(LocalId(0))
    }
    fn emit_arena_exits(&mut self) {
        for al in self.arena_locals.clone().into_iter().rev() {
            self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::FREES), HirOp::ArenaExit { arena_local: al });
        }
    }

    fn lower_into_region<F: FnOnce(&mut Self) -> Option<OpId>>(
        &mut self,
        stage_bind: Option<LocalId>,
        loop_iv: Option<LocalId>,
        f: F,
    ) -> (SubExprRegion, Effect) {
        let prev = self.active_region.replace(RegionState {
            region: SubExprRegion::default(), stage_bind, loop_iv,
            outer_cache: HashMap::new(), region_locals: Vec::new(), accumulated_effect: Effect::Pure,
        });
        let yield_val = f(self);
        let mut st = self.active_region.take().unwrap();
        st.region.yield_val = yield_val;
        self.active_region = prev;
        (st.region, st.accumulated_effect)
    }

    fn lower_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            if self.is_terminated() { break; }
            self.lower_stmt(stmt);
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let { name, name_span, init, .. } => {
                let lid = self.find_local_by_span(*name, *name_span);
                if let Some(r) = &mut self.active_region { r.region_locals.push(lid); }
                let val = self.lower_expr(init);
                if !self.in_region() {
                    let lty = self.hir.locals[lid.index()].ty.clone();
                    if matches!(lty, HirType::Arena) {
                        self.arena_locals.push(lid);
                        self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::ALLOCATES), HirOp::ArenaEnter { arena_local: lid });
                    } else if !self.arena_locals.is_empty() && matches!(lty, HirType::Struct(_) | HirType::Slice(_)) {
                        self.hir.locals[lid.index()].arena_scoped = true;
                    }
                }
                self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: lid, val });
            }
            Stmt::Assign { target, op, value, .. } => self.lower_assign(target, *op, value),
            Stmt::ExprStmt { expr, .. } => { let _ = self.lower_expr(expr); }
            Stmt::If { cond, then_block, else_branch, .. } => {
                if self.in_region() {
                    let cond_op = self.lower_expr(cond);
                    if else_branch.is_none() {
                        if let [Stmt::Assign { target, op, value, .. }] = then_block.stmts.as_slice() {
                            if let (ExprKind::Path(_), Resolution::Local(fe_lid)) = (&target.kind, self.expr_res(target)) {
                                let lid = LocalId(fe_lid.0);
                                let tty = self.expr_type(target);
                                let old = self.emit(tty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(lid));
                                let rhs = self.lower_expr(value);
                                let then_val = assign_binop(*op)
                                    .map(|bop| self.emit(tty.clone(), OpEffects::PURE, HirOp::Binary { op: bop, lhs: old, rhs }))
                                    .unwrap_or(rhs);
                                let sel = self.emit(tty, OpEffects::PURE, HirOp::Select { cond: cond_op, then_val, else_val: old });
                                self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: lid, val: sel });
                                return;
                            }
                        }
                    }
                    self.lower_block(then_block);
                    if let Some(eb) = else_branch {
                        match eb { ElseBranch::ElseIf(n) => self.lower_stmt(n), ElseBranch::ElseBlock(b) => self.lower_block(b) }
                    }
                    return;
                }
                let cond_op = self.lower_expr(cond);
                let (then_bb, else_bb, merge_bb) = (self.next_block("if_then"), self.next_block("if_else"), self.next_block("if_merge"));
                self.hir.blocks[self.cur_bb.index()].terminator = Terminator::CondBranch { cond: cond_op, then_bb, else_bb };
                self.cur_bb = then_bb;
                self.lower_block(then_block);
                if !self.is_terminated() { self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(merge_bb); }
                self.cur_bb = else_bb;
                if let Some(eb) = else_branch {
                    match eb { ElseBranch::ElseIf(n) => self.lower_stmt(n), ElseBranch::ElseBlock(b) => self.lower_block(b) }
                }
                if !self.is_terminated() { self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(merge_bb); }
                self.cur_bb = merge_bb;
            }
            Stmt::While { cond, body, .. } => {
                let (hdr_bb, body_bb, exit_bb) = (self.next_block("while_hdr"), self.next_block("while_body"), self.next_block("while_exit"));
                self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(hdr_bb);
                self.cur_bb = hdr_bb;
                let cond_op = self.lower_expr(cond);
                self.hir.blocks[self.cur_bb.index()].terminator = Terminator::CondBranch { cond: cond_op, then_bb: body_bb, else_bb: exit_bb };
                self.cur_bb = body_bb;
                self.lower_block(body);
                if !self.is_terminated() { self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(hdr_bb); }
                self.cur_bb = exit_bb;
            }
            Stmt::For { var, var_span, start, end, body, .. } => {
                let iv_local = self.find_local_by_span(*var, *var_span);
                let iv_ty = self.hir.locals[iv_local.index()].ty.clone();
                let (start_op, end_op) = (self.lower_expr(start), self.lower_expr(end));
                if !block_has_complex_cfg(body) {
                    let (body_region, loop_eff) = self.lower_into_region(None, Some(iv_local), |this| { this.lower_block(body); None });
                    let eff = Effect::join(self.hir.effect, loop_eff);
                    let cl = CountedLoop {
                        iv_local, iv_ty, start: start_op, end: end_op, body: body_region,
                        read_cols: Vec::new(), write_cols: Vec::new(), has_reduction: false,
                        has_cross_iter_dep: false, effect: eff, parallel_plan: Default::default(),
                    };
                    let bits = OpEffects::from_bits(OpEffects::READS_MEM | OpEffects::WRITES_MEM | OpEffects::CONTROL_FLOW).union(OpEffects::from_effect(eff));
                    self.emit_top(HirType::Void, bits, HirOp::CountedLoop(Box::new(cl)));
                } else {
                    self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: iv_local, val: start_op });
                    let (hdr_bb, body_bb, exit_bb) = (self.next_block("for_hdr"), self.next_block("for_body"), self.next_block("for_exit"));
                    self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(hdr_bb);
                    self.cur_bb = hdr_bb;
                    let cur_iv = self.emit_top(iv_ty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(iv_local));
                    let cond = self.emit_top(HirType::Bool, OpEffects::PURE, HirOp::Binary { op: HirBinOp::Lt, lhs: cur_iv, rhs: end_op });
                    self.hir.blocks[self.cur_bb.index()].terminator = Terminator::CondBranch { cond, then_bb: body_bb, else_bb: exit_bb };
                    self.cur_bb = body_bb;
                    self.lower_block(body);
                    if !self.is_terminated() {
                        let one = self.emit_top(iv_ty.clone(), OpEffects::PURE, HirOp::ConstInt { bits: 1, ty: iv_ty.clone() });
                        let cur2 = self.emit_top(iv_ty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(iv_local));
                        let next = self.emit_top(iv_ty, OpEffects::PURE, HirOp::Binary { op: HirBinOp::Add, lhs: cur2, rhs: one });
                        self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: iv_local, val: next });
                        self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(hdr_bb);
                    }
                    self.cur_bb = exit_bb;
                }
            }
            Stmt::MatchOption { scrutinee, some_var, some_var_span, some_block, none_block, .. } => {
                let opt_val = self.lower_expr(scrutinee);
                let is_some = self.emit_top(HirType::Bool, OpEffects::PURE, HirOp::OptionIsSome(opt_val));
                let (some_bb, none_bb, merge_bb) = (self.next_block("match_some"), self.next_block("match_none"), self.next_block("match_merge"));
                self.hir.blocks[self.cur_bb.index()].terminator = Terminator::CondBranch { cond: is_some, then_bb: some_bb, else_bb: none_bb };
                self.cur_bb = some_bb;
                let some_lid = self.find_local_by_span(*some_var, *some_var_span);
                let inner_ty = self.hir.locals[some_lid.index()].ty.clone();
                let unwrapped = self.emit_top(inner_ty, OpEffects::PURE, HirOp::OptionUnwrap(opt_val));
                self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: some_lid, val: unwrapped });
                self.lower_block(some_block);
                if !self.is_terminated() { self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(merge_bb); }
                self.cur_bb = none_bb;
                self.lower_block(none_block);
                if !self.is_terminated() { self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Jump(merge_bb); }
                self.cur_bb = merge_bb;
            }
            Stmt::Return { value, .. } => {
                let ret_op = value.as_ref().map(|e| self.lower_expr(e));
                if let Some(rv) = ret_op {
                    for (idx, post) in self.fd.post_clauses.iter().enumerate() {
                        let bind_lid = self.post_ret_locals[idx];
                        self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: bind_lid, val: rv });
                        let cond = self.lower_expr(&post.expr);
                        self.emit_top(HirType::Void, OpEffects::from_bits(OpEffects::MAY_TRAP), HirOp::ContractAssert { is_pre: false, cond, label: format!("post#{}", idx) });
                    }
                }
                self.emit_arena_exits();
                self.hir.blocks[self.cur_bb.index()].terminator = Terminator::Return(ret_op);
            }
        }
    }

    fn lower_assign(&mut self, target: &Expr, op: AssignOp, value: &Expr) {
        let rhs = self.lower_expr(value);
        let tty = self.expr_type(target);
        match &target.kind {
            ExprKind::Path(_) => {
                if let Resolution::Local(fe_lid) = self.expr_res(target) {
                    let lid = LocalId(fe_lid.0);
                    let val = if let Some(bop) = assign_binop(op) {
                        let old = self.emit(tty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(lid));
                        self.emit(tty, OpEffects::PURE, HirOp::Binary { op: bop, lhs: old, rhs })
                    } else { rhs };
                    self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::LocalStore { local: lid, val });
                }
            }
            ExprKind::Field { base, field, .. } => {
                if let Some((base_local, struct_id, field_idx)) = self.resolve_field_place(base, *field) {
                    let val = if let Some(bop) = assign_binop(op) {
                        let bv = self.emit(HirType::Struct(struct_id), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(base_local));
                        let old = self.emit(tty.clone(), OpEffects::PURE, HirOp::FieldGet { base: bv, struct_id, field_idx });
                        self.emit(tty, OpEffects::PURE, HirOp::Binary { op: bop, lhs: old, rhs })
                    } else { rhs };
                    self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::FieldSet { base_local, field_idx, val });
                } else if let ExprKind::Index { base: tbl_expr, index } = &base.kind {
                    if let (Resolution::Local(fe_lid), HirType::SoaTable(struct_id)) = (self.expr_res(tbl_expr), self.expr_type(tbl_expr)) {
                        let table_local = LocalId(fe_lid.0);
                        let fname = self.shared.program.resolve_sym(*field);
                        if let Some(col_idx) = self.shared.struct_layouts[struct_id as usize].find_field_idx(fname) {
                            let row_idx = self.lower_expr(index);
                            let val = if let Some(bop) = assign_binop(op) {
                                let old = self.emit(tty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::ColLoad { table_local, soa_table_id: struct_id, col_idx, row_idx });
                                self.emit(tty, OpEffects::PURE, HirOp::Binary { op: bop, lhs: old, rhs })
                            } else { rhs };
                            self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::ColStore { table_local, soa_table_id: struct_id, col_idx, row_idx, val });
                        }
                    }
                }
            }
            ExprKind::Index { base, index } => {
                let idx_op = self.lower_expr(index);
                if let Resolution::Local(fe_lid) = self.expr_res(base) {
                    let base_local = LocalId(fe_lid.0);
                    let val = if let Some(bop) = assign_binop(op) {
                        let bv = self.lower_expr(base);
                        let old = self.emit(tty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::IndexLoad { base: bv, index: idx_op });
                        self.emit(tty, OpEffects::PURE, HirOp::Binary { op: bop, lhs: old, rhs })
                    } else { rhs };
                    self.emit(HirType::Void, OpEffects::from_bits(OpEffects::WRITES_MEM), HirOp::IndexStore { base_local, index: idx_op, val });
                }
            }
            _ => {}
        }
    }

    fn resolve_field_place(&self, base: &Expr, field: SymId) -> Option<(LocalId, u32, u32)> {
        let Resolution::Local(fe_lid) = self.expr_res(base) else { return None };
        let HirType::Struct(struct_id) = self.expr_type(base) else { return None };
        let field_idx = self.shared.struct_layouts[struct_id as usize].find_field_idx(self.shared.program.resolve_sym(field))?;
        Some((LocalId(fe_lid.0), struct_id, field_idx))
    }

    fn lower_expr(&mut self, expr: &Expr) -> OpId {
        let ty = self.expr_type(expr);
        match &expr.kind {
            ExprKind::IntLit { value, .. } => self.emit(ty.clone(), OpEffects::PURE, HirOp::ConstInt { bits: *value, ty }),
            ExprKind::FloatLit { value, .. } => self.emit(ty.clone(), OpEffects::PURE, HirOp::ConstFloat { bits: value.to_bits(), ty }),
            ExprKind::BoolLit(b) => self.emit(HirType::Bool, OpEffects::PURE, HirOp::ConstBool(*b)),
            ExprKind::StrLit(s) => self.emit(HirType::Str, OpEffects::PURE, HirOp::ConstStr(self.shared.program.resolve_sym(*s).to_string())),
            ExprKind::Some(inner) => { let v = self.lower_expr(inner); self.emit(ty, OpEffects::PURE, HirOp::OptionSome(v)) }
            ExprKind::None => self.emit(ty.clone(), OpEffects::PURE, HirOp::ConstNone(ty)),
            ExprKind::Path(_) => match self.expr_res(expr) {
                Resolution::Local(fe_lid) => self.lower_local_read(LocalId(fe_lid.0), ty),
                _ => self.emit(ty, OpEffects::PURE, HirOp::Nop),
            },
            ExprKind::StructLit { fields, .. } => {
                let struct_id = match self.expr_res(expr) { Resolution::Struct(s) => s.0, _ => match ty { HirType::Struct(s) => s, _ => 0 } };
                let mut lf = Vec::with_capacity(fields.len());
                for (fname, _, fexpr) in fields {
                    let fval = self.lower_expr(fexpr);
                    let fidx = self.shared.struct_layouts.get(struct_id as usize)
                        .and_then(|s| s.find_field_idx(self.shared.program.resolve_sym(*fname))).unwrap_or(0);
                    lf.push((fidx, fval));
                }
                lf.sort_by_key(|&(i, _)| i);
                self.emit(HirType::Struct(struct_id), OpEffects::PURE, HirOp::StructInit { struct_id, fields: lf, reuse_token: None, rc_elided: false })
            }
            ExprKind::Unary { op, operand } => { let v = self.lower_expr(operand); self.emit(ty, OpEffects::PURE, HirOp::Unary { op: map_unary(*op), operand: v }) }
            ExprKind::Binary { op, lhs, rhs } => {
                let (l, r) = (self.lower_expr(lhs), self.lower_expr(rhs));
                let eff = if matches!(op, BinOp::Div | BinOp::Mod) && ty.is_int() && !self.in_region() { OpEffects::from_bits(OpEffects::MAY_TRAP) } else { OpEffects::PURE };
                self.emit(ty, eff, HirOp::Binary { op: map_bin(*op), lhs: l, rhs: r })
            }
            ExprKind::Field { base, field, .. } => {
                let b = self.lower_expr(base);
                let struct_id = match self.expr_type(base) { HirType::Struct(s) => s, _ => 0 };
                let field_idx = self.shared.struct_layouts.get(struct_id as usize)
                    .and_then(|s| s.find_field_idx(self.shared.program.resolve_sym(*field))).unwrap_or(0);
                self.emit(ty, OpEffects::PURE, HirOp::FieldGet { base: b, struct_id, field_idx })
            }
            ExprKind::Index { base, index } => {
                let (b, i) = (self.lower_expr(base), self.lower_expr(index));
                self.emit(ty, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::IndexLoad { base: b, index: i })
            }
            ExprKind::Call { args, .. } => self.lower_call(expr, args, ty),
            ExprKind::MethodCall { receiver, args, .. } => self.lower_method_call(expr, receiver, args, ty),
            ExprKind::Pipeline { .. } => if self.in_region() { self.emit(ty, OpEffects::PURE, HirOp::Nop) } else { self.lower_pipeline_chain(expr, ty) },
            ExprKind::Error => self.emit(HirType::Void, OpEffects::PURE, HirOp::Nop),
        }
    }

    fn lower_local_read(&mut self, lid: LocalId, ty: HirType) -> OpId {
        if let Some(r) = &mut self.active_region {
            if r.loop_iv == Some(lid) {
                return r.region.push_op(ty, OpEffects::PURE, HirOp::LoopVar(lid));
            }
            let stay_local = r.stage_bind == Some(lid)
                || r.region_locals.contains(&lid)
                || (r.stage_bind.is_none() && self.hir.locals[lid.index()].is_mut);
            if stay_local {
                return r.region.push_op(ty, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(lid));
            }
            if let Some(&cached) = r.outer_cache.get(&lid) { return cached; }
            let outer_op = self.hir.push_op(self.cur_bb, ty.clone(), OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(lid));
            let reg_op = r.region.push_op(ty, OpEffects::PURE, HirOp::OuterRef(outer_op));
            r.outer_cache.insert(lid, reg_op);
            return reg_op;
        }
        self.emit_top(ty, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::LocalLoad(lid))
    }

    fn lower_call(&mut self, expr: &Expr, args: &[CallArg], ret_ty: HirType) -> OpId {
        let (callee, callee_name, effect) = match self.expr_res(expr) {
            Resolution::Fn(fe_fid) => {
                let m = &self.shared.fn_meta_by_fe[fe_fid.0 as usize];
                (m.hir_id, m.qualified_name.clone(), m.effect)
            }
            _ => (HirFnId(0), "<unknown>".into(), Effect::Pure),
        };
        if let Some(r) = &mut self.active_region { r.accumulated_effect = Effect::join(r.accumulated_effect, effect); }
        let mut lowered_args = Vec::with_capacity(args.len());
        let mut has_inout = false;
        for a in args {
            let val = self.lower_expr(&a.expr);
            let (inout_local, inout_field) = if a.is_inout {
                has_inout = true;
                match &a.expr.kind {
                    ExprKind::Path(_) => match self.expr_res(&a.expr) { Resolution::Local(l) => (Some(LocalId(l.0)), None), _ => (None, None) },
                    ExprKind::Field { base, field, .. } => self.resolve_field_place(base, *field).map(|(l, _, f)| (Some(l), Some(f))).unwrap_or((None, None)),
                    _ => (None, None),
                }
            } else { (None, None) };
            lowered_args.push(CallOperand { val, inout_local, inout_field });
        }
        let mut eff = OpEffects::from_effect(effect);
        if has_inout { eff = eff.union(OpEffects::from_bits(OpEffects::READS_MEM | OpEffects::WRITES_MEM | OpEffects::NO_ALIAS_WRITE)); }
        self.emit(ret_ty, eff, HirOp::Call { callee, callee_name, args: lowered_args, effect })
    }

    fn lower_method_call(&mut self, expr: &Expr, receiver: &Expr, args: &[CallArg], ret_ty: HirType) -> OpId {
        let Resolution::Builtin(builtin) = self.expr_res(expr) else { return self.emit(ret_ty, OpEffects::PURE, HirOp::Nop) };
        let recv_local = match self.expr_res(receiver) { Resolution::Local(l) => LocalId(l.0), _ => LocalId(0) };
        match builtin {
            BuiltinMethod::PoolAlloc => {
                let struct_id = match self.expr_type(receiver) { HirType::Pool(s) => s, _ => 0 };
                let val = args.first().map(|a| self.lower_expr(&a.expr)).unwrap_or(OpId::INVALID);
                self.emit(ret_ty, OpEffects::from_bits(OpEffects::ALLOCATES | OpEffects::WRITES_MEM), HirOp::PoolAlloc { pool_local: recv_local, struct_id, val, reuse_token: None })
            }
            BuiltinMethod::PoolGet => {
                let (pool, handle) = (self.lower_expr(receiver), args.first().map(|a| self.lower_expr(&a.expr)).unwrap_or(OpId::INVALID));
                self.emit(ret_ty, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::PoolGet { pool, handle })
            }
            BuiltinMethod::PoolFree => {
                let handle = args.first().map(|a| self.lower_expr(&a.expr)).unwrap_or(OpId::INVALID);
                self.emit(HirType::Bool, OpEffects::from_bits(OpEffects::FREES | OpEffects::WRITES_MEM), HirOp::PoolFree { pool_local: recv_local, handle })
            }
            BuiltinMethod::PoolLen => { let p = self.lower_expr(receiver); self.emit(HirType::U64, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::PoolLen(p)) }
            BuiltinMethod::TablePush => {
                let row_val = args.first().map(|a| self.lower_expr(&a.expr)).unwrap_or(OpId::INVALID);
                self.emit(HirType::Void, OpEffects::from_bits(OpEffects::ALLOCATES | OpEffects::WRITES_MEM), HirOp::TablePush { table_local: recv_local, row_val })
            }
            BuiltinMethod::TableLen => { let t = self.lower_expr(receiver); self.emit(HirType::U64, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::TableLen(t)) }
            BuiltinMethod::TableGet => {
                let (table, row_idx) = (self.lower_expr(receiver), args.first().map(|a| self.lower_expr(&a.expr)).unwrap_or(OpId::INVALID));
                self.emit(ret_ty, OpEffects::from_bits(OpEffects::READS_MEM), HirOp::TableGet { table, row_idx })
            }
            BuiltinMethod::SliceLen => { let s = self.lower_expr(receiver); self.emit(HirType::U64, OpEffects::PURE, HirOp::SliceLen(s)) }
        }
    }

    fn lower_pipeline_chain(&mut self, expr: &Expr, result_ty: HirType) -> OpId {
        let mut stages_rev = Vec::new();
        let mut cur = expr;
        while let ExprKind::Pipeline { receiver, stage } = &cur.kind { stages_rev.push(stage); cur = receiver; }
        stages_rev.reverse();

        let table_local = match self.expr_res(cur) { Resolution::Local(l) => LocalId(l.0), _ => LocalId(0) };
        let struct_id = match self.expr_type(cur) { HirType::SoaTable(s) => s, _ => 0 };
        let table_op = self.lower_expr(cur);
        let mut hir_stages = Vec::with_capacity(stages_rev.len());
        let mut writes = false;

        for st in stages_rev {
            match st {
                PipelineStage::Where { bind, bind_span, pred } => {
                    let row_bind = self.find_local_by_span(*bind, *bind_span);
                    let (reg, _) = self.lower_into_region(Some(row_bind), None, |this| Some(this.lower_expr(pred)));
                    hir_stages.push(HirPipelineStage::Where { row_bind, pred: reg });
                }
                PipelineStage::Update { bind, bind_span, body } => {
                    writes = true;
                    let row_bind = self.find_local_by_span(*bind, *bind_span);
                    let (reg, _) = self.lower_into_region(Some(row_bind), None, |this| { this.lower_block(body); None });
                    hir_stages.push(HirPipelineStage::Update { row_bind, body: reg });
                }
                PipelineStage::Map { bind, bind_span, expr: mexpr } => {
                    let elem_bind = self.find_local_by_span(*bind, *bind_span);
                    let (elem_ty, out_ty) = (self.hir.locals[elem_bind.index()].ty.clone(), self.expr_type(mexpr));
                    let (reg, _) = self.lower_into_region(Some(elem_bind), None, |this| Some(this.lower_expr(mexpr)));
                    hir_stages.push(HirPipelineStage::Map { elem_bind, elem_ty, out_ty, expr: reg });
                }
                PipelineStage::Sum { bind, bind_span, expr: sexpr } => {
                    let elem_bind = self.find_local_by_span(*bind, *bind_span);
                    let (elem_ty, result_ty) = (self.hir.locals[elem_bind.index()].ty.clone(), self.expr_type(sexpr));
                    let (reg, _) = self.lower_into_region(Some(elem_bind), None, |this| Some(this.lower_expr(sexpr)));
                    hir_stages.push(HirPipelineStage::Sum { elem_bind, elem_ty, result_ty, expr: reg });
                }
                PipelineStage::Count => hir_stages.push(HirPipelineStage::Count),
            }
        }

        let eff = OpEffects::from_bits(
            OpEffects::READS_MEM | OpEffects::COMMUTATIVE_PURE | if writes { OpEffects::WRITES_MEM | OpEffects::NO_ALIAS_WRITE } else { 0 },
        );
        self.emit_top(result_ty, eff, HirOp::PipelineChain(Box::new(PipelineChain {
            table_local, table_op, struct_id, soa_table_id: struct_id, stages: hir_stages,
        })))
    }
}

fn block_has_complex_cfg(b: &Block) -> bool { b.stmts.iter().any(stmt_has_complex_cfg) }
fn stmt_has_complex_cfg(s: &Stmt) -> bool {
    match s {
        Stmt::Return { .. } | Stmt::While { .. } | Stmt::For { .. } | Stmt::MatchOption { .. } => true,
        Stmt::If { then_block, else_branch, .. } => block_has_complex_cfg(then_block) || match else_branch {
            Some(ElseBranch::ElseBlock(b)) => block_has_complex_cfg(b),
            Some(ElseBranch::ElseIf(n)) => stmt_has_complex_cfg(n),
            None => false,
        },
        _ => false,
    }
}

#[inline] fn assign_binop(op: AssignOp) -> Option<HirBinOp> {
    match op { AssignOp::Eq => None, AssignOp::AddEq => Some(HirBinOp::Add), AssignOp::SubEq => Some(HirBinOp::Sub), AssignOp::MulEq => Some(HirBinOp::Mul), AssignOp::DivEq => Some(HirBinOp::Div) }
}
#[inline] fn map_unary(op: UnaryOp) -> HirUnaryOp {
    match op { UnaryOp::Neg => HirUnaryOp::Neg, UnaryOp::Not => HirUnaryOp::Not, UnaryOp::BitNot => HirUnaryOp::BitNot }
}
#[inline] fn map_bin(op: BinOp) -> HirBinOp {
    match op {
        BinOp::Add => HirBinOp::Add, BinOp::Sub => HirBinOp::Sub, BinOp::Mul => HirBinOp::Mul, BinOp::Div => HirBinOp::Div, BinOp::Mod => HirBinOp::Mod,
        BinOp::Eq => HirBinOp::Eq, BinOp::Ne => HirBinOp::Ne, BinOp::Lt => HirBinOp::Lt, BinOp::Le => HirBinOp::Le, BinOp::Gt => HirBinOp::Gt, BinOp::Ge => HirBinOp::Ge,
        BinOp::And => HirBinOp::And, BinOp::Or => HirBinOp::Or, BinOp::BitAnd => HirBinOp::BitAnd, BinOp::BitOr => HirBinOp::BitOr,
        BinOp::BitXor => HirBinOp::BitXor, BinOp::Shl => HirBinOp::Shl, BinOp::Shr => HirBinOp::Shr,
    }
}
