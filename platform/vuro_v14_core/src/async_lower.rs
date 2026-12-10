// SPDX-License-Identifier: Apache-2.0
//! Stackless `async/await` state-machine compiler, exact union frame packer,
//! no-borrow-across-await verifier, LIFO cancel-drop planner, deterministic poll
//! executor, and live `vuro_async_net_tls::NetReactor` completion bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use vuro_async_net_tls::{NetReactor, NetTlsError, ReactorBackendKind, ReactorCompletion, ReactorOpKind};

use crate::adt_match::discriminant_bytes;
use crate::types::{align_up, DiagV14, EffectRow, LayoutInfo, Span, Ty};

const MAX_POLL_STEPS: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncLocal { pub id: u16, pub name: String, pub ty: Ty, pub size: u32, pub align: u32, pub needs_drop: bool }

impl AsyncLocal {
    pub fn new(id: u16, name: impl Into<String>, ty: Ty, needs_drop: bool) -> Self {
        let lay = ty.builtin_layout().unwrap_or(LayoutInfo::PTR);
        Self { id, name: name.into(), ty, size: lay.size, align: lay.align, needs_drop }
    }
    pub fn sized(id: u16, name: impl Into<String>, ty: Ty, size: u32, align: u32, needs_drop: bool) -> Self {
        Self { id, name: name.into(), ty, size, align: align.max(1), needs_drop }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwaitOpKind {
    Ready(i64),
    PendingToken(u64),
    ReactorNop { user_data: u64 },
    ReactorTimer { timer_id: u64, duration_ns: u64, user_data: u64 },
}

impl AwaitOpKind {
    pub const fn token(self) -> u64 {
        match self {
            Self::Ready(_) => 0,
            Self::PendingToken(t) | Self::ReactorNop { user_data: t } | Self::ReactorTimer { user_data: t, .. } => t,
        }
    }
    pub const fn reactor_op_byte(self) -> u8 {
        match self {
            Self::Ready(_) => 0,
            Self::PendingToken(_) => ReactorOpKind::PollRead as u8,
            Self::ReactorNop { .. } => ReactorOpKind::Nop as u8,
            Self::ReactorTimer { .. } => ReactorOpKind::Timer as u8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncStmt {
    AssignConst { dst: u16, value: i64 },
    CopyLocal { dst: u16, src: u16 },
    AddLocal { dst: u16, lhs: u16, rhs: u16 },
    SubConst { dst: u16, delta: i64 },
    InitResource { dst: u16, tag: u32 },
    DropLocal { local: u16 },
    BorrowLocal { dst_ref: u16, src: u16, mutable: bool },
    EndBorrow { dst_ref: u16 },
    Await { yield_id: u32, op: AwaitOpKind, result_dst: Option<u16>, live_after: Vec<u16> },
    IfNonZero { cond: u16, then_body: Vec<AsyncStmt>, else_body: Vec<AsyncStmt> },
    Loop { cond: u16, max_iters: u32, step_dec: u16, body: Vec<AsyncStmt> },
    Return(Option<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncFnIr {
    pub name: String, pub params: Vec<AsyncLocal>, pub locals: Vec<AsyncLocal>,
    pub ret_ty: Ty, pub effects: EffectRow, pub body: Vec<AsyncStmt>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedSlot { pub local_id: u16, pub name: String, pub offset: u32, pub size: u32, pub align: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropEntry { pub local_id: u16, pub name: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateKind {
    Start,
    Suspended {
        yield_id: u32, op_template: AwaitOpKind, result_dst: Option<u16>, resume_block: usize,
        saved_locals: Vec<SavedSlot>, state_payload_size: u32, state_payload_align: u32, drop_order: Vec<DropEntry>,
    },
    Done,
    Poisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineState { pub id: u32, pub label: String, pub kind: StateKind }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOp {
    AssignConst { dst: u16, value: i64 },
    CopyLocal { dst: u16, src: u16 },
    AddLocal { dst: u16, lhs: u16, rhs: u16 },
    SubConst { dst: u16, delta: i64 },
    InitResource { dst: u16, tag: u32 },
    DropLocal { local: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockTerm {
    Jump(usize),
    Branch { cond: u16, then_block: usize, else_block: usize },
    LoopGuard { loop_id: usize, cond: u16, max_iters: u32, body_block: usize, exit_block: usize },
    Suspend { state_id: u32, yield_id: u32, op: AwaitOpKind, result_dst: Option<u16>, resume_block: usize },
    Return(Option<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock { pub ops: Vec<BlockOp>, pub term: BlockTerm }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMachineIr {
    pub fn_name: String, pub param_ids: Vec<u16>, pub discriminant_bytes: u32, pub payload_offset: u32,
    pub max_state_payload: u32, pub frame_size: u32, pub frame_align: u32, pub unpacked_sum_size: u32,
    pub done_state: u32, pub poisoned_state: u32, pub states: Vec<MachineState>, pub blocks: Vec<BasicBlock>,
}

impl StateMachineIr {
    pub fn suspended_count(&self) -> usize {
        self.states.iter().filter(|s| matches!(s.kind, StateKind::Suspended { .. })).count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncLowerError {
    BorrowAcrossAwait { fn_name: String, yield_id: u32, local_name: String, source_name: Option<String>, span: Span },
    DuplicateYieldId { fn_name: String, yield_id: u32, span: Span },
    UnknownLocal { fn_name: String, local_id: u16, span: Span },
    DuplicateLocal { fn_name: String, local_id: u16, span: Span },
    MissingAsyncEffect { fn_name: String, found: EffectRow, span: Span },
    InvalidTimerId { fn_name: String, yield_id: u32, span: Span },
}

impl AsyncLowerError {
    pub fn to_diag(&self) -> DiagV14 {
        match self {
            Self::BorrowAcrossAwait { fn_name, yield_id, local_name, source_name, span } => {
                let src = source_name.as_deref().map(|s| format!(" borrowing `{s}`")).unwrap_or_default();
                DiagV14::error("E1451", format!("async fn `{fn_name}` holds borrowed local `{local_name}`{src} across await #{yield_id}"), *span, format!("release with `drop({local_name})` before `await` or store `Handle<T>`"))
            }
            Self::DuplicateYieldId { fn_name, yield_id, span } => DiagV14::error("E1452", format!("async fn `{fn_name}` duplicates await yield id #{yield_id}"), *span, "assign a unique `yield_id` per `await`"),
            Self::UnknownLocal { fn_name, local_id, span } => DiagV14::error("E1453", format!("async fn `{fn_name}` references unknown local #{local_id}"), *span, "declare the local before use"),
            Self::MissingAsyncEffect { fn_name, found, span } => DiagV14::error("E1454", format!("async fn `{fn_name}` awaits without `async_io` in `{found}`"), *span, format!("add `async_io` to `async fn {fn_name}`")),
            Self::InvalidTimerId { fn_name, yield_id, span } => DiagV14::error("E1455", format!("async fn `{fn_name}` await #{yield_id} uses timer_id=0"), *span, "use a non-zero positive `timer_id`"),
            Self::DuplicateLocal { fn_name, local_id, span } => DiagV14::error("E1456", format!("async fn `{fn_name}` declares duplicate local #{local_id}"), *span, "assign unique numeric IDs to async locals"),
        }
    }
}

impl fmt::Display for AsyncLowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.to_diag()) }
}

fn contains_await(stmts: &[AsyncStmt]) -> bool {
    stmts.iter().any(|s| match s {
        AsyncStmt::Await { .. } => true,
        AsyncStmt::IfNonZero { then_body, else_body, .. } => contains_await(then_body) || contains_await(else_body),
        AsyncStmt::Loop { body, .. } => contains_await(body),
        _ => false,
    })
}

fn live_before_slice(stmts: &[AsyncStmt], out: &BTreeSet<u16>) -> BTreeSet<u16> {
    let mut live = out.clone();
    for stmt in stmts.iter().rev() {
        match stmt {
            AsyncStmt::AssignConst { dst, .. } | AsyncStmt::InitResource { dst, .. } => { live.remove(dst); }
            AsyncStmt::CopyLocal { dst, src } => { live.remove(dst); live.insert(*src); }
            AsyncStmt::AddLocal { dst, lhs, rhs } => { live.remove(dst); live.insert(*lhs); live.insert(*rhs); }
            AsyncStmt::SubConst { dst, .. } => { live.insert(*dst); }
            AsyncStmt::BorrowLocal { dst_ref, src, .. } => { live.remove(dst_ref); live.insert(*src); }
            AsyncStmt::Await { result_dst, live_after, .. } => {
                if let Some(d) = result_dst { live.remove(d); }
                live.extend(live_after.iter().copied());
            }
            AsyncStmt::IfNonZero { cond, then_body, else_body } => {
                let mut m = live_before_slice(then_body, &live);
                m.extend(live_before_slice(else_body, &live));
                m.insert(*cond);
                live = m;
            }
            AsyncStmt::Loop { cond, step_dec, body, .. } => {
                live.extend([*cond, *step_dec]);
                for _ in 0..8 {
                    let prev = live.len();
                    let next = live_before_slice(body, &live);
                    live.extend(next);
                    if live.len() == prev { break; }
                }
            }
            AsyncStmt::Return(v) => { live.clear(); if let Some(id) = v { live.insert(*id); } }
            AsyncStmt::DropLocal { .. } | AsyncStmt::EndBorrow { .. } => {}
        }
    }
    live
}

#[derive(Clone, Default)]
struct FlowState { active_borrows: BTreeMap<u16, u16>, init_resources: Vec<u16> }

struct LowerCtx<'a> {
    fn_name: &'a str, span: Span, locals: BTreeMap<u16, &'a AsyncLocal>,
    seen_yields: BTreeSet<u32>, states: Vec<MachineState>, blocks: Vec<BasicBlock>,
    next_loop_id: usize, errs: Vec<AsyncLowerError>,
}

impl<'a> LowerCtx<'a> {
    fn new_block(&mut self) -> usize {
        self.blocks.push(BasicBlock { ops: Vec::new(), term: BlockTerm::Return(None) });
        self.blocks.len() - 1
    }

    fn check_ids(&mut self, ids: &[u16]) {
        for &id in ids {
            if !self.locals.contains_key(&id) {
                self.errs.push(AsyncLowerError::UnknownLocal { fn_name: self.fn_name.into(), local_id: id, span: self.span });
            }
        }
    }

    fn pack_slots(&self, ids: &BTreeSet<u16>) -> (Vec<SavedSlot>, u32, u32) {
        let mut items: Vec<&AsyncLocal> = ids.iter().filter_map(|id| self.locals.get(id).copied()).collect();
        items.sort_by(|a, b| b.align.cmp(&a.align).then_with(|| a.id.cmp(&b.id)));
        let (mut off, mut max_a, mut slots) = (0u32, 1u32, Vec::with_capacity(items.len()));
        for loc in items {
            let a = loc.align.max(1);
            off = align_up(off, a).unwrap_or(u32::MAX);
            slots.push(SavedSlot { local_id: loc.id, name: loc.name.clone(), offset: off, size: loc.size, align: a });
            off = off.saturating_add(loc.size);
            max_a = max_a.max(a);
        }
        (slots, align_up(off, max_a).unwrap_or(off), max_a)
    }

    fn lower_stmts(&mut self, stmts: &[AsyncStmt], mut cur: usize, cont: Option<usize>, live_out: &BTreeSet<u16>, flow: &mut FlowState) -> (usize, bool) {
        let mut term = false;
        for (idx, stmt) in stmts.iter().enumerate() {
            if term { break; }
            let tail = &stmts[idx + 1..];
            match stmt {
                AsyncStmt::AssignConst { dst, value } => { self.check_ids(&[*dst]); self.blocks[cur].ops.push(BlockOp::AssignConst { dst: *dst, value: *value }); }
                AsyncStmt::CopyLocal { dst, src } => { self.check_ids(&[*dst, *src]); self.blocks[cur].ops.push(BlockOp::CopyLocal { dst: *dst, src: *src }); }
                AsyncStmt::AddLocal { dst, lhs, rhs } => { self.check_ids(&[*dst, *lhs, *rhs]); self.blocks[cur].ops.push(BlockOp::AddLocal { dst: *dst, lhs: *lhs, rhs: *rhs }); }
                AsyncStmt::SubConst { dst, delta } => { self.check_ids(&[*dst]); self.blocks[cur].ops.push(BlockOp::SubConst { dst: *dst, delta: *delta }); }
                AsyncStmt::InitResource { dst, tag } => {
                    self.check_ids(&[*dst]);
                    flow.init_resources.retain(|id| id != dst);
                    flow.init_resources.push(*dst);
                    self.blocks[cur].ops.push(BlockOp::InitResource { dst: *dst, tag: *tag });
                }
                AsyncStmt::DropLocal { local } => {
                    self.check_ids(&[*local]);
                    flow.active_borrows.remove(local);
                    flow.init_resources.retain(|id| id != local);
                    self.blocks[cur].ops.push(BlockOp::DropLocal { local: *local });
                }
                AsyncStmt::BorrowLocal { dst_ref, src, .. } => { self.check_ids(&[*dst_ref, *src]); flow.active_borrows.insert(*dst_ref, *src); }
                AsyncStmt::EndBorrow { dst_ref } => { self.check_ids(&[*dst_ref]); flow.active_borrows.remove(dst_ref); }
                AsyncStmt::Await { yield_id, op, result_dst, live_after } => {
                    if !self.seen_yields.insert(*yield_id) {
                        self.errs.push(AsyncLowerError::DuplicateYieldId { fn_name: self.fn_name.into(), yield_id: *yield_id, span: self.span });
                    }
                    if matches!(op, AwaitOpKind::ReactorTimer { timer_id: 0, .. }) {
                        self.errs.push(AsyncLowerError::InvalidTimerId { fn_name: self.fn_name.into(), yield_id: *yield_id, span: self.span });
                    }
                    if let Some(d) = result_dst { self.check_ids(&[*d]); }
                    self.check_ids(live_after);
                    let mut live_set = live_before_slice(tail, live_out);
                    if let Some(d) = result_dst { live_set.remove(d); }
                    live_set.extend(live_after.iter().copied());
                    for rid in &flow.init_resources {
                        if self.locals.get(rid).is_some_and(|l| l.needs_drop) { live_set.insert(*rid); }
                    }
                    let mut seen_b = BTreeSet::new();
                    for (&rid, &sid) in &flow.active_borrows {
                        seen_b.insert(rid);
                        self.errs.push(AsyncLowerError::BorrowAcrossAwait {
                            fn_name: self.fn_name.into(), yield_id: *yield_id, span: self.span,
                            local_name: self.locals.get(&rid).map_or_else(|| format!("_{rid}"), |l| l.name.clone()),
                            source_name: self.locals.get(&sid).map(|l| l.name.clone()),
                        });
                    }
                    for &id in &live_set {
                        if !seen_b.contains(&id) {
                            if let Some(loc) = self.locals.get(&id).filter(|l| l.ty.is_borrowed()) {
                                self.errs.push(AsyncLowerError::BorrowAcrossAwait {
                                    fn_name: self.fn_name.into(), yield_id: *yield_id, span: self.span,
                                    local_name: loc.name.clone(), source_name: None,
                                });
                            }
                        }
                    }
                    let (saved_locals, state_payload_size, state_payload_align) = self.pack_slots(&live_set);
                    let drop_order = flow.init_resources.iter().rev()
                        .filter_map(|id| self.locals.get(id).filter(|l| l.needs_drop).map(|l| DropEntry { local_id: l.id, name: l.name.clone() }))
                        .collect();
                    let state_id = self.states.len() as u32;
                    let resume_block = self.new_block();
                    self.states.push(MachineState {
                        id: state_id, label: format!("State{state_id}_Suspended_y{yield_id}"),
                        kind: StateKind::Suspended {
                            yield_id: *yield_id, op_template: *op, result_dst: *result_dst, resume_block,
                            saved_locals, state_payload_size, state_payload_align, drop_order,
                        },
                    });
                    self.blocks[cur].term = BlockTerm::Suspend { state_id, yield_id: *yield_id, op: *op, result_dst: *result_dst, resume_block };
                    cur = resume_block;
                }
                AsyncStmt::IfNonZero { cond, then_body, else_body } => {
                    self.check_ids(&[*cond]);
                    let after = live_before_slice(tail, live_out);
                    let (tb, eb, jb) = (self.new_block(), self.new_block(), self.new_block());
                    self.blocks[cur].term = BlockTerm::Branch { cond: *cond, then_block: tb, else_block: eb };
                    let (mut tf, mut ef) = (flow.clone(), flow.clone());
                    let (_, tt) = self.lower_stmts(then_body, tb, Some(jb), &after, &mut tf);
                    let (_, et) = self.lower_stmts(else_body, eb, Some(jb), &after, &mut ef);
                    flow.active_borrows = tf.active_borrows;
                    flow.active_borrows.extend(ef.active_borrows);
                    flow.init_resources = tf.init_resources;
                    for r in ef.init_resources { if !flow.init_resources.contains(&r) { flow.init_resources.push(r); } }
                    if tt && et { term = true; } else { cur = jb; }
                }
                AsyncStmt::Loop { cond, max_iters, step_dec, body } => {
                    self.check_ids(&[*cond, *step_dec]);
                    let mut loop_live = live_before_slice(tail, live_out);
                    loop_live.extend([*cond, *step_dec]);
                    loop_live.extend(live_before_slice(body, &loop_live));
                    let loop_id = self.next_loop_id;
                    self.next_loop_id += 1;
                    let (hb, bb, eb) = (self.new_block(), self.new_block(), self.new_block());
                    self.blocks[cur].term = BlockTerm::Jump(hb);
                    self.blocks[hb].term = BlockTerm::LoopGuard { loop_id, cond: *cond, max_iters: *max_iters, body_block: bb, exit_block: eb };
                    let (end_b, bt) = self.lower_stmts(body, bb, None, &loop_live, flow);
                    if !bt {
                        self.blocks[end_b].ops.push(BlockOp::SubConst { dst: *step_dec, delta: 1 });
                        self.blocks[end_b].term = BlockTerm::Jump(hb);
                    }
                    cur = eb;
                }
                AsyncStmt::Return(v) => {
                    if let Some(id) = v { self.check_ids(&[*id]); }
                    self.blocks[cur].term = BlockTerm::Return(*v);
                    term = true;
                }
            }
        }
        if !term { self.blocks[cur].term = cont.map_or(BlockTerm::Return(None), BlockTerm::Jump); }
        (cur, term)
    }
}

/// Lowers `AsyncFnIr` into an explicit zero-GC finite `StateMachineIr` packing disjoint states.
pub fn lower_async_fn(ir: &AsyncFnIr) -> Result<StateMachineIr, Vec<AsyncLowerError>> {
    let (mut locals, mut errs, mut u_off, mut u_align) = (BTreeMap::new(), Vec::new(), 0u32, 1u32);
    for loc in ir.params.iter().chain(&ir.locals) {
        if locals.insert(loc.id, loc).is_some() {
            errs.push(AsyncLowerError::DuplicateLocal { fn_name: ir.name.clone(), local_id: loc.id, span: ir.span });
        }
        let a = loc.align.max(1);
        u_off = align_up(u_off, a).unwrap_or(u32::MAX).saturating_add(loc.size);
        u_align = u_align.max(a);
    }
    let unpacked_sum_size = align_up(u_off, u_align).unwrap_or(u_off);
    if contains_await(&ir.body) && !ir.effects.contains(EffectRow::ASYNC_IO) {
        errs.push(AsyncLowerError::MissingAsyncEffect { fn_name: ir.name.clone(), found: ir.effects, span: ir.span });
    }
    let mut ctx = LowerCtx {
        fn_name: &ir.name, span: ir.span, locals, seen_yields: BTreeSet::new(), next_loop_id: 0, errs,
        states: vec![MachineState { id: 0, label: "State0_Start".into(), kind: StateKind::Start }],
        blocks: vec![BasicBlock { ops: Vec::new(), term: BlockTerm::Return(None) }],
    };
    let mut flow = FlowState {
        active_borrows: BTreeMap::new(),
        init_resources: ir.params.iter().filter(|p| p.needs_drop).map(|p| p.id).collect(),
    };
    ctx.lower_stmts(&ir.body, 0, None, &BTreeSet::new(), &mut flow);
    if !ctx.errs.is_empty() { return Err(ctx.errs); }

    let done_state = ctx.states.len() as u32;
    ctx.states.push(MachineState { id: done_state, label: "StateDone".into(), kind: StateKind::Done });
    let poisoned_state = ctx.states.len() as u32;
    ctx.states.push(MachineState { id: poisoned_state, label: "StatePoisoned".into(), kind: StateKind::Poisoned });
    let disc = discriminant_bytes(ctx.states.len());
    let (mut max_payload, mut max_align) = (0u32, 1u32);
    for st in &ctx.states {
        if let StateKind::Suspended { state_payload_size, state_payload_align, .. } = st.kind {
            max_payload = max_payload.max(state_payload_size);
            max_align = max_align.max(state_payload_align);
        }
    }
    let frame_align = disc.max(1).max(max_align);
    let payload_offset = align_up(disc, max_align).unwrap_or(disc);
    let raw = payload_offset.saturating_add(max_payload);
    Ok(StateMachineIr {
        fn_name: ir.name.clone(), param_ids: ir.params.iter().map(|p| p.id).collect(),
        discriminant_bytes: disc, payload_offset, max_state_payload: max_payload,
        frame_size: align_up(raw, frame_align).unwrap_or(raw), frame_align, unpacked_sum_size,
        done_state, poisoned_state, states: ctx.states, blocks: ctx.blocks,
    })
}

/// Deterministic completion and virtual-clock timer queue for offline executor stepping.
#[derive(Debug, Clone, Default)]
pub struct DeterministicWakeQueue { now_ns: u64, ready: BTreeMap<u64, i64>, timers: Vec<(u64, u64, i64)> }

impl DeterministicWakeQueue {
    pub fn new() -> Self { Self::default() }
    pub fn complete(&mut self, token: u64, value: i64) { self.ready.insert(token, value); }
    pub fn schedule_timer(&mut self, delay_ns: u64, token: u64, value: i64) {
        self.timers.push((self.now_ns.saturating_add(delay_ns), token, value));
    }
    pub fn advance_ns(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns);
        let now = self.now_ns;
        self.timers.retain(|&(dl, tok, val)| if dl <= now { self.ready.insert(tok, val); false } else { true });
    }
    pub fn take(&mut self, token: u64) -> Option<i64> { self.ready.remove(&token) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    Ready(i64),
    Pending { state_id: u32, yield_id: u32, waiting_op: AwaitOpKind, waiting_token: u64, op_kind: u8 },
    Canceled { dropped_locals: Vec<u16>, dropped_tags: Vec<u32> },
    Poisoned,
}

#[derive(Debug, Clone)]
pub struct AsyncFrame {
    state_id: u32, slots: BTreeMap<u16, i64>, resources: BTreeMap<u16, u32>,
    resource_order: Vec<u16>, loop_counts: BTreeMap<usize, u32>, waiting_op: Option<AwaitOpKind>, pub poll_count: usize,
}

impl AsyncFrame {
    pub fn new(machine: &StateMachineIr, args: &[i64]) -> Self {
        Self {
            state_id: 0, waiting_op: None, poll_count: 0,
            slots: machine.param_ids.iter().copied().zip(args.iter().copied()).collect(),
            resources: BTreeMap::new(), resource_order: Vec::new(), loop_counts: BTreeMap::new(),
        }
    }
    pub const fn state_id(&self) -> u32 { self.state_id }
    pub fn waiting_op(&self) -> Option<AwaitOpKind> { self.waiting_op }
    pub fn saved_slot_ids(&self) -> Vec<u16> { self.slots.keys().copied().collect() }

    pub fn poll(&mut self, machine: &StateMachineIr, wakes: &mut DeterministicWakeQueue) -> PollOutcome {
        self.poll_count += 1;
        let Some(state) = machine.states.get(self.state_id as usize) else {
            self.state_id = machine.poisoned_state;
            return PollOutcome::Poisoned;
        };
        let mut blk = match &state.kind {
            StateKind::Start => 0,
            StateKind::Suspended { yield_id, op_template, result_dst, resume_block, .. } => {
                let op = self.waiting_op.unwrap_or(*op_template);
                let Some(val) = wakes.take(op.token()) else {
                    return PollOutcome::Pending { state_id: self.state_id, yield_id: *yield_id, waiting_op: op, waiting_token: op.token(), op_kind: op.reactor_op_byte() };
                };
                self.waiting_op = None;
                if let Some(d) = result_dst { self.slots.insert(*d, val); }
                *resume_block
            }
            StateKind::Done | StateKind::Poisoned => {
                self.state_id = machine.poisoned_state;
                self.waiting_op = None;
                return PollOutcome::Poisoned;
            }
        };
        for _ in 0..MAX_POLL_STEPS {
            let block = &machine.blocks[blk];
            for &op in &block.ops {
                match op {
                    BlockOp::AssignConst { dst, value } => { self.slots.insert(dst, value); }
                    BlockOp::CopyLocal { dst, src } => { self.slots.insert(dst, self.slots.get(&src).copied().unwrap_or(0)); }
                    BlockOp::AddLocal { dst, lhs, rhs } => {
                        let sum = self.slots.get(&lhs).copied().unwrap_or(0).wrapping_add(self.slots.get(&rhs).copied().unwrap_or(0));
                        self.slots.insert(dst, sum);
                    }
                    BlockOp::SubConst { dst, delta } => { self.slots.insert(dst, self.slots.get(&dst).copied().unwrap_or(0).wrapping_sub(delta)); }
                    BlockOp::InitResource { dst, tag } => {
                        self.slots.insert(dst, tag as i64);
                        self.resources.insert(dst, tag);
                        self.resource_order.retain(|id| *id != dst);
                        self.resource_order.push(dst);
                    }
                    BlockOp::DropLocal { local } => { self.resources.remove(&local); self.resource_order.retain(|id| *id != local); }
                }
            }
            match block.term {
                BlockTerm::Jump(n) => blk = n,
                BlockTerm::Branch { cond, then_block, else_block } => blk = if self.slots.get(&cond).copied().unwrap_or(0) != 0 { then_block } else { else_block },
                BlockTerm::LoopGuard { loop_id, cond, max_iters, body_block, exit_block } => {
                    let c = self.loop_counts.entry(loop_id).or_insert(0);
                    if self.slots.get(&cond).copied().unwrap_or(0) != 0 && *c < max_iters { *c += 1; blk = body_block; }
                    else { *c = 0; blk = exit_block; }
                }
                BlockTerm::Suspend { state_id, yield_id, op, result_dst, resume_block } => {
                    let immediate = match op { AwaitOpKind::Ready(v) => Some(v), _ => wakes.take(op.token()) };
                    if let Some(val) = immediate {
                        if let Some(d) = result_dst { self.slots.insert(d, val); }
                        blk = resume_block;
                        continue;
                    }
                    if let StateKind::Suspended { saved_locals, .. } = &machine.states[state_id as usize].kind {
                        let keep: BTreeSet<u16> = saved_locals.iter().map(|s| s.local_id).collect();
                        self.slots.retain(|k, _| keep.contains(k));
                    }
                    self.state_id = state_id;
                    self.waiting_op = Some(op);
                    return PollOutcome::Pending { state_id, yield_id, waiting_op: op, waiting_token: op.token(), op_kind: op.reactor_op_byte() };
                }
                BlockTerm::Return(vid) => {
                    let out = vid.and_then(|id| self.slots.get(&id).copied()).unwrap_or(0);
                    self.state_id = machine.done_state;
                    self.waiting_op = None;
                    self.slots.clear();
                    self.resources.clear();
                    self.resource_order.clear();
                    return PollOutcome::Ready(out);
                }
            }
        }
        self.state_id = machine.poisoned_state;
        PollOutcome::Poisoned
    }

    pub fn cancel(&mut self, machine: &StateMachineIr) -> PollOutcome {
        let Some(state) = machine.states.get(self.state_id as usize) else {
            self.state_id = machine.poisoned_state;
            return PollOutcome::Poisoned;
        };
        let (mut dropped_locals, mut dropped_tags) = (Vec::new(), Vec::new());
        match &state.kind {
            StateKind::Start => {}
            StateKind::Suspended { drop_order, .. } => {
                for id in drop_order.iter().map(|e| e.local_id).chain(self.resource_order.iter().rev().copied()) {
                    if let Some(tag) = self.resources.remove(&id) { dropped_locals.push(id); dropped_tags.push(tag); }
                }
            }
            StateKind::Done | StateKind::Poisoned => { self.state_id = machine.poisoned_state; return PollOutcome::Poisoned; }
        }
        self.state_id = machine.poisoned_state;
        self.waiting_op = None;
        self.slots.clear();
        self.resource_order.clear();
        PollOutcome::Canceled { dropped_locals, dropped_tags }
    }
}

#[derive(Debug, Clone)]
pub struct ReactorDriveReport {
    pub backend: ReactorBackendKind, pub submitted_ops: usize, pub ticks: usize,
    pub completions: Vec<ReactorCompletion>, pub outcome: PollOutcome,
}

/// Live bridge driving stackless `AsyncFrame` tokens on `vuro_async_net_tls::NetReactor`.
pub struct ReactorBridge { reactor: NetReactor, wakes: DeterministicWakeQueue, submitted: BTreeSet<u64> }

impl ReactorBridge {
    pub fn new() -> Result<Self, NetTlsError> {
        Ok(Self { reactor: NetReactor::new()?, wakes: DeterministicWakeQueue::new(), submitted: BTreeSet::new() })
    }
    pub fn backend(&self) -> ReactorBackendKind { self.reactor.backend() }

    pub fn submit_op(&mut self, op: AwaitOpKind) -> Result<bool, NetTlsError> {
        if !self.submitted.insert(op.token()) { return Ok(false); }
        match op {
            AwaitOpKind::ReactorNop { user_data } => { self.reactor.submit_nop(user_data)?; Ok(true) }
            AwaitOpKind::ReactorTimer { timer_id, duration_ns, user_data } => {
                self.reactor.arm_timer(timer_id, duration_ns, false, user_data)?;
                Ok(true)
            }
            AwaitOpKind::Ready(_) | AwaitOpKind::PendingToken(_) => Ok(false),
        }
    }

    pub fn drive_to_completion(&mut self, machine: &StateMachineIr, frame: &mut AsyncFrame, poll_timeout_ms: u64, max_ticks: usize) -> Result<ReactorDriveReport, NetTlsError> {
        let (mut submitted_ops, mut completions, mut buf) = (0usize, Vec::new(), [ReactorCompletion::default(); 32]);
        for tick in 1..=max_ticks.max(1) {
            match frame.poll(machine, &mut self.wakes) {
                PollOutcome::Pending { waiting_op, .. } => {
                    if self.submit_op(waiting_op)? { submitted_ops += 1; }
                    let n = self.reactor.poll(Some(poll_timeout_ms), &mut buf)?;
                    for c in &buf[..n] {
                        self.submitted.remove(&c.user_data);
                        self.wakes.complete(c.user_data, c.result as i64);
                        completions.push(*c);
                    }
                }
                outcome => return Ok(ReactorDriveReport { backend: self.reactor.backend(), submitted_ops, ticks: tick, completions, outcome }),
            }
        }
        let outcome = frame.poll(machine, &mut self.wakes);
        Ok(ReactorDriveReport { backend: self.reactor.backend(), submitted_ops, ticks: max_ticks, completions, outcome })
    }

    pub fn cancel_frame(&mut self, machine: &StateMachineIr, frame: &mut AsyncFrame) -> Result<PollOutcome, NetTlsError> {
        if let Some(AwaitOpKind::ReactorTimer { timer_id, user_data, .. }) = frame.waiting_op() {
            self.submitted.remove(&user_data);
            self.reactor.cancel_timer(timer_id, Some(user_data))?;
        }
        Ok(frame.cancel(machine))
    }
}
