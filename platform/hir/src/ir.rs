//! Contiguous Turboshaft-inspired `VuroHIR` data model (`C-V8`, `C-SOA`, `C-MLIR`).
//!
//! All operations, blocks, and locals live in dense vectors addressed by 32-bit
//! handles (`OpId`, `BlockId`, `LocalId`) with bit-packed 32-bit `OpEffects` and
//! structured `FusedColumnLoop` / `CountedLoop` ops ready for MLIR emission.

use vuro_frontend::Effect;
use vuro_runtime_mem::{ColType, CACHE_LINE_ALIGN};

/// Required 64-byte cache-line / AVX-512 alignment for SoA columns (`vuro-runtime-mem`).
pub const SOA_COL_ALIGN: u32 = CACHE_LINE_ALIGN as u32;
/// Sentinel bit distinguishing primitive `Pool<T>`/`Handle<T>` elements from struct IDs.
pub const PRIM_TAG_MASK: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct OpId(pub u32);
impl OpId {
    pub const INVALID: OpId = OpId(u32::MAX);
    #[inline] pub const fn index(self) -> usize { self.0 as usize }
    #[inline] pub const fn is_valid(self) -> bool { self.0 != u32::MAX }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct BlockId(pub u32);
impl BlockId {
    pub const INVALID: BlockId = BlockId(u32::MAX);
    pub const ENTRY: BlockId = BlockId(0);
    #[inline] pub const fn index(self) -> usize { self.0 as usize }
    #[inline] pub const fn is_valid(self) -> bool { self.0 != u32::MAX }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct LocalId(pub u32);
impl LocalId {
    pub const INVALID: LocalId = LocalId(u32::MAX);
    #[inline] pub const fn index(self) -> usize { self.0 as usize }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct HirFnId(pub u32);
impl HirFnId {
    #[inline] pub const fn index(self) -> usize { self.0 as usize }
}

/// 32-bit bit-packed operation effect descriptor (`C-V8` Rule V8-1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct OpEffects(pub u32);

impl OpEffects {
    pub const PURE: OpEffects = OpEffects(0);
    pub const READS_MEM: u32 = 1 << 0;
    pub const WRITES_MEM: u32 = 1 << 1;
    pub const ALLOCATES: u32 = 1 << 2;
    pub const FREES: u32 = 1 << 3;
    pub const MAY_TRAP: u32 = 1 << 4;
    pub const HAS_IO: u32 = 1 << 5;
    pub const HAS_ASYNC: u32 = 1 << 6;
    pub const CONTROL_FLOW: u32 = 1 << 7;
    pub const NO_ALIAS_WRITE: u32 = 1 << 8;
    pub const COMMUTATIVE_PURE: u32 = 1 << 9;

    #[inline] pub const fn from_bits(bits: u32) -> Self { Self(bits) }
    #[inline] pub const fn has(self, mask: u32) -> bool { (self.0 & mask) != 0 }
    #[inline] pub const fn union(self, other: Self) -> Self { Self(self.0 | other.0) }
    #[inline] pub const fn has_side_effect(self) -> bool {
        self.has(Self::WRITES_MEM | Self::ALLOCATES | Self::FREES | Self::MAY_TRAP | Self::HAS_IO | Self::HAS_ASYNC | Self::CONTROL_FLOW)
    }
    #[inline] pub const fn to_effect(self) -> Effect {
        if self.has(Self::HAS_ASYNC) { Effect::Async } else if self.has(Self::HAS_IO) { Effect::Io } else { Effect::Pure }
    }
    #[inline] pub const fn from_effect(eff: Effect) -> Self {
        match eff {
            Effect::Pure => Self(Self::COMMUTATIVE_PURE),
            Effect::Io => Self(Self::HAS_IO | Self::READS_MEM | Self::WRITES_MEM),
            Effect::Async => Self(Self::HAS_ASYNC | Self::HAS_IO | Self::READS_MEM | Self::WRITES_MEM),
        }
    }
}

// Compile-time Turboshaft 4-byte handle & runtime ABI assertions (`C-V8`, `C-SOA`, `C-KOKA`).
const _: () = {
    assert!(core::mem::size_of::<OpId>() == 4);
    assert!(core::mem::size_of::<BlockId>() == 4);
    assert!(core::mem::size_of::<LocalId>() == 4);
    assert!(core::mem::size_of::<HirFnId>() == 4);
    assert!(core::mem::size_of::<OpEffects>() == 4);
    assert!(SOA_COL_ALIGN == 64);
    assert!(core::mem::size_of::<vuro_runtime_mem::PerceusHeader>() == 16);
};

/// Explicit `VuroHIR` semantic type system (zero dynamic tags, zero GC pointers).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HirType {
    I32, I64, U32, U64, F32, F64, Bool, Str, Void,
    Struct(u32),
    SoaTable(u32),
    Pool(u32),
    Handle(u32),
    Slice(Box<HirType>),
    Option(Box<HirType>),
    Arena,
    ReuseToken,
}

impl HirType {
    #[inline] pub const fn is_int(&self) -> bool { matches!(self, Self::I32 | Self::I64 | Self::U32 | Self::U64) }
    #[inline] pub const fn is_signed_int(&self) -> bool { matches!(self, Self::I32 | Self::I64) }
    #[inline] pub const fn is_float(&self) -> bool { matches!(self, Self::F32 | Self::F64) }
    #[inline] pub const fn is_scalar_copy(&self) -> bool {
        matches!(self, Self::I32 | Self::I64 | Self::U32 | Self::U64 | Self::F32 | Self::F64 | Self::Bool | Self::Void | Self::Handle(_) | Self::ReuseToken)
    }
    #[inline] pub const fn to_col_type(&self) -> Option<ColType> {
        match self {
            Self::F32 => Some(ColType::F32), Self::F64 => Some(ColType::F64),
            Self::I32 => Some(ColType::I32), Self::I64 => Some(ColType::I64),
            Self::U32 => Some(ColType::U32), Self::U64 => Some(ColType::U64),
            Self::Bool => Some(ColType::Bool), Self::Handle(_) => Some(ColType::Handle),
            _ => None,
        }
    }
    #[inline] pub const fn simd_elem_bytes(&self) -> Option<u32> {
        match self {
            Self::F32 | Self::I32 | Self::U32 => Some(4),
            Self::F64 | Self::I64 | Self::U64 | Self::Handle(_) => Some(8),
            Self::Bool => Some(1),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldLayout { pub name: String, pub field_index: u32, pub ty: HirType, pub offset: u32, pub size: u32, pub align: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructLayout {
    pub id: u32, pub name: String, pub fields: Vec<FieldLayout>,
    pub size: u32, pub align: u32, pub is_flat: bool, pub is_stack_value: bool,
}
impl StructLayout {
    #[inline] pub fn find_field_idx(&self, name: &str) -> Option<u32> {
        self.fields.iter().find(|f| f.name == name).map(|f| f.field_index)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDesc {
    pub field_name: String, pub col_index: u32, pub elem_ty: HirType,
    pub col_type: ColType, pub elem_size: u32, pub align: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaTableLayout {
    pub id: u32, pub struct_id: u32, pub struct_name: String, pub columns: Vec<ColumnDesc>,
    pub row_stride_aos: u32, pub col_align: u32, pub is_decomposed: bool,
}
impl SoaTableLayout {
    #[inline] pub fn column(&self, col_idx: u32) -> Option<&ColumnDesc> { self.columns.get(col_idx as usize) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParamAttrs { pub is_inout: bool, pub no_alias: bool, pub writable: bool, pub borrowed: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RcStrategy { ZeroRcElided, ArenaZeroRc, GenerationalPool, PerceusManaged }

#[derive(Debug, Clone)]
pub struct HirLocal {
    pub id: LocalId, pub name: String, pub ty: HirType, pub is_mut: bool,
    pub is_param: bool, pub param_attrs: ParamAttrs, pub rc_strategy: RcStrategy, pub arena_scoped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HirBinOp { Add, Sub, Mul, Div, Mod, Eq, Ne, Lt, Le, Gt, Ge, And, Or, BitAnd, BitOr, BitXor, Shl, Shr }
impl HirBinOp {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Add => "add", Self::Sub => "sub", Self::Mul => "mul", Self::Div => "div", Self::Mod => "mod",
            Self::Eq => "eq", Self::Ne => "ne", Self::Lt => "lt", Self::Le => "le", Self::Gt => "gt", Self::Ge => "ge",
            Self::And => "and", Self::Or => "or", Self::BitAnd => "bitand", Self::BitOr => "bitor",
            Self::BitXor => "bitxor", Self::Shl => "shl", Self::Shr => "shr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HirUnaryOp { Neg, Not, BitNot }
impl HirUnaryOp {
    pub const fn symbol(self) -> &'static str {
        match self { Self::Neg => "neg", Self::Not => "not", Self::BitNot => "bitnot" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReductionKind { SumF32, SumF64, SumI32, SumI64, SumU32, SumU64, CountU64 }
impl ReductionKind {
    #[inline] pub const fn result_type(self) -> HirType {
        match self {
            Self::SumF32 => HirType::F32, Self::SumF64 => HirType::F64, Self::SumI32 => HirType::I32,
            Self::SumI64 => HirType::I64, Self::SumU32 => HirType::U32,
            Self::SumU64 | Self::CountU64 => HirType::U64,
        }
    }
    #[inline] pub const fn from_sum_type(ty: &HirType) -> Option<Self> {
        match ty {
            HirType::F32 => Some(Self::SumF32), HirType::F64 => Some(Self::SumF64),
            HirType::I32 => Some(Self::SumI32), HirType::I64 => Some(Self::SumI64),
            HirType::U32 => Some(Self::SumU32), HirType::U64 => Some(Self::SumU64),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SumF32 => "SumF32", Self::SumF64 => "SumF64", Self::SumI32 => "SumI32",
            Self::SumI64 => "SumI64", Self::SumU32 => "SumU32", Self::SumU64 => "SumU64",
            Self::CountU64 => "CountU64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColAccessKind { Read, Write, ReadWrite }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffineColAccess {
    pub col_idx: u32, pub field_name: String, pub elem_ty: HirType,
    pub stride: i32, pub offset: i32, pub kind: ColAccessKind,
}

#[derive(Debug, Clone, Default)]
pub struct SubExprRegion { pub ops: Vec<HirOpNode>, pub yield_val: Option<OpId> }
impl SubExprRegion {
    #[inline] pub fn push_op(&mut self, ty: HirType, effects: OpEffects, op: HirOp) -> OpId {
        let id = OpId(self.ops.len() as u32);
        self.ops.push(HirOpNode { id, ty, effects, op });
        id
    }
}

#[derive(Debug, Clone)]
pub struct FusedReduction { pub kind: ReductionKind, pub expr: SubExprRegion }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimdVectorize { pub width_lanes: u32 }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCoreEligible { pub chunk_size: u32, pub has_reduction: bool }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuOffloadEligible { pub block_size: u32, pub read_cols: Vec<u32>, pub write_cols: Vec<u32>, pub has_reduction: bool }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParallelRejectReason {
    ImpureEffect(Effect), CrossRowDependency, CrossIterationDependency, NonUnitStride, UnsupportedOp(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParallelPlan {
    pub simd: Option<SimdVectorize>,
    pub multicore: Option<MultiCoreEligible>,
    pub gpu: Option<GpuOffloadEligible>,
    pub reject_reason: Option<ParallelRejectReason>,
}
impl ParallelPlan {
    #[inline] pub const fn is_parallel(&self) -> bool { self.simd.is_some() || self.multicore.is_some() || self.gpu.is_some() }
}

/// High-level deforestation-fused SoA columnar loop op (`HirOp::FusedColumnLoop`).
#[derive(Debug, Clone)]
pub struct FusedLoop {
    pub table_local: LocalId, pub soa_table_id: u32, pub struct_id: u32, pub bound_len: OpId,
    pub predicate: Option<SubExprRegion>, pub update_body: Option<SubExprRegion>, pub reduction: Option<FusedReduction>,
    pub read_cols: Vec<u32>, pub write_cols: Vec<u32>, pub col_accesses: Vec<AffineColAccess>,
    pub has_cross_row_dep: bool, pub effect: Effect, pub stages_fused: u32,
    pub temp_allocs_eliminated: u32, pub parallel_plan: ParallelPlan,
}

/// Structured counted `for iv in start..end` loop preserved for Pass 4 classification.
#[derive(Debug, Clone)]
pub struct CountedLoop {
    pub iv_local: LocalId, pub iv_ty: HirType, pub start: OpId, pub end: OpId, pub body: SubExprRegion,
    pub read_cols: Vec<u32>, pub write_cols: Vec<u32>, pub has_reduction: bool,
    pub has_cross_iter_dep: bool, pub effect: Effect, pub parallel_plan: ParallelPlan,
}

#[derive(Debug, Clone)]
pub enum HirPipelineStage {
    Where { row_bind: LocalId, pred: SubExprRegion },
    Update { row_bind: LocalId, body: SubExprRegion },
    Map { elem_bind: LocalId, elem_ty: HirType, out_ty: HirType, expr: SubExprRegion },
    Sum { elem_bind: LocalId, elem_ty: HirType, result_ty: HirType, expr: SubExprRegion },
    Count,
}

#[derive(Debug, Clone)]
pub struct PipelineChain {
    pub table_local: LocalId, pub table_op: OpId, pub struct_id: u32,
    pub soa_table_id: u32, pub stages: Vec<HirPipelineStage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallOperand { pub val: OpId, pub inout_local: Option<LocalId>, pub inout_field: Option<u32> }

/// Core `VuroHIR` operation variants stored in dense `Vec<HirOpNode>` arenas.
#[derive(Debug, Clone)]
pub enum HirOp {
    ConstInt { bits: u64, ty: HirType },
    ConstFloat { bits: u64, ty: HirType },
    ConstBool(bool),
    ConstStr(String),
    ConstNone(HirType),
    ParamRef(LocalId),
    OuterRef(OpId),
    RowIndex,
    LoopVar(LocalId),
    LocalLoad(LocalId),
    LocalStore { local: LocalId, val: OpId },
    Binary { op: HirBinOp, lhs: OpId, rhs: OpId },
    Unary { op: HirUnaryOp, operand: OpId },
    Select { cond: OpId, then_val: OpId, else_val: OpId },
    StructInit { struct_id: u32, fields: Vec<(u32, OpId)>, reuse_token: Option<OpId>, rc_elided: bool },
    FieldGet { base: OpId, struct_id: u32, field_idx: u32 },
    FieldSet { base_local: LocalId, field_idx: u32, val: OpId },
    OptionSome(OpId),
    OptionIsSome(OpId),
    OptionUnwrap(OpId),
    IndexLoad { base: OpId, index: OpId },
    IndexStore { base_local: LocalId, index: OpId, val: OpId },
    SliceLen(OpId),
    PoolAlloc { pool_local: LocalId, struct_id: u32, val: OpId, reuse_token: Option<OpId> },
    PoolGet { pool: OpId, handle: OpId },
    PoolFree { pool_local: LocalId, handle: OpId },
    PoolLen(OpId),
    ArenaEnter { arena_local: LocalId },
    ArenaExit { arena_local: LocalId },
    ArenaAlloc { arena_local: LocalId, size: u32, align: u32, ty: HirType },
    TableLen(OpId),
    TablePush { table_local: LocalId, row_val: OpId },
    TableGet { table: OpId, row_idx: OpId },
    PipelineChain(Box<PipelineChain>),
    ColLoad { table_local: LocalId, soa_table_id: u32, col_idx: u32, row_idx: OpId },
    ColStore { table_local: LocalId, soa_table_id: u32, col_idx: u32, row_idx: OpId, val: OpId },
    FusedColumnLoop(Box<FusedLoop>),
    CountedLoop(Box<CountedLoop>),
    Call { callee: HirFnId, callee_name: String, args: Vec<CallOperand>, effect: Effect },
    ContractAssert { is_pre: bool, cond: OpId, label: String },
    PerceusDup { value: OpId },
    PerceusDrop { value: OpId, local: Option<LocalId> },
    PerceusDropReuse { value: OpId, reuse_token: LocalId, byte_size: u32 },
    PerceusAllocAt { reuse_token: OpId, struct_id: u32, fields: Vec<(u32, OpId)>, skipped_fields: Vec<u32> },
    Phi { incoming: Vec<(BlockId, OpId)> },
    Nop,
}

impl HirOp {
    /// Visits every direct `OpId` operand referenced by this operation.
    pub fn visit_operands(&self, mut f: impl FnMut(OpId)) {
        match self {
            Self::LocalStore { val, .. } | Self::Unary { operand: val, .. } | Self::FieldGet { base: val, .. }
            | Self::FieldSet { val, .. } | Self::OptionSome(val) | Self::OptionIsSome(val)
            | Self::OptionUnwrap(val) | Self::SliceLen(val) | Self::PoolLen(val) | Self::TableLen(val)
            | Self::TablePush { row_val: val, .. } | Self::ContractAssert { cond: val, .. }
            | Self::PerceusDup { value: val } | Self::PerceusDrop { value: val, .. }
            | Self::PerceusDropReuse { value: val, .. } | Self::PoolFree { handle: val, .. }
            | Self::ColLoad { row_idx: val, .. } => f(*val),
            Self::Binary { lhs, rhs, .. } | Self::IndexLoad { base: lhs, index: rhs }
            | Self::IndexStore { index: lhs, val: rhs, .. } | Self::PoolGet { pool: lhs, handle: rhs }
            | Self::TableGet { table: lhs, row_idx: rhs } | Self::ColStore { row_idx: lhs, val: rhs, .. } => {
                f(*lhs); f(*rhs);
            }
            Self::Select { cond, then_val, else_val } => { f(*cond); f(*then_val); f(*else_val); }
            Self::StructInit { fields, reuse_token, .. } => {
                for &(_, v) in fields { f(v); }
                if let Some(t) = reuse_token { f(*t); }
            }
            Self::PoolAlloc { val, reuse_token, .. } => {
                f(*val);
                if let Some(t) = reuse_token { f(*t); }
            }
            Self::PerceusAllocAt { reuse_token, fields, .. } => {
                f(*reuse_token);
                for &(_, v) in fields { f(v); }
            }
            Self::Call { args, .. } => { for a in args { f(a.val); } }
            Self::PipelineChain(ch) => {
                f(ch.table_op);
                for st in &ch.stages {
                    match st {
                        HirPipelineStage::Where { pred: r, .. } | HirPipelineStage::Update { body: r, .. }
                        | HirPipelineStage::Map { expr: r, .. } | HirPipelineStage::Sum { expr: r, .. } => {
                            for n in &r.ops { if let Self::OuterRef(o) = n.op { f(o); } }
                        }
                        HirPipelineStage::Count => {}
                    }
                }
            }
            Self::FusedColumnLoop(fl) => {
                f(fl.bound_len);
                for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
                    for n in &r.ops { if let Self::OuterRef(o) = n.op { f(o); } }
                }
            }
            Self::CountedLoop(cl) => {
                f(cl.start); f(cl.end);
                for n in &cl.body.ops { if let Self::OuterRef(o) = n.op { f(o); } }
            }
            Self::Phi { incoming } => { for &(_, v) in incoming { f(v); } }
            _ => {}
        }
    }

    /// Rewrites every direct `OpId` operand in place using `map`.
    pub fn rewrite_operands(&mut self, mut map: impl FnMut(OpId) -> OpId) {
        match self {
            Self::LocalStore { val, .. } | Self::Unary { operand: val, .. } | Self::FieldGet { base: val, .. }
            | Self::FieldSet { val, .. } | Self::OptionSome(val) | Self::OptionIsSome(val)
            | Self::OptionUnwrap(val) | Self::SliceLen(val) | Self::PoolLen(val) | Self::TableLen(val)
            | Self::TablePush { row_val: val, .. } | Self::ContractAssert { cond: val, .. }
            | Self::PerceusDup { value: val } | Self::PerceusDrop { value: val, .. }
            | Self::PerceusDropReuse { value: val, .. } | Self::PoolFree { handle: val, .. }
            | Self::ColLoad { row_idx: val, .. } => *val = map(*val),
            Self::Binary { lhs, rhs, .. } | Self::IndexLoad { base: lhs, index: rhs }
            | Self::IndexStore { index: lhs, val: rhs, .. } | Self::PoolGet { pool: lhs, handle: rhs }
            | Self::TableGet { table: lhs, row_idx: rhs } | Self::ColStore { row_idx: lhs, val: rhs, .. } => {
                *lhs = map(*lhs); *rhs = map(*rhs);
            }
            Self::Select { cond, then_val, else_val } => {
                *cond = map(*cond); *then_val = map(*then_val); *else_val = map(*else_val);
            }
            Self::StructInit { fields, reuse_token, .. } => {
                for (_, v) in fields { *v = map(*v); }
                if let Some(t) = reuse_token { *t = map(*t); }
            }
            Self::PoolAlloc { val, reuse_token, .. } => {
                *val = map(*val);
                if let Some(t) = reuse_token { *t = map(*t); }
            }
            Self::PerceusAllocAt { reuse_token, fields, .. } => {
                *reuse_token = map(*reuse_token);
                for (_, v) in fields { *v = map(*v); }
            }
            Self::Call { args, .. } => { for a in args { a.val = map(a.val); } }
            Self::PipelineChain(ch) => {
                ch.table_op = map(ch.table_op);
                for st in &mut ch.stages {
                    match st {
                        HirPipelineStage::Where { pred: r, .. } | HirPipelineStage::Update { body: r, .. }
                        | HirPipelineStage::Map { expr: r, .. } | HirPipelineStage::Sum { expr: r, .. } => {
                            for n in &mut r.ops { if let Self::OuterRef(o) = &mut n.op { *o = map(*o); } }
                        }
                        HirPipelineStage::Count => {}
                    }
                }
            }
            Self::FusedColumnLoop(fl) => {
                fl.bound_len = map(fl.bound_len);
                if let Some(r) = &mut fl.predicate { for n in &mut r.ops { if let Self::OuterRef(o) = &mut n.op { *o = map(*o); } } }
                if let Some(r) = &mut fl.update_body { for n in &mut r.ops { if let Self::OuterRef(o) = &mut n.op { *o = map(*o); } } }
                if let Some(red) = &mut fl.reduction { for n in &mut red.expr.ops { if let Self::OuterRef(o) = &mut n.op { *o = map(*o); } } }
            }
            Self::CountedLoop(cl) => {
                cl.start = map(cl.start); cl.end = map(cl.end);
                for n in &mut cl.body.ops { if let Self::OuterRef(o) = &mut n.op { *o = map(*o); } }
            }
            Self::Phi { incoming } => { for (_, v) in incoming { *v = map(*v); } }
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct HirOpNode { pub id: OpId, pub ty: HirType, pub effects: OpEffects, pub op: HirOp }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Terminator {
    Return(Option<OpId>),
    Jump(BlockId),
    CondBranch { cond: OpId, then_bb: BlockId, else_bb: BlockId },
    Unreachable,
}
impl Terminator {
    pub fn successors(&self) -> [Option<BlockId>; 2] {
        match *self {
            Self::Jump(t) => [Some(t), None],
            Self::CondBranch { then_bb, else_bb, .. } => [Some(then_bb), Some(else_bb)],
            Self::Return(_) | Self::Unreachable => [None, None],
        }
    }
}

#[derive(Debug, Clone)]
pub struct HirBlock {
    pub id: BlockId, pub label: String, pub ops: Vec<OpId>,
    pub preds: Vec<BlockId>, pub succs: Vec<BlockId>, pub terminator: Terminator,
}

#[derive(Debug, Clone)]
pub struct HirFunction {
    pub id: HirFnId, pub module_path: String, pub name: String, pub qualified_name: String,
    pub params: Vec<LocalId>, pub ret_type: HirType, pub effect: Effect,
    pub locals: Vec<HirLocal>, pub ops: Vec<HirOpNode>, pub blocks: Vec<HirBlock>,
    pub pre_contracts: u32, pub post_contracts: u32,
}

impl HirFunction {
    #[inline] pub fn push_block(&mut self, label: impl Into<String>) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(HirBlock { id, label: label.into(), ops: Vec::new(), preds: Vec::new(), succs: Vec::new(), terminator: Terminator::Unreachable });
        id
    }
    #[inline] pub fn push_op(&mut self, block: BlockId, ty: HirType, effects: OpEffects, op: HirOp) -> OpId {
        let id = OpId(self.ops.len() as u32);
        self.ops.push(HirOpNode { id, ty, effects, op });
        self.blocks[block.index()].ops.push(id);
        id
    }
    #[inline] pub fn alloc_local(&mut self, name: impl Into<String>, ty: HirType, is_mut: bool, is_param: bool, param_attrs: ParamAttrs) -> LocalId {
        let id = LocalId(self.locals.len() as u32);
        let arena_scoped = matches!(ty, HirType::Arena);
        let rc_strategy = if arena_scoped { RcStrategy::ArenaZeroRc }
            else if matches!(ty, HirType::Pool(_) | HirType::Handle(_)) { RcStrategy::GenerationalPool }
            else if ty.is_scalar_copy() { RcStrategy::ZeroRcElided }
            else { RcStrategy::PerceusManaged };
        self.locals.push(HirLocal { id, name: name.into(), ty, is_mut, is_param, param_attrs, rc_strategy, arena_scoped });
        id
    }
    pub fn rebuild_cfg_edges(&mut self) {
        for b in &mut self.blocks { b.preds.clear(); b.succs.clear(); }
        let n = self.blocks.len();
        for idx in 0..n {
            let src = BlockId(idx as u32);
            for s in self.blocks[idx].terminator.successors().into_iter().flatten() {
                if s.index() < n {
                    if !self.blocks[idx].succs.contains(&s) { self.blocks[idx].succs.push(s); }
                    if !self.blocks[s.index()].preds.contains(&src) { self.blocks[s.index()].preds.push(src); }
                }
            }
        }
    }
    pub fn fused_loops(&self) -> impl Iterator<Item = (OpId, &FusedLoop)> {
        self.ops.iter().filter_map(|n| match &n.op { HirOp::FusedColumnLoop(fl) => Some((n.id, fl.as_ref())), _ => None })
    }
    pub fn counted_loops(&self) -> impl Iterator<Item = (OpId, &CountedLoop)> {
        self.ops.iter().filter_map(|n| match &n.op { HirOp::CountedLoop(cl) => Some((n.id, cl.as_ref())), _ => None })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SoaStats { pub tables_decomposed: u32, pub columns_created: u32, pub col_loads_rewritten: u32, pub col_stores_rewritten: u32 }
impl SoaStats {
    pub fn merge(&mut self, o: Self) {
        self.tables_decomposed += o.tables_decomposed; self.columns_created += o.columns_created;
        self.col_loads_rewritten += o.col_loads_rewritten; self.col_stores_rewritten += o.col_stores_rewritten;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FusionStats {
    pub pipelines_fused: u32, pub temp_allocs_eliminated: u32, pub scalar_ops_folded: u32,
    pub dead_ops_eliminated: u32, pub redundant_loads_eliminated: u32,
}
impl FusionStats {
    pub fn merge(&mut self, o: Self) {
        self.pipelines_fused += o.pipelines_fused; self.temp_allocs_eliminated += o.temp_allocs_eliminated;
        self.scalar_ops_folded += o.scalar_ops_folded; self.dead_ops_eliminated += o.dead_ops_eliminated;
        self.redundant_loads_eliminated += o.redundant_loads_eliminated;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerceusStats { pub reuse_tokens_inserted: u32, pub rc_ops_elided: u32, pub unchanged_fields_skipped: u32, pub arena_zero_rc_elided: u32 }
impl PerceusStats {
    pub fn merge(&mut self, o: Self) {
        self.reuse_tokens_inserted += o.reuse_tokens_inserted; self.rc_ops_elided += o.rc_ops_elided;
        self.unchanged_fields_skipped += o.unchanged_fields_skipped; self.arena_zero_rc_elided += o.arena_zero_rc_elided;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParallelStats {
    pub loops_analyzed: u32, pub simd_loops: u32, pub multicore_loops: u32,
    pub gpu_offload_loops: u32, pub loops_rejected_impure: u32, pub loops_rejected_dep: u32,
}
impl ParallelStats {
    pub fn merge(&mut self, o: Self) {
        self.loops_analyzed += o.loops_analyzed; self.simd_loops += o.simd_loops;
        self.multicore_loops += o.multicore_loops; self.gpu_offload_loops += o.gpu_offload_loops;
        self.loops_rejected_impure += o.loops_rejected_impure; self.loops_rejected_dep += o.loops_rejected_dep;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind { ReadAfterWrite, WriteAfterRead, WriteAfterWrite }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelDepEdge { pub fn_id: HirFnId, pub from_op: OpId, pub to_op: OpId, pub kind: DepKind }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PureDepNode { pub fn_id: HirFnId, pub effect: Effect, pub pure_callees: Vec<HirFnId>, pub parallel_kernels: Vec<OpId> }
#[derive(Debug, Clone, Default)]
pub struct PureDepGraph {
    pub fn_nodes: Vec<PureDepNode>,
    pub kernel_deps: Vec<KernelDepEdge>,
    pub independent_kernel_pairs: Vec<(HirFnId, OpId, OpId)>,
}

#[derive(Debug, Clone, Default)]
pub struct HirStats {
    pub threads_used: usize, pub functions_compiled: usize, pub total_ops: usize, pub total_blocks: usize,
    pub lower_ms: f64, pub optimize_ms: f64, pub total_ms: f64,
    pub soa: SoaStats, pub fusion: FusionStats, pub perceus: PerceusStats, pub parallel: ParallelStats,
}

#[derive(Debug, Clone)]
pub struct HirProgram {
    pub struct_layouts: Vec<StructLayout>, pub soa_tables: Vec<SoaTableLayout>,
    pub functions: Vec<HirFunction>, pub pure_dep_graph: PureDepGraph, pub stats: HirStats,
}
impl HirProgram {
    pub fn find_function(&self, name: &str) -> Option<&HirFunction> {
        self.functions.iter().find(|f| f.qualified_name == name || f.name == name)
    }
    pub fn find_soa_table(&self, struct_name: &str) -> Option<&SoaTableLayout> {
        self.soa_tables.iter().find(|t| t.struct_name == struct_name)
    }
}
