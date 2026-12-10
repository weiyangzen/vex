//! Unified target-neutral VURO GPU Kernel IR extracted from `vuro_hir::HirProgram`.
//!
//! Only `effect(pure)` loops certified `GpuOffloadEligible` by `VuroHIR` Pass 4 are
//! lowered into `GpuKernelIr`; impure or cross-row-dependent loops are explicitly
//! recorded as rejected diagnostics (`EffectSoundness`).

use std::collections::{BTreeSet, HashMap};

use vuro_frontend::Effect;
use vuro_hir::{
    FusedLoop, HirBinOp, HirFunction, HirOp, HirProgram, HirType, HirUnaryOp, LocalId, OpId,
    ParallelRejectReason, ReductionKind, SubExprRegion,
};
use vuro_mlir_backend::mangle_fn_name;

/// Scalar element types supported across CUDA NVVM/PTX, Vulkan SPIR-V, Metal MSL, and DX12 HLSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpuScalarType {
    F32,
    F64,
    I32,
    I64,
    U32,
    U64,
    Bool,
}

impl GpuScalarType {
    pub fn from_hir(ty: &HirType) -> Option<Self> {
        match ty {
            HirType::F32 => Some(Self::F32),
            HirType::F64 => Some(Self::F64),
            HirType::I32 => Some(Self::I32),
            HirType::I64 => Some(Self::I64),
            HirType::U32 => Some(Self::U32),
            HirType::U64 | HirType::Handle(_) => Some(Self::U64),
            HirType::Bool => Some(Self::Bool),
            _ => None,
        }
    }

    pub const fn mlir_scalar(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::I32 | Self::U32 => "i32",
            Self::I64 | Self::U64 => "i64",
            Self::Bool => "i1",
        }
    }

    pub const fn mlir_memref_elem(self) -> &'static str {
        match self {
            Self::Bool => "i8",
            other => other.mlir_scalar(),
        }
    }

    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    pub const fn is_signed(self) -> bool {
        matches!(self, Self::I32 | Self::I64)
    }

    pub const fn byte_stride(self) -> u32 {
        match self {
            Self::Bool => 1,
            Self::F32 | Self::I32 | Self::U32 => 4,
            Self::F64 | Self::I64 | Self::U64 => 8,
        }
    }
}

/// Memory access mode for a columnar storage buffer binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferAccess {
    ReadOnly,
    WriteOnly,
    ReadWrite,
}

/// Column buffer parameter bound to a GPU kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuBufferParam {
    pub binding_index: u32,
    pub col_idx: u32,
    pub name: String,
    pub elem_ty: GpuScalarType,
    pub access: BufferAccess,
}

/// Uniform/scalar parameter captured from outer host scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuScalarParam {
    pub param_index: u32,
    pub name: String,
    pub ty: GpuScalarType,
}

/// Portable SSA expression node inside a GPU kernel body.
#[derive(Debug, Clone, PartialEq)]
pub enum GpuExpr {
    ThreadIdx,
    ScalarParam(u32),
    ConstInt { bits: u64, ty: GpuScalarType },
    ConstFloat { bits: u64, ty: GpuScalarType },
    ConstBool(bool),
    BufferLoad { binding_index: u32, ty: GpuScalarType },
    Binary { op: HirBinOp, lhs: usize, rhs: usize, lhs_ty: GpuScalarType, ty: GpuScalarType },
    Unary { op: HirUnaryOp, operand: usize, ty: GpuScalarType },
    Select { cond: usize, then_val: usize, else_val: usize, ty: GpuScalarType },
}

/// Portable GPU statement executed per active thread (`gid < n`).
#[derive(Debug, Clone, PartialEq)]
pub enum GpuStmt {
    BufferStore { binding_index: u32, val: usize, elem_ty: GpuScalarType },
    ReductionStore { val: usize, elem_ty: GpuScalarType },
    ReductionStoreZero { elem_ty: GpuScalarType },
}

/// A lowered region of expressions + side-effecting buffer stores.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuBlock {
    pub exprs: Vec<GpuExpr>,
    pub stmts: Vec<GpuStmt>,
    pub yield_expr: Option<usize>,
}

/// A single target-neutral VURO GPU compute kernel ready for multi-backend emission.
#[derive(Debug, Clone, PartialEq)]
pub struct GpuKernelIr {
    pub symbol: String,
    pub source_fn: String,
    pub block_size: u32,
    pub buffers: Vec<GpuBufferParam>,
    pub scalars: Vec<GpuScalarParam>,
    pub reduction_kind: Option<ReductionKind>,
    pub reduction_buffer_binding: Option<u32>,
    pub predicate: Option<GpuBlock>,
    pub body: GpuBlock,
    pub reduction_expr: Option<GpuBlock>,
}

impl GpuKernelIr {
    pub fn uses_f64(&self) -> bool {
        self.buffers.iter().any(|b| b.elem_ty == GpuScalarType::F64)
            || self.scalars.iter().any(|s| s.ty == GpuScalarType::F64)
            || self.reduction_kind == Some(ReductionKind::SumF64)
    }

    pub fn uses_i64(&self) -> bool {
        self.buffers.iter().any(|b| matches!(b.elem_ty, GpuScalarType::I64 | GpuScalarType::U64))
            || self.scalars.iter().any(|s| matches!(s.ty, GpuScalarType::I64 | GpuScalarType::U64))
            || matches!(
                self.reduction_kind,
                Some(ReductionKind::SumI64 | ReductionKind::SumU64 | ReductionKind::CountU64)
            )
    }

    pub fn uses_bool_buffer(&self) -> bool {
        self.buffers.iter().any(|b| b.elem_ty == GpuScalarType::Bool)
    }
}

/// Record of a loop rejected from GPU offload (proving `effect(pure)` safety).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedGpuLoop {
    pub source_fn: String,
    pub op_id: u32,
    pub effect: Effect,
    pub reason: String,
}

/// Full module of GPU kernels extracted from a `HirProgram`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuModuleIr {
    pub module_name: String,
    pub kernels: Vec<GpuKernelIr>,
    pub rejected: Vec<RejectedGpuLoop>,
}

/// Extracts all `GpuOffloadEligible` `effect(pure)` kernels from `hir`.
pub fn extract_gpu_module(hir: &HirProgram) -> GpuModuleIr {
    let mut module = GpuModuleIr {
        module_name: "vuro_gpu_kernels".to_string(),
        kernels: Vec::new(),
        rejected: Vec::new(),
    };

    for func in &hir.functions {
        let fn_sym = mangle_fn_name(func);
        for (op_id, fl) in func.fused_loops() {
            if func.effect != Effect::Pure || fl.effect != Effect::Pure {
                module.rejected.push(RejectedGpuLoop {
                    source_fn: func.qualified_name.clone(),
                    op_id: op_id.0,
                    effect: Effect::join(func.effect, fl.effect),
                    reason: format!("{:?}", fl.parallel_plan.reject_reason),
                });
                continue;
            }
            let Some(gpu_plan) = &fl.parallel_plan.gpu else {
                module.rejected.push(RejectedGpuLoop {
                    source_fn: func.qualified_name.clone(),
                    op_id: op_id.0,
                    effect: fl.effect,
                    reason: format!(
                        "{:?}",
                        fl.parallel_plan
                            .reject_reason
                            .clone()
                            .unwrap_or(ParallelRejectReason::UnsupportedOp("not_gpu_eligible".into()))
                    ),
                });
                continue;
            };
            if let Some(kernel) = lower_fused_loop(&fn_sym, op_id, gpu_plan.block_size, fl, func) {
                module.kernels.push(kernel);
            }
        }
    }

    module
}

fn lower_fused_loop(
    fn_sym: &str,
    op_id: OpId,
    block_size: u32,
    fl: &FusedLoop,
    func: &HirFunction,
) -> Option<GpuKernelIr> {
    let mut cols: Vec<(u32, String, GpuScalarType)> = Vec::new();
    for acc in &fl.col_accesses {
        let scalar = GpuScalarType::from_hir(&acc.elem_ty)?;
        if !cols.iter().any(|(c, _, _)| *c == acc.col_idx) {
            let clean = if acc.field_name.is_empty() {
                format!("col{}", acc.col_idx)
            } else {
                format!("col{}_{}", acc.col_idx, acc.field_name)
            };
            cols.push((acc.col_idx, clean, scalar));
        }
    }
    cols.sort_by_key(|(c, _, _)| *c);

    let mut buffers = Vec::with_capacity(cols.len() + 1);
    let mut col_to_binding = HashMap::new();
    for (idx, (col_idx, name, elem_ty)) in cols.into_iter().enumerate() {
        let is_read = fl.read_cols.contains(&col_idx);
        let is_write = fl.write_cols.contains(&col_idx);
        let access = match (is_read, is_write) {
            (true, true) => BufferAccess::ReadWrite,
            (false, true) => BufferAccess::WriteOnly,
            _ => BufferAccess::ReadOnly,
        };
        let binding_index = idx as u32;
        col_to_binding.insert(col_idx, (binding_index, elem_ty));
        buffers.push(GpuBufferParam { binding_index, col_idx, name, elem_ty, access });
    }

    let outer_ids = collect_outer_refs(fl);
    let mut scalars = Vec::with_capacity(outer_ids.len());
    let mut outer_to_param = HashMap::new();
    for (j, oid) in outer_ids.iter().enumerate() {
        let ty = GpuScalarType::from_hir(&func.ops[oid.index()].ty)?;
        let param_index = j as u32;
        outer_to_param.insert(*oid, (param_index, ty));
        scalars.push(GpuScalarParam { param_index, name: format!("outer{j}"), ty });
    }

    let mut reduction_kind = None;
    let mut reduction_buffer_binding = None;
    if let Some(red) = &fl.reduction {
        let rty = GpuScalarType::from_hir(&red.kind.result_type())?;
        let binding_index = buffers.len() as u32;
        buffers.push(GpuBufferParam {
            binding_index,
            col_idx: u32::MAX,
            name: "out_red".to_string(),
            elem_ty: rty,
            access: BufferAccess::WriteOnly,
        });
        reduction_kind = Some(red.kind);
        reduction_buffer_binding = Some(binding_index);
    }

    let mut lowerer = RegionLowerer {
        col_to_binding: &col_to_binding,
        outer_to_param: &outer_to_param,
        locals: HashMap::new(),
    };

    let predicate = fl.predicate.as_ref().map(|p| lowerer.lower_region(p, false));
    let body = fl
        .update_body
        .as_ref()
        .map(|u| lowerer.lower_region(u, false))
        .unwrap_or_default();
    let reduction_expr = fl
        .reduction
        .as_ref()
        .map(|r| lowerer.lower_region(&r.expr, true));

    Some(GpuKernelIr {
        symbol: format!("__vuro_gpu_{fn_sym}_op{}", op_id.0),
        source_fn: func.qualified_name.clone(),
        block_size,
        buffers,
        scalars,
        reduction_kind,
        reduction_buffer_binding,
        predicate,
        body,
        reduction_expr,
    })
}

struct RegionLowerer<'a> {
    col_to_binding: &'a HashMap<u32, (u32, GpuScalarType)>,
    outer_to_param: &'a HashMap<OpId, (u32, GpuScalarType)>,
    locals: HashMap<LocalId, usize>,
}

impl<'a> RegionLowerer<'a> {
    fn lower_region(&mut self, reg: &SubExprRegion, emit_reduction_store: bool) -> GpuBlock {
        let mut block = GpuBlock::default();
        let mut op_to_expr: Vec<Option<usize>> = vec![None; reg.ops.len()];
        let mut local_exprs = HashMap::new();
        let row_idx_used_as_value = reg.ops.iter().any(|n| match &n.op {
            HirOp::Binary { lhs, rhs, .. } => {
                is_row_index(reg, *lhs) || is_row_index(reg, *rhs)
            }
            HirOp::Unary { operand, .. } | HirOp::LocalStore { val: operand, .. } => {
                is_row_index(reg, *operand)
            }
            HirOp::ColStore { val, .. } => is_row_index(reg, *val),
            HirOp::Select { cond, then_val, else_val } => {
                is_row_index(reg, *cond)
                    || is_row_index(reg, *then_val)
                    || is_row_index(reg, *else_val)
            }
            _ => false,
        }) || reg.yield_val.is_some_and(|y| is_row_index(reg, y));

        for (idx, node) in reg.ops.iter().enumerate() {
            let produced = match &node.op {
                HirOp::RowIndex => {
                    if row_idx_used_as_value {
                        Some(push_expr(&mut block, GpuExpr::ThreadIdx))
                    } else {
                        None
                    }
                }
                HirOp::OuterRef(oid) => self
                    .outer_to_param
                    .get(oid)
                    .map(|(p, _)| push_expr(&mut block, GpuExpr::ScalarParam(*p))),
                HirOp::ConstInt { bits, ty } => GpuScalarType::from_hir(ty)
                    .map(|st| push_expr(&mut block, GpuExpr::ConstInt { bits: *bits, ty: st })),
                HirOp::ConstFloat { bits, ty } => GpuScalarType::from_hir(ty)
                    .map(|st| push_expr(&mut block, GpuExpr::ConstFloat { bits: *bits, ty: st })),
                HirOp::ConstBool(b) => Some(push_expr(&mut block, GpuExpr::ConstBool(*b))),
                HirOp::LocalLoad(l) => local_exprs.get(l).copied().or_else(|| self.locals.get(l).copied()),
                HirOp::LocalStore { local, val } => {
                    if let Some(e) = op_to_expr[val.index()] {
                        local_exprs.insert(*local, e);
                        self.locals.insert(*local, e);
                    }
                    None
                }
                HirOp::ColLoad { col_idx, .. } => self.col_to_binding.get(col_idx).map(|(b, ty)| {
                    push_expr(&mut block, GpuExpr::BufferLoad { binding_index: *b, ty: *ty })
                }),
                HirOp::ColStore { col_idx, val, .. } => {
                    if let (Some(e), Some(&(binding_index, elem_ty))) =
                        (op_to_expr[val.index()], self.col_to_binding.get(col_idx))
                    {
                        block.stmts.push(GpuStmt::BufferStore { binding_index, val: e, elem_ty });
                    }
                    None
                }
                HirOp::Binary { op, lhs, rhs } => {
                    let lv = op_to_expr[lhs.index()];
                    let rv = op_to_expr[rhs.index()];
                    let lhs_ty = GpuScalarType::from_hir(&reg.ops[lhs.index()].ty);
                    let res_ty = GpuScalarType::from_hir(&node.ty);
                    match (lv, rv, lhs_ty, res_ty) {
                        (Some(l), Some(r), Some(lt), Some(rt)) => Some(push_expr(
                            &mut block,
                            GpuExpr::Binary { op: *op, lhs: l, rhs: r, lhs_ty: lt, ty: rt },
                        )),
                        _ => None,
                    }
                }
                HirOp::Unary { op, operand } => {
                    let xv = op_to_expr[operand.index()];
                    let rt = GpuScalarType::from_hir(&node.ty);
                    match (xv, rt) {
                        (Some(x), Some(ty)) => {
                            Some(push_expr(&mut block, GpuExpr::Unary { op: *op, operand: x, ty }))
                        }
                        _ => None,
                    }
                }
                HirOp::Select { cond, then_val, else_val } => {
                    let cv = op_to_expr[cond.index()];
                    let tv = op_to_expr[then_val.index()];
                    let ev = op_to_expr[else_val.index()];
                    let rt = GpuScalarType::from_hir(&node.ty);
                    match (cv, tv, ev, rt) {
                        (Some(c), Some(t), Some(e), Some(ty)) => Some(push_expr(
                            &mut block,
                            GpuExpr::Select { cond: c, then_val: t, else_val: e, ty },
                        )),
                        _ => None,
                    }
                }
                _ => None,
            };
            op_to_expr[idx] = produced;
        }

        block.yield_expr = reg.yield_val.and_then(|y| op_to_expr.get(y.index()).copied().flatten());
        if emit_reduction_store {
            if let (Some(y_id), Some(y_expr)) = (reg.yield_val, block.yield_expr) {
                if let Some(elem_ty) = GpuScalarType::from_hir(&reg.ops[y_id.index()].ty) {
                    block.stmts.push(GpuStmt::ReductionStore { val: y_expr, elem_ty });
                }
            }
        }
        block
    }
}

fn is_row_index(reg: &SubExprRegion, id: OpId) -> bool {
    matches!(reg.ops.get(id.index()).map(|n| &n.op), Some(HirOp::RowIndex))
}

fn push_expr(block: &mut GpuBlock, expr: GpuExpr) -> usize {
    let idx = block.exprs.len();
    block.exprs.push(expr);
    idx
}

fn collect_outer_refs(fl: &FusedLoop) -> Vec<OpId> {
    let mut set = BTreeSet::new();
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)]
        .into_iter()
        .flatten()
    {
        for n in &r.ops {
            if let HirOp::OuterRef(o) = n.op {
                set.insert(o);
            }
        }
    }
    set.into_iter().collect()
}
