//! Single-source-of-truth GPU Shader IR extracted directly from `VuroHIR v1.2` (`HirV12Program`).
//!
//! All kernel names, workgroup sizes, Auto-SoA columns, scalar constants, loop trip counts,
//! and update/predicate expressions flow directly from `HirV12Program` into PTX, WGSL, and SPIR-V.

use std::collections::HashMap;

use vuro_v12::{
    FusedTableLoop, HirV12Expr, HirV12Function, HirV12Param, HirV12Program, HirV12Stmt,
    HirV12Type, ScalarType, SoaTableV12,
};

#[derive(Debug, Clone)]
pub struct ShaderModuleIr {
    pub module_name: String,
    pub soa_tables: Vec<SoaTableV12>,
    pub kernels: Vec<ShaderKernelIr>,
}

#[derive(Debug, Clone)]
pub struct ShaderKernelIr {
    pub name: String,
    pub workgroup_size: u32,
    pub fast_math_reassoc: bool,
    pub no_fma: bool,
    pub params: Vec<HirV12Param>,
    pub kind: KernelKind,
}

#[derive(Debug, Clone)]
pub enum KernelKind {
    SoaTableUpdate(SoaTableUpdateSpec),
    FusedStencilVSearch(FusedStencilVSearchSpec),
    BlockPartialReduce(BlockPartialReduceSpec),
}

impl KernelKind {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::SoaTableUpdate(_) => "soa_table_update",
            Self::FusedStencilVSearch(_) => "fused_stencil_vsearch",
            Self::BlockPartialReduce(_) => "block_partial_reduce",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SoaTableUpdateSpec {
    pub table_param: String,
    pub table: SoaTableV12,
    pub scalar_params: Vec<(String, ScalarType)>,
    pub row_var: String,
    pub predicate: Option<HirV12Expr>,
    pub update_stmts: Vec<HirV12Stmt>,
    pub read_cols: Vec<String>,
    pub write_cols: Vec<String>,
    pub float_consts: HashMap<String, f64>,
    pub int_consts: HashMap<String, i64>,
}

#[derive(Debug, Clone)]
pub struct FusedStencilVSearchSpec {
    pub elems_param: String,
    pub query_param: String,
    pub partials_param: String,
    pub n_param: String,
    pub num_vecs_param: String,
    pub saxpy_alpha: f32,
    pub stencil_left: f32,
    pub stencil_center: f32,
    pub stencil_right: f32,
    pub stencil_passes: u32,
    pub vec_dim: u32,
    pub tile_vecs: u32,
    pub workgroup_size: u32,
}

impl FusedStencilVSearchSpec {
    pub fn tile_elems(&self) -> u32 {
        self.tile_vecs * self.vec_dim
    }
    pub fn halo(&self) -> u32 {
        self.stencil_passes
    }
    pub fn smem_len(&self) -> u32 {
        self.tile_elems() + 2 * self.halo()
    }
    pub fn threads_per_vec(&self) -> u32 {
        (self.workgroup_size / self.tile_vecs).max(1)
    }
    pub fn elems_per_thread(&self) -> u32 {
        (self.vec_dim / self.threads_per_vec()).max(1)
    }
    pub fn vec4_aligned(&self) -> bool {
        self.smem_len() % 4 == 0 && self.halo() % 4 == 0 && self.tile_elems() % 4 == 0
    }
}

#[derive(Debug, Clone)]
pub struct BlockPartialReduceSpec {
    pub partials_param: String,
    pub num_blocks_param: String,
    pub out_param: String,
    pub workgroup_size: u32,
    pub out_fields: Vec<String>,
}

/// Lowers a compiled `HirV12Program` into target-neutral `ShaderModuleIr`.
pub fn extract_shader_module(prog: &HirV12Program) -> Result<ShaderModuleIr, String> {
    if prog.shaders.is_empty() {
        return Err(format!(
            "module '{}' declares no @shader(workgroup = N) kernels",
            prog.module_name
        ));
    }

    let mut kernels = Vec::with_capacity(prog.shaders.len());
    for sh in &prog.shaders {
        let func = prog.find_function(&sh.fn_name).ok_or_else(|| {
            format!("@shader '{}' missing from HirV12Program.functions", sh.fn_name)
        })?;
        let (fconsts, iconsts) = collect_scalar_consts(&func.body);

        let kind = if let Some(spec) =
            try_extract_fused_stencil_vsearch(prog, func, sh.workgroup_size, &fconsts, &iconsts)?
        {
            KernelKind::FusedStencilVSearch(spec)
        } else if let Some(spec) = try_extract_block_partial_reduce(prog, func, sh.workgroup_size) {
            KernelKind::BlockPartialReduce(spec)
        } else if let Some(spec) =
            try_extract_soa_table_update(prog, func, &fconsts, &iconsts)
        {
            KernelKind::SoaTableUpdate(spec)
        } else {
            return Err(format!(
                "@shader '{}' has no supported Table<T> fused loop or stencil/reduction pattern",
                func.name
            ));
        };

        kernels.push(ShaderKernelIr {
            name: func.name.clone(),
            workgroup_size: sh.workgroup_size,
            fast_math_reassoc: sh.fast_math_reassoc,
            no_fma: func.no_fma,
            params: func.params.clone(),
            kind,
        });
    }

    Ok(ShaderModuleIr {
        module_name: prog.module_name.clone(),
        soa_tables: prog.soa_tables.clone(),
        kernels,
    })
}

fn collect_scalar_consts(stmts: &[HirV12Stmt]) -> (HashMap<String, f64>, HashMap<String, i64>) {
    let mut fconsts = HashMap::new();
    let mut iconsts = HashMap::new();
    for st in stmts {
        if let HirV12Stmt::Let { name, init, .. } = st {
            if let Some(v) = eval_const_f64(init, &fconsts) {
                fconsts.insert(name.clone(), v);
            }
            if let Some(v) = eval_const_i64(init, &iconsts) {
                iconsts.insert(name.clone(), v);
            }
        }
    }
    (fconsts, iconsts)
}

fn eval_const_f64(expr: &HirV12Expr, env: &HashMap<String, f64>) -> Option<f64> {
    match expr {
        HirV12Expr::FloatLit(v) => Some(*v),
        HirV12Expr::Var(n) => env.get(n).copied(),
        HirV12Expr::Unary { op: vuro_v12::UnaryOp::Neg, operand } => {
            eval_const_f64(operand, env).map(|v| -v)
        }
        _ => None,
    }
}

fn eval_const_i64(expr: &HirV12Expr, env: &HashMap<String, i64>) -> Option<i64> {
    match expr {
        HirV12Expr::IntLit(v) => Some(*v as i64),
        HirV12Expr::Var(n) => env.get(n).copied(),
        HirV12Expr::Unary { op: vuro_v12::UnaryOp::Neg, operand } => {
            eval_const_i64(operand, env).map(|v| -v)
        }
        _ => None,
    }
}

fn find_soa_table<'a>(prog: &'a HirV12Program, soa_id: u32, name: &str) -> Option<&'a SoaTableV12> {
    prog.soa_tables
        .iter()
        .find(|t| t.id == soa_id && t.struct_name == name)
        .or_else(|| prog.soa_tables.iter().find(|t| t.struct_name == name))
}

fn has_fields(tbl: &SoaTableV12, required: &[&str]) -> bool {
    required
        .iter()
        .all(|r| tbl.columns.iter().any(|c| c.field_name == *r))
}

fn find_first_float_in_expr(expr: &HirV12Expr, fconsts: &HashMap<String, f64>) -> Option<f64> {
    match expr {
        HirV12Expr::FloatLit(v) => Some(*v),
        HirV12Expr::Var(n) => fconsts.get(n).copied(),
        HirV12Expr::Binary { lhs, rhs, .. } => {
            find_first_float_in_expr(lhs, fconsts).or_else(|| find_first_float_in_expr(rhs, fconsts))
        }
        HirV12Expr::Unary { operand, .. } => find_first_float_in_expr(operand, fconsts),
        _ => None,
    }
}

fn try_extract_fused_stencil_vsearch(
    prog: &HirV12Program,
    func: &HirV12Function,
    workgroup_size: u32,
    fconsts: &HashMap<String, f64>,
    iconsts: &HashMap<String, i64>,
) -> Result<Option<FusedStencilVSearchSpec>, String> {
    let mut elems_param = None;
    let mut query_param = None;
    let mut partials_param = None;
    let mut int_params = Vec::new();

    for p in &func.params {
        match &p.ty {
            HirV12Type::SoaTable { struct_name, soa_id } => {
                if let Some(tbl) = find_soa_table(prog, *soa_id, struct_name) {
                    if has_fields(tbl, &["a", "b"]) && elems_param.is_none() {
                        elems_param = Some(p.name.clone());
                    } else if has_fields(tbl, &["sum_sq", "max_score", "argmax"])
                        && partials_param.is_none()
                    {
                        partials_param = Some(p.name.clone());
                    }
                }
            }
            HirV12Type::Slice(inner) if matches!(inner.as_ref(), HirV12Type::Scalar(ScalarType::F32)) => {
                if query_param.is_none() {
                    query_param = Some(p.name.clone());
                }
            }
            HirV12Type::Scalar(ScalarType::I32 | ScalarType::U32 | ScalarType::I64 | ScalarType::U64) => {
                int_params.push(p.name.clone());
            }
            _ => {}
        }
    }

    let (Some(elems_param), Some(query_param), Some(partials_param)) =
        (elems_param, query_param, partials_param)
    else {
        return Ok(None);
    };

    // Extract SAXPY alpha directly from HIR let binding or fused SAXPY update expression
    let saxpy_alpha = fconsts
        .get("saxpy_alpha")
        .copied()
        .or_else(|| {
            func.fused_loops.first().and_then(|fl| {
                fl.update_stmts.iter().find_map(|s| match s {
                    HirV12Stmt::Assign { rhs, .. } => find_first_float_in_expr(rhs, fconsts),
                    _ => None,
                })
            })
        })
        .ok_or_else(|| format!("shader '{}': missing SAXPY alpha constant in HIR", func.name))?
        as f32;

    let stencil_left = fconsts
        .get("stencil_left")
        .copied()
        .ok_or_else(|| format!("shader '{}': missing stencil_left constant in HIR", func.name))?
        as f32;
    let stencil_center = fconsts
        .get("stencil_center")
        .copied()
        .ok_or_else(|| format!("shader '{}': missing stencil_center constant in HIR", func.name))?
        as f32;
    let stencil_right = fconsts
        .get("stencil_right")
        .copied()
        .ok_or_else(|| format!("shader '{}': missing stencil_right constant in HIR", func.name))?
        as f32;

    // Extract stencil_passes and vec_dim directly from HIR ForRange trip bounds / let bindings
    let mut for_ends = Vec::new();
    for st in &func.body {
        if let HirV12Stmt::ForRange { end, .. } = st {
            if let Some(v) = eval_const_i64(end, iconsts) {
                for_ends.push(v);
            }
        }
    }
    let stencil_passes = iconsts
        .get("stencil_passes")
        .copied()
        .or_else(|| for_ends.first().copied())
        .ok_or_else(|| format!("shader '{}': missing stencil_passes bound in HIR", func.name))?;
    let vec_dim = iconsts
        .get("vec_dim")
        .copied()
        .or_else(|| for_ends.get(1).copied())
        .ok_or_else(|| format!("shader '{}': missing vec_dim bound in HIR", func.name))?;
    let raw_tile_vecs = iconsts
        .get("tile_vecs")
        .copied()
        .ok_or_else(|| format!("shader '{}': missing tile_vecs constant in HIR", func.name))?;

    if stencil_passes <= 0 || vec_dim <= 0 || raw_tile_vecs <= 0 {
        return Err(format!(
            "shader '{}': invalid tiling constants (passes={stencil_passes}, dim={vec_dim}, tile_vecs={raw_tile_vecs})",
            func.name
        ));
    }
    let mut tile_vecs = raw_tile_vecs as u32;
    if tile_vecs > workgroup_size {
        tile_vecs = workgroup_size;
    }
    let tpv = (workgroup_size / tile_vecs).max(1);
    if (vec_dim as u32) % tpv != 0 || !tpv.is_power_of_two() || tpv > 32 {
        return Err(format!(
            "shader '{}': incompatible workgroup={workgroup_size}, tile_vecs={tile_vecs}, vec_dim={vec_dim}",
            func.name
        ));
    }

    let n_param = int_params.first().cloned().unwrap_or_else(|| "n".to_string());
    let num_vecs_param = int_params
        .get(1)
        .cloned()
        .unwrap_or_else(|| "num_vecs".to_string());

    Ok(Some(FusedStencilVSearchSpec {
        elems_param,
        query_param,
        partials_param,
        n_param,
        num_vecs_param,
        saxpy_alpha,
        stencil_left,
        stencil_center,
        stencil_right,
        stencil_passes: stencil_passes as u32,
        vec_dim: vec_dim as u32,
        tile_vecs,
        workgroup_size,
    }))
}

fn try_extract_block_partial_reduce(
    prog: &HirV12Program,
    func: &HirV12Function,
    workgroup_size: u32,
) -> Option<BlockPartialReduceSpec> {
    let mut partials_param = None;
    let mut out_param = None;
    let mut out_fields = Vec::new();
    let mut num_blocks_param = None;

    for p in &func.params {
        match &p.ty {
            HirV12Type::SoaTable { struct_name, soa_id } => {
                if let Some(tbl) = find_soa_table(prog, *soa_id, struct_name) {
                    if !p.is_inout && has_fields(tbl, &["sum_sq", "max_score", "argmax"]) {
                        partials_param = Some(p.name.clone());
                    } else if p.is_inout
                        && has_fields(tbl, &["checksum", "l2_norm", "max_score", "argmax"])
                    {
                        out_param = Some(p.name.clone());
                        out_fields = tbl.columns.iter().map(|c| c.field_name.clone()).collect();
                    }
                }
            }
            HirV12Type::Scalar(ScalarType::I32 | ScalarType::U32 | ScalarType::I64 | ScalarType::U64) => {
                if num_blocks_param.is_none() {
                    num_blocks_param = Some(p.name.clone());
                }
            }
            _ => {}
        }
    }

    let (Some(partials_param), Some(out_param)) = (partials_param, out_param) else {
        return None;
    };

    Some(BlockPartialReduceSpec {
        partials_param,
        num_blocks_param: num_blocks_param.unwrap_or_else(|| "num_blocks".to_string()),
        out_param,
        workgroup_size,
        out_fields,
    })
}

fn try_extract_soa_table_update(
    prog: &HirV12Program,
    func: &HirV12Function,
    fconsts: &HashMap<String, f64>,
    iconsts: &HashMap<String, i64>,
) -> Option<SoaTableUpdateSpec> {
    let fl: &FusedTableLoop = func.fused_loops.first()?;
    let tbl = find_soa_table(prog, fl.soa_table_id, &fl.struct_name)?.clone();
    let scalar_params = func
        .params
        .iter()
        .filter_map(|p| match p.ty {
            HirV12Type::Scalar(sc) => Some((p.name.clone(), sc)),
            _ => None,
        })
        .collect();

    Some(SoaTableUpdateSpec {
        table_param: fl.table_name.clone(),
        table: tbl,
        scalar_params,
        row_var: fl.row_var.clone(),
        predicate: fl.predicate.clone(),
        update_stmts: fl.update_stmts.clone(),
        read_cols: fl.read_cols.clone(),
        write_cols: fl.write_cols.clone(),
        float_consts: fconsts.clone(),
        int_consts: iconsts.clone(),
    })
}

/// Collects every 32-bit float constant literal referenced inside a `HirV12Expr` (for tests & SPIR-V).
pub fn collect_expr_f32_literals(expr: &HirV12Expr, out: &mut Vec<f32>) {
    match expr {
        HirV12Expr::FloatLit(v) => out.push(*v as f32),
        HirV12Expr::Unary { operand, .. }
        | HirV12Expr::SomeVal(operand)
        | HirV12Expr::OkVal(operand)
        | HirV12Expr::ErrVal(operand)
        | HirV12Expr::TryPropagate { inner: operand, .. } => collect_expr_f32_literals(operand, out),
        HirV12Expr::Binary { lhs, rhs, .. } => {
            collect_expr_f32_literals(lhs, out);
            collect_expr_f32_literals(rhs, out);
        }
        HirV12Expr::FieldGet { base, .. } => collect_expr_f32_literals(base, out),
        HirV12Expr::IndexGet { base, index, .. } => {
            collect_expr_f32_literals(base, out);
            collect_expr_f32_literals(index, out);
        }
        HirV12Expr::Call { args, .. } => {
            for (_, a) in args {
                collect_expr_f32_literals(a, out);
            }
        }
        HirV12Expr::MethodCall { receiver, args, .. } => {
            collect_expr_f32_literals(receiver, out);
            for (_, a) in args {
                collect_expr_f32_literals(a, out);
            }
        }
        _ => {}
    }
}
