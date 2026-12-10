//! Unified Cross-OS Shader Backend (`Naga`-compatible architecture).
//!
//! Translates the same target-neutral `GpuKernelIr` (extracted from VURO `effect(pure)` HIR) into:
//! - **Vulkan SPIR-V 1.3 binary (`.spv`)** with valid `0x07230203` header and structured compute CFG
//! - **Apple Metal Shading Language (`.metal`)** compute kernels (macOS / iOS Apple Silicon)
//! - **Microsoft DirectX 12 HLSL (`.hlsl`)** `[numthreads(256, 1, 1)]` compute shaders (Windows DX12)
//! - **NVIDIA CUDA C (`.cu`)** kernels targeting Ampere `sm_86` (RTX 3090)

use std::collections::HashMap;
use std::fmt::Write;

use vuro_hir::{HirBinOp, HirUnaryOp};

use crate::kernel_ir::{
    BufferAccess, GpuBlock, GpuExpr, GpuKernelIr, GpuModuleIr, GpuScalarType, GpuStmt,
};

pub const SPIRV_MAGIC: u32 = 0x0723_0203;
pub const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
pub const VURO_SPIRV_GENERATOR_ID: u32 = 0x0056_4558; // "VURO"

/// Decoded SPIR-V binary header for validation and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpirvHeader {
    pub magic: u32,
    pub version: u32,
    pub generator: u32,
    pub bound: u32,
    pub schema: u32,
    pub word_count: usize,
    pub instruction_count: usize,
}

/// Validates a SPIR-V binary word stream (magic, header alignment, instruction length framing, bound).
pub fn validate_spirv_binary(bytes: &[u8]) -> Result<SpirvHeader, String> {
    if bytes.len() < 20 || !bytes.len().is_multiple_of(4) {
        return Err(format!("invalid SPIR-V byte length {}", bytes.len()));
    }
    let words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if words[0] != SPIRV_MAGIC {
        return Err(format!("invalid SPIR-V magic: 0x{:08x}", words[0]));
    }
    if words[4] != 0 {
        return Err(format!("unsupported SPIR-V schema: {}", words[4]));
    }
    let mut pos = 5usize;
    let mut insts = 0usize;
    let mut saw_capability = false;
    let mut saw_entry_point = false;
    let mut saw_fn_end = false;
    while pos < words.len() {
        let wc = (words[pos] >> 16) as usize;
        let op = (words[pos] & 0xFFFF) as u16;
        if wc == 0 || pos + wc > words.len() {
            return Err(format!("corrupt SPIR-V instruction at word {pos} (wc={wc})"));
        }
        if op == 17 {
            saw_capability = true;
        } else if op == 15 {
            saw_entry_point = true;
        } else if op == 56 {
            saw_fn_end = true;
        }
        pos += wc;
        insts += 1;
    }
    if !saw_capability || !saw_entry_point || !saw_fn_end {
        return Err(format!(
            "incomplete SPIR-V module (cap={saw_capability}, entry={saw_entry_point}, fn_end={saw_fn_end})"
        ));
    }
    Ok(SpirvHeader {
        magic: words[0],
        version: words[1],
        generator: words[2],
        bound: words[3],
        schema: words[4],
        word_count: words.len(),
        instruction_count: insts,
    })
}

/// Emits a valid standalone SPIR-V 1.3 binary (`.spv`) for a single `GpuKernelIr`.
pub fn emit_spirv_binary(kernel: &GpuKernelIr) -> Vec<u8> {
    let mut b = SpirvBuilder::new();
    b.build_kernel(kernel);
    b.finish()
}

/// Emits Apple Metal Shading Language (`.metal`) for all kernels in `module`.
pub fn emit_metal_msl(module: &GpuModuleIr) -> String {
    let mut out = String::with_capacity(2048);
    writeln!(out, "// VURO Cross-OS GPU Shader — Apple Metal Shading Language (MSL)").unwrap();
    writeln!(out, "#include <metal_stdlib>").unwrap();
    writeln!(out, "using namespace metal;\n").unwrap();

    for k in &module.kernels {
        let mut params = vec!["constant uint& vuro_n [[buffer(0)]]".to_string()];
        for (i, buf) in k.buffers.iter().enumerate() {
            let qual = if buf.access == BufferAccess::ReadOnly { "const device" } else { "device" };
            params.push(format!(
                "{qual} {}* {} [[buffer({})]]",
                metal_mem_type(buf.elem_ty),
                buf.name,
                i + 1
            ));
        }
        for (j, sc) in k.scalars.iter().enumerate() {
            params.push(format!(
                "constant {}& {} [[buffer({})]]",
                metal_scalar_type(sc.ty),
                sc.name,
                k.buffers.len() + 1 + j
            ));
        }
        params.push("uint gid [[thread_position_in_grid]]".to_string());

        writeln!(out, "// block_size = {}", k.block_size).unwrap();
        writeln!(out, "kernel void {}(\n    {}\n) {{", k.symbol, params.join(",\n    ")).unwrap();
        writeln!(out, "    if (gid >= vuro_n) return;").unwrap();
        emit_c_style_body(&mut out, k, ShaderLang::Metal);
        writeln!(out, "}}\n").unwrap();
    }
    out
}

/// Emits Windows DirectX 12 HLSL (`.hlsl`) compute shaders for all kernels in `module`.
pub fn emit_dx12_hlsl(module: &GpuModuleIr) -> String {
    let mut out = String::with_capacity(2048);
    writeln!(out, "// VURO Cross-OS GPU Shader — DirectX 12 HLSL Compute Shader (SM 6.0)").unwrap();

    for (kidx, k) in module.kernels.iter().enumerate() {
        writeln!(out, "\ncbuffer VuroParams_{kidx} : register(b{kidx}) {{").unwrap();
        writeln!(out, "    uint vuro_n;").unwrap();
        for sc in &k.scalars {
            writeln!(out, "    {} {};", hlsl_scalar_type(sc.ty), sc.name).unwrap();
        }
        writeln!(out, "}};").unwrap();

        let (mut srv, mut uav) = (0u32, 0u32);
        for buf in &k.buffers {
            let elem = hlsl_mem_type(buf.elem_ty);
            if buf.access == BufferAccess::ReadOnly {
                writeln!(out, "StructuredBuffer<{elem}> {} : register(t{srv});", buf.name).unwrap();
                srv += 1;
            } else {
                writeln!(out, "RWStructuredBuffer<{elem}> {} : register(u{uav});", buf.name).unwrap();
                uav += 1;
            }
        }

        writeln!(out, "[numthreads({}, 1, 1)]", k.block_size).unwrap();
        writeln!(out, "void {}(uint3 dtid : SV_DispatchThreadID) {{", k.symbol).unwrap();
        writeln!(out, "    uint gid = dtid.x;").unwrap();
        writeln!(out, "    if (gid >= vuro_n) return;").unwrap();
        emit_c_style_body(&mut out, k, ShaderLang::Hlsl);
        writeln!(out, "}}").unwrap();
    }
    out
}

/// Emits NVIDIA CUDA C (`.cu`) kernels targeting Ampere `sm_86` for all kernels in `module`.
pub fn emit_cuda_source(module: &GpuModuleIr) -> String {
    let mut out = String::with_capacity(2048);
    writeln!(out, "// VURO Cross-OS GPU Shader — NVIDIA CUDA C (target sm_86 Ampere)").unwrap();
    writeln!(out, "#include <stdint.h>\n").unwrap();

    for k in &module.kernels {
        let mut params = vec!["uint64_t vuro_n".to_string()];
        for buf in &k.buffers {
            let qual = if buf.access == BufferAccess::ReadOnly { "const " } else { "" };
            params.push(format!("{qual}{}* __restrict__ {}", cuda_mem_type(buf.elem_ty), buf.name));
        }
        for sc in &k.scalars {
            params.push(format!("{} {}", cuda_scalar_type(sc.ty), sc.name));
        }
        writeln!(
            out,
            "extern \"C\" __global__ void __launch_bounds__({}) {}(\n    {}\n) {{",
            k.block_size,
            k.symbol,
            params.join(",\n    ")
        )
        .unwrap();
        writeln!(out, "    uint64_t gid = (uint64_t)blockIdx.x * (uint64_t)blockDim.x + (uint64_t)threadIdx.x;").unwrap();
        writeln!(out, "    if (gid >= vuro_n) return;").unwrap();
        emit_c_style_body(&mut out, k, ShaderLang::Cuda);
        writeln!(out, "}}\n").unwrap();
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShaderLang {
    Metal,
    Hlsl,
    Cuda,
}

fn emit_c_style_body(out: &mut String, k: &GpuKernelIr, lang: ShaderLang) {
    let mut seq = 0u32;
    if let Some(pred) = &k.predicate {
        let cond = emit_c_block(out, k, pred, "    ", lang, &mut seq);
        if let Some(c) = cond {
            writeln!(out, "    if ({c}) {{").unwrap();
            emit_c_block(out, k, &k.body, "        ", lang, &mut seq);
            if let Some(red) = &k.reduction_expr {
                emit_c_block(out, k, red, "        ", lang, &mut seq);
            }
            if let Some(rb) = k.reduction_buffer_binding {
                let rbuf = &k.buffers[rb as usize];
                let zero = if rbuf.elem_ty.is_float() { "0.0f" } else { "0" };
                writeln!(out, "    }} else {{").unwrap();
                writeln!(out, "        {}[gid] = {zero};", rbuf.name).unwrap();
            }
            writeln!(out, "    }}").unwrap();
            return;
        }
    }
    emit_c_block(out, k, &k.body, "    ", lang, &mut seq);
    if let Some(red) = &k.reduction_expr {
        emit_c_block(out, k, red, "    ", lang, &mut seq);
    }
}

fn emit_c_block(
    out: &mut String,
    k: &GpuKernelIr,
    blk: &GpuBlock,
    ind: &str,
    lang: ShaderLang,
    seq: &mut u32,
) -> Option<String> {
    let mut vals: Vec<String> = Vec::with_capacity(blk.exprs.len());
    for expr in &blk.exprs {
        let id = *seq;
        *seq += 1;
        let var = format!("v_{id}");
        match expr {
            GpuExpr::ThreadIdx => {
                let ty = match lang {
                    ShaderLang::Metal => "ulong",
                    ShaderLang::Hlsl => "uint",
                    ShaderLang::Cuda => "uint64_t",
                };
                writeln!(out, "{ind}{ty} {var} = ({ty})gid;").unwrap();
            }
            GpuExpr::ScalarParam(p) => {
                let sc = &k.scalars[*p as usize];
                writeln!(out, "{ind}{} {var} = {};", lang_scalar(lang, sc.ty), sc.name).unwrap();
            }
            GpuExpr::ConstInt { bits, ty } => {
                writeln!(out, "{ind}{} {var} = {};", lang_scalar(lang, *ty), *bits as i64).unwrap();
            }
            GpuExpr::ConstFloat { bits, ty } => {
                let v = f64::from_bits(*bits);
                let lit = if *ty == GpuScalarType::F32 {
                    format!("{:.9e}f", v as f32)
                } else {
                    format!("{v:.17e}")
                };
                writeln!(out, "{ind}{} {var} = {lit};", lang_scalar(lang, *ty)).unwrap();
            }
            GpuExpr::ConstBool(b) => {
                writeln!(out, "{ind}bool {var} = {};", if *b { "true" } else { "false" }).unwrap();
            }
            GpuExpr::BufferLoad { binding_index, ty } => {
                let buf = &k.buffers[*binding_index as usize];
                if *ty == GpuScalarType::Bool {
                    writeln!(out, "{ind}bool {var} = ({}[gid] != 0);", buf.name).unwrap();
                } else {
                    writeln!(out, "{ind}{} {var} = {}[gid];", lang_scalar(lang, *ty), buf.name).unwrap();
                }
            }
            GpuExpr::Binary { op, lhs, rhs, ty, .. } => {
                let op_str = c_binop(*op);
                writeln!(
                    out,
                    "{ind}{} {var} = ({} {op_str} {});",
                    lang_scalar(lang, *ty),
                    vals[*lhs],
                    vals[*rhs]
                )
                .unwrap();
            }
            GpuExpr::Unary { op, operand, ty } => {
                let pre = match op {
                    HirUnaryOp::Neg => "-",
                    HirUnaryOp::Not => "!",
                    HirUnaryOp::BitNot => "~",
                };
                writeln!(out, "{ind}{} {var} = ({pre}{});", lang_scalar(lang, *ty), vals[*operand])
                    .unwrap();
            }
            GpuExpr::Select { cond, then_val, else_val, ty } => {
                writeln!(
                    out,
                    "{ind}{} {var} = ({} ? {} : {});",
                    lang_scalar(lang, *ty),
                    vals[*cond],
                    vals[*then_val],
                    vals[*else_val]
                )
                .unwrap();
            }
        }
        vals.push(var);
    }

    for stmt in &blk.stmts {
        match stmt {
            GpuStmt::BufferStore { binding_index, val, elem_ty } => {
                let buf = &k.buffers[*binding_index as usize];
                if *elem_ty == GpuScalarType::Bool {
                    let cast = match lang {
                        ShaderLang::Metal => "uchar",
                        ShaderLang::Hlsl => "uint",
                        ShaderLang::Cuda => "uint8_t",
                    };
                    writeln!(out, "{ind}{}[gid] = ({cast})({} ? 1 : 0);", buf.name, vals[*val])
                        .unwrap();
                } else {
                    writeln!(out, "{ind}{}[gid] = {};", buf.name, vals[*val]).unwrap();
                }
            }
            GpuStmt::ReductionStore { val, .. } => {
                if let Some(rb) = k.reduction_buffer_binding {
                    writeln!(out, "{ind}{}[gid] = {};", k.buffers[rb as usize].name, vals[*val])
                        .unwrap();
                }
            }
            GpuStmt::ReductionStoreZero { elem_ty } => {
                if let Some(rb) = k.reduction_buffer_binding {
                    let zero = if elem_ty.is_float() { "0.0f" } else { "0" };
                    writeln!(out, "{ind}{}[gid] = {zero};", k.buffers[rb as usize].name).unwrap();
                }
            }
        }
    }
    blk.yield_expr.and_then(|y| vals.get(y).cloned())
}

fn c_binop(op: HirBinOp) -> &'static str {
    match op {
        HirBinOp::Add => "+",
        HirBinOp::Sub => "-",
        HirBinOp::Mul => "*",
        HirBinOp::Div => "/",
        HirBinOp::Mod => "%",
        HirBinOp::Eq => "==",
        HirBinOp::Ne => "!=",
        HirBinOp::Lt => "<",
        HirBinOp::Le => "<=",
        HirBinOp::Gt => ">",
        HirBinOp::Ge => ">=",
        HirBinOp::And => "&&",
        HirBinOp::Or => "||",
        HirBinOp::BitAnd => "&",
        HirBinOp::BitOr => "|",
        HirBinOp::BitXor => "^",
        HirBinOp::Shl => "<<",
        HirBinOp::Shr => ">>",
    }
}

fn lang_scalar(lang: ShaderLang, ty: GpuScalarType) -> &'static str {
    match lang {
        ShaderLang::Metal => metal_scalar_type(ty),
        ShaderLang::Hlsl => hlsl_scalar_type(ty),
        ShaderLang::Cuda => cuda_scalar_type(ty),
    }
}

fn metal_scalar_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::F32 => "float",
        GpuScalarType::F64 => "float", // Metal GPU compute uses f32; f64 downgraded cleanly
        GpuScalarType::I32 => "int",
        GpuScalarType::I64 => "long",
        GpuScalarType::U32 => "uint",
        GpuScalarType::U64 => "ulong",
        GpuScalarType::Bool => "bool",
    }
}

fn metal_mem_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::Bool => "uchar",
        other => metal_scalar_type(other),
    }
}

fn hlsl_scalar_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::F32 => "float",
        GpuScalarType::F64 => "double",
        GpuScalarType::I32 => "int",
        GpuScalarType::I64 => "int64_t",
        GpuScalarType::U32 => "uint",
        GpuScalarType::U64 => "uint64_t",
        GpuScalarType::Bool => "bool",
    }
}

fn hlsl_mem_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::Bool => "uint",
        other => hlsl_scalar_type(other),
    }
}

fn cuda_scalar_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::F32 => "float",
        GpuScalarType::F64 => "double",
        GpuScalarType::I32 => "int32_t",
        GpuScalarType::I64 => "int64_t",
        GpuScalarType::U32 => "uint32_t",
        GpuScalarType::U64 => "uint64_t",
        GpuScalarType::Bool => "bool",
    }
}

fn cuda_mem_type(ty: GpuScalarType) -> &'static str {
    match ty {
        GpuScalarType::Bool => "uint8_t",
        other => cuda_scalar_type(other),
    }
}

// -----------------------------------------------------------------------------
// Standalone Spec-Compliant SPIR-V 1.3 Binary Builder (Zero External Crates)
// -----------------------------------------------------------------------------

const SPV_SC_INPUT: u32 = 1;
const SPV_SC_STORAGE_BUFFER: u32 = 12;

struct SpirvBuilder {
    next_id: u32,
    caps: Vec<u32>,
    exts: Vec<u32>,
    ext_imports: Vec<u32>,
    memory_model: Vec<u32>,
    entry_points: Vec<u32>,
    exec_modes: Vec<u32>,
    names: Vec<u32>,
    decorations: Vec<u32>,
    types_consts_vars: Vec<u32>,
    funcs: Vec<u32>,
    scalar_ty_ids: HashMap<GpuScalarType, u32>,
    storage_ptr_ty_ids: HashMap<GpuScalarType, u32>,
    const_u32_cache: HashMap<u32, u32>,
    const_f32_cache: HashMap<u32, u32>,
    const_f64_cache: HashMap<u64, u32>,
    const_i64_cache: HashMap<u64, u32>,
    const_i8_cache: HashMap<u8, u32>,
    const_bool_cache: HashMap<bool, u32>,
    ty_void: u32,
    ty_bool: u32,
    ty_u32: u32,
    ty_i8: Option<u32>,
    ty_u64: Option<u32>,
    ty_f32: Option<u32>,
    ty_f64: Option<u32>,
}

impl SpirvBuilder {
    fn new() -> Self {
        Self {
            next_id: 1,
            caps: Vec::new(),
            exts: Vec::new(),
            ext_imports: Vec::new(),
            memory_model: Vec::new(),
            entry_points: Vec::new(),
            exec_modes: Vec::new(),
            names: Vec::new(),
            decorations: Vec::new(),
            types_consts_vars: Vec::new(),
            funcs: Vec::new(),
            scalar_ty_ids: HashMap::new(),
            storage_ptr_ty_ids: HashMap::new(),
            const_u32_cache: HashMap::new(),
            const_f32_cache: HashMap::new(),
            const_f64_cache: HashMap::new(),
            const_i64_cache: HashMap::new(),
            const_i8_cache: HashMap::new(),
            const_bool_cache: HashMap::new(),
            ty_void: 0,
            ty_bool: 0,
            ty_u32: 0,
            ty_i8: None,
            ty_u64: None,
            ty_f32: None,
            ty_f64: None,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn emit_inst(sec: &mut Vec<u32>, opcode: u16, operands: &[u32]) {
        let wc = (operands.len() + 1) as u32;
        sec.push((wc << 16) | (opcode as u32));
        sec.extend_from_slice(operands);
    }

    fn encode_str(s: &str) -> Vec<u32> {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        bytes
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    }

    fn emit_cap(&mut self, cap: u32) {
        Self::emit_inst(&mut self.caps, 17, &[cap]);
    }

    fn emit_ext(&mut self, name: &str) {
        let words = Self::encode_str(name);
        Self::emit_inst(&mut self.exts, 10, &words);
    }

    fn emit_name(&mut self, id: u32, name: &str) {
        let mut ops = vec![id];
        ops.extend(Self::encode_str(name));
        Self::emit_inst(&mut self.names, 5, &ops);
    }

    fn ensure_scalar_ty(&mut self, ty: GpuScalarType) -> u32 {
        if let Some(&id) = self.scalar_ty_ids.get(&ty) {
            return id;
        }
        let id = match ty {
            GpuScalarType::Bool => self.ty_bool,
            GpuScalarType::I32 | GpuScalarType::U32 => self.ty_u32,
            GpuScalarType::I64 | GpuScalarType::U64 => {
                if let Some(existing) = self.ty_u64 {
                    existing
                } else {
                    let id = self.alloc_id();
                    Self::emit_inst(&mut self.types_consts_vars, 21, &[id, 64, 0]);
                    self.ty_u64 = Some(id);
                    id
                }
            }
            GpuScalarType::F32 => {
                if let Some(existing) = self.ty_f32 {
                    existing
                } else {
                    let id = self.alloc_id();
                    Self::emit_inst(&mut self.types_consts_vars, 22, &[id, 32]);
                    self.ty_f32 = Some(id);
                    id
                }
            }
            GpuScalarType::F64 => {
                if let Some(existing) = self.ty_f64 {
                    existing
                } else {
                    let id = self.alloc_id();
                    Self::emit_inst(&mut self.types_consts_vars, 22, &[id, 64]);
                    self.ty_f64 = Some(id);
                    id
                }
            }
        };
        self.scalar_ty_ids.insert(ty, id);
        id
    }

    fn ensure_i8_ty(&mut self) -> u32 {
        if let Some(id) = self.ty_i8 {
            return id;
        }
        let id = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 21, &[id, 8, 0]);
        self.ty_i8 = Some(id);
        id
    }

    fn ensure_storage_elem_ty(&mut self, ty: GpuScalarType) -> u32 {
        if ty == GpuScalarType::Bool {
            self.ensure_i8_ty()
        } else {
            self.ensure_scalar_ty(ty)
        }
    }

    fn ensure_storage_ptr_ty(&mut self, ty: GpuScalarType) -> u32 {
        if let Some(&id) = self.storage_ptr_ty_ids.get(&ty) {
            return id;
        }
        let elem = self.ensure_storage_elem_ty(ty);
        let ptr = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 32, &[ptr, SPV_SC_STORAGE_BUFFER, elem]);
        self.storage_ptr_ty_ids.insert(ty, ptr);
        ptr
    }

    fn const_u32(&mut self, val: u32) -> u32 {
        if let Some(&id) = self.const_u32_cache.get(&val) {
            return id;
        }
        let id = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 43, &[self.ty_u32, id, val]);
        self.const_u32_cache.insert(val, id);
        id
    }

    fn const_i8(&mut self, val: u8) -> u32 {
        if let Some(&id) = self.const_i8_cache.get(&val) {
            return id;
        }
        let ty = self.ensure_i8_ty();
        let id = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 43, &[ty, id, val as u32]);
        self.const_i8_cache.insert(val, id);
        id
    }

    fn const_u64(&mut self, val: u64) -> u32 {
        if let Some(&id) = self.const_i64_cache.get(&val) {
            return id;
        }
        let ty = self.ensure_scalar_ty(GpuScalarType::U64);
        let id = self.alloc_id();
        Self::emit_inst(
            &mut self.types_consts_vars,
            43,
            &[ty, id, (val & 0xFFFF_FFFF) as u32, (val >> 32) as u32],
        );
        self.const_i64_cache.insert(val, id);
        id
    }

    fn const_f32(&mut self, val: f32) -> u32 {
        let bits = val.to_bits();
        if let Some(&id) = self.const_f32_cache.get(&bits) {
            return id;
        }
        let ty = self.ensure_scalar_ty(GpuScalarType::F32);
        let id = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 43, &[ty, id, bits]);
        self.const_f32_cache.insert(bits, id);
        id
    }

    fn const_f64(&mut self, val: f64) -> u32 {
        let bits = val.to_bits();
        if let Some(&id) = self.const_f64_cache.get(&bits) {
            return id;
        }
        let ty = self.ensure_scalar_ty(GpuScalarType::F64);
        let id = self.alloc_id();
        Self::emit_inst(
            &mut self.types_consts_vars,
            43,
            &[ty, id, (bits & 0xFFFF_FFFF) as u32, (bits >> 32) as u32],
        );
        self.const_f64_cache.insert(bits, id);
        id
    }

    fn const_bool(&mut self, val: bool) -> u32 {
        if let Some(&id) = self.const_bool_cache.get(&val) {
            return id;
        }
        let id = self.alloc_id();
        let op = if val { 41 } else { 42 };
        Self::emit_inst(&mut self.types_consts_vars, op, &[self.ty_bool, id]);
        self.const_bool_cache.insert(val, id);
        id
    }

    fn build_kernel(&mut self, k: &GpuKernelIr) {
        self.emit_cap(1); // Shader
        if k.uses_f64() {
            self.emit_cap(10); // Float64
        }
        if k.uses_i64() {
            self.emit_cap(11); // Int64
        }
        if k.uses_bool_buffer() {
            self.emit_cap(39); // Int8
            self.emit_cap(4448); // StorageBuffer8BitAccess
            self.emit_ext("SPV_KHR_8bit_storage");
        }
        self.emit_ext("SPV_KHR_storage_buffer_storage_class");

        let glsl_ext = self.alloc_id();
        let mut ext_ops = vec![glsl_ext];
        ext_ops.extend(Self::encode_str("GLSL.std.450"));
        Self::emit_inst(&mut self.ext_imports, 11, &ext_ops);

        Self::emit_inst(&mut self.memory_model, 14, &[0, 1]); // Logical, GLSL450

        // Core primitive types.
        self.ty_void = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 19, &[self.ty_void]);
        self.ty_bool = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 20, &[self.ty_bool]);
        self.ty_u32 = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 21, &[self.ty_u32, 32, 0]);
        let ty_fn = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 33, &[ty_fn, self.ty_void]);

        // GlobalInvocationId built-in input variable.
        let ty_v3u32 = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 23, &[ty_v3u32, self.ty_u32, 3]);
        let ty_ptr_in_v3 = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 32, &[ty_ptr_in_v3, SPV_SC_INPUT, ty_v3u32]);
        let ty_ptr_in_u32 = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 32, &[ty_ptr_in_u32, SPV_SC_INPUT, self.ty_u32]);
        let var_gid = self.alloc_id();
        Self::emit_inst(&mut self.types_consts_vars, 59, &[ty_ptr_in_v3, var_gid, SPV_SC_INPUT]);
        Self::emit_inst(&mut self.decorations, 71, &[var_gid, 11, 28]); // BuiltIn GlobalInvocationId
        self.emit_name(var_gid, "gl_GlobalInvocationID");

        // Binding 0: Params storage struct { u32 vuro_n; outer scalars... }
        let mut param_member_tys = vec![self.ty_u32];
        let mut param_offsets = vec![0u32];
        let mut cur_off = 4u32;
        for sc in &k.scalars {
            let align = sc.ty.byte_stride().max(4);
            cur_off = (cur_off + align - 1) & !(align - 1);
            param_offsets.push(cur_off);
            let st_ty = self.ensure_storage_elem_ty(sc.ty);
            param_member_tys.push(st_ty);
            cur_off += align;
        }
        let ty_params_struct = self.alloc_id();
        let mut st_ops = vec![ty_params_struct];
        st_ops.extend_from_slice(&param_member_tys);
        Self::emit_inst(&mut self.types_consts_vars, 30, &st_ops);
        Self::emit_inst(&mut self.decorations, 71, &[ty_params_struct, 2]); // Block
        for (idx, &off) in param_offsets.iter().enumerate() {
            Self::emit_inst(&mut self.decorations, 72, &[ty_params_struct, idx as u32, 35, off]);
        }
        let ty_ptr_params = self.alloc_id();
        Self::emit_inst(
            &mut self.types_consts_vars,
            32,
            &[ty_ptr_params, SPV_SC_STORAGE_BUFFER, ty_params_struct],
        );
        let var_params = self.alloc_id();
        Self::emit_inst(
            &mut self.types_consts_vars,
            59,
            &[ty_ptr_params, var_params, SPV_SC_STORAGE_BUFFER],
        );
        Self::emit_inst(&mut self.decorations, 71, &[var_params, 34, 0]); // DescriptorSet 0
        Self::emit_inst(&mut self.decorations, 71, &[var_params, 33, 0]); // Binding 0
        self.emit_name(var_params, "vuro_params");

        // Bindings 1..N: Column storage buffers.
        let mut buf_var_ids = Vec::with_capacity(k.buffers.len());
        for (i, buf) in k.buffers.iter().enumerate() {
            let elem_ty = self.ensure_storage_elem_ty(buf.elem_ty);
            let rarr_ty = self.alloc_id();
            Self::emit_inst(&mut self.types_consts_vars, 29, &[rarr_ty, elem_ty]);
            Self::emit_inst(&mut self.decorations, 71, &[rarr_ty, 6, buf.elem_ty.byte_stride()]); // ArrayStride
            let bstruct_ty = self.alloc_id();
            Self::emit_inst(&mut self.types_consts_vars, 30, &[bstruct_ty, rarr_ty]);
            Self::emit_inst(&mut self.decorations, 71, &[bstruct_ty, 2]); // Block
            Self::emit_inst(&mut self.decorations, 72, &[bstruct_ty, 0, 35, 0]); // Member 0 Offset 0
            let ptr_ty = self.alloc_id();
            Self::emit_inst(
                &mut self.types_consts_vars,
                32,
                &[ptr_ty, SPV_SC_STORAGE_BUFFER, bstruct_ty],
            );
            let var_id = self.alloc_id();
            Self::emit_inst(
                &mut self.types_consts_vars,
                59,
                &[ptr_ty, var_id, SPV_SC_STORAGE_BUFFER],
            );
            Self::emit_inst(&mut self.decorations, 71, &[var_id, 34, 0]); // DescriptorSet 0
            Self::emit_inst(&mut self.decorations, 71, &[var_id, 33, (i + 1) as u32]); // Binding
            self.emit_name(var_id, &buf.name);
            buf_var_ids.push(var_id);
        }

        let main_id = self.alloc_id();
        self.emit_name(main_id, &k.symbol);
        let mut ep_ops = vec![5, main_id]; // GLCompute
        ep_ops.extend(Self::encode_str(&k.symbol));
        ep_ops.push(var_gid);
        Self::emit_inst(&mut self.entry_points, 15, &ep_ops);
        Self::emit_inst(&mut self.exec_modes, 16, &[main_id, 17, k.block_size, 1, 1]);

        let c0 = self.const_u32(0);
        let ptr_u32_sb = self.ensure_storage_ptr_ty(GpuScalarType::U32);

        // Emit main function body.
        let lbl_entry = self.alloc_id();
        let lbl_in_bounds = self.alloc_id();
        let lbl_exit = self.alloc_id();

        Self::emit_inst(&mut self.funcs, 54, &[self.ty_void, main_id, 0, ty_fn]);
        Self::emit_inst(&mut self.funcs, 248, &[lbl_entry]);

        let gid_ptr = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 65, &[ty_ptr_in_u32, gid_ptr, var_gid, c0]);
        let gid = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 61, &[self.ty_u32, gid, gid_ptr]);

        let n_ptr = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 65, &[ptr_u32_sb, n_ptr, var_params, c0]);
        let n_val = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 61, &[self.ty_u32, n_val, n_ptr]);

        let in_bounds = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 176, &[self.ty_bool, in_bounds, gid, n_val]); // OpULessThan
        Self::emit_inst(&mut self.funcs, 247, &[lbl_exit, 0]); // OpSelectionMerge
        Self::emit_inst(&mut self.funcs, 250, &[in_bounds, lbl_in_bounds, lbl_exit]);

        Self::emit_inst(&mut self.funcs, 248, &[lbl_in_bounds]);
        if let Some(pred) = &k.predicate {
            let cond = self.emit_spv_block(k, pred, gid, var_params, &buf_var_ids);
            if let Some(cond_id) = cond {
                let lbl_then = self.alloc_id();
                let lbl_else = self.alloc_id();
                let lbl_merge = self.alloc_id();
                let has_else = k.reduction_buffer_binding.is_some();
                let false_target = if has_else { lbl_else } else { lbl_merge };
                Self::emit_inst(&mut self.funcs, 247, &[lbl_merge, 0]);
                Self::emit_inst(&mut self.funcs, 250, &[cond_id, lbl_then, false_target]);

                Self::emit_inst(&mut self.funcs, 248, &[lbl_then]);
                self.emit_spv_block(k, &k.body, gid, var_params, &buf_var_ids);
                if let Some(red) = &k.reduction_expr {
                    self.emit_spv_block(k, red, gid, var_params, &buf_var_ids);
                }
                Self::emit_inst(&mut self.funcs, 249, &[lbl_merge]);

                if let Some(rb) = k.reduction_buffer_binding {
                    Self::emit_inst(&mut self.funcs, 248, &[lbl_else]);
                    let rty = k.buffers[rb as usize].elem_ty;
                    let zero_id = self.zero_const(rty);
                    self.emit_buf_store(buf_var_ids[rb as usize], gid, zero_id, rty);
                    Self::emit_inst(&mut self.funcs, 249, &[lbl_merge]);
                }
                Self::emit_inst(&mut self.funcs, 248, &[lbl_merge]);
            }
        } else {
            self.emit_spv_block(k, &k.body, gid, var_params, &buf_var_ids);
            if let Some(red) = &k.reduction_expr {
                self.emit_spv_block(k, red, gid, var_params, &buf_var_ids);
            }
        }
        Self::emit_inst(&mut self.funcs, 249, &[lbl_exit]);

        Self::emit_inst(&mut self.funcs, 248, &[lbl_exit]);
        Self::emit_inst(&mut self.funcs, 253, &[]); // OpReturn
        Self::emit_inst(&mut self.funcs, 56, &[]); // OpFunctionEnd
    }

    fn emit_spv_block(
        &mut self,
        k: &GpuKernelIr,
        blk: &GpuBlock,
        gid: u32,
        var_params: u32,
        buf_vars: &[u32],
    ) -> Option<u32> {
        let mut vals: Vec<u32> = Vec::with_capacity(blk.exprs.len());
        let c0 = self.const_u32(0);

        for expr in &blk.exprs {
            let id = match expr {
                GpuExpr::ThreadIdx => {
                    if k.uses_i64() {
                        let ty64 = self.ensure_scalar_ty(GpuScalarType::U64);
                        let ext = self.alloc_id();
                        Self::emit_inst(&mut self.funcs, 113, &[ty64, ext, gid]); // OpUConvert
                        ext
                    } else {
                        gid
                    }
                }
                GpuExpr::ScalarParam(p) => {
                    let sc = &k.scalars[*p as usize];
                    let member = self.const_u32(*p + 1);
                    let ptr_ty = self.ensure_storage_ptr_ty(sc.ty);
                    let p_id = self.alloc_id();
                    Self::emit_inst(&mut self.funcs, 65, &[ptr_ty, p_id, var_params, member]);
                    let raw_ty = self.ensure_storage_elem_ty(sc.ty);
                    let v_id = self.alloc_id();
                    Self::emit_inst(&mut self.funcs, 61, &[raw_ty, v_id, p_id]);
                    if sc.ty == GpuScalarType::Bool {
                        let z8 = self.const_i8(0);
                        let b = self.alloc_id();
                        Self::emit_inst(&mut self.funcs, 171, &[self.ty_bool, b, v_id, z8]);
                        b
                    } else {
                        v_id
                    }
                }
                GpuExpr::ConstInt { bits, ty } => match ty {
                    GpuScalarType::I32 | GpuScalarType::U32 => self.const_u32(*bits as u32),
                    _ => self.const_u64(*bits),
                },
                GpuExpr::ConstFloat { bits, ty } => {
                    let v = f64::from_bits(*bits);
                    if *ty == GpuScalarType::F32 {
                        self.const_f32(v as f32)
                    } else {
                        self.const_f64(v)
                    }
                }
                GpuExpr::ConstBool(b) => self.const_bool(*b),
                GpuExpr::BufferLoad { binding_index, ty } => {
                    let ptr_ty = self.ensure_storage_ptr_ty(*ty);
                    let elem_ty = self.ensure_storage_elem_ty(*ty);
                    let ptr = self.alloc_id();
                    Self::emit_inst(
                        &mut self.funcs,
                        65,
                        &[ptr_ty, ptr, buf_vars[*binding_index as usize], c0, gid],
                    );
                    let raw = self.alloc_id();
                    Self::emit_inst(&mut self.funcs, 61, &[elem_ty, raw, ptr]);
                    if *ty == GpuScalarType::Bool {
                        let z8 = self.const_i8(0);
                        let b = self.alloc_id();
                        Self::emit_inst(&mut self.funcs, 171, &[self.ty_bool, b, raw, z8]); // OpINotEqual
                        b
                    } else {
                        raw
                    }
                }
                GpuExpr::Binary { op, lhs, rhs, lhs_ty, ty } => {
                    let res_ty = self.ensure_scalar_ty(*ty);
                    let res = self.alloc_id();
                    let spv_op = spv_binop(*op, *lhs_ty);
                    Self::emit_inst(&mut self.funcs, spv_op, &[res_ty, res, vals[*lhs], vals[*rhs]]);
                    res
                }
                GpuExpr::Unary { op, operand, ty } => {
                    let res_ty = self.ensure_scalar_ty(*ty);
                    let res = self.alloc_id();
                    let spv_op = match op {
                        HirUnaryOp::Neg if ty.is_float() => 127, // OpFNegate
                        HirUnaryOp::Neg => 126,                  // OpSNegate
                        HirUnaryOp::Not => 168,                  // OpLogicalNot
                        HirUnaryOp::BitNot => 200,               // OpNot
                    };
                    Self::emit_inst(&mut self.funcs, spv_op, &[res_ty, res, vals[*operand]]);
                    res
                }
                GpuExpr::Select { cond, then_val, else_val, ty } => {
                    let res_ty = self.ensure_scalar_ty(*ty);
                    let res = self.alloc_id();
                    Self::emit_inst(
                        &mut self.funcs,
                        169,
                        &[res_ty, res, vals[*cond], vals[*then_val], vals[*else_val]],
                    );
                    res
                }
            };
            vals.push(id);
        }

        for stmt in &blk.stmts {
            match stmt {
                GpuStmt::BufferStore { binding_index, val, elem_ty } => {
                    self.emit_buf_store(buf_vars[*binding_index as usize], gid, vals[*val], *elem_ty);
                }
                GpuStmt::ReductionStore { val, elem_ty } => {
                    if let Some(rb) = k.reduction_buffer_binding {
                        self.emit_buf_store(buf_vars[rb as usize], gid, vals[*val], *elem_ty);
                    }
                }
                GpuStmt::ReductionStoreZero { elem_ty } => {
                    if let Some(rb) = k.reduction_buffer_binding {
                        let z = self.zero_const(*elem_ty);
                        self.emit_buf_store(buf_vars[rb as usize], gid, z, *elem_ty);
                    }
                }
            }
        }
        blk.yield_expr.and_then(|y| vals.get(y).copied())
    }

    fn emit_buf_store(&mut self, buf_var: u32, gid: u32, val: u32, elem_ty: GpuScalarType) {
        let c0 = self.const_u32(0);
        let ptr_ty = self.ensure_storage_ptr_ty(elem_ty);
        let ptr = self.alloc_id();
        Self::emit_inst(&mut self.funcs, 65, &[ptr_ty, ptr, buf_var, c0, gid]);
        let stored = if elem_ty == GpuScalarType::Bool {
            let one = self.const_i8(1);
            let zero = self.const_i8(0);
            let i8_ty = self.ensure_i8_ty();
            let sel = self.alloc_id();
            Self::emit_inst(&mut self.funcs, 169, &[i8_ty, sel, val, one, zero]);
            sel
        } else {
            val
        };
        Self::emit_inst(&mut self.funcs, 62, &[ptr, stored]); // OpStore
    }

    fn zero_const(&mut self, ty: GpuScalarType) -> u32 {
        match ty {
            GpuScalarType::F32 => self.const_f32(0.0),
            GpuScalarType::F64 => self.const_f64(0.0),
            GpuScalarType::I32 | GpuScalarType::U32 => self.const_u32(0),
            GpuScalarType::I64 | GpuScalarType::U64 => self.const_u64(0),
            GpuScalarType::Bool => self.const_bool(false),
        }
    }

    fn finish(self) -> Vec<u8> {
        let total_words = 5
            + self.caps.len()
            + self.exts.len()
            + self.ext_imports.len()
            + self.memory_model.len()
            + self.entry_points.len()
            + self.exec_modes.len()
            + self.names.len()
            + self.decorations.len()
            + self.types_consts_vars.len()
            + self.funcs.len();
        let mut words = Vec::with_capacity(total_words);
        words.extend_from_slice(&[
            SPIRV_MAGIC,
            SPIRV_VERSION_1_3,
            VURO_SPIRV_GENERATOR_ID,
            self.next_id,
            0,
        ]);
        words.extend_from_slice(&self.caps);
        words.extend_from_slice(&self.exts);
        words.extend_from_slice(&self.ext_imports);
        words.extend_from_slice(&self.memory_model);
        words.extend_from_slice(&self.entry_points);
        words.extend_from_slice(&self.exec_modes);
        words.extend_from_slice(&self.names);
        words.extend_from_slice(&self.decorations);
        words.extend_from_slice(&self.types_consts_vars);
        words.extend_from_slice(&self.funcs);

        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bytes
    }
}

fn spv_binop(op: HirBinOp, lhs_ty: GpuScalarType) -> u16 {
    if lhs_ty.is_float() {
        return match op {
            HirBinOp::Add => 129,  // OpFAdd
            HirBinOp::Sub => 131,  // OpFSub
            HirBinOp::Mul => 133,  // OpFMul
            HirBinOp::Div => 136,  // OpFDiv
            HirBinOp::Mod => 141,  // OpFRem
            HirBinOp::Eq => 180,   // OpFOrdEqual
            HirBinOp::Ne => 183,   // OpFUnordNotEqual
            HirBinOp::Lt => 184,   // OpFOrdLessThan
            HirBinOp::Le => 188,   // OpFOrdLessThanEqual
            HirBinOp::Gt => 186,   // OpFOrdGreaterThan
            HirBinOp::Ge => 190,   // OpFOrdGreaterThanEqual
            _ => 129,
        };
    }
    if lhs_ty == GpuScalarType::Bool {
        return match op {
            HirBinOp::And | HirBinOp::BitAnd => 167, // OpLogicalAnd
            HirBinOp::Or | HirBinOp::BitOr => 166,   // OpLogicalOr
            HirBinOp::Eq => 164,                     // OpLogicalEqual
            HirBinOp::Ne | HirBinOp::BitXor => 165,  // OpLogicalNotEqual
            _ => 167,
        };
    }
    let s = lhs_ty.is_signed();
    match op {
        HirBinOp::Add => 128, // OpIAdd
        HirBinOp::Sub => 130, // OpISub
        HirBinOp::Mul => 132, // OpIMul
        HirBinOp::Div => if s { 135 } else { 134 },
        HirBinOp::Mod => if s { 139 } else { 137 },
        HirBinOp::BitAnd | HirBinOp::And => 199,
        HirBinOp::BitOr | HirBinOp::Or => 197,
        HirBinOp::BitXor => 198,
        HirBinOp::Shl => 196,
        HirBinOp::Shr => if s { 195 } else { 194 },
        HirBinOp::Eq => 170,
        HirBinOp::Ne => 171,
        HirBinOp::Lt => if s { 177 } else { 176 },
        HirBinOp::Le => if s { 179 } else { 178 },
        HirBinOp::Gt => if s { 173 } else { 172 },
        HirBinOp::Ge => if s { 175 } else { 174 },
    }
}
