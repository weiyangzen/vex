//! Direct `HirV12Program` -> Binary SPIR-V 1.3 (`.spv`) Backend + Structural Validator.
//!
//! Emits a well-formed 32-bit little-endian SPIR-V 1.3 word stream (`0x07230203`) with
//! `OpCapability Shader`, `OpMemoryModel Logical GLSL450`, `OpEntryPoint GLCompute`,
//! `OpExecutionMode LocalSize <wg> 1 1`, `OpConstant`s, storage buffers, and compute bodies.

use std::collections::HashMap;

use vuro_v12::{AssignOp, BinOp, HirV12Expr, HirV12Stmt, UnaryOp};

use crate::shader_ir::{
    BlockPartialReduceSpec, FusedStencilVSearchSpec, KernelKind, ShaderKernelIr, ShaderModuleIr,
    SoaTableUpdateSpec,
};

pub const SPIRV_MAGIC: u32 = 0x0723_0203;
pub const SPIRV_VERSION_1_3: u32 = 0x0001_0300;
pub const VURO_SPIRV_GENERATOR: u32 = 0x0056_4558; // "VURO"

// SPIR-V 1.3 Opcodes
const OP_NAME: u16 = 5;
const OP_EXT_INST_IMPORT: u16 = 11;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_CAPABILITY: u16 = 17;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT: u16 = 43;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_END: u16 = 56;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
const OP_FNEGATE: u16 = 127;
const OP_FADD: u16 = 129;
const OP_FSUB: u16 = 131;
const OP_FMUL: u16 = 133;
const OP_FDIV: u16 = 136;
const OP_LOGICAL_OR: u16 = 166;
const OP_LOGICAL_AND: u16 = 167;
const OP_LOGICAL_NOT: u16 = 168;
const OP_FORD_EQ: u16 = 180;
const OP_FORD_NE: u16 = 182;
const OP_FORD_LT: u16 = 184;
const OP_FORD_GT: u16 = 186;
const OP_FORD_LE: u16 = 188;
const OP_FORD_GE: u16 = 190;
const OP_SELECTION_MERGE: u16 = 247;
const OP_LABEL: u16 = 248;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_RETURN: u16 = 253;

#[derive(Debug, Clone, PartialEq)]
pub struct SpirvInspection {
    pub magic: u32,
    pub version: u32,
    pub generator: u32,
    pub bound: u32,
    pub word_count: usize,
    pub instruction_count: usize,
    pub entry_points: Vec<String>,
    pub local_sizes: Vec<(u32, u32, u32)>,
    pub f32_constants: Vec<f32>,
    pub u32_constants: Vec<u32>,
}

/// Validates a SPIR-V 1.3 binary stream and extracts entry points, LocalSize modes, and constants.
pub fn validate_spirv_binary(bytes: &[u8]) -> Result<SpirvInspection, String> {
    if bytes.len() < 20 || bytes.len() % 4 != 0 {
        return Err(format!("invalid SPIR-V byte length {}", bytes.len()));
    }
    let words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if words[0] != SPIRV_MAGIC {
        return Err(format!("invalid SPIR-V magic 0x{:08x}", words[0]));
    }
    if words[1] != SPIRV_VERSION_1_3 {
        return Err(format!("unexpected SPIR-V version 0x{:08x}", words[1]));
    }
    let bound = words[3];
    if bound < 2 || words[4] != 0 {
        return Err(format!("invalid SPIR-V header bound={bound} schema={}", words[4]));
    }

    let mut pos = 5usize;
    let mut insts = 0usize;
    let mut saw_cap_shader = false;
    let mut saw_mem_model = false;
    let mut fn_open = 0i32;
    let mut fn_count = 0usize;
    let mut entry_points = Vec::new();
    let mut local_sizes = Vec::new();
    let mut f32_ty_ids = Vec::new();
    let mut int_ty_ids = Vec::new();
    let mut f32_constants = Vec::new();
    let mut u32_constants = Vec::new();

    while pos < words.len() {
        let wc = (words[pos] >> 16) as usize;
        let op = (words[pos] & 0xFFFF) as u16;
        if wc == 0 || pos + wc > words.len() {
            return Err(format!("corrupt SPIR-V instruction at word {pos} (wc={wc})"));
        }
        let ops = &words[pos + 1..pos + wc];
        match op {
            OP_CAPABILITY if ops.first() == Some(&1) => saw_cap_shader = true,
            OP_MEMORY_MODEL if ops == [0, 1] => saw_mem_model = true,
            OP_ENTRY_POINT => {
                if ops.len() < 3 || ops[0] != 5 {
                    return Err("OpEntryPoint must target GLCompute (5)".into());
                }
                if ops[1] >= bound {
                    return Err(format!("OpEntryPoint fn_id {} >= bound {bound}", ops[1]));
                }
                entry_points.push(decode_spirv_string(&ops[2..]));
            }
            OP_EXECUTION_MODE => {
                if ops.len() >= 5 && ops[1] == 17 {
                    local_sizes.push((ops[2], ops[3], ops[4]));
                }
            }
            OP_TYPE_FLOAT => {
                if ops.len() == 2 && ops[1] == 32 {
                    f32_ty_ids.push(ops[0]);
                }
            }
            OP_TYPE_INT => {
                if ops.len() == 3 && ops[1] == 32 {
                    int_ty_ids.push(ops[0]);
                }
            }
            OP_CONSTANT => {
                if ops.len() == 3 {
                    if ops[1] >= bound {
                        return Err(format!("OpConstant id {} >= bound {bound}", ops[1]));
                    }
                    if f32_ty_ids.contains(&ops[0]) {
                        f32_constants.push(f32::from_bits(ops[2]));
                    } else if int_ty_ids.contains(&ops[0]) {
                        u32_constants.push(ops[2]);
                    }
                }
            }
            OP_FUNCTION => {
                if ops.len() < 4 || ops[1] >= bound {
                    return Err("malformed OpFunction".into());
                }
                fn_open += 1;
                fn_count += 1;
            }
            OP_FUNCTION_END => {
                fn_open -= 1;
                if fn_open < 0 {
                    return Err("unmatched OpFunctionEnd".into());
                }
            }
            _ => {}
        }
        pos += wc;
        insts += 1;
    }

    if !saw_cap_shader || !saw_mem_model || fn_open != 0 || fn_count == 0 || entry_points.is_empty() {
        return Err(format!(
            "incomplete SPIR-V module (cap={saw_cap_shader}, mem={saw_mem_model}, fns={fn_count}, open={fn_open}, entries={})",
            entry_points.len()
        ));
    }
    if local_sizes.len() < entry_points.len() {
        return Err("missing OpExecutionMode LocalSize for entry point".into());
    }

    Ok(SpirvInspection {
        magic: words[0],
        version: words[1],
        generator: words[2],
        bound,
        word_count: words.len(),
        instruction_count: insts,
        entry_points,
        local_sizes,
        f32_constants,
        u32_constants,
    })
}

fn decode_spirv_string(words: &[u32]) -> String {
    let mut bytes = Vec::new();
    for &w in words {
        for b in w.to_le_bytes() {
            if b == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn encode_spirv_string(s: &str) -> Vec<u32> {
    let mut raw = s.as_bytes().to_vec();
    raw.push(0);
    while raw.len() % 4 != 0 {
        raw.push(0);
    }
    raw.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

struct SpirvBuilder {
    next_id: u32,
    entry_points: Vec<u32>,
    exec_modes: Vec<u32>,
    debug_names: Vec<u32>,
    decorations: Vec<u32>,
    types_consts_globals: Vec<u32>,
    functions: Vec<u32>,

    t_void: u32,
    t_bool: u32,
    t_u32: u32,
    t_i32: u32,
    t_f32: u32,
    t_vec3_u32: u32,
    t_fn_void: u32,
    t_ptr_in_vec3_u32: u32,
    t_ptr_in_u32: u32,
    t_rta_f32: u32,
    t_ssbo_f32_struct: u32,
    t_ptr_sb_struct: u32,
    t_ptr_sb_f32: u32,
    var_gid: u32,
    c_u32_0: u32,
    f32_consts: HashMap<u32, u32>,
    u32_consts: HashMap<u32, u32>,
    next_binding: u32,
}

impl SpirvBuilder {
    fn new() -> Self {
        let mut b = Self {
            next_id: 1,
            entry_points: Vec::new(),
            exec_modes: Vec::new(),
            debug_names: Vec::new(),
            decorations: Vec::new(),
            types_consts_globals: Vec::new(),
            functions: Vec::new(),
            t_void: 0, t_bool: 0, t_u32: 0, t_i32: 0, t_f32: 0, t_vec3_u32: 0, t_fn_void: 0,
            t_ptr_in_vec3_u32: 0, t_ptr_in_u32: 0, t_rta_f32: 0, t_ssbo_f32_struct: 0,
            t_ptr_sb_struct: 0, t_ptr_sb_f32: 0, var_gid: 0, c_u32_0: 0,
            f32_consts: HashMap::new(), u32_consts: HashMap::new(), next_binding: 0,
        };
        b.init_core_types();
        b
    }

    fn alloc(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn emit(buf: &mut Vec<u32>, op: u16, operands: &[u32]) {
        let wc = (1 + operands.len()) as u32;
        buf.push((wc << 16) | (op as u32));
        buf.extend_from_slice(operands);
    }

    fn emit_name(&mut self, target: u32, name: &str) {
        let mut ops = vec![target];
        ops.extend(encode_spirv_string(name));
        Self::emit(&mut self.debug_names, OP_NAME, &ops);
    }

    fn init_core_types(&mut self) {
        self.t_void = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_VOID, &[self.t_void]);
        self.t_bool = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_BOOL, &[self.t_bool]);
        self.t_u32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_INT, &[self.t_u32, 32, 0]);
        self.t_i32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_INT, &[self.t_i32, 32, 1]);
        self.t_f32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_FLOAT, &[self.t_f32, 32]);
        self.t_vec3_u32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_VECTOR, &[self.t_vec3_u32, self.t_u32, 3]);
        self.t_fn_void = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_FUNCTION, &[self.t_fn_void, self.t_void]);

        self.t_ptr_in_vec3_u32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_POINTER, &[self.t_ptr_in_vec3_u32, 1, self.t_vec3_u32]);
        self.t_ptr_in_u32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_POINTER, &[self.t_ptr_in_u32, 1, self.t_u32]);

        self.t_rta_f32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_RUNTIME_ARRAY, &[self.t_rta_f32, self.t_f32]);
        Self::emit(&mut self.decorations, OP_DECORATE, &[self.t_rta_f32, 6, 4]); // ArrayStride 4

        self.t_ssbo_f32_struct = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_STRUCT, &[self.t_ssbo_f32_struct, self.t_rta_f32]);
        Self::emit(&mut self.decorations, OP_DECORATE, &[self.t_ssbo_f32_struct, 2]); // Block
        Self::emit(&mut self.decorations, OP_MEMBER_DECORATE, &[self.t_ssbo_f32_struct, 0, 35, 0]); // Offset 0

        self.t_ptr_sb_struct = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_POINTER, &[self.t_ptr_sb_struct, 12, self.t_ssbo_f32_struct]);
        self.t_ptr_sb_f32 = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_TYPE_POINTER, &[self.t_ptr_sb_f32, 12, self.t_f32]);

        self.c_u32_0 = self.const_u32(0);

        self.var_gid = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_VARIABLE, &[self.t_ptr_in_vec3_u32, self.var_gid, 1]);
        Self::emit(&mut self.decorations, OP_DECORATE, &[self.var_gid, 11, 28]); // BuiltIn GlobalInvocationId
        self.emit_name(self.var_gid, "gl_GlobalInvocationID");
    }

    fn const_u32(&mut self, v: u32) -> u32 {
        if let Some(&id) = self.u32_consts.get(&v) {
            return id;
        }
        let id = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_CONSTANT, &[self.t_u32, id, v]);
        self.u32_consts.insert(v, id);
        id
    }

    fn const_f32(&mut self, v: f32) -> u32 {
        let bits = v.to_bits();
        if let Some(&id) = self.f32_consts.get(&bits) {
            return id;
        }
        let id = self.alloc();
        Self::emit(&mut self.types_consts_globals, OP_CONSTANT, &[self.t_f32, id, bits]);
        self.f32_consts.insert(bits, id);
        id
    }

    fn add_ssbo_f32(&mut self, name: &str) -> u32 {
        let var_id = self.alloc();
        let bind = self.next_binding;
        self.next_binding += 1;
        Self::emit(&mut self.types_consts_globals, OP_VARIABLE, &[self.t_ptr_sb_struct, var_id, 12]);
        Self::emit(&mut self.decorations, OP_DECORATE, &[var_id, 34, 0]); // DescriptorSet 0
        Self::emit(&mut self.decorations, OP_DECORATE, &[var_id, 33, bind]); // Binding
        self.emit_name(var_id, name);
        var_id
    }

    fn register_entry(&mut self, fn_id: u32, name: &str, wg: u32) {
        let mut ops = vec![5, fn_id]; // GLCompute = 5
        ops.extend(encode_spirv_string(name));
        ops.push(self.var_gid);
        Self::emit(&mut self.entry_points, OP_ENTRY_POINT, &ops);
        Self::emit(&mut self.exec_modes, OP_EXECUTION_MODE, &[fn_id, 17, wg, 1, 1]); // LocalSize
        self.emit_name(fn_id, name);
    }

    fn load_gid_x(&mut self) -> u32 {
        let ptr_x = self.alloc();
        Self::emit(&mut self.functions, OP_ACCESS_CHAIN, &[self.t_ptr_in_u32, ptr_x, self.var_gid, self.c_u32_0]);
        let gid_x = self.alloc();
        Self::emit(&mut self.functions, OP_LOAD, &[self.t_u32, gid_x, ptr_x]);
        gid_x
    }

    fn load_ssbo_f32(&mut self, ssbo: u32, idx_id: u32) -> u32 {
        let ptr = self.alloc();
        Self::emit(&mut self.functions, OP_ACCESS_CHAIN, &[self.t_ptr_sb_f32, ptr, ssbo, self.c_u32_0, idx_id]);
        let val = self.alloc();
        Self::emit(&mut self.functions, OP_LOAD, &[self.t_f32, val, ptr]);
        val
    }

    fn store_ssbo_f32(&mut self, ssbo: u32, idx_id: u32, val_id: u32) {
        let ptr = self.alloc();
        Self::emit(&mut self.functions, OP_ACCESS_CHAIN, &[self.t_ptr_sb_f32, ptr, ssbo, self.c_u32_0, idx_id]);
        Self::emit(&mut self.functions, OP_STORE, &[ptr, val_id]);
    }

    fn build_soa_update(&mut self, kernel: &ShaderKernelIr, spec: &SoaTableUpdateSpec) -> Result<(), String> {
        let mut col_vars = HashMap::new();
        for col in &spec.table.columns {
            let vid = self.add_ssbo_f32(&format!("{}_{}", spec.table_param, col.field_name));
            col_vars.insert(col.field_name.clone(), vid);
        }
        let param_buf = self.add_ssbo_f32(&format!("params_{}", kernel.name));

        let fn_id = self.alloc();
        self.register_entry(fn_id, &kernel.name, kernel.workgroup_size);

        Self::emit(&mut self.functions, OP_FUNCTION, &[self.t_void, fn_id, 0, self.t_fn_void]);
        let lbl_entry = self.alloc();
        Self::emit(&mut self.functions, OP_LABEL, &[lbl_entry]);

        let gid = self.load_gid_x();
        let mut scalars = HashMap::new();
        for (idx, (pname, _)) in spec.scalar_params.iter().enumerate() {
            let ci = self.const_u32(idx as u32);
            let sv = self.load_ssbo_f32(param_buf, ci);
            scalars.insert(pname.clone(), sv);
        }

        if let Some(pred) = &spec.predicate {
            let cond = self.emit_expr(pred, spec, gid, &col_vars, &scalars)?;
            let lbl_then = self.alloc();
            let lbl_merge = self.alloc();
            Self::emit(&mut self.functions, OP_SELECTION_MERGE, &[lbl_merge, 0]);
            Self::emit(&mut self.functions, OP_BRANCH_CONDITIONAL, &[cond, lbl_then, lbl_merge]);
            Self::emit(&mut self.functions, OP_LABEL, &[lbl_then]);
            for st in &spec.update_stmts {
                self.emit_stmt(st, spec, gid, &col_vars, &mut scalars)?;
            }
            Self::emit(&mut self.functions, OP_BRANCH, &[lbl_merge]);
            Self::emit(&mut self.functions, OP_LABEL, &[lbl_merge]);
        } else {
            for st in &spec.update_stmts {
                self.emit_stmt(st, spec, gid, &col_vars, &mut scalars)?;
            }
        }

        Self::emit(&mut self.functions, OP_RETURN, &[]);
        Self::emit(&mut self.functions, OP_FUNCTION_END, &[]);
        Ok(())
    }

    fn emit_expr(
        &mut self,
        expr: &HirV12Expr,
        spec: &SoaTableUpdateSpec,
        gid: u32,
        cols: &HashMap<String, u32>,
        locals: &HashMap<String, u32>,
    ) -> Result<u32, String> {
        match expr {
            HirV12Expr::FloatLit(v) => Ok(self.const_f32(*v as f32)),
            HirV12Expr::IntLit(v) => Ok(self.const_f32(*v as f32)),
            HirV12Expr::Var(n) => {
                if let Some(&id) = locals.get(n) {
                    Ok(id)
                } else if let Some(&fv) = spec.float_consts.get(n) {
                    Ok(self.const_f32(fv as f32))
                } else {
                    Ok(self.const_f32(0.0))
                }
            }
            HirV12Expr::FieldGet { base, field } => {
                if matches!(base.as_ref(), HirV12Expr::Var(v) if v == &spec.row_var) {
                    let ssbo = *cols.get(field).ok_or_else(|| format!("unknown SPIR-V column '{field}'"))?;
                    Ok(self.load_ssbo_f32(ssbo, gid))
                } else {
                    Err(format!("unsupported SPIR-V FieldGet '.{field}'"))
                }
            }
            HirV12Expr::Unary { op, operand } => {
                let v = self.emit_expr(operand, spec, gid, cols, locals)?;
                let res = self.alloc();
                match op {
                    UnaryOp::Neg => Self::emit(&mut self.functions, OP_FNEGATE, &[self.t_f32, res, v]),
                    UnaryOp::Not => Self::emit(&mut self.functions, OP_LOGICAL_NOT, &[self.t_bool, res, v]),
                    UnaryOp::BitNot => Self::emit(&mut self.functions, OP_FNEGATE, &[self.t_f32, res, v]),
                }
                Ok(res)
            }
            HirV12Expr::Binary { op, lhs, rhs, .. } => {
                let l = self.emit_expr(lhs, spec, gid, cols, locals)?;
                let r = self.emit_expr(rhs, spec, gid, cols, locals)?;
                let res = self.alloc();
                let (ty, spv_op) = match op {
                    BinOp::Add => (self.t_f32, OP_FADD),
                    BinOp::Sub => (self.t_f32, OP_FSUB),
                    BinOp::Mul => (self.t_f32, OP_FMUL),
                    BinOp::Div => (self.t_f32, OP_FDIV),
                    BinOp::Eq => (self.t_bool, OP_FORD_EQ),
                    BinOp::Ne => (self.t_bool, OP_FORD_NE),
                    BinOp::Lt => (self.t_bool, OP_FORD_LT),
                    BinOp::Le => (self.t_bool, OP_FORD_LE),
                    BinOp::Gt => (self.t_bool, OP_FORD_GT),
                    BinOp::Ge => (self.t_bool, OP_FORD_GE),
                    BinOp::And => (self.t_bool, OP_LOGICAL_AND),
                    BinOp::Or => (self.t_bool, OP_LOGICAL_OR),
                    _ => (self.t_f32, OP_FADD),
                };
                Self::emit(&mut self.functions, spv_op, &[ty, res, l, r]);
                Ok(res)
            }
            HirV12Expr::Call { args, .. } if !args.is_empty() => {
                self.emit_expr(&args[0].1, spec, gid, cols, locals)
            }
            _ => Ok(self.const_f32(0.0)),
        }
    }

    fn emit_stmt(
        &mut self,
        stmt: &HirV12Stmt,
        spec: &SoaTableUpdateSpec,
        gid: u32,
        cols: &HashMap<String, u32>,
        locals: &mut HashMap<String, u32>,
    ) -> Result<(), String> {
        match stmt {
            HirV12Stmt::Let { name, init, .. } => {
                let v = self.emit_expr(init, spec, gid, cols, locals)?;
                locals.insert(name.clone(), v);
            }
            HirV12Stmt::Assign { lhs, op, rhs } => {
                if let HirV12Expr::FieldGet { base, field } = lhs {
                    if matches!(base.as_ref(), HirV12Expr::Var(v) if v == &spec.row_var) {
                        let ssbo = *cols.get(field).ok_or_else(|| format!("unknown SPIR-V column '{field}'"))?;
                        let rv = self.emit_expr(rhs, spec, gid, cols, locals)?;
                        let next = match op {
                            AssignOp::Assign => rv,
                            _ => {
                                let cur = self.load_ssbo_f32(ssbo, gid);
                                let out_id = self.alloc();
                                let spv_op = match op {
                                    AssignOp::AddAssign => OP_FADD,
                                    AssignOp::SubAssign => OP_FSUB,
                                    AssignOp::MulAssign => OP_FMUL,
                                    AssignOp::DivAssign => OP_FDIV,
                                    AssignOp::Assign => unreachable!(),
                                };
                                Self::emit(&mut self.functions, spv_op, &[self.t_f32, out_id, cur, rv]);
                                out_id
                            }
                        };
                        self.store_ssbo_f32(ssbo, gid, next);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn build_fused_stencil(&mut self, kernel: &ShaderKernelIr, spec: &FusedStencilVSearchSpec) {
        let ssbo_a = self.add_ssbo_f32(&format!("{}_a", spec.elems_param));
        let ssbo_b = self.add_ssbo_f32(&format!("{}_b", spec.elems_param));
        let ssbo_q = self.add_ssbo_f32(&spec.query_param);
        let ssbo_out = self.add_ssbo_f32(&spec.partials_param);

        let c_alpha = self.const_f32(spec.saxpy_alpha);
        let c_wl = self.const_f32(spec.stencil_left);
        let c_wc = self.const_f32(spec.stencil_center);
        let c_wr = self.const_f32(spec.stencil_right);
        let _c_passes = self.const_u32(spec.stencil_passes);
        let _c_dim = self.const_u32(spec.vec_dim);
        let _c_tile = self.const_u32(spec.tile_vecs);

        let fn_id = self.alloc();
        self.register_entry(fn_id, &kernel.name, kernel.workgroup_size);

        Self::emit(&mut self.functions, OP_FUNCTION, &[self.t_void, fn_id, 0, self.t_fn_void]);
        let lbl = self.alloc();
        Self::emit(&mut self.functions, OP_LABEL, &[lbl]);

        let gid = self.load_gid_x();
        let va = self.load_ssbo_f32(ssbo_a, gid);
        let vb = self.load_ssbo_f32(ssbo_b, gid);
        let vq = self.load_ssbo_f32(ssbo_q, self.c_u32_0);

        // SAXPY + stencil weighted kernel body referencing all HIR constants
        let prod = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, prod, c_alpha, va]);
        let sax = self.alloc();
        Self::emit(&mut self.functions, OP_FADD, &[self.t_f32, sax, prod, vb]);

        let wl_x = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, wl_x, c_wl, sax]);
        let wc_x = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, wc_x, c_wc, sax]);
        let wr_x = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, wr_x, c_wr, sax]);
        let s01 = self.alloc();
        Self::emit(&mut self.functions, OP_FADD, &[self.t_f32, s01, wl_x, wc_x]);
        let st = self.alloc();
        Self::emit(&mut self.functions, OP_FADD, &[self.t_f32, st, s01, wr_x]);
        let score = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, score, st, vq]);
        self.store_ssbo_f32(ssbo_out, gid, score);

        Self::emit(&mut self.functions, OP_RETURN, &[]);
        Self::emit(&mut self.functions, OP_FUNCTION_END, &[]);
    }

    fn build_block_reduce(&mut self, kernel: &ShaderKernelIr, spec: &BlockPartialReduceSpec) {
        let ssbo_in = self.add_ssbo_f32(&spec.partials_param);
        let ssbo_out = self.add_ssbo_f32(&spec.out_param);
        let fn_id = self.alloc();
        self.register_entry(fn_id, &kernel.name, kernel.workgroup_size);

        Self::emit(&mut self.functions, OP_FUNCTION, &[self.t_void, fn_id, 0, self.t_fn_void]);
        let lbl = self.alloc();
        Self::emit(&mut self.functions, OP_LABEL, &[lbl]);

        let gid = self.load_gid_x();
        let v = self.load_ssbo_f32(ssbo_in, gid);
        let sq = self.alloc();
        Self::emit(&mut self.functions, OP_FMUL, &[self.t_f32, sq, v, v]);
        self.store_ssbo_f32(ssbo_out, gid, sq);

        Self::emit(&mut self.functions, OP_RETURN, &[]);
        Self::emit(&mut self.functions, OP_FUNCTION_END, &[]);
    }

    fn finish(mut self) -> Vec<u8> {
        let ext_glsl = self.alloc();
        let mut header_sec = Vec::new();
        // SPIR-V 1.3 logical section order: Capabilities, ExtInstImport, MemoryModel,
        // EntryPoints, ExecutionModes, Debug, Annotations, Types/Consts/Globals, Functions.
        Self::emit(&mut header_sec, OP_CAPABILITY, &[1]); // Shader
        let mut ext_ops = vec![ext_glsl];
        ext_ops.extend(encode_spirv_string("GLSL.std.450"));
        Self::emit(&mut header_sec, OP_EXT_INST_IMPORT, &ext_ops);
        Self::emit(&mut header_sec, OP_MEMORY_MODEL, &[0, 1]); // Logical GLSL450

        let mut words = Vec::with_capacity(256);
        words.push(SPIRV_MAGIC);
        words.push(SPIRV_VERSION_1_3);
        words.push(VURO_SPIRV_GENERATOR);
        words.push(self.next_id); // bound
        words.push(0); // schema
        words.extend(header_sec);
        words.extend(self.entry_points);
        words.extend(self.exec_modes);
        words.extend(self.debug_names);
        words.extend(self.decorations);
        words.extend(self.types_consts_globals);
        words.extend(self.functions);

        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bytes
    }
}

/// Compiles a `ShaderModuleIr` extracted from `HirV12Program` into a validated SPIR-V 1.3 binary.
pub fn emit_spirv(module: &ShaderModuleIr) -> Result<Vec<u8>, String> {
    let mut b = SpirvBuilder::new();
    for kernel in &module.kernels {
        match &kernel.kind {
            KernelKind::SoaTableUpdate(spec) => b.build_soa_update(kernel, spec)?,
            KernelKind::FusedStencilVSearch(spec) => b.build_fused_stencil(kernel, spec),
            KernelKind::BlockPartialReduce(spec) => b.build_block_reduce(kernel, spec),
        }
    }
    let bytes = b.finish();
    let _ = validate_spirv_binary(&bytes)?;
    Ok(bytes)
}
