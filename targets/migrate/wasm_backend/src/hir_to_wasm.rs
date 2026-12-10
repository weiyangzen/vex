//! Real Pure-Rust Zero-LLVM `VuroHIR v1.2 -> Wasm32` Compiler.
//!
//! Lowers `HirV12Program` (Auto-SoA `SoaTableV12`, `FusedTableLoop`, static `ReactiveCsrGraph`
//! in `Data` section + `u64` dirty-bitset globals, 30-bit Perceus sticky RC, `BoundsCheckShift`,
//! `LeaseScope`, `Option`/`Result`, and all expressions/statements) into Wasm32 bytecode with
//! export-root dead-function elimination and custom `name` section symbols.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use vuro_v12::{
    AssignOp, BinOp, ExportTarget, ExternDeclHir, FusedTableLoop, HirV12Expr, HirV12Function,
    HirV12Param, HirV12Program, HirV12Stmt, HirV12Type, PerceusOpKind, ReactiveCsrNode,
    ReductionOp, ScalarType, SoaTableV12, UnaryOp, RC_STICKY,
};

use crate::wasm_enc::{
    encode_module, BlockType, CodeBuf, DataSegment, EncodedWasm, FuncDef, FuncType, GlobalDef,
    GlobalInit, ImportFunc, ValType, WasmModuleSpec, WASM_MAX_PAGES,
};

const DATA_BASE: u32 = 0x0100;
const SHADOW_STACK_TOP: u32 = 0x3FC0;
const HEAP_BASE: u32 = 0x4000;
pub const DEFAULT_INITIAL_PAGES: u32 = 32;

#[derive(Debug, Clone)]
pub struct WasmCompileOptions { pub initial_pages: u32, pub max_pages: u32 }
impl Default for WasmCompileOptions {
    fn default() -> Self { Self { initial_pages: DEFAULT_INITIAL_PAGES, max_pages: WASM_MAX_PAGES } }
}

#[derive(Debug, Clone)]
pub struct ReactiveLayoutInfo {
    pub row_offsets_addr: u32, pub col_targets_addr: u32, pub topo_order_addr: u32,
    pub dirty_words: u32, pub node_count: u32,
}

#[derive(Debug, Clone)]
pub struct CompiledWasm {
    pub encoded: EncodedWasm, pub module_name: String,
    pub total_hir_funcs: usize, pub live_hir_funcs: usize,
    pub dead_stripped_funcs: usize, pub dead_func_names: Vec<String>,
    pub reactive_layout: Option<ReactiveLayoutInfo>,
    pub exported_web_fns: Vec<String>, pub exported_signal_setters: Vec<String>,
    pub exported_derived_getters: Vec<String>, pub exported_allocators: Vec<String>,
}

pub fn compile_hir_to_wasm(hir: &HirV12Program, opts: &WasmCompileOptions) -> Result<CompiledWasm, String> {
    WasmCompiler::new(hir, opts).compile()
}

pub fn hir_ty_to_wasm(ty: &HirV12Type) -> Option<ValType> {
    match ty {
        HirV12Type::Void => None,
        HirV12Type::Scalar(ScalarType::U64 | ScalarType::I64) => Some(ValType::I64),
        HirV12Type::Scalar(ScalarType::F32) => Some(ValType::F32),
        HirV12Type::Scalar(ScalarType::F64) => Some(ValType::F64),
        _ => Some(ValType::I32),
    }
}

fn scalar_val_type(s: ScalarType) -> ValType {
    match s { ScalarType::U64 | ScalarType::I64 => ValType::I64, ScalarType::F32 => ValType::F32, ScalarType::F64 => ValType::F64, _ => ValType::I32 }
}

fn mangle_scalar(s: ScalarType) -> &'static str {
    match s {
        ScalarType::U8 => "u8", ScalarType::I8 => "i8", ScalarType::U16 => "u16", ScalarType::I16 => "i16",
        ScalarType::U32 => "u32", ScalarType::I32 => "i32", ScalarType::U64 => "u64", ScalarType::I64 => "i64",
        ScalarType::F16 => "f16", ScalarType::F32 => "f32", ScalarType::F64 => "f64", ScalarType::U8Clamped => "u8_clamped",
    }
}

fn parse_scalar_name(s: &str) -> Option<ScalarType> {
    Some(match s {
        "u8" => ScalarType::U8, "i8" => ScalarType::I8, "u16" => ScalarType::U16, "i16" => ScalarType::I16,
        "u32" => ScalarType::U32, "i32" => ScalarType::I32, "u64" => ScalarType::U64, "i64" => ScalarType::I64,
        "f16" => ScalarType::F16, "f32" => ScalarType::F32, "f64" => ScalarType::F64, "u8_clamped" | "u8c" => ScalarType::U8Clamped,
        _ => return None,
    })
}

fn cast_intrinsic_scalar(name: &str) -> Option<ScalarType> {
    Some(match name {
        "to_u8" => ScalarType::U8, "to_i8" => ScalarType::I8, "to_u16" => ScalarType::U16, "to_i16" => ScalarType::I16,
        "to_u32" | "to_u32_wrap" => ScalarType::U32, "to_i32" | "to_i32_wrap" => ScalarType::I32,
        "to_u64" => ScalarType::U64, "to_i64" => ScalarType::I64, "to_f16" => ScalarType::F16,
        "to_f32" => ScalarType::F32, "to_f64" => ScalarType::F64, "to_u8_clamp" | "to_u8_clamped" => ScalarType::U8Clamped,
        _ => return None,
    })
}

fn is_scalar_inout(p: &HirV12Param) -> bool { p.is_inout && matches!(p.ty, HirV12Type::Scalar(_) | HirV12Type::Bool) }
fn param_wasm_type(p: &HirV12Param) -> ValType { if is_scalar_inout(p) { ValType::I32 } else { hir_ty_to_wasm(&p.ty).unwrap_or(ValType::I32) } }
fn align_up(v: u32, align: u32) -> u32 { (v + align - 1) & !(align - 1) }

struct WasmCompiler<'a> {
    hir: &'a HirV12Program, opts: &'a WasmCompileOptions,
    soa_by_name: HashMap<String, &'a SoaTableV12>, soa_by_id: HashMap<u32, &'a SoaTableV12>,
    fn_map: HashMap<String, &'a HirV12Function>,
    extern_fns: HashMap<String, (Vec<HirV12Param>, HirV12Type)>,
    extern_namespaces: BTreeSet<String>, reactives_by_name: HashMap<String, &'a ReactiveCsrNode>,
    globals: Vec<GlobalDef>, g_heap_ptr: u32, g_sp: u32, g_rx_init: Option<u32>,
    g_rx_dirty: Vec<u32>, g_rx_vals: HashMap<String, u32>,
    data_segments: Vec<DataSegment>, data_cursor: u32, str_pool: HashMap<String, u32>,
    reactive_layout: Option<ReactiveLayoutInfo>,
    imports: Vec<ImportFunc>, fn_indices: HashMap<String, u32>,
    buf_elem_types: BTreeMap<&'static str, ScalarType>,
}

impl<'a> WasmCompiler<'a> {
    fn new(hir: &'a HirV12Program, opts: &'a WasmCompileOptions) -> Self {
        let soa_by_name = hir.soa_tables.iter().map(|t| (t.struct_name.clone(), t)).collect();
        let soa_by_id = hir.soa_tables.iter().map(|t| (t.id, t)).collect();
        let fn_map = hir.functions.iter().map(|f| (f.name.clone(), f)).collect();
        let (mut extern_fns, mut extern_namespaces) = (HashMap::new(), BTreeSet::new());
        for ext in &hir.externs {
            match ext {
                ExternDeclHir::HostFn { name, params, ret_ty, .. } => { extern_fns.insert(name.clone(), (params.clone(), ret_ty.clone())); }
                ExternDeclHir::WebIdl { alias, .. } | ExternDeclHir::Wit { alias, .. } => { extern_namespaces.insert(alias.clone()); }
            }
        }
        let reactives_by_name = hir.reactive_csr.nodes.iter().map(|n| (n.name.clone(), n)).collect();
        Self {
            hir, opts, soa_by_name, soa_by_id, fn_map, extern_fns, extern_namespaces, reactives_by_name,
            globals: Vec::new(), g_heap_ptr: 0, g_sp: 1, g_rx_init: None, g_rx_dirty: Vec::new(),
            g_rx_vals: HashMap::new(), data_segments: Vec::new(), data_cursor: DATA_BASE,
            str_pool: HashMap::new(), reactive_layout: None, imports: Vec::new(),
            fn_indices: HashMap::new(), buf_elem_types: BTreeMap::new(),
        }
    }

    fn alloc_data(&mut self, bytes: Vec<u8>, align: u32) -> u32 {
        let off = align_up(self.data_cursor, align);
        self.data_cursor = off + bytes.len() as u32;
        self.data_segments.push(DataSegment { offset: off, bytes });
        off
    }

    fn intern_str(&mut self, s: &str) -> u32 {
        if let Some(&hdr) = self.str_pool.get(s) { return hdr; }
        let data_off = self.alloc_data(s.as_bytes().to_vec(), 4);
        let mut hdr = Vec::with_capacity(8);
        hdr.extend_from_slice(&data_off.to_le_bytes());
        hdr.extend_from_slice(&(s.len() as u32).to_le_bytes());
        let hdr_off = self.alloc_data(hdr, 4);
        self.str_pool.insert(s.to_string(), hdr_off);
        hdr_off
    }

    fn push_global(&mut self, name: String, val_type: ValType, init: GlobalInit) -> u32 {
        let idx = self.globals.len() as u32;
        self.globals.push(GlobalDef { name, val_type, mutable: true, init, export_name: None });
        idx
    }

    fn setup_globals_and_reactive_data(&mut self) {
        self.g_heap_ptr = self.push_global("__heap_ptr".into(), ValType::I32, GlobalInit::I32(HEAP_BASE as i32));
        self.g_sp = self.push_global("__shadow_sp".into(), ValType::I32, GlobalInit::I32(SHADOW_STACK_TOP as i32));
        let g = &self.hir.reactive_csr;
        if g.nodes.is_empty() { return; }

        let enc = |xs: &[u32]| xs.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let row_offsets_addr = self.alloc_data(enc(&g.csr_row_offsets), 64);
        let col_targets = if g.csr_col_targets.is_empty() { vec![0u32] } else { g.csr_col_targets.clone() };
        let col_targets_addr = self.alloc_data(enc(&col_targets), 64);
        let topo_order_addr = self.alloc_data(enc(&g.topo_order), 64);
        let dirty_words = g.dirty_bitset_words.max(1);
        self.reactive_layout = Some(ReactiveLayoutInfo { row_offsets_addr, col_targets_addr, topo_order_addr, dirty_words, node_count: g.nodes.len() as u32 });
        self.g_rx_init = Some(self.push_global("__rx_initialized".into(), ValType::I32, GlobalInit::I32(0)));
        for w in 0..dirty_words {
            let gi = self.push_global(format!("__rx_dirty_{w}"), ValType::I64, GlobalInit::I64(0));
            self.g_rx_dirty.push(gi);
        }
        for node in &g.nodes {
            let vt = hir_ty_to_wasm(&node.ty).unwrap_or(ValType::I32);
            let init = match vt { ValType::I32 => GlobalInit::I32(0), ValType::I64 => GlobalInit::I64(0), ValType::F32 => GlobalInit::F32(0.0), ValType::F64 => GlobalInit::F64(0.0) };
            let gi = self.push_global(format!("__rx_val_{}", node.name), vt, init);
            self.g_rx_vals.insert(node.name.clone(), gi);
        }
    }

    fn compute_live_hir_functions(&self) -> (Vec<&'a HirV12Function>, Vec<String>, BTreeSet<String>) {
        let mut root_exports: BTreeSet<String> = self.hir.exports.iter().filter(|e| e.target == ExportTarget::Web).map(|e| e.fn_name.clone()).collect();
        if root_exports.is_empty() {
            if self.fn_map.contains_key("main") { root_exports.insert("main".into()); }
            else if let Some(first) = self.hir.functions.first() { root_exports.insert(first.name.clone()); }
        }
        let (mut reachable, mut work): (BTreeSet<String>, Vec<String>) = (BTreeSet::new(), root_exports.iter().cloned().collect());
        while let Some(name) = work.pop() {
            if !reachable.insert(name.clone()) { continue; }
            if let Some(f) = self.fn_map.get(&name) {
                let mut callees = BTreeSet::new();
                collect_stmts_calls(&f.body, &mut callees);
                for c in callees { if self.fn_map.contains_key(&c) && !reachable.contains(&c) { work.push(c); } }
            }
        }
        let (mut live, mut dead) = (Vec::new(), Vec::new());
        for f in &self.hir.functions { if reachable.contains(&f.name) { live.push(f); } else { dead.push(f.name.clone()); } }
        (live, dead, root_exports)
    }

    fn collect_imports_and_buf_types(&mut self, live_fns: &[&HirV12Function]) {
        let (mut host_calls, mut ns_calls) = (BTreeSet::new(), BTreeMap::new());
        for f in live_fns {
            for p in &f.params {
                if let HirV12Type::Buffer(i) | HirV12Type::Slice(i) = &p.ty {
                    if let HirV12Type::Scalar(sc) = i.as_ref() { self.buf_elem_types.insert(mangle_scalar(*sc), *sc); }
                }
            }
            let mut vars: HashMap<String, HirV12Type> = f.params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect();
            self.scan_stmts(&f.body, &mut vars, &mut host_calls, &mut ns_calls);
        }
        for r in &self.hir.reactive_csr.nodes { self.scan_expr(&r.expr, &mut HashMap::new(), &mut host_calls, &mut ns_calls); }

        for hname in host_calls {
            if hname.strip_prefix("vuro_table_new_").map_or(false, |sn| self.soa_by_name.contains_key(sn)) { continue; }
            if let Some(sc) = hname.strip_prefix("vuro_buf_new_").and_then(parse_scalar_name) {
                self.buf_elem_types.insert(mangle_scalar(sc), sc); continue;
            }
            if let Some((params, ret_ty)) = self.extern_fns.get(&hname) {
                let ty = FuncType { params: params.iter().map(param_wasm_type).collect(), results: hir_ty_to_wasm(ret_ty).into_iter().collect() };
                self.fn_indices.insert(hname.clone(), self.imports.len() as u32);
                self.imports.push(ImportFunc { module: "env".into(), field: hname.clone(), local_name: hname, ty });
            }
        }
        for ((ns, method), arg_tys) in ns_calls {
            let key = format!("{ns}_{method}");
            self.fn_indices.insert(format!("__ext::{ns}::{method}"), self.imports.len() as u32);
            self.imports.push(ImportFunc { module: "env".into(), field: key.clone(), local_name: key, ty: FuncType { params: arg_tys, results: vec![] } });
        }
    }

    fn scan_stmts(&mut self, stmts: &[HirV12Stmt], vars: &mut HashMap<String, HirV12Type>, hc: &mut BTreeSet<String>, nc: &mut BTreeMap<(String, String), Vec<ValType>>) {
        for s in stmts {
            match s {
                HirV12Stmt::Let { name, ty, init, .. } => {
                    if let HirV12Type::Buffer(i) | HirV12Type::Slice(i) = ty { if let HirV12Type::Scalar(sc) = i.as_ref() { self.buf_elem_types.insert(mangle_scalar(*sc), *sc); } }
                    self.scan_expr(init, vars, hc, nc); vars.insert(name.clone(), ty.clone());
                }
                HirV12Stmt::Assign { lhs, rhs, .. } => { self.scan_expr(lhs, vars, hc, nc); self.scan_expr(rhs, vars, hc, nc); }
                HirV12Stmt::Expr(e) | HirV12Stmt::Return(Some(e)) => self.scan_expr(e, vars, hc, nc),
                HirV12Stmt::BoundsCheckShift { off, count, .. } => { self.scan_expr(off, vars, hc, nc); self.scan_expr(count, vars, hc, nc); }
                HirV12Stmt::LeaseScope { body, .. } | HirV12Stmt::While { body, .. } => self.scan_stmts(body, vars, hc, nc),
                HirV12Stmt::If { cond, then_body, else_body } => { self.scan_expr(cond, vars, hc, nc); self.scan_stmts(then_body, vars, hc, nc); self.scan_stmts(else_body, vars, hc, nc); }
                HirV12Stmt::ForRange { start, end, body, .. } => { self.scan_expr(start, vars, hc, nc); self.scan_expr(end, vars, hc, nc); self.scan_stmts(body, vars, hc, nc); }
                HirV12Stmt::MatchOption { scrutinee, some_body, none_body, .. } => { self.scan_expr(scrutinee, vars, hc, nc); self.scan_stmts(some_body, vars, hc, nc); self.scan_stmts(none_body, vars, hc, nc); }
                HirV12Stmt::MatchResult { scrutinee, ok_body, err_body, .. } => { self.scan_expr(scrutinee, vars, hc, nc); self.scan_stmts(ok_body, vars, hc, nc); self.scan_stmts(err_body, vars, hc, nc); }
                HirV12Stmt::FusedLoopStmt(fl) => {
                    if let Some(p) = &fl.predicate { self.scan_expr(p, vars, hc, nc); }
                    self.scan_stmts(&fl.update_stmts, vars, hc, nc);
                    if let Some(m) = &fl.map_expr { self.scan_expr(m, vars, hc, nc); }
                }
                HirV12Stmt::Return(None) | HirV12Stmt::Perceus(_) => {}
            }
        }
    }

    fn scan_expr(&mut self, expr: &HirV12Expr, vars: &mut HashMap<String, HirV12Type>, hc: &mut BTreeSet<String>, nc: &mut BTreeMap<(String, String), Vec<ValType>>) {
        match expr {
            HirV12Expr::StrLit(s) => { let _ = self.intern_str(s); }
            HirV12Expr::SomeVal(e) | HirV12Expr::OkVal(e) | HirV12Expr::ErrVal(e)
            | HirV12Expr::TryPropagate { inner: e, .. } | HirV12Expr::Unary { operand: e, .. }
            | HirV12Expr::FieldGet { base: e, .. } => self.scan_expr(e, vars, hc, nc),
            HirV12Expr::Binary { lhs, rhs, .. } => { self.scan_expr(lhs, vars, hc, nc); self.scan_expr(rhs, vars, hc, nc); }
            HirV12Expr::IndexGet { base, index, .. } => { self.scan_expr(base, vars, hc, nc); self.scan_expr(index, vars, hc, nc); }
            HirV12Expr::StructInit { fields, .. } => { for (_, fe) in fields { self.scan_expr(fe, vars, hc, nc); } }
            HirV12Expr::Call { callee, args, .. } => {
                if self.extern_fns.contains_key(callee) || callee.starts_with("vuro_table_new_") || callee.starts_with("vuro_buf_new_") { hc.insert(callee.clone()); }
                for (_, a) in args { self.scan_expr(a, vars, hc, nc); }
            }
            HirV12Expr::MethodCall { receiver, method, args } => {
                if let HirV12Expr::Var(ns) = receiver.as_ref() {
                    if self.extern_namespaces.contains(ns) {
                        let tys = args.iter().map(|(_, a)| hir_ty_to_wasm(&infer_simple_ty(a, vars, &self.reactives_by_name, &self.soa_by_name)).unwrap_or(ValType::I32)).collect();
                        nc.entry((ns.clone(), method.clone())).or_insert(tys);
                    }
                }
                self.scan_expr(receiver, vars, hc, nc);
                for (_, a) in args { self.scan_expr(a, vars, hc, nc); }
            }
            HirV12Expr::AtomicOp { args, .. } => { for a in args { self.scan_expr(a, vars, hc, nc); } }
            HirV12Expr::FusedPipeline(fl) => {
                if let Some(p) = &fl.predicate { self.scan_expr(p, vars, hc, nc); }
                self.scan_stmts(&fl.update_stmts, vars, hc, nc);
                if let Some(m) = &fl.map_expr { self.scan_expr(m, vars, hc, nc); }
            }
            _ => {}
        }
    }

    fn compile(mut self) -> Result<CompiledWasm, String> {
        self.setup_globals_and_reactive_data();
        let (live_fns, dead_names, root_exports) = self.compute_live_hir_functions();
        self.collect_imports_and_buf_types(&live_fns);

        let mut next_idx = self.imports.len() as u32;
        let mut reg = |name: String, map: &mut HashMap<String, u32>| { map.insert(name, next_idx); next_idx += 1; };
        for n in ["grow_memory", "memory_pages", "vuro_alloc_aligned", "__vuro_u8_clamp_f64", "__vuro_to_u32_wrap_f64"] { reg(n.into(), &mut self.fn_indices); }
        let mut exported_allocators = Vec::new();
        for tbl in &self.hir.soa_tables {
            let nn = format!("vuro_table_new_{}", tbl.struct_name);
            reg(nn.clone(), &mut self.fn_indices); reg(format!("__vuro_soa_{}_push", tbl.struct_name), &mut self.fn_indices);
            exported_allocators.push(nn);
        }
        let buf_types: Vec<ScalarType> = self.buf_elem_types.values().copied().collect();
        for &sc in &buf_types {
            let bn = format!("vuro_buf_new_{}", mangle_scalar(sc));
            reg(bn.clone(), &mut self.fn_indices); exported_allocators.push(bn);
        }
        let has_rx = !self.hir.reactive_csr.nodes.is_empty();
        let (mut exported_signal_setters, mut exported_derived_getters) = (Vec::new(), Vec::new());
        if has_rx {
            for n in ["vuro_reactive_init", "vuro_reactive_propagate", "vuro_reactive_eval"] { reg(n.into(), &mut self.fn_indices); }
            for node in &self.hir.reactive_csr.nodes {
                if node.is_signal {
                    let s = format!("vuro_set_signal_{}", node.name);
                    reg(s.clone(), &mut self.fn_indices); reg(format!("vuro_get_signal_{}", node.name), &mut self.fn_indices);
                    exported_signal_setters.push(s);
                } else {
                    let g = format!("vuro_get_derived_{}", node.name);
                    reg(g.clone(), &mut self.fn_indices); exported_derived_getters.push(g);
                }
            }
        }
        for f in &live_fns { reg(f.name.clone(), &mut self.fn_indices); }

        let mut defs = Vec::with_capacity(next_idx as usize);
        defs.push(self.emit_grow_memory()); defs.push(self.emit_memory_pages());
        defs.push(self.emit_alloc_aligned()); defs.push(self.emit_u8_clamp_f64()); defs.push(self.emit_to_u32_wrap_f64());
        for tbl in &self.hir.soa_tables { defs.push(self.emit_table_new(tbl)); defs.push(self.emit_table_push(tbl)); }
        for &sc in &buf_types { defs.push(self.emit_buf_new(sc)); }
        if has_rx {
            defs.push(self.emit_reactive_init()?); defs.push(self.emit_reactive_propagate()); defs.push(self.emit_reactive_eval()?);
            for node in &self.hir.reactive_csr.nodes {
                if node.is_signal { defs.push(self.emit_signal_setter(node)); defs.push(self.emit_reactive_getter(node, true)); }
                else { defs.push(self.emit_reactive_getter(node, false)); }
            }
        }
        let mut exported_web_fns = Vec::new();
        for f in &live_fns {
            let is_exp = root_exports.contains(&f.name);
            if is_exp { exported_web_fns.push(f.name.clone()); }
            defs.push(self.emit_hir_function(f, is_exp)?);
        }

        let mod_name = self.hir.module_name.replace("::", "_");
        let encoded = encode_module(&WasmModuleSpec {
            module_name: if mod_name.is_empty() { "vuro_module".into() } else { mod_name.clone() },
            initial_pages: self.opts.initial_pages, max_pages: self.opts.max_pages,
            imports: self.imports, globals: self.globals, funcs: defs, data_segments: self.data_segments,
        });
        Ok(CompiledWasm {
            encoded, module_name: mod_name, total_hir_funcs: self.hir.functions.len(), live_hir_funcs: live_fns.len(),
            dead_stripped_funcs: dead_names.len(), dead_func_names: dead_names, reactive_layout: self.reactive_layout,
            exported_web_fns, exported_signal_setters, exported_derived_getters, exported_allocators,
        })
    }

    fn emit_grow_memory(&self) -> FuncDef {
        let max_p = self.opts.max_pages.min(WASM_MAX_PAGES) as i32;
        let mut c = CodeBuf::new();
        c.local_get(0); c.i32_const(0); c.i32_lt_s(); c.if_(BlockType::Empty); c.i32_const(-1); c.ret(); c.end();
        c.memory_size(); c.local_set(1);
        c.local_get(0); c.i32_const(max_p); c.local_get(1); c.i32_sub(); c.i32_gt_s(); c.if_(BlockType::Empty); c.i32_const(-1); c.ret(); c.end();
        c.local_get(0); c.memory_grow(); c.end();
        FuncDef { name: "grow_memory".into(), ty: FuncType { params: vec![ValType::I32], results: vec![ValType::I32] }, param_names: vec!["delta_pages".into()], locals: vec![ValType::I32], body: c.bytes, export_name: Some("grow_memory".into()) }
    }

    fn emit_memory_pages(&self) -> FuncDef {
        let mut c = CodeBuf::new(); c.memory_size(); c.end();
        FuncDef { name: "memory_pages".into(), ty: FuncType { params: vec![], results: vec![ValType::I32] }, param_names: vec![], locals: vec![], body: c.bytes, export_name: Some("memory_pages".into()) }
    }

    fn emit_alloc_aligned(&self) -> FuncDef {
        let mut c = CodeBuf::new();
        c.global_get(self.g_heap_ptr); c.i32_const(63); c.i32_add(); c.i32_const(-64); c.i32_and(); c.local_set(1);
        c.local_get(0); c.i32_const(63); c.i32_add(); c.i32_const(-64); c.i32_and(); c.local_set(2);
        c.local_get(2); c.i32_const(64); c.i32_lt_u(); c.if_(BlockType::Empty); c.i32_const(64); c.local_set(2); c.end();
        c.local_get(1); c.local_get(2); c.i32_add(); c.local_set(2);
        c.memory_size(); c.i32_const(16); c.i32_shl(); c.local_set(3);
        c.local_get(2); c.local_get(3); c.i32_gt_u(); c.if_(BlockType::Empty);
        c.local_get(2); c.local_get(3); c.i32_sub(); c.i32_const(65535); c.i32_add(); c.i32_const(16); c.i32_shr_u(); c.local_set(4);
        c.local_get(4); c.memory_grow(); c.i32_const(-1); c.i32_eq(); c.if_(BlockType::Empty); c.unreachable(); c.end();
        c.end();
        c.local_get(2); c.global_set(self.g_heap_ptr); c.local_get(1); c.end();
        FuncDef { name: "vuro_alloc_aligned".into(), ty: FuncType { params: vec![ValType::I32], results: vec![ValType::I32] }, param_names: vec!["size".into()], locals: vec![ValType::I32; 4], body: c.bytes, export_name: Some("vuro_alloc_aligned".into()) }
    }

    fn emit_u8_clamp_f64(&self) -> FuncDef {
        let mut c = CodeBuf::new();
        c.local_get(0); c.f64_const(0.0); c.f64_gt(); c.i32_eqz(); c.if_(BlockType::Empty); c.i32_const(0); c.ret(); c.end();
        c.local_get(0); c.f64_const(255.0); c.f64_ge(); c.if_(BlockType::Empty); c.i32_const(255); c.ret(); c.end();
        c.local_get(0); c.f64_nearest(); c.i32_trunc_f64_u(); c.end();
        FuncDef { name: "__vuro_u8_clamp_f64".into(), ty: FuncType { params: vec![ValType::F64], results: vec![ValType::I32] }, param_names: vec!["x".into()], locals: vec![], body: c.bytes, export_name: None }
    }

    fn emit_to_u32_wrap_f64(&self) -> FuncDef {
        let mut c = CodeBuf::new();
        c.local_get(0); c.local_get(0); c.f64_ne(); c.if_(BlockType::Empty); c.i32_const(0); c.ret(); c.end();
        c.local_get(0); c.f64_abs(); c.f64_const(9_007_199_254_740_992.0); c.f64_ge(); c.if_(BlockType::Empty); c.i32_const(0); c.ret(); c.end();
        c.local_get(0); c.f64_trunc(); c.local_set(1);
        c.local_get(1); c.local_get(1); c.f64_const(4_294_967_296.0); c.f64_div(); c.f64_trunc(); c.f64_const(4_294_967_296.0); c.f64_mul(); c.f64_sub(); c.local_set(2);
        c.local_get(2); c.f64_const(0.0); c.f64_lt(); c.if_(BlockType::Empty); c.local_get(2); c.f64_const(4_294_967_296.0); c.f64_add(); c.local_set(2); c.end();
        c.local_get(2); c.i32_trunc_f64_u(); c.end();
        FuncDef { name: "__vuro_to_u32_wrap_f64".into(), ty: FuncType { params: vec![ValType::F64], results: vec![ValType::I32] }, param_names: vec!["x".into()], locals: vec![ValType::F64; 2], body: c.bytes, export_name: None }
    }

    fn emit_table_new(&self, tbl: &SoaTableV12) -> FuncDef {
        let alloc = self.fn_indices["vuro_alloc_aligned"];
        let mut c = CodeBuf::new();
        c.local_get(0); c.i32_wrap_i64(); c.local_set(1);
        c.local_get(1); c.i32_eqz(); c.if_(BlockType::Empty); c.i32_const(8); c.local_set(1); c.end();
        c.i32_const((16 + 4 * tbl.columns.len()) as i32); c.call(alloc); c.local_set(2);
        c.local_get(2); c.i32_const(0); c.i32_store(0);
        c.local_get(2); c.local_get(1); c.i32_store(4);
        c.local_get(2); c.i32_const(0); c.i32_store(8);
        c.local_get(2); c.i32_const(tbl.columns.len() as i32); c.i32_store(12);
        for col in &tbl.columns {
            c.local_get(2); c.local_get(1);
            if col.shift_bits > 0 { c.i32_const(col.shift_bits as i32); c.i32_shl(); }
            c.call(alloc); c.i32_store(16 + 4 * col.col_idx);
        }
        c.local_get(2); c.end();
        let name = format!("vuro_table_new_{}", tbl.struct_name);
        FuncDef { name: name.clone(), ty: FuncType { params: vec![ValType::I64], results: vec![ValType::I32] }, param_names: vec!["cap".into()], locals: vec![ValType::I32; 2], body: c.bytes, export_name: Some(name) }
    }

    fn emit_table_push(&self, tbl: &SoaTableV12) -> FuncDef {
        let alloc = self.fn_indices["vuro_alloc_aligned"];
        let k = tbl.columns.len() as u32;
        let (l_len, l_cap, l_ncap, l_old, l_new, l_bc, l_j) = (k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7);
        let mut params = vec![ValType::I32]; let mut pnames = vec!["hdr".into()];
        for col in &tbl.columns { params.push(hir_ty_to_wasm(&col.ty).unwrap_or(ValType::I32)); pnames.push(col.field_name.clone()); }
        let mut c = CodeBuf::new();
        c.local_get(0); c.i32_load(0); c.local_set(l_len);
        c.local_get(0); c.i32_load(4); c.local_set(l_cap);
        c.local_get(l_len); c.local_get(l_cap); c.i32_ge_u(); c.if_(BlockType::Empty);
        c.local_get(l_cap); c.i32_eqz(); c.if_(BlockType::Val(ValType::I32)); c.i32_const(8);
        c.else_(); c.local_get(l_cap); c.i32_const(1); c.i32_shl(); c.end(); c.local_set(l_ncap);
        for col in &tbl.columns {
            c.local_get(0); c.i32_load(16 + 4 * col.col_idx); c.local_set(l_old);
            c.local_get(l_ncap); if col.shift_bits > 0 { c.i32_const(col.shift_bits as i32); c.i32_shl(); }
            c.call(alloc); c.local_set(l_new);
            c.local_get(l_len); if col.shift_bits > 0 { c.i32_const(col.shift_bits as i32); c.i32_shl(); } c.local_set(l_bc);
            c.i32_const(0); c.local_set(l_j);
            c.block(BlockType::Empty); c.loop_(BlockType::Empty);
            c.local_get(l_j); c.local_get(l_bc); c.i32_ge_u(); c.br_if(1);
            c.local_get(l_new); c.local_get(l_j); c.i32_add();
            c.local_get(l_old); c.local_get(l_j); c.i32_add(); c.i32_load8_u(0); c.i32_store8(0);
            c.local_get(l_j); c.i32_const(1); c.i32_add(); c.local_set(l_j); c.br(0);
            c.end(); c.end();
            c.local_get(0); c.local_get(l_new); c.i32_store(16 + 4 * col.col_idx);
        }
        c.local_get(0); c.local_get(l_ncap); c.i32_store(4);
        c.end();
        for col in &tbl.columns {
            c.local_get(0); c.i32_load(16 + 4 * col.col_idx); c.local_get(l_len);
            if col.shift_bits > 0 { c.i32_const(col.shift_bits as i32); c.i32_shl(); }
            c.i32_add(); c.local_get(1 + col.col_idx); emit_typed_store(&mut c, &col.ty, 0);
        }
        c.local_get(0); c.local_get(l_len); c.i32_const(1); c.i32_add(); c.i32_store(0); c.end();
        FuncDef { name: format!("__vuro_soa_{}_push", tbl.struct_name), ty: FuncType { params, results: vec![] }, param_names: pnames, locals: vec![ValType::I32; 7], body: c.bytes, export_name: None }
    }

    fn emit_buf_new(&self, sc: ScalarType) -> FuncDef {
        let alloc = self.fn_indices["vuro_alloc_aligned"];
        let shift = sc.shift_bits();
        let mut c = CodeBuf::new();
        c.local_get(0); c.i32_wrap_i64(); c.local_set(1);
        c.i32_const(32); c.call(alloc); c.local_set(2);
        c.i32_const(0); c.local_set(3);
        c.local_get(1); c.i32_const(0); c.i32_gt_u(); c.if_(BlockType::Empty);
        c.local_get(1); if shift > 0 { c.i32_const(shift as i32); c.i32_shl(); } c.call(alloc); c.local_set(3); c.end();
        c.local_get(2); c.local_get(3); c.i32_store(0);
        c.local_get(2); c.local_get(1); c.i32_store(4);
        c.local_get(2); c.local_get(1); c.i32_store(8);
        c.local_get(2); c.i32_const(0); c.i32_store(12);
        c.local_get(2); c.i32_const(0); c.i32_store(16);
        c.local_get(2); c.end();
        let name = format!("vuro_buf_new_{}", mangle_scalar(sc));
        FuncDef { name: name.clone(), ty: FuncType { params: vec![ValType::I64], results: vec![ValType::I32] }, param_names: vec!["cap".into()], locals: vec![ValType::I32; 3], body: c.bytes, export_name: Some(name) }
    }

    fn emit_dirty_bit_op(&self, c: &mut CodeBuf, nid: u32, op: u8) {
        // op: 0=set, 1=test, 2=clear
        let single = self.g_rx_dirty.len() == 1;
        if op == 1 && !single { c.i32_const(0); }
        for (wi, &gw) in self.g_rx_dirty.iter().enumerate() {
            if !single {
                c.local_get(nid); c.i32_const(6); c.i32_shr_u(); c.i32_const(wi as i32); c.i32_eq();
                c.if_(if op == 1 { BlockType::Val(ValType::I32) } else { BlockType::Empty });
            }
            c.global_get(gw); c.i64_const(1); c.local_get(nid);
            if !single { c.i32_const(63); c.i32_and(); }
            c.i64_extend_i32_u(); c.i64_shl();
            match op {
                0 => { c.i64_or(); c.global_set(gw); }
                1 => { c.i64_and(); c.i64_const(0); c.i64_ne(); }
                _ => { c.i64_const(-1); c.i64_xor(); c.i64_and(); c.global_set(gw); }
            }
            if !single {
                if op == 1 { c.else_(); c.i32_const(0); c.end(); c.i32_or(); } else { c.end(); }
            }
        }
    }

    fn emit_reactive_propagate(&self) -> FuncDef {
        let lay = self.reactive_layout.as_ref().expect("reactive layout");
        let mut c = CodeBuf::new();
        c.local_get(0); c.i32_const(lay.node_count as i32); c.i32_ge_u(); c.if_(BlockType::Empty); c.ret(); c.end();
        self.emit_dirty_bit_op(&mut c, 0, 0);
        c.i32_const(0); c.local_set(1);
        c.block(BlockType::Empty); c.loop_(BlockType::Empty);
        c.local_get(1); c.i32_const(lay.node_count as i32); c.i32_ge_u(); c.br_if(1);
        c.i32_const(lay.topo_order_addr as i32); c.local_get(1); c.i32_const(2); c.i32_shl(); c.i32_add(); c.i32_load(0); c.local_set(2);
        self.emit_dirty_bit_op(&mut c, 2, 1);
        c.if_(BlockType::Empty);
        c.i32_const(lay.row_offsets_addr as i32); c.local_get(2); c.i32_const(2); c.i32_shl(); c.i32_add(); c.i32_load(0); c.local_set(3);
        c.i32_const(lay.row_offsets_addr as i32); c.local_get(2); c.i32_const(1); c.i32_add(); c.i32_const(2); c.i32_shl(); c.i32_add(); c.i32_load(0); c.local_set(4);
        c.block(BlockType::Empty); c.loop_(BlockType::Empty);
        c.local_get(3); c.local_get(4); c.i32_ge_u(); c.br_if(1);
        c.i32_const(lay.col_targets_addr as i32); c.local_get(3); c.i32_const(2); c.i32_shl(); c.i32_add(); c.i32_load(0); c.local_set(5);
        self.emit_dirty_bit_op(&mut c, 5, 0);
        c.local_get(3); c.i32_const(1); c.i32_add(); c.local_set(3); c.br(0);
        c.end(); c.end(); c.end();
        c.local_get(1); c.i32_const(1); c.i32_add(); c.local_set(1); c.br(0);
        c.end(); c.end(); c.end();
        FuncDef { name: "vuro_reactive_propagate".into(), ty: FuncType { params: vec![ValType::I32], results: vec![] }, param_names: vec!["dirty_node_id".into()], locals: vec![ValType::I32; 5], body: c.bytes, export_name: Some("vuro_reactive_propagate".into()) }
    }

    fn emit_reactive_eval(&self) -> Result<FuncDef, String> {
        let lay = self.reactive_layout.as_ref().expect("reactive layout");
        let mut fx = FnEmitter::new(self, &HirV12Type::Void, 0);
        let (l_t, l_u) = (fx.alloc_local(ValType::I32), fx.alloc_local(ValType::I32));
        fx.c.i32_const(0); fx.c.local_set(l_t);
        fx.c.block(BlockType::Empty); fx.c.loop_(BlockType::Empty);
        fx.c.local_get(l_t); fx.c.i32_const(lay.node_count as i32); fx.c.i32_ge_u(); fx.c.br_if(1);
        fx.c.i32_const(lay.topo_order_addr as i32); fx.c.local_get(l_t); fx.c.i32_const(2); fx.c.i32_shl(); fx.c.i32_add(); fx.c.i32_load(0); fx.c.local_set(l_u);
        self.emit_dirty_bit_op(&mut fx.c, l_u, 1);
        fx.c.if_(BlockType::Empty);
        self.emit_dirty_bit_op(&mut fx.c, l_u, 2);
        for node in &self.hir.reactive_csr.nodes {
            if !node.is_signal {
                fx.c.local_get(l_u); fx.c.i32_const(node.id as i32); fx.c.i32_eq(); fx.c.if_(BlockType::Empty);
                fx.emit_expr(&node.expr, Some(&node.ty))?; fx.c.global_set(self.g_rx_vals[&node.name]); fx.c.end();
            }
        }
        fx.c.end();
        fx.c.local_get(l_t); fx.c.i32_const(1); fx.c.i32_add(); fx.c.local_set(l_t); fx.c.br(0);
        fx.c.end(); fx.c.end(); fx.c.end();
        Ok(FuncDef { name: "vuro_reactive_eval".into(), ty: FuncType { params: vec![], results: vec![] }, param_names: vec![], locals: fx.locals, body: fx.c.bytes, export_name: Some("vuro_reactive_eval".into()) })
    }

    fn emit_reactive_init(&self) -> Result<FuncDef, String> {
        let g_init = self.g_rx_init.expect("rx init");
        let mut fx = FnEmitter::new(self, &HirV12Type::Void, 0);
        let l_id = fx.alloc_local(ValType::I32);
        fx.c.global_get(g_init); fx.c.if_(BlockType::Empty); fx.c.ret(); fx.c.end();
        fx.c.i32_const(1); fx.c.global_set(g_init);
        for node in &self.hir.reactive_csr.nodes {
            if node.is_signal { fx.emit_expr(&node.expr, Some(&node.ty))?; fx.c.global_set(self.g_rx_vals[&node.name]); }
            else { fx.c.i32_const(node.id as i32); fx.c.local_set(l_id); self.emit_dirty_bit_op(&mut fx.c, l_id, 0); }
        }
        fx.c.call(self.fn_indices["vuro_reactive_eval"]); fx.c.end();
        Ok(FuncDef { name: "vuro_reactive_init".into(), ty: FuncType { params: vec![], results: vec![] }, param_names: vec![], locals: fx.locals, body: fx.c.bytes, export_name: None })
    }

    fn emit_signal_setter(&self, node: &ReactiveCsrNode) -> FuncDef {
        let vt = hir_ty_to_wasm(&node.ty).unwrap_or(ValType::I32);
        let mut c = CodeBuf::new();
        c.call(self.fn_indices["vuro_reactive_init"]);
        c.local_get(0); c.global_set(self.g_rx_vals[&node.name]);
        c.i32_const(node.id as i32); c.call(self.fn_indices["vuro_reactive_propagate"]); c.call(self.fn_indices["vuro_reactive_eval"]); c.end();
        let name = format!("vuro_set_signal_{}", node.name);
        FuncDef { name: name.clone(), ty: FuncType { params: vec![vt], results: vec![] }, param_names: vec!["value".into()], locals: vec![], body: c.bytes, export_name: Some(name) }
    }

    fn emit_reactive_getter(&self, node: &ReactiveCsrNode, is_signal: bool) -> FuncDef {
        let vt = hir_ty_to_wasm(&node.ty).unwrap_or(ValType::I32);
        let mut c = CodeBuf::new();
        c.call(self.fn_indices["vuro_reactive_init"]); c.global_get(self.g_rx_vals[&node.name]); c.end();
        let name = format!("vuro_get_{}_{}", if is_signal { "signal" } else { "derived" }, node.name);
        FuncDef { name: name.clone(), ty: FuncType { params: vec![], results: vec![vt] }, param_names: vec![], locals: vec![], body: c.bytes, export_name: Some(name) }
    }

    fn emit_hir_function(&self, f: &HirV12Function, exported: bool) -> Result<FuncDef, String> {
        let params: Vec<ValType> = f.params.iter().map(param_wasm_type).collect();
        let pnames: Vec<String> = f.params.iter().map(|p| p.name.clone()).collect();
        let results: Vec<ValType> = hir_ty_to_wasm(&f.ret_ty).into_iter().collect();
        let mut fx = FnEmitter::new(self, &f.ret_ty, params.len() as u32);
        for (i, p) in f.params.iter().enumerate() {
            fx.bind_var(p.name.clone(), VarSlot { slot: i as u32, ty: p.ty.clone(), is_scalar_ptr: is_scalar_inout(p) });
        }
        if !matches!(f.ret_ty, HirV12Type::Option(_) | HirV12Type::Result { .. } | HirV12Type::Struct(_)) {
            let sp = fx.alloc_local(ValType::I32);
            fx.saved_sp_local = Some(sp);
            fx.c.global_get(self.g_sp); fx.c.local_set(sp);
        }
        if !self.hir.reactive_csr.nodes.is_empty() { fx.c.call(self.fn_indices["vuro_reactive_init"]); }
        for st in &f.body { fx.emit_stmt(st)?; }
        if !matches!(f.body.last(), Some(HirV12Stmt::Return(_))) {
            if let Some(sp) = fx.saved_sp_local { fx.c.local_get(sp); fx.c.global_set(self.g_sp); }
            if !results.is_empty() { fx.c.unreachable(); }
        }
        fx.c.end();
        Ok(FuncDef { name: f.name.clone(), ty: FuncType { params, results }, param_names: pnames, locals: fx.locals, body: fx.c.bytes, export_name: exported.then(|| f.name.clone()) })
    }
}

#[derive(Clone)] struct VarSlot { slot: u32, ty: HirV12Type, is_scalar_ptr: bool }
#[derive(Clone)] struct RowLoopCtx<'a> { row_var: String, table: &'a SoaTableV12, col_ptr_locals: Vec<u32>, idx_local: u32 }

struct FnEmitter<'a, 'b> {
    comp: &'b WasmCompiler<'a>, ret_ty: HirV12Type, num_params: u32, locals: Vec<ValType>,
    scopes: Vec<HashMap<String, VarSlot>>, c: CodeBuf, saved_sp_local: Option<u32>, row_ctx: Option<RowLoopCtx<'a>>,
}

impl<'a, 'b> FnEmitter<'a, 'b> {
    fn new(comp: &'b WasmCompiler<'a>, ret_ty: &HirV12Type, num_params: u32) -> Self {
        Self { comp, ret_ty: ret_ty.clone(), num_params, locals: Vec::new(), scopes: vec![HashMap::new()], c: CodeBuf::new(), saved_sp_local: None, row_ctx: None }
    }
    fn alloc_local(&mut self, vt: ValType) -> u32 { let i = self.num_params + self.locals.len() as u32; self.locals.push(vt); i }
    fn push_scope(&mut self) { self.scopes.push(HashMap::new()); }
    fn pop_scope(&mut self) { self.scopes.pop(); }
    fn bind_var(&mut self, name: String, slot: VarSlot) { if let Some(top) = self.scopes.last_mut() { top.insert(name, slot); } }
    fn lookup_var(&self, name: &str) -> Option<VarSlot> { self.scopes.iter().rev().find_map(|s| s.get(name).cloned()) }
    fn alloc_shadow_stack(&mut self, bytes: i32) -> u32 {
        let p = self.alloc_local(ValType::I32);
        self.c.global_get(self.comp.g_sp); self.c.i32_const((bytes + 15) & !15); self.c.i32_sub(); self.c.local_tee(p); self.c.global_set(self.comp.g_sp); p
    }

    fn infer_ty(&self, expr: &HirV12Expr, expected: Option<&HirV12Type>) -> HirV12Type {
        match expr {
            HirV12Expr::IntLit(_) => match expected { Some(HirV12Type::Scalar(s)) if s.is_int() => HirV12Type::Scalar(*s), _ => HirV12Type::Scalar(ScalarType::I64) },
            HirV12Expr::FloatLit(_) => match expected { Some(HirV12Type::Scalar(s)) if s.is_float() => HirV12Type::Scalar(*s), _ => HirV12Type::Scalar(ScalarType::F64) },
            HirV12Expr::BoolLit(_) => HirV12Type::Bool,
            HirV12Expr::StrLit(_) => HirV12Type::Str,
            HirV12Expr::NoneLit => expected.cloned().unwrap_or_else(|| HirV12Type::Option(Box::new(HirV12Type::Scalar(ScalarType::I64)))),
            HirV12Expr::Var(n) => {
                if let Some(rc) = &self.row_ctx { if n == &rc.row_var { return HirV12Type::Struct(rc.table.struct_name.clone()); } }
                self.lookup_var(n).map(|v| v.ty).or_else(|| self.comp.reactives_by_name.get(n).map(|r| r.ty.clone()))
                    .unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::I64)))
            }
            HirV12Expr::SomeVal(e) => HirV12Type::Option(Box::new(self.infer_ty(e, match expected { Some(HirV12Type::Option(t)) => Some(t.as_ref()), _ => None }))),
            HirV12Expr::OkVal(e) => if let Some(r @ HirV12Type::Result { .. }) = expected { r.clone() } else { HirV12Type::Result { ok: Box::new(self.infer_ty(e, None)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) } },
            HirV12Expr::ErrVal(e) => if let Some(r @ HirV12Type::Result { .. }) = expected { r.clone() } else { HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(ScalarType::I64)), err: Box::new(self.infer_ty(e, None)) } },
            HirV12Expr::TryPropagate { inner, .. } => {
                let h = expected.map(|t| HirV12Type::Result { ok: Box::new(t.clone()), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) });
                match self.infer_ty(inner, h.as_ref()) { HirV12Type::Result { ok, .. } => *ok, o => o }
            }
            HirV12Expr::Unary { op, operand } => if *op == UnaryOp::Not { HirV12Type::Bool } else { self.infer_ty(operand, expected) },
            HirV12Expr::Binary { op, lhs, rhs, .. } => match op {
                BinOp::Or | BinOp::And | BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => HirV12Type::Bool,
                _ => { let lt = self.infer_ty(lhs, expected); if matches!(lhs.as_ref(), HirV12Expr::IntLit(_) | HirV12Expr::FloatLit(_)) { self.infer_ty(rhs, Some(&lt)) } else { lt } }
            },
            HirV12Expr::FieldGet { base, field } => {
                if let HirV12Type::Struct(sn) = self.infer_ty(base, None) {
                    if let Some(col) = self.comp.soa_by_name.get(&sn).and_then(|t| t.columns.iter().find(|c| &c.field_name == field)) { return col.ty.clone(); }
                }
                expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::F64))
            }
            HirV12Expr::IndexGet { base, .. } => match self.infer_ty(base, None) {
                HirV12Type::Slice(t) | HirV12Type::Buffer(t) => *t,
                HirV12Type::SoaTable { struct_name, .. } => HirV12Type::Struct(struct_name),
                _ => expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::U32)),
            },
            HirV12Expr::StructInit { struct_name, .. } => HirV12Type::Struct(struct_name.clone()),
            HirV12Expr::Call { callee, args, .. } => {
                if let Some(sc) = cast_intrinsic_scalar(callee) { return HirV12Type::Scalar(sc); }
                match callee.as_str() {
                    "div_checked" | "rem_checked" => {
                        let oh = match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
                        HirV12Type::Result { ok: Box::new(args.first().map(|(_, a)| self.infer_ty(a, oh)).unwrap_or(HirV12Type::Scalar(ScalarType::I64))), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) }
                    }
                    "shl_masked" | "shr_masked" | "min_pure" | "max_pure" | "sqrt_pure" | "abs_pure" =>
                        args.first().map(|(_, a)| self.infer_ty(a, expected)).unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::F32))),
                    _ => {
                        if let Some(sn) = callee.strip_prefix("vuro_table_new_") { if let Some(t) = self.comp.soa_by_name.get(sn) { return HirV12Type::SoaTable { struct_name: sn.into(), soa_id: t.id }; } }
                        if let Some(sc) = callee.strip_prefix("vuro_buf_new_").and_then(parse_scalar_name) { return HirV12Type::Buffer(Box::new(HirV12Type::Scalar(sc))); }
                        self.comp.fn_map.get(callee).map(|f| f.ret_ty.clone()).or_else(|| self.comp.extern_fns.get(callee).map(|(_, r)| r.clone())).unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Void))
                    }
                }
            }
            HirV12Expr::MethodCall { receiver, method, .. } => match (self.infer_ty(receiver, None), method.as_str()) {
                (_, "len") => HirV12Type::Scalar(ScalarType::U64),
                (HirV12Type::Slice(t) | HirV12Type::Buffer(t), "subslice") => HirV12Type::Result { ok: Box::new(HirV12Type::Slice(t)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) },
                (HirV12Type::SoaTable { struct_name, .. }, "get") => HirV12Type::Struct(struct_name),
                _ => HirV12Type::Void,
            },
            HirV12Expr::AtomicOp { .. } => HirV12Type::Scalar(ScalarType::I32),
            HirV12Expr::FusedPipeline(fl) => match &fl.reduction {
                Some(r) if r.kind == ReductionOp::Count => HirV12Type::Scalar(ScalarType::U64),
                Some(r) => expected.cloned()
                    .or_else(|| fl.map_expr.as_ref().map(|m| self.infer_row_expr_ty(m, &fl.row_var, &fl.struct_name)))
                    .or_else(|| r.expr.as_ref().map(|re| self.infer_row_expr_ty(re, &r.var, &fl.struct_name)))
                    .unwrap_or(HirV12Type::Scalar(ScalarType::F32)),
                None => HirV12Type::Void,
            },
        }
    }

    fn infer_row_expr_ty(&self, expr: &HirV12Expr, rv: &str, sn: &str) -> HirV12Type {
        match expr {
            HirV12Expr::FieldGet { base, field } if matches!(base.as_ref(), HirV12Expr::Var(n) if n == rv) =>
                self.comp.soa_by_name.get(sn).and_then(|t| t.columns.iter().find(|c| &c.field_name == field)).map(|c| c.ty.clone()).unwrap_or(HirV12Type::Scalar(ScalarType::F32)),
            HirV12Expr::Binary { op, lhs, rhs, .. } => match op {
                BinOp::Or | BinOp::And | BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => HirV12Type::Bool,
                _ => { let lt = self.infer_row_expr_ty(lhs, rv, sn); if matches!(lhs.as_ref(), HirV12Expr::IntLit(_) | HirV12Expr::FloatLit(_)) { self.infer_row_expr_ty(rhs, rv, sn) } else { lt } }
            },
            HirV12Expr::Unary { operand, .. } => self.infer_row_expr_ty(operand, rv, sn),
            _ => self.infer_ty(expr, None),
        }
    }

    fn emit_stmt(&mut self, stmt: &HirV12Stmt) -> Result<(), String> {
        match stmt {
            HirV12Stmt::Let { name, ty, init, .. } => {
                let slot = self.alloc_local(hir_ty_to_wasm(ty).unwrap_or(ValType::I32));
                self.emit_expr(init, Some(ty))?; self.c.local_set(slot);
                self.bind_var(name.clone(), VarSlot { slot, ty: ty.clone(), is_scalar_ptr: false });
            }
            HirV12Stmt::Assign { lhs, op, rhs } => self.emit_assign(lhs, *op, rhs)?,
            HirV12Stmt::Expr(e) => { let ty = self.infer_ty(e, None); self.emit_expr(e, None)?; if hir_ty_to_wasm(&ty).is_some() { self.c.drop(); } }
            HirV12Stmt::BoundsCheckShift { base, off, count, elem_shift } => self.emit_bounds_check_shift(base, off, count, *elem_shift)?,
            HirV12Stmt::LeaseScope { target, view_name, body, .. } => {
                let Some(tv) = self.lookup_var(target) else { return Ok(()); };
                let elem = match &tv.ty { HirV12Type::Buffer(t) | HirV12Type::Slice(t) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::U8) };
                let vp = self.alloc_shadow_stack(16);
                self.c.local_get(vp); self.c.local_get(tv.slot); self.c.i32_load(0); self.c.i32_store(0);
                self.c.local_get(vp); self.c.local_get(tv.slot); self.c.i32_load(4); self.c.i32_store(4);
                self.push_scope();
                self.bind_var(view_name.clone(), VarSlot { slot: vp, ty: HirV12Type::Slice(Box::new(elem)), is_scalar_ptr: false });
                for s in body { self.emit_stmt(s)?; }
                self.pop_scope();
            }
            HirV12Stmt::If { cond, then_body, else_body } => {
                self.emit_expr(cond, Some(&HirV12Type::Bool))?; self.c.if_(BlockType::Empty);
                self.push_scope(); for s in then_body { self.emit_stmt(s)?; } self.pop_scope();
                if !else_body.is_empty() { self.c.else_(); self.push_scope(); for s in else_body { self.emit_stmt(s)?; } self.pop_scope(); }
                self.c.end();
            }
            HirV12Stmt::While { cond, body } => {
                self.c.block(BlockType::Empty); self.c.loop_(BlockType::Empty);
                self.emit_expr(cond, Some(&HirV12Type::Bool))?; self.c.i32_eqz(); self.c.br_if(1);
                self.push_scope(); for s in body { self.emit_stmt(s)?; } self.pop_scope();
                self.c.br(0); self.c.end(); self.c.end();
            }
            HirV12Stmt::ForRange { var, start, end, body, .. } => {
                let it = if matches!(start, HirV12Expr::IntLit(_)) && !matches!(end, HirV12Expr::IntLit(_)) { self.infer_ty(end, Some(&HirV12Type::Scalar(ScalarType::I64))) }
                    else { self.infer_ty(start, Some(&HirV12Type::Scalar(ScalarType::I64))) };
                let sc = match it { HirV12Type::Scalar(s) => s, _ => ScalarType::I64 };
                let vt = scalar_val_type(sc);
                let (vs, es) = (self.alloc_local(vt), self.alloc_local(vt));
                self.emit_expr(start, Some(&it))?; self.c.local_set(vs);
                self.emit_expr(end, Some(&it))?; self.c.local_set(es);
                self.c.block(BlockType::Empty); self.c.loop_(BlockType::Empty);
                self.c.local_get(vs); self.c.local_get(es);
                match (vt, sc.is_signed()) { (ValType::I32, true) => self.c.i32_ge_s(), (ValType::I32, false) => self.c.i32_ge_u(), (ValType::I64, true) => self.c.i64_ge_s(), _ => self.c.i64_ge_u() }
                self.c.br_if(1);
                self.push_scope();
                self.bind_var(var.clone(), VarSlot { slot: vs, ty: it, is_scalar_ptr: false });
                for s in body { self.emit_stmt(s)?; }
                self.pop_scope();
                self.c.local_get(vs);
                match vt { ValType::I32 => { self.c.i32_const(1); self.c.i32_add(); } _ => { self.c.i64_const(1); self.c.i64_add(); } }
                self.c.local_set(vs); self.c.br(0); self.c.end(); self.c.end();
            }
            HirV12Stmt::MatchOption { scrutinee, some_var, some_body, none_body } => {
                let sty = self.infer_ty(scrutinee, None);
                let inner_ty = match &sty { HirV12Type::Option(t) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::I64) };
                let op = self.alloc_local(ValType::I32);
                self.emit_expr(scrutinee, Some(&sty))?; self.c.local_set(op);
                self.c.local_get(op); self.c.i32_load(0); self.c.if_(BlockType::Empty);
                self.push_scope();
                if let Some(vt) = hir_ty_to_wasm(&inner_ty) {
                    let sv = self.alloc_local(vt);
                    self.c.local_get(op); emit_typed_load(&mut self.c, &inner_ty, 8); self.c.local_set(sv);
                    self.bind_var(some_var.clone(), VarSlot { slot: sv, ty: inner_ty, is_scalar_ptr: false });
                }
                for s in some_body { self.emit_stmt(s)?; } self.pop_scope();
                if !none_body.is_empty() { self.c.else_(); self.push_scope(); for s in none_body { self.emit_stmt(s)?; } self.pop_scope(); }
                self.c.end();
            }
            HirV12Stmt::MatchResult { scrutinee, ok_var, ok_body, err_var, err_body, .. } => {
                let sty = self.infer_ty(scrutinee, None);
                let (ok_ty, err_ty) = match &sty { HirV12Type::Result { ok, err } => ((**ok).clone(), (**err).clone()), _ => (HirV12Type::Scalar(ScalarType::I64), HirV12Type::Scalar(ScalarType::I32)) };
                let rp = self.alloc_local(ValType::I32);
                self.emit_expr(scrutinee, Some(&sty))?; self.c.local_set(rp);
                self.c.local_get(rp); self.c.i32_load(0); self.c.i32_const(2); self.c.i32_eq(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
                self.c.local_get(rp); self.c.i32_load(0); self.c.i32_eqz(); self.c.if_(BlockType::Empty);
                self.push_scope();
                if let Some(vt) = hir_ty_to_wasm(&ok_ty) {
                    let ov = self.alloc_local(vt); self.c.local_get(rp); emit_typed_load(&mut self.c, &ok_ty, 8); self.c.local_set(ov);
                    self.bind_var(ok_var.clone(), VarSlot { slot: ov, ty: ok_ty, is_scalar_ptr: false });
                }
                for s in ok_body { self.emit_stmt(s)?; } self.pop_scope();
                self.c.else_(); self.push_scope();
                if let Some(vt) = hir_ty_to_wasm(&err_ty) {
                    let ev = self.alloc_local(vt); self.c.local_get(rp); emit_typed_load(&mut self.c, &err_ty, 8); self.c.local_set(ev);
                    self.bind_var(err_var.clone(), VarSlot { slot: ev, ty: err_ty, is_scalar_ptr: false });
                }
                for s in err_body { self.emit_stmt(s)?; } self.pop_scope(); self.c.end();
            }
            HirV12Stmt::FusedLoopStmt(fl) => self.emit_fused_loop(fl, None)?,
            HirV12Stmt::Perceus(rec) => self.emit_perceus_op(&rec.target, rec.kind),
            HirV12Stmt::Return(opt) => {
                if let Some(e) = opt { let rt = self.ret_ty.clone(); self.emit_expr(e, Some(&rt))?; }
                if let Some(sp) = self.saved_sp_local { self.c.local_get(sp); self.c.global_set(self.comp.g_sp); }
                self.c.ret();
            }
        }
        Ok(())
    }

    fn emit_bounds_check_shift(&mut self, base: &str, off: &HirV12Expr, count: &HirV12Expr, elem_shift: u32) -> Result<(), String> {
        if matches!(count, HirV12Expr::IntLit(1)) { return Ok(()); }
        let Some(bvar) = self.lookup_var(base) else { return Ok(()); };
        let (len_off, is_byte_len) = match &bvar.ty { HirV12Type::Buffer(_) | HirV12Type::Slice(_) => (4u32, true), HirV12Type::SoaTable { .. } => (0u32, false), _ => return Ok(()) };
        let (off_l, cnt_l, blen_l) = (self.alloc_local(ValType::I64), self.alloc_local(ValType::I64), self.alloc_local(ValType::I64));
        let ot = self.infer_ty(off, Some(&HirV12Type::Scalar(ScalarType::U64)));
        self.emit_expr(off, Some(&ot))?; self.emit_to_u64(&ot); self.c.local_set(off_l);
        let ct = self.infer_ty(count, Some(&HirV12Type::Scalar(ScalarType::U64)));
        self.emit_expr(count, Some(&ct))?; self.emit_to_u64(&ct); self.c.local_set(cnt_l);
        self.c.local_get(bvar.slot); self.c.i32_load(len_off); self.c.i64_extend_i32_u();
        if is_byte_len && elem_shift > 0 { self.c.i64_const(elem_shift as i64); self.c.i64_shl(); }
        self.c.local_set(blen_l);
        self.c.local_get(off_l); self.c.local_get(blen_l); self.c.i64_gt_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
        self.c.local_get(cnt_l); self.c.local_get(blen_l); self.c.local_get(off_l); self.c.i64_sub();
        if is_byte_len && elem_shift > 0 { self.c.i64_const(elem_shift as i64); self.c.i64_shr_u(); }
        self.c.i64_gt_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
        Ok(())
    }

    fn emit_perceus_op(&mut self, target: &str, kind: PerceusOpKind) {
        let Some(v) = self.lookup_var(target) else { return; };
        let rc_off = match v.ty { HirV12Type::SoaTable { .. } => 8u32, HirV12Type::Buffer(_) => 12u32, _ => return };
        let cur = self.alloc_local(ValType::I32);
        self.c.local_get(v.slot); self.c.i32_load(rc_off); self.c.local_set(cur);
        match kind {
            PerceusOpKind::DupLocal => {
                self.c.local_get(cur); self.c.i32_const(0); self.c.i32_ge_s(); self.c.if_(BlockType::Empty);
                self.c.local_get(v.slot); self.c.local_get(cur); self.c.i32_const(i32::MAX); self.c.i32_eq();
                self.c.if_(BlockType::Val(ValType::I32)); self.c.i32_const(RC_STICKY);
                self.c.else_(); self.c.local_get(cur); self.c.i32_const(1); self.c.i32_add(); self.c.end();
                self.c.i32_store(rc_off); self.c.end();
            }
            PerceusOpKind::DropLocal | PerceusOpKind::DropReuseLocal => {
                self.c.local_get(cur); self.c.i32_const(0); self.c.i32_gt_s(); self.c.if_(BlockType::Empty);
                self.c.local_get(v.slot); self.c.local_get(cur); self.c.i32_const(1); self.c.i32_sub(); self.c.i32_store(rc_off); self.c.end();
            }
            PerceusOpKind::PromoteAtomic => {
                self.c.local_get(cur); self.c.i32_const(0); self.c.i32_ge_s(); self.c.if_(BlockType::Empty);
                self.c.i32_const(0); self.c.local_get(cur); self.c.i32_const(1); self.c.i32_add(); self.c.i32_sub(); self.c.local_set(cur);
                self.c.local_get(v.slot); self.c.local_get(cur); self.c.i32_const(RC_STICKY); self.c.i32_le_s();
                self.c.if_(BlockType::Val(ValType::I32)); self.c.i32_const(RC_STICKY);
                self.c.else_(); self.c.local_get(cur); self.c.end(); self.c.i32_store(rc_off); self.c.end();
            }
            PerceusOpKind::DupAtomic => {
                self.c.local_get(cur); self.c.i32_const(RC_STICKY); self.c.i32_gt_s(); self.c.local_get(cur); self.c.i32_const(0); self.c.i32_lt_s(); self.c.i32_and();
                self.c.if_(BlockType::Empty); self.c.local_get(v.slot); self.c.local_get(cur); self.c.i32_const(1); self.c.i32_sub(); self.c.i32_store(rc_off); self.c.end();
            }
            PerceusOpKind::DropAtomic | PerceusOpKind::DropReuseAtomic => {
                self.c.local_get(cur); self.c.i32_const(RC_STICKY); self.c.i32_gt_s(); self.c.local_get(cur); self.c.i32_const(-1); self.c.i32_lt_s(); self.c.i32_and();
                self.c.if_(BlockType::Empty); self.c.local_get(v.slot); self.c.local_get(cur); self.c.i32_const(1); self.c.i32_add(); self.c.i32_store(rc_off); self.c.end();
            }
        }
    }

    fn emit_assign(&mut self, lhs: &HirV12Expr, op: AssignOp, rhs: &HirV12Expr) -> Result<(), String> {
        if let HirV12Expr::Var(rn) = lhs {
            if let Some(&node) = self.comp.reactives_by_name.get(rn) {
                let gv = self.comp.g_rx_vals[&node.name];
                if op == AssignOp::Assign { self.emit_expr(rhs, Some(&node.ty))?; }
                else { self.c.global_get(gv); self.emit_expr(rhs, Some(&node.ty))?; self.emit_assign_binop(op, &node.ty)?; }
                self.c.global_set(gv);
                self.c.i32_const(node.id as i32); self.c.call(self.comp.fn_indices["vuro_reactive_propagate"]); self.c.call(self.comp.fn_indices["vuro_reactive_eval"]);
                return Ok(());
            }
            if let Some(v) = self.lookup_var(rn) {
                if v.is_scalar_ptr {
                    self.c.local_get(v.slot);
                    if op == AssignOp::Assign { self.emit_expr(rhs, Some(&v.ty))?; }
                    else { self.c.local_get(v.slot); emit_typed_load(&mut self.c, &v.ty, 0); self.emit_expr(rhs, Some(&v.ty))?; self.emit_assign_binop(op, &v.ty)?; }
                    emit_typed_store(&mut self.c, &v.ty, 0);
                } else {
                    if op == AssignOp::Assign { self.emit_expr(rhs, Some(&v.ty))?; }
                    else { self.c.local_get(v.slot); self.emit_expr(rhs, Some(&v.ty))?; self.emit_assign_binop(op, &v.ty)?; }
                    self.emit_narrow_mask(&v.ty); self.c.local_set(v.slot);
                }
                return Ok(());
            }
        }
        if let HirV12Expr::FieldGet { base, field } = lhs {
            if let (Some(rc), HirV12Expr::Var(bn)) = (&self.row_ctx, base.as_ref()) {
                if bn == &rc.row_var {
                    let col = rc.table.columns.iter().find(|c| &c.field_name == field).ok_or_else(|| format!("unknown SoA field '{field}'"))?.clone();
                    let (cpl, idx_l, addr_l) = (rc.col_ptr_locals[col.col_idx as usize], rc.idx_local, self.alloc_local(ValType::I32));
                    self.c.local_get(cpl); self.c.local_get(idx_l);
                    if col.shift_bits > 0 { self.c.i32_const(col.shift_bits as i32); self.c.i32_shl(); }
                    self.c.i32_add(); self.c.local_tee(addr_l);
                    if op == AssignOp::Assign { self.emit_expr(rhs, Some(&col.ty))?; }
                    else { self.c.local_get(addr_l); emit_typed_load(&mut self.c, &col.ty, 0); self.emit_expr(rhs, Some(&col.ty))?; self.emit_assign_binop(op, &col.ty)?; }
                    emit_typed_store(&mut self.c, &col.ty, 0);
                    return Ok(());
                }
            }
        }
        if let HirV12Expr::IndexGet { base, index, elem_shift } = lhs {
            let bty = self.infer_ty(base, None);
            let elem_ty = match &bty { HirV12Type::Buffer(t) | HirV12Type::Slice(t) => (**t).clone(), _ => return Err(format!("cannot assign indexed element on {}", bty.display())) };
            let (hdr_l, idx_l, addr_l) = (self.alloc_local(ValType::I32), self.alloc_local(ValType::I32), self.alloc_local(ValType::I32));
            self.emit_expr(base, Some(&bty))?; self.c.local_set(hdr_l);
            let ity = self.infer_ty(index, Some(&HirV12Type::Scalar(ScalarType::U32)));
            self.emit_expr(index, Some(&ity))?; self.emit_to_i32(&ity); self.c.local_set(idx_l);
            self.c.local_get(idx_l); self.c.local_get(hdr_l); self.c.i32_load(4); self.c.i32_ge_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
            self.c.local_get(hdr_l); self.c.i32_load(0); self.c.local_get(idx_l);
            let sh = elem_ty.shift_bits().max(*elem_shift);
            if sh > 0 { self.c.i32_const(sh as i32); self.c.i32_shl(); }
            self.c.i32_add(); self.c.local_tee(addr_l);
            if op == AssignOp::Assign { self.emit_expr(rhs, Some(&elem_ty))?; }
            else { self.c.local_get(addr_l); emit_typed_load(&mut self.c, &elem_ty, 0); self.emit_expr(rhs, Some(&elem_ty))?; self.emit_assign_binop(op, &elem_ty)?; }
            emit_typed_store(&mut self.c, &elem_ty, 0);
            return Ok(());
        }
        Err(format!("unsupported assignment target: {lhs:?}"))
    }

    fn emit_fused_loop(&mut self, fl: &FusedTableLoop, expected: Option<&HirV12Type>) -> Result<(), String> {
        let tbl = self.comp.soa_by_id.get(&fl.soa_table_id).or_else(|| self.comp.soa_by_name.get(&fl.struct_name)).copied().ok_or_else(|| format!("missing SoA table '{}'", fl.struct_name))?;
        let tvar = self.lookup_var(&fl.table_name).ok_or_else(|| format!("unknown table '{}'", fl.table_name))?;
        let (len_l, idx_l) = (self.alloc_local(ValType::I32), self.alloc_local(ValType::I32));
        self.c.local_get(tvar.slot); self.c.i32_load(0); self.c.local_set(len_l);
        let mut col_ptr_locals = Vec::with_capacity(tbl.columns.len());
        for col in &tbl.columns {
            let cl = self.alloc_local(ValType::I32);
            self.c.local_get(tvar.slot); self.c.i32_load(16 + 4 * col.col_idx); self.c.local_set(cl);
            col_ptr_locals.push(cl);
        }
        let red_ty = match &fl.reduction {
            Some(r) if r.kind == ReductionOp::Count => HirV12Type::Scalar(ScalarType::U64),
            Some(_) => expected.cloned().unwrap_or_else(|| self.infer_ty(&HirV12Expr::FusedPipeline(Box::new(fl.clone())), None)),
            None => HirV12Type::Void,
        };
        let acc_l = fl.reduction.as_ref().map(|_| {
            let vt = hir_ty_to_wasm(&red_ty).unwrap_or(ValType::F32);
            let l = self.alloc_local(vt); emit_zero_const(&mut self.c, vt); self.c.local_set(l); l
        });
        let saved_ctx = self.row_ctx.replace(RowLoopCtx { row_var: fl.row_var.clone(), table: tbl, col_ptr_locals, idx_local: idx_l });

        self.c.i32_const(0); self.c.local_set(idx_l);
        self.c.block(BlockType::Empty); self.c.loop_(BlockType::Empty);
        self.c.local_get(idx_l); self.c.local_get(len_l); self.c.i32_ge_u(); self.c.br_if(1);
        if let Some(pred) = &fl.predicate { self.emit_expr(pred, Some(&HirV12Type::Bool))?; self.c.if_(BlockType::Empty); }
        self.push_scope();
        for st in &fl.update_stmts { self.emit_stmt(st)?; }
        if let (Some(red), Some(al)) = (&fl.reduction, acc_l) {
            match red.kind {
                ReductionOp::Count => { self.c.local_get(al); self.c.i64_const(1); self.c.i64_add(); self.c.local_set(al); }
                ReductionOp::Sum => if let Some(me) = &fl.map_expr {
                    let mty = self.infer_row_expr_ty(me, &fl.row_var, &fl.struct_name);
                    let mv = self.alloc_local(hir_ty_to_wasm(&mty).unwrap_or(ValType::F32));
                    self.emit_expr(me, Some(&mty))?; self.c.local_set(mv);
                    self.push_scope(); self.bind_var(red.var.clone(), VarSlot { slot: mv, ty: mty, is_scalar_ptr: false });
                    self.c.local_get(al);
                    if let Some(re) = &red.expr { self.emit_expr(re, Some(&red_ty))?; } else { self.c.local_get(mv); }
                    self.pop_scope(); self.emit_assign_binop(AssignOp::AddAssign, &red_ty)?; self.c.local_set(al);
                } else if let Some(re) = &red.expr {
                    if let Some(rc) = self.row_ctx.as_mut() { rc.row_var = red.var.clone(); }
                    self.c.local_get(al); self.emit_expr(re, Some(&red_ty))?; self.emit_assign_binop(AssignOp::AddAssign, &red_ty)?; self.c.local_set(al);
                }
            }
        }
        self.pop_scope();
        if fl.predicate.is_some() { self.c.end(); }
        self.c.local_get(idx_l); self.c.i32_const(1); self.c.i32_add(); self.c.local_set(idx_l);
        self.c.br(0); self.c.end(); self.c.end();
        self.row_ctx = saved_ctx;
        if let Some(al) = acc_l { self.c.local_get(al); }
        Ok(())
    }

    fn emit_expr(&mut self, expr: &HirV12Expr, expected: Option<&HirV12Type>) -> Result<(), String> {
        match expr {
            HirV12Expr::IntLit(v) => match expected { Some(HirV12Type::Scalar(s)) if s.is_int() && !matches!(s, ScalarType::U64 | ScalarType::I64) => self.c.i32_const(*v as i32), _ => self.c.i64_const(*v as i64) },
            HirV12Expr::FloatLit(v) => if matches!(expected, Some(HirV12Type::Scalar(ScalarType::F32))) { self.c.f32_const(*v as f32); } else { self.c.f64_const(*v); },
            HirV12Expr::BoolLit(b) => self.c.i32_const(i32::from(*b)),
            HirV12Expr::StrLit(s) => self.c.i32_const(self.comp.str_pool.get(s).copied().unwrap_or(0) as i32),
            HirV12Expr::NoneLit => { let p = self.alloc_shadow_stack(16); self.c.local_get(p); self.c.i32_const(0); self.c.i32_store(0); self.c.local_get(p); }
            HirV12Expr::SomeVal(e) => {
                let ity = match expected { Some(HirV12Type::Option(t)) => (**t).clone(), _ => self.infer_ty(e, None) };
                let p = self.alloc_shadow_stack(16);
                self.c.local_get(p); self.c.i32_const(1); self.c.i32_store(0);
                self.c.local_get(p); self.emit_expr(e, Some(&ity))?; emit_typed_store(&mut self.c, &ity, 8); self.c.local_get(p);
            }
            HirV12Expr::OkVal(e) | HirV12Expr::ErrVal(e) => {
                let is_ok = matches!(expr, HirV12Expr::OkVal(_));
                let ty = match expected { Some(HirV12Type::Result { ok, err }) => if is_ok { (**ok).clone() } else { (**err).clone() }, _ => self.infer_ty(e, None) };
                let p = self.alloc_shadow_stack(16);
                self.c.local_get(p); self.c.i32_const(i32::from(!is_ok)); self.c.i32_store(0);
                if ty != HirV12Type::Void { self.c.local_get(p); self.emit_expr(e, Some(&ty))?; emit_typed_store(&mut self.c, &ty, 8); }
                self.c.local_get(p);
            }
            HirV12Expr::TryPropagate { inner, .. } => {
                let err_ty = match &self.ret_ty { HirV12Type::Result { err, .. } => (**err).clone(), _ => HirV12Type::Scalar(ScalarType::I32) };
                let rh = expected.map(|t| HirV12Type::Result { ok: Box::new(t.clone()), err: Box::new(err_ty) });
                let irt = self.infer_ty(inner, rh.as_ref());
                let ok_ty = match &irt { HirV12Type::Result { ok, .. } => (**ok).clone(), o => o.clone() };
                let rp = self.alloc_local(ValType::I32);
                self.emit_expr(inner, Some(&irt))?; self.c.local_set(rp);
                self.c.local_get(rp); self.c.i32_load(0); self.c.if_(BlockType::Empty); self.c.local_get(rp); self.c.ret(); self.c.end();
                if ok_ty != HirV12Type::Void { self.c.local_get(rp); emit_typed_load(&mut self.c, &ok_ty, 8); }
            }
            HirV12Expr::Var(n) => {
                if let Some(v) = self.lookup_var(n) { self.c.local_get(v.slot); if v.is_scalar_ptr { emit_typed_load(&mut self.c, &v.ty, 0); } }
                else if let Some(&gv) = self.comp.g_rx_vals.get(n) { self.c.global_get(gv); }
                else { return Err(format!("unknown variable '{n}'")); }
            }
            HirV12Expr::Unary { op, operand } => {
                if *op == UnaryOp::Neg {
                    if let HirV12Expr::IntLit(v) = operand.as_ref() {
                        match expected { Some(HirV12Type::Scalar(ScalarType::I32 | ScalarType::I16 | ScalarType::I8)) => self.c.i32_const(-(*v as i32)), _ => self.c.i64_const(-(*v as i64)) }
                        return Ok(());
                    }
                    if let HirV12Expr::FloatLit(v) = operand.as_ref() {
                        if matches!(expected, Some(HirV12Type::Scalar(ScalarType::F32))) { self.c.f32_const(-(*v as f32)); } else { self.c.f64_const(-*v); }
                        return Ok(());
                    }
                }
                let ot = self.infer_ty(operand, expected);
                match op {
                    UnaryOp::Not => { self.emit_expr(operand, Some(&HirV12Type::Bool))?; self.c.i32_eqz(); }
                    UnaryOp::BitNot => {
                        self.emit_expr(operand, Some(&ot))?;
                        match hir_ty_to_wasm(&ot) { Some(ValType::I64) => { self.c.i64_const(-1); self.c.i64_xor(); } _ => { self.c.i32_const(-1); self.c.i32_xor(); self.emit_narrow_mask(&ot); } }
                    }
                    UnaryOp::Neg => match ot {
                        HirV12Type::Scalar(ScalarType::F32) => { self.emit_expr(operand, Some(&ot))?; self.c.f32_neg(); }
                        HirV12Type::Scalar(ScalarType::F64) => { self.emit_expr(operand, Some(&ot))?; self.c.f64_neg(); }
                        HirV12Type::Scalar(ScalarType::I64 | ScalarType::U64) => { self.c.i64_const(0); self.emit_expr(operand, Some(&ot))?; self.c.i64_sub(); }
                        _ => { self.c.i32_const(0); self.emit_expr(operand, Some(&ot))?; self.c.i32_sub(); self.emit_narrow_mask(&ot); }
                    },
                }
            }
            HirV12Expr::Binary { op, lhs, rhs, .. } => self.emit_binary(*op, lhs, rhs, expected)?,
            HirV12Expr::FieldGet { base, field } => self.emit_field_get(base, field)?,
            HirV12Expr::IndexGet { base, index, elem_shift } => self.emit_index_get(base, index, *elem_shift)?,
            HirV12Expr::StructInit { struct_name, fields } => {
                let tbl = self.comp.soa_by_name.get(struct_name).ok_or_else(|| format!("unknown struct '{struct_name}'"))?;
                let ptr = self.alloc_shadow_stack((tbl.columns.len() as i32 * 8).max(16));
                for (ci, col) in tbl.columns.iter().enumerate() {
                    if let Some((_, fe)) = fields.iter().find(|(n, _)| n == &col.field_name) {
                        self.c.local_get(ptr); self.emit_expr(fe, Some(&col.ty))?; emit_typed_store(&mut self.c, &col.ty, (ci * 8) as u32);
                    }
                }
                self.c.local_get(ptr);
            }
            HirV12Expr::Call { callee, args, .. } => self.emit_call(callee, args, expected)?,
            HirV12Expr::MethodCall { receiver, method, args } => self.emit_method_call(receiver, method, args)?,
            HirV12Expr::AtomicOp { .. } => self.c.i32_const(0),
            HirV12Expr::FusedPipeline(fl) => self.emit_fused_loop(fl, expected)?,
        }
        Ok(())
    }

    fn emit_field_get(&mut self, base: &HirV12Expr, field: &str) -> Result<(), String> {
        if let (Some(rc), HirV12Expr::Var(bn)) = (&self.row_ctx, base) {
            if bn == &rc.row_var {
                let col = rc.table.columns.iter().find(|c| &c.field_name == field).ok_or_else(|| format!("unknown SoA field '{field}'"))?;
                self.c.local_get(rc.col_ptr_locals[col.col_idx as usize]); self.c.local_get(rc.idx_local);
                if col.shift_bits > 0 { self.c.i32_const(col.shift_bits as i32); self.c.i32_shl(); }
                self.c.i32_add(); emit_typed_load(&mut self.c, &col.ty, 0);
                return Ok(());
            }
        }
        let tbl_acc = match base {
            HirV12Expr::IndexGet { base: tb, index, .. } => Some((tb.as_ref(), index.as_ref())),
            HirV12Expr::MethodCall { receiver: tb, method, args } if method == "get" && !args.is_empty() => Some((tb.as_ref(), &args[0].1)),
            _ => None,
        };
        if let Some((tb, idx_expr)) = tbl_acc {
            if let HirV12Type::SoaTable { struct_name, soa_id } = self.infer_ty(tb, None) {
                let tbl = self.comp.soa_by_id.get(&soa_id).or_else(|| self.comp.soa_by_name.get(&struct_name)).copied().ok_or_else(|| format!("unknown SoA '{struct_name}'"))?;
                let col = tbl.columns.iter().find(|c| &c.field_name == field).ok_or_else(|| format!("unknown col '{field}'"))?;
                let (hdr_l, idx_l) = (self.alloc_local(ValType::I32), self.alloc_local(ValType::I32));
                self.emit_expr(tb, None)?; self.c.local_set(hdr_l);
                let ity = self.infer_ty(idx_expr, Some(&HirV12Type::Scalar(ScalarType::U32)));
                self.emit_expr(idx_expr, Some(&ity))?; self.emit_to_i32(&ity); self.c.local_set(idx_l);
                self.c.local_get(idx_l); self.c.local_get(hdr_l); self.c.i32_load(0); self.c.i32_ge_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
                self.c.local_get(hdr_l); self.c.i32_load(16 + 4 * col.col_idx); self.c.local_get(idx_l);
                if col.shift_bits > 0 { self.c.i32_const(col.shift_bits as i32); self.c.i32_shl(); }
                self.c.i32_add(); emit_typed_load(&mut self.c, &col.ty, 0);
                return Ok(());
            }
        }
        if let HirV12Type::Struct(sn) = self.infer_ty(base, None) {
            let tbl = self.comp.soa_by_name.get(&sn).ok_or_else(|| format!("unknown struct '{sn}'"))?;
            let (ci, col) = tbl.columns.iter().enumerate().find(|(_, c)| &c.field_name == field).ok_or_else(|| format!("unknown field '{field}'"))?;
            self.emit_expr(base, None)?; emit_typed_load(&mut self.c, &col.ty, (ci * 8) as u32);
            return Ok(());
        }
        Err(format!("unsupported field access '.{field}'"))
    }

    fn emit_index_get(&mut self, base: &HirV12Expr, index: &HirV12Expr, elem_shift: u32) -> Result<(), String> {
        let bty = self.infer_ty(base, None);
        let (hdr_l, idx_l) = (self.alloc_local(ValType::I32), self.alloc_local(ValType::I32));
        self.emit_expr(base, Some(&bty))?; self.c.local_set(hdr_l);
        let ity = self.infer_ty(index, Some(&HirV12Type::Scalar(ScalarType::U32)));
        self.emit_expr(index, Some(&ity))?; self.emit_to_i32(&ity); self.c.local_set(idx_l);
        match bty {
            HirV12Type::Slice(elem) | HirV12Type::Buffer(elem) => {
                self.c.local_get(idx_l); self.c.local_get(hdr_l); self.c.i32_load(4); self.c.i32_ge_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
                self.c.local_get(hdr_l); self.c.i32_load(0); self.c.local_get(idx_l);
                let sh = elem.shift_bits().max(elem_shift);
                if sh > 0 { self.c.i32_const(sh as i32); self.c.i32_shl(); }
                self.c.i32_add(); emit_typed_load(&mut self.c, &elem, 0); Ok(())
            }
            HirV12Type::SoaTable { struct_name, soa_id } => {
                let tbl = self.comp.soa_by_id.get(&soa_id).or_else(|| self.comp.soa_by_name.get(&struct_name)).copied().ok_or_else(|| format!("unknown SoA '{struct_name}'"))?;
                self.c.local_get(idx_l); self.c.local_get(hdr_l); self.c.i32_load(0); self.c.i32_ge_u(); self.c.if_(BlockType::Empty); self.c.unreachable(); self.c.end();
                let sp = self.alloc_shadow_stack((tbl.columns.len() as i32 * 8).max(16));
                for (ci, col) in tbl.columns.iter().enumerate() {
                    self.c.local_get(sp); self.c.local_get(hdr_l); self.c.i32_load(16 + 4 * col.col_idx); self.c.local_get(idx_l);
                    if col.shift_bits > 0 { self.c.i32_const(col.shift_bits as i32); self.c.i32_shl(); }
                    self.c.i32_add(); emit_typed_load(&mut self.c, &col.ty, 0); emit_typed_store(&mut self.c, &col.ty, (ci * 8) as u32);
                }
                self.c.local_get(sp); Ok(())
            }
            o => Err(format!("cannot index {}", o.display())),
        }
    }

    fn emit_binary(&mut self, op: BinOp, lhs: &HirV12Expr, rhs: &HirV12Expr, expected: Option<&HirV12Type>) -> Result<(), String> {
        if op == BinOp::And || op == BinOp::Or {
            self.emit_expr(lhs, Some(&HirV12Type::Bool))?; self.c.if_(BlockType::Val(ValType::I32));
            if op == BinOp::And { self.emit_expr(rhs, Some(&HirV12Type::Bool))?; self.c.else_(); self.c.i32_const(0); }
            else { self.c.i32_const(1); self.c.else_(); self.emit_expr(rhs, Some(&HirV12Type::Bool))?; }
            self.c.end(); return Ok(());
        }
        let is_cmp = matches!(op, BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge);
        let lt = self.infer_ty(lhs, if is_cmp { None } else { expected });
        let op_ty = if matches!(lhs, HirV12Expr::IntLit(_) | HirV12Expr::FloatLit(_)) { self.infer_ty(rhs, Some(&lt)) } else { lt };
        self.emit_expr(lhs, Some(&op_ty))?; self.emit_expr(rhs, Some(&op_ty))?;
        self.emit_binop_instruction(op, &op_ty)?;
        if !is_cmp { self.emit_narrow_mask(&op_ty); }
        Ok(())
    }

    fn emit_binop_instruction(&mut self, op: BinOp, ty: &HirV12Type) -> Result<(), String> {
        let sc = match ty { HirV12Type::Scalar(s) => *s, HirV12Type::Bool => ScalarType::U8, _ => ScalarType::U32 };
        let sgn = sc.is_signed();
        match scalar_val_type(sc) {
            ValType::I32 => match op {
                BinOp::Eq => self.c.i32_eq(), BinOp::Ne => self.c.i32_ne(),
                BinOp::Lt => if sgn { self.c.i32_lt_s() } else { self.c.i32_lt_u() },
                BinOp::Le => if sgn { self.c.i32_le_s() } else { self.c.i32_le_u() },
                BinOp::Gt => if sgn { self.c.i32_gt_s() } else { self.c.i32_gt_u() },
                BinOp::Ge => if sgn { self.c.i32_ge_s() } else { self.c.i32_ge_u() },
                BinOp::Add => self.c.i32_add(), BinOp::Sub => self.c.i32_sub(), BinOp::Mul => self.c.i32_mul(),
                BinOp::Div => if sgn { self.c.i32_div_s() } else { self.c.i32_div_u() },
                BinOp::Mod => if sgn { self.c.i32_rem_s() } else { self.c.i32_rem_u() },
                BinOp::BitAnd => self.c.i32_and(), BinOp::BitOr => self.c.i32_or(), BinOp::BitXor => self.c.i32_xor(),
                BinOp::Shl => self.c.i32_shl(), BinOp::Shr => if sgn { self.c.i32_shr_s() } else { self.c.i32_shr_u() },
                _ => unreachable!(),
            },
            ValType::I64 => match op {
                BinOp::Eq => self.c.i64_eq(), BinOp::Ne => self.c.i64_ne(),
                BinOp::Lt => if sgn { self.c.i64_lt_s() } else { self.c.i64_lt_u() },
                BinOp::Le => if sgn { self.c.i64_le_s() } else { self.c.i64_le_u() },
                BinOp::Gt => if sgn { self.c.i64_gt_s() } else { self.c.i64_gt_u() },
                BinOp::Ge => if sgn { self.c.i64_ge_s() } else { self.c.i64_ge_u() },
                BinOp::Add => self.c.i64_add(), BinOp::Sub => self.c.i64_sub(), BinOp::Mul => self.c.i64_mul(),
                BinOp::Div => if sgn { self.c.i64_div_s() } else { self.c.i64_div_u() },
                BinOp::Mod => if sgn { self.c.i64_rem_s() } else { self.c.i64_rem_u() },
                BinOp::BitAnd => self.c.i64_and(), BinOp::BitOr => self.c.i64_or(), BinOp::BitXor => self.c.i64_xor(),
                BinOp::Shl => self.c.i64_shl(), BinOp::Shr => if sgn { self.c.i64_shr_s() } else { self.c.i64_shr_u() },
                _ => unreachable!(),
            },
            ValType::F32 => match op {
                BinOp::Eq => self.c.f32_eq(), BinOp::Ne => self.c.f32_ne(), BinOp::Lt => self.c.f32_lt(), BinOp::Le => self.c.f32_le(),
                BinOp::Gt => self.c.f32_gt(), BinOp::Ge => self.c.f32_ge(), BinOp::Add => self.c.f32_add(), BinOp::Sub => self.c.f32_sub(),
                BinOp::Mul => self.c.f32_mul(), BinOp::Div => self.c.f32_div(), o => return Err(format!("unsupported f32 op {o:?}")),
            },
            ValType::F64 => match op {
                BinOp::Eq => self.c.f64_eq(), BinOp::Ne => self.c.f64_ne(), BinOp::Lt => self.c.f64_lt(), BinOp::Le => self.c.f64_le(),
                BinOp::Gt => self.c.f64_gt(), BinOp::Ge => self.c.f64_ge(), BinOp::Add => self.c.f64_add(), BinOp::Sub => self.c.f64_sub(),
                BinOp::Mul => self.c.f64_mul(), BinOp::Div => self.c.f64_div(), o => return Err(format!("unsupported f64 op {o:?}")),
            },
        }
        Ok(())
    }

    fn emit_assign_binop(&mut self, op: AssignOp, ty: &HirV12Type) -> Result<(), String> {
        let b = match op { AssignOp::AddAssign => BinOp::Add, AssignOp::SubAssign => BinOp::Sub, AssignOp::MulAssign => BinOp::Mul, AssignOp::DivAssign => BinOp::Div, AssignOp::Assign => return Ok(()) };
        self.emit_binop_instruction(b, ty)
    }

    fn emit_narrow_mask(&mut self, ty: &HirV12Type) {
        match ty {
            HirV12Type::Scalar(ScalarType::U8 | ScalarType::U8Clamped) => { self.c.i32_const(0xFF); self.c.i32_and(); }
            HirV12Type::Scalar(ScalarType::I8) => { self.c.i32_const(24); self.c.i32_shl(); self.c.i32_const(24); self.c.i32_shr_s(); }
            HirV12Type::Scalar(ScalarType::U16) => { self.c.i32_const(0xFFFF); self.c.i32_and(); }
            HirV12Type::Scalar(ScalarType::I16) => { self.c.i32_const(16); self.c.i32_shl(); self.c.i32_const(16); self.c.i32_shr_s(); }
            _ => {}
        }
    }

    fn emit_to_i32(&mut self, from: &HirV12Type) { if hir_ty_to_wasm(from) == Some(ValType::I64) { self.c.i32_wrap_i64(); } }
    fn emit_to_u64(&mut self, from: &HirV12Type) { if hir_ty_to_wasm(from) == Some(ValType::I32) { self.c.i64_extend_i32_u(); } }

    fn emit_cast(&mut self, callee: &str, dst: ScalarType, arg: &HirV12Expr) -> Result<(), String> {
        let src_ty = self.infer_ty(arg, None);
        self.emit_expr(arg, Some(&src_ty))?;
        let src_sc = match src_ty { HirV12Type::Scalar(s) => s, HirV12Type::Bool => ScalarType::U8, _ => ScalarType::I32 };
        if callee == "to_u8_clamp" || callee == "to_u8_clamped" {
            if src_sc == ScalarType::F32 {
                let lx = self.alloc_local(ValType::F32);
                self.c.local_tee(lx); self.c.f32_const(0.0); self.c.f32_gt(); self.c.if_(BlockType::Val(ValType::I32));
                self.c.local_get(lx); self.c.f32_const(255.0); self.c.f32_ge(); self.c.if_(BlockType::Val(ValType::I32));
                self.c.i32_const(255); self.c.else_(); self.c.local_get(lx); self.c.f32_nearest(); self.c.i32_trunc_f32_u(); self.c.end();
                self.c.else_(); self.c.i32_const(0); self.c.end();
                return Ok(());
            }
            self.emit_promote_to_f64(src_sc); self.c.call(self.comp.fn_indices["__vuro_u8_clamp_f64"]); return Ok(());
        }
        if (callee == "to_u32_wrap" || callee == "to_i32_wrap") && src_sc.is_float() {
            if src_sc == ScalarType::F32 {
                let lx = self.alloc_local(ValType::F32);
                self.c.local_tee(lx); self.c.f32_const(-2_147_483_648.0); self.c.f32_ge();
                self.c.local_get(lx); self.c.f32_const(2_147_483_648.0); self.c.f32_lt(); self.c.i32_and();
                self.c.if_(BlockType::Val(ValType::I32)); self.c.local_get(lx); self.c.i32_trunc_f32_s();
                self.c.else_(); self.c.local_get(lx); self.c.f64_promote_f32(); self.c.call(self.comp.fn_indices["__vuro_to_u32_wrap_f64"]); self.c.end();
                return Ok(());
            }
            self.emit_promote_to_f64(src_sc); self.c.call(self.comp.fn_indices["__vuro_to_u32_wrap_f64"]); return Ok(());
        }
        match (scalar_val_type(src_sc), scalar_val_type(dst)) {
            (ValType::I64, ValType::I32) => self.c.i32_wrap_i64(),
            (ValType::F32, ValType::I32) => if dst.is_signed() { self.c.i32_trunc_f32_s() } else { self.c.i32_trunc_f32_u() },
            (ValType::F64, ValType::I32) => if dst.is_signed() { self.c.i32_trunc_f64_s() } else { self.c.i32_trunc_f64_u() },
            (ValType::I32, ValType::I64) => if src_sc.is_signed() { self.c.i64_extend_i32_s() } else { self.c.i64_extend_i32_u() },
            (ValType::F32, ValType::I64) => if dst.is_signed() { self.c.i64_trunc_f32_s() } else { self.c.i64_trunc_f32_u() },
            (ValType::F64, ValType::I64) => if dst.is_signed() { self.c.i64_trunc_f64_s() } else { self.c.i64_trunc_f64_u() },
            (ValType::I32, ValType::F32) => if src_sc.is_signed() { self.c.f32_convert_i32_s() } else { self.c.f32_convert_i32_u() },
            (ValType::I64, ValType::F32) => if src_sc.is_signed() { self.c.f32_convert_i64_s() } else { self.c.f32_convert_i64_u() },
            (ValType::F64, ValType::F32) => self.c.f32_demote_f64(),
            (ValType::I32, ValType::F64) => if src_sc.is_signed() { self.c.f64_convert_i32_s() } else { self.c.f64_convert_i32_u() },
            (ValType::I64, ValType::F64) => if src_sc.is_signed() { self.c.f64_convert_i64_s() } else { self.c.f64_convert_i64_u() },
            (ValType::F32, ValType::F64) => self.c.f64_promote_f32(),
            _ => {}
        }
        self.emit_narrow_mask(&HirV12Type::Scalar(dst));
        Ok(())
    }

    fn emit_promote_to_f64(&mut self, sc: ScalarType) {
        match scalar_val_type(sc) {
            ValType::F64 => {}
            ValType::F32 => self.c.f64_promote_f32(),
            ValType::I32 => if sc.is_signed() { self.c.f64_convert_i32_s() } else { self.c.f64_convert_i32_u() },
            ValType::I64 => if sc.is_signed() { self.c.f64_convert_i64_s() } else { self.c.f64_convert_i64_u() },
        }
    }

    fn emit_call(&mut self, callee: &str, args: &[(bool, HirV12Expr)], expected: Option<&HirV12Type>) -> Result<(), String> {
        if let Some(dst) = cast_intrinsic_scalar(callee) { return self.emit_cast(callee, dst, &args[0].1); }
        match callee {
            "sqrt_pure" => {
                let at = self.infer_ty(&args[0].1, expected); self.emit_expr(&args[0].1, Some(&at))?;
                if at == HirV12Type::Scalar(ScalarType::F32) { self.c.f32_sqrt(); } else { self.c.f64_sqrt(); }
                return Ok(());
            }
            "abs_pure" => {
                let at = self.infer_ty(&args[0].1, expected); self.emit_expr(&args[0].1, Some(&at))?;
                match at {
                    HirV12Type::Scalar(ScalarType::F32) => self.c.f32_abs(),
                    HirV12Type::Scalar(ScalarType::F64) => self.c.f64_abs(),
                    HirV12Type::Scalar(s) if !s.is_signed() => {}
                    HirV12Type::Scalar(ScalarType::I64) => {
                        let t = self.alloc_local(ValType::I64); self.c.local_tee(t); self.c.i64_const(0); self.c.i64_lt_s();
                        self.c.if_(BlockType::Val(ValType::I64)); self.c.i64_const(0); self.c.local_get(t); self.c.i64_sub();
                        self.c.else_(); self.c.local_get(t); self.c.end();
                    }
                    _ => {
                        let t = self.alloc_local(ValType::I32); self.c.local_tee(t); self.c.i32_const(0); self.c.i32_lt_s();
                        self.c.if_(BlockType::Val(ValType::I32)); self.c.i32_const(0); self.c.local_get(t); self.c.i32_sub();
                        self.c.else_(); self.c.local_get(t); self.c.end();
                    }
                }
                return Ok(());
            }
            "min_pure" | "max_pure" => {
                let at = self.infer_ty(&args[0].1, expected);
                let vt = hir_ty_to_wasm(&at).unwrap_or(ValType::F32);
                let (l0, l1) = (self.alloc_local(vt), self.alloc_local(vt));
                self.emit_expr(&args[0].1, Some(&at))?; self.c.local_set(l0);
                self.emit_expr(&args[1].1, Some(&at))?; self.c.local_set(l1);
                self.c.local_get(l0); self.c.local_get(l1); self.c.local_get(l0); self.c.local_get(l1);
                self.emit_binop_instruction(if callee == "min_pure" { BinOp::Lt } else { BinOp::Gt }, &at)?;
                self.c.select(); return Ok(());
            }
            "shl_masked" | "shr_masked" => {
                let at = self.infer_ty(&args[0].1, expected);
                self.emit_expr(&args[0].1, Some(&at))?; self.emit_expr(&args[1].1, Some(&at))?;
                self.emit_binop_instruction(if callee == "shl_masked" { BinOp::Shl } else { BinOp::Shr }, &at)?;
                self.emit_narrow_mask(&at); return Ok(());
            }
            "div_checked" | "rem_checked" => {
                let oh = match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
                let at = self.infer_ty(&args[0].1, oh);
                let vt = hir_ty_to_wasm(&at).unwrap_or(ValType::I64);
                let (la, lb) = (self.alloc_local(vt), self.alloc_local(vt));
                self.emit_expr(&args[0].1, Some(&at))?; self.c.local_set(la);
                self.emit_expr(&args[1].1, Some(&at))?; self.c.local_set(lb);
                let rp = self.alloc_shadow_stack(16);
                self.c.local_get(lb); match vt { ValType::I32 => self.c.i32_eqz(), _ => self.c.i64_eqz() }
                self.c.if_(BlockType::Empty); self.c.local_get(rp); self.c.i32_const(1); self.c.i32_store(0);
                self.c.local_get(rp); self.c.i32_const(-33); self.c.i32_store(8);
                self.c.else_(); self.c.local_get(rp); self.c.i32_const(0); self.c.i32_store(0);
                self.c.local_get(rp); self.c.local_get(la); self.c.local_get(lb);
                self.emit_binop_instruction(if callee == "div_checked" { BinOp::Div } else { BinOp::Mod }, &at)?;
                emit_typed_store(&mut self.c, &at, 8); self.c.end(); self.c.local_get(rp); return Ok(());
            }
            _ => {}
        }
        let &fidx = self.comp.fn_indices.get(callee).ok_or_else(|| format!("unknown callee '{callee}'"))?;
        let pspecs = self.comp.fn_map.get(callee).map(|f| f.params.clone()).or_else(|| self.comp.extern_fns.get(callee).map(|(p, _)| p.clone()));
        let mut wb = Vec::new();
        for (i, (io, ae)) in args.iter().enumerate() {
            let ps = pspecs.as_ref().and_then(|v| v.get(i));
            if *io && ps.map_or(false, is_scalar_inout) {
                if let HirV12Expr::Var(vn) = ae {
                    if let Some(v) = self.lookup_var(vn) {
                        if v.is_scalar_ptr { self.c.local_get(v.slot); }
                        else {
                            let sp = self.alloc_shadow_stack(8);
                            self.c.local_get(sp); self.c.local_get(v.slot); emit_typed_store(&mut self.c, &v.ty, 0); self.c.local_get(sp);
                            wb.push((v.slot, sp, v.ty));
                        }
                        continue;
                    }
                }
            }
            let exp_arg = if callee.starts_with("vuro_table_new_") || callee.starts_with("vuro_buf_new_") { Some(HirV12Type::Scalar(ScalarType::U64)) } else { ps.map(|p| p.ty.clone()) };
            self.emit_expr(ae, exp_arg.as_ref())?;
        }
        self.c.call(fidx);
        if !wb.is_empty() {
            let rt = self.infer_ty(&HirV12Expr::Call { callee: callee.into(), args: vec![], zero_errno_math: false }, expected);
            let tmp = hir_ty_to_wasm(&rt).map(|vt| { let l = self.alloc_local(vt); self.c.local_set(l); l });
            for (vs, sp, vt) in wb { self.c.local_get(sp); emit_typed_load(&mut self.c, &vt, 0); self.c.local_set(vs); }
            if let Some(l) = tmp { self.c.local_get(l); }
        }
        Ok(())
    }

    fn emit_method_call(&mut self, receiver: &HirV12Expr, method: &str, args: &[(bool, HirV12Expr)]) -> Result<(), String> {
        if let HirV12Expr::Var(rn) = receiver {
            if let Some(&node) = self.comp.reactives_by_name.get(rn) {
                if node.is_signal && method == "set" && !args.is_empty() {
                    self.emit_expr(&args[0].1, Some(&node.ty))?; self.c.global_set(self.comp.g_rx_vals[&node.name]);
                    self.c.i32_const(node.id as i32); self.c.call(self.comp.fn_indices["vuro_reactive_propagate"]); self.c.call(self.comp.fn_indices["vuro_reactive_eval"]);
                    return Ok(());
                }
            }
            if self.comp.extern_namespaces.contains(rn) {
                if let Some(&fidx) = self.comp.fn_indices.get(&format!("__ext::{rn}::{method}")) {
                    for (_, a) in args { let t = self.infer_ty(a, None); self.emit_expr(a, Some(&t))?; }
                    self.c.call(fidx);
                }
                return Ok(());
            }
        }
        match (self.infer_ty(receiver, None), method) {
            (HirV12Type::SoaTable { .. }, "len") => { self.emit_expr(receiver, None)?; self.c.i32_load(0); self.c.i64_extend_i32_u(); }
            (HirV12Type::Buffer(_) | HirV12Type::Slice(_), "len") => { self.emit_expr(receiver, None)?; self.c.i32_load(4); self.c.i64_extend_i32_u(); }
            (HirV12Type::SoaTable { struct_name, soa_id }, "push") => {
                let tbl = self.comp.soa_by_id.get(&soa_id).or_else(|| self.comp.soa_by_name.get(&struct_name)).copied().ok_or_else(|| format!("unknown SoA '{struct_name}'"))?;
                let push_idx = self.comp.fn_indices[&format!("__vuro_soa_{struct_name}_push")];
                self.emit_expr(receiver, None)?;
                if let HirV12Expr::StructInit { fields, .. } = &args[0].1 {
                    for col in &tbl.columns {
                        if let Some((_, fe)) = fields.iter().find(|(n, _)| n == &col.field_name) { self.emit_expr(fe, Some(&col.ty))?; }
                        else { emit_zero_const(&mut self.c, hir_ty_to_wasm(&col.ty).unwrap_or(ValType::I32)); }
                    }
                } else {
                    let sp = self.alloc_local(ValType::I32); self.emit_expr(&args[0].1, Some(&HirV12Type::Struct(struct_name)))?; self.c.local_set(sp);
                    for (ci, col) in tbl.columns.iter().enumerate() { self.c.local_get(sp); emit_typed_load(&mut self.c, &col.ty, (ci * 8) as u32); }
                }
                self.c.call(push_idx);
            }
            (HirV12Type::SoaTable { .. }, "get") => self.emit_index_get(receiver, &args[0].1, 0)?,
            (HirV12Type::Buffer(elem) | HirV12Type::Slice(elem), "subslice") => {
                let sh = elem.shift_bits();
                let (hl, ol, cl, bl) = (self.alloc_local(ValType::I32), self.alloc_local(ValType::I64), self.alloc_local(ValType::I64), self.alloc_local(ValType::I64));
                self.emit_expr(receiver, None)?; self.c.local_set(hl);
                let ot = self.infer_ty(&args[0].1, Some(&HirV12Type::Scalar(ScalarType::U64))); self.emit_expr(&args[0].1, Some(&ot))?; self.emit_to_u64(&ot); self.c.local_set(ol);
                let ct = self.infer_ty(&args[1].1, Some(&HirV12Type::Scalar(ScalarType::U64))); self.emit_expr(&args[1].1, Some(&ct))?; self.emit_to_u64(&ct); self.c.local_set(cl);
                self.c.local_get(hl); self.c.i32_load(4); self.c.i64_extend_i32_u(); if sh > 0 { self.c.i64_const(sh as i64); self.c.i64_shl(); } self.c.local_set(bl);
                let (rp, sp) = (self.alloc_shadow_stack(16), self.alloc_shadow_stack(16));
                self.c.local_get(ol); self.c.local_get(bl); self.c.i64_le_u(); self.c.if_(BlockType::Val(ValType::I32));
                self.c.local_get(cl); self.c.local_get(bl); self.c.local_get(ol); self.c.i64_sub(); if sh > 0 { self.c.i64_const(sh as i64); self.c.i64_shr_u(); } self.c.i64_le_u();
                self.c.else_(); self.c.i32_const(0); self.c.end();
                self.c.if_(BlockType::Empty);
                self.c.local_get(sp); self.c.local_get(hl); self.c.i32_load(0); self.c.local_get(ol); self.c.i32_wrap_i64(); self.c.i32_add(); self.c.i32_store(0);
                self.c.local_get(sp); self.c.local_get(cl); self.c.i32_wrap_i64(); self.c.i32_store(4);
                self.c.local_get(rp); self.c.i32_const(0); self.c.i32_store(0); self.c.local_get(rp); self.c.local_get(sp); self.c.i32_store(8);
                self.c.else_(); self.c.local_get(rp); self.c.i32_const(1); self.c.i32_store(0); self.c.local_get(rp); self.c.i32_const(-34); self.c.i32_store(8); self.c.end();
                self.c.local_get(rp);
            }
            (HirV12Type::Buffer(_), "detach") => {
                let hl = self.alloc_local(ValType::I32); self.emit_expr(receiver, None)?; self.c.local_set(hl);
                self.c.local_get(hl); self.c.i32_const(0); self.c.i32_store(0);
                self.c.local_get(hl); self.c.i32_const(0); self.c.i32_store(4);
                self.c.local_get(hl); self.c.i32_const(1); self.c.i32_store(16);
            }
            _ => {}
        }
        Ok(())
    }
}

fn emit_zero_const(c: &mut CodeBuf, vt: ValType) {
    match vt { ValType::I32 => c.i32_const(0), ValType::I64 => c.i64_const(0), ValType::F32 => c.f32_const(0.0), ValType::F64 => c.f64_const(0.0) }
}

fn emit_typed_load(c: &mut CodeBuf, ty: &HirV12Type, off: u32) {
    match ty {
        HirV12Type::Scalar(ScalarType::U8 | ScalarType::U8Clamped) | HirV12Type::Bool => c.i32_load8_u(off),
        HirV12Type::Scalar(ScalarType::I8) => c.i32_load8_s(off),
        HirV12Type::Scalar(ScalarType::U16 | ScalarType::F16) => c.i32_load16_u(off),
        HirV12Type::Scalar(ScalarType::I16) => c.i32_load16_s(off),
        HirV12Type::Scalar(ScalarType::U64 | ScalarType::I64) => c.i64_load(off),
        HirV12Type::Scalar(ScalarType::F32) => c.f32_load(off),
        HirV12Type::Scalar(ScalarType::F64) => c.f64_load(off),
        _ => c.i32_load(off),
    }
}

fn emit_typed_store(c: &mut CodeBuf, ty: &HirV12Type, off: u32) {
    match ty {
        HirV12Type::Scalar(ScalarType::U8 | ScalarType::I8 | ScalarType::U8Clamped) | HirV12Type::Bool => c.i32_store8(off),
        HirV12Type::Scalar(ScalarType::U16 | ScalarType::I16 | ScalarType::F16) => c.i32_store16(off),
        HirV12Type::Scalar(ScalarType::U64 | ScalarType::I64) => c.i64_store(off),
        HirV12Type::Scalar(ScalarType::F32) => c.f32_store(off),
        HirV12Type::Scalar(ScalarType::F64) => c.f64_store(off),
        _ => c.i32_store(off),
    }
}

fn collect_stmts_calls(stmts: &[HirV12Stmt], out: &mut BTreeSet<String>) {
    for s in stmts {
        match s {
            HirV12Stmt::Let { init, .. } | HirV12Stmt::Expr(init) | HirV12Stmt::Return(Some(init)) => collect_expr_calls(init, out),
            HirV12Stmt::Assign { lhs, rhs, .. } => { collect_expr_calls(lhs, out); collect_expr_calls(rhs, out); }
            HirV12Stmt::BoundsCheckShift { off, count, .. } => { collect_expr_calls(off, out); collect_expr_calls(count, out); }
            HirV12Stmt::LeaseScope { body, .. } | HirV12Stmt::While { body, .. } => collect_stmts_calls(body, out),
            HirV12Stmt::If { cond, then_body, else_body } => { collect_expr_calls(cond, out); collect_stmts_calls(then_body, out); collect_stmts_calls(else_body, out); }
            HirV12Stmt::ForRange { start, end, body, .. } => { collect_expr_calls(start, out); collect_expr_calls(end, out); collect_stmts_calls(body, out); }
            HirV12Stmt::MatchOption { scrutinee, some_body, none_body, .. } => { collect_expr_calls(scrutinee, out); collect_stmts_calls(some_body, out); collect_stmts_calls(none_body, out); }
            HirV12Stmt::MatchResult { scrutinee, ok_body, err_body, .. } => { collect_expr_calls(scrutinee, out); collect_stmts_calls(ok_body, out); collect_stmts_calls(err_body, out); }
            HirV12Stmt::FusedLoopStmt(fl) => { if let Some(p) = &fl.predicate { collect_expr_calls(p, out); } collect_stmts_calls(&fl.update_stmts, out); if let Some(m) = &fl.map_expr { collect_expr_calls(m, out); } }
            HirV12Stmt::Return(None) | HirV12Stmt::Perceus(_) => {}
        }
    }
}

fn collect_expr_calls(expr: &HirV12Expr, out: &mut BTreeSet<String>) {
    match expr {
        HirV12Expr::SomeVal(e) | HirV12Expr::OkVal(e) | HirV12Expr::ErrVal(e)
        | HirV12Expr::TryPropagate { inner: e, .. } | HirV12Expr::Unary { operand: e, .. }
        | HirV12Expr::FieldGet { base: e, .. } => collect_expr_calls(e, out),
        HirV12Expr::Binary { lhs, rhs, .. } => { collect_expr_calls(lhs, out); collect_expr_calls(rhs, out); }
        HirV12Expr::IndexGet { base, index, .. } => { collect_expr_calls(base, out); collect_expr_calls(index, out); }
        HirV12Expr::StructInit { fields, .. } => { for (_, fe) in fields { collect_expr_calls(fe, out); } }
        HirV12Expr::Call { callee, args, .. } => { out.insert(callee.clone()); for (_, a) in args { collect_expr_calls(a, out); } }
        HirV12Expr::MethodCall { receiver, args, .. } => { collect_expr_calls(receiver, out); for (_, a) in args { collect_expr_calls(a, out); } }
        HirV12Expr::AtomicOp { args, .. } => { for a in args { collect_expr_calls(a, out); } }
        HirV12Expr::FusedPipeline(fl) => { if let Some(p) = &fl.predicate { collect_expr_calls(p, out); } collect_stmts_calls(&fl.update_stmts, out); if let Some(m) = &fl.map_expr { collect_expr_calls(m, out); } }
        _ => {}
    }
}

fn infer_simple_ty(expr: &HirV12Expr, vars: &HashMap<String, HirV12Type>, rx: &HashMap<String, &ReactiveCsrNode>, soa: &HashMap<String, &SoaTableV12>) -> HirV12Type {
    match expr {
        HirV12Expr::IntLit(_) => HirV12Type::Scalar(ScalarType::U32),
        HirV12Expr::FloatLit(_) => HirV12Type::Scalar(ScalarType::F32),
        HirV12Expr::BoolLit(_) => HirV12Type::Bool,
        HirV12Expr::Var(n) => vars.get(n).cloned().or_else(|| rx.get(n).map(|r| r.ty.clone())).unwrap_or(HirV12Type::Scalar(ScalarType::U32)),
        HirV12Expr::FieldGet { base, field } => {
            if let HirV12Type::Struct(sn) = infer_simple_ty(base, vars, rx, soa) {
                if let Some(c) = soa.get(&sn).and_then(|t| t.columns.iter().find(|c| &c.field_name == field)) { return c.ty.clone(); }
            }
            HirV12Type::Scalar(ScalarType::U32)
        }
        HirV12Expr::Call { callee, .. } => cast_intrinsic_scalar(callee).map(HirV12Type::Scalar).unwrap_or(HirV12Type::Scalar(ScalarType::U32)),
        _ => HirV12Type::Scalar(ScalarType::U32),
    }
}
