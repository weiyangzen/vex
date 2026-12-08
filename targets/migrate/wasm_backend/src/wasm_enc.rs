//! Pure-Rust Zero-LLVM WebAssembly 1.0 (Wasm32) Binary Encoder.
//!
//! Encodes LEB128 unsigned/signed integers, IEEE-754 `f32`/`f64`, Type/Import/Function/
//! Memory/Global/Export/Code/Data sections, and custom `name` section (`0x00 "name"`).

pub const WASM_MAGIC_HEADER: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
pub const WASM_PAGE_BYTES: u32 = 65_536;
pub const WASM_MAX_PAGES: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValType { I32 = 0x7F, I64 = 0x7E, F32 = 0x7D, F64 = 0x7C }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType { Empty, Val(ValType) }
impl BlockType {
    pub const fn encode(self) -> u8 { match self { Self::Empty => 0x40, Self::Val(v) => v as u8 } }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FuncType { pub params: Vec<ValType>, pub results: Vec<ValType> }

#[derive(Debug, Clone)]
pub struct ImportFunc { pub module: String, pub field: String, pub local_name: String, pub ty: FuncType }

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GlobalInit { I32(i32), I64(i64), F32(f32), F64(f64) }

#[derive(Debug, Clone)]
pub struct GlobalDef { pub name: String, pub val_type: ValType, pub mutable: bool, pub init: GlobalInit, pub export_name: Option<String> }

#[derive(Debug, Clone)]
pub struct DataSegment { pub offset: u32, pub bytes: Vec<u8> }

#[derive(Debug, Clone)]
pub struct FuncDef {
    pub name: String, pub ty: FuncType, pub param_names: Vec<String>,
    pub locals: Vec<ValType>, pub body: Vec<u8>, pub export_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WasmModuleSpec {
    pub module_name: String, pub initial_pages: u32, pub max_pages: u32,
    pub imports: Vec<ImportFunc>, pub globals: Vec<GlobalDef>, pub funcs: Vec<FuncDef>, pub data_segments: Vec<DataSegment>,
}

#[derive(Debug, Clone)]
pub struct EncodedWasm {
    pub bytes: Vec<u8>, pub exported_funcs: Vec<String>, pub imported_funcs: Vec<String>,
    pub name_section_bytes: usize, pub data_bytes: usize, pub initial_pages: u32, pub max_pages: u32,
}

pub fn encode_uleb_u32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8; v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

pub fn encode_sleb_i32(mut v: i32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8; v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

pub fn encode_sleb_i64(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8; v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

pub fn encode_str(s: &str, out: &mut Vec<u8>) { encode_uleb_u32(s.len() as u32, out); out.extend_from_slice(s.as_bytes()); }
fn emit_section(id: u8, payload: &[u8], out: &mut Vec<u8>) { out.push(id); encode_uleb_u32(payload.len() as u32, out); out.extend_from_slice(payload); }

fn intern_type(types: &mut Vec<FuncType>, ty: &FuncType) -> u32 {
    types.iter().position(|t| t == ty).map(|p| p as u32).unwrap_or_else(|| { types.push(ty.clone()); (types.len() - 1) as u32 })
}

fn run_length_locals(locals: &[ValType]) -> Vec<(u32, ValType)> {
    let mut runs: Vec<(u32, ValType)> = Vec::new();
    for &vt in locals {
        if let Some(last) = runs.last_mut().filter(|r| r.1 == vt) { last.0 += 1; } else { runs.push((1, vt)); }
    }
    runs
}

pub fn encode_module(spec: &WasmModuleSpec) -> EncodedWasm {
    let clamped_max = spec.max_pages.clamp(spec.initial_pages.max(1), WASM_MAX_PAGES);
    let init_pages = spec.initial_pages.clamp(1, clamped_max);
    let mut types = Vec::new();
    let imp_tidxs: Vec<u32> = spec.imports.iter().map(|i| intern_type(&mut types, &i.ty)).collect();
    let fn_tidxs: Vec<u32> = spec.funcs.iter().map(|f| intern_type(&mut types, &f.ty)).collect();
    let (mut out, mut sec) = (WASM_MAGIC_HEADER.to_vec(), Vec::new());

    if !types.is_empty() {
        encode_uleb_u32(types.len() as u32, &mut sec);
        for t in &types {
            sec.push(0x60);
            encode_uleb_u32(t.params.len() as u32, &mut sec);
            for &p in &t.params { sec.push(p as u8); }
            encode_uleb_u32(t.results.len() as u32, &mut sec);
            for &r in &t.results { sec.push(r as u8); }
        }
        emit_section(1, &sec, &mut out);
    }

    let mut imported_funcs = Vec::new();
    if !spec.imports.is_empty() {
        sec.clear(); encode_uleb_u32(spec.imports.len() as u32, &mut sec);
        for (imp, &tidx) in spec.imports.iter().zip(&imp_tidxs) {
            encode_str(&imp.module, &mut sec); encode_str(&imp.field, &mut sec);
            sec.push(0x00); encode_uleb_u32(tidx, &mut sec);
            imported_funcs.push(format!("{}.{}", imp.module, imp.field));
        }
        emit_section(2, &sec, &mut out);
    }

    if !spec.funcs.is_empty() {
        sec.clear(); encode_uleb_u32(fn_tidxs.len() as u32, &mut sec);
        for &tidx in &fn_tidxs { encode_uleb_u32(tidx, &mut sec); }
        emit_section(3, &sec, &mut out);
    }

    sec.clear(); encode_uleb_u32(1, &mut sec); sec.push(0x01);
    encode_uleb_u32(init_pages, &mut sec); encode_uleb_u32(clamped_max, &mut sec);
    emit_section(5, &sec, &mut out);

    if !spec.globals.is_empty() {
        sec.clear(); encode_uleb_u32(spec.globals.len() as u32, &mut sec);
        for g in &spec.globals {
            sec.push(g.val_type as u8); sec.push(u8::from(g.mutable));
            match g.init {
                GlobalInit::I32(v) => { sec.push(0x41); encode_sleb_i32(v, &mut sec); }
                GlobalInit::I64(v) => { sec.push(0x42); encode_sleb_i64(v, &mut sec); }
                GlobalInit::F32(v) => { sec.push(0x43); sec.extend_from_slice(&v.to_le_bytes()); }
                GlobalInit::F64(v) => { sec.push(0x44); sec.extend_from_slice(&v.to_le_bytes()); }
            }
            sec.push(0x0B);
        }
        emit_section(6, &sec, &mut out);
    }

    let mut exported_funcs = Vec::new();
    let num_imports = spec.imports.len() as u32;
    let exp_cnt = 1 + spec.funcs.iter().filter(|f| f.export_name.is_some()).count()
        + spec.globals.iter().filter(|g| g.export_name.is_some()).count();
    sec.clear(); encode_uleb_u32(exp_cnt as u32, &mut sec);
    encode_str("memory", &mut sec); sec.push(0x02); encode_uleb_u32(0, &mut sec);
    for (i, f) in spec.funcs.iter().enumerate() {
        if let Some(ref e) = f.export_name {
            encode_str(e, &mut sec); sec.push(0x00); encode_uleb_u32(num_imports + i as u32, &mut sec);
            exported_funcs.push(e.clone());
        }
    }
    for (i, g) in spec.globals.iter().enumerate() {
        if let Some(ref e) = g.export_name { encode_str(e, &mut sec); sec.push(0x03); encode_uleb_u32(i as u32, &mut sec); }
    }
    emit_section(7, &sec, &mut out);

    if !spec.funcs.is_empty() {
        sec.clear(); encode_uleb_u32(spec.funcs.len() as u32, &mut sec);
        for f in &spec.funcs {
            let mut fb = Vec::with_capacity(f.body.len() + 16);
            let runs = run_length_locals(&f.locals);
            encode_uleb_u32(runs.len() as u32, &mut fb);
            for (cnt, vt) in runs { encode_uleb_u32(cnt, &mut fb); fb.push(vt as u8); }
            fb.extend_from_slice(&f.body);
            encode_uleb_u32(fb.len() as u32, &mut sec); sec.extend_from_slice(&fb);
        }
        emit_section(10, &sec, &mut out);
    }

    let mut data_bytes = 0usize;
    if !spec.data_segments.is_empty() {
        sec.clear(); encode_uleb_u32(spec.data_segments.len() as u32, &mut sec);
        for seg in &spec.data_segments {
            sec.push(0x00); sec.push(0x41); encode_sleb_i32(seg.offset as i32, &mut sec); sec.push(0x0B);
            encode_uleb_u32(seg.bytes.len() as u32, &mut sec); sec.extend_from_slice(&seg.bytes);
            data_bytes += seg.bytes.len();
        }
        emit_section(11, &sec, &mut out);
    }

    let (mut name_sec, mut sub) = (Vec::new(), Vec::new());
    encode_str("name", &mut name_sec);
    encode_str(&spec.module_name, &mut sub);
    name_sec.push(0); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);

    sub.clear(); encode_uleb_u32((spec.imports.len() + spec.funcs.len()) as u32, &mut sub);
    for (i, imp) in spec.imports.iter().enumerate() { encode_uleb_u32(i as u32, &mut sub); encode_str(&imp.local_name, &mut sub); }
    for (i, f) in spec.funcs.iter().enumerate() { encode_uleb_u32(num_imports + i as u32, &mut sub); encode_str(&f.name, &mut sub); }
    name_sec.push(1); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);

    sub.clear();
    let wp: Vec<(u32, &FuncDef)> = spec.funcs.iter().enumerate().filter(|(_, f)| !f.param_names.is_empty()).map(|(i, f)| (num_imports + i as u32, f)).collect();
    encode_uleb_u32(wp.len() as u32, &mut sub);
    for (fi, f) in wp {
        encode_uleb_u32(fi, &mut sub); encode_uleb_u32(f.param_names.len() as u32, &mut sub);
        for (pi, pn) in f.param_names.iter().enumerate() { encode_uleb_u32(pi as u32, &mut sub); encode_str(pn, &mut sub); }
    }
    name_sec.push(2); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);
    let name_section_bytes = name_sec.len();
    emit_section(0, &name_sec, &mut out);

    EncodedWasm { bytes: out, exported_funcs, imported_funcs, name_section_bytes, data_bytes, initial_pages: init_pages, max_pages: clamped_max }
}

#[derive(Debug, Default, Clone)]
pub struct CodeBuf { pub bytes: Vec<u8> }

macro_rules! simple_ops {
    ($($name:ident => $code:expr),* $(,)?) => {
        $(#[inline] pub fn $name(&mut self) { self.bytes.push($code); })*
    };
}

impl CodeBuf {
    pub fn new() -> Self { Self { bytes: Vec::with_capacity(128) } }
    #[inline] pub fn op(&mut self, o: u8) { self.bytes.push(o); }
    #[inline] pub fn block(&mut self, bt: BlockType) { self.op(0x02); self.op(bt.encode()); }
    #[inline] pub fn loop_(&mut self, bt: BlockType) { self.op(0x03); self.op(bt.encode()); }
    #[inline] pub fn if_(&mut self, bt: BlockType) { self.op(0x04); self.op(bt.encode()); }
    #[inline] pub fn br(&mut self, d: u32) { self.op(0x0C); encode_uleb_u32(d, &mut self.bytes); }
    #[inline] pub fn br_if(&mut self, d: u32) { self.op(0x0D); encode_uleb_u32(d, &mut self.bytes); }
    #[inline] pub fn call(&mut self, i: u32) { self.op(0x10); encode_uleb_u32(i, &mut self.bytes); }
    #[inline] pub fn local_get(&mut self, i: u32) { self.op(0x20); encode_uleb_u32(i, &mut self.bytes); }
    #[inline] pub fn local_set(&mut self, i: u32) { self.op(0x21); encode_uleb_u32(i, &mut self.bytes); }
    #[inline] pub fn local_tee(&mut self, i: u32) { self.op(0x22); encode_uleb_u32(i, &mut self.bytes); }
    #[inline] pub fn global_get(&mut self, i: u32) { self.op(0x23); encode_uleb_u32(i, &mut self.bytes); }
    #[inline] pub fn global_set(&mut self, i: u32) { self.op(0x24); encode_uleb_u32(i, &mut self.bytes); }
    fn mem(&mut self, o: u8, a: u32, off: u32) { self.op(o); encode_uleb_u32(a, &mut self.bytes); encode_uleb_u32(off, &mut self.bytes); }
    #[inline] pub fn i32_load(&mut self, o: u32) { self.mem(0x28, 2, o); }
    #[inline] pub fn i64_load(&mut self, o: u32) { self.mem(0x29, 3, o); }
    #[inline] pub fn f32_load(&mut self, o: u32) { self.mem(0x2A, 2, o); }
    #[inline] pub fn f64_load(&mut self, o: u32) { self.mem(0x2B, 3, o); }
    #[inline] pub fn i32_load8_s(&mut self, o: u32) { self.mem(0x2C, 0, o); }
    #[inline] pub fn i32_load8_u(&mut self, o: u32) { self.mem(0x2D, 0, o); }
    #[inline] pub fn i32_load16_s(&mut self, o: u32) { self.mem(0x2E, 1, o); }
    #[inline] pub fn i32_load16_u(&mut self, o: u32) { self.mem(0x2F, 1, o); }
    #[inline] pub fn i32_store(&mut self, o: u32) { self.mem(0x36, 2, o); }
    #[inline] pub fn i64_store(&mut self, o: u32) { self.mem(0x37, 3, o); }
    #[inline] pub fn f32_store(&mut self, o: u32) { self.mem(0x38, 2, o); }
    #[inline] pub fn f64_store(&mut self, o: u32) { self.mem(0x39, 3, o); }
    #[inline] pub fn i32_store8(&mut self, o: u32) { self.mem(0x3A, 0, o); }
    #[inline] pub fn i32_store16(&mut self, o: u32) { self.mem(0x3B, 1, o); }
    #[inline] pub fn memory_size(&mut self) { self.op(0x3F); self.op(0x00); }
    #[inline] pub fn memory_grow(&mut self) { self.op(0x40); self.op(0x00); }
    #[inline] pub fn i32_const(&mut self, v: i32) { self.op(0x41); encode_sleb_i32(v, &mut self.bytes); }
    #[inline] pub fn i64_const(&mut self, v: i64) { self.op(0x42); encode_sleb_i64(v, &mut self.bytes); }
    #[inline] pub fn f32_const(&mut self, v: f32) { self.op(0x43); self.bytes.extend_from_slice(&v.to_le_bytes()); }
    #[inline] pub fn f64_const(&mut self, v: f64) { self.op(0x44); self.bytes.extend_from_slice(&v.to_le_bytes()); }

    simple_ops!(
        unreachable => 0x00, else_ => 0x05, end => 0x0B, ret => 0x0F, drop => 0x1A, select => 0x1B,
        i32_eqz => 0x45, i32_eq => 0x46, i32_ne => 0x47, i32_lt_s => 0x48, i32_lt_u => 0x49,
        i32_gt_s => 0x4A, i32_gt_u => 0x4B, i32_le_s => 0x4C, i32_le_u => 0x4D, i32_ge_s => 0x4E, i32_ge_u => 0x4F,
        i64_eqz => 0x50, i64_eq => 0x51, i64_ne => 0x52, i64_lt_s => 0x53, i64_lt_u => 0x54,
        i64_gt_s => 0x55, i64_gt_u => 0x56, i64_le_s => 0x57, i64_le_u => 0x58, i64_ge_s => 0x59, i64_ge_u => 0x5A,
        f32_eq => 0x5B, f32_ne => 0x5C, f32_lt => 0x5D, f32_gt => 0x5E, f32_le => 0x5F, f32_ge => 0x60,
        f64_eq => 0x61, f64_ne => 0x62, f64_lt => 0x63, f64_gt => 0x64, f64_le => 0x65, f64_ge => 0x66,
        i32_add => 0x6A, i32_sub => 0x6B, i32_mul => 0x6C, i32_div_s => 0x6D, i32_div_u => 0x6E,
        i32_rem_s => 0x6F, i32_rem_u => 0x70, i32_and => 0x71, i32_or => 0x72, i32_xor => 0x73,
        i32_shl => 0x74, i32_shr_s => 0x75, i32_shr_u => 0x76,
        i64_add => 0x7C, i64_sub => 0x7D, i64_mul => 0x7E, i64_div_s => 0x7F, i64_div_u => 0x80,
        i64_rem_s => 0x81, i64_rem_u => 0x82, i64_and => 0x83, i64_or => 0x84, i64_xor => 0x85,
        i64_shl => 0x86, i64_shr_s => 0x87, i64_shr_u => 0x88,
        f32_abs => 0x8B, f32_neg => 0x8C, f32_nearest => 0x90, f32_sqrt => 0x91,
        f32_add => 0x92, f32_sub => 0x93, f32_mul => 0x94, f32_div => 0x95,
        f64_abs => 0x99, f64_neg => 0x9A, f64_trunc => 0x9D, f64_nearest => 0x9E, f64_sqrt => 0x9F,
        f64_add => 0xA0, f64_sub => 0xA1, f64_mul => 0xA2, f64_div => 0xA3,
        i32_wrap_i64 => 0xA7, i32_trunc_f32_s => 0xA8, i32_trunc_f32_u => 0xA9,
        i32_trunc_f64_s => 0xAA, i32_trunc_f64_u => 0xAB, i64_extend_i32_s => 0xAC, i64_extend_i32_u => 0xAD,
        i64_trunc_f32_s => 0xAE, i64_trunc_f32_u => 0xAF, i64_trunc_f64_s => 0xB0, i64_trunc_f64_u => 0xB1,
        f32_convert_i32_s => 0xB2, f32_convert_i32_u => 0xB3, f32_convert_i64_s => 0xB4, f32_convert_i64_u => 0xB5,
        f32_demote_f64 => 0xB6, f64_convert_i32_s => 0xB7, f64_convert_i32_u => 0xB8,
        f64_convert_i64_s => 0xB9, f64_convert_i64_u => 0xBA, f64_promote_f32 => 0xBB,
    );
}

pub fn parse_wasm_sections(bytes: &[u8]) -> Result<Vec<(u8, usize, Option<String>)>, String> {
    if bytes.len() < 8 || bytes[0..8] != WASM_MAGIC_HEADER { return Err("invalid wasm magic/version header".into()); }
    let (mut pos, mut out) = (8usize, Vec::new());
    while pos < bytes.len() {
        let id = bytes[pos]; pos += 1;
        let len = read_uleb(bytes, &mut pos)? as usize;
        if pos + len > bytes.len() { return Err(format!("truncated wasm section id={id}")); }
        let cname = if id == 0 {
            let mut np = pos;
            let nl = read_uleb(bytes, &mut np)? as usize;
            (np + nl <= pos + len).then(|| String::from_utf8_lossy(&bytes[np..np + nl]).into_owned())
        } else { None };
        out.push((id, len, cname));
        pos += len;
    }
    Ok(out)
}

fn read_uleb(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let (mut res, mut shift) = (0u32, 0u32);
    while *pos < bytes.len() {
        let b = bytes[*pos]; *pos += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 { return Ok(res); }
        shift += 7;
        if shift >= 35 { return Err("LEB128 overflow".into()); }
    }
    Err("unexpected EOF in LEB128".into())
}
