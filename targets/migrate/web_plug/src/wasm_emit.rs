//! Pillar 3a: Direct Dead-Stripped Wasm32 Binary Emitter + Custom `name` Section (`G13`).
//!
//! Emits valid WebAssembly 1.0 binaries with zero external tools, export-root dead
//! stripping, 65,536-page (4 GiB) enforcement, and a spec-compliant custom `name`
//! section (module, function, and parameter names) for Chrome DevTools / V8 profilers.

use std::collections::{BTreeMap, BTreeSet};

pub const WASM_PAGE_BYTES: u32 = 65_536;
pub const WASM_MAX_PAGES: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValType { I32 = 0x7F, I64 = 0x7E, F32 = 0x7D, F64 = 0x7C }

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FuncType { pub params: Vec<ValType>, pub results: Vec<ValType> }

#[derive(Debug, Clone)]
pub struct WasmFuncDef {
    pub name: String,
    pub ty: FuncType,
    pub param_names: Vec<String>,
    pub locals: Vec<(u32, ValType)>,
    pub body: Vec<u8>,
    pub exported: bool,
    pub calls: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EmittedWasm {
    pub bytes: Vec<u8>,
    pub exported_funcs: Vec<String>,
    pub total_defined_funcs: usize,
    pub live_funcs: usize,
    pub dead_stripped_funcs: usize,
    pub name_section_bytes: usize,
    pub initial_pages: u32,
    pub max_pages: u32,
}

pub fn encode_uleb_u32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

pub fn encode_sleb_i32(mut v: i32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

fn encode_str(s: &str, out: &mut Vec<u8>) {
    encode_uleb_u32(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn emit_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    encode_uleb_u32(payload.len() as u32, out);
    out.extend_from_slice(payload);
}

#[derive(Default)]
struct CodeBuf { b: Vec<u8> }

impl CodeBuf {
    fn op(&mut self, o: u8) { self.b.push(o); }
    fn ops(&mut self, s: &[u8]) { self.b.extend_from_slice(s); }
    fn block(&mut self) { self.ops(&[0x02, 0x40]); }
    fn loop_(&mut self) { self.ops(&[0x03, 0x40]); }
    fn if_(&mut self) { self.ops(&[0x04, 0x40]); }
    fn else_(&mut self) { self.op(0x05); }
    fn end(&mut self) { self.op(0x0B); }
    fn br(&mut self, d: u32) { self.op(0x0C); encode_uleb_u32(d, &mut self.b); }
    fn br_if(&mut self, d: u32) { self.op(0x0D); encode_uleb_u32(d, &mut self.b); }
    fn ret(&mut self) { self.op(0x0F); }
    fn get(&mut self, i: u32) { self.op(0x20); encode_uleb_u32(i, &mut self.b); }
    fn set(&mut self, i: u32) { self.op(0x21); encode_uleb_u32(i, &mut self.b); }
    fn tee(&mut self, i: u32) { self.op(0x22); encode_uleb_u32(i, &mut self.b); }
    fn mem_op(&mut self, op: u8, align: u32, off: u32) {
        self.op(op); encode_uleb_u32(align, &mut self.b); encode_uleb_u32(off, &mut self.b);
    }
    fn i32_load(&mut self, off: u32) { self.mem_op(0x28, 2, off); }
    fn f32_load(&mut self, off: u32) { self.mem_op(0x2A, 2, off); }
    fn f64_load(&mut self, off: u32) { self.mem_op(0x2B, 3, off); }
    fn load8_u(&mut self, off: u32) { self.mem_op(0x2D, 0, off); }
    fn i32_store(&mut self, off: u32) { self.mem_op(0x36, 2, off); }
    fn f32_store(&mut self, off: u32) { self.mem_op(0x38, 2, off); }
    fn f64_store(&mut self, off: u32) { self.mem_op(0x39, 3, off); }
    fn i32_c(&mut self, v: i32) { self.op(0x41); encode_sleb_i32(v, &mut self.b); }
    fn f32_c(&mut self, v: f32) { self.op(0x43); self.b.extend_from_slice(&v.to_le_bytes()); }
    fn f64_c(&mut self, v: f64) { self.op(0x44); self.b.extend_from_slice(&v.to_le_bytes()); }
    fn add_ptr(&mut self, base: u32, off: u32) { self.get(base); self.get(off); self.op(0x6A); }
    fn inc(&mut self, loc: u32, delta: i32) { self.get(loc); self.i32_c(delta); self.op(0x6A); self.set(loc); }
    fn load_f64_at(&mut self, base: u32, off: u32) { self.add_ptr(base, off); self.f64_load(0); }
    fn f64_add_mul_store(&mut self, col: u32, off: u32, addr: u32, val: u32, dt: u32) {
        self.add_ptr(col, off); self.tee(addr);
        self.get(addr); self.f64_load(0);
        self.get(val); self.get(dt); self.op(0xA2); self.op(0xA0);
        self.f64_store(0);
    }
}

fn build_step_bodies_soa() -> WasmFuncDef {
    // Params: 0:base_ptr, 1:count, 2:dt, 3:steps
    // i32 locals 4..16: 4:astr, 5:fstr, 6:mass, 7:px, 8:py, 9:pz, 10:vx, 11:vy, 12:vz, 13:s, 14:i, 15:off8, 16:addr
    // f64 locals 17..23: 17:drag, 18:gy_dt, 19:nvx, 20:nvy, 21:nvz, 22:ke, 23:pos
    let mut c = CodeBuf::default();
    c.get(1); c.i32_c(0); c.op(0x4C); c.if_(); c.f64_c(0.0); c.ret(); c.end();

    c.get(1); c.i32_c(63); c.op(0x6A); c.i32_c(-64); c.op(0x71); c.set(4);
    c.get(1); c.i32_c(3); c.op(0x74); c.i32_c(63); c.op(0x6A); c.i32_c(-64); c.op(0x71); c.set(5);

    c.add_ptr(0, 4); c.tee(6);
    for col in 7..=11 { c.get(5); c.op(0x6A); c.tee(col); }
    c.get(5); c.op(0x6A); c.set(12);

    c.f64_c(0.99609375); c.set(17);
    c.f64_c(-9.8125); c.get(2); c.op(0xA2); c.set(18);

    c.i32_c(0); c.set(13);
    c.block(); c.loop_();
    c.get(13); c.get(3); c.op(0x4E); c.br_if(1);

    c.i32_c(0); c.set(14); c.i32_c(0); c.set(15);
    c.block(); c.loop_();
    c.get(14); c.get(1); c.op(0x4E); c.br_if(1);

    c.add_ptr(0, 14); c.load8_u(0); c.if_();
    // vx *= drag
    c.add_ptr(10, 15); c.tee(16); c.get(16); c.f64_load(0); c.get(17); c.op(0xA2); c.tee(19); c.f64_store(0);
    // vy = (vy + gy_dt) * drag
    c.add_ptr(11, 15); c.tee(16); c.get(16); c.f64_load(0); c.get(18); c.op(0xA0); c.get(17); c.op(0xA2); c.tee(20); c.f64_store(0);
    // vz *= drag
    c.add_ptr(12, 15); c.tee(16); c.get(16); c.f64_load(0); c.get(17); c.op(0xA2); c.tee(21); c.f64_store(0);
    // px,py,pz += v * dt
    c.f64_add_mul_store(7, 15, 16, 19, 2);
    c.f64_add_mul_store(8, 15, 16, 20, 2);
    c.f64_add_mul_store(9, 15, 16, 21, 2);
    c.end();

    c.inc(14, 1); c.inc(15, 8); c.br(0);
    c.end(); c.end();
    c.inc(13, 1); c.br(0);
    c.end(); c.end();

    // Reduction: ke_sum + 0.001 * pos_sum
    c.f64_c(0.0); c.set(22); c.f64_c(0.0); c.set(23);
    c.i32_c(0); c.set(14); c.i32_c(0); c.set(15);
    c.block(); c.loop_();
    c.get(14); c.get(1); c.op(0x4E); c.br_if(1);

    c.get(23); c.load_f64_at(7, 15); c.load_f64_at(8, 15); c.op(0xA0);
    c.load_f64_at(9, 15); c.op(0xA0); c.op(0xA0); c.set(23);

    c.add_ptr(0, 14); c.load8_u(0); c.if_();
    c.load_f64_at(10, 15); c.set(19);
    c.load_f64_at(11, 15); c.set(20);
    c.load_f64_at(12, 15); c.set(21);
    c.get(22); c.f64_c(0.5); c.load_f64_at(6, 15); c.op(0xA2);
    c.get(19); c.get(19); c.op(0xA2);
    c.get(20); c.get(20); c.op(0xA2); c.op(0xA0);
    c.get(21); c.get(21); c.op(0xA2); c.op(0xA0);
    c.op(0xA2); c.op(0xA0); c.set(22);
    c.end();

    c.inc(14, 1); c.inc(15, 8); c.br(0);
    c.end(); c.end();

    c.get(22); c.f64_c(0.001); c.get(23); c.op(0xA2); c.op(0xA0); c.end();

    WasmFuncDef {
        name: "step_bodies_soa".into(),
        ty: FuncType { params: vec![ValType::I32, ValType::I32, ValType::F64, ValType::I32], results: vec![ValType::F64] },
        param_names: vec!["base_ptr".into(), "count".into(), "dt".into(), "steps".into()],
        locals: vec![(13, ValType::I32), (7, ValType::F64)],
        body: c.b, exported: true, calls: vec![],
    }
}

fn build_reactive_scene_tick() -> WasmFuncDef {
    // Params: 0:base_ptr, 1:node_count, 2:dirty_mask, 3:dx(f32), 4:dy(f32)
    // i32 locals 5..24: 5:cstr, 6:x, 7:y, 8:w, 9:h, 10:dirty, 11:style, 12:text, 13:patch,
    //   14:cmask, 15:pcnt, 16:i, 17:off4, 18:d, 19:p, 20:sf, 21:th, 22:pptr, 23:ncmask, 24:addr
    // f32 locals 25..28: 25:nx, 26:ny, 27:dx_q, 28:dy_q
    let mut c = CodeBuf::default();
    c.get(1); c.i32_c(0); c.op(0x4C); c.if_(); c.i32_c(0); c.ret(); c.end();

    c.get(1); c.i32_c(2); c.op(0x74); c.i32_c(63); c.op(0x6A); c.i32_c(-64); c.op(0x71); c.set(5);
    c.add_ptr(0, 5); c.tee(6);
    for col in 7..=12 { c.get(5); c.op(0x6A); c.tee(col); }
    c.get(5); c.op(0x6A); // skip z_index
    c.get(5); c.op(0x6A); c.tee(13); c.set(22);

    c.get(2); c.i32_c(0x7FFF_FFFF); c.op(0x71); c.tee(14); c.i32_c(-1); c.op(0x73); c.set(23);
    c.get(3); c.f32_c(0.25); c.op(0x94); c.set(27);
    c.get(4); c.f32_c(0.25); c.op(0x94); c.set(28);
    c.i32_c(0); c.set(15); c.i32_c(0); c.set(16); c.i32_c(0); c.set(17);

    c.block(); c.loop_();
    c.get(16); c.get(1); c.op(0x4E); c.br_if(1);

    c.add_ptr(10, 17); c.i32_load(0); c.i32_c(0x7FFF_FFFF); c.op(0x71); c.set(18);
    c.add_ptr(0, 17); c.i32_load(0); c.tee(19); c.get(16); c.op(0x49); c.if_();
    c.get(10); c.get(19); c.i32_c(2); c.op(0x74); c.op(0x6A); c.i32_load(0); c.i32_c(i32::MIN); c.op(0x71); c.if_();
    c.get(18); c.get(14); c.op(0x72); c.set(18);
    c.end(); c.end();

    c.get(18); c.get(14); c.op(0x71); c.if_();
    c.add_ptr(6, 17); c.tee(24); c.get(24); c.f32_load(0); c.get(3); c.op(0x92); c.tee(25); c.f32_store(0);
    c.add_ptr(7, 17); c.tee(24); c.get(24); c.f32_load(0); c.get(4); c.op(0x92); c.tee(26); c.f32_store(0);

    c.get(18); c.i32_c(2); c.op(0x71); c.if_();
    c.add_ptr(8, 17); c.tee(24); c.get(24); c.f32_load(0); c.get(27); c.op(0x92); c.f32_store(0);
    c.add_ptr(9, 17); c.tee(24); c.get(24); c.f32_load(0); c.get(28); c.op(0x92); c.f32_store(0);
    c.end();

    c.add_ptr(11, 17); c.tee(24); c.get(24); c.i32_load(0); c.i32_c(1); c.op(0x73); c.tee(20); c.i32_store(0);
    c.add_ptr(12, 17); c.tee(24); c.get(24); c.i32_load(0); c.i32_c(16_777_619); c.op(0x6C); c.get(16); c.op(0x73); c.tee(21); c.i32_store(0);

    c.get(22); c.get(16); c.i32_store(0);
    c.get(22); c.get(25); c.op(0xBC); c.i32_store(4);
    c.get(22); c.get(26); c.op(0xBC); c.i32_store(8);
    c.get(22); c.get(20); c.get(21); c.op(0x73); c.i32_store(12);
    c.inc(22, 16); c.inc(15, 1);

    c.add_ptr(10, 17); c.get(18); c.get(23); c.op(0x71); c.i32_c(i32::MIN); c.op(0x72); c.i32_store(0);
    c.else_();
    c.add_ptr(10, 17); c.get(18); c.i32_store(0);
    c.end();

    c.inc(16, 1); c.inc(17, 4); c.br(0);
    c.end(); c.end();

    c.get(15); c.end();

    WasmFuncDef {
        name: "reactive_scene_tick".into(),
        ty: FuncType { params: vec![ValType::I32, ValType::I32, ValType::I32, ValType::F32, ValType::F32], results: vec![ValType::I32] },
        param_names: vec!["base_ptr".into(), "node_count".into(), "dirty_mask".into(), "dx".into(), "dy".into()],
        locals: vec![(20, ValType::I32), (4, ValType::F32)],
        body: c.b, exported: true, calls: vec![],
    }
}

fn build_sum_u8_checksum() -> WasmFuncDef {
    let mut c = CodeBuf::default();
    c.get(1); c.i32_c(0); c.op(0x4C); c.if_(); c.i32_c(0); c.ret(); c.end();
    c.i32_c(0); c.set(2);
    c.get(0); c.set(3);
    c.add_ptr(0, 1); c.set(4);
    c.get(0); c.get(1); c.i32_c(-4); c.op(0x71); c.op(0x6A); c.set(5);

    c.block(); c.loop_();
    c.get(3); c.get(5); c.op(0x4F); c.br_if(1);
    c.get(2);
    for off in 0..4 { c.get(3); c.load8_u(off); c.op(0x6A); }
    c.set(2); c.inc(3, 4); c.br(0);
    c.end(); c.end();

    c.block(); c.loop_();
    c.get(3); c.get(4); c.op(0x4F); c.br_if(1);
    c.get(2); c.get(3); c.load8_u(0); c.op(0x6A); c.set(2);
    c.inc(3, 1); c.br(0);
    c.end(); c.end();

    c.get(2); c.end();
    WasmFuncDef {
        name: "sum_u8_checksum".into(),
        ty: FuncType { params: vec![ValType::I32, ValType::I32], results: vec![ValType::I32] },
        param_names: vec!["ptr".into(), "len".into()],
        locals: vec![(4, ValType::I32)],
        body: c.b, exported: true, calls: vec![],
    }
}

fn build_grow_memory(max_pages: u32) -> WasmFuncDef {
    let mut c = CodeBuf::default();
    c.get(0); c.i32_c(0); c.op(0x48); c.if_(); c.i32_c(-1); c.ret(); c.end();
    c.ops(&[0x3F, 0x00]); c.set(1);
    c.get(0); c.i32_c(max_pages.min(WASM_MAX_PAGES) as i32); c.get(1); c.op(0x6B); c.op(0x4A);
    c.if_(); c.i32_c(-1); c.ret(); c.end();
    c.get(0); c.ops(&[0x40, 0x00]); c.end();
    WasmFuncDef {
        name: "grow_memory".into(),
        ty: FuncType { params: vec![ValType::I32], results: vec![ValType::I32] },
        param_names: vec!["delta_pages".into()],
        locals: vec![(1, ValType::I32)],
        body: c.b, exported: true, calls: vec![],
    }
}

fn build_memory_pages() -> WasmFuncDef {
    let mut c = CodeBuf::default();
    c.ops(&[0x3F, 0x00]); c.end();
    WasmFuncDef {
        name: "memory_pages".into(),
        ty: FuncType { params: vec![], results: vec![ValType::I32] },
        param_names: vec![], locals: vec![], body: c.b, exported: true, calls: vec![],
    }
}

fn build_unreachable_dead_helper() -> WasmFuncDef {
    let mut c = CodeBuf::default();
    c.get(0); c.i32_c(42); c.op(0x47); c.end();
    WasmFuncDef {
        name: "dead_unused_legacy_helper".into(),
        ty: FuncType { params: vec![ValType::I32], results: vec![ValType::I32] },
        param_names: vec!["x".into()], locals: vec![], body: c.b, exported: false, calls: vec![],
    }
}

/// Emit the dead-stripped VURO Wasm32 kernel module with custom `name` section (`G13`).
pub fn emit_vuro_kernel_wasm(initial_pages: u32, max_pages: u32) -> EmittedWasm {
    let clamped_max = max_pages.clamp(initial_pages.max(1), WASM_MAX_PAGES);
    let init_p = initial_pages.clamp(1, clamped_max);
    let all_funcs = vec![
        build_step_bodies_soa(),
        build_reactive_scene_tick(),
        build_sum_u8_checksum(),
        build_grow_memory(clamped_max),
        build_memory_pages(),
        build_unreachable_dead_helper(),
    ];
    let total_defined_funcs = all_funcs.len();

    // Dead-stripping via BFS from exported roots.
    let by_name: BTreeMap<&str, usize> = all_funcs.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
    let mut reachable = BTreeSet::new();
    let mut stack: Vec<usize> = all_funcs.iter().enumerate().filter(|(_, f)| f.exported).map(|(i, _)| i).collect();
    while let Some(idx) = stack.pop() {
        if reachable.insert(idx) {
            for callee in &all_funcs[idx].calls {
                if let Some(&cidx) = by_name.get(callee.as_str()) {
                    if !reachable.contains(&cidx) { stack.push(cidx); }
                }
            }
        }
    }
    let live: Vec<&WasmFuncDef> = all_funcs.iter().enumerate().filter(|(i, _)| reachable.contains(i)).map(|(_, f)| f).collect();
    let dead_stripped_funcs = total_defined_funcs - live.len();

    let mut out = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    // 1. Type Section
    let mut types: Vec<FuncType> = Vec::new();
    let mut ftypes: Vec<u32> = Vec::with_capacity(live.len());
    for f in &live {
        if let Some(pos) = types.iter().position(|t| t == &f.ty) {
            ftypes.push(pos as u32);
        } else {
            ftypes.push(types.len() as u32);
            types.push(f.ty.clone());
        }
    }
    let mut sec = Vec::new();
    encode_uleb_u32(types.len() as u32, &mut sec);
    for t in &types {
        sec.push(0x60);
        encode_uleb_u32(t.params.len() as u32, &mut sec);
        for p in &t.params { sec.push(*p as u8); }
        encode_uleb_u32(t.results.len() as u32, &mut sec);
        for r in &t.results { sec.push(*r as u8); }
    }
    emit_section(1, &sec, &mut out);

    // 2. Function Section
    sec.clear();
    encode_uleb_u32(ftypes.len() as u32, &mut sec);
    for &ti in &ftypes { encode_uleb_u32(ti, &mut sec); }
    emit_section(3, &sec, &mut out);

    // 3. Memory Section
    sec.clear();
    encode_uleb_u32(1, &mut sec);
    sec.push(0x01);
    encode_uleb_u32(init_p, &mut sec);
    encode_uleb_u32(clamped_max, &mut sec);
    emit_section(5, &sec, &mut out);

    // 4. Export Section
    let mut exported_funcs = Vec::new();
    sec.clear();
    encode_uleb_u32((1 + live.iter().filter(|f| f.exported).count()) as u32, &mut sec);
    encode_str("memory", &mut sec); sec.push(0x02); encode_uleb_u32(0, &mut sec);
    for (idx, f) in live.iter().enumerate() {
        if f.exported {
            encode_str(&f.name, &mut sec); sec.push(0x00); encode_uleb_u32(idx as u32, &mut sec);
            exported_funcs.push(f.name.clone());
        }
    }
    emit_section(7, &sec, &mut out);

    // 5. Code Section
    sec.clear();
    encode_uleb_u32(live.len() as u32, &mut sec);
    for f in &live {
        let mut fbody = Vec::new();
        encode_uleb_u32(f.locals.len() as u32, &mut fbody);
        for &(cnt, vt) in &f.locals { encode_uleb_u32(cnt, &mut fbody); fbody.push(vt as u8); }
        fbody.extend_from_slice(&f.body);
        encode_uleb_u32(fbody.len() as u32, &mut sec);
        sec.extend_from_slice(&fbody);
    }
    emit_section(10, &sec, &mut out);

    // 6. Custom `name` Section (module + function + parameter symbols per G13)
    let mut name_sec = Vec::new();
    encode_str("name", &mut name_sec);
    let mut sub = Vec::new();
    encode_str("vuro_web_kernel", &mut sub);
    name_sec.push(0); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);

    sub.clear();
    encode_uleb_u32(live.len() as u32, &mut sub);
    for (idx, f) in live.iter().enumerate() { encode_uleb_u32(idx as u32, &mut sub); encode_str(&f.name, &mut sub); }
    name_sec.push(1); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);

    sub.clear();
    let with_params: Vec<(usize, &&WasmFuncDef)> = live.iter().enumerate().filter(|(_, f)| !f.param_names.is_empty()).collect();
    encode_uleb_u32(with_params.len() as u32, &mut sub);
    for (idx, f) in with_params {
        encode_uleb_u32(idx as u32, &mut sub);
        encode_uleb_u32(f.param_names.len() as u32, &mut sub);
        for (pi, pn) in f.param_names.iter().enumerate() { encode_uleb_u32(pi as u32, &mut sub); encode_str(pn, &mut sub); }
    }
    name_sec.push(2); encode_uleb_u32(sub.len() as u32, &mut name_sec); name_sec.extend_from_slice(&sub);

    let name_section_bytes = name_sec.len();
    emit_section(0, &name_sec, &mut out);

    EmittedWasm {
        bytes: out, exported_funcs, total_defined_funcs, live_funcs: live.len(),
        dead_stripped_funcs, name_section_bytes, initial_pages: init_p, max_pages: clamped_max,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_valid_wasm_header_dead_strips_and_includes_name_section() {
        let e = emit_vuro_kernel_wasm(256, WASM_MAX_PAGES);
        assert_eq!(&e.bytes[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        assert_eq!(e.dead_stripped_funcs, 1);
        assert_eq!(e.live_funcs, 5);
        assert!(e.name_section_bytes > 80);
        let s = String::from_utf8_lossy(&e.bytes);
        assert!(!s.contains("dead_unused_legacy_helper") && s.contains("vuro_web_kernel"));
    }
}
