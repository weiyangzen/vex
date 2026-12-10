//! WebAssembly Component Model Canonical ABI linear-memory lift/lower engine.
//! Implements little-endian layout, `cabi_realloc`, bounds/alignment/UTF-8 safety,
//! and core-Wasm flat register lowering/lifting.

use std::collections::{BTreeMap, BTreeSet};

use crate::wit::{WitInterface, WitParam, WitType};
use crate::{FfiWasmError, FfiWasmResult};

pub const WASM_PAGE_SIZE: usize = 65_536;
pub const MAX_FLAT_PARAMS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDef { Record(Vec<WitParam>), Enum(Vec<String>), Alias(WitType) }

#[derive(Debug, Default, Clone)]
pub struct TypeRegistry { defs: BTreeMap<String, TypeDef> }

impl TypeRegistry {
    pub fn new() -> Self { Self { defs: BTreeMap::new() } }
    pub fn register_interface(&mut self, iface: &WitInterface) {
        for r in &iface.records { self.defs.insert(r.name.clone(), TypeDef::Record(r.fields.clone())); }
        for e in &iface.enums { self.defs.insert(e.name.clone(), TypeDef::Enum(e.cases.clone())); }
        for a in &iface.aliases { self.defs.insert(a.name.clone(), TypeDef::Alias(a.target.clone())); }
    }
    pub fn from_interface(iface: &WitInterface) -> Self { let mut r = Self::new(); r.register_interface(iface); r }
    pub fn get(&self, name: &str) -> FfiWasmResult<&TypeDef> {
        self.defs.get(name).ok_or_else(|| FfiWasmError::CanonicalAbi(format!("unresolved WIT type '{name}'")))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CanonValue {
    Bool(bool), U8(u8), U16(u16), U32(u32), U64(u64),
    S8(i8), S16(i16), S32(i32), S64(i64), F32(f32), F64(f64), Char(char),
    String(String), Enum(u32), Record(Vec<(String, CanonValue)>), List(Vec<CanonValue>),
    Option(Option<Box<CanonValue>>),
    Result(Result<Option<Box<CanonValue>>, Option<Box<CanonValue>>>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FlatVal { I32(i32), I64(i64), F32(f32), F64(f64) }

/// Bounds-checked Wasm linear memory with a bump `cabi_realloc` allocator.
pub struct LinearMemory { data: Vec<u8>, max_pages: u32, heap_cursor: u32 }

impl LinearMemory {
    pub fn new(initial_pages: u32, max_pages: u32) -> FfiWasmResult<Self> {
        if initial_pages == 0 || initial_pages > max_pages || max_pages > 1024 {
            return Err(FfiWasmError::CanonicalAbi("invalid page bounds".into()));
        }
        Ok(Self { data: vec![0u8; (initial_pages as usize) * WASM_PAGE_SIZE], max_pages, heap_cursor: 1024 })
    }

    #[inline] pub fn byte_len(&self) -> usize { self.data.len() }
    #[inline] pub fn heap_cursor(&self) -> u32 { self.heap_cursor }

    pub fn cabi_realloc(&mut self, old_ptr: u32, old_size: u32, align: u32, new_size: u32) -> FfiWasmResult<u32> {
        if align == 0 || !align.is_power_of_two() || align > 64 {
            return Err(FfiWasmError::CanonicalAbi(format!("invalid cabi_realloc align {align}")));
        }
        if new_size == 0 { return Ok(align); }
        let aligned = align_to(self.heap_cursor as usize, align as usize);
        let end = aligned.checked_add(new_size as usize).ok_or_else(|| FfiWasmError::CanonicalAbi("addr overflow".into()))?;
        if end > (self.max_pages as usize) * WASM_PAGE_SIZE {
            return Err(FfiWasmError::CanonicalAbi("linear memory OOM".into()));
        }
        if end > self.data.len() { self.data.resize(end.div_ceil(WASM_PAGE_SIZE) * WASM_PAGE_SIZE, 0); }
        let new_ptr = u32::try_from(aligned).map_err(|_| FfiWasmError::CanonicalAbi("wasm32 ptr overflow".into()))?;
        if old_ptr != 0 && old_size > 0 {
            let n = old_size.min(new_size) as usize;
            let src = self.read_bytes(old_ptr, n)?.to_vec();
            self.data[aligned..aligned + n].copy_from_slice(&src);
        }
        self.heap_cursor = end as u32;
        Ok(new_ptr)
    }

    pub fn read_bytes(&self, addr: u32, len: usize) -> FfiWasmResult<&[u8]> {
        let start = addr as usize;
        let end = start.checked_add(len).ok_or_else(|| FfiWasmError::CanonicalAbi("read overflow".into()))?;
        if end > self.data.len() { return Err(FfiWasmError::CanonicalAbi(format!("OOB read [{start}..{end})"))); }
        Ok(&self.data[start..end])
    }

    pub fn write_bytes(&mut self, addr: u32, bytes: &[u8]) -> FfiWasmResult<()> {
        let start = addr as usize;
        let end = start.checked_add(bytes.len()).ok_or_else(|| FfiWasmError::CanonicalAbi("write overflow".into()))?;
        if end > self.data.len() { return Err(FfiWasmError::CanonicalAbi(format!("OOB write [{start}..{end})"))); }
        self.data[start..end].copy_from_slice(bytes);
        Ok(())
    }

    fn ru8(&self, a: u32) -> FfiWasmResult<u8> { Ok(self.read_bytes(a, 1)?[0]) }
    fn ru16(&self, a: u32) -> FfiWasmResult<u16> { Ok(u16::from_le_bytes(self.read_bytes(a, 2)?.try_into().unwrap())) }
    fn ru32(&self, a: u32) -> FfiWasmResult<u32> { Ok(u32::from_le_bytes(self.read_bytes(a, 4)?.try_into().unwrap())) }
    fn ru64(&self, a: u32) -> FfiWasmResult<u64> { Ok(u64::from_le_bytes(self.read_bytes(a, 8)?.try_into().unwrap())) }
    fn wu8(&mut self, a: u32, v: u8) -> FfiWasmResult<()> { self.write_bytes(a, &[v]) }
    fn wu16(&mut self, a: u32, v: u16) -> FfiWasmResult<()> { self.write_bytes(a, &v.to_le_bytes()) }
    fn wu32(&mut self, a: u32, v: u32) -> FfiWasmResult<()> { self.write_bytes(a, &v.to_le_bytes()) }
    fn wu64(&mut self, a: u32, v: u64) -> FfiWasmResult<()> { self.write_bytes(a, &v.to_le_bytes()) }
}

#[inline] pub const fn align_to(offset: usize, align: usize) -> usize { let a = if align == 0 { 1 } else { align }; (offset + a - 1) & !(a - 1) }
#[inline] const fn disc_bytes(cases: usize) -> usize { if cases <= 256 { 1 } else if cases <= 65_536 { 2 } else { 4 } }

fn layout_of(reg: &TypeRegistry, ty: &WitType, vis: &mut BTreeSet<String>) -> FfiWasmResult<(usize, usize)> {
    match ty {
        WitType::Bool | WitType::U8 | WitType::S8 => Ok((1, 1)),
        WitType::U16 | WitType::S16 => Ok((2, 2)),
        WitType::U32 | WitType::S32 | WitType::F32 | WitType::Char => Ok((4, 4)),
        WitType::U64 | WitType::S64 | WitType::F64 => Ok((8, 8)),
        WitType::String | WitType::List(_) => Ok((8, 4)),
        WitType::Option(t) => {
            let (sz, al) = layout_of(reg, t, vis)?;
            let a = al.max(1);
            Ok((align_to(align_to(1, al) + sz, a), a))
        }
        WitType::Result { ok, err } => {
            let (osz, oa) = match ok { Some(t) => layout_of(reg, t, vis)?, None => (0, 1) };
            let (esz, ea) = match err { Some(t) => layout_of(reg, t, vis)?, None => (0, 1) };
            let pa = oa.max(ea);
            Ok((align_to(align_to(1, pa) + osz.max(esz), pa), pa))
        }
        WitType::Named(n) => {
            if !vis.insert(n.clone()) { return Err(FfiWasmError::CanonicalAbi(format!("cyclic type '{n}'"))); }
            let res = match reg.get(n)? {
                TypeDef::Alias(t) => layout_of(reg, t, vis),
                TypeDef::Enum(c) => { let b = disc_bytes(c.len()); Ok((b, b)) }
                TypeDef::Record(fs) => {
                    let (mut off, mut ma) = (0usize, 1usize);
                    for f in fs { let (sz, al) = layout_of(reg, &f.ty, vis)?; off = align_to(off, al) + sz; ma = ma.max(al); }
                    Ok((align_to(off, ma), ma))
                }
            };
            vis.remove(n);
            res
        }
    }
}

pub fn size_of_type(reg: &TypeRegistry, ty: &WitType) -> FfiWasmResult<usize> { Ok(layout_of(reg, ty, &mut BTreeSet::new())?.0) }
pub fn align_of_type(reg: &TypeRegistry, ty: &WitType) -> FfiWasmResult<usize> { Ok(layout_of(reg, ty, &mut BTreeSet::new())?.1) }

fn check_align(addr: u32, align: usize) -> FfiWasmResult<()> {
    if align > 1 && ((addr as usize) % align) != 0 {
        return Err(FfiWasmError::CanonicalAbi(format!("misaligned addr 0x{addr:x} (align {align})")));
    }
    Ok(())
}

pub fn lower_alloc(mem: &mut LinearMemory, reg: &TypeRegistry, ty: &WitType, val: &CanonValue) -> FfiWasmResult<u32> {
    let addr = mem.cabi_realloc(0, 0, align_of_type(reg, ty)? as u32, size_of_type(reg, ty)? as u32)?;
    lower_to_memory(mem, reg, ty, val, addr)?;
    Ok(addr)
}

pub fn lower_to_memory(mem: &mut LinearMemory, reg: &TypeRegistry, ty: &WitType, val: &CanonValue, addr: u32) -> FfiWasmResult<()> {
    check_align(addr, align_of_type(reg, ty)?)?;
    match (ty, val) {
        (WitType::Bool, CanonValue::Bool(b)) => mem.wu8(addr, u8::from(*b)),
        (WitType::U8, CanonValue::U8(v)) => mem.wu8(addr, *v),
        (WitType::S8, CanonValue::S8(v)) => mem.wu8(addr, *v as u8),
        (WitType::U16, CanonValue::U16(v)) => mem.wu16(addr, *v),
        (WitType::S16, CanonValue::S16(v)) => mem.wu16(addr, *v as u16),
        (WitType::U32, CanonValue::U32(v)) => mem.wu32(addr, *v),
        (WitType::S32, CanonValue::S32(v)) => mem.wu32(addr, *v as u32),
        (WitType::U64, CanonValue::U64(v)) => mem.wu64(addr, *v),
        (WitType::S64, CanonValue::S64(v)) => mem.wu64(addr, *v as u64),
        (WitType::F32, CanonValue::F32(v)) => mem.wu32(addr, v.to_bits()),
        (WitType::F64, CanonValue::F64(v)) => mem.wu64(addr, v.to_bits()),
        (WitType::Char, CanonValue::Char(c)) => mem.wu32(addr, *c as u32),
        (WitType::String, CanonValue::String(s)) => {
            let len = u32::try_from(s.len()).map_err(|_| FfiWasmError::CanonicalAbi("str len overflow".into()))?;
            let ptr = if len == 0 { 0 } else { let p = mem.cabi_realloc(0, 0, 1, len)?; mem.write_bytes(p, s.as_bytes())?; p };
            mem.wu32(addr, ptr)?; mem.wu32(addr + 4, len)
        }
        (WitType::List(et), CanonValue::List(items)) => {
            let len = u32::try_from(items.len()).map_err(|_| FfiWasmError::CanonicalAbi("list len overflow".into()))?;
            let (esz, eal) = (size_of_type(reg, et)?, align_of_type(reg, et)?);
            let ptr = if len == 0 { eal as u32 } else {
                let tot = (len as usize).checked_mul(esz).and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| FfiWasmError::CanonicalAbi("list size overflow".into()))?;
                let p = mem.cabi_realloc(0, 0, eal as u32, tot)?;
                for (i, item) in items.iter().enumerate() { lower_to_memory(mem, reg, et, item, p + (i * esz) as u32)?; }
                p
            };
            mem.wu32(addr, ptr)?; mem.wu32(addr + 4, len)
        }
        (WitType::Option(t), CanonValue::Option(opt)) => {
            let poff = align_to(1, align_of_type(reg, t)?) as u32;
            match opt { None => mem.wu8(addr, 0), Some(v) => { mem.wu8(addr, 1)?; lower_to_memory(mem, reg, t, v, addr + poff) } }
        }
        (WitType::Result { ok, err }, CanonValue::Result(res)) => {
            let oa = ok.as_ref().map_or(Ok(1), |t| align_of_type(reg, t))?;
            let ea = err.as_ref().map_or(Ok(1), |t| align_of_type(reg, t))?;
            let poff = align_to(1, oa.max(ea)) as u32;
            match res {
                Ok(ov) => { mem.wu8(addr, 0)?; match (ok, ov) { (Some(t), Some(v)) => lower_to_memory(mem, reg, t, v, addr + poff), (None, None) => Ok(()), _ => Err(FfiWasmError::CanonicalAbi("result ok mismatch".into())) } }
                Err(ev) => { mem.wu8(addr, 1)?; match (err, ev) { (Some(t), Some(v)) => lower_to_memory(mem, reg, t, v, addr + poff), (None, None) => Ok(()), _ => Err(FfiWasmError::CanonicalAbi("result err mismatch".into())) } }
            }
        }
        (WitType::Named(n), _) => match reg.get(n)?.clone() {
            TypeDef::Alias(t) => lower_to_memory(mem, reg, &t, val, addr),
            TypeDef::Enum(cases) => {
                let CanonValue::Enum(tag) = val else { return Err(FfiWasmError::CanonicalAbi("expected Enum".into())); };
                if (*tag as usize) >= cases.len() { return Err(FfiWasmError::CanonicalAbi("enum tag OOB".into())); }
                match disc_bytes(cases.len()) { 1 => mem.wu8(addr, *tag as u8), 2 => mem.wu16(addr, *tag as u16), _ => mem.wu32(addr, *tag) }
            }
            TypeDef::Record(fs) => {
                let CanonValue::Record(vs) = val else { return Err(FfiWasmError::CanonicalAbi("expected Record".into())); };
                if vs.len() != fs.len() { return Err(FfiWasmError::CanonicalAbi("field count mismatch".into())); }
                let mut off = 0usize;
                for (f, (vn, fv)) in fs.iter().zip(vs.iter()) {
                    if vn != &f.name { return Err(FfiWasmError::CanonicalAbi(format!("field mismatch '{}' vs '{vn}'", f.name))); }
                    let (fa, fsz) = (align_of_type(reg, &f.ty)?, size_of_type(reg, &f.ty)?);
                    off = align_to(off, fa);
                    lower_to_memory(mem, reg, &f.ty, fv, addr + off as u32)?;
                    off += fsz;
                }
                Ok(())
            }
        },
        _ => Err(FfiWasmError::CanonicalAbi("value/type mismatch".into())),
    }
}

pub fn lift_from_memory(mem: &LinearMemory, reg: &TypeRegistry, ty: &WitType, addr: u32) -> FfiWasmResult<CanonValue> {
    check_align(addr, align_of_type(reg, ty)?)?;
    match ty {
        WitType::Bool => Ok(CanonValue::Bool(mem.ru8(addr)? != 0)),
        WitType::U8 => Ok(CanonValue::U8(mem.ru8(addr)?)),
        WitType::S8 => Ok(CanonValue::S8(mem.ru8(addr)? as i8)),
        WitType::U16 => Ok(CanonValue::U16(mem.ru16(addr)?)),
        WitType::S16 => Ok(CanonValue::S16(mem.ru16(addr)? as i16)),
        WitType::U32 => Ok(CanonValue::U32(mem.ru32(addr)?)),
        WitType::S32 => Ok(CanonValue::S32(mem.ru32(addr)? as i32)),
        WitType::U64 => Ok(CanonValue::U64(mem.ru64(addr)?)),
        WitType::S64 => Ok(CanonValue::S64(mem.ru64(addr)? as i64)),
        WitType::F32 => Ok(CanonValue::F32(f32::from_bits(mem.ru32(addr)?))),
        WitType::F64 => Ok(CanonValue::F64(f64::from_bits(mem.ru64(addr)?))),
        WitType::Char => char::from_u32(mem.ru32(addr)?).map(CanonValue::Char).ok_or_else(|| FfiWasmError::CanonicalAbi("bad char".into())),
        WitType::String => {
            let (ptr, len) = (mem.ru32(addr)?, mem.ru32(addr + 4)? as usize);
            if len == 0 { return Ok(CanonValue::String(String::new())); }
            let s = std::str::from_utf8(mem.read_bytes(ptr, len)?).map_err(|_| FfiWasmError::CanonicalAbi("invalid UTF-8".into()))?;
            Ok(CanonValue::String(s.to_string()))
        }
        WitType::List(et) => {
            let (ptr, len) = (mem.ru32(addr)?, mem.ru32(addr + 4)? as usize);
            let (eal, esz) = (align_of_type(reg, et)?, size_of_type(reg, et)?);
            check_align(ptr, eal)?;
            let tot = len.checked_mul(esz).ok_or_else(|| FfiWasmError::CanonicalAbi("list byte len overflow".into()))?;
            let _ = mem.read_bytes(ptr, tot)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..len { out.push(lift_from_memory(mem, reg, et, ptr + (i * esz) as u32)?); }
            Ok(CanonValue::List(out))
        }
        WitType::Option(t) => {
            let poff = align_to(1, align_of_type(reg, t)?) as u32;
            match mem.ru8(addr)? {
                0 => Ok(CanonValue::Option(None)),
                1 => Ok(CanonValue::Option(Some(Box::new(lift_from_memory(mem, reg, t, addr + poff)?)))),
                d => Err(FfiWasmError::CanonicalAbi(format!("bad option disc {d}"))),
            }
        }
        WitType::Result { ok, err } => {
            let oa = ok.as_ref().map_or(Ok(1), |t| align_of_type(reg, t))?;
            let ea = err.as_ref().map_or(Ok(1), |t| align_of_type(reg, t))?;
            let poff = align_to(1, oa.max(ea)) as u32;
            match mem.ru8(addr)? {
                0 => Ok(CanonValue::Result(Ok(match ok { Some(t) => Some(Box::new(lift_from_memory(mem, reg, t, addr + poff)?)), None => None }))),
                1 => Ok(CanonValue::Result(Err(match err { Some(t) => Some(Box::new(lift_from_memory(mem, reg, t, addr + poff)?)), None => None }))),
                d => Err(FfiWasmError::CanonicalAbi(format!("bad result disc {d}"))),
            }
        }
        WitType::Named(n) => match reg.get(n)? {
            TypeDef::Alias(t) => lift_from_memory(mem, reg, t, addr),
            TypeDef::Enum(cases) => {
                let tag = match disc_bytes(cases.len()) { 1 => mem.ru8(addr)? as u32, 2 => mem.ru16(addr)? as u32, _ => mem.ru32(addr)? };
                if (tag as usize) >= cases.len() { return Err(FfiWasmError::CanonicalAbi(format!("bad enum disc {tag}"))); }
                Ok(CanonValue::Enum(tag))
            }
            TypeDef::Record(fs) => {
                let (mut off, mut out) = (0usize, Vec::with_capacity(fs.len()));
                for f in fs {
                    let (fa, fsz) = (align_of_type(reg, &f.ty)?, size_of_type(reg, &f.ty)?);
                    off = align_to(off, fa);
                    out.push((f.name.clone(), lift_from_memory(mem, reg, &f.ty, addr + off as u32)?));
                    off += fsz;
                }
                Ok(CanonValue::Record(out))
            }
        },
    }
}

pub fn flatten_value(mem: &mut LinearMemory, reg: &TypeRegistry, ty: &WitType, val: &CanonValue, out: &mut Vec<FlatVal>) -> FfiWasmResult<()> {
    match (ty, val) {
        (WitType::Bool, CanonValue::Bool(b)) => out.push(FlatVal::I32(i32::from(*b))),
        (WitType::U8, CanonValue::U8(v)) => out.push(FlatVal::I32(*v as i32)),
        (WitType::S8, CanonValue::S8(v)) => out.push(FlatVal::I32(*v as i32)),
        (WitType::U16, CanonValue::U16(v)) => out.push(FlatVal::I32(*v as i32)),
        (WitType::S16, CanonValue::S16(v)) => out.push(FlatVal::I32(*v as i32)),
        (WitType::U32, CanonValue::U32(v)) => out.push(FlatVal::I32(*v as i32)),
        (WitType::S32, CanonValue::S32(v)) => out.push(FlatVal::I32(*v)),
        (WitType::Char, CanonValue::Char(c)) => out.push(FlatVal::I32(*c as i32)),
        (WitType::U64, CanonValue::U64(v)) => out.push(FlatVal::I64(*v as i64)),
        (WitType::S64, CanonValue::S64(v)) => out.push(FlatVal::I64(*v)),
        (WitType::F32, CanonValue::F32(v)) => out.push(FlatVal::F32(*v)),
        (WitType::F64, CanonValue::F64(v)) => out.push(FlatVal::F64(*v)),
        (WitType::String | WitType::List(_), _) => {
            let p = lower_alloc(mem, reg, ty, val)?;
            out.push(FlatVal::I32(mem.ru32(p)? as i32));
            out.push(FlatVal::I32(mem.ru32(p + 4)? as i32));
        }
        (WitType::Named(n), _) => match reg.get(n)?.clone() {
            TypeDef::Alias(t) => flatten_value(mem, reg, &t, val, out)?,
            TypeDef::Enum(c) => {
                let CanonValue::Enum(tag) = val else { return Err(FfiWasmError::CanonicalAbi("expected Enum".into())); };
                if (*tag as usize) >= c.len() { return Err(FfiWasmError::CanonicalAbi("enum OOB".into())); }
                out.push(FlatVal::I32(*tag as i32));
            }
            TypeDef::Record(fs) => {
                let CanonValue::Record(vs) = val else { return Err(FfiWasmError::CanonicalAbi("expected Record".into())); };
                for (f, (_, fv)) in fs.iter().zip(vs.iter()) { flatten_value(mem, reg, &f.ty, fv, out)?; }
            }
        },
        _ => out.push(FlatVal::I32(lower_alloc(mem, reg, ty, val)? as i32)),
    }
    Ok(())
}

pub fn unflatten_value(mem: &LinearMemory, reg: &TypeRegistry, ty: &WitType, flat: &[FlatVal], cur: &mut usize) -> FfiWasmResult<CanonValue> {
    let take = |c: &mut usize| -> FfiWasmResult<FlatVal> {
        let v = flat.get(*c).copied().ok_or_else(|| FfiWasmError::CanonicalAbi("flat underflow".into()))?;
        *c += 1; Ok(v)
    };
    let take_i32 = |c: &mut usize| match take(c)? { FlatVal::I32(v) => Ok(v), _ => Err(FfiWasmError::CanonicalAbi("expected i32".into())) };
    match ty {
        WitType::Bool => Ok(CanonValue::Bool(take_i32(cur)? != 0)),
        WitType::U8 => Ok(CanonValue::U8(take_i32(cur)? as u8)),
        WitType::S8 => Ok(CanonValue::S8(take_i32(cur)? as i8)),
        WitType::U16 => Ok(CanonValue::U16(take_i32(cur)? as u16)),
        WitType::S16 => Ok(CanonValue::S16(take_i32(cur)? as i16)),
        WitType::U32 => Ok(CanonValue::U32(take_i32(cur)? as u32)),
        WitType::S32 => Ok(CanonValue::S32(take_i32(cur)?)),
        WitType::Char => char::from_u32(take_i32(cur)? as u32).map(CanonValue::Char).ok_or_else(|| FfiWasmError::CanonicalAbi("bad char".into())),
        WitType::U64 => match take(cur)? { FlatVal::I64(v) => Ok(CanonValue::U64(v as u64)), _ => Err(FfiWasmError::CanonicalAbi("expected i64".into())) },
        WitType::S64 => match take(cur)? { FlatVal::I64(v) => Ok(CanonValue::S64(v)), _ => Err(FfiWasmError::CanonicalAbi("expected i64".into())) },
        WitType::F32 => match take(cur)? { FlatVal::F32(v) => Ok(CanonValue::F32(v)), _ => Err(FfiWasmError::CanonicalAbi("expected f32".into())) },
        WitType::F64 => match take(cur)? { FlatVal::F64(v) => Ok(CanonValue::F64(v)), _ => Err(FfiWasmError::CanonicalAbi("expected f64".into())) },
        WitType::String => {
            let (p, l) = (take_i32(cur)? as u32, take_i32(cur)? as u32 as usize);
            let s = std::str::from_utf8(mem.read_bytes(p, l)?).map_err(|_| FfiWasmError::CanonicalAbi("bad utf8".into()))?;
            Ok(CanonValue::String(s.to_string()))
        }
        WitType::List(et) => {
            let (p, l) = (take_i32(cur)? as u32, take_i32(cur)? as u32 as usize);
            let (eal, esz) = (align_of_type(reg, et)?, size_of_type(reg, et)?);
            check_align(p, eal)?;
            let _ = mem.read_bytes(p, l.checked_mul(esz).ok_or_else(|| FfiWasmError::CanonicalAbi("overflow".into()))?)?;
            let mut out = Vec::with_capacity(l);
            for i in 0..l { out.push(lift_from_memory(mem, reg, et, p + (i * esz) as u32)?); }
            Ok(CanonValue::List(out))
        }
        WitType::Named(n) => match reg.get(n)? {
            TypeDef::Alias(t) => unflatten_value(mem, reg, t, flat, cur),
            TypeDef::Enum(c) => {
                let v = take_i32(cur)? as u32;
                if (v as usize) < c.len() { Ok(CanonValue::Enum(v)) } else { Err(FfiWasmError::CanonicalAbi("bad enum".into())) }
            }
            TypeDef::Record(fs) => {
                let mut out = Vec::with_capacity(fs.len());
                for f in fs { out.push((f.name.clone(), unflatten_value(mem, reg, &f.ty, flat, cur)?)); }
                Ok(CanonValue::Record(out))
            }
        },
        _ => lift_from_memory(mem, reg, ty, take_i32(cur)? as u32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wit::parse_wit;

    #[test]
    fn layout_memory_and_flat_roundtrip() {
        let doc = parse_wit("interface d { record item { active: bool, id: u64, label: string } }").unwrap();
        let reg = TypeRegistry::from_interface(&doc.interfaces[0]);
        let ty = WitType::Named("item".into());
        assert_eq!((align_of_type(&reg, &ty).unwrap(), size_of_type(&reg, &ty).unwrap()), (8, 24));
        let mut mem = LinearMemory::new(1, 8).unwrap();
        let val = CanonValue::Record(vec![
            ("active".into(), CanonValue::Bool(true)),
            ("id".into(), CanonValue::U64(0x1122_3344_5566_7788)),
            ("label".into(), CanonValue::String("VURO🚀Wasm".into())),
        ]);
        let addr = lower_alloc(&mut mem, &reg, &ty, &val).unwrap();
        assert_eq!(lift_from_memory(&mem, &reg, &ty, addr).unwrap(), val);
        let mut flat = Vec::new();
        flatten_value(&mut mem, &reg, &ty, &val, &mut flat).unwrap();
        let mut c = 0;
        assert_eq!(unflatten_value(&mem, &reg, &ty, &flat, &mut c).unwrap(), val);
    }
}
