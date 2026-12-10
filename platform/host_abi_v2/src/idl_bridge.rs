//! `WebIDL/WIT -> VURO/Rust/C11` zero-copy host boundary schema parser, code emitter,
//! and Arena-backed zero-copy IPC call frame codec.

use vuro_hardening::{SeededHasher, TypedArrayKind};
use vuro_runtime_mem::{Arena, VuroStr};

use crate::ring::{RingError, ShmRing};
use crate::{VURO_CAP_BUF_READ, VURO_CAP_BUF_SAB_ATOMIC, VURO_CAP_RING_RECV, VURO_CAP_RING_SEND, VURO_CAP_SLAB_ALLOC};

const IDL_HASH_K0: u64 = 0x5645_585F_484F_5354;
const IDL_HASH_K1: u64 = 0x4142_495F_5632_0002;

// Indexed by `TypedArrayKind as usize`: (vuro_scalar, vuro_slice, rust_scalar, c11_scalar)
const WIDTH_NAMES: [(&str, &str, &str, &str); 12] = [
    ("u8", "Slice<u8>", "u8", "uint8_t"),
    ("u8_clamped", "Slice<u8_clamped>", "u8", "uint8_t"),
    ("i8", "Slice<i8>", "i8", "int8_t"),
    ("u16", "Slice<u16>", "u16", "uint16_t"),
    ("i16", "Slice<i16>", "i16", "int16_t"),
    ("u32", "Slice<u32>", "u32", "uint32_t"),
    ("i32", "Slice<i32>", "i32", "int32_t"),
    ("f16", "Slice<f16>", "u16", "uint16_t"),
    ("f32", "Slice<f32>", "f32", "float"),
    ("f64", "Slice<f64>", "f64", "double"),
    ("i64", "Slice<i64>", "i64", "int64_t"),
    ("u64", "Slice<u64>", "u64", "uint64_t"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlDialect { Wit, WebIdl }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlType {
    Void,
    Bool,
    Scalar(TypedArrayKind),
    Utf8Str,
    BufferView(TypedArrayKind),
    SharedBuffer,
}

impl IdlType {
    pub fn parse(raw: &str) -> Result<Self, IdlError> {
        let t = raw.trim();
        let kind = match t {
            "void" | "undefined" | "()" => return Ok(Self::Void),
            "bool" | "boolean" => return Ok(Self::Bool),
            "string" | "str" | "DOMString" | "USVString" => return Ok(Self::Utf8Str),
            "SharedArrayBuffer" | "shared-buffer" => return Ok(Self::SharedBuffer),
            "u8" | "octet" => return Ok(Self::Scalar(TypedArrayKind::U8)),
            "u8_clamped" => return Ok(Self::Scalar(TypedArrayKind::U8Clamped)),
            "i8" | "s8" | "byte" => return Ok(Self::Scalar(TypedArrayKind::I8)),
            "u16" | "unsigned short" => return Ok(Self::Scalar(TypedArrayKind::U16)),
            "i16" | "s16" | "short" => return Ok(Self::Scalar(TypedArrayKind::I16)),
            "u32" | "unsigned long" => return Ok(Self::Scalar(TypedArrayKind::U32)),
            "i32" | "s32" | "long" => return Ok(Self::Scalar(TypedArrayKind::I32)),
            "f16" | "float16" => return Ok(Self::Scalar(TypedArrayKind::F16)),
            "f32" | "float32" | "float" | "unrestricted float" => return Ok(Self::Scalar(TypedArrayKind::F32)),
            "f64" | "float64" | "double" | "unrestricted double" => return Ok(Self::Scalar(TypedArrayKind::F64)),
            "i64" | "s64" | "long long" => return Ok(Self::Scalar(TypedArrayKind::I64)),
            "u64" | "unsigned long long" => return Ok(Self::Scalar(TypedArrayKind::U64)),
            "list<u8>" | "ArrayBuffer" | "Uint8Array" => TypedArrayKind::U8,
            "Uint8ClampedArray" => TypedArrayKind::U8Clamped,
            "Int8Array" | "list<s8>" => TypedArrayKind::I8,
            "Uint16Array" | "list<u16>" => TypedArrayKind::U16,
            "Int16Array" | "list<s16>" => TypedArrayKind::I16,
            "Uint32Array" | "list<u32>" => TypedArrayKind::U32,
            "Int32Array" | "list<s32>" => TypedArrayKind::I32,
            "Float16Array" => TypedArrayKind::F16,
            "Float32Array" | "list<f32>" => TypedArrayKind::F32,
            "Float64Array" | "list<f64>" => TypedArrayKind::F64,
            "BigInt64Array" | "list<s64>" => TypedArrayKind::I64,
            "BigUint64Array" | "list<u64>" => TypedArrayKind::U64,
            _ => return Err(IdlError::UnsupportedType(t.to_string())),
        };
        Ok(Self::BufferView(kind))
    }

    pub const fn vuro_type_name(self) -> &'static str {
        match self {
            Self::Void => "void", Self::Bool => "bool", Self::Utf8Str => "str",
            Self::SharedBuffer => "SharedSlice<u8>",
            Self::Scalar(k) => WIDTH_NAMES[k as usize].0,
            Self::BufferView(k) => WIDTH_NAMES[k as usize].1,
        }
    }

    pub const fn rust_type_name(self) -> &'static str {
        match self {
            Self::Void => "()", Self::Bool => "bool", Self::Utf8Str => "&str",
            Self::BufferView(_) => "&[u8]", Self::SharedBuffer => "&ExternalBufferLeaseV2<'_>",
            Self::Scalar(k) => WIDTH_NAMES[k as usize].2,
        }
    }

    pub const fn c11_type_name(self) -> &'static str {
        match self {
            Self::Void => "void", Self::Bool => "bool",
            Self::Utf8Str | Self::BufferView(_) => "const uint8_t *",
            Self::SharedBuffer => "const vuro_buffer_lease_v2_t *",
            Self::Scalar(k) => WIDTH_NAMES[k as usize].3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdlError { SyntaxError(String), UnsupportedType(String), WireTruncated, WireInvalidTag(u8), WireInvalidUtf8 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostParamSpec { pub name: String, pub ty: IdlType }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMethodSpec { pub name: String, pub opcode: u32, pub required_caps: u32, pub params: Vec<HostParamSpec>, pub ret: IdlType }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInterfaceSpec { pub dialect: IdlDialect, pub name: String, pub methods: Vec<HostMethodSpec> }

fn sanitize_ident(s: &str) -> String { s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect() }

pub fn compute_method_opcode(iface: &str, method: &str) -> u32 {
    let h = SeededHasher::hash_bytes_with_seed(format!("{iface}::{method}").as_bytes(), IDL_HASH_K0, IDL_HASH_K1);
    let folded = ((h >> 32) as u32) ^ (h as u32);
    if folded == 0 { 1 } else { folded }
}

fn infer_method_caps(params: &[HostParamSpec], ret: IdlType) -> u32 {
    let mut caps = VURO_CAP_RING_SEND | if ret != IdlType::Void { VURO_CAP_RING_RECV } else { 0 };
    for p in params {
        match p.ty {
            IdlType::Utf8Str => caps |= VURO_CAP_SLAB_ALLOC,
            IdlType::BufferView(_) => caps |= VURO_CAP_SLAB_ALLOC | VURO_CAP_BUF_READ,
            IdlType::SharedBuffer => caps |= VURO_CAP_BUF_SAB_ATOMIC,
            _ => {}
        }
    }
    caps
}

fn strip_line_comments(s: &str) -> String { s.lines().map(|l| l.split("//").next().unwrap_or("")).collect::<Vec<_>>().join(" ") }

fn extract_interface_block(src: &str) -> Result<(String, String), IdlError> {
    let cleaned = strip_line_comments(src);
    let idx = cleaned.find("interface ").ok_or_else(|| IdlError::SyntaxError("missing 'interface'".into()))?;
    let after = &cleaned[idx + "interface ".len()..];
    let open = after.find('{').ok_or_else(|| IdlError::SyntaxError("missing '{'".into()))?;
    let close = after.rfind('}').ok_or_else(|| IdlError::SyntaxError("missing '}'".into()))?;
    if close <= open { return Err(IdlError::SyntaxError("malformed braces".into())); }
    let name = sanitize_ident(after[..open].trim());
    if name.is_empty() { return Err(IdlError::SyntaxError("empty interface name".into())); }
    Ok((name, after[open + 1..close].to_string()))
}

impl HostInterfaceSpec {
    pub fn parse_wit(src: &str) -> Result<Self, IdlError> {
        let (iface_name, body) = extract_interface_block(src)?;
        let mut methods = Vec::new();
        for raw_stmt in body.split(';') {
            let stmt = strip_line_comments(raw_stmt).trim().to_string();
            if stmt.is_empty() { continue; }
            let (raw_name, rest) = stmt.split_once(':').ok_or_else(|| IdlError::SyntaxError(format!("bad WIT: {stmt}")))?;
            let fn_name = sanitize_ident(raw_name.trim());
            let after = rest.trim().strip_prefix("func").ok_or_else(|| IdlError::SyntaxError(format!("expected 'func': {stmt}")))?.trim();
            let (open, close) = (after.find('(').ok_or_else(|| IdlError::SyntaxError("missing '('".into()))?, after.rfind(')').ok_or_else(|| IdlError::SyntaxError("missing ')'".into()))?);
            let tail = after[close + 1..].trim();
            let ret = if let Some(r) = tail.strip_prefix("->") { IdlType::parse(r.trim())? }
                else if tail.is_empty() { IdlType::Void }
                else { return Err(IdlError::SyntaxError(format!("bad WIT return: {tail}"))); };
            let mut params = Vec::new();
            if !after[open + 1..close].trim().is_empty() {
                for p in after[open + 1..close].split(',') {
                    let (pn, pt) = p.split_once(':').ok_or_else(|| IdlError::SyntaxError(format!("bad WIT param: {p}")))?;
                    params.push(HostParamSpec { name: sanitize_ident(pn.trim()), ty: IdlType::parse(pt.trim())? });
                }
            }
            let opcode = compute_method_opcode(&iface_name, &fn_name);
            let required_caps = infer_method_caps(&params, ret);
            methods.push(HostMethodSpec { name: fn_name, opcode, required_caps, params, ret });
        }
        Ok(Self { dialect: IdlDialect::Wit, name: iface_name, methods })
    }

    pub fn parse_webidl(src: &str) -> Result<Self, IdlError> {
        let (iface_name, body) = extract_interface_block(src)?;
        let mut methods = Vec::new();
        for raw_stmt in body.split(';') {
            let stmt = strip_line_comments(raw_stmt).trim().to_string();
            if stmt.is_empty() { continue; }
            let (open, close) = (stmt.find('(').ok_or_else(|| IdlError::SyntaxError("missing '('".into()))?, stmt.rfind(')').ok_or_else(|| IdlError::SyntaxError("missing ')'".into()))?);
            let head = stmt[..open].trim();
            let sp = head.rfind(char::is_whitespace).ok_or_else(|| IdlError::SyntaxError("missing return type".into()))?;
            let (ret, fn_name) = (IdlType::parse(head[..sp].trim())?, sanitize_ident(head[sp + 1..].trim()));
            let mut params = Vec::new();
            if !stmt[open + 1..close].trim().is_empty() {
                for p in stmt[open + 1..close].split(',') {
                    let pt = p.trim();
                    let psp = pt.rfind(char::is_whitespace).ok_or_else(|| IdlError::SyntaxError(format!("bad param: {pt}")))?;
                    params.push(HostParamSpec { name: sanitize_ident(pt[psp + 1..].trim()), ty: IdlType::parse(pt[..psp].trim())? });
                }
            }
            let opcode = compute_method_opcode(&iface_name, &fn_name);
            let required_caps = infer_method_caps(&params, ret);
            methods.push(HostMethodSpec { name: fn_name, opcode, required_caps, params, ret });
        }
        Ok(Self { dialect: IdlDialect::WebIdl, name: iface_name, methods })
    }

    pub fn emit_vuro_externs(&self, module_path: &str) -> String {
        let mut out = format!("module {module_path};\n\n");
        for m in &self.methods {
            let args: Vec<String> = m.params.iter().map(|p| format!("{}: {}", p.name, p.ty.vuro_type_name())).collect();
            out.push_str(&format!("// opcode={:#010x} caps={:#06x}\nextern host fn {}({}) -> {} effect(io);\n", m.opcode, m.required_caps, m.name, args.join(", "), m.ret.vuro_type_name()));
        }
        out
    }

    pub fn emit_rust_bindings(&self) -> String {
        let prefix = sanitize_ident(&self.name).to_ascii_uppercase();
        let mut out = String::from("// Auto-generated VuroHostABI v2 Rust zero-copy boundary\n");
        for m in &self.methods {
            let up = m.name.to_ascii_uppercase();
            out.push_str(&format!("pub const {prefix}_{up}_OPCODE: u32 = {:#010x};\npub const {prefix}_{up}_CAPS: u32 = {:#06x};\n", m.opcode, m.required_caps));
        }
        out
    }

    pub fn emit_c11_header(&self) -> String {
        let prefix = sanitize_ident(&self.name).to_ascii_uppercase();
        let low = sanitize_ident(&self.name).to_ascii_lowercase();
        let guard = format!("VURO_IDL_{prefix}_ABI_V2_H");
        let mut out = format!("/* Auto-generated VuroHostABI v2 C11 boundary */\n#ifndef {guard}\n#define {guard}\n\n#include \"vuro_host_abi_v2.h\"\n\n");
        for m in &self.methods {
            let up = m.name.to_ascii_uppercase();
            out.push_str(&format!(
                "#define VURO_OP_{prefix}_{up} {:#010x}u\n#define VURO_CAPS_{prefix}_{up} {:#06x}u\nstatic inline int32_t vuro_call_{low}_{}_raw(const VuroShmHandle *shm, size_t ring_off, const uint8_t *wire, uint32_t wire_len) {{\n    return vuro_ring_try_send(shm, ring_off, VURO_CAPS_{prefix}_{up}, VURO_OP_{prefix}_{up}, wire, wire_len);\n}}\n\n",
                m.opcode, m.required_caps, m.name
            ));
        }
        out.push_str(&format!("#endif /* {guard} */\n"));
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IdlWireVal<'a> {
    Bool(bool), U32(u32), I64(i64), U64(u64), F64(f64), Utf8(&'a str), Bytes(&'a [u8]),
    LeaseRef { ctrl_offset: u64, epoch: u64 },
}

pub fn send_idl_call(ring: &ShmRing<'_>, scratch: &mut Arena, opcode: u32, args: &[IdlWireVal<'_>]) -> Result<(), RingError> {
    let mark = scratch.mark();
    let total_len = encoded_wire_len(args);
    let buf_ptr = scratch.alloc_layout(total_len.max(1), 8)
        .map_err(|_| RingError::PayloadTooLarge { len: total_len, max_supported: ring.max_payload_len() })?;
    let staging = unsafe { std::slice::from_raw_parts_mut(buf_ptr.as_ptr(), total_len) };
    encode_wire_into(args, staging);
    let res = ring.try_send(opcode, staging);
    let _ = scratch.rewind(mark);
    res
}

pub fn encoded_wire_len(args: &[IdlWireVal<'_>]) -> usize {
    2 + args.iter().map(|a| 1 + match a {
        IdlWireVal::Bool(_) => 1, IdlWireVal::U32(_) => 4,
        IdlWireVal::I64(_) | IdlWireVal::U64(_) | IdlWireVal::F64(_) => 8,
        IdlWireVal::Utf8(s) => 4 + s.len(), IdlWireVal::Bytes(b) => 4 + b.len(), IdlWireVal::LeaseRef { .. } => 16,
    }).sum::<usize>()
}

pub fn encode_wire_into(args: &[IdlWireVal<'_>], out: &mut [u8]) {
    out[0..2].copy_from_slice(&(args.len() as u16).to_le_bytes());
    let mut pos = 2usize;
    for &a in args {
        match a {
            IdlWireVal::Bool(v) => { out[pos] = 1; out[pos + 1] = u8::from(v); pos += 2; }
            IdlWireVal::U32(v) => { out[pos] = 2; out[pos + 1..pos + 5].copy_from_slice(&v.to_le_bytes()); pos += 5; }
            IdlWireVal::I64(v) => { out[pos] = 3; out[pos + 1..pos + 9].copy_from_slice(&v.to_le_bytes()); pos += 9; }
            IdlWireVal::U64(v) => { out[pos] = 4; out[pos + 1..pos + 9].copy_from_slice(&v.to_le_bytes()); pos += 9; }
            IdlWireVal::F64(v) => { out[pos] = 5; out[pos + 1..pos + 9].copy_from_slice(&v.to_bits().to_le_bytes()); pos += 9; }
            IdlWireVal::Utf8(s) => {
                let b = s.as_bytes();
                out[pos] = 6; out[pos + 1..pos + 5].copy_from_slice(&(VuroStr::from_str(s).byte_len() as u32).to_le_bytes());
                out[pos + 5..pos + 5 + b.len()].copy_from_slice(b); pos += 5 + b.len();
            }
            IdlWireVal::Bytes(b) => {
                out[pos] = 7; out[pos + 1..pos + 5].copy_from_slice(&(b.len() as u32).to_le_bytes());
                out[pos + 5..pos + 5 + b.len()].copy_from_slice(b); pos += 5 + b.len();
            }
            IdlWireVal::LeaseRef { ctrl_offset, epoch } => {
                out[pos] = 8; out[pos + 1..pos + 9].copy_from_slice(&ctrl_offset.to_le_bytes());
                out[pos + 9..pos + 17].copy_from_slice(&epoch.to_le_bytes()); pos += 17;
            }
        }
    }
}

pub fn decode_wire_zero_copy<'a>(wire: &'a [u8]) -> Result<Vec<IdlWireVal<'a>>, IdlError> {
    if wire.len() < 2 { return Err(IdlError::WireTruncated); }
    let count = u16::from_le_bytes([wire[0], wire[1]]) as usize;
    let (mut pos, mut out) = (2usize, Vec::with_capacity(count));
    let take = |p: &mut usize, n: usize| -> Result<&'a [u8], IdlError> {
        let end = p.checked_add(n).ok_or(IdlError::WireTruncated)?;
        if end > wire.len() { return Err(IdlError::WireTruncated); }
        let s = &wire[*p..end]; *p = end; Ok(s)
    };
    for _ in 0..count {
        match take(&mut pos, 1)?[0] {
            1 => out.push(IdlWireVal::Bool(take(&mut pos, 1)?[0] != 0)),
            2 => out.push(IdlWireVal::U32(u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()))),
            3 => out.push(IdlWireVal::I64(i64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()))),
            4 => out.push(IdlWireVal::U64(u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()))),
            5 => out.push(IdlWireVal::F64(f64::from_bits(u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap())))),
            6 => {
                let n = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
                let raw = take(&mut pos, n)?;
                let vs = unsafe { VuroStr::from_raw_parts(raw.as_ptr(), raw.len()) }.map_err(|_| IdlError::WireInvalidUtf8)?;
                out.push(IdlWireVal::Utf8(unsafe { vs.as_str() }));
            }
            7 => {
                let n = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
                out.push(IdlWireVal::Bytes(take(&mut pos, n)?));
            }
            8 => {
                let b = take(&mut pos, 16)?;
                out.push(IdlWireVal::LeaseRef { ctrl_offset: u64::from_le_bytes(b[0..8].try_into().unwrap()), epoch: u64::from_le_bytes(b[8..16].try_into().unwrap()) });
            }
            other => return Err(IdlError::WireInvalidTag(other)),
        }
    }
    Ok(out)
}
