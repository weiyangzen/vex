// SPDX-License-Identifier: Apache-2.0
//! Deterministic multi-target emitters driven solely from normalized `WebAbiIr`:
//! `.vuro` extern rows, strict ISO C11 header + dispatch validator, and canonical JSON manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::ir::{effect_names, DictIr, InterfaceKind, ResolvedType, WebAbiIr, ALL_EFFECTS, SCHEMA_TAG, SCHEMA_VERSION};
use crate::webidl::{DefaultValue, PrimType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedBundle { pub vuro: String, pub c11_header: String, pub manifest_json: String }

pub fn emit_all(ir: &WebAbiIr) -> EmittedBundle {
    EmittedBundle { vuro: emit_vuro_module(ir), c11_header: emit_c11_header(ir), manifest_json: emit_manifest_json(ir) }
}

pub fn to_snake(s: &str) -> String {
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &c) in cs.iter().enumerate() {
        if c == '-' || c == ' ' { if !out.ends_with('_') { out.push('_'); } }
        else if c.is_ascii_uppercase() {
            if i > 0 {
                let (prev, next_lo) = (cs[i - 1], cs.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()));
                if prev != '_' && (prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lo)) { out.push('_'); }
            }
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_alphanumeric() || c == '_' { out.push(c); }
        else { out.push('_'); }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() { format!("v_{out}") } else { out }
}

fn safe_ident(s: &str) -> String {
    match s {
        "async" | "auto" | "break" | "case" | "char" | "class" | "const" | "continue" | "default"
        | "delete" | "derived" | "do" | "double" | "effect" | "else" | "enum" | "extern" | "false"
        | "float" | "fn" | "for" | "goto" | "if" | "impl" | "import" | "in" | "inline" | "inout"
        | "int" | "lease" | "let" | "long" | "loop" | "match" | "module" | "move" | "mut"
        | "namespace" | "operator" | "pure" | "ref" | "register" | "restrict" | "return" | "self"
        | "short" | "signal" | "signed" | "sizeof" | "static" | "struct" | "super" | "switch"
        | "template" | "trait" | "true" | "type" | "typedef" | "union" | "unsigned" | "use"
        | "void" | "volatile" | "where" | "while" => format!("{s}_val"),
        _ => s.into(),
    }
}

fn enum_ident(prefix: &str, variant: &str) -> String {
    let body = if variant.is_empty() { "EMPTY".into() }
        else { variant.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect::<String>() };
    format!("{prefix}_{body}")
}

fn pascal_variant(v: &str) -> String {
    let mut out = String::new();
    for seg in v.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()) {
        let mut ch = seg.chars();
        if let Some(f) = ch.next() { out.push(f.to_ascii_uppercase()); out.push_str(ch.as_str()); }
    }
    if out.is_empty() { "Empty".into() } else if out.as_bytes()[0].is_ascii_digit() { format!("V{out}") } else { out }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_strs(items: &[impl AsRef<str>]) -> String {
    format!("[{}]", items.iter().map(|s| json_escape(s.as_ref())).collect::<Vec<_>>().join(","))
}

fn vuro_type(ty: &ResolvedType) -> String {
    match ty {
        ResolvedType::Prim(p, _) => match p {
            PrimType::Undefined => "()", PrimType::Boolean => "bool", PrimType::Byte => "i8",
            PrimType::Octet => "u8", PrimType::Short => "i16", PrimType::UnsignedShort => "u16",
            PrimType::Long => "i32", PrimType::UnsignedLong => "u32", PrimType::LongLong => "i64",
            PrimType::UnsignedLongLong | PrimType::BigInt => "u64",
            PrimType::Float | PrimType::UnrestrictedFloat => "f32",
            PrimType::Double | PrimType::UnrestrictedDouble => "f64",
            PrimType::DomString | PrimType::ByteString | PrimType::UsvString => "str",
            PrimType::Object | PrimType::Symbol | PrimType::Any => "WebAny",
            PrimType::Int8Array => "Slice<i8>", PrimType::Int16Array => "Slice<i16>",
            PrimType::Uint16Array => "Slice<u16>", PrimType::Int32Array => "Slice<i32>",
            PrimType::Uint32Array => "Slice<u32>", PrimType::BigInt64Array => "Slice<i64>",
            PrimType::BigUint64Array => "Slice<u64>", PrimType::Float16Array => "Slice<f16>",
            PrimType::Float32Array => "Slice<f32>", PrimType::Float64Array => "Slice<f64>",
            _ => "Slice<u8>",
        }.into(),
        ResolvedType::Promise(t) => format!("Promise<{}>", vuro_type(t)),
        ResolvedType::Sequence(t) | ResolvedType::ObservableArray(t) => format!("Slice<{}>", vuro_type(t)),
        ResolvedType::FrozenArray(t) => format!("FrozenSlice<{}>", vuro_type(t)),
        ResolvedType::Record(_, v) => format!("Map<str, {}>", vuro_type(v)),
        ResolvedType::Nullable(t) => format!("Option<{}>", vuro_type(t)),
        ResolvedType::Union(_) => "WebAny".into(),
        ResolvedType::Interface(n) => format!("Handle_{n}"),
        ResolvedType::Dictionary(n) | ResolvedType::Enum(n) => n.clone(),
        ResolvedType::Callback(n) => format!("Callback_{n}"),
    }
}

fn c11_type(ty: &ResolvedType) -> String {
    match ty {
        ResolvedType::Prim(p, _) => match p {
            PrimType::Undefined | PrimType::Octet => "uint8_t", PrimType::Boolean => "bool",
            PrimType::Byte => "int8_t", PrimType::Short => "int16_t", PrimType::UnsignedShort => "uint16_t",
            PrimType::Long => "int32_t", PrimType::UnsignedLong => "uint32_t", PrimType::LongLong => "int64_t",
            PrimType::UnsignedLongLong | PrimType::BigInt => "uint64_t",
            PrimType::Float | PrimType::UnrestrictedFloat => "float",
            PrimType::Double | PrimType::UnrestrictedDouble => "double",
            PrimType::DomString | PrimType::ByteString | PrimType::UsvString => "vuro_web_str_t",
            PrimType::Object | PrimType::Symbol | PrimType::Any => "vuro_web_any_t",
            _ => "vuro_web_bytes_t",
        }.into(),
        ResolvedType::Promise(_) => "vuro_web_promise_t".into(),
        ResolvedType::Sequence(_) | ResolvedType::FrozenArray(_) | ResolvedType::ObservableArray(_) | ResolvedType::Record(_, _) => "vuro_web_slice_t".into(),
        ResolvedType::Nullable(_) | ResolvedType::Union(_) => "vuro_web_any_t".into(),
        ResolvedType::Interface(n) => format!("vuro_web_{}_t", to_snake(n)),
        ResolvedType::Dictionary(n) => format!("vuro_web_dict_{}_t", to_snake(n)),
        ResolvedType::Enum(n) => format!("vuro_web_enum_{}_t", to_snake(n)),
        ResolvedType::Callback(n) => format!("vuro_web_cb_{}_t", to_snake(n)),
    }
}

fn c11_const_expr(val: &DefaultValue) -> String {
    match val {
        DefaultValue::Int(v) if *v >= 0 => format!("UINT64_C({v})"),
        DefaultValue::Int(v) => format!("INT64_C({v})"),
        DefaultValue::Uint(v) => format!("UINT64_C(0x{v:x})"),
        DefaultValue::Float(v) if v.is_finite() => format!("{v:?}"),
        DefaultValue::Bool(b) => if *b { "1u" } else { "0u" }.into(),
        DefaultValue::Str(s) => json_escape(s),
        _ => "0u".into(),
    }
}

fn topo_sort_dicts(dicts: &[DictIr]) -> Vec<&DictIr> {
    let by: BTreeMap<&str, &DictIr> = dicts.iter().map(|d| (d.name.as_str(), d)).collect();
    let (mut indeg, mut rev) = (BTreeMap::<&str, usize>::new(), BTreeMap::<&str, Vec<&str>>::new());
    for d in dicts {
        let mut deps = BTreeSet::new();
        if let Some(p) = d.inherits.as_deref().filter(|p| by.contains_key(p)) { deps.insert(p); }
        for f in &d.fields { if let ResolvedType::Dictionary(dep) = &f.ty { if by.contains_key(dep.as_str()) { deps.insert(dep.as_str()); } } }
        indeg.insert(d.name.as_str(), deps.len());
        for dep in deps { rev.entry(dep).or_default().push(d.name.as_str()); }
    }
    let mut ready: BTreeSet<&str> = indeg.iter().filter(|(_, &k)| k == 0).map(|(&n, _)| n).collect();
    let mut out = Vec::with_capacity(dicts.len());
    while let Some(n) = ready.pop_first() {
        out.push(by[n]);
        for ch in rev.get(n).into_iter().flatten() {
            let deg = indeg.get_mut(ch).unwrap();
            *deg -= 1;
            if *deg == 0 { ready.insert(ch); }
        }
    }
    out
}

pub fn emit_vuro_module(ir: &WebAbiIr) -> String {
    let mut o = String::with_capacity(32 * 1024);
    let _ = write!(o, "// SPDX-License-Identifier: Apache-2.0\n// Generated by vuro-webidl-gen ({SCHEMA_TAG} v{SCHEMA_VERSION})\n// ABI-SHA256: {}\nmodule vuro::web_abi_v1;\n\ntype WebAny = u64;\n", ir.abi_sha256);
    for (_, bit, name) in ALL_EFFECTS { let _ = writeln!(o, "const EFFECT_{}: u32 = 0x{bit:08x};", name.to_ascii_uppercase()); }
    for d in &ir.domains { let _ = writeln!(o, "const DOMAIN_{}: u16 = {};", d.name.to_ascii_uppercase(), d.domain_id); }
    for i in ir.interfaces.iter().filter(|i| i.kind != InterfaceKind::Namespace) { let _ = writeln!(o, "type Handle_{} = u64;", i.name); }
    for cb in &ir.callbacks { let _ = writeln!(o, "type Callback_{} = u64;", cb.name); }
    for e in &ir.enums {
        let vs: Vec<_> = e.values.iter().enumerate().map(|(i, v)| format!("{} = {i}", pascal_variant(v))).collect();
        let _ = writeln!(o, "enum {} {{ {} }}", e.name, vs.join(", "));
    }
    for d in topo_sort_dicts(&ir.dictionaries) {
        let _ = write!(o, "struct {} {{", d.name);
        if let Some(ref p) = d.inherits { let _ = write!(o, " base: {p},"); }
        for f in &d.fields { let _ = write!(o, " {}: {},", safe_ident(&to_snake(&f.name)), vuro_type(&f.ty)); }
        o.push_str(" }\n");
    }
    for i in &ir.interfaces {
        let up = to_snake(&i.name).to_ascii_uppercase();
        for c in &i.consts { let _ = writeln!(o, "const {up}_{}: {} = {};", c.name, vuro_type(&c.ty), c.value.canonical_repr()); }
    }
    for d in &ir.domains {
        let _ = writeln!(o, "\n// Domain {}: {} ({})\nextern \"webabi_v1\" {{", d.domain_id, d.name, d.file_name);
        for op in ir.opcodes.iter().filter(|x| x.domain_id == d.domain_id) {
            let mut ps = Vec::new();
            if op.self_handle { ps.push(format!("self_handle: Handle_{}", op.iface)); }
            for p in &op.params {
                let (pn, pt) = (safe_ident(&to_snake(&p.name)), vuro_type(&p.ty));
                ps.push(if p.variadic { format!("{pn}: Slice<{pt}>") } else if p.optional && !matches!(p.ty, ResolvedType::Nullable(_)) { format!("{pn}: Option<{pt}>") } else { format!("{pn}: {pt}") });
            }
            let sc = if op.secure_context { " #[secure_context]" } else { "" };
            let _ = writeln!(o, "    #[opcode(0x{:08x})]{sc} fn {}_{}({}) -> {} effect({});",
                op.opcode, to_snake(&op.iface), to_snake(&op.symbol), ps.join(", "), vuro_type(&op.return_type), effect_names(op.effect_mask).join(", "));
        }
        o.push_str("}\n");
    }
    o
}

const C11_PREAMBLE: &str = r#"#define VURO_WEB_FLAG_STATIC (1u << 0)
#define VURO_WEB_FLAG_SELF_HANDLE (1u << 1)
#define VURO_WEB_FLAG_VARIADIC (1u << 2)
#define VURO_WEB_FLAG_SECURE_CONTEXT (1u << 3)
#define VURO_WEB_OK 0
#define VURO_WEB_ERR_UNKNOWN_OPCODE (-1)
#define VURO_WEB_ERR_INVALID_SELF (-2)
#define VURO_WEB_ERR_SECURE_CONTEXT (-3)
#define VURO_WEB_ERR_MISSING_EFFECT (-4)
#define VURO_WEB_ERR_ARITY (-5)
#define VURO_WEB_ERR_NULL_FRAME (-6)
typedef uint64_t vuro_web_handle_t;
typedef struct vuro_web_str_s { const char *ptr; uint32_t len; uint32_t reserved; } vuro_web_str_t;
typedef struct vuro_web_bytes_s { const uint8_t *ptr; uint32_t len; uint32_t elem_kind; } vuro_web_bytes_t;
typedef struct vuro_web_slice_s { const void *ptr; uint32_t len; uint32_t stride; } vuro_web_slice_t;
typedef struct vuro_web_promise_s { uint64_t handle; } vuro_web_promise_t;
typedef struct vuro_web_any_s { uint32_t tag; uint32_t reserved; uint64_t payload; } vuro_web_any_t;
typedef struct vuro_web_call_frame_s { uint32_t opcode; uint32_t flags; uint64_t self_handle; uint32_t arg_count; uint32_t granted_effects; const vuro_web_any_t *args; vuro_web_any_t *out_result; } vuro_web_call_frame_t;
typedef struct vuro_web_dispatch_desc_s { uint32_t opcode; uint16_t domain_id; uint16_t flags; uint16_t min_args; uint16_t max_args; uint32_t required_effects; uint64_t sig_fnv1a; const char *domain; const char *iface; const char *member; const char *symbol; } vuro_web_dispatch_desc_t;
typedef int32_t (*vuro_web_dispatch_fn_t)(const vuro_web_call_frame_t *frame, void *host_ctx);
typedef struct vuro_web_dispatch_table_s { const char *abi_sha256; uint32_t entry_count; const vuro_web_dispatch_desc_t *entries; vuro_web_dispatch_fn_t invoke; } vuro_web_dispatch_table_t;
"#;

const C11_VALIDATOR_IMPL: &str = r#"int32_t vuro_web_abi_v1_validate_frame(const vuro_web_dispatch_desc_t *table, uint32_t count, const vuro_web_call_frame_t *frame, bool is_secure_context, const vuro_web_dispatch_desc_t **out_desc) {
  uint32_t lo = 0u, hi = count;
  const vuro_web_dispatch_desc_t *hit = NULL;
  if (!table || !frame) { return VURO_WEB_ERR_NULL_FRAME; }
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2u;
    if (table[mid].opcode == frame->opcode) { hit = &table[mid]; break; }
    if (table[mid].opcode < frame->opcode) { lo = mid + 1u; } else { hi = mid; }
  }
  if (!hit) { return VURO_WEB_ERR_UNKNOWN_OPCODE; }
  if ((hit->flags & VURO_WEB_FLAG_SELF_HANDLE) && frame->self_handle == 0u) { return VURO_WEB_ERR_INVALID_SELF; }
  if ((hit->flags & VURO_WEB_FLAG_SECURE_CONTEXT) && !is_secure_context) { return VURO_WEB_ERR_SECURE_CONTEXT; }
  if ((hit->required_effects & ~frame->granted_effects) != 0u) { return VURO_WEB_ERR_MISSING_EFFECT; }
  if (frame->arg_count < (uint32_t)hit->min_args || (!(hit->flags & VURO_WEB_FLAG_VARIADIC) && frame->arg_count > (uint32_t)hit->max_args)) { return VURO_WEB_ERR_ARITY; }
  if (out_desc) { *out_desc = hit; }
  return VURO_WEB_OK;
}
"#;

pub fn emit_c11_header(ir: &WebAbiIr) -> String {
    let mut o = String::with_capacity(48 * 1024);
    let _ = write!(o, "/* SPDX-License-Identifier: Apache-2.0 */\n#ifndef VURO_WEB_ABI_V1_H\n#define VURO_WEB_ABI_V1_H\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n#ifdef __cplusplus\nextern \"C\" {{\n#endif\n");
    let _ = write!(o, "#define VURO_WEB_ABI_V1_SCHEMA \"{SCHEMA_TAG}\"\n#define VURO_WEB_ABI_V1_VERSION {SCHEMA_VERSION}u\n#define VURO_WEB_ABI_V1_SHA256 \"{}\"\n#define VURO_WEB_ABI_V1_DOMAIN_COUNT {}u\n#define VURO_WEB_ABI_V1_INTERFACE_COUNT {}u\n#define VURO_WEB_ABI_V1_OPCODE_COUNT {}u\n",
        ir.abi_sha256, ir.domains.len(), ir.interfaces.len(), ir.opcodes.len());
    for (bit, _, name) in ALL_EFFECTS { let _ = writeln!(o, "#define VURO_WEB_EFFECT_{} (1u << {bit})", name.to_ascii_uppercase()); }
    for d in &ir.domains { let _ = writeln!(o, "#define VURO_WEB_DOMAIN_{} {}u", d.name.to_ascii_uppercase(), d.domain_id); }
    o.push_str(C11_PREAMBLE);
    for i in ir.interfaces.iter().filter(|i| i.kind != InterfaceKind::Namespace) { let _ = writeln!(o, "typedef vuro_web_handle_t vuro_web_{}_t;", to_snake(&i.name)); }
    for cb in &ir.callbacks { let _ = writeln!(o, "typedef vuro_web_handle_t vuro_web_cb_{}_t;", to_snake(&cb.name)); }
    for e in &ir.enums {
        let sn = to_snake(&e.name);
        let pfx = format!("VURO_WEB_ENUM_{}", sn.to_ascii_uppercase());
        let items: Vec<_> = e.values.iter().enumerate().map(|(i, v)| format!("{} = {i}", enum_ident(&pfx, v))).collect();
        let _ = writeln!(o, "typedef enum vuro_web_enum_{sn}_e {{ {} }} vuro_web_enum_{sn}_t;", items.join(", "));
    }
    let sdicts = topo_sort_dicts(&ir.dictionaries);
    for d in &sdicts { let sn = to_snake(&d.name); let _ = writeln!(o, "typedef struct vuro_web_dict_{sn}_s vuro_web_dict_{sn}_t;"); }
    for d in &sdicts {
        let _ = write!(o, "struct vuro_web_dict_{}_s {{", to_snake(&d.name));
        if let Some(ref p) = d.inherits { let _ = write!(o, " vuro_web_dict_{}_t base;", to_snake(p)); }
        for f in &d.fields { let _ = write!(o, " {} {};", c11_type(&f.ty), safe_ident(&to_snake(&f.name))); }
        if d.inherits.is_none() && d.fields.is_empty() { o.push_str(" uint8_t _reserved;"); }
        o.push_str(" };\n");
    }
    for i in &ir.interfaces {
        let up = to_snake(&i.name).to_ascii_uppercase();
        for c in &i.consts { let _ = writeln!(o, "#define VURO_WEB_CONST_{up}_{} {}", c.name, c11_const_expr(&c.value)); }
    }
    for op in &ir.opcodes {
        let (isn, ssn) = (to_snake(&op.iface), to_snake(&op.symbol));
        let _ = writeln!(o, "#define VURO_WEB_OP_{}_{} 0x{:08x}u", isn.to_ascii_uppercase(), ssn.to_ascii_uppercase(), op.opcode);
        let _ = write!(o, "typedef struct vuro_web_sig_{isn}_{ssn}_s {{");
        let mut n = 0usize;
        if op.self_handle { let _ = write!(o, " vuro_web_{isn}_t self_handle;"); n += 1; }
        for p in &op.params {
            let ct = if p.variadic { "vuro_web_slice_t".into() } else { c11_type(&p.ty) };
            let _ = write!(o, " {ct} {};", safe_ident(&to_snake(&p.name)));
            n += 1;
        }
        if !matches!(op.return_type, ResolvedType::Prim(PrimType::Undefined, _)) { let _ = write!(o, " {} out_result;", c11_type(&op.return_type)); n += 1; }
        if n == 0 { o.push_str(" uint8_t _reserved;"); }
        let _ = writeln!(o, " }} vuro_web_sig_{isn}_{ssn}_t;");
    }
    let tlen = ir.opcodes.len().max(1);
    let _ = writeln!(o, "int32_t vuro_web_abi_v1_validate_frame(const vuro_web_dispatch_desc_t *table, uint32_t count, const vuro_web_call_frame_t *frame, bool is_secure_context, const vuro_web_dispatch_desc_t **out_desc);");
    let _ = writeln!(o, "extern const vuro_web_dispatch_desc_t VURO_WEB_ABI_V1_DISPATCH_TABLE[{tlen}u];\n#ifdef VURO_WEB_ABI_V1_IMPLEMENTATION");
    o.push_str(C11_VALIDATOR_IMPL);
    let _ = writeln!(o, "const vuro_web_dispatch_desc_t VURO_WEB_ABI_V1_DISPATCH_TABLE[{tlen}u] = {{");
    if ir.opcodes.is_empty() { o.push_str("  { 0u, 0u, 0u, 0u, 0u, 0u, UINT64_C(0), \"\", \"\", \"\", \"\" }\n"); }
    for (idx, op) in ir.opcodes.iter().enumerate() {
        let flags = u16::from(op.is_static) | (u16::from(op.self_handle) << 1) | (u16::from(op.variadic) << 2) | (u16::from(op.secure_context) << 3);
        let comma = if idx + 1 < ir.opcodes.len() { "," } else { "" };
        let _ = writeln!(o, "  {{ 0x{:08x}u, {}u, {}u, {}u, {}u, 0x{:08x}u, UINT64_C(0x{:016x}), {}, {}, {}, {} }}{comma}",
            op.opcode, op.domain_id, flags, op.min_args, op.max_args, op.effect_mask, op.sig_fnv1a,
            json_escape(&op.domain), json_escape(&op.iface), json_escape(&op.member), json_escape(&op.symbol));
    }
    o.push_str("};\n#endif\n#ifdef __cplusplus\n}\n#endif\n#endif /* VURO_WEB_ABI_V1_H */\n");
    o
}

pub fn emit_manifest_json(ir: &WebAbiIr) -> String {
    let mut o = String::with_capacity(48 * 1024);
    let cbs = ir.interfaces.iter().filter(|i| i.kind == InterfaceKind::CallbackInterface).count();
    let nss = ir.interfaces.iter().filter(|i| i.kind == InterfaceKind::Namespace).count();
    let sec_ops = ir.opcodes.iter().filter(|op| op.secure_context).count();
    let effs: Vec<_> = ALL_EFFECTS.iter().map(|(b, m, n)| format!("{{\"bit\":{b},\"mask\":{m},\"name\":{}}}", json_escape(n))).collect();
    let _ = write!(o, "{{\n  \"schema\": {},\n  \"version\": {SCHEMA_VERSION},\n  \"abi_sha256\": {},\n  \"counts\": {{\"domains\":{},\"interfaces\":{},\"callback_interfaces\":{cbs},\"namespaces\":{nss},\"mixins\":{},\"dictionaries\":{},\"enums\":{},\"typedefs\":{},\"callbacks\":{},\"opcodes\":{},\"secure_context_opcodes\":{sec_ops}}},\n  \"effects\": [{}],\n  \"domains\": [\n",
        json_escape(SCHEMA_TAG), json_escape(&ir.abi_sha256), ir.domains.len(), ir.interfaces.len() - cbs - nss, ir.mixin_names.len(), ir.dictionaries.len(), ir.enums.len(), ir.typedefs.len(), ir.callbacks.len(), ir.opcodes.len(), effs.join(","));
    for (idx, d) in ir.domains.iter().enumerate() {
        let c = if idx + 1 < ir.domains.len() { "," } else { "" };
        let _ = writeln!(o, "    {{\"domain_id\":{},\"name\":{},\"file\":{},\"effect_mask\":{},\"effects\":{},\"force_secure_context\":{},\"interface_count\":{},\"opcode_count\":{}}}{c}",
            d.domain_id, json_escape(&d.name), json_escape(&d.file_name), d.effect_mask, json_strs(&effect_names(d.effect_mask)), d.force_secure_context, d.interface_count, d.opcode_count);
    }
    let enums_j: Vec<_> = ir.enums.iter().map(|e| format!("{{\"name\":{},\"domain_id\":{},\"values\":{}}}", json_escape(&e.name), e.domain_id, json_strs(&e.values))).collect();
    let tds_j: Vec<_> = ir.typedefs.iter().map(|t| format!("{{\"name\":{},\"domain_id\":{},\"target\":{}}}", json_escape(&t.name), t.domain_id, json_escape(&t.target.canonical_name()))).collect();
    let dicts_j: Vec<_> = ir.dictionaries.iter().map(|d| format!("{{\"name\":{},\"domain_id\":{},\"inherits\":{},\"field_count\":{}}}", json_escape(&d.name), d.domain_id, d.inherits.as_ref().map_or_else(|| "null".into(), |s| json_escape(s)), d.fields.len())).collect();
    let cbs_j: Vec<_> = ir.callbacks.iter().map(|c| format!("{{\"name\":{},\"domain_id\":{},\"return_type\":{},\"param_count\":{}}}", json_escape(&c.name), c.domain_id, json_escape(&c.return_type.canonical_name()), c.params.len())).collect();
    let _ = write!(o, "  ],\n  \"enums\": [{}],\n  \"typedefs\": [{}],\n  \"dictionaries\": [{}],\n  \"callbacks\": [{}],\n  \"interfaces\": [\n", enums_j.join(","), tds_j.join(","), dicts_j.join(","), cbs_j.join(","));
    for (idx, i) in ir.interfaces.iter().enumerate() {
        let c = if idx + 1 < ir.interfaces.len() { "," } else { "" };
        let inh = i.inherits.as_ref().map_or_else(|| "null".into(), |s| json_escape(s));
        let cs: Vec<_> = i.consts.iter().map(|x| format!("{{\"name\":{},\"type\":{},\"value\":{}}}", json_escape(&x.name), json_escape(&x.ty.canonical_name()), json_escape(&x.value.canonical_repr()))).collect();
        let _ = writeln!(o, "    {{\"name\":{},\"kind\":{},\"domain_id\":{},\"domain\":{},\"inherits\":{inh},\"mixins\":{},\"exposed\":{},\"secure_context\":{},\"effect_mask\":{},\"effects\":{},\"consts\":[{}]}}{c}",
            json_escape(&i.name), json_escape(i.kind.as_str()), i.domain_id, json_escape(&i.domain), json_strs(&i.mixins), json_strs(&i.exposed), i.secure_context, i.effect_mask, json_strs(&effect_names(i.effect_mask)), cs.join(","));
    }
    o.push_str("  ],\n  \"opcodes\": [\n");
    for (idx, op) in ir.opcodes.iter().enumerate() {
        let c = if idx + 1 < ir.opcodes.len() { "," } else { "" };
        let ps: Vec<_> = op.params.iter().map(|p| format!("{{\"name\":{},\"type\":{},\"optional\":{},\"variadic\":{}}}", json_escape(&p.name), json_escape(&p.ty.canonical_name()), p.optional, p.variadic)).collect();
        let _ = writeln!(o, "    {{\"opcode\":{},\"opcode_hex\":\"0x{:08x}\",\"domain_id\":{},\"domain\":{},\"iface\":{},\"member\":{},\"symbol\":{},\"kind\":{},\"is_static\":{},\"self_handle\":{},\"min_args\":{},\"max_args\":{},\"variadic\":{},\"params\":[{}],\"return_type\":{},\"effect_mask\":{},\"effects\":{},\"secure_context\":{},\"exposed\":{},\"sig_fnv1a\":\"0x{:016x}\"}}{c}",
            op.opcode, op.opcode, op.domain_id, json_escape(&op.domain), json_escape(&op.iface), json_escape(&op.member), json_escape(&op.symbol),
            json_escape(op.kind.as_str()), op.is_static, op.self_handle, op.min_args, op.max_args, op.variadic, ps.join(","),
            json_escape(&op.return_type.canonical_name()), op.effect_mask, json_strs(&effect_names(op.effect_mask)), op.secure_context, json_strs(&op.exposed), op.sig_fnv1a);
    }
    o.push_str("  ]\n}\n");
    o
}
