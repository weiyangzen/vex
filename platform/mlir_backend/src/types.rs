//! MLIR type mapping, shared arith/unary instruction formatting, symbol mangling, and `TargetConfig::resolve()` (`C-ZIG`).

use vuro_hir::{HirBinOp, HirFunction, HirType, HirUnaryOp, StructLayout};

/// Compilation profile controlling MLIR pass pipeline, LLVM optimization, and LLD linking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode { Dev, Release }

impl BuildMode {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Dev => "dev", Self::Release => "release" }
    }
}

/// Output artifact kind for the compilation driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind { Executable, ObjectFile }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs { Linux, MacOs, Ios, Windows, Android, Wasi }

/// Resolved target configuration validated once upfront (`C-ZIG` Rule ZIG-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConfig {
    pub triple: String,
    pub is_host: bool,
    pub os: TargetOs,
    pub requires_pic: bool,
    pub supports_thin_lto: bool,
    pub supports_gc_sections: bool,
    pub linker_flavor: &'static str,
    pub default_cpu_flags: Vec<String>,
    pub default_link_libs: Vec<String>,
}

impl TargetConfig {
    pub fn host_triple() -> &'static str {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        { "x86_64-unknown-linux-gnu" }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        { "aarch64-unknown-linux-gnu" }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        { "aarch64-apple-darwin" }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        { "x86_64-apple-darwin" }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
        )))]
        { "x86_64-unknown-linux-gnu" }
    }

    /// Validates target invariants upfront before MLIR emission or linking starts.
    pub fn resolve(triple_opt: Option<&str>, mode: BuildMode) -> Result<Self, String> {
        let host = Self::host_triple();
        let triple = triple_opt.unwrap_or(host).trim();
        let is_host = triple == host;

        let (os, requires_pic, supports_gc, linker_flavor, mut cpu_flags, link_libs) = match triple {
            "x86_64-unknown-linux-gnu" | "x86_64-pc-linux-gnu" | "x86_64-unknown-linux-musl" => (
                TargetOs::Linux, true, true, "ld.lld",
                if is_host && mode == BuildMode::Release { vec!["-march=native".into()] } else { vec!["-march=x86-64-v3".into()] },
                vec!["-luring".into(), "-lpthread".into(), "-ldl".into(), "-lm".into()],
            ),
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => (
                TargetOs::Linux, true, true, "ld.lld", vec!["-mcpu=generic".into()],
                vec!["-lpthread".into(), "-ldl".into(), "-lm".into()],
            ),
            "riscv64-unknown-linux-gnu" => (
                TargetOs::Linux, true, true, "ld.lld", vec!["-march=rv64gc".into(), "-mabi=lp64d".into()],
                vec!["-lpthread".into(), "-ldl".into(), "-lm".into()],
            ),
            "x86_64-pc-windows-gnu" => (
                TargetOs::Windows, true, true, "lld-link", vec!["-march=x86-64-v2".into()],
                vec!["-lkernel32".into(), "-lsynchronization".into(), "-lbcrypt".into()],
            ),
            "aarch64-apple-darwin" | "x86_64-apple-darwin" => (
                TargetOs::MacOs, true, true, "ld64.lld", Vec::new(), vec!["-lSystem".into()],
            ),
            "aarch64-apple-ios" => (
                TargetOs::Ios, true, true, "ld64.lld", Vec::new(), vec!["-lSystem".into()],
            ),
            "aarch64-linux-android" => (
                TargetOs::Android, true, true, "ld.lld", Vec::new(), vec!["-llog".into(), "-ldl".into(), "-lm".into()],
            ),
            "wasm32-wasip2" | "wasm32-wasi" => (
                TargetOs::Wasi, false, true, "wasm-ld", vec!["-msimd128".into()], Vec::new(),
            ),
            other => return Err(format!("unsupported target triple `{other}`")),
        };

        if mode == BuildMode::Dev && is_host {
            cpu_flags.clear();
        }
        Ok(Self {
            triple: triple.to_string(), is_host, os, requires_pic,
            supports_thin_lto: os == TargetOs::Linux && mode == BuildMode::Release,
            supports_gc_sections: supports_gc, linker_flavor,
            default_cpu_flags: cpu_flags, default_link_libs: link_libs,
        })
    }
}

/// Deterministic C/MLIR-safe symbol mangling for a `HirFunction`.
pub fn mangle_fn_name(func: &HirFunction) -> String {
    mangle_qualified_name(&func.qualified_name, func.module_path.is_empty())
}

pub fn mangle_qualified_name(qualified: &str, no_module: bool) -> String {
    let mut out = String::with_capacity(qualified.len() + 8);
    if no_module { out.push_str("vuro_fn__"); }
    let mut chars = qualified.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ':' && chars.peek() == Some(&':') { chars.next(); out.push_str("__"); }
        else if c.is_ascii_alphanumeric() || c == '_' { out.push(c); }
        else { out.push('_'); }
    }
    out
}

#[inline]
pub fn is_opaque_handle_type(ty: &HirType) -> bool {
    matches!(ty, HirType::SoaTable(_) | HirType::Pool(_) | HirType::Arena | HirType::ReuseToken)
}

#[inline]
pub fn param_is_by_ptr(ty: &HirType, is_inout: bool) -> bool {
    is_inout && !is_opaque_handle_type(ty)
}

#[inline]
pub fn is_memref_scalar(ty: &HirType) -> bool {
    matches!(
        ty,
        HirType::I32 | HirType::I64 | HirType::U32 | HirType::U64 | HirType::F32 | HirType::F64
            | HirType::Bool | HirType::Handle(_)
    )
}

pub fn mlir_type(ty: &HirType, structs: &[StructLayout]) -> String {
    match ty {
        HirType::I32 | HirType::U32 => "i32".into(),
        HirType::I64 | HirType::U64 | HirType::Handle(_) => "i64".into(),
        HirType::F32 => "f32".into(),
        HirType::F64 => "f64".into(),
        HirType::Bool => "i1".into(),
        HirType::Void => "none".into(),
        HirType::SoaTable(_) | HirType::Pool(_) | HirType::Arena | HirType::ReuseToken => "!llvm.ptr".into(),
        HirType::Str | HirType::Slice(_) => "!llvm.struct<(ptr, i64)>".into(),
        HirType::Struct(sid) => mlir_struct_type(*sid, structs),
        HirType::Option(inner) => format!("!llvm.struct<(i1, {})>", mlir_llvm_field_type(inner, structs)),
    }
}

pub fn mlir_llvm_field_type(ty: &HirType, structs: &[StructLayout]) -> String {
    match ty {
        HirType::SoaTable(_) | HirType::Pool(_) | HirType::Arena | HirType::ReuseToken => "ptr".into(),
        HirType::Str | HirType::Slice(_) => "struct<(ptr, i64)>".into(),
        HirType::Struct(sid) => format!("struct<({})>", mlir_struct_fields(*sid, structs)),
        HirType::Option(inner) => format!("struct<(i1, {})>", mlir_llvm_field_type(inner, structs)),
        HirType::Void => "i8".into(),
        other => mlir_type(other, structs),
    }
}

pub fn mlir_struct_type(struct_id: u32, structs: &[StructLayout]) -> String {
    format!("!llvm.struct<({})>", mlir_struct_fields(struct_id, structs))
}

fn mlir_struct_fields(struct_id: u32, structs: &[StructLayout]) -> String {
    let Some(st) = structs.get(struct_id as usize) else { return "i8".into(); };
    if st.fields.is_empty() { return "i8".into(); }
    st.fields.iter().map(|f| mlir_llvm_field_type(&f.ty, structs)).collect::<Vec<_>>().join(", ")
}

pub fn mlir_col_memref_elem_type(ty: &HirType) -> &'static str {
    match ty {
        HirType::F32 => "f32",
        HirType::F64 => "f64",
        HirType::I32 | HirType::U32 => "i32",
        HirType::I64 | HirType::U64 | HirType::Handle(_) => "i64",
        HirType::Bool => "i8",
        _ => "i64",
    }
}

pub fn fmt_mlir_float(bits: u64, is_f32: bool) -> String {
    let v = f64::from_bits(bits);
    let s = if is_f32 {
        let vf = v as f32;
        if !vf.is_finite() { return format!("0x{:016X}", (vf as f64).to_bits()); }
        format!("{vf:?}")
    } else {
        if !v.is_finite() { return format!("0x{:016X}", v.to_bits()); }
        format!("{v:?}")
    };
    if s.contains('.') { return s; }
    if let Some(pos) = s.find(['e', 'E']) { format!("{}.0{}", &s[..pos], &s[pos..]) } else { format!("{s}.0") }
}

/// Shared MLIR 20.1.2 `arith` binary instruction formatter for CPU, columnar, and GPU emitters.
pub fn fmt_binary_inst(op: HirBinOp, lhs_ty: &HirType, lv: &str, rv: &str, structs: &[StructLayout]) -> String {
    let mt = mlir_type(lhs_ty, structs);
    if lhs_ty.is_float() {
        return match op {
            HirBinOp::Add => format!("arith.addf {lv}, {rv} : {mt}"),
            HirBinOp::Sub => format!("arith.subf {lv}, {rv} : {mt}"),
            HirBinOp::Mul => format!("arith.mulf {lv}, {rv} : {mt}"),
            HirBinOp::Div => format!("arith.divf {lv}, {rv} : {mt}"),
            HirBinOp::Mod => format!("arith.remf {lv}, {rv} : {mt}"),
            HirBinOp::Eq => format!("arith.cmpf oeq, {lv}, {rv} : {mt}"),
            HirBinOp::Ne => format!("arith.cmpf une, {lv}, {rv} : {mt}"),
            HirBinOp::Lt => format!("arith.cmpf olt, {lv}, {rv} : {mt}"),
            HirBinOp::Le => format!("arith.cmpf ole, {lv}, {rv} : {mt}"),
            HirBinOp::Gt => format!("arith.cmpf ogt, {lv}, {rv} : {mt}"),
            HirBinOp::Ge => format!("arith.cmpf oge, {lv}, {rv} : {mt}"),
            _ => format!("arith.addf {lv}, {rv} : {mt}"),
        };
    }
    if *lhs_ty == HirType::Bool {
        return match op {
            HirBinOp::And | HirBinOp::BitAnd => format!("arith.andi {lv}, {rv} : i1"),
            HirBinOp::Or | HirBinOp::BitOr => format!("arith.ori {lv}, {rv} : i1"),
            HirBinOp::BitXor | HirBinOp::Ne => format!("arith.xori {lv}, {rv} : i1"),
            HirBinOp::Eq => format!("arith.cmpi eq, {lv}, {rv} : i1"),
            _ => format!("arith.andi {lv}, {rv} : i1"),
        };
    }
    let s = lhs_ty.is_signed_int();
    match op {
        HirBinOp::Add => format!("arith.addi {lv}, {rv} : {mt}"),
        HirBinOp::Sub => format!("arith.subi {lv}, {rv} : {mt}"),
        HirBinOp::Mul => format!("arith.muli {lv}, {rv} : {mt}"),
        HirBinOp::Div => format!("{} {lv}, {rv} : {mt}", if s { "arith.divsi" } else { "arith.divui" }),
        HirBinOp::Mod => format!("{} {lv}, {rv} : {mt}", if s { "arith.remsi" } else { "arith.remui" }),
        HirBinOp::BitAnd | HirBinOp::And => format!("arith.andi {lv}, {rv} : {mt}"),
        HirBinOp::BitOr | HirBinOp::Or => format!("arith.ori {lv}, {rv} : {mt}"),
        HirBinOp::BitXor => format!("arith.xori {lv}, {rv} : {mt}"),
        HirBinOp::Shl => format!("arith.shli {lv}, {rv} : {mt}"),
        HirBinOp::Shr => format!("{} {lv}, {rv} : {mt}", if s { "arith.shrsi" } else { "arith.shrui" }),
        HirBinOp::Eq => format!("arith.cmpi eq, {lv}, {rv} : {mt}"),
        HirBinOp::Ne => format!("arith.cmpi ne, {lv}, {rv} : {mt}"),
        HirBinOp::Lt => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "slt" } else { "ult" }),
        HirBinOp::Le => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sle" } else { "ule" }),
        HirBinOp::Gt => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sgt" } else { "ugt" }),
        HirBinOp::Ge => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sge" } else { "uge" }),
    }
}

/// Emits a unary MLIR `arith` instruction into `out` and returns the result SSA name.
pub fn emit_unary_inst(
    out: &mut String,
    op: HirUnaryOp,
    ty: &HirType,
    xv: &str,
    structs: &[StructLayout],
    indent: &str,
    mut fresh: impl FnMut(&str) -> String,
) -> String {
    use std::fmt::Write;
    let res = fresh("u");
    let mt = mlir_type(ty, structs);
    match op {
        HirUnaryOp::Neg if ty.is_float() => { writeln!(out, "{indent}{res} = arith.negf {xv} : {mt}").unwrap(); }
        HirUnaryOp::Neg => {
            let z = fresh("uz");
            writeln!(out, "{indent}{z} = arith.constant 0 : {mt}").unwrap();
            writeln!(out, "{indent}{res} = arith.subi {z}, {xv} : {mt}").unwrap();
        }
        HirUnaryOp::Not => {
            let t = fresh("ut");
            writeln!(out, "{indent}{t} = arith.constant true").unwrap();
            writeln!(out, "{indent}{res} = arith.xori {xv}, {t} : i1").unwrap();
        }
        HirUnaryOp::BitNot => {
            let m = fresh("um");
            writeln!(out, "{indent}{m} = arith.constant -1 : {mt}").unwrap();
            writeln!(out, "{indent}{res} = arith.xori {xv}, {m} : {mt}").unwrap();
        }
    }
    res
}
