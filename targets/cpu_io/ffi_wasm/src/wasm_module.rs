//! Binary WebAssembly Module Validator (`\0asm\x01\0\0\0`, LEB128 sections,
//! signatures, memories, exports, code bodies) and `clang --target=wasm32` driver.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{FfiWasmError, FfiWasmResult};

pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
pub const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmValType { I32, I64, F32, F64, V128, FuncRef, ExternRef }

impl WasmValType {
    fn from_byte(b: u8) -> FfiWasmResult<Self> {
        match b {
            0x7F => Ok(Self::I32), 0x7E => Ok(Self::I64), 0x7D => Ok(Self::F32), 0x7C => Ok(Self::F64),
            0x7B => Ok(Self::V128), 0x70 => Ok(Self::FuncRef), 0x6F => Ok(Self::ExternRef),
            _ => Err(FfiWasmError::WasmInvalid(format!("unknown valtype 0x{b:02x}"))),
        }
    }
    pub const fn to_byte(self) -> u8 {
        match self { Self::I32 => 0x7F, Self::I64 => 0x7E, Self::F32 => 0x7D, Self::F64 => 0x7C, Self::V128 => 0x7B, Self::FuncRef => 0x70, Self::ExternRef => 0x6F }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmFuncType { pub params: Vec<WasmValType>, pub results: Vec<WasmValType> }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmExportKind { Func, Table, Memory, Global }

impl WasmExportKind {
    fn from_byte(b: u8) -> FfiWasmResult<Self> {
        match b { 0 => Ok(Self::Func), 1 => Ok(Self::Table), 2 => Ok(Self::Memory), 3 => Ok(Self::Global), _ => Err(FfiWasmError::WasmInvalid(format!("bad export kind {b}"))) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmImport { pub module: String, pub name: String, pub kind: WasmExportKind }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmLimits { pub min: u32, pub max: Option<u32> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExport { pub name: String, pub kind: WasmExportKind, pub index: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWasmModule {
    pub version: u32,
    pub types: Vec<WasmFuncType>,
    pub imports: Vec<WasmImport>,
    pub defined_func_type_indices: Vec<u32>,
    pub imported_func_type_indices: Vec<u32>,
    pub memories: Vec<WasmLimits>,
    pub exports: Vec<WasmExport>,
    pub custom_sections: Vec<String>,
    pub data_segment_count: usize,
}

impl ValidatedWasmModule {
    pub fn has_export(&self, name: &str, kind: WasmExportKind) -> bool {
        self.exports.iter().any(|e| e.name == name && e.kind == kind)
    }
    pub fn exported_functions(&self) -> Vec<&str> {
        self.exports.iter().filter(|e| e.kind == WasmExportKind::Func).map(|e| e.name.as_str()).collect()
    }
    pub fn export_signature(&self, name: &str) -> Option<&WasmFuncType> {
        let idx = self.exports.iter().find(|e| e.name == name && e.kind == WasmExportKind::Func)?.index as usize;
        let imp = self.imported_func_type_indices.len();
        let tidx = if idx < imp { self.imported_func_type_indices[idx] } else { *self.defined_func_type_indices.get(idx - imp)? };
        self.types.get(tidx as usize)
    }
}

struct BinReader<'a> { bytes: &'a [u8], pos: usize }

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, pos: 0 } }
    fn remaining(&self) -> usize { self.bytes.len().saturating_sub(self.pos) }
    fn u8(&mut self) -> FfiWasmResult<u8> {
        let b = *self.bytes.get(self.pos).ok_or_else(|| FfiWasmError::WasmInvalid("unexpected EOF".into()))?;
        self.pos += 1; Ok(b)
    }
    fn slice(&mut self, n: usize) -> FfiWasmResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| FfiWasmError::WasmInvalid("len overflow".into()))?;
        if end > self.bytes.len() { return Err(FfiWasmError::WasmInvalid("truncated section".into())); }
        let s = &self.bytes[self.pos..end]; self.pos = end; Ok(s)
    }
    fn leb_u32(&mut self) -> FfiWasmResult<u32> {
        let (mut res, mut sh) = (0u32, 0u32);
        for _ in 0..5 {
            let b = self.u8()?;
            let lo = (b & 0x7F) as u32;
            if sh == 28 && lo > 0x0F { return Err(FfiWasmError::WasmInvalid("u32 LEB overflow".into())); }
            res |= lo << sh;
            if (b & 0x80) == 0 { return Ok(res); }
            sh += 7;
        }
        Err(FfiWasmError::WasmInvalid("LEB128 > 5 bytes".into()))
    }
    fn name(&mut self) -> FfiWasmResult<String> {
        let n = self.leb_u32()? as usize;
        std::str::from_utf8(self.slice(n)?).map(str::to_string).map_err(|_| FfiWasmError::WasmInvalid("non-UTF-8 name".into()))
    }
    fn limits(&mut self) -> FfiWasmResult<WasmLimits> {
        let f = self.u8()?;
        let min = self.leb_u32()?;
        let max = match f {
            0x00 => None,
            0x01 | 0x03 => {
                let m = self.leb_u32()?;
                if m < min { return Err(FfiWasmError::WasmInvalid("limits max < min".into())); }
                Some(m)
            }
            _ => return Err(FfiWasmError::WasmInvalid(format!("bad limits flag 0x{f:02x}"))),
        };
        Ok(WasmLimits { min, max })
    }
}

fn sec_rank(id: u8) -> FfiWasmResult<u8> {
    match id { 1..=9 => Ok(id), 12 => Ok(10), 10 => Ok(11), 11 => Ok(12), _ => Err(FfiWasmError::WasmInvalid(format!("unknown section {id}"))) }
}

pub fn validate_wasm_binary(bytes: &[u8]) -> FfiWasmResult<ValidatedWasmModule> {
    if bytes.len() < 8 || bytes[0..4] != WASM_MAGIC { return Err(FfiWasmError::WasmInvalid("bad \\0asm magic".into())); }
    if bytes[4..8] != WASM_VERSION_1 { return Err(FfiWasmError::WasmInvalid("unsupported wasm version".into())); }
    let mut r = BinReader { bytes, pos: 8 };
    let mut out = ValidatedWasmModule {
        version: 1, types: Vec::new(), imports: Vec::new(), defined_func_type_indices: Vec::new(),
        imported_func_type_indices: Vec::new(), memories: Vec::new(), exports: Vec::new(),
        custom_sections: Vec::new(), data_segment_count: 0,
    };
    let (mut last_rank, mut code_cnt, mut dc_decl, mut tbl_cnt, mut glob_cnt) = (0u8, 0usize, None::<usize>, 0u32, 0u32);

    while r.remaining() > 0 {
        let (sid, slen) = (r.u8()?, r.leb_u32()? as usize);
        let payload = r.slice(slen)?;
        if sid == 0 { out.custom_sections.push(BinReader::new(payload).name()?); continue; }
        let rank = sec_rank(sid)?;
        if rank <= last_rank { return Err(FfiWasmError::WasmInvalid(format!("out-of-order section {sid}"))); }
        last_rank = rank;
        let mut sr = BinReader::new(payload);
        match sid {
            1 => for _ in 0..sr.leb_u32()? {
                if sr.u8()? != 0x60 { return Err(FfiWasmError::WasmInvalid("expected 0x60 functype".into())); }
                let (mut params, mut results) = (Vec::new(), Vec::new());
                for _ in 0..sr.leb_u32()? { params.push(WasmValType::from_byte(sr.u8()?)?); }
                for _ in 0..sr.leb_u32()? { results.push(WasmValType::from_byte(sr.u8()?)?); }
                out.types.push(WasmFuncType { params, results });
            },
            2 => for _ in 0..sr.leb_u32()? {
                let (module, name, kind) = (sr.name()?, sr.name()?, WasmExportKind::from_byte(sr.u8()?)?);
                match kind {
                    WasmExportKind::Func => {
                        let ti = sr.leb_u32()?;
                        if (ti as usize) >= out.types.len() { return Err(FfiWasmError::WasmInvalid("import type OOB".into())); }
                        out.imported_func_type_indices.push(ti);
                    }
                    WasmExportKind::Table => { let _ = sr.u8()?; let _ = sr.limits()?; tbl_cnt += 1; }
                    WasmExportKind::Memory => out.memories.push(sr.limits()?),
                    WasmExportKind::Global => { let _ = WasmValType::from_byte(sr.u8()?)?; let _ = sr.u8()?; glob_cnt += 1; }
                }
                out.imports.push(WasmImport { module, name, kind });
            },
            3 => for _ in 0..sr.leb_u32()? {
                let ti = sr.leb_u32()?;
                if (ti as usize) >= out.types.len() { return Err(FfiWasmError::WasmInvalid("func type OOB".into())); }
                out.defined_func_type_indices.push(ti);
            },
            4 => tbl_cnt += sr.leb_u32()?,
            5 => for _ in 0..sr.leb_u32()? {
                let lim = sr.limits()?;
                if lim.min > 65_536 || lim.max.is_some_and(|m| m > 65_536) { return Err(FfiWasmError::WasmInvalid("mem pages > 65536".into())); }
                out.memories.push(lim);
            },
            6 => glob_cnt += sr.leb_u32()?,
            7 => {
                let tf = (out.imported_func_type_indices.len() + out.defined_func_type_indices.len()) as u32;
                for _ in 0..sr.leb_u32()? {
                    let (name, kind, index) = (sr.name()?, WasmExportKind::from_byte(sr.u8()?)?, sr.leb_u32()?);
                    let bnd = match kind { WasmExportKind::Func => tf, WasmExportKind::Table => tbl_cnt, WasmExportKind::Memory => out.memories.len() as u32, WasmExportKind::Global => glob_cnt };
                    if index >= bnd { return Err(FfiWasmError::WasmInvalid(format!("export '{name}' idx {index} >= {bnd}"))); }
                    out.exports.push(WasmExport { name, kind, index });
                }
            }
            8 => {
                let tf = (out.imported_func_type_indices.len() + out.defined_func_type_indices.len()) as u32;
                if sr.leb_u32()? >= tf { return Err(FfiWasmError::WasmInvalid("start func OOB".into())); }
            }
            12 => dc_decl = Some(sr.leb_u32()? as usize),
            10 => {
                code_cnt = sr.leb_u32()? as usize;
                for _ in 0..code_cnt {
                    let blen = sr.leb_u32()? as usize;
                    if sr.slice(blen)?.last().copied() != Some(0x0B) { return Err(FfiWasmError::WasmInvalid("code body missing 0x0B end".into())); }
                }
            }
            11 => out.data_segment_count = sr.leb_u32()? as usize,
            _ => {}
        }
    }
    if code_cnt != out.defined_func_type_indices.len() { return Err(FfiWasmError::WasmInvalid("code/func count mismatch".into())); }
    if dc_decl.is_some_and(|dc| dc != out.data_segment_count) { return Err(FfiWasmError::WasmInvalid("DataCount mismatch".into())); }
    Ok(out)
}

fn push_leb(out: &mut Vec<u8>, mut v: u32) {
    loop { let mut b = (v & 0x7F) as u8; v >>= 7; if v != 0 { b |= 0x80; } out.push(b); if v == 0 { break; } }
}

fn push_sec(out: &mut Vec<u8>, id: u8, payload: &[u8]) { out.push(id); push_leb(out, payload.len() as u32); out.extend_from_slice(payload); }

pub fn build_minimal_wasm_module(funcs: &[(&str, Vec<WasmValType>, Vec<WasmValType>, Vec<u8>)]) -> Vec<u8> {
    let mut bin = [WASM_MAGIC, WASM_VERSION_1].concat();
    let (mut st, mut sf, mut se, mut sc) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    push_leb(&mut st, funcs.len() as u32);
    push_leb(&mut sf, funcs.len() as u32);
    push_leb(&mut se, (funcs.len() + 1) as u32);
    push_leb(&mut se, 6); se.extend_from_slice(b"memory"); se.extend_from_slice(&[0x02, 0x00]);
    push_leb(&mut sc, funcs.len() as u32);
    for (i, (name, ps, rs, ops)) in funcs.iter().enumerate() {
        st.push(0x60); push_leb(&mut st, ps.len() as u32); for p in ps { st.push(p.to_byte()); }
        push_leb(&mut st, rs.len() as u32); for r in rs { st.push(r.to_byte()); }
        push_leb(&mut sf, i as u32);
        push_leb(&mut se, name.len() as u32); se.extend_from_slice(name.as_bytes()); se.push(0x00); push_leb(&mut se, i as u32);
        let mut body = vec![0u8]; body.extend_from_slice(ops); body.push(0x0B);
        push_leb(&mut sc, body.len() as u32); sc.extend_from_slice(&body);
    }
    push_sec(&mut bin, 1, &st); push_sec(&mut bin, 3, &sf); push_sec(&mut bin, 5, &[1, 0x00, 1]);
    push_sec(&mut bin, 7, &se); push_sec(&mut bin, 10, &sc);
    bin
}

pub fn find_wasm32_toolchain() -> Option<(PathBuf, PathBuf)> {
    for (cc, ld_dir) in [("/usr/lib/llvm-20/bin/clang-20", "/usr/lib/llvm-20/bin"), ("clang-20", "/usr/lib/llvm-20/bin"), ("clang", "/usr/bin")] {
        let has_ld = Path::new(ld_dir).join("wasm-ld").exists() || Command::new("wasm-ld").arg("--version").output().is_ok_and(|o| o.status.success());
        if has_ld && Command::new(cc).arg("--version").output().is_ok_and(|o| o.status.success()) {
            return Some((PathBuf::from(cc), PathBuf::from(ld_dir)));
        }
    }
    None
}

pub fn compile_c_to_wasm32(c_source: &str, include_dirs: &[&Path], out_wasm: &Path) -> FfiWasmResult<(Vec<u8>, ValidatedWasmModule)> {
    let (cc, ld_dir) = find_wasm32_toolchain().ok_or_else(|| FfiWasmError::Toolchain("wasm32 clang/wasm-ld not found".into()))?;
    let c_path = out_wasm.with_extension("c");
    std::fs::write(&c_path, c_source).map_err(|e| FfiWasmError::Toolchain(format!("write C: {e}")))?;
    let mut cmd = Command::new(&cc);
    cmd.env("PATH", format!("{}:{}", ld_dir.display(), std::env::var("PATH").unwrap_or_default()))
        .args(["--target=wasm32", "-std=c11", "-O2", "-nostdlib", "-ffreestanding", "-Wall", "-Wextra", "-Werror", "-Wl,--no-entry", "-Wl,--export-all"]);
    for inc in include_dirs { cmd.arg("-I").arg(inc); }
    let out = cmd.arg(&c_path).arg("-o").arg(out_wasm).output().map_err(|e| FfiWasmError::Toolchain(format!("exec clang: {e}")))?;
    let _ = std::fs::remove_file(&c_path);
    if !out.status.success() { return Err(FfiWasmError::Toolchain(format!("wasm32 compile failed:\n{}", String::from_utf8_lossy(&out.stderr)))); }
    let bytes = std::fs::read(out_wasm).map_err(|e| FfiWasmError::Toolchain(format!("read wasm: {e}")))?;
    let parsed = validate_wasm_binary(&bytes)?;
    Ok((bytes, parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_and_validator_positive_and_negative() {
        let bin = build_minimal_wasm_module(&[("add_i32", vec![WasmValType::I32, WasmValType::I32], vec![WasmValType::I32], vec![0x20, 0x00, 0x20, 0x01, 0x6A])]);
        let m = validate_wasm_binary(&bin).unwrap();
        assert!(m.has_export("memory", WasmExportKind::Memory) && m.has_export("add_i32", WasmExportKind::Func));
        assert_eq!(m.export_signature("add_i32").unwrap().results, vec![WasmValType::I32]);
        let mut bad = bin.clone(); bad[0] = 0xFF; assert!(validate_wasm_binary(&bad).is_err());
        let mut bad_v = bin.clone(); bad_v[4] = 2; assert!(validate_wasm_binary(&bad_v).is_err());
        let mut bad_e = bin; *bad_e.last_mut().unwrap() = 0; assert!(validate_wasm_binary(&bad_e).is_err());
    }
}
