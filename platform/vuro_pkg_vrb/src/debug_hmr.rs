// SPDX-License-Identifier: Apache-2.0
//! SourceMap v3 (Base64-VLQ) codec, compact DWARF-inspired delta line table (`VDWF` v1),
//! debug section framing, and deterministic caching incremental HMR repack builder.
//!
//! `CompactDwarfLineTable` models a compact ULEB128/SLEB128 delta line program for `.vrb`
//! `(pc -> file:line:col)` symbol lookups rather than a full ELF/Mach-O DWARF5 DIE parser.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;
use vuro_v14_core::types::escape_json;

use crate::crypto::{b64_val, merkle_leaf_hash, merkle_root, sha256};
use crate::effects::EffectSet;
use crate::error::{fail, ErrorKind, PkgError};
use crate::lockfile::collect_package_files;
use crate::manifest::{load_manifest, PackageManifest};
use crate::vrb2::{encode_vrb2, TargetIsa, Vrb2BuildSpec, VRB_FLAG_HAS_DWARF, VRB_FLAG_HAS_SOURCEMAP};

const VLQ_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn dbg_err<T>(m: &str) -> Result<T, PkgError> { fail(ErrorKind::InvalidDebugSection, m, 0, "emit canonical debug metadata") }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation { pub file: String, pub line: u32, pub col: u32, pub symbol: Option<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMapping { pub pc: u32, pub file: String, pub line: u32, pub col: u32, pub symbol: Option<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
struct SmEntry { pc: u32, src_idx: u32, line0: u32, col0: u32, name_idx: Option<u32> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMapV3 { pub file: String, pub sources: Vec<String>, pub names: Vec<String>, entries: Vec<SmEntry> }

impl SourceMapV3 {
    pub fn from_mappings(generated_file: &str, mappings: &[SourceMapping]) -> Self {
        let mut sorted = mappings.to_vec();
        sorted.sort_by_key(|m| m.pc);
        let (mut sm, mut nm, mut sources, mut names, mut entries) = (BTreeMap::new(), BTreeMap::new(), Vec::new(), Vec::new(), Vec::with_capacity(sorted.len()));
        for m in sorted {
            let src_idx = *sm.entry(m.file.clone()).or_insert_with(|| { sources.push(m.file); sources.len() as u32 - 1 });
            let name_idx = m.symbol.map(|s| *nm.entry(s.clone()).or_insert_with(|| { names.push(s); names.len() as u32 - 1 }));
            entries.push(SmEntry { pc: m.pc, src_idx, line0: m.line.saturating_sub(1), col0: m.col.saturating_sub(1), name_idx });
        }
        Self { file: generated_file.into(), sources, names, entries }
    }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    pub fn encode_json(&self) -> Vec<u8> {
        let (mut vlq, mut p_pc, mut p_src, mut p_ln, mut p_col, mut p_nm) = (String::new(), 0i64, 0i64, 0i64, 0i64, 0i64);
        for (i, e) in self.entries.iter().enumerate() {
            if i > 0 { vlq.push(','); }
            for (cur, prev) in [(i64::from(e.pc), &mut p_pc), (i64::from(e.src_idx), &mut p_src), (i64::from(e.line0), &mut p_ln), (i64::from(e.col0), &mut p_col)] {
                encode_vlq(cur - *prev, &mut vlq);
                *prev = cur;
            }
            if let Some(ni) = e.name_idx { encode_vlq(i64::from(ni) - p_nm, &mut vlq); p_nm = i64::from(ni); }
        }
        let jarr = |xs: &[String]| xs.iter().map(|s| format!("\"{}\"", escape_json(s))).collect::<Vec<_>>().join(",");
        format!("{{\"version\":3,\"file\":\"{}\",\"sources\":[{}],\"names\":[{}],\"mappings\":\"{vlq}\"}}", escape_json(&self.file), jarr(&self.sources), jarr(&self.names)).into_bytes()
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, PkgError> {
        let text = std::str::from_utf8(bytes).map_err(|_| PkgError::new(ErrorKind::InvalidDebugSection, "non-UTF-8 SourceMap", 0, ""))?;
        let mut p = JsonScan { raw: text.as_bytes(), pos: 0 };
        p.expect(b'{')?;
        let (mut ver, mut file, mut sources, mut names, mut mappings) = (None, None, None, None, None);
        if p.next_non_ws() != Some(b'}') {
            loop {
                let k = p.str()?;
                p.expect(b':')?;
                match k.as_str() {
                    "version" => ver = Some(p.u32()?), "file" => file = Some(p.str()?),
                    "sources" => sources = Some(p.str_arr()?), "names" => names = Some(p.str_arr()?),
                    "mappings" => mappings = Some(p.str()?), _ => p.skip()?,
                }
                if p.next_non_ws() == Some(b',') { p.pos += 1; } else { break; }
            }
        }
        p.expect(b'}')?;
        if p.next_non_ws().is_some() { return dbg_err("trailing JSON after SourceMap"); }
        if ver != Some(3) { return dbg_err("SourceMap version must be 3"); }
        let sources = sources.ok_or_else(|| dbg_err::<()>("missing `sources`").unwrap_err())?;
        let names = names.unwrap_or_default();
        let mappings = mappings.ok_or_else(|| dbg_err::<()>("missing `mappings`").unwrap_err())?;
        Ok(Self { file: file.unwrap_or_default(), entries: decode_vlq_mappings(&mappings, sources.len(), names.len())?, sources, names })
    }

    pub fn lookup(&self, pc: u32) -> Option<SourceLocation> {
        let e = &self.entries[self.entries.partition_point(|e| e.pc <= pc).checked_sub(1)?];
        Some(SourceLocation { file: self.sources[e.src_idx as usize].clone(), line: e.line0 + 1, col: e.col0 + 1, symbol: e.name_idx.map(|i| self.names[i as usize].clone()) })
    }
}

fn encode_vlq(value: i64, out: &mut String) {
    let mut v = if value < 0 { value.unsigned_abs().wrapping_shl(1) | 1 } else { (value as u64).wrapping_shl(1) };
    loop {
        let mut d = (v & 0x1f) as u8;
        v >>= 5;
        if v > 0 { d |= 0x20; }
        out.push(VLQ_CHARS[d as usize] as char);
        if v == 0 { break; }
    }
}

fn decode_vlq_one(b: &[u8], pos: &mut usize) -> Result<i64, PkgError> {
    let (mut res, mut shift) = (0u64, 0u32);
    loop {
        if *pos >= b.len() || shift >= 60 { return dbg_err("truncated/overflowing VLQ"); }
        let d = b64_val(b[*pos]).ok_or_else(|| dbg_err::<()>("bad VLQ char").unwrap_err())?;
        *pos += 1;
        res |= u64::from(d & 0x1f) << shift;
        if (d & 0x20) == 0 { let m = (res >> 1) as i64; return Ok(if (res & 1) == 1 { -m } else { m }); }
        shift += 5;
    }
}

fn decode_vlq_mappings(m: &str, src_len: usize, name_len: usize) -> Result<Vec<SmEntry>, PkgError> {
    let (b, mut pos, mut out) = (m.as_bytes(), 0usize, Vec::new());
    let (mut pc, mut src, mut ln0, mut col0, mut nm) = (0i64, 0i64, 0i64, 0i64, 0i64);
    while pos < b.len() {
        if b[pos] == b',' { pos += 1; continue; }
        if b[pos] == b';' { pc = 0; pos += 1; continue; }
        let mut f = Vec::with_capacity(5);
        while pos < b.len() && b[pos] != b',' && b[pos] != b';' { f.push(decode_vlq_one(b, &mut pos)?); }
        if f.len() != 4 && f.len() != 5 { return dbg_err("VLQ segment must have 4 or 5 fields"); }
        pc += f[0]; src += f[1]; ln0 += f[2]; col0 += f[3];
        let to_u = |v: i64, lim: Option<usize>| u32::try_from(v).ok().filter(|&x| lim.is_none_or(|l| (x as usize) < l)).ok_or_else(|| dbg_err::<()>("VLQ field out of range").unwrap_err());
        let name_idx = if f.len() == 5 { nm += f[4]; Some(to_u(nm, Some(name_len))?) } else { None };
        out.push(SmEntry { pc: to_u(pc, None)?, src_idx: to_u(src, Some(src_len))?, line0: to_u(ln0, None)?, col0: to_u(col0, None)?, name_idx });
    }
    out.sort_by_key(|e| e.pc);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DwarfRow { pc: u32, file_idx: u16, line: u32, col: u32 }

/// Compact ULEB128/SLEB128 delta-encoded line-number table (`VDWF` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactDwarfLineTable { pub files: Vec<String>, rows: Vec<DwarfRow> }

impl CompactDwarfLineTable {
    pub fn from_mappings(mappings: &[SourceMapping]) -> Result<Self, PkgError> {
        let mut sorted = mappings.to_vec();
        sorted.sort_by_key(|m| m.pc);
        let (mut fmap, mut files, mut rows) = (BTreeMap::new(), Vec::new(), Vec::with_capacity(sorted.len()));
        for m in sorted {
            let fi = match fmap.get(&m.file) {
                Some(&id) => id,
                None => {
                    let id = u16::try_from(files.len()).map_err(|_| dbg_err::<()>("too many VDWF files").unwrap_err())?;
                    fmap.insert(m.file.clone(), id); files.push(m.file); id
                }
            };
            rows.push(DwarfRow { pc: m.pc, file_idx: fi, line: m.line.max(1), col: m.col.max(1) });
        }
        Ok(Self { files, rows })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::from(*b"VDWF");
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(self.files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.rows.len() as u32).to_le_bytes());
        for f in &self.files { write_uleb(f.len() as u64, &mut out); out.extend_from_slice(f.as_bytes()); }
        let (mut p_pc, mut p_ln) = (0u32, 1i64);
        for r in &self.rows {
            write_uleb(u64::from(r.pc - p_pc), &mut out);
            write_sleb(i64::from(r.line) - p_ln, &mut out);
            write_uleb(u64::from(r.col), &mut out);
            write_uleb(u64::from(r.file_idx), &mut out);
            p_pc = r.pc; p_ln = i64::from(r.line);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, PkgError> {
        if b.len() < 12 || &b[0..4] != b"VDWF" || u16::from_le_bytes([b[4], b[5]]) != 1 { return dbg_err("invalid VDWF header"); }
        let (fc, rc, mut pos) = (usize::from(u16::from_le_bytes([b[6], b[7]])), u32::from_le_bytes(b[8..12].try_into().expect("4")) as usize, 12usize);
        let mut files = Vec::with_capacity(fc);
        for _ in 0..fc {
            let len = read_uleb(b, &mut pos)? as usize;
            let end = pos.checked_add(len).filter(|&e| e <= b.len()).ok_or_else(|| dbg_err::<()>("truncated VDWF file").unwrap_err())?;
            files.push(std::str::from_utf8(&b[pos..end]).map_err(|_| dbg_err::<()>("non-UTF-8 VDWF path").unwrap_err())?.into());
            pos = end;
        }
        let (mut pc, mut ln, mut rows) = (0u32, 1i64, Vec::with_capacity(rc.min(65536)));
        for _ in 0..rc {
            let adv = u32::try_from(read_uleb(b, &mut pos)?).map_err(|_| dbg_err::<()>("VDWF pc overflow").unwrap_err())?;
            pc = pc.checked_add(adv).ok_or_else(|| dbg_err::<()>("VDWF pc overflow").unwrap_err())?;
            ln = ln.checked_add(read_sleb(b, &mut pos)?).ok_or_else(|| dbg_err::<()>("VDWF line overflow").unwrap_err())?;
            let line = u32::try_from(ln).ok().filter(|&x| x >= 1).ok_or_else(|| dbg_err::<()>("invalid VDWF line").unwrap_err())?;
            let col = u32::try_from(read_uleb(b, &mut pos)?).map_err(|_| dbg_err::<()>("VDWF col overflow").unwrap_err())?;
            let fi = read_uleb(b, &mut pos)? as usize;
            if fi >= files.len() { return dbg_err("VDWF file index out of bounds"); }
            rows.push(DwarfRow { pc, file_idx: fi as u16, line, col });
        }
        if pos != b.len() { return dbg_err("trailing VDWF bytes"); }
        Ok(Self { files, rows })
    }

    pub fn lookup(&self, pc: u32) -> Option<SourceLocation> {
        let r = &self.rows[self.rows.partition_point(|r| r.pc <= pc).checked_sub(1)?];
        Some(SourceLocation { file: self.files[usize::from(r.file_idx)].clone(), line: r.line, col: r.col, symbol: None })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugSection { pub sourcemap: Option<SourceMapV3>, pub dwarf: Option<CompactDwarfLineTable> }

impl DebugSection {
    pub fn encode(&self) -> (u32, Vec<u8>) {
        match (&self.sourcemap, &self.dwarf) {
            (None, None) => (0, Vec::new()),
            (Some(sm), None) => (VRB_FLAG_HAS_SOURCEMAP, sm.encode_json()),
            (None, Some(dw)) => (VRB_FLAG_HAS_DWARF, dw.encode()),
            (Some(sm), Some(dw)) => {
                let (sb, db) = (sm.encode_json(), dw.encode());
                let mut out = Vec::from(*b"VDBG");
                out.extend_from_slice(&(sb.len() as u32).to_le_bytes()); out.extend_from_slice(&sb);
                out.extend_from_slice(&(db.len() as u32).to_le_bytes()); out.extend_from_slice(&db);
                (VRB_FLAG_HAS_SOURCEMAP | VRB_FLAG_HAS_DWARF, out)
            }
        }
    }

    pub fn decode(flags: u32, b: &[u8]) -> Result<Self, PkgError> {
        match ((flags & VRB_FLAG_HAS_SOURCEMAP) != 0, (flags & VRB_FLAG_HAS_DWARF) != 0) {
            (false, false) if b.is_empty() => Ok(Self::default()),
            (true, false) => Ok(Self { sourcemap: Some(SourceMapV3::decode_json(b)?), dwarf: None }),
            (false, true) => Ok(Self { sourcemap: None, dwarf: Some(CompactDwarfLineTable::decode(b)?) }),
            (true, true) => {
                if b.len() < 12 || &b[0..4] != b"VDBG" { return dbg_err("invalid VDBG bundle"); }
                let sl = u32::from_le_bytes(b[4..8].try_into().expect("4")) as usize;
                let se = 8usize.checked_add(sl).filter(|&e| e + 4 <= b.len()).ok_or_else(|| dbg_err::<()>("truncated VDBG sm").unwrap_err())?;
                let dl = u32::from_le_bytes(b[se..se + 4].try_into().expect("4")) as usize;
                if (se + 4).checked_add(dl) != Some(b.len()) { return dbg_err("invalid VDBG dwarf length"); }
                Ok(Self { sourcemap: Some(SourceMapV3::decode_json(&b[8..se])?), dwarf: Some(CompactDwarfLineTable::decode(&b[se + 4..])?) })
            }
            _ => dbg_err("debug flags disagree with payload"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HmrPatch {
    pub prev_merkle_root: [u8; 32], pub next_merkle_root: [u8; 32],
    pub removed_modules: Vec<String>, pub updated_modules: Vec<(String, u32, Vec<u8>)>,
}

impl HmrPatch {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::from(*b"VHMR");
        out.extend_from_slice(&self.prev_merkle_root);
        out.extend_from_slice(&self.next_merkle_root);
        out.extend_from_slice(&(self.removed_modules.len() as u32).to_le_bytes());
        for n in &self.removed_modules { out.extend_from_slice(&(n.len() as u32).to_le_bytes()); out.extend_from_slice(n.as_bytes()); }
        out.extend_from_slice(&(self.updated_modules.len() as u32).to_le_bytes());
        for (n, off, chunk) in &self.updated_modules {
            out.extend_from_slice(&(n.len() as u32).to_le_bytes()); out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(&off.to_le_bytes()); out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct BuildOutput {
    pub vrb_bytes: Vec<u8>, pub merkle_root: [u8; 32], pub module_offsets: BTreeMap<String, u32>,
    pub module_count: usize, pub recompiled_modules: usize, pub reused_modules: usize,
    pub elapsed_us: u64, pub elapsed_ms: f64, pub patch: Option<HmrPatch>,
}

#[derive(Clone)]
struct CachedMod { sha: [u8; 32], leaf: [u8; 32], chunk: Vec<u8>, maps: Vec<SourceMapping> }

/// Deterministic caching incremental `.vrb` (`VRB2`) packer emitting `VHMR` delta patches.
pub struct IncrementalPacker {
    isa: TargetIsa, signing_seed: Option<[u8; 32]>, include_sm: bool, include_dw: bool,
    cache: BTreeMap<String, CachedMod>, last_root: Option<[u8; 32]>,
}

impl IncrementalPacker {
    pub fn new(isa: TargetIsa, signing_seed: Option<[u8; 32]>, include_sourcemap: bool, include_dwarf: bool) -> Self {
        Self { isa, signing_seed, include_sm: include_sourcemap, include_dw: include_dwarf, cache: BTreeMap::new(), last_root: None }
    }

    pub fn pack_dir(&mut self, dir: &Path, eff_override: Option<EffectSet>) -> Result<BuildOutput, PkgError> {
        let start = Instant::now();
        let m = load_manifest(&dir.join("vuro.toml"))?;
        let files = collect_package_files(dir)?;
        self.pack_timed(&m, eff_override.unwrap_or(m.package.effects), &files, start)
    }

    pub fn pack_map(&mut self, m: &PackageManifest, eff: EffectSet, files: &BTreeMap<String, Vec<u8>>) -> Result<BuildOutput, PkgError> {
        self.pack_timed(m, eff, files, Instant::now())
    }

    fn pack_timed(&mut self, m: &PackageManifest, eff: EffectSet, files: &BTreeMap<String, Vec<u8>>, start: Instant) -> Result<BuildOutput, PkgError> {
        let live: BTreeSet<&str> = files.keys().map(String::as_str).collect();
        let mut removed = Vec::new();
        self.cache.retain(|k, _| { let keep = live.contains(k.as_str()); if !keep { removed.push(k.clone()); } keep });
        let (mut changed, mut recompiled, mut reused) = (BTreeSet::new(), 0usize, 0usize);
        for (path, bytes) in files {
            let digest = sha256(bytes);
            if self.cache.get(path).is_some_and(|c| c.sha == digest) { reused += 1; }
            else { self.cache.insert(path.clone(), compile_chunk(path, bytes, digest)); changed.insert(path.clone()); recompiled += 1; }
        }
        let (mut leaves, mut payload, mut offsets, mut maps, mut updated) = (Vec::with_capacity(self.cache.len()), Vec::from(*b"VMOD"), BTreeMap::new(), Vec::new(), Vec::new());
        payload.extend_from_slice(&(self.cache.len() as u32).to_le_bytes());
        for (path, c) in &self.cache {
            leaves.push(c.leaf);
            let base = payload.len() as u32;
            offsets.insert(path.clone(), base);
            payload.extend_from_slice(&c.chunk);
            if self.include_sm || self.include_dw {
                maps.extend(c.maps.iter().map(|s| SourceMapping { pc: base.saturating_add(s.pc), ..s.clone() }));
            }
            if changed.contains(path) { updated.push((path.clone(), base, c.chunk.clone())); }
        }
        let root_hash = merkle_root(&leaves);
        let debug = DebugSection {
            sourcemap: self.include_sm.then(|| SourceMapV3::from_mappings(&format!("{}.vrb", m.package.name), &maps)),
            dwarf: self.include_dw.then(|| CompactDwarfLineTable::from_mappings(&maps)).transpose()?,
        };
        let (debug_flags, debug_bytes) = debug.encode();
        let meta = format!(
            "{{\"name\":\"{}\",\"version\":\"{}\",\"license\":\"{}\",\"entry\":\"{}\",\"target_isa\":\"{}\",\"effects\":\"{}\"}}",
            escape_json(&m.package.name), m.package.version, escape_json(&m.package.license), escape_json(&m.package.entry), self.isa, eff.canonical_attestation_str()
        ).into_bytes();
        let vrb_bytes = encode_vrb2(&Vrb2BuildSpec {
            target_isa: self.isa, debug_flags, effects: eff, merkle_root: root_hash,
            payload: &payload, metadata: &meta, sourcemap: &debug_bytes, signing_seed: self.signing_seed.as_ref(),
        })?;
        let patch = self.last_root.map(|prev| HmrPatch { prev_merkle_root: prev, next_merkle_root: root_hash, removed_modules: removed, updated_modules: updated });
        self.last_root = Some(root_hash);
        let dt = start.elapsed();
        Ok(BuildOutput { vrb_bytes, merkle_root: root_hash, module_offsets: offsets, module_count: self.cache.len(), recompiled_modules: recompiled, reused_modules: reused, elapsed_us: dt.as_micros() as u64, elapsed_ms: dt.as_secs_f64() * 1000.0, patch })
    }
}

fn compile_chunk(rel: &str, bytes: &[u8], sha: [u8; 32]) -> CachedMod {
    let pb = rel.as_bytes();
    let mut chunk = Vec::with_capacity(42 + pb.len() + bytes.len());
    chunk.extend_from_slice(b"VBC1");
    chunk.extend_from_slice(&(pb.len() as u16).to_le_bytes());
    chunk.extend_from_slice(pb);
    chunk.extend_from_slice(&sha);
    let (count_pos, mut ops, mut maps) = (chunk.len(), 0u32, Vec::new());
    chunk.extend_from_slice(&0u32.to_le_bytes());
    if let Ok(text) = std::str::from_utf8(bytes) {
        for (idx, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.is_empty() || t.starts_with("//") || t.starts_with('#') { continue; }
            let symbol = t.strip_prefix("fn ").and_then(|r| r.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next()).filter(|s| !s.is_empty()).map(str::to_string);
            maps.push(SourceMapping { pc: chunk.len() as u32, file: rel.into(), line: (idx + 1) as u32, col: (line.len() - t.len() + 1) as u32, symbol });
            chunk.push(0x10);
            chunk.extend_from_slice(&sha256(t.as_bytes())[0..7]);
            ops += 1;
        }
    } else {
        chunk.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        chunk.extend_from_slice(bytes);
    }
    chunk[count_pos..count_pos + 4].copy_from_slice(&ops.to_le_bytes());
    CachedMod { sha, leaf: merkle_leaf_hash(rel, bytes), chunk, maps }
}

fn write_uleb(mut v: u64, out: &mut Vec<u8>) {
    loop { let mut b = (v & 0x7f) as u8; v >>= 7; if v != 0 { b |= 0x80; } out.push(b); if v == 0 { break; } }
}
fn write_sleb(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        let sign = (b & 0x40) != 0;
        v >>= 7;
        if (v == 0 && !sign) || (v == -1 && sign) { out.push(b); break; }
        out.push(b | 0x80);
    }
}
fn read_uleb(bytes: &[u8], pos: &mut usize) -> Result<u64, PkgError> {
    let (mut val, mut shift) = (0u64, 0u32);
    loop {
        if *pos >= bytes.len() || shift >= 64 { return dbg_err("bad ULEB128"); }
        let b = bytes[*pos]; *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 { return Ok(val); }
        shift += 7;
    }
}
fn read_sleb(bytes: &[u8], pos: &mut usize) -> Result<i64, PkgError> {
    let (mut val, mut shift) = (0i64, 0u32);
    loop {
        if *pos >= bytes.len() || shift >= 64 { return dbg_err("bad SLEB128"); }
        let b = bytes[*pos]; *pos += 1;
        val |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 { val |= !0i64 << shift; }
            return Ok(val);
        }
    }
}

struct JsonScan<'a> { raw: &'a [u8], pos: usize }
impl<'a> JsonScan<'a> {
    fn next_non_ws(&mut self) -> Option<u8> {
        while self.pos < self.raw.len() && self.raw[self.pos].is_ascii_whitespace() { self.pos += 1; }
        self.raw.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), PkgError> {
        if self.next_non_ws() == Some(b) { self.pos += 1; Ok(()) } else { dbg_err("unexpected JSON token") }
    }
    fn u32(&mut self) -> Result<u32, PkgError> {
        let _ = self.next_non_ws();
        let s = self.pos;
        while self.pos < self.raw.len() && self.raw[self.pos].is_ascii_digit() { self.pos += 1; }
        std::str::from_utf8(&self.raw[s..self.pos]).ok().and_then(|x| x.parse().ok()).ok_or_else(|| dbg_err::<()>("bad JSON int").unwrap_err())
    }
    fn str(&mut self) -> Result<String, PkgError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.raw.len() {
            let b = self.raw[self.pos]; self.pos += 1;
            if b == b'"' { return Ok(out); }
            if b == b'\\' {
                let esc = *self.raw.get(self.pos).ok_or_else(|| dbg_err::<()>("truncated JSON escape").unwrap_err())?;
                self.pos += 1;
                out.push(match esc { b'"' => '"', b'\\' => '\\', b'/' => '/', b'n' => '\n', b'r' => '\r', b't' => '\t', _ => return dbg_err("bad JSON escape") });
            } else {
                let ch = std::str::from_utf8(&self.raw[self.pos - 1..]).map_err(|_| dbg_err::<()>("bad UTF-8").unwrap_err())?.chars().next().expect("char");
                out.push(ch); self.pos += ch.len_utf8() - 1;
            }
        }
        dbg_err("unterminated JSON string")
    }
    fn str_arr(&mut self) -> Result<Vec<String>, PkgError> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        if self.next_non_ws() != Some(b']') {
            loop { out.push(self.str()?); if self.next_non_ws() == Some(b',') { self.pos += 1; } else { break; } }
        }
        self.expect(b']')?;
        Ok(out)
    }
    fn skip(&mut self) -> Result<(), PkgError> {
        match self.next_non_ws() {
            Some(b'"') => { let _ = self.str()?; Ok(()) }
            Some(b'[') => { self.pos += 1; if self.next_non_ws() != Some(b']') { loop { self.skip()?; if self.next_non_ws() == Some(b',') { self.pos += 1; } else { break; } } } self.expect(b']') }
            Some(b'{') => { self.pos += 1; if self.next_non_ws() != Some(b'}') { loop { let _ = self.str()?; self.expect(b':')?; self.skip()?; if self.next_non_ws() == Some(b',') { self.pos += 1; } else { break; } } } self.expect(b'}') }
            Some(_) => { while self.pos < self.raw.len() && !matches!(self.raw[self.pos], b',' | b'}' | b']') { self.pos += 1; } Ok(()) }
            None => dbg_err("unexpected JSON EOF"),
        }
    }
}
