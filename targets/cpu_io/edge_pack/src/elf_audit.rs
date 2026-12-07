//! Pure-Rust ELF64 & Mach-O64 Cold-Start Binary Layout and Section Auditor.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat { Elf64, MachO64, Unknown }

impl BinaryFormat {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Elf64 => "elf64", Self::MachO64 => "macho64", Self::Unknown => "unknown" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSummary { pub name: String, pub size: u64, pub flags: u64 }

#[derive(Debug, Clone)]
pub struct BinaryAudit {
    pub name: String,
    pub format: BinaryFormat,
    pub file_bytes: u64,
    pub text_bytes: u64,
    pub rodata_bytes: u64,
    pub data_bytes: u64,
    pub bss_bytes: u64,
    pub pt_load_segments: u32,
    pub mapped_file_pages_4k: u64,
    pub has_interp: bool,
    pub has_dynamic: bool,
    pub is_stripped: bool,
    pub sections: Vec<SectionSummary>,
    pub size_tool_output: Option<String>,
    pub readelf_sections_summary: Option<String>,
}

impl BinaryAudit {
    pub fn meets_edge_budget(&self, max_bytes: u64, require_no_interp: bool) -> bool {
        self.file_bytes <= max_bytes && self.is_stripped && (!require_no_interp || !self.has_interp)
    }

    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(512);
        let _ = write!(
            s,
            "{{\"name\":\"{}\",\"format\":\"{}\",\"file_bytes\":{},\"text_bytes\":{},\
             \"rodata_bytes\":{},\"data_bytes\":{},\"bss_bytes\":{},\"pt_load_segments\":{},\
             \"mapped_file_pages_4k\":{},\"has_interp\":{},\"has_dynamic\":{},\"is_stripped\":{},\
             \"section_count\":{}",
            json_escape(&self.name), self.format.as_str(), self.file_bytes, self.text_bytes,
            self.rodata_bytes, self.data_bytes, self.bss_bytes, self.pt_load_segments,
            self.mapped_file_pages_4k, self.has_interp, self.has_dynamic, self.is_stripped,
            self.sections.len(),
        );
        if let Some(sz) = &self.size_tool_output {
            let _ = write!(s, ",\"size_output\":\"{}\"", json_escape(sz));
        }
        s.push('}');
        s
    }
}

pub fn audit_binary(path: &Path) -> Result<BinaryAudit, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("binary").to_string();
    let mut audit = parse_binary_bytes(&name, &bytes)?;
    let pstr = path.to_string_lossy();
    audit.size_tool_output = run_tool("size", &[pstr.as_ref()]);
    if audit.format == BinaryFormat::Elf64 {
        audit.readelf_sections_summary = run_tool("readelf", &["-S", "-W", pstr.as_ref()]);
    }
    Ok(audit)
}

pub fn parse_binary_bytes(name: &str, data: &[u8]) -> Result<BinaryAudit, String> {
    if data.len() >= 64 && &data[0..4] == b"\x7fELF" && data[4] == 2 && data[5] == 1 {
        return parse_elf64_le(name, data);
    }
    if data.len() >= 32 && &data[0..4] == &[0xcf, 0xfa, 0xed, 0xfe] {
        return parse_macho64_le(name, data);
    }
    Ok(BinaryAudit {
        name: name.to_string(), format: BinaryFormat::Unknown, file_bytes: data.len() as u64,
        text_bytes: 0, rodata_bytes: 0, data_bytes: 0, bss_bytes: 0, pt_load_segments: 0,
        mapped_file_pages_4k: ((data.len() as u64) + 4095) / 4096,
        has_interp: false, has_dynamic: false, is_stripped: false,
        sections: Vec::new(), size_tool_output: None, readelf_sections_summary: None,
    })
}

fn parse_elf64_le(name: &str, b: &[u8]) -> Result<BinaryAudit, String> {
    let (e_phoff, e_shoff) = (u64_le(b, 32)? as usize, u64_le(b, 40)? as usize);
    let (e_phent, e_phnum) = (u16_le(b, 54)? as usize, u16_le(b, 56)? as usize);
    let (e_shent, e_shnum, e_shstr) = (u16_le(b, 58)? as usize, u16_le(b, 60)? as usize, u16_le(b, 62)? as usize);

    let (mut pt_load, mut mapped_pages, mut has_interp, mut has_dynamic) = (0u32, 0u64, false, false);
    for i in 0..e_phnum {
        let off = e_phoff.saturating_add(i.saturating_mul(e_phent));
        if e_phent < 56 || off + 56 > b.len() { break; }
        match u32_le(b, off)? {
            1 => { pt_load += 1; mapped_pages += (u64_le(b, off + 32)? + 4095) / 4096; }
            2 => has_dynamic = true,
            3 => has_interp = true,
            _ => {}
        }
    }

    let shstr: &[u8] = if e_shoff > 0 && e_shstr < e_shnum && e_shent >= 64 {
        let so = e_shoff + e_shstr * e_shent;
        if so + 64 <= b.len() {
            let (to, ts) = (u64_le(b, so + 24)? as usize, u64_le(b, so + 32)? as usize);
            b.get(to..to.saturating_add(ts)).unwrap_or(&[])
        } else { &[] }
    } else { &[] };

    let (mut text, mut rodata, mut data, mut bss) = (0u64, 0u64, 0u64, 0u64);
    let (mut has_symtab, mut has_debug, mut sections) = (false, false, Vec::new());
    if e_shoff > 0 && e_shent >= 64 {
        for i in 0..e_shnum {
            let off = e_shoff.saturating_add(i.saturating_mul(e_shent));
            if off + 64 > b.len() { break; }
            let (sh_name, sh_type, sh_flags, sh_size) =
                (u32_le(b, off)? as usize, u32_le(b, off + 4)?, u64_le(b, off + 8)?, u64_le(b, off + 32)?);
            let sname = read_cstr(shstr, sh_name);
            if sh_type == 2 || sname == ".symtab" { has_symtab = true; }
            if sname.starts_with(".debug_") { has_debug = true; }
            match sname.as_str() {
                ".text" => text += sh_size,
                ".rodata" => rodata += sh_size,
                ".data" => data += sh_size,
                ".bss" => bss += sh_size,
                _ => {}
            }
            if !sname.is_empty() { sections.push(SectionSummary { name: sname, size: sh_size, flags: sh_flags }); }
        }
    }

    Ok(BinaryAudit {
        name: name.to_string(), format: BinaryFormat::Elf64, file_bytes: b.len() as u64,
        text_bytes: text, rodata_bytes: rodata, data_bytes: data, bss_bytes: bss,
        pt_load_segments: pt_load, mapped_file_pages_4k: mapped_pages,
        has_interp, has_dynamic, is_stripped: !has_symtab && !has_debug,
        sections, size_tool_output: None, readelf_sections_summary: None,
    })
}

fn parse_macho64_le(name: &str, b: &[u8]) -> Result<BinaryAudit, String> {
    let ncmds = u32_le(b, 16)? as usize;
    let (mut off, mut text, mut data, mut bss, mut pt_load) = (32usize, 0u64, 0u64, 0u64, 0u32);
    let (mut has_interp, mut nlocalsym, mut saw_dysym, mut nsyms) = (false, 0u32, false, 0u32);
    let mut sections = Vec::new();

    for _ in 0..ncmds {
        if off + 8 > b.len() { break; }
        let (cmd, cmdsize) = (u32_le(b, off)?, u32_le(b, off + 4)? as usize);
        if cmdsize < 8 || off + cmdsize > b.len() { break; }
        match cmd {
            0x19 if cmdsize >= 72 => {
                let seg = read_cstr(&b[off + 8..off + 24], 0);
                let (vmsz, fsz) = (u64_le(b, off + 32)?, u64_le(b, off + 48)?);
                if seg != "__PAGEZERO" { pt_load += 1; }
                if seg == "__TEXT" { text += fsz; }
                else if seg.starts_with("__DATA") { data += fsz; bss += vmsz.saturating_sub(fsz); }
                sections.push(SectionSummary { name: seg, size: vmsz, flags: 0 });
            }
            0x02 if cmdsize >= 24 => { nsyms = u32_le(b, off + 12)?; }
            0x0b if cmdsize >= 20 => { saw_dysym = true; nlocalsym = u32_le(b, off + 12)?; }
            0x0e => has_interp = true,
            _ => {}
        }
        off += cmdsize;
    }

    Ok(BinaryAudit {
        name: name.to_string(), format: BinaryFormat::MachO64, file_bytes: b.len() as u64,
        text_bytes: text, rodata_bytes: 0, data_bytes: data, bss_bytes: bss,
        pt_load_segments: pt_load, mapped_file_pages_4k: ((b.len() as u64) + 4095) / 4096,
        has_interp, has_dynamic: has_interp, is_stripped: if saw_dysym { nlocalsym == 0 } else { nsyms == 0 },
        sections, size_tool_output: None, readelf_sections_summary: None,
    })
}

fn u16_le(b: &[u8], o: usize) -> Result<u16, String> { Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or("eof")?.try_into().unwrap())) }
fn u32_le(b: &[u8], o: usize) -> Result<u32, String> { Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or("eof")?.try_into().unwrap())) }
fn u64_le(b: &[u8], o: usize) -> Result<u64, String> { Ok(u64::from_le_bytes(b.get(o..o + 8).ok_or("eof")?.try_into().unwrap())) }

fn read_cstr(tab: &[u8], off: usize) -> String {
    if off >= tab.len() { return String::new(); }
    let s = &tab[off..];
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn run_tool(tool: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(tool).args(args).output().ok()?;
    if !out.status.success() { return None; }
    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if txt.is_empty() { None } else { Some(txt) }
}

pub(crate) fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out
}
