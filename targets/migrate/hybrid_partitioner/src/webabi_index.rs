// SPDX-License-Identifier: Apache-2.0
//! Live lookup index built directly from `vuro-web-abi-v1`'s compiled 9-domain,
//! 72-interface, 543-opcode W3C/WHATWG `WebAbiIr` catalog.

use std::collections::{BTreeMap, BTreeSet};
use vuro_pkg_vrb::effects::EffectSet;
use vuro_v14_core::types::EffectRow;
use vuro_web_abi_v1::{
    compile_standard_corpus, effect_names, verify_opcode_table, MemberOpKind, OpcodeEntry,
    ResolvedType, WebAbiIr, EFFECT_AUDIO, EFFECT_CLIPBOARD, EFFECT_CRYPTO, EFFECT_DOM, EFFECT_GPU,
    EFFECT_NET, EFFECT_STORAGE,
};

/// Indexed view over the compiled `VuroWebABI v1` opcode table.
#[derive(Debug, Clone)]
pub struct WebAbiIndex {
    pub ir: WebAbiIr,
    ifaces: BTreeMap<String, usize>,
    by_iface_member: BTreeMap<(String, String), Vec<usize>>,
    ctor_by_iface: BTreeMap<String, usize>,
}

/// Resolution result for a JS global, property chain, or `new` constructor.
#[derive(Debug, Clone)]
pub struct ChainHit {
    pub opcodes: Vec<usize>,
    pub result_iface: Option<String>,
}

impl WebAbiIndex {
    /// Compiles and validates the bundled standard 9-domain WebIDL corpus.
    pub fn compile_standard() -> Result<Self, String> {
        let ir = compile_standard_corpus()
            .map_err(|ds| format!("failed to compile VuroWebABI v1 corpus: {} diagnostic(s)", ds.len()))?;
        verify_opcode_table(&ir.opcodes)
            .map_err(|d| format!("VuroWebABI v1 opcode table verification failed: {}", d.message))?;
        let mut ifaces = BTreeMap::new();
        for (i, iface) in ir.interfaces.iter().enumerate() {
            ifaces.insert(iface.name.clone(), i);
        }
        let mut by_iface_member: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut ctor_by_iface = BTreeMap::new();
        for (i, op) in ir.opcodes.iter().enumerate() {
            by_iface_member.entry((op.iface.clone(), op.member.clone())).or_default().push(i);
            if op.symbol != op.member {
                by_iface_member.entry((op.iface.clone(), op.symbol.clone())).or_default().push(i);
            }
            if op.kind == MemberOpKind::Constructor {
                ctor_by_iface.entry(op.iface.clone()).or_insert(i);
            }
        }
        Ok(Self { ir, ifaces, by_iface_member, ctor_by_iface })
    }

    pub fn has_interface(&self, name: &str) -> bool {
        self.ifaces.contains_key(name)
    }

    pub fn interface_effect_and_secure(&self, name: &str) -> Option<(u32, bool)> {
        self.ifaces.get(name).map(|&i| {
            let iface = &self.ir.interfaces[i];
            (iface.effect_mask, iface.secure_context)
        })
    }

    /// Maps a JS root identifier to its anchor WebIDL interface (or `None`).
    pub fn root_global_iface(&self, ident: &str) -> Option<&'static str> {
        match ident {
            "window" | "globalThis" | "self" => Some("Window"),
            "document" => Some("Document"),
            "crypto" => Some("Crypto"),
            "indexedDB" => Some("IDBFactory"),
            "navigator" => Some("Navigator"),
            _ => None,
        }
    }

    /// Resolves a bare global call or reference such as `fetch(...)` on `Window`.
    pub fn resolve_bare_global(&self, ident: &str) -> Option<ChainHit> {
        if let Some(op_idx) = self.lookup_member("Window", ident, false) {
            let res = unwrap_iface(&self.ir.opcodes[op_idx].return_type);
            return Some(ChainHit { opcodes: vec![op_idx], result_iface: res });
        }
        if ident == "document" && self.has_interface("Document") {
            return Some(ChainHit { opcodes: Vec::new(), result_iface: Some("Document".into()) });
        }
        if let Some(iface) = self.root_global_iface(ident) {
            return Some(ChainHit { opcodes: Vec::new(), result_iface: Some(iface.into()) });
        }
        if self.has_interface(ident) {
            return Some(ChainHit { opcodes: Vec::new(), result_iface: Some(ident.into()) });
        }
        None
    }

    /// Resolves `new Iface(...)` against live `MemberOpKind::Constructor` opcodes.
    pub fn resolve_constructor(&self, iface: &str) -> Option<ChainHit> {
        let &idx = self.ctor_by_iface.get(iface)?;
        Some(ChainHit { opcodes: vec![idx], result_iface: Some(iface.into()) })
    }

    /// Resolves `member` on `iface`, walking single inheritance chains in `WebAbiIr`.
    pub fn lookup_member(&self, iface: &str, member: &str, prefer_setter: bool) -> Option<usize> {
        let effective_iface = if iface == "Navigator" { "Window" } else { iface };
        let mut cur = Some(effective_iface);
        let mut guard = 0usize;
        while let Some(name) = cur {
            if guard > 32 {
                break;
            }
            guard += 1;
            if let Some(list) = self.by_iface_member.get(&(name.to_string(), member.to_string())) {
                if prefer_setter {
                    if let Some(&s) = list.iter().find(|&&i| self.ir.opcodes[i].kind == MemberOpKind::Setter) {
                        return Some(s);
                    }
                }
                if let Some(&op) = list.iter().find(|&&i| self.ir.opcodes[i].kind != MemberOpKind::Setter) {
                    return Some(op);
                }
                if let Some(&first) = list.first() {
                    return Some(first);
                }
            }
            cur = self.ifaces.get(name).and_then(|&idx| self.ir.interfaces[idx].inherits.as_deref());
        }
        None
    }

    /// Resolves a member step with HTML/Canvas literal specialization (`createElement("canvas")`, `getContext("2d")`).
    pub fn resolve_member_step(
        &self,
        recv_iface: &str,
        member: &str,
        first_str_arg: Option<&str>,
        prefer_setter: bool,
    ) -> Option<ChainHit> {
        if let Some(idx) = self.lookup_member(recv_iface, member, prefer_setter) {
            let entry = &self.ir.opcodes[idx];
            let specialized = match (entry.iface.as_str(), member, first_str_arg) {
                ("Document", "createElement", Some(tag)) if tag.eq_ignore_ascii_case("canvas") => {
                    Some("HTMLCanvasElement".to_string())
                }
                ("HTMLCanvasElement", "getContext", Some("2d")) => {
                    Some("CanvasRenderingContext2D".to_string())
                }
                ("Window", "crypto", _) => Some("Crypto".to_string()),
                ("Window", "gpu", _) => Some("GPU".to_string()),
                ("Window", "clipboard", _) => Some("Clipboard".to_string()),
                ("Window", "indexedDB", _) => Some("IDBFactory".to_string()),
                ("Window", "storage", _) => Some("StorageManager".to_string()),
                _ => unwrap_iface(&entry.return_type),
            };
            return Some(ChainHit { opcodes: vec![idx], result_iface: specialized });
        }
        if matches!(recv_iface, "Element" | "HTMLCanvasElement") && member == "getContext" && matches!(first_str_arg, Some("2d") | None) {
            return self.resolve_member_step("HTMLCanvasElement", "getContext2D", None, false);
        }
        if recv_iface == "Navigator" {
            let mapped = match member {
                "gpu" => Some("gpu"),
                "clipboard" => Some("clipboard"),
                "storage" => Some("storage"),
                _ => None,
            };
            if let Some(win_attr) = mapped {
                return self.resolve_member_step("Window", win_attr, first_str_arg, false);
            }
        }
        None
    }

    pub fn entry(&self, idx: usize) -> &OpcodeEntry {
        &self.ir.opcodes[idx]
    }
}

fn unwrap_iface(ty: &ResolvedType) -> Option<String> {
    match ty {
        ResolvedType::Interface(name) => Some(name.clone()),
        ResolvedType::Promise(inner) | ResolvedType::Nullable(inner) => unwrap_iface(inner),
        ResolvedType::Union(items) => items.iter().find_map(unwrap_iface),
        _ => None,
    }
}

/// Maps `VuroWebABI v1` domain effect flags + allocation/bridge bits onto `vuro-v14-core`'s `EffectRow`.
/// Strictly over-approximates so capability requirements are never silently dropped.
pub fn to_v14_effect_row(webabi_mask: u32, allocates: bool, uses_tier_c_bridge: bool) -> EffectRow {
    let mut row = EffectRow::PURE;
    if allocates { row = row.union(EffectRow::ALLOC); }
    if (webabi_mask & (EFFECT_DOM | EFFECT_GPU | EFFECT_AUDIO | EFFECT_CLIPBOARD)) != 0 {
        row = row.union(EffectRow::IO);
    }
    if (webabi_mask & EFFECT_NET) != 0 {
        row = row.union(EffectRow::NET).union(EffectRow::ASYNC_IO);
    }
    if (webabi_mask & EFFECT_STORAGE) != 0 {
        row = row.union(EffectRow::FS).union(EffectRow::IO);
    }
    if (webabi_mask & EFFECT_CRYPTO) != 0 {
        row = row.union(EffectRow::IO).union(EffectRow::ALLOC);
    }
    if uses_tier_c_bridge {
        row = row.union(EffectRow::UNSAFE_FFI);
    }
    row
}

/// Maps `VuroWebABI v1` domain effect flags + allocation/bridge bits onto `vuro-pkg-vrb`'s `EffectSet`.
pub fn to_pkg_effect_set(webabi_mask: u32, allocates: bool, uses_tier_c_bridge: bool) -> EffectSet {
    let mut eff = EffectSet::from_v14_row(to_v14_effect_row(webabi_mask, allocates, uses_tier_c_bridge));
    if (webabi_mask & EFFECT_STORAGE) != 0 {
        eff = eff.union(EffectSet::FS_ALL);
    }
    if uses_tier_c_bridge {
        eff = eff.union(EffectSet::FFI);
    }
    eff
}

/// Canonical deterministic `.vuro` effect label set combining WebABI domains with `alloc`/`ffi_bridge`.
pub fn build_effect_labels(webabi_mask: u32, allocates: bool, uses_tier_c_bridge: bool) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    if allocates { labels.insert("alloc".into()); }
    for name in effect_names(webabi_mask) {
        labels.insert(name.into());
    }
    if uses_tier_c_bridge {
        labels.insert("ffi_bridge".into());
    }
    if labels.is_empty() {
        labels.insert("pure".into());
    }
    labels
}
