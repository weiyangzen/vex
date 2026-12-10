// SPDX-License-Identifier: Apache-2.0
//! Deterministic multi-target glue & `VRB2` artifact emitter for `vuro adapt`.
//! Emits canonical `tier_a.vuro`, `tier_b.vuro`, strict ESM `tier_c_fallback.mjs`,
//! 192-byte `VURORING`-framed zero-copy `bridge_glue.mjs`, ISO C11 `napi_stub.h`,
//! capability-signed `adapted.vrb` via `vuro-pkg-vrb`, and `adapt_report.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use vuro_pkg_vrb::{
    decode_and_verify_vrb2, ed25519_public_key, hex_encode, IncrementalPacker, PackageManifest,
    PackageMeta, SemVer, TargetIsa,
};
use vuro_ts_frontend_v2::narrow::CompatTier;
use vuro_v14_core::types::escape_json;
use vuro_vuroui_protocol::{CACHE_LINE_BYTES, HEADER_LEN, VLS2_ENVELOPE_MAGIC, VUROSOA1_MAGIC};
use vuro_web_abi_v1::effect_names;

use crate::partition::{PartitionConfig, PartitionPlan, PartitionedSymbol, ResolvedOpcodeRef};
use crate::{json_str_list, sanitize_pkg_name, to_vuro_ident, ENGINE_TAG, VLS2_MAGIC_U32, VURORING_FRAME_DESC_BYTES, VURORING_MAGIC_U64};

/// All deterministically generated files from a [`PartitionPlan`].
#[derive(Debug, Clone)]
pub struct EmittedArtifacts {
    pub tier_a_vuro: String,
    pub tier_b_vuro: String,
    pub tier_c_fallback_mjs: String,
    pub bridge_glue_mjs: String,
    pub napi_stub_h: String,
    pub adapted_vrb: Vec<u8>,
    pub adapt_report_json: String,
    pub vrb2_sri_sha384: String,
    pub merkle_root_hex: String,
    pub signer_pubkey_hex: String,
}

/// Generates all `vuro adapt` artifacts and round-trip verifies the signed `VRB2` output.
pub fn emit_artifacts(plan: &PartitionPlan, cfg: &PartitionConfig) -> Result<EmittedArtifacts, String> {
    let pkg_name = sanitize_pkg_name(&plan.module_name);
    let mod_ident = to_vuro_ident(&pkg_name);
    let tier_a_vuro = render_tier_a_vuro(&mod_ident, plan);
    let tier_b_vuro = render_tier_b_vuro(&mod_ident, plan);
    let tier_c_fallback_mjs = render_tier_c_mjs(plan);
    let bridge_glue_mjs = render_bridge_glue_mjs(plan);
    let napi_stub_h = render_napi_stub_h(&mod_ident, plan);

    let manifest = PackageManifest {
        package: PackageMeta {
            name: pkg_name,
            version: SemVer { major: 0, minor: 1, patch: 0, pre: None },
            edition: "v1.4".into(),
            license: "Apache-2.0".into(),
            entry: "src/tier_a.vuro".into(),
            effects: plan.union_pkg_effects,
            description: Some("Adapted hybrid bundle emitted by vuro-hybrid-partitioner".into()),
        },
        dependencies: BTreeMap::new(),
    };
    let mut files = BTreeMap::new();
    files.insert("src/tier_a.vuro".into(), tier_a_vuro.as_bytes().to_vec());
    files.insert("src/tier_b.vuro".into(), tier_b_vuro.as_bytes().to_vec());
    files.insert("vuro.toml".into(), manifest.to_canonical_toml().into_bytes());

    let mut packer = IncrementalPacker::new(TargetIsa::Wasm32MvpSimd, Some(cfg.signing_seed), true, false);
    let build = packer
        .pack_map(&manifest, plan.union_pkg_effects, &files)
        .map_err(|e| format!("VRB2 pack failed: {e}"))?;
    let pubkey = ed25519_public_key(&cfg.signing_seed);
    let verified = decode_and_verify_vrb2(&build.vrb_bytes, Some(&pubkey))
        .map_err(|e| format!("VRB2 self-verify failed: {e}"))?;
    let vrb2_sri_sha384 = verified.header.sri_string();
    let merkle_root_hex = hex_encode(&build.merkle_root);
    let signer_pubkey_hex = hex_encode(&pubkey);
    let adapt_report_json = render_report_json(
        plan, &vrb2_sri_sha384, build.vrb_bytes.len(), &signer_pubkey_hex, &merkle_root_hex,
    );

    Ok(EmittedArtifacts {
        tier_a_vuro,
        tier_b_vuro,
        tier_c_fallback_mjs,
        bridge_glue_mjs,
        napi_stub_h,
        adapted_vrb: build.vrb_bytes,
        adapt_report_json,
        vrb2_sri_sha384,
        merkle_root_hex,
        signer_pubkey_hex,
    })
}

/// Writes the 7 canonical `vuro adapt` artifacts into `out_dir`.
pub fn write_emitted_artifacts(out_dir: &Path, emitted: &EmittedArtifacts) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all {}: {e}", out_dir.display()))?;
    let text_files = [
        ("tier_a.vuro", emitted.tier_a_vuro.as_bytes()),
        ("tier_b.vuro", emitted.tier_b_vuro.as_bytes()),
        ("tier_c_fallback.mjs", emitted.tier_c_fallback_mjs.as_bytes()),
        ("bridge_glue.mjs", emitted.bridge_glue_mjs.as_bytes()),
        ("napi_stub.h", emitted.napi_stub_h.as_bytes()),
        ("adapted.vrb", emitted.adapted_vrb.as_slice()),
        ("adapt_report.json", emitted.adapt_report_json.as_bytes()),
    ];
    for (name, bytes) in text_files {
        fs::write(out_dir.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(())
}

fn format_params_vuro(sym: &PartitionedSymbol) -> String {
    sym.params.iter().map(|p| format!("{}: {}", p.name, p.vuro_type)).collect::<Vec<_>>().join(", ")
}

fn format_effect_csv(sym: &PartitionedSymbol) -> String {
    sym.effect_labels.iter().cloned().collect::<Vec<_>>().join(", ")
}

fn render_tier_a_vuro(mod_ident: &str, plan: &PartitionPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Generated by {ENGINE_TAG} (Tier A: pure/alloc zero-GC lowered declarations)");
    let _ = writeln!(out, "module {mod_ident}::tier_a;\n");
    for td in &plan.type_decls {
        let _ = writeln!(out, "{td}");
    }
    if !plan.type_decls.is_empty() { out.push('\n'); }
    let mut count = 0usize;
    for sym in plan.symbols.iter().filter(|s| s.tier == CompatTier::TierAPure) {
        count += 1;
        let vis = if sym.exported { "pub " } else { "" };
        let async_kw = if sym.is_async { "async " } else { "" };
        let eff = if sym.allocates { "alloc" } else { "pure" };
        let _ = writeln!(out, "// source: {} ({})", sym.source_file, sym.kind.as_str());
        let _ = writeln!(out, "{vis}{async_kw}fn {}({}) -> {} effect({eff}) {{", to_vuro_ident(&sym.name), format_params_vuro(sym), sym.return_vuro_type);
        for line in &sym.vuro_body_hint {
            let _ = writeln!(out, "    {line}");
        }
        let _ = writeln!(out, "}}\n");
    }
    if count == 0 {
        let _ = writeln!(out, "// (no Tier A runtime symbols emitted)");
    }
    out
}

fn render_tier_b_vuro(mod_ident: &str, plan: &PartitionPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Generated by {ENGINE_TAG} (Tier B: VuroWebABI v1 bound declarations)");
    let _ = writeln!(out, "// webabi_schema: vuro.web_abi.v1 domains={} catalog_opcodes={} sha256={}", plan.webabi_domain_count, plan.webabi_opcode_catalog_size, plan.webabi_sha256);
    let _ = writeln!(out, "module {mod_ident}::tier_b;\n");

    let mut used_ops: BTreeMap<u32, &ResolvedOpcodeRef> = BTreeMap::new();
    let mut bridged = BTreeSet::new();
    for sym in plan.symbols.iter().filter(|s| s.tier == CompatTier::TierBWebAbi) {
        for op in &sym.opcodes { used_ops.insert(op.opcode, op); }
        for b in &sym.bridged_tier_c_callees { bridged.insert(b.clone()); }
    }
    if !used_ops.is_empty() {
        let _ = writeln!(out, "extern \"VuroWebABI.v1\" {{");
        for op in used_ops.values() {
            let effs = effect_names(op.effect_mask).join(", ");
            let sc = if op.secure_context { " #[secure_context]" } else { "" };
            let _ = writeln!(
                out,
                "    #[opcode(0x{:08x})] #[domain(\"{}\")]{sc} fn webabi_{}_{}() effect({});",
                op.opcode, op.domain, to_vuro_ident(&op.iface), to_vuro_ident(&op.symbol), effs
            );
        }
        let _ = writeln!(out, "}}\n");
    }
    if !bridged.is_empty() {
        let _ = writeln!(out, "extern \"VuroTierC.bridge\" {{");
        for target in &bridged {
            let short = target.rsplit("::").next().unwrap_or(target);
            let _ = writeln!(out, "    // explicit marshaled boundary -> {target}");
            let _ = writeln!(out, "    fn bridge_{}(frame_ptr: u64, frame_len: u32) -> u32 effect(unsafe_ffi);", to_vuro_ident(short));
        }
        let _ = writeln!(out, "}}\n");
    }
    let mut count = 0usize;
    for sym in plan.symbols.iter().filter(|s| s.tier == CompatTier::TierBWebAbi) {
        count += 1;
        let vis = if sym.exported { "pub " } else { "" };
        let async_kw = if sym.is_async { "async " } else { "" };
        let sc_attr = if sym.secure_context_required { "#[secure_context]\n" } else { "" };
        let op_list: Vec<String> = sym.opcodes.iter().map(|o| format!("0x{:08x}:{}", o.opcode, o.iface)).collect();
        let _ = writeln!(out, "// source: {} opcodes=[{}]", sym.source_file, op_list.join(", "));
        let _ = write!(out, "{sc_attr}{vis}{async_kw}fn {}({}) -> {} effect({}) {{\n", to_vuro_ident(&sym.name), format_params_vuro(sym), sym.return_vuro_type, format_effect_csv(sym));
        for line in &sym.vuro_body_hint {
            let _ = writeln!(out, "    {line}");
        }
        let _ = writeln!(out, "}}\n");
    }
    if count == 0 {
        let _ = writeln!(out, "// (no Tier B runtime symbols emitted)");
    }
    out
}

fn render_tier_c_mjs(plan: &PartitionPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Generated by {ENGINE_TAG} (Tier C: isolated dynamic JavaScript fallback)");
    let _ = writeln!(out, "// Strict ES module output; sloppy-mode `with` snippets are quarantined below.\n");
    let mut sloppy: Vec<(&str, &str)> = Vec::new();
    let mut manifest_rows = Vec::new();
    let mut used_exports = BTreeSet::new();
    for sym in plan.symbols.iter().filter(|s| s.tier == CompatTier::TierCDynamic) {
        let export_name = unique_js_ident(&sym.name, &mut used_exports);
        let reason_summary: Vec<String> = sym.reasons.iter().map(|r| format!("{}: {}", r.code, r.detail)).collect();
        let hint_summary: Vec<&str> = sym.reasons.iter().map(|r| r.hint.as_str()).collect();
        let _ = writeln!(out, "// [Tier C] {} ({}) — {}", sym.id, sym.kind.as_str(), reason_summary.join("; "));
        let _ = writeln!(out, "// MIG-010 hint: {}", hint_summary.join(" | "));
        if sym.requires_sloppy_quarantine {
            sloppy.push((&sym.id, &sym.raw_source));
            let _ = writeln!(
                out,
                "export function {export_name}() {{\n  throw new Error(\"Vuro Tier C sloppy-mode quarantine: {} requires isolated vm.Script host sandbox\");\n}}\n",
                escape_json(&sym.id)
            );
        } else {
            let cleaned = strip_ts_for_esm(&sym.raw_source, &export_name, sym.kind == crate::partition::SymbolKind::Statement);
            let _ = writeln!(out, "{cleaned}\n");
        }
        let codes = json_str_list(sym.reasons.iter().map(|r| r.code));
        manifest_rows.push(format!(
            "  Object.freeze({{ id: \"{}\", exportName: \"{}\", sourceFile: \"{}\", quarantined: {}, reasons: {} }})",
            escape_json(&sym.id), escape_json(&export_name), escape_json(&sym.source_file), sym.requires_sloppy_quarantine, codes
        ));
    }
    let _ = writeln!(out, "export const SLOPPY_SOURCE_QUARANTINE = Object.freeze({{");
    for (id, raw) in sloppy {
        let _ = writeln!(out, "  \"{}\": \"{}\",", escape_json(id), escape_json(raw));
    }
    let _ = writeln!(out, "}});\n");
    let _ = writeln!(out, "export const TIER_C_MANIFEST = Object.freeze([\n{}\n]);", manifest_rows.join(",\n"));
    out
}

fn render_bridge_glue_mjs(plan: &PartitionPlan) -> String {
    let mut out = String::new();
    let vurosoa_str = std::str::from_utf8(&VUROSOA1_MAGIC).unwrap_or("VUROSOA1");
    let vls2_env = std::str::from_utf8(&VLS2_ENVELOPE_MAGIC).unwrap_or("VLS2SCN1");
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Generated by {ENGINE_TAG} — zero-copy 192B VURORING ESM host glue");
    let _ = writeln!(out, "import * as tierC from \"./tier_c_fallback.mjs\";\n");
    let _ = writeln!(out, "export const VURO_SHM_RING_MAGIC = 0x{VURORING_MAGIC_U64:016x}n;");
    let _ = writeln!(out, "export const VURO_LEASE_V2_MAGIC = 0x{VLS2_MAGIC_U32:08x};");
    let _ = writeln!(out, "export const VURO_VLS2_ENVELOPE_MAGIC = \"{vls2_env}\";");
    let _ = writeln!(out, "export const VURO_SOA_MAGIC = \"{vurosoa_str}\";");
    let _ = writeln!(out, "export const VURO_RING_HEADER_BYTES = {HEADER_LEN};");
    let _ = writeln!(out, "export const VURO_CACHE_LINE_BYTES = {CACHE_LINE_BYTES};");
    let _ = writeln!(out, "export const VURO_FRAME_DESC_BYTES = {VURORING_FRAME_DESC_BYTES};");
    let _ = writeln!(out, "export const VURO_FRAME_INLINE_CAP = 24;");
    let _ = writeln!(out, "export const VURO_FRAME_FLAG_INLINE = 1;");
    let _ = writeln!(out, "export const VURO_FRAME_FLAG_SLAB_SLOT = 2;");
    let _ = writeln!(out, "export const VURO_FRAME_FLAG_CRC32 = 8;\n");
    let _ = writeln!(out, "export const VURO_REQUIRED_EFFECTS = Object.freeze({});", json_str_list(plan.required_effects.iter().map(String::as_str)));
    let _ = writeln!(out, "export const VURO_SECURE_CONTEXT_REQUIRED = {};", plan.secure_context_required);
    let op_entries: Vec<String> = plan.webabi_opcodes_used.iter()
        .map(|o| format!("  \"{}::{}\": 0x{:08x}", escape_json(&o.iface), escape_json(&o.symbol), o.opcode))
        .collect();
    let _ = writeln!(out, "export const VURO_WEBABI_OPCODES = Object.freeze({{\n{}\n}});\n", op_entries.join(",\n"));
    out.push_str(
r#"export function crc32Bytes(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let b = 0; b < 8; b++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function assertTypedArg(value, index) {
  const t = typeof value;
  if (value === null || t === "number" || t === "boolean" || t === "string" || t === "bigint") {
    if (t === "number" && !Number.isFinite(value)) throw new TypeError(`arg[${index}] must be finite`);
    return t;
  }
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) return "buffer_view";
  throw new TypeError(`arg[${index}] of type ${t} cannot cross Vuro zero-copy bridge without explicit serialization`);
}

export function createVuroRingBridge(backingBuffer, ringCapacity = 8, slabSlotSize = 256) {
  if (!(backingBuffer instanceof ArrayBuffer) && (typeof SharedArrayBuffer === "undefined" || !(backingBuffer instanceof SharedArrayBuffer))) {
    throw new TypeError("backingBuffer must be an ArrayBuffer or SharedArrayBuffer");
  }
  const descOffset = VURO_RING_HEADER_BYTES;
  const slabOffset = descOffset + ringCapacity * VURO_FRAME_DESC_BYTES;
  const required = slabOffset + ringCapacity * slabSlotSize;
  if (backingBuffer.byteLength < required) {
    throw new RangeError(`backingBuffer (${backingBuffer.byteLength}B) < required (${required}B)`);
  }
  const dv = new DataView(backingBuffer);
  const raw = new Uint8Array(backingBuffer);
  dv.setBigUint64(0, VURO_SHM_RING_MAGIC, true);
  dv.setUint16(8, 2, true);
  dv.setUint16(10, 1, true);
  dv.setUint32(12, 0x7, true);
  dv.setUint32(16, 0x3, true);
  dv.setUint32(20, ringCapacity, true);
  dv.setUint32(24, slabSlotSize, true);
  dv.setUint32(28, ringCapacity, true);
  dv.setBigUint64(32, BigInt(descOffset), true);
  dv.setBigUint64(40, BigInt(slabOffset), true);
  dv.setBigUint64(48, BigInt(slabOffset), true);
  dv.setBigUint64(56, BigInt(required), true);
  dv.setBigUint64(64, 0n, true);
  dv.setBigUint64(128, 0n, true);
  return {
    headerBytes: VURO_RING_HEADER_BYTES,
    verifyHeader() {
      return dv.getBigUint64(0, true) === VURO_SHM_RING_MAGIC && dv.getUint32(20, true) === ringCapacity;
    },
    enqueue(msgType, payloadView) {
      const src = payloadView instanceof Uint8Array ? payloadView : new Uint8Array(payloadView.buffer, payloadView.byteOffset, payloadView.byteLength);
      const head = dv.getBigUint64(64, true);
      const tail = dv.getBigUint64(128, true);
      if (head - tail >= BigInt(ringCapacity)) throw new RangeError("VURORING full");
      const slot = Number(head % BigInt(ringCapacity));
      const dOff = descOffset + slot * VURO_FRAME_DESC_BYTES;
      dv.setBigUint64(dOff, head + 1n, true);
      dv.setUint32(dOff + 8, msgType >>> 0, true);
      dv.setUint32(dOff + 16, src.byteLength >>> 0, true);
      dv.setUint32(dOff + 20, crc32Bytes(src), true);
      if (src.byteLength <= VURO_FRAME_INLINE_CAP) {
        dv.setUint32(dOff + 12, VURO_FRAME_FLAG_INLINE | VURO_FRAME_FLAG_CRC32, true);
        raw.set(src, dOff + 40);
      } else {
        if (src.byteLength > slabSlotSize) throw new RangeError("payload exceeds slabSlotSize");
        dv.setUint32(dOff + 12, VURO_FRAME_FLAG_SLAB_SLOT | VURO_FRAME_FLAG_CRC32, true);
        dv.setUint32(dOff + 24, slot >>> 0, true);
        raw.set(src, slabOffset + slot * slabSlotSize);
      }
      dv.setBigUint64(64, head + 1n, true);
      return head + 1n;
    },
    dequeue() {
      const head = dv.getBigUint64(64, true);
      const tail = dv.getBigUint64(128, true);
      if (tail >= head) return null;
      const slot = Number(tail % BigInt(ringCapacity));
      const dOff = descOffset + slot * VURO_FRAME_DESC_BYTES;
      const msgType = dv.getUint32(dOff + 8, true);
      const flags = dv.getUint32(dOff + 12, true);
      const len = dv.getUint32(dOff + 16, true);
      const wantCrc = dv.getUint32(dOff + 20, true);
      const base = (flags & VURO_FRAME_FLAG_INLINE) !== 0 ? dOff + 40 : slabOffset + dv.getUint32(dOff + 24, true) * slabSlotSize;
      const view = raw.subarray(base, base + len);
      if ((flags & VURO_FRAME_FLAG_CRC32) !== 0 && crc32Bytes(view) !== wantCrc) throw new Error("VURORING CRC-32 mismatch");
      dv.setBigUint64(128, tail + 1n, true);
      return { msgType, view };
    },
  };
}

export function invokeTierC(symbolName, args = []) {
  const fn = tierC[symbolName];
  if (typeof fn !== "function") throw new ReferenceError(`unknown Tier C export: ${symbolName}`);
  for (let i = 0; i < args.length; i++) assertTypedArg(args[i], i);
  return fn(...args);
}

export function bindNativeHost(hostExports) {
  if (!hostExports || typeof hostExports !== "object") throw new TypeError("hostExports object required");
  return Object.freeze({
    effects: VURO_REQUIRED_EFFECTS,
    opcodes: VURO_WEBABI_OPCODES,
    invokeNative(name, ...args) {
      if (typeof hostExports[name] !== "function") throw new ReferenceError(`missing native/wasm export: ${name}`);
      for (let i = 0; i < args.length; i++) assertTypedArg(args[i], i);
      return hostExports[name](...args);
    },
    invokeTierC,
  });
}
export { tierC };
"#,
    );
    out
}

fn render_napi_stub_h(mod_ident: &str, plan: &PartitionPlan) -> String {
    let guard = format!("VURO_ADAPT_{}_NAPI_STUB_H", mod_ident.to_ascii_uppercase());
    let mut out = String::new();
    let _ = writeln!(out, "/* SPDX-License-Identifier: Apache-2.0 */");
    let _ = writeln!(out, "/* Generated by {ENGINE_TAG} — ISO C11 N-API & 192B VURORING bridge header */");
    let _ = writeln!(out, "#ifndef {guard}\n#define {guard}\n");
    let _ = writeln!(out, "#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n");
    let _ = writeln!(out, "#ifdef __cplusplus\nextern \"C\" {{\n#endif\n");
    let _ = writeln!(out, "typedef struct napi_env__* napi_env;");
    let _ = writeln!(out, "typedef struct napi_value__* napi_value;");
    let _ = writeln!(out, "typedef struct napi_callback_info__* napi_callback_info;\n");
    let _ = writeln!(out, "#define VURO_ADAPT_RING_MAGIC UINT64_C(0x{VURORING_MAGIC_U64:016X})");
    let _ = writeln!(out, "#define VURO_ADAPT_LEASE_MAGIC UINT32_C(0x{VLS2_MAGIC_U32:08X})");
    let _ = writeln!(out, "#define VURO_ADAPT_RING_HEADER_BYTES {HEADER_LEN}u");
    let _ = writeln!(out, "#define VURO_ADAPT_FRAME_DESC_BYTES {VURORING_FRAME_DESC_BYTES}u");
    let _ = writeln!(out, "#define VURO_ADAPT_EFFECT_MASK UINT64_C(0x{:016X})", plan.union_pkg_effects.bits());
    let _ = writeln!(out, "#define VURO_ADAPT_SECURE_CONTEXT {}\n", u8::from(plan.secure_context_required));
    for op in &plan.webabi_opcodes_used {
        let cname = format!("{}_{}", to_vuro_ident(&op.iface), to_vuro_ident(&op.symbol)).to_ascii_uppercase();
        let _ = writeln!(out, "#define VURO_WEBABI_OP_{cname} UINT32_C(0x{:08X})", op.opcode);
    }
    out.push_str(
r#"
typedef struct vuro_ring_hdr_s {
    uint64_t magic;
    uint16_t abi_version;
    uint16_t mode;
    uint32_t capabilities;
    uint32_t init_flags;
    uint32_t ring_capacity;
    uint32_t slab_slot_size;
    uint32_t slab_slot_count;
    uint64_t desc_offset;
    uint64_t slab_ctrl_offset;
    uint64_t slab_data_offset;
    uint64_t total_shm_bytes;
    uint64_t producer_line[8];
    uint64_t consumer_line[8];
} vuro_ring_hdr_t;

typedef struct vuro_frame_desc_s {
    uint64_t seq;
    uint32_t msg_type;
    uint32_t flags;
    uint32_t payload_len;
    uint32_t payload_crc32;
    uint32_t slab_slot_idx;
    uint32_t slab_gen;
    uint64_t lease_offset;
    uint8_t inline_data[24];
} vuro_frame_desc_t;

typedef struct vuro_adapt_descriptor_s {
    const char* name;
    uint8_t tier;
    uint16_t arity;
    uint64_t effect_mask;
    bool secure_context_required;
} vuro_adapt_descriptor_t;

_Static_assert(sizeof(vuro_ring_hdr_t) == 192, "vuro_ring_hdr_t must span exactly 3 cache lines (192B)");
_Static_assert(sizeof(vuro_frame_desc_t) == 64, "vuro_frame_desc_t must match 1 cache line (64B)");

"#);
    let mut seen_proto = BTreeSet::new();
    for sym in plan.symbols.iter().filter(|s| s.tier != CompatTier::TierCDynamic && s.exported) {
        let ident = unique_js_ident(&to_vuro_ident(&sym.name), &mut seen_proto);
        let _ = writeln!(out, "napi_value vuro_napi_{mod_ident}_{ident}(napi_env env, napi_callback_info info);");
    }
    let _ = writeln!(out, "size_t vuro_adapt_{mod_ident}_descriptors(const vuro_adapt_descriptor_t** out_table);");
    let _ = writeln!(out, "napi_value vuro_adapt_register_module(napi_env env, napi_value exports);");
    let _ = writeln!(out, "\n#ifdef __cplusplus\n}}\n#endif\n#endif /* {guard} */");
    out
}

fn render_report_json(
    plan: &PartitionPlan,
    sri: &str,
    vrb_len: usize,
    pubkey_hex: &str,
    merkle_hex: &str,
) -> String {
    let ops: Vec<String> = plan.webabi_opcodes_used.iter().map(|o| {
        format!(
            "{{\"opcode\":{},\"opcode_hex\":\"0x{:08x}\",\"domain\":\"{}\",\"iface\":\"{}\",\"member\":\"{}\",\"symbol\":\"{}\",\"effects\":{},\"secure_context\":{}}}",
            o.opcode, o.opcode, escape_json(&o.domain), escape_json(&o.iface),
            escape_json(&o.member), escape_json(&o.symbol), json_str_list(effect_names(o.effect_mask)), o.secure_context
        )
    }).collect();
    let syms: Vec<String> = plan.symbols.iter().map(|s| {
        let reasons: Vec<String> = s.reasons.iter().map(|r| {
            format!("{{\"code\":\"{}\",\"detail\":\"{}\",\"hint\":\"{}\"}}", r.code, escape_json(&r.detail), escape_json(&r.hint))
        }).collect();
        let op_ids: Vec<String> = s.opcodes.iter().map(|o| format!("\"0x{:08x}\"", o.opcode)).collect();
        format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"source_file\":\"{}\",\"kind\":\"{}\",\"exported\":{},\"tier\":\"{}\",\"local_tier\":\"{}\",\"effects\":{},\"secure_context_required\":{},\"opcodes\":[{}],\"callees\":{},\"bridged_tier_c_callees\":{},\"quarantined\":{},\"reasons\":[{}]}}",
            escape_json(&s.id), escape_json(&s.name), escape_json(&s.source_file), s.kind.as_str(),
            s.exported, tier_str(s.tier), tier_str(s.local_tier),
            json_str_list(s.effect_labels.iter().map(String::as_str)),
            s.secure_context_required, op_ids.join(","),
            json_str_list(s.callees.iter().map(String::as_str)),
            json_str_list(s.bridged_tier_c_callees.iter().map(String::as_str)),
            s.requires_sloppy_quarantine, reasons.join(",")
        )
    }).collect();
    format!(
        "{{\"schema\":\"vuro.adapt.report.v1\",\"engine\":\"{}\",\"module_name\":\"{}\",\"tier_a_count\":{},\"tier_b_count\":{},\"tier_c_count\":{},\"total_symbols\":{},\"pure_ratio_pct\":{:.2},\"webabi_domain_count\":{},\"webabi_opcode_catalog_size\":{},\"webabi_sha256\":\"{}\",\"webabi_opcodes_used\":[{}],\"required_effects\":{},\"v14_effect_row\":\"{}\",\"vrb2_effect_attestation\":\"{}\",\"vrb2_target_isa\":\"wasm32_mvp_simd\",\"secure_context_required\":{},\"vrb2_sri_sha384\":\"{}\",\"vrb2_bytes_len\":{},\"vrb2_signer_pubkey\":\"{}\",\"merkle_root\":\"{}\",\"dts_symbols_loaded\":{},\"dts_cycles_guarded\":{},\"vuroui_jsx_nodes\":{},\"symbols\":[{}],\"scope_notes\":\"VRB2 packs canonical emitted .vuro sources with real FIPS 180-4 SHA-384, VEAT attestation, and Ed25519 signature via vuro-pkg-vrb; downstream Wasm opcode emission runs outside this crate.\"}}\n",
        escape_json(ENGINE_TAG), escape_json(&plan.module_name),
        plan.tier_a_count, plan.tier_b_count, plan.tier_c_count, plan.symbols.len(), plan.pure_ratio_pct,
        plan.webabi_domain_count, plan.webabi_opcode_catalog_size, escape_json(&plan.webabi_sha256),
        ops.join(","), json_str_list(plan.required_effects.iter().map(String::as_str)),
        escape_json(&plan.union_v14_effects.canonical_str()),
        escape_json(&plan.union_pkg_effects.canonical_attestation_str()),
        plan.secure_context_required, escape_json(sri), vrb_len, escape_json(pubkey_hex),
        escape_json(merkle_hex), plan.dts_symbols_loaded, plan.dts_cycles_guarded,
        plan.vuroui_jsx_nodes, syms.join(",")
    )
}

fn tier_str(t: CompatTier) -> &'static str {
    match t {
        CompatTier::TierAPure => "tier_a",
        CompatTier::TierBWebAbi => "tier_b",
        CompatTier::TierCDynamic => "tier_c",
    }
}

fn unique_js_ident(raw: &str, used: &mut BTreeSet<String>) -> String {
    let mut base = String::new();
    for (i, ch) in raw.chars().enumerate() {
        let ok = if i == 0 { ch.is_ascii_alphabetic() || ch == '_' || ch == '$' } else { ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' };
        base.push(if ok { ch } else { '_' });
    }
    if base.is_empty() { base.push_str("_sym"); }
    if used.insert(base.clone()) { return base; }
    let mut n = 2usize;
    loop {
        let cand = format!("{base}_{n}");
        if used.insert(cand.clone()) { return cand; }
        n += 1;
    }
}

/// Erases common TypeScript type annotations so extracted Tier C declarations emit as valid strict ESM.
fn strip_ts_for_esm(raw: &str, export_name: &str, is_stmt: bool) -> String {
    let trimmed = raw.trim();
    if is_stmt {
        let body = erase_ts_tokens(trimmed);
        return format!("export function {export_name}() {{\n  {body}\n}}");
    }
    let mut body = trimmed
        .strip_prefix("export default ").map(str::trim)
        .or_else(|| trimmed.strip_prefix("export ").map(str::trim))
        .unwrap_or(trimmed)
        .to_string();
    body = erase_ts_tokens(&body);
    if body.starts_with("function ") || body.starts_with("async function ") || body.starts_with("class ") {
        format!("export {body}")
    } else if body.starts_with("const ") || body.starts_with("let ") || body.starts_with("var ") {
        format!("export {body}")
    } else {
        format!("export const {export_name} = {body};")
    }
}

fn erase_ts_tokens(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut expect_param_or_ret = false;
    let mut in_sig_parens = false;
    let mut prev_word = String::new();
    let mut ternary_depth = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            let s = i; i += 2; while i < b.len() && b[i] != b'\n' { i += 1; }
            out.push_str(&src[s..i]); continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            let s = i; i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(b.len()); out.push_str(&src[s..i]); continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            let s = i; i += 1;
            while i < b.len() && b[i] != c { if b[i] == b'\\' { i += 1; } i += 1; }
            i = (i + 1).min(b.len()); out.push_str(&src[s..i]); prev_word.clear(); continue;
        }
        if c == b'(' {
            paren_depth += 1;
            if brace_depth == 0 && (prev_word == "function" || expect_param_or_ret || out.trim_end().ends_with('=')) {
                in_sig_parens = true;
            }
            out.push('('); i += 1; prev_word.clear(); continue;
        }
        if c == b')' {
            if paren_depth > 0 { paren_depth -= 1; }
            out.push(')'); i += 1;
            if in_sig_parens && paren_depth == 0 {
                in_sig_parens = false;
                let mut j = skip_ws(b, i);
                if j < b.len() && b[j] == b':' {
                    j = skip_type_expr(b, j + 1, &[b'{', b'=']);
                    i = j;
                }
                expect_param_or_ret = false;
            }
            prev_word.clear(); continue;
        }
        if c == b'{' { brace_depth += 1; ternary_depth = 0; out.push('{'); i += 1; prev_word.clear(); continue; }
        if c == b'}' { brace_depth = brace_depth.saturating_sub(1); out.push('}'); i += 1; prev_word.clear(); continue; }
        if c == b'?' {
            let j = skip_ws(b, i + 1);
            if in_sig_parens && j < b.len() && matches!(b[j], b':' | b',' | b')' | b'=') {
                i += 1; continue;
            }
            if j < b.len() && b[j] != b'.' && b[j] != b'?' { ternary_depth += 1; }
            out.push('?'); i += 1; continue;
        }
        if c == b':' {
            if in_sig_parens {
                i = skip_type_expr(b, i + 1, &[b',', b')', b'=']);
                continue;
            }
            if ternary_depth > 0 {
                ternary_depth -= 1; out.push(':'); i += 1; continue;
            }
            if brace_depth == 0 && paren_depth == 0 {
                i = skip_type_expr(b, i + 1, &[b'=', b';', b'{']);
                continue;
            }
            out.push(':'); i += 1; continue;
        }
        if c == b'<' && brace_depth == 0 && expect_param_or_ret {
            i = skip_balanced(b, i, b'<', b'>');
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') { i += 1; }
            let w = &src[s..i];
            if matches!(w, "as" | "satisfies") {
                i = skip_type_expr(b, i, &[b')', b',', b';', b'.', b'[', b'}', b'?', b'+', b'-', b'*', b'/']);
                continue;
            }
            if matches!(w, "public" | "private" | "protected" | "readonly" | "override" | "abstract") && (in_sig_parens || brace_depth <= 1) {
                i = skip_ws(b, i);
                continue;
            }
            if w == "implements" && brace_depth == 0 {
                while i < b.len() && b[i] != b'{' { i += 1; }
                continue;
            }
            if w == "function" || prev_word == "function" { expect_param_or_ret = true; }
            prev_word = w.to_string();
            out.push_str(w);
            continue;
        }
        if !c.is_ascii_whitespace() { prev_word.clear(); }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
    i
}

fn skip_balanced(b: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < b.len() {
        if b[i] == open { depth += 1; }
        else if b[i] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 { return i + 1; }
        }
        i += 1;
    }
    i
}

fn skip_type_expr(b: &[u8], mut i: usize, stops: &[u8]) -> usize {
    let (mut ang, mut par, mut brk, mut brc) = (0usize, 0usize, 0usize, 0usize);
    while i < b.len() {
        let c = b[i];
        if ang == 0 && par == 0 && brk == 0 && brc == 0 && stops.contains(&c) {
            if c == b'=' && i + 1 < b.len() && b[i + 1] == b'>' && !stops.contains(&b'{') {
                // Keep skipping function-type arrow `=> Ret` inside annotation.
                i += 2; continue;
            }
            break;
        }
        match c {
            b'<' => ang += 1,
            b'>' => ang = ang.saturating_sub(1),
            b'(' => par += 1,
            b')' => par = par.saturating_sub(1),
            b'[' => brk += 1,
            b']' => brk = brk.saturating_sub(1),
            b'{' => brc += 1,
            b'}' => brc = brc.saturating_sub(1),
            b'\'' | b'"' => {
                i += 1;
                while i < b.len() && b[i] != c { if b[i] == b'\\' { i += 1; } i += 1; }
            }
            _ => {}
        }
        i += 1;
    }
    i
}
