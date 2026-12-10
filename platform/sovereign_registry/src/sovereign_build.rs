// SPDX-License-Identifier: Apache-2.0
//! `--pure-sovereign` zero-JS / zero-NPM workspace builder, auditor, and distribution verifier.
//!
//! Audits both source inputs and emitted distribution trees fail-closed to guarantee `0` bytes
//! `.js`/`.mjs`/`.cjs`/`.jsx`/`.node`, `0` `package.json`/NPM lockfiles, `0` `node_modules`
//! entries, zero dynamic `eval(`/`Function(` or Tier-C fallback markers inside manifests, verified
//! Vuro v1.4 module type/effect checking, optional `VuroWebABI v1` opcode checking against the
//! bundled 9-domain standard corpus, optional `VUROSOA1` columnar scene validation, and Ed25519
//! capability-signed `VRB2` emission for `wasm32_mvp_simd`, `native_aot_arm64`, or
//! `native_aot_x86_64` (rejecting `vurohir_bc`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, sha256};
use vuro_pkg_vrb::{
    collect_package_files, compute_sri_sha384, decode_and_verify_vrb2, generate_lockfile,
    hex_encode, load_workspace_graph, verify_effect_firewall, verify_lockfile, EffectSet,
    IncrementalPacker, PackageGraph, TargetIsa, VRB_FLAG_CAPABILITY_SIGNED,
};
use vuro_v14_core::{check_module, parse_module};
use vuro_v14_stdlib::json::{parse_json, write_json_string, JsonValue};
use vuro_vuroui_protocol::{decode_scene, SoaScene};
use vuro_web_abi_v1::{
    compile_standard_corpus, verify_opcode_table, EFFECT_AUDIO, EFFECT_CLIPBOARD, EFFECT_DOM,
    EFFECT_GPU, EFFECT_NET, EFFECT_STORAGE,
};

use crate::error::{fail, RegistryError, RegistryErrorKind};
use crate::registry::{
    as_obj, check_manifest_zero_hooks, collect_rel_files_no_symlinks, decode_hex, get_str,
    get_u64, req_field, validate_sovereign_target_isa, SignedCheckpoint, VuroRegistry,
};

const BANNED_EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "jsx", "node"];
const BANNED_FILENAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "binding.gyp",
];
const TIER_C_MARKERS: &[&str] = &[
    "tier-c",
    "tier_c",
    "tierc_fallback",
    "compat_fallback",
    "js_fallback",
    "node_compat",
    "npm:",
];

/// Summary emitted by scanning or auditing a tree under `--pure-sovereign` hygiene rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PureSovereignAudit {
    pub files_scanned: usize,
    pub total_bytes: u64,
    pub vuro_module_count: usize,
    pub js_bytes: u64,
    pub package_json_count: usize,
    pub node_modules_entries: usize,
    pub violations: Vec<String>,
}

impl PureSovereignAudit {
    pub fn is_clean(&self) -> bool {
        self.js_bytes == 0
            && self.package_json_count == 0
            && self.node_modules_entries == 0
            && self.violations.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut s = format!(
            "{{\"clean\":{},\"files_scanned\":{},\"total_bytes\":{},\"vuro_module_count\":{},\"js_bytes\":{},\"package_json_count\":{},\"node_modules_entries\":{},\"violations\":[",
            self.is_clean(), self.files_scanned, self.total_bytes, self.vuro_module_count,
            self.js_bytes, self.package_json_count, self.node_modules_entries,
        );
        for (i, v) in self.violations.iter().enumerate() {
            if i > 0 { s.push(','); }
            write_json_string(&mut s, v);
        }
        s.push_str("]}");
        s
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_call_pattern(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = ident.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(ident) {
        let abs = start + pos;
        let prev_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let mut cur = abs + needle.len();
        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if prev_ok && cur < bytes.len() && bytes[cur] == b'(' {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn is_manifest_like(name_lower: &str) -> bool {
    name_lower == "vuro.toml"
        || name_lower == "vuro.lock"
        || name_lower == "webabi.imports"
        || name_lower.ends_with(".toml")
        || name_lower.ends_with(".json")
}

/// Scans `dir` recursively, accumulating all pure-sovereign violations without stripping or mutating files.
pub fn scan_pure_sovereign_tree(dir: &Path) -> Result<PureSovereignAudit, RegistryError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| RegistryError::io("stat audit root", e))?;
    if meta.file_type().is_symlink() {
        return fail(RegistryErrorKind::PureSovereignViolation { path: dir.display().to_string(), reason: "root is symlink".into() }, "audit root must not be a symlink", "pass real workspace directory");
    }
    if !meta.is_dir() {
        return fail(RegistryErrorKind::InvalidInput, format!("audit path `{}` is not a directory", dir.display()), "pass directory path");
    }
    let mut audit = PureSovereignAudit::default();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur, prefix)) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&cur)
            .map_err(|e| RegistryError::io("read audit dir", e))?
            .map(|r| r.map(|e| e.path()).map_err(|er| RegistryError::io("audit dir entry", er)))
            .collect::<Result<_, _>>()?;
        entries.sort();
        for path in entries {
            let name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                RegistryError::new(RegistryErrorKind::PureSovereignViolation { path: path.display().to_string(), reason: "non-UTF-8 path".into() }, "non-UTF-8 filename in sovereign tree", "use UTF-8 filenames")
            })?;
            let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            let name_lower = name.to_ascii_lowercase();
            let md = fs::symlink_metadata(&path).map_err(|e| RegistryError::io(&rel, e))?;
            let ft = md.file_type();
            if ft.is_symlink() {
                audit.violations.push(format!("{rel}: symlink forbidden in pure-sovereign tree"));
                continue;
            }
            if ft.is_dir() {
                if name_lower == "node_modules" {
                    audit.node_modules_entries += 1;
                    audit.violations.push(format!("{rel}: forbidden node_modules directory"));
                } else {
                    stack.push((path, rel));
                }
                continue;
            }
            if !ft.is_file() {
                audit.violations.push(format!("{rel}: non-regular filesystem entry forbidden"));
                continue;
            }
            let size = md.len();
            audit.files_scanned += 1;
            audit.total_bytes = audit.total_bytes.saturating_add(size);
            if BANNED_FILENAMES.contains(&name_lower.as_str()) {
                if name_lower == "package.json" {
                    audit.package_json_count += 1;
                }
                audit.violations.push(format!("{rel}: forbidden NPM/Node manifest `{name}`"));
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase) {
                if BANNED_EXTENSIONS.contains(&ext.as_str()) {
                    audit.js_bytes = audit.js_bytes.saturating_add(size);
                    audit.violations.push(format!("{rel}: forbidden `.{ext}` artifact ({size} bytes)"));
                } else if ext == "vuro" {
                    audit.vuro_module_count += 1;
                }
            }
            if is_manifest_like(&name_lower) {
                let bytes = fs::read(&path).map_err(|e| RegistryError::io(&rel, e))?;
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    audit.violations.push(format!("{rel}: non-UTF-8 manifest file"));
                    continue;
                };
                if has_call_pattern(text, "eval") {
                    audit.violations.push(format!("{rel}: forbidden `eval(` reference in manifest"));
                }
                if has_call_pattern(text, "Function") {
                    audit.violations.push(format!("{rel}: forbidden `Function(` reference in manifest"));
                }
                let lower = text.to_ascii_lowercase();
                for marker in TIER_C_MARKERS {
                    if lower.contains(marker) {
                        audit.violations.push(format!("{rel}: forbidden Tier-C/compat marker `{marker}` in manifest"));
                    }
                }
            }
        }
    }
    Ok(audit)
}

/// Fail-closed `--pure-sovereign` tree audit returning `Err` on any JS/NPM/Tier-C/symlink artifact.
pub fn audit_pure_sovereign_tree(dir: &Path) -> Result<PureSovereignAudit, RegistryError> {
    let audit = scan_pure_sovereign_tree(dir)?;
    if !audit.is_clean() {
        let first = audit.violations[0].clone();
        let (path, reason) = first.split_once(": ").map_or((dir.display().to_string(), first.clone()), |(p, r)| (p.into(), r.into()));
        return fail(
            RegistryErrorKind::PureSovereignViolation { path, reason },
            format!("pure-sovereign audit failed with {} violation(s): {}", audit.violations.len(), audit.violations.join("; ")),
            "remove all JS/NPM files, node_modules, symlinks, eval/Function calls, and Tier-C markers",
        );
    }
    Ok(audit)
}

/// Build options controlling `build_pure_sovereign`.
#[derive(Debug, Clone)]
pub struct SovereignBuildConfig {
    pub target_isa: TargetIsa,
    pub signing_seed: [u8; 32],
    pub max_allowed_effects: Option<EffectSet>,
    pub webabi_imports: Vec<(String, String)>,
    pub scene: Option<SoaScene>,
}

/// Verified `VuroWebABI v1` opcode reference compiled from the bundled 9-domain corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebAbiImport {
    pub opcode: u32,
    pub domain: String,
    pub iface: String,
    pub symbol: String,
    pub secure_context: bool,
    pub sig_fnv1a: u64,
    pub required_effects: EffectSet,
}

/// Summary metadata for an emitted `VUROSOA1` scene layout artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedSceneInfo {
    pub file: String,
    pub node_count: u32,
    pub byte_len: usize,
    pub sha256: [u8; 32],
}

/// Certified output report produced by `build_pure_sovereign`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SovereignBuildReport {
    pub package: String,
    pub version: String,
    pub target_isa: TargetIsa,
    pub signer_pubkey: [u8; 32],
    pub sri_sha384: String,
    pub header_sri_sha384: String,
    pub merkle_root: [u8; 32],
    pub lockfile_sha256: [u8; 32],
    pub required_effects: EffectSet,
    pub vuro_modules_checked: usize,
    pub webabi_corpus_sha256: String,
    pub webabi_opcodes: Vec<VerifiedWebAbiImport>,
    pub scene: Option<EmittedSceneInfo>,
    pub registry_checkpoint: Option<SignedCheckpoint>,
    pub source_audit: PureSovereignAudit,
    pub dist_audit: PureSovereignAudit,
    pub manifest_json: String,
}

fn map_webabi_effects(mask: u32) -> EffectSet {
    let mut out = EffectSet::PURE;
    if (mask & EFFECT_NET) != 0 {
        out = out.union(EffectSet::NET);
    }
    if (mask & EFFECT_STORAGE) != 0 {
        out = out.union(EffectSet::FS_ALL);
    }
    if (mask & (EFFECT_DOM | EFFECT_GPU | EFFECT_AUDIO | EFFECT_CLIPBOARD)) != 0 {
        out = out.union(EffectSet::IO);
    }
    out
}

fn parse_webabi_spec_line(raw: &str) -> Result<(String, String), RegistryError> {
    let t = raw.trim();
    let Some((iface, sym)) = t.split_once('.') else {
        return fail(RegistryErrorKind::InvalidWebAbiImport { symbol: t.into() }, format!("malformed WebABI import `{t}`"), "use `Interface.symbol`");
    };
    if iface.is_empty() || sym.is_empty() || sym.contains('.') {
        return fail(RegistryErrorKind::InvalidWebAbiImport { symbol: t.into() }, format!("malformed WebABI import `{t}`"), "use `Interface.symbol`");
    }
    Ok((iface.to_string(), sym.to_string()))
}

fn verify_webabi_imports(
    requested: &BTreeSet<(String, String)>,
    declared_effects: EffectSet,
) -> Result<(String, Vec<VerifiedWebAbiImport>, EffectSet), RegistryError> {
    let ir = compile_standard_corpus().map_err(|ds| {
        RegistryError::new(RegistryErrorKind::InvalidWebAbiImport { symbol: "<corpus>".into() }, format!("failed to compile WebABI corpus ({} diags)", ds.len()), "check web_abi_v1 corpus")
    })?;
    verify_opcode_table(&ir.opcodes).map_err(|diag| {
        RegistryError::new(RegistryErrorKind::InvalidWebAbiImport { symbol: "<table_check>".into() }, format!("{diag:?}"), "check web_abi_v1 opcode table")
    })?;
    let mut verified = Vec::with_capacity(requested.len());
    let mut union_eff = EffectSet::PURE;
    for (iface, sym) in requested {
        let fq = format!("{iface}.{sym}");
        let Some(op) = ir.find_opcode(iface, sym) else {
            return fail(RegistryErrorKind::InvalidWebAbiImport { symbol: fq.clone() }, format!("unknown VuroWebABI v1 opcode `{fq}`"), "import only opcodes in the compiled standard corpus");
        };
        let req_eff = map_webabi_effects(op.effect_mask);
        if !req_eff.is_subset_of(declared_effects) {
            let denied = req_eff.difference(declared_effects);
            return fail(
                RegistryErrorKind::EffectEscalation { chain: vec![fq], requested: req_eff.bits(), allowed: declared_effects.bits(), denied: denied.bits() },
                format!("WebABI opcode `{iface}.{sym}` requires {req_eff}, exceeding declared manifest {declared_effects}"),
                "declare required capability effect in vuro.toml",
            );
        }
        union_eff = union_eff.union(req_eff);
        verified.push(VerifiedWebAbiImport {
            opcode: op.opcode,
            domain: op.domain.clone(),
            iface: op.iface.clone(),
            symbol: op.symbol.clone(),
            secure_context: op.secure_context,
            sig_fnv1a: op.sig_fnv1a,
            required_effects: req_eff,
        });
    }
    Ok((ir.abi_sha256, verified, union_eff))
}

fn check_vuro_modules(
    files: &BTreeMap<String, Vec<u8>>,
    declared_effects: EffectSet,
    webabi_req: &mut BTreeSet<(String, String)>,
) -> Result<(usize, EffectSet), RegistryError> {
    let mut checked = 0usize;
    let mut used_effects = EffectSet::PURE;
    for (rel, bytes) in files {
        if !rel.ends_with(".vuro") {
            continue;
        }
        let src = std::str::from_utf8(bytes)
            .map_err(|_| RegistryError::new(RegistryErrorKind::ModuleCheckFailed, format!("non-UTF-8 Vuro source `{rel}`"), "encode .vuro files as UTF-8"))?;
        for line in src.lines() {
            if let Some(rest) = line.trim().strip_prefix("// @webabi ") {
                webabi_req.insert(parse_webabi_spec_line(rest)?);
            }
        }
        let parsed = parse_module(src).map_err(|ds| {
            RegistryError::new(RegistryErrorKind::ModuleCheckFailed, format!("parse failed in `{rel}` ({} diag(s))", ds.len()), "fix Vuro v1.4 module syntax")
        })?;
        check_module(src).map_err(|ds| {
            RegistryError::new(RegistryErrorKind::ModuleCheckFailed, format!("type/effect check failed in `{rel}` ({} diag(s))", ds.len()), "fix traits, ADTs, closures, or async lowering")
        })?;
        let mut mod_eff = EffectSet::PURE;
        for f in &parsed.fns {
            mod_eff = mod_eff.union(EffectSet::from_v14_row(f.def.effects));
        }
        for af in &parsed.async_fns {
            mod_eff = mod_eff.union(EffectSet::from_v14_row(af.effects));
        }
        if !mod_eff.is_subset_of(declared_effects) {
            return fail(
                RegistryErrorKind::UndeclaredModuleEffect { module: rel.clone(), requested: mod_eff.bits(), declared: declared_effects.bits() },
                format!("module `{rel}` uses {mod_eff}, exceeding vuro.toml effects {declared_effects}"),
                "declare module effects in [package].effects",
            );
        }
        used_effects = used_effects.union(mod_eff);
        checked += 1;
    }
    if checked == 0 {
        return fail(RegistryErrorKind::ModuleCheckFailed, "workspace contains zero `.vuro` modules", "add at least one .vuro entry module");
    }
    Ok((checked, used_effects))
}

fn prepare_scene(src_dir: &Path, config_scene: Option<&SoaScene>) -> Result<Option<(Vec<u8>, u32)>, RegistryError> {
    let raw = if let Some(scene) = config_scene {
        scene.validate()?;
        scene.encode()?
    } else {
        let candidate = src_dir.join("scene.vurosoa1");
        if !candidate.exists() {
            return Ok(None);
        }
        fs::read(&candidate).map_err(|e| RegistryError::io("read scene.vurosoa1", e))?
    };
    let view = decode_scene(&raw)?;
    view.verify_acyclic()?;
    let count = view.header().node_count;
    Ok(Some((raw, count)))
}

#[allow(clippy::too_many_arguments)]
fn format_sovereign_manifest_json(
    pkg: &str,
    ver: &str,
    license: &str,
    target_isa: TargetIsa,
    signer_pubkey: &[u8; 32],
    sri_sha384: &str,
    header_sri_sha384: &str,
    merkle_root: &[u8; 32],
    lockfile_sha256: &[u8; 32],
    effects: EffectSet,
    vuro_modules_checked: usize,
    webabi_corpus_sha256: &str,
    webabi_opcodes: &[VerifiedWebAbiImport],
    scene: Option<&EmittedSceneInfo>,
    checkpoint: Option<&SignedCheckpoint>,
) -> String {
    let mut s = String::from("{\"schema\":\"vuro.sovereign.manifest.v2\",\"package\":");
    write_json_string(&mut s, pkg);
    s.push_str(",\"version\":");
    write_json_string(&mut s, ver);
    s.push_str(",\"license\":");
    write_json_string(&mut s, license);
    s.push_str(",\"target_isa\":");
    write_json_string(&mut s, target_isa.as_str());
    s.push_str(",\"signer_pubkey\":");
    write_json_string(&mut s, &hex_encode(signer_pubkey));
    s.push_str(",\"sri_sha384\":");
    write_json_string(&mut s, sri_sha384);
    s.push_str(",\"header_sri_sha384\":");
    write_json_string(&mut s, header_sri_sha384);
    s.push_str(",\"merkle_root\":");
    write_json_string(&mut s, &hex_encode(merkle_root));
    s.push_str(",\"lockfile_sha256\":");
    write_json_string(&mut s, &hex_encode(lockfile_sha256));
    s.push_str(",\"required_effects\":[");
    for (i, n) in effects.names().iter().enumerate() {
        if i > 0 { s.push(','); }
        write_json_string(&mut s, n);
    }
    s.push_str("],\"veat_attestation\":");
    write_json_string(&mut s, &effects.canonical_attestation_str());
    s.push_str(&format!(",\"vuro_modules_checked\":{vuro_modules_checked},\"webabi_corpus_sha256\":"));
    write_json_string(&mut s, webabi_corpus_sha256);
    s.push_str(",\"webabi_opcodes\":[");
    for (i, op) in webabi_opcodes.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&format!("{{\"opcode\":{},\"domain\":", op.opcode));
        write_json_string(&mut s, &op.domain);
        s.push_str(",\"iface\":");
        write_json_string(&mut s, &op.iface);
        s.push_str(",\"symbol\":");
        write_json_string(&mut s, &op.symbol);
        s.push_str(&format!(",\"secure_context\":{}}}", op.secure_context));
    }
    s.push_str("],\"scene_vurosoa1\":");
    if let Some(sc) = scene {
        s.push_str("{\"file\":");
        write_json_string(&mut s, &sc.file);
        s.push_str(&format!(",\"node_count\":{},\"byte_len\":{},\"sha256\":", sc.node_count, sc.byte_len));
        write_json_string(&mut s, &hex_encode(&sc.sha256));
        s.push('}');
    } else {
        s.push_str("null");
    }
    s.push_str(",\"registry_checkpoint\":");
    if let Some(cp) = checkpoint {
        s.push_str("{\"origin\":");
        write_json_string(&mut s, &cp.origin);
        s.push_str(&format!(",\"seq\":{},\"tree_size\":{},\"root_hash\":", cp.seq, cp.tree_size));
        write_json_string(&mut s, &hex_encode(&cp.root_hash));
        s.push('}');
    } else {
        s.push_str("null");
    }
    s.push_str(",\"js_bytes\":0,\"package_json_count\":0,\"node_modules_entries\":0,\"pure_sovereign_certified\":true}\n");
    s
}

/// Compiles, verifies, signs, and audits a `--pure-sovereign` workspace into `out_dir`.
pub fn build_pure_sovereign(
    src_dir: &Path,
    out_dir: &Path,
    config: &SovereignBuildConfig,
    registry: Option<&VuroRegistry>,
) -> Result<SovereignBuildReport, RegistryError> {
    validate_sovereign_target_isa(config.target_isa)?;
    let source_audit = audit_pure_sovereign_tree(src_dir)?;
    let raw_toml = fs::read_to_string(src_dir.join("vuro.toml")).map_err(|e| RegistryError::io("read vuro.toml", e))?;
    let manifest = check_manifest_zero_hooks(&raw_toml)?;
    let ceiling = config.max_allowed_effects.unwrap_or(manifest.package.effects);
    if !manifest.package.effects.is_subset_of(ceiling) {
        let req = manifest.package.effects;
        let denied = req.difference(ceiling);
        return fail(
            RegistryErrorKind::EffectEscalation { chain: vec![manifest.package.name.clone()], requested: req.bits(), allowed: ceiling.bits(), denied: denied.bits() },
            format!("package `{}` effects {req} exceed ceiling {ceiling}", manifest.package.name),
            "narrow [package].effects or raise ceiling",
        );
    }
    let files = collect_package_files(src_dir)?;
    if !files.contains_key(&manifest.package.entry) {
        return fail(RegistryErrorKind::InvalidInput, format!("entry module `{}` missing", manifest.package.entry), "match [package].entry to an existing .vuro file");
    }

    let mut webabi_req: BTreeSet<(String, String)> = config.webabi_imports.iter().cloned().collect();
    if let Some(raw_imports) = files.get("webabi.imports") {
        let text = std::str::from_utf8(raw_imports).map_err(|_| RegistryError::new(RegistryErrorKind::InvalidWebAbiImport { symbol: "webabi.imports".into() }, "non-UTF-8 webabi.imports", "encode as UTF-8"))?;
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                webabi_req.insert(parse_webabi_spec_line(t)?);
            }
        }
    }
    let (vuro_modules_checked, _mod_effects) = check_vuro_modules(&files, manifest.package.effects, &mut webabi_req)?;
    let (webabi_corpus_sha256, webabi_opcodes, _webabi_effects) = verify_webabi_imports(&webabi_req, manifest.package.effects)?;
    let scene_payload = prepare_scene(src_dir, config.scene.as_ref())?;

    let has_path_deps = manifest.dependencies.values().any(|d| d.path.is_some());
    let has_reg_deps = manifest.dependencies.values().any(|d| d.path.is_none());
    if has_path_deps && has_reg_deps {
        return fail(RegistryErrorKind::InvalidInput, "mixing path and registry dependencies is disallowed in pure-sovereign mode", "use registry or workspace path deps uniformly");
    }
    let (effective_effects, lockfile_text, registry_checkpoint) = if has_reg_deps {
        let Some(reg) = registry else {
            return fail(RegistryErrorKind::MissingDependency { parent: manifest.package.name.clone(), dependency: "<registry>".into() }, "registry dependencies declared without a verified VuroRegistry handle", "supply VuroRegistry snapshot");
        };
        let resolved = reg.resolve_install(&manifest, ceiling)?;
        (resolved.effective_effects, resolved.lockfile_text, Some(resolved.checkpoint))
    } else if has_path_deps {
        let (graph, dirs) = load_workspace_graph(src_dir)?;
        let mut pkg_files = BTreeMap::new();
        let mut sources = BTreeMap::new();
        for (name, dir) in &dirs {
            audit_pure_sovereign_tree(dir)?;
            pkg_files.insert(name.clone(), collect_package_files(dir)?);
            sources.insert(name.clone(), if name == &graph.root { "workspace:root".into() } else { format!("path:{name}") });
        }
        let fw = verify_effect_firewall(&graph)?;
        let eff = fw.effective_effects[&graph.root];
        if !eff.is_subset_of(ceiling) {
            let denied = eff.difference(ceiling);
            return fail(RegistryErrorKind::EffectEscalation { chain: vec![graph.root], requested: eff.bits(), allowed: ceiling.bits(), denied: denied.bits() }, "workspace effective effects exceed ceiling", "restrict dependency effects");
        }
        let lock = generate_lockfile(&graph, &pkg_files, &sources)?;
        verify_lockfile(&lock, &graph, &pkg_files)?;
        (eff, lock.serialize_canonical(), None)
    } else {
        let mut pkgs = BTreeMap::new();
        pkgs.insert(manifest.package.name.clone(), manifest.clone());
        let graph = PackageGraph { root: manifest.package.name.clone(), packages: pkgs };
        let pkg_files = BTreeMap::from([(manifest.package.name.clone(), files.clone())]);
        let sources = BTreeMap::from([(manifest.package.name.clone(), "workspace:root".to_string())]);
        let lock = generate_lockfile(&graph, &pkg_files, &sources)?;
        verify_lockfile(&lock, &graph, &pkg_files)?;
        (manifest.package.effects, lock.serialize_canonical(), None)
    };

    let signer_pubkey = ed25519_public_key(&config.signing_seed);
    let mut packer = IncrementalPacker::new(config.target_isa, Some(config.signing_seed), false, false);
    let built = packer.pack_map(&manifest, effective_effects, &files)?;
    let decoded = decode_and_verify_vrb2(&built.vrb_bytes, Some(&signer_pubkey))?;
    if (decoded.header.flags & VRB_FLAG_CAPABILITY_SIGNED) == 0 {
        return fail(RegistryErrorKind::UnsignedArtifact, "emitted VRB2 missing capability signature", "internal signer failure");
    }
    let sri_sha384 = compute_sri_sha384(&built.vrb_bytes);
    let header_sri_sha384 = decoded.header.sri_string();
    let lockfile_sha256 = sha256(lockfile_text.as_bytes());
    let scene_info = scene_payload.as_ref().map(|(bytes, node_count)| EmittedSceneInfo {
        file: "vuro_scene.vurosoa1".into(),
        node_count: *node_count,
        byte_len: bytes.len(),
        sha256: sha256(bytes),
    });
    let manifest_json = format_sovereign_manifest_json(
        &manifest.package.name,
        &manifest.package.version.to_string(),
        &manifest.package.license,
        config.target_isa,
        &signer_pubkey,
        &sri_sha384,
        &header_sri_sha384,
        &built.merkle_root,
        &lockfile_sha256,
        effective_effects,
        vuro_modules_checked,
        &webabi_corpus_sha256,
        &webabi_opcodes,
        scene_info.as_ref(),
        registry_checkpoint.as_ref(),
    );

    fs::create_dir_all(out_dir).map_err(|e| RegistryError::io("create out_dir", e))?;
    let mut sums = BTreeMap::<String, String>::new();
    let mut emit = |name: &str, bytes: &[u8]| -> Result<(), RegistryError> {
        fs::write(out_dir.join(name), bytes).map_err(|e| RegistryError::io(name, e))?;
        sums.insert(name.to_string(), hex_encode(&sha256(bytes)));
        Ok(())
    };
    emit("app.vrb", &built.vrb_bytes)?;
    emit("vuro.lock", lockfile_text.as_bytes())?;
    if let Some((scene_bytes, _)) = &scene_payload {
        emit("vuro_scene.vurosoa1", scene_bytes)?;
    }
    emit("sovereign_manifest.json", manifest_json.as_bytes())?;
    let sums_text: String = sums.into_iter().map(|(k, v)| format!("{v}  {k}\n")).collect();
    fs::write(out_dir.join("SHA256SUMS"), sums_text.as_bytes()).map_err(|e| RegistryError::io("SHA256SUMS", e))?;

    let dist_audit = audit_pure_sovereign_tree(out_dir)?;
    verify_sovereign_dist(out_dir, Some(&signer_pubkey))?;
    Ok(SovereignBuildReport {
        package: manifest.package.name,
        version: manifest.package.version.to_string(),
        target_isa: config.target_isa,
        signer_pubkey,
        sri_sha384,
        header_sri_sha384,
        merkle_root: built.merkle_root,
        lockfile_sha256,
        required_effects: effective_effects,
        vuro_modules_checked,
        webabi_corpus_sha256,
        webabi_opcodes,
        scene: scene_info,
        registry_checkpoint,
        source_audit,
        dist_audit,
        manifest_json,
    })
}

/// Verifies an emitted `--pure-sovereign` output directory (tree hygiene, `SHA256SUMS`, `VRB2`, manifest, scene).
pub fn verify_sovereign_dist(out_dir: &Path, expected_signer: Option<&[u8; 32]>) -> Result<PureSovereignAudit, RegistryError> {
    let audit = audit_pure_sovereign_tree(out_dir)?;
    let files = collect_rel_files_no_symlinks(out_dir)?;
    let sums_raw = fs::read_to_string(out_dir.join("SHA256SUMS"))
        .map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, "missing SHA256SUMS in dist dir", "rebuild with --pure-sovereign"))?;
    let mut listed = BTreeSet::new();
    for line in sums_raw.lines() {
        if line.is_empty() { continue; }
        let Some((hex_d, rel)) = line.split_once("  ") else {
            return fail(RegistryErrorKind::SnapshotTampered, "malformed SHA256SUMS entry", "rebuild dist dir");
        };
        if rel.starts_with('/') || rel.contains("..") || rel.contains('\\') || !listed.insert(rel.to_string()) {
            return fail(RegistryErrorKind::SnapshotTampered, format!("unsafe SHA256SUMS entry `{rel}`"), "rebuild dist dir");
        }
        let exp = decode_hex::<32>(hex_d)?;
        let data = fs::read(out_dir.join(rel)).map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("missing dist artifact `{rel}`"), "rebuild dist dir"))?;
        if !ct_eq(&sha256(&data), &exp) {
            return fail(RegistryErrorKind::SnapshotTampered, format!("SHA-256 mismatch on `{rel}`"), "reject tampered dist artifact");
        }
    }
    let actual: BTreeSet<String> = files.into_iter().filter(|f| f != "SHA256SUMS").collect();
    if listed != actual {
        return fail(RegistryErrorKind::SnapshotTampered, "dist directory contains unlisted or missing artifacts", "rebuild clean output directory");
    }
    let m_raw = fs::read_to_string(out_dir.join("sovereign_manifest.json")).map_err(|e| RegistryError::io("read sovereign_manifest.json", e))?;
    let m_val = parse_json(&m_raw).map_err(|e| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("invalid sovereign_manifest.json: {e}"), "rebuild dist dir"))?;
    let o = as_obj(&m_val, "sovereign_manifest.json")?;
    if get_u64(o, "js_bytes")? != 0
        || get_u64(o, "package_json_count")? != 0
        || get_u64(o, "node_modules_entries")? != 0
        || req_field(o, "pure_sovereign_certified")? != &JsonValue::Bool(true)
    {
        return fail(RegistryErrorKind::PureSovereignViolation { path: "sovereign_manifest.json".into(), reason: "manifest certification fields failed".into() }, "sovereign_manifest.json is not pure-sovereign certified", "rebuild with --pure-sovereign");
    }
    let target = TargetIsa::from_str_name(&get_str(o, "target_isa")?)?;
    validate_sovereign_target_isa(target)?;
    let pk = decode_hex::<32>(&get_str(o, "signer_pubkey")?)?;
    if expected_signer.is_some_and(|e| !ct_eq(e, &pk)) {
        return fail(RegistryErrorKind::InvalidVrb2, "dist signer_pubkey differs from pinned key", "verify signing key");
    }
    let vrb_bytes = fs::read(out_dir.join("app.vrb")).map_err(|e| RegistryError::io("read app.vrb", e))?;
    let decoded = decode_and_verify_vrb2(&vrb_bytes, Some(&pk))?;
    if decoded.header.target_isa != target || (decoded.header.flags & VRB_FLAG_CAPABILITY_SIGNED) == 0 {
        return fail(RegistryErrorKind::InvalidVrb2, "app.vrb target or signature flag mismatches manifest", "rebuild dist dir");
    }
    if compute_sri_sha384(&vrb_bytes) != get_str(o, "sri_sha384")? {
        return fail(RegistryErrorKind::SriMismatch, "app.vrb sri_sha384 mismatches sovereign_manifest.json", "reject tampered bundle");
    }
    if !ct_eq(&decoded.header.merkle_root, &decode_hex::<32>(&get_str(o, "merkle_root")?)?) {
        return fail(RegistryErrorKind::SnapshotTampered, "app.vrb merkle_root mismatches sovereign_manifest.json", "reject tampered bundle");
    }
    let lock_bytes = fs::read(out_dir.join("vuro.lock")).map_err(|e| RegistryError::io("read vuro.lock", e))?;
    if !ct_eq(&sha256(&lock_bytes), &decode_hex::<32>(&get_str(o, "lockfile_sha256")?)?) {
        return fail(RegistryErrorKind::SnapshotTampered, "vuro.lock sha256 mismatches sovereign_manifest.json", "reject tampered lockfile");
    }
    if let JsonValue::Object(sc) = req_field(o, "scene_vurosoa1")? {
        let sc_bytes = fs::read(out_dir.join(get_str(sc, "file")?)).map_err(|e| RegistryError::io("read vuro_scene.vurosoa1", e))?;
        let view = decode_scene(&sc_bytes)?;
        view.verify_acyclic()?;
        if !ct_eq(&sha256(&sc_bytes), &decode_hex::<32>(&get_str(sc, "sha256")?)?) {
            return fail(RegistryErrorKind::InvalidSceneLayout, "scene sha256 mismatches sovereign_manifest.json", "reject tampered scene");
        }
    }
    Ok(audit)
}
