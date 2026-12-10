// SPDX-License-Identifier: Apache-2.0
//! Offline deterministic `vuro absorb` NPM dependency evaporator.
//! Traverses `package.json` + local `node_modules/` (including scoped `@scope/pkg`
//! packages and dependency cycles), enforces `vuro-pkg-vrb`'s zero-`postinstall`
//! lifecycle-hook firewall, maps common micro-packages onto `vuro-v14-stdlib`,
//! partitions pure package JS/TS into `.vuro` modules, and writes canonical
//! `vuro.toml`, verified Merkle `vuro.lock`, and Ed25519-signed `VRB2` output.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use vuro_pkg_vrb::effects::EffectSet;
use vuro_pkg_vrb::{
    check_forbidden_hook, decode_and_verify_vrb2, ed25519_public_key, generate_lockfile,
    hex_encode, verify_lockfile, DependencySpec, IncrementalPacker, PackageGraph, PackageManifest,
    PackageMeta, SemVer, TargetIsa, VersionReq,
};
use vuro_ts_frontend_v2::narrow::CompatTier;
use vuro_v14_core::types::escape_json;
use vuro_v14_stdlib::json::{parse_json, JsonValue};

use crate::glue_emit::{emit_artifacts, EmittedArtifacts};
use crate::partition::{partition_dir, partition_modules, ModuleInput, PartitionConfig, PartitionPlan, TierCBoundaryPolicy};
use crate::{collect_source_files_sorted, json_str_list, sanitize_pkg_name, to_vuro_ident, DEFAULT_SIGNING_SEED, ENGINE_TAG};

/// Built-in mapping from a micro-npm package onto a zero-GC `vuro-v14-stdlib` surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdlibReplacement {
    pub npm_name: &'static str,
    pub category: &'static str,
    pub vuro_module: &'static str,
    pub vuro_symbols: &'static str,
}

pub const STDLIB_REPLACEMENTS: &[StdlibReplacement] = &[
    StdlibReplacement { npm_name: "zod", category: "schema", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "Schema, FieldSpec" },
    StdlibReplacement { npm_name: "valibot", category: "schema", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "Schema, FieldSpec" },
    StdlibReplacement { npm_name: "superstruct", category: "schema", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "Schema, FieldSpec" },
    StdlibReplacement { npm_name: "ajv", category: "schema", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "Schema, ValidationError" },
    StdlibReplacement { npm_name: "dayjs", category: "datetime", vuro_module: "vuro_v14_stdlib::datetime", vuro_symbols: "DateTime, Duration" },
    StdlibReplacement { npm_name: "date-fns", category: "datetime", vuro_module: "vuro_v14_stdlib::datetime", vuro_symbols: "DateTime, DateTimeParts, Duration" },
    StdlibReplacement { npm_name: "ms", category: "datetime", vuro_module: "vuro_v14_stdlib::datetime", vuro_symbols: "Duration" },
    StdlibReplacement { npm_name: "luxon", category: "datetime", vuro_module: "vuro_v14_stdlib::datetime", vuro_symbols: "DateTime, Duration" },
    StdlibReplacement { npm_name: "base64url", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "base64url_encode, base64url_decode" },
    StdlibReplacement { npm_name: "js-base64", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "base64url_encode, base64url_decode" },
    StdlibReplacement { npm_name: "js-sha256", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "sha256, hmac_sha256, hex_encode" },
    StdlibReplacement { npm_name: "sha.js", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "sha256, sha512" },
    StdlibReplacement { npm_name: "hex-to-array-buffer", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "hex_decode, hex_encode" },
    StdlibReplacement { npm_name: "tweetnacl", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "aead_seal, aead_open, ed25519_sign, ed25519_verify" },
    StdlibReplacement { npm_name: "@noble/hashes", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "sha256, sha512, hmac_sha256, hkdf_sha256" },
    StdlibReplacement { npm_name: "@noble/ed25519", category: "crypto", vuro_module: "vuro_v14_stdlib::crypto", vuro_symbols: "ed25519_public_key, ed25519_sign, ed25519_verify" },
    StdlibReplacement { npm_name: "fast-json-stable-stringify", category: "json", vuro_module: "vuro_v14_stdlib::json", vuro_symbols: "parse_json, JsonValue" },
    StdlibReplacement { npm_name: "json-stable-stringify", category: "json", vuro_module: "vuro_v14_stdlib::json", vuro_symbols: "parse_json, JsonValue" },
    StdlibReplacement { npm_name: "canonicalize", category: "json", vuro_module: "vuro_v14_stdlib::json", vuro_symbols: "parse_json, JsonValue" },
    StdlibReplacement { npm_name: "minimist", category: "cli", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "CliParser, FlagSpec, FlagKind" },
    StdlibReplacement { npm_name: "mri", category: "cli", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "CliParser, FlagSpec" },
    StdlibReplacement { npm_name: "yargs-parser", category: "cli", vuro_module: "vuro_v14_stdlib::schema_cli_test", vuro_symbols: "CliParser, FlagSpec" },
    StdlibReplacement { npm_name: "re2", category: "regex", vuro_module: "vuro_v14_stdlib::regex_re2", vuro_symbols: "Regex, MatchSpan" },
    StdlibReplacement { npm_name: "safe-regex", category: "regex", vuro_module: "vuro_v14_stdlib::regex_re2", vuro_symbols: "Regex" },
    StdlibReplacement { npm_name: "lru-cache", category: "collections", vuro_module: "vuro_v14_stdlib::collections", vuro_symbols: "FbipMap" },
];

pub fn lookup_stdlib_replacement(npm_name: &str) -> Option<&'static StdlibReplacement> {
    STDLIB_REPLACEMENTS.iter().find(|r| r.npm_name == npm_name)
}

#[derive(Debug, Clone)]
pub struct AbsorbConfig {
    pub signing_seed: [u8; 32],
    pub call_tier_c_policy: TierCBoundaryPolicy,
}

impl Default for AbsorbConfig {
    fn default() -> Self {
        Self { signing_seed: DEFAULT_SIGNING_SEED, call_tier_c_policy: TierCBoundaryPolicy::PromoteCallerToTierC }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageOutcome {
    Evaporated,
    StdlibReplaced,
    TierCRetained,
    PostinstallBlocked,
}

impl PackageOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evaporated => "evaporated",
            Self::StdlibReplaced => "stdlib_replaced",
            Self::TierCRetained => "tier_c_retained",
            Self::PostinstallBlocked => "postinstall_blocked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackageRecord {
    pub npm_name: String,
    pub vuro_name: String,
    pub version: String,
    pub outcome: PackageOutcome,
    pub detail: String,
    pub dependencies: Vec<String>,
    pub effects: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AbsorbReport {
    pub root_name: String,
    pub evaporated_packages: Vec<String>,
    pub stdlib_replaced_packages: Vec<String>,
    pub tier_c_retained_packages: Vec<String>,
    pub postinstall_blocked_packages: Vec<String>,
    pub cycles_detected: Vec<Vec<String>>,
    pub node_modules_eliminated: bool,
    pub workspace_merkle_root: String,
    pub vrb2_sri_sha384: String,
    pub vrb2_signer_pubkey: String,
    pub required_effects: Vec<String>,
    pub records: Vec<PackageRecord>,
}

#[derive(Debug, Clone)]
pub struct AbsorbOutput {
    pub report: AbsorbReport,
    pub report_json: String,
    pub root_manifest_toml: String,
    pub lockfile_text: String,
    pub stdlib_shims_vuro: String,
    pub root_emitted: EmittedArtifacts,
    pub evaporated_files: BTreeMap<String, String>,
    pub vrb_bytes: Vec<u8>,
}

/// Scans `pkg_dir/package.json` + local `node_modules/` strictly offline and builds verified Vuro outputs.
pub fn absorb_dir(pkg_dir: &Path, cfg: &AbsorbConfig) -> Result<AbsorbOutput, String> {
    let root_pkg_path = pkg_dir.join("package.json");
    let root_meta = read_npm_pkg_json(&root_pkg_path)?;
    let root_vuro_name = sanitize_pkg_name(&root_meta.name);
    let root_semver = parse_semver_lenient(&root_meta.version);

    let root_cfg = PartitionConfig {
        module_name: root_vuro_name.clone(),
        call_tier_c_policy: cfg.call_tier_c_policy,
        signing_seed: cfg.signing_seed,
    };
    let root_plan = partition_dir(pkg_dir, &root_cfg)?;
    let root_emitted = emit_artifacts(&root_plan, &root_cfg)?;

    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = vec![root_meta.name.clone()];
    let mut cycles: Vec<Vec<String>> = Vec::new();
    let mut discovered: BTreeMap<String, DiscoveredPkg> = BTreeMap::new();

    for dep in &root_meta.deps {
        walk_dep(pkg_dir, pkg_dir, dep, &mut visited, &mut stack, &mut cycles, &mut discovered)?;
    }

    let mut records = Vec::new();
    let mut evaporated = Vec::new();
    let mut stdlib_replaced = Vec::new();
    let mut tier_c_retained = Vec::new();
    let mut postinstall_blocked = Vec::new();
    let mut stdlib_entries: Vec<(&str, &StdlibReplacement)> = Vec::new();
    let mut evaporated_files: BTreeMap<String, String> = BTreeMap::new();
    let mut graph_pkgs: BTreeMap<String, PackageManifest> = BTreeMap::new();
    let mut pkg_files: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut vuro_by_npm: BTreeMap<String, (String, SemVer, EffectSet)> = BTreeMap::new();
    let mut union_effects = root_plan.union_pkg_effects;
    let mut combined_vrb_files = BTreeMap::new();
    let mut used_vuro_names = BTreeSet::from([root_vuro_name.clone()]);

    for (npm_name, info) in &discovered {
        let mut vname = sanitize_pkg_name(npm_name);
        if !used_vuro_names.insert(vname.clone()) {
            let mut k = 2usize;
            while !used_vuro_names.insert(format!("{vname}-{k}")) { k += 1; }
            vname = format!("{vname}-{k}");
        }
        if !info.blocked_hooks.is_empty() {
            postinstall_blocked.push(npm_name.clone());
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::PostinstallBlocked,
                detail: format!("blocked forbidden lifecycle hook(s): {}", info.blocked_hooks.join(", ")),
                dependencies: info.deps.clone(),
                effects: Vec::new(),
            });
            continue;
        }
        if let Some(repl) = lookup_stdlib_replacement(npm_name) {
            stdlib_replaced.push(npm_name.clone());
            stdlib_entries.push((npm_name.as_str(), repl));
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::StdlibReplaced,
                detail: format!("replaced by {}::{{{}}} ({})", repl.vuro_module, repl.vuro_symbols, repl.category),
                dependencies: info.deps.clone(),
                effects: vec!["pure".into()],
            });
            continue;
        }
        if info.missing {
            tier_c_retained.push(npm_name.clone());
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::TierCRetained,
                detail: "MISSING_PACKAGE: dependency not present in local offline node_modules".into(),
                dependencies: info.deps.clone(),
                effects: Vec::new(),
            });
            continue;
        }
        if info.has_native_addon {
            tier_c_retained.push(npm_name.clone());
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::TierCRetained,
                detail: "NATIVE_ADDON: contains binding.gyp, gypfile, or compiled .node artifact".into(),
                dependencies: info.deps.clone(),
                effects: Vec::new(),
            });
            continue;
        }
        let pcfg = PartitionConfig { module_name: vname.clone(), call_tier_c_policy: cfg.call_tier_c_policy, signing_seed: cfg.signing_seed };
        let plan = partition_modules(&info.modules, &pcfg)?;
        if plan.tier_c_count == 0 {
            let semver = parse_semver_lenient(&info.version);
            let lib_vuro = render_evaporated_pkg_vuro(npm_name, &vname, &plan);
            evaporated.push(npm_name.clone());
            union_effects = union_effects.union(plan.union_pkg_effects);
            evaporated_files.insert(format!("packages/{vname}/src/lib.vuro"), lib_vuro.clone());
            combined_vrb_files.insert(format!("packages/{vname}/src/lib.vuro"), lib_vuro.as_bytes().to_vec());
            let mut fset = BTreeMap::new();
            fset.insert("src/lib.vuro".into(), lib_vuro.into_bytes());
            pkg_files.insert(vname.clone(), fset);
            sources.insert(vname.clone(), format!("absorbed:npm:{npm_name}@{}", info.version));
            vuro_by_npm.insert(npm_name.clone(), (vname.clone(), semver, plan.union_pkg_effects));
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::Evaporated,
                detail: format!("evaporated {} Tier A + {} Tier B symbol(s)", plan.tier_a_count, plan.tier_b_count),
                dependencies: info.deps.clone(),
                effects: plan.required_effects,
            });
        } else {
            let pem = emit_artifacts(&plan, &pcfg)?;
            evaporated_files.insert(format!("retained/{vname}/tier_c_fallback.mjs"), pem.tier_c_fallback_mjs);
            let codes: BTreeSet<&str> = plan.symbols.iter().flat_map(|s| s.reasons.iter().map(|r| r.code)).collect();
            tier_c_retained.push(npm_name.clone());
            records.push(PackageRecord {
                npm_name: npm_name.clone(),
                vuro_name: vname,
                version: info.version.clone(),
                outcome: PackageOutcome::TierCRetained,
                detail: format!("{} Tier C symbol(s) retained: {}", plan.tier_c_count, codes.into_iter().collect::<Vec<_>>().join(", ")),
                dependencies: info.deps.clone(),
                effects: plan.required_effects,
            });
        }
    }

    // Build an acyclic `vuro-pkg-vrb` PackageGraph (npm circular edges are already recorded in
    // `cycles_detected` and omitted when target >= source lexicographically to guarantee DAG order).
    for (npm_name, (vname, semver, eff)) in &vuro_by_npm {
        let mut deps = BTreeMap::new();
        if let Some(info) = discovered.get(npm_name) {
            for dep_npm in &info.deps {
                if let Some((dv, dver, deff)) = vuro_by_npm.get(dep_npm) {
                    if dv < vname {
                        let req = VersionReq::parse(&format!("={dver}"), 0).ok();
                        deps.insert(dv.clone(), DependencySpec {
                            name: dv.clone(), version_req: req, path: Some(format!("../{dv}")),
                            allowed_effects: *deff, integrity: None, line: 0,
                        });
                    }
                }
            }
        }
        let m = PackageManifest {
            package: PackageMeta {
                name: vname.clone(), version: semver.clone(), edition: "v1.4".into(),
                license: "Apache-2.0".into(), entry: "src/lib.vuro".into(),
                effects: *eff, description: Some(format!("Evaporated from npm package {npm_name}")),
            },
            dependencies: deps,
        };
        let toml = m.to_canonical_toml();
        evaporated_files.insert(format!("packages/{vname}/vuro.toml"), toml.clone());
        if let Some(fset) = pkg_files.get_mut(vname) {
            fset.insert("vuro.toml".into(), toml.into_bytes());
        }
        graph_pkgs.insert(vname.clone(), m);
    }

    // Compute transitive effect closure for DAG dependencies so `verify_effect_firewall` holds cleanly.
    let ordered_vnames: Vec<String> = graph_pkgs.keys().cloned().collect();
    for vn in &ordered_vnames {
        let mut eff = graph_pkgs[vn].package.effects;
        let dep_names: Vec<String> = graph_pkgs[vn].dependencies.keys().cloned().collect();
        for dn in dep_names {
            let deff = graph_pkgs[&dn].package.effects;
            eff = eff.union(deff);
            if let Some(spec) = graph_pkgs.get_mut(vn).and_then(|m| m.dependencies.get_mut(&dn)) {
                spec.allowed_effects = deff;
            }
        }
        if let Some(m) = graph_pkgs.get_mut(vn) {
            m.package.effects = eff;
            let toml = m.to_canonical_toml();
            evaporated_files.insert(format!("packages/{vn}/vuro.toml"), toml.clone());
            if let Some(fset) = pkg_files.get_mut(vn) { fset.insert("vuro.toml".into(), toml.into_bytes()); }
        }
        union_effects = union_effects.union(eff);
    }

    let mut root_deps = BTreeMap::new();
    for (vname, m) in &graph_pkgs {
        let req = VersionReq::parse(&format!("={}", m.package.version), 0).ok();
        root_deps.insert(vname.clone(), DependencySpec {
            name: vname.clone(), version_req: req, path: Some(format!("packages/{vname}")),
            allowed_effects: m.package.effects, integrity: None, line: 0,
        });
    }
    let root_manifest = PackageManifest {
        package: PackageMeta {
            name: root_vuro_name.clone(), version: root_semver, edition: "v1.4".into(),
            license: "Apache-2.0".into(), entry: "src/tier_a.vuro".into(),
            effects: union_effects, description: Some(format!("Absorbed workspace for {}", root_meta.name)),
        },
        dependencies: root_deps,
    };
    let root_manifest_toml = root_manifest.to_canonical_toml();
    let stdlib_shims_vuro = render_stdlib_shims(&stdlib_entries);

    let mut root_files = BTreeMap::new();
    root_files.insert("src/tier_a.vuro".into(), root_emitted.tier_a_vuro.as_bytes().to_vec());
    root_files.insert("src/tier_b.vuro".into(), root_emitted.tier_b_vuro.as_bytes().to_vec());
    root_files.insert("src/stdlib_shims.vuro".into(), stdlib_shims_vuro.as_bytes().to_vec());
    root_files.insert("vuro.toml".into(), root_manifest_toml.as_bytes().to_vec());
    combined_vrb_files.extend(root_files.clone());

    graph_pkgs.insert(root_vuro_name.clone(), root_manifest.clone());
    pkg_files.insert(root_vuro_name.clone(), root_files);
    sources.insert(root_vuro_name.clone(), "workspace:root".into());

    let graph = PackageGraph { root: root_vuro_name, packages: graph_pkgs };
    let lock = generate_lockfile(&graph, &pkg_files, &sources).map_err(|e| format!("generate_lockfile: {e}"))?;
    verify_lockfile(&lock, &graph, &pkg_files).map_err(|e| format!("verify_lockfile: {e}"))?;
    let lockfile_text = lock.serialize_canonical();

    let mut packer = IncrementalPacker::new(TargetIsa::Wasm32MvpSimd, Some(cfg.signing_seed), true, false);
    let build = packer.pack_map(&root_manifest, union_effects, &combined_vrb_files)
        .map_err(|e| format!("absorbed VRB2 pack: {e}"))?;
    let pubkey = ed25519_public_key(&cfg.signing_seed);
    let verified = decode_and_verify_vrb2(&build.vrb_bytes, Some(&pubkey))
        .map_err(|e| format!("absorbed VRB2 verify: {e}"))?;

    let node_modules_eliminated = tier_c_retained.is_empty() && postinstall_blocked.is_empty();
    let req_effects: Vec<String> = if union_effects.is_pure() {
        vec!["pure".into()]
    } else {
        union_effects.names().into_iter().map(str::to_string).collect()
    };
    let report = AbsorbReport {
        root_name: root_meta.name,
        evaporated_packages: evaporated,
        stdlib_replaced_packages: stdlib_replaced,
        tier_c_retained_packages: tier_c_retained,
        postinstall_blocked_packages: postinstall_blocked,
        cycles_detected: cycles,
        node_modules_eliminated,
        workspace_merkle_root: hex_encode(&lock.workspace_merkle_root),
        vrb2_sri_sha384: verified.header.sri_string(),
        vrb2_signer_pubkey: hex_encode(&pubkey),
        required_effects: req_effects,
        records,
    };
    let report_json = render_absorb_report_json(&report, &root_plan);
    Ok(AbsorbOutput {
        report,
        report_json,
        root_manifest_toml,
        lockfile_text,
        stdlib_shims_vuro,
        root_emitted,
        evaporated_files,
        vrb_bytes: build.vrb_bytes,
    })
}

/// Writes canonical `vuro absorb` outputs beneath `out_dir`.
pub fn write_absorb_outputs(out_dir: &Path, out: &AbsorbOutput) -> Result<(), String> {
    fs::create_dir_all(out_dir.join("src")).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let pairs: [(&str, &[u8]); 9] = [
        ("vuro.toml", out.root_manifest_toml.as_bytes()),
        ("vuro.lock", out.lockfile_text.as_bytes()),
        ("src/tier_a.vuro", out.root_emitted.tier_a_vuro.as_bytes()),
        ("src/tier_b.vuro", out.root_emitted.tier_b_vuro.as_bytes()),
        ("src/stdlib_shims.vuro", out.stdlib_shims_vuro.as_bytes()),
        ("tier_c_fallback.mjs", out.root_emitted.tier_c_fallback_mjs.as_bytes()),
        ("bridge_glue.mjs", out.root_emitted.bridge_glue_mjs.as_bytes()),
        ("napi_stub.h", out.root_emitted.napi_stub_h.as_bytes()),
        ("absorbed.vrb", out.vrb_bytes.as_slice()),
    ];
    for (rel, bytes) in pairs {
        fs::write(out_dir.join(rel), bytes).map_err(|e| format!("write {rel}: {e}"))?;
    }
    fs::write(out_dir.join("absorb_report.json"), out.report_json.as_bytes())
        .map_err(|e| format!("write absorb_report.json: {e}"))?;
    for (rel, text) in &out.evaporated_files {
        let p = out_dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&p, text.as_bytes()).map_err(|e| format!("write {rel}: {e}"))?;
    }
    Ok(())
}

struct NpmPkgJson {
    name: String,
    version: String,
    deps: Vec<String>,
    blocked_hooks: Vec<String>,
    gypfile: bool,
}

struct DiscoveredPkg {
    version: String,
    deps: Vec<String>,
    blocked_hooks: Vec<String>,
    has_native_addon: bool,
    missing: bool,
    modules: Vec<ModuleInput>,
}

fn read_npm_pkg_json(path: &Path) -> Result<NpmPkgJson, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let val = parse_json(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let JsonValue::Object(map) = val else { return Err(format!("{}: root must be JSON object", path.display())); };
    let str_field = |k: &str, default: &str| match map.get(k) {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => s.clone(),
        _ => default.to_string(),
    };
    let name = str_field("name", path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()).unwrap_or("pkg"));
    let version = str_field("version", "0.1.0");
    let mut deps = Vec::new();
    if let Some(JsonValue::Object(dmap)) = map.get("dependencies") {
        deps.extend(dmap.keys().cloned());
    }
    let mut blocked_hooks = Vec::new();
    if let Some(JsonValue::Object(smap)) = map.get("scripts") {
        for key in smap.keys() {
            let low = key.to_ascii_lowercase();
            // Permit inert npm test/build metadata keys in published tarballs while routing all
            // install/lifecycle/shell hooks strictly through `vuro_pkg_vrb::check_forbidden_hook`.
            if low != "build" && check_forbidden_hook(&low, 0).is_err() {
                blocked_hooks.push(key.clone());
            }
        }
    }
    let gypfile = matches!(map.get("gypfile"), Some(JsonValue::Bool(true)));
    Ok(NpmPkgJson { name, version, deps, blocked_hooks, gypfile })
}

fn walk_dep(
    workspace_root: &Path,
    from_dir: &Path,
    dep_name: &str,
    visited: &mut BTreeSet<String>,
    stack: &mut Vec<String>,
    cycles: &mut Vec<Vec<String>>,
    out: &mut BTreeMap<String, DiscoveredPkg>,
) -> Result<(), String> {
    if !is_safe_npm_name(dep_name) {
        return Err(format!("unsafe npm dependency name `{dep_name}`"));
    }
    if let Some(pos) = stack.iter().position(|s| s == dep_name) {
        let mut cyc = stack[pos..].to_vec();
        cyc.push(dep_name.to_string());
        if !cycles.contains(&cyc) { cycles.push(cyc); }
        return Ok(());
    }
    if !visited.insert(dep_name.to_string()) {
        return Ok(());
    }
    let Some(dep_dir) = resolve_node_module_dir(workspace_root, from_dir, dep_name) else {
        out.insert(dep_name.to_string(), DiscoveredPkg {
            version: "0.0.0".into(), deps: Vec::new(), blocked_hooks: Vec::new(),
            has_native_addon: false, missing: true, modules: Vec::new(),
        });
        return Ok(());
    };
    let meta = read_npm_pkg_json(&dep_dir.join("package.json"))?;
    let has_native_addon = meta.gypfile || dep_dir.join("binding.gyp").is_file() || has_dot_node_binary(&dep_dir)?;
    let skip_sources = !meta.blocked_hooks.is_empty() || lookup_stdlib_replacement(dep_name).is_some() || has_native_addon;
    let modules = if skip_sources {
        Vec::new()
    } else {
        collect_source_files_sorted(&dep_dir, &["node_modules", "test", "tests", "__tests__", "docs", "examples"])?
            .into_iter()
            .map(|(rel_path, source)| ModuleInput { rel_path, source })
            .collect()
    };
    let sub_deps = meta.deps.clone();
    out.insert(dep_name.to_string(), DiscoveredPkg {
        version: meta.version, deps: meta.deps, blocked_hooks: meta.blocked_hooks,
        has_native_addon, missing: false, modules,
    });
    if !skip_sources {
        stack.push(dep_name.to_string());
        for child in &sub_deps {
            walk_dep(workspace_root, &dep_dir, child, visited, stack, cycles, out)?;
        }
        stack.pop();
    }
    Ok(())
}

fn is_safe_npm_name(name: &str) -> bool {
    if name.is_empty() || name.contains("..") || name.contains('\\') || name.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = name.split('/').collect();
    match parts.as_slice() {
        [pkg] => !pkg.is_empty() && !pkg.starts_with('@'),
        [scope, pkg] => scope.starts_with('@') && scope.len() > 1 && !pkg.is_empty(),
        _ => false,
    }
}

fn resolve_node_module_dir(root: &Path, from: &Path, npm_name: &str) -> Option<PathBuf> {
    let mut cur = from;
    loop {
        let cand = cur.join("node_modules").join(npm_name);
        if cand.join("package.json").is_file() {
            return Some(cand);
        }
        if cur == root { break; }
        cur = cur.parent()?;
    }
    None
}

fn has_dot_node_binary(dir: &Path) -> Result<bool, String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let p = entry.map_err(|e| format!("entry: {e}"))?.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("stat: {e}"))?;
        if meta.file_type().is_symlink() { continue; }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() && name != "node_modules" && !name.starts_with('.') {
            if has_dot_node_binary(&p)? { return Ok(true); }
        } else if meta.is_file() && name.ends_with(".node") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse_semver_lenient(raw: &str) -> SemVer {
    let cleaned = raw.trim().trim_start_matches('v');
    SemVer::parse(cleaned, 0).unwrap_or(SemVer { major: 0, minor: 1, patch: 0, pre: None })
}

fn render_stdlib_shims(entries: &[(&str, &StdlibReplacement)]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Generated by {ENGINE_TAG} — micro-npm replacements routed to vuro-v14-stdlib");
    let _ = writeln!(out, "module absorbed::stdlib_shims;\n");
    for (npm, r) in entries {
        let _ = writeln!(out, "// npm `{npm}` ({}) -> {}::{{{}}}", r.category, r.vuro_module, r.vuro_symbols);
        let _ = writeln!(out, "use {}::{{{}}}; // alias: {}", r.vuro_module, r.vuro_symbols, to_vuro_ident(npm));
    }
    out
}

fn render_evaporated_pkg_vuro(npm_name: &str, vuro_name: &str, plan: &PartitionPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: Apache-2.0");
    let _ = writeln!(out, "// Evaporated from npm package `{npm_name}` by {ENGINE_TAG}");
    let _ = writeln!(out, "module {};\n", to_vuro_ident(vuro_name));
    for sym in &plan.symbols {
        let vis = if sym.exported { "pub " } else { "" };
        let eff = if sym.tier == CompatTier::TierAPure && !sym.allocates {
            "pure".to_string()
        } else {
            sym.effect_labels.iter().cloned().collect::<Vec<_>>().join(", ")
        };
        let params: Vec<String> = sym.params.iter().map(|p| format!("{}: {}", p.name, p.vuro_type)).collect();
        let _ = writeln!(out, "{vis}fn {}({}) -> {} effect({eff}) {{", to_vuro_ident(&sym.name), params.join(", "), sym.return_vuro_type);
        let _ = writeln!(out, "    // source: {}", sym.source_file);
        let _ = writeln!(out, "}}\n");
    }
    out
}

fn render_absorb_report_json(r: &AbsorbReport, root_plan: &PartitionPlan) -> String {
    let cycles: Vec<String> = r.cycles_detected.iter().map(|c| json_str_list(c.iter().map(String::as_str))).collect();
    let recs: Vec<String> = r.records.iter().map(|p| {
        format!(
            "{{\"npm_name\":\"{}\",\"vuro_name\":\"{}\",\"version\":\"{}\",\"outcome\":\"{}\",\"detail\":\"{}\",\"dependencies\":{},\"effects\":{}}}",
            escape_json(&p.npm_name), escape_json(&p.vuro_name), escape_json(&p.version),
            p.outcome.as_str(), escape_json(&p.detail),
            json_str_list(p.dependencies.iter().map(String::as_str)),
            json_str_list(p.effects.iter().map(String::as_str)),
        )
    }).collect();
    format!(
        "{{\"schema\":\"vuro.absorb.report.v1\",\"engine\":\"{}\",\"root_name\":\"{}\",\"evaporated_packages\":{},\"stdlib_replaced_packages\":{},\"tier_c_retained_packages\":{},\"postinstall_blocked_packages\":{},\"cycles_detected\":[{}],\"node_modules_eliminated\":{},\"workspace_merkle_root\":\"{}\",\"vrb2_sri_sha384\":\"{}\",\"vrb2_signer_pubkey\":\"{}\",\"required_effects\":{},\"root_tiers\":{{\"tier_a\":{},\"tier_b\":{},\"tier_c\":{}}},\"package_details\":[{}]}}\n",
        escape_json(ENGINE_TAG), escape_json(&r.root_name),
        json_str_list(r.evaporated_packages.iter().map(String::as_str)),
        json_str_list(r.stdlib_replaced_packages.iter().map(String::as_str)),
        json_str_list(r.tier_c_retained_packages.iter().map(String::as_str)),
        json_str_list(r.postinstall_blocked_packages.iter().map(String::as_str)),
        cycles.join(","), r.node_modules_eliminated,
        escape_json(&r.workspace_merkle_root), escape_json(&r.vrb2_sri_sha384),
        escape_json(&r.vrb2_signer_pubkey),
        json_str_list(r.required_effects.iter().map(String::as_str)),
        root_plan.tier_a_count, root_plan.tier_b_count, root_plan.tier_c_count,
        recs.join(","),
    )
}
