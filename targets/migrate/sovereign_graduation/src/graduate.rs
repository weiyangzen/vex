// SPDX-License-Identifier: Apache-2.0
//! Unified full-stack graduation driver for `mig#MIG-010`:
//! Tier-C burn-down -> micro-npm evaporation -> `vuro-v14-core` check ->
//! `vuro-sovereign-registry::build_pure_sovereign` -> RFC 6962 Merkle publish ->
//! pure-sovereign tree audit -> live `pre`/`post` contracts -> paired `ABBA/BAAB`
//! differential parity & unclamped timing against a persistent Node.js V8 worker.

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

use vuro_hybrid_partitioner::lookup_stdlib_replacement;
use vuro_open_idls::crypto::ed25519_public_key;
use vuro_pkg_vrb::{decode_and_verify_vrb2, hex_encode, EffectSet};
use vuro_sovereign_registry::{
    audit_pure_sovereign_tree, build_pure_sovereign, verify_checkpoint, verify_inclusion_proof,
    verify_sovereign_dist, CheckpointTracker, PublishEntry, SovereignBuildConfig, VuroRegistry,
};
use vuro_v14_core::{check_module, parse_module};
use vuro_v14_stdlib::json::{parse_json, write_json_string, JsonValue};
use vuro_web_abi_v1::compile_standard_corpus;

use crate::apps_12::{
    build_app_scene, format_mock_package_json, format_vuro_manifest, ReferenceApp, REFERENCE_APPS,
};
use crate::codemod::burn_down_tier_c;
use crate::{ENGINE_TAG, METHODOLOGY_NOTE};

const REGISTRY_ORIGIN: &str = "vuro.graduation.registry.v2";
const REGISTRY_NAMESPACE: &str = "vuro-apps";

#[derive(Debug, Clone)]
pub struct GraduateConfig {
    pub rounds: usize,
    pub node_bin: String,
    pub registry_seed: [u8; 32],
    pub publisher_seed: [u8; 32],
}

impl Default for GraduateConfig {
    fn default() -> Self {
        Self {
            rounds: 3,
            node_bin: "node".into(),
            registry_seed: [0x24u8; 32],
            publisher_seed: [0x42u8; 32],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaporatedDep {
    pub npm_name: String,
    pub category: String,
    pub vuro_module: String,
    pub vuro_symbols: String,
}

#[derive(Debug, Clone)]
pub struct AppGraduationReport {
    pub id: String,
    pub slug: String,
    pub pkg_name: String,
    pub pillar: String,
    pub target_isa: String,
    pub effects: Vec<String>,
    pub tier_c_before: usize,
    pub tier_c_after: usize,
    pub codemods_applied: Vec<String>,
    pub evaporated_deps: Vec<EvaporatedDep>,
    pub vrb2_bytes: usize,
    pub vrb2_sri_sha384: String,
    pub webabi_opcodes_verified: usize,
    pub scene_nodes_emitted: u32,
    pub js_bytes: u64,
    pub package_json_count: usize,
    pub node_modules_entries: usize,
    pub pure_sovereign_certified: bool,
    pub registry_leaf_index: u64,
    pub inclusion_proof_verified: bool,
    pub contract_valid_ok: bool,
    pub contract_invalid_rejected: bool,
    pub contract_sample_output: u64,
    pub schedule: &'static str,
    pub bench_iters: u32,
    pub v8_median_ns: f64,
    pub vuro_median_ns: f64,
    pub speedup_ratio: f64,
    pub matched: bool,
}

#[derive(Debug, Clone)]
pub struct GraduationReceipt {
    pub status: &'static str,
    pub engine: &'static str,
    pub methodology_note: &'static str,
    pub apps_graduated: usize,
    pub total_tier_c_before: usize,
    pub total_tier_c_after: usize,
    pub total_codemods_applied: usize,
    pub total_deps_evaporated: usize,
    pub total_js_bytes: u64,
    pub total_package_json_count: usize,
    pub total_node_modules_entries: usize,
    pub registry_origin: String,
    pub registry_tree_size: u64,
    pub merkle_root: String,
    pub all_inclusion_proofs_verified: bool,
    pub consistency_chain_verified: bool,
    pub webabi_domains: usize,
    pub webabi_opcodes_catalog: usize,
    pub contracts_verified: usize,
    pub contract_negative_rejects: usize,
    pub rounds: usize,
    pub v8_matched: usize,
    pub v8_divergences: usize,
    pub node_version: String,
    pub geomean_speedup: f64,
    pub apps: Vec<AppGraduationReport>,
}

impl GraduationReceipt {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(4096);
        s.push_str("{\"status\":");
        write_json_string(&mut s, self.status);
        s.push_str(",\"engine\":");
        write_json_string(&mut s, self.engine);
        s.push_str(",\"methodology_note\":");
        write_json_string(&mut s, self.methodology_note);
        let _ = write!(
            s,
            ",\"apps_graduated\":{},\"total_tier_c_before\":{},\"total_tier_c_after\":{},\"total_codemods_applied\":{},\"total_deps_evaporated\":{},\"total_js_bytes\":{},\"total_package_json_count\":{},\"total_node_modules_entries\":{},\"registry_origin\":",
            self.apps_graduated,
            self.total_tier_c_before,
            self.total_tier_c_after,
            self.total_codemods_applied,
            self.total_deps_evaporated,
            self.total_js_bytes,
            self.total_package_json_count,
            self.total_node_modules_entries,
        );
        write_json_string(&mut s, &self.registry_origin);
        let _ = write!(s, ",\"registry_tree_size\":{},\"merkle_root\":", self.registry_tree_size);
        write_json_string(&mut s, &self.merkle_root);
        let _ = write!(
            s,
            ",\"all_inclusion_proofs_verified\":{},\"consistency_chain_verified\":{},\"webabi_domains\":{},\"webabi_opcodes_catalog\":{},\"contracts_verified\":{},\"contract_negative_rejects\":{},\"rounds\":{},\"v8_matched\":{},\"v8_divergences\":{},\"node_version\":",
            self.all_inclusion_proofs_verified,
            self.consistency_chain_verified,
            self.webabi_domains,
            self.webabi_opcodes_catalog,
            self.contracts_verified,
            self.contract_negative_rejects,
            self.rounds,
            self.v8_matched,
            self.v8_divergences,
        );
        write_json_string(&mut s, &self.node_version);
        let _ = write!(s, ",\"geomean_speedup\":{:.6},\"apps\":[", self.geomean_speedup);
        for (i, a) in self.apps.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            write_app_json(&mut s, a);
        }
        s.push_str("]}");
        s
    }
}

fn write_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_json_string(out, item);
    }
    out.push(']');
}

fn write_app_json(s: &mut String, a: &AppGraduationReport) {
    s.push_str("{\"id\":");
    write_json_string(s, &a.id);
    s.push_str(",\"slug\":");
    write_json_string(s, &a.slug);
    s.push_str(",\"pkg_name\":");
    write_json_string(s, &a.pkg_name);
    s.push_str(",\"pillar\":");
    write_json_string(s, &a.pillar);
    s.push_str(",\"target_isa\":");
    write_json_string(s, &a.target_isa);
    s.push_str(",\"effects\":");
    write_str_array(s, &a.effects);
    let _ = write!(
        s,
        ",\"tier_c_before\":{},\"tier_c_after\":{},\"codemods_applied\":",
        a.tier_c_before, a.tier_c_after
    );
    write_str_array(s, &a.codemods_applied);
    let dep_names: Vec<String> = a
        .evaporated_deps
        .iter()
        .map(|d| format!("{}->{}", d.npm_name, d.vuro_module))
        .collect();
    s.push_str(",\"evaporated_deps\":");
    write_str_array(s, &dep_names);
    let _ = write!(s, ",\"vrb2_bytes\":{},\"vrb2_sri_sha384\":", a.vrb2_bytes);
    write_json_string(s, &a.vrb2_sri_sha384);
    let _ = write!(
        s,
        ",\"webabi_opcodes_verified\":{},\"scene_nodes_emitted\":{},\"js_bytes\":{},\"package_json_count\":{},\"node_modules_entries\":{},\"pure_sovereign_certified\":{},\"registry_leaf_index\":{},\"inclusion_proof_verified\":{},\"contract_valid_ok\":{},\"contract_invalid_rejected\":{},\"contract_sample_output\":{},\"schedule\":",
        a.webabi_opcodes_verified,
        a.scene_nodes_emitted,
        a.js_bytes,
        a.package_json_count,
        a.node_modules_entries,
        a.pure_sovereign_certified,
        a.registry_leaf_index,
        a.inclusion_proof_verified,
        a.contract_valid_ok,
        a.contract_invalid_rejected,
        a.contract_sample_output,
    );
    write_json_string(s, a.schedule);
    let _ = write!(
        s,
        ",\"bench_iters\":{},\"v8_median_ns\":{:.2},\"vuro_median_ns\":{:.2},\"speedup_ratio\":{:.6},\"matched\":{}}}",
        a.bench_iters, a.v8_median_ns, a.vuro_median_ns, a.speedup_ratio, a.matched
    );
}

#[derive(Clone, Copy)]
enum Actor {
    Vuro,
    V8,
}

fn schedule_for(idx: usize) -> (&'static str, [Actor; 4]) {
    if (idx & 1) == 0 {
        ("ABBA", [Actor::Vuro, Actor::V8, Actor::V8, Actor::Vuro])
    } else {
        ("BAAB", [Actor::V8, Actor::Vuro, Actor::Vuro, Actor::V8])
    }
}

fn median_ns(samples: &mut [u64]) -> f64 {
    samples.sort_unstable();
    let m = samples.len() / 2;
    if samples.len() % 2 == 1 {
        samples[m] as f64
    } else {
        (samples[m - 1] as f64 + samples[m] as f64) / 2.0
    }
}

fn parse_effect_set(names: &[&str]) -> Result<EffectSet, String> {
    let mut set = EffectSet::PURE;
    for &n in names {
        let bit = match n {
            "pure" => EffectSet::PURE,
            "alloc" => EffectSet::ALLOC,
            "io" => EffectSet::IO,
            "net" => EffectSet::NET,
            "fs_read" => EffectSet::FS_READ,
            "fs_write" => EffectSet::FS_WRITE,
            "async_io" => EffectSet::ASYNC_IO,
            "clock" => EffectSet::CLOCK,
            "env" => EffectSet::ENV,
            "ffi" => EffectSet::FFI,
            other => return Err(format!("unknown effect `{other}`")),
        };
        set = set.union(bit);
    }
    Ok(set)
}

fn evaporate_mock_deps(app: &ReferenceApp) -> Result<Vec<EvaporatedDep>, String> {
    let raw = format_mock_package_json(app);
    let val = parse_json(&raw).map_err(|e| format!("{}: mock manifest parse error: {e}", app.id))?;
    let JsonValue::Object(root) = val else {
        return Err(format!("{}: mock manifest root is not object", app.id));
    };
    let deps_val = root
        .iter()
        .find(|(k, _)| k.as_str() == "dependencies")
        .map(|(_, v)| v)
        .ok_or_else(|| format!("{}: missing dependencies object", app.id))?;
    let JsonValue::Object(deps) = deps_val else {
        return Err(format!("{}: dependencies field is not object", app.id));
    };
    let mut out = Vec::with_capacity(deps.len());
    for (name, _) in deps {
        let rep = lookup_stdlib_replacement(name)
            .ok_or_else(|| format!("{}: unmapped legacy dependency `{name}`", app.id))?;
        out.push(EvaporatedDep {
            npm_name: name.clone(),
            category: rep.category.into(),
            vuro_module: rep.vuro_module.into(),
            vuro_symbols: rep.vuro_symbols.into(),
        });
    }
    Ok(out)
}

fn run_native_slot(app: &ReferenceApp, base_seed: u64, iters: u32) -> (u64, u64, u32) {
    let f = app.native_fn;
    let start = Instant::now();
    let mut sample = 0u64;
    let mut hash = 2_166_136_261u32;
    for i in 0..iters {
        let out = black_box(f(black_box(base_seed.wrapping_add(u64::from(i)))));
        if i == 0 {
            sample = out;
        }
        hash = (hash ^ (out as u32)).wrapping_mul(16_777_619);
    }
    let elapsed = start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
    (elapsed, sample, black_box(hash))
}

struct NodeWorker {
    version: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl NodeWorker {
    fn spawn(node_bin: &str) -> Result<Self, String> {
        let ver_out = Command::new(node_bin)
            .arg("-v")
            .output()
            .map_err(|e| format!("failed to run `{node_bin} -v`: {e}"))?;
        if !ver_out.status.success() {
            return Err(format!("`{node_bin} -v` exited with {}", ver_out.status));
        }
        let version = String::from_utf8_lossy(&ver_out.stdout).trim().to_string();

        let mut script = String::from(
            "const crypto = require('node:crypto');\nconst readline = require('node:readline');\nconst KERNELS = [\n",
        );
        for app in &REFERENCE_APPS {
            script.push_str(app.js_kernel);
            script.push_str(",\n");
        }
        script.push_str(
            "];\nconst rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });\n\
             rl.on('line', (line) => {\n\
               const p = line.trim().split(' ');\n\
               if (p.length !== 4 || p[0] !== 'RUN') return;\n\
               const fn = KERNELS[Number(p[1])];\n\
               const base = Number(p[2]);\n\
               const iters = Number(p[3]);\n\
               const t0 = process.hrtime.bigint();\n\
               let sample = 0, h = 2166136261;\n\
               for (let i = 0; i < iters; i++) {\n\
                 const out = fn(base + i) >>> 0;\n\
                 if (i === 0) sample = out;\n\
                 h = Math.imul((h ^ out) >>> 0, 16777619) >>> 0;\n\
               }\n\
               const dt = process.hrtime.bigint() - t0;\n\
               process.stdout.write(`${dt} ${sample} ${h}\\n`);\n\
             });\n",
        );
        let mut child = Command::new(node_bin)
            .arg("-e")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed to spawn persistent `{node_bin}` worker: {e}"))?;
        let stdin = child.stdin.take().ok_or("failed to capture node stdin")?;
        let stdout = child.stdout.take().ok_or("failed to capture node stdout")?;
        Ok(Self { version, child, stdin: Some(stdin), stdout: BufReader::new(stdout) })
    }

    fn run_slot(&mut self, idx: usize, base_seed: u64, iters: u32) -> Result<(u64, u64, u32), String> {
        let stdin = self.stdin.as_mut().ok_or("node worker stdin closed")?;
        writeln!(stdin, "RUN {idx} {base_seed} {iters}")
            .map_err(|e| format!("write node worker: {e}"))?;
        stdin.flush().map_err(|e| format!("flush node worker: {e}"))?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).map_err(|e| format!("read node worker: {e}"))?;
        if n == 0 {
            return Err(format!("node worker exited prematurely on app index {idx}"));
        }
        let mut parts = line.split_whitespace();
        let ns: u64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed node elapsed_ns: `{line}`"))?;
        let sample: u64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed node sample: `{line}`"))?;
        let hash: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed node hash: `{line}`"))?;
        Ok((ns, sample, hash))
    }
}

impl Drop for NodeWorker {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if self.child.wait().is_err() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Runs the complete graduation pipeline for all 12 reference apps under `out_dir`.
pub fn graduate_all(out_dir: &Path, cfg: &GraduateConfig) -> Result<GraduationReceipt, String> {
    if cfg.rounds == 0 {
        return Err("rounds must be >= 1".into());
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("create out_dir {}: {e}", out_dir.display()))?;
    let corpus = compile_standard_corpus()
        .map_err(|ds| format!("compile VuroWebABI standard corpus failed ({} diags)", ds.len()))?;
    let mut registry = VuroRegistry::new(REGISTRY_ORIGIN, cfg.registry_seed)
        .map_err(|e| format!("init VuroRegistry: {e}"))?;
    let reg_pubkey = registry.registry_pubkey();
    let pub_pubkey = ed25519_public_key(&cfg.publisher_seed);
    registry
        .register_namespace(REGISTRY_NAMESPACE, pub_pubkey)
        .map_err(|e| format!("register namespace: {e}"))?;
    let mut tracker = CheckpointTracker::new(REGISTRY_ORIGIN, reg_pubkey);
    let mut consistency_ok = true;
    let mut worker = NodeWorker::spawn(&cfg.node_bin)?;

    let mut reports = Vec::with_capacity(REFERENCE_APPS.len());
    let (mut total_tc_before, mut total_tc_after, mut total_cm, mut total_deps) = (0, 0, 0, 0);
    let (mut total_js_bytes, mut total_pkg_json, mut total_nm) = (0u64, 0usize, 0usize);
    let (mut contracts_ok, mut neg_rejects, mut v8_matched, mut v8_div) = (0, 0, 0, 0);
    let mut ln_speedup_sum = 0.0f64;

    for (idx, app) in REFERENCE_APPS.iter().enumerate() {
        let burn = burn_down_tier_c(&format!("src/{}.ts", app.slug), app.legacy_ts)?;
        if burn.tier_c_before == 0 || !burn.is_graduatable() {
            return Err(format!(
                "{}: burn-down failed (before={}, after={}, blockers={})",
                app.id, burn.tier_c_before, burn.tier_c_after, burn.remaining_blockers.len()
            ));
        }
        let codemods: Vec<String> = burn.applied_codemods.iter().map(|c| c.rule_code.into()).collect();
        if !codemods.iter().any(|c| c == app.expected_codemod) {
            return Err(format!("{}: expected codemod `{}` not applied", app.id, app.expected_codemod));
        }
        let evaporated = evaporate_mock_deps(app)?;

        parse_module(app.vuro_module)
            .map_err(|ds| format!("{}: vuro v1.4 parse failed ({} diags)", app.id, ds.len()))?;
        check_module(app.vuro_module)
            .map_err(|ds| format!("{}: vuro v1.4 check failed ({} diags)", app.id, ds.len()))?;

        let app_root = out_dir.join(app.id);
        let src_dir = app_root.join("src");
        let dist_dir = app_root.join("dist");
        for sub in [&src_dir, &dist_dir] {
            if sub.exists() {
                fs::remove_dir_all(sub).map_err(|e| format!("clean {}: {e}", sub.display()))?;
            }
        }
        fs::create_dir_all(src_dir.join("src"))
            .map_err(|e| format!("mkdir {}/src/src: {e}", app.id))?;
        let raw_toml = format_vuro_manifest(app);
        fs::write(src_dir.join("vuro.toml"), &raw_toml)
            .map_err(|e| format!("write {}/vuro.toml: {e}", app.id))?;
        fs::write(src_dir.join("src/main.vuro"), app.vuro_module)
            .map_err(|e| format!("write {}/main.vuro: {e}", app.id))?;

        let declared_effects = parse_effect_set(app.effects)?;
        let build_cfg = SovereignBuildConfig {
            target_isa: app.target_isa,
            signing_seed: cfg.publisher_seed,
            max_allowed_effects: Some(declared_effects),
            webabi_imports: app.webabi_imports.iter().map(|(i, s)| ((*i).into(), (*s).into())).collect(),
            scene: build_app_scene(app)?,
        };
        let built = build_pure_sovereign(&src_dir, &dist_dir, &build_cfg, None)
            .map_err(|e| format!("{}: build_pure_sovereign failed: {e}", app.id))?;
        let audit = audit_pure_sovereign_tree(&dist_dir)
            .map_err(|e| format!("{}: dist audit failed: {e}", app.id))?;
        verify_sovereign_dist(&dist_dir, Some(&pub_pubkey))
            .map_err(|e| format!("{}: verify_sovereign_dist failed: {e}", app.id))?;
        let vrb2_bytes = fs::read(dist_dir.join("app.vrb"))
            .map_err(|e| format!("{}: read app.vrb: {e}", app.id))?;
        decode_and_verify_vrb2(&vrb2_bytes, Some(&pub_pubkey))
            .map_err(|e| format!("{}: VRB2 verify failed: {e}", app.id))?;

        let prev_size = registry.tree_size();
        let pub_receipt = registry
            .publish(PublishEntry {
                namespace: REGISTRY_NAMESPACE.into(),
                raw_manifest_toml: raw_toml,
                declared_effects,
                vrb2_bytes: vrb2_bytes.clone(),
                sri_sha384: built.sri_sha384.clone(),
                publisher_pubkey: pub_pubkey,
            })
            .map_err(|e| format!("{}: registry publish failed: {e}", app.id))?;
        verify_checkpoint(&pub_receipt.checkpoint, Some(&reg_pubkey))
            .map_err(|e| format!("{}: checkpoint verify failed: {e}", app.id))?;
        let cons = if prev_size > 0 { registry.consistency_proof(prev_size) } else { None };
        if tracker.observe(&pub_receipt.checkpoint, cons.as_ref()).is_err() {
            consistency_ok = false;
        }

        let valid_seed = app.contract.valid_seed;
        let sample_out = (app.native_fn)(valid_seed);
        let contract_valid_ok =
            (app.contract.pre_fn)(valid_seed) && (app.contract.post_fn)(valid_seed, sample_out);
        let contract_invalid_rejected = !(app.contract.pre_fn)(app.contract.invalid_seed);
        if contract_valid_ok {
            contracts_ok += 1;
        }
        if contract_invalid_rejected {
            neg_rejects += 1;
        }

        let warmup_iters = app.bench_iters.min(8).max(1);
        let _ = run_native_slot(app, valid_seed, warmup_iters);
        let _ = worker.run_slot(idx, valid_seed, warmup_iters)?;

        let (sched_name, slots) = schedule_for(idx);
        let mut vuro_ns = Vec::with_capacity(cfg.rounds * 2);
        let mut v8_ns = Vec::with_capacity(cfg.rounds * 2);
        let mut expected_pair: Option<(u64, u32)> = None;
        let mut matched = true;
        for _ in 0..cfg.rounds {
            for actor in slots {
                let (dt, smp, hash) = match actor {
                    Actor::Vuro => run_native_slot(app, valid_seed, app.bench_iters),
                    Actor::V8 => worker.run_slot(idx, valid_seed, app.bench_iters)?,
                };
                match actor {
                    Actor::Vuro => vuro_ns.push(dt),
                    Actor::V8 => v8_ns.push(dt),
                }
                match expected_pair {
                    None => expected_pair = Some((smp, hash)),
                    Some(exp) if exp != (smp, hash) => matched = false,
                    _ => {}
                }
            }
        }
        if expected_pair.is_some_and(|(s, _)| s != sample_out) {
            matched = false;
        }
        let v8_med = median_ns(&mut v8_ns);
        let vuro_med = median_ns(&mut vuro_ns);
        let ratio = v8_med.max(1.0) / vuro_med.max(1.0);
        ln_speedup_sum += ratio.ln();
        if matched {
            v8_matched += 1;
        } else {
            v8_div += 1;
        }

        total_tc_before += burn.tier_c_before;
        total_tc_after += burn.tier_c_after;
        total_cm += burn.applied_codemods.iter().map(|c| c.occurrences).sum::<usize>();
        total_deps += evaporated.len();
        total_js_bytes += audit.js_bytes;
        total_pkg_json += audit.package_json_count;
        total_nm += audit.node_modules_entries;

        reports.push(AppGraduationReport {
            id: app.id.into(),
            slug: app.slug.into(),
            pkg_name: app.pkg_name.into(),
            pillar: app.pillar.as_str().into(),
            target_isa: app.target_isa.as_str().into(),
            effects: app.effects.iter().map(|s| (*s).into()).collect(),
            tier_c_before: burn.tier_c_before,
            tier_c_after: burn.tier_c_after,
            codemods_applied: codemods,
            evaporated_deps: evaporated,
            vrb2_bytes: vrb2_bytes.len(),
            vrb2_sri_sha384: built.sri_sha384,
            webabi_opcodes_verified: built.webabi_opcodes.len(),
            scene_nodes_emitted: built.scene.map_or(0, |sc| sc.node_count),
            js_bytes: audit.js_bytes,
            package_json_count: audit.package_json_count,
            node_modules_entries: audit.node_modules_entries,
            pure_sovereign_certified: audit.is_clean(),
            registry_leaf_index: pub_receipt.leaf_index,
            inclusion_proof_verified: false,
            contract_valid_ok,
            contract_invalid_rejected,
            contract_sample_output: sample_out,
            schedule: sched_name,
            bench_iters: app.bench_iters,
            v8_median_ns: v8_med,
            vuro_median_ns: vuro_med,
            speedup_ratio: ratio,
            matched,
        });
    }

    let final_root = registry.checkpoint().root_hash;
    let mut all_proofs_ok = true;
    for rep in &mut reports {
        let verified = registry
            .log()
            .raw_leaf(rep.registry_leaf_index)
            .zip(registry.inclusion_proof(rep.registry_leaf_index))
            .is_some_and(|(leaf, proof)| verify_inclusion_proof(leaf, &proof, &final_root));
        rep.inclusion_proof_verified = verified;
        all_proofs_ok &= verified;
    }

    let geomean_speedup = (ln_speedup_sum / (reports.len() as f64)).exp();
    Ok(GraduationReceipt {
        status: if v8_div == 0 && all_proofs_ok && consistency_ok && total_js_bytes == 0 {
            "ok"
        } else {
            "failed"
        },
        engine: ENGINE_TAG,
        methodology_note: METHODOLOGY_NOTE,
        apps_graduated: reports.len(),
        total_tier_c_before: total_tc_before,
        total_tier_c_after: total_tc_after,
        total_codemods_applied: total_cm,
        total_deps_evaporated: total_deps,
        total_js_bytes,
        total_package_json_count: total_pkg_json,
        total_node_modules_entries: total_nm,
        registry_origin: REGISTRY_ORIGIN.into(),
        registry_tree_size: registry.tree_size(),
        merkle_root: hex_encode(&final_root),
        all_inclusion_proofs_verified: all_proofs_ok,
        consistency_chain_verified: consistency_ok,
        webabi_domains: corpus.domains.len(),
        webabi_opcodes_catalog: corpus.opcodes.len(),
        contracts_verified: contracts_ok,
        contract_negative_rejects: neg_rejects,
        rounds: cfg.rounds,
        v8_matched,
        v8_divergences: v8_div,
        node_version: worker.version.clone(),
        geomean_speedup,
        apps: reports,
    })
}
