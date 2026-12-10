// SPDX-License-Identifier: Apache-2.0
//! Adversarial and end-to-end integration tests for `mig#MIG-010`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_hybrid_partitioner::lookup_stdlib_replacement;
use vuro_open_idls::crypto::ed25519_public_key;
use vuro_sovereign_graduation::{
    burn_down_tier_c, graduate_all, rewrite_source, CodemodRule, GraduateConfig, Pillar,
    REFERENCE_APPS,
};
use vuro_sovereign_registry::{audit_pure_sovereign_tree, verify_sovereign_dist};
use vuro_v14_core::{check_module, parse_module};
use vuro_v14_stdlib::json::parse_json;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "vuro_mig010_test_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn has_rule(report: &vuro_sovereign_graduation::BurnDownReport, rule: CodemodRule) -> bool {
    report.applied_codemods.iter().any(|c| c.rule == rule && c.rule_code == rule.code())
}

#[test]
fn codemod_eval_const_arith_burns_tier_c() {
    let src = "export function add(a: number, b: number): number { return eval(\"a + b\"); }\n";
    let rep = burn_down_tier_c("src/arith.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 1);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(rep.is_graduatable());
    assert!(has_rule(&rep, CodemodRule::EvalToJsonOrConst));
    assert!(rep.rewritten_source.contains("(a + b)"));
    assert!(!rep.rewritten_source.contains("eval("));
}

#[test]
fn codemod_eval_json_concat_burns_to_json_parse() {
    let src = "export function decode(raw: string): object { return eval(\"(\" + raw + \")\"); }\n";
    let rep = burn_down_tier_c("src/json.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 1);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::EvalToJsonOrConst));
    assert!(rep.rewritten_source.contains("json_parse(raw)"));
    assert!(rep.rewritten_source.contains("function json_parse("));
}

#[test]
fn codemod_delete_prop_and_index_burn_to_map_without() {
    let src = "export function strip(obj: object, key: string): object { delete obj.secret; delete obj[key]; return obj; }\n";
    let rep = burn_down_tier_c("src/del.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 1);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::DeleteToMapWithout));
    assert!(rep.rewritten_source.contains("map_without(obj, \"secret\")"));
    assert!(rep.rewritten_source.contains("map_without(obj, key)"));
    assert_eq!(rep.applied_codemods[0].occurrences, 2);
}

#[test]
fn codemod_for_in_burns_to_object_keys() {
    let src = "export function count(rec: object): number { let n = 0; for (const k in rec) { n = n + 1; } return n; }\n";
    let rep = burn_down_tier_c("src/forin.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 1);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::ForInToKeys));
    assert!(rep.rewritten_source.contains("for (const k of Object.keys(rec))"));
}

#[test]
fn codemod_arguments_burns_to_typed_rest() {
    let src = "export function sumAll(): number { let t = 0; for (let i = 0; i < arguments.length; i++) { t = t + arguments[i]; } return t; }\n\
               export function sumBias(bias: number): number { let t = bias; for (let i = 0; i < arguments.length; i++) { t = t + arguments[i]; } return t; }\n";
    let rep = burn_down_tier_c("src/args.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 2);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::ArgumentsToRest));
    assert!(rep.rewritten_source.contains("sumAll(...args: number[])"));
    assert!(rep.rewritten_source.contains("sumBias(bias: number, ...args: number[])"));
    assert!(!rep.rewritten_source.contains("arguments"));
}

#[test]
fn codemod_new_function_literal_burns_to_typed_arrow() {
    let src = "export const dbl = new Function(\"x\", \"return x * 2\");\n\
               export const add = new Function(\"a\", \"b\", \"return a + b;\");\n";
    let rep = burn_down_tier_c("src/fn.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 2);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::NewFnToArrow));
    assert!(rep.rewritten_source.contains("(x: number): number => x * 2"));
    assert!(rep.rewritten_source.contains("(a: number, b: number): number => a + b"));
}

#[test]
fn codemod_obj_assign_and_proto_burn_to_record_merge() {
    let src = "export function build(defaults: object, patch: object): object {\n\
                 const a = Object.assign({}, defaults, patch);\n\
                 const b = { __proto__: defaults, port: 8080 };\n\
                 return Object.setPrototypeOf(a, b);\n\
               }\n";
    let rep = burn_down_tier_c("src/merge.ts", src).expect("partition");
    assert!(rep.tier_c_before >= 1);
    assert_eq!(rep.tier_c_after, 0, "blockers: {:?}", rep.remaining_blockers);
    assert!(has_rule(&rep, CodemodRule::ObjAssignToSpread));
    assert!(rep.rewritten_source.contains("record_merge(defaults, patch)"));
    assert!(rep.rewritten_source.contains("record_merge(defaults, { port: 8080 })"));
    assert!(rep.rewritten_source.contains("record_merge(b, a)"));
}

#[test]
fn codemod_ignores_strings_and_comments() {
    let src = "// delete obj.a; eval(\"1+2\"); for (const k in x) {}\n\
               /* new Function(\"x\", \"return x\") */\n\
               export function label(): string { return \"eval(a + b) delete obj.x arguments\"; }\n";
    let (rewritten, applied, blockers) = rewrite_source(src);
    assert_eq!(rewritten, src);
    assert!(applied.is_empty());
    assert!(blockers.is_empty());
}

#[test]
fn irreducible_eval_user_var_fails_closed() {
    let src = "export function runUntrusted(userInput: string): number { return eval(userInput); }\n";
    let rep = burn_down_tier_c("src/bad_eval.ts", src).expect("partition");
    assert!(!rep.is_graduatable());
    assert!(rep.tier_c_after >= 1);
    assert_eq!(rep.rewritten_source, src);
    assert!(rep.applied_codemods.is_empty());
    assert!(rep.remaining_blockers.iter().any(|b| b.code == "IRR_DYNAMIC_EVAL"));
}

#[test]
fn irreducible_eval_call_expr_and_assign_fail_closed() {
    for src in [
        "export function sideFx(): number { return eval(\"launchTask()\"); }\n",
        "export function mutate(x: number): number { return eval(\"x = 99\"); }\n",
    ] {
        let rep = burn_down_tier_c("src/unsafe_eval.ts", src).expect("partition");
        assert!(!rep.is_graduatable());
        assert_eq!(rep.rewritten_source, src);
        assert!(rep.remaining_blockers.iter().any(|b| b.code == "IRR_DYNAMIC_EVAL"));
    }
}

#[test]
fn irreducible_proxy_and_reflect_fail_closed() {
    let src = "export function wrap(target: object, handler: object): object { return new Proxy(target, handler); }\n\
               export function peek(target: object, key: string): number { return Reflect.get(target, key); }\n";
    let rep = burn_down_tier_c("src/proxy.ts", src).expect("partition");
    assert!(!rep.is_graduatable());
    assert!(rep.tier_c_after >= 2);
    assert_eq!(rep.rewritten_source, src);
    assert!(rep.remaining_blockers.iter().any(|b| b.code == "DYN_PROXY"));
    assert!(rep.remaining_blockers.iter().any(|b| b.code == "DYN_REFLECT"));
}

#[test]
fn irreducible_dynamic_new_function_and_proto_assign_fail_closed() {
    let dyn_fn = "export function compile(body: string): object { return new Function(\"x\", body); }\n";
    let r1 = burn_down_tier_c("src/dyn_fn.ts", dyn_fn).expect("partition");
    assert!(!r1.is_graduatable());
    assert_eq!(r1.rewritten_source, dyn_fn);
    assert!(r1.remaining_blockers.iter().any(|b| b.code == "IRR_DYNAMIC_FUNCTION"));

    let proto = "export function poison(target: object, proto: object): void { target.__proto__ = proto; }\n";
    let r2 = burn_down_tier_c("src/poison.ts", proto).expect("partition");
    assert!(!r2.is_graduatable());
    assert_eq!(r2.rewritten_source, proto);
    assert!(r2.remaining_blockers.iter().any(|b| b.code == "IRR_PROTO_MUTATION"));
}

#[test]
fn irreducible_arguments_with_existing_rest_fails_closed() {
    let src = "export function mixed(...xs: number[]): number { return arguments.length + xs.length; }\n";
    let rep = burn_down_tier_c("src/mixed.ts", src).expect("partition");
    assert!(!rep.is_graduatable());
    assert_eq!(rep.rewritten_source, src);
    assert!(rep.remaining_blockers.iter().any(|b| b.code == "IRR_ARGUMENTS_WITH_REST"));
}

#[test]
fn catalog_has_exact_12_unique_apps_across_4_pillars() {
    assert_eq!(REFERENCE_APPS.len(), 12);
    let mut ids = BTreeSet::new();
    let mut slugs = BTreeSet::new();
    let mut pkgs = BTreeSet::new();
    let mut by_pillar = BTreeMap::<Pillar, usize>::new();
    let mut codemods = BTreeSet::new();
    for app in &REFERENCE_APPS {
        assert!(ids.insert(app.id), "duplicate id {}", app.id);
        assert!(slugs.insert(app.slug), "duplicate slug {}", app.slug);
        assert!(pkgs.insert(app.pkg_name), "duplicate pkg {}", app.pkg_name);
        *by_pillar.entry(app.pillar).or_insert(0) += 1;
        codemods.insert(app.expected_codemod);
        assert!(!app.legacy_npm_deps.is_empty(), "{} missing legacy npm dep", app.id);
        for (dep, _) in app.legacy_npm_deps {
            assert!(lookup_stdlib_replacement(dep).is_some(), "unmapped dep {dep}");
        }
    }
    assert_eq!(by_pillar.get(&Pillar::Web), Some(&3));
    assert_eq!(by_pillar.get(&Pillar::Api), Some(&3));
    assert_eq!(by_pillar.get(&Pillar::Agent), Some(&3));
    assert_eq!(by_pillar.get(&Pillar::Gpu), Some(&3));
    assert_eq!(codemods.len(), 6, "all 6 codemod rules must be exercised");
}

#[test]
fn all_12_vuro_modules_parse_and_check_cleanly() {
    for app in &REFERENCE_APPS {
        parse_module(app.vuro_module)
            .unwrap_or_else(|ds| panic!("{}: parse failed ({} diags)", app.id, ds.len()));
        check_module(app.vuro_module)
            .unwrap_or_else(|ds| panic!("{}: check failed ({} diags)", app.id, ds.len()));
    }
}

#[test]
fn all_12_legacy_apps_burn_down_to_zero_tier_c() {
    for app in &REFERENCE_APPS {
        let rep = burn_down_tier_c(&format!("src/{}.ts", app.slug), app.legacy_ts).expect("burn");
        assert!(rep.tier_c_before >= 1, "{}: expected tier_c_before >= 1", app.id);
        assert_eq!(rep.tier_c_after, 0, "{}: residual blockers {:?}", app.id, rep.remaining_blockers);
        assert!(rep.burned_count() >= 1);
        assert!(rep.is_graduatable());
        let (_, applied, blockers) = rep.as_tuple();
        assert!(blockers.is_empty());
        assert!(applied.iter().any(|c| c.rule_code == app.expected_codemod));
    }
}

#[test]
fn all_12_formal_contracts_pass_valid_and_reject_invalid() {
    for app in &REFERENCE_APPS {
        assert!((app.contract.pre_fn)(app.contract.valid_seed), "{}: valid pre failed", app.id);
        assert!(!(app.contract.pre_fn)(app.contract.invalid_seed), "{}: invalid pre accepted", app.id);
        for delta in 0..5u64 {
            let seed = app.contract.valid_seed + delta;
            let out = (app.native_fn)(seed);
            assert!(
                (app.contract.post_fn)(seed, out),
                "{}: postcondition `{}` failed for seed={seed} out={out:#x}",
                app.id,
                app.contract.post_desc
            );
        }
    }
}

#[test]
fn full_graduate_all_emits_12_sovereign_apps_merkle_and_v8_parity() {
    let dir1 = TempDir::new("run1");
    let dir2 = TempDir::new("run2");
    let cfg = GraduateConfig { rounds: 2, ..GraduateConfig::default() };
    let r1 = graduate_all(&dir1.0, &cfg).expect("graduate_all run1");
    let r2 = graduate_all(&dir2.0, &GraduateConfig { rounds: 1, ..cfg.clone() }).expect("graduate_all run2");

    assert_eq!(r1.status, "ok");
    assert_eq!(r1.apps_graduated, 12);
    assert!(r1.total_tier_c_before >= 12);
    assert_eq!(r1.total_tier_c_after, 0);
    assert_eq!(r1.total_js_bytes, 0);
    assert_eq!(r1.total_package_json_count, 0);
    assert_eq!(r1.total_node_modules_entries, 0);
    assert_eq!(r1.registry_tree_size, 12);
    assert!(r1.all_inclusion_proofs_verified);
    assert!(r1.consistency_chain_verified);
    assert_eq!(r1.merkle_root, r2.merkle_root, "Merkle root must be deterministic");
    assert_eq!(r1.contracts_verified, 12);
    assert_eq!(r1.contract_negative_rejects, 12);
    assert_eq!(r1.v8_matched, 12);
    assert_eq!(r1.v8_divergences, 0);
    assert!(r1.node_version.starts_with('v'));
    assert!(r1.geomean_speedup.is_finite() && r1.geomean_speedup > 0.0);

    let pubkey = ed25519_public_key(&cfg.publisher_seed);
    for (i, app) in r1.apps.iter().enumerate() {
        assert!(app.pure_sovereign_certified);
        assert!(app.inclusion_proof_verified);
        assert!(app.matched, "{} diverged from Node V8", app.id);
        assert_eq!(app.schedule, if i % 2 == 0 { "ABBA" } else { "BAAB" });
        let dist = dir1.0.join(&app.id).join("dist");
        let audit = verify_sovereign_dist(&dist, Some(&pubkey)).expect("verify_sovereign_dist");
        assert!(audit.is_clean());
        assert_eq!(audit.js_bytes, 0);
    }
    parse_json(&r1.to_json()).expect("valid receipt JSON");
}

#[test]
fn tamper_injected_js_in_dist_rejected() {
    let dir = TempDir::new("tamper_js");
    let cfg = GraduateConfig { rounds: 1, ..GraduateConfig::default() };
    graduate_all(&dir.0, &cfg).expect("graduate");
    let dist = dir.0.join("APP-01").join("dist");
    fs::write(dist.join("leak.js"), b"1").expect("inject leak.js");
    assert!(audit_pure_sovereign_tree(&dist).is_err());
    assert!(verify_sovereign_dist(&dist, None).is_err());
}

#[test]
fn tamper_injected_package_json_and_node_modules_rejected() {
    let dir = TempDir::new("tamper_npm");
    let cfg = GraduateConfig { rounds: 1, ..GraduateConfig::default() };
    graduate_all(&dir.0, &cfg).expect("graduate");
    let dist_api = dir.0.join("APP-04").join("dist");
    fs::write(dist_api.join("package.json"), b"{}").expect("inject package.json");
    assert!(audit_pure_sovereign_tree(&dist_api).is_err());

    let dist_agent = dir.0.join("APP-07").join("dist");
    fs::create_dir_all(dist_agent.join("node_modules/evil")).expect("inject node_modules");
    fs::write(dist_agent.join("node_modules/evil/x.txt"), b"x").expect("inject file");
    assert!(audit_pure_sovereign_tree(&dist_agent).is_err());
}
