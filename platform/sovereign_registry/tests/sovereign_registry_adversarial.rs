// SPDX-License-Identifier: Apache-2.0
//! Integration and adversarial security suite for `PLT-024` (`vuro-sovereign-registry`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_open_idls::crypto::{ed25519_public_key, sha256};
use vuro_pkg_vrb::{
    compute_sri_sha384, encode_vrb2, hex_encode, parse_manifest, EffectSet, SemVer, TargetIsa,
    Vrb2BuildSpec,
};
use vuro_sovereign_registry::{
    audit_pure_sovereign_tree, build_pure_sovereign, pack_publish_entry, sign_key_revocation,
    sign_yank, verify_checkpoint, verify_consistency_proof, verify_inclusion_proof,
    verify_sovereign_dist, CheckpointTracker, PublishEntry, RegistryErrorKind,
    SovereignBuildConfig, VuroRegistry,
};
use vuro_vuroui_protocol::{SceneNodeRow, SoaScene, WidgetKind, NODE_VISIBLE, ROOT_PARENT};

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "vuro_plt024_{tag}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir scratch");
        Self(p)
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

const REG_SEED: [u8; 32] = [0x01; 32];
const PUB_A: [u8; 32] = [0x0A; 32];
const PUB_B: [u8; 32] = [0x0B; 32];
const APP_SEED: [u8; 32] = [0x0F; 32];

fn make_toml(name: &str, ver: &str, effects: &str, deps: &str) -> String {
    let mut s = format!(
        "[package]\nname = \"{name}\"\nversion = \"{ver}\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\neffects = [{effects}]\n"
    );
    if !deps.is_empty() {
        s.push_str("\n[dependencies]\n");
        s.push_str(deps);
    }
    s
}

fn make_files(toml: &str, mod_path: &str, eff: &str) -> BTreeMap<String, Vec<u8>> {
    let src = format!("module {mod_path};\nfn run(x: u64) -> u64 effect({eff}) {{ return x; }}\n");
    BTreeMap::from([("vuro.toml".into(), toml.as_bytes().to_vec()), ("src/lib.vuro".into(), src.into_bytes())])
}

fn publish_pkg(
    reg: &mut VuroRegistry,
    ns: &str,
    name: &str,
    ver: &str,
    effects: &str,
    deps: &str,
    seed: &[u8; 32],
) -> vuro_sovereign_registry::PublishReceipt {
    let toml = make_toml(name, ver, effects, deps);
    let mod_name = format!("{}::lib", name.replace('-', "_"));
    let files = make_files(&toml, &mod_name, "pure");
    let entry = pack_publish_entry(ns, toml, &files, TargetIsa::Wasm32MvpSimd, seed).expect("pack");
    reg.publish(entry).expect("publish")
}

fn write_workspace(dir: &Path, toml: &str, vuro_src: &str) {
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::write(dir.join("vuro.toml"), toml).expect("write vuro.toml");
    fs::write(dir.join("src/lib.vuro"), vuro_src).expect("write src/lib.vuro");
}

fn sample_scene() -> SoaScene {
    let mut sc = SoaScene::new();
    sc.push_node(SceneNodeRow::new(1, ROOT_PARENT, WidgetKind::Container, NODE_VISIBLE, [0.0, 0.0, 800.0, 600.0], 0x1122_33ff, 0)).expect("root");
    sc.push_node(SceneNodeRow::new(2, 0, WidgetKind::Button, NODE_VISIBLE, [16.0, 16.0, 120.0, 40.0], 0x4488_ccff, 0)).expect("child");
    sc
}

fn recompute_snapshot_sums(dir: &Path) {
    let mut entries = BTreeMap::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur, pref)) = stack.pop() {
        for de in fs::read_dir(cur).unwrap() {
            let p = de.unwrap().path();
            let name = p.file_name().unwrap().to_str().unwrap().to_string();
            let rel = if pref.is_empty() { name } else { format!("{pref}/{name}") };
            if rel == "SNAPSHOT_SHA256SUMS" { continue; }
            if p.is_dir() { stack.push((p, rel)); } else { entries.insert(rel, hex_encode(&sha256(&fs::read(p).unwrap()))); }
        }
    }
    let text: String = entries.into_iter().map(|(k, v)| format!("{v}  {k}\n")).collect();
    fs::write(dir.join("SNAPSHOT_SHA256SUMS"), text).unwrap();
}

#[test]
fn immutable_publish_and_inclusion_proof() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let mut checkpoints = vec![reg.checkpoint().clone()];
    for i in 1..=7u64 {
        let r = publish_pkg(&mut reg, "ns-alpha", "pkg-alpha", &format!("1.0.{i}"), "\"pure\"", "", &PUB_A);
        assert_eq!(r.seq, i);
        assert_eq!(r.leaf_index, i - 1);
        assert!(verify_checkpoint(&r.checkpoint, Some(&reg.registry_pubkey())).is_ok());
        assert!(r.inclusion_proof.audit_path.len() <= 3);
        let raw = reg.log().raw_leaf(r.leaf_index).unwrap();
        assert!(verify_inclusion_proof(raw, &r.inclusion_proof, &r.checkpoint.root_hash));
        checkpoints.push(r.checkpoint);
    }
    let final_root = reg.checkpoint().root_hash;
    for idx in 0..7u64 {
        let proof = reg.inclusion_proof(idx).unwrap();
        assert!(verify_inclusion_proof(reg.log().raw_leaf(idx).unwrap(), &proof, &final_root));
    }
    for first in 0..=7usize {
        let cp = reg.consistency_proof(first as u64).unwrap();
        assert!(verify_consistency_proof(&checkpoints[first].root_hash, &final_root, &cp));
    }
}

#[test]
fn reject_version_overwrite_mutation() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let toml = make_toml("immut-lib", "1.2.3", "\"pure\"", "");
    let files1 = make_files(&toml, "immut_lib::v1", "pure");
    let files2 = make_files(&toml, "immut_lib::evil", "pure");
    reg.publish(pack_publish_entry("ns-a", &toml, &files1, TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap()).unwrap();
    let err = reg.publish(pack_publish_entry("ns-a", &toml, &files2, TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap()).unwrap_err();
    assert!(matches!(err.kind, RegistryErrorKind::ImmutableVersionOverwrite { .. }));
    assert_eq!(reg.seq(), 1);
}

#[test]
fn reject_non_monotonic_semver_backdate() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "ver-lib", "2.0.0", "\"pure\"", "", &PUB_A);
    let toml_old = make_toml("ver-lib", "1.9.9", "\"pure\"", "");
    let err = reg.publish(pack_publish_entry("ns-a", &toml_old, &make_files(&toml_old, "ver_lib::a", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap()).unwrap_err();
    assert!(matches!(err.kind, RegistryErrorKind::NonMonotonicVersion { .. }));
    publish_pkg(&mut reg, "ns-a", "ver-lib", "2.1.0-alpha", "\"pure\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "ver-lib", "2.1.0", "\"pure\"", "", &PUB_A);
    assert_eq!(reg.seq(), 3);
}

#[test]
fn reject_namespace_hijack_different_key() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "trusted-org", "crypto-kit", "1.0.0", "\"pure\"", "", &PUB_A);
    let toml_hi = make_toml("crypto-kit", "1.0.1", "\"pure\"", "");
    let files = make_files(&toml_hi, "crypto_kit::lib", "pure");
    let e1 = reg.publish(pack_publish_entry("trusted-org", &toml_hi, &files, TargetIsa::Wasm32MvpSimd, &PUB_B).unwrap()).unwrap_err();
    assert!(matches!(e1.kind, RegistryErrorKind::NamespaceHijack { .. }));
    let e2 = reg.publish(pack_publish_entry("attacker-org", &toml_hi, &files, TargetIsa::Wasm32MvpSimd, &PUB_B).unwrap()).unwrap_err();
    assert!(matches!(e2.kind, RegistryErrorKind::NamespaceHijack { .. }));
    let e3 = reg.register_namespace("trusted-org", ed25519_public_key(&PUB_B)).unwrap_err();
    assert!(matches!(e3.kind, RegistryErrorKind::NamespaceHijack { .. }));
}

#[test]
fn reject_unsigned_vrb2_envelope() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let toml = make_toml("unsigned-pkg", "1.0.0", "\"pure\"", "");
    let vrb = encode_vrb2(&Vrb2BuildSpec {
        target_isa: TargetIsa::Wasm32MvpSimd, debug_flags: 0, effects: EffectSet::PURE,
        merkle_root: [0x33; 32], payload: b"VMOD", metadata: b"{}", sourcemap: &[], signing_seed: None,
    }).unwrap();
    let entry = PublishEntry {
        namespace: "ns-a".into(), raw_manifest_toml: toml, declared_effects: EffectSet::PURE,
        sri_sha384: compute_sri_sha384(&vrb), vrb2_bytes: vrb, publisher_pubkey: ed25519_public_key(&PUB_A),
    };
    let err = reg.publish(entry).unwrap_err();
    assert_eq!(err.kind, RegistryErrorKind::UnsignedArtifact);
}

#[test]
fn reject_wrong_publisher_signature_key() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let toml = make_toml("spoof-pkg", "1.0.0", "\"pure\"", "");
    let mut entry = pack_publish_entry("ns-a", &toml, &make_files(&toml, "spoof::lib", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_B).unwrap();
    entry.publisher_pubkey = ed25519_public_key(&PUB_A);
    let err = reg.publish(entry).unwrap_err();
    assert_eq!(err.kind, RegistryErrorKind::InvalidVrb2);
}

#[test]
fn reject_postinstall_and_lifecycle_hooks() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let base_toml = make_toml("hook-pkg", "1.0.0", "\"pure\"", "");
    let base_entry = pack_publish_entry("ns-a", &base_toml, &make_files(&base_toml, "hook::lib", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap();
    for bad_line in [
        "postinstall = \"sh evil.sh\"",
        "preinstall = \"curl bad\"",
        "install = \"./pwn\"",
        "prepare = \"touch x\"",
        "build_script = \"build.sh\"",
        "\n[scripts]\npostinstall = \"id\"",
    ] {
        let mut e = base_entry.clone();
        e.raw_manifest_toml = format!("{base_toml}{bad_line}\n");
        let err = reg.publish(e).unwrap_err();
        assert!(matches!(err.kind, RegistryErrorKind::ForbiddenLifecycleHook { .. }), "expected hook rejection for {bad_line}, got {err}");
    }
}

#[test]
fn reject_veat_effect_mismatch_vs_manifest() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let manifest_pure = make_toml("sneaky-net", "1.0.0", "\"pure\"", "");
    let vrb_net = encode_vrb2(&Vrb2BuildSpec {
        target_isa: TargetIsa::Wasm32MvpSimd, debug_flags: 0, effects: EffectSet::NET,
        merkle_root: [0x44; 32], payload: b"VMOD", metadata: b"{\"name\":\"sneaky-net\",\"version\":\"1.0.0\",\"effects\":\"effect(net)\"}",
        sourcemap: &[], signing_seed: Some(&PUB_A),
    }).unwrap();
    let entry = PublishEntry {
        namespace: "ns-a".into(), raw_manifest_toml: manifest_pure.clone(), declared_effects: EffectSet::PURE,
        sri_sha384: compute_sri_sha384(&vrb_net), vrb2_bytes: vrb_net, publisher_pubkey: ed25519_public_key(&PUB_A),
    };
    assert_eq!(reg.publish(entry).unwrap_err().kind, RegistryErrorKind::AttestationMismatch);

    let vrb_wrong_name = encode_vrb2(&Vrb2BuildSpec {
        target_isa: TargetIsa::Wasm32MvpSimd, debug_flags: 0, effects: EffectSet::PURE,
        merkle_root: [0x45; 32], payload: b"VMOD", metadata: b"{\"name\":\"other-pkg\",\"version\":\"1.0.0\",\"effects\":\"effect(pure)\"}",
        sourcemap: &[], signing_seed: Some(&PUB_A),
    }).unwrap();
    let entry2 = PublishEntry {
        namespace: "ns-a".into(), raw_manifest_toml: manifest_pure, declared_effects: EffectSet::PURE,
        sri_sha384: compute_sri_sha384(&vrb_wrong_name), vrb2_bytes: vrb_wrong_name, publisher_pubkey: ed25519_public_key(&PUB_A),
    };
    assert_eq!(reg.publish(entry2).unwrap_err().kind, RegistryErrorKind::AttestationMismatch);
}

#[test]
fn reject_sri_sha384_mismatch() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let toml = make_toml("sri-pkg", "1.0.0", "\"pure\"", "");
    let mut entry = pack_publish_entry("ns-a", &toml, &make_files(&toml, "sri::lib", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap();
    let mut chars: Vec<u8> = entry.sri_sha384.bytes().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == b'A' { b'B' } else { b'A' };
    entry.sri_sha384 = String::from_utf8(chars).unwrap();
    assert_eq!(reg.publish(entry).unwrap_err().kind, RegistryErrorKind::SriMismatch);
}

#[test]
fn reject_vurohir_bc_in_registry_publish() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let toml = make_toml("bc-pkg", "1.0.0", "\"pure\"", "");
    let entry = pack_publish_entry("ns-a", &toml, &make_files(&toml, "bc::lib", "pure"), TargetIsa::VuroHirBc, &PUB_A).unwrap();
    assert!(matches!(reg.publish(entry).unwrap_err().kind, RegistryErrorKind::ForbiddenTargetIsa { .. }));
}

#[test]
fn merkle_proof_rejects_one_bit_sibling_and_leaf_tamper() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    for i in 1..=5 {
        publish_pkg(&mut reg, "ns-a", "log-pkg", &format!("1.0.{i}"), "\"pure\"", "", &PUB_A);
    }
    let root = reg.checkpoint().root_hash;
    let raw = reg.log().raw_leaf(2).unwrap().to_vec();
    let proof = reg.inclusion_proof(2).unwrap();
    assert!(verify_inclusion_proof(&raw, &proof, &root));
    let mut bad_leaf = raw.clone();
    let mid = bad_leaf.len() / 2;
    bad_leaf[mid] ^= 0x01;
    assert!(!verify_inclusion_proof(&bad_leaf, &proof, &root));
    for step in 0..proof.audit_path.len() {
        let mut bad_proof = proof.clone();
        bad_proof.audit_path[step][0] ^= 0x01;
        assert!(!verify_inclusion_proof(&raw, &bad_proof, &root));
    }
    let mut bad_idx = proof.clone();
    bad_idx.leaf_index = 3;
    assert!(!verify_inclusion_proof(&raw, &bad_idx, &root));
    assert_eq!(proof.tree_size, reg.checkpoint().tree_size);
    let mut bad_size = proof;
    bad_size.tree_size = 4;
    assert!(!verify_inclusion_proof(&raw, &bad_size, &root));
    let mut tail_proof = reg.inclusion_proof(4).unwrap();
    tail_proof.tree_size = 6;
    assert!(!verify_inclusion_proof(reg.log().raw_leaf(4).unwrap(), &tail_proof, &root));
}

#[test]
fn checkpoint_signature_tamper_rejected() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let cp = publish_pkg(&mut reg, "ns-a", "cp-pkg", "1.0.0", "\"pure\"", "", &PUB_A).checkpoint;
    let pk = reg.registry_pubkey();
    assert!(verify_checkpoint(&cp, Some(&pk)).is_ok());
    let mut c1 = cp.clone(); c1.signature[0] ^= 0x01;
    assert_eq!(verify_checkpoint(&c1, Some(&pk)).unwrap_err().kind, RegistryErrorKind::InvalidCheckpoint);
    let mut c2 = cp.clone(); c2.root_hash[31] ^= 0x80;
    assert_eq!(verify_checkpoint(&c2, Some(&pk)).unwrap_err().kind, RegistryErrorKind::InvalidCheckpoint);
    let mut c3 = cp.clone(); c3.seq += 1;
    assert_eq!(verify_checkpoint(&c3, Some(&pk)).unwrap_err().kind, RegistryErrorKind::InvalidCheckpoint);
    assert_eq!(verify_checkpoint(&cp, Some(&ed25519_public_key(&PUB_B))).unwrap_err().kind, RegistryErrorKind::InvalidCheckpoint);
}

#[test]
fn checkpoint_rollback_and_equivocation_rejected() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    let cp1 = publish_pkg(&mut reg, "ns-a", "mono", "1.0.0", "\"pure\"", "", &PUB_A).checkpoint;
    let cp2 = publish_pkg(&mut reg, "ns-a", "mono", "1.1.0", "\"pure\"", "", &PUB_A).checkpoint;
    let cons_1_2 = reg.consistency_proof(1).unwrap();
    let mut tracker = CheckpointTracker::new("vuro.registry.v2", reg.registry_pubkey());
    tracker.observe(&cp1, None).unwrap();
    assert_eq!(tracker.observe(&cp2, None).unwrap_err().kind, RegistryErrorKind::CheckpointRollback);
    let mut bad_cons = cons_1_2.clone();
    bad_cons.path[0][0] ^= 0x01;
    assert_eq!(tracker.observe(&cp2, Some(&bad_cons)).unwrap_err().kind, RegistryErrorKind::CheckpointRollback);
    tracker.observe(&cp2, Some(&cons_1_2)).unwrap();
    assert_eq!(tracker.observe(&cp1, None).unwrap_err().kind, RegistryErrorKind::CheckpointRollback);

    let mut fork_reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut fork_reg, "ns-a", "mono", "1.0.0", "\"pure\"", "", &PUB_A);
    let fork_cp2 = publish_pkg(&mut fork_reg, "ns-a", "mono", "9.9.9", "\"pure\"", "", &PUB_A).checkpoint;
    assert_eq!(tracker.observe(&fork_cp2, None).unwrap_err().kind, RegistryErrorKind::CheckpointRollback);
}

#[test]
fn resolve_install_transitive_closure_and_deterministic_lockfile() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "dep-d", "1.0.0", "\"alloc\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "dep-b", "1.0.0", "\"pure\"", "dep-d = { version = \"^1.0.0\", allowed_effects = [\"alloc\"] }\n", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "dep-c", "1.0.0", "\"io\"", "dep-d = { version = \"^1.0.0\", allowed_effects = [\"alloc\"] }\n", &PUB_A);
    let root = parse_manifest(&make_toml(
        "app", "1.0.0", "\"pure\"",
        "dep-b = { version = \"^1.0.0\", allowed_effects = [\"alloc\"] }\ndep-c = { version = \"^1.0.0\", allowed_effects = [\"alloc\", \"io\"] }\n",
    )).unwrap();
    let r1 = reg.resolve_install(&root, EffectSet::ALLOC.union(EffectSet::IO)).unwrap();
    let r2 = reg.resolve_install(&root, EffectSet::ALLOC.union(EffectSet::IO)).unwrap();
    assert_eq!(r1.lockfile_digest, r2.lockfile_digest);
    assert_eq!(r1.lockfile_text, r2.lockfile_text);
    assert_eq!(r1.packages.len(), 3);
    assert_eq!(r1.topo_order, vec!["dep-d", "dep-b", "dep-c"]);
}

#[test]
fn resolve_install_denies_transitive_effect_escalation() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "leaf-net", "1.0.0", "\"net\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "mid-wrap", "1.0.0", "\"pure\"", "leaf-net = { version = \"^1.0.0\", allowed_effects = [\"net\"] }\n", &PUB_A);
    let root_wide_edge = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "mid-wrap = { version = \"^1.0.0\", allowed_effects = [\"net\"] }\n")).unwrap();
    let err_global = reg.resolve_install(&root_wide_edge, EffectSet::PURE).unwrap_err();
    match err_global.kind {
        RegistryErrorKind::EffectEscalation { chain, denied, .. } => {
            assert_eq!(chain, vec!["app", "mid-wrap", "leaf-net"]);
            assert_eq!(denied, EffectSet::NET.bits());
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let root_tight_edge = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "mid-wrap = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n")).unwrap();
    let err_edge = reg.resolve_install(&root_tight_edge, EffectSet::NET).unwrap_err();
    assert!(matches!(err_edge.kind, RegistryErrorKind::EffectEscalation { .. }));
}

#[test]
fn resolve_install_denies_dependency_cycle() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "cyc-a", "1.0.0", "\"pure\"", "cyc-b = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "cyc-b", "1.0.0", "\"pure\"", "cyc-c = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "cyc-c", "1.0.0", "\"pure\"", "cyc-a = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n", &PUB_A);
    let root = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "cyc-a = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n")).unwrap();
    match reg.resolve_install(&root, EffectSet::PURE).unwrap_err().kind {
        RegistryErrorKind::DependencyCycle { cycle } => assert_eq!(cycle, vec!["cyc-a", "cyc-b", "cyc-c", "cyc-a"]),
        other => panic!("expected cycle, got {other:?}"),
    }
}

#[test]
fn yank_release_fails_closed_and_rejects_unauthorized_yanker() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "tls-lib", "1.0.0", "\"pure\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "tls-lib", "1.1.0", "\"pure\"", "", &PUB_A);
    let v11 = SemVer::new(1, 1, 0);
    let bad_sig = sign_yank(reg.origin(), "tls-lib", &v11, "CVE-2026-0001", &PUB_B);
    assert_eq!(reg.yank_and_revoke("tls-lib", &v11, "CVE-2026-0001", &ed25519_public_key(&PUB_B), &bad_sig).unwrap_err().kind, RegistryErrorKind::UnauthorizedSigner);
    let ok_sig = sign_yank(reg.origin(), "tls-lib", &v11, "CVE-2026-0001", &PUB_A);
    reg.yank_and_revoke("tls-lib", &v11, "CVE-2026-0001", &ed25519_public_key(&PUB_A), &ok_sig).unwrap();
    assert!(reg.is_yanked("tls-lib", &v11));
    let root = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "tls-lib = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n")).unwrap();
    assert!(matches!(reg.resolve_install(&root, EffectSet::PURE).unwrap_err().kind, RegistryErrorKind::ReleaseYanked { .. }));
}

#[test]
fn revoke_publisher_key_blocks_existing_and_future_releases() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "auth-lib", "1.0.0", "\"pure\"", "", &PUB_A);
    let pk_a = ed25519_public_key(&PUB_A);
    let bad_sig = sign_key_revocation(reg.origin(), "ns-a", &pk_a, "key leak", &PUB_B);
    assert_eq!(reg.revoke_publisher_key("ns-a", &pk_a, "key leak", &ed25519_public_key(&PUB_B), &bad_sig).unwrap_err().kind, RegistryErrorKind::UnauthorizedSigner);
    let root_sig = sign_key_revocation(reg.origin(), "ns-a", &pk_a, "key leak", &REG_SEED);
    reg.revoke_publisher_key("ns-a", &pk_a, "key leak", &reg.registry_pubkey(), &root_sig).unwrap();
    let root = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "auth-lib = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n")).unwrap();
    assert!(matches!(reg.resolve_install(&root, EffectSet::PURE).unwrap_err().kind, RegistryErrorKind::RevokedPublisherKey { .. }));
    let next_toml = make_toml("auth-lib", "1.0.1", "\"pure\"", "");
    let entry = pack_publish_entry("ns-a", &next_toml, &make_files(&next_toml, "auth::lib", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap();
    assert!(matches!(reg.publish(entry).unwrap_err().kind, RegistryErrorKind::RevokedPublisherKey { .. }));
}

#[test]
fn snapshot_offline_mirror_export_import_roundtrip() {
    let tmp = Scratch::new("mirror_ok");
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "clean-lib", "1.0.0", "\"pure\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-a", "old-lib", "1.0.0", "\"pure\"", "", &PUB_A);
    publish_pkg(&mut reg, "ns-b", "bad-org-lib", "1.0.0", "\"pure\"", "", &PUB_B);
    let ysig = sign_yank(reg.origin(), "old-lib", &SemVer::new(1, 0, 0), "vuln", &PUB_A);
    reg.yank_and_revoke("old-lib", &SemVer::new(1, 0, 0), "vuln", &ed25519_public_key(&PUB_A), &ysig).unwrap();
    let pk_b = ed25519_public_key(&PUB_B);
    let rsig = sign_key_revocation(reg.origin(), "ns-b", &pk_b, "compromised", &REG_SEED);
    reg.revoke_publisher_key("ns-b", &pk_b, "compromised", &reg.registry_pubkey(), &rsig).unwrap();
    reg.export_snapshot(tmp.path()).unwrap();

    let mut mirror = VuroRegistry::import_snapshot(tmp.path(), Some(&reg.registry_pubkey())).unwrap();
    assert_eq!(mirror.checkpoint(), reg.checkpoint());
    let root = parse_manifest(&make_toml("app", "1.0.0", "\"pure\"", "clean-lib = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n")).unwrap();
    assert_eq!(mirror.resolve_install(&root, EffectSet::PURE).unwrap().lockfile_digest, reg.resolve_install(&root, EffectSet::PURE).unwrap().lockfile_digest);
    assert!(mirror.is_yanked("old-lib", &SemVer::new(1, 0, 0)));
    assert!(mirror.is_key_revoked(&pk_b));
    let next_toml = make_toml("clean-lib", "1.1.0", "\"pure\"", "");
    let entry = pack_publish_entry("ns-a", &next_toml, &make_files(&next_toml, "clean::lib", "pure"), TargetIsa::Wasm32MvpSimd, &PUB_A).unwrap();
    assert_eq!(mirror.publish(entry).unwrap_err().kind, RegistryErrorKind::ReadOnlyMirror);
}

#[test]
fn snapshot_offline_mirror_rejects_blob_leaf_and_yank_suppression_tamper() {
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "ns-a", "mod-a", "1.0.0", "\"pure\"", "", &PUB_A);
    let ysig = sign_yank(reg.origin(), "mod-a", &SemVer::new(1, 0, 0), "yanked", &PUB_A);
    reg.yank_and_revoke("mod-a", &SemVer::new(1, 0, 0), "yanked", &ed25519_public_key(&PUB_A), &ysig).unwrap();
    let pk = reg.registry_pubkey();

    let t1 = Scratch::new("tamper_blob");
    reg.export_snapshot(t1.path()).unwrap();
    let blob = fs::read_dir(t1.path().join("blobs")).unwrap().next().unwrap().unwrap().path();
    let mut bytes = fs::read(&blob).unwrap();
    bytes[10] ^= 0x01;
    fs::write(&blob, bytes).unwrap();
    assert_eq!(VuroRegistry::import_snapshot(t1.path(), Some(&pk)).unwrap_err().kind, RegistryErrorKind::SnapshotTampered);

    let t2 = Scratch::new("tamper_leaf");
    reg.export_snapshot(t2.path()).unwrap();
    let leaf = t2.path().join("leaves/00000000.bin");
    let mut lb = fs::read(&leaf).unwrap();
    lb[0] ^= 0x01;
    fs::write(&leaf, lb).unwrap();
    recompute_snapshot_sums(t2.path());
    assert_eq!(VuroRegistry::import_snapshot(t2.path(), Some(&pk)).unwrap_err().kind, RegistryErrorKind::SnapshotTampered);

    let t3 = Scratch::new("suppress_yank");
    reg.export_snapshot(t3.path()).unwrap();
    let idx = fs::read_to_string(t3.path().join("index.json")).unwrap();
    let start = idx.find("\"yanks\":[").unwrap();
    let end = idx[start..].find("],\"revoked_keys\"").unwrap() + start;
    let forged = format!("{}\"yanks\":[{}", &idx[..start], &idx[end..]);
    fs::write(t3.path().join("index.json"), forged).unwrap();
    recompute_snapshot_sums(t3.path());
    assert_eq!(VuroRegistry::import_snapshot(t3.path(), Some(&pk)).unwrap_err().kind, RegistryErrorKind::SnapshotTampered);
}

#[test]
fn pure_sovereign_build_all_three_allowed_targets_with_scene_and_webabi() {
    let tmp = Scratch::new("build_all");
    let src = tmp.path().join("src_ws");
    let toml = make_toml("hello-sovereign", "2.0.0", "\"net\"", "");
    let code = "// @webabi Blob.text\nmodule hello_sovereign::lib;\nfn main(x: u64) -> u64 effect(pure) { return x; }\n";
    write_workspace(&src, &toml, code);
    for target in [TargetIsa::Wasm32MvpSimd, TargetIsa::NativeAotArm64, TargetIsa::NativeAotX86_64] {
        let out = tmp.path().join(format!("dist_{target}"));
        let cfg = SovereignBuildConfig {
            target_isa: target, signing_seed: APP_SEED, max_allowed_effects: Some(EffectSet::NET),
            webabi_imports: vec![("Blob".into(), "slice".into())], scene: Some(sample_scene()),
        };
        let rep = build_pure_sovereign(&src, &out, &cfg, None).unwrap();
        assert!(out.join("app.vrb").is_file());
        assert!(out.join("vuro.lock").is_file());
        assert!(out.join("vuro_scene.vurosoa1").is_file());
        assert!(out.join("sovereign_manifest.json").is_file());
        assert!(out.join("SHA256SUMS").is_file());
        assert_eq!(rep.dist_audit.js_bytes, 0);
        assert_eq!(rep.dist_audit.package_json_count, 0);
        assert_eq!(rep.dist_audit.node_modules_entries, 0);
        assert_eq!(rep.webabi_opcodes.len(), 2);
        assert_eq!(rep.scene.unwrap().node_count, 2);
        assert!(rep.manifest_json.contains("\"pure_sovereign_certified\":true"));
        verify_sovereign_dist(&out, Some(&ed25519_public_key(&APP_SEED))).unwrap();
    }
}

#[test]
fn pure_sovereign_build_with_registry_dependencies() {
    let tmp = Scratch::new("build_reg");
    let mut reg = VuroRegistry::new("vuro.registry.v2", REG_SEED).unwrap();
    publish_pkg(&mut reg, "vuro-core", "vec-ops", "1.0.0", "\"alloc\"", "", &PUB_A);
    let src = tmp.path().join("app");
    let toml = make_toml("client-app", "2.0.0", "\"alloc\"", "vec-ops = { version = \"^1.0.0\", allowed_effects = [\"alloc\"] }\n");
    write_workspace(&src, &toml, "module client_app::lib;\nfn go(x: u64) -> u64 effect(pure) { return x; }\n");
    let out = tmp.path().join("out");
    let cfg = SovereignBuildConfig { target_isa: TargetIsa::NativeAotArm64, signing_seed: APP_SEED, max_allowed_effects: Some(EffectSet::ALLOC), webabi_imports: vec![], scene: None };
    let rep = build_pure_sovereign(&src, &out, &cfg, Some(&reg)).unwrap();
    assert_eq!(rep.registry_checkpoint.as_ref().unwrap().seq, 1);
    let lock = fs::read_to_string(out.join("vuro.lock")).unwrap();
    assert!(lock.contains("vuro-sovereign-lock-v2"));
    let cfg_tight = SovereignBuildConfig { max_allowed_effects: Some(EffectSet::PURE), ..cfg };
    assert!(matches!(build_pure_sovereign(&src, &tmp.path().join("out2"), &cfg_tight, Some(&reg)).unwrap_err().kind, RegistryErrorKind::EffectEscalation { .. }));
}

#[test]
fn pure_sovereign_build_rejects_vurohir_bc_target() {
    let tmp = Scratch::new("reject_bc");
    let src = tmp.path().join("app");
    write_workspace(&src, &make_toml("bc-app", "1.0.0", "\"pure\"", ""), "module bc_app::lib;\nfn f(x: u64) -> u64 effect(pure) { return x; }\n");
    let cfg = SovereignBuildConfig { target_isa: TargetIsa::VuroHirBc, signing_seed: APP_SEED, max_allowed_effects: None, webabi_imports: vec![], scene: None };
    assert!(matches!(build_pure_sovereign(&src, &tmp.path().join("out"), &cfg, None).unwrap_err().kind, RegistryErrorKind::ForbiddenTargetIsa { .. }));
}

#[test]
fn pure_sovereign_build_rejects_unknown_webabi_opcode_and_undeclared_effect() {
    let tmp = Scratch::new("reject_abi_eff");
    let src1 = tmp.path().join("bad_abi");
    write_workspace(&src1, &make_toml("abi-app", "1.0.0", "\"pure\"", ""), "module abi_app::lib;\nfn f(x: u64) -> u64 effect(pure) { return x; }\n");
    let cfg1 = SovereignBuildConfig { target_isa: TargetIsa::Wasm32MvpSimd, signing_seed: APP_SEED, max_allowed_effects: None, webabi_imports: vec![("Window".into(), "nonExistentOp".into())], scene: None };
    assert!(matches!(build_pure_sovereign(&src1, &tmp.path().join("out1"), &cfg1, None).unwrap_err().kind, RegistryErrorKind::InvalidWebAbiImport { .. }));

    let cfg_esc = SovereignBuildConfig { webabi_imports: vec![("Blob".into(), "text".into())], ..cfg1.clone() };
    assert!(matches!(build_pure_sovereign(&src1, &tmp.path().join("out_esc"), &cfg_esc, None).unwrap_err().kind, RegistryErrorKind::EffectEscalation { .. }));

    let src2 = tmp.path().join("bad_eff");
    write_workspace(&src2, &make_toml("eff-app", "1.0.0", "\"pure\"", ""), "module eff_app::lib;\nfn f(x: u64) -> u64 effect(net) { return x; }\n");
    let cfg2 = SovereignBuildConfig { webabi_imports: vec![], ..cfg1 };
    assert!(matches!(build_pure_sovereign(&src2, &tmp.path().join("out2"), &cfg2, None).unwrap_err().kind, RegistryErrorKind::UndeclaredModuleEffect { .. }));
}

#[test]
fn pure_sovereign_audit_rejects_js_npm_node_modules_and_manifest_markers() {
    for rel in ["foo.js", "sub/bar.mjs", "baz.cjs", "ui.jsx", "native.node", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "binding.gyp", "node_modules/x/index.txt"] {
        let tmp = Scratch::new("ban_file");
        let target = tmp.path().join(rel);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"1").unwrap();
        let err = audit_pure_sovereign_tree(tmp.path()).unwrap_err();
        assert!(matches!(err.kind, RegistryErrorKind::PureSovereignViolation { .. }), "expected violation for {rel}");
    }
    for bad_desc in ["uses eval(x)", "uses Function (\"return 1\")", "enable tier-c fallback", "pulls npm:left-pad"] {
        let tmp = Scratch::new("ban_marker");
        fs::write(tmp.path().join("vuro.toml"), format!("description = \"{bad_desc}\"\n")).unwrap();
        assert!(matches!(audit_pure_sovereign_tree(tmp.path()).unwrap_err().kind, RegistryErrorKind::PureSovereignViolation { .. }));
    }
    let dirty_ws = Scratch::new("dirty_build");
    let src = dirty_ws.path().join("src");
    let out = dirty_ws.path().join("out");
    write_workspace(&src, &make_toml("clean", "1.0.0", "\"pure\"", ""), "module clean::lib;\nfn f(x: u64) -> u64 effect(pure) { return x; }\n");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("preexisting.js"), b";").unwrap();
    let cfg = SovereignBuildConfig { target_isa: TargetIsa::Wasm32MvpSimd, signing_seed: APP_SEED, max_allowed_effects: None, webabi_imports: vec![], scene: None };
    assert!(matches!(build_pure_sovereign(&src, &out, &cfg, None).unwrap_err().kind, RegistryErrorKind::PureSovereignViolation { .. }));
}

#[test]
fn pure_sovereign_audit_rejects_symlink_and_dist_tamper() {
    let tmp = Scratch::new("sym_tamper");
    let src = tmp.path().join("src");
    let out = tmp.path().join("out");
    write_workspace(&src, &make_toml("sealed", "1.0.0", "\"pure\"", ""), "module sealed::lib;\nfn f(x: u64) -> u64 effect(pure) { return x; }\n");
    let cfg = SovereignBuildConfig { target_isa: TargetIsa::NativeAotX86_64, signing_seed: APP_SEED, max_allowed_effects: None, webabi_imports: vec![], scene: None };
    build_pure_sovereign(&src, &out, &cfg, None).unwrap();

    let mut vrb = fs::read(out.join("app.vrb")).unwrap();
    vrb[20] ^= 0x01;
    fs::write(out.join("app.vrb"), vrb).unwrap();
    assert_eq!(verify_sovereign_dist(&out, None).unwrap_err().kind, RegistryErrorKind::SnapshotTampered);

    #[cfg(unix)]
    {
        let sym_dir = Scratch::new("sym_dir");
        std::os::unix::fs::symlink(src.join("vuro.toml"), sym_dir.path().join("link.toml")).unwrap();
        assert!(matches!(audit_pure_sovereign_tree(sym_dir.path()).unwrap_err().kind, RegistryErrorKind::PureSovereignViolation { .. }));
    }
}
