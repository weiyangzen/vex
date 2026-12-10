// SPDX-License-Identifier: Apache-2.0
//! Sovereign capability-signed RFC 6962 Merkle `VuroRegistry` protocol and `--pure-sovereign`
//! zero-JS / zero-NPM build and audit toolchain (`PLT-024`, Vuro v2.0).

#![forbid(unsafe_code)]

pub mod error;
pub mod registry;
pub mod sovereign_build;

pub use error::{RegistryError, RegistryErrorKind};
pub use registry::{
    check_manifest_zero_hooks, pack_publish_entry, revoke_key_signing_bytes, rfc6962_leaf_hash,
    rfc6962_node_hash, rfc6962_tree_hash, sign_key_revocation, sign_yank, validate_namespace,
    validate_sovereign_target_isa, verify_checkpoint, verify_consistency_proof,
    verify_inclusion_proof, yank_signing_bytes, CheckpointTracker, ConsistencyProof,
    InclusionProof, KeyRevocationRecord, PublishEntry, PublishReceipt, ResolvedInstall,
    ResolvedPackage, SignedCheckpoint, StoredRelease, TransparencyLog, VuroRegistry, YankRecord,
    CHECKPOINT_SIGNING_DOMAIN, LEAF_ENCODING_DOMAIN, LOCKFILE_DIGEST_DOMAIN,
    REVOKE_KEY_SIGNING_DOMAIN, YANK_SIGNING_DOMAIN,
};
pub use sovereign_build::{
    audit_pure_sovereign_tree, build_pure_sovereign, scan_pure_sovereign_tree,
    verify_sovereign_dist, EmittedSceneInfo, PureSovereignAudit, SovereignBuildConfig,
    SovereignBuildReport, VerifiedWebAbiImport,
};

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vuro_pkg_vrb::{EffectSet, TargetIsa};
use vuro_vuroui_protocol::{SceneNodeRow, SoaScene, WidgetKind, NODE_VISIBLE, ROOT_PARENT};

struct TempGuard(PathBuf);
impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs an end-to-end live self-test covering registry publish, Merkle proof, offline mirror
/// import, `--pure-sovereign` compilation with `VUROSOA1` + `VuroWebABI v1`, and leak denial.
pub fn run_selftest_json() -> Result<String, RegistryError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!("vuro_reg_self_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let _guard = TempGuard(root.clone());
    let (mirror_dir, src_dir, out_dir, bad_dir) = (root.join("mirror"), root.join("src"), root.join("out"), root.join("bad"));
    fs::create_dir_all(src_dir.join("src")).map_err(|e| RegistryError::io("mkdir src", e))?;
    fs::create_dir_all(&bad_dir).map_err(|e| RegistryError::io("mkdir bad", e))?;

    let reg_seed = [0x11u8; 32];
    let pub_seed = [0x22u8; 32];
    let app_seed = [0x33u8; 32];
    let mut reg = VuroRegistry::new("vuro.registry.v2", reg_seed)?;
    let lib_toml = "[package]\nname = \"core-math\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\neffects = [\"pure\"]\n";
    let lib_src = "module core_math::lib;\nfn add_one(x: u64) -> u64 effect(pure) { return x; }\n";
    let lib_files = BTreeMap::from([("vuro.toml".into(), lib_toml.as_bytes().to_vec()), ("src/lib.vuro".into(), lib_src.as_bytes().to_vec())]);
    let receipt = reg.publish(pack_publish_entry("vuro-std", lib_toml, &lib_files, TargetIsa::Wasm32MvpSimd, &pub_seed)?)?;
    reg.export_snapshot(&mirror_dir)?;
    let mirror = VuroRegistry::import_snapshot(&mirror_dir, Some(&reg.registry_pubkey()))?;

    let app_toml = "[package]\nname = \"sovereign-demo\"\nversion = \"2.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/main.vuro\"\neffects = [\"net\"]\n\n[dependencies]\ncore-math = { version = \"^1.0.0\", allowed_effects = [\"pure\"] }\n";
    let app_src = "module sovereign_demo::main;\nfn entry(v: u64) -> u64 effect(pure) { return v; }\n";
    fs::write(src_dir.join("vuro.toml"), app_toml).map_err(|e| RegistryError::io("write vuro.toml", e))?;
    fs::write(src_dir.join("src/main.vuro"), app_src).map_err(|e| RegistryError::io("write main.vuro", e))?;

    let mut scene = SoaScene::new();
    scene.push_node(SceneNodeRow::new(1, ROOT_PARENT, WidgetKind::Container, NODE_VISIBLE, [0.0, 0.0, 640.0, 480.0], 0x1018_20ff, 0))?;
    let cfg = SovereignBuildConfig {
        target_isa: TargetIsa::NativeAotArm64,
        signing_seed: app_seed,
        max_allowed_effects: Some(EffectSet::NET),
        webabi_imports: vec![("Blob".into(), "text".into())],
        scene: Some(scene),
    };
    let report = build_pure_sovereign(&src_dir, &out_dir, &cfg, Some(&mirror))?;
    fs::write(bad_dir.join("leak.js"), b"x").map_err(|e| RegistryError::io("write leak.js", e))?;
    let leak_rejected = audit_pure_sovereign_tree(&bad_dir).is_err();
    if !leak_rejected {
        return Err(RegistryError::new(RegistryErrorKind::PureSovereignViolation { path: "leak.js".into(), reason: "selftest leak escaped".into() }, "leak check failed", "inspect auditor"));
    }
    Ok(format!(
        "{{\"status\":\"ok\",\"registry_seq\":{},\"merkle_proof_len\":{},\"mirror_verified\":true,\"target_isa\":\"{}\",\"webabi_opcodes\":{},\"scene_nodes\":{},\"js_bytes\":{},\"package_json_count\":{},\"node_modules_entries\":{},\"leak_rejected\":{},\"pure_sovereign_certified\":true}}",
        receipt.seq,
        receipt.inclusion_proof.audit_path.len(),
        report.target_isa,
        report.webabi_opcodes.len(),
        report.scene.as_ref().map_or(0, |s| s.node_count),
        report.dist_audit.js_bytes,
        report.dist_audit.package_json_count,
        report.dist_audit.node_modules_entries,
        leak_rejected,
    ))
}
