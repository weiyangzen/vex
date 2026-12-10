// SPDX-License-Identifier: Apache-2.0
//! Content-addressed, append-only RFC 6962 Merkle transparency `VuroRegistry` protocol.
//!
//! Enforces Ed25519-signed checkpoints (`b"vuro.registry.checkpoint.v2\0"`), capability-signed
//! `VRB2` packages with matching `VEAT` static `effect(...)` attestations, FIPS 180-4 SHA-384
//! Subresource Integrity digests, zero forbidden lifecycle hooks, immutable strictly monotonic
//! SemVer releases, publisher namespace key binding, signed yanks and key revocations,
//! transitive effect-firewall resolution with cycle detection, and tamper-evident offline mirror
//! snapshot export/import.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};
use vuro_pkg_vrb::{
    compute_sri_sha384, decode_and_verify_vrb2, hex_decode_exact, hex_encode, parse_manifest,
    parse_sri_sha384, validate_package_name, EffectSet, IncrementalPacker, PackageManifest,
    SemVer, TargetIsa, VRB2_ATTEST_VERSION, VRB_FLAG_CAPABILITY_SIGNED,
};
use vuro_v14_stdlib::json::{parse_json, write_json_string, JsonValue};

use crate::error::{fail, RegistryError, RegistryErrorKind};

pub const CHECKPOINT_SIGNING_DOMAIN: &[u8] = b"vuro.registry.checkpoint.v2\0";
pub const LEAF_ENCODING_DOMAIN: &[u8] = b"vuro.registry.leaf.v2\0";
pub const YANK_SIGNING_DOMAIN: &[u8] = b"vuro.registry.yank.v2\0";
pub const REVOKE_KEY_SIGNING_DOMAIN: &[u8] = b"vuro.registry.revoke_key.v2\0";
pub const LOCKFILE_DIGEST_DOMAIN: &[u8] = b"vuro.registry.lock.v2\0";

const LEAF_TAG_PUBLISH: u8 = 0x01;
const LEAF_TAG_YANK: u8 = 0x02;
const LEAF_TAG_REVOKE_KEY: u8 = 0x03;

/// Computes the RFC 6962 leaf hash `SHA-256(0x00 || leaf_bytes)`.
pub fn rfc6962_leaf_hash(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + leaf_bytes.len());
    buf.push(0x00);
    buf.extend_from_slice(leaf_bytes);
    sha256(&buf)
}

/// Computes the RFC 6962 interior node hash `SHA-256(0x01 || left || right)`.
pub fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

#[inline]
fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Computes the RFC 6962 Merkle Tree Hash (MTH) over pre-hashed `0x00`-prefixed leaves.
pub fn rfc6962_tree_hash(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => sha256(&[]),
        1 => leaf_hashes[0],
        n => {
            let k = largest_pow2_lt(n);
            rfc6962_node_hash(&rfc6962_tree_hash(&leaf_hashes[..k]), &rfc6962_tree_hash(&leaf_hashes[k..]))
        }
    }
}

fn build_audit_path(leaf_hashes: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let n = leaf_hashes.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = largest_pow2_lt(n);
    if index < k {
        let mut path = build_audit_path(&leaf_hashes[..k], index);
        path.push(rfc6962_tree_hash(&leaf_hashes[k..]));
        path
    } else {
        let mut path = build_audit_path(&leaf_hashes[k..], index - k);
        path.push(rfc6962_tree_hash(&leaf_hashes[..k]));
        path
    }
}

fn build_subproof(m: usize, leaf_hashes: &[[u8; 32]], start_from_old: bool) -> Vec<[u8; 32]> {
    let n = leaf_hashes.len();
    if m == n {
        return if start_from_old { Vec::new() } else { vec![rfc6962_tree_hash(leaf_hashes)] };
    }
    let k = largest_pow2_lt(n);
    if m <= k {
        let mut proof = build_subproof(m, &leaf_hashes[..k], start_from_old);
        proof.push(rfc6962_tree_hash(&leaf_hashes[k..]));
        proof
    } else {
        let mut proof = build_subproof(m - k, &leaf_hashes[k..], false);
        proof.push(rfc6962_tree_hash(&leaf_hashes[..k]));
        proof
    }
}

/// `O(log N)` RFC 6962 Merkle inclusion proof for a single log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path: Vec<[u8; 32]>,
}

/// `O(log N)` RFC 6962 append-only Merkle consistency proof linking two tree sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub first_size: u64,
    pub second_size: u64,
    pub path: Vec<[u8; 32]>,
}

/// Verifies an RFC 6962 / RFC 9162 §2.1.3.2 inclusion proof in constant time (callers must bind `proof.tree_size` to a signed checkpoint).
pub fn verify_inclusion_proof(raw_leaf: &[u8], proof: &InclusionProof, expected_root: &[u8; 32]) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut acc = rfc6962_leaf_hash(raw_leaf);
    for sibling in &proof.audit_path {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            acc = rfc6962_node_hash(sibling, &acc);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            acc = rfc6962_node_hash(&acc, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    sn == 0 && ct_eq(&acc, expected_root)
}

/// Verifies an RFC 6962 / RFC 9162 §2.1.4.2 append-only consistency proof.
pub fn verify_consistency_proof(
    first_hash: &[u8; 32],
    second_hash: &[u8; 32],
    proof: &ConsistencyProof,
) -> bool {
    let (first, second) = (proof.first_size, proof.second_size);
    if first == 0 {
        let empty = sha256(&[]);
        return proof.path.is_empty() && ct_eq(first_hash, &empty) && (second > 0 || ct_eq(second_hash, &empty));
    }
    if first == second {
        return proof.path.is_empty() && ct_eq(first_hash, second_hash);
    }
    if first > second || proof.path.is_empty() {
        return false;
    }
    let mut nodes = Vec::with_capacity(proof.path.len() + 1);
    if first.is_power_of_two() {
        nodes.push(*first_hash);
    }
    nodes.extend_from_slice(&proof.path);
    let (mut fn_idx, mut sn) = (first - 1, second - 1);
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (nodes[0], nodes[0]);
    for c in &nodes[1..] {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = rfc6962_node_hash(c, &fr);
            sr = rfc6962_node_hash(c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = rfc6962_node_hash(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    sn == 0 && ct_eq(&fr, first_hash) && ct_eq(&sr, second_hash)
}

/// Append-only RFC 6962 Merkle transparency index retaining canonical raw leaves.
#[derive(Debug, Clone, Default)]
pub struct TransparencyLog {
    raw_leaves: Vec<Vec<u8>>,
    leaf_hashes: Vec<[u8; 32]>,
}

impl TransparencyLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.raw_leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.raw_leaves.is_empty()
    }

    pub fn append(&mut self, raw_leaf: Vec<u8>) -> u64 {
        let idx = self.raw_leaves.len() as u64;
        self.leaf_hashes.push(rfc6962_leaf_hash(&raw_leaf));
        self.raw_leaves.push(raw_leaf);
        idx
    }

    pub fn raw_leaf(&self, index: u64) -> Option<&[u8]> {
        usize::try_from(index).ok().and_then(|i| self.raw_leaves.get(i)).map(Vec::as_slice)
    }

    pub fn root_hash(&self) -> [u8; 32] {
        rfc6962_tree_hash(&self.leaf_hashes)
    }

    pub fn inclusion_proof(&self, leaf_index: u64) -> Option<InclusionProof> {
        let idx = usize::try_from(leaf_index).ok()?;
        if idx >= self.leaf_hashes.len() {
            return None;
        }
        Some(InclusionProof {
            leaf_index,
            tree_size: self.leaf_hashes.len() as u64,
            audit_path: build_audit_path(&self.leaf_hashes, idx),
        })
    }

    pub fn consistency_proof(&self, first_size: u64) -> Option<ConsistencyProof> {
        let m = usize::try_from(first_size).ok()?;
        let n = self.leaf_hashes.len();
        if m > n {
            return None;
        }
        let path = if m == 0 || m == n { Vec::new() } else { build_subproof(m, &self.leaf_hashes, true) };
        Some(ConsistencyProof { first_size, second_size: n as u64, path })
    }
}

/// Ed25519-signed transparency log checkpoint binding `origin`, `seq`, `tree_size`, and `root_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub origin: String,
    pub seq: u64,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub registry_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

fn push_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn checkpoint_signing_bytes(origin: &str, seq: u64, tree_size: u64, root_hash: &[u8; 32], pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHECKPOINT_SIGNING_DOMAIN.len() + origin.len() + 84);
    out.extend_from_slice(CHECKPOINT_SIGNING_DOMAIN);
    push_len_bytes(&mut out, origin.as_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&tree_size.to_le_bytes());
    out.extend_from_slice(root_hash);
    out.extend_from_slice(pubkey);
    out
}

/// Verifies a `SignedCheckpoint`'s Ed25519 signature (and pins `expected_pubkey` when supplied).
pub fn verify_checkpoint(cp: &SignedCheckpoint, expected_pubkey: Option<&[u8; 32]>) -> Result<(), RegistryError> {
    if cp.origin.is_empty() || cp.origin.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return fail(RegistryErrorKind::InvalidCheckpoint, "invalid checkpoint origin", "use printable ASCII origin");
    }
    if expected_pubkey.is_some_and(|pk| !ct_eq(pk, &cp.registry_pubkey)) {
        return fail(RegistryErrorKind::InvalidCheckpoint, "checkpoint registry public key mismatch", "pin trusted registry key");
    }
    let msg = checkpoint_signing_bytes(&cp.origin, cp.seq, cp.tree_size, &cp.root_hash, &cp.registry_pubkey);
    if !ed25519_verify(&cp.registry_pubkey, &msg, &cp.signature) {
        return fail(RegistryErrorKind::InvalidCheckpoint, "checkpoint Ed25519 signature invalid", "reject forged checkpoint");
    }
    Ok(())
}

/// Client-side anti-rollback tracker enforcing monotonic checkpoint progression + consistency.
#[derive(Debug, Clone)]
pub struct CheckpointTracker {
    origin: String,
    pinned_pubkey: [u8; 32],
    latest: Option<SignedCheckpoint>,
}

impl CheckpointTracker {
    pub fn new(origin: impl Into<String>, pinned_pubkey: [u8; 32]) -> Self {
        Self { origin: origin.into(), pinned_pubkey, latest: None }
    }

    pub fn latest(&self) -> Option<&SignedCheckpoint> {
        self.latest.as_ref()
    }

    pub fn observe(&mut self, next: &SignedCheckpoint, consistency: Option<&ConsistencyProof>) -> Result<(), RegistryError> {
        verify_checkpoint(next, Some(&self.pinned_pubkey))?;
        if next.origin != self.origin {
            return fail(RegistryErrorKind::InvalidCheckpoint, "checkpoint origin mismatch", "use matching registry origin");
        }
        if let Some(prev) = &self.latest {
            if next.seq < prev.seq || next.tree_size < prev.tree_size {
                return fail(
                    RegistryErrorKind::CheckpointRollback,
                    format!("rollback rejected: seq {}->{} size {}->{}", prev.seq, next.seq, prev.tree_size, next.tree_size),
                    "refuse stale or rolled-back mirror",
                );
            }
            if next.tree_size == prev.tree_size && !ct_eq(&next.root_hash, &prev.root_hash) {
                return fail(RegistryErrorKind::CheckpointRollback, "equivocating root hash at equal tree_size", "quarantine split-view registry");
            }
            if next.tree_size > prev.tree_size {
                let Some(proof) = consistency else {
                    return fail(RegistryErrorKind::CheckpointRollback, "missing consistency proof for advancing checkpoint", "supply RFC 6962 consistency proof");
                };
                if proof.first_size != prev.tree_size
                    || proof.second_size != next.tree_size
                    || !verify_consistency_proof(&prev.root_hash, &next.root_hash, proof)
                {
                    return fail(RegistryErrorKind::CheckpointRollback, "RFC 6962 consistency proof failed", "reject non-append-only log transition");
                }
            }
        }
        self.latest = Some(next.clone());
        Ok(())
    }
}

/// Validates that `isa` is permitted in sovereign distribution artifacts (rejects `vurohir_bc`).
pub fn validate_sovereign_target_isa(isa: TargetIsa) -> Result<(), RegistryError> {
    match isa {
        TargetIsa::Wasm32MvpSimd | TargetIsa::NativeAotArm64 | TargetIsa::NativeAotX86_64 => Ok(()),
        TargetIsa::VuroHirBc => fail(
            RegistryErrorKind::ForbiddenTargetIsa { isa: isa.as_str().into() },
            "target `vurohir_bc` is forbidden in sovereign distribution artifacts",
            "compile with wasm32_mvp_simd, native_aot_arm64, or native_aot_x86_64",
        ),
    }
}

/// Validates a registry namespace identifier (`[a-z][a-z0-9_-]{0,63}`).
pub fn validate_namespace(namespace: &str) -> Result<(), RegistryError> {
    validate_package_name(namespace, 1).map_err(|e| {
        RegistryError::new(RegistryErrorKind::InvalidInput, format!("invalid namespace `{namespace}`: {}", e.message), "use [a-z][a-z0-9_-]{0,63}")
    })
}

/// Parses `vuro.toml` while enforcing zero forbidden lifecycle hooks.
pub fn check_manifest_zero_hooks(raw_toml: &str) -> Result<PackageManifest, RegistryError> {
    Ok(parse_manifest(raw_toml)?)
}

/// Builds canonical Ed25519 signing bytes for `yank_and_revoke`.
pub fn yank_signing_bytes(origin: &str, pkg: &str, version: &SemVer, reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(YANK_SIGNING_DOMAIN);
    push_len_bytes(&mut out, origin.as_bytes());
    push_len_bytes(&mut out, pkg.as_bytes());
    push_len_bytes(&mut out, version.to_string().as_bytes());
    push_len_bytes(&mut out, reason.as_bytes());
    out
}

/// Signs a release yank authorization with `signer_seed`.
pub fn sign_yank(origin: &str, pkg: &str, version: &SemVer, reason: &str, signer_seed: &[u8; 32]) -> [u8; 64] {
    ed25519_sign(signer_seed, &yank_signing_bytes(origin, pkg, version, reason))
}

/// Builds canonical Ed25519 signing bytes for `revoke_publisher_key`.
pub fn revoke_key_signing_bytes(origin: &str, namespace: &str, target_pubkey: &[u8; 32], reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(REVOKE_KEY_SIGNING_DOMAIN);
    push_len_bytes(&mut out, origin.as_bytes());
    push_len_bytes(&mut out, namespace.as_bytes());
    out.extend_from_slice(target_pubkey);
    push_len_bytes(&mut out, reason.as_bytes());
    out
}

/// Signs a publisher key revocation authorization with `signer_seed`.
pub fn sign_key_revocation(origin: &str, namespace: &str, target_pubkey: &[u8; 32], reason: &str, signer_seed: &[u8; 32]) -> [u8; 64] {
    ed25519_sign(signer_seed, &revoke_key_signing_bytes(origin, namespace, target_pubkey, reason))
}

#[allow(clippy::too_many_arguments)]
fn encode_publish_leaf(
    seq: u64,
    namespace: &str,
    name: &str,
    version: &SemVer,
    target_isa: TargetIsa,
    effects: EffectSet,
    sri_sha384: &str,
    header_sri_sha384: &str,
    publisher_pubkey: &[u8; 32],
    manifest_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(LEAF_ENCODING_DOMAIN);
    out.push(LEAF_TAG_PUBLISH);
    out.extend_from_slice(&seq.to_le_bytes());
    push_len_bytes(&mut out, namespace.as_bytes());
    push_len_bytes(&mut out, name.as_bytes());
    push_len_bytes(&mut out, version.to_string().as_bytes());
    out.push(target_isa.as_u8());
    out.extend_from_slice(&effects.bits().to_le_bytes());
    push_len_bytes(&mut out, effects.canonical_attestation_str().as_bytes());
    push_len_bytes(&mut out, sri_sha384.as_bytes());
    push_len_bytes(&mut out, header_sri_sha384.as_bytes());
    out.extend_from_slice(publisher_pubkey);
    out.extend_from_slice(manifest_sha256);
    out
}

fn encode_yank_leaf(seq: u64, pkg: &str, version: &SemVer, reason: &str, signer_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(LEAF_ENCODING_DOMAIN);
    out.push(LEAF_TAG_YANK);
    out.extend_from_slice(&seq.to_le_bytes());
    push_len_bytes(&mut out, pkg.as_bytes());
    push_len_bytes(&mut out, version.to_string().as_bytes());
    push_len_bytes(&mut out, reason.as_bytes());
    out.extend_from_slice(signer_pubkey);
    out
}

fn encode_revoke_key_leaf(seq: u64, namespace: &str, target_pubkey: &[u8; 32], reason: &str, signer_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(LEAF_ENCODING_DOMAIN);
    out.push(LEAF_TAG_REVOKE_KEY);
    out.extend_from_slice(&seq.to_le_bytes());
    push_len_bytes(&mut out, namespace.as_bytes());
    out.extend_from_slice(target_pubkey);
    push_len_bytes(&mut out, reason.as_bytes());
    out.extend_from_slice(signer_pubkey);
    out
}

/// Candidate package release submitted to `VuroRegistry::publish`.
#[derive(Debug, Clone)]
pub struct PublishEntry {
    pub namespace: String,
    pub raw_manifest_toml: String,
    pub declared_effects: EffectSet,
    pub vrb2_bytes: Vec<u8>,
    pub sri_sha384: String,
    pub publisher_pubkey: [u8; 32],
}

/// Packs and capability-signs a clean `PublishEntry` via `vuro_pkg_vrb::IncrementalPacker`.
pub fn pack_publish_entry(
    namespace: impl Into<String>,
    raw_manifest_toml: impl Into<String>,
    files: &BTreeMap<String, Vec<u8>>,
    target_isa: TargetIsa,
    signing_seed: &[u8; 32],
) -> Result<PublishEntry, RegistryError> {
    let raw = raw_manifest_toml.into();
    let manifest = check_manifest_zero_hooks(&raw)?;
    let mut packer = IncrementalPacker::new(target_isa, Some(*signing_seed), false, false);
    let built = packer.pack_map(&manifest, manifest.package.effects, files)?;
    let sri_sha384 = compute_sri_sha384(&built.vrb_bytes);
    Ok(PublishEntry {
        namespace: namespace.into(),
        raw_manifest_toml: raw,
        declared_effects: manifest.package.effects,
        vrb2_bytes: built.vrb_bytes,
        sri_sha384,
        publisher_pubkey: ed25519_public_key(signing_seed),
    })
}

/// Receipt emitted after an immutable release is appended to `VuroRegistry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishReceipt {
    pub seq: u64,
    pub leaf_index: u64,
    pub namespace: String,
    pub name: String,
    pub version: SemVer,
    pub target_isa: TargetIsa,
    pub effects: EffectSet,
    pub sri_sha384: String,
    pub header_sri_sha384: String,
    pub inclusion_proof: InclusionProof,
    pub checkpoint: SignedCheckpoint,
}

/// Immutable release record stored inside `VuroRegistry`.
#[derive(Debug, Clone)]
pub struct StoredRelease {
    pub seq: u64,
    pub leaf_index: u64,
    pub namespace: String,
    pub raw_manifest_toml: String,
    pub manifest: PackageManifest,
    pub target_isa: TargetIsa,
    pub vrb2_bytes: Vec<u8>,
    pub sri_sha384: String,
    pub header_sri_sha384: String,
    pub publisher_pubkey: [u8; 32],
}

/// Signed tombstone revoking a single `(package, version)` release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YankRecord {
    pub seq: u64,
    pub leaf_index: u64,
    pub package: String,
    pub version: SemVer,
    pub reason: String,
    pub signer_pubkey: [u8; 32],
}

/// Signed revocation record disqualifying a publisher Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRevocationRecord {
    pub seq: u64,
    pub leaf_index: u64,
    pub namespace: String,
    pub revoked_pubkey: [u8; 32],
    pub reason: String,
    pub signer_pubkey: [u8; 32],
}

/// Cryptographically verified package selected during `resolve_install`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    pub namespace: String,
    pub name: String,
    pub version: SemVer,
    pub target_isa: TargetIsa,
    pub direct_effects: EffectSet,
    pub effective_effects: EffectSet,
    pub sri_sha384: String,
    pub header_sri_sha384: String,
    pub publisher_pubkey: [u8; 32],
    pub leaf_index: u64,
    pub inclusion_proof: InclusionProof,
    pub dependencies: Vec<(String, SemVer, EffectSet)>,
}

/// Deterministic output emitted by `VuroRegistry::resolve_install`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInstall {
    pub origin: String,
    pub root_name: String,
    pub root_version: SemVer,
    pub effective_effects: EffectSet,
    pub topo_order: Vec<String>,
    pub packages: Vec<ResolvedPackage>,
    pub checkpoint: SignedCheckpoint,
    pub lockfile_text: String,
    pub lockfile_digest: [u8; 32],
}

fn verify_vrb2_against_manifest(
    vrb2_bytes: &[u8],
    expected_sri: &str,
    expected_pubkey: &[u8; 32],
    manifest: &PackageManifest,
    declared_effects: EffectSet,
) -> Result<(TargetIsa, String), RegistryError> {
    if vrb2_bytes.is_empty() {
        return fail(RegistryErrorKind::InvalidVrb2, "empty VRB2 artifact", "provide signed VRB2 bytes");
    }
    let expected_digest = parse_sri_sha384(expected_sri)
        .map_err(|e| RegistryError::new(RegistryErrorKind::SriMismatch, e.message, "format as sha384-<base64>"))?;
    let actual_sri = compute_sri_sha384(vrb2_bytes);
    let actual_digest = parse_sri_sha384(&actual_sri)?;
    if !ct_eq(&expected_digest, &actual_digest) {
        return fail(
            RegistryErrorKind::SriMismatch,
            format!("artifact SRI mismatch: expected {expected_sri}, got {actual_sri}"),
            "recompute FIPS 180-4 SHA-384 over raw VRB2 bytes",
        );
    }
    let module = decode_and_verify_vrb2(vrb2_bytes, Some(expected_pubkey))?;
    if (module.header.flags & VRB_FLAG_CAPABILITY_SIGNED) == 0 {
        return fail(RegistryErrorKind::UnsignedArtifact, "VRB_FLAG_CAPABILITY_SIGNED not set", "sign artifact with publisher Ed25519 key");
    }
    let Some(trailer) = module.trailer else {
        return fail(RegistryErrorKind::UnsignedArtifact, "missing VEAT + Ed25519 signature trailer", "attach capability signature trailer");
    };
    validate_sovereign_target_isa(module.header.target_isa)?;
    let expected_eff = manifest.package.effects;
    let att = &trailer.attestation;
    if declared_effects != expected_eff
        || module.header.effect_mask != expected_eff.bits()
        || att.schema_version != VRB2_ATTEST_VERSION
        || att.target_isa != module.header.target_isa
        || att.effect_mask != expected_eff.bits()
        || att.v14_effect_row_bits != expected_eff.to_v14_row().bits()
        || att.merkle_root != module.header.merkle_root
        || att.canonical_text != expected_eff.canonical_attestation_str()
    {
        return fail(
            RegistryErrorKind::AttestationMismatch,
            format!(
                "VEAT attestation `{}` (mask 0x{:x}) disagrees with manifest {} (declared {})",
                att.canonical_text, att.effect_mask, expected_eff, declared_effects
            ),
            "re-sign VRB2 from matching vuro.toml effects",
        );
    }
    if let Ok(meta_str) = std::str::from_utf8(&module.metadata) {
        if let Ok(JsonValue::Object(obj)) = parse_json(meta_str) {
            if let Some(JsonValue::String(n)) = obj.get("name") {
                if n != &manifest.package.name {
                    return fail(RegistryErrorKind::AttestationMismatch, format!("VRB2 metadata name `{n}` mismatches manifest `{}`", manifest.package.name), "pack matching manifest");
                }
            }
            if let Some(JsonValue::String(v)) = obj.get("version") {
                if v != &manifest.package.version.to_string() {
                    return fail(RegistryErrorKind::AttestationMismatch, format!("VRB2 metadata version `{v}` mismatches manifest `{}`", manifest.package.version), "pack matching manifest");
                }
            }
            if let Some(JsonValue::String(e)) = obj.get("effects") {
                if e != &expected_eff.canonical_attestation_str() {
                    return fail(RegistryErrorKind::AttestationMismatch, format!("VRB2 metadata effects `{e}` mismatches manifest `{expected_eff}`"), "pack matching manifest");
                }
            }
        }
    }
    Ok((module.header.target_isa, module.header.sri_string()))
}

/// Content-addressed sovereign Merkle registry with Ed25519 checkpoint authority.
#[derive(Debug, Clone)]
pub struct VuroRegistry {
    origin: String,
    signing_seed: Option<[u8; 32]>,
    registry_pubkey: [u8; 32],
    seq: u64,
    log: TransparencyLog,
    checkpoint: SignedCheckpoint,
    namespaces: BTreeMap<String, [u8; 32]>,
    package_namespace: BTreeMap<String, String>,
    releases: BTreeMap<String, BTreeMap<SemVer, StoredRelease>>,
    yanks: BTreeMap<(String, SemVer), YankRecord>,
    revoked_keys: BTreeMap<[u8; 32], KeyRevocationRecord>,
}

impl VuroRegistry {
    /// Creates an empty authority registry initialized with a signed seq-0 checkpoint.
    pub fn new(origin: impl Into<String>, signing_seed: [u8; 32]) -> Result<Self, RegistryError> {
        let origin = origin.into();
        if origin.is_empty() || origin.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return fail(RegistryErrorKind::InvalidInput, "registry origin must be non-empty printable ASCII", "e.g. vuro.registry.v2");
        }
        let registry_pubkey = ed25519_public_key(&signing_seed);
        let log = TransparencyLog::new();
        let checkpoint = Self::sign_cp(&origin, 0, 0, log.root_hash(), &signing_seed, registry_pubkey);
        Ok(Self {
            origin,
            signing_seed: Some(signing_seed),
            registry_pubkey,
            seq: 0,
            log,
            checkpoint,
            namespaces: BTreeMap::new(),
            package_namespace: BTreeMap::new(),
            releases: BTreeMap::new(),
            yanks: BTreeMap::new(),
            revoked_keys: BTreeMap::new(),
        })
    }

    fn sign_cp(
        origin: &str,
        seq: u64,
        tree_size: u64,
        root_hash: [u8; 32],
        seed: &[u8; 32],
        registry_pubkey: [u8; 32],
    ) -> SignedCheckpoint {
        let msg = checkpoint_signing_bytes(origin, seq, tree_size, &root_hash, &registry_pubkey);
        let signature = ed25519_sign(seed, &msg);
        SignedCheckpoint { origin: origin.to_string(), seq, tree_size, root_hash, registry_pubkey, signature }
    }

    fn require_signing_seed(&self) -> Result<[u8; 32], RegistryError> {
        self.signing_seed.ok_or_else(|| {
            RegistryError::new(RegistryErrorKind::ReadOnlyMirror, "imported offline mirror cannot mutate or sign checkpoints", "publish against primary authority registry")
        })
    }

    fn commit_leaf(&mut self, leaf: Vec<u8>) -> Result<(u64, u64), RegistryError> {
        let seed = self.require_signing_seed()?;
        let next_seq = self.seq.checked_add(1).ok_or_else(|| RegistryError::new(RegistryErrorKind::InvalidInput, "registry seq counter overflow", "rotate origin"))?;
        let leaf_index = self.log.append(leaf);
        self.seq = next_seq;
        self.checkpoint = Self::sign_cp(&self.origin, self.seq, self.log.len() as u64, self.log.root_hash(), &seed, self.registry_pubkey);
        Ok((next_seq, leaf_index))
    }

    pub fn origin(&self) -> &str { &self.origin }
    pub fn registry_pubkey(&self) -> [u8; 32] { self.registry_pubkey }
    pub fn seq(&self) -> u64 { self.seq }
    pub fn tree_size(&self) -> u64 { self.log.len() as u64 }
    pub fn checkpoint(&self) -> &SignedCheckpoint { &self.checkpoint }
    pub fn log(&self) -> &TransparencyLog { &self.log }
    pub fn namespace_owner(&self, ns: &str) -> Option<[u8; 32]> { self.namespaces.get(ns).copied() }
    pub fn is_yanked(&self, pkg: &str, version: &SemVer) -> bool { self.yanks.contains_key(&(pkg.to_string(), version.clone())) }
    pub fn is_key_revoked(&self, pubkey: &[u8; 32]) -> bool { self.revoked_keys.contains_key(pubkey) }
    pub fn inclusion_proof(&self, leaf_index: u64) -> Option<InclusionProof> { self.log.inclusion_proof(leaf_index) }
    pub fn consistency_proof(&self, first_size: u64) -> Option<ConsistencyProof> { self.log.consistency_proof(first_size) }
    pub fn get_release(&self, pkg: &str, version: &SemVer) -> Option<&StoredRelease> { self.releases.get(pkg)?.get(version) }
    pub fn release_count(&self) -> usize { self.releases.values().map(BTreeMap::len).sum() }

    /// Explicitly pre-binds a publisher namespace to an Ed25519 public key.
    pub fn register_namespace(&mut self, namespace: &str, publisher_pubkey: [u8; 32]) -> Result<(), RegistryError> {
        self.require_signing_seed()?;
        validate_namespace(namespace)?;
        if self.is_key_revoked(&publisher_pubkey) {
            return fail(RegistryErrorKind::RevokedPublisherKey { namespace: namespace.into() }, "cannot bind namespace to a revoked publisher key", "generate fresh Ed25519 key");
        }
        if let Some(existing) = self.namespaces.get(namespace) {
            if !ct_eq(existing, &publisher_pubkey) {
                return fail(
                    RegistryErrorKind::NamespaceHijack { namespace: namespace.into(), package: "*".into() },
                    format!("namespace `{namespace}` is already bound to a different Ed25519 key"),
                    "sign with original namespace key",
                );
            }
            return Ok(());
        }
        self.namespaces.insert(namespace.to_string(), publisher_pubkey);
        Ok(())
    }

    /// Publishes an immutable, capability-signed `VRB2` package release to the transparency log.
    pub fn publish(&mut self, entry: PublishEntry) -> Result<PublishReceipt, RegistryError> {
        self.require_signing_seed()?;
        validate_namespace(&entry.namespace)?;
        let manifest = check_manifest_zero_hooks(&entry.raw_manifest_toml)?;
        let (target_isa, header_sri_sha384) = verify_vrb2_against_manifest(
            &entry.vrb2_bytes,
            &entry.sri_sha384,
            &entry.publisher_pubkey,
            &manifest,
            entry.declared_effects,
        )?;
        let pkg_name = manifest.package.name.clone();
        let version = manifest.package.version.clone();
        if self.is_key_revoked(&entry.publisher_pubkey) {
            return fail(RegistryErrorKind::RevokedPublisherKey { namespace: entry.namespace.clone() }, format!("publisher key for `{}` is revoked", entry.namespace), "refuse publish from revoked key");
        }
        if let Some(bound_pk) = self.namespaces.get(&entry.namespace) {
            if !ct_eq(bound_pk, &entry.publisher_pubkey) {
                return fail(
                    RegistryErrorKind::NamespaceHijack { namespace: entry.namespace.clone(), package: pkg_name },
                    format!("namespace `{}` owned by a different Ed25519 key", entry.namespace),
                    "publish under authorized publisher key",
                );
            }
        }
        if let Some(bound_ns) = self.package_namespace.get(&pkg_name) {
            if bound_ns != &entry.namespace {
                return fail(
                    RegistryErrorKind::NamespaceHijack { namespace: entry.namespace.clone(), package: pkg_name.clone() },
                    format!("package `{pkg_name}` is bound to namespace `{bound_ns}`, not `{}`", entry.namespace),
                    "keep package within original namespace",
                );
            }
        }
        if let Some(versions) = self.releases.get(&pkg_name) {
            if versions.contains_key(&version) {
                return fail(
                    RegistryErrorKind::ImmutableVersionOverwrite { package: pkg_name.clone(), version: version.to_string() },
                    format!("release `{pkg_name}@{version}` already published; releases are immutable"),
                    "bump SemVer version",
                );
            }
            if let Some(latest) = versions.keys().next_back() {
                if &version <= latest {
                    return fail(
                        RegistryErrorKind::NonMonotonicVersion { package: pkg_name.clone(), attempted: version.to_string(), latest: latest.to_string() },
                        format!("release `{pkg_name}@{version}` must be strictly greater than `{latest}`"),
                        "publish strictly ascending SemVer releases",
                    );
                }
            }
        }
        let next_seq = self.seq.checked_add(1).ok_or_else(|| RegistryError::new(RegistryErrorKind::InvalidInput, "registry seq overflow", "rotate origin"))?;
        let manifest_sha = sha256(entry.raw_manifest_toml.as_bytes());
        let leaf = encode_publish_leaf(
            next_seq,
            &entry.namespace,
            &pkg_name,
            &version,
            target_isa,
            manifest.package.effects,
            &entry.sri_sha384,
            &header_sri_sha384,
            &entry.publisher_pubkey,
            &manifest_sha,
        );
        let (seq, leaf_index) = self.commit_leaf(leaf)?;
        self.namespaces.entry(entry.namespace.clone()).or_insert(entry.publisher_pubkey);
        self.package_namespace.entry(pkg_name.clone()).or_insert_with(|| entry.namespace.clone());
        let effects = manifest.package.effects;
        self.releases.entry(pkg_name.clone()).or_default().insert(
            version.clone(),
            StoredRelease {
                seq,
                leaf_index,
                namespace: entry.namespace.clone(),
                raw_manifest_toml: entry.raw_manifest_toml,
                manifest,
                target_isa,
                vrb2_bytes: entry.vrb2_bytes,
                sri_sha384: entry.sri_sha384.clone(),
                header_sri_sha384: header_sri_sha384.clone(),
                publisher_pubkey: entry.publisher_pubkey,
            },
        );
        let inclusion_proof = self.log.inclusion_proof(leaf_index).expect("just appended");
        Ok(PublishReceipt {
            seq,
            leaf_index,
            namespace: entry.namespace,
            name: pkg_name,
            version,
            target_isa,
            effects,
            sri_sha384: entry.sri_sha384,
            header_sri_sha384,
            inclusion_proof,
            checkpoint: self.checkpoint.clone(),
        })
    }

    fn verify_authority_sig(&self, namespace_owner: &[u8; 32], signer_pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), RegistryError> {
        let is_owner = ct_eq(signer_pubkey, namespace_owner) && !self.is_key_revoked(signer_pubkey);
        let is_root = ct_eq(signer_pubkey, &self.registry_pubkey);
        if !is_owner && !is_root {
            return fail(RegistryErrorKind::UnauthorizedSigner, "signer is neither active namespace owner nor registry authority", "sign with bound publisher or registry key");
        }
        if !ed25519_verify(signer_pubkey, msg, sig) {
            return fail(RegistryErrorKind::UnauthorizedSigner, "revocation Ed25519 signature verification failed", "re-sign canonical revocation payload");
        }
        Ok(())
    }

    /// Tombstones a published release so `resolve_install` fails closed upon referencing it.
    pub fn yank_and_revoke(
        &mut self,
        pkg: &str,
        version: &SemVer,
        reason: &str,
        signer_pubkey: &[u8; 32],
        signer_sig: &[u8; 64],
    ) -> Result<SignedCheckpoint, RegistryError> {
        self.require_signing_seed()?;
        if reason.trim().is_empty() {
            return fail(RegistryErrorKind::InvalidInput, "yank reason must be non-empty", "supply advisory or revocation reason");
        }
        let owner = self
            .get_release(pkg, version)
            .ok_or_else(|| RegistryError::new(RegistryErrorKind::ReleaseNotFound { package: pkg.into(), version: version.to_string() }, format!("unknown release `{pkg}@{version}`"), "verify package and version"))?
            .publisher_pubkey;
        if self.is_yanked(pkg, version) {
            return fail(RegistryErrorKind::AlreadyYanked { package: pkg.into(), version: version.to_string() }, format!("release `{pkg}@{version}` is already yanked"), "tombstone is irreversible");
        }
        let msg = yank_signing_bytes(&self.origin, pkg, version, reason);
        self.verify_authority_sig(&owner, signer_pubkey, &msg, signer_sig)?;
        let next_seq = self.seq.checked_add(1).ok_or_else(|| RegistryError::new(RegistryErrorKind::InvalidInput, "registry seq overflow", "rotate origin"))?;
        let leaf = encode_yank_leaf(next_seq, pkg, version, reason, signer_pubkey);
        let (seq, leaf_index) = self.commit_leaf(leaf)?;
        self.yanks.insert(
            (pkg.to_string(), version.clone()),
            YankRecord { seq, leaf_index, package: pkg.to_string(), version: version.clone(), reason: reason.to_string(), signer_pubkey: *signer_pubkey },
        );
        Ok(self.checkpoint.clone())
    }

    /// Revokes a publisher namespace Ed25519 key; all its past and future releases fail closed.
    pub fn revoke_publisher_key(
        &mut self,
        namespace: &str,
        target_pubkey: &[u8; 32],
        reason: &str,
        signer_pubkey: &[u8; 32],
        signer_sig: &[u8; 64],
    ) -> Result<SignedCheckpoint, RegistryError> {
        self.require_signing_seed()?;
        validate_namespace(namespace)?;
        if reason.trim().is_empty() {
            return fail(RegistryErrorKind::InvalidInput, "revocation reason must be non-empty", "supply revocation reason");
        }
        let Some(owner) = self.namespaces.get(namespace).copied() else {
            return fail(RegistryErrorKind::ReleaseNotFound { package: namespace.into(), version: "*".into() }, format!("unknown namespace `{namespace}`"), "check namespace name");
        };
        if !ct_eq(&owner, target_pubkey) {
            return fail(RegistryErrorKind::UnauthorizedSigner, format!("target key is not bound to namespace `{namespace}`"), "specify namespace owner key");
        }
        if self.is_key_revoked(target_pubkey) {
            return fail(RegistryErrorKind::RevokedPublisherKey { namespace: namespace.into() }, "publisher key already revoked", "revocation is permanent");
        }
        let msg = revoke_key_signing_bytes(&self.origin, namespace, target_pubkey, reason);
        self.verify_authority_sig(&owner, signer_pubkey, &msg, signer_sig)?;
        let next_seq = self.seq.checked_add(1).ok_or_else(|| RegistryError::new(RegistryErrorKind::InvalidInput, "registry seq overflow", "rotate origin"))?;
        let leaf = encode_revoke_key_leaf(next_seq, namespace, target_pubkey, reason, signer_pubkey);
        let (seq, leaf_index) = self.commit_leaf(leaf)?;
        self.revoked_keys.insert(
            *target_pubkey,
            KeyRevocationRecord { seq, leaf_index, namespace: namespace.to_string(), revoked_pubkey: *target_pubkey, reason: reason.to_string(), signer_pubkey: *signer_pubkey },
        );
        Ok(self.checkpoint.clone())
    }

    /// Deterministically resolves and verifies the transitive closure for `root_manifest`.
    pub fn resolve_install(&self, root_manifest: &PackageManifest, max_allowed_effects: EffectSet) -> Result<ResolvedInstall, RegistryError> {
        verify_checkpoint(&self.checkpoint, Some(&self.registry_pubkey))?;
        if !root_manifest.package.effects.is_subset_of(max_allowed_effects) {
            let req = root_manifest.package.effects;
            let denied = req.difference(max_allowed_effects);
            return fail(
                RegistryErrorKind::EffectEscalation { chain: vec![root_manifest.package.name.clone()], requested: req.bits(), allowed: max_allowed_effects.bits(), denied: denied.bits() },
                format!("root `{}` declares {req}, exceeding max_allowed_effects {max_allowed_effects}", root_manifest.package.name),
                "narrow root effects or raise explicit ceiling",
            );
        }
        let mut stack = vec![root_manifest.package.name.clone()];
        let mut visiting = BTreeSet::from([root_manifest.package.name.clone()]);
        let mut resolved = BTreeMap::<String, ResolvedPackage>::new();
        let mut topo_order = Vec::new();
        let mut root_total = root_manifest.package.effects;

        for (dep_name, dep_spec) in &root_manifest.dependencies {
            let dep_eff = self.resolve_dep(
                &root_manifest.package.name,
                dep_name,
                dep_spec,
                max_allowed_effects,
                &mut stack,
                &mut visiting,
                &mut resolved,
                &mut topo_order,
            )?;
            root_total = root_total.union(dep_eff);
        }
        let packages: Vec<ResolvedPackage> = resolved.into_values().collect();
        let lockfile_text = format_registry_lockfile(&self.origin, root_manifest, root_total, &self.checkpoint, &packages);
        let mut digest_in = Vec::with_capacity(LOCKFILE_DIGEST_DOMAIN.len() + lockfile_text.len());
        digest_in.extend_from_slice(LOCKFILE_DIGEST_DOMAIN);
        digest_in.extend_from_slice(lockfile_text.as_bytes());
        let lockfile_digest = sha256(&digest_in);
        Ok(ResolvedInstall {
            origin: self.origin.clone(),
            root_name: root_manifest.package.name.clone(),
            root_version: root_manifest.package.version.clone(),
            effective_effects: root_total,
            topo_order,
            packages,
            checkpoint: self.checkpoint.clone(),
            lockfile_text,
            lockfile_digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_dep(
        &self,
        parent: &str,
        dep_name: &str,
        dep_spec: &vuro_pkg_vrb::DependencySpec,
        max_allowed_effects: EffectSet,
        stack: &mut Vec<String>,
        visiting: &mut BTreeSet<String>,
        resolved: &mut BTreeMap<String, ResolvedPackage>,
        topo_order: &mut Vec<String>,
    ) -> Result<EffectSet, RegistryError> {
        if visiting.contains(dep_name) {
            let pos = stack.iter().position(|n| n == dep_name).unwrap_or(0);
            let mut cycle = stack[pos..].to_vec();
            cycle.push(dep_name.to_string());
            return fail(
                RegistryErrorKind::DependencyCycle { cycle: cycle.clone() },
                format!("dependency cycle detected: {}", cycle.join(" -> ")),
                "break cyclic package reference",
            );
        }
        let Some(versions) = self.releases.get(dep_name) else {
            return fail(
                RegistryErrorKind::MissingDependency { parent: parent.into(), dependency: dep_name.into() },
                format!("missing dependency `{dep_name}` required by `{parent}`"),
                "publish signed release to registry",
            );
        };
        let Some((ver, rel)) = versions
            .iter()
            .rev()
            .find(|(v, _)| dep_spec.version_req.as_ref().is_none_or(|req| req.matches(v)))
        else {
            return fail(
                RegistryErrorKind::MissingDependency { parent: parent.into(), dependency: dep_name.into() },
                format!("no version of `{dep_name}` satisfies constraint for `{parent}`"),
                "align version requirement",
            );
        };
        if self.is_key_revoked(&rel.publisher_pubkey) {
            return fail(
                RegistryErrorKind::RevokedPublisherKey { namespace: rel.namespace.clone() },
                format!("release `{dep_name}@{ver}` signed by revoked publisher key"),
                "migrate off revoked namespace key",
            );
        }
        if self.is_yanked(dep_name, ver) {
            return fail(
                RegistryErrorKind::ReleaseYanked { package: dep_name.into(), version: ver.to_string() },
                format!("release `{dep_name}@{ver}` has been yanked (no silent downgrade)"),
                "pin or upgrade to a clean non-yanked release",
            );
        }
        if let Some(pinned_sri) = &dep_spec.integrity {
            if !ct_eq(pinned_sri.as_bytes(), rel.sri_sha384.as_bytes()) {
                return fail(RegistryErrorKind::SriMismatch, format!("pinned integrity mismatch for `{dep_name}@{ver}`"), "verify upstream artifact hash");
            }
        }
        if let Some(existing) = resolved.get(dep_name) {
            if &existing.version != ver {
                return fail(
                    RegistryErrorKind::InvalidInput,
                    format!("conflicting resolved versions for `{dep_name}`: {} vs {ver}", existing.version),
                    "unify dependency SemVer constraints",
                );
            }
            return self.check_edge_effects(parent, dep_name, existing.effective_effects, dep_spec.allowed_effects, max_allowed_effects, stack, resolved);
        }
        let manifest_sha = sha256(rel.raw_manifest_toml.as_bytes());
        let expected_leaf = encode_publish_leaf(
            rel.seq,
            &rel.namespace,
            dep_name,
            ver,
            rel.target_isa,
            rel.manifest.package.effects,
            &rel.sri_sha384,
            &rel.header_sri_sha384,
            &rel.publisher_pubkey,
            &manifest_sha,
        );
        let Some(proof) = self.log.inclusion_proof(rel.leaf_index) else {
            return fail(RegistryErrorKind::InvalidMerkleProof, format!("missing inclusion proof for `{dep_name}@{ver}`"), "resync registry snapshot");
        };
        if proof.tree_size != self.checkpoint.tree_size || !verify_inclusion_proof(&expected_leaf, &proof, &self.checkpoint.root_hash) {
            return fail(RegistryErrorKind::InvalidMerkleProof, format!("Merkle inclusion proof invalid for `{dep_name}@{ver}`"), "reject tampered registry index");
        }
        verify_vrb2_against_manifest(&rel.vrb2_bytes, &rel.sri_sha384, &rel.publisher_pubkey, &rel.manifest, rel.manifest.package.effects)?;

        stack.push(dep_name.to_string());
        visiting.insert(dep_name.to_string());
        let mut effective = rel.manifest.package.effects;
        let mut locked_deps = Vec::new();
        for (child_name, child_spec) in &rel.manifest.dependencies {
            let child_eff = self.resolve_dep(dep_name, child_name, child_spec, max_allowed_effects, stack, visiting, resolved, topo_order)?;
            effective = effective.union(child_eff);
            let child_ver = resolved[child_name].version.clone();
            locked_deps.push((child_name.clone(), child_ver, child_spec.allowed_effects));
        }
        visiting.remove(dep_name);
        stack.pop();

        resolved.insert(
            dep_name.to_string(),
            ResolvedPackage {
                namespace: rel.namespace.clone(),
                name: dep_name.to_string(),
                version: ver.clone(),
                target_isa: rel.target_isa,
                direct_effects: rel.manifest.package.effects,
                effective_effects: effective,
                sri_sha384: rel.sri_sha384.clone(),
                header_sri_sha384: rel.header_sri_sha384.clone(),
                publisher_pubkey: rel.publisher_pubkey,
                leaf_index: rel.leaf_index,
                inclusion_proof: proof,
                dependencies: locked_deps,
            },
        );
        topo_order.push(dep_name.to_string());
        self.check_edge_effects(parent, dep_name, effective, dep_spec.allowed_effects, max_allowed_effects, stack, resolved)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_edge_effects(
        &self,
        parent: &str,
        dep_name: &str,
        effective: EffectSet,
        edge_allowed: EffectSet,
        global_allowed: EffectSet,
        stack: &[String],
        resolved: &BTreeMap<String, ResolvedPackage>,
    ) -> Result<EffectSet, RegistryError> {
        let ceiling = edge_allowed.intersect(global_allowed);
        if !effective.is_subset_of(ceiling) {
            let denied = effective.difference(ceiling);
            let mut chain = stack.to_vec();
            extend_chain(dep_name, denied, resolved, &mut chain);
            return fail(
                RegistryErrorKind::EffectEscalation { chain: chain.clone(), requested: effective.bits(), allowed: ceiling.bits(), denied: denied.bits() },
                format!("effect escalation denied on `{}`: `{parent}` -> `{dep_name}` requires {effective}, allowed {ceiling} (denied {denied})", chain.join(" -> ")),
                "remove escalating dependency or explicitly authorize required effects",
            );
        }
        Ok(effective)
    }

    /// Exports a tamper-evident content-addressed offline mirror snapshot to `dir`.
    pub fn export_snapshot(&self, dir: &Path) -> Result<(), RegistryError> {
        fs::create_dir_all(dir.join("leaves")).map_err(|e| RegistryError::io("create leaves dir", e))?;
        fs::create_dir_all(dir.join("blobs")).map_err(|e| RegistryError::io("create blobs dir", e))?;
        let mut sums = BTreeMap::<String, String>::new();
        let mut write_tracked = |rel: String, bytes: &[u8]| -> Result<(), RegistryError> {
            fs::write(dir.join(&rel), bytes).map_err(|e| RegistryError::io(&rel, e))?;
            sums.insert(rel, hex_encode(&sha256(bytes)));
            Ok(())
        };
        write_tracked("checkpoint.json".into(), serialize_checkpoint_json(&self.checkpoint).as_bytes())?;
        for idx in 0..self.log.len() as u64 {
            write_tracked(format!("leaves/{idx:08}.bin"), self.log.raw_leaf(idx).expect("within bounds"))?;
        }
        for versions in self.releases.values() {
            for r in versions.values() {
                let sri_bytes = parse_sri_sha384(&r.sri_sha384)?;
                write_tracked(format!("blobs/{}.vrb", hex_encode(&sri_bytes)), &r.vrb2_bytes)?;
            }
        }
        write_tracked("index.json".into(), self.serialize_index_json().as_bytes())?;
        let sums_text: String = sums.into_iter().map(|(rel, digest)| format!("{digest}  {rel}\n")).collect();
        fs::write(dir.join("SNAPSHOT_SHA256SUMS"), sums_text.as_bytes()).map_err(|e| RegistryError::io("SNAPSHOT_SHA256SUMS", e))
    }

    /// Imports and exhaustively verifies an offline mirror snapshot (read-only authority state).
    pub fn import_snapshot(dir: &Path, expected_registry_pubkey: Option<&[u8; 32]>) -> Result<Self, RegistryError> {
        verify_snapshot_checksums(dir)?;
        let cp_raw = fs::read_to_string(dir.join("checkpoint.json")).map_err(|e| RegistryError::io("read checkpoint.json", e))?;
        let checkpoint = parse_checkpoint_json(&cp_raw)?;
        verify_checkpoint(&checkpoint, expected_registry_pubkey)?;

        let idx_raw = fs::read_to_string(dir.join("index.json")).map_err(|e| RegistryError::io("read index.json", e))?;
        let idx_val = parse_json(&idx_raw).map_err(|e| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("invalid index.json: {e}"), "re-export snapshot"))?;
        let root_obj = as_obj(&idx_val, "index.json")?;
        let origin = get_str(root_obj, "origin")?;
        let seq = get_u64(root_obj, "seq")?;
        let tree_size = get_u64(root_obj, "tree_size")?;
        if origin != checkpoint.origin || seq != checkpoint.seq || tree_size != checkpoint.tree_size || seq != tree_size {
            return fail(RegistryErrorKind::SnapshotTampered, "index.json header disagrees with signed checkpoint", "reject altered mirror metadata");
        }
        let mut log = TransparencyLog::new();
        let (mut pub_leaves, mut yank_leaves, mut rev_leaves) = (0usize, 0usize, 0usize);
        for i in 0..tree_size {
            let bytes = fs::read(dir.join(format!("leaves/{i:08}.bin")))
                .map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("missing leaf {i}"), "re-export snapshot"))?;
            if bytes.len() <= LEAF_ENCODING_DOMAIN.len() || &bytes[..LEAF_ENCODING_DOMAIN.len()] != LEAF_ENCODING_DOMAIN {
                return fail(RegistryErrorKind::SnapshotTampered, format!("malformed leaf prefix at {i}"), "re-export snapshot");
            }
            match bytes[LEAF_ENCODING_DOMAIN.len()] {
                LEAF_TAG_PUBLISH => pub_leaves += 1,
                LEAF_TAG_YANK => yank_leaves += 1,
                LEAF_TAG_REVOKE_KEY => rev_leaves += 1,
                _ => return fail(RegistryErrorKind::SnapshotTampered, format!("unknown leaf tag at {i}"), "re-export snapshot"),
            }
            log.append(bytes);
        }
        if !ct_eq(&log.root_hash(), &checkpoint.root_hash) {
            return fail(RegistryErrorKind::SnapshotTampered, "recomputed RFC 6962 root hash mismatches signed checkpoint", "reject tampered transparency log");
        }
        let mut namespaces = BTreeMap::new();
        for (ns, val) in as_obj(req_field(root_obj, "namespaces")?, "namespaces")? {
            validate_namespace(ns)?;
            namespaces.insert(ns.clone(), decode_hex::<32>(val_as_str(val, "namespace pubkey")?)?);
        }
        let mut seen_leaves = BTreeSet::new();
        let mut package_namespace = BTreeMap::new();
        let mut releases: BTreeMap<String, BTreeMap<SemVer, StoredRelease>> = BTreeMap::new();
        let rel_arr = as_arr(req_field(root_obj, "releases")?, "releases")?;
        if rel_arr.len() != pub_leaves {
            return fail(RegistryErrorKind::SnapshotTampered, "release record count disagrees with publish leaves", "reject omitted release");
        }
        for item in rel_arr {
            let o = as_obj(item, "release")?;
            let (r_seq, leaf_index) = (get_u64(o, "seq")?, get_u64(o, "leaf_index")?);
            let (namespace, raw_manifest_toml, sri_sha384) = (get_str(o, "namespace")?, get_str(o, "raw_manifest_toml")?, get_str(o, "sri_sha384")?);
            let publisher_pubkey = decode_hex::<32>(&get_str(o, "publisher_pubkey")?)?;
            let manifest = check_manifest_zero_hooks(&raw_manifest_toml)?;
            let sri_bytes = parse_sri_sha384(&sri_sha384).map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, "invalid sri in snapshot", "re-export snapshot"))?;
            let vrb2_bytes = fs::read(dir.join(format!("blobs/{}.vrb", hex_encode(&sri_bytes))))
                .map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("missing blob for {}", manifest.package.name), "re-export snapshot"))?;
            let (target_isa, header_sri_sha384) = verify_vrb2_against_manifest(&vrb2_bytes, &sri_sha384, &publisher_pubkey, &manifest, manifest.package.effects)
                .map_err(|e| RegistryError::new(RegistryErrorKind::SnapshotTampered, e.message, "reject tampered mirror blob"))?;
            let expected_leaf = encode_publish_leaf(r_seq, &namespace, &manifest.package.name, &manifest.package.version, target_isa, manifest.package.effects, &sri_sha384, &header_sri_sha384, &publisher_pubkey, &sha256(raw_manifest_toml.as_bytes()));
            assert_leaf_match(&log, leaf_index, &expected_leaf, &mut seen_leaves)?;
            if namespaces.get(&namespace).is_none_or(|pk| !ct_eq(pk, &publisher_pubkey)) {
                return fail(RegistryErrorKind::SnapshotTampered, "release publisher key disagrees with namespace table", "re-export snapshot");
            }
            package_namespace.insert(manifest.package.name.clone(), namespace.clone());
            releases.entry(manifest.package.name.clone()).or_default().insert(
                manifest.package.version.clone(),
                StoredRelease { seq: r_seq, leaf_index, namespace, raw_manifest_toml, manifest, target_isa, vrb2_bytes, sri_sha384, header_sri_sha384, publisher_pubkey },
            );
        }
        let mut yanks = BTreeMap::new();
        let yank_arr = as_arr(req_field(root_obj, "yanks")?, "yanks")?;
        if yank_arr.len() != yank_leaves {
            return fail(RegistryErrorKind::SnapshotTampered, "yank record count disagrees with yank leaves", "reject suppressed yank tombstone");
        }
        for item in yank_arr {
            let o = as_obj(item, "yank")?;
            let (y_seq, leaf_index) = (get_u64(o, "seq")?, get_u64(o, "leaf_index")?);
            let package = get_str(o, "package")?;
            let version = SemVer::parse(&get_str(o, "version")?, 1).map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, "bad yank version", "re-export snapshot"))?;
            let reason = get_str(o, "reason")?;
            let signer_pubkey = decode_hex::<32>(&get_str(o, "signer_pubkey")?)?;
            assert_leaf_match(&log, leaf_index, &encode_yank_leaf(y_seq, &package, &version, &reason, &signer_pubkey), &mut seen_leaves)?;
            yanks.insert((package.clone(), version.clone()), YankRecord { seq: y_seq, leaf_index, package, version, reason, signer_pubkey });
        }
        let mut revoked_keys = BTreeMap::new();
        let rev_arr = as_arr(req_field(root_obj, "revoked_keys")?, "revoked_keys")?;
        if rev_arr.len() != rev_leaves {
            return fail(RegistryErrorKind::SnapshotTampered, "revoked key count disagrees with revocation leaves", "reject suppressed key revocation");
        }
        for item in rev_arr {
            let o = as_obj(item, "revoked_key")?;
            let (k_seq, leaf_index) = (get_u64(o, "seq")?, get_u64(o, "leaf_index")?);
            let (namespace, reason) = (get_str(o, "namespace")?, get_str(o, "reason")?);
            let revoked_pubkey = decode_hex::<32>(&get_str(o, "revoked_pubkey")?)?;
            let signer_pubkey = decode_hex::<32>(&get_str(o, "signer_pubkey")?)?;
            assert_leaf_match(&log, leaf_index, &encode_revoke_key_leaf(k_seq, &namespace, &revoked_pubkey, &reason, &signer_pubkey), &mut seen_leaves)?;
            revoked_keys.insert(revoked_pubkey, KeyRevocationRecord { seq: k_seq, leaf_index, namespace, revoked_pubkey, reason, signer_pubkey });
        }
        if seen_leaves.len() as u64 != tree_size {
            return fail(RegistryErrorKind::SnapshotTampered, "unaccounted transparency log leaf in snapshot", "re-export snapshot");
        }
        Ok(Self { origin, signing_seed: None, registry_pubkey: checkpoint.registry_pubkey, seq, log, checkpoint, namespaces, package_namespace, releases, yanks, revoked_keys })
    }

    fn serialize_index_json(&self) -> String {
        let mut s = String::from("{\"origin\":");
        write_json_string(&mut s, &self.origin);
        s.push_str(&format!(",\"seq\":{},\"tree_size\":{},\"namespaces\":{{", self.seq, self.log.len()));
        for (i, (ns, pk)) in self.namespaces.iter().enumerate() {
            if i > 0 { s.push(','); }
            write_json_string(&mut s, ns);
            s.push(':');
            write_json_string(&mut s, &hex_encode(pk));
        }
        s.push_str("},\"releases\":[");
        let mut first = true;
        for r in self.releases.values().flat_map(BTreeMap::values) {
            if !first { s.push(','); }
            first = false;
            s.push_str(&format!("{{\"seq\":{},\"leaf_index\":{},\"namespace\":", r.seq, r.leaf_index));
            write_json_string(&mut s, &r.namespace);
            s.push_str(",\"raw_manifest_toml\":");
            write_json_string(&mut s, &r.raw_manifest_toml);
            s.push_str(",\"sri_sha384\":");
            write_json_string(&mut s, &r.sri_sha384);
            s.push_str(",\"publisher_pubkey\":");
            write_json_string(&mut s, &hex_encode(&r.publisher_pubkey));
            s.push('}');
        }
        s.push_str("],\"yanks\":[");
        for (i, y) in self.yanks.values().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&format!("{{\"seq\":{},\"leaf_index\":{},\"package\":", y.seq, y.leaf_index));
            write_json_string(&mut s, &y.package);
            s.push_str(",\"version\":");
            write_json_string(&mut s, &y.version.to_string());
            s.push_str(",\"reason\":");
            write_json_string(&mut s, &y.reason);
            s.push_str(",\"signer_pubkey\":");
            write_json_string(&mut s, &hex_encode(&y.signer_pubkey));
            s.push('}');
        }
        s.push_str("],\"revoked_keys\":[");
        for (i, k) in self.revoked_keys.values().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&format!("{{\"seq\":{},\"leaf_index\":{},\"namespace\":", k.seq, k.leaf_index));
            write_json_string(&mut s, &k.namespace);
            s.push_str(",\"revoked_pubkey\":");
            write_json_string(&mut s, &hex_encode(&k.revoked_pubkey));
            s.push_str(",\"reason\":");
            write_json_string(&mut s, &k.reason);
            s.push_str(",\"signer_pubkey\":");
            write_json_string(&mut s, &hex_encode(&k.signer_pubkey));
            s.push('}');
        }
        s.push_str("]}\n");
        s
    }
}

fn extend_chain(cur: &str, denied: EffectSet, resolved: &BTreeMap<String, ResolvedPackage>, chain: &mut Vec<String>) {
    chain.push(cur.to_string());
    let Some(pkg) = resolved.get(cur) else { return; };
    if pkg.direct_effects.intersect(denied).bits() != 0 {
        return;
    }
    for (child, _, _) in &pkg.dependencies {
        if resolved.get(child).is_some_and(|p| p.effective_effects.intersect(denied).bits() != 0) && !chain.contains(child) {
            extend_chain(child, denied, resolved, chain);
            return;
        }
    }
}

fn format_registry_lockfile(origin: &str, root: &PackageManifest, effective: EffectSet, cp: &SignedCheckpoint, packages: &[ResolvedPackage]) -> String {
    let mut out = format!(
        "vuro-sovereign-lock-v2\norigin = {origin}\ncheckpoint_seq = {}\ncheckpoint_tree_size = {}\ncheckpoint_root = {}\nregistry_pubkey = {}\nroot = {} {} {}\n",
        cp.seq, cp.tree_size, hex_encode(&cp.root_hash), hex_encode(&cp.registry_pubkey),
        root.package.name, root.package.version, effective.names().join(","),
    );
    for p in packages {
        out.push_str(&format!(
            "\n[[package]]\nnamespace = {}\nname = {}\nversion = {}\ntarget_isa = {}\nleaf_index = {}\neffects = {}\neffective_effects = {}\nsri_sha384 = {}\nheader_sri_sha384 = {}\npublisher_pubkey = {}\n",
            p.namespace, p.name, p.version, p.target_isa, p.leaf_index,
            p.direct_effects.names().join(","), p.effective_effects.names().join(","),
            p.sri_sha384, p.header_sri_sha384, hex_encode(&p.publisher_pubkey),
        ));
        for (dn, dv, de) in &p.dependencies {
            out.push_str(&format!("dep = {dn} {dv} {}\n", de.names().join(",")));
        }
    }
    out
}

pub(crate) fn serialize_checkpoint_json(cp: &SignedCheckpoint) -> String {
    let mut s = String::from("{\"origin\":");
    write_json_string(&mut s, &cp.origin);
    s.push_str(&format!(",\"seq\":{},\"tree_size\":{},\"root_hash\":", cp.seq, cp.tree_size));
    write_json_string(&mut s, &hex_encode(&cp.root_hash));
    s.push_str(",\"registry_pubkey\":");
    write_json_string(&mut s, &hex_encode(&cp.registry_pubkey));
    s.push_str(",\"signature\":");
    write_json_string(&mut s, &hex_encode(&cp.signature));
    s.push_str("}\n");
    s
}

fn parse_checkpoint_json(raw: &str) -> Result<SignedCheckpoint, RegistryError> {
    let val = parse_json(raw).map_err(|e| RegistryError::new(RegistryErrorKind::InvalidCheckpoint, format!("invalid checkpoint json: {e}"), "re-export checkpoint"))?;
    let o = as_obj(&val, "checkpoint")?;
    Ok(SignedCheckpoint {
        origin: get_str(o, "origin")?,
        seq: get_u64(o, "seq")?,
        tree_size: get_u64(o, "tree_size")?,
        root_hash: decode_hex::<32>(&get_str(o, "root_hash")?)?,
        registry_pubkey: decode_hex::<32>(&get_str(o, "registry_pubkey")?)?,
        signature: decode_hex::<64>(&get_str(o, "signature")?)?,
    })
}

fn assert_leaf_match(log: &TransparencyLog, idx: u64, expected: &[u8], seen: &mut BTreeSet<u64>) -> Result<(), RegistryError> {
    if !seen.insert(idx) {
        return fail(RegistryErrorKind::SnapshotTampered, format!("duplicate leaf reference {idx}"), "re-export snapshot");
    }
    let Some(actual) = log.raw_leaf(idx) else {
        return fail(RegistryErrorKind::SnapshotTampered, format!("leaf index {idx} out of bounds"), "re-export snapshot");
    };
    if actual.len() != expected.len() || !ct_eq(actual, expected) {
        return fail(RegistryErrorKind::SnapshotTampered, format!("leaf {idx} contents disagree with index.json record"), "reject tampered snapshot");
    }
    Ok(())
}

pub(crate) fn collect_rel_files_no_symlinks(root: &Path) -> Result<BTreeSet<String>, RegistryError> {
    let meta = fs::symlink_metadata(root).map_err(|e| RegistryError::io("stat dir", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fail(RegistryErrorKind::SnapshotTampered, "directory root must be a real directory", "remove symlink");
    }
    let mut out = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((cur, prefix)) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&cur)
            .map_err(|e| RegistryError::io("read dir", e))?
            .map(|e| e.map(|de| de.path()).map_err(|er| RegistryError::io("dir entry", er)))
            .collect::<Result<_, _>>()?;
        entries.sort();
        for path in entries {
            let name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| RegistryError::new(RegistryErrorKind::SnapshotTampered, "non-UTF-8 filename", "use UTF-8 names"))?;
            let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            let ft = fs::symlink_metadata(&path).map_err(|e| RegistryError::io(&rel, e))?.file_type();
            if ft.is_symlink() {
                return fail(RegistryErrorKind::SnapshotTampered, format!("symlink disallowed: {rel}"), "remove symlink");
            } else if ft.is_dir() {
                stack.push((path, rel));
            } else if ft.is_file() {
                out.insert(rel);
            }
        }
    }
    Ok(out)
}

fn verify_snapshot_checksums(dir: &Path) -> Result<(), RegistryError> {
    let actual_files = collect_rel_files_no_symlinks(dir)?;
    let sums_raw = fs::read_to_string(dir.join("SNAPSHOT_SHA256SUMS"))
        .map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, "missing SNAPSHOT_SHA256SUMS", "re-export snapshot"))?;
    let mut listed = BTreeSet::new();
    for line in sums_raw.lines() {
        if line.is_empty() { continue; }
        let Some((hex_digest, rel)) = line.split_once("  ") else {
            return fail(RegistryErrorKind::SnapshotTampered, "malformed SNAPSHOT_SHA256SUMS line", "re-export snapshot");
        };
        if rel.starts_with('/') || rel.contains("..") || rel.contains('\\') || !listed.insert(rel.to_string()) {
            return fail(RegistryErrorKind::SnapshotTampered, format!("unsafe or duplicate path `{rel}`"), "re-export snapshot");
        }
        let expected = decode_hex::<32>(hex_digest)?;
        let bytes = fs::read(dir.join(rel)).map_err(|_| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("missing snapshot file `{rel}`"), "re-export snapshot"))?;
        if !ct_eq(&sha256(&bytes), &expected) {
            return fail(RegistryErrorKind::SnapshotTampered, format!("SHA-256 mismatch on snapshot file `{rel}`"), "reject tampered mirror");
        }
    }
    let expected_set: BTreeSet<String> = actual_files.into_iter().filter(|f| f != "SNAPSHOT_SHA256SUMS").collect();
    if listed != expected_set {
        return fail(RegistryErrorKind::SnapshotTampered, "snapshot directory contents differ from SNAPSHOT_SHA256SUMS", "remove unexpected files");
    }
    Ok(())
}

pub(crate) fn req_field<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a JsonValue, RegistryError> {
    obj.get(key).ok_or_else(|| RegistryError::new(RegistryErrorKind::SnapshotTampered, format!("missing json field `{key}`"), "re-export artifact"))
}
pub(crate) fn as_obj<'a>(v: &'a JsonValue, ctx: &str) -> Result<&'a BTreeMap<String, JsonValue>, RegistryError> {
    match v { JsonValue::Object(m) => Ok(m), _ => fail(RegistryErrorKind::SnapshotTampered, format!("{ctx} must be JSON object"), "re-export artifact") }
}
fn as_arr<'a>(v: &'a JsonValue, ctx: &str) -> Result<&'a [JsonValue], RegistryError> {
    match v { JsonValue::Array(a) => Ok(a), _ => fail(RegistryErrorKind::SnapshotTampered, format!("{ctx} must be JSON array"), "re-export snapshot") }
}
pub(crate) fn val_as_str<'a>(v: &'a JsonValue, ctx: &str) -> Result<&'a str, RegistryError> {
    match v { JsonValue::String(s) => Ok(s), _ => fail(RegistryErrorKind::SnapshotTampered, format!("{ctx} must be JSON string"), "re-export artifact") }
}
pub(crate) fn get_str(o: &BTreeMap<String, JsonValue>, k: &str) -> Result<String, RegistryError> {
    Ok(val_as_str(req_field(o, k)?, k)?.to_string())
}
pub(crate) fn get_u64(o: &BTreeMap<String, JsonValue>, k: &str) -> Result<u64, RegistryError> {
    match req_field(o, k)? {
        JsonValue::Int(n) if *n >= 0 => Ok(*n as u64),
        _ => fail(RegistryErrorKind::SnapshotTampered, format!("field `{k}` must be non-negative integer"), "re-export artifact"),
    }
}
pub(crate) fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N], RegistryError> {
    hex_decode_exact::<N>(s).map_err(|e| RegistryError::new(RegistryErrorKind::SnapshotTampered, e.message, "expected lowercase hex digest"))
}
