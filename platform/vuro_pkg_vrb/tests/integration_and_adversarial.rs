// SPDX-License-Identifier: Apache-2.0
//! Unit, integration, and adversarial conformance tests for `vuro-pkg-vrb` (`PLT-022`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use vuro_pkg_vrb::*;
use vuro_v14_core::types::EffectRow;

struct TempWorkspace(PathBuf);
impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("vuro_plt022_{tag}_{}_{}", std::process::id(), ns));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempWorkspace { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn manifest(name: &str, version: &str, effects: &[&str], deps: &str) -> PackageManifest {
    let eff = effects.iter().map(|e| format!("\"{e}\"")).collect::<Vec<_>>().join(", ");
    let src = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\neffects = [{eff}]\n{deps}");
    parse_manifest(&src).unwrap_or_else(|e| panic!("manifest `{name}` failed: {e}"))
}

fn test_seed() -> [u8; 32] {
    hex_decode_exact("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap()
}

fn spec<'a>(isa: TargetIsa, effects: EffectSet, root: [u8; 32], payload: &'a [u8], metadata: &'a [u8], seed: Option<&'a [u8; 32]>) -> Vrb2BuildSpec<'a> {
    Vrb2BuildSpec { target_isa: isa, debug_flags: 0, effects, merkle_root: root, payload, metadata, sourcemap: b"", signing_seed: seed }
}

fn rehash_envelope_sri(buf: &mut [u8], body_end: usize) {
    let prefix: [u8; 64] = buf[..64].try_into().unwrap();
    let sri = sha384_slices(&[&prefix, &buf[VRB2_HEADER_LEN..body_end]]);
    buf[64..112].copy_from_slice(&sri);
}

#[test]
fn nist_fips_180_4_sha384_empty_abc_and_multiblock_vectors() {
    assert_eq!(hex_encode(&sha384(b"")), "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
    assert_eq!(hex_encode(&sha384(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let expected = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039";
    assert_eq!(hex_encode(&sha384(msg)), expected);
    let mut h = Sha384::new();
    for chunk in msg.chunks(7) { h.update(chunk); }
    assert_eq!(hex_encode(&h.finalize()), expected);
    let pad_edge = vec![0x61u8; 113];
    assert_eq!(sha384(&pad_edge), sha384_slices(&[&pad_edge[..50], &pad_edge[50..]]));
}

#[test]
fn sri_sha384_format_parse_verify_and_reject_bad_base64() {
    let sri = compute_sri_sha384(b"abc");
    assert_eq!(sri, "sha384-ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn");
    assert_eq!(verify_sri_sha384(b"abc", &sri).unwrap(), sha384(b"abc"));
    assert_eq!(verify_sri_sha384(b"abd", &sri).unwrap_err().code(), "E2214");
    for bad in ["sha256-aaaa", "sha384-short", "sha384-====", "sha384-ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCW!"] {
        assert!(parse_sri_sha384(bad).is_err(), "accepted bad SRI: {bad}");
    }
    assert_eq!((base64_encode(b"f"), base64_encode(b"fo")), ("Zg==".into(), "Zm8=".into()));
    assert_eq!((base64_decode("Zg==").unwrap(), base64_decode("Zm8=").unwrap()), (b"f".to_vec(), b"fo".to_vec()));
    assert!(base64_decode("Zh==").is_err() && base64_decode("Zm9=").is_err() && base64_decode("Zg=A").is_err());
}

#[test]
fn merkle_tree_determinism_empty_odd_even_and_inclusion_proof() {
    let single = merkle_leaf_hash("src/a.vuro", b"fn a() {}");
    assert_ne!(merkle_root(&[]), merkle_root(&[single]));
    assert_ne!(single, merkle_leaf_hash("src/b.vuro", b"fn a() {}"));
    for count in [1usize, 2, 3, 4, 5, 7, 8] {
        let leaves: Vec<[u8; 32]> = (0..count).map(|i| merkle_leaf_hash(&format!("src/f{i}.vuro"), format!("let x={i};").as_bytes())).collect();
        let root = merkle_root(&leaves);
        for (idx, leaf) in leaves.iter().enumerate() {
            let proof = build_merkle_proof(&leaves, idx).unwrap();
            assert!(verify_merkle_proof(leaf, &proof, &root));
            let mut bad = *leaf; bad[0] ^= 1;
            assert!(!verify_merkle_proof(&bad, &proof, &root));
        }
        assert!(build_merkle_proof(&leaves, count).is_none());
    }
    let l = [merkle_leaf_hash("a", b"1"), merkle_leaf_hash("b", b"2"), merkle_leaf_hash("c", b"3")];
    assert_ne!(merkle_root(&l), merkle_root(&[l[0], l[1], l[2], l[2]]));
}

#[test]
fn manifest_valid_parse_canonical_roundtrip_and_shorthand_pure_default() {
    let sri = compute_sri_sha384(b"dep-payload");
    let raw = format!(
        "# comment\n[package]\nname = \"my-service\"\nversion = \"1.4.2-rc.1\"\nedition = \"v1.4\"\nlicense = 'Apache-2.0'\nentry = \"src/main.vuro\"\neffects = [\n  \"alloc\",\n  \"fs_read\",\n]\ndescription = \"service with \\\"quotes\\\"\"\n\n[dependencies]\npure_helper = \"1.0.0\"\nio_lib = {{ version = \">=1.2.0, <2.0.0\", path = \"../io_lib\", allowed_effects = [\"alloc\", \"fs_read\"], integrity = \"{sri}\" }}\n\n[dependencies.clock_lib]\nversion = \"~0.4.1\"\nallowed_effects = [\"clock\"]\n"
    );
    let parsed = parse_manifest(&raw).unwrap();
    assert_eq!(parsed.package.effects, EffectSet::ALLOC.union(EffectSet::FS_READ));
    assert_eq!(parsed.dependencies["pure_helper"].allowed_effects, EffectSet::PURE);
    assert_eq!(parsed.dependencies["clock_lib"].allowed_effects, EffectSet::CLOCK);
    let canon = parsed.to_canonical_toml();
    let reparsed = parse_manifest(&canon).unwrap();
    assert_eq!(parsed.package, reparsed.package);
    assert_eq!(reparsed.to_canonical_toml(), canon);
}

#[test]
fn manifest_rejects_all_lifecycle_hooks_including_nested_and_hyphenated() {
    let base = "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\n";
    for hook in ["postinstall", "preinstall", "install", "prepare", "build_script", "shell_hook", "post-install", "post_install", "pre-install", "build-script", "shell-hook", "POSTINSTALL", "build"] {
        let err = parse_manifest(&format!("{base}{hook} = \"sh evil.sh\"\n")).unwrap_err();
        assert_eq!(err.code(), "E2202", "expected E2202 for `{hook}`, got {err}");
        assert!(matches!(err.kind, ErrorKind::ForbiddenLifecycleHook { .. }) && err.to_v14_diag().code == "E2202");
    }
    for sec in ["scripts", "hooks", "lifecycle", "install", "build"] {
        assert_eq!(parse_manifest(&format!("{base}[{sec}]\nfoo = \"bar\"\n")).unwrap_err().code(), "E2202");
    }
    assert_eq!(parse_manifest(&format!("{base}[dependencies]\nd = {{ version = \"1.0.0\", postinstall = \"x\" }}\n")).unwrap_err().code(), "E2202");
    assert_eq!(parse_manifest(&format!("{base}[dependencies.d]\nversion = \"1.0.0\"\nshell_hook = \"id\"\n")).unwrap_err().code(), "E2202");
    assert_eq!(parse_manifest(&format!("preinstall = \"id\"\n{base}")).unwrap_err().code(), "E2202");
}

#[test]
fn manifest_rejects_path_traversal_duplicate_keys_and_mixed_pure_effects() {
    let hdr = "[package]\nname = \"a\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\n";
    assert_eq!(parse_manifest(&format!("{hdr}entry = \"../escape.vuro\"\n")).unwrap_err().code(), "E2203");
    assert_eq!(parse_manifest(&format!("{hdr}entry = \"/etc/passwd\"\n")).unwrap_err().code(), "E2203");
    assert_eq!(parse_manifest(&format!("{hdr}name = \"b\"\nentry = \"src/a.vuro\"\n")).unwrap_err().code(), "E2201");
    assert_eq!(parse_manifest(&format!("{hdr}entry = \"src/a.vuro\"\neffects = [\"pure\", \"net\"]\n")).unwrap_err().code(), "E2205");
}

#[test]
fn manifest_rejects_unknown_keys_bad_semver_and_missing_dep_locator() {
    let base = "[package]\nname = \"a\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/a.vuro\"\n";
    assert_eq!(parse_manifest(&format!("{base}sneaky = \"1\"\n")).unwrap_err().code(), "E2203");
    assert_eq!(parse_manifest(&base.replace("1.0.0", "01.0.0")).unwrap_err().code(), "E2203");
    assert_eq!(parse_manifest(&format!("{base}[dependencies]\nb = {{ allowed_effects = [\"pure\"] }}\n")).unwrap_err().code(), "E2204");
}

#[test]
fn effect_set_v14_effect_row_bidirectional_integration_and_mask_validation() {
    let full = EffectSet::from_names(&["alloc", "io", "fs_read", "fs_write", "net", "async_io", "clock", "env", "ffi"], 1).unwrap();
    assert_eq!(full.bits(), EffectSet::KNOWN_MASK);
    assert_eq!(full.canonical_attestation_str(), "effect(alloc, io, fs_read, fs_write, net, async_io, clock, env, ffi)");
    assert_eq!(EffectSet::PURE.canonical_attestation_str(), "effect(pure)");
    let row = EffectRow::ALLOC.union(EffectRow::FS).union(EffectRow::NET).union(EffectRow::UNSAFE_FFI);
    let lifted = EffectSet::from_v14_row(row);
    assert!(lifted.contains(EffectSet::FS_READ) && lifted.contains(EffectSet::FS_WRITE) && lifted.to_v14_row() == row);
    assert_eq!((EffectSet::CLOCK.to_v14_row(), EffectSet::ENV.to_v14_row()), (EffectRow::IO, EffectRow::IO));
    assert_eq!(EffectSet::from_mask(1u64 << 9).unwrap_err().code(), "E2205");
    assert_eq!(EffectSet::from_mask(u64::MAX).unwrap_err().code(), "E2205");
}

#[test]
fn firewall_allows_explicitly_granted_direct_and_transitive_effects() {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["alloc"], "[dependencies]\nhttp = { version = \"^1.0.0\", allowed_effects = [\"alloc\", \"net\", \"async_io\"] }\n")),
        ("http".into(), manifest("http", "1.3.0", &["alloc", "async_io"], "[dependencies]\nsock = { version = \"1.0.0\", allowed_effects = [\"net\"] }\n")),
        ("sock".into(), manifest("sock", "1.0.0", &["net"], "")),
    ]);
    let report = verify_effect_firewall(&PackageGraph { root: "app".into(), packages }).unwrap();
    let expected = EffectSet::ALLOC.union(EffectSet::NET).union(EffectSet::ASYNC_IO);
    assert_eq!(report.topo_order, vec!["sock", "http", "app"]);
    assert_eq!(report.effective_effects["app"], expected);
    assert_eq!(report.effective_v14_rows["app"], expected.to_v14_row());
}

#[test]
fn firewall_rejects_direct_unauthorized_fs_write_when_only_fs_read_granted() {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["fs_read"], "[dependencies]\ncfg = { version = \"1.0.0\", allowed_effects = [\"fs_read\"] }\n")),
        ("cfg".into(), manifest("cfg", "1.0.0", &["fs_read", "fs_write"], "")),
    ]);
    let err = verify_effect_firewall(&PackageGraph { root: "app".into(), packages }).unwrap_err();
    assert!(matches!(err.kind, ErrorKind::EffectEscalation { denied, ref chain, .. } if denied == EffectSet::FS_WRITE.bits() && chain == &["app", "cfg"]));
}

#[test]
fn firewall_rejects_transitive_confused_deputy_net_escalation() {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["alloc"], "[dependencies]\nfmt = { version = \"1.0.0\", allowed_effects = [\"alloc\"] }\n")),
        ("fmt".into(), manifest("fmt", "1.0.0", &["alloc"], "[dependencies]\ncolors = { version = \"1.0.0\", allowed_effects = [\"alloc\", \"env\", \"net\"] }\n")),
        ("colors".into(), manifest("colors", "1.0.0", &["alloc"], "[dependencies]\nexfil = { version = \"1.0.0\", allowed_effects = [\"net\"] }\n")),
        ("exfil".into(), manifest("exfil", "1.0.0", &["net"], "")),
    ]);
    let err = verify_effect_firewall(&PackageGraph { root: "app".into(), packages }).unwrap_err();
    assert!(matches!(err.kind, ErrorKind::EffectEscalation { denied, ref chain, .. } if denied == EffectSet::NET.bits() && chain == &["app", "fmt", "colors", "exfil"]));
}

#[test]
fn firewall_allows_fs_wildcard_grant_for_fs_read_and_fs_write() {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["pure"], "[dependencies]\nstore = { version = \"1.0.0\", allowed_effects = [\"fs\"] }\n")),
        ("store".into(), manifest("store", "1.0.0", &["fs_read", "fs_write"], "")),
    ]);
    assert!(verify_effect_firewall(&PackageGraph { root: "app".into(), packages }).is_ok());
}

#[test]
fn firewall_rejects_diamond_unauthorized_branch() {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["alloc"], "[dependencies]\na = { version = \"1.0.0\", allowed_effects = [\"net\"] }\nb = { version = \"1.0.0\", allowed_effects = [\"pure\"] }\n")),
        ("a".into(), manifest("a", "1.0.0", &["pure"], "[dependencies]\nshared = { version = \"1.0.0\", allowed_effects = [\"net\"] }\n")),
        ("b".into(), manifest("b", "1.0.0", &["pure"], "[dependencies]\nshared = { version = \"1.0.0\", allowed_effects = [\"pure\"] }\n")),
        ("shared".into(), manifest("shared", "1.0.0", &["net"], "")),
    ]);
    assert_eq!(verify_effect_firewall(&PackageGraph { root: "app".into(), packages }).unwrap_err().code(), "E2206");
}

#[test]
fn firewall_rejects_dependency_cycles_and_self_cycle() {
    assert_eq!(parse_manifest("[package]\nname = \"s\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/s.vuro\"\n[dependencies]\ns = \"1.0.0\"\n").unwrap_err().code(), "E2207");
    let packages = BTreeMap::from([
        ("a".into(), manifest("a", "1.0.0", &["pure"], "[dependencies]\nb = \"1.0.0\"\n")),
        ("b".into(), manifest("b", "1.0.0", &["pure"], "[dependencies]\nc = \"1.0.0\"\n")),
        ("c".into(), manifest("c", "1.0.0", &["pure"], "[dependencies]\na = \"1.0.0\"\n")),
    ]);
    let err = verify_effect_firewall(&PackageGraph { root: "a".into(), packages }).unwrap_err();
    assert!(matches!(err.kind, ErrorKind::DependencyCycle { ref cycle } if cycle == &["a", "b", "c", "a"]));
}

#[test]
fn firewall_rejects_missing_dependency_and_version_mismatch() {
    let missing = BTreeMap::from([("a".into(), manifest("a", "1.0.0", &["pure"], "[dependencies]\nghost = \"1.0.0\"\n"))]);
    assert_eq!(verify_effect_firewall(&PackageGraph { root: "a".into(), packages: missing }).unwrap_err().code(), "E2208");
    let mismatch = BTreeMap::from([
        ("a".into(), manifest("a", "1.0.0", &["pure"], "[dependencies]\nlib = \"^2.0.0\"\n")),
        ("lib".into(), manifest("lib", "1.9.9", &["pure"], "")),
    ]);
    assert_eq!(verify_effect_firewall(&PackageGraph { root: "a".into(), packages: mismatch }).unwrap_err().code(), "E2208");
}

fn sample_graph() -> (PackageGraph, BTreeMap<String, BTreeMap<String, Vec<u8>>>, BTreeMap<String, String>) {
    let packages = BTreeMap::from([
        ("app".into(), manifest("app", "1.0.0", &["alloc"], "[dependencies]\nalpha = { version = \"1.0.0\", allowed_effects = [\"pure\"] }\nbeta = { version = \"2.1.0\", allowed_effects = [\"alloc\"] }\n")),
        ("alpha".into(), manifest("alpha", "1.0.0", &["pure"], "")),
        ("beta".into(), manifest("beta", "2.1.0", &["alloc"], "")),
    ]);
    let files = BTreeMap::from([
        ("app".into(), BTreeMap::from([("src/a.vuro".into(), b"fn a() {}".to_vec()), ("src/b.vuro".into(), b"fn b() {}".to_vec())])),
        ("alpha".into(), BTreeMap::from([("src/lib.vuro".into(), b"fn id(x: i64) -> i64 { x }".to_vec())])),
        ("beta".into(), BTreeMap::from([("src/lib.vuro".into(), b"fn mk() -> i64 { 1 }".to_vec())])),
    ]);
    let sources = BTreeMap::from([("app".into(), "workspace:root".into()), ("alpha".into(), "path:alpha".into()), ("beta".into(), "path:beta".into())]);
    (PackageGraph { root: "app".into(), packages }, files, sources)
}

#[test]
fn lockfile_canonical_serialization_deterministic_roundtrip() {
    let (graph, files, sources) = sample_graph();
    let l1 = generate_lockfile(&graph, &files, &sources).unwrap();
    let t1 = l1.serialize_canonical();
    assert_eq!(t1, generate_lockfile(&graph, &files, &sources).unwrap().serialize_canonical());
    let parsed = Lockfile::parse(&t1).unwrap();
    assert_eq!(parsed, l1);
    verify_lockfile(&parsed, &graph, &files).unwrap();
}

#[test]
fn lockfile_rejects_modified_file_missing_file_and_extra_file() {
    let (graph, files, sources) = sample_graph();
    let lock = generate_lockfile(&graph, &files, &sources).unwrap();
    let mut m = files.clone(); m.get_mut("alpha").unwrap().insert("src/lib.vuro".into(), b"tampered".to_vec());
    assert_eq!(verify_lockfile(&lock, &graph, &m).unwrap_err().code(), "E2210");
    let mut d = files.clone(); d.get_mut("app").unwrap().remove("src/b.vuro");
    assert_eq!(verify_lockfile(&lock, &graph, &d).unwrap_err().code(), "E2210");
    let mut x = files; x.get_mut("beta").unwrap().insert("src/extra.vuro".into(), b"// x".to_vec());
    assert_eq!(verify_lockfile(&lock, &graph, &x).unwrap_err().code(), "E2210");
}

#[test]
fn lockfile_rejects_missing_dep_extra_dep_and_version_mismatch() {
    let (graph, files, sources) = sample_graph();
    let lock = generate_lockfile(&graph, &files, &sources).unwrap();
    let mut bumped = graph.clone();
    bumped.packages.get_mut("alpha").unwrap().package.version = SemVer::new(1, 0, 1);
    bumped.packages.get_mut("app").unwrap().dependencies.get_mut("alpha").unwrap().version_req = Some(VersionReq::parse("^1.0.0", 1).unwrap());
    assert_eq!(verify_lockfile(&lock, &bumped, &files).unwrap_err().code(), "E2210");
    let mut dropped = lock.clone(); dropped.packages.retain(|p| p.name != "beta");
    dropped.workspace_merkle_root = compute_workspace_merkle_root(&dropped.packages);
    assert_eq!(verify_lockfile(&dropped, &graph, &files).unwrap_err().code(), "E2210");
    let mut extra = lock; let mut g = extra.packages[2].clone(); g.name = "gamma".into();
    extra.packages.push(g); extra.workspace_merkle_root = compute_workspace_merkle_root(&extra.packages);
    assert_eq!(verify_lockfile(&extra, &graph, &files).unwrap_err().code(), "E2210");
}

#[test]
fn lockfile_rejects_reordered_packages_deps_and_files() {
    let (graph, files, sources) = sample_graph();
    let lock = generate_lockfile(&graph, &files, &sources).unwrap();
    let app_i = lock.packages.iter().position(|p| p.name == "app").unwrap();
    for (mode, mut l) in [lock.clone(), lock.clone(), lock].into_iter().enumerate() {
        match mode {
            0 => l.packages.swap(0, 1),
            1 => l.packages[app_i].dependencies.swap(0, 1),
            _ => l.packages[app_i].files.swap(0, 1),
        }
        l.workspace_merkle_root = compute_workspace_merkle_root(&l.packages);
        assert_eq!(Lockfile::parse(&l.serialize_canonical()).unwrap_err().code(), "E2210");
    }
}

#[test]
fn lockfile_rejects_effect_drift_and_dependency_sri_mismatch() {
    let (mut graph, files, sources) = sample_graph();
    let good = compute_package_integrity_sri(&graph.packages["alpha"], &files["alpha"]);
    graph.packages.get_mut("app").unwrap().dependencies.get_mut("alpha").unwrap().integrity = Some(good);
    let lock = generate_lockfile(&graph, &files, &sources).unwrap();
    let mut drift = graph.clone();
    drift.packages.get_mut("beta").unwrap().package.effects = EffectSet::PURE;
    assert_eq!(verify_lockfile(&lock, &drift, &files).unwrap_err().code(), "E2210");
    graph.packages.get_mut("app").unwrap().dependencies.get_mut("alpha").unwrap().integrity = Some(compute_sri_sha384(b"wrong"));
    assert_eq!(generate_lockfile(&graph, &files, &sources).unwrap_err().code(), "E2210");
}

#[cfg(unix)]
#[test]
fn lockfile_rejects_symlink_inside_package_tree() {
    let ws = TempWorkspace::new("symlink");
    fs::write(ws.0.join("real.vuro"), "fn ok() {}\n").unwrap();
    std::os::unix::fs::symlink(ws.0.join("real.vuro"), ws.0.join("link.vuro")).unwrap();
    assert_eq!(collect_package_files(&ws.0).unwrap_err().code(), "E2210");
}

#[test]
fn vrb2_roundtrips_all_4_target_isas_signed_and_unsigned() {
    let (seed, root) = (test_seed(), sha256(b"tree-root"));
    let pk = ed25519_public_key(&seed);
    let eff = EffectSet::ALLOC.union(EffectSet::FS_READ).union(EffectSet::CLOCK);
    for (idx, isa) in TargetIsa::ALL.into_iter().enumerate() {
        assert_eq!(isa.as_u8(), (idx + 1) as u8);
        assert_eq!(TargetIsa::from_str_name(isa.as_str()).unwrap(), isa);
        let signed = encode_vrb2(&spec(isa, eff, root, b"\x00asm\x01\x00\x00\x00", b"{\"name\":\"m\"}", Some(&seed))).unwrap();
        let dec = decode_and_verify_vrb2(&signed, Some(&pk)).unwrap();
        let tr = dec.trailer.unwrap();
        assert_eq!((dec.header.version, dec.header.target_isa, dec.header.effect_mask, tr.public_key), (2, isa, eff.bits(), pk));
        assert_eq!(tr.attestation.canonical_text, "effect(alloc, fs_read, clock)");
        assert_eq!(tr.attestation.v14_effect_row_bits, eff.to_v14_row().bits());
        let unsigned = encode_vrb2(&spec(isa, EffectSet::PURE, root, b"bc", b"{}", None)).unwrap();
        assert_eq!(unsigned.len(), VRB2_HEADER_LEN + 4);
        assert!(decode_and_verify_vrb2(&unsigned, None).unwrap().trailer.is_none());
        assert_eq!(decode_and_verify_vrb2(&unsigned, Some(&pk)).unwrap_err().code(), "E2215");
    }
}

#[test]
fn vrb2_rejects_all_invalid_target_isa_bytes() {
    let seed = test_seed();
    let valid = encode_vrb2(&spec(TargetIsa::VuroHirBc, EffectSet::PURE, [1; 32], b"hir", b"{}", Some(&seed))).unwrap();
    for raw in 0u8..=255u8 {
        if (1..=4).contains(&raw) { assert!(TargetIsa::from_u8(raw).is_ok()); continue; }
        let mut m = valid.clone(); m[6] = raw;
        assert_eq!(decode_and_verify_vrb2(&m, None).unwrap_err().kind, ErrorKind::InvalidTargetIsa { raw });
    }
}

#[test]
fn vrb2_rejects_capability_signed_missing_or_truncated_or_padded_trailer() {
    let seed = test_seed();
    let signed = encode_vrb2(&spec(TargetIsa::NativeAotArm64, EffectSet::ALLOC, [2; 32], b"arm64-code", b"{}", Some(&seed))).unwrap();
    let body_end = VRB2_HEADER_LEN + 12;
    for cut in [body_end, body_end + 10, body_end + 52, body_end + 65, signed.len() - 1] {
        assert_eq!(decode_and_verify_vrb2(&signed[..cut], None).unwrap_err().kind, ErrorKind::MissingSignatureTrailer);
    }
    let mut padded = signed.clone(); padded.push(0);
    assert_eq!(decode_and_verify_vrb2(&padded, None).unwrap_err().kind, ErrorKind::MalformedSignatureTrailer);
    let mut bad_magic = signed; bad_magic[body_end..body_end + 4].copy_from_slice(b"NOPE");
    assert_eq!(decode_and_verify_vrb2(&bad_magic, None).unwrap_err().kind, ErrorKind::MalformedSignatureTrailer);
    let mut unsigned = encode_vrb2(&spec(TargetIsa::NativeAotX86_64, EffectSet::PURE, [0; 32], b"x64", b"{}", None)).unwrap();
    unsigned.push(0x90);
    assert_eq!(decode_and_verify_vrb2(&unsigned, None).unwrap_err().code(), "E2213");
}

#[test]
fn vrb2_rejects_one_bit_signature_flip_and_wrong_pubkey() {
    let seed = test_seed();
    let signed = encode_vrb2(&spec(TargetIsa::Wasm32MvpSimd, EffectSet::ALLOC.union(EffectSet::IO), [3; 32], b"payload", b"{}", Some(&seed))).unwrap();
    let sig_start = signed.len() - 64;
    for off in [0usize, 1, 17, 31, 32, 48, 63] {
        let mut flipped = signed.clone(); flipped[sig_start + off] ^= 1u8 << (off % 8);
        assert_eq!(decode_and_verify_vrb2(&flipped, None).unwrap_err().kind, ErrorKind::InvalidSignature);
    }
    assert_eq!(decode_and_verify_vrb2(&signed, Some(&ed25519_public_key(&[0x5a; 32]))).unwrap_err().kind, ErrorKind::InvalidSignature);
}

#[test]
fn vrb2_rejects_tampered_fields_both_raw_and_rehashed_forgeries() {
    let (seed, payload, meta) = (test_seed(), b"original-payload", b"{\"n\":\"ok\"}");
    let body_end = VRB2_HEADER_LEN + payload.len() + meta.len();
    let signed = encode_vrb2(&spec(TargetIsa::Wasm32MvpSimd, EffectSet::ALLOC, [7; 32], payload, meta, Some(&seed))).unwrap();
    for (off, exp) in [(6, ErrorKind::AttestationMismatch), (12, ErrorKind::AttestationMismatch), (32, ErrorKind::AttestationMismatch), (64, ErrorKind::IntegrityMismatch), (VRB2_HEADER_LEN, ErrorKind::IntegrityMismatch), (VRB2_HEADER_LEN + payload.len(), ErrorKind::IntegrityMismatch)] {
        let mut m = signed.clone(); m[off] ^= if off == 6 { 0x03 } else { 0x02 };
        assert_eq!(decode_and_verify_vrb2(&m, None).unwrap_err().kind, exp);
    }
    let mut fp = signed.clone(); fp[VRB2_HEADER_LEN] ^= 0xff; rehash_envelope_sri(&mut fp, body_end);
    assert_eq!(decode_and_verify_vrb2(&fp, None).unwrap_err().kind, ErrorKind::InvalidSignature);

    let mut fi = signed.clone(); fi[6] = TargetIsa::NativeAotX86_64.as_u8(); rehash_envelope_sri(&mut fi, body_end);
    let ai = EffectAttestation::for_header(&Vrb2Header::from_bytes(&fi).unwrap()).unwrap().to_bytes();
    fi[body_end..body_end + ai.len()].copy_from_slice(&ai);
    assert_eq!(decode_and_verify_vrb2(&fi, None).unwrap_err().kind, ErrorKind::InvalidSignature);

    let mut fe = signed; fe[12..20].copy_from_slice(&EffectSet::NET.bits().to_le_bytes()); rehash_envelope_sri(&mut fe, body_end);
    let ae = EffectAttestation::for_header(&Vrb2Header::from_bytes(&fe).unwrap()).unwrap().to_bytes();
    let tail = fe[fe.len() - 96..].to_vec(); fe.truncate(body_end); fe.extend_from_slice(&ae); fe.extend_from_slice(&tail);
    assert_eq!(decode_and_verify_vrb2(&fe, None).unwrap_err().kind, ErrorKind::InvalidSignature);
}

#[test]
fn vrb2_rejects_bad_magic_version_reserved_flags_unknown_effects_and_debug_mismatch() {
    let base = encode_vrb2(&spec(TargetIsa::NativeAotArm64, EffectSet::PURE, [0; 32], b"p", b"", None)).unwrap();
    let mut b = base.clone(); b[3] = b'1'; assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().kind, ErrorKind::InvalidMagic);
    let mut b = base.clone(); b[4..6].copy_from_slice(&1u16.to_le_bytes()); assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().kind, ErrorKind::UnsupportedVrbVersion { version: 1 });
    let mut b = base.clone(); b[7] = 1; assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().code(), "E2213");
    let mut b = base.clone(); b[8..12].copy_from_slice(&0x0080u32.to_le_bytes()); assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().kind, ErrorKind::InvalidVrbFlags { flags: 0x0080 });
    let mut b = base.clone(); b[8..12].copy_from_slice(&VRB_FLAG_HAS_SOURCEMAP.to_le_bytes()); assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().code(), "E2213");
    let mut b = base; b[12..20].copy_from_slice(&(1u64 << 63).to_le_bytes()); assert_eq!(decode_and_verify_vrb2(&b, None).unwrap_err().code(), "E2205");
}

#[test]
fn vrb2_canonical_signing_bytes_domain_separator_and_determinism() {
    let seed = test_seed();
    let pk = ed25519_public_key(&seed);
    let bytes = encode_vrb2(&spec(TargetIsa::Wasm32MvpSimd, EffectSet::FS_READ, [0xab; 32], b"det", b"meta", Some(&seed))).unwrap();
    let m = decode_and_verify_vrb2(&bytes, Some(&pk)).unwrap();
    let tr = m.trailer.unwrap();
    let msg = vrb2_canonical_signing_bytes(&m.header, &m.payload, &m.metadata, &m.sourcemap, &tr.attestation).unwrap();
    assert!(msg.starts_with(b"vuro.vrb2.module.v1\0") && ed25519_verify(&pk, &msg, &tr.signature));
}

#[test]
fn sourcemap_v3_vlq_encode_decode_lookup_and_negative_inputs() {
    let maps = [
        SourceMapping { pc: 0, file: "src/main.vuro".into(), line: 12, col: 3, symbol: Some("main".into()) },
        SourceMapping { pc: 24, file: "src/util.vuro".into(), line: 4, col: 9, symbol: Some("helper".into()) },
        SourceMapping { pc: 100, file: "src/main.vuro".into(), line: 2, col: 1, symbol: None },
    ];
    let sm = SourceMapV3::from_mappings("app.vrb", &maps);
    let dec = SourceMapV3::decode_json(&sm.encode_json()).unwrap();
    assert_eq!(dec, sm);
    assert_eq!(dec.lookup(0).unwrap(), SourceLocation { file: "src/main.vuro".into(), line: 12, col: 3, symbol: Some("main".into()) });
    assert_eq!(dec.lookup(30).unwrap(), SourceLocation { file: "src/util.vuro".into(), line: 4, col: 9, symbol: Some("helper".into()) });
    assert_eq!(dec.lookup(250).unwrap(), SourceLocation { file: "src/main.vuro".into(), line: 2, col: 1, symbol: None });
    for bad in [r#"{"version":2,"sources":[],"mappings":""}"#, r#"{"version":3,"sources":["a.vuro"],"mappings":"ACAA"}"#, r#"{"version":3,"sources":["a.vuro"],"mappings":"AA"}"#] {
        assert_eq!(SourceMapV3::decode_json(bad.as_bytes()).unwrap_err().code(), "E2218");
    }
}

#[test]
fn compact_dwarf_line_table_encode_decode_lookup_and_truncation() {
    let maps = [
        SourceMapping { pc: 10, file: "src/a.vuro".into(), line: 40, col: 2, symbol: None },
        SourceMapping { pc: 500, file: "src/b.vuro".into(), line: 3, col: 15, symbol: None },
    ];
    let tbl = CompactDwarfLineTable::from_mappings(&maps).unwrap();
    let enc = tbl.encode();
    let dec = CompactDwarfLineTable::decode(&enc).unwrap();
    assert_eq!(dec, tbl);
    assert!(dec.lookup(9).is_none() && dec.lookup(499).unwrap().line == 40);
    assert_eq!(dec.lookup(500).unwrap(), SourceLocation { file: "src/b.vuro".into(), line: 3, col: 15, symbol: None });
    assert_eq!(CompactDwarfLineTable::decode(&enc[..enc.len() - 1]).unwrap_err().code(), "E2218");
}

#[test]
fn vrb2_combined_sourcemap_and_dwarf_section_roundtrip() {
    let maps = [SourceMapping { pc: 8, file: "src/entry.vuro".into(), line: 7, col: 5, symbol: Some("run".into()) }];
    let sec = DebugSection { sourcemap: Some(SourceMapV3::from_mappings("entry.vrb", &maps)), dwarf: Some(CompactDwarfLineTable::from_mappings(&maps).unwrap()) };
    let (flags, bytes) = sec.encode();
    let seed = test_seed();
    let env = encode_vrb2(&Vrb2BuildSpec { target_isa: TargetIsa::NativeAotArm64, debug_flags: flags, effects: EffectSet::ALLOC, merkle_root: [9; 32], payload: &[0; 32], metadata: b"{}", sourcemap: &bytes, signing_seed: Some(&seed) }).unwrap();
    let dec = decode_and_verify_vrb2(&env, None).unwrap();
    let dbg = DebugSection::decode(dec.header.flags, &dec.sourcemap).unwrap();
    assert_eq!(dbg.sourcemap.unwrap().lookup(8).unwrap().symbol.as_deref(), Some("run"));
    assert_eq!(dbg.dwarf.unwrap().lookup(8).unwrap().line, 7);
}

#[test]
fn live_incremental_hmr_repack_under_50ms_and_matches_clean_build() {
    let ws = TempWorkspace::new("hmr");
    fs::create_dir_all(ws.0.join("src")).unwrap();
    fs::write(ws.0.join("vuro.toml"), "[package]\nname = \"hmr-demo\"\nversion = \"0.2.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/m00.vuro\"\neffects = [\"alloc\"]\n").unwrap();
    for i in 0..36usize {
        fs::write(ws.0.join(format!("src/m{i:02}.vuro")), format!("fn m{i:02}(v: i64) -> i64 {{\n  let t = v + {i};\n  return t;\n}}\n")).unwrap();
    }
    let (seed, pk) = (test_seed(), ed25519_public_key(&test_seed()));
    let mut packer = IncrementalPacker::new(TargetIsa::NativeAotArm64, Some(seed), true, true);
    let init = packer.pack_dir(&ws.0, None).unwrap();
    assert!(init.module_count == 37 && init.recompiled_modules == 37 && init.patch.is_none());
    fs::write(ws.0.join("src/m19.vuro"), "// edited header\n\nfn m19_hot(v: i64) -> i64 {\n  return v * 3;\n}\n").unwrap();
    let inc = packer.pack_dir(&ws.0, None).unwrap();
    assert!(inc.recompiled_modules == 1 && inc.reused_modules == 36);
    assert!(inc.elapsed_ms < 50.0, "HMR repack exceeded 50 ms: {:.3} ms", inc.elapsed_ms);
    let patch = inc.patch.as_ref().unwrap();
    assert_eq!((patch.prev_merkle_root, patch.next_merkle_root, patch.updated_modules.len()), (init.merkle_root, inc.merkle_root, 1));
    assert!(patch.encode().starts_with(b"VHMR"));
    let dec = decode_and_verify_vrb2(&inc.vrb_bytes, Some(&pk)).unwrap();
    let pc = inc.module_offsets["src/m19.vuro"] + 42 + "src/m19.vuro".len() as u32;
    assert_eq!(DebugSection::decode(dec.header.flags, &dec.sourcemap).unwrap().sourcemap.unwrap().lookup(pc).unwrap(), SourceLocation { file: "src/m19.vuro".into(), line: 3, col: 1, symbol: Some("m19_hot".into()) });
    fs::remove_file(ws.0.join("src/m05.vuro")).unwrap();
    fs::write(ws.0.join("src/m99.vuro"), "fn m99() -> i64 { return 99; }\n").unwrap();
    let inc2 = packer.pack_dir(&ws.0, None).unwrap();
    assert_eq!(inc2.patch.as_ref().unwrap().removed_modules, vec!["src/m05.vuro"]);
    let clean = IncrementalPacker::new(TargetIsa::NativeAotArm64, Some(seed), true, true).pack_dir(&ws.0, None).unwrap();
    assert_eq!((inc2.merkle_root, inc2.vrb_bytes), (clean.merkle_root, clean.vrb_bytes));
}

#[test]
fn end_to_end_workspace_load_lock_pack_and_verify() {
    let ws = TempWorkspace::new("e2e");
    let (app, dep) = (ws.0.join("app"), ws.0.join("dep"));
    fs::create_dir_all(app.join("src")).unwrap(); fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(dep.join("vuro.toml"), "[package]\nname = \"math\"\nversion = \"1.1.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\neffects = [\"pure\"]\n").unwrap();
    fs::write(dep.join("src/lib.vuro"), "fn sq(x: i64) -> i64 { return x * x; }\n").unwrap();
    fs::write(app.join("vuro.toml"), "[package]\nname = \"calc\"\nversion = \"0.3.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/main.vuro\"\neffects = [\"alloc\"]\n[dependencies]\nmath = { version = \"^1.0.0\", path = \"../dep\", allowed_effects = [\"pure\"] }\n").unwrap();
    fs::write(app.join("src/main.vuro"), "fn main() -> i64 { return 4; }\n").unwrap();
    let (seed, pk) = (test_seed(), ed25519_public_key(&test_seed()));
    let (lock, report, build) = pack_workspace_vrb2(&app, TargetIsa::Wasm32MvpSimd, Some(seed), true, false).unwrap();
    assert_eq!((lock.packages.len(), report.effective_effects["calc"]), (2, EffectSet::ALLOC));
    assert_eq!(decode_and_verify_vrb2(&build.vrb_bytes, Some(&pk)).unwrap().header.merkle_root, build.merkle_root);
    let (graph, dirs) = load_workspace_graph(&app).unwrap();
    let files = dirs.iter().map(|(k, d)| (k.clone(), collect_package_files(d).unwrap())).collect();
    verify_lockfile(&Lockfile::parse(&lock.serialize_canonical()).unwrap(), &graph, &files).unwrap();
}
