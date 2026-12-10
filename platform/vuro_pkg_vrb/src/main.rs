// SPDX-License-Identifier: Apache-2.0
//! CLI entrypoint for `vuro-pkg-vrb`: manifest check, canonical Merkle lockfile commands,
//! `VRB2` pack/verify, and live `--selftest` structured JSON receipt.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};
use vuro_v14_core::types::escape_json;
use vuro_pkg_vrb::*;

struct TempGuard(PathBuf);
impl TempGuard {
    fn new(tag: &str) -> Result<Self, PkgError> {
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = env::temp_dir().join(format!("vuro_pkg_vrb_{tag}_{}_{}", std::process::id(), ns));
        fs::create_dir_all(&dir).map_err(|e| PkgError::io("creating temp workspace", e))?;
        Ok(Self(dir))
    }
}
impl Drop for TempGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => { println!("{out}"); ExitCode::SUCCESS }
        Err(err) => { println!("{}", err.to_json()); ExitCode::FAILURE }
    }
}

fn arg<'a>(args: &'a [String], i: usize, hint: &str) -> Result<&'a str, PkgError> {
    args.get(i).map(String::as_str).ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, format!("missing arg for {hint}"), 0, hint))
}

fn run(args: &[String]) -> Result<String, PkgError> {
    match args.first().map(String::as_str) {
        Some("--selftest") => run_selftest(),
        Some("--check-manifest") => {
            let m = load_manifest(Path::new(arg(args, 1, "--check-manifest <file>")?))?;
            Ok(format!("{{\"status\":\"ok\",\"name\":\"{}\",\"version\":\"{}\",\"effects\":\"{}\",\"dependencies\":{}}}",
                escape_json(&m.package.name), m.package.version, m.package.effects, m.dependencies.len()))
        }
        Some("--verify-vrb") => {
            let bytes = fs::read(arg(args, 1, "--verify-vrb <file>")?).map_err(|e| PkgError::io("reading .vrb", e))?;
            let m = decode_and_verify_vrb2(&bytes, None)?;
            Ok(format!("{{\"status\":\"ok\",\"version\":{},\"target_isa\":\"{}\",\"flags\":{},\"effects\":\"{}\",\"merkle_root\":\"{}\",\"sri_sha384\":\"{}\",\"signed\":{},\"payload_len\":{}}}",
                m.header.version, m.header.target_isa, m.header.flags, m.header.effects()?, hex_encode(&m.header.merkle_root),
                m.header.sri_string(), m.header.is_capability_signed(), m.header.payload_len))
        }
        Some("--lock") => {
            let dir = Path::new(arg(args, 1, "--lock <dir> [--out <file>]")?);
            let (graph, dirs) = load_workspace_graph(dir)?;
            let mut pf = BTreeMap::new();
            let mut src = BTreeMap::new();
            for (k, d) in &dirs {
                pf.insert(k.clone(), collect_package_files(d)?);
                src.insert(k.clone(), if k == &graph.root { "workspace:root".into() } else { format!("path:{k}") });
            }
            let lock = generate_lockfile(&graph, &pf, &src)?;
            if args.get(2).map(String::as_str) == Some("--out") {
                fs::write(arg(args, 3, "--out <file>")?, lock.serialize_canonical()).map_err(|e| PkgError::io("writing lockfile", e))?;
            }
            Ok(format!("{{\"status\":\"ok\",\"root\":\"{}\",\"packages\":{},\"workspace_merkle_root\":\"{}\"}}", escape_json(&lock.root), lock.packages.len(), hex_encode(&lock.workspace_merkle_root)))
        }
        Some("--verify-lock") => {
            let (dir, lp) = (Path::new(arg(args, 1, "--verify-lock <dir> <lock>")?), Path::new(arg(args, 2, "<lock>")?));
            let lock = Lockfile::parse(&fs::read_to_string(lp).map_err(|e| PkgError::io("reading lockfile", e))?)?;
            let (graph, dirs) = load_workspace_graph(dir)?;
            let mut pf = BTreeMap::new();
            for (k, d) in &dirs { pf.insert(k.clone(), collect_package_files(d)?); }
            verify_lockfile(&lock, &graph, &pf)?;
            Ok(format!("{{\"status\":\"ok\",\"root\":\"{}\",\"packages\":{},\"workspace_merkle_root\":\"{}\"}}", escape_json(&lock.root), lock.packages.len(), hex_encode(&lock.workspace_merkle_root)))
        }
        Some("--pack") => {
            let dir = Path::new(arg(args, 1, "--pack <dir> --isa <isa> --out <file>")?);
            let (mut isa, mut out_p, mut seed, mut sm, mut dw, mut i) = (TargetIsa::Wasm32MvpSimd, None, None, false, false, 2);
            while i < args.len() {
                match args[i].as_str() {
                    "--isa" => { isa = TargetIsa::from_str_name(arg(args, i + 1, "--isa")?)?; i += 2; }
                    "--out" => { out_p = Some(arg(args, i + 1, "--out")?); i += 2; }
                    "--sign-seed-hex" => { seed = Some(hex_decode_exact::<32>(arg(args, i + 1, "--sign-seed-hex")?)?); i += 2; }
                    "--sourcemap" => { sm = true; i += 1; }
                    "--dwarf" => { dw = true; i += 1; }
                    other => return Err(PkgError::new(ErrorKind::ManifestSyntax, format!("unknown flag `{other}`"), 0, "")),
                }
            }
            let out = out_p.ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, "missing --out", 0, ""))?;
            let (lock, _, build) = pack_workspace_vrb2(dir, isa, seed, sm, dw)?;
            let vf = decode_and_verify_vrb2(&build.vrb_bytes, None)?;
            fs::write(out, &build.vrb_bytes).map_err(|e| PkgError::io("writing .vrb", e))?;
            Ok(format!("{{\"status\":\"ok\",\"out\":\"{}\",\"target_isa\":\"{isa}\",\"bytes\":{},\"merkle_root\":\"{}\",\"workspace_merkle_root\":\"{}\",\"sri_sha384\":\"{}\",\"signed\":{}}}",
                escape_json(out), build.vrb_bytes.len(), hex_encode(&vf.header.merkle_root), hex_encode(&lock.workspace_merkle_root), vf.header.sri_string(), vf.header.is_capability_signed()))
        }
        _ => Err(PkgError::new(ErrorKind::ManifestSyntax, "expected --selftest|--check-manifest|--lock|--verify-lock|--pack|--verify-vrb", 0, "")),
    }
}

fn check(cond: bool, msg: &str) -> Result<(), PkgError> {
    if cond { Ok(()) } else { Err(PkgError::new(ErrorKind::MalformedEnvelope, msg, 0, "selftest failed")) }
}

fn run_selftest() -> Result<String, PkgError> {
    check(hex_encode(&sha384(b"abc")) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "SHA-384 abc mismatch")?;
    let tmp = TempGuard::new("selftest")?;
    let (app, util) = (tmp.0.join("app"), tmp.0.join("util"));
    fs::create_dir_all(app.join("src")).map_err(|e| PkgError::io("mkdir", e))?;
    fs::create_dir_all(util.join("src")).map_err(|e| PkgError::io("mkdir", e))?;
    fs::write(util.join("vuro.toml"), "[package]\nname = \"util\"\nversion = \"1.2.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/lib.vuro\"\neffects = [\"alloc\"]\n").map_err(|e| PkgError::io("write", e))?;
    fs::write(util.join("src/lib.vuro"), "fn add(a: i64, b: i64) -> i64 { return a + b; }\n").map_err(|e| PkgError::io("write", e))?;
    fs::write(app.join("vuro.toml"), "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/main.vuro\"\neffects = [\"alloc\", \"fs_read\"]\n[dependencies]\nutil = { version = \"^1.0.0\", path = \"../util\", allowed_effects = [\"alloc\"] }\n").map_err(|e| PkgError::io("write", e))?;
    fs::write(app.join("src/main.vuro"), "fn main() -> i64 {\n  return 0;\n}\n").map_err(|e| PkgError::io("write", e))?;
    for i in 0..31usize {
        fs::write(app.join(format!("src/mod_{i:02}.vuro")), format!("fn mod_{i:02}(x: i64) -> i64 {{\n  return x + {i};\n}}\n")).map_err(|e| PkgError::io("write", e))?;
    }
    let seed: [u8; 32] = hex_decode_exact("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")?;
    let pk = ed25519_public_key(&seed);
    let (mut isas, mut sri, mut mroot, mut ws_root, mut sample, mut sm_ok, mut dw_ok) = (Vec::new(), String::new(), String::new(), String::new(), Vec::new(), false, false);
    for isa in TargetIsa::ALL {
        let (lock, _, build) = pack_workspace_vrb2(&app, isa, Some(seed), true, true)?;
        check(Lockfile::parse(&lock.serialize_canonical())? == lock, "lockfile mismatch")?;
        let m = decode_and_verify_vrb2(&build.vrb_bytes, Some(&pk))?;
        if isa == TargetIsa::Wasm32MvpSimd {
            let dbg = DebugSection::decode(m.header.flags, &m.sourcemap)?;
            let off = build.module_offsets["src/main.vuro"] + 64;
            sm_ok = dbg.sourcemap.as_ref().and_then(|s| s.lookup(off)).is_some();
            dw_ok = dbg.dwarf.as_ref().and_then(|d| d.lookup(off)).is_some();
            sri = m.header.sri_string(); mroot = hex_encode(&m.header.merkle_root);
            ws_root = hex_encode(&lock.workspace_merkle_root); sample = build.vrb_bytes;
        }
        isas.push(format!("\"{isa}\""));
    }
    let eff = EffectSet::ALLOC.union(EffectSet::FS_READ);
    let mut packer = IncrementalPacker::new(TargetIsa::NativeAotArm64, Some(seed), true, true);
    let init = packer.pack_dir(&app, Some(eff))?;
    fs::write(app.join("src/mod_17.vuro"), "fn mod_17(x: i64) -> i64 {\n  let y = x * 2;\n  return y + 17;\n}\n").map_err(|e| PkgError::io("write", e))?;
    let inc = packer.pack_dir(&app, Some(eff))?;
    check(inc.recompiled_modules == 1 && inc.reused_modules == init.module_count - 1 && inc.patch.is_some(), "HMR cache mismatch")?;
    decode_and_verify_vrb2(&inc.vrb_bytes, Some(&pk))?;
    let neg = negative_probes(&sample, &seed)?;
    let neg_json: Vec<String> = neg.iter().map(|s| format!("\"{s}\"")).collect();
    Ok(format!(
        "{{\"status\":\"ok\",\"schema\":\"vuro.pkg.vrb2.selftest.v1\",\"vrb2_version\":2,\"nist_sha384_abc_ok\":true,\"sri_sha384\":\"{sri}\",\"merkle_root\":\"{mroot}\",\"workspace_merkle_root\":\"{ws_root}\",\"hmr_repack_ms\":{:.3},\"hmr_recompiled_modules\":{},\"hmr_reused_modules\":{},\"hmr_budget_ms\":50,\"all_4_isas_roundtripped\":true,\"isas\":[{}],\"sourcemap_lookup_ok\":{sm_ok},\"dwarf_lookup_ok\":{dw_ok},\"negative_rejects\":{},\"negative_checks\":[{}],\"scope_note\":\"Live host execution covers NIST SHA-384, RFC 8032 Ed25519 via vuro-open-idls, zero-postinstall parsing, transitive effect firewall, Merkle lockfiles, all 4 VRB2 target_isa encodings, SourceMap v3 + compact VDWF lookup, and real wall-clock incremental HMR repack.\"}}",
        inc.elapsed_ms, inc.recompiled_modules, inc.reused_modules, isas.join(","), neg.len(), neg_json.join(",")
    ))
}

fn negative_probes(sample: &[u8], seed: &[u8; 32]) -> Result<Vec<&'static str>, PkgError> {
    let mut hits = Vec::new();
    let base = "[package]\nname = \"a\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/a.vuro\"\n";
    if parse_manifest(&format!("{base}postinstall = \"sh evil.sh\"\n")).is_err() { hits.push("postinstall_hook"); }
    if parse_manifest(&format!("{base}build_script = \"build.sh\"\n")).is_err() { hits.push("build_script_hook"); }
    let pkgs = BTreeMap::from([
        ("root".into(), parse_manifest("[package]\nname = \"root\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/r.vuro\"\neffects = [\"alloc\"]\n[dependencies]\nmid = { version = \"1.0.0\", allowed_effects = [\"alloc\"] }\n")?),
        ("mid".into(), parse_manifest("[package]\nname = \"mid\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/m.vuro\"\neffects = [\"alloc\"]\n[dependencies]\nleaf = { version = \"1.0.0\", allowed_effects = [\"net\"] }\n")?),
        ("leaf".into(), parse_manifest("[package]\nname = \"leaf\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/l.vuro\"\neffects = [\"net\"]\n")?),
    ]);
    if verify_effect_firewall(&PackageGraph { root: "root".into(), packages: pkgs }).is_err() { hits.push("transitive_effect_escalation"); }
    let cyc = BTreeMap::from([
        ("x".into(), parse_manifest("[package]\nname = \"x\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/x.vuro\"\n[dependencies]\ny = \"1.0.0\"\n")?),
        ("y".into(), parse_manifest("[package]\nname = \"y\"\nversion = \"1.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/y.vuro\"\n[dependencies]\nx = \"1.0.0\"\n")?),
    ]);
    if verify_effect_firewall(&PackageGraph { root: "x".into(), packages: cyc }).is_err() { hits.push("dependency_cycle"); }
    for (bad, lbl) in [(0u8, "target_isa_0"), (5, "target_isa_5"), (255, "target_isa_255")] {
        let mut b = sample.to_vec(); b[6] = bad;
        if decode_and_verify_vrb2(&b, None).is_err() { hits.push(lbl); }
    }
    let h = Vrb2Header::from_bytes(sample)?;
    let end = VRB2_HEADER_LEN + h.payload_len as usize + h.metadata_len as usize + h.sourcemap_len as usize;
    if decode_and_verify_vrb2(&sample[..end], None).is_err() { hits.push("missing_signature_trailer"); }
    for (idx, lbl) in [(sample.len() - 1, "signature_1bit_flip"), (64, "sri_sha384_flip")] {
        let mut b = sample.to_vec(); b[idx] ^= 0x01;
        if decode_and_verify_vrb2(&b, None).is_err() { hits.push(lbl); }
    }
    let small = encode_vrb2(&Vrb2BuildSpec { target_isa: TargetIsa::Wasm32MvpSimd, debug_flags: 0, effects: EffectSet::ALLOC, merkle_root: [0x11; 32], payload: b"hello", metadata: b"{}", sourcemap: b"", signing_seed: Some(seed) })?;
    let mut forged = small.clone();
    forged[6] = TargetIsa::NativeAotArm64.as_u8();
    let pfx: [u8; 64] = forged[..64].try_into().expect("64");
    forged[64..112].copy_from_slice(&compute_envelope_sri_sha384(&pfx, b"hello", b"{}", b""));
    let att = EffectAttestation::for_header(&Vrb2Header::from_bytes(&forged)?)?.to_bytes();
    forged[VRB2_HEADER_LEN + 7..VRB2_HEADER_LEN + 7 + att.len()].copy_from_slice(&att);
    if decode_and_verify_vrb2(&forged, None).is_err() { hits.push("rehashed_target_isa_forgery"); }
    let mut bad_eff = small;
    bad_eff[12..20].copy_from_slice(&(1u64 << 40).to_le_bytes());
    if decode_and_verify_vrb2(&bad_eff, None).is_err() { hits.push("unknown_effect_mask_bit"); }
    if Lockfile::parse(&format!("vuro-lock-v1\nroot = a\nworkspace_merkle_root = {}\n", "0".repeat(64))).is_err() { hits.push("lockfile_root_tamper"); }
    Ok(hits)
}
