// SPDX-License-Identifier: Apache-2.0
//! Content-addressed canonical Merkle lockfile (`vuro.lock`, v1) with sorted deterministic
//! serialization, symlink-rejecting directory walk, and strict tamper detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::crypto::{ct_eq, format_sri_sha384, hex_decode_exact, hex_encode, merkle_leaf_hash, merkle_root, parse_sri_sha384, sha256, Sha384};
use crate::effects::{verify_effect_firewall, EffectSet, PackageGraph};
use crate::error::{fail, ErrorKind, PkgError};
use crate::manifest::{validate_package_name, validate_rel_path, PackageManifest, SemVer};

pub const LOCKFILE_VERSION: u32 = 1;
const LOCKFILE_HEADER: &str = "vuro-lock-v1";
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedFile { pub path: String, pub size: u64, pub sha256: [u8; 32] }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedDep { pub name: String, pub version: SemVer, pub allowed_effects: EffectSet }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    pub name: String, pub version: SemVer, pub source: String, pub effects: EffectSet,
    pub integrity_sha384: String, pub merkle_root: [u8; 32],
    pub dependencies: Vec<LockedDep>, pub files: Vec<LockedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32, pub root: String, pub workspace_merkle_root: [u8; 32], pub packages: Vec<LockedPackage>,
}

/// Deterministically reads regular files under `dir` (UTF-8 sorted); rejects symlinks.
pub fn collect_package_files(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, PkgError> {
    let mut files = BTreeMap::new();
    walk_dir(dir, dir, true, &mut files)?;
    Ok(files)
}

fn walk_dir(root: &Path, cur: &Path, is_root: bool, out: &mut BTreeMap<String, Vec<u8>>) -> Result<(), PkgError> {
    let mut entries: Vec<_> = fs::read_dir(cur).map_err(|e| PkgError::io("reading dir", e))?.collect::<Result<_, _>>().map_err(|e| PkgError::io("dir entry", e))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else { return fail(ErrorKind::LockfileTampered, "non-UTF-8 file name", 0, "use UTF-8 names"); };
        let ft = entry.file_type().map_err(|e| PkgError::io("stat entry", e))?;
        if ft.is_symlink() { return fail(ErrorKind::LockfileTampered, format!("symlink `{name}` forbidden in hermetic tree"), 0, "use regular files"); }
        let path = entry.path();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name) && !path.join("vuro.toml").is_file() { walk_dir(root, &path, false, out)?; }
        } else if ft.is_file() && !(is_root && name == "vuro.lock") {
            let rel = path.strip_prefix(root).expect("under root").to_string_lossy().replace('\\', "/");
            validate_rel_path(&rel, 0)?;
            out.insert(rel, fs::read(&path).map_err(|e| PkgError::io("reading package file", e))?);
        }
    }
    Ok(())
}

pub fn package_files_merkle_root(files: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = files.iter().map(|(p, b)| merkle_leaf_hash(p, b)).collect();
    merkle_root(&leaves)
}

fn push_str(buf: &mut Vec<u8>, s: &str) { buf.extend_from_slice(&(s.len() as u32).to_le_bytes()); buf.extend_from_slice(s.as_bytes()); }

pub fn compute_package_integrity_sri(manifest: &PackageManifest, files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Sha384::new();
    let ver = manifest.package.version.to_string();
    h.update(b"vuro.pkg.integrity.v1\0");
    for s in [manifest.package.name.as_str(), ver.as_str()] { h.update(&(s.len() as u32).to_le_bytes()); h.update(s.as_bytes()); }
    h.update(&manifest.package.effects.bits().to_le_bytes());
    h.update(&(files.len() as u32).to_le_bytes());
    for (rel, bytes) in files {
        h.update(&(rel.len() as u32).to_le_bytes()); h.update(rel.as_bytes());
        h.update(&(bytes.len() as u64).to_le_bytes()); h.update(bytes);
    }
    format_sri_sha384(&h.finalize())
}

pub fn compute_workspace_merkle_root(packages: &[LockedPackage]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = packages.iter().map(|p| {
        let mut body = Vec::new();
        push_str(&mut body, &p.source);
        body.extend_from_slice(&p.effects.bits().to_le_bytes());
        push_str(&mut body, &p.integrity_sha384);
        body.extend_from_slice(&p.merkle_root);
        body.extend_from_slice(&(p.dependencies.len() as u32).to_le_bytes());
        for d in &p.dependencies { push_str(&mut body, &d.name); push_str(&mut body, &d.version.to_string()); body.extend_from_slice(&d.allowed_effects.bits().to_le_bytes()); }
        body.extend_from_slice(&(p.files.len() as u32).to_le_bytes());
        for f in &p.files { push_str(&mut body, &f.path); body.extend_from_slice(&f.size.to_le_bytes()); body.extend_from_slice(&f.sha256); }
        merkle_leaf_hash(&format!("{}@{}", p.name, p.version), &body)
    }).collect();
    merkle_root(&leaves)
}

/// Runs the effect firewall, verifies optional pinned dependency SRI digests, and builds `Lockfile`.
pub fn generate_lockfile(
    graph: &PackageGraph,
    pkg_files: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    sources: &BTreeMap<String, String>,
) -> Result<Lockfile, PkgError> {
    let report = verify_effect_firewall(graph)?;
    let reachable: BTreeSet<&str> = report.topo_order.iter().map(String::as_str).collect();
    let mut sri_map = BTreeMap::new();
    for &name in &reachable {
        let files = pkg_files.get(name).ok_or_else(|| PkgError::new(ErrorKind::LockfileTampered, format!("missing files for `{name}`"), 0, "collect files"))?;
        for rel in files.keys() { validate_rel_path(rel, 0)?; }
        sri_map.insert(name, compute_package_integrity_sri(&graph.packages[name], files));
    }
    let mut packages = Vec::with_capacity(reachable.len());
    for &name in &reachable {
        let (m, fmap) = (&graph.packages[name], &pkg_files[name]);
        let mut deps = Vec::with_capacity(m.dependencies.len());
        for (dn, ds) in &m.dependencies {
            if let Some(exp) = &ds.integrity {
                if !ct_eq(sri_map[dn.as_str()].as_bytes(), exp.as_bytes()) {
                    return fail(ErrorKind::LockfileTampered, format!("dep `{dn}` integrity mismatch"), ds.line, "verify dependency bytes");
                }
            }
            deps.push(LockedDep { name: dn.clone(), version: graph.packages[dn].package.version.clone(), allowed_effects: ds.allowed_effects });
        }
        let files = fmap.iter().map(|(p, b)| LockedFile { path: p.clone(), size: b.len() as u64, sha256: sha256(b) }).collect();
        let source = sources.get(name).cloned().unwrap_or_else(|| if name == graph.root { "workspace:root".into() } else { format!("path:{name}") });
        if source.contains(['\n', '\r']) { return fail(ErrorKind::LockfileSyntax, "multiline source locator", 0, "use single line"); }
        packages.push(LockedPackage { name: name.into(), version: m.package.version.clone(), source, effects: m.package.effects, integrity_sha384: sri_map[name].clone(), merkle_root: package_files_merkle_root(fmap), dependencies: deps, files });
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    let workspace_merkle_root = compute_workspace_merkle_root(&packages);
    Ok(Lockfile { version: LOCKFILE_VERSION, root: graph.root.clone(), workspace_merkle_root, packages })
}

impl Lockfile {
    pub fn serialize_canonical(&self) -> String {
        let mut out = format!("{LOCKFILE_HEADER}\nroot = {}\nworkspace_merkle_root = {}\n", self.root, hex_encode(&self.workspace_merkle_root));
        for p in &self.packages {
            out.push_str(&format!("\n[[package]]\nname = {}\nversion = {}\nsource = {}\neffects = {}\nintegrity = {}\nmerkle_root = {}\n",
                p.name, p.version, p.source, p.effects.names().join(","), p.integrity_sha384, hex_encode(&p.merkle_root)));
            for d in &p.dependencies { out.push_str(&format!("dep = {} {} {}\n", d.name, d.version, d.allowed_effects.names().join(","))); }
            for f in &p.files { out.push_str(&format!("file = {} {} {}\n", hex_encode(&f.sha256), f.size, f.path)); }
        }
        out
    }

    pub fn parse(input: &str) -> Result<Self, PkgError> {
        let mut lines = input.lines().enumerate().peekable();
        match lines.next() {
            Some((0, LOCKFILE_HEADER)) => {}
            _ => return fail(ErrorKind::LockfileSyntax, "missing or unsupported `vuro-lock-v1` header", 1, "regenerate vuro.lock"),
        }
        let root = expect_kv(lines.next(), "root")?;
        validate_package_name(&root, 2)?;
        let ws_root = hex_decode_exact::<32>(&expect_kv(lines.next(), "workspace_merkle_root")?)?;
        let mut packages: Vec<LockedPackage> = Vec::new();
        while let Some((idx, line)) = lines.next() {
            let ln = idx + 1;
            if line.is_empty() { continue; }
            if line != "[[package]]" { return fail(ErrorKind::LockfileSyntax, format!("expected `[[package]]`, got `{line}`"), ln, "regenerate vuro.lock"); }
            let name = expect_kv(lines.next(), "name")?; validate_package_name(&name, ln + 1)?;
            let version = SemVer::parse(&expect_kv(lines.next(), "version")?, ln + 2)?;
            let source = expect_kv(lines.next(), "source")?;
            let effects = EffectSet::from_names(&expect_kv(lines.next(), "effects")?.split(',').collect::<Vec<_>>(), ln + 4)?;
            let integrity = expect_kv(lines.next(), "integrity")?;
            parse_sri_sha384(&integrity).map_err(|e| PkgError::new(ErrorKind::LockfileTampered, e.message, ln + 5, e.fix_hint))?;
            let mroot = hex_decode_exact::<32>(&expect_kv(lines.next(), "merkle_root")?)?;
            let (mut deps, mut files, mut saw_file): (Vec<LockedDep>, Vec<LockedFile>, bool) = (Vec::new(), Vec::new(), false);
            while let Some(&(lidx, peek)) = lines.peek() {
                if peek.is_empty() || peek == "[[package]]" { break; }
                lines.next();
                let cln = lidx + 1;
                if let Some(rest) = peek.strip_prefix("dep = ") {
                    if saw_file { return fail(ErrorKind::LockfileTampered, "`dep` appears after `file`", cln, "regenerate vuro.lock"); }
                    let p: Vec<&str> = rest.splitn(3, ' ').collect();
                    if p.len() != 3 { return fail(ErrorKind::LockfileSyntax, "malformed `dep` line", cln, "regenerate vuro.lock"); }
                    validate_package_name(p[0], cln)?;
                    if deps.last().is_some_and(|d| p[0] <= d.name.as_str()) { return fail(ErrorKind::LockfileTampered, "non-canonical dependency order", cln, "regenerate vuro.lock"); }
                    deps.push(LockedDep { name: p[0].into(), version: SemVer::parse(p[1], cln)?, allowed_effects: EffectSet::from_names(&p[2].split(',').collect::<Vec<_>>(), cln)? });
                } else if let Some(rest) = peek.strip_prefix("file = ") {
                    saw_file = true;
                    let p: Vec<&str> = rest.splitn(3, ' ').collect();
                    if p.len() != 3 { return fail(ErrorKind::LockfileSyntax, "malformed `file` line", cln, "regenerate vuro.lock"); }
                    let size = p[1].parse::<u64>().map_err(|_| PkgError::new(ErrorKind::LockfileSyntax, "bad file size", cln, "regenerate vuro.lock"))?;
                    validate_rel_path(p[2], cln)?;
                    if files.last().is_some_and(|f| p[2] <= f.path.as_str()) { return fail(ErrorKind::LockfileTampered, "non-canonical file order", cln, "regenerate vuro.lock"); }
                    files.push(LockedFile { path: p[2].into(), size, sha256: hex_decode_exact::<32>(p[0])? });
                } else {
                    return fail(ErrorKind::LockfileSyntax, format!("unexpected lockfile line `{peek}`"), cln, "regenerate vuro.lock");
                }
            }
            if packages.last().is_some_and(|p| (&name, &version) <= (&p.name, &p.version)) {
                return fail(ErrorKind::LockfileTampered, "non-canonical package order", ln, "regenerate vuro.lock");
            }
            packages.push(LockedPackage { name, version, source, effects, integrity_sha384: integrity, merkle_root: mroot, dependencies: deps, files });
        }
        if !ct_eq(&compute_workspace_merkle_root(&packages), &ws_root) {
            return fail(ErrorKind::LockfileTampered, "workspace_merkle_root mismatch", 3, "inspect lockfile tampering");
        }
        Ok(Self { version: LOCKFILE_VERSION, root, workspace_merkle_root: ws_root, packages })
    }
}

fn expect_kv<'a>(item: Option<(usize, &'a str)>, key: &str) -> Result<String, PkgError> {
    let Some((idx, line)) = item else { return fail(ErrorKind::LockfileSyntax, format!("EOF expecting `{key}`"), 0, "regenerate vuro.lock"); };
    line.strip_prefix(&format!("{key} = ")).map(str::to_string).ok_or_else(|| PkgError::new(ErrorKind::LockfileSyntax, format!("expected `{key} = ...`"), idx + 1, "regenerate vuro.lock"))
}

pub fn verify_lockfile(lock: &Lockfile, graph: &PackageGraph, pkg_files: &BTreeMap<String, BTreeMap<String, Vec<u8>>>) -> Result<(), PkgError> {
    if lock.version != LOCKFILE_VERSION { return fail(ErrorKind::LockfileSyntax, "unsupported lockfile version", 1, "regenerate vuro.lock"); }
    if lock.root != graph.root { return fail(ErrorKind::LockfileTampered, "lockfile root mismatch", 2, "regenerate vuro.lock"); }
    let sources: BTreeMap<String, String> = lock.packages.iter().map(|p| (p.name.clone(), p.source.clone())).collect();
    let expected = generate_lockfile(graph, pkg_files, &sources)?;
    if lock.packages != expected.packages || !ct_eq(&lock.workspace_merkle_root, &expected.workspace_merkle_root) {
        return fail(ErrorKind::LockfileTampered, "lockfile disagrees with live workspace graph, effects, or file digests", 0, "audit workspace changes");
    }
    Ok(())
}
