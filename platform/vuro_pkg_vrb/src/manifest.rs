// SPDX-License-Identifier: Apache-2.0
//! Strict `vuro.toml` manifest parser, SemVer matching, path hygiene, and unconditional
//! zero-`postinstall` supply-chain lifecycle hook rejection.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{fmt, fs};

use crate::crypto::parse_sri_sha384;
use crate::effects::{EffectSet, PackageGraph};
use crate::error::{fail, ErrorKind, PkgError};

/// Canonical banned lifecycle/install hook identifiers.
pub const FORBIDDEN_HOOK_KEYS: &[&str] = &[
    "postinstall", "preinstall", "install", "prepare", "preprepare", "postprepare",
    "prepublish", "prepublishonly", "postpublish", "prepack", "postpack",
    "preuninstall", "postuninstall", "uninstall", "build", "build_script", "shell_hook",
];
const FORBIDDEN_HOOK_COMPACT: &[&str] = &[
    "postinstall", "preinstall", "install", "prepare", "preprepare", "postprepare",
    "prepublish", "prepublishonly", "postpublish", "prepack", "postpack",
    "preuninstall", "postuninstall", "uninstall", "build", "buildscript", "shellhook",
];
const FORBIDDEN_SECTIONS: &[&str] = &["scripts", "hooks", "lifecycle", "install", "build"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer { pub major: u64, pub minor: u64, pub patch: u64, pub pre: Option<String> }

impl SemVer {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self { Self { major, minor, patch, pre: None } }

    pub fn parse(input: &str, line: usize) -> Result<Self, PkgError> {
        let (core, pre) = match input.split_once('-') {
            Some((c, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => (c, Some(p.to_string())),
            Some(_) => return fail(ErrorKind::InvalidPackageMeta, format!("invalid semver prerelease `{input}`"), line, "use MAJOR.MINOR.PATCH[-pre]"),
            None => (input, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || (p.len() > 1 && p.starts_with('0'))) {
            return fail(ErrorKind::InvalidPackageMeta, format!("invalid semver `{input}`"), line, "use MAJOR.MINOR.PATCH without leading zeroes");
        }
        let num = |s: &str| s.parse::<u64>().map_err(|_| PkgError::new(ErrorKind::InvalidPackageMeta, format!("invalid version segment `{s}`"), line, "use digits"));
        Ok(Self { major: num(parts[0])?, minor: num(parts[1])?, patch: num(parts[2])?, pre })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal, (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less, (Some(a), Some(b)) => a.cmp(b),
        })
    }
}
impl PartialOrd for SemVer { fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) } }
impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre { Some(p) => write!(f, "{}.{}.{}-{p}", self.major, self.minor, self.patch), None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cmp { Any, Eq(SemVer), Caret(SemVer), Tilde(SemVer), Gt(SemVer), Ge(SemVer), Lt(SemVer), Le(SemVer) }

impl Cmp {
    fn matches(&self, v: &SemVer) -> bool {
        match self {
            Self::Any => true, Self::Eq(r) => v == r, Self::Gt(r) => v > r, Self::Ge(r) => v >= r,
            Self::Lt(r) => v < r, Self::Le(r) => v <= r,
            Self::Tilde(r) => v >= r && v < &SemVer::new(r.major, r.minor.saturating_add(1), 0),
            Self::Caret(r) => {
                let hi = if r.major > 0 { SemVer::new(r.major.saturating_add(1), 0, 0) }
                    else if r.minor > 0 { SemVer::new(0, r.minor.saturating_add(1), 0) }
                    else { SemVer::new(0, 0, r.patch.saturating_add(1)) };
                v >= r && v < &hi
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionReq { raw: String, comparators: Vec<Cmp> }

impl VersionReq {
    pub fn parse(input: &str, line: usize) -> Result<Self, PkgError> {
        let t = input.trim();
        if t.is_empty() { return fail(ErrorKind::InvalidDependencySpec, "empty version requirement", line, "e.g. `^1.0.0`"); }
        let mut comparators = Vec::new();
        for p in t.split(',').map(str::trim) {
            let c = if p == "*" { Cmp::Any }
                else if let Some(r) = p.strip_prefix(">=") { Cmp::Ge(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix("<=") { Cmp::Le(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix('>') { Cmp::Gt(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix('<') { Cmp::Lt(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix('^') { Cmp::Caret(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix('~') { Cmp::Tilde(SemVer::parse(r.trim(), line)?) }
                else if let Some(r) = p.strip_prefix('=') { Cmp::Eq(SemVer::parse(r.trim(), line)?) }
                else { Cmp::Eq(SemVer::parse(p, line)?) };
            comparators.push(c);
        }
        Ok(Self { raw: t.to_string(), comparators })
    }
    pub fn matches(&self, v: &SemVer) -> bool { self.comparators.iter().all(|c| c.matches(v)) }
    pub fn as_str(&self) -> &str { &self.raw }
}
impl fmt::Display for VersionReq { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.raw) } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMeta {
    pub name: String, pub version: SemVer, pub edition: String, pub license: String,
    pub entry: String, pub effects: EffectSet, pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencySpec {
    pub name: String, pub version_req: Option<VersionReq>, pub path: Option<String>,
    pub allowed_effects: EffectSet, pub integrity: Option<String>, pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManifest { pub package: PackageMeta, pub dependencies: BTreeMap<String, DependencySpec> }

impl PackageManifest {
    pub fn to_canonical_toml(&self) -> String {
        let list = |xs: &[&str]| xs.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ");
        let p = &self.package;
        let mut out = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\nedition = \"{}\"\nlicense = \"{}\"\nentry = \"{}\"\neffects = [{}]\n",
            toml_esc(&p.name), p.version, toml_esc(&p.edition), toml_esc(&p.license), toml_esc(&p.entry), list(&p.effects.names())
        );
        if let Some(d) = &p.description { out.push_str(&format!("description = \"{}\"\n", toml_esc(d))); }
        if !self.dependencies.is_empty() {
            out.push_str("\n[dependencies]\n");
            for (name, d) in &self.dependencies {
                let mut fs = Vec::new();
                if let Some(v) = &d.version_req { fs.push(format!("version = \"{}\"", toml_esc(v.as_str()))); }
                if let Some(dp) = &d.path { fs.push(format!("path = \"{}\"", toml_esc(dp))); }
                fs.push(format!("allowed_effects = [{}]", list(&d.allowed_effects.names())));
                if let Some(sri) = &d.integrity { fs.push(format!("integrity = \"{}\"", toml_esc(sri))); }
                out.push_str(&format!("{name} = {{ {} }}\n", fs.join(", ")));
            }
        }
        out
    }
}

fn toml_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c { '\\' => out.push_str("\\\\"), '"' => out.push_str("\\\""), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"), _ => out.push(c) }
    }
    out
}

/// Rejects banned install/build/shell lifecycle keys regardless of case, hyphens, or underscores.
pub fn check_forbidden_hook(key: &str, line: usize) -> Result<(), PkgError> {
    let compact: String = key.trim().bytes().filter(|b| *b != b'-' && *b != b'_').map(|b| b.to_ascii_lowercase() as char).collect();
    if FORBIDDEN_HOOK_COMPACT.contains(&compact.as_str()) {
        return fail(ErrorKind::ForbiddenLifecycleHook { key: key.trim().into() }, format!("forbidden lifecycle hook `{}` is banned", key.trim()), line, "remove all install/build/shell hooks");
    }
    Ok(())
}

pub fn validate_package_name(name: &str, line: usize) -> Result<(), PkgError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_lowercase() || !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_') {
        return fail(ErrorKind::InvalidPackageMeta, format!("invalid package name `{name}`"), line, "use [a-z][a-z0-9_-]{0,63}");
    }
    Ok(())
}

pub fn validate_rel_path(path: &str, line: usize) -> Result<(), PkgError> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains('\0')
        || path.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        return fail(ErrorKind::InvalidPackageMeta, format!("unsafe relative path `{path}`"), line, "use clean forward-slash path inside package root");
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum TomlVal { Str(String), Array(Vec<String>), Table(BTreeMap<String, (TomlVal, usize)>) }
type ValMap = BTreeMap<String, (TomlVal, usize)>;
enum Section { Root, Package, Deps, DepSub(String) }

/// Parses and validates a `vuro.toml` manifest with fail-closed zero-`postinstall` checks.
pub fn parse_manifest(src: &str) -> Result<PackageManifest, PkgError> {
    let (mut sec, mut seen) = (Section::Root, BTreeSet::new());
    let (mut pkg, mut deps): (ValMap, BTreeMap<String, (ValMap, usize)>) = (BTreeMap::new(), BTreeMap::new());
    for (ln, stmt) in collect_logical_lines(src)? {
        if let Some(rest) = stmt.strip_prefix('[') {
            let hdr = rest.strip_suffix(']').ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, "unclosed section header", ln, "add `]`"))?.trim();
            for p in hdr.split('.').map(str::trim) {
                if FORBIDDEN_SECTIONS.contains(&p.to_ascii_lowercase().replace('-', "_").as_str()) {
                    return fail(ErrorKind::ForbiddenLifecycleHook { key: hdr.into() }, format!("forbidden section `[{hdr}]` is banned"), ln, "remove lifecycle section");
                }
                check_forbidden_hook(p, ln)?;
            }
            if !seen.insert(hdr.to_string()) { return fail(ErrorKind::ManifestSyntax, format!("duplicate section `[{hdr}]`"), ln, "merge sections"); }
            sec = if hdr == "package" { Section::Package }
                else if hdr == "dependencies" { Section::Deps }
                else if let Some(dn) = hdr.strip_prefix("dependencies.").map(str::trim) {
                    validate_package_name(dn, ln)?;
                    if deps.contains_key(dn) { return fail(ErrorKind::ManifestSyntax, format!("duplicate dependency `{dn}`"), ln, "declare once"); }
                    deps.insert(dn.into(), (BTreeMap::new(), ln));
                    Section::DepSub(dn.into())
                } else {
                    return fail(ErrorKind::ManifestSyntax, format!("unsupported section `[{hdr}]`"), ln, "use `[package]` or `[dependencies]`");
                };
            continue;
        }
        let (key, raw_val) = split_kv(&stmt, ln)?;
        check_forbidden_hook(key, ln)?;
        let val = parse_value(raw_val, ln)?;
        match &sec {
            Section::Root => return fail(ErrorKind::ManifestSyntax, format!("unexpected top-level key `{key}`"), ln, "place inside a section"),
            Section::Package => insert_unique(&mut pkg, key, (val, ln), "[package]")?,
            Section::Deps => {
                validate_package_name(key, ln)?;
                let tbl = match val {
                    TomlVal::Str(v) => BTreeMap::from([("version".into(), (TomlVal::Str(v), ln))]),
                    TomlVal::Table(m) => m,
                    TomlVal::Array(_) => return fail(ErrorKind::InvalidDependencySpec, format!("dependency `{key}` must be string or table"), ln, "use inline table"),
                };
                if deps.insert(key.into(), (tbl, ln)).is_some() { return fail(ErrorKind::ManifestSyntax, format!("duplicate dependency `{key}`"), ln, "declare once"); }
            }
            Section::DepSub(dn) => insert_unique(&mut deps.get_mut(dn).expect("present").0, key, (val, ln), dn)?,
        }
    }
    build_manifest(&seen, &pkg, deps)
}

fn insert_unique(map: &mut ValMap, k: &str, v: (TomlVal, usize), ctx: &str) -> Result<(), PkgError> {
    let ln = v.1;
    if map.insert(k.into(), v).is_some() { return fail(ErrorKind::ManifestSyntax, format!("duplicate key `{k}` in {ctx}"), ln, "remove duplicate"); }
    Ok(())
}

fn build_manifest(seen: &BTreeSet<String>, pkg: &ValMap, deps_raw: BTreeMap<String, (ValMap, usize)>) -> Result<PackageManifest, PkgError> {
    if !seen.contains("package") { return fail(ErrorKind::ManifestSyntax, "missing `[package]` section", 1, "add `[package]`"); }
    for (k, (_, ln)) in pkg {
        if !["name", "version", "edition", "license", "entry", "effects", "description"].contains(&k.as_str()) {
            return fail(ErrorKind::InvalidPackageMeta, format!("unknown key `{k}` in [package]"), *ln, "remove key");
        }
    }
    let req_s = |m: &ValMap, k: &str| match m.get(k) {
        Some((TomlVal::Str(s), ln)) => Ok((s.clone(), *ln)),
        Some((_, ln)) => fail(ErrorKind::InvalidPackageMeta, format!("`{k}` must be a string"), *ln, "quote value"),
        None => fail(ErrorKind::ManifestSyntax, format!("missing `[package].{k}`"), 1, "add required field"),
    };
    let (name, nln) = req_s(pkg, "name")?; validate_package_name(&name, nln)?;
    let (vs, vln) = req_s(pkg, "version")?; let version = SemVer::parse(&vs, vln)?;
    let (edition, eln) = req_s(pkg, "edition")?;
    if !matches!(edition.as_str(), "2021" | "2024" | "v1.4") { return fail(ErrorKind::InvalidPackageMeta, format!("unsupported edition `{edition}`"), eln, "use 2021, 2024, or v1.4"); }
    let (license, lln) = req_s(pkg, "license")?;
    if license.trim().is_empty() { return fail(ErrorKind::InvalidPackageMeta, "license must be non-empty", lln, "set SPDX license"); }
    let (entry, enln) = req_s(pkg, "entry")?; validate_rel_path(&entry, enln)?;
    let effects = parse_opt_effects(pkg, "effects", ErrorKind::InvalidPackageMeta)?;
    let description = match pkg.get("description") {
        Some((TomlVal::Str(s), _)) => Some(s.clone()),
        Some((_, ln)) => return fail(ErrorKind::InvalidPackageMeta, "`description` must be a string", *ln, "quote text"),
        None => None,
    };
    let mut dependencies = BTreeMap::new();
    for (dn, (tbl, dln)) in deps_raw {
        if dn == name { return fail(ErrorKind::DependencyCycle { cycle: vec![name.clone(), dn] }, format!("`{name}` depends on itself"), dln, "remove self-dependency"); }
        for (k, (_, ln)) in &tbl {
            if !["version", "path", "allowed_effects", "integrity"].contains(&k.as_str()) {
                return fail(ErrorKind::InvalidDependencySpec, format!("unknown key `{k}` in dependency `{dn}`"), *ln, "use version/path/allowed_effects/integrity");
            }
        }
        let opt_s = |k: &str| match tbl.get(k) {
            Some((TomlVal::Str(s), ln)) => Ok(Some((s.as_str(), *ln))),
            Some((_, ln)) => fail(ErrorKind::InvalidDependencySpec, format!("`{k}` must be a string"), *ln, "quote value"),
            None => Ok(None),
        };
        let version_req = opt_s("version")?.map(|(s, ln)| VersionReq::parse(s, ln)).transpose()?;
        let path = opt_s("path")?.map(|(s, ln)| {
            if s.is_empty() || s.starts_with('/') || s.contains('\\') || s.contains('\0') {
                return fail(ErrorKind::InvalidDependencySpec, format!("dependency `{dn}` path must be relative"), ln, "use forward-slash relative path");
            }
            Ok(s.to_string())
        }).transpose()?;
        if version_req.is_none() && path.is_none() {
            return fail(ErrorKind::InvalidDependencySpec, format!("dependency `{dn}` needs `version` or `path`"), dln, "specify version or path");
        }
        let allowed_effects = parse_opt_effects(&tbl, "allowed_effects", ErrorKind::InvalidDependencySpec)?;
        let integrity = opt_s("integrity")?.map(|(s, ln)| {
            parse_sri_sha384(s).map_err(|e| PkgError::new(ErrorKind::InvalidDependencySpec, e.message, ln, e.fix_hint))?;
            Ok(s.to_string())
        }).transpose()?;
        dependencies.insert(dn.clone(), DependencySpec { name: dn, version_req, path, allowed_effects, integrity, line: dln });
    }
    Ok(PackageManifest { package: PackageMeta { name, version, edition, license, entry, effects, description }, dependencies })
}

fn parse_opt_effects(map: &ValMap, key: &str, kind: ErrorKind) -> Result<EffectSet, PkgError> {
    match map.get(key) {
        Some((TomlVal::Array(arr), ln)) => EffectSet::from_names(arr, *ln),
        Some((_, ln)) => fail(kind, format!("`{key}` must be a string array"), *ln, "e.g. [\"pure\"]"),
        None => Ok(EffectSet::PURE),
    }
}

fn collect_logical_lines(src: &str) -> Result<Vec<(usize, String)>, PkgError> {
    let (mut out, mut buf, mut start, mut brk, mut brc) = (Vec::new(), String::new(), 0usize, 0i32, 0i32);
    for (idx, raw) in src.lines().enumerate() {
        let ln = idx + 1;
        let t_owned = strip_comment(raw, ln)?;
        let t = t_owned.trim();
        if t.is_empty() { continue; }
        if buf.is_empty() { start = ln; } else { buf.push(' '); }
        buf.push_str(t);
        scan_delims(t, &mut brk, &mut brc, ln)?;
        if brk == 0 && brc == 0 { out.push((start, std::mem::take(&mut buf))); }
    }
    if !buf.is_empty() { return fail(ErrorKind::ManifestSyntax, "unclosed `[` or `{`", start, "balance delimiters"); }
    Ok(out)
}

fn strip_comment(line: &str, ln: usize) -> Result<String, PkgError> {
    let (mut out, mut chars, mut q) = (String::with_capacity(line.len()), line.chars(), None::<char>);
    while let Some(c) = chars.next() {
        if let Some(quote) = q {
            out.push(c);
            if quote == '"' && c == '\\' {
                out.push(chars.next().ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, "dangling escape", ln, "complete escape"))?);
            } else if c == quote { q = None; }
        } else if c == '#' { break; }
        else { if c == '"' || c == '\'' { q = Some(c); } out.push(c); }
    }
    if q.is_some() { return fail(ErrorKind::ManifestSyntax, "unterminated string", ln, "close quote"); }
    Ok(out)
}

fn scan_delims(s: &str, brk: &mut i32, brc: &mut i32, ln: usize) -> Result<(), PkgError> {
    let (mut chars, mut q) = (s.chars(), None::<char>);
    while let Some(c) = chars.next() {
        if let Some(quote) = q {
            if quote == '"' && c == '\\' { let _ = chars.next(); } else if c == quote { q = None; }
            continue;
        }
        match c { '"' | '\'' => q = Some(c), '[' => *brk += 1, ']' => *brk -= 1, '{' => *brc += 1, '}' => *brc -= 1, _ => {} }
        if *brk < 0 || *brc < 0 { return fail(ErrorKind::ManifestSyntax, "unexpected closing delimiter", ln, "balance brackets"); }
    }
    Ok(())
}

fn split_kv(s: &str, ln: usize) -> Result<(&str, &str), PkgError> {
    let (k, v) = s.split_once('=').ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, format!("expected `key = value`, got `{s}`"), ln, "add `=`"))?;
    let key = k.trim();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return fail(ErrorKind::ManifestSyntax, format!("invalid key `{key}`"), ln, "use ASCII bare keys");
    }
    Ok((key, v.trim()))
}

fn parse_value(raw: &str, ln: usize) -> Result<TomlVal, PkgError> {
    if raw.starts_with('"') || raw.starts_with('\'') {
        Ok(TomlVal::Str(parse_str(raw, ln)?))
    } else if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let items: Result<Vec<_>, _> = split_top(inner, ',').into_iter().map(str::trim).filter(|s| !s.is_empty()).map(|s| parse_str(s, ln)).collect();
        Ok(TomlVal::Array(items?))
    } else if let Some(inner) = raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut map = BTreeMap::new();
        for p in split_top(inner, ',').into_iter().map(str::trim).filter(|s| !s.is_empty()) {
            let (k, v) = split_kv(p, ln)?;
            check_forbidden_hook(k, ln)?;
            insert_unique(&mut map, k, (parse_value(v, ln)?, ln), "inline table")?;
        }
        Ok(TomlVal::Table(map))
    } else {
        fail(ErrorKind::ManifestSyntax, format!("unsupported TOML value `{raw}`"), ln, "use string, array, or inline table")
    }
}

fn parse_str(raw: &str, ln: usize) -> Result<String, PkgError> {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') { return fail(ErrorKind::ManifestSyntax, "stray `'` in literal string", ln, "use double quotes"); }
        return Ok(inner.into());
    }
    let inner = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or_else(|| PkgError::new(ErrorKind::ManifestSyntax, format!("expected quoted string `{raw}`"), ln, "add quotes"))?;
    let (mut out, mut chars) = (String::with_capacity(inner.len()), inner.chars());
    while let Some(c) = chars.next() {
        if c == '"' { return fail(ErrorKind::ManifestSyntax, "unescaped quote", ln, "escape as `\\\"`"); }
        if c == '\\' {
            out.push(match chars.next() {
                Some('"') => '"', Some('\\') => '\\', Some('n') => '\n', Some('r') => '\r', Some('t') => '\t',
                _ => return fail(ErrorKind::ManifestSyntax, "unsupported string escape", ln, "use \\\", \\\\, \\n, \\r, \\t"),
            });
        } else { out.push(c); }
    }
    Ok(out)
}

fn split_top(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut start, mut brk, mut brc, mut q, mut esc) = (Vec::new(), 0, 0i32, 0i32, None::<char>, false);
    for (i, c) in s.char_indices() {
        if esc { esc = false; continue; }
        if let Some(quote) = q { if quote == '"' && c == '\\' { esc = true; } else if c == quote { q = None; } continue; }
        match c {
            '"' | '\'' => q = Some(c), '[' => brk += 1, ']' => brk -= 1, '{' => brc += 1, '}' => brc -= 1,
            x if x == sep && brk == 0 && brc == 0 => { out.push(&s[start..i]); start = i + x.len_utf8(); }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

pub fn load_manifest(path: &Path) -> Result<PackageManifest, PkgError> {
    parse_manifest(&fs::read_to_string(path).map_err(|e| PkgError::io(&format!("reading {}", path.display()), e))?)
}

pub fn load_workspace_graph(root_dir: &Path) -> Result<(PackageGraph, BTreeMap<String, PathBuf>), PkgError> {
    let canon = fs::canonicalize(root_dir).map_err(|e| PkgError::io("canonicalizing root", e))?;
    let root_m = load_manifest(&canon.join("vuro.toml"))?;
    let root = root_m.package.name.clone();
    let (mut packages, mut dirs, mut pending) = (BTreeMap::new(), BTreeMap::new(), vec![(canon, root_m)]);
    while let Some((dir, m)) = pending.pop() {
        let name = m.package.name.clone();
        if let Some(prev) = dirs.get(&name) {
            if prev != &dir { return fail(ErrorKind::InvalidDependencySpec, format!("conflicting dirs for `{name}`"), 0, "use one path"); }
            continue;
        }
        for (dn, dep) in &m.dependencies {
            if let Some(rel) = &dep.path {
                let ddir = fs::canonicalize(dir.join(rel)).map_err(|e| PkgError::io(&format!("resolving `{dn}`"), e))?;
                let dm = load_manifest(&ddir.join("vuro.toml"))?;
                if dm.package.name != *dn { return fail(ErrorKind::InvalidDependencySpec, format!("dep key `{dn}` != manifest `{}`", dm.package.name), dep.line, "match name"); }
                if !dirs.contains_key(dn) { pending.push((ddir, dm)); }
            }
        }
        dirs.insert(name.clone(), dir);
        packages.insert(name, m);
    }
    Ok((PackageGraph { root, packages }, dirs))
}
