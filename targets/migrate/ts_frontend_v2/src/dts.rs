// SPDX-License-Identifier: Apache-2.0
//! Ambient `.d.ts` module specifier resolver and declaration index supporting
//! in-memory virtual filesystems, on-disk roots, `package.json` `types`/`typings`,
//! `index.d.ts`, `declare module/namespace/...`, triple-slash references,
//! declaration merging, and cycle detection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use crate::ast::*;
use crate::narrow::{TsType, TypeEnv, TypePredicate};
use crate::parser::Parser;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbientSymbolKind { Function, Const, Var, Let, Class, Interface, TypeAlias, Enum, Namespace }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbientSymbol {
    pub name: String, pub kind: AmbientSymbolKind, pub ty: TsType,
    pub predicate: Option<TypePredicate>, pub source_module: String, pub exported: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AmbientIndex {
    pub globals: BTreeMap<String, AmbientSymbol>,
    pub modules: BTreeMap<String, BTreeMap<String, AmbientSymbol>>,
    pub type_defs: BTreeMap<String, TsType>,
    pub visited_files: BTreeSet<String>,
    pub cycles_detected: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
}

impl AmbientIndex {
    pub fn total_symbols(&self) -> usize { self.globals.len() + self.modules.values().map(BTreeMap::len).sum::<usize>() }
    pub fn lookup_global(&self, name: &str) -> Option<&AmbientSymbol> { self.globals.get(name) }
    pub fn lookup_module_symbol(&self, module: &str, name: &str) -> Option<&AmbientSymbol> {
        self.modules.get(module).and_then(|m| m.get(name))
    }
}

#[derive(Default)]
pub struct DtsResolver {
    vfs: BTreeMap<String, String>,
    root_dir: Option<PathBuf>,
    in_stack: Vec<String>,
    index: AmbientIndex,
}

impl DtsResolver {
    pub fn new() -> Self { Self::default() }
    pub fn with_root(root_dir: impl Into<PathBuf>) -> Self { Self { root_dir: Some(root_dir.into()), ..Self::new() } }
    pub fn add_virtual_file(&mut self, path: &str, content: impl Into<String>) { self.vfs.insert(normalize_path(path), content.into()); }
    pub fn into_index(self) -> AmbientIndex { self.index }
    pub fn index(&self) -> &AmbientIndex { &self.index }
    fn disk_path(&self, norm: &str) -> Option<PathBuf> {
        let rel = norm.trim_start_matches('/');
        (!rel.split('/').any(|s| s == "..")).then(|| self.root_dir.as_ref().map(|r| r.join(rel))).flatten()
    }
    fn read_file(&self, norm: &str) -> Option<String> {
        self.vfs.get(norm).cloned().or_else(|| std::fs::read_to_string(self.disk_path(norm)?).ok())
    }
    fn file_exists(&self, norm: &str) -> bool { self.vfs.contains_key(norm) || self.disk_path(norm).is_some_and(|p| p.is_file()) }
    pub fn resolve_specifier(&self, from_file: &str, spec: &str) -> Result<String, String> {
        if self.index.modules.contains_key(spec) { return Ok(format!("ambient:{spec}")); }
        let mut dir = parent_dir(&normalize_path(from_file));
        if spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/') {
            let joined = if spec.starts_with('/') { normalize_path(spec) } else { normalize_path(&format!("{dir}/{spec}")) };
            return self.probe_ts_path(&joined).ok_or_else(|| format!("cannot resolve relative `.d.ts` `{spec}` from `{from_file}`"));
        }
        let types_name = spec.strip_prefix('@').map_or_else(|| spec.to_string(), |s| s.replace('/', "__"));
        loop {
            for sub in [spec, &format!("@types/{types_name}")] {
                let pkg = if dir.is_empty() { format!("node_modules/{sub}") } else { format!("{dir}/node_modules/{sub}") };
                if let Some(hit) = self.probe_package_dir(&pkg) { return Ok(hit); }
            }
            if dir.is_empty() { break; }
            dir = parent_dir(&dir);
        }
        Err(format!("cannot resolve bare package `.d.ts` `{spec}` from `{from_file}`"))
    }
    fn probe_package_dir(&self, pkg_dir: &str) -> Option<String> {
        if let Some(raw) = self.read_file(&normalize_path(&format!("{pkg_dir}/package.json"))) {
            if let Some(entry) = extract_json_types_field(&raw) {
                if let Some(hit) = self.probe_ts_path(&format!("{pkg_dir}/{entry}")) { return Some(hit); }
            }
        }
        self.probe_ts_path(pkg_dir)
    }
    fn probe_ts_path(&self, base: &str) -> Option<String> {
        let norm = normalize_path(base);
        let mut cands = vec![norm.clone()];
        if let Some(s) = norm.strip_suffix(".js").or_else(|| norm.strip_suffix(".mjs")).or_else(|| norm.strip_suffix(".cjs")) {
            cands.extend([format!("{s}.d.ts"), format!("{s}.d.mts"), format!("{s}.d.cts")]);
        }
        cands.extend([format!("{norm}.d.ts"), format!("{norm}.ts"), format!("{norm}/index.d.ts")]);
        cands.into_iter().find(|c| self.file_exists(c))
    }
    pub fn load_file(&mut self, path: &str) -> Result<(), String> {
        let norm = normalize_path(path);
        if self.in_stack.contains(&norm) {
            self.index.cycles_detected.push((self.in_stack.last().cloned().unwrap_or_default(), norm));
            return Ok(());
        }
        if self.index.visited_files.contains(&norm) { return Ok(()); }
        let src = self.read_file(&norm).ok_or_else(|| format!("missing `.d.ts` file `{norm}`"))?;
        self.index.visited_files.insert(norm.clone());
        self.in_stack.push(norm.clone());
        for (is_types, target) in parse_triple_slash_refs(&src) {
            let spec = if is_types || target.starts_with("./") || target.starts_with("../") { target } else { format!("./{target}") };
            if let Ok(r) = self.resolve_specifier(&norm, &spec) { if !r.starts_with("ambient:") { let _ = self.load_file(&r); } }
        }
        let parsed = Parser::new(&src, SourceMode::Ts).parse_program();
        self.index.diagnostics.extend(parsed.diagnostics);
        let is_mod = parsed.program.items.iter().any(|i| !matches!(i, ModuleItem::Stmt(_)));
        for item in &parsed.program.items {
            let spec = match item {
                ModuleItem::Import(imp) => Some(imp.source.as_str()),
                ModuleItem::ExportNamed { source, .. } => source.as_deref(),
                ModuleItem::ExportAll { source, .. } => Some(source.as_str()),
                _ => None,
            };
            if let Some(sp) = spec {
                if let Ok(r) = self.resolve_specifier(&norm, sp) { if !r.starts_with("ambient:") { self.load_file(&r)?; } }
            }
        }
        let mut env = TypeEnv { type_defs: self.index.type_defs.clone(), ..TypeEnv::default() };
        let target_mod = is_mod.then_some(norm.as_str());
        for item in &parsed.program.items {
            match item {
                ModuleItem::Stmt(s) => self.index_stmt(&mut env, &norm, target_mod, false, s),
                ModuleItem::ExportNamed { decl: Some(s), .. } => self.index_stmt(&mut env, &norm, target_mod, true, s),
                _ => {}
            }
        }
        self.index.type_defs.extend(env.type_defs);
        self.in_stack.pop();
        Ok(())
    }
    pub fn load_directory(&mut self) -> Result<usize, String> {
        let Some(root) = self.root_dir.clone() else { return Ok(0); };
        let mut files = Vec::new();
        collect_dts_files(&root, &root, &mut files)?;
        files.sort();
        for rel in &files { self.load_file(rel)?; }
        Ok(files.len())
    }
    fn insert(&mut self, target_mod: Option<&str>, sym: AmbientSymbol) {
        if let Some(m) = target_mod { self.index.modules.entry(m.into()).or_default().insert(sym.name.clone(), sym); }
        else { self.index.globals.insert(sym.name.clone(), sym); }
    }
    fn index_stmt(&mut self, env: &mut TypeEnv, src_file: &str, target_mod: Option<&str>, exported: bool, stmt: &Stmt) {
        let source_module = target_mod.unwrap_or(src_file).to_string();
        match stmt {
            Stmt::FnDecl(f) => if let Some(name) = &f.name {
                let (ty, predicate) = env.lower_fn_sig(f, TsType::Void);
                self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::Function, ty, predicate, source_module, exported });
            },
            Stmt::VarDecl { kind, decls, .. } => {
                let sk = match kind { VarKind::Const => AmbientSymbolKind::Const, VarKind::Let => AmbientSymbolKind::Let, VarKind::Var => AmbientSymbolKind::Var };
                for d in decls {
                    if let Pattern::Ident(name, _) = &d.pat {
                        let ty = d.ty.as_ref().map_or(TsType::Unknown, |t| env.lower_type_ann(t));
                        self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: sk, ty, predicate: None, source_module: source_module.clone(), exported });
                    }
                }
            }
            Stmt::InterfaceDecl { name, members, .. } => {
                let ty = env.merge_interface(name, members);
                self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::Interface, ty, predicate: None, source_module, exported });
            }
            Stmt::TypeAlias { name, ty, .. } => {
                let lt = env.lower_type_ann(ty);
                env.type_defs.insert(name.clone(), lt.clone());
                self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::TypeAlias, ty: lt, predicate: None, source_module, exported });
            }
            Stmt::ClassDecl(c) => if let Some(name) = &c.name {
                let ty = env.lower_class_shape(name, &c.members);
                self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::Class, ty, predicate: None, source_module, exported });
            },
            Stmt::EnumDecl { name, members, .. } => {
                let ty = env.lower_enum_type(name, members);
                self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::Enum, ty, predicate: None, source_module, exported });
            }
            Stmt::NamespaceDecl { name, is_module_literal, body, .. } => {
                let sub_mod = if *is_module_literal { self.index.modules.entry(name.clone()).or_default(); Some(name.clone()) }
                    else if name == "global" { None }
                    else { Some(format!("__ns__:{name}")) };
                for item in body {
                    match item {
                        ModuleItem::Stmt(s) => self.index_stmt(env, src_file, sub_mod.as_deref(), false, s),
                        ModuleItem::ExportNamed { decl: Some(s), .. } => self.index_stmt(env, src_file, sub_mod.as_deref(), true, s),
                        _ => {}
                    }
                }
                if !is_module_literal && name != "global" {
                    let mut fields = BTreeMap::new();
                    if let Some(members) = self.index.modules.remove(&format!("__ns__:{name}")) {
                        for (k, mut sym) in members {
                            fields.insert(k.clone(), sym.ty.clone());
                            sym.name = format!("{name}.{k}");
                            self.insert(target_mod, sym);
                        }
                    }
                    self.insert(target_mod, AmbientSymbol { name: name.clone(), kind: AmbientSymbolKind::Namespace, ty: TsType::object(Some(name.clone()), fields), predicate: None, source_module, exported });
                }
            }
            _ => {}
        }
    }
}
fn collect_dts_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() { collect_dts_files(root, &path, out)?; }
        else if path.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.ends_with(".d.ts")) {
            if let Ok(rel) = path.strip_prefix(root) { out.push(normalize_path(&rel.to_string_lossy())); }
        }
    }
    Ok(())
}
fn parse_triple_slash_refs(src: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    for line in src.lines().map(str::trim) {
        if !line.starts_with("///") { if !line.is_empty() { break; } continue; }
        for (is_types, attr) in [(false, "path=\""), (true, "types=\"")] {
            if let Some(rest) = line.split_once(attr).map(|x| x.1) {
                if let Some((val, _)) = rest.split_once('"') { out.push((is_types, val.to_string())); }
            }
        }
    }
    out
}
fn extract_json_types_field(raw: &str) -> Option<String> {
    let (b, mut i, mut depth, mut typings) = (raw.as_bytes(), 0usize, 0i32, None);
    while i < b.len() {
        match b[i] {
            b'{' => { depth += 1; i += 1; }
            b'}' => { depth -= 1; i += 1; }
            b'"' => {
                let (key, next) = read_json_str(raw, i)?;
                i = next;
                while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
                if depth == 1 && b.get(i) == Some(&b':') {
                    i += 1;
                    while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
                    if b.get(i) == Some(&b'"') {
                        let (val, after) = read_json_str(raw, i)?;
                        i = after;
                        if key == "types" { return Some(val); }
                        if key == "typings" { typings = Some(val); }
                    }
                }
            }
            _ => i += 1,
        }
    }
    typings
}
fn read_json_str(raw: &str, quote_pos: usize) -> Option<(String, usize)> {
    let (mut out, mut chars) = (String::new(), raw[quote_pos + 1..].char_indices());
    while let Some((off, c)) = chars.next() {
        if c == '"' { return Some((out, quote_pos + 2 + off)); }
        out.push(if c == '\\' { chars.next()?.1 } else { c });
    }
    None
}
pub fn normalize_path(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        match seg { "" | "." => {} ".." => { let _ = parts.pop(); } other => parts.push(other) }
    }
    parts.join("/")
}
fn parent_dir(norm: &str) -> String { norm.rsplit_once('/').map_or_else(String::new, |(d, _)| d.to_string()) }
