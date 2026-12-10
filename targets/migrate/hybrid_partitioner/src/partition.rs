// SPDX-License-Identifier: Apache-2.0
//! Single-source `vuro adapt` 3-tier hybrid JS/TS partitioner consuming ASTs,
//! control-flow narrowing reports, and ambient `.d.ts` indexes from
//! `vuro-ts-frontend-v2`, resolving Web APIs against the live 9-domain /
//! 543-opcode `vuro-web-abi-v1` IR, and performing monotone fixed-point
//! call-graph propagation with zero silent privilege laundering.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use vuro_pkg_vrb::effects::EffectSet;
use vuro_ts_frontend_v2::analyze_source;
use vuro_ts_frontend_v2::ast::*;
use vuro_ts_frontend_v2::dts::{normalize_path, AmbientIndex, DtsResolver};
use vuro_ts_frontend_v2::narrow::{classify_tier, to_vuro_ty, AnalysisReport, CompatTier, TsType};
use vuro_v14_core::types::EffectRow;
use vuro_vuroui_protocol::WidgetKind;
use vuro_web_abi_v1::EFFECT_DOM;

use crate::glue_emit::{emit_artifacts, write_emitted_artifacts, EmittedArtifacts};
use crate::webabi_index::{build_effect_labels, to_pkg_effect_set, to_v14_effect_row, WebAbiIndex};
use crate::{collect_source_files_sorted, is_dts_file, sanitize_pkg_name, to_vuro_ident, DEFAULT_SIGNING_SEED};

/// Controls treatment of a Tier A/B caller invoking a Tier C dynamic callee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierCBoundaryPolicy { PromoteCallerToTierC, BridgeMarshaled }

#[derive(Debug, Clone)]
pub struct PartitionConfig {
    pub module_name: String, pub call_tier_c_policy: TierCBoundaryPolicy, pub signing_seed: [u8; 32],
}
impl Default for PartitionConfig {
    fn default() -> Self {
        Self { module_name: "adapted-app".into(), call_tier_c_policy: TierCBoundaryPolicy::PromoteCallerToTierC, signing_seed: DEFAULT_SIGNING_SEED }
    }
}

#[derive(Debug, Clone)]
pub struct ModuleInput { pub rel_path: String, pub source: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleImportEdge {
    pub from_file: String, pub specifier: String, pub local_name: String,
    pub imported_name: String, pub resolved_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOpcodeRef {
    pub opcode: u32, pub domain: String, pub iface: String, pub member: String,
    pub symbol: String, pub effect_mask: u32, pub secure_context: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicReason { pub code: &'static str, pub detail: String, pub hint: String }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind { Function, ConstFn, Class, VarStmt, Statement }
impl SymbolKind {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Function => "function", Self::ConstFn => "const_fn", Self::Class => "class", Self::VarStmt => "var_stmt", Self::Statement => "statement" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamSpec { pub name: String, pub ts_type: String, pub vuro_type: String, pub is_typed_array: bool }

#[derive(Debug, Clone)]
pub struct PartitionedSymbol {
    pub id: String, pub name: String, pub source_file: String, pub kind: SymbolKind,
    pub exported: bool, pub is_async: bool, pub params: Vec<ParamSpec>, pub return_vuro_type: String,
    pub tier: CompatTier, pub local_tier: CompatTier, pub allocates: bool,
    pub webabi_effect_mask: u32, pub v14_effects: EffectRow, pub pkg_effects: EffectSet,
    pub effect_labels: BTreeSet<String>, pub secure_context_required: bool,
    pub opcodes: Vec<ResolvedOpcodeRef>, pub callees: BTreeSet<String>,
    pub bridged_tier_c_callees: BTreeSet<String>, pub reasons: Vec<DynamicReason>,
    pub raw_source: String, pub requires_sloppy_quarantine: bool, pub vuro_body_hint: Vec<String>,
    span_start: usize, raw_calls: BTreeSet<String>, opcode_map: BTreeMap<u32, ResolvedOpcodeRef>,
}

#[derive(Debug, Clone)]
pub struct PartitionPlan {
    pub module_name: String, pub webabi_domain_count: usize, pub webabi_opcode_catalog_size: usize,
    pub webabi_sha256: String, pub dts_symbols_loaded: usize, pub dts_cycles_guarded: usize,
    pub type_decls: Vec<String>, pub imports: Vec<ModuleImportEdge>, pub symbols: Vec<PartitionedSymbol>,
    pub tier_a_count: usize, pub tier_b_count: usize, pub tier_c_count: usize, pub pure_ratio_pct: f64,
    pub webabi_opcodes_used: Vec<ResolvedOpcodeRef>, pub required_effects: Vec<String>,
    pub union_v14_effects: EffectRow, pub union_pkg_effects: EffectSet,
    pub secure_context_required: bool, pub vuroui_jsx_nodes: usize, pub diagnostics: Vec<String>,
}
impl PartitionPlan {
    pub fn find_symbol(&self, name: &str) -> Option<&PartitionedSymbol> { self.symbols.iter().find(|s| s.name == name) }
}

pub fn adapt_dir(src_dir: &Path, out_dir: &Path, cfg: &PartitionConfig) -> Result<(PartitionPlan, EmittedArtifacts), String> {
    let plan = partition_dir(src_dir, cfg)?;
    let emitted = emit_artifacts(&plan, cfg)?;
    write_emitted_artifacts(out_dir, &emitted)?;
    Ok((plan, emitted))
}

pub fn partition_dir(src_dir: &Path, cfg: &PartitionConfig) -> Result<PartitionPlan, String> {
    let files = collect_source_files_sorted(src_dir, &["node_modules", "target", "dist"])?;
    let mods: Vec<ModuleInput> = files.into_iter().map(|(rel_path, source)| ModuleInput { rel_path, source }).collect();
    partition_modules(&mods, cfg)
}

pub fn partition_modules(modules: &[ModuleInput], cfg: &PartitionConfig) -> Result<PartitionPlan, String> {
    let webabi = WebAbiIndex::compile_standard()?;
    let mut ordered: Vec<ModuleInput> = modules.to_vec();
    for m in &mut ordered { m.rel_path = normalize_path(&m.rel_path); }
    ordered.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let (mut dts_resolver, mut dts_paths, mut known_files) = (DtsResolver::new(), Vec::new(), BTreeSet::new());
    for m in &ordered {
        known_files.insert(m.rel_path.clone());
        if is_dts_file(&m.rel_path) {
            dts_resolver.add_virtual_file(&m.rel_path, &m.source);
            dts_paths.push(m.rel_path.clone());
        }
    }
    let mut diagnostics = Vec::new();
    for p in &dts_paths {
        if let Err(e) = dts_resolver.load_file(p) { diagnostics.push(format!("dts load {p}: {e}")); }
    }
    let ambient = dts_resolver.into_index();
    for d in &ambient.diagnostics { diagnostics.push(format!("dts {}: {}", d.code, d.message)); }

    let (mut type_decls, mut imports, mut symbols, mut vuroui_jsx_nodes) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
    for m in ordered.iter().filter(|m| !is_dts_file(&m.rel_path)) {
        analyze_module(m, &known_files, &webabi, &ambient, &mut type_decls, &mut imports, &mut symbols, &mut vuroui_jsx_nodes, &mut diagnostics);
    }

    symbols.sort_by(|a, b| (&a.source_file, a.span_start, &a.name).cmp(&(&b.source_file, b.span_start, &b.name)));
    resolve_call_edges(&imports, &mut symbols);
    propagate_call_graph(&mut symbols, cfg.call_tier_c_policy);

    let (mut ta, mut tb, mut tc, mut sc_any) = (0usize, 0usize, 0usize, false);
    let (mut op_union, mut eff_labels) = (BTreeMap::<u32, ResolvedOpcodeRef>::new(), BTreeSet::new());
    let (mut union_v14, mut union_pkg) = (EffectRow::PURE, EffectSet::PURE);
    for sym in &mut symbols {
        sym.opcodes = sym.opcode_map.values().cloned().collect();
        let bridged = !sym.bridged_tier_c_callees.is_empty();
        sym.v14_effects = to_v14_effect_row(sym.webabi_effect_mask, sym.allocates, bridged);
        sym.pkg_effects = to_pkg_effect_set(sym.webabi_effect_mask, sym.allocates, bridged);
        sym.effect_labels = build_effect_labels(sym.webabi_effect_mask, sym.allocates, bridged);
        match sym.tier { CompatTier::TierAPure => ta += 1, CompatTier::TierBWebAbi => tb += 1, CompatTier::TierCDynamic => tc += 1 }
        for op in &sym.opcodes { op_union.entry(op.opcode).or_insert_with(|| op.clone()); }
        if sym.tier != CompatTier::TierCDynamic || bridged {
            union_v14 = union_v14.union(sym.v14_effects);
            union_pkg = union_pkg.union(sym.pkg_effects);
            eff_labels.extend(sym.effect_labels.iter().filter(|l| l.as_str() != "pure").cloned());
        }
        sc_any |= sym.secure_context_required;
    }
    if eff_labels.is_empty() { eff_labels.insert("pure".into()); }
    let total = ta + tb + tc;
    let pure_ratio_pct = if total == 0 { 100.0 } else { ((ta as f64) * 10000.0 / (total as f64)).round() / 100.0 };

    Ok(PartitionPlan {
        module_name: sanitize_pkg_name(&cfg.module_name),
        webabi_domain_count: webabi.ir.domains.len(),
        webabi_opcode_catalog_size: webabi.ir.opcodes.len(),
        webabi_sha256: webabi.ir.abi_sha256.clone(),
        dts_symbols_loaded: ambient.total_symbols(),
        dts_cycles_guarded: ambient.cycles_detected.len(),
        type_decls, imports, symbols, tier_a_count: ta, tier_b_count: tb, tier_c_count: tc, pure_ratio_pct,
        webabi_opcodes_used: op_union.into_values().collect(),
        required_effects: eff_labels.into_iter().collect(),
        union_v14_effects: union_v14, union_pkg_effects: union_pkg,
        secure_context_required: sc_any, vuroui_jsx_nodes, diagnostics,
    })
}

#[allow(clippy::too_many_arguments)]
fn analyze_module(
    m: &ModuleInput, known_files: &BTreeSet<String>, webabi: &WebAbiIndex, ambient: &AmbientIndex,
    type_decls: &mut Vec<String>, imports: &mut Vec<ModuleImportEdge>, symbols: &mut Vec<PartitionedSymbol>,
    vuroui_jsx_nodes: &mut usize, diagnostics: &mut Vec<String>,
) {
    let (parsed, report) = analyze_source(&m.source, SourceMode::from_path(Path::new(&m.rel_path)), Some(ambient));
    let has_parse_errs = !parsed.diagnostics.is_empty();
    for d in &parsed.diagnostics {
        diagnostics.push(format!("{}:{}:{} {}: {}", m.rel_path, d.span.line, d.span.col, d.code, d.message));
    }
    let (mut file_imports, mut top_names) = (BTreeSet::new(), BTreeSet::new());
    for item in &parsed.program.items {
        collect_item_names(item, &m.rel_path, known_files, imports, &mut file_imports, &mut top_names);
    }
    let (mut anon_idx, before_all) = (0usize, symbols.len());
    for item in &parsed.program.items {
        let mut ctx = ModCtx {
            rel_path: &m.rel_path, source: &m.source, webabi, ambient, report: &report,
            file_imports: &file_imports, top_names: &top_names, type_decls, imports, known_files,
            vuroui_jsx_nodes, anon_idx: &mut anon_idx,
        };
        ctx.lower_module_item(item, symbols);
    }
    let emitted = symbols.len() - before_all;
    for sym in symbols.iter_mut().filter(|s| s.source_file == m.rel_path) {
        if scan_keyword_call(&sym.raw_source, "with") {
            push_reason(&mut sym.reasons, "DYN_WITH_STMT", "sloppy-mode `with` injects dynamic lexical scope", "destructure properties into explicit `const` bindings");
            sym.tier = CompatTier::TierCDynamic; sym.local_tier = CompatTier::TierCDynamic; sym.requires_sloppy_quarantine = true;
        }
        if scan_keyword_call(&sym.raw_source, "import") {
            push_reason(&mut sym.reasons, "DYN_DYNAMIC_IMPORT", "dynamic `import(expr)` resolves modules at runtime", "hoist to a static top-level ES `import`");
            sym.tier = CompatTier::TierCDynamic; sym.local_tier = CompatTier::TierCDynamic;
        }
    }
    let has_with = scan_keyword_call(&m.source, "with");
    if has_parse_errs && (emitted == 0 || has_with) {
        let flagged = symbols.iter().any(|s| s.source_file == m.rel_path && (s.requires_sloppy_quarantine || s.tier == CompatTier::TierCDynamic));
        if !flagged {
            let stem = Path::new(&m.rel_path).file_stem().and_then(|s| s.to_str()).unwrap_or("raw");
            let name = to_vuro_ident(&format!("module_{stem}"));
            let mut reasons = Vec::new();
            if has_with {
                push_reason(&mut reasons, "DYN_WITH_STMT", "sloppy-mode `with` statement detected; forbidden in strict ESM", "replace `with (obj)` with explicit destructuring");
            }
            if scan_keyword_call(&m.source, "import") {
                push_reason(&mut reasons, "DYN_DYNAMIC_IMPORT", "dynamic `import(expr)` encountered in unparsed module chunk", "hoist to static top-level ES import");
            }
            if reasons.is_empty() {
                push_reason(&mut reasons, "DYN_PARSE_ERROR", "frontend parse diagnostics emitted; failed closed to Tier C", "fix syntax diagnostics or isolate in a leaf JS file");
            }
            symbols.push(PartitionedSymbol {
                id: format!("{}::{name}", m.rel_path), name, source_file: m.rel_path.clone(),
                kind: SymbolKind::Statement, exported: true, is_async: false, params: Vec::new(),
                return_vuro_type: "()".into(), tier: CompatTier::TierCDynamic, local_tier: CompatTier::TierCDynamic,
                allocates: false, webabi_effect_mask: 0, v14_effects: EffectRow::PURE, pkg_effects: EffectSet::PURE,
                effect_labels: BTreeSet::from(["pure".into()]), secure_context_required: false,
                opcodes: Vec::new(), callees: BTreeSet::new(), bridged_tier_c_callees: BTreeSet::new(),
                reasons, raw_source: m.source.clone(), requires_sloppy_quarantine: true,
                vuro_body_hint: vec!["// quarantined unparsed/sloppy module".into()],
                span_start: 0, raw_calls: BTreeSet::new(), opcode_map: BTreeMap::new(),
            });
        }
    }
}

fn collect_item_names(
    item: &ModuleItem, rel_path: &str, known_files: &BTreeSet<String>,
    imports: &mut Vec<ModuleImportEdge>, file_imports: &mut BTreeSet<String>, top_names: &mut BTreeSet<String>,
) {
    let mut add_edge = |spec: &str, local: &str, imported: &str, resolved: &Option<String>| {
        file_imports.insert(local.into());
        imports.push(ModuleImportEdge {
            from_file: rel_path.into(), specifier: spec.into(), local_name: local.into(),
            imported_name: imported.into(), resolved_file: resolved.clone(),
        });
    };
    match item {
        ModuleItem::Import(imp) if !imp.is_type => {
            let resolved = resolve_rel_module(rel_path, &imp.source, known_files);
            if let Some(d) = &imp.default_binding { add_edge(&imp.source, d, "default", &resolved); }
            if let Some(ns) = &imp.namespace { add_edge(&imp.source, ns, "*", &resolved); }
            for sp in imp.named.iter().filter(|s| !s.is_type) { add_edge(&imp.source, &sp.local, &sp.imported, &resolved); }
        }
        ModuleItem::ExportNamed { is_type: false, decl: Some(d), .. } => collect_stmt_top_name(d, top_names),
        ModuleItem::ExportDefault { value, .. } => {
            let n = match value {
                ExportDefaultValue::Fn(f) => f.name.as_deref().unwrap_or("default"),
                ExportDefaultValue::Class(c) => c.name.as_deref().unwrap_or("default"),
                ExportDefaultValue::Expr(_) => "default",
            };
            top_names.insert(n.into());
        }
        ModuleItem::Stmt(s) => collect_stmt_top_name(s, top_names),
        _ => {}
    }
}

fn collect_stmt_top_name(stmt: &Stmt, out: &mut BTreeSet<String>) {
    match stmt {
        Stmt::FnDecl(f) => if let Some(n) = &f.name { out.insert(n.clone()); },
        Stmt::ClassDecl(c) => if let Some(n) = &c.name { out.insert(n.clone()); },
        Stmt::EnumDecl { name, .. } => { out.insert(name.clone()); }
        Stmt::VarDecl { decls, .. } => for d in decls { collect_pat_names(&d.pat, out); },
        _ => {}
    }
}

fn collect_pat_names(pat: &Pattern, out: &mut BTreeSet<String>) {
    match pat {
        Pattern::Ident(s, _) => { out.insert(s.clone()); }
        Pattern::Array(xs, _) => xs.iter().flatten().for_each(|p| collect_pat_names(p, out)),
        Pattern::Object(ps, _) => for pr in ps {
            match pr { ObjPatProp::KeyValue { value: p, .. } | ObjPatProp::Rest(p, _) => collect_pat_names(p, out) }
        },
        Pattern::Rest(p, _) | Pattern::Assign { left: p, .. } => collect_pat_names(p, out),
    }
}

struct ModCtx<'a> {
    rel_path: &'a str, source: &'a str, webabi: &'a WebAbiIndex, ambient: &'a AmbientIndex,
    report: &'a AnalysisReport, file_imports: &'a BTreeSet<String>, top_names: &'a BTreeSet<String>,
    type_decls: &'a mut Vec<String>, imports: &'a mut Vec<ModuleImportEdge>,
    known_files: &'a BTreeSet<String>, vuroui_jsx_nodes: &'a mut usize, anon_idx: &'a mut usize,
}

impl<'a> ModCtx<'a> {
    fn slice(&self, span: Span) -> String {
        let s = span.start.min(self.source.len());
        let raw = self.source[s..span.end.min(self.source.len()).max(s)].trim();
        trim_to_single_decl(raw).to_string()
    }
    fn next_anon(&mut self, prefix: &str) -> String { *self.anon_idx += 1; format!("{prefix}_{}", *self.anon_idx) }

    fn lower_module_item(&mut self, item: &ModuleItem, out: &mut Vec<PartitionedSymbol>) {
        let rel = self.rel_path;
        match item {
            ModuleItem::ExportNamed { is_type: false, decl: Some(stmt), span, .. } => self.lower_stmt(stmt, true, Some(*span), out),
            ModuleItem::ExportDefault { value, span } => match value {
                ExportDefaultValue::Fn(f) if !f.declare => out.push(self.analyze_fn(f.name.as_deref().unwrap_or("defaultExport"), f, true, *span)),
                ExportDefaultValue::Class(c) if !c.declare => out.push(self.analyze_class(c.name.as_deref().unwrap_or("DefaultClass"), c, true, *span)),
                ExportDefaultValue::Expr(expr) => {
                    let raw = self.slice(*span);
                    let mut a = self.new_analyzer();
                    a.visit_expr(expr);
                    out.push(a.finish(rel, "defaultExport".into(), SymbolKind::Statement, true, false, Vec::new(), "()".into(), raw, span.start, vec!["// default export".into()]));
                }
                _ => {}
            },
            ModuleItem::Stmt(stmt) => self.lower_stmt(stmt, false, None, out),
            _ => {}
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt, exported: bool, outer: Option<Span>, out: &mut Vec<PartitionedSymbol>) {
        let rel = self.rel_path;
        match stmt {
            Stmt::Empty(_) | Stmt::NamespaceDecl { declare: true, .. } | Stmt::VarDecl { declare: true, .. } => {}
            Stmt::InterfaceDecl { name, members, .. } => {
                let fs: Vec<String> = members.iter().filter_map(|m| match m {
                    TypeMember::Property { key, ty, .. } => key.static_name().map(|k| format!("{}: {}", to_vuro_ident(k), type_ann_to_vuro(ty).0)),
                    _ => None,
                }).collect();
                self.type_decls.push(format!("// from {rel}\nstruct {name} {{ {} }}", fs.join(", ")));
            }
            Stmt::TypeAlias { name, ty, .. } => self.type_decls.push(format!("// from {rel}\ntype {name} = {};", type_ann_to_vuro(ty).0)),
            Stmt::EnumDecl { name, members, .. } => {
                let ms: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
                self.type_decls.push(format!("// from {rel}\nenum {name} {{ {} }}", ms.join(", ")));
            }
            Stmt::NamespaceDecl { name, body, .. } => {
                self.type_decls.push(format!("// namespace {name} ({} items)", body.len()));
                for sub in body { self.lower_module_item(sub, out); }
            }
            Stmt::FnDecl(f) if !f.declare => {
                let n = f.name.clone().unwrap_or_else(|| self.next_anon("fn"));
                out.push(self.analyze_fn(&n, f, exported, outer.unwrap_or(f.span)));
            }
            Stmt::ClassDecl(c) if !c.declare => {
                let n = c.name.clone().unwrap_or_else(|| self.next_anon("Class"));
                out.push(self.analyze_class(&n, c, exported, outer.unwrap_or(c.span)));
            }
            Stmt::VarDecl { decls, span, .. } => {
                let raw = self.slice(outer.unwrap_or(*span));
                for d in decls {
                    let name = match &d.pat { Pattern::Ident(s, _) => s.clone(), _ => self.next_anon("binding") };
                    if let Some(Expr::Call { callee, args, is_new: false, .. }) = &d.init {
                        if matches!(callee.as_ref(), Expr::Ident(c, _) if c == "require") {
                            if let Some(Expr::Str(spec, _)) = args.first() {
                                let resolved = resolve_rel_module(rel, spec, self.known_files);
                                self.imports.push(ModuleImportEdge { from_file: rel.into(), specifier: spec.clone(), local_name: name, imported_name: "default".into(), resolved_file: resolved });
                                continue;
                            }
                        }
                    }
                    match &d.init {
                        Some(Expr::Arrow { is_async, params, ret_type, body, .. }) => {
                            let mut a = self.new_analyzer();
                            let pspecs = a.bind_params(params);
                            let ret_ty = a.resolve_ret_type(&name, ret_type.as_deref());
                            match body { ArrowBody::Block(b) => a.visit_block(b), ArrowBody::Expr(e) => { a.visit_expr(e); } }
                            out.push(a.finish(rel, name, SymbolKind::ConstFn, exported, *is_async, pspecs, ret_ty, raw.clone(), d.span.start, vec![format!("// arrow from {rel}")]));
                        }
                        Some(Expr::FnExpr(f)) => out.push(self.analyze_fn(&name, f, exported, outer.unwrap_or(*span))),
                        _ => {
                            let mut a = self.new_analyzer();
                            if let Some(ty) = &d.ty { a.inspect_type_ann(ty, "variable annotation"); }
                            if let Some(init) = &d.init { a.visit_expr(init); }
                            let ret_ty = d.ty.as_ref().map(|t| type_ann_to_vuro(t).0).unwrap_or_else(|| "f64".into());
                            out.push(a.finish(rel, name, SymbolKind::VarStmt, exported, false, Vec::new(), ret_ty, raw.clone(), d.span.start, vec!["// module binding".into()]));
                        }
                    }
                }
            }
            Stmt::Expr(expr, span) => {
                if is_cjs_export_assign(expr) {
                    let mut a = self.new_analyzer();
                    if let Expr::Assign { right, .. } = expr { a.visit_expr(right); }
                    if a.reasons.is_empty() && a.opcode_map.is_empty() && a.webabi_effect_mask == 0 { return; }
                }
                let (raw, name) = (self.slice(outer.unwrap_or(*span)), self.next_anon("stmt"));
                let mut a = self.new_analyzer();
                a.visit_stmt(stmt);
                out.push(a.finish(rel, name, SymbolKind::Statement, exported, false, Vec::new(), "()".into(), raw, span.start, vec!["// top-level statement".into()]));
            }
            Stmt::FnDecl(_) | Stmt::ClassDecl(_) => {}
            other => {
                let (raw, name) = (self.source.trim().to_string(), self.next_anon("stmt"));
                let mut a = self.new_analyzer();
                a.visit_stmt(other);
                out.push(a.finish(rel, name, SymbolKind::Statement, exported, false, Vec::new(), "()".into(), raw, 0, vec!["// top-level control stmt".into()]));
            }
        }
    }

    fn analyze_fn(&mut self, name: &str, f: &FnDecl, exported: bool, raw_span: Span) -> PartitionedSymbol {
        let (rel, raw) = (self.rel_path, self.slice(raw_span));
        let mut a = self.new_analyzer();
        if f.is_generator { push_reason(&mut a.reasons, "DYN_GENERATOR", format!("generator `{name}` suspends stack frame"), "rewrite as explicit state struct with `next()`"); }
        let pspecs = a.bind_params(&f.params);
        let ret_ty = a.resolve_ret_type(name, f.ret_type.as_deref());
        let mut hint = Vec::new();
        if let Some(body) = &f.body {
            a.visit_block(body);
            hint.extend(body.stmts.iter().take(4).map(summarize_stmt_vuro));
            if body.stmts.len() > 4 { hint.push(format!("// ... ({} total statements)", body.stmts.len())); }
        }
        a.finish(rel, name.into(), SymbolKind::Function, exported, f.is_async, pspecs, ret_ty, raw, raw_span.start, hint)
    }

    fn analyze_class(&mut self, name: &str, c: &ClassDecl, exported: bool, raw_span: Span) -> PartitionedSymbol {
        let (rel, raw) = (self.rel_path, self.slice(raw_span));
        let mut a = self.new_analyzer();
        if !c.decorators.is_empty() { push_reason(&mut a.reasons, "DYN_DECORATOR", format!("class `{name}` has decorators"), "inline decorator as explicit factory helper"); }
        if let Some((base, _)) = &c.extends { a.visit_expr(base); }
        let mut methods = Vec::new();
        for member in &c.members {
            match member {
                ClassMember::Field { decorators, ty, init, key, .. } => {
                    if !decorators.is_empty() { push_reason(&mut a.reasons, "DYN_DECORATOR", "field decorator", "remove decorator"); }
                    if let PropKey::Computed(e) = key { a.visit_expr(e); }
                    if let Some(t) = ty { a.inspect_type_ann(t, "class field"); }
                    if let Some(e) = init { a.visit_expr(e); }
                }
                ClassMember::Method { decorators, is_generator, key, params, ret_type, body, .. } => {
                    if let Some(mn) = key.static_name() { methods.push(mn.to_string()); }
                    if !decorators.is_empty() { push_reason(&mut a.reasons, "DYN_DECORATOR", "method decorator", "remove decorator"); }
                    if *is_generator { push_reason(&mut a.reasons, "DYN_GENERATOR", "generator method", "return explicit iterator struct"); }
                    if let PropKey::Computed(e) = key { a.visit_expr(e); }
                    a.push_scope(); a.bind_params(params);
                    if let Some(rt) = ret_type { a.inspect_type_ann(rt, "method return"); }
                    if let Some(b) = body { a.visit_block(b); }
                    a.pop_scope();
                }
                ClassMember::StaticBlock(b, _) => a.visit_block(b),
                ClassMember::IndexSig(_) => {}
            }
        }
        a.finish(rel, name.into(), SymbolKind::Class, exported, false, Vec::new(), name.into(), raw, raw_span.start, vec![format!("// class {name} methods: [{}]", methods.join(", "))])
    }

    fn new_analyzer(&mut self) -> BodyAnalyzer<'_> {
        BodyAnalyzer {
            webabi: self.webabi, ambient: self.ambient, report: self.report,
            file_imports: self.file_imports, top_names: self.top_names, vuroui_jsx_nodes: self.vuroui_jsx_nodes,
            scopes: vec![BTreeSet::new()], iface_scopes: vec![BTreeMap::new()], unknown_params: BTreeSet::new(),
            allocates: false, webabi_effect_mask: 0, secure_context_required: false,
            opcode_map: BTreeMap::new(), raw_calls: BTreeSet::new(), reasons: Vec::new(),
        }
    }
}

struct BodyAnalyzer<'a> {
    webabi: &'a WebAbiIndex, ambient: &'a AmbientIndex, report: &'a AnalysisReport,
    file_imports: &'a BTreeSet<String>, top_names: &'a BTreeSet<String>, vuroui_jsx_nodes: &'a mut usize,
    scopes: Vec<BTreeSet<String>>, iface_scopes: Vec<BTreeMap<String, String>>, unknown_params: BTreeSet<String>,
    allocates: bool, webabi_effect_mask: u32, secure_context_required: bool,
    opcode_map: BTreeMap<u32, ResolvedOpcodeRef>, raw_calls: BTreeSet<String>, reasons: Vec<DynamicReason>,
}

impl<'a> BodyAnalyzer<'a> {
    fn push_scope(&mut self) { self.scopes.push(BTreeSet::new()); self.iface_scopes.push(BTreeMap::new()); }
    fn pop_scope(&mut self) { if self.scopes.len() > 1 { self.scopes.pop(); self.iface_scopes.pop(); } }
    fn bind_local(&mut self, name: &str, iface: Option<String>) {
        if let Some(s) = self.scopes.last_mut() { s.insert(name.into()); }
        if let Some(ifn) = iface { if let Some(m) = self.iface_scopes.last_mut() { m.insert(name.into(), ifn); } }
    }
    fn bind_pat(&mut self, pat: &Pattern, iface: Option<String>) {
        let mut names = BTreeSet::new();
        collect_pat_names(pat, &mut names);
        for n in names { self.bind_local(&n, iface.clone()); }
    }
    fn is_local(&self, name: &str) -> bool { self.scopes.iter().rev().any(|s| s.contains(name)) }
    fn lookup_iface(&self, name: &str) -> Option<String> { self.iface_scopes.iter().rev().find_map(|m| m.get(name).cloned()) }

    fn record_ops(&mut self, indices: &[usize]) {
        for &idx in indices {
            let e = self.webabi.entry(idx);
            self.webabi_effect_mask |= e.effect_mask;
            self.secure_context_required |= e.secure_context;
            self.opcode_map.entry(e.opcode).or_insert_with(|| ResolvedOpcodeRef {
                opcode: e.opcode, domain: e.domain.clone(), iface: e.iface.clone(), member: e.member.clone(),
                symbol: e.symbol.clone(), effect_mask: e.effect_mask, secure_context: e.secure_context,
            });
        }
    }

    fn record_iface_type(&mut self, name: &str) -> Option<String> {
        let (mask, sc) = self.webabi.interface_effect_and_secure(name)?;
        self.webabi_effect_mask |= mask; self.secure_context_required |= sc;
        Some(name.into())
    }

    fn bind_params(&mut self, params: &[Param]) -> Vec<ParamSpec> {
        params.iter().enumerate().map(|(i, p)| {
            let pname = match &p.pat { Pattern::Ident(s, _) => s.clone(), _ => format!("arg{i}") };
            let mut iface_opt = None;
            let (vuro_type, is_typed_array, ts_type) = if let Some(ty) = &p.ty {
                self.inspect_type_ann(ty, &format!("parameter `{pname}`"));
                if let TypeAnn::Ref { name, .. } = ty { iface_opt = self.record_iface_type(name); }
                if matches!(ty, TypeAnn::Primitive(PrimType::Unknown)) { self.unknown_params.insert(pname.clone()); }
                let (vt, ta) = type_ann_to_vuro(ty);
                (vt, ta, type_ann_label(ty))
            } else { ("f64".into(), false, "inferred".into()) };
            self.bind_pat(&p.pat, iface_opt);
            if let Some(def) = &p.default { self.visit_expr(def); }
            ParamSpec { name: to_vuro_ident(&pname), ts_type, vuro_type, is_typed_array }
        }).collect()
    }

    fn resolve_ret_type(&mut self, fn_name: &str, ann: Option<&TypeAnn>) -> String {
        if let Some(ty) = ann { self.inspect_type_ann(ty, "return type"); return type_ann_to_vuro(ty).0; }
        self.report.fn_returns.get(fn_name).and_then(to_vuro_ty).map(|t| t.to_string()).unwrap_or_else(|| "f64".into())
    }

    fn inspect_type_ann(&mut self, ty: &TypeAnn, ctx: &str) {
        match ty {
            TypeAnn::Primitive(PrimType::Any) => push_reason(&mut self.reasons, "DYN_ANY_META", format!("explicit `any` in {ctx} defeats static zero-GC lowering"), "replace `any` with a concrete primitive, interface, or union"),
            TypeAnn::Array(t) | TypeAnn::Readonly(t) | TypeAnn::Paren(t) => self.inspect_type_ann(t, ctx),
            TypeAnn::Union(xs) | TypeAnn::Intersection(xs) => xs.iter().for_each(|x| self.inspect_type_ann(x, ctx)),
            TypeAnn::Ref { name, args } => { self.record_iface_type(name); args.iter().for_each(|a| self.inspect_type_ann(a, ctx)); }
            TypeAnn::Tuple(es) => es.iter().for_each(|e| self.inspect_type_ann(&e.ty, ctx)),
            TypeAnn::Function { params, ret, .. } => { params.iter().for_each(|p| self.inspect_type_ann(&p.ty, ctx)); self.inspect_type_ann(ret, ctx); }
            _ => {}
        }
    }

    fn visit_block(&mut self, block: &Block) {
        self.push_scope();
        for st in &block.stmts { self.visit_stmt(st); }
        self.pop_scope();
    }

    fn visit_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::VarDecl { decls, .. } => for d in decls {
                let mut iface = d.ty.as_ref().and_then(|ty| {
                    self.inspect_type_ann(ty, "local variable");
                    match ty { TypeAnn::Ref { name, .. } if self.webabi.has_interface(name) => Some(name.clone()), _ => None }
                });
                if let Some(init) = &d.init { let inf = self.visit_expr(init); if iface.is_none() { iface = inf; } }
                self.bind_pat(&d.pat, iface);
            },
            Stmt::FnDecl(f) => {
                if let Some(n) = &f.name { self.bind_local(n, None); }
                self.allocates = true;
                if f.is_generator { push_reason(&mut self.reasons, "DYN_GENERATOR", "nested generator function", "use explicit iterator state"); }
                self.push_scope(); self.bind_params(&f.params);
                if let Some(b) = &f.body { self.visit_block(b); }
                self.pop_scope();
            }
            Stmt::ClassDecl(c) => {
                if let Some(n) = &c.name { self.bind_local(n, None); }
                self.allocates = true;
                if !c.decorators.is_empty() { push_reason(&mut self.reasons, "DYN_DECORATOR", "nested class decorator", "inline decorator helper"); }
            }
            Stmt::Block(b) => self.visit_block(b),
            Stmt::If { cond, then_branch, else_branch, .. } => {
                self.visit_expr(cond); self.visit_stmt(then_branch);
                if let Some(e) = else_branch { self.visit_stmt(e); }
            }
            Stmt::Switch { disc, cases, .. } => {
                self.visit_expr(disc);
                for c in cases { if let Some(t) = &c.test { self.visit_expr(t); } c.stmts.iter().for_each(|s| self.visit_stmt(s)); }
            }
            Stmt::For { init, cond, update, body, .. } => {
                self.push_scope();
                match init {
                    Some(ForInit::Var(_, ds)) => for d in ds { let ifc = d.init.as_ref().and_then(|e| self.visit_expr(e)); self.bind_pat(&d.pat, ifc); },
                    Some(ForInit::Expr(e)) => { self.visit_expr(e); }
                    None => {}
                }
                if let Some(c) = cond { self.visit_expr(c); }
                if let Some(u) = update { self.visit_expr(u); }
                self.visit_stmt(body); self.pop_scope();
            }
            Stmt::ForOf { left, right, body, .. } => { self.visit_expr(right); self.push_scope(); self.bind_for_head(left); self.visit_stmt(body); self.pop_scope(); }
            Stmt::ForIn { left, right, body, .. } => {
                push_reason(&mut self.reasons, "DYN_FOR_IN", "`for..in` traverses prototype chain dynamically", "iterate `Object.keys(obj)` via `for..of`");
                self.visit_expr(right); self.push_scope(); self.bind_for_head(left); self.visit_stmt(body); self.pop_scope();
            }
            Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => { self.visit_expr(cond); self.visit_stmt(body); }
            Stmt::Try { block, catch, finally, .. } => {
                self.visit_block(block);
                if let Some(c) = catch { self.push_scope(); if let Some(p) = &c.param { self.bind_pat(p, None); } self.visit_block(&c.body); self.pop_scope(); }
                if let Some(f) = finally { self.visit_block(f); }
            }
            Stmt::Return(Some(e), _) | Stmt::Throw(e, _) | Stmt::Expr(e, _) => { self.visit_expr(e); }
            Stmt::Labeled { body, .. } => self.visit_stmt(body),
            _ => {}
        }
    }

    fn bind_for_head(&mut self, head: &ForHead) {
        match head { ForHead::Var(_, pat, _) => self.bind_pat(pat, None), ForHead::Expr(e) => { self.visit_expr(e); } }
    }

    fn visit_jsx_children(&mut self, children: &[JsxChild]) {
        for ch in children {
            match ch {
                JsxChild::Expr(Some(e)) => { self.visit_expr(e); }
                JsxChild::Element(sub) => { self.visit_expr(&Expr::JsxElement(sub.clone())); }
                _ => {}
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Ident(name, span) => self.resolve_ident(name, *span),
            Expr::Array(items, _) => { self.allocates = true; items.iter().flatten().for_each(|e| { self.visit_expr(e); }); None }
            Expr::Object(props, _) => {
                self.allocates = true;
                for p in props {
                    match p {
                        ObjProp::KeyValue { key, value, .. } => {
                            if key.static_name() == Some("__proto__") { push_reason(&mut self.reasons, "DYN_PROTO_MUTATION", "`__proto__` literal mutates prototype", "construct fixed-shape record"); }
                            if let PropKey::Computed(e) = key { self.visit_expr(e); }
                            self.visit_expr(value);
                        }
                        ObjProp::Method { params, body, .. } => { self.push_scope(); self.bind_params(params); self.visit_block(body); self.pop_scope(); }
                        ObjProp::Spread(e, _) => { self.visit_expr(e); }
                    }
                }
                None
            }
            Expr::Template { exprs, .. } => { if !exprs.is_empty() { self.allocates = true; } exprs.iter().for_each(|e| { self.visit_expr(e); }); None }
            Expr::TaggedTemplate { tag, exprs, .. } => { self.allocates = true; self.visit_expr(tag); exprs.iter().for_each(|e| { self.visit_expr(e); }); None }
            Expr::Regex { .. } => { self.allocates = true; None }
            Expr::Unary { op, arg, .. } => {
                if *op == UnaryOp::Delete { push_reason(&mut self.reasons, "DYN_DELETE_PROP", "`delete` mutates object shape dynamically", "use `Option<T>` sentinel or `Map.delete(k)`"); }
                if matches!(op, UnaryOp::Yield | UnaryOp::YieldDelegate) { push_reason(&mut self.reasons, "DYN_GENERATOR", "`yield` suspends frame dynamically", "use explicit state machine enum"); }
                let inner = self.visit_expr(arg);
                (*op == UnaryOp::Await).then_some(inner).flatten()
            }
            Expr::Binary { op, left, right, .. } => {
                let l = self.visit_expr(left); self.visit_expr(right);
                if *op == BinaryOp::Add && (matches!(left.as_ref(), Expr::Str(_, _)) || matches!(right.as_ref(), Expr::Str(_, _))) { self.allocates = true; }
                l.filter(|_| matches!(op, BinaryOp::Nullish | BinaryOp::Or))
            }
            Expr::Assign { left, right, .. } => {
                if let Expr::Member { object, prop: MemberProp::Ident(m), .. } = left.as_ref() {
                    if m == "__proto__" || m == "prototype" { push_reason(&mut self.reasons, "DYN_PROTO_MUTATION", format!("assignment to `.{m}` mutates prototype"), "use static classes or pure helpers"); }
                    if let Some(ifn) = self.visit_expr(object) {
                        if let Some(hit) = self.webabi.resolve_member_step(&ifn, m, None, true) { self.record_ops(&hit.opcodes); }
                    }
                } else { self.visit_expr(left); }
                self.visit_expr(right)
            }
            Expr::Ternary { cond, then_expr, else_expr, .. } => { self.visit_expr(cond); self.visit_expr(then_expr).or_else(|| self.visit_expr(else_expr)) }
            Expr::Member { object, prop, .. } => self.visit_member(object, prop, None),
            Expr::Call { callee, args, is_new, .. } => self.visit_call(callee, args, *is_new),
            Expr::Arrow { params, ret_type, body, .. } => {
                self.allocates = true; self.push_scope(); self.bind_params(params);
                if let Some(rt) = ret_type { self.inspect_type_ann(rt, "arrow return"); }
                match body { ArrowBody::Block(b) => self.visit_block(b), ArrowBody::Expr(e) => { self.visit_expr(e); } }
                self.pop_scope(); None
            }
            Expr::FnExpr(f) => {
                self.allocates = true; self.push_scope();
                if let Some(n) = &f.name { self.bind_local(n, None); }
                self.bind_params(&f.params);
                if let Some(b) = &f.body { self.visit_block(b); }
                self.pop_scope(); None
            }
            Expr::ClassExpr(c) => { self.allocates = true; if !c.decorators.is_empty() { push_reason(&mut self.reasons, "DYN_DECORATOR", "class expr decorator", "inline decorator"); } None }
            Expr::As { expr, ty, .. } | Expr::Satisfies { expr, ty, .. } => {
                self.inspect_type_ann(ty, "type assertion");
                let inner = self.visit_expr(expr);
                if let TypeAnn::Ref { name, .. } = &**ty { if self.webabi.has_interface(name) { return Some(name.clone()); } }
                inner
            }
            Expr::NonNull { expr, .. } | Expr::Paren(expr, _) | Expr::Spread(expr, _) => self.visit_expr(expr),
            Expr::JsxElement(el) => {
                self.webabi_effect_mask |= EFFECT_DOM; self.allocates = true;
                let _ = map_jsx_widget(&el.name); *self.vuroui_jsx_nodes += 1;
                for attr in &el.attrs {
                    match attr {
                        JsxAttr::Named { value: Some(JsxAttrValue::Expr(e)), .. } | JsxAttr::Spread(e, _) => { self.visit_expr(e); }
                        JsxAttr::Named { value: Some(JsxAttrValue::Element(ch)), .. } => { self.visit_expr(&Expr::JsxElement((**ch).clone())); }
                        _ => {}
                    }
                }
                self.visit_jsx_children(&el.children); None
            }
            Expr::JsxFragment { children, .. } => { self.webabi_effect_mask |= EFFECT_DOM; self.allocates = true; *self.vuroui_jsx_nodes += 1; self.visit_jsx_children(children); None }
            _ => None,
        }
    }

    fn visit_member(&mut self, object: &Expr, prop: &MemberProp, first_str: Option<&str>) -> Option<String> {
        if let Expr::Ident(obj, _) = object {
            if self.unknown_params.contains(obj) && !self.is_narrowed(object.span()) {
                push_reason(&mut self.reasons, "DYN_ANY_META", format!("unnarrowed `unknown` member access on `{obj}`"), "narrow with `typeof`/`instanceof` first");
            }
            if obj == "Object" {
                if let MemberProp::Ident(m) = prop {
                    if matches!(m.as_str(), "setPrototypeOf" | "defineProperty" | "defineProperties") {
                        push_reason(&mut self.reasons, "DYN_PROTO_MUTATION", format!("`Object.{m}` mutates prototype/descriptors"), "use fixed fields at object creation");
                    }
                    if matches!(m.as_str(), "keys" | "values" | "entries" | "assign" | "fromEntries") { self.allocates = true; }
                }
            }
        }
        let recv = self.visit_expr(object);
        match prop {
            MemberProp::Ident(m) => {
                if m == "__proto__" { push_reason(&mut self.reasons, "DYN_PROTO_MUTATION", "reads mutable `__proto__`", "avoid prototype traversal"); }
                if matches!(m.as_str(), "map" | "filter" | "slice" | "concat" | "flat" | "flatMap" | "split" | "join" | "toSorted" | "toReversed") { self.allocates = true; }
                let hit = self.webabi.resolve_member_step(recv.as_deref()?, m, first_str, false)?;
                self.record_ops(&hit.opcodes); hit.result_iface
            }
            MemberProp::Computed(idx) => { self.visit_expr(idx); None }
            MemberProp::Private(_) => None,
        }
    }

    fn visit_call(&mut self, callee: &Expr, args: &[Expr], is_new: bool) -> Option<String> {
        let first_str = match args.first() { Some(Expr::Str(s, _)) => Some(s.as_str()), _ => None };
        for arg in args { self.visit_expr(arg); }
        if is_new {
            self.allocates = true;
            if let Expr::Ident(name, _) = callee {
                if name == "Function" { push_reason(&mut self.reasons, "DYN_NEW_FUNCTION", "`new Function(...)` compiles code at runtime", "use static closure or dispatch table"); return None; }
                if name == "Proxy" { push_reason(&mut self.reasons, "DYN_PROXY", "`new Proxy(...)` intercepts object traps dynamically", "use wrapper struct or reactive `Signal<T>`"); return None; }
                if let Some(hit) = self.webabi.resolve_constructor(name) { self.record_ops(&hit.opcodes); return hit.result_iface; }
            }
        }
        match callee {
            Expr::Ident(name, span) if name == "import" => {
                let _ = span; push_reason(&mut self.reasons, "DYN_DYNAMIC_IMPORT", "dynamic `import(expr)` loads modules at runtime", "hoist to static top-level ES import"); None
            }
            Expr::Ident(name, _) if name == "require" => {
                if first_str.is_none() { push_reason(&mut self.reasons, "DYN_DYNAMIC_IMPORT", "dynamic `require(expr)` specifier", "use static literal ES import"); }
                None
            }
            Expr::Ident(name, span) if self.unknown_params.contains(name) && !self.is_narrowed(*span) => {
                push_reason(&mut self.reasons, "DYN_ANY_META", format!("calling unnarrowed `unknown` value `{name}`"), "annotate parameter with concrete function type"); None
            }
            Expr::Ident(name, span) => self.resolve_ident(name, *span),
            Expr::Member { object, prop, .. } => {
                if let (Expr::Ident(ns, _), MemberProp::Ident(m)) = (object.as_ref(), prop) {
                    if self.file_imports.contains(ns) { self.raw_calls.insert(format!("{ns}.{m}")); }
                }
                self.visit_member(object, prop, first_str)
            }
            other => self.visit_expr(other),
        }
    }

    fn resolve_ident(&mut self, name: &str, span: Span) -> Option<String> {
        let dyn_hit = match name {
            "eval" => Some(("DYN_EVAL", "direct/indirect `eval` breaks lexical scoping", "replace with strict parser or tagged AST evaluator")),
            "Function" => Some(("DYN_NEW_FUNCTION", "`Function(...)` builds code strings dynamically", "replace with static dispatch table")),
            "Proxy" => Some(("DYN_PROXY", "`Proxy` intercepts runtime property traps", "replace with explicit wrapper or `Signal<T>`")),
            "Reflect" => Some(("DYN_REFLECT", "`Reflect` performs dynamic meta-object operations", "use direct static property/method access")),
            "arguments" => Some(("DYN_ARGUMENTS", "implicit `arguments` object is untyped", "use typed rest parameters `(...args: T[])`")),
            _ => None,
        };
        if let Some((code, d, h)) = dyn_hit { push_reason(&mut self.reasons, code, d, h); return None; }
        if self.is_local(name) { return self.lookup_iface(name); }
        if self.top_names.contains(name) || self.file_imports.contains(name) { self.raw_calls.insert(name.into()); return None; }
        if let Some(hit) = self.webabi.resolve_bare_global(name) { self.record_ops(&hit.opcodes); return hit.result_iface; }
        if is_pure_ecmascript_builtin(name) { return None; }
        if let Some(sym) = self.ambient.globals.get(name) {
            return match classify_tier(&sym.ty) {
                CompatTier::TierAPure => None,
                CompatTier::TierBWebAbi => {
                    if let TsType::Named(ifn, _) = &sym.ty { if let Some(r) = self.record_iface_type(ifn) { return Some(r); } }
                    self.webabi_effect_mask |= EFFECT_DOM; None
                }
                CompatTier::TierCDynamic => { push_reason(&mut self.reasons, "DYN_ANY_META", format!("ambient global `{name}` is dynamic"), "narrow declaration in `.d.ts`"); None }
            };
        }
        if self.report.expr_types.get(&(span.start, span.end)).is_some_and(|t| classify_tier(t) == CompatTier::TierAPure && !matches!(t, TsType::Never)) {
            return None;
        }
        push_reason(&mut self.reasons, "DYN_UNMAPPED_GLOBAL", format!("unmapped host global `{name}`"), "pass as parameter, declare in `.d.ts`, or isolate in Tier C");
        None
    }

    fn is_narrowed(&self, span: Span) -> bool {
        self.report.expr_types.get(&(span.start, span.end)).is_some_and(|t| classify_tier(t) != CompatTier::TierCDynamic)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(self, rel: &str, name: String, kind: SymbolKind, exported: bool, is_async: bool, params: Vec<ParamSpec>, return_vuro_type: String, raw_source: String, span_start: usize, vuro_body_hint: Vec<String>) -> PartitionedSymbol {
        let local_tier = if !self.reasons.is_empty() { CompatTier::TierCDynamic } else if !self.opcode_map.is_empty() || self.webabi_effect_mask != 0 { CompatTier::TierBWebAbi } else { CompatTier::TierAPure };
        PartitionedSymbol {
            id: format!("{rel}::{name}"), name, source_file: rel.into(), kind, exported, is_async, params, return_vuro_type,
            tier: local_tier, local_tier, allocates: self.allocates, webabi_effect_mask: self.webabi_effect_mask,
            v14_effects: EffectRow::PURE, pkg_effects: EffectSet::PURE, effect_labels: BTreeSet::new(),
            secure_context_required: self.secure_context_required, opcodes: Vec::new(), callees: BTreeSet::new(),
            bridged_tier_c_callees: BTreeSet::new(), reasons: self.reasons, raw_source, requires_sloppy_quarantine: false,
            vuro_body_hint, span_start, raw_calls: self.raw_calls, opcode_map: self.opcode_map,
        }
    }
}

fn resolve_call_edges(imports: &[ModuleImportEdge], symbols: &mut [PartitionedSymbol]) {
    let ids: BTreeSet<String> = symbols.iter().map(|s| s.id.clone()).collect();
    let defaults: BTreeMap<String, String> = symbols.iter().filter(|s| s.exported && s.name == "defaultExport").map(|s| (s.source_file.clone(), s.id.clone())).collect();
    let imap: BTreeMap<(String, String), (String, String)> = imports.iter()
        .filter_map(|e| e.resolved_file.as_ref().map(|tf| ((e.from_file.clone(), e.local_name.clone()), (tf.clone(), e.imported_name.clone()))))
        .collect();
    for sym in symbols.iter_mut() {
        for raw in &sym.raw_calls {
            let same = format!("{}::{raw}", sym.source_file);
            if ids.contains(&same) { if same != sym.id { sym.callees.insert(same); } continue; }
            let cand = if let Some((ns, m)) = raw.split_once('.') {
                imap.get(&(sym.source_file.clone(), ns.into())).filter(|(_, n)| n == "*" || n == "default").map(|(tf, _)| format!("{tf}::{m}"))
            } else {
                imap.get(&(sym.source_file.clone(), raw.clone())).map(|(tf, n)| {
                    if n == "default" { defaults.get(tf).cloned().unwrap_or_else(|| format!("{tf}::{raw}")) } else { format!("{tf}::{n}") }
                })
            };
            if let Some(c) = cand.filter(|c| ids.contains(c)) { sym.callees.insert(c); }
        }
    }
}

fn propagate_call_graph(symbols: &mut [PartitionedSymbol], policy: TierCBoundaryPolicy) {
    let idx_by_id: BTreeMap<String, usize> = symbols.iter().enumerate().map(|(i, s)| (s.id.clone(), i)).collect();
    loop {
        let mut changed = false;
        for i in 0..symbols.len() {
            let callees: Vec<usize> = symbols[i].callees.iter().filter_map(|id| idx_by_id.get(id).copied()).collect();
            for j in callees.into_iter().filter(|&j| j != i) {
                let (ct, ca, cm, cs, cn, cid) = (symbols[j].tier, symbols[j].allocates, symbols[j].webabi_effect_mask, symbols[j].secure_context_required, symbols[j].name.clone(), symbols[j].id.clone());
                let cops: Vec<(u32, ResolvedOpcodeRef)> = symbols[j].opcode_map.iter().map(|(&k, v)| (k, v.clone())).collect();
                let u = &mut symbols[i];
                if ca && !u.allocates { u.allocates = true; changed = true; }
                if (u.webabi_effect_mask | cm) != u.webabi_effect_mask { u.webabi_effect_mask |= cm; changed = true; }
                if cs && !u.secure_context_required { u.secure_context_required = true; changed = true; }
                for (k, v) in cops { if u.opcode_map.insert(k, v).is_none() { changed = true; } }
                match (ct, policy) {
                    (CompatTier::TierAPure, _) => {}
                    (CompatTier::TierBWebAbi, _) if u.tier == CompatTier::TierAPure => { u.tier = CompatTier::TierBWebAbi; changed = true; }
                    (CompatTier::TierBWebAbi, _) => {}
                    (CompatTier::TierCDynamic, TierCBoundaryPolicy::PromoteCallerToTierC) => {
                        if u.tier != CompatTier::TierCDynamic { u.tier = CompatTier::TierCDynamic; changed = true; }
                        let n = u.reasons.len();
                        push_reason(&mut u.reasons, "DYN_CALL_TIER_C", format!("calls Tier C dynamic symbol `{cn}`"), "migrate callee out of Tier C or enable `--bridge-tier-c`");
                        if u.reasons.len() != n { changed = true; }
                    }
                    (CompatTier::TierCDynamic, TierCBoundaryPolicy::BridgeMarshaled) => {
                        if u.tier == CompatTier::TierAPure { u.tier = CompatTier::TierBWebAbi; changed = true; }
                        if u.bridged_tier_c_callees.insert(cid) { changed = true; }
                    }
                }
            }
        }
        if !changed { break; }
    }
}

fn resolve_rel_module(from_file: &str, spec: &str, known: &BTreeSet<String>) -> Option<String> {
    if !spec.starts_with('.') { return None; }
    let base = Path::new(from_file).parent().and_then(|p| p.to_str()).unwrap_or("");
    let norm = normalize_path(&if base.is_empty() { spec.into() } else { format!("{base}/{spec}") });
    if known.contains(&norm) { return Some(norm); }
    for suf in [".ts", ".tsx", ".mts", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.mjs"] {
        let c = format!("{norm}{suf}");
        if known.contains(&c) { return Some(c); }
    }
    None
}

fn push_reason(reasons: &mut Vec<DynamicReason>, code: &'static str, detail: impl Into<String>, hint: impl Into<String>) {
    let detail = detail.into();
    if !reasons.iter().any(|r| r.code == code && r.detail == detail) {
        reasons.push(DynamicReason { code, detail, hint: hint.into() });
    }
}

fn is_cjs_export_assign(expr: &Expr) -> bool {
    let Expr::Assign { left, .. } = expr else { return false; };
    match left.as_ref() {
        Expr::Member { object, prop: MemberProp::Ident(m), .. } => matches!(object.as_ref(), Expr::Ident(o, _) if (o == "module" && m == "exports") || o == "exports"),
        Expr::Member { object, .. } => matches!(object.as_ref(), Expr::Member { object: inner, prop: MemberProp::Ident(m), .. } if matches!(inner.as_ref(), Expr::Ident(o, _) if o == "module") && m == "exports"),
        _ => false,
    }
}

fn is_pure_ecmascript_builtin(name: &str) -> bool {
    matches!(
        name,
        "undefined" | "NaN" | "Infinity" | "isNaN" | "isFinite" | "parseInt" | "parseFloat"
            | "encodeURI" | "encodeURIComponent" | "decodeURI" | "decodeURIComponent"
            | "Math" | "Number" | "Boolean" | "String" | "BigInt" | "Array" | "Object" | "JSON"
            | "Map" | "Set" | "WeakMap" | "WeakSet" | "Date" | "RegExp" | "Error" | "TypeError"
            | "RangeError" | "SyntaxError" | "URIError" | "Promise" | "Symbol"
            | "ArrayBuffer" | "SharedArrayBuffer" | "DataView" | "structuredClone"
            | "Int8Array" | "Uint8Array" | "Uint8ClampedArray" | "Int16Array" | "Uint16Array"
            | "Int32Array" | "Uint32Array" | "Float32Array" | "Float64Array"
            | "BigInt64Array" | "BigUint64Array" | "exports" | "module"
    )
}

fn map_jsx_widget(tag: &str) -> WidgetKind {
    match tag {
        "button" | "a" => WidgetKind::Button,
        "input" | "textarea" => WidgetKind::Input,
        "img" => WidgetKind::Image,
        "canvas" => WidgetKind::Canvas,
        "span" | "p" | "label" | "h1" | "h2" | "h3" | "h4" => WidgetKind::Text,
        _ => WidgetKind::Container,
    }
}

fn type_ann_to_vuro(ty: &TypeAnn) -> (String, bool) {
    match ty {
        TypeAnn::Primitive(p) => (match p {
            PrimType::Number => "f64", PrimType::String => "str", PrimType::Boolean => "bool",
            PrimType::BigInt => "i64", PrimType::Object => "Record",
            PrimType::Void | PrimType::Undefined | PrimType::Null | PrimType::Never => "()",
            PrimType::Symbol | PrimType::Unknown | PrimType::Any => "DynValue",
        }.into(), false),
        TypeAnn::Array(t) | TypeAnn::Readonly(t) => (format!("Slice<{}>", type_ann_to_vuro(t).0), false),
        TypeAnn::Paren(t) => type_ann_to_vuro(t),
        TypeAnn::Ref { name, args } => match name.as_str() {
            "Int8Array" => ("Slice<i8>".into(), true),
            "Uint8Array" | "Uint8ClampedArray" | "ArrayBuffer" => ("Slice<u8>".into(), true),
            "Int16Array" => ("Slice<i16>".into(), true), "Uint16Array" => ("Slice<u16>".into(), true),
            "Int32Array" => ("Slice<i32>".into(), true), "Uint32Array" => ("Slice<u32>".into(), true),
            "Float32Array" => ("Slice<f32>".into(), true), "Float64Array" => ("Slice<f64>".into(), true),
            "BigInt64Array" => ("Slice<i64>".into(), true), "BigUint64Array" => ("Slice<u64>".into(), true),
            "Promise" => (format!("Future<{}>", args.first().map(|a| type_ann_to_vuro(a).0).unwrap_or_else(|| "()".into())), false),
            "Array" => (format!("Slice<{}>", args.first().map(|a| type_ann_to_vuro(a).0).unwrap_or_else(|| "f64".into())), false),
            other => (other.into(), false),
        },
        TypeAnn::Union(xs) => {
            let nn: Vec<&TypeAnn> = xs.iter().filter(|t| !matches!(t, TypeAnn::Primitive(PrimType::Null | PrimType::Undefined))).collect();
            if nn.len() == 1 && nn.len() < xs.len() { (format!("Option<{}>", type_ann_to_vuro(nn[0]).0), false) } else { ("UnionValue".into(), false) }
        }
        _ => ("f64".into(), false),
    }
}

fn type_ann_label(ty: &TypeAnn) -> String {
    match ty {
        TypeAnn::Primitive(p) => format!("{p:?}").to_ascii_lowercase(),
        TypeAnn::Ref { name, .. } => name.clone(),
        TypeAnn::Array(t) => format!("{}[]", type_ann_label(t)),
        _ => type_ann_to_vuro(ty).0,
    }
}

fn summarize_stmt_vuro(st: &Stmt) -> String {
    match st {
        Stmt::VarDecl { decls, .. } => format!("// let {}", decls.iter().map(|d| match &d.pat { Pattern::Ident(s, _) => to_vuro_ident(s), _ => "_".into() }).collect::<Vec<_>>().join(", ")),
        Stmt::Return(Some(_), _) => "// return <expr>".into(), Stmt::Return(None, _) => "// return ()".into(),
        Stmt::If { .. } => "// if <cond> { ... }".into(), Stmt::Switch { .. } => "// match <disc> { ... }".into(),
        Stmt::For { .. } | Stmt::ForOf { .. } | Stmt::While { .. } => "// loop { ... }".into(),
        _ => "// stmt".into(),
    }
}

fn scan_keyword_call(src: &str, kw: &str) -> bool {
    let (b, kwb, mut i, mut prev_ch, mut prev_word) = (src.as_bytes(), kw.as_bytes(), 0usize, b' ', String::new());
    while i < b.len() {
        let c = b[i];
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' { while i < b.len() && b[i] != b'\n' { i += 1; } continue; }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' { i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i = (i + 2).min(b.len()); continue; }
        if matches!(c, b'\'' | b'"' | b'`') {
            i += 1; while i < b.len() && b[i] != c { if b[i] == b'\\' { i += 1; } i += 1; }
            i = (i + 1).min(b.len()); prev_ch = c; prev_word.clear(); continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let s = i; while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') { i += 1; }
            if &b[s..i] == kwb && prev_ch != b'.' && prev_word != "function" {
                let mut j = i; while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
                if j < b.len() && b[j] == b'(' { return true; }
            }
            prev_word = String::from_utf8_lossy(&b[s..i]).into_owned(); prev_ch = b[i - 1]; continue;
        }
        if !c.is_ascii_whitespace() { prev_ch = c; prev_word.clear(); }
        i += 1;
    }
    false
}

fn trim_to_single_decl(raw: &str) -> &str {
    let b = raw.as_bytes();
    let (mut i, mut depth, mut seen_brace) = (0usize, 0usize, false);
    while i < b.len() {
        let c = b[i];
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' { while i < b.len() && b[i] != b'\n' { i += 1; } continue; }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' { i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i = (i + 2).min(b.len()); continue; }
        if matches!(c, b'\'' | b'"' | b'`') {
            i += 1; while i < b.len() && b[i] != c { if b[i] == b'\\' { i += 1; } i += 1; }
            i = (i + 1).min(b.len()); continue;
        }
        if c == b'{' { depth += 1; seen_brace = true; }
        else if c == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0 && seen_brace {
                let mut end = i + 1;
                if end < b.len() && b[end] == b';' { end += 1; }
                return raw[..end].trim();
            }
        } else if c == b';' && depth == 0 {
            return raw[..=i].trim();
        }
        i += 1;
    }
    raw.trim()
}
