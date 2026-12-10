// SPDX-License-Identifier: Apache-2.0
//! Zero-dependency pure-Rust ES2024 + TypeScript 5.x + JSX/TSX frontend (`MIG-006`).
//!
//! Implemented as a demand-driven backtrackable lexer, recursive-descent + Pratt
//! parser with `MAX_DEPTH` recursion guarding, flow-sensitive control-flow type
//! narrower mapping into `CompatTier` and `vuro_v14_core::types::Ty`, and an
//! ambient `.d.ts` module resolver with cycle detection.

#![forbid(unsafe_code)]

pub mod ast;
pub mod dts;
pub mod lexer;
pub mod narrow;
pub mod parser;
mod parser_types;

use ast::{ModuleItem, Program, SourceMode, Stmt};
use dts::{AmbientIndex, DtsResolver};
use lexer::MAX_DEPTH;
use narrow::{classify_tier, to_vuro_ty, AnalysisReport, CompatTier, TsType, TypeNarrower};
use parser::{ParseOutput, Parser};
use vuro_v14_core::types::{escape_json, Ty};

pub const PARSER_BACKEND: &str = "pure-rust-recursive-descent-pratt";

/// Corner cases intentionally outside this offline zero-dependency frontend's scope.
pub const UNMODELED_CORNER_CASES: &[&str] = &[
    "Annex B HTML-like comments (<!-- and -->)",
    "Legacy Stage-1 experimental decorator metadata emit",
    "TypeScript namespace/enum runtime JavaScript emit lowering",
    "Full higher-order conditional/mapped generic type instantiation",
    "Deprecated sloppy-mode `with` statements",
];
pub fn parse_source(src: &str, mode: SourceMode) -> ParseOutput { Parser::new(src, mode).parse_program() }
pub fn analyze_source(src: &str, mode: SourceMode, ambient: Option<&AmbientIndex>) -> (ParseOutput, AnalysisReport) {
    let out = parse_source(src, mode);
    let narrower = ambient.map_or_else(TypeNarrower::new, TypeNarrower::with_ambient);
    let report = narrower.analyze(&out.program);
    (out, report)
}

#[derive(Debug, Clone, Default)]
pub struct ProgramSummary {
    pub module_items: usize,
    pub functions: usize,
    pub classes: usize,
    pub interfaces: usize,
    pub type_aliases: usize,
    pub enums: usize,
    pub namespaces: usize,
    pub imports: usize,
    pub exports: usize,
    pub statements: usize,
}
pub fn summarize_program(program: &Program) -> ProgramSummary {
    let mut s = ProgramSummary { module_items: program.items.len(), ..Default::default() };
    for item in &program.items {
        match item {
            ModuleItem::Import(_) => s.imports += 1,
            ModuleItem::ExportAll { .. } => s.exports += 1,
            ModuleItem::ExportDefault { value, .. } => {
                s.exports += 1;
                match value {
                    ast::ExportDefaultValue::Fn(_) => s.functions += 1,
                    ast::ExportDefaultValue::Class(_) => s.classes += 1,
                    ast::ExportDefaultValue::Expr(_) => {}
                }
            }
            ModuleItem::ExportNamed { decl, .. } => {
                s.exports += 1;
                if let Some(d) = decl { count_stmt(&mut s, d); }
            }
            ModuleItem::Stmt(st) => count_stmt(&mut s, st),
        }
    }
    s
}
fn count_stmt(s: &mut ProgramSummary, st: &Stmt) {
    s.statements += 1;
    match st {
        Stmt::FnDecl(f) => {
            s.functions += 1;
            if let Some(b) = &f.body { b.stmts.iter().for_each(|x| count_stmt(s, x)); }
        }
        Stmt::ClassDecl(_) => s.classes += 1,
        Stmt::InterfaceDecl { .. } => s.interfaces += 1,
        Stmt::TypeAlias { .. } => s.type_aliases += 1,
        Stmt::EnumDecl { .. } => s.enums += 1,
        Stmt::NamespaceDecl { .. } => s.namespaces += 1,
        Stmt::Block(b) => b.stmts.iter().for_each(|x| count_stmt(s, x)),
        Stmt::If { then_branch, else_branch, .. } => {
            count_stmt(s, then_branch);
            if let Some(e) = else_branch { count_stmt(s, e); }
        }
        Stmt::Switch { cases, .. } => cases.iter().flat_map(|c| &c.stmts).for_each(|x| count_stmt(s, x)),
        Stmt::For { body, .. } | Stmt::ForOf { body, .. } | Stmt::ForIn { body, .. }
        | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => count_stmt(s, body),
        Stmt::Try { block, catch, finally, .. } => {
            block.stmts.iter().for_each(|x| count_stmt(s, x));
            if let Some(c) = catch { c.body.stmts.iter().for_each(|x| count_stmt(s, x)); }
            if let Some(f) = finally { f.stmts.iter().for_each(|x| count_stmt(s, x)); }
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
pub struct SelftestReceipt {
    pub constructs_parsed: usize,
    pub narrowing_checks_passed: usize,
    pub dts_symbols_resolved: usize,
    pub dts_cycles_guarded: usize,
    pub vuro_ty_mappings_verified: usize,
    pub depth_limit_rejected: bool,
}

impl SelftestReceipt {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"backend\":\"{}\",\"constructs_parsed\":{},\"narrowing_checks_passed\":{},\"dts_symbols_resolved\":{},\"dts_cycles_guarded\":{},\"vuro_ty_mappings_verified\":{},\"depth_limit_rejected\":{},\"max_depth\":{}}}",
            escape_json(PARSER_BACKEND),
            self.constructs_parsed,
            self.narrowing_checks_passed,
            self.dts_symbols_resolved,
            self.dts_cycles_guarded,
            self.vuro_ty_mappings_verified,
            self.depth_limit_rejected,
            MAX_DEPTH,
        )
    }
}

const SELFTEST_TSX: &str = r#"
import type { User } from "./types"; import { helper as h } from "pkg-core"; export type Msg = { kind: "ok";
data: string } | { kind: "err"; code: number }; export interface Box<T extends object = Record<string, number>> { readonly value: T;
} export const enum Mode { Fast = 1, Safe = 2 } @sealed export class Store<T> implements Box<Record<string, number>> { readonly value: Record<string, number> = {};
#secret: number = 0x2a_01; constructor(private readonly tag: string) {} get count(): number { return this.#secret / 2;
} static make<U>(x: U): U { return x;
} } function isUser(v: unknown): v is User { return typeof v === "object" && v !== null && "id" in v;
} function inspect( v: string | number | boolean | bigint | null | undefined | string[], msg: Msg, u: unknown, obj: { a: number } | { b: string }, err: Error | string, flag: string | null, ) { const re = /^[a-z/]+\d+$/gi;
const nested = `a ${`b ${1_000n}`}`; const chain = (u as any)?.items?.[0]?.(nested) ?? "fallback"; let acc = 10; acc ??= 1; acc ||= 2;
acc &&= 3; const [head = 1, ...rest] = [1, 2, 3];
const { value: inner, ...more } = { value: 42, extra: true } satisfies Record<string, unknown>;
if (typeof v === "object") { const _keepNull = v; } if (typeof v === "string") { const _s = v; } if (v != null) { const _nn = v;
} if (Array.isArray(v)) { const _arr = v; } if (err instanceof Error) { const _e = err; } if ("a" in obj) { const _oa = obj;
} if (isUser(u)) { const _u = u; } if (flag === null) return 0; const _afterGuard = flag;
switch (msg.kind) { case "ok": return msg.data; case "err": return msg.code; } } export const id = <T,>(x: T): T => x;
export const View = (props: { title: string }) => <><Card {...props} data-id="1">{props.title}</Card><br /></>;
type Deep = Map<string, Array<Promise<number>>>;
"#;
pub fn run_selftest() -> Result<SelftestReceipt, String> {
    let mut resolver = DtsResolver::new();
    resolver.add_virtual_file("src/a.d.ts", "import { B } from \"./b\";\nexport interface A { b: B; }\ndeclare global { interface User { id: number; name: string; } declare function isRemoteUser(v: unknown): v is User; }\n");
    resolver.add_virtual_file("src/b.d.ts", "import { A } from \"./a\";\nexport interface B { a: A; }\n");
    resolver.add_virtual_file("node_modules/pkg-core/package.json", "{\"name\":\"pkg-core\",\"types\":\"dist/index.d.ts\"}");
    resolver.add_virtual_file("node_modules/pkg-core/dist/index.d.ts", "export declare function helper(x: number): string;\nexport declare const VERSION: string;\n");
    resolver.add_virtual_file("src/env.d.ts", "declare module \"virtual:cfg\" { export const debug: boolean; }\ndeclare namespace Runtime { const arch: string; function now(): number; }\n");
    resolver.load_file("src/a.d.ts")?;
    let pkg_path = resolver.resolve_specifier("src/app.tsx", "pkg-core")?;
    resolver.load_file(&pkg_path)?;
    resolver.load_file("src/env.d.ts")?;
    let ambient = resolver.into_index();
    if !ambient.diagnostics.is_empty() {
        return Err(format!("dts diagnostics: {:?}", ambient.diagnostics));
    }

    let (parsed, report) = analyze_source(SELFTEST_TSX, SourceMode::Tsx, Some(&ambient));
    if !parsed.diagnostics.is_empty() {
        return Err(format!("parse diagnostics: {:?}", parsed.diagnostics));
    }
    let sum = summarize_program(&parsed.program);
    let mut checks = 0usize;
    let expect_snap = |ev: &str, var: &str, pred: &dyn Fn(&TsType) -> bool, label: &str| -> Result<(), String> {
        let got = report.find("inspect", ev, var).ok_or_else(|| format!("missing snapshot {ev}:{var} ({label})"))?;
        if pred(got) { Ok(()) } else { Err(format!("snapshot {ev}:{var} ({label}) got {}", got.label())) }
    };
    expect_snap("then", "v", &|t| t.members().contains(&&TsType::Null), "typeof null === object")?; checks += 1;
    expect_snap("then", "err", &|t| t.label() == "Error", "instanceof Error")?; checks += 1;
    expect_snap("then", "obj", &|t| matches!(t, TsType::Object(s) if s.fields.contains_key("a")), "in operator")?; checks += 1;
    expect_snap("then", "u", &|t| matches!(t, TsType::Object(s) if s.name.as_deref() == Some("User")), "type predicate")?; checks += 1;
    expect_snap("after_if", "flag", &|t| *t == TsType::String, "early return guard")?; checks += 1;
    if report.snapshots.iter().any(|s| s.scope == "inspect" && s.var == "v" && s.ty == TsType::String) { checks += 1; }
    else { return Err("missing typeof string narrowing".into()); }
    if report.snapshots.iter().any(|s| s.scope == "inspect" && s.var == "v" && s.ty == TsType::Array(Box::new(TsType::String))) { checks += 1; }
    else { return Err("missing Array.isArray narrowing".into()); }
    if report.snapshots.iter().any(|s| s.scope == "inspect" && s.var == "v" && !t_has_nullish(&s.ty)) { checks += 1; }
    else { return Err("missing v != null narrowing".into()); }
    let sw = report.switches.first().ok_or("missing switch report")?;
    if !sw.exhaustive || sw.covered_tags.len() != 2 {
        return Err(format!("expected exhaustive 2-arm switch, got {sw:?}"));
    }
    checks += 2;
    if report.find("inspect", "case:\"ok\"", "msg").is_none() || report.find("inspect", "case:\"err\"", "msg").is_none() {
        return Err("missing discriminated switch case narrowings".into());
    }
    checks += 2;

    let mut mapped = 0usize;
    if to_vuro_ty(&TsType::Number) == Some(Ty::f64()) { mapped += 1; }
    if to_vuro_ty(&TsType::String) == Some(Ty::Str) { mapped += 1; }
    if to_vuro_ty(&TsType::union(vec![TsType::String, TsType::Null])) == Some(Ty::named("Option", vec![Ty::Str])) { mapped += 1; }
    if to_vuro_ty(&TsType::Promise(Box::new(TsType::Boolean))) == Some(Ty::future(Ty::Bool)) { mapped += 1; }
    if to_vuro_ty(&TsType::Any).is_none() { mapped += 1; }
    if classify_tier(&TsType::Named("HTMLElement".into(), vec![])) == CompatTier::TierBWebAbi { mapped += 1; }
    if classify_tier(&TsType::Unknown) == CompatTier::TierCDynamic { mapped += 1; }
    if classify_tier(&TsType::Number) == CompatTier::TierAPure { mapped += 1; }
    if mapped != 8 { return Err(format!("expected 8 Ty/tier mappings, got {mapped}")); }

    let deep = format!("{}{}{}", "(".repeat(500), "1", ")".repeat(500));
    let deep_out = parse_source(&deep, SourceMode::Ts);
    let depth_limit_rejected = deep_out.diagnostics.iter().any(|d| d.code == "E_DEPTH");
    if !depth_limit_rejected { return Err("500-deep nesting was not rejected with E_DEPTH".into()); }

    Ok(SelftestReceipt {
        constructs_parsed: sum.module_items + sum.statements,
        narrowing_checks_passed: checks,
        dts_symbols_resolved: ambient.total_symbols(),
        dts_cycles_guarded: ambient.cycles_detected.len(),
        vuro_ty_mappings_verified: mapped,
        depth_limit_rejected,
    })
}
fn t_has_nullish(t: &TsType) -> bool { t.members().iter().any(|m| matches!(m, TsType::Null | TsType::Undefined)) }
