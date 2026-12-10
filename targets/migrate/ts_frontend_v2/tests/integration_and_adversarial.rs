// SPDX-License-Identifier: Apache-2.0
//! Integration and adversarial tests for `vuro-ts-frontend-v2` (`MIG-006`).

use std::path::Path;
use vuro_ts_frontend_v2::ast::*;
use vuro_ts_frontend_v2::dts::{AmbientSymbolKind, DtsResolver};
use vuro_ts_frontend_v2::lexer::{tokenize, TokKind};
use vuro_ts_frontend_v2::narrow::{classify_tier, to_vuro_ty, CompatTier, TsType};
use vuro_ts_frontend_v2::{analyze_source, parse_source, run_selftest, summarize_program};
use vuro_v14_core::types::{EffectRow, Ty};
fn must_parse(src: &str, mode: SourceMode) -> Program {
    let out = parse_source(src, mode);
    assert!(out.diagnostics.is_empty(), "unexpected diagnostics for `{src}`: {:?}", out.diagnostics);
    out.program
}

#[test] fn t01_regex_vs_division_disambiguation() {
    let prog = must_parse("function f(a: number, b: number, c: number, d: number) { let x = (a + b) / c / d; x /= 2; return /a\\/b[c/d]+/gi; }", SourceMode::Ts);
    let ModuleItem::Stmt(Stmt::FnDecl(f)) = &prog.items[0] else { panic!("expected fn") };
    let stmts = &f.body.as_ref().unwrap().stmts;
    assert!(matches!(&stmts[0], Stmt::VarDecl { decls, .. } if matches!(&decls[0].init, Some(Expr::Binary { op: BinaryOp::Div, .. }))));
    assert!(matches!(&stmts[1], Stmt::Expr(Expr::Assign { op: AssignOp::Div, .. }, _)));
    assert!(matches!(&stmts[2], Stmt::Return(Some(Expr::Regex { pattern, flags, .. }), _) if pattern == r"a\/b[c/d]+" && flags == "gi"));
}

#[test] fn t02_regex_flags_and_standalone_tokenizer() {
    let (toks, diags) = tokenize("const r = /ok/gimsuy; const q = r / 2;");
    assert!(diags.is_empty(), "{diags:?}");
    assert!(toks.iter().any(|t| matches!(&t.kind, TokKind::Regex { pattern, flags } if pattern == "ok" && flags == "gimsuy")));
    assert!(toks.iter().any(|t| t.kind == TokKind::Slash));
    let bad_uv = parse_source("const r = /x/uv;", SourceMode::Js);
    assert!(bad_uv.diagnostics.iter().any(|d| d.code == "E_REGEX_FLAG"));
    let bad_dup = parse_source("const r = /x/gg;", SourceMode::Js);
    assert!(bad_dup.diagnostics.iter().any(|d| d.code == "E_REGEX_FLAG"));
    let bad_eol = parse_source("const r = /abc\n;", SourceMode::Js);
    assert!(bad_eol.diagnostics.iter().any(|d| d.code == "E_REGEX"));
}

#[test] fn t03_nested_and_tagged_template_literals() {
    let prog = must_parse("const s = `a ${`b ${c + 1}`} ${ { k: 2 }.k } d`; const q = sql<Row>`SELECT ${id} FROM t`;", SourceMode::Ts);
    let ModuleItem::Stmt(Stmt::VarDecl { decls, .. }) = &prog.items[0] else { panic!() };
    let Some(Expr::Template { quasis, exprs, .. }) = &decls[0].init else { panic!() };
    assert_eq!(quasis, &["a ", " ", " d"]);
    assert_eq!(exprs.len(), 2);
    assert!(matches!(&exprs[0], Expr::Template { quasis: q2, .. } if q2 == &["b ", ""]));
    let ModuleItem::Stmt(Stmt::VarDecl { decls: d2, .. }) = &prog.items[1] else { panic!() };
    assert!(matches!(&d2[0].init, Some(Expr::TaggedTemplate { .. })));
}

#[test] fn t04_numeric_string_and_unicode_escapes() {
    let src = r#"const a = 1_000_000, b = 0xdead_beef, c = 0b1010_0101, d = 0o755, e = .5, f = 1.5e-4, g = 9_007_199_254_740_993n; const u = "\x41\u03B1\u{1F680}\n";"#;
    let prog = must_parse(src, SourceMode::Ts);
    let ModuleItem::Stmt(Stmt::VarDecl { decls, .. }) = &prog.items[0] else { panic!() };
    assert_eq!(decls.len(), 7);
    assert!(matches!(&decls[6].init, Some(Expr::Number { is_bigint: true, .. })));
    let ModuleItem::Stmt(Stmt::VarDecl { decls: sd, .. }) = &prog.items[1] else { panic!() };
    assert!(matches!(&sd[0].init, Some(Expr::Str(s, _)) if s == "A\u{03B1}\u{1F680}\n"));
    assert!(parse_source("const x = 1__0;", SourceMode::Js).diagnostics.iter().any(|d| d.code == "E_NUM"));
    assert!(parse_source("const x = 1.5n;", SourceMode::Js).diagnostics.iter().any(|d| d.code == "E_NUM"));
}

#[test] fn t05_optional_chaining_nullish_logical_assign_and_ternary_dot() {
    let src = "const v = a?.b?.[c]?.(d) ?? fallback; const t = ok?.1:2; let x = 0; x ??= 1; x ||= 2; x &&= 3; const p = 2 ** 3 ** 2;";
    let prog = must_parse(src, SourceMode::Ts);
    let ModuleItem::Stmt(Stmt::VarDecl { decls: td, .. }) = &prog.items[1] else { panic!() };
    assert!(matches!(&td[0].init, Some(Expr::Ternary { .. })));
    let ModuleItem::Stmt(Stmt::VarDecl { decls: pd, .. }) = &prog.items[6] else { panic!() };
    assert!(matches!(&pd[0].init, Some(Expr::Binary { op: BinaryOp::Pow, right, .. }) if matches!(right.as_ref(), Expr::Binary { op: BinaryOp::Pow, .. })));
}

#[test] fn t06_imports_exports_and_reexports() {
    let src = r#"
import "polyfill"; import Def, { a, type b as c } from "./mod"; import * as ns from "./ns"; import type { OnlyType } from "./types";
export type { OnlyType as PublicType } from "./types"; export * as sub from "./sub"; export * from "./all";
export default async function main() { return Def(a, ns); }
"#;
    let sum = summarize_program(&must_parse(src, SourceMode::Ts));
    assert_eq!(sum.imports, 4);
    assert_eq!(sum.exports, 4);
    assert_eq!(sum.functions, 1);
}

#[test] fn t07_destructuring_defaults_rest_and_assignment() {
    let src = "const [, second = 2, ...tail] = arr; let { a: { b = 1 }, ...rest } = obj; [second, b] = [b, second]; ({ x, y = 3 } = src);";
    let prog = must_parse(src, SourceMode::Ts);
    assert_eq!(prog.items.len(), 4);
}

#[test] fn t08_functions_generators_arrows_and_operators() {
    let src = r#"
async function* stream<const T extends object = Record<string, number>, in I = unknown, out O = T>(x: T, ...rest: I[]): AsyncGenerator<O> { const k = await Promise.resolve(x);
yield k as unknown as O; yield* []; } const f1 = async x => await x!;
const f2 = (a: number, b = 2): number => (typeof a === "number" && a instanceof Number || "x" in ({ x: 1 } satisfies { x: number })) ? a + b : new Date().getTime();
"#;
    let prog = must_parse(src, SourceMode::Ts);
    assert_eq!(prog.items.len(), 3);
}

#[test] fn t09_classes_decorators_private_fields_and_modifiers() {
    let src = r#"
@component @tag("v2") export abstract class Service<T> extends Base<T> implements Runnable, Disposable { @inject public static readonly version: string = "2.0";
#token!: string; protected count?: number = 0; [k: string]: unknown; static { this.version;
} constructor(private readonly id: number) { super(); } get token(): string { return this.#token;
} set token(v: string) { this.#token = v; } override async *run(): AsyncIterable<T> { yield* []; } abstract stop(): void; }
"#;
    let prog = must_parse(src, SourceMode::Ts);
    let ModuleItem::ExportNamed { decl: Some(d), .. } = &prog.items[0] else { panic!() };
    let Stmt::ClassDecl(c) = d.as_ref() else { panic!() };
    assert!(c.is_abstract && c.decorators.len() == 2 && c.implements.len() == 2 && c.members.len() >= 9);
}

#[test] fn t10_control_flow_statements_and_asi() {
    let src = r#"
        async function loops(xs: number[], ys: AsyncIterable<number>, obj: Record<string, number>) {
            outer: for (let i = 0; i < xs.length; i++) { if (i === 1) continue outer; }
            for (const x of xs) { if (x > 10) break }
            for await (const y of ys) { void y }
            for (const k in obj) { delete obj[k] }
            let n = 0; while (n < 2) n++; do { n--; } while (n > 0);
            try { throw new Error("boom") } catch (e: unknown) { return } finally { n = 0 }
        }
        function asiReturn() { return
            42 }
    "#;
    let prog = must_parse(src, SourceMode::Ts);
    let ModuleItem::Stmt(Stmt::FnDecl(f)) = &prog.items[1] else { panic!() };
    assert!(matches!(&f.body.as_ref().unwrap().stmts[0], Stmt::Return(None, _)));
}

#[test] fn t11_nested_generics_right_shift_splitting() {
    let src = "type Nested = Record<string, Map<number, Array<Result<T>>>>; type Deep = Map<string, Array<Promise<number>>>; const v = wrap<Box<number>>(42); const cmp = a < b && c > d;";
    let prog = must_parse(src, SourceMode::Ts);
    assert_eq!(prog.items.len(), 4);
    let ModuleItem::Stmt(Stmt::VarDecl { decls, .. }) = &prog.items[2] else { panic!() };
    assert!(matches!(&decls[0].init, Some(Expr::Call { type_args, .. }) if type_args.len() == 1));
    let ModuleItem::Stmt(Stmt::VarDecl { decls: cd, .. }) = &prog.items[3] else { panic!() };
    assert!(matches!(&cd[0].init, Some(Expr::Binary { op: BinaryOp::And, .. })));
}

#[test] fn t12_advanced_typescript_type_annotations() {
    let src = r#"
type Prim = string | number | boolean | bigint | symbol | void | undefined | null | never | unknown | any | object;
type Lit = "ok" | -1 | 0 | true; type Tup = readonly [id: number, label?: string, ...rest: boolean[]];
type Unwrap<T> = T extends Promise<infer R> ? R : T; type Remap<T> = { -readonly [K in keyof T as `get_${string}`]+?: T[K] };
type Fn = <T>(a: T, ...r: number[]) => a is T; type Ctor = new (x: number) => { (k: string): number; [i: number]: string };
type Imp = import("./mod").Exported<number>;
enum Color { Red = "r", Green = "g" } const enum Bits { A = 1, B = 2 } declare const ENV: typeof Color;
declare module "ext-mod" { export function ping(): void; }
"#;
    assert_eq!(must_parse(src, SourceMode::Ts).items.len(), 12);
}

#[test] fn t13_tsx_generic_arrow_fragment_spread_and_mismatch() {
    let src = r#"
export const id = <T,>(x: T): T => x;
export const wrap = <T extends string>(v: T) => <Ctx.Provider value={v}>{/* comment */}<input disabled data-testid="in" /></Ctx.Provider>;
export const Page = (p: { title: string }) => <><Header {...p} title="hi &amp; ok" /><main>{p.title}</main></>;
"#;
    let prog = must_parse(src, SourceMode::Tsx);
    assert_eq!(prog.items.len(), 3);
    let bad = parse_source("const x = <div></span>;", SourceMode::Tsx);
    assert!(bad.diagnostics.iter().any(|d| d.code == "E_JSX_CLOSE"));
}

#[test] fn t14_contextual_keywords_as_identifiers() {
    let prog = must_parse("const type = 1; let interface = 2; const from = type + interface; const async = (of: number) => of;", SourceMode::Ts);
    assert_eq!(prog.items.len(), 4);
}

#[test] fn t15_narrow_typeof_all_variants_and_null_soundness() {
    let src = r#"
function f(x: string | number | boolean | bigint | symbol | undefined | null | (() => void) | { a: number }, u: unknown) { if (typeof x === "object") { const a = x;
} else { const b = x; } if (typeof x === "object" && x !== null) { const c = x; } if ("string" === typeof x) { const s = x;
} if (typeof x === "number") { const n = x; } if (typeof x === "boolean") { const bl = x; } if (typeof x === "bigint") { const bi = x;
} if (typeof x === "symbol") { const sy = x; } if (typeof x === "undefined") { const un = x;
} if (typeof x === "function") { const fnv = x; } if (typeof u === "object") { const uo = u; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    let then_obj = rep.find("f", "then", "x").unwrap();
    assert!(then_obj.members().contains(&&TsType::Null), "typeof null === object must keep null");
    let else_obj = rep.find("f", "else", "x").unwrap();
    assert!(!else_obj.members().contains(&&TsType::Null), "else of typeof x === object must drop null");
    assert!(rep.snapshots.iter().any(|s| s.event == "then" && s.var == "x" && matches!(&s.ty, TsType::Object(o) if o.fields.contains_key("a"))));
    for expected in [TsType::String, TsType::Number, TsType::Boolean, TsType::BigInt, TsType::Symbol, TsType::Undefined] {
        assert!(rep.snapshots.iter().any(|s| s.event == "then" && s.var == "x" && s.ty == expected), "missing {expected:?}");
    }
    assert!(rep.snapshots.iter().any(|s| s.event == "then" && s.var == "x" && matches!(s.ty, TsType::Function { .. })));
    let u_obj = rep.find("f", "then", "u").unwrap();
    assert!(u_obj.members().contains(&&TsType::Null));
}

#[test] fn t16_narrow_nullish_strict_and_loose() {
    let src = r#"
function g(a: string | null | undefined, b: string | null | undefined, c: string | null | undefined, d: string | null | undefined) { if (a === null) { a;
} else { a; } if (b !== null) { b; } else { b; } if (c === undefined) { c; } else { c; } if (d != null) { d; } else { d; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("g", "then", "a"), Some(&TsType::Null));
    assert_eq!(rep.find("g", "else", "a"), Some(&TsType::union(vec![TsType::String, TsType::Undefined])));
    assert_eq!(rep.find("g", "then", "b"), Some(&TsType::union(vec![TsType::String, TsType::Undefined])));
    assert_eq!(rep.find("g", "then", "c"), Some(&TsType::Undefined));
    assert_eq!(rep.find("g", "else", "c"), Some(&TsType::union(vec![TsType::String, TsType::Null])));
    assert_eq!(rep.find("g", "then", "d"), Some(&TsType::String));
    assert_eq!(rep.find("g", "else", "d"), Some(&TsType::union(vec![TsType::Null, TsType::Undefined])));
}

#[test] fn t17_narrow_instanceof_in_and_is_array() {
    let src = r#"
class Dog { bark: string = "woof"; } interface Cat { meow: string;
} function h(p: Dog | Cat | string[], q: Dog | string) { if (q instanceof Dog) { q; } else { q; } if ("meow" in p) { p; } else { p;
} if (Array.isArray(p)) { p; } else { p; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("h", "then", "q").unwrap().label(), "Dog");
    assert_eq!(rep.find("h", "else", "q"), Some(&TsType::String));
    assert_eq!(rep.find("h", "then", "p").unwrap().label(), "Cat");
    assert!(rep.snapshots.iter().any(|s| s.event == "then" && s.var == "p" && s.ty == TsType::Array(Box::new(TsType::String))));
}

#[test] fn t18_narrow_discriminant_and_wide_tag_soundness() {
    let src = r#"
type Res = { kind: "ok"; val: number } | { kind: "err"; msg: string } | { kind: string; raw: boolean };
function check(r: Res) { if (r.kind === "ok") { r; } else { r; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    let else_r = rep.find("check", "else", "r").unwrap();
    assert_eq!(else_r.members().len(), 2, "wide `kind: string` arm must remain in else branch");
}

#[test] fn t19_narrow_truthiness() {
    let src = r#"
function tr(s: string | null | undefined, b: boolean) { if (s) { s; } else { s; } if (b) { b; } else { b; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("tr", "then", "s"), Some(&TsType::String));
    assert!(rep.find("tr", "else", "s").unwrap().members().contains(&&TsType::LitStr(String::new())));
    assert_eq!(rep.find("tr", "then", "b"), Some(&TsType::LitBool(true)));
    assert_eq!(rep.find("tr", "else", "b"), Some(&TsType::LitBool(false)));
}

#[test] fn t20_narrow_custom_predicate_and_assertion_fn() {
    let src = r#"
interface User { id: number; name: string; } function isUser(v: unknown): v is User { return typeof v === "object" && v !== null;
} function assertUser(v: unknown): asserts v is User { if (!isUser(v)) throw new Error("no");
} function useVal(a: User | number, b: unknown) { if (isUser(a)) { a; } else { a; } assertUser(b); return b; }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("useVal", "then", "a").unwrap().label(), "User");
    assert_eq!(rep.find("useVal", "else", "a"), Some(&TsType::Number));
    assert_eq!(rep.find("useVal", "after_assert", "b").unwrap().label(), "User");
}

#[test] fn t21_narrow_early_return_ternary_logical_and_nullish() {
    let src = r#"
function flow(x: string | null, y: string | undefined) { const t = typeof x === "string" ? x : "empty"; const a = x && x.length;
const o = x || "alt"; const n = y ?? "def"; if (x === null) return n; const tail = x; return t; }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("flow", "ternary_then", "x"), Some(&TsType::String));
    assert_eq!(rep.find("flow", "ternary_else", "x"), Some(&TsType::Null));
    assert_eq!(rep.find("flow", "rhs_and", "x"), Some(&TsType::String));
    assert_eq!(rep.find("flow", "after_if", "x"), Some(&TsType::String));
    assert_eq!(rep.find("flow", "var", "n"), Some(&TsType::String));
    assert_eq!(rep.find("flow", "var", "tail"), Some(&TsType::String));
}

#[test] fn t22_switch_discriminated_union_exhaustive_and_incomplete() {
    let src = r#"
type Ev = { kind: "open"; fd: number } | { kind: "data"; len: number } | { kind: "close" };
function full(e: Ev) { switch (e.kind) { case "open": return e.fd; case "data": return e.len; case "close": return 0;
default: return e; } } function partial(e: Ev) { switch (e.kind) { case "open": break; case "close": break; } }
"#;
    let (out, rep) = analyze_source(src, SourceMode::Ts, None);
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.switches.len(), 2);
    assert!(rep.switches[0].exhaustive && rep.switches[0].missing_tags.is_empty());
    assert_eq!(rep.find("full", "default", "e"), Some(&TsType::Never));
    assert!(!rep.switches[1].exhaustive && rep.switches[1].missing_tags == vec!["\"data\""]);
}

#[test] fn t23_compat_tiers_and_vuro_v14_ty_mapping() {
    assert_eq!(classify_tier(&TsType::Number), CompatTier::TierAPure);
    assert_eq!(classify_tier(&TsType::Array(Box::new(TsType::String))), CompatTier::TierAPure);
    assert_eq!(classify_tier(&TsType::Named("Document".into(), vec![])), CompatTier::TierBWebAbi);
    assert_eq!(classify_tier(&TsType::Named("WebSocket".into(), vec![])), CompatTier::TierBWebAbi);
    assert_eq!(classify_tier(&TsType::Unknown), CompatTier::TierCDynamic);
    assert_eq!(classify_tier(&TsType::Symbol), CompatTier::TierCDynamic);
    assert_eq!(to_vuro_ty(&TsType::BigInt), Some(Ty::i64()));
    assert_eq!(to_vuro_ty(&TsType::Named("Uint8Array".into(), vec![])), Some(Ty::Slice(Box::new(Ty::u8()))));
    assert_eq!(to_vuro_ty(&TsType::union(vec![TsType::Number, TsType::Undefined])), Some(Ty::named("Option", vec![Ty::f64()])));
    let fn_ty = TsType::Function { params: vec![TsType::String], ret: Box::new(TsType::Boolean), predicate: None };
    assert_eq!(to_vuro_ty(&fn_ty), Some(Ty::FnRef { params: vec![Ty::Str], ret: Box::new(Ty::Bool), effects: EffectRow::pure() }));
    assert!(to_vuro_ty(&TsType::Any).is_none());
    let disc = TsType::union(vec![
        TsType::object(Some("Ok".into()), [("kind".into(), TsType::LitStr("ok".into()))].into()),
        TsType::object(Some("Err".into()), [("kind".into(), TsType::LitStr("err".into()))].into()),
    ]);
    assert!(matches!(to_vuro_ty(&disc), Some(Ty::Named(n, xs)) if n == "TaggedUnion" && xs.len() == 2));
}

#[test] fn t24_dts_vfs_resolution_merge_and_narrower_bridge() {
    let mut r = DtsResolver::new();
    r.add_virtual_file("types/base.d.ts", "declare interface Account { id: number; }\n");
    r.add_virtual_file("types/ext.d.ts", "/// <reference path=\"./base.d.ts\" />\ndeclare interface Account { email: string; }\ndeclare function isAccount(v: unknown): v is Account;\ndeclare class Session { token: string; }\ndeclare enum Role { Admin = \"admin\", Viewer = \"viewer\" }\ndeclare namespace Sdk { const version: string; function init(): void; }\ndeclare module \"virtual:auth\" { export function login(u: string): Session; }\n");
    r.add_virtual_file("node_modules/legacy/package.json", "{\"name\":\"legacy\",\"typings\":\"lib/main.d.ts\"}");
    r.add_virtual_file("node_modules/legacy/lib/main.d.ts", "export declare const LEGACY_FLAG: boolean;\n");
    r.add_virtual_file("node_modules/bar/index.d.ts", "export declare function bar(): number;\n");
    r.load_file("types/ext.d.ts").unwrap();
    let leg = r.resolve_specifier("src/sub/app.ts", "legacy").unwrap();
    r.load_file(&leg).unwrap();
    let bar = r.resolve_specifier("src/app.ts", "bar").unwrap();
    r.load_file(&bar).unwrap();
    let rel_js = r.resolve_specifier("src/app.ts", "../types/base.js").unwrap();
    assert_eq!(rel_js, "types/base.d.ts");
    let idx = r.into_index();
    assert!(idx.diagnostics.is_empty(), "{:?}", idx.diagnostics);
    assert!(matches!(&idx.lookup_global("Account").unwrap().ty, TsType::Object(s) if s.fields.contains_key("id") && s.fields.contains_key("email")));
    assert_eq!(idx.lookup_global("Sdk.version").unwrap().kind, AmbientSymbolKind::Const);
    assert!(idx.lookup_module_symbol("virtual:auth", "login").is_some());
    assert!(idx.lookup_module_symbol("node_modules/legacy/lib/main.d.ts", "LEGACY_FLAG").is_some());
    let (out, rep) = analyze_source("function f(v: unknown) { if (isAccount(v)) { return v; } }", SourceMode::Ts, Some(&idx));
    assert!(out.diagnostics.is_empty());
    assert_eq!(rep.find("f", "then", "v").unwrap().label(), "Account");
}

#[test] fn t25_dts_disk_directory_and_cycle_guard() {
    let dir = std::env::temp_dir().join(format!("vuro_mig006_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.d.ts"), "import { B } from \"./sub/b\";\nexport interface A { b: B; }\n").unwrap();
    std::fs::write(dir.join("sub/b.d.ts"), "import { A } from \"../a\";\nexport interface B { a: A; }\n").unwrap();
    let mut r = DtsResolver::with_root(&dir);
    let count = r.load_directory().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let idx = r.into_index();
    assert_eq!(count, 2);
    assert_eq!(idx.cycles_detected.len(), 1);
    assert!(idx.lookup_module_symbol("a.d.ts", "A").is_some());
    assert!(idx.lookup_module_symbol("sub/b.d.ts", "B").is_some());
}

#[test] fn t26_multi_error_recovery_reports_locations() {
    let src = "const broken = ;\nfunction ok1(x: number) { return x + 1; }\nlet alsoBad = (1 + ;\nfunction ok2() { return 2; }\n";
    let out = parse_source(src, SourceMode::Ts);
    assert!(out.diagnostics.len() >= 2, "expected >=2 diagnostics, got {:?}", out.diagnostics);
    assert_eq!(out.diagnostics[0].span.line, 1);
    assert!(summarize_program(&out.program).functions >= 2, "parser must recover both valid functions");
}

#[test] fn t27_adversarial_deep_nesting_no_overflow() {
    let cases = [
        (format!("{}1{}", "(".repeat(500), ")".repeat(500)), SourceMode::Ts),
        (format!("{}1{}", "[".repeat(500), "]".repeat(500)), SourceMode::Ts),
        (format!("type T = {}number{};", "Array<".repeat(500), ">".repeat(500)), SourceMode::Ts),
        (format!("const s = {}1{};", "`${".repeat(500), "}`".repeat(500)), SourceMode::Ts),
        (format!("const v = {}x{};", "<div>".repeat(500), "</div>".repeat(500)), SourceMode::Tsx),
    ];
    for (src, mode) in cases {
        let out = parse_source(&src, mode);
        assert!(out.diagnostics.iter().any(|d| d.code == "E_DEPTH"), "missing E_DEPTH diagnostic");
    }
}

#[test] fn t28_selftest_and_source_mode_detection() {
    assert_eq!(SourceMode::from_path(Path::new("a.d.ts")), SourceMode::Ts);
    assert_eq!(SourceMode::from_path(Path::new("a.tsx")), SourceMode::Tsx);
    assert_eq!(SourceMode::from_path(Path::new("a.jsx")), SourceMode::Jsx);
    assert_eq!(SourceMode::from_path(Path::new("a.mjs")), SourceMode::Js);
    let r = run_selftest().expect("selftest must succeed");
    assert!(r.depth_limit_rejected && r.constructs_parsed >= 20 && r.narrowing_checks_passed >= 12 && r.dts_symbols_resolved >= 6 && r.dts_cycles_guarded == 1);
    assert!(r.to_json().contains("\"status\":\"ok\""));
}
