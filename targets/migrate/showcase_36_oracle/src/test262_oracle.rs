// SPDX-License-Identifier: Apache-2.0
//! Test262 static-subset differential parity oracle (`MIG-008`).
//! Parses 36 curated ECMAScript static-subset vectors live with `vuro-ts-frontend-v2`,
//! evaluates each AST in a pure-Rust zero-`unsafe` interpreter reusing `vuro-v14-stdlib::regex_re2`,
//! and diffs every output verbatim against one batched Node.js subprocess.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::rc::Rc;
use vuro_ts_frontend_v2::ast::{
    ArrowBody, AssignOp, BinaryOp, Block, Expr, ForInit, MemberProp, ModuleItem, ObjProp, Param,
    Pattern, SourceMode, Stmt, UnaryOp, VarDeclarator, VarKind,
};
use vuro_ts_frontend_v2::parse_source;
use vuro_v14_stdlib::regex_re2::Regex;
use crate::decode_hex_utf8;

pub const TEST262_SCOPE: &str = "static_subset_36_cases_not_full_tc39_50k_suite";
const MAX_STEPS: usize = 50_000;

#[derive(Debug, Clone, Copy)]
pub struct Test262Case { pub id: &'static str, pub category: &'static str, pub body: &'static str }

#[derive(Debug, Clone)]
pub struct Test262Outcome {
    pub id: &'static str, pub category: &'static str, pub vuro_output: String, pub node_output: String, pub matched: bool,
}

#[derive(Debug, Clone)]
pub struct Test262Report {
    pub scope: &'static str, pub total: usize, pub matched: usize, pub divergences: usize, pub outcomes: Vec<Test262Outcome>,
}

type EnvRef = Rc<RefCell<Env>>;
struct Env { vars: BTreeMap<String, (bool, JsVal)>, parent: Option<EnvRef>, is_fn: bool }

impl Env {
    fn new(parent: Option<EnvRef>, is_fn: bool) -> EnvRef { Rc::new(RefCell::new(Self { vars: BTreeMap::new(), parent, is_fn })) }
    fn declare(env: &EnvRef, name: String, is_const: bool, is_var: bool, val: JsVal) {
        let mut target = Rc::clone(env);
        while is_var {
            let next = { let b = target.borrow(); if b.is_fn { None } else { b.parent.clone() } };
            match next { Some(p) => target = p, None => break }
        }
        target.borrow_mut().vars.insert(name, (is_const, val));
    }
    fn get(env: &EnvRef, name: &str) -> Option<JsVal> {
        let mut cur = Some(Rc::clone(env));
        while let Some(node) = cur {
            let b = node.borrow();
            if let Some((_, v)) = b.vars.get(name) { return Some(v.clone()); }
            cur = b.parent.clone();
        }
        None
    }
    fn set(env: &EnvRef, name: &str, val: JsVal) -> Result<(), String> {
        let mut cur = Some(Rc::clone(env));
        while let Some(node) = cur {
            let mut b = node.borrow_mut();
            if let Some((is_const, slot)) = b.vars.get_mut(name) {
                if *is_const { return Err(format!("assignment to const `{name}`")); }
                *slot = val;
                return Ok(());
            }
            cur = b.parent.clone();
        }
        Err(format!("undeclared identifier `{name}`"))
    }
}

#[derive(Clone)] enum ClosureBody { Block(Block), Expr(Box<Expr>) }
#[derive(Clone)]
enum JsVal {
    Undefined, Null, Bool(bool), Num(f64), Str(Vec<u16>),
    Arr(Rc<RefCell<Vec<JsVal>>>), Obj(Rc<RefCell<BTreeMap<String, JsVal>>>),
    Regex { pattern: String, flags: String },
    Closure { params: Vec<(String, Option<Expr>)>, body: ClosureBody, env: EnvRef },
    Builtin(&'static str),
}
enum Flow { None, Return(JsVal), Break, Continue }
enum ChainVal { Short, Val(JsVal, Option<JsVal>) }

fn u16_from(s: &str) -> Vec<u16> { s.encode_utf16().collect() }
fn utf8_from_u16(u: &[u16]) -> Result<String, String> { String::from_utf16(u).map_err(|_| "unpaired UTF-16 surrogate".into()) }

fn to_bool(v: &JsVal) -> bool {
    match v {
        JsVal::Undefined | JsVal::Null => false,
        JsVal::Bool(b) => *b,
        JsVal::Num(n) => *n != 0.0 && !n.is_nan(),
        JsVal::Str(u) => !u.is_empty(),
        _ => true,
    }
}

fn to_num(v: &JsVal) -> f64 {
    match v {
        JsVal::Undefined => f64::NAN,
        JsVal::Null => 0.0,
        JsVal::Bool(b) => if *b { 1.0 } else { 0.0 },
        JsVal::Num(n) => *n,
        JsVal::Str(u) => match String::from_utf16_lossy(u).trim() {
            "" => 0.0, "Infinity" | "+Infinity" => f64::INFINITY, "-Infinity" => f64::NEG_INFINITY,
            t => t.parse::<f64>().unwrap_or(f64::NAN),
        },
        _ => f64::NAN,
    }
}

fn to_int32(n: f64) -> i32 { if !n.is_finite() || n == 0.0 { 0 } else { (n.trunc().rem_euclid(4_294_967_296.0) as u32) as i32 } }
fn to_uint32(n: f64) -> u32 { to_int32(n) as u32 }

fn join_vals(items: &[JsVal], sep: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if i > 0 { out.extend_from_slice(sep); }
        if !matches!(item, JsVal::Undefined | JsVal::Null) { out.extend(to_js_string(item)); }
    }
    out
}

fn to_js_string(v: &JsVal) -> Vec<u16> {
    match v {
        JsVal::Undefined => u16_from("undefined"),
        JsVal::Null => u16_from("null"),
        JsVal::Bool(b) => u16_from(if *b { "true" } else { "false" }),
        JsVal::Num(n) if n.is_nan() => u16_from("NaN"),
        JsVal::Num(n) if *n == f64::INFINITY => u16_from("Infinity"),
        JsVal::Num(n) if *n == f64::NEG_INFINITY => u16_from("-Infinity"),
        JsVal::Num(n) if *n == 0.0 => u16_from("0"),
        JsVal::Num(n) if n.fract() == 0.0 && n.abs() < 1e20 => u16_from(&format!("{n:.0}")),
        JsVal::Num(n) => u16_from(&format!("{n}")),
        JsVal::Str(u) => u.clone(),
        JsVal::Arr(a) => join_vals(&a.borrow(), &[b',' as u16]),
        JsVal::Obj(_) => u16_from("[object Object]"),
        JsVal::Regex { pattern, flags } => u16_from(&format!("/{pattern}/{flags}")),
        JsVal::Closure { .. } | JsVal::Builtin(_) => u16_from("[function]"),
    }
}

fn strict_eq(a: &JsVal, b: &JsVal) -> bool {
    match (a, b) {
        (JsVal::Undefined, JsVal::Undefined) | (JsVal::Null, JsVal::Null) => true,
        (JsVal::Bool(x), JsVal::Bool(y)) => x == y,
        (JsVal::Num(x), JsVal::Num(y)) => x == y,
        (JsVal::Str(x), JsVal::Str(y)) => x == y,
        (JsVal::Arr(x), JsVal::Arr(y)) => Rc::ptr_eq(x, y),
        (JsVal::Obj(x), JsVal::Obj(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

fn same_value(a: &JsVal, b: &JsVal) -> bool {
    match (a, b) {
        (JsVal::Num(x), JsVal::Num(y)) => (x.is_nan() && y.is_nan()) || x.to_bits() == y.to_bits(),
        _ => strict_eq(a, b),
    }
}

fn abstract_eq(a: &JsVal, b: &JsVal) -> bool {
    match (a, b) {
        (JsVal::Null, JsVal::Undefined) | (JsVal::Undefined, JsVal::Null) => true,
        (JsVal::Num(_), JsVal::Str(_)) | (JsVal::Str(_), JsVal::Num(_)) => to_num(a) == to_num(b),
        (JsVal::Bool(_), _) => abstract_eq(&JsVal::Num(to_num(a)), b),
        (_, JsVal::Bool(_)) => abstract_eq(a, &JsVal::Num(to_num(b))),
        _ => strict_eq(a, b),
    }
}

fn typeof_str(v: &JsVal) -> &'static str {
    match v {
        JsVal::Undefined => "undefined", JsVal::Bool(_) => "boolean", JsVal::Num(_) => "number",
        JsVal::Str(_) => "string", JsVal::Closure { .. } | JsVal::Builtin(_) => "function", _ => "object",
    }
}

fn clamp_idx(raw: f64, len: usize) -> usize {
    let i = if raw.is_nan() { 0.0 } else { raw.trunc() };
    if i < 0.0 { (len as f64 + i).max(0.0) as usize } else { i.min(len as f64) as usize }
}

fn extract_params(params: &[Param]) -> Result<Vec<(String, Option<Expr>)>, String> {
    params.iter().map(|p| match &p.pat {
        Pattern::Ident(n, _) => Ok((n.clone(), p.default.clone())),
        _ => Err("unsupported parameter pattern".into()),
    }).collect()
}

struct Interp { steps: usize }

impl Interp {
    fn tick(&mut self) -> Result<(), String> { self.steps += 1; (self.steps <= MAX_STEPS).then_some(()).ok_or_else(|| "step limit".into()) }

    fn root_env() -> EnvRef {
        let env = Env::new(None, true);
        for (k, v) in [
            ("undefined", JsVal::Undefined), ("NaN", JsVal::Num(f64::NAN)), ("Infinity", JsVal::Num(f64::INFINITY)),
            ("Boolean", JsVal::Builtin("Boolean")), ("Number", JsVal::Builtin("Number")),
            ("String", JsVal::Builtin("String")), ("Object", JsVal::Builtin("Object")), ("Math", JsVal::Builtin("Math")),
        ] { Env::declare(&env, k.into(), true, false, v); }
        env
    }

    fn hoist_fns(&self, stmts: &[Stmt], env: &EnvRef) -> Result<(), String> {
        for s in stmts {
            if let Stmt::FnDecl(f) = s {
                if let (Some(name), Some(body)) = (&f.name, &f.body) {
                    let cl = JsVal::Closure { params: extract_params(&f.params)?, body: ClosureBody::Block(body.clone()), env: Rc::clone(env) };
                    Env::declare(env, name.clone(), false, false, cl);
                }
            }
        }
        Ok(())
    }

    fn decl_vars(&mut self, kind: VarKind, decls: &[VarDeclarator], env: &EnvRef) -> Result<(), String> {
        for d in decls {
            let val = match &d.init { Some(e) => self.eval_expr(e, env)?, None => JsVal::Undefined };
            match &d.pat {
                Pattern::Ident(n, _) => Env::declare(env, n.clone(), kind == VarKind::Const, kind == VarKind::Var, val),
                _ => return Err("unsupported var pattern".into()),
            }
        }
        Ok(())
    }

    fn copy_bindings(src: &EnvRef, parent: &EnvRef, names: &[String]) -> EnvRef {
        let fresh = Env::new(Some(Rc::clone(parent)), false);
        for n in names { if let Some(v) = Env::get(src, n) { Env::declare(&fresh, n.clone(), false, false, v); } }
        fresh
    }

    fn exec_stmt(&mut self, stmt: &Stmt, env: &EnvRef) -> Result<Flow, String> {
        self.tick()?;
        match stmt {
            Stmt::Empty(_) | Stmt::FnDecl(_) => Ok(Flow::None),
            Stmt::VarDecl { kind, decls, .. } => { self.decl_vars(*kind, decls, env)?; Ok(Flow::None) }
            Stmt::Block(b) => {
                let inner = Env::new(Some(Rc::clone(env)), false);
                self.hoist_fns(&b.stmts, &inner)?;
                for s in &b.stmts { let fl = self.exec_stmt(s, &inner)?; if !matches!(fl, Flow::None) { return Ok(fl); } }
                Ok(Flow::None)
            }
            Stmt::Expr(e, _) => { self.eval_expr(e, env)?; Ok(Flow::None) }
            Stmt::Return(e, _) => Ok(Flow::Return(match e { Some(x) => self.eval_expr(x, env)?, None => JsVal::Undefined })),
            Stmt::Break(_, _) => Ok(Flow::Break),
            Stmt::Continue(_, _) => Ok(Flow::Continue),
            Stmt::If { cond, then_branch, else_branch, .. } => {
                if to_bool(&self.eval_expr(cond, env)?) { self.exec_stmt(then_branch, env) }
                else if let Some(eb) = else_branch { self.exec_stmt(eb, env) } else { Ok(Flow::None) }
            }
            Stmt::Switch { disc, cases, .. } => {
                let dv = self.eval_expr(disc, env)?;
                let (mut start, mut def_idx) = (None, None);
                for (i, c) in cases.iter().enumerate() {
                    match &c.test {
                        None => def_idx = Some(i),
                        Some(t) if strict_eq(&dv, &self.eval_expr(t, env)?) => { start = Some(i); break; }
                        Some(_) => {}
                    }
                }
                let sw_env = Env::new(Some(Rc::clone(env)), false);
                if let Some(idx) = start.or(def_idx) {
                    for c in &cases[idx..] {
                        for s in &c.stmts {
                            match self.exec_stmt(s, &sw_env)? { Flow::None => {} Flow::Break => return Ok(Flow::None), other => return Ok(other) }
                        }
                    }
                }
                Ok(Flow::None)
            }
            Stmt::While { cond, body, .. } => {
                while to_bool(&self.eval_expr(cond, env)?) {
                    match self.exec_stmt(body, env)? { Flow::None | Flow::Continue => {} Flow::Break => break, r @ Flow::Return(_) => return Ok(r) }
                }
                Ok(Flow::None)
            }
            Stmt::For { init, cond, update, body, .. } => {
                let mut loop_env = Env::new(Some(Rc::clone(env)), false);
                let mut let_names = Vec::new();
                match init {
                    Some(ForInit::Var(k, ds)) => {
                        self.decl_vars(*k, ds, &loop_env)?;
                        if *k == VarKind::Let { for d in ds { if let Pattern::Ident(n, _) = &d.pat { let_names.push(n.clone()); } } }
                    }
                    Some(ForInit::Expr(e)) => { self.eval_expr(e, &loop_env)?; }
                    None => {}
                }
                while cond.as_ref().map_or(Ok(true), |c| self.eval_expr(c, &loop_env).map(|v| to_bool(&v)))? {
                    let iter_env = if let_names.is_empty() { Rc::clone(&loop_env) } else { Self::copy_bindings(&loop_env, env, &let_names) };
                    match self.exec_stmt(body, &iter_env)? { Flow::None | Flow::Continue => {} Flow::Break => break, r @ Flow::Return(_) => return Ok(r) }
                    if !let_names.is_empty() { loop_env = Self::copy_bindings(&iter_env, env, &let_names); }
                    if let Some(u) = update { self.eval_expr(u, &loop_env)?; }
                }
                Ok(Flow::None)
            }
            other => Err(format!("unsupported stmt: {other:?}")),
        }
    }

    fn eval_expr(&mut self, expr: &Expr, env: &EnvRef) -> Result<JsVal, String> {
        Ok(match self.eval_chain(expr, env)? { ChainVal::Short => JsVal::Undefined, ChainVal::Val(v, _) => v })
    }

    fn eval_chain(&mut self, expr: &Expr, env: &EnvRef) -> Result<ChainVal, String> {
        self.tick()?;
        match expr {
            Expr::Member { object, prop, optional, .. } => {
                let ChainVal::Val(base, _) = self.eval_chain(object, env)? else { return Ok(ChainVal::Short); };
                if matches!(base, JsVal::Null | JsVal::Undefined) {
                    return if *optional { Ok(ChainVal::Short) } else { Err("nullish member access".into()) };
                }
                let val = self.get_prop(&base, prop, env)?;
                Ok(ChainVal::Val(val, Some(base)))
            }
            Expr::Call { callee, args, optional, is_new: false, .. } => {
                let ChainVal::Val(func, this_v) = self.eval_chain(callee, env)? else { return Ok(ChainVal::Short); };
                if matches!(func, JsVal::Null | JsVal::Undefined) {
                    return if *optional { Ok(ChainVal::Short) } else { Err("nullish callee".into()) };
                }
                let ev: Vec<JsVal> = args.iter().map(|a| self.eval_expr(a, env)).collect::<Result<_, _>>()?;
                Ok(ChainVal::Val(self.call_val(func, this_v, ev)?, None))
            }
            _ => Ok(ChainVal::Val(self.eval_non_chain(expr, env)?, None)),
        }
    }

    fn get_prop(&mut self, base: &JsVal, prop: &MemberProp, env: &EnvRef) -> Result<JsVal, String> {
        let key = match prop {
            MemberProp::Ident(s) => s.clone(),
            MemberProp::Computed(e) => {
                let kv = self.eval_expr(e, env)?;
                if let (JsVal::Arr(a), JsVal::Num(n)) = (base, &kv) {
                    if *n >= 0.0 && n.fract() == 0.0 { return Ok(a.borrow().get(*n as usize).cloned().unwrap_or(JsVal::Undefined)); }
                }
                String::from_utf16_lossy(&to_js_string(&kv))
            }
            MemberProp::Private(p) => return Err(format!("private prop #{p} unsupported")),
        };
        Ok(match (base, key.as_str()) {
            (JsVal::Str(u), "length") => JsVal::Num(u.len() as f64),
            (JsVal::Str(_), "slice") => JsVal::Builtin("str.slice"),
            (JsVal::Str(_), "charCodeAt") => JsVal::Builtin("str.charCodeAt"),
            (JsVal::Str(_), "indexOf") => JsVal::Builtin("str.indexOf"),
            (JsVal::Arr(a), "length") => JsVal::Num(a.borrow().len() as f64),
            (JsVal::Arr(_), "map") => JsVal::Builtin("arr.map"),
            (JsVal::Arr(_), "filter") => JsVal::Builtin("arr.filter"),
            (JsVal::Arr(_), "reduce") => JsVal::Builtin("arr.reduce"),
            (JsVal::Arr(_), "join") => JsVal::Builtin("arr.join"),
            (JsVal::Arr(_), "push") => JsVal::Builtin("arr.push"),
            (JsVal::Obj(m), k) => m.borrow().get(k).cloned().unwrap_or(JsVal::Undefined),
            (JsVal::Regex { .. }, "test") => JsVal::Builtin("re.test"),
            (JsVal::Builtin("Object"), "is") => JsVal::Builtin("Object.is"),
            (JsVal::Builtin("Number"), "isNaN") => JsVal::Builtin("Number.isNaN"),
            (JsVal::Builtin("Number"), "isFinite") => JsVal::Builtin("Number.isFinite"),
            (JsVal::Builtin("Math"), "imul") => JsVal::Builtin("Math.imul"),
            (JsVal::Builtin("Math"), "clz32") => JsVal::Builtin("Math.clz32"),
            (JsVal::Builtin("Math"), "trunc") => JsVal::Builtin("Math.trunc"),
            _ => JsVal::Undefined,
        })
    }

    fn call_val(&mut self, func: JsVal, this_v: Option<JsVal>, args: Vec<JsVal>) -> Result<JsVal, String> {
        let arg = |i: usize| args.get(i).cloned().unwrap_or(JsVal::Undefined);
        match func {
            JsVal::Closure { params, body, env } => {
                let cenv = Env::new(Some(env), true);
                for (i, (name, def)) in params.into_iter().enumerate() {
                    let v = match args.get(i) {
                        Some(x) if !matches!(x, JsVal::Undefined) => x.clone(),
                        _ => match def { Some(d) => self.eval_expr(&d, &cenv)?, None => JsVal::Undefined },
                    };
                    Env::declare(&cenv, name, false, false, v);
                }
                match body {
                    ClosureBody::Expr(e) => self.eval_expr(&e, &cenv),
                    ClosureBody::Block(b) => {
                        self.hoist_fns(&b.stmts, &cenv)?;
                        for s in &b.stmts { if let Flow::Return(v) = self.exec_stmt(s, &cenv)? { return Ok(v); } }
                        Ok(JsVal::Undefined)
                    }
                }
            }
            JsVal::Builtin("Boolean") => Ok(JsVal::Bool(to_bool(&arg(0)))),
            JsVal::Builtin("Number") => Ok(JsVal::Num(if args.is_empty() { 0.0 } else { to_num(&arg(0)) })),
            JsVal::Builtin("String") => Ok(JsVal::Str(if args.is_empty() { Vec::new() } else { to_js_string(&arg(0)) })),
            JsVal::Builtin("Object.is") => Ok(JsVal::Bool(same_value(&arg(0), &arg(1)))),
            JsVal::Builtin("Number.isNaN") => Ok(JsVal::Bool(matches!(arg(0), JsVal::Num(n) if n.is_nan()))),
            JsVal::Builtin("Number.isFinite") => Ok(JsVal::Bool(matches!(arg(0), JsVal::Num(n) if n.is_finite()))),
            JsVal::Builtin("Math.imul") => Ok(JsVal::Num(f64::from(to_int32(to_num(&arg(0))).wrapping_mul(to_int32(to_num(&arg(1))))))),
            JsVal::Builtin("Math.clz32") => Ok(JsVal::Num(f64::from(to_uint32(to_num(&arg(0))).leading_zeros()))),
            JsVal::Builtin("Math.trunc") => Ok(JsVal::Num(to_num(&arg(0)).trunc())),
            JsVal::Builtin(m) if m.starts_with("str.") => {
                let Some(JsVal::Str(u)) = this_v else { return Err("bad str receiver".into()); };
                Ok(match m {
                    "str.slice" => {
                        let s = clamp_idx(to_num(&arg(0)), u.len());
                        let e = if matches!(args.get(1), None | Some(JsVal::Undefined)) { u.len() } else { clamp_idx(to_num(&arg(1)), u.len()) };
                        JsVal::Str(if e <= s { Vec::new() } else { u[s..e].to_vec() })
                    }
                    "str.charCodeAt" => {
                        let i = to_num(&arg(0)).trunc();
                        JsVal::Num(if i.is_nan() || i < 0.0 || (i as usize) >= u.len() { f64::NAN } else { f64::from(u[i as usize]) })
                    }
                    _ => {
                        let needle = to_js_string(&arg(0));
                        JsVal::Num(if needle.is_empty() { 0.0 } else { u.windows(needle.len()).position(|w| w == needle.as_slice()).map_or(-1.0, |i| i as f64) })
                    }
                })
            }
            JsVal::Builtin(m) if m.starts_with("arr.") => {
                let Some(JsVal::Arr(a)) = this_v else { return Err("bad arr receiver".into()); };
                match m {
                    "arr.join" => {
                        let sep = if matches!(args.first(), None | Some(JsVal::Undefined)) { vec![b',' as u16] } else { to_js_string(&arg(0)) };
                        Ok(JsVal::Str(join_vals(&a.borrow(), &sep)))
                    }
                    "arr.push" => { let mut b = a.borrow_mut(); b.extend(args); Ok(JsVal::Num(b.len() as f64)) }
                    "arr.map" => {
                        let (items, cb, mut out) = (a.borrow().clone(), arg(0), Vec::new());
                        for (i, x) in items.into_iter().enumerate() { out.push(self.call_val(cb.clone(), None, vec![x, JsVal::Num(i as f64)])?); }
                        Ok(JsVal::Arr(Rc::new(RefCell::new(out))))
                    }
                    "arr.filter" => {
                        let (items, cb, mut out) = (a.borrow().clone(), arg(0), Vec::new());
                        for (i, x) in items.into_iter().enumerate() {
                            if to_bool(&self.call_val(cb.clone(), None, vec![x.clone(), JsVal::Num(i as f64)])?) { out.push(x); }
                        }
                        Ok(JsVal::Arr(Rc::new(RefCell::new(out))))
                    }
                    _ => {
                        let (items, cb) = (a.borrow().clone(), arg(0));
                        let (mut acc, start) = if args.len() >= 2 { (arg(1), 0) } else if !items.is_empty() { (items[0].clone(), 1) } else { return Err("empty reduce".into()); };
                        for (i, x) in items.into_iter().enumerate().skip(start) { acc = self.call_val(cb.clone(), None, vec![acc, x, JsVal::Num(i as f64)])?; }
                        Ok(acc)
                    }
                }
            }
            JsVal::Builtin("re.test") => {
                let Some(JsVal::Regex { mut pattern, flags }) = this_v else { return Err("bad regex".into()); };
                let mut input = utf8_from_u16(&to_js_string(&arg(0)))?;
                if flags.contains('i') { pattern = pattern.to_ascii_lowercase(); input = input.to_ascii_lowercase(); }
                Ok(JsVal::Bool(Regex::compile(&pattern).map_err(|e| format!("regex: {e:?}"))?.is_match(&input)))
            }
            _ => Err("value is not callable".into()),
        }
    }

    fn eval_non_chain(&mut self, expr: &Expr, env: &EnvRef) -> Result<JsVal, String> {
        match expr {
            Expr::Paren(e, _) => self.eval_expr(e, env),
            Expr::Null(_) => Ok(JsVal::Null),
            Expr::Bool(b, _) => Ok(JsVal::Bool(*b)),
            Expr::Number { value, .. } => Ok(JsVal::Num(*value)),
            Expr::Str(s, _) => Ok(JsVal::Str(u16_from(s))),
            Expr::Regex { pattern, flags, .. } => Ok(JsVal::Regex { pattern: pattern.clone(), flags: flags.clone() }),
            Expr::Ident(n, _) => Env::get(env, n).ok_or_else(|| format!("ReferenceError: {n}")),
            Expr::Template { quasis, exprs, .. } => {
                let mut out = Vec::new();
                for (i, q) in quasis.iter().enumerate() {
                    out.extend(u16_from(q));
                    if let Some(e) = exprs.get(i) { out.extend(to_js_string(&self.eval_expr(e, env)?)); }
                }
                Ok(JsVal::Str(out))
            }
            Expr::Array(els, _) => Ok(JsVal::Arr(Rc::new(RefCell::new(
                els.iter().map(|el| match el { Some(e) => self.eval_expr(e, env), None => Ok(JsVal::Undefined) }).collect::<Result<_, _>>()?
            )))),
            Expr::Object(props, _) => {
                let mut map = BTreeMap::new();
                for p in props {
                    let ObjProp::KeyValue { key, value, .. } = p else { return Err("unsupported obj prop".into()); };
                    map.insert(key.static_name().ok_or("computed obj key")?.into(), self.eval_expr(value, env)?);
                }
                Ok(JsVal::Obj(Rc::new(RefCell::new(map))))
            }
            Expr::Arrow { params, body, .. } => Ok(JsVal::Closure {
                params: extract_params(params)?,
                body: match body { ArrowBody::Block(b) => ClosureBody::Block(b.clone()), ArrowBody::Expr(e) => ClosureBody::Expr(e.clone()) },
                env: Rc::clone(env),
            }),
            Expr::FnExpr(f) => Ok(JsVal::Closure {
                params: extract_params(&f.params)?, body: ClosureBody::Block(f.body.clone().ok_or("missing fn body")?), env: Rc::clone(env),
            }),
            Expr::Ternary { cond, then_expr, else_expr, .. } => {
                if to_bool(&self.eval_expr(cond, env)?) { self.eval_expr(then_expr, env) } else { self.eval_expr(else_expr, env) }
            }
            Expr::Unary { op, arg, prefix, .. } => match op {
                UnaryOp::Not => Ok(JsVal::Bool(!to_bool(&self.eval_expr(arg, env)?))),
                UnaryOp::BitNot => Ok(JsVal::Num(f64::from(!to_int32(to_num(&self.eval_expr(arg, env)?))))),
                UnaryOp::Plus => Ok(JsVal::Num(to_num(&self.eval_expr(arg, env)?))),
                UnaryOp::Minus => Ok(JsVal::Num(-to_num(&self.eval_expr(arg, env)?))),
                UnaryOp::Void => { self.eval_expr(arg, env)?; Ok(JsVal::Undefined) }
                UnaryOp::TypeOf => Ok(JsVal::Str(u16_from(match arg.as_ref() {
                    Expr::Ident(n, _) => Env::get(env, n).as_ref().map_or("undefined", typeof_str),
                    _ => typeof_str(&self.eval_expr(arg, env)?),
                }))),
                UnaryOp::Inc | UnaryOp::Dec => {
                    let Expr::Ident(n, _) = arg.as_ref() else { return Err("inc/dec requires ident".into()); };
                    let old = to_num(&Env::get(env, n).ok_or_else(|| format!("ReferenceError: {n}"))?);
                    let nv = if *op == UnaryOp::Inc { old + 1.0 } else { old - 1.0 };
                    Env::set(env, n, JsVal::Num(nv))?;
                    Ok(JsVal::Num(if *prefix { nv } else { old }))
                }
                _ => Err(format!("unsupported unary {op:?}")),
            },
            Expr::Assign { op, left, right, .. } => {
                let Expr::Ident(n, _) = left.as_ref() else { return Err("assign requires ident".into()); };
                let rv = self.eval_expr(right, env)?;
                let next = match op {
                    AssignOp::Assign => rv,
                    _ => {
                        let lv = Env::get(env, n).ok_or_else(|| format!("ReferenceError: {n}"))?;
                        let bop = match op {
                            AssignOp::Add => BinaryOp::Add, AssignOp::Sub => BinaryOp::Sub, AssignOp::Mul => BinaryOp::Mul,
                            AssignOp::Div => BinaryOp::Div, AssignOp::BitOr => BinaryOp::BitOr, AssignOp::BitAnd => BinaryOp::BitAnd,
                            AssignOp::BitXor => BinaryOp::BitXor, _ => return Err(format!("unsupported assign {op:?}")),
                        };
                        apply_binop(bop, lv, rv)?
                    }
                };
                Env::set(env, n, next.clone())?;
                Ok(next)
            }
            Expr::Binary { op, left, right, .. } => match op {
                BinaryOp::And => { let l = self.eval_expr(left, env)?; if to_bool(&l) { self.eval_expr(right, env) } else { Ok(l) } }
                BinaryOp::Or => { let l = self.eval_expr(left, env)?; if to_bool(&l) { Ok(l) } else { self.eval_expr(right, env) } }
                BinaryOp::Nullish => { let l = self.eval_expr(left, env)?; if matches!(l, JsVal::Null | JsVal::Undefined) { self.eval_expr(right, env) } else { Ok(l) } }
                BinaryOp::Comma => { self.eval_expr(left, env)?; self.eval_expr(right, env) }
                _ => { let l = self.eval_expr(left, env)?; let r = self.eval_expr(right, env)?; apply_binop(*op, l, r) }
            },
            other => Err(format!("unsupported expr: {other:?}")),
        }
    }
}

fn apply_binop(op: BinaryOp, l: JsVal, r: JsVal) -> Result<JsVal, String> {
    Ok(match op {
        BinaryOp::Add if matches!(l, JsVal::Str(_)) || matches!(r, JsVal::Str(_)) => {
            let mut out = to_js_string(&l); out.extend(to_js_string(&r)); JsVal::Str(out)
        }
        BinaryOp::Add => JsVal::Num(to_num(&l) + to_num(&r)),
        BinaryOp::Sub => JsVal::Num(to_num(&l) - to_num(&r)),
        BinaryOp::Mul => JsVal::Num(to_num(&l) * to_num(&r)),
        BinaryOp::Div => JsVal::Num(to_num(&l) / to_num(&r)),
        BinaryOp::Rem => JsVal::Num(to_num(&l) % to_num(&r)),
        BinaryOp::Pow => JsVal::Num(to_num(&l).powf(to_num(&r))),
        BinaryOp::StrictEq => JsVal::Bool(strict_eq(&l, &r)),
        BinaryOp::StrictNe => JsVal::Bool(!strict_eq(&l, &r)),
        BinaryOp::Eq => JsVal::Bool(abstract_eq(&l, &r)),
        BinaryOp::Ne => JsVal::Bool(!abstract_eq(&l, &r)),
        BinaryOp::Lt => JsVal::Bool(match (&l, &r) { (JsVal::Str(a), JsVal::Str(b)) => a < b, _ => to_num(&l) < to_num(&r) }),
        BinaryOp::Le => JsVal::Bool(match (&l, &r) { (JsVal::Str(a), JsVal::Str(b)) => a <= b, _ => to_num(&l) <= to_num(&r) }),
        BinaryOp::Gt => JsVal::Bool(match (&l, &r) { (JsVal::Str(a), JsVal::Str(b)) => a > b, _ => to_num(&l) > to_num(&r) }),
        BinaryOp::Ge => JsVal::Bool(match (&l, &r) { (JsVal::Str(a), JsVal::Str(b)) => a >= b, _ => to_num(&l) >= to_num(&r) }),
        BinaryOp::BitOr => JsVal::Num(f64::from(to_int32(to_num(&l)) | to_int32(to_num(&r)))),
        BinaryOp::BitAnd => JsVal::Num(f64::from(to_int32(to_num(&l)) & to_int32(to_num(&r)))),
        BinaryOp::BitXor => JsVal::Num(f64::from(to_int32(to_num(&l)) ^ to_int32(to_num(&r)))),
        BinaryOp::Shl => JsVal::Num(f64::from(to_int32(to_num(&l)).wrapping_shl(to_uint32(to_num(&r)) & 31))),
        BinaryOp::Shr => JsVal::Num(f64::from(to_int32(to_num(&l)).wrapping_shr(to_uint32(to_num(&r)) & 31))),
        BinaryOp::UShr => JsVal::Num(f64::from(to_uint32(to_num(&l)).wrapping_shr(to_uint32(to_num(&r)) & 31))),
        _ => return Err(format!("unsupported binop {op:?}")),
    })
}

/// Parses and evaluates a JS function `body` via `vuro-ts-frontend-v2` and returns `String(result)`.
pub fn eval_js_subset(body: &str) -> Result<String, String> {
    let wrapped = format!("function __t262() {{\n{body}\n}}\n__t262();");
    let parsed = parse_source(&wrapped, SourceMode::Js);
    if !parsed.diagnostics.is_empty() { return Err(format!("parse error: {}", parsed.diagnostics[0].message)); }
    let stmts: Vec<Stmt> = parsed.program.items.into_iter().map(|it| match it {
        ModuleItem::Stmt(s) => Ok(s), _ => Err(String::from("unexpected module item")),
    }).collect::<Result<Vec<_>, String>>()?;
    let (mut interp, env, mut last) = (Interp { steps: 0 }, Interp::root_env(), JsVal::Undefined);
    interp.hoist_fns(&stmts, &env)?;
    for s in &stmts {
        if let Stmt::Expr(e, _) = s { last = interp.eval_expr(e, &env)?; } else { interp.exec_stmt(s, &env)?; }
    }
    utf8_from_u16(&to_js_string(&last))
}

macro_rules! t262 { ($id:expr, $cat:expr, $body:expr) => { Test262Case { id: $id, category: $cat, body: $body } }; }

/// Curated 36-vector Test262-style static subset (12 categories x 3 vectors).
pub const TEST262_CASES: [Test262Case; 36] = [
    t262!("t262_ieee_add", "ieee754", "return `${0.1 + 0.2 === 0.3}:${(1.5 * 4) - 2.25}:${Number.isFinite(9007199254740991)}`;"),
    t262!("t262_ieee_imul_clz", "ieee754", "return `${Math.imul(0xffffffff, 5)}:${Math.imul(0x10001, 0x10001)}:${Math.clz32(1)}:${Math.clz32(0)}`;"),
    t262!("t262_ieee_rem_pow", "ieee754", "return `${(-7.5) % 2}:${7.5 % -2}:${2 ** 10}:${Math.trunc(-3.9)}`;"),
    t262!("t262_bit_or0", "to_int32_bitwise", "return `${2147483648 | 0}:${(-2147483649) | 0}:${3.9 | 0}:${(-3.9) | 0}:${NaN | 0}`;"),
    t262!("t262_bit_ushr0", "to_int32_bitwise", "return `${(-1) >>> 0}:${(-42) >>> 2}:${4294967297 >>> 0}:${Infinity >>> 0}`;"),
    t262!("t262_bit_shifts", "to_int32_bitwise", "return `${1 << 33}:${(-16) >> 2}:${(13 & 7) ^ (~2)}:${0x80000000 >> 31}`;"),
    t262!("t262_div_zero", "div_zero_neg_zero", "return `${1 / 0}:${(-1) / 0}:${0 / 0}:${Number.isNaN(0 / 0)}:${Number.isFinite(1 / 0)}`;"),
    t262!("t262_neg_zero_fmt", "div_zero_neg_zero", "const nz = -0; return `${String(nz)}:${Object.is(nz, -0)}:${Object.is(nz, 0)}:${1 / nz}`;"),
    t262!("t262_neg_zero_eq", "div_zero_neg_zero", "const z = -1 * 0; return `${z === 0}:${Object.is(z + 0, 0)}:${Object.is(z + (-0), -0)}:${Object.is(NaN, NaN)}`;"),
    t262!("t262_bool_falsy", "bool_coercion", "return [0, -0, NaN, '', null, undefined, false].map((x) => Boolean(x)).join(',');"),
    t262!("t262_bool_truthy", "bool_coercion", "return ['0', 'false', ' ', [], {}, -1, Infinity].map((x) => Boolean(x)).join(',');"),
    t262!("t262_bool_typeof", "bool_coercion", "return `${!''}:${!!42}:${typeof null}:${typeof undefined}:${typeof (()=>{})}:${null == undefined}:${null === undefined}`;"),
    t262!("t262_sc_and", "short_circuit", "let hits = 0; const bump = (v) => { hits++; return v; }; return `${0 && bump(9)}:${3 && bump(7)}:${hits}`;"),
    t262!("t262_sc_or", "short_circuit", "let hits = 0; const bump = (v) => { hits++; return v; }; return `${'ok' || bump('no')}:${'' || bump('yes')}:${hits}`;"),
    t262!("t262_sc_nullish", "short_circuit", "let hits = 0; const bump = (v) => { hits++; return v; }; return `${0 ?? bump(1)}:${'' ?? bump(2)}:${false ?? bump(3)}:${null ?? bump(4)}:${undefined ?? bump(5)}:${hits}`;"),
    t262!("t262_str_utf16_len", "string_utf16", "return `${'cafe'.length}:${'😀'.length}:${'a😀b'.length}:${'🚀✨'.length}`;"),
    t262!("t262_str_utf16_slice", "string_utf16", "const s = 'a😀b'; return `${s.slice(0, 1)}:${s.slice(1, 2).charCodeAt(0)}:${s.slice(2, 3).charCodeAt(0)}:${s.slice(-1)}:${s.slice(1, 3)}`;"),
    t262!("t262_str_methods", "string_utf16", "const s = 'abcdef'; return `${s.slice(2, -1)}:${s.slice(4, 2)}:${s.indexOf('cd')}:${s.indexOf('zz')}:${s.charCodeAt(99)}`;"),
    t262!("t262_arr_map", "array_hof", "return [1, 2, 3, 4, 5].map((x, i) => x * x + i).join(',');"),
    t262!("t262_arr_filter", "array_hof", "return [2, 3, 4, 5, 6, 8].filter((x, i) => x % 2 === 0 && i >= 2).join(',');"),
    t262!("t262_arr_reduce", "array_hof", "return String([1, 2, 3, 4, 5, 6].filter((x) => x % 2 === 1).map((x) => x * 10).reduce((a, b, i) => a + b + i, 5));"),
    t262!("t262_sw_fallthrough", "switch_fallthrough", "let out = ''; switch (2) { case 1: out += 'a'; case 2: out += 'b'; case 3: out += 'c'; break; default: out += 'd'; } return out;"),
    t262!("t262_sw_mid_default", "switch_fallthrough", "let n = 0; switch (9) { case 1: n += 1; break; default: n += 10; case 2: n += 20; case 3: n += 30; break; case 4: n += 40; } return String(n);"),
    t262!("t262_sw_strict", "switch_fallthrough", "let tag = 'none'; switch ('1') { case 1: tag = 'num'; break; case '1': tag = 'str'; break; } return tag;"),
    t262!("t262_scope_shadow", "block_shadowing", "let x = 'outer'; let seen = ''; { let x = 'inner'; seen = x; { const x = 'deep'; seen += ':' + x; } } return seen + ':' + x;"),
    t262!("t262_scope_for_let", "block_shadowing", "let i = 99; const fns = []; for (let i = 0; i < 4; i++) { fns.push(() => i * 2); } return fns.map((f) => f()).join(',') + '|' + i;"),
    t262!("t262_scope_siblings", "block_shadowing", "let acc = 0; { const v = 7; acc += v; } { const v = 13; acc += v; } let v = 2; return String(acc + v);"),
    t262!("t262_closure_counter", "closure_capture", "function mk(start) { let n = start; return (step = 1) => { n += step; return n; }; } const c = mk(10); return `${c()}:${c(5)}:${c()}`;"),
    t262!("t262_closure_isolated", "closure_capture", "const mk = (seed) => { let x = seed; return () => ++x; }; const a = mk(0); const b = mk(100); return `${a()}:${b()}:${a()}:${b()}`;"),
    t262!("t262_closure_curry", "closure_capture", "const add = (a) => (b) => (c) => a * 100 + b * 10 + c; return `${add(3)(4)(5)}:${add(9)(0)(2)}`;"),
    t262!("t262_opt_prop", "nullish_chaining", "const a = { b: { c: 42 } }; const n = null; const u = { b: undefined }; return `${a?.b?.c ?? -1}:${n?.b.c ?? -2}:${u?.b?.c ?? -3}`;"),
    t262!("t262_opt_index", "nullish_chaining", "const xs = [10, 20, 30]; const empty = null; return `${xs?.[1]}:${xs?.[9] ?? 'miss'}:${empty?.[1] ?? 'nil'}`;"),
    t262!("t262_opt_call", "nullish_chaining", "let side = 0; const arg = () => { side++; return 7; }; const fn1 = (x) => x * 3; const fn2 = null; return `${fn1?.(arg())}:${fn2?.(arg()) ?? 'skip'}:${side}`;"),
    t262!("t262_re_classes", "regex_classes", "const r1 = /^[a-z]+[0-9]{2,4}$/; const r2 = /^[^0-9]+$/; return `${r1.test('ab12')}:${r1.test('ab1')}:${r1.test('ab12345')}:${r2.test('hello')}:${r2.test('he2lo')}`;"),
    t262!("t262_re_quant_alt", "regex_classes", "const r1 = /^(cat|dog)(s)?$/; const r2 = /^ab+c*d?$/; return `${r1.test('cats')}:${r1.test('dog')}:${r1.test('bird')}:${r2.test('abbbd')}:${r2.test('ac')}`;"),
    t262!("t262_re_hex_token", "regex_classes", "const r = /^err:[A-F0-9]{4}:[a-z_]+$/; return `${r.test('err:0AF9:bad_sig')}:${r.test('err:0af9:low')}:${r.test('err:123:short')}`;"),
];

/// Evaluates all 36 Test262 static-subset vectors in pure Rust and one batched Node.js child process.
pub fn run_test262_oracle(node_bin: &str) -> Result<Test262Report, String> {
    let mut script = String::from("const fns = [\n");
    for c in &TEST262_CASES { script.push_str(&format!("  function() {{ {} }},\n", c.body)); }
    script.push_str("];\nfor (let i = 0; i < fns.length; i++) process.stdout.write(i + ':' + Buffer.from(String(fns[i]()), 'utf8').toString('hex') + '\\n');\n");
    let mut child = Command::new(node_bin).arg("-").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("failed to spawn `{node_bin}`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() { stdin.write_all(script.as_bytes()).map_err(|e| format!("stdin write: {e}"))?; }
    let out = child.wait_with_output().map_err(|e| format!("wait Node Test262: {e}"))?;
    if !out.status.success() { return Err(format!("Node Test262 exited {}: {}", out.status, String::from_utf8_lossy(&out.stderr))); }
    let mut node_map = BTreeMap::new();
    for line in String::from_utf8(out.stdout).map_err(|e| e.to_string())?.lines() {
        let (idx_s, hex_s) = line.split_once(':').ok_or_else(|| format!("bad Test262 line: {line}"))?;
        node_map.insert(idx_s.parse::<usize>().map_err(|e| e.to_string())?, decode_hex_utf8(hex_s)?);
    }
    let mut outcomes = Vec::with_capacity(TEST262_CASES.len());
    let mut matched = 0;
    for (idx, c) in TEST262_CASES.iter().enumerate() {
        let vuro_output = eval_js_subset(c.body).map_err(|e| format!("{}: {e}", c.id))?;
        let node_output = node_map.remove(&idx).ok_or_else(|| format!("missing Node output for {}", c.id))?;
        let ok = vuro_output == node_output;
        if ok { matched += 1; }
        outcomes.push(Test262Outcome { id: c.id, category: c.category, vuro_output, node_output, matched: ok });
    }
    Ok(Test262Report { scope: TEST262_SCOPE, total: outcomes.len(), matched, divergences: outcomes.len() - matched, outcomes })
}
