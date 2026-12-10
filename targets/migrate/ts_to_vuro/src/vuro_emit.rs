//! Canonical zero-sugar VURO v1 `.vuro` emitter and machine-readable MigrationReport JSON serializer.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use crate::soa_analyzer::{
    AnalyzedModule, MigrationReport, RequiredHelpers, VuroExpr, VuroFn, VuroPipeStage, VuroStmt,
    VuroStruct, VuroType,
};
use crate::ts_parser::{TsAssignOp, TsBinOp, TsUnaryOp};

const VURO_KEYWORDS: &[&str] = &[
    "module", "import", "struct", "fn", "inout", "effect", "pure", "io", "async", "pre", "post",
    "let", "mut", "if", "else", "while", "for", "in", "match", "some", "none", "return", "true",
    "false", "i32", "i64", "u32", "u64", "f32", "f64", "bool", "str", "void", "Table", "Pool",
    "Handle", "Slice", "Option", "Arena",
];

pub fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    for (idx, ch) in raw.chars().enumerate() {
        let valid = if idx == 0 { ch.is_ascii_alphabetic() || ch == '_' } else { ch.is_ascii_alphanumeric() || ch == '_' };
        out.push(if valid { ch } else { '_' });
    }
    if out.is_empty() { out.push_str("v_ident"); }
    if VURO_KEYWORDS.contains(&out.as_str()) { out.push_str("_v"); }
    out
}

pub fn sanitize_module_path(raw: &str) -> String {
    let segs: Vec<String> = raw.split("::").filter(|s| !s.is_empty()).map(sanitize_ident).collect();
    if segs.is_empty() { "migrated::module_v".into() } else { segs.join("::") }
}

pub fn emit_vuro(module: &AnalyzedModule, report: &mut MigrationReport) -> String {
    let mut e = Emitter { out: String::with_capacity(4096), line: 1 };
    e.writeln(&format!("module {};", sanitize_module_path(&module.module_path)));
    e.writeln("");
    e.emit_helpers(&module.helpers);

    let mut struct_lines = HashMap::new();
    for s in &module.structs {
        struct_lines.insert(s.name.clone(), e.line);
        e.emit_struct(s);
        e.writeln("");
    }
    let mut fn_lines = HashMap::new();
    for f in &module.functions {
        fn_lines.insert(f.name.clone(), e.line);
        e.emit_fn(f);
        e.writeln("");
    }
    for row in &mut report.traceability_rows {
        let map = if row.vuro_kind == "struct" { Some(&struct_lines) } else if row.vuro_kind == "fn" { Some(&fn_lines) } else { None };
        if let Some(m) = map {
            if let Some(&ln) = m.get(&row.vuro_symbol) {
                row.vuro_line = ln;
                row.vuro_symbol = sanitize_ident(&row.vuro_symbol);
            }
        }
    }
    e.out
}

struct Emitter { out: String, line: u32 }

impl Emitter {
    fn writeln(&mut self, s: &str) {
        self.out.push_str(s);
        self.out.push('\n');
        self.line += 1 + s.bytes().filter(|&b| b == b'\n').count() as u32;
    }

    fn emit_helpers(&mut self, h: &RequiredHelpers) {
        let shims: &[(bool, &str)] = &[
            (h.host_log_str, "fn host_log(msg: str) -> void\n    effect(io)\n{\n    return;\n}\n"),
            (h.host_log_f64, "fn host_log_f64(val: f64) -> void\n    effect(io)\n{\n    return;\n}\n"),
            (h.host_log_i64, "fn host_log_i64(val: i64) -> void\n    effect(io)\n{\n    return;\n}\n"),
            (h.host_log_u64, "fn host_log_u64(val: u64) -> void\n    effect(io)\n{\n    return;\n}\n"),
            (h.host_log_bool, "fn host_log_bool(val: bool) -> void\n    effect(io)\n{\n    return;\n}\n"),
            (h.host_fetch, "fn host_fetch(url: str) -> str\n    effect(async)\n{\n    return url;\n}\n"),
            (h.str_concat, "fn str_concat(a: str, b: str) -> str\n    effect(pure)\n{\n    return a;\n}\n"),
            (h.math_abs, "fn math_abs(x: f64) -> f64\n    effect(pure)\n{\n    if x < 0.0f64 {\n        return -x;\n    }\n    return x;\n}\n"),
            (h.math_min, "fn math_min(a: f64, b: f64) -> f64\n    effect(pure)\n{\n    if a < b {\n        return a;\n    }\n    return b;\n}\n"),
            (h.math_max, "fn math_max(a: f64, b: f64) -> f64\n    effect(pure)\n{\n    if a > b {\n        return a;\n    }\n    return b;\n}\n"),
            (h.math_sqrt, "fn math_sqrt(x: f64) -> f64\n    effect(pure)\n{\n    if x <= 0.0f64 {\n        return 0.0f64;\n    }\n    let mut g: f64 = x;\n    for iter_idx in 0i64..8i64 {\n        g = 0.5f64 * (g + x / g);\n    }\n    return g;\n}\n"),
        ];
        for &(needed, code) in shims { if needed { self.writeln(code); } }
    }

    fn emit_struct(&mut self, s: &VuroStruct) {
        self.writeln(&format!("struct {} {{", sanitize_ident(&s.name)));
        for (fname, fty) in &s.fields { self.writeln(&format!("    {}: {},", sanitize_ident(fname), format_vuro_type(fty))); }
        self.writeln("}");
    }

    fn emit_fn(&mut self, f: &VuroFn) {
        let (mut active, mut rename) = (HashSet::new(), HashMap::new());
        let params: Vec<String> = f.params.iter().map(|p| {
            let pn = alloc_unique_name(&p.name, &mut active);
            rename.insert(p.name.clone(), pn.clone());
            format!("{}: {}{}", pn, if p.is_inout { "inout " } else { "" }, format_vuro_type(&p.ty))
        }).collect();
        self.writeln(&format!("fn {}({}) -> {}", sanitize_ident(&f.name), params.join(", "), format_vuro_type(&f.ret_ty)));
        self.writeln(&format!("    effect({})", f.effect.as_str()));
        self.writeln("{");
        self.emit_stmts(&f.body, 1, &mut active, &mut rename);
        self.writeln("}");
    }

    fn emit_stmts(&mut self, stmts: &[VuroStmt], depth: usize, active: &mut HashSet<String>, rename: &mut HashMap<String, String>) {
        let ind = "    ".repeat(depth);
        for s in stmts {
            match s {
                VuroStmt::Let { is_mut, name, ty, init } => {
                    let init_s = self.fmt_expr(init, depth, active, rename);
                    let vn = alloc_unique_name(name, active);
                    rename.insert(name.clone(), vn.clone());
                    let kw = if *is_mut { "let mut" } else { "let" };
                    self.writeln(&format!("{}{} {}: {} = {};", ind, kw, vn, format_vuro_type(ty), init_s));
                }
                VuroStmt::Assign { target, op, value } => {
                    let ops = match op { TsAssignOp::AddEq => "+=", TsAssignOp::SubEq => "-=", TsAssignOp::MulEq => "*=", TsAssignOp::DivEq => "/=", _ => "=" };
                    self.writeln(&format!("{}{} {} {};", ind, self.fmt_expr(target, depth, active, rename), ops, self.fmt_expr(value, depth, active, rename)));
                }
                VuroStmt::ExprStmt(expr) => self.writeln(&format!("{}{};", ind, self.fmt_expr(expr, depth, active, rename))),
                VuroStmt::If { cond, then_body, else_body } => {
                    self.writeln(&format!("{}if {} {{", ind, self.fmt_expr(cond, depth, active, rename)));
                    let (mut ta, mut tr) = (active.clone(), rename.clone());
                    self.emit_stmts(then_body, depth + 1, &mut ta, &mut tr);
                    if else_body.is_empty() { self.writeln(&format!("{}}}", ind)); } else {
                        self.writeln(&format!("{}}} else {{", ind));
                        let (mut ea, mut er) = (active.clone(), rename.clone());
                        self.emit_stmts(else_body, depth + 1, &mut ea, &mut er);
                        self.writeln(&format!("{}}}", ind));
                    }
                }
                VuroStmt::While { cond, body } => {
                    self.writeln(&format!("{}while {} {{", ind, self.fmt_expr(cond, depth, active, rename)));
                    let (mut ba, mut br) = (active.clone(), rename.clone());
                    self.emit_stmts(body, depth + 1, &mut ba, &mut br);
                    self.writeln(&format!("{}}}", ind));
                }
                VuroStmt::ForRange { var, start, end, body } => {
                    let (ss, es) = (self.fmt_expr(start, depth, active, rename), self.fmt_expr(end, depth, active, rename));
                    let (mut ba, mut br) = (active.clone(), rename.clone());
                    let vn = alloc_unique_name(var, &mut ba);
                    br.insert(var.clone(), vn.clone());
                    self.writeln(&format!("{}for {} in {}..{} {{", ind, vn, ss, es));
                    self.emit_stmts(body, depth + 1, &mut ba, &mut br);
                    self.writeln(&format!("{}}}", ind));
                }
                VuroStmt::MatchOption { scrutinee, some_var, some_body, none_body } => {
                    let sc = self.fmt_expr(scrutinee, depth, active, rename);
                    let (mut sa, mut sr) = (active.clone(), rename.clone());
                    let sv = alloc_unique_name(some_var, &mut sa);
                    sr.insert(some_var.clone(), sv.clone());
                    self.writeln(&format!("{}match {} {{", ind, sc));
                    self.writeln(&format!("{}    some({}) -> {{", ind, sv));
                    self.emit_stmts(some_body, depth + 2, &mut sa, &mut sr);
                    self.writeln(&format!("{}    }},", ind));
                    self.writeln(&format!("{}    none -> {{", ind));
                    let (mut na, mut nr) = (active.clone(), rename.clone());
                    self.emit_stmts(none_body, depth + 2, &mut na, &mut nr);
                    self.writeln(&format!("{}    }}", ind));
                    self.writeln(&format!("{}}}", ind));
                }
                VuroStmt::Return(val) => match val {
                    Some(e) => self.writeln(&format!("{}return {};", ind, self.fmt_expr(e, depth, active, rename))),
                    None => self.writeln(&format!("{}return;", ind)),
                },
            }
        }
    }

    fn fmt_expr(&self, expr: &VuroExpr, depth: usize, active: &HashSet<String>, rename: &HashMap<String, String>) -> String {
        match expr {
            VuroExpr::IntLit(v, ty) => format!("{}{}", v, match ty { VuroType::I32 => "i32", VuroType::U32 => "u32", VuroType::U64 => "u64", _ => "i64" }),
            VuroExpr::FloatLit(v, ty) => format_float_lit(*v, if *ty == VuroType::F32 { "f32" } else { "f64" }),
            VuroExpr::BoolLit(b) => if *b { "true" } else { "false" }.into(),
            VuroExpr::StrLit(s) => format!("\"{}\"", escape_vuro_str(s)),
            VuroExpr::NoneLit => "none".into(),
            VuroExpr::SomeExpr(i) => format!("some({})", self.fmt_expr(i, depth, active, rename)),
            VuroExpr::Var(n) => rename.get(n).cloned().unwrap_or_else(|| sanitize_ident(n)),
            VuroExpr::Unary { op, operand } => {
                let sym = match op { TsUnaryOp::Neg => "-", TsUnaryOp::BitNot => "~", _ => "!" };
                let inner = self.fmt_expr(operand, depth, active, rename);
                if matches!(operand.as_ref(), VuroExpr::Binary { .. }) { format!("{}({})", sym, inner) } else { format!("{}{}", sym, inner) }
            }
            VuroExpr::Binary { op, lhs, rhs } => {
                let p = vuro_bin_prec(*op);
                format!("{} {} {}", self.fmt_child(lhs, p, false, depth, active, rename), vuro_bin_sym(*op), self.fmt_child(rhs, p, true, depth, active, rename))
            }
            VuroExpr::Field { base, field } => format!("{}.{}", self.fmt_expr(base, depth, active, rename), sanitize_ident(field)),
            VuroExpr::Index { base, index } => format!("{}[{}]", self.fmt_expr(base, depth, active, rename), self.fmt_expr(index, depth, active, rename)),
            VuroExpr::StructLit { name, fields } => {
                let fs: Vec<String> = fields.iter().map(|(k, v)| format!("{}: {}", sanitize_ident(k), self.fmt_expr(v, depth, active, rename))).collect();
                format!("{} {{ {} }}", sanitize_ident(name), fs.join(", "))
            }
            VuroExpr::Call { callee, args } => {
                let a: Vec<String> = args.iter().map(|(io, e)| {
                    let s = self.fmt_expr(e, depth, active, rename); if *io { format!("inout {}", s) } else { s }
                }).collect();
                format!("{}({})", sanitize_ident(callee), a.join(", "))
            }
            VuroExpr::MethodCall { receiver, method, args } => {
                let a: Vec<String> = args.iter().map(|e| self.fmt_expr(e, depth, active, rename)).collect();
                format!("{}.{}({})", self.fmt_expr(receiver, depth, active, rename), sanitize_ident(method), a.join(", "))
            }
            VuroExpr::Pipeline { receiver, stages } => {
                let mut s = self.fmt_expr(receiver, depth, active, rename);
                for st in stages {
                    match st {
                        VuroPipeStage::Where { bind, pred } => {
                            let (mut sa, mut sr) = (active.clone(), rename.clone());
                            let b = alloc_unique_name(bind, &mut sa); sr.insert(bind.clone(), b.clone());
                            let _ = write!(s, ".where({} -> {})", b, self.fmt_expr(pred, depth, &sa, &sr));
                        }
                        VuroPipeStage::Map { bind, expr } => {
                            let (mut sa, mut sr) = (active.clone(), rename.clone());
                            let b = alloc_unique_name(bind, &mut sa); sr.insert(bind.clone(), b.clone());
                            let _ = write!(s, ".map({} -> {})", b, self.fmt_expr(expr, depth, &sa, &sr));
                        }
                        VuroPipeStage::Sum { bind, expr } => {
                            let (mut sa, mut sr) = (active.clone(), rename.clone());
                            let b = alloc_unique_name(bind, &mut sa); sr.insert(bind.clone(), b.clone());
                            let _ = write!(s, ".sum({} -> {})", b, self.fmt_expr(expr, depth, &sa, &sr));
                        }
                        VuroPipeStage::Count => s.push_str(".count()"),
                        VuroPipeStage::Update { bind, body } => {
                            let (mut sa, mut sr) = (active.clone(), rename.clone());
                            let b = alloc_unique_name(bind, &mut sa); sr.insert(bind.clone(), b.clone());
                            let mut sub = Emitter { out: String::new(), line: 1 };
                            sub.emit_stmts(body, depth + 1, &mut sa, &mut sr);
                            let _ = write!(s, ".update({} -> {{\n{}{}}})", b, sub.out, "    ".repeat(depth));
                        }
                    }
                }
                s
            }
        }
    }

    fn fmt_child(&self, expr: &VuroExpr, p: u8, is_rhs: bool, depth: usize, active: &HashSet<String>, rename: &HashMap<String, String>) -> String {
        let s = self.fmt_expr(expr, depth, active, rename);
        if let VuroExpr::Binary { op, .. } = expr {
            let cp = vuro_bin_prec(*op);
            if cp < p || (is_rhs && cp == p) { return format!("({})", s); }
        }
        s
    }
}

fn wrap_generic(outer: &str, inner: String) -> String {
    if inner.ends_with('>') { format!("{}<{} >", outer, inner) } else { format!("{}<{}>", outer, inner) }
}

fn format_vuro_type(ty: &VuroType) -> String {
    match ty {
        VuroType::Struct(n) => sanitize_ident(n),
        VuroType::Table(n) => wrap_generic("Table", sanitize_ident(n)),
        VuroType::Pool(n) => wrap_generic("Pool", sanitize_ident(n)),
        VuroType::Handle(n) => wrap_generic("Handle", sanitize_ident(n)),
        VuroType::Slice(i) => wrap_generic("Slice", format_vuro_type(i)),
        VuroType::Option(i) => wrap_generic("Option", format_vuro_type(i)),
        _ => ty.format(),
    }
}

fn alloc_unique_name(raw: &str, active: &mut HashSet<String>) -> String {
    let base = sanitize_ident(raw);
    if active.insert(base.clone()) { return base; }
    for k in 2u32.. {
        let cand = format!("{}_{}", base, k);
        if active.insert(cand.clone()) { return cand; }
    }
    base
}

fn format_float_lit(val: f64, suffix: &str) -> String {
    if !val.is_finite() { return format!("0.0{}", suffix); }
    let neg = val.is_sign_negative() && val != 0.0;
    let mut s = format!("{}", val.abs());
    if let Some(pos) = s.find(['e', 'E']) {
        let (mant, exp) = s.split_at(pos);
        if !mant.contains('.') { s = format!("{}.0{}", mant, exp); }
    } else if !s.contains('.') { s.push_str(".0"); }
    if neg { format!("-{}{}", s, suffix) } else { format!("{}{}", s, suffix) }
}

fn escape_vuro_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"), '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"), '\0' => out.push_str("\\0"), c => out.push(c),
        }
    }
    out
}

fn vuro_bin_prec(op: TsBinOp) -> u8 {
    match op {
        TsBinOp::Or | TsBinOp::Nullish => 1, TsBinOp::And => 2, TsBinOp::Eq | TsBinOp::Ne => 3,
        TsBinOp::Lt | TsBinOp::Le | TsBinOp::Gt | TsBinOp::Ge => 4, TsBinOp::BitOr => 5,
        TsBinOp::BitXor => 6, TsBinOp::BitAnd => 7, TsBinOp::Shl | TsBinOp::Shr => 8,
        TsBinOp::Add | TsBinOp::Sub => 9, TsBinOp::Mul | TsBinOp::Div | TsBinOp::Mod => 10,
    }
}

fn vuro_bin_sym(op: TsBinOp) -> &'static str {
    match op {
        TsBinOp::Or | TsBinOp::Nullish => "||", TsBinOp::And => "&&", TsBinOp::Eq => "==", TsBinOp::Ne => "!=",
        TsBinOp::Lt => "<", TsBinOp::Le => "<=", TsBinOp::Gt => ">", TsBinOp::Ge => ">=",
        TsBinOp::BitOr => "|", TsBinOp::BitXor => "^", TsBinOp::BitAnd => "&", TsBinOp::Shl => "<<", TsBinOp::Shr => ">>",
        TsBinOp::Add => "+", TsBinOp::Sub => "-", TsBinOp::Mul => "*", TsBinOp::Div => "/", TsBinOp::Mod => "%",
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_str_arr(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(", "))
}

impl MigrationReport {
    pub fn to_json(&self) -> String {
        let mut o = String::with_capacity(2048);
        let _ = writeln!(o, "{{\n  \"schema_version\": \"vuro-migrate-report/v1\",");
        let _ = writeln!(o, "  \"source_file\": {},", json_str(&self.source_file));
        let _ = writeln!(o, "  \"module_path\": {},", json_str(&self.module_path));
        let _ = writeln!(o, "  \"verified\": {},", self.verified);
        let _ = writeln!(o, "  \"frontend_error_count\": {},", self.frontend_error_count);

        o.push_str("  \"traceability_rows\": [\n");
        for (i, r) in self.traceability_rows.iter().enumerate() {
            let c = if i + 1 < self.traceability_rows.len() { "," } else { "" };
            let _ = writeln!(o, "    {{\"ts_symbol\": {}, \"ts_kind\": {}, \"ts_line\": {}, \"ts_col\": {}, \"vuro_symbol\": {}, \"vuro_kind\": {}, \"vuro_line\": {}, \"transform_note\": {}}}{}",
                json_str(&r.ts_symbol), json_str(&r.ts_kind), r.ts_line, r.ts_col, json_str(&r.vuro_symbol), json_str(&r.vuro_kind), r.vuro_line, json_str(&r.transform_note), c);
        }
        o.push_str("  ],\n  \"soa_promotions\": [\n");
        for (i, p) in self.soa_promotions.iter().enumerate() {
            let c = if i + 1 < self.soa_promotions.len() { "," } else { "" };
            let _ = writeln!(o, "    {{\"symbol\": {}, \"element_struct\": {}, \"from_type\": {}, \"to_type\": {}, \"fused_pipelines\": {}, \"reason\": {}, \"ts_line\": {}}}{}",
                json_str(&p.symbol), json_str(&p.element_struct), json_str(&p.from_type), json_str(&p.to_type), json_str_arr(&p.fused_pipelines), json_str(&p.reason), p.ts_line, c);
        }
        o.push_str("  ],\n  \"pool_promotions\": [\n");
        for (i, p) in self.pool_promotions.iter().enumerate() {
            let c = if i + 1 < self.pool_promotions.len() { "," } else { "" };
            let _ = writeln!(o, "    {{\"symbol\": {}, \"node_struct\": {}, \"from_type\": {}, \"to_type\": {}, \"handle_type\": {}, \"rewritten_fields\": {}, \"reason\": {}, \"ts_line\": {}}}{}",
                json_str(&p.symbol), json_str(&p.node_struct), json_str(&p.from_type), json_str(&p.to_type), json_str(&p.handle_type), json_str_arr(&p.rewritten_fields), json_str(&p.reason), p.ts_line, c);
        }
        o.push_str("  ],\n  \"effect_inferences\": [\n");
        for (i, e) in self.effect_inferences.iter().enumerate() {
            let c = if i + 1 < self.effect_inferences.len() { "," } else { "" };
            let _ = writeln!(o, "    {{\"fn_name\": {}, \"inferred_effect\": {}, \"reasons\": {}, \"ts_line\": {}}}{}",
                json_str(&e.fn_name), json_str(&e.inferred_effect), json_str_arr(&e.reasons), e.ts_line, c);
        }
        o.push_str("  ],\n  \"unsupported_dynamic_constructs\": [\n");
        for (i, d) in self.unsupported_dynamic_constructs.iter().enumerate() {
            let c = if i + 1 < self.unsupported_dynamic_constructs.len() { "," } else { "" };
            let _ = writeln!(o, "    {{\"kind\": {}, \"ts_line\": {}, \"ts_col\": {}, \"snippet\": {}, \"remediation\": {}}}{}",
                json_str(&d.kind), d.ts_line, d.ts_col, json_str(&d.snippet), json_str(&d.remediation), c);
        }
        o.push_str("  ]\n}\n");
        o
    }
}
