//! Deterministic AI AST Repair Oracle (`vuro check --json-fix` & `--apply-fixes`).

use std::collections::{HashMap, HashSet};

use vuro_frontend::{Effect, Severity, Span};
use vuro_lsp_lite::json::JsonValue;
use vuro_v12::{
    check_module, compile_source, AssignOp, BinOp, Block, CallArg, CheckedModule, ElseBranch, Expr,
    ExprKind, ExternDecl, FnAttr, FnDecl, Lexer, MatchArms, ModuleAst, PipelineStage, ScalarType,
    Stmt, Token, TokenKind, Ty, TypeExpr, TypeExprKind, UnaryOp,
};

const MAX_REPAIR_ROUNDS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixSuggestion {
    pub code: String,
    pub message: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
}

impl FixSuggestion {
    pub fn new(code: &str, msg: impl Into<String>, start_byte: usize, end_byte: usize, rep: impl Into<String>) -> Self {
        Self { code: code.into(), message: msg.into(), start_byte, end_byte, replacement: rep.into() }
    }

    pub fn to_json_value(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("code", JsonValue::Str(self.code.clone())),
            ("message", JsonValue::Str(self.message.clone())),
            ("start_byte", JsonValue::Int(self.start_byte as i64)),
            ("end_byte", JsonValue::Int(self.end_byte as i64)),
            ("replacement", JsonValue::Str(self.replacement.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct JsonFixReport {
    pub file: String,
    pub already_valid: bool,
    pub healed_valid: bool,
    pub rounds: usize,
    pub fixes: Vec<FixSuggestion>,
    pub healed_source: String,
    pub initial_diagnostics_json: String,
    pub final_diagnostics_json: String,
    pub module_name: Option<String>,
}

impl JsonFixReport {
    pub fn to_json(&self, include_healed_source: bool) -> String {
        let fixes_arr = self.fixes.iter().map(FixSuggestion::to_json_value).collect();
        let mut fields = vec![
            ("schema_version", JsonValue::Str("vuro-json-fix/v1".into())),
            ("file", JsonValue::Str(self.file.clone())),
            ("status", JsonValue::Str(if self.healed_valid { "ok" } else { "error" }.into())),
            ("already_valid", JsonValue::Bool(self.already_valid)),
            ("healed_valid", JsonValue::Bool(self.healed_valid)),
            ("rounds", JsonValue::Int(self.rounds as i64)),
            ("fix_count", JsonValue::Int(self.fixes.len() as i64)),
            ("fixes", JsonValue::Array(fixes_arr)),
        ];
        if let Some(ref m) = self.module_name { fields.push(("module", JsonValue::Str(m.clone()))); }
        if include_healed_source { fields.push(("healed_source", JsonValue::Str(self.healed_source.clone()))); }
        JsonValue::obj(fields).to_json()
    }
}

/// Applies sorted, non-overlapping `FixSuggestion` patches to `src` in a single pass.
pub fn apply_fix_suggestions(src: &str, fixes: &[FixSuggestion]) -> Result<String, String> {
    if fixes.is_empty() { return Ok(src.to_string()); }
    let mut sorted = fixes.to_vec();
    sorted.sort_by_key(|f| (f.start_byte, f.end_byte));
    let (mut out, mut cursor) = (String::with_capacity(src.len() + sorted.len() * 16), 0usize);
    for fix in &sorted {
        if fix.start_byte > fix.end_byte || fix.end_byte > src.len() {
            return Err(format!("out-of-bounds fix span {}..{} (len {})", fix.start_byte, fix.end_byte, src.len()));
        }
        if fix.start_byte < cursor {
            return Err(format!("overlapping fix span {}..{} < cursor {}", fix.start_byte, fix.end_byte, cursor));
        }
        if !src.is_char_boundary(fix.start_byte) || !src.is_char_boundary(fix.end_byte) {
            return Err(format!("non-UTF8 char boundary span {}..{}", fix.start_byte, fix.end_byte));
        }
        out.push_str(&src[cursor..fix.start_byte]);
        out.push_str(&fix.replacement);
        cursor = fix.end_byte;
    }
    out.push_str(&src[cursor..]);
    Ok(out)
}

pub fn check_and_fix(path: &str, src: &str) -> JsonFixReport {
    let initial = compile_source(path, src);
    let initial_diag_json = initial.diagnostics_json();
    if initial.is_ok() {
        let module_name = initial.hir.as_ref().map(|h| h.module_name.clone());
        return JsonFixReport {
            file: path.to_string(), already_valid: true, healed_valid: true, rounds: 0,
            fixes: Vec::new(), healed_source: src.to_string(),
            initial_diagnostics_json: initial_diag_json.clone(), final_diagnostics_json: initial_diag_json, module_name,
        };
    }

    let (mut composer, mut rounds) = (EditComposer::new(src), 0usize);
    for _ in 0..MAX_REPAIR_ROUNDS {
        let cur_src = composer.current_source();
        let cur_out = compile_source(path, &cur_src);
        if cur_out.is_ok() { break; }
        let mut round_edits = collect_syntax_repairs(path, &cur_src);
        if round_edits.is_empty() {
            if let Some(ref ast) = cur_out.ast {
                let checked = cur_out.checked.unwrap_or_else(|| check_module(ast));
                round_edits = collect_semantic_repairs(&cur_src, ast, &checked);
            }
        }
        let sanitized = deduplicate_non_overlapping(&cur_src, round_edits);
        if sanitized.is_empty() { break; }
        composer.compose_round(&cur_src, sanitized);
        rounds += 1;
    }

    let healed_source = composer.current_source();
    let final_out = compile_source(path, &healed_source);
    JsonFixReport {
        file: path.to_string(), already_valid: false, healed_valid: final_out.is_ok(), rounds,
        fixes: composer.into_fixes(), healed_source, initial_diagnostics_json: initial_diag_json,
        final_diagnostics_json: final_out.diagnostics_json(),
        module_name: final_out.hir.as_ref().map(|h| h.module_name.clone()),
    }
}

struct EditComposer<'a> { orig: &'a str, edits: Vec<FixSuggestion> }

impl<'a> EditComposer<'a> {
    fn new(orig: &'a str) -> Self { Self { orig, edits: Vec::new() } }
    fn current_source(&self) -> String { apply_fix_suggestions(self.orig, &self.edits).expect("valid composed edits") }
    fn into_fixes(self) -> Vec<FixSuggestion> {
        self.edits.into_iter().filter(|e| &self.orig[e.start_byte..e.end_byte] != e.replacement.as_str()).collect()
    }

    fn compose_round(&mut self, cur_src: &str, mut round_edits: Vec<FixSuggestion>) {
        round_edits.sort_by_key(|e| (e.start_byte, e.end_byte));
        let mut live_cur = cur_src.to_string();
        for r in round_edits.into_iter().rev() {
            self.merge_single(&live_cur, r.clone());
            live_cur.replace_range(r.start_byte..r.end_byte, &r.replacement);
        }
    }

    fn merge_single(&mut self, cur_src: &str, r: FixSuggestion) {
        let (cs, ce) = (r.start_byte, r.end_byte);
        let (mut cur_spans, mut delta) = (Vec::with_capacity(self.edits.len()), 0isize);
        for e in &self.edits {
            let ec_s = (e.start_byte as isize + delta) as usize;
            let ec_e = ec_s + e.replacement.len();
            cur_spans.push((ec_s, ec_e));
            delta += e.replacement.len() as isize - (e.end_byte - e.start_byte) as isize;
        }
        let (mut touch_first, mut touch_last) = (None, None);
        for (i, &(ec_s, ec_e)) in cur_spans.iter().enumerate() {
            if !(ec_e < cs || ec_s > ce) {
                if touch_first.is_none() { touch_first = Some(i); }
                touch_last = Some(i);
            }
        }
        if let (Some(first), Some(last)) = (touch_first, touch_last) {
            let (first_cs, last_ce) = (cur_spans[first].0, cur_spans[last].1);
            let (union_cs, union_ce) = (cs.min(first_cs), ce.max(last_ce));
            let orig_s = self.edits[first].start_byte - (first_cs - union_cs);
            let orig_e = self.edits[last].end_byte + (union_ce - last_ce);
            let merged_rep = format!("{}{}{}", &cur_src[union_cs..cs], r.replacement, &cur_src[ce..union_ce]);
            self.edits.splice(first..=last, std::iter::once(FixSuggestion::new(&r.code, r.message, orig_s, orig_e, merged_rep)));
        } else {
            let (mut insert_idx, mut prior_delta) = (0usize, 0isize);
            for (i, &(ec_s, ec_e)) in cur_spans.iter().enumerate() {
                if ec_e < cs {
                    insert_idx = i + 1;
                    prior_delta += self.edits[i].replacement.len() as isize - (self.edits[i].end_byte - self.edits[i].start_byte) as isize;
                } else if ec_s > ce { break; }
            }
            let (orig_s, orig_e) = ((cs as isize - prior_delta) as usize, (ce as isize - prior_delta) as usize);
            self.edits.insert(insert_idx, FixSuggestion::new(&r.code, r.message, orig_s, orig_e, r.replacement));
        }
    }
}

fn deduplicate_non_overlapping(src: &str, mut edits: Vec<FixSuggestion>) -> Vec<FixSuggestion> {
    edits.retain(|e| {
        e.start_byte <= e.end_byte && e.end_byte <= src.len()
            && src.is_char_boundary(e.start_byte) && src.is_char_boundary(e.end_byte)
            && &src[e.start_byte..e.end_byte] != e.replacement.as_str()
    });
    edits.sort_by_key(|e| (e.start_byte, e.end_byte));
    let mut clean: Vec<FixSuggestion> = Vec::with_capacity(edits.len());
    for e in edits {
        if clean.last().map_or(false, |p| e.start_byte < p.end_byte || (e.start_byte == p.start_byte && e.end_byte == p.end_byte)) {
            continue;
        }
        clean.push(e);
    }
    clean
}

fn default_module_path(path: &str) -> String {
    let stem = std::path::Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("generated");
    let clean: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' }).collect();
    let clean = clean.trim_matches('_');
    let seg = if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() { format!("m_{clean}") }
        else if is_vuro_keyword(clean) { format!("{clean}_mod") } else { clean.to_string() };
    format!("vibe::{seg}")
}

fn is_vuro_keyword(s: &str) -> bool {
    matches!(
        s, "module" | "import" | "struct" | "fn" | "inout" | "effect" | "pure" | "io" | "async"
            | "pre" | "post" | "let" | "mut" | "if" | "else" | "while" | "for" | "in" | "match"
            | "some" | "none" | "return" | "true" | "false" | "lease" | "extern" | "signal" | "derived"
            | "bool" | "str" | "void"
    )
}

fn collect_syntax_repairs(path: &str, src: &str) -> Vec<FixSuggestion> {
    let mut fixes = Vec::new();
    let (tokens, lex_diags) = Lexer::new(0, src).tokenize();
    for d in &lex_diags {
        if d.message.contains("unterminated block comment") {
            fixes.push(FixSuggestion::new("VURO1001", "close unterminated block comment", src.len(), src.len(), " */"));
        } else if d.message.contains("unterminated string literal") {
            fixes.push(FixSuggestion::new("VURO1001", "close unterminated string literal", d.span.end as usize, d.span.end as usize, "\""));
        } else if let Some(sfx) = d.message.strip_prefix("unknown numeric suffix '").and_then(|s| s.strip_suffix('\'')) {
            let end = d.span.end as usize;
            let start = end.saturating_sub(sfx.len());
            let rep = map_foreign_numeric_suffix(sfx, src[d.span.start as usize..start].contains('.'));
            fixes.push(FixSuggestion::new("VURO1001", format!("replace numeric suffix '{sfx}' with '{rep}'"), start, end, rep));
        }
    }
    if !fixes.is_empty() { return fixes; }

    if tokens.first().map(|t| &t.kind) != Some(&TokenKind::Eof) {
        if tokens[0].kind != TokenKind::KwModule {
            let mpath = default_module_path(path);
            fixes.push(FixSuggestion::new("VURO1001", format!("insert missing 'module {mpath};' header"), 0, 0, format!("module {mpath};\n")));
        } else {
            let mut idx = 1usize;
            while idx < tokens.len() {
                if !matches!(tokens[idx].kind, TokenKind::Ident(_) | TokenKind::Semi | TokenKind::Eof) {
                    let raw_seg = &src[tokens[idx].span.start as usize..tokens[idx].span.end as usize];
                    if raw_seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        fixes.push(FixSuggestion::new("VURO1001", format!("rename keyword '{raw_seg}' in module path"), tokens[idx].span.start as usize, tokens[idx].span.end as usize, format!("{raw_seg}_mod")));
                    }
                }
                idx += 1;
                if tokens.get(idx).map(|t| &t.kind) == Some(&TokenKind::ColonColon) { idx += 1; } else { break; }
            }
            if fixes.is_empty() && tokens.get(idx).map(|t| &t.kind) != Some(&TokenKind::Semi) && idx >= 2 {
                let pos = tokens[idx - 1].span.end as usize;
                fixes.push(FixSuggestion::new("VURO1001", "insert missing ';' after module declaration", pos, pos, ";"));
            }
        }
    }

    let fn_ret_map = prescan_fn_return_types(&tokens, src);
    let (mut local_types, mut cur_fn_non_void, mut i) = (HashMap::new(), false, 0usize);
    while i < tokens.len() {
        match &tokens[i].kind {
            TokenKind::Ident(s) if s == "pub" && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::KwFn | TokenKind::KwStruct | TokenKind::KwExtern | TokenKind::KwSignal | TokenKind::KwDerived | TokenKind::At | TokenKind::KwAsync)) => {
                fixes.push(FixSuggestion::new("VURO1001", "remove unsupported 'pub' modifier", tokens[i].span.start as usize, tokens[i + 1].span.start as usize, ""));
            }
            TokenKind::KwAsync if tokens.get(i + 1).map(|t| &t.kind) == Some(&TokenKind::KwFn) => {
                fixes.push(FixSuggestion::new("VURO1001", "convert 'async fn' to effect(async)", tokens[i].span.start as usize, tokens[i + 1].span.start as usize, ""));
            }
            TokenKind::Colon | TokenKind::KwInout => {
                if let Some(Token { kind: TokenKind::Ident(tn), span }) = tokens.get(i + 1) {
                    if let Some(mapped) = map_foreign_type_ident(tn) {
                        fixes.push(FixSuggestion::new("VURO3003", format!("map foreign type '{tn}' -> '{mapped}'"), span.start as usize, span.end as usize, mapped));
                    }
                }
            }
            TokenKind::Arrow => {
                if tokens.get(i + 1).map(|t| &t.kind) == Some(&TokenKind::LParen) && tokens.get(i + 2).map(|t| &t.kind) == Some(&TokenKind::RParen) {
                    fixes.push(FixSuggestion::new("VURO1001", "replace '()' return type with 'void'", tokens[i + 1].span.start as usize, tokens[i + 2].span.end as usize, "void"));
                } else if let Some(Token { kind: TokenKind::Ident(tn), span }) = tokens.get(i + 1) {
                    if let Some(mapped) = map_foreign_type_ident(tn) {
                        fixes.push(FixSuggestion::new("VURO3003", format!("map foreign return type '{tn}' -> '{mapped}'"), span.start as usize, span.end as usize, mapped));
                    }
                }
            }
            TokenKind::KwFn => {
                local_types.clear();
                let was_async = i > 0 && tokens[i - 1].kind == TokenKind::KwAsync;
                let is_extern_host = i >= 2 && tokens[i - 2].kind == TokenKind::KwExtern && matches!(&tokens[i - 1].kind, TokenKind::Ident(s) if s == "host");
                if let Some(rparen) = find_matching_delim(&tokens, i + 2, &TokenKind::LParen, &TokenKind::RParen) {
                    record_param_types(&tokens[i + 2..=rparen], src, &mut local_types);
                    let after_params = rparen + 1;
                    let def_eff = if was_async { "async" } else if is_extern_host { "io" } else { "pure" };
                    match tokens.get(after_params).map(|t| &t.kind) {
                        Some(TokenKind::Arrow) => if let Some(after_ty) = skip_type_tokens(&tokens, after_params + 1) {
                            let ret_slice = src[tokens[after_params + 1].span.start as usize..tokens[after_ty - 1].span.end as usize].trim();
                            cur_fn_non_void = ret_slice != "void" && ret_slice != "()";
                            if tokens.get(after_ty).map(|t| &t.kind) != Some(&TokenKind::KwEffect) {
                                let pos = tokens[after_ty - 1].span.end as usize;
                                fixes.push(FixSuggestion::new("VURO1001", format!("insert missing 'effect({def_eff})'"), pos, pos, format!(" effect({def_eff})")));
                            } else if was_async && tokens.get(after_ty + 2).map(|t| &t.kind) != Some(&TokenKind::KwAsync) {
                                if let Some(et) = tokens.get(after_ty + 2) {
                                    fixes.push(FixSuggestion::new("VURO5101", "upgrade effect to 'async'", et.span.start as usize, et.span.end as usize, "async"));
                                }
                            }
                        },
                        Some(TokenKind::KwEffect) => {
                            cur_fn_non_void = false;
                            let pos = tokens[rparen].span.end as usize;
                            fixes.push(FixSuggestion::new("VURO1001", "insert missing '-> void'", pos, pos, " -> void"));
                        }
                        Some(TokenKind::LBrace | TokenKind::KwPre | TokenKind::KwPost | TokenKind::Semi) => {
                            cur_fn_non_void = false;
                            let pos = tokens[rparen].span.end as usize;
                            fixes.push(FixSuggestion::new("VURO1001", format!("insert '-> void effect({def_eff})'"), pos, pos, format!(" -> void effect({def_eff})")));
                        }
                        _ => {}
                    }
                }
            }
            TokenKind::KwLet => {
                let v_idx = if tokens.get(i + 1).map(|t| &t.kind) == Some(&TokenKind::KwMut) { i + 2 } else { i + 1 };
                if let Some(Token { kind: TokenKind::Ident(vname), span: vspan }) = tokens.get(v_idx) {
                    if tokens.get(v_idx + 1).map(|t| &t.kind) == Some(&TokenKind::Colon) {
                        if let Some(after_ty) = skip_type_tokens(&tokens, v_idx + 2) {
                            let raw_ty = src[tokens[v_idx + 2].span.start as usize..tokens[after_ty - 1].span.end as usize].trim();
                            local_types.insert(vname.clone(), map_foreign_type_ident(raw_ty).unwrap_or(raw_ty).to_string());
                        }
                    } else if tokens.get(v_idx + 1).map(|t| &t.kind) == Some(&TokenKind::Eq) {
                        let rhs_toks = &tokens[v_idx + 2..find_stmt_end(&tokens, v_idx + 2)];
                        let inferred = infer_tokens_type(rhs_toks, &local_types, &fn_ret_map);
                        local_types.insert(vname.clone(), inferred.clone());
                        let pos = vspan.end as usize;
                        fixes.push(FixSuggestion::new("VURO1002", format!("insert ': {inferred}' on let '{vname}'"), pos, pos, format!(": {inferred}")));
                        if rhs_toks.len() == 1 {
                            match &rhs_toks[0].kind {
                                TokenKind::IntLit { suffix: None, .. } if inferred == "i64" => {
                                    let p = rhs_toks[0].span.end as usize;
                                    fixes.push(FixSuggestion::new("VURO3101", "append 'i64' literal suffix", p, p, "i64"));
                                }
                                TokenKind::FloatLit { suffix: None, .. } if inferred == "f64" => {
                                    let p = rhs_toks[0].span.end as usize;
                                    fixes.push(FixSuggestion::new("VURO3101", "append 'f64' literal suffix", p, p, "f64"));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !fixes.is_empty() { return fixes; }

    let (_ast, parse_diags) = vuro_v12::Parser::parse_source(0, src);
    for d in &parse_diags {
        if d.severity == Severity::Error && d.message.contains("expected ';', found RBrace") {
            if let Some(rb_idx) = tokens.iter().position(|t| t.span.start == d.span.start && t.kind == TokenKind::RBrace) {
                if rb_idx > 0 {
                    let prev_end = tokens[rb_idx - 1].span.end as usize;
                    let stmt_start = find_tail_stmt_start(&tokens, rb_idx);
                    let has_assign = tokens[stmt_start..rb_idx].iter().any(|t| matches!(t.kind, TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq | TokenKind::StarEq | TokenKind::SlashEq));
                    if cur_fn_non_void && !has_assign && !matches!(tokens[stmt_start].kind, TokenKind::KwReturn | TokenKind::KwLet | TokenKind::KwIf | TokenKind::KwWhile | TokenKind::KwFor | TokenKind::KwMatch | TokenKind::KwLease) {
                        let sp = tokens[stmt_start].span.start as usize;
                        fixes.push(FixSuggestion::new("VURO1001", "insert explicit 'return'", sp, sp, "return "));
                    }
                    fixes.push(FixSuggestion::new("VURO1001", "insert missing ';'", prev_end, prev_end, ";"));
                }
            }
        }
    }
    fixes
}

fn map_foreign_numeric_suffix(sfx: &str, is_float: bool) -> &'static str {
    match sfx.to_ascii_lowercase().as_str() {
        "usize" | "u" | "ul" | "ull" => "u64",
        "isize" | "i" | "l" | "ll" => "i64",
        "f" => "f32",
        "d" | "lf" => "f64",
        _ => if is_float { "f64" } else { "i64" },
    }
}

fn map_foreign_type_ident(name: &str) -> Option<&'static str> {
    Some(match name {
        "usize" | "uint64_t" | "size_t" => "u64",
        "isize" | "int64_t" | "ssize_t" => "i64",
        "int" | "int32_t" => "i32",
        "uint" | "uint32_t" => "u32",
        "float" => "f32",
        "double" | "number" => "f64",
        "String" | "string" => "str",
        "boolean" => "bool",
        _ => return None,
    })
}

fn find_matching_delim(tokens: &[Token], start: usize, open: &TokenKind, close: &TokenKind) -> Option<usize> {
    if tokens.get(start).map(|t| &t.kind) != Some(open) { return None; }
    let mut depth = 0i32;
    for (idx, tok) in tokens.iter().enumerate().skip(start) {
        if &tok.kind == open { depth += 1; } else if &tok.kind == close { depth -= 1; if depth == 0 { return Some(idx); } }
    }
    None
}

fn skip_type_tokens(tokens: &[Token], mut idx: usize) -> Option<usize> {
    match &tokens.get(idx)?.kind {
        TokenKind::KwU8 | TokenKind::KwI8 | TokenKind::KwU16 | TokenKind::KwI16 | TokenKind::KwU32
        | TokenKind::KwI32 | TokenKind::KwU64 | TokenKind::KwI64 | TokenKind::KwF16 | TokenKind::KwF32
        | TokenKind::KwF64 | TokenKind::KwU8Clamped | TokenKind::KwBool | TokenKind::KwStr
        | TokenKind::KwVoid | TokenKind::KwArena => Some(idx + 1),
        TokenKind::LParen if tokens.get(idx + 1).map(|t| &t.kind) == Some(&TokenKind::RParen) => Some(idx + 2),
        TokenKind::KwTable | TokenKind::KwPool | TokenKind::KwHandle | TokenKind::KwSlice
        | TokenKind::KwSharedSlice | TokenKind::KwBuffer | TokenKind::KwOption | TokenKind::KwResult => {
            find_matching_delim(tokens, idx + 1, &TokenKind::Lt, &TokenKind::Gt).map(|e| e + 1)
        }
        TokenKind::Ident(_) => {
            idx += 1;
            while tokens.get(idx).map(|t| &t.kind) == Some(&TokenKind::ColonColon) && matches!(tokens.get(idx + 1).map(|t| &t.kind), Some(TokenKind::Ident(_))) {
                idx += 2;
            }
            if tokens.get(idx).map(|t| &t.kind) == Some(&TokenKind::Lt) {
                return find_matching_delim(tokens, idx, &TokenKind::Lt, &TokenKind::Gt).map(|e| e + 1);
            }
            Some(idx)
        }
        _ => None,
    }
}

fn prescan_fn_return_types(tokens: &[Token], src: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == TokenKind::KwFn {
            if let Some(Token { kind: TokenKind::Ident(fname), .. }) = tokens.get(i + 1) {
                if let Some(rp) = find_matching_delim(tokens, i + 2, &TokenKind::LParen, &TokenKind::RParen) {
                    if tokens.get(rp + 1).map(|t| &t.kind) == Some(&TokenKind::Arrow) {
                        if let Some(after_ty) = skip_type_tokens(tokens, rp + 2) {
                            let raw = src[tokens[rp + 2].span.start as usize..tokens[after_ty - 1].span.end as usize].trim();
                            out.insert(fname.clone(), map_foreign_type_ident(raw).unwrap_or(raw).to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

fn record_param_types(param_toks: &[Token], src: &str, out: &mut HashMap<String, String>) {
    let mut j = 0usize;
    while j + 2 < param_toks.len() {
        if let TokenKind::Ident(pname) = &param_toks[j].kind {
            if param_toks.get(j + 1).map(|t| &t.kind) == Some(&TokenKind::Colon) {
                let ty_idx = if param_toks.get(j + 2).map(|t| &t.kind) == Some(&TokenKind::KwInout) { j + 3 } else { j + 2 };
                if let Some(after) = skip_type_tokens(param_toks, ty_idx) {
                    let raw = src[param_toks[ty_idx].span.start as usize..param_toks[after - 1].span.end as usize].trim();
                    out.insert(pname.clone(), map_foreign_type_ident(raw).unwrap_or(raw).to_string());
                    j = after;
                    continue;
                }
            }
        }
        j += 1;
    }
}

fn find_stmt_end(tokens: &[Token], start: usize) -> usize {
    let (mut p, mut b, mut k) = (0i32, 0i32, 0i32);
    for (idx, t) in tokens.iter().enumerate().skip(start) {
        match t.kind {
            TokenKind::LParen => p += 1, TokenKind::RParen => p -= 1,
            TokenKind::LBrace => b += 1, TokenKind::RBrace if b == 0 => return idx, TokenKind::RBrace => b -= 1,
            TokenKind::LBracket => k += 1, TokenKind::RBracket => k -= 1,
            TokenKind::Semi if p <= 0 && b == 0 && k <= 0 => return idx,
            TokenKind::Eof => return idx,
            _ => {}
        }
    }
    tokens.len()
}

fn find_tail_stmt_start(tokens: &[Token], rbrace_idx: usize) -> usize {
    let (mut b, mut j) = (0i32, rbrace_idx);
    while j > 0 {
        j -= 1;
        match tokens[j].kind {
            TokenKind::RBrace => b += 1,
            TokenKind::LBrace => if b == 0 { return j + 1; } else { b -= 1; },
            TokenKind::Semi if b == 0 => return j + 1,
            _ => {}
        }
    }
    0
}

fn infer_tokens_type(rhs: &[Token], locals: &HashMap<String, String>, fn_rets: &HashMap<String, String>) -> String {
    if rhs.is_empty() { return "i64".into(); }
    if rhs.iter().any(|t| matches!(t.kind, TokenKind::KwTrue | TokenKind::KwFalse | TokenKind::EqEq | TokenKind::BangEq | TokenKind::Lt | TokenKind::Le | TokenKind::Gt | TokenKind::Ge | TokenKind::AmpAmp | TokenKind::PipePipe)) {
        return "bool".into();
    }
    if matches!(rhs[0].kind, TokenKind::StrLit(_)) { return "str".into(); }
    if let TokenKind::Ident(first) = &rhs[0].kind {
        if let Some(sc) = cast_fn_target_str(first) { return sc.into(); }
        if rhs.get(1).map(|t| &t.kind) == Some(&TokenKind::LBrace) { return first.clone(); }
        if rhs.get(1).map(|t| &t.kind) == Some(&TokenKind::LParen) {
            if let Some(ret) = fn_rets.get(first) {
                if rhs.last().map(|t| &t.kind) == Some(&TokenKind::Question) {
                    if let Some(ok_t) = ret.strip_prefix("Result<").and_then(|s| s.split(',').next()) { return ok_t.trim().into(); }
                }
                return ret.clone();
            }
            if matches!(first.as_str(), "div_checked" | "rem_checked") && rhs.last().map(|t| &t.kind) == Some(&TokenKind::Question) {
                return "i64".into();
            }
        }
        if let Some(vt) = locals.get(first) { return vt.clone(); }
    }
    for tok in rhs {
        match &tok.kind {
            TokenKind::IntLit { suffix: Some(s), .. } | TokenKind::FloatLit { suffix: Some(s), .. } => return ScalarType::from_suffix(*s).as_str().into(),
            TokenKind::Ident(n) => if let Some(vt) = locals.get(n) { return vt.clone(); },
            _ => {}
        }
    }
    if rhs.iter().any(|t| matches!(t.kind, TokenKind::FloatLit { .. })) { "f64".into() } else { "i64".into() }
}

fn cast_fn_target_str(name: &str) -> Option<&'static str> {
    Some(match name {
        "to_u8" => "u8", "to_i8" => "i8", "to_u16" => "u16", "to_i16" => "i16",
        "to_u32" | "to_u32_wrap" => "u32", "to_i32" | "to_i32_wrap" => "i32",
        "to_u64" => "u64", "to_i64" => "i64", "to_f16" => "f16", "to_f32" => "f32",
        "to_f64" => "f64", "to_u8_clamp" | "to_u8_clamped" => "u8_clamped",
        _ => return None,
    })
}

fn cast_fn_for_scalar(sc: ScalarType) -> &'static str {
    match sc {
        ScalarType::U8 => "to_u8", ScalarType::I8 => "to_i8", ScalarType::U16 => "to_u16", ScalarType::I16 => "to_i16",
        ScalarType::U32 => "to_u32", ScalarType::I32 => "to_i32", ScalarType::U64 => "to_u64", ScalarType::I64 => "to_i64",
        ScalarType::F16 => "to_f16", ScalarType::F32 => "to_f32", ScalarType::F64 => "to_f64", ScalarType::U8Clamped => "to_u8_clamp",
    }
}

fn collect_semantic_repairs(src: &str, ast: &ModuleAst, checked: &CheckedModule) -> Vec<FixSuggestion> {
    let mut fixes = Vec::new();
    collect_effect_and_shader_repairs(src, ast, checked, &mut fixes);
    SemanticRepairWalker::new(src, checked).walk_module(ast, &mut fixes);
    fixes
}

fn collect_effect_and_shader_repairs(src: &str, ast: &ModuleAst, checked: &CheckedModule, fixes: &mut Vec<FixSuggestion>) {
    let signal_names: HashSet<&str> = ast.reactives.iter().filter(|r| r.is_signal).map(|r| r.name.as_str()).collect();
    let extern_ns: HashSet<&str> = checked.extern_namespaces.iter().map(String::as_str).collect();
    let (mut eff_map, mut call_edges, mut shader_fns) = (HashMap::new(), HashMap::new(), HashSet::new());

    for f in &ast.functions {
        for attr in &f.attrs {
            if let FnAttr::Shader { workgroup, span } = *attr {
                shader_fns.insert(f.name.clone());
                if f.effect.kind != Effect::Pure {
                    fixes.push(FixSuggestion::new("VURO5101", format!("@shader fn '{}' must be effect(pure)", f.name), f.effect.span.start as usize, f.effect.span.end as usize, "effect(pure)"));
                }
                if workgroup == 0 || workgroup > 1024 || !workgroup.is_power_of_two() {
                    let fixed_wg = if workgroup == 0 { 64 } else if workgroup > 1024 { 1024 } else { workgroup.next_power_of_two().min(1024) };
                    let attr_slice = &src[span.start as usize..span.end as usize];
                    if let Some(eq_off) = attr_slice.find('=') {
                        if let Some(d_off) = attr_slice[eq_off + 1..].find(|c: char| c.is_ascii_digit()) {
                            let num_start = span.start as usize + eq_off + 1 + d_off;
                            let num_len = src[num_start..].chars().take_while(|c| c.is_ascii_digit()).count();
                            fixes.push(FixSuggestion::new("VURO5101", format!("normalize @shader workgroup -> {fixed_wg}"), num_start, num_start + num_len, fixed_wg.to_string()));
                        }
                    }
                }
            }
        }
        if shader_fns.contains(&f.name) { eff_map.insert(f.name.clone(), Effect::Pure); continue; }
        let (mut floor, mut callees) = (f.effect.kind, Vec::new());
        scan_block_effects(&f.body, &signal_names, &extern_ns, checked, &mut floor, &mut callees);
        eff_map.insert(f.name.clone(), floor);
        call_edges.insert(f.name.clone(), callees);
    }

    for _ in 0..ast.functions.len() {
        let mut changed = false;
        for f in &ast.functions {
            if shader_fns.contains(&f.name) { continue; }
            let mut cur = eff_map.get(&f.name).copied().unwrap_or(f.effect.kind);
            if let Some(cs) = call_edges.get(&f.name) {
                for c in cs {
                    if let Some(&ce) = eff_map.get(c) {
                        let joined = Effect::join(cur, ce);
                        if joined != cur { cur = joined; changed = true; }
                    }
                }
            }
            eff_map.insert(f.name.clone(), cur);
        }
        if !changed { break; }
    }

    for f in &ast.functions {
        if shader_fns.contains(&f.name) { continue; }
        let target_eff = eff_map.get(&f.name).copied().unwrap_or(f.effect.kind);
        if target_eff > f.effect.kind {
            let code = if f.effect.kind == Effect::Pure { "VURO5101" } else { "VURO5001" };
            let noalloc_sfx = if f.effect.noalloc { ", noalloc" } else { "" };
            fixes.push(FixSuggestion::new(
                code,
                format!("upgrade effect({}) -> effect({}) on fn '{}'", f.effect.kind.as_str(), target_eff.as_str(), f.name),
                f.effect.span.start as usize, f.effect.span.end as usize,
                format!("effect({}{noalloc_sfx})", target_eff.as_str()),
            ));
        }
    }
}

fn scan_block_effects(b: &Block, sigs: &HashSet<&str>, ns: &HashSet<&str>, chk: &CheckedModule, fl: &mut Effect, cs: &mut Vec<String>) {
    for st in &b.stmts { scan_stmt_effects(st, sigs, ns, chk, fl, cs); }
}

fn scan_stmt_effects(st: &Stmt, sigs: &HashSet<&str>, ns: &HashSet<&str>, chk: &CheckedModule, fl: &mut Effect, cs: &mut Vec<String>) {
    match st {
        Stmt::Let { init, .. } | Stmt::Expr { expr: init, .. } | Stmt::Return { value: Some(init), .. } => scan_expr_effects(init, sigs, ns, chk, fl, cs),
        Stmt::Assign { lhs, rhs, .. } => {
            if expr_root_ident(lhs).map_or(false, |r| sigs.contains(r)) { *fl = Effect::join(*fl, Effect::Io); }
            scan_expr_effects(lhs, sigs, ns, chk, fl, cs);
            scan_expr_effects(rhs, sigs, ns, chk, fl, cs);
        }
        Stmt::If { cond, then_block, else_branch, .. } => {
            scan_expr_effects(cond, sigs, ns, chk, fl, cs);
            scan_block_effects(then_block, sigs, ns, chk, fl, cs);
            if let Some(eb) = else_branch {
                match eb { ElseBranch::Block(b) => scan_block_effects(b, sigs, ns, chk, fl, cs), ElseBranch::ElseIf(s) => scan_stmt_effects(s, sigs, ns, chk, fl, cs) }
            }
        }
        Stmt::While { cond, body, .. } => { scan_expr_effects(cond, sigs, ns, chk, fl, cs); scan_block_effects(body, sigs, ns, chk, fl, cs); }
        Stmt::For { start, end, body, .. } => { scan_expr_effects(start, sigs, ns, chk, fl, cs); scan_expr_effects(end, sigs, ns, chk, fl, cs); scan_block_effects(body, sigs, ns, chk, fl, cs); }
        Stmt::Lease { target, body, .. } => { scan_expr_effects(target, sigs, ns, chk, fl, cs); scan_block_effects(body, sigs, ns, chk, fl, cs); }
        Stmt::Match { scrutinee, arms, .. } => {
            scan_expr_effects(scrutinee, sigs, ns, chk, fl, cs);
            match arms {
                MatchArms::Option { some_body: a, none_body: b, .. } | MatchArms::Result { ok_body: a, err_body: b, .. } => {
                    scan_block_effects(a, sigs, ns, chk, fl, cs); scan_block_effects(b, sigs, ns, chk, fl, cs);
                }
                MatchArms::IllegalTerminate { .. } => {}
            }
        }
        Stmt::Return { value: None, .. } => {}
    }
}

fn scan_expr_effects(e: &Expr, sigs: &HashSet<&str>, ns: &HashSet<&str>, chk: &CheckedModule, fl: &mut Effect, cs: &mut Vec<String>) {
    match &e.kind {
        ExprKind::SomeExpr(x) | ExprKind::OkExpr(x) | ExprKind::ErrExpr(x) | ExprKind::Try(x) | ExprKind::Unary { operand: x, .. } | ExprKind::Field { base: x, .. } | ExprKind::Pipeline { base: x, .. } => scan_expr_effects(x, sigs, ns, chk, fl, cs),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Index { base: lhs, index: rhs } => { scan_expr_effects(lhs, sigs, ns, chk, fl, cs); scan_expr_effects(rhs, sigs, ns, chk, fl, cs); }
        ExprKind::StructLit { fields, .. } => for (_, fe) in fields { scan_expr_effects(fe, sigs, ns, chk, fl, cs); },
        ExprKind::Call { callee, args } => {
            let name = match &callee.kind { ExprKind::Ident(n) => n.as_str(), ExprKind::Path(p) => p.last().map(String::as_str).unwrap_or(""), _ => "" };
            if let Some(sig) = chk.fn_sigs.get(name) {
                if sig.is_extern { *fl = Effect::join(*fl, sig.effect); } else { cs.push(sig.name.clone()); }
            }
            for a in args { scan_expr_effects(&a.expr, sigs, ns, chk, fl, cs); }
        }
        ExprKind::MethodCall { receiver, method, args } => {
            if let ExprKind::Ident(root) = &receiver.kind {
                if (sigs.contains(root.as_str()) && method == "set") || ns.contains(root.as_str()) { *fl = Effect::join(*fl, Effect::Io); }
            }
            scan_expr_effects(receiver, sigs, ns, chk, fl, cs);
            for a in args { scan_expr_effects(&a.expr, sigs, ns, chk, fl, cs); }
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
enum BindingDecl { LocalLet { let_kw_start: usize }, FnParam { ty_start: usize }, Global }

#[derive(Debug, Clone)]
struct ScopedVar { ty: Ty, is_mut: bool, decl: BindingDecl }

struct SemanticRepairWalker<'a> {
    src: &'a str, checked: &'a CheckedModule, struct_map: HashMap<String, Vec<(String, Ty)>>,
    scopes: Vec<HashMap<String, ScopedVar>>, cur_ret: Ty, mutated_lets: HashSet<usize>, mutated_params: HashSet<usize>,
}

impl<'a> SemanticRepairWalker<'a> {
    fn new(src: &'a str, checked: &'a CheckedModule) -> Self {
        let struct_map = checked.structs.iter().map(|s| (s.name.clone(), s.fields.clone())).collect();
        Self { src, checked, struct_map, scopes: Vec::new(), cur_ret: Ty::Void, mutated_lets: HashSet::new(), mutated_params: HashSet::new() }
    }

    fn slice(&self, sp: Span) -> &'a str { &self.src[sp.start as usize..sp.end as usize] }
    fn lookup(&self, name: &str) -> Option<&ScopedVar> { self.scopes.iter().rev().find_map(|s| s.get(name)) }
    fn bind(&mut self, name: String, ty: Ty, is_mut: bool, decl: BindingDecl) {
        if let Some(sc) = self.scopes.last_mut() { sc.insert(name, ScopedVar { ty, is_mut, decl }); }
    }

    fn push_globals(&mut self) {
        let mut g = HashMap::new();
        for r in &self.checked.reactives { g.insert(r.name.clone(), ScopedVar { ty: r.ty.clone(), is_mut: r.is_signal, decl: BindingDecl::Global }); }
        for ns in &self.checked.extern_namespaces { g.insert(ns.clone(), ScopedVar { ty: Ty::ExternNamespace(ns.clone()), is_mut: false, decl: BindingDecl::Global }); }
        self.scopes.push(g);
    }

    fn resolve_ty(&self, te: &TypeExpr) -> Ty {
        match &te.kind {
            TypeExprKind::Scalar(s) => Ty::Scalar(*s), TypeExprKind::Bool => Ty::Bool, TypeExprKind::Str => Ty::Str,
            TypeExprKind::Void => Ty::Void, TypeExprKind::Arena => Ty::Arena,
            TypeExprKind::Table(t) => Ty::Table(Box::new(self.resolve_ty(t))), TypeExprKind::Pool(t) => Ty::Pool(Box::new(self.resolve_ty(t))),
            TypeExprKind::Handle(t) => Ty::Handle(Box::new(self.resolve_ty(t))), TypeExprKind::Slice(t) => Ty::Slice(Box::new(self.resolve_ty(t))),
            TypeExprKind::SharedSlice(t) => Ty::SharedSlice(Box::new(self.resolve_ty(t))), TypeExprKind::Buffer(t) => Ty::Buffer(Box::new(self.resolve_ty(t))),
            TypeExprKind::Option(t) => Ty::Option(Box::new(self.resolve_ty(t))),
            TypeExprKind::Result(o, e) => Ty::Result { ok: Box::new(self.resolve_ty(o)), err: Box::new(self.resolve_ty(e)) },
            TypeExprKind::Named(segs) => {
                let n = segs.last().cloned().unwrap_or_default();
                if self.struct_map.contains_key(&n) { Ty::Struct(n) } else { Ty::Unknown }
            }
        }
    }

    fn walk_module(&mut self, ast: &ModuleAst, fixes: &mut Vec<FixSuggestion>) {
        self.scopes.clear(); self.push_globals();
        for r in &ast.reactives {
            let expected = self.resolve_ty(&r.ty);
            let actual = self.walk_expr(&r.expr, Some(&expected), fixes);
            self.repair_assignable(&r.expr, &expected, &actual, fixes);
        }
        self.scopes.clear();
        for ext in &ast.externs {
            if let ExternDecl::HostFn { params, .. } = ext {
                for p in params { if p.is_inout && matches!(self.resolve_ty(&p.ty), Ty::SharedSlice(_)) { self.remove_param_inout(p.span, p.ty.span, fixes); } }
            }
        }
        for f in &ast.functions { self.walk_fn(f, fixes); }
    }

    fn remove_param_inout(&self, p_span: Span, ty_span: Span, fixes: &mut Vec<FixSuggestion>) {
        if let Some(off) = self.src[p_span.start as usize..ty_span.start as usize].find("inout") {
            let s = p_span.start as usize + off;
            fixes.push(FixSuggestion::new("VURO4101", "remove 'inout' from SharedSlice<T> parameter", s, ty_span.start as usize, ""));
        }
    }

    fn walk_fn(&mut self, f: &FnDecl, fixes: &mut Vec<FixSuggestion>) {
        self.scopes.clear(); self.push_globals(); self.scopes.push(HashMap::new());
        self.cur_ret = self.checked.fn_sigs.get(&f.name).map(|s| s.ret.clone()).unwrap_or_else(|| self.resolve_ty(&f.ret_type));
        for p in &f.params {
            let pty = self.resolve_ty(&p.ty);
            if p.is_inout && matches!(pty, Ty::SharedSlice(_)) { self.remove_param_inout(p.span, p.ty.span, fixes); }
            self.bind(p.name.clone(), pty, p.is_inout, BindingDecl::FnParam { ty_start: p.ty.span.start as usize });
        }
        for pre in &f.pre_clauses { let _ = self.walk_expr(&pre.expr, Some(&Ty::Bool), fixes); }
        for post in &f.post_clauses {
            self.scopes.push(HashMap::new());
            self.bind(post.bind.clone(), self.cur_ret.clone(), false, BindingDecl::Global);
            let _ = self.walk_expr(&post.expr, Some(&Ty::Bool), fixes);
            self.scopes.pop();
        }
        self.walk_block(&f.body, fixes);
        self.scopes.clear();
    }

    fn walk_block(&mut self, block: &Block, fixes: &mut Vec<FixSuggestion>) {
        self.scopes.push(HashMap::new());
        for st in &block.stmts { self.walk_stmt(st, fixes); }
        self.scopes.pop();
    }

    fn mark_binding_mutable(&mut self, root: &str, fixes: &mut Vec<FixSuggestion>) {
        let Some(info) = self.lookup(root).cloned() else { return; };
        if info.is_mut { return; }
        match info.decl {
            BindingDecl::LocalLet { let_kw_start } => if self.mutated_lets.insert(let_kw_start) && self.src.get(let_kw_start..let_kw_start + 3) == Some("let") {
                fixes.push(FixSuggestion::new("VURO4002", format!("add 'mut' to reassigned let '{root}'"), let_kw_start, let_kw_start + 3, "let mut"));
            },
            BindingDecl::FnParam { ty_start } => if !matches!(info.ty, Ty::SharedSlice(_)) && self.mutated_params.insert(ty_start) {
                fixes.push(FixSuggestion::new("VURO4002", format!("add 'inout' to mutated param '{root}'"), ty_start, ty_start, "inout "));
            },
            BindingDecl::Global => {}
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt, fixes: &mut Vec<FixSuggestion>) {
        match stmt {
            Stmt::Let { is_mut, name, ty, init, span } => {
                let expected = self.resolve_ty(ty);
                let actual = self.walk_expr(init, Some(&expected), fixes);
                self.repair_assignable(init, &expected, &actual, fixes);
                self.bind(name.clone(), expected, *is_mut, BindingDecl::LocalLet { let_kw_start: span.start as usize });
            }
            Stmt::Assign { lhs, op, rhs, span } => {
                if let ExprKind::Index { base, index } = &lhs.kind {
                    if let Ty::SharedSlice(elem) = self.infer_expr_only(base) {
                        if *op == AssignOp::Assign {
                            let rep = format!("{}.atomic_store({}, {});", self.slice(base.span), self.format_u64_index(index), self.format_coerced_str(rhs, &elem));
                            fixes.push(FixSuggestion::new("VURO4101", "use SharedSlice.atomic_store", span.start as usize, span.end as usize, rep));
                            return;
                        }
                    }
                }
                if let Some(root) = expr_root_ident(lhs) { self.mark_binding_mutable(root, fixes); }
                let lt = self.walk_expr(lhs, None, fixes);
                let rt = self.walk_expr(rhs, Some(&lt), fixes);
                self.repair_assignable(rhs, &lt, &rt, fixes);
            }
            Stmt::Expr { expr, .. } => { let _ = self.walk_expr(expr, None, fixes); }
            Stmt::If { cond, then_block, else_branch, .. } => {
                let ct = self.walk_expr(cond, Some(&Ty::Bool), fixes);
                self.repair_bool_cond(cond, &ct, fixes);
                self.walk_block(then_block, fixes);
                if let Some(eb) = else_branch {
                    match eb { ElseBranch::Block(b) => self.walk_block(b, fixes), ElseBranch::ElseIf(s) => self.walk_stmt(s, fixes) }
                }
            }
            Stmt::While { cond, body, .. } => {
                let ct = self.walk_expr(cond, Some(&Ty::Bool), fixes);
                self.repair_bool_cond(cond, &ct, fixes);
                self.walk_block(body, fixes);
            }
            Stmt::For { var, start, end, body, .. } => {
                let st = self.walk_expr(start, None, fixes);
                let et = self.walk_expr(end, if st != Ty::IntUnknown { Some(&st) } else { None }, fixes);
                let target_sc = choose_int_loop_scalar(&st, &et);
                self.repair_assignable(start, &Ty::Scalar(target_sc), &st, fixes);
                self.repair_assignable(end, &Ty::Scalar(target_sc), &et, fixes);
                self.scopes.push(HashMap::new());
                self.bind(var.clone(), Ty::Scalar(target_sc), false, BindingDecl::Global);
                for s in &body.stmts { self.walk_stmt(s, fixes); }
                self.scopes.pop();
            }
            Stmt::Lease { target, view_name, body, span } => {
                let elem = match self.walk_expr(target, None, fixes) { Ty::Buffer(t) | Ty::Slice(t) => *t, _ => Ty::Unknown };
                let root_name = expr_root_ident(target).unwrap_or("").to_string();
                let root_mut = self.lookup(&root_name).map_or(false, |v| v.is_mut);
                let mut hoisted = Vec::new();
                self.scopes.push(HashMap::new());
                self.bind(view_name.clone(), Ty::Slice(Box::new(elem)), root_mut, BindingDecl::Global);
                for st in &body.stmts {
                    if let Some(st_sp) = lease_forbidden_stmt_span(st, &root_name) {
                        hoisted.push(self.slice(st_sp).to_string());
                        fixes.push(FixSuggestion::new("VURO4102", "remove detach/resize inside lease", st_sp.start as usize, st_sp.end as usize, ""));
                    } else { self.walk_stmt(st, fixes); }
                }
                self.scopes.pop();
                if !hoisted.is_empty() {
                    fixes.push(FixSuggestion::new("VURO4102", "hoist detach/resize after lease", span.end as usize, span.end as usize, format!("\n{}", hoisted.join("\n"))));
                }
            }
            Stmt::Match { scrutinee, arms, span } => {
                let sty = self.walk_expr(scrutinee, None, fixes);
                match arms {
                    MatchArms::IllegalTerminate { term_span } => {
                        let start = self.src[..term_span.start as usize].rfind(',').filter(|&p| p > scrutinee.span.end as usize).unwrap_or(term_span.start as usize);
                        fixes.push(FixSuggestion::new("VURO5102", "remove uncatchable !Terminate arm", start, (span.end as usize).saturating_sub(1), ""));
                    }
                    MatchArms::Option { some_var, some_body, none_body } => {
                        let inner = match sty { Ty::Option(t) => *t, _ => Ty::Unknown };
                        self.scopes.push(HashMap::new()); self.bind(some_var.clone(), inner, false, BindingDecl::Global);
                        for s in &some_body.stmts { self.walk_stmt(s, fixes); }
                        self.scopes.pop(); self.walk_block(none_body, fixes);
                    }
                    MatchArms::Result { ok_var, ok_body, err_var, err_body } => {
                        let (ot, et) = match sty { Ty::Result { ok, err } => (*ok, *err), _ => (Ty::Unknown, Ty::Unknown) };
                        self.scopes.push(HashMap::new()); self.bind(ok_var.clone(), ot, false, BindingDecl::Global);
                        for s in &ok_body.stmts { self.walk_stmt(s, fixes); }
                        self.scopes.pop();
                        self.scopes.push(HashMap::new()); self.bind(err_var.clone(), et, false, BindingDecl::Global);
                        for s in &err_body.stmts { self.walk_stmt(s, fixes); }
                        self.scopes.pop();
                    }
                }
            }
            Stmt::Return { value: Some(e), .. } => {
                let expected = self.cur_ret.clone();
                let actual = self.walk_expr(e, Some(&expected), fixes);
                self.repair_assignable(e, &expected, &actual, fixes);
            }
            Stmt::Return { value: None, .. } => {}
        }
    }

    fn repair_bool_cond(&self, cond: &Expr, actual: &Ty, fixes: &mut Vec<FixSuggestion>) {
        let zero = match actual {
            Ty::Scalar(s) if s.is_float() => Some(format!("0.0{}", s.as_str())),
            Ty::Scalar(s) => Some(format!("0{}", s.as_str())),
            Ty::IntUnknown => Some("0i64".into()),
            Ty::FloatUnknown => Some("0.0f64".into()),
            _ => None,
        };
        if let Some(z) = zero {
            fixes.push(FixSuggestion::new("VURO3002", "convert numeric condition to bool comparison", cond.span.start as usize, cond.span.end as usize, format!("({}) != {z}", self.slice(cond.span))));
        }
    }

    fn walk_expr(&mut self, expr: &Expr, expected: Option<&Ty>, fixes: &mut Vec<FixSuggestion>) -> Ty {
        match &expr.kind {
            ExprKind::IntLit { suffix: Some(s), .. } | ExprKind::FloatLit { suffix: Some(s), .. } => Ty::Scalar(ScalarType::from_suffix(*s)),
            ExprKind::IntLit { suffix: None, .. } => match expected { Some(Ty::Scalar(s)) if s.is_int() => Ty::Scalar(*s), _ => Ty::IntUnknown },
            ExprKind::FloatLit { suffix: None, .. } => match expected { Some(Ty::Scalar(s)) if s.is_float() => Ty::Scalar(*s), _ => Ty::FloatUnknown },
            ExprKind::BoolLit(_) => Ty::Bool, ExprKind::StrLit(_) => Ty::Str,
            ExprKind::NoneLit => match expected { Some(Ty::Option(t)) => Ty::Option(t.clone()), _ => Ty::Option(Box::new(Ty::Unknown)) },
            ExprKind::SomeExpr(e) => {
                let ie = match expected { Some(Ty::Option(t)) => Some(t.as_ref()), _ => None };
                let at = self.walk_expr(e, ie, fixes);
                if let Some(t) = ie { self.repair_assignable(e, t, &at, fixes); Ty::Option(Box::new(t.clone())) } else { Ty::Option(Box::new(at)) }
            }
            ExprKind::OkExpr(e) => {
                let (eo, ee) = match expected { Some(Ty::Result { ok, err }) => (Some(ok.as_ref()), err.as_ref().clone()), _ => (None, Ty::Unknown) };
                let at = self.walk_expr(e, eo, fixes);
                if let Some(t) = eo { self.repair_assignable(e, t, &at, fixes); Ty::Result { ok: Box::new(t.clone()), err: Box::new(ee) } } else { Ty::Result { ok: Box::new(at), err: Box::new(ee) } }
            }
            ExprKind::ErrExpr(e) => {
                let (eo, ee) = match expected { Some(Ty::Result { ok, err }) => (ok.as_ref().clone(), Some(err.as_ref())), _ => (Ty::Unknown, None) };
                let at = self.walk_expr(e, ee, fixes);
                if let Some(t) = ee { self.repair_assignable(e, t, &at, fixes); Ty::Result { ok: Box::new(eo), err: Box::new(t.clone()) } } else { Ty::Result { ok: Box::new(eo), err: Box::new(at) } }
            }
            ExprKind::Try(inner) => match self.walk_expr(inner, None, fixes) { Ty::Result { ok, .. } => *ok, _ => Ty::Unknown },
            ExprKind::Ident(n) => self.lookup(n).map(|v| v.ty.clone()).unwrap_or(Ty::Unknown),
            ExprKind::Path(_) => Ty::Unknown,
            ExprKind::StructLit { path, fields } => {
                let sn = path.last().cloned().unwrap_or_default();
                if let Some(fdefs) = self.struct_map.get(&sn).cloned() {
                    for (fnm, fe) in fields {
                        if let Some((_, ft)) = fdefs.iter().find(|(n, _)| n == fnm) {
                            let at = self.walk_expr(fe, Some(ft), fixes);
                            self.repair_assignable(fe, ft, &at, fixes);
                        }
                    }
                    Ty::Struct(sn)
                } else { Ty::Unknown }
            }
            ExprKind::Unary { op, operand } => { let ot = self.walk_expr(operand, expected, fixes); if *op == UnaryOp::Not { Ty::Bool } else { ot } }
            ExprKind::Binary { op, lhs, rhs } => match op {
                BinOp::And | BinOp::Or => {
                    let (lt, rt) = (self.walk_expr(lhs, Some(&Ty::Bool), fixes), self.walk_expr(rhs, Some(&Ty::Bool), fixes));
                    self.repair_bool_cond(lhs, &lt, fixes); self.repair_bool_cond(rhs, &rt, fixes); Ty::Bool
                }
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    let lt = self.walk_expr(lhs, None, fixes);
                    let rt = self.walk_expr(rhs, if !matches!(lt, Ty::IntUnknown | Ty::FloatUnknown | Ty::Unknown) { Some(&lt) } else { None }, fixes);
                    if let Some(sc) = choose_unified_scalar(&lt, &rt, None) {
                        let t = Ty::Scalar(sc); self.repair_assignable(lhs, &t, &lt, fixes); self.repair_assignable(rhs, &t, &rt, fixes);
                    }
                    Ty::Bool
                }
                _ => {
                    let lt = self.walk_expr(lhs, expected, fixes);
                    let rt = self.walk_expr(rhs, if !matches!(lt, Ty::IntUnknown | Ty::FloatUnknown | Ty::Unknown) { Some(&lt) } else { expected }, fixes);
                    if let Some(sc) = choose_unified_scalar(&lt, &rt, expected) {
                        let t = Ty::Scalar(sc); self.repair_assignable(lhs, &t, &lt, fixes); self.repair_assignable(rhs, &t, &rt, fixes);
                        return t;
                    }
                    lt
                }
            },
            ExprKind::Field { base, field } => match self.walk_expr(base, None, fixes) {
                Ty::Struct(sn) => self.struct_map.get(&sn).and_then(|fs| fs.iter().find(|(n, _)| n == field)).map(|(_, t)| t.clone()).unwrap_or(Ty::Unknown),
                _ => Ty::Unknown,
            },
            ExprKind::Index { base, index } => {
                let bt = self.walk_expr(base, None, fixes);
                let _ = self.walk_expr(index, Some(&Ty::Scalar(ScalarType::U64)), fixes);
                match bt {
                    Ty::SharedSlice(elem) => {
                        let rep = format!("{}.atomic_load({})", self.slice(base.span), self.format_u64_index(index));
                        fixes.push(FixSuggestion::new("VURO4101", "use SharedSlice.atomic_load", expr.span.start as usize, expr.span.end as usize, rep));
                        *elem
                    }
                    Ty::Slice(t) | Ty::Buffer(t) | Ty::Table(t) => *t,
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Call { callee, args } => self.walk_call(callee, args, expected, fixes),
            ExprKind::MethodCall { receiver, method, args } => self.walk_method_call(receiver, method, args, fixes),
            ExprKind::Pipeline { base, stages } => self.walk_pipeline(base, stages, fixes),
        }
    }

    fn walk_call(&mut self, callee: &Expr, args: &[CallArg], expected: Option<&Ty>, fixes: &mut Vec<FixSuggestion>) -> Ty {
        let name = match &callee.kind { ExprKind::Ident(n) => n.as_str(), ExprKind::Path(p) => p.last().map(String::as_str).unwrap_or(""), _ => "" };
        if let Some(sc_name) = cast_fn_target_str(name) {
            for a in args { let _ = self.walk_expr(&a.expr, None, fixes); }
            return ScalarType::ALL.into_iter().find(|s| s.as_str() == sc_name).map_or(Ty::Unknown, Ty::Scalar);
        }
        if matches!(name, "div_checked" | "rem_checked") && args.len() == 2 {
            let ok_hint = match expected { Some(Ty::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
            let lt = self.walk_expr(&args[0].expr, ok_hint, fixes);
            let rt = self.walk_expr(&args[1].expr, if lt != Ty::IntUnknown { Some(&lt) } else { ok_hint }, fixes);
            let t = Ty::Scalar(choose_unified_scalar(&lt, &rt, ok_hint).unwrap_or(ScalarType::I64));
            self.repair_assignable(&args[0].expr, &t, &lt, fixes); self.repair_assignable(&args[1].expr, &t, &rt, fixes);
            return Ty::Result { ok: Box::new(t), err: Box::new(Ty::Scalar(ScalarType::I32)) };
        }
        if matches!(name, "shl_masked" | "shr_masked" | "min_pure" | "max_pure") && args.len() == 2 {
            let lt = self.walk_expr(&args[0].expr, expected, fixes);
            let rt = self.walk_expr(&args[1].expr, Some(&lt), fixes);
            if let Some(sc) = choose_unified_scalar(&lt, &rt, expected) {
                let t = Ty::Scalar(sc); self.repair_assignable(&args[0].expr, &t, &lt, fixes); self.repair_assignable(&args[1].expr, &t, &rt, fixes);
                return t;
            }
            return lt;
        }
        if matches!(name, "sqrt_pure" | "abs_pure") && args.len() == 1 { return self.walk_expr(&args[0].expr, expected, fixes); }

        let Some(sig) = self.checked.fn_sigs.get(name).cloned() else {
            for a in args { let _ = self.walk_expr(&a.expr, None, fixes); }
            return Ty::Unknown;
        };
        for (i, a) in args.iter().enumerate() {
            if let Some((_, param_io, param_ty)) = sig.params.get(i) {
                let is_shared = matches!(param_ty, Ty::SharedSlice(_));
                if *param_io && !is_shared && !a.is_inout {
                    if let Some(root) = expr_root_ident(&a.expr) { self.mark_binding_mutable(root, fixes); }
                    fixes.push(FixSuggestion::new("VURO4003", format!("insert call-site 'inout' for arg {} to '{name}'", i + 1), a.span.start as usize, a.span.start as usize, "inout "));
                } else if a.is_inout && (is_shared || !*param_io) {
                    fixes.push(FixSuggestion::new(if is_shared { "VURO4101" } else { "VURO4003" }, "remove invalid call-site 'inout'", a.span.start as usize, a.expr.span.start as usize, ""));
                }
                let at = self.walk_expr(&a.expr, Some(param_ty), fixes);
                if !*param_io { self.repair_assignable(&a.expr, param_ty, &at, fixes); }
            } else { let _ = self.walk_expr(&a.expr, None, fixes); }
        }
        sig.ret
    }

    fn walk_method_call(&mut self, receiver: &Expr, method: &str, args: &[CallArg], fixes: &mut Vec<FixSuggestion>) -> Ty {
        let rty = self.walk_expr(receiver, None, fixes);
        let u64_ty = Ty::Scalar(ScalarType::U64);
        match rty {
            Ty::SharedSlice(elem) => match method {
                "len" => u64_ty,
                "atomic_load" => { if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&u64_ty), fixes); self.repair_assignable(&a.expr, &u64_ty, &t, fixes); } *elem }
                "atomic_store" => {
                    if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&u64_ty), fixes); self.repair_assignable(&a.expr, &u64_ty, &t, fixes); }
                    if let Some(v) = args.get(1) { let vt = self.walk_expr(&v.expr, Some(&elem), fixes); self.repair_assignable(&v.expr, &elem, &vt, fixes); }
                    Ty::Void
                }
                "cas" => {
                    if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&u64_ty), fixes); self.repair_assignable(&a.expr, &u64_ty, &t, fixes); }
                    for k in [1usize, 2] { if let Some(v) = args.get(k) { let vt = self.walk_expr(&v.expr, Some(&elem), fixes); self.repair_assignable(&v.expr, &elem, &vt, fixes); } }
                    Ty::Bool
                }
                "futex_wait" | "futex_wake" => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Scalar(ScalarType::I32) }
                _ => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Unknown }
            },
            Ty::Slice(elem) | Ty::Buffer(elem) => match method {
                "len" => u64_ty,
                "subslice" => {
                    for a in args { let t = self.walk_expr(&a.expr, Some(&u64_ty), fixes); self.repair_assignable(&a.expr, &u64_ty, &t, fixes); }
                    Ty::Result { ok: Box::new(Ty::Slice(elem)), err: Box::new(Ty::Scalar(ScalarType::I32)) }
                }
                _ => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Unknown }
            },
            Ty::Table(elem) => match method {
                "len" => u64_ty,
                "push" => { if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&elem), fixes); self.repair_assignable(&a.expr, &elem, &t, fixes); } Ty::Void }
                "get" => { if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&u64_ty), fixes); self.repair_assignable(&a.expr, &u64_ty, &t, fixes); } *elem }
                _ => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Unknown }
            },
            Ty::Pool(elem) => match method {
                "alloc" => { if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&elem), fixes); self.repair_assignable(&a.expr, &elem, &t, fixes); } Ty::Handle(elem) }
                "get" => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Option(elem) }
                "free" => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Bool }
                "len" => u64_ty,
                _ => { for a in args { let _ = self.walk_expr(&a.expr, None, fixes); } Ty::Unknown }
            },
            _ => {
                if let ExprKind::Ident(root) = &receiver.kind {
                    if let Some(v) = self.lookup(root).cloned() {
                        if v.is_mut && method == "set" {
                            if let Some(a) = args.first() { let t = self.walk_expr(&a.expr, Some(&v.ty), fixes); self.repair_assignable(&a.expr, &v.ty, &t, fixes); }
                            return Ty::Void;
                        }
                    }
                }
                for a in args { let _ = self.walk_expr(&a.expr, None, fixes); }
                Ty::Unknown
            }
        }
    }

    fn walk_pipeline(&mut self, base: &Expr, stages: &[PipelineStage], fixes: &mut Vec<FixSuggestion>) -> Ty {
        let mut cur = match self.walk_expr(base, None, fixes) { Ty::Table(t) => *t, _ => Ty::Unknown };
        let mut out = Ty::Table(Box::new(cur.clone()));
        for st in stages {
            match st {
                PipelineStage::Where { var, pred, .. } => {
                    self.scopes.push(HashMap::new()); self.bind(var.clone(), cur.clone(), false, BindingDecl::Global);
                    let pt = self.walk_expr(pred, Some(&Ty::Bool), fixes); self.repair_bool_cond(pred, &pt, fixes); self.scopes.pop();
                }
                PipelineStage::Update { var, body, .. } => {
                    self.scopes.push(HashMap::new()); self.bind(var.clone(), cur.clone(), true, BindingDecl::Global);
                    for s in &body.stmts { self.walk_stmt(s, fixes); }
                    self.scopes.pop(); out = Ty::Void;
                }
                PipelineStage::Map { var, expr, .. } => {
                    self.scopes.push(HashMap::new()); self.bind(var.clone(), cur.clone(), false, BindingDecl::Global);
                    cur = self.walk_expr(expr, None, fixes); self.scopes.pop(); out = Ty::Table(Box::new(cur.clone()));
                }
                PipelineStage::Sum { var, expr, .. } => {
                    self.scopes.push(HashMap::new()); self.bind(var.clone(), cur.clone(), false, BindingDecl::Global);
                    out = self.walk_expr(expr, None, fixes); self.scopes.pop();
                }
                PipelineStage::Count { .. } => { out = Ty::Scalar(ScalarType::U64); }
            }
        }
        out
    }

    fn infer_expr_only(&self, expr: &Expr) -> Ty {
        match &expr.kind {
            ExprKind::Ident(n) => self.lookup(n).map(|v| v.ty.clone()).unwrap_or(Ty::Unknown),
            ExprKind::IntLit { suffix: Some(s), .. } | ExprKind::FloatLit { suffix: Some(s), .. } => Ty::Scalar(ScalarType::from_suffix(*s)),
            ExprKind::IntLit { suffix: None, .. } => Ty::IntUnknown,
            ExprKind::FloatLit { suffix: None, .. } => Ty::FloatUnknown,
            _ => Ty::Unknown,
        }
    }

    fn format_u64_index(&self, index: &Expr) -> String {
        if let ExprKind::IntLit { value, .. } = index.kind { return format!("{value}u64"); }
        if self.infer_expr_only(index) == Ty::Scalar(ScalarType::U64) { self.slice(index.span).to_string() } else { format!("to_u64({})", self.slice(index.span)) }
    }

    fn format_coerced_str(&self, expr: &Expr, expected: &Ty) -> String {
        if let Ty::Scalar(sc) = expected {
            if let ExprKind::IntLit { value, suffix: None } = expr.kind {
                return if sc.is_float() { format!("{value}.0{}", sc.as_str()) } else { format!("{value}{}", sc.as_str()) };
            }
            let act = self.infer_expr_only(expr);
            if act != Ty::Scalar(*sc) && act.is_numeric() { return format!("{}({})", cast_fn_for_scalar(*sc), self.slice(expr.span)); }
        }
        self.slice(expr.span).to_string()
    }

    fn repair_assignable(&self, expr: &Expr, expected: &Ty, actual: &Ty, fixes: &mut Vec<FixSuggestion>) {
        let Ty::Scalar(target_sc) = expected else { return; };
        match actual {
            Ty::Scalar(act_sc) if act_sc == target_sc => {}
            Ty::IntUnknown if target_sc.is_int() => {}
            Ty::FloatUnknown if target_sc.is_float() => {}
            Ty::IntUnknown => {
                let rep = format_int_lit_as_float(expr, *target_sc).unwrap_or_else(|| format!("{}({})", cast_fn_for_scalar(*target_sc), self.slice(expr.span)));
                fixes.push(FixSuggestion::new("VURO3101", format!("coerce integer to '{}'", target_sc.as_str()), expr.span.start as usize, expr.span.end as usize, rep));
            }
            Ty::FloatUnknown => {
                let rep = match &expr.kind {
                    ExprKind::FloatLit { value, suffix: None } if value.fract() == 0.0 && *value >= 0.0 => format!("{}{}", *value as u64, target_sc.as_str()),
                    _ => format!("{}({}f64)", cast_fn_for_scalar(*target_sc), self.slice(expr.span)),
                };
                fixes.push(FixSuggestion::new("VURO3101", format!("convert float literal to '{}'", target_sc.as_str()), expr.span.start as usize, expr.span.end as usize, rep));
            }
            Ty::Scalar(from_sc) => {
                fixes.push(FixSuggestion::new(
                    "VURO3101",
                    format!("insert `{}(...)` ('{}' -> '{}')", cast_fn_for_scalar(*target_sc), from_sc.as_str(), target_sc.as_str()),
                    expr.span.start as usize, expr.span.end as usize,
                    format!("{}({})", cast_fn_for_scalar(*target_sc), self.slice(expr.span)),
                ));
            }
            _ => {}
        }
    }
}

fn format_int_lit_as_float(expr: &Expr, sc: ScalarType) -> Option<String> {
    match &expr.kind {
        ExprKind::IntLit { value, suffix: None } => Some(format!("{value}.0{}", sc.as_str())),
        ExprKind::Unary { op: UnaryOp::Neg, operand } => match &operand.kind {
            ExprKind::IntLit { value, suffix: None } => Some(format!("-{value}.0{}", sc.as_str())),
            _ => None,
        },
        _ => None,
    }
}

fn choose_int_loop_scalar(st: &Ty, et: &Ty) -> ScalarType {
    match (st, et) {
        (Ty::Scalar(a), Ty::Scalar(b)) if a.is_int() && b.is_int() => wider_scalar(*a, *b),
        (Ty::Scalar(a), _) if a.is_int() => *a,
        (_, Ty::Scalar(b)) if b.is_int() => *b,
        _ => ScalarType::I64,
    }
}

fn choose_unified_scalar(lt: &Ty, rt: &Ty, expected: Option<&Ty>) -> Option<ScalarType> {
    if !lt.is_numeric() || !rt.is_numeric() { return None; }
    match (lt, rt) {
        (Ty::Scalar(a), Ty::Scalar(b)) if a == b => return None,
        (Ty::Scalar(s), Ty::IntUnknown) | (Ty::IntUnknown, Ty::Scalar(s)) if s.is_int() => return None,
        (Ty::Scalar(s), Ty::FloatUnknown) | (Ty::FloatUnknown, Ty::Scalar(s)) if s.is_float() => return None,
        (Ty::IntUnknown, Ty::IntUnknown) | (Ty::FloatUnknown, Ty::FloatUnknown) => return None,
        _ => {}
    }
    if let Some(Ty::Scalar(es)) = expected { return Some(*es); }
    Some(match (lt, rt) {
        (Ty::Scalar(a), Ty::Scalar(b)) => wider_scalar(*a, *b),
        (Ty::Scalar(s), Ty::FloatUnknown) | (Ty::FloatUnknown, Ty::Scalar(s)) => if s.is_float() { *s } else { ScalarType::F64 },
        (Ty::Scalar(s), Ty::IntUnknown) | (Ty::IntUnknown, Ty::Scalar(s)) => *s,
        (Ty::IntUnknown, Ty::FloatUnknown) | (Ty::FloatUnknown, Ty::IntUnknown) => ScalarType::F64,
        _ => ScalarType::I64,
    })
}

fn wider_scalar(a: ScalarType, b: ScalarType) -> ScalarType {
    if a == b { return a; }
    if a.is_float() || b.is_float() {
        return match a.byte_width().max(b.byte_width()) {
            8 => ScalarType::F64, 4 => ScalarType::F32, _ => if a.is_float() && b.is_float() { ScalarType::F16 } else { ScalarType::F64 },
        };
    }
    let signed = matches!(a, ScalarType::I8 | ScalarType::I16 | ScalarType::I32 | ScalarType::I64) || matches!(b, ScalarType::I8 | ScalarType::I16 | ScalarType::I32 | ScalarType::I64);
    match (a.byte_width().max(b.byte_width()), signed) {
        (8, true) => ScalarType::I64, (8, false) => ScalarType::U64, (4, true) => ScalarType::I32, (4, false) => ScalarType::U32,
        (2, true) => ScalarType::I16, (2, false) => ScalarType::U16, (1, true) => ScalarType::I8, _ => ScalarType::U8,
    }
}

fn lease_forbidden_stmt_span(stmt: &Stmt, leased_root: &str) -> Option<Span> {
    let Stmt::Expr { expr, span } = stmt else { return None; };
    match &expr.kind {
        ExprKind::MethodCall { receiver, method, .. } => {
            if (matches!(&receiver.kind, ExprKind::Ident(n) if n == "memory") && method == "grow")
                || (matches!(method.as_str(), "detach" | "resize" | "grow" | "memory_grow") && expr_root_ident(receiver) == Some(leased_root))
            { Some(*span) } else { None }
        }
        ExprKind::Call { callee, .. } if matches!(&callee.kind, ExprKind::Ident(n) if n == "memory_grow") => Some(*span),
        _ => None,
    }
}

fn expr_root_ident(expr: &Expr) -> Option<&str> {
    match &expr.kind {
        ExprKind::Ident(n) => Some(n.as_str()),
        ExprKind::Field { base, .. } | ExprKind::Index { base, .. } => expr_root_ident(base),
        _ => None,
    }
}
