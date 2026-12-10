// SPDX-License-Identifier: Apache-2.0
//! Deterministic, sound Tier-C dynamic-JS burn-down codemods verified before and after
//! against `vuro-hybrid-partitioner` (`mig#MIG-007`).
//!
//! Only statically analyzable, semantics-preserving constructs are rewritten; genuinely
//! irreducible dynamic features (such as `eval(userVar)`, dynamic `new Function(src)`,
//! runtime `Proxy` traps, `Reflect`, and mutable `__proto__` assignments) fail closed with
//! structured [`IrreducibleTierCBlocker`] diagnostics and untouched source text.

use std::collections::{BTreeMap, BTreeSet};
use vuro_hybrid_partitioner::{
    partition_modules, CompatTier, ModuleInput, PartitionConfig, TierCBoundaryPolicy,
};
use vuro_v14_stdlib::json::parse_json;

/// Sound source-to-source codemod identifiers for Tier-C burn-down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodemodRule {
    EvalToJsonOrConst,
    DeleteToMapWithout,
    ForInToKeys,
    ArgumentsToRest,
    NewFnToArrow,
    ObjAssignToSpread,
}

impl CodemodRule {
    pub const fn code(self) -> &'static str {
        match self {
            Self::EvalToJsonOrConst => "CM_EVAL_TO_JSON_OR_CONST",
            Self::DeleteToMapWithout => "CM_DELETE_TO_MAP_WITHOUT",
            Self::ForInToKeys => "CM_FOR_IN_TO_KEYS",
            Self::ArgumentsToRest => "CM_ARGUMENTS_TO_REST",
            Self::NewFnToArrow => "CM_NEW_FN_TO_ARROW",
            Self::ObjAssignToSpread => "CM_OBJ_ASSIGN_TO_SPREAD",
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::EvalToJsonOrConst => "replaced static eval() with typed expression or json_parse()",
            Self::DeleteToMapWithout => "replaced mutable delete with immutable map_without()",
            Self::ForInToKeys => "replaced prototype-walking for..in with for..of Object.keys()",
            Self::ArgumentsToRest => "replaced implicit arguments pseudo-array with typed rest parameter",
            Self::NewFnToArrow => "replaced literal new Function() with typed arrow function",
            Self::ObjAssignToSpread => "replaced Object.assign / literal prototype wiring with record_merge()",
        }
    }
}

/// Summary record for each codemod rule applied during burn-down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedCodemod {
    pub rule: CodemodRule,
    pub rule_code: &'static str,
    pub detail: String,
    pub occurrences: usize,
}

/// Fail-closed diagnostic emitted whenever a dynamic construct cannot be rewritten soundly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrreducibleTierCBlocker {
    pub code: String,
    pub symbol: String,
    pub detail: String,
    pub hint: String,
}

/// Complete before/after report produced by [`burn_down_tier_c`].
#[derive(Debug, Clone)]
pub struct BurnDownReport {
    pub original_source: String,
    pub rewritten_source: String,
    pub tier_c_before: usize,
    pub tier_c_after: usize,
    pub tier_a_after: usize,
    pub tier_b_after: usize,
    pub applied_codemods: Vec<AppliedCodemod>,
    pub remaining_blockers: Vec<IrreducibleTierCBlocker>,
}

impl BurnDownReport {
    pub fn is_graduatable(&self) -> bool {
        self.tier_c_after == 0 && self.remaining_blockers.is_empty()
    }

    pub fn burned_count(&self) -> usize {
        self.tier_c_before.saturating_sub(self.tier_c_after)
    }

    pub fn as_tuple(&self) -> (&str, &[AppliedCodemod], &[IrreducibleTierCBlocker]) {
        (&self.rewritten_source, &self.applied_codemods, &self.remaining_blockers)
    }
}

#[derive(Default)]
struct RewriteState {
    counts: BTreeMap<CodemodRule, usize>,
    blockers: Vec<IrreducibleTierCBlocker>,
    need_json_parse: bool,
    need_map_without: bool,
    need_record_merge: bool,
}

impl RewriteState {
    fn hit(&mut self, rule: CodemodRule) {
        *self.counts.entry(rule).or_insert(0) += 1;
    }

    fn block(&mut self, code: &str, symbol: &str, detail: impl Into<String>, hint: impl Into<String>) {
        let detail = detail.into();
        if !self.blockers.iter().any(|b| b.code == code && b.symbol == symbol && b.detail == detail) {
            self.blockers.push(IrreducibleTierCBlocker {
                code: code.to_string(),
                symbol: symbol.to_string(),
                detail,
                hint: hint.into(),
            });
        }
    }
}

const HELPER_JSON_PARSE: &str =
    "function json_parse(raw: string): object { return JSON.parse(raw); }\n";
const HELPER_MAP_WITHOUT: &str =
    "function map_without(src: object, dropKey: string): object { const out = {}; for (const k of Object.keys(src)) { if (k !== dropKey) { out[k] = src[k]; } } return out; }\n";
const HELPER_RECORD_MERGE: &str =
    "function record_merge(base: object, patch: object): object { return { ...base, ...patch }; }\n";

/// Applies the 6 deterministic burn-down codemod passes without invoking the partitioner.
pub fn rewrite_source(source: &str) -> (String, Vec<AppliedCodemod>, Vec<IrreducibleTierCBlocker>) {
    let mut st = RewriteState::default();
    let s1 = pass_eval(source, &mut st);
    let s2 = pass_new_function(&s1, &mut st);
    let s3 = pass_delete(&s2, &mut st);
    let s4 = pass_for_in(&s3, &mut st);
    let s5 = pass_arguments(&s4, &mut st);
    let s6 = pass_obj_assign_and_proto(&s5, &mut st);

    let mut prelude = String::new();
    if st.need_json_parse && !s6.contains("function json_parse(") {
        prelude.push_str(HELPER_JSON_PARSE);
    }
    if st.need_map_without && !s6.contains("function map_without(") {
        prelude.push_str(HELPER_MAP_WITHOUT);
    }
    if st.need_record_merge && !s6.contains("function record_merge(") {
        prelude.push_str(HELPER_RECORD_MERGE);
    }
    let rewritten = if prelude.is_empty() { s6 } else { format!("{prelude}{s6}") };
    let applied = st
        .counts
        .into_iter()
        .map(|(rule, occurrences)| AppliedCodemod {
            rule,
            rule_code: rule.code(),
            detail: rule.summary().to_string(),
            occurrences,
        })
        .collect();
    (rewritten, applied, st.blockers)
}

/// Partitions `source` with `MIG-007`, runs the sound Tier-C codemods, re-partitions the
/// rewritten source, and records any remaining `TierCDynamic` symbols as fail-closed blockers.
pub fn burn_down_tier_c(rel_path: &str, source: &str) -> Result<BurnDownReport, String> {
    let cfg = PartitionConfig {
        module_name: "codemod-check".into(),
        call_tier_c_policy: TierCBoundaryPolicy::PromoteCallerToTierC,
        ..PartitionConfig::default()
    };
    let before = partition_modules(
        &[ModuleInput { rel_path: rel_path.into(), source: source.into() }],
        &cfg,
    )?;
    let (rewritten, applied, mut blockers) = rewrite_source(source);
    let after = partition_modules(
        &[ModuleInput { rel_path: rel_path.into(), source: rewritten.clone() }],
        &cfg,
    )?;
    for sym in after.symbols.iter().filter(|s| s.tier == CompatTier::TierCDynamic) {
        for r in &sym.reasons {
            if !blockers.iter().any(|b| b.code == r.code && b.symbol == sym.name) {
                blockers.push(IrreducibleTierCBlocker {
                    code: r.code.to_string(),
                    symbol: sym.name.clone(),
                    detail: r.detail.clone(),
                    hint: r.hint.clone(),
                });
            }
        }
    }
    Ok(BurnDownReport {
        original_source: source.to_string(),
        rewritten_source: rewritten,
        tier_c_before: before.tier_c_count,
        tier_c_after: after.tier_c_count,
        tier_a_after: after.tier_a_count,
        tier_b_after: after.tier_b_count,
        applied_codemods: applied,
        remaining_blockers: blockers,
    })
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn read_ident(b: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < b.len() && is_ident_cont(b[i]) {
        i += 1;
    }
    i
}

fn skip_string(b: &[u8], start: usize) -> usize {
    let q = b[start];
    let mut i = start + 1;
    while i < b.len() {
        if b[i] == b'\\' {
            i = (i + 2).min(b.len());
            continue;
        }
        if b[i] == q {
            return i + 1;
        }
        i += 1;
    }
    b.len()
}

fn skip_comment(b: &[u8], start: usize) -> Option<usize> {
    if start + 1 >= b.len() || b[start] != b'/' {
        return None;
    }
    if b[start + 1] == b'/' {
        let mut i = start + 2;
        while i < b.len() && b[i] != b'\n' {
            i += 1;
        }
        return Some(i);
    }
    if b[start + 1] == b'*' {
        let mut i = start + 2;
        while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
            i += 1;
        }
        return Some((i + 2).min(b.len()));
    }
    None
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if let Some(next) = skip_comment(b, i) {
            i = next;
        } else {
            break;
        }
    }
    i
}

fn scan_balanced(b: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    if b.get(open_idx) != Some(&open) {
        return None;
    }
    let (mut depth, mut i) = (0usize, open_idx);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) {
            i = next;
            continue;
        }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            i = skip_string(b, i);
            continue;
        }
        if b[i] == open {
            depth += 1;
        } else if b[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_top_args(inner: &str) -> Vec<&str> {
    let b = inner.as_bytes();
    let (mut out, mut start, mut i) = (Vec::new(), 0usize, 0usize);
    let (mut dp, mut db, mut dc) = (0usize, 0usize, 0usize);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) {
            i = next;
            continue;
        }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            i = skip_string(b, i);
            continue;
        }
        match b[i] {
            b'(' => dp += 1,
            b')' => dp = dp.saturating_sub(1),
            b'[' => db += 1,
            b']' => db = db.saturating_sub(1),
            b'{' => dc += 1,
            b'}' => dc = dc.saturating_sub(1),
            b',' if dp == 0 && db == 0 && dc == 0 => {
                out.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() || !out.is_empty() {
        out.push(tail);
    }
    out
}

fn parse_js_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    let b = t.as_bytes();
    if b.len() < 2 || !matches!(b[0], b'"' | b'\'') || skip_string(b, 0) != b.len() {
        return None;
    }
    let q = b[0];
    let mut out = String::with_capacity(b.len() - 2);
    let mut i = 1usize;
    while i + 1 < b.len() {
        if b[i] == b'\\' {
            i += 1;
            if i + 1 >= b.len() {
                return None;
            }
            match b[i] {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'\\' => out.push('\\'),
                b'\'' => out.push('\''),
                b'"' => out.push('"'),
                _ => return None,
            }
        } else if b[i] == q {
            return None;
        } else {
            out.push(b[i] as char);
        }
        i += 1;
    }
    Some(out)
}

fn is_forbidden_ident(id: &str) -> bool {
    matches!(
        id,
        "eval" | "Function" | "Proxy" | "Reflect" | "arguments" | "this" | "super"
            | "window" | "globalThis" | "self" | "process" | "require" | "import"
            | "export" | "with" | "delete" | "new" | "yield" | "await" | "typeof"
            | "void" | "in" | "instanceof" | "__proto__" | "prototype" | "constructor"
            | "return" | "throw" | "class" | "function" | "var" | "let" | "const"
    )
}

fn is_valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && is_ident_start(b[0]) && b.iter().all(|&c| is_ident_cont(c)) && !is_forbidden_ident(s)
}

fn is_simple_value_expr(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && t.split('.').all(is_valid_ident)
}

fn is_safe_arg_expr(raw: &str) -> bool {
    let t = raw.trim();
    if is_simple_value_expr(t) {
        return true;
    }
    let b = t.as_bytes();
    b.len() >= 2
        && b[0] == b'{'
        && scan_balanced(b, 0, b'{', b'}') == Some(b.len() - 1)
        && !["__proto__", "eval", "Function", "Proxy", "Reflect", "arguments"]
            .iter()
            .any(|kw| contains_ident(t, kw))
}

fn is_safe_arith_expr(raw: &str) -> bool {
    let t = raw.trim();
    let b = t.as_bytes();
    if b.is_empty() {
        return false;
    }
    let (mut i, mut depth) = (0usize, 0i32);
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && matches!(b.get(i + 1), Some(b'/' | b'*')) {
            return false;
        }
        if is_ident_start(c) {
            let end = read_ident(b, i);
            if is_forbidden_ident(&t[i..end]) || b.get(skip_ws(b, end)) == Some(&b'(') {
                return false;
            }
            i = end;
            continue;
        }
        if c.is_ascii_digit() {
            if c == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                let s = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i == s {
                    return false;
                }
            } else {
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
            }
            continue;
        }
        match c {
            b'(' => { depth += 1; i += 1; }
            b')' => { depth -= 1; if depth < 0 { return false; } i += 1; }
            b'+' | b'-' if b.get(i + 1) != Some(&c) && b.get(i + 1) != Some(&b'=') => i += 1,
            b'*' | b'/' | b'%' | b'^' if b.get(i + 1) != Some(&b'=') => i += 1,
            b'&' | b'|' if b.get(i + 1) != Some(&b'=') => {
                i += if b.get(i + 1) == Some(&c) { 2 } else { 1 };
            }
            b'<' | b'>' => {
                i += 1;
                if b.get(i) == Some(&c) {
                    i += 1;
                    if c == b'>' && b.get(i) == Some(&b'>') {
                        i += 1;
                    }
                    if b.get(i) == Some(&b'=') {
                        return false;
                    }
                } else if b.get(i) == Some(&b'=') {
                    i += 1;
                }
            }
            b'=' if b.get(i + 1) == Some(&b'=') => {
                i += if b.get(i + 2) == Some(&b'=') { 3 } else { 2 };
            }
            b'!' => {
                i += 1;
                if b.get(i) == Some(&b'=') {
                    i += if b.get(i + 1) == Some(&b'=') { 2 } else { 1 };
                }
            }
            b'~' | b'?' | b':' | b'.' => i += 1,
            _ => return false,
        }
    }
    depth == 0
}

fn contains_ident(src: &str, needle: &str) -> bool {
    let (b, mut i) = (src.as_bytes(), 0usize);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') { i = skip_string(b, i); continue; }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            if &src[i..end] == needle {
                return true;
            }
            i = end;
            continue;
        }
        i += 1;
    }
    false
}

fn match_paren_json_concat(arg: &str) -> Option<&str> {
    let parts: Vec<&str> = arg.split('+').map(str::trim).collect();
    if parts.len() == 3
        && parse_js_str(parts[0]).as_deref() == Some("(")
        && parse_js_str(parts[2]).as_deref() == Some(")")
        && is_simple_value_expr(parts[1])
    {
        Some(parts[1])
    } else {
        None
    }
}

fn push_char_step(src: &str, i: &mut usize, prev_ch: &mut u8, prev_word: &mut &str, out: &mut String) {
    let ch = src[*i..].chars().next().unwrap();
    out.push(ch);
    let byte = src.as_bytes()[*i];
    if !byte.is_ascii_whitespace() {
        *prev_ch = byte;
        *prev_word = "";
    }
    *i += ch.len_utf8();
}

fn pass_eval(src: &str, st: &mut RewriteState) -> String {
    let b = src.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word) = (String::with_capacity(src.len()), 0usize, b' ', "");
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&src[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&src[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &src[i..end];
            if word == "eval" && prev_ch != b'.' && prev_word != "function" {
                let open = skip_ws(b, end);
                if let Some(close) = scan_balanced(b, open, b'(', b')') {
                    let arg = src[open + 1..close].trim();
                    if let Some(expr) = match_paren_json_concat(arg) {
                        out.push_str(&format!("json_parse({expr})"));
                        st.need_json_parse = true;
                        st.hit(CodemodRule::EvalToJsonOrConst);
                    } else if let Some(inner) = parse_js_str(arg) {
                        let trimmed = inner.trim();
                        if (trimmed.starts_with('{') || trimmed.starts_with('[')) && parse_json(trimmed).is_ok() {
                            out.push_str(&format!("json_parse({arg})"));
                            st.need_json_parse = true;
                            st.hit(CodemodRule::EvalToJsonOrConst);
                        } else if is_safe_arith_expr(trimmed) {
                            out.push_str(&format!("({trimmed})"));
                            st.hit(CodemodRule::EvalToJsonOrConst);
                        } else {
                            st.block("IRR_DYNAMIC_EVAL", "eval", format!("refused unsound rewrite of dynamic `eval({arg})`"), "replace eval with a typed parser or dispatch table");
                            out.push_str(&src[i..=close]);
                        }
                    } else {
                        st.block("IRR_DYNAMIC_EVAL", "eval", format!("refused unsound rewrite of dynamic `eval({arg})`"), "replace eval with a typed parser or dispatch table");
                        out.push_str(&src[i..=close]);
                    }
                    prev_ch = b')'; prev_word = ""; i = close + 1;
                    continue;
                }
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(src, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    out
}

fn try_rewrite_function_args(inner: &str) -> Result<String, &'static str> {
    let args = split_top_args(inner);
    if args.is_empty() {
        return Err("empty Function() constructor");
    }
    let mut literals = Vec::with_capacity(args.len());
    for a in args {
        literals.push(parse_js_str(a).ok_or("non-literal Function() argument cannot be lowered statically")?);
    }
    let body_raw = literals.pop().unwrap();
    let (mut params, mut seen) = (Vec::new(), BTreeSet::new());
    for spec in &literals {
        for p in spec.split(',') {
            let pt = p.trim();
            if pt.is_empty() && spec.trim().is_empty() {
                continue;
            }
            if !is_valid_ident(pt) || !seen.insert(pt.to_string()) {
                return Err("invalid or duplicate parameter in Function() literal");
            }
            params.push(format!("{pt}: number"));
        }
    }
    let expr = body_raw
        .trim()
        .strip_prefix("return")
        .filter(|rest| rest.starts_with(char::is_whitespace) || rest.starts_with('('))
        .map(|rest| rest.trim().trim_end_matches(';').trim())
        .ok_or("Function() body is not a pure single return expression")?;
    if !is_safe_arith_expr(expr) {
        return Err("Function() return expression contains unsupported or side-effectful syntax");
    }
    Ok(format!("({}): number => {expr}", params.join(", ")))
}

fn pass_new_function(src: &str, st: &mut RewriteState) -> String {
    let b = src.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word) = (String::with_capacity(src.len()), 0usize, b' ', "");
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&src[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&src[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &src[i..end];
            let fn_end_opt = if word == "new" && prev_ch != b'.' {
                let an = skip_ws(b, end);
                (an < b.len() && is_ident_start(b[an]))
                    .then(|| read_ident(b, an))
                    .filter(|&fe| &src[an..fe] == "Function")
            } else if word == "Function" && prev_ch != b'.' && prev_word != "function" {
                Some(end)
            } else {
                None
            };
            if let Some(fe) = fn_end_opt {
                let open = skip_ws(b, fe);
                if let Some(close) = scan_balanced(b, open, b'(', b')') {
                    match try_rewrite_function_args(&src[open + 1..close]) {
                        Ok(arrow) => {
                            out.push_str(&arrow);
                            st.hit(CodemodRule::NewFnToArrow);
                        }
                        Err(reason) => {
                            st.block("IRR_DYNAMIC_FUNCTION", "Function", reason, "replace runtime Function() synthesis with a static closure");
                            out.push_str(&src[i..=close]);
                        }
                    }
                    prev_ch = b')'; prev_word = ""; i = close + 1;
                    continue;
                }
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(src, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    out
}

fn is_declared_const(src: &str, name: &str) -> bool {
    let (b, mut i) = (src.as_bytes(), 0usize);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') { i = skip_string(b, i); continue; }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            if &src[i..end] == "const" {
                let ni = skip_ws(b, end);
                if ni < b.len() && is_ident_start(b[ni]) && &src[ni..read_ident(b, ni)] == name {
                    return true;
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    false
}

fn parse_delete_target(src: &str, start: usize) -> Option<(String, String, usize)> {
    let b = src.as_bytes();
    if start >= b.len() || !is_ident_start(b[start]) {
        return None;
    }
    let (mut i, mut last_split) = (read_ident(b, start), None);
    while i < b.len() {
        if b[i] == b'.' && i + 1 < b.len() && is_ident_start(b[i + 1]) {
            let pe = read_ident(b, i + 1);
            let prop = &src[i + 1..pe];
            if matches!(prop, "__proto__" | "prototype" | "constructor") {
                return None;
            }
            last_split = Some((i, format!("\"{prop}\"")));
            i = pe;
        } else if b[i] == b'[' {
            let close = scan_balanced(b, i, b'[', b']')?;
            let key = src[i + 1..close].trim();
            if key.is_empty()
                || ["eval", "Function", "Proxy", "Reflect", "__proto__"]
                    .iter()
                    .any(|kw| contains_ident(key, kw))
            {
                return None;
            }
            last_split = Some((i, key.to_string()));
            i = close + 1;
        } else {
            break;
        }
    }
    let (split_at, key_expr) = last_split?;
    let base = src[start..split_at].trim();
    if base.is_empty() || is_forbidden_ident(base) {
        return None;
    }
    Some((base.to_string(), key_expr, i))
}

fn pass_delete(src: &str, st: &mut RewriteState) -> String {
    let b = src.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word) = (String::with_capacity(src.len()), 0usize, b';', "");
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&src[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&src[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &src[i..end];
            if word == "delete" && prev_ch != b'.' {
                let ts = skip_ws(b, end);
                if ts > end {
                    if let Some((base, key_expr, te)) = parse_delete_target(src, ts) {
                        let stmt_pos = matches!(prev_ch, b';' | b'{' | b'}');
                        if stmt_pos && (base.contains('.') || !is_declared_const(src, &base)) {
                            out.push_str(&format!("{base} = map_without({base}, {key_expr})"));
                        } else {
                            out.push_str(&format!("map_without({base}, {key_expr})"));
                        }
                        st.need_map_without = true;
                        st.hit(CodemodRule::DeleteToMapWithout);
                        prev_ch = b')'; prev_word = ""; i = te;
                        continue;
                    }
                }
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(src, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    out
}

fn rewrite_for_in_header(header: &str) -> Option<String> {
    let b = header.as_bytes();
    let i0 = skip_ws(b, 0);
    let e0 = read_ident(b, i0);
    let decl = header.get(i0..e0)?;
    if !matches!(decl, "const" | "let" | "var") {
        return None;
    }
    let i1 = skip_ws(b, e0);
    if i1 == e0 || !b.get(i1).is_some_and(|&c| is_ident_start(c)) {
        return None;
    }
    let e1 = read_ident(b, i1);
    let i2 = skip_ws(b, e1);
    let e2 = read_ident(b, i2);
    if i2 == e1 || header.get(i2..e2) != Some("in") {
        return None;
    }
    let rhs = header[e2..].trim();
    (!rhs.is_empty() && !rhs.contains(';')).then(|| format!("{decl} {} of Object.keys({rhs})", &header[i1..e1]))
}

fn pass_for_in(src: &str, st: &mut RewriteState) -> String {
    let b = src.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word) = (String::with_capacity(src.len()), 0usize, b' ', "");
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&src[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&src[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &src[i..end];
            if word == "for" && prev_ch != b'.' {
                let open = skip_ws(b, end);
                if let Some(close) = scan_balanced(b, open, b'(', b')') {
                    if let Some(hdr) = rewrite_for_in_header(&src[open + 1..close]) {
                        out.push_str(&format!("for ({hdr})"));
                        st.hit(CodemodRule::ForInToKeys);
                        prev_ch = b')'; prev_word = ""; i = close + 1;
                        continue;
                    }
                }
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(src, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    out
}

fn find_fn_body_open(b: &[u8], after_params: usize) -> Option<usize> {
    let (mut i, mut dp, mut da, mut db) = (after_params, 0usize, 0usize, 0usize);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') { i = skip_string(b, i); continue; }
        match b[i] {
            b'(' => dp += 1,
            b')' => dp = dp.saturating_sub(1),
            b'<' => da += 1,
            b'>' => da = da.saturating_sub(1),
            b'[' => db += 1,
            b']' => db = db.saturating_sub(1),
            b';' if dp == 0 && da == 0 && db == 0 => return None,
            b'{' if dp == 0 && da == 0 && db == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn match_fn_spans(src: &str, kw_end: usize) -> Option<(&str, usize, usize, usize, usize, bool)> {
    let b = src.as_bytes();
    let mut p = skip_ws(b, kw_end);
    let is_gen = b.get(p) == Some(&b'*');
    if is_gen {
        p = skip_ws(b, p + 1);
    }
    let name = if p < b.len() && is_ident_start(b[p]) {
        let ne = read_ident(b, p);
        let n = &src[p..ne];
        p = skip_ws(b, ne);
        n
    } else {
        "<anonymous>"
    };
    let pc = scan_balanced(b, p, b'(', b')')?;
    let bo = find_fn_body_open(b, pc + 1)?;
    let bc = scan_balanced(b, bo, b'{', b'}')?;
    Some((name, p, pc, bo, bc, is_gen))
}

fn replace_direct_arguments(body: &str, replacement: &str) -> (String, usize) {
    let b = body.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word, mut count) =
        (String::with_capacity(body.len()), 0usize, b' ', "", 0usize);
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&body[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&body[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &body[i..end];
            if word == "function" && prev_ch != b'.' {
                if let Some((_, _, _, _, bc, _)) = match_fn_spans(body, end) {
                    out.push_str(&body[i..=bc]);
                    prev_ch = b'}'; prev_word = ""; i = bc + 1;
                    continue;
                }
            }
            if word == "arguments" && prev_ch != b'.' && b.get(skip_ws(b, end)) != Some(&b':') {
                out.push_str(replacement);
                count += 1;
                prev_ch = replacement.as_bytes()[replacement.len() - 1];
                prev_word = "";
                i = end;
                continue;
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(body, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    (out, count)
}

fn pass_arguments(src: &str, st: &mut RewriteState) -> String {
    let mut cur = src.to_string();
    for _ in 0..8 {
        let (b, mut i, mut prev_ch, mut splice) = (cur.as_bytes(), 0usize, b' ', None);
        while i < b.len() {
            if let Some(next) = skip_comment(b, i) { i = next; continue; }
            if matches!(b[i], b'\'' | b'"' | b'`') { prev_ch = b[i]; i = skip_string(b, i); continue; }
            if is_ident_start(b[i]) {
                let end = read_ident(b, i);
                if &cur[i..end] == "function" && prev_ch != b'.' {
                    if let Some((name, po, pc, bo, bc, false)) = match_fn_spans(&cur, end) {
                        let (params, body) = (&cur[po + 1..pc], &cur[bo + 1..bc]);
                        let rest = if contains_ident(params, "args") || contains_ident(body, "args") {
                            "_vuro_args"
                        } else {
                            "args"
                        };
                        let (new_body, hits) = replace_direct_arguments(body, rest);
                        if hits > 0 {
                            if params.contains("...") {
                                st.block("IRR_ARGUMENTS_WITH_REST", name, "function mixes `arguments` with an existing rest parameter", "index the existing typed rest parameter directly");
                            } else {
                                let new_params = if params.trim().is_empty() {
                                    format!("...{rest}: number[]")
                                } else {
                                    format!("{}, ...{rest}: number[]", params.trim_end())
                                };
                                splice = Some((po + 1, pc, new_params, bo + 1, bc, new_body));
                                break;
                            }
                        }
                    }
                }
                prev_ch = b[end - 1]; i = end;
                continue;
            }
            if !b[i].is_ascii_whitespace() { prev_ch = b[i]; }
            i += 1;
        }
        let Some((ps, pe, new_params, bs, be, new_body)) = splice else { break; };
        cur = format!("{}{}{}{}{}", &cur[..ps], new_params, &cur[pe..bs], new_body, &cur[be..]);
        st.hit(CodemodRule::ArgumentsToRest);
    }
    cur
}

fn fold_record_merge(args: &[&str]) -> String {
    if args.len() == 1 {
        return format!("record_merge({{}}, {})", args[0]);
    }
    let mut acc = format!("record_merge({}, {})", args[0], args[1]);
    for item in &args[2..] {
        acc = format!("record_merge({acc}, {item})");
    }
    acc
}

fn try_rewrite_proto_object_lit(inner: &str) -> Option<String> {
    let entries = split_top_args(inner);
    let (k, v) = entries.first()?.trim().split_once(':')?;
    if k.trim() != "__proto__" || !is_safe_arg_expr(v) {
        return None;
    }
    let rest: Vec<&str> = entries[1..].iter().copied().filter(|s| !s.is_empty()).collect();
    if rest.iter().any(|r| contains_ident(r, "__proto__")) {
        return None;
    }
    if rest.is_empty() {
        Some(format!("record_merge({}, {{}})", v.trim()))
    } else {
        Some(format!("record_merge({}, {{ {} }})", v.trim(), rest.join(", ")))
    }
}

fn pass_obj_assign_and_proto(src: &str, st: &mut RewriteState) -> String {
    let b = src.as_bytes();
    let (mut out, mut i, mut prev_ch, mut prev_word) = (String::with_capacity(src.len()), 0usize, b';', "");
    while i < b.len() {
        if let Some(next) = skip_comment(b, i) { out.push_str(&src[i..next]); i = next; continue; }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let next = skip_string(b, i);
            out.push_str(&src[i..next]);
            prev_ch = b[i]; prev_word = ""; i = next;
            continue;
        }
        if b[i] == b'{' && (matches!(prev_ch, b'=' | b'(' | b',' | b':' | b'[' | b'?') || prev_word == "return") {
            if let Some(close) = scan_balanced(b, i, b'{', b'}') {
                if let Some(merged) = try_rewrite_proto_object_lit(&src[i + 1..close]) {
                    out.push_str(&merged);
                    st.need_record_merge = true;
                    st.hit(CodemodRule::ObjAssignToSpread);
                    prev_ch = b')'; prev_word = ""; i = close + 1;
                    continue;
                }
            }
        }
        if is_ident_start(b[i]) {
            let end = read_ident(b, i);
            let word = &src[i..end];
            if word == "Object" && prev_ch != b'.' && b.get(end) == Some(&b'.') {
                let me = read_ident(b, end + 1);
                let method = &src[end + 1..me];
                let open = skip_ws(b, me);
                if let Some(close) = scan_balanced(b, open, b'(', b')') {
                    let args = split_top_args(&src[open + 1..close]);
                    if method == "assign"
                        && args.len() >= 2
                        && args[0].chars().filter(|c| !c.is_whitespace()).eq("{}".chars())
                        && args[1..].iter().all(|a| is_safe_arg_expr(a))
                    {
                        out.push_str(&fold_record_merge(&args[1..]));
                        st.need_record_merge = true;
                        st.hit(CodemodRule::ObjAssignToSpread);
                        prev_ch = b')'; prev_word = ""; i = close + 1;
                        continue;
                    }
                    if method == "setPrototypeOf"
                        && args.len() == 2
                        && is_safe_arg_expr(args[0])
                        && is_safe_arg_expr(args[1])
                    {
                        out.push_str(&format!("record_merge({}, {})", args[1], args[0]));
                        st.need_record_merge = true;
                        st.hit(CodemodRule::ObjAssignToSpread);
                        prev_ch = b')'; prev_word = ""; i = close + 1;
                        continue;
                    }
                }
            }
            if word == "__proto__" && prev_ch == b'.' {
                let after = skip_ws(b, end);
                if b.get(after) == Some(&b'=') && b.get(after + 1) != Some(&b'=') {
                    st.block("IRR_PROTO_MUTATION", "__proto__", "refused unsound rewrite of imperative `.__proto__ = ...` assignment", "construct a new typed record using `record_merge(base, patch)`");
                }
            }
            out.push_str(word); prev_word = word; prev_ch = b[end - 1]; i = end;
            continue;
        }
        push_char_step(src, &mut i, &mut prev_ch, &mut prev_word, &mut out);
    }
    out
}
