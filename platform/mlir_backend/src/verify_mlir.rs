//! Structural MLIR 20.1.2 verifier (`verify_mlir_syntax`, `verify_no_unrealized_casts`).
//!
//! Validates balanced delimiters, valid upstream MLIR dialect prefixes, and strict SSA
//! def-before-use across functions, block args, `scf.for` IVs/`iter_args`, and nested regions.

use std::collections::HashSet;

const VALID_DIALECTS: &[&str] = &[
    "func", "arith", "scf", "memref", "cf", "llvm", "gpu", "builtin", "vector", "linalg",
    "index", "math", "spirv", "nvvm", "affine", "tensor", "ub",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub func_count: usize,
    pub gpu_func_count: usize,
    pub op_count: usize,
    pub ssa_defs: usize,
    pub dialects_seen: Vec<String>,
}

/// Structurally verifies textual MLIR 20.1.2 for balanced braces, valid dialects, and SSA def-before-use.
pub fn verify_mlir_syntax(mlir: &str) -> Result<VerifyReport, String> {
    check_balanced_delimiters(mlir)?;
    let mut report = VerifyReport::default();
    let mut dialects_seen: HashSet<String> = HashSet::new();
    let (mut saw_module, mut in_fn, mut fn_depth, mut depth) = (false, false, 0usize, 0usize);
    let (mut scopes, mut pending_loop): (Vec<HashSet<String>>, Vec<String>) = (Vec::new(), Vec::new());

    for (line_idx, raw) in mlir.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() { continue; }
        if line.starts_with("module ") || line == "module {" { saw_module = true; }
        let (opens, closes) = count_braces_outside_strings(line);

        if line.starts_with('}') {
            let leading = line.chars().take_while(|&c| c == '}').count();
            for _ in 0..leading {
                if in_fn {
                    scopes.pop();
                    if depth <= fn_depth { in_fn = false; scopes.clear(); }
                }
                depth = depth.saturating_sub(1);
            }
            if line[leading..].trim().ends_with('{') {
                depth += 1;
                if in_fn { scopes.push(HashSet::new()); }
            }
            continue;
        }

        if line.starts_with("func.func ") || line.starts_with("gpu.func ") {
            let is_gpu = line.starts_with("gpu.func ");
            dialects_seen.insert(if is_gpu { "gpu" } else { "func" }.into());
            if line.ends_with('{') {
                if is_gpu { report.gpu_func_count += 1; } else { report.func_count += 1; }
                in_fn = true;
                depth = depth + opens - closes;
                fn_depth = depth;
                scopes.clear();
                scopes.push(extract_param_ssa_names(line).into_iter().collect());
            }
            continue;
        }

        if line.starts_with('^') {
            if in_fn {
                if let Some(sc) = scopes.last_mut() {
                    for a in extract_param_ssa_names(line) { sc.insert(a); }
                }
            }
            continue;
        }

        if line.starts_with("module ") || line == "module {" || line.starts_with("gpu.module ") || line.starts_with("llvm.mlir.global ") {
            if line.starts_with("gpu.module ") { dialects_seen.insert("gpu".into()); }
            else if line.starts_with("llvm.mlir.global ") { dialects_seen.insert("llvm".into()); }
            depth = depth + opens - closes;
            continue;
        }

        let (lhs_def, rhs) = split_assignment(line);
        let head = rhs.split_whitespace().next().unwrap_or("");
        validate_op_dialect(head, line_no, &mut dialects_seen)?;
        report.op_count += 1;

        if in_fn {
            let rhs_check = if head == "scf.for" {
                let (outer, inner) = split_scf_for_bindings(rhs);
                pending_loop = inner;
                outer
            } else { rhs.to_string() };

            for used in extract_ssa_uses(&rhs_check) {
                if !scopes.iter().rev().any(|s| s.contains(&used)) {
                    return Err(format!("MLIR line {line_no}: SSA value `{used}` used before definition in `{line}`"));
                }
            }
            if let Some(def) = lhs_def {
                if let Some(cur) = scopes.last_mut() {
                    if !cur.insert(def.clone()) {
                        return Err(format!("MLIR line {line_no}: duplicate SSA definition `{def}` in same scope"));
                    }
                    report.ssa_defs += 1;
                }
            }
        }

        if opens > closes {
            for _ in 0..(opens - closes) {
                depth += 1;
                if in_fn { scopes.push(pending_loop.drain(..).collect()); }
            }
        } else if closes > opens {
            for _ in 0..(closes - opens) {
                if in_fn {
                    scopes.pop();
                    if depth <= fn_depth { in_fn = false; scopes.clear(); }
                }
                depth = depth.saturating_sub(1);
            }
        }
    }

    if !saw_module { return Err("MLIR missing top-level `module { ... }` wrapper".into()); }
    let mut dialects: Vec<String> = dialects_seen.into_iter().collect();
    dialects.sort();
    report.dialects_seen = dialects;
    Ok(report)
}

/// Verifies lowered LLVM-dialect MLIR contains zero `unrealized_conversion_cast` ops (`C-MLIR` Rule 4).
pub fn verify_no_unrealized_casts(lowered_mlir: &str) -> Result<(), String> {
    for (idx, line) in lowered_mlir.lines().enumerate() {
        let code = strip_comment(line);
        if code.contains("unrealized_conversion_cast") {
            return Err(format!("lowered MLIR line {} contains unrealized_conversion_cast: {}", idx + 1, code.trim()));
        }
    }
    Ok(())
}

fn check_balanced_delimiters(src: &str) -> Result<(), String> {
    let mut stack: Vec<(char, usize)> = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let (mut in_str, mut esc) = (false, false);
        for ch in strip_comment(raw).chars() {
            if in_str {
                if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' | '(' | '[' => stack.push((ch, line_no)),
                '}' | ')' | ']' => {
                    let want = match ch { '}' => '{', ')' => '(', _ => '[' };
                    match stack.pop() {
                        Some((o, _)) if o == want => {}
                        Some((o, l)) => return Err(format!("MLIR line {line_no}: mismatched `{ch}` closing `{o}` from line {l}")),
                        None => return Err(format!("MLIR line {line_no}: unexpected closing `{ch}`")),
                    }
                }
                _ => {}
            }
        }
        if in_str { return Err(format!("MLIR line {line_no}: unterminated string literal")); }
    }
    if let Some((o, l)) = stack.pop() { return Err(format!("MLIR line {l}: unclosed `{o}`")); }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    let (bytes, mut i, mut in_str, mut esc) = (line.as_bytes(), 0, false, false);
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { in_str = false; }
        } else if b == b'"' { in_str = true; }
        else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' { return &line[..i]; }
        i += 1;
    }
    line
}

fn count_braces_outside_strings(line: &str) -> (usize, usize) {
    let (mut o, mut c, mut in_str, mut esc) = (0, 0, false, false);
    for ch in line.chars() {
        if in_str {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
            continue;
        }
        match ch { '"' => in_str = true, '{' => o += 1, '}' => c += 1, _ => {} }
    }
    (o, c)
}

fn split_assignment(line: &str) -> (Option<String>, &str) {
    if !line.starts_with('%') { return (None, line); }
    if let Some(pos) = line.find(" = ") {
        let base = line[..pos].trim().split(':').next().unwrap_or("");
        if base.starts_with('%') && !base.contains(' ') { return (Some(base.to_string()), line[pos + 3..].trim()); }
    }
    (None, line)
}

fn validate_op_dialect(head: &str, line_no: usize, seen: &mut HashSet<String>) -> Result<(), String> {
    if head.is_empty() || head == "return" || head == "module" {
        if head == "return" { seen.insert("func".into()); }
        return Ok(());
    }
    let clean = head.split('(').next().unwrap_or(head);
    if let Some((d, op)) = clean.split_once('.') {
        if VALID_DIALECTS.contains(&d) && !op.is_empty() { seen.insert(d.into()); return Ok(()); }
        return Err(format!("MLIR line {line_no}: invalid dialect `{d}` in `{clean}`"));
    }
    Err(format!("MLIR line {line_no}: unrecognized MLIR op `{clean}`"))
}

fn extract_param_ssa_names(header: &str) -> Vec<String> {
    let Some(start) = header.find('(') else { return Vec::new(); };
    let (mut depth, mut end) = (0usize, header.len());
    for (i, ch) in header[start..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => { depth -= 1; if depth == 0 { end = start + i; break; } }
            _ => {}
        }
    }
    extract_ssa_uses(&header[start..end])
}

fn split_scf_for_bindings(rhs: &str) -> (String, Vec<String>) {
    let (mut inner, mut outer) = (Vec::new(), String::new());
    let after = rhs.strip_prefix("scf.for").unwrap_or(rhs).trim();
    if let Some(eq) = after.find('=') {
        let iv = after[..eq].trim();
        if iv.starts_with('%') { inner.push(iv.to_string()); }
        let rest = &after[eq + 1..];
        if let Some(ia) = rest.find("iter_args(") {
            outer.push_str(&rest[..ia]);
            let tail = &rest[ia + "iter_args(".len()..];
            if let Some(cl) = tail.find(')') {
                for b in tail[..cl].split(',') {
                    if let Some((l, init)) = b.split_once('=') {
                        if l.trim().starts_with('%') { inner.push(l.trim().to_string()); }
                        outer.push(' ');
                        outer.push_str(init.trim());
                    }
                }
            }
        } else { outer.push_str(rest); }
    }
    (outer, inner)
}

fn extract_ssa_uses(text: &str) -> Vec<String> {
    let (mut out, bytes, mut i, mut in_str, mut esc) = (Vec::new(), text.as_bytes(), 0, false, false);
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { in_str = false; }
            i += 1;
            continue;
        }
        if b == b'"' { in_str = true; i += 1; continue; }
        if b == b'%' {
            let st = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.') { i += 1; }
            if i > st + 1 { out.push(text[st..i].to_string()); }
            continue;
        }
        i += 1;
    }
    out
}
