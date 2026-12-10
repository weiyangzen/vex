//! Lightweight zero-dependency JSON-RPC 2.0 LSP server (`vuro-lsp-lite`) for VURO v1.0–v1.2.

pub mod json;

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use vuro_frontend::{Confidence, Diagnostic, Severity, SourceFile};
use vuro_v12::{compile_source, CheckedModule, Lexer, Token, TokenKind};

use crate::json::{parse_json, JsonValue};

struct DocState { text: String, source: SourceFile, checked: Option<CheckedModule>, diagnostics: Vec<Diagnostic> }

pub struct LspServer { docs: HashMap<String, DocState>, shutdown_requested: bool, exited: bool }

impl Default for LspServer { fn default() -> Self { Self::new() } }

impl LspServer {
    pub fn new() -> Self { Self { docs: HashMap::new(), shutdown_requested: false, exited: false } }

    pub fn run_stdio<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<i32> {
        while !self.exited {
            let Some(msg) = read_lsp_message(&mut reader)? else { break; };
            let Ok(val) = parse_json(&msg) else { continue; };
            for out in self.handle_message(&val) { write_lsp_message(&mut writer, &out.to_json())?; }
        }
        Ok(if self.shutdown_requested { 0 } else { 1 })
    }

    pub fn handle_message(&mut self, msg: &JsonValue) -> Vec<JsonValue> {
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let (id, params) = (msg.get("id").cloned(), msg.get("params"));
        match method {
            "initialize" => {
                let ttypes = ["keyword", "type", "function", "struct", "variable", "number", "string", "operator", "decorator"]
                    .iter().map(|s| JsonValue::Str((*s).into())).collect();
                let caps = JsonValue::obj(vec![
                    ("textDocumentSync", JsonValue::Int(1)), ("hoverProvider", JsonValue::Bool(true)), ("codeActionProvider", JsonValue::Bool(true)),
                    ("semanticTokensProvider", JsonValue::obj(vec![
                        ("legend", JsonValue::obj(vec![("tokenTypes", JsonValue::Array(ttypes)), ("tokenModifiers", JsonValue::Array(Vec::new()))])),
                        ("full", JsonValue::Bool(true)),
                    ])),
                ]);
                let res = JsonValue::obj(vec![("capabilities", caps), ("serverInfo", JsonValue::obj(vec![("name", JsonValue::Str("vuro-lsp-lite".into())), ("version", JsonValue::Str("0.1.2".into()))]))]);
                vec![rpc_response(id.unwrap_or(JsonValue::Null), res)]
            }
            "initialized" => Vec::new(),
            "textDocument/didOpen" => {
                let td = params.and_then(|p| p.get("textDocument"));
                if let (Some(u), Some(t)) = (td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str), td.and_then(|d| d.get("text")).and_then(JsonValue::as_str)) {
                    return vec![self.analyze_and_publish(u.into(), t.into())];
                }
                Vec::new()
            }
            "textDocument/didChange" => {
                let u = params.and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(JsonValue::as_str);
                let t = params.and_then(|p| p.get("contentChanges")).and_then(JsonValue::as_array).and_then(|a| a.last()).and_then(|c| c.get("text")).and_then(JsonValue::as_str);
                if let (Some(u), Some(t)) = (u, t) { return vec![self.analyze_and_publish(u.into(), t.into())]; }
                Vec::new()
            }
            "textDocument/didClose" => {
                if let Some(u) = params.and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(JsonValue::as_str) {
                    self.docs.remove(u); return vec![publish_diags_notification(u, Vec::new())];
                }
                Vec::new()
            }
            "textDocument/codeAction" => vec![rpc_response(id.unwrap_or(JsonValue::Null), self.handle_code_action(params))],
            "textDocument/hover" => vec![rpc_response(id.unwrap_or(JsonValue::Null), self.handle_hover(params))],
            "textDocument/semanticTokens/full" => vec![rpc_response(id.unwrap_or(JsonValue::Null), self.handle_semantic_tokens(params))],
            "shutdown" => { self.shutdown_requested = true; vec![rpc_response(id.unwrap_or(JsonValue::Null), JsonValue::Null)] }
            "exit" => { self.exited = true; Vec::new() }
            _ => id.map_or_else(Vec::new, |rid| vec![rpc_response(rid, JsonValue::Null)]),
        }
    }

    fn analyze_and_publish(&mut self, uri: String, text: String) -> JsonValue {
        let out = compile_source(&uri, &text);
        let diags = out.diagnostics.iter().map(|d| diag_to_lsp(d, &out.source)).collect();
        self.docs.insert(uri.clone(), DocState { text, source: out.source, checked: out.checked, diagnostics: out.diagnostics });
        publish_diags_notification(&uri, diags)
    }

    fn handle_code_action(&self, params: Option<&JsonValue>) -> JsonValue {
        let Some(p) = params else { return JsonValue::Array(Vec::new()); };
        let Some(uri) = p.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str) else { return JsonValue::Array(Vec::new()); };
        let Some(doc) = self.docs.get(uri) else { return JsonValue::Array(Vec::new()); };
        let req_range = p.get("range").and_then(parse_lsp_range);
        let mut actions = Vec::new();
        for diag in &doc.diagnostics {
            let Some(hint) = &diag.fix_hint else { continue; };
            let r = span_to_lsp_coords(diag.span, &doc.source);
            if let Some(rr) = req_range { if !ranges_overlap(r, rr) { continue; } }
            let mut entries = vec![
                ("title", JsonValue::Str(format!("[{}] {}", diag.code, hint.summary))),
                ("kind", JsonValue::Str("quickfix".into())),
                ("isPreferred", JsonValue::Bool(hint.confidence == Confidence::MachineApplicable)),
                ("diagnostics", JsonValue::Array(vec![diag_to_lsp(diag, &doc.source)])),
            ];
            let mut edits: Vec<JsonValue> = hint.edits.iter().map(|e| {
                let ((sl, sc), (el, ec)) = (doc.source.offset_to_line_col(e.byte_start), doc.source.offset_to_line_col(e.byte_end));
                JsonValue::obj(vec![("range", make_lsp_range(sl.saturating_sub(1), sc.saturating_sub(1), el.saturating_sub(1), ec.saturating_sub(1))), ("newText", JsonValue::Str(e.replacement.clone()))])
            }).collect();
            if edits.is_empty() && diag.code == "VURO3101" {
                if let Some(conv) = extract_backtick_cast(&hint.summary) {
                    let (s, e) = ((diag.span.start as usize).min(doc.text.len()), (diag.span.end as usize).min(doc.text.len()));
                    if e > s { edits.push(JsonValue::obj(vec![("range", make_lsp_range(r.0, r.1, r.2, r.3)), ("newText", JsonValue::Str(format!("{conv}({})", &doc.text[s..e])))])); }
                }
            }
            if !edits.is_empty() { entries.push(("edit", JsonValue::obj(vec![("changes", JsonValue::Object(vec![(uri.into(), JsonValue::Array(edits))]))]))); }
            actions.push(JsonValue::obj(entries));
        }
        JsonValue::Array(actions)
    }

    fn handle_hover(&self, params: Option<&JsonValue>) -> JsonValue {
        let Some(p) = params else { return JsonValue::Null; };
        let Some(uri) = p.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str) else { return JsonValue::Null; };
        let Some(pos) = p.get("position") else { return JsonValue::Null; };
        let (Some(line0), Some(col0)) = (pos.get("line").and_then(JsonValue::as_u32), pos.get("character").and_then(JsonValue::as_u32)) else { return JsonValue::Null; };
        let Some(doc) = self.docs.get(uri) else { return JsonValue::Null; };
        let (tokens, _) = Lexer::new(0, &doc.text).tokenize();
        for tok in &tokens {
            if matches!(tok.kind, TokenKind::Eof) { continue; }
            let r = span_to_lsp_coords(tok.span, &doc.source);
            if line0 == r.0 && col0 >= r.1 && col0 < r.3.max(r.1 + 1) {
                if let Some(md) = hover_markdown_for_token(tok, doc) {
                    return JsonValue::obj(vec![("contents", JsonValue::obj(vec![("kind", JsonValue::Str("markdown".into())), ("value", JsonValue::Str(md))])), ("range", make_lsp_range(r.0, r.1, r.2, r.3))]);
                }
                break;
            }
        }
        JsonValue::Null
    }

    fn handle_semantic_tokens(&self, params: Option<&JsonValue>) -> JsonValue {
        let Some(doc) = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).and_then(|u| self.docs.get(u)) else {
            return JsonValue::obj(vec![("data", JsonValue::Array(Vec::new()))]);
        };
        let (tokens, _) = Lexer::new(0, &doc.text).tokenize();
        let (mut data, mut pl, mut pc) = (Vec::new(), 0u32, 0u32);
        for (i, tok) in tokens.iter().enumerate() {
            let prev = i.checked_sub(1).and_then(|k| tokens.get(k)).map(|t| &t.kind);
            let next = tokens.get(i + 1).map(|t| &t.kind);
            let Some(ty) = semantic_token_type(&tok.kind, prev, next, doc) else { continue; };
            let len = tok.span.end.saturating_sub(tok.span.start);
            if len == 0 { continue; }
            let (line, col) = (tok.span.line.saturating_sub(1), tok.span.col.saturating_sub(1));
            let dl = line.saturating_sub(pl);
            let dc = if dl == 0 { col.saturating_sub(pc) } else { col };
            data.extend([dl, dc, len, ty, 0].into_iter().map(|v| JsonValue::Int(v as i64)));
            pl = line; pc = col;
        }
        JsonValue::obj(vec![("data", JsonValue::Array(data))])
    }
}

pub fn read_lsp_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let (mut content_len, mut line) = (None, String::new());
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 { return Ok(None); }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() { break; }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") { content_len = rest.trim().parse::<usize>().ok(); }
    }
    let Some(len) = content_len else { return Ok(None); };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    String::from_utf8(buf).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn write_lsp_message<W: Write>(writer: &mut W, payload: &str) -> io::Result<()> {
    write!(writer, "Content-Length: {}\r\n\r\n{}", payload.len(), payload)?;
    writer.flush()
}

fn rpc_response(id: JsonValue, result: JsonValue) -> JsonValue { JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("id", id), ("result", result)]) }
fn publish_diags_notification(uri: &str, diags: Vec<JsonValue>) -> JsonValue {
    JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("method", JsonValue::Str("textDocument/publishDiagnostics".into())), ("params", JsonValue::obj(vec![("uri", JsonValue::Str(uri.into())), ("diagnostics", JsonValue::Array(diags))]))])
}

fn span_to_lsp_coords(span: vuro_frontend::Span, source: &SourceFile) -> (u32, u32, u32, u32) {
    let r = source.resolve_span(span);
    let (sl, sc, el) = (r.start_line.saturating_sub(1), r.start_col.saturating_sub(1), r.end_line.saturating_sub(1));
    let mut ec = r.end_col.saturating_sub(1);
    if el == sl && ec <= sc { ec = sc + 1; }
    (sl, sc, el, ec)
}

fn make_lsp_range(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
    JsonValue::obj(vec![("start", JsonValue::obj(vec![("line", JsonValue::Int(sl as i64)), ("character", JsonValue::Int(sc as i64))])), ("end", JsonValue::obj(vec![("line", JsonValue::Int(el as i64)), ("character", JsonValue::Int(ec as i64))]))])
}

fn parse_lsp_range(r: &JsonValue) -> Option<(u32, u32, u32, u32)> {
    let (s, e) = (r.get("start")?, r.get("end")?);
    Some((s.get("line")?.as_u32()?, s.get("character")?.as_u32()?, e.get("line")?.as_u32()?, e.get("character")?.as_u32()?))
}

fn ranges_overlap(a: (u32, u32, u32, u32), b: (u32, u32, u32, u32)) -> bool {
    !((a.2 < b.0 || (a.2 == b.0 && a.3 < b.1)) || (b.2 < a.0 || (b.2 == a.0 && b.3 < a.1)))
}

fn diag_to_lsp(d: &Diagnostic, source: &SourceFile) -> JsonValue {
    let (sl, sc, el, ec) = span_to_lsp_coords(d.span, source);
    let sev = match d.severity { Severity::Error => 1, Severity::Warning => 2, Severity::Note => 3, Severity::Help => 4 };
    JsonValue::obj(vec![("range", make_lsp_range(sl, sc, el, ec)), ("severity", JsonValue::Int(sev)), ("code", JsonValue::Str(d.code.into())), ("source", JsonValue::Str("vuro-v12".into())), ("message", JsonValue::Str(d.message.clone()))])
}

fn extract_backtick_cast(summary: &str) -> Option<&str> { let rest = &summary[summary.find("`to_")? + 1..]; Some(&rest[..rest.find('(')?]) }

fn semantic_token_type(kind: &TokenKind, prev: Option<&TokenKind>, next: Option<&TokenKind>, doc: &DocState) -> Option<u32> {
    match kind {
        TokenKind::KwModule | TokenKind::KwImport | TokenKind::KwStruct | TokenKind::KwFn | TokenKind::KwInout | TokenKind::KwEffect | TokenKind::KwPure | TokenKind::KwIo | TokenKind::KwAsync | TokenKind::KwPre | TokenKind::KwPost | TokenKind::KwLet | TokenKind::KwMut | TokenKind::KwIf | TokenKind::KwElse | TokenKind::KwWhile | TokenKind::KwFor | TokenKind::KwIn | TokenKind::KwMatch | TokenKind::KwSome | TokenKind::KwNone | TokenKind::KwReturn | TokenKind::KwTrue | TokenKind::KwFalse | TokenKind::KwLease | TokenKind::KwExtern | TokenKind::KwSignal | TokenKind::KwDerived => Some(0),
        TokenKind::KwU8 | TokenKind::KwI8 | TokenKind::KwU16 | TokenKind::KwI16 | TokenKind::KwU32 | TokenKind::KwI32 | TokenKind::KwU64 | TokenKind::KwI64 | TokenKind::KwF16 | TokenKind::KwF32 | TokenKind::KwF64 | TokenKind::KwU8Clamped | TokenKind::KwBool | TokenKind::KwStr | TokenKind::KwVoid | TokenKind::KwTable | TokenKind::KwPool | TokenKind::KwHandle | TokenKind::KwSlice | TokenKind::KwSharedSlice | TokenKind::KwBuffer | TokenKind::KwOption | TokenKind::KwResult | TokenKind::KwArena => Some(1),
        TokenKind::At => Some(8),
        TokenKind::IntLit { .. } | TokenKind::FloatLit { .. } => Some(5),
        TokenKind::StrLit(_) => Some(6),
        TokenKind::Question | TokenKind::Arrow | TokenKind::Plus | TokenKind::Minus | TokenKind::Star | TokenKind::Slash | TokenKind::Eq | TokenKind::EqEq | TokenKind::BangEq | TokenKind::Lt | TokenKind::Le | TokenKind::Gt | TokenKind::Ge | TokenKind::AmpAmp | TokenKind::PipePipe => Some(7),
        TokenKind::Ident(name) => {
            if matches!(prev, Some(TokenKind::At)) { return Some(8); }
            if matches!(prev, Some(TokenKind::KwStruct)) { return Some(3); }
            if matches!(prev, Some(TokenKind::KwFn)) || matches!(next, Some(TokenKind::LParen)) { return Some(2); }
            if doc.checked.as_ref().map_or(false, |c| c.structs.iter().any(|s| &s.name == name)) { return Some(3); }
            Some(4)
        }
        _ => None,
    }
}

fn hover_markdown_for_token(tok: &Token, doc: &DocState) -> Option<String> {
    let text = match &tok.kind {
        TokenKind::KwU8 => "`u8` — 1-byte unsigned integer (`shift=0`, zero implicit coercion)",
        TokenKind::KwI8 => "`i8` — 1-byte signed integer (`shift=0`, zero implicit coercion)",
        TokenKind::KwU16 => "`u16` — 2-byte unsigned integer (`shift=1`, zero implicit coercion)",
        TokenKind::KwI16 => "`i16` — 2-byte signed integer (`shift=1`, zero implicit coercion)",
        TokenKind::KwU32 => "`u32` — 4-byte unsigned integer (`shift=2`, zero implicit coercion)",
        TokenKind::KwI32 => "`i32` — 4-byte signed integer (`shift=2`, zero implicit coercion)",
        TokenKind::KwU64 => "`u64` — 8-byte unsigned integer (`shift=3`, zero implicit coercion)",
        TokenKind::KwI64 => "`i64` — 8-byte signed integer (`shift=3`, zero implicit coercion)",
        TokenKind::KwF16 => "`f16` — 2-byte IEEE-754 binary16 float (`shift=1`, default `no_fma`)",
        TokenKind::KwF32 => "`f32` — 4-byte IEEE-754 binary32 float (`shift=2`, default `no_fma`)",
        TokenKind::KwF64 => "`f64` — 8-byte IEEE-754 binary64 float (`shift=3`, default `no_fma`)",
        TokenKind::KwU8Clamped => "`u8_clamped` — 1-byte clamped `[0,255]` scalar (ECMA-262 ties-to-even)",
        TokenKind::KwTable => "`Table<T>` — 64-byte aligned Auto-SoA table with single-pass fused pipelines",
        TokenKind::KwSharedSlice => "`SharedSlice<T>` — Atomic-only shared view (`VURO4101`)",
        TokenKind::KwBuffer => "`Buffer<T>` — Buffer pinned via lexical `lease(buf) |view| { ... }` (`VURO4102`)",
        TokenKind::KwResult => "`Result<T, E>` — Zero-alloc tagged union with `?` and uncatchable `!Terminate` (`VURO5102`)",
        TokenKind::KwOption => "`Option<T>` — Stack-allocated optional (`some(v)` / `none`)",
        TokenKind::KwPool => "`Pool<T>` — Generational slab allocator returning `Handle<T>`",
        TokenKind::KwLease => "`lease(buf) |view| { ... }` — Lexical borrow forbidding `detach`/`resize`/`grow` (`VURO4102`)",
        TokenKind::KwSignal => "`signal` — Static CSR reactive root node",
        TokenKind::KwDerived => "`derived` — Acyclic derived reactive node (`VURO6101`)",
        TokenKind::KwEffect => "`effect(pure | io | async [, noalloc])` — Static capability lattice (`VURO5101`)",
        TokenKind::KwInout => "`inout` — Exclusive MVS mutable parameter (`VURO4001`)",
        TokenKind::Ident(name) => {
            if let Some(c) = &doc.checked {
                if let Some(sig) = c.fn_sigs.get(name) {
                    let ps: Vec<String> = sig.params.iter().map(|(n, io, t)| format!("{n}: {}{}", if *io { "inout " } else { "" }, t.display())).collect();
                    return Some(format!("```vuro\nfn {}({}) -> {} effect({:?})\n```", sig.name, ps.join(", "), sig.ret.display(), sig.effect));
                }
                if let Some(st) = c.structs.iter().find(|s| &s.name == name) {
                    let fs: Vec<String> = st.fields.iter().map(|(n, t)| format!("  {n}: {}", t.display())).collect();
                    return Some(format!("```vuro\nstruct {} {{\n{}\n}}\n```\nAuto-SoA flat: `{}`", st.name, fs.join(",\n"), st.is_flat));
                }
                if let Some(rx) = c.reactives.iter().find(|r| &r.name == name) {
                    return Some(format!("```vuro\n{} {}: {}\n```", if rx.is_signal { "signal" } else { "derived" }, rx.name, rx.ty.display()));
                }
            }
            match name.as_str() {
                "div_checked" => "`div_checked(a, b) -> Result<T, i32>` — Total division rejecting `/ 0` and `MIN / -1`",
                "rem_checked" => "`rem_checked(a, b) -> Result<T, i32>` — Total remainder",
                "shl_masked" | "shr_masked" => "`shl_masked`/`shr_masked(a, b) -> T` — Masked shift with zero UB",
                "to_u8_clamp" => "`to_u8_clamp(x) -> u8_clamped` — ECMA-262 `ToUint8Clamp`",
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(text.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(msg: &str) -> Vec<u8> { format!("Content-Length: {}\r\n\r\n{}", msg.len(), msg).into_bytes() }

    #[test]
    fn test_full_lsp_roundtrip_diagnostics_codeaction_hover_semantic_tokens() {
        let valid_src = "module demo::ok;\nstruct Body { x: f64 }\nfn step(x: f64) -> f64 effect(pure) { return x; }\n";
        let bad_src = "module demo::bad;\nfn widen(x: u8) -> u16 effect(pure) {\n    return x;\n}\n";
        let mut input = Vec::new();
        for s in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#.into(),
            r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#.into(),
            JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("method", JsonValue::Str("textDocument/didOpen".into())), ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///demo.vuro".into())), ("languageId", JsonValue::Str("vuro".into())), ("version", JsonValue::Int(1)), ("text", JsonValue::Str(valid_src.into()))]))]))]).to_json(),
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///demo.vuro"},"position":{"line":2,"character":4}}}"#.into(),
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///demo.vuro"}}}"#.into(),
            JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("method", JsonValue::Str("textDocument/didChange".into())), ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///demo.vuro".into())), ("version", JsonValue::Int(2))])), ("contentChanges", JsonValue::Array(vec![JsonValue::obj(vec![("text", JsonValue::Str(bad_src.into()))])]))]))]).to_json(),
            r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///demo.vuro"},"range":{"start":{"line":2,"character":0},"end":{"line":2,"character":20}},"context":{"diagnostics":[]}}}"#.into(),
            r#"{"jsonrpc":"2.0","id":5,"method":"shutdown","params":null}"#.into(),
            r#"{"jsonrpc":"2.0","method":"exit","params":null}"#.into(),
        ] { input.extend(frame(&s)); }

        let (mut server, mut output) = (LspServer::new(), Vec::new());
        assert_eq!(server.run_stdio(Cursor::new(input), &mut output).unwrap(), 0);
        let (mut cur, mut msgs) = (Cursor::new(&output), Vec::new());
        while let Ok(Some(m)) = read_lsp_message(&mut cur) { msgs.push(parse_json(&m).unwrap()); }
        assert_eq!(msgs.len(), 7);
        assert!(msgs[1].get("params").unwrap().get("diagnostics").unwrap().as_array().unwrap().is_empty());
        assert!(msgs[2].get("result").unwrap().get("contents").unwrap().get("value").unwrap().as_str().unwrap().contains("fn step(x: f64) -> f64"));
        let toks = msgs[3].get("result").unwrap().get("data").unwrap().as_array().unwrap();
        assert!(!toks.is_empty() && toks.len() % 5 == 0);
        assert_eq!(msgs[4].get("params").unwrap().get("diagnostics").unwrap().as_array().unwrap()[0].get("code").and_then(JsonValue::as_str), Some("VURO3101"));
        let act = &msgs[5].get("result").unwrap().as_array().unwrap()[0];
        assert!(act.get("title").unwrap().as_str().unwrap().contains("to_u16"));
        assert_eq!(act.get("edit").unwrap().get("changes").unwrap().get("file:///demo.vuro").unwrap().as_array().unwrap()[0].get("newText").and_then(JsonValue::as_str), Some("to_u16(x)"));
        assert_eq!(msgs[6].get("result"), Some(&JsonValue::Null));
    }
}
