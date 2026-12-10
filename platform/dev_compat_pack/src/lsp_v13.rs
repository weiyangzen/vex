//! `vuro-lsp` v1.3 Language Server — upgrades `vuro-lsp-lite` with Deterministic AST Repair Oracle
//! quickfixes (`quickfix` + `source.fixAll.vuro`), context completions, `VuroHIR v1.2` inlay hints
//! (Auto-SoA 64B columns, Perceus 30-bit `RC_STICKY`, safepoint elision), and streaming UTF-8 guard.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use vuro_frontend::SourceFile;
use vuro_lsp_lite::json::{parse_json, JsonValue};
use vuro_lsp_lite::{read_lsp_message, write_lsp_message, LspServer};
use vuro_v12::{compile_source, ScalarType, RC_STICKY, SOA_COL_ALIGN};
use vuro_v13_bytes::{validate_utf8_slice, SimdEngine};

use crate::json_fix::{check_and_fix, FixSuggestion};

pub struct LspV13Server {
    inner: LspServer,
    docs: HashMap<String, String>,
    shutdown_requested: bool,
    exited: bool,
}

impl Default for LspV13Server {
    fn default() -> Self {
        Self::new()
    }
}

impl LspV13Server {
    pub fn new() -> Self {
        Self {
            inner: LspServer::new(),
            docs: HashMap::new(),
            shutdown_requested: false,
            exited: false,
        }
    }

    pub fn run_stdio<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<i32> {
        while !self.exited {
            let Some(msg) = read_lsp_message(&mut reader)? else { break; };
            if validate_utf8_slice(msg.as_bytes(), SimdEngine::Auto).is_err() {
                continue;
            }
            let Ok(val) = parse_json(&msg) else { continue; };
            for out in self.handle_message(&val) {
                write_lsp_message(&mut writer, &out.to_json())?;
            }
        }
        Ok(if self.shutdown_requested { 0 } else { 1 })
    }

    pub fn handle_message(&mut self, msg: &JsonValue) -> Vec<JsonValue> {
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let (id, params) = (msg.get("id").cloned(), msg.get("params"));

        match method {
            "initialize" => {
                let _ = self.inner.handle_message(msg);
                let ttypes = ["keyword", "type", "function", "struct", "variable", "number", "string", "operator", "decorator"]
                    .iter()
                    .map(|s| JsonValue::Str((*s).into()))
                    .collect();
                let action_kinds = ["quickfix", "source.fixAll", "source.fixAll.vuro"]
                    .iter()
                    .map(|s| JsonValue::Str((*s).into()))
                    .collect();
                let triggers = [".", ":", "@"].iter().map(|s| JsonValue::Str((*s).into())).collect();
                let caps = JsonValue::obj(vec![
                    ("textDocumentSync", JsonValue::Int(1)),
                    ("hoverProvider", JsonValue::Bool(true)),
                    ("codeActionProvider", JsonValue::obj(vec![("codeActionKinds", JsonValue::Array(action_kinds))])),
                    ("completionProvider", JsonValue::obj(vec![("triggerCharacters", JsonValue::Array(triggers))])),
                    ("inlayHintProvider", JsonValue::Bool(true)),
                    (
                        "semanticTokensProvider",
                        JsonValue::obj(vec![
                            ("legend", JsonValue::obj(vec![("tokenTypes", JsonValue::Array(ttypes)), ("tokenModifiers", JsonValue::Array(Vec::new()))])),
                            ("full", JsonValue::Bool(true)),
                        ]),
                    ),
                ]);
                let res = JsonValue::obj(vec![
                    ("capabilities", caps),
                    ("serverInfo", JsonValue::obj(vec![("name", JsonValue::Str("vuro-lsp".into())), ("version", JsonValue::Str("1.3.0".into()))])),
                ]);
                vec![rpc_resp(id.unwrap_or(JsonValue::Null), res)]
            }
            "textDocument/didOpen" => {
                if let Some(td) = params.and_then(|p| p.get("textDocument")) {
                    if let (Some(u), Some(t)) = (td.get("uri").and_then(JsonValue::as_str), td.get("text").and_then(JsonValue::as_str)) {
                        self.docs.insert(u.into(), t.into());
                    }
                }
                self.inner.handle_message(msg)
            }
            "textDocument/didChange" => {
                let u = params.and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(JsonValue::as_str);
                let t = params
                    .and_then(|p| p.get("contentChanges"))
                    .and_then(JsonValue::as_array)
                    .and_then(|a| a.last())
                    .and_then(|c| c.get("text"))
                    .and_then(JsonValue::as_str);
                if let (Some(u), Some(t)) = (u, t) {
                    self.docs.insert(u.into(), t.into());
                }
                self.inner.handle_message(msg)
            }
            "textDocument/didClose" => {
                if let Some(u) = params.and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(JsonValue::as_str) {
                    self.docs.remove(u);
                }
                self.inner.handle_message(msg)
            }
            "textDocument/codeAction" => {
                vec![rpc_resp(id.unwrap_or(JsonValue::Null), self.handle_v13_code_actions(params))]
            }
            "textDocument/completion" => {
                vec![rpc_resp(id.unwrap_or(JsonValue::Null), self.handle_completion(params))]
            }
            "textDocument/inlayHint" => {
                vec![rpc_resp(id.unwrap_or(JsonValue::Null), self.handle_inlay_hints(params))]
            }
            "shutdown" => {
                self.shutdown_requested = true;
                self.inner.handle_message(msg)
            }
            "exit" => {
                self.exited = true;
                self.inner.handle_message(msg)
            }
            _ => self.inner.handle_message(msg),
        }
    }

    fn handle_v13_code_actions(&self, params: Option<&JsonValue>) -> JsonValue {
        let Some(uri) = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str) else {
            return JsonValue::Array(Vec::new());
        };
        let Some(text) = self.docs.get(uri) else {
            return JsonValue::Array(Vec::new());
        };
        let rep = check_and_fix(uri, text);
        if rep.fixes.is_empty() {
            return JsonValue::Array(Vec::new());
        }
        let sf = SourceFile::new(0, uri, text.as_str());
        let mut actions = Vec::with_capacity(rep.fixes.len() + 1);

        for fix in &rep.fixes {
            let edit = fix_to_lsp_edit(&sf, fix);
            actions.push(JsonValue::obj(vec![
                ("title", JsonValue::Str(format!("[{}] {}", fix.code, fix.message))),
                ("kind", JsonValue::Str("quickfix".into())),
                ("isPreferred", JsonValue::Bool(true)),
                ("edit", JsonValue::obj(vec![("changes", JsonValue::Object(vec![(uri.into(), JsonValue::Array(vec![edit]))]))])),
            ]));
        }

        let all_edits: Vec<JsonValue> = rep.fixes.iter().map(|f| fix_to_lsp_edit(&sf, f)).collect();
        actions.push(JsonValue::obj(vec![
            (
                "title",
                JsonValue::Str(format!("Auto-heal all {} VURO issues (AST Repair Oracle)", rep.fixes.len())),
            ),
            ("kind", JsonValue::Str("source.fixAll.vuro".into())),
            ("isPreferred", JsonValue::Bool(rep.healed_valid)),
            ("edit", JsonValue::obj(vec![("changes", JsonValue::Object(vec![(uri.into(), JsonValue::Array(all_edits))]))])),
        ]));

        JsonValue::Array(actions)
    }

    fn handle_completion(&self, params: Option<&JsonValue>) -> JsonValue {
        let uri = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str);
        let mut items = Vec::new();
        for kw in ["module", "fn", "struct", "let", "mut", "inout", "effect(pure)", "effect(io)", "effect(async)", "lease", "signal", "derived", "match"] {
            items.push(JsonValue::obj(vec![("label", JsonValue::Str(kw.into())), ("kind", JsonValue::Int(14))]));
        }
        for sc in ScalarType::ALL {
            items.push(JsonValue::obj(vec![("label", JsonValue::Str(sc.as_str().into())), ("kind", JsonValue::Int(25))]));
        }
        for intr in ["to_i64", "to_f64", "to_u64", "to_i32", "to_f32", "to_u8_clamp", "div_checked", "rem_checked", "shl_masked", "shr_masked"] {
            items.push(JsonValue::obj(vec![("label", JsonValue::Str(intr.into())), ("kind", JsonValue::Int(3))]));
        }
        if let Some(text) = uri.and_then(|u| self.docs.get(u)) {
            let out = compile_source("completion.vuro", text);
            if let Some(chk) = out.checked {
                for fname in chk.fn_sigs.keys() {
                    items.push(JsonValue::obj(vec![("label", JsonValue::Str(fname.clone())), ("kind", JsonValue::Int(3))]));
                }
                for st in &chk.structs {
                    items.push(JsonValue::obj(vec![("label", JsonValue::Str(st.name.clone())), ("kind", JsonValue::Int(22))]));
                }
            }
        }
        JsonValue::obj(vec![("isIncomplete", JsonValue::Bool(false)), ("items", JsonValue::Array(items))])
    }

    fn handle_inlay_hints(&self, params: Option<&JsonValue>) -> JsonValue {
        let Some(uri) = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str) else {
            return JsonValue::Array(Vec::new());
        };
        let Some(text) = self.docs.get(uri) else {
            return JsonValue::Array(Vec::new());
        };
        let out = compile_source(uri, text);
        let (Some(ast), Some(hir)) = (out.ast, out.hir) else {
            return JsonValue::Array(Vec::new());
        };
        let mut hints = Vec::new();
        for st in &ast.structs {
            if let Some(soa) = hir.soa_tables.iter().find(|t| t.struct_name == st.name) {
                let (line, col) = out.source.offset_to_line_col(st.span.start);
                hints.push(JsonValue::obj(vec![
                    ("position", lsp_pos(line.saturating_sub(1), col.saturating_sub(1))),
                    ("label", JsonValue::Str(format!("/* Auto-SoA cols={} align={SOA_COL_ALIGN}B */ ", soa.columns.len()))),
                ]));
            }
        }
        for f in &ast.functions {
            if let Some(hf) = hir.find_function(&f.name) {
                let (line, col) = out.source.offset_to_line_col(f.effect.span.end);
                hints.push(JsonValue::obj(vec![
                    ("position", lsp_pos(line.saturating_sub(1), col.saturating_sub(1))),
                    (
                        "label",
                        JsonValue::Str(format!(
                            " /* safepoints_elided={} perceus_ops={} RC_STICKY={RC_STICKY} */",
                            hf.safepoints_elided,
                            hf.perceus_plan.ops.len()
                        )),
                    ),
                ]));
            }
        }
        JsonValue::Array(hints)
    }
}

fn rpc_resp(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("id", id), ("result", result)])
}

fn lsp_pos(line0: u32, col0: u32) -> JsonValue {
    JsonValue::obj(vec![("line", JsonValue::Int(line0 as i64)), ("character", JsonValue::Int(col0 as i64))])
}

fn fix_to_lsp_edit(sf: &SourceFile, fix: &FixSuggestion) -> JsonValue {
    let (sl, sc) = sf.offset_to_line_col(fix.start_byte as u32);
    let (el, ec) = sf.offset_to_line_col(fix.end_byte as u32);
    JsonValue::obj(vec![
        (
            "range",
            JsonValue::obj(vec![
                ("start", lsp_pos(sl.saturating_sub(1), sc.saturating_sub(1))),
                ("end", lsp_pos(el.saturating_sub(1), ec.saturating_sub(1))),
            ]),
        ),
        ("newText", JsonValue::Str(fix.replacement.clone())),
    ])
}
