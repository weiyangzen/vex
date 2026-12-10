//! Local `vuro-mcp` JSON-RPC 2.0 Stdio Boost Server.
//!
//! Implements Model Context Protocol (`initialize`, `notifications/initialized`, `ping`,
//! `tools/list`, `tools/call`) exposing `vuro_check_and_fix`, `vuro_compile_and_run`,
//! `vuro_generate_wit_bindings`, and `vuro_napi_v2_header`. Supports both newline-delimited
//! JSON-RPC 2.0 (canonical MCP stdio transport) and `Content-Length` framed JSON-RPC 2.0.

use std::io::{self, BufRead, Write};

use vuro_c11::{compile_and_run_c11, BackendChoice};
use vuro_lsp_lite::json::{parse_json, JsonValue};
use vuro_open_idls::{
    emit_c11_header, emit_rust_bindings, emit_vuro_module, load_canonical_specs,
    parse_and_validate_wit, CANONICAL_SPECS,
};
use vuro_v12::compile_source;
use vuro_v13_bytes::{active_simd_arch, validate_utf8_slice, SimdEngine};

use crate::json_fix::check_and_fix;
use crate::napi_v2::{emit_napi_v2_async_header, generate_napi_v2_bridge};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameMode {
    NewlineJson,
    ContentLength,
}

pub struct McpServer {
    pub initialized: bool,
    pub requests_handled: u64,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self { initialized: false, requests_handled: 0 }
    }

    pub fn run_stdio<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<()> {
        while let Some((raw, mode)) = read_mcp_frame(&mut reader)? {
            if validate_utf8_slice(raw.as_bytes(), SimdEngine::Auto).is_err() {
                let err = rpc_error(JsonValue::Null, -32700, "invalid UTF-8 in MCP frame");
                write_mcp_frame(&mut writer, &err.to_json(), mode)?;
                continue;
            }
            let parsed = match parse_json(&raw) {
                Ok(v) => v,
                Err(e) => {
                    let err = rpc_error(JsonValue::Null, -32700, &format!("JSON parse error: {e}"));
                    write_mcp_frame(&mut writer, &err.to_json(), mode)?;
                    continue;
                }
            };
            if let Some(resp) = self.handle_message(&parsed) {
                write_mcp_frame(&mut writer, &resp.to_json(), mode)?;
            }
        }
        Ok(())
    }

    pub fn handle_message(&mut self, msg: &JsonValue) -> Option<JsonValue> {
        self.requests_handled += 1;
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            return id.map(|rid| rpc_error(rid, -32600, "missing 'method' string in JSON-RPC request"));
        };
        let params = msg.get("params");

        match method {
            "initialize" => {
                let req_proto = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("2024-11-05");
                let res = JsonValue::obj(vec![
                    ("protocolVersion", JsonValue::Str(req_proto.into())),
                    (
                        "capabilities",
                        JsonValue::obj(vec![("tools", JsonValue::obj(vec![("listChanged", JsonValue::Bool(false))]))]),
                    ),
                    (
                        "serverInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::Str("vuro-mcp".into())),
                            ("version", JsonValue::Str("0.1.3".into())),
                            ("simd_arch", JsonValue::Str(active_simd_arch().into())),
                        ]),
                    ),
                ]);
                Some(rpc_ok(id.unwrap_or(JsonValue::Null), res))
            }
            "notifications/initialized" | "initialized" | "notifications/cancelled" => {
                self.initialized = true;
                None
            }
            "ping" => Some(rpc_ok(id.unwrap_or(JsonValue::Null), JsonValue::obj(Vec::new()))),
            "tools/list" => {
                let res = JsonValue::obj(vec![("tools", JsonValue::Array(tool_definitions()))]);
                Some(rpc_ok(id.unwrap_or(JsonValue::Null), res))
            }
            "tools/call" => {
                let rid = id.unwrap_or(JsonValue::Null);
                let Some(p) = params else {
                    return Some(rpc_error(rid, -32602, "missing 'params' object for tools/call"));
                };
                let Some(tool_name) = p.get("name").and_then(JsonValue::as_str) else {
                    return Some(rpc_error(rid, -32602, "missing 'params.name' tool identifier"));
                };
                let args = p.get("arguments");
                match dispatch_tool(tool_name, args) {
                    Ok(call_res) => Some(rpc_ok(rid, call_res)),
                    Err((code, msg)) => Some(rpc_error(rid, code, &msg)),
                }
            }
            _ => id.map(|rid| rpc_error(rid, -32601, &format!("unknown MCP method '{method}'"))),
        }
    }
}

fn read_mcp_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<(String, FrameMode)>> {
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let len = rest
                .trim()
                .parse::<usize>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    return Ok(None);
                }
                if line.trim_end_matches(&['\r', '\n'][..]).is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            let payload = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(Some((payload, FrameMode::ContentLength)));
        }
        return Ok(Some((trimmed.to_string(), FrameMode::NewlineJson)));
    }
}

fn write_mcp_frame<W: Write>(writer: &mut W, payload: &str, mode: FrameMode) -> io::Result<()> {
    match mode {
        FrameMode::NewlineJson => writeln!(writer, "{payload}")?,
        FrameMode::ContentLength => write!(writer, "Content-Length: {}\r\n\r\n{}", payload.len(), payload)?,
    }
    writer.flush()
}

fn rpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::obj(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", id),
        ("result", result),
    ])
}

fn rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::obj(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", id),
        ("error", JsonValue::obj(vec![("code", JsonValue::Int(code)), ("message", JsonValue::Str(message.into()))])),
    ])
}

fn mcp_tool_result(payload: JsonValue, is_error: bool) -> JsonValue {
    let text = payload.to_json();
    JsonValue::obj(vec![
        ("content", JsonValue::Array(vec![JsonValue::obj(vec![("type", JsonValue::Str("text".into())), ("text", JsonValue::Str(text))])])),
        ("structuredContent", payload),
        ("isError", JsonValue::Bool(is_error)),
    ])
}

fn tool_definitions() -> Vec<JsonValue> {
    vec![
        make_tool_schema(
            "vuro_check_and_fix",
            "Run VURO v1.2 type/effect/MVS checker and deterministic AST Repair Oracle returning byte-span FixSuggestions and 1-pass healed .vuro code.",
            vec![
                ("source", "string", "Raw .vuro source snippet to check and repair"),
                ("path", "string", "Virtual file path (default: snippet.vuro)"),
            ],
            &["source"],
        ),
        make_tool_schema(
            "vuro_compile_and_run",
            "Auto-heal (optional), compile .vuro source via VuroHIR v1.2 -> ISO C11/MLIR backend, execute natively, and return deterministic stdout/exit_code.",
            vec![
                ("source", "string", "VURO .vuro source program with main() or entry_fn"),
                ("path", "string", "Virtual file path (default: main.vuro)"),
                ("entry_fn", "string", "Optional entry function name"),
            ],
            &["source"],
        ),
        make_tool_schema(
            "vuro_generate_wit_bindings",
            "Parse & validate WIT IDL (or canonical SemanticMembrane / HitlSignedReceipt / AgentCapabilityManifest) and emit verified VURO, Rust, and ISO C11 bindings.",
            vec![
                ("wit_source", "string", "Custom WIT IDL source (omit to use canonical open protocol specs)"),
                ("spec_name", "string", "Canonical spec name or filename (default: SemanticMembrane.wit)"),
                ("target", "string", "Codegen target: vuro | rust | c11 | all (default: all)"),
            ],
            &[],
        ),
        make_tool_schema(
            "vuro_napi_v2_header",
            "Emit ISO C11 vuro_napi_v2_async.h (napi_create_async_work + ExternalBufferLeaseV2 zero-copy TypedArray bridge) or full @export(napi) async C11 glue.",
            vec![
                ("source", "string", "Optional .vuro module with @export(napi) functions"),
                ("path", "string", "Optional .vuro filename"),
            ],
            &[],
        ),
    ]
}

fn make_tool_schema(
    name: &str,
    desc: &str,
    props: Vec<(&str, &str, &str)>,
    required: &[&str],
) -> JsonValue {
    let prop_entries = props
        .into_iter()
        .map(|(k, ty, d)| {
            (
                k,
                JsonValue::obj(vec![
                    ("type", JsonValue::Str(ty.into())),
                    ("description", JsonValue::Str(d.into())),
                ]),
            )
        })
        .collect();
    let req_arr = required.iter().map(|r| JsonValue::Str((*r).into())).collect();
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(prop_entries)),
                ("required", JsonValue::Array(req_arr)),
            ]),
        ),
    ])
}

fn dispatch_tool(name: &str, args: Option<&JsonValue>) -> Result<JsonValue, (i64, String)> {
    match name {
        "vuro_check_and_fix" => {
            let src = args
                .and_then(|a| a.get("source"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| (-32602, "vuro_check_and_fix requires string argument 'source'".to_string()))?;
            let path = args.and_then(|a| a.get("path")).and_then(JsonValue::as_str).unwrap_or("snippet.vuro");
            let rep = check_and_fix(path, src);
            let fixes_val = rep.fixes.iter().map(|f| f.to_json_value()).collect();
            let payload = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(rep.healed_valid)),
                ("already_valid", JsonValue::Bool(rep.already_valid)),
                ("healed_valid", JsonValue::Bool(rep.healed_valid)),
                ("fix_count", JsonValue::Int(rep.fixes.len() as i64)),
                ("fixes", JsonValue::Array(fixes_val)),
                ("healed_source", JsonValue::Str(rep.healed_source)),
            ]);
            Ok(mcp_tool_result(payload, !rep.healed_valid))
        }
        "vuro_compile_and_run" => {
            let src = args
                .and_then(|a| a.get("source"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| (-32602, "vuro_compile_and_run requires string argument 'source'".to_string()))?;
            let path = args.and_then(|a| a.get("path")).and_then(JsonValue::as_str).unwrap_or("main.vuro");
            let entry = args.and_then(|a| a.get("entry_fn")).and_then(JsonValue::as_str).map(String::from);
            let auto_heal = match args.and_then(|a| a.get("auto_heal")) {
                Some(JsonValue::Bool(b)) => *b,
                _ => true,
            };
            let rep = check_and_fix(path, src);
            let effective = if auto_heal && rep.healed_valid { rep.healed_source.as_str() } else { src };
            match compile_and_run_c11(path, effective, BackendChoice::C11, entry) {
                Ok(run) => {
                    let payload = JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(run.exit_code == 0)),
                        ("exit_code", JsonValue::Int(run.exit_code as i64)),
                        ("stdout", JsonValue::Str(run.stdout)),
                        ("stderr", JsonValue::Str(run.stderr)),
                        ("healed", JsonValue::Bool(!rep.already_valid && rep.healed_valid)),
                        ("fixes_applied", JsonValue::Int(rep.fixes.len() as i64)),
                        ("compile_ms", JsonValue::Float(run.compile_ms)),
                        ("run_ms", JsonValue::Float(run.run_ms)),
                    ]);
                    Ok(mcp_tool_result(payload, run.exit_code != 0))
                }
                Err(e) => {
                    let payload = JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("error", JsonValue::Str(e)),
                    ]);
                    Ok(mcp_tool_result(payload, true))
                }
            }
        }
        "vuro_generate_wit_bindings" => {
            let target = args.and_then(|a| a.get("target")).and_then(JsonValue::as_str).unwrap_or("all");
            let spec_name = args
                .and_then(|a| a.get("spec_name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("SemanticMembrane.wit");
            let docs = if let Some(wit_src) = args.and_then(|a| a.get("wit_source")).and_then(JsonValue::as_str) {
                match parse_and_validate_wit(spec_name, wit_src) {
                    Ok(d) => vec![d],
                    Err(e) => {
                        return Ok(mcp_tool_result(
                            JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str(format!("{e:?}")))]),
                            true,
                        ));
                    }
                }
            } else if spec_name == "all" {
                load_canonical_specs().map_err(|e| (-32603, format!("WIT load error: {e:?}")))?
            } else if let Some(&(n, s)) = CANONICAL_SPECS.iter().find(|&&(n, _)| n == spec_name) {
                vec![parse_and_validate_wit(n, s).map_err(|e| (-32603, format!("WIT error: {e:?}")))?]
            } else {
                return Err((-32602, format!("unknown canonical WIT spec '{spec_name}'")));
            };

            let mut entries = vec![("ok", JsonValue::Bool(true)), ("spec_count", JsonValue::Int(docs.len() as i64))];
            if matches!(target, "vuro" | "all") {
                let mut vuro_mods = Vec::with_capacity(docs.len());
                for d in &docs {
                    let vuro_src = emit_vuro_module(d);
                    let verified = compile_source(&d.source_name, &vuro_src).is_ok();
                    if !verified {
                        return Err((-32603, format!("generated VURO module failed typecheck for {}", d.source_name)));
                    }
                    vuro_mods.push(vuro_src);
                }
                entries.push(("vuro_module", JsonValue::Str(vuro_mods.join("\n"))));
            }
            if matches!(target, "rust" | "all") {
                entries.push(("rust_bindings", JsonValue::Str(emit_rust_bindings(&docs))));
            }
            if matches!(target, "c11" | "all") {
                entries.push(("c11_header", JsonValue::Str(emit_c11_header(&docs))));
            }
            Ok(mcp_tool_result(JsonValue::obj(entries), false))
        }
        "vuro_napi_v2_header" => {
            if let Some(vuro_src) = args.and_then(|a| a.get("source")).and_then(JsonValue::as_str) {
                let path = args.and_then(|a| a.get("path")).and_then(JsonValue::as_str).unwrap_or("addon.vuro");
                match generate_napi_v2_bridge(path, vuro_src) {
                    Ok(bridge) => Ok(mcp_tool_result(
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("mode", JsonValue::Str("addon_bridge".into())),
                            ("c11_source", JsonValue::Str(bridge)),
                        ]),
                        false,
                    )),
                    Err(e) => Ok(mcp_tool_result(
                        JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str(e))]),
                        true,
                    )),
                }
            } else {
                let hdr = emit_napi_v2_async_header();
                Ok(mcp_tool_result(
                    JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("mode", JsonValue::Str("standalone_header".into())),
                        ("header", JsonValue::Str(hdr.into())),
                    ]),
                    false,
                ))
            }
        }
        other => Err((-32601, format!("unknown tool '{other}'"))),
    }
}
