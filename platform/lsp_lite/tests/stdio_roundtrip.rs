//! Live stdio subprocess integration test for `vuro-lsp-lite`.

use std::io::{BufReader, Write};
use std::process::{Command, Stdio};

use vuro_lsp_lite::json::{parse_json, JsonValue};
use vuro_lsp_lite::read_lsp_message;

fn frame(s: &str) -> Vec<u8> { format!("Content-Length: {}\r\n\r\n{}", s.len(), s).into_bytes() }

#[test]
fn test_spawned_vuro_lsp_lite_binary_stdio_roundtrip() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vuro-lsp-lite"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn");
    let valid_src = "module live::ok;\nsignal g: f64 = 9.8125;\nfn step(x: f64) -> f64 effect(pure) { return x + g; }\n";
    let bad_src = "module live::bad;\nfn cast_err(a: u8) -> u16 effect(pure) {\n    return a;\n}\n";
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#.into(),
            r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#.into(),
            JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("method", JsonValue::Str("textDocument/didOpen".into())), ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///live.vuro".into())), ("languageId", JsonValue::Str("vuro".into())), ("version", JsonValue::Int(1)), ("text", JsonValue::Str(valid_src.into()))]))]))]).to_json(),
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///live.vuro"},"position":{"line":1,"character":7}}}"#.into(),
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///live.vuro"}}}"#.into(),
            JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("method", JsonValue::Str("textDocument/didChange".into())), ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///live.vuro".into())), ("version", JsonValue::Int(2))])), ("contentChanges", JsonValue::Array(vec![JsonValue::obj(vec![("text", JsonValue::Str(bad_src.into()))])]))]))]).to_json(),
            r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///live.vuro"},"range":{"start":{"line":2,"character":0},"end":{"line":2,"character":15}},"context":{"diagnostics":[]}}}"#.into(),
            r#"{"jsonrpc":"2.0","id":5,"method":"shutdown","params":null}"#.into(),
            r#"{"jsonrpc":"2.0","method":"exit","params":null}"#.into(),
        ] { stdin.write_all(&frame(&m)).unwrap(); }
        stdin.flush().unwrap();
    }
    let (mut reader, mut responses) = (BufReader::new(child.stdout.take().unwrap()), Vec::new());
    while let Ok(Some(raw)) = read_lsp_message(&mut reader) { responses.push(parse_json(&raw).unwrap()); }
    assert!(child.wait().unwrap().success());
    assert_eq!(responses.len(), 7);
    assert!(responses[2].get("result").unwrap().get("contents").unwrap().get("value").unwrap().as_str().unwrap().contains("signal g: f64"));
    assert_eq!(responses[4].get("params").unwrap().get("diagnostics").unwrap().as_array().unwrap()[0].get("code").and_then(JsonValue::as_str), Some("VURO3101"));
    assert!(responses[5].get("result").unwrap().as_array().unwrap()[0].get("title").unwrap().as_str().unwrap().contains("to_u16"));
}
