use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use vuro_c11::{compile_and_run_c11, compile_c11_source, select_c_compiler, BackendChoice};
use vuro_dev_compat::{
    apply_fix_suggestions, check_and_fix, emit_napi_v2_async_header, generate_napi_v2_bridge,
    init_vibe_workspace, run_50_case_benchmark, verify_host_abi_v2_lease_roundtrip, FixSuggestion,
    LspV13Server, McpServer, VibeInitOptions,
};
use vuro_lsp_lite::json::{parse_json, JsonValue};
use vuro_lsp_lite::read_lsp_message;
use vuro_v12::compile_source;

#[test]
fn test_50_case_broken_llm_corpus_meets_98pct_sla_and_1pass_patch() {
    let report = run_50_case_benchmark();
    for o in &report.outcomes {
        assert!(o.initially_broken, "corpus case {} was not initially broken", o.id);
        assert!(
            o.healed_ok,
            "corpus case {} ({}) failed to heal: {:?}",
            o.id, o.category, o.failure_detail
        );
        assert!(
            o.single_pass_patch_exact,
            "corpus case {} failed 1-pass FixSuggestion application: {:?}",
            o.id, o.failure_detail
        );
    }
    assert_eq!(report.total_cases, 50);
    assert_eq!(report.initially_broken_cases, 50);
    assert!(report.healed_cases >= 49, "expected >= 49/50 (98%), got {}", report.healed_cases);
    assert_eq!(report.healed_cases, 50, "target 50/50 (100%) auto-heal");
    assert!(report.meets_sla());
}

#[test]
fn test_healed_compound_programs_compile_and_execute_natively_and_idempotent() {
    let broken_exec = r#"
extern host fn vuro_print_i64(v: i64) -> void effect(io);
struct Acc { v: i64 }
fn add_into(a: inout Acc, delta: i32) {
    a.v += delta;
}
pub fn main() -> i32 effect(pure) {
    let acc = Acc { v: 10 };
    for k in 0i32..5i64 {
        add_into(acc, to_i32(k));
    }
    vuro_print_i64(acc.v);
    return 0i32;
}
"#;
    let rep = check_and_fix("compound_exec.vuro", broken_exec);
    assert!(rep.healed_valid, "failed heal: {}", rep.final_diagnostics_json);
    assert!(rep.fixes.len() >= 5);

    // Idempotency: re-running check_and_fix on healed source produces 0 fixes
    let rep2 = check_and_fix("compound_exec.vuro", &rep.healed_source);
    assert!(rep2.already_valid && rep2.fixes.is_empty());

    let run = compile_and_run_c11("compound_exec.vuro", &rep.healed_source, BackendChoice::C11, None)
        .expect("native C11 run");
    assert_eq!(run.exit_code, 0);
    assert_eq!(run.stdout.trim(), "20");
}

#[test]
fn test_adversarial_fix_suggestions_bounds_overlap_and_utf8_guards() {
    let src = "module m;\n// 🚀\nfn f() -> void effect(pure) {}\n";
    let rocket_idx = src.find('🚀').unwrap();
    // Mid-UTF8 codepoint boundary must be rejected cleanly
    let bad_utf8 = FixSuggestion {
        code: "VURO1001".into(),
        message: "mid-char".into(),
        start_byte: rocket_idx + 1,
        end_byte: rocket_idx + 2,
        replacement: "x".into(),
    };
    assert!(apply_fix_suggestions(src, &[bad_utf8]).is_err());

    // Out-of-bounds span must be rejected
    let oob = FixSuggestion {
        code: "VURO1001".into(),
        message: "oob".into(),
        start_byte: src.len(),
        end_byte: src.len() + 1,
        replacement: "x".into(),
    };
    assert!(apply_fix_suggestions(src, &[oob]).is_err());

    // Overlapping spans must be rejected
    let ov1 = FixSuggestion { code: "A".into(), message: "1".into(), start_byte: 0, end_byte: 6, replacement: "module".into() };
    let ov2 = FixSuggestion { code: "B".into(), message: "2".into(), start_byte: 4, end_byte: 8, replacement: " m".into() };
    assert!(apply_fix_suggestions(src, &[ov1, ov2]).is_err());
}

#[test]
fn test_mcp_server_stdio_roundtrip_all_4_tools_and_adversarial_frames() {
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vuro_check_and_fix","arguments":{"path":"t.vuro","source":"fn f(x: i32) -> i64 { return x; }"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vuro_compile_and_run","arguments":{"path":"r.vuro","source":"extern host fn vuro_print_i64(v: i64) -> void effect(io);\nfn main() -> i32 effect(pure) { let x = 21i32; vuro_print_i64(x * 2i32); return 0i32; }"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vuro_generate_wit_bindings","arguments":{"spec_name":"SemanticMembrane.wit","target":"all"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"vuro_napi_v2_header","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}"#,
        r#"{malformed_json"#,
    ];
    let stdin_bytes = format!("{}\n", requests.join("\n")).into_bytes();
    let mut srv = McpServer::new();
    let mut out = Vec::new();
    srv.run_stdio(Cursor::new(stdin_bytes), &mut out).expect("mcp stdio");
    assert!(srv.initialized);

    let out_str = String::from_utf8(out).expect("utf8 responses");
    let lines: Vec<JsonValue> = out_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_json(l).expect("valid json line"))
        .collect();
    assert_eq!(lines.len(), 8);

    // 1. initialize
    assert_eq!(lines[0].get("result").unwrap().get("serverInfo").unwrap().get("name").and_then(JsonValue::as_str), Some("vuro-mcp"));
    // 2. tools/list has all 4 tools
    let tools = lines[1].get("result").unwrap().get("tools").unwrap().as_array().unwrap();
    assert_eq!(tools.len(), 4);
    // 3. vuro_check_and_fix healed
    let fix_res = lines[2].get("result").unwrap().get("structuredContent").unwrap();
    assert_eq!(fix_res.get("healed_valid"), Some(&JsonValue::Bool(true)));
    assert!(fix_res.get("healed_source").unwrap().as_str().unwrap().contains("to_i64(x)"));
    // 4. vuro_compile_and_run auto-healed and printed 42
    let run_res = lines[3].get("result").unwrap().get("structuredContent").unwrap();
    assert_eq!(run_res.get("exit_code").and_then(JsonValue::as_i64), Some(0));
    assert_eq!(run_res.get("stdout").and_then(JsonValue::as_str).map(str::trim), Some("42"));
    // 5. vuro_generate_wit_bindings
    let wit_res = lines[4].get("result").unwrap().get("structuredContent").unwrap();
    assert!(wit_res.get("vuro_module").unwrap().as_str().unwrap().contains("module "));
    assert!(wit_res.get("c11_header").unwrap().as_str().unwrap().contains("#ifndef "));
    // 6. vuro_napi_v2_header
    let napi_res = lines[5].get("result").unwrap().get("structuredContent").unwrap();
    assert!(napi_res.get("header").unwrap().as_str().unwrap().contains("napi_create_async_work"));
    // 7. unknown tool -> -32601 error
    assert_eq!(lines[6].get("error").unwrap().get("code").and_then(JsonValue::as_i64), Some(-32601));
    // 8. malformed JSON -> -32700 parse error
    assert_eq!(lines[7].get("error").unwrap().get("code").and_then(JsonValue::as_i64), Some(-32700));
}

#[test]
fn test_lsp_v13_code_actions_fixall_completions_and_inlay_hints() {
    let frame = |s: &str| format!("Content-Length: {}\r\n\r\n{}", s.len(), s).into_bytes();
    let broken = "struct Body { x: f64 }\nfn step(b: Body) -> f64 effect(pure) { b.x += 1; return b.x; }\n";
    let valid = "module demo::soa;\nstruct Body { x: f64, y: f64 }\nfn energy(t: Table<Body>) -> f64 effect(pure) { return t.map(b -> b.x).sum(v -> v); }\n";

    let mut input = Vec::new();
    for msg in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#.to_string(),
        JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("method", JsonValue::Str("textDocument/didOpen".into())),
            ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///b.vuro".into())), ("version", JsonValue::Int(1)), ("text", JsonValue::Str(broken.into()))]))])),
        ]).to_json(),
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///b.vuro"}}}"#.to_string(),
        JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("method", JsonValue::Str("textDocument/didOpen".into())),
            ("params", JsonValue::obj(vec![("textDocument", JsonValue::obj(vec![("uri", JsonValue::Str("file:///ok.vuro".into())), ("version", JsonValue::Int(1)), ("text", JsonValue::Str(valid.into()))]))])),
        ]).to_json(),
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":"file:///ok.vuro"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///ok.vuro"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":5,"method":"shutdown","params":null}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"exit","params":null}"#.to_string(),
    ] {
        input.extend(frame(&msg));
    }

    let mut srv = LspV13Server::new();
    let mut out = Vec::new();
    assert_eq!(srv.run_stdio(Cursor::new(input), &mut out).unwrap(), 0);

    let mut cur = Cursor::new(&out);
    let mut msgs = Vec::new();
    while let Ok(Some(m)) = read_lsp_message(&mut cur) {
        msgs.push(parse_json(&m).unwrap());
    }
    assert_eq!(msgs[0].get("result").unwrap().get("serverInfo").unwrap().get("version").and_then(JsonValue::as_str), Some("1.3.0"));
    let actions = msgs[2].get("result").unwrap().as_array().unwrap();
    assert!(actions.iter().any(|a| a.get("kind").and_then(JsonValue::as_str) == Some("source.fixAll.vuro")));
    let hints = msgs[4].get("result").unwrap().as_array().unwrap();
    assert!(hints.len() >= 2);
    let comp_items = msgs[5].get("result").unwrap().get("items").unwrap().as_array().unwrap();
    assert!(comp_items.iter().any(|i| i.get("label").and_then(JsonValue::as_str) == Some("energy")));
}

#[test]
fn test_napi_v2_header_sync_host_abi_v2_parity_and_strict_c11_bridge() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let disk_hdr = std::fs::read_to_string(manifest_dir.join("include/vuro_napi_v2_async.h")).unwrap();
    assert_eq!(disk_hdr, emit_napi_v2_async_header());

    let crc = verify_host_abi_v2_lease_roundtrip(b"vuro-napi-v2-zero-copy").expect("shm lease v2");
    assert_ne!(crc, 0);

    let vx_addon = r#"
module demo::napi_async;
@export(napi, batch)
fn saxpy_sum(dst: inout Slice<f64>, src: Slice<f64>, alpha: f64) -> Result<f64, i32> effect(pure) {
    return ok(alpha * to_f64(dst.len() + src.len()));
}
"#;
    let mut bridge_c = generate_napi_v2_bridge("addon.vuro", vx_addon).expect("generate bridge");
    bridge_c.push_str(
        r#"
int main(void) {
    struct vuro_mock_napi_env env_s; memset(&env_s, 0, sizeof(env_s));
    napi_env env = &env_s;
    alignas(64) double a[4] = {1.0, 2.0, 3.0, 4.0}, b[4] = {5.0, 6.0, 7.0, 8.0};
    vuro_buffer_lease_v2_t la, lb;
    vuro_napi_v2_lease_init(&la, sizeof(a), VURO_CAP_BUF_ALL, 0u);
    vuro_napi_v2_lease_init(&lb, sizeof(b), VURO_CAP_BUF_READ, 0u);
    napi_value ta = vuro_napi_mock_make_typedarray(env, napi_float64_array, a, 4u, 0u);
    napi_value tb = vuro_napi_mock_make_typedarray(env, napi_float64_array, b, 4u, 0u);
    vuro_napi_v2_leased_view_t views[2];
    if (vuro_napi_v2_pin_typedarray(env, ta, &la, true, &views[0]) != 0) return 1;
    if (vuro_napi_v2_pin_typedarray(env, tb, &lb, false, &views[1]) != 0) return 2;
    double sc[1] = { 3.5 };
    napi_value prom = NULL;
    if (vuro_napi_v2_enqueue_saxpy_sum(env, views, 2u, sc, 1u, &prom) != 0) return 3;
    napi_deferred d = env->pending_work[0]->data ? ((vuro_napi_v2_task_t *)env->pending_work[0]->data)->deferred : NULL;
    vuro_napi_mock_pump_async_work(env);
    int ok = (d != NULL && d->resolved && fabs(d->resolved_num - 28.0) < 1e-6) ? 0 : 4;
    free(d);
    return ok;
}
"#,
    );

    let tmp = std::env::temp_dir().join(format!("vuro_napi_v2_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let bin = tmp.join("napi_bridge_test");
    compile_c11_source(&bridge_c, &bin, &select_c_compiler(BackendChoice::C11), false, true)
        .expect("strict C11 compile of generated N-API v2 bridge");
    let status = Command::new(&bin).status().expect("run napi bridge test");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(status.success());
}

#[test]
fn test_vibe_init_generates_valid_skill_agents_cursorrules_and_mcp_json() {
    let tmp = std::env::temp_dir().join(format!("vuro_vibe_init_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let rep = init_vibe_workspace(
        &tmp,
        &VibeInitOptions { vuro_vibe_bin: "/usr/local/bin/vuro-vibe".into(), with_starter: true },
    )
    .expect("vibe init");
    assert_eq!(rep.written_files.len(), 6);

    for req in ["SKILL.md", "AGENTS.md", ".cursorrules", ".windsurfrules", ".mcp.json", "starter.vuro"] {
        let content = std::fs::read_to_string(tmp.join(req)).expect(req);
        assert!(!content.is_empty());
    }
    let mcp_val = parse_json(&std::fs::read_to_string(tmp.join(".mcp.json")).unwrap()).expect("valid .mcp.json");
    assert_eq!(
        mcp_val.get("mcpServers").unwrap().get("vuro-mcp").unwrap().get("command").and_then(JsonValue::as_str),
        Some("/usr/local/bin/vuro-vibe")
    );
    let starter = std::fs::read_to_string(tmp.join("starter.vuro")).unwrap();
    assert!(compile_source("starter.vuro", &starter).is_ok());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_all_6_core_repair_categories_individually_and_valid_example_untouched() {
    // 1. Missing module header
    let r_mod = check_and_fix("math_op.vuro", "fn sq(x: i64) -> i64 effect(pure) { return x * x; }");
    assert!(r_mod.healed_valid && r_mod.healed_source.starts_with("module vibe::math_op;"));

    // 2. Missing numeric suffixes (0 -> 0i64 / 0.0f64)
    let r_num = check_and_fix(
        "num.vuro",
        "module t::n;\nfn f() -> f64 effect(pure) { let k = 0; let z: f64 = 0; return to_f64(k) + z; }",
    );
    assert!(
        r_num.healed_valid
            && r_num.healed_source.contains("0i64")
            && r_num.healed_source.contains("0.0f64"),
        "got: {}",
        r_num.healed_source
    );

    // 3. Mismatched integer/float widths (to_i64 / to_f64)
    let r_wid = check_and_fix(
        "wid.vuro",
        "module t::w;\nfn g(a: i32, b: f32) -> f64 effect(pure) { let wide: i64 = a; return wide + b; }",
    );
    assert!(
        r_wid.healed_valid
            && r_wid.healed_source.contains("to_i64(a)")
            && r_wid.healed_source.contains("to_f64(")
    );

    // 4. Under-declared effect(pure) -> effect(io) and effect(async)
    let r_eff = check_and_fix(
        "eff.vuro",
        "module t::e;\nextern host fn log_n(n: i64) -> void effect(io);\nextern host fn poll_n() -> i64 effect(async);\nfn a() -> void effect(pure) { log_n(1i64); }\nfn b() -> i64 effect(pure) { a(); return poll_n(); }",
    );
    assert!(
        r_eff.healed_valid
            && r_eff.healed_source.contains("fn a() -> void effect(io)")
            && r_eff.healed_source.contains("fn b() -> i64 effect(async)")
    );

    // 5. Missing mut on reassigned let
    let r_mut = check_and_fix(
        "mut.vuro",
        "module t::m;\nfn count() -> i64 effect(pure) { let c: i64 = 0i64; c = c + 1i64; return c; }",
    );
    assert!(r_mut.healed_valid && r_mut.healed_source.contains("let mut c: i64"));

    // 6. Missing inout at call site
    let r_io = check_and_fix(
        "io.vuro",
        "module t::io;\nfn bump(v: inout i64) -> void effect(pure) { v += 1i64; }\nfn main_io() -> i64 effect(pure) { let mut x: i64 = 4i64; bump(x); return x; }",
    );
    assert!(r_io.healed_valid && r_io.healed_source.contains("bump(inout x)"));

    // Already-valid canonical example stays untouched (0 fixes)
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let hello_vx = std::fs::read_to_string(repo_root.join("c11_backend/examples/hello_physics.vuro")).unwrap();
    let r_valid = check_and_fix("hello_physics.vuro", &hello_vx);
    assert!(r_valid.already_valid && r_valid.healed_valid && r_valid.fixes.is_empty());
}

#[test]
fn test_mcp_content_length_framing_custom_wit_and_napi_bridge_mode() {
    let frame = |s: &str| format!("Content-Length: {}\r\n\r\n{}", s.len(), s);
    let custom_wit = "// SPDX-License-Identifier: Apache-2.0 OR CC0-1.0\npackage vuro:vibe-demo@0.1.0;\ninterface greeter {\n  record ping { seq: u64 }\n  on-ping: func(p: ping) -> u64;\n}\nworld vibe-demo-world { export greeter; }\n";
    let req1 = JsonValue::obj(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(10)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::obj(vec![
                ("name", JsonValue::Str("vuro_generate_wit_bindings".into())),
                (
                    "arguments",
                    JsonValue::obj(vec![
                        ("spec_name", JsonValue::Str("VibeDemo.wit".into())),
                        ("wit_source", JsonValue::Str(custom_wit.into())),
                        ("target", JsonValue::Str("all".into())),
                    ]),
                ),
            ]),
        ),
    ])
    .to_json();
    let req2 = JsonValue::obj(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(11)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::obj(vec![
                ("name", JsonValue::Str("vuro_napi_v2_header".into())),
                (
                    "arguments",
                    JsonValue::obj(vec![(
                        "source",
                        JsonValue::Str("module d::n;\n@export(napi)\nfn scale(a: inout Slice<f64>, k: f64) -> f64 effect(pure) { return k * to_f64(a.len()); }".into()),
                    )]),
                ),
            ]),
        ),
    ])
    .to_json();

    let payload = format!("{}{}", frame(&req1), frame(&req2)).into_bytes();
    let mut srv = McpServer::new();
    let mut out = Vec::new();
    srv.run_stdio(Cursor::new(payload), &mut out).expect("framed mcp");

    let mut cur = Cursor::new(&out);
    let r1 = parse_json(&read_lsp_message(&mut cur).unwrap().unwrap()).unwrap();
    let r2 = parse_json(&read_lsp_message(&mut cur).unwrap().unwrap()).unwrap();
    assert_eq!(r1.get("result").unwrap().get("isError"), Some(&JsonValue::Bool(false)));
    assert_eq!(
        r2.get("result").unwrap().get("structuredContent").unwrap().get("mode").and_then(JsonValue::as_str),
        Some("addon_bridge")
    );
}

#[test]
fn test_live_nodejs_v22_napi_v2_async_promise_addon_if_node_headers_present() {
    let Ok(node_check) = Command::new("node").arg("-p").arg("process.execPath").output() else { return; };
    if !node_check.status.success() {
        return;
    }
    let node_exe = String::from_utf8_lossy(&node_check.stdout).trim().to_string();
    let Some(node_prefix) = Path::new(&node_exe).parent().and_then(Path::parent) else { return; };
    let node_inc = node_prefix.join("include/node");
    if !node_inc.join("node_api.h").is_file() {
        return;
    }

    let vuro_src = r#"
module demo::live_node_async;
@export(napi, batch)
fn dot_len_scale(dst: inout Slice<f64>, src: Slice<f64>, scale: f64) -> Result<f64, i32> effect(pure) {
    return ok(scale * to_f64(dst.len() + src.len()));
}
"#;
    let bridge_c = generate_napi_v2_bridge("live_node.vuro", vuro_src).expect("bridge");
    let tmp = std::env::temp_dir().join(format!("vuro_live_node_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let c_path = tmp.join("addon.c");
    let addon_path = tmp.join("vuro_addon.node");
    std::fs::write(&c_path, &bridge_c).unwrap();

    let cc = select_c_compiler(BackendChoice::C11);
    let mut cmd = Command::new(&cc);
    cmd.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DVURO_ENABLE_NAPI", "-isystem"])
        .arg(&node_inc);
    if cfg!(target_os = "macos") {
        cmd.args(["-bundle", "-undefined", "dynamic_lookup"]);
    } else {
        cmd.args(["-shared", "-fPIC"]);
    }
    let status = cmd.arg(&c_path).arg("-lm").arg("-o").arg(&addon_path).status().expect("cc .node");
    assert!(status.success(), "failed to compile .node addon");

    let js = format!(
        r#"(async () => {{
            const addon = require({:?});
            const a = new Float64Array([1, 2, 3, 4]);
            const b = new Float64Array([10, 20, 30, 40]);
            const res = await addon.dot_len_scale_async(a, b, 2.5);
            if (Math.abs(res - 20.0) > 1e-9) throw new Error('bad result ' + res);
            let caught = false;
            try {{ await addon.dot_len_scale_async(a, a, 1.0); }} catch (e) {{ caught = String(e).includes('async spawn rejected'); }}
            if (!caught) throw new Error('expected noalias rejection');
            console.log('LIVE_NODE_ASYNC_PROMISE_OK');
        }})();"#,
        addon_path.to_str().unwrap()
    );
    let out = Command::new("node").arg("-e").arg(&js).output().expect("run node");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("LIVE_NODE_ASYNC_PROMISE_OK"),
        "node stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
