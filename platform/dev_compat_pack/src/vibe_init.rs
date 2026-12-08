//! `vex vibe init <dir>` 1-Command AI-Agent & Vibe-Coder Workspace Bootstrapper.
//!
//! Injects ready-to-use `SKILL.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, and `.mcp.json`
//! (plus an optional verified starter `.vx` kernel) for Cursor, Claude Code, Antigravity, and Windsurf.

use std::fs;
use std::path::{Path, PathBuf};

use vex_lsp_lite::json::JsonValue;
use vex_v12::compile_source;

#[derive(Debug, Clone)]
pub struct VibeInitOptions {
    pub vex_vibe_bin: String,
    pub with_starter: bool,
}

impl Default for VibeInitOptions {
    fn default() -> Self {
        let bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(String::from))
            .unwrap_or_else(|| "vex-vibe".into());
        Self { vex_vibe_bin: bin, with_starter: false }
    }
}

#[derive(Debug, Clone)]
pub struct VibeInitReport {
    pub target_dir: PathBuf,
    pub written_files: Vec<PathBuf>,
}

pub const STARTER_VIBE_VX: &str = r#"module vibe::starter;

extern host fn vex_print_f64(val: f64) -> void effect(io);

struct Sample {
    x: f64,
    weight: f64,
}

@export(napi)
fn weighted_step(x: f64, weight: f64) -> f64 effect(pure) {
    return x * weight + 0.5f64;
}

fn main() -> i32 effect(io) {
    let s: Sample = Sample { x: 8.0f64, weight: 2.5f64 };
    vex_print_f64(weighted_step(s.x, s.weight));
    return 0i32;
}
"#;

pub fn init_vibe_workspace(dir: &Path, opts: &VibeInitOptions) -> Result<VibeInitReport, String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed to create '{}': {e}", dir.display()))?;
    let mut written_files = Vec::new();

    let files: Vec<(&str, String)> = vec![
        ("SKILL.md", render_skill_md(&opts.vex_vibe_bin)),
        ("AGENTS.md", render_agents_md(&opts.vex_vibe_bin)),
        (".cursorrules", render_editor_rules("Cursor", &opts.vex_vibe_bin)),
        (".windsurfrules", render_editor_rules("Windsurf", &opts.vex_vibe_bin)),
        (".mcp.json", render_mcp_json(&opts.vex_vibe_bin)),
    ];

    for (rel, content) in files {
        let p = dir.join(rel);
        fs::write(&p, content).map_err(|e| format!("failed to write '{}': {e}", p.display()))?;
        written_files.push(p);
    }

    if opts.with_starter {
        let out = compile_source("starter.vx", STARTER_VIBE_VX);
        if !out.is_ok() {
            return Err(format!("internal starter.vx failed validation: {}", out.diagnostics_json()));
        }
        let sp = dir.join("starter.vx");
        fs::write(&sp, STARTER_VIBE_VX).map_err(|e| format!("failed to write '{}': {e}", sp.display()))?;
        written_files.push(sp);
    }

    Ok(VibeInitReport { target_dir: dir.to_path_buf(), written_files })
}

pub fn render_mcp_json(vex_vibe_bin: &str) -> String {
    JsonValue::obj(vec![
        (
            "mcpServers",
            JsonValue::obj(vec![(
                "vex-mcp",
                JsonValue::obj(vec![
                    ("command", JsonValue::Str(vex_vibe_bin.into())),
                    ("args", JsonValue::Array(vec![JsonValue::Str("mcp".into())])),
                ]),
            )]),
        ),
        (
            "lspServers",
            JsonValue::obj(vec![(
                "vex-lsp",
                JsonValue::obj(vec![
                    ("version", JsonValue::Str("1.3.0".into())),
                    ("command", JsonValue::Str(vex_vibe_bin.into())),
                    ("args", JsonValue::Array(vec![JsonValue::Str("lsp".into())])),
                    ("fileExtensions", JsonValue::Array(vec![JsonValue::Str(".vx".into())])),
                ]),
            )]),
        ),
    ])
    .to_json()
}

pub fn render_skill_md(vex_vibe_bin: &str) -> String {
    format!(
        "---\n\
         name: vex-vibe\n\
         description: Author, auto-heal, typecheck, and execute zero-GC VEX (.vx) modules with >=98% 1-shot compile reliability via vex-mcp and AST Repair Oracle.\n\
         ---\n\n\
         # VEX Vibe-Coder & AI-Agent Skill (Apache-2.0)\n\n\
         ## 1. Zero-Friction Verification Loop\n\
         - Always validate generated `.vx` code via MCP tool `vex_check_and_fix` or shell:\n\
           `{vex_vibe_bin} check <file.vx> --json-fix --apply-fixes --in-place`\n\
         - Execute via MCP tool `vex_compile_and_run` or generate WIT / N-API v2 async bridges via `vex_generate_wit_bindings` and `vex_napi_v2_header`.\n\n\
         ## 2. Canonical VEX v1.2-v1.3 Language Rules\n\
         1. **Module Header**: Every file begins with `module namespace::name;`.\n\
         2. **Explicit Types & Literals**: Every `let` declares `: Type` (`let mut acc: f64 = 0.0f64;`, `let n: i64 = 0i64;`).\n\
         3. **Zero Implicit Scalar Coercion (`VEX3101`)**: Use explicit conversions across the 12 scalar types (`u8`, `i8`, `u16`, `i16`, `u32`, `i32`, `u64`, `i64`, `f16`, `f32`, `f64`, `u8_clamped`) via `to_i64(x)`, `to_f64(x)`, `to_u64(x)`, `to_u8_clamp(x)`.\n\
         4. **Mutable Value Semantics (`VEX4001`-`VEX4003`)**: Reassigned locals require `let mut`; mutable parameters require `inout` in both signature (`v: inout f64`) and call site (`step(inout v)`).\n\
         5. **Static Effect Lattice (`VEX5101`)**: Every `fn` declares `-> RetType effect(pure | io | async)`. `pure <= io <= async`; `@shader(workgroup = 64)` must be `effect(pure)`.\n\
         6. **Memory & Safety**: `SharedSlice<T>` uses `.atomic_load` / `.atomic_store` / `.cas` only (`VEX4101`); `lease(buf) |view| {{ ... }}` forbids `detach`/`resize`/`grow` until lease exit (`VEX4102`).\n"
    )
}

pub fn render_agents_md(vex_vibe_bin: &str) -> String {
    format!(
        "# AGENTS.md — VEX Autonomous Coding Contract\n\n\
         - **AST Repair Oracle**: Run `{vex_vibe_bin} check <file.vx> --json-fix --apply-fixes --in-place` before finalizing any `.vx` edit.\n\
         - **MCP Tools (`vex-mcp`)**: Prefer `vex_check_and_fix`, `vex_compile_and_run`, `vex_generate_wit_bindings`, and `vex_napi_v2_header` configured in `.mcp.json`.\n\
         - **LSP v1.3 (`vex-lsp`)**: Start `{vex_vibe_bin} lsp` for `source.fixAll.vex` code actions, Auto-SoA / Perceus `RC_STICKY` inlay hints, and completions.\n\
         - **N-API v2 Async Bridge**: Emit ISO C11 zero-copy `ExternalBufferLeaseV2` TypedArray async workers via `{vex_vibe_bin} napi-header`.\n"
    )
}

pub fn render_editor_rules(editor_name: &str, vex_vibe_bin: &str) -> String {
    format!(
        "# {editor_name} Rules for VEX (.vx)\n\
         Always begin `.vx` files with `module pkg::mod;`.\n\
         Always annotate `let` bindings (`let mut x: i64 = 0i64;`) and function effects (`fn f() -> void effect(pure)`).\n\
         Never rely on implicit numeric casts; use `to_i64(...)`, `to_f64(...)`, `to_u64(...)`, `to_u8_clamp(...)`.\n\
         Pass `inout` explicitly at call sites (`update(inout state)`) and heal drafts with `vex_check_and_fix` (`{vex_vibe_bin} check --json-fix --apply-fixes`).\n"
    )
}
