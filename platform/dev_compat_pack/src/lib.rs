//! `vuro-dev-compat` — VURO Vibe-Coder & AI-Agent Zero-Friction Pack (`PLT-020`, Apache-2.0).
//!
//! - `json_fix`: Deterministic AST Repair Oracle (`vuro check --json-fix` & `--apply-fixes`)
//! - `corpus`: 50-case broken LLM-generated `.vuro` repair benchmark (`>= 98%` 1-pass heal SLA)
//! - `mcp_server`: Local JSON-RPC 2.0 `vuro-mcp` stdio boost server
//! - `lsp_v13`: `vuro-lsp` v1.3 server with AST Repair Oracle quickfixes, completions & HIR inlay hints
//! - `napi_v2`: ISO C11 `vuro_napi_v2_async.h` (`napi_create_async_work` + `ExternalBufferLeaseV2`)
//! - `vibe_init`: 1-command `vuro vibe init <dir>` skill & MCP config injector

pub mod corpus;
pub mod json_fix;
pub mod lsp_v13;
pub mod mcp_server;
pub mod napi_v2;
pub mod vibe_init;

pub use corpus::{run_50_case_benchmark, BrokenSnippetCase, CaseOutcome, CorpusBenchmarkReport, LLM_BROKEN_CORPUS_50};
pub use json_fix::{apply_fix_suggestions, check_and_fix, FixSuggestion, JsonFixReport};
pub use lsp_v13::LspV13Server;
pub use mcp_server::McpServer;
pub use napi_v2::{
    emit_napi_v2_async_header, generate_napi_v2_bridge, verify_host_abi_v2_lease_roundtrip,
    VURO_NAPI_V2_ASYNC_HEADER,
};
pub use vibe_init::{init_vibe_workspace, VibeInitOptions, VibeInitReport, STARTER_VIBE_VX};
