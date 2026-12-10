//! `vuro-ts-migrate`: Offline `b3ehive learn transform` TypeScript / strict-JS -> VURO v1 codemod.
//! Automatically promotes flat record arrays to columnar `Table<T>` SoA pipelines and
//! object-graph maps / nullable references to generational `Pool<T>` + `Handle<T>`, then
//! validates emitted `.vuro` directly through `vuro-frontend`.

pub mod soa_analyzer;
pub mod ts_parser;
pub mod vuro_emit;

use std::path::Path;

pub use soa_analyzer::{
    analyze_module, AnalyzedModule, DynamicConstruct, EffectInference, MigrationReport,
    PoolPromotion, SoaPromotion, TraceabilityRow, VuroEffect, VuroType,
};
pub use ts_parser::{parse_ts, TsModule};
pub use vuro_emit::{emit_vuro, sanitize_ident, sanitize_module_path};

#[derive(Debug, Clone)]
pub struct MigrationOptions {
    pub source_name: String,
    pub module_path: String,
}

impl MigrationOptions {
    pub fn from_input_path(path: &str) -> Self {
        Self {
            source_name: path.to_string(),
            module_path: default_module_path(path),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub ok: bool,
    pub error_count: usize,
    pub diagnostics_json: String,
    pub diagnostics_summary: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MigrationOutput {
    pub vuro_source: String,
    pub report: MigrationReport,
    pub verification: Option<VerificationResult>,
}

impl MigrationOutput {
    pub fn has_unsupported_dynamic(&self) -> bool {
        !self.report.unsupported_dynamic_constructs.is_empty()
    }
}

pub fn default_module_path(input_path: &str) -> String {
    let stem = Path::new(input_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module_v");
    sanitize_module_path(&format!("migrated::{}", stem))
}

pub fn migrate_ts(ts_source: &str, opts: &MigrationOptions) -> MigrationOutput {
    let ts_mod = parse_ts(ts_source);
    let mod_path = sanitize_module_path(&opts.module_path);
    let (analyzed, mut report) = analyze_module(&ts_mod, &opts.source_name, &mod_path);
    let vuro_source = emit_vuro(&analyzed, &mut report);
    MigrationOutput {
        vuro_source,
        report,
        verification: None,
    }
}

pub fn verify_vuro_source(vuro_path: &str, vuro_source: &str) -> VerificationResult {
    let out = vuro_frontend::check_sources(vec![(vuro_path.to_string(), vuro_source.to_string())]);
    let error_count = out
        .diagnostics
        .iter()
        .filter(|d| d.severity == vuro_frontend::Severity::Error)
        .count();
    let diagnostics_summary = out
        .diagnostics
        .iter()
        .map(|d| format!("[{}] line {}: {}", d.code, d.span.line, d.message))
        .collect();
    let diagnostics_json = out.diagnostics_json();
    VerificationResult {
        ok: error_count == 0,
        error_count,
        diagnostics_json,
        diagnostics_summary,
    }
}

pub fn migrate_and_verify(ts_source: &str, opts: &MigrationOptions) -> MigrationOutput {
    let mut output = migrate_ts(ts_source, opts);
    let vuro_name = format!("{}.vuro", opts.source_name);
    let ver = verify_vuro_source(&vuro_name, &output.vuro_source);
    output.report.verified = ver.ok && !output.has_unsupported_dynamic();
    output.report.frontend_error_count = ver.error_count;
    output.verification = Some(ver);
    output
}
