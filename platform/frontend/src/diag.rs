use std::fmt::Write;

use crate::span::{SourceFile, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity { Error, Warning, Note, Help }

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
            Severity::Help => "help",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence { MachineApplicable, MaybeIncorrect, Placeholders }

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Confidence::MachineApplicable => "machine_applicable",
            Confidence::MaybeIncorrect => "maybe_incorrect",
            Confidence::Placeholders => "placeholders",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterexampleKind {
    Precondition,
    Postcondition,
    EffectViolation,
    MvsAliasing,
    StaleHandle,
    ModuleCycle,
}

impl CounterexampleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            CounterexampleKind::Precondition => "precondition",
            CounterexampleKind::Postcondition => "postcondition",
            CounterexampleKind::EffectViolation => "effect_violation",
            CounterexampleKind::MvsAliasing => "mvs_aliasing",
            CounterexampleKind::StaleHandle => "stale_handle",
            CounterexampleKind::ModuleCycle => "module_cycle",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub file_id: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixHint {
    pub summary: String,
    pub confidence: Confidence,
    pub edits: Vec<TextEdit>,
    pub canonical_example: Option<String>,
}

impl FixHint {
    pub fn note(summary: impl Into<String>, confidence: Confidence, example: Option<&str>) -> Self {
        Self {
            summary: summary.into(),
            confidence,
            edits: Vec::new(),
            canonical_example: example.map(str::to_string),
        }
    }

    pub fn edit(
        summary: impl Into<String>,
        confidence: Confidence,
        file_id: u32,
        byte_start: u32,
        byte_end: u32,
        replacement: impl Into<String>,
        example: Option<&str>,
    ) -> Self {
        Self {
            summary: summary.into(),
            confidence,
            edits: vec![TextEdit { file_id, byte_start, byte_end, replacement: replacement.into() }],
            canonical_example: example.map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterexampleBinding {
    pub name: String,
    pub ty: String,
    pub value: String,
}

impl CounterexampleBinding {
    pub fn new(name: impl Into<String>, ty: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: name.into(), ty: ty.into(), value: value.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    pub kind: CounterexampleKind,
    pub violated_contract: String,
    pub inputs: Vec<CounterexampleBinding>,
    pub trace: Vec<String>,
    pub observed: String,
}

impl Counterexample {
    pub fn effect_violation(
        caller_label: &str,
        caller_name: &str,
        caller_eff: (&str, &str, u8),
        callee_name: &str,
        callee_eff: (&str, &str, u8),
    ) -> Self {
        Self {
            kind: CounterexampleKind::EffectViolation,
            violated_contract: format!("Effect.le {} {}", callee_eff.1, caller_eff.1),
            inputs: vec![
                CounterexampleBinding::new(caller_label, "Effect", format!("{} (rank {})", caller_eff.0, caller_eff.2)),
                CounterexampleBinding::new("callee", "Effect", format!("{} (rank {})", callee_eff.0, callee_eff.2)),
            ],
            trace: vec![format!("{} [{}] -> {} [{}]", caller_name, caller_eff.0, callee_name, callee_eff.0)],
            observed: format!("rank {} <= rank {} is false", callee_eff.2, caller_eff.2),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedLocation {
    pub span: Span,
    pub label: String,
}

/// Canonical VURO diagnostic matching `platform/spec/diagnostics_schema.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub span: Span,
    pub message: String,
    pub fix_hint: Option<FixHint>,
    pub counterexample: Option<Counterexample>,
    pub related: Vec<RelatedLocation>,
    pub spec_ref: Option<&'static str>,
}

impl Diagnostic {
    pub fn error(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            span,
            message: message.into(),
            fix_hint: None,
            counterexample: None,
            related: Vec::new(),
            spec_ref: None,
        }
    }

    pub fn err(code: &'static str, span: Span, msg: impl Into<String>, spec: &'static str) -> Self {
        Self::error(code, span, msg).with_spec(spec)
    }

    pub fn with_fix(mut self, hint: FixHint) -> Self { self.fix_hint = Some(hint); self }
    pub fn with_counterexample(mut self, ce: Counterexample) -> Self { self.counterexample = Some(ce); self }
    pub fn with_related(mut self, span: Span, label: impl Into<String>) -> Self {
        self.related.push(RelatedLocation { span, label: label.into() });
        self
    }
    pub fn with_spec(mut self, spec_ref: &'static str) -> Self { self.spec_ref = Some(spec_ref); self }

    pub fn to_json(&self, sources: &[SourceFile]) -> String {
        let mut out = String::with_capacity(256);
        self.write_json(&mut out, sources);
        out
    }

    pub fn write_json(&self, out: &mut String, sources: &[SourceFile]) {
        out.push_str("{\"code\":");
        push_json_str(out, self.code);
        out.push_str(",\"severity\":");
        push_json_str(out, self.severity.as_str());
        out.push_str(",\"span\":");
        write_span_json(out, self.span, sources);
        out.push_str(",\"message\":");
        push_json_single_line(out, if self.message.is_empty() { "compiler diagnostic" } else { &self.message });

        out.push_str(",\"fix_hint\":");
        match &self.fix_hint {
            None => out.push_str("null"),
            Some(hint) => {
                out.push_str("{\"summary\":");
                push_json_str(out, &hint.summary);
                out.push_str(",\"confidence\":");
                push_json_str(out, hint.confidence.as_str());
                out.push_str(",\"edits\":[");
                for (i, e) in hint.edits.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    out.push_str("{\"file\":");
                    push_json_str(out, source_path(sources, e.file_id));
                    let _ = write!(out, ",\"byte_start\":{},\"byte_end\":{},\"replacement\":", e.byte_start, e.byte_end);
                    push_json_str(out, &e.replacement);
                    out.push('}');
                }
                out.push(']');
                if let Some(ex) = &hint.canonical_example {
                    out.push_str(",\"canonical_example\":");
                    push_json_str(out, ex);
                }
                out.push('}');
            }
        }

        out.push_str(",\"counterexample\":");
        match &self.counterexample {
            None => out.push_str("null"),
            Some(ce) => {
                out.push_str("{\"kind\":");
                push_json_str(out, ce.kind.as_str());
                out.push_str(",\"violated_contract\":");
                push_json_str(out, &ce.violated_contract);
                out.push_str(",\"inputs\":[");
                for (i, b) in ce.inputs.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    out.push_str("{\"name\":");
                    push_json_str(out, &b.name);
                    out.push_str(",\"type\":");
                    push_json_str(out, &b.ty);
                    out.push_str(",\"value\":");
                    push_json_str(out, &b.value);
                    out.push('}');
                }
                out.push(']');
                if !ce.trace.is_empty() {
                    out.push_str(",\"trace\":[");
                    for (i, step) in ce.trace.iter().enumerate() {
                        if i > 0 { out.push(','); }
                        push_json_str(out, step);
                    }
                    out.push(']');
                }
                out.push_str(",\"observed\":");
                push_json_str(out, &ce.observed);
                out.push('}');
            }
        }

        if !self.related.is_empty() {
            out.push_str(",\"related\":[");
            for (i, rel) in self.related.iter().enumerate() {
                if i > 0 { out.push(','); }
                out.push_str("{\"span\":");
                write_span_json(out, rel.span, sources);
                out.push_str(",\"label\":");
                push_json_str(out, &rel.label);
                out.push('}');
            }
            out.push(']');
        }
        if let Some(sref) = self.spec_ref {
            out.push_str(",\"spec_ref\":");
            push_json_str(out, sref);
        }
        out.push('}');
    }
}

pub fn diagnostics_to_batch_json(diags: &[Diagnostic], sources: &[SourceFile]) -> String {
    let mut out = String::with_capacity(64 + diags.len() * 256);
    out.push_str("{\"schema_version\":\"vuro-diagnostics/v1\",\"diagnostics\":[");
    for (i, d) in diags.iter().enumerate() {
        if i > 0 { out.push(','); }
        d.write_json(&mut out, sources);
    }
    out.push_str("]}");
    out
}

fn source_path(sources: &[SourceFile], file_id: u32) -> &str {
    sources.get(file_id as usize).map(|s| s.path.as_str()).filter(|p| !p.is_empty()).unwrap_or("<input>")
}

fn write_span_json(out: &mut String, span: Span, sources: &[SourceFile]) {
    let file = source_path(sources, span.file_id);
    let (sl, sc, el, ec, bs, be) = if let Some(sf) = sources.get(span.file_id as usize) {
        let r = sf.resolve_span(span);
        (r.start_line, r.start_col, r.end_line, r.end_col, r.byte_start, r.byte_end)
    } else {
        let l = span.line.max(1);
        let c = span.col.max(1);
        (l, c, l, c, span.start, span.end.max(span.start))
    };
    out.push_str("{\"file\":");
    push_json_str(out, file);
    let _ = write!(
        out,
        ",\"start_line\":{},\"start_col\":{},\"end_line\":{},\"end_col\":{},\"byte_start\":{},\"byte_end\":{}}}",
        sl, sc, el, ec, bs, be
    );
}

fn push_json_single_line(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\n' | '\r' => out.push(' '),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
}
