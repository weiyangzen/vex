// SPDX-License-Identifier: Apache-2.0
//! Declarative JSON [`Schema`] validator (RFC 6901 error pointers), [`CliParser`] with `--help`
//! rendering, and panic-free [`TestSuite`] runner with deterministic JSON output.

use crate::json::{write_json_string, JsonValue};
use crate::regex_re2::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Write as _};
use std::time::Instant;

/// Object property specification pairing a schema with its `required` bit.
#[derive(Debug, Clone)]
pub struct FieldSpec { pub schema: Schema, pub required: bool }

/// Declarative runtime schema validating [`JsonValue`] payloads.
#[derive(Debug, Clone)]
pub enum Schema {
    Any,
    Null,
    Bool,
    String { min_len: Option<usize>, max_len: Option<usize>, pattern: Option<Regex> },
    Int { min: Option<i64>, max: Option<i64> },
    Float { min: Option<f64>, max: Option<f64>, allow_int: bool },
    Enum(Vec<JsonValue>),
    Array { item: Box<Schema>, min_items: Option<usize>, max_items: Option<usize> },
    Object { fields: BTreeMap<String, FieldSpec>, additional_properties: bool },
}

/// Deterministic validation diagnostic tagged with an RFC 6901 JSON Pointer path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError { pub path: String, pub code: &'static str, pub message: String }

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: [{}] {}", if self.path.is_empty() { "<root>" } else { &self.path }, self.code, self.message)
    }
}

impl Schema {
    pub fn string() -> Self { Self::String { min_len: None, max_len: None, pattern: None } }
    pub fn int() -> Self { Self::Int { min: None, max: None } }
    pub fn float() -> Self { Self::Float { min: None, max: None, allow_int: true } }
    pub fn boolean() -> Self { Self::Bool }
    pub fn array(item: Schema) -> Self { Self::Array { item: Box::new(item), min_items: None, max_items: None } }
    pub fn object() -> Self { Self::Object { fields: BTreeMap::new(), additional_properties: false } }

    pub fn min_len(mut self, v: usize) -> Self { if let Self::String { ref mut min_len, .. } = self { *min_len = Some(v); } self }
    pub fn max_len(mut self, v: usize) -> Self { if let Self::String { ref mut max_len, .. } = self { *max_len = Some(v); } self }
    pub fn pattern(mut self, re: Regex) -> Self { if let Self::String { ref mut pattern, .. } = self { *pattern = Some(re); } self }
    pub fn min_i64(mut self, v: i64) -> Self { if let Self::Int { ref mut min, .. } = self { *min = Some(v); } self }
    pub fn max_i64(mut self, v: i64) -> Self { if let Self::Int { ref mut max, .. } = self { *max = Some(v); } self }
    pub fn min_f64(mut self, v: f64) -> Self { if let Self::Float { ref mut min, .. } = self { *min = Some(v); } self }
    pub fn max_f64(mut self, v: f64) -> Self { if let Self::Float { ref mut max, .. } = self { *max = Some(v); } self }
    pub fn allow_int(mut self, v: bool) -> Self { if let Self::Float { ref mut allow_int, .. } = self { *allow_int = v; } self }
    pub fn min_items(mut self, v: usize) -> Self { if let Self::Array { ref mut min_items, .. } = self { *min_items = Some(v); } self }
    pub fn max_items(mut self, v: usize) -> Self { if let Self::Array { ref mut max_items, .. } = self { *max_items = Some(v); } self }
    pub fn additional_properties(mut self, v: bool) -> Self { if let Self::Object { ref mut additional_properties, .. } = self { *additional_properties = v; } self }

    pub fn field(mut self, name: impl Into<String>, schema: Schema) -> Self {
        if let Self::Object { ref mut fields, .. } = self { fields.insert(name.into(), FieldSpec { schema, required: true }); }
        self
    }

    pub fn optional_field(mut self, name: impl Into<String>, schema: Schema) -> Self {
        if let Self::Object { ref mut fields, .. } = self { fields.insert(name.into(), FieldSpec { schema, required: false }); }
        self
    }

    pub fn validate(&self, value: &JsonValue) -> Result<(), Vec<ValidationError>> {
        let mut errors = Vec::new();
        self.check_at(value, "", &mut errors);
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }

    fn check_at(&self, value: &JsonValue, path: &str, out: &mut Vec<ValidationError>) {
        match self {
            Self::Any => {}
            Self::Null if !value.is_null() => push_err(out, path, "type", "expected null"),
            Self::Bool if value.as_bool().is_none() => push_err(out, path, "type", "expected boolean"),
            Self::Null | Self::Bool => {}
            Self::String { min_len, max_len, pattern } => {
                let Some(s) = value.as_str() else { push_err(out, path, "type", "expected string"); return; };
                let count = s.chars().count();
                if min_len.is_some_and(|lo| count < lo) { push_err(out, path, "min_len", format!("length {count} < {}", min_len.unwrap())); }
                if max_len.is_some_and(|hi| count > hi) { push_err(out, path, "max_len", format!("length {count} > {}", max_len.unwrap())); }
                if let Some(re) = pattern {
                    if !re.is_match(s) { push_err(out, path, "pattern", format!("does not match `{}`", re.pattern())); }
                }
            }
            Self::Int { min, max } => {
                let Some(n) = value.as_i64() else { push_err(out, path, "type", "expected integer"); return; };
                if min.is_some_and(|lo| n < lo) { push_err(out, path, "min", format!("value {n} < {}", min.unwrap())); }
                if max.is_some_and(|hi| n > hi) { push_err(out, path, "max", format!("value {n} > {}", max.unwrap())); }
            }
            Self::Float { min, max, allow_int } => {
                let num = match value {
                    JsonValue::Float(v) => Some(*v),
                    JsonValue::Int(n) if *allow_int => Some(*n as f64),
                    _ => None,
                };
                let Some(v) = num else { push_err(out, path, "type", "expected finite number"); return; };
                if !v.is_finite() { push_err(out, path, "finite", "number must be finite"); return; }
                if min.is_some_and(|lo| v < lo) { push_err(out, path, "min", format!("value {v} < {}", min.unwrap())); }
                if max.is_some_and(|hi| v > hi) { push_err(out, path, "max", format!("value {v} > {}", max.unwrap())); }
            }
            Self::Enum(allowed) => {
                if !allowed.iter().any(|c| c == value) { push_err(out, path, "enum", "value not in allowed set"); }
            }
            Self::Array { item, min_items, max_items } => {
                let Some(items) = value.as_array() else { push_err(out, path, "type", "expected array"); return; };
                if min_items.is_some_and(|lo| items.len() < lo) { push_err(out, path, "min_items", format!("count {} < {}", items.len(), min_items.unwrap())); }
                if max_items.is_some_and(|hi| items.len() > hi) { push_err(out, path, "max_items", format!("count {} > {}", items.len(), max_items.unwrap())); }
                for (i, elem) in items.iter().enumerate() { item.check_at(elem, &format!("{path}/{i}"), out); }
            }
            Self::Object { fields, additional_properties } => {
                let Some(map) = value.as_object() else { push_err(out, path, "type", "expected object"); return; };
                for (k, spec) in fields {
                    let cp = join_pointer(path, k);
                    match map.get(k) {
                        Some(child) => spec.schema.check_at(child, &cp, out),
                        None if spec.required => push_err(out, &cp, "required", format!("missing required key `{k}`")),
                        None => {}
                    }
                }
                if !additional_properties {
                    for k in map.keys().filter(|k| !fields.contains_key(*k)) {
                        push_err(out, &join_pointer(path, k), "additional_property", format!("unexpected property `{k}`"));
                    }
                }
            }
        }
    }
}

fn join_pointer(base: &str, token: &str) -> String {
    let mut out = String::with_capacity(base.len() + token.len() + 1);
    out.push_str(base);
    out.push('/');
    for ch in token.chars() {
        match ch { '~' => out.push_str("~0"), '/' => out.push_str("~1"), c => out.push(c) }
    }
    out
}

fn push_err(out: &mut Vec<ValidationError>, path: &str, code: &'static str, msg: impl Into<String>) {
    out.push(ValidationError { path: path.to_owned(), code, message: msg.into() });
}

/// Scalar type accepted for a declared CLI flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagKind { Bool, Str, Int }

/// Specification describing one command-line option.
#[derive(Debug, Clone)]
pub struct FlagSpec {
    pub long: String, pub short: Option<char>, pub kind: FlagKind,
    pub required: bool, pub default: Option<String>, pub value_name: String, pub help: String,
}

/// Typed value returned inside [`CliMatches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlagValue { Bool(bool), Str(String), Int(i64) }

/// Error or rendered `--help` output emitted by [`CliParser::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    HelpRequested(String),
    UnknownFlag(String),
    MissingValue(String),
    MissingRequired(String),
    InvalidInt { flag: String, raw: String },
    InvalidBool { flag: String, raw: String },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HelpRequested(text) => f.write_str(text),
            Self::UnknownFlag(flag) => write!(f, "unknown flag `{flag}`"),
            Self::MissingValue(flag) => write!(f, "flag `{flag}` requires a value"),
            Self::MissingRequired(flag) => write!(f, "missing required flag `--{flag}`"),
            Self::InvalidInt { flag, raw } => write!(f, "flag `{flag}` expects integer, got `{raw}`"),
            Self::InvalidBool { flag, raw } => write!(f, "flag `{flag}` expects bool, got `{raw}`"),
        }
    }
}

impl std::error::Error for CliError {}

/// Parsed typed CLI flags and positional operands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliMatches {
    values: BTreeMap<String, FlagValue>,
    present: BTreeSet<String>,
    positionals: Vec<String>,
}

impl CliMatches {
    pub fn get_bool(&self, long: &str) -> bool { matches!(self.values.get(long), Some(FlagValue::Bool(true))) }
    pub fn get_str(&self, long: &str) -> Option<&str> { match self.values.get(long) { Some(FlagValue::Str(s)) => Some(s), _ => None } }
    pub fn get_int(&self, long: &str) -> Option<i64> { match self.values.get(long) { Some(FlagValue::Int(n)) => Some(*n), _ => None } }
    pub fn is_present(&self, long: &str) -> bool { self.present.contains(long) }
    pub fn positionals(&self) -> &[String] { &self.positionals }
}

/// Declarative zero-dependency CLI flag parser supporting long/short flags, `--no-*`, and `--`.
#[derive(Debug, Clone)]
pub struct CliParser { program: String, summary: String, flags: Vec<FlagSpec> }

impl CliParser {
    pub fn new(program: impl Into<String>, summary: impl Into<String>) -> Self {
        Self { program: program.into(), summary: summary.into(), flags: Vec::new() }
    }

    pub fn flag(mut self, spec: FlagSpec) -> Self { self.flags.push(spec); self }

    pub fn bool_flag(self, long: &str, short: Option<char>, help: &str) -> Self {
        self.flag(FlagSpec { long: long.into(), short, kind: FlagKind::Bool, required: false, default: Some("false".into()), value_name: String::new(), help: help.into() })
    }

    pub fn str_flag(self, long: &str, short: Option<char>, default: Option<&str>, help: &str) -> Self {
        self.flag(FlagSpec { long: long.into(), short, kind: FlagKind::Str, required: false, default: default.map(str::to_owned), value_name: "VALUE".into(), help: help.into() })
    }

    pub fn required_str_flag(self, long: &str, short: Option<char>, help: &str) -> Self {
        self.flag(FlagSpec { long: long.into(), short, kind: FlagKind::Str, required: true, default: None, value_name: "VALUE".into(), help: help.into() })
    }

    pub fn int_flag(self, long: &str, short: Option<char>, default: Option<i64>, help: &str) -> Self {
        self.flag(FlagSpec { long: long.into(), short, kind: FlagKind::Int, required: false, default: default.map(|n| n.to_string()), value_name: "INT".into(), help: help.into() })
    }

    pub fn render_help(&self) -> String {
        let mut out = format!("Usage: {} [OPTIONS] [ARGS...]\n\n{}\n\nOptions:\n  -h, --help                 Show this help message\n", self.program, self.summary);
        for spec in &self.flags {
            let mut label = String::from("  ");
            match spec.short { Some(s) => { let _ = write!(label, "-{s}, "); } None => label.push_str("    ") }
            let _ = write!(label, "--{}", spec.long);
            if spec.kind != FlagKind::Bool { let _ = write!(label, " <{}>", spec.value_name); }
            let _ = write!(out, "{label:<28} {}", spec.help);
            if spec.required {
                out.push_str(" [required]");
            } else if let Some(def) = spec.default.as_deref().filter(|d| spec.kind != FlagKind::Bool || *d == "true") {
                let _ = write!(out, " [default: {def}]");
            }
            out.push('\n');
        }
        out
    }

    pub fn parse<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, args: I) -> Result<CliMatches, CliError> {
        let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        let (mut values, mut present, mut positionals) = (BTreeMap::new(), BTreeSet::new(), Vec::new());
        let (mut literal_only, mut i) = (false, 0usize);
        while i < items.len() {
            let tok = &items[i];
            i += 1;
            if literal_only || !tok.starts_with('-') || tok == "-" { positionals.push(tok.clone()); continue; }
            if tok == "--" { literal_only = true; continue; }
            if tok == "--help" || tok == "-h" { return Err(CliError::HelpRequested(self.render_help())); }
            let (spec, disp, inline) = if let Some(rest) = tok.strip_prefix("--") {
                let (name, inline) = rest.split_once('=').map_or((rest, None), |(k, v)| (k, Some(v)));
                if inline.is_none() {
                    if let Some(pos_spec) = name.strip_prefix("no-").and_then(|n| self.flags.iter().find(|f| f.long == n && f.kind == FlagKind::Bool)) {
                        values.insert(pos_spec.long.clone(), FlagValue::Bool(false));
                        present.insert(pos_spec.long.clone());
                        continue;
                    }
                }
                let disp = format!("--{name}");
                let spec = self.flags.iter().find(|f| f.long == name).ok_or_else(|| CliError::UnknownFlag(disp.clone()))?;
                (spec, disp, inline)
            } else {
                let mut chars = tok[1..].chars();
                let short = chars.next().expect("non-empty short flag");
                let after = chars.as_str();
                let inline = if let Some(v) = after.strip_prefix('=') { Some(v) } else if after.is_empty() { None } else { return Err(CliError::UnknownFlag(tok.clone())); };
                let disp = format!("-{short}");
                let spec = self.flags.iter().find(|f| f.short == Some(short)).ok_or_else(|| CliError::UnknownFlag(disp.clone()))?;
                (spec, disp, inline)
            };
            values.insert(spec.long.clone(), parse_flag_value(spec, &disp, inline, &items, &mut i)?);
            present.insert(spec.long.clone());
        }
        for spec in &self.flags {
            if !values.contains_key(&spec.long) {
                if spec.required { return Err(CliError::MissingRequired(spec.long.clone())); }
                if let Some(def) = &spec.default {
                    values.insert(spec.long.clone(), coerce_scalar(spec.kind, &format!("--{}", spec.long), def)?);
                }
            }
        }
        Ok(CliMatches { values, present, positionals })
    }
}

fn parse_flag_value(spec: &FlagSpec, disp: &str, inline: Option<&str>, items: &[String], cursor: &mut usize) -> Result<FlagValue, CliError> {
    if spec.kind == FlagKind::Bool {
        return inline.map_or(Ok(FlagValue::Bool(true)), |raw| coerce_scalar(FlagKind::Bool, disp, raw));
    }
    let raw = match inline {
        Some(v) => v,
        None => { let next = items.get(*cursor).ok_or_else(|| CliError::MissingValue(disp.to_owned()))?; *cursor += 1; next.as_str() }
    };
    coerce_scalar(spec.kind, disp, raw)
}

fn coerce_scalar(kind: FlagKind, disp: &str, raw: &str) -> Result<FlagValue, CliError> {
    match kind {
        FlagKind::Str => Ok(FlagValue::Str(raw.to_owned())),
        FlagKind::Int => raw.parse::<i64>().map(FlagValue::Int).map_err(|_| CliError::InvalidInt { flag: disp.into(), raw: raw.into() }),
        FlagKind::Bool => match raw {
            "true" | "1" => Ok(FlagValue::Bool(true)),
            "false" | "0" => Ok(FlagValue::Bool(false)),
            _ => Err(CliError::InvalidBool { flag: disp.into(), raw: raw.into() }),
        },
    }
}

/// Panic-free assertion context passed into each test case in [`TestSuite`].
#[derive(Debug, Default)]
pub struct TestCtx { assertions: usize, failures: Vec<String> }

impl TestCtx {
    pub fn check(&mut self, cond: bool, msg: impl Into<String>) {
        self.assertions += 1;
        if !cond { self.failures.push(msg.into()); }
    }
    pub fn check_eq<T: PartialEq + Debug>(&mut self, actual: &T, expected: &T, label: &str) {
        self.assertions += 1;
        if actual != expected { self.failures.push(format!("{label}: got `{actual:?}`, expected `{expected:?}`")); }
    }
    pub fn check_ne<T: PartialEq + Debug>(&mut self, actual: &T, unexpected: &T, label: &str) {
        self.assertions += 1;
        if actual == unexpected { self.failures.push(format!("{label}: unexpectedly equal to `{unexpected:?}`")); }
    }
    pub fn check_err<T: Debug, E>(&mut self, res: &Result<T, E>, label: &str) {
        self.assertions += 1;
        if let Ok(val) = res { self.failures.push(format!("{label}: expected Err, got Ok(`{val:?}`)")); }
    }
    pub fn fail(&mut self, msg: impl Into<String>) { self.assertions += 1; self.failures.push(msg.into()); }
    pub fn assertion_count(&self) -> usize { self.assertions }
}

/// Result record for a single [`TestSuite`] test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCaseResult {
    pub name: String, pub passed: bool, pub assertions: usize, pub duration_us: u64, pub failures: Vec<String>,
}

/// Aggregated deterministic report returned by [`TestSuite::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    pub suite: String, pub passed: usize, pub failed: usize, pub total: usize, pub duration_us: u64, pub cases: Vec<TestCaseResult>,
}

impl TestReport {
    pub fn all_passed(&self) -> bool { self.failed == 0 }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"suite\":");
        write_json_string(&mut out, &self.suite);
        let _ = write!(out, ",\"passed\":{},\"failed\":{},\"total\":{},\"duration_us\":{},\"cases\":[", self.passed, self.failed, self.total, self.duration_us);
        for (i, c) in self.cases.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str("{\"name\":");
            write_json_string(&mut out, &c.name);
            let _ = write!(out, ",\"passed\":{},\"assertions\":{},\"duration_us\":{},\"failures\":[", c.passed, c.assertions, c.duration_us);
            for (j, msg) in c.failures.iter().enumerate() {
                if j > 0 { out.push(','); }
                write_json_string(&mut out, msg);
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }
}

type TestFn = Box<dyn Fn(&mut TestCtx)>;

/// Lightweight `vuro test` runner with pass/fail accounting and JSON report output.
pub struct TestSuite { name: String, cases: Vec<(String, TestFn)> }

impl TestSuite {
    pub fn new(name: impl Into<String>) -> Self { Self { name: name.into(), cases: Vec::new() } }
    pub fn case(mut self, name: impl Into<String>, body: impl Fn(&mut TestCtx) + 'static) -> Self {
        self.cases.push((name.into(), Box::new(body)));
        self
    }

    pub fn run(&self) -> TestReport {
        let t_suite = Instant::now();
        let (mut results, mut passed, mut failed) = (Vec::with_capacity(self.cases.len()), 0usize, 0usize);
        for (name, body) in &self.cases {
            let (mut ctx, t0) = (TestCtx::default(), Instant::now());
            body(&mut ctx);
            let ok = ctx.failures.is_empty();
            if ok { passed += 1; } else { failed += 1; }
            results.push(TestCaseResult { name: name.clone(), passed: ok, assertions: ctx.assertions, duration_us: t0.elapsed().as_micros() as u64, failures: ctx.failures });
        }
        TestReport { suite: self.name.clone(), passed, failed, total: results.len(), duration_us: t_suite.elapsed().as_micros() as u64, cases: results }
    }
}
