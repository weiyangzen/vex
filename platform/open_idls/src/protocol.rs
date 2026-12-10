//! Strongly-typed Rust protocol models, host traits, deterministic binary/JSON wire codecs,
//! and constant-time SHA-256/Ed25519 validators for VURO open WIT specifications.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};

pub const MAX_WIRE_ITEMS: usize = 16_384;
pub const MAX_WIRE_STRING_BYTES: usize = 1 << 20;
pub const MAX_JSON_DEPTH: usize = 32;

const HITL_DOMAIN_TAG: &[u8] = b"VURO-HITL-SIGNED-RECEIPT-V1\0";
const MANIFEST_HASH_TAG: &[u8] = b"VURO-AGENT-CAPABILITY-MANIFEST-V1\0";
const MANIFEST_SIG_TAG: &[u8] = b"VURO-AGENT-CAPABILITY-MANIFEST-SIG-V1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof, TrailingBytes, InvalidDiscriminant(&'static str, u8), InvalidBool(u8),
    InvalidUtf8, LengthLimitExceeded, NonFiniteFloat, JsonSyntax(String), MissingField(&'static str),
}
impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") }
}

pub struct ByteCursor<'a> { buf: &'a [u8], pos: usize }
impl<'a> ByteCursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    pub fn is_empty(&self) -> bool { self.pos >= self.buf.len() }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.buf.len().saturating_sub(self.pos) < n { return Err(CodecError::UnexpectedEof); }
        let s = &self.buf[self.pos..self.pos + n]; self.pos += n; Ok(s)
    }
    pub fn read_u8(&mut self) -> Result<u8, CodecError> { Ok(self.take(1)?[0]) }
    pub fn read_u16(&mut self) -> Result<u16, CodecError> { let s = self.take(2)?; Ok(u16::from_le_bytes([s[0], s[1]])) }
    pub fn read_u32(&mut self) -> Result<u32, CodecError> { let s = self.take(4)?; Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]])) }
    pub fn read_u64(&mut self) -> Result<u64, CodecError> { let mut b = [0u8; 8]; b.copy_from_slice(self.take(8)?); Ok(u64::from_le_bytes(b)) }
}

pub trait WireCodec: Sized {
    fn encode_binary(&self, out: &mut Vec<u8>);
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError>;
    fn to_json_value(&self) -> JsonVal;
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError>;
    fn to_binary_vec(&self) -> Vec<u8> { let mut out = Vec::new(); self.encode_binary(&mut out); out }
    fn from_binary_slice(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut cur = ByteCursor::new(bytes);
        let val = Self::decode_binary(&mut cur)?;
        if cur.is_empty() { Ok(val) } else { Err(CodecError::TrailingBytes) }
    }
    fn encode_json(&self) -> String { let mut s = String::new(); self.to_json_value().write_canonical(&mut s); s }
    fn decode_json(src: &str) -> Result<Self, CodecError> { Self::from_json_value(&JsonVal::parse(src)?) }
}

impl WireCodec for bool {
    fn encode_binary(&self, out: &mut Vec<u8>) { out.push(u8::from(*self)); }
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> { match cur.read_u8()? { 0 => Ok(false), 1 => Ok(true), b => Err(CodecError::InvalidBool(b)) } }
    fn to_json_value(&self) -> JsonVal { JsonVal::Bool(*self) }
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { v.as_bool() }
}

macro_rules! impl_uint_wire {
    ($( $ty:ty : $read_fn:ident ),+ $(,)?) => { $(
        impl WireCodec for $ty {
            fn encode_binary(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.to_le_bytes()); }
            fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> { cur.$read_fn() }
            fn to_json_value(&self) -> JsonVal { JsonVal::UInt(*self as u64) }
            fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { <$ty>::try_from(v.as_u64()?).map_err(|_| CodecError::JsonSyntax("uint overflow".into())) }
        }
    )+ };
}
impl_uint_wire!(u8: read_u8, u16: read_u16, u32: read_u32, u64: read_u64);

impl WireCodec for f32 {
    fn encode_binary(&self, out: &mut Vec<u8>) {
        let bits = if self.is_nan() { 0x7fc0_0000 } else if *self == 0.0 { 0 } else { self.to_bits() };
        out.extend_from_slice(&bits.to_le_bytes());
    }
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> {
        let v = f32::from_bits(cur.read_u32()?);
        if v.is_finite() { Ok(if v == 0.0 { 0.0 } else { v }) } else { Err(CodecError::NonFiniteFloat) }
    }
    fn to_json_value(&self) -> JsonVal { JsonVal::Num(if *self == 0.0 { 0.0 } else { *self as f64 }) }
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { v.as_f32() }
}

impl WireCodec for String {
    fn encode_binary(&self, out: &mut Vec<u8>) { (self.len() as u32).encode_binary(out); out.extend_from_slice(self.as_bytes()); }
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> {
        let len = cur.read_u32()? as usize;
        if len > MAX_WIRE_STRING_BYTES { return Err(CodecError::LengthLimitExceeded); }
        String::from_utf8(cur.take(len)?.to_vec()).map_err(|_| CodecError::InvalidUtf8)
    }
    fn to_json_value(&self) -> JsonVal { JsonVal::Str(self.clone()) }
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { v.as_str() }
}

impl<T: WireCodec> WireCodec for Option<T> {
    fn encode_binary(&self, out: &mut Vec<u8>) { match self { Some(v) => { out.push(1); v.encode_binary(out); } None => out.push(0) } }
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> { if bool::decode_binary(cur)? { Ok(Some(T::decode_binary(cur)?)) } else { Ok(None) } }
    fn to_json_value(&self) -> JsonVal { self.as_ref().map_or(JsonVal::Null, WireCodec::to_json_value) }
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { match v { JsonVal::Null => Ok(None), other => Ok(Some(T::from_json_value(other)?)) } }
}

impl<T: WireCodec> WireCodec for Vec<T> {
    fn encode_binary(&self, out: &mut Vec<u8>) { (self.len() as u32).encode_binary(out); for it in self { it.encode_binary(out); } }
    fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> {
        let n = cur.read_u32()? as usize;
        if n > MAX_WIRE_ITEMS { return Err(CodecError::LengthLimitExceeded); }
        (0..n).map(|_| T::decode_binary(cur)).collect()
    }
    fn to_json_value(&self) -> JsonVal { JsonVal::Arr(self.iter().map(WireCodec::to_json_value).collect()) }
    fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> {
        let JsonVal::Arr(items) = v else { return Err(CodecError::JsonSyntax("expected array".into())); };
        if items.len() > MAX_WIRE_ITEMS { return Err(CodecError::LengthLimitExceeded); }
        items.iter().map(T::from_json_value).collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal { Null, Bool(bool), Num(f64), UInt(u64), Str(String), Arr(Vec<JsonVal>), Obj(Vec<(String, JsonVal)>) }

impl JsonVal {
    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::UInt(n) => out.push_str(&n.to_string()),
            Self::Num(x) => out.push_str(&format!("{}", if *x == 0.0 { 0.0 } else { *x })),
            Self::Str(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
                        c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)), c => out.push(c),
                    }
                }
                out.push('"');
            }
            Self::Arr(items) => { out.push('['); for (i, it) in items.iter().enumerate() { if i > 0 { out.push(','); } it.write_canonical(out); } out.push(']'); }
            Self::Obj(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() { if i > 0 { out.push(','); } Self::Str(k.clone()).write_canonical(out); out.push(':'); v.write_canonical(out); }
                out.push('}');
            }
        }
    }

    pub fn parse(src: &str) -> Result<Self, CodecError> {
        struct P<'a> { b: &'a [u8], i: usize }
        impl<'a> P<'a> {
            fn ws(&mut self) { while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') { self.i += 1; } }
            fn val(&mut self, depth: usize) -> Result<JsonVal, CodecError> {
                if depth > MAX_JSON_DEPTH { return Err(CodecError::LengthLimitExceeded); }
                self.ws();
                let Some(&c) = self.b.get(self.i) else { return Err(CodecError::UnexpectedEof); };
                match c {
                    b'n' if self.b[self.i..].starts_with(b"null") => { self.i += 4; Ok(JsonVal::Null) }
                    b't' if self.b[self.i..].starts_with(b"true") => { self.i += 4; Ok(JsonVal::Bool(true)) }
                    b'f' if self.b[self.i..].starts_with(b"false") => { self.i += 5; Ok(JsonVal::Bool(false)) }
                    b'"' => Ok(JsonVal::Str(self.string()?)),
                    b'[' => {
                        self.i += 1; self.ws();
                        let mut arr = Vec::new();
                        if self.b.get(self.i) == Some(&b']') { self.i += 1; return Ok(JsonVal::Arr(arr)); }
                        loop {
                            if arr.len() >= MAX_WIRE_ITEMS { return Err(CodecError::LengthLimitExceeded); }
                            arr.push(self.val(depth + 1)?); self.ws();
                            match self.b.get(self.i) {
                                Some(&b',') => self.i += 1, Some(&b']') => { self.i += 1; break; }
                                _ => return Err(CodecError::JsonSyntax("expected ',' or ']'".into())),
                            }
                        }
                        Ok(JsonVal::Arr(arr))
                    }
                    b'{' => {
                        self.i += 1; self.ws();
                        let mut obj = Vec::new();
                        if self.b.get(self.i) == Some(&b'}') { self.i += 1; return Ok(JsonVal::Obj(obj)); }
                        loop {
                            self.ws();
                            if self.b.get(self.i) != Some(&b'"') { return Err(CodecError::JsonSyntax("expected key".into())); }
                            let k = self.string()?; self.ws();
                            if self.b.get(self.i) != Some(&b':') { return Err(CodecError::JsonSyntax("expected ':'".into())); }
                            self.i += 1; obj.push((k, self.val(depth + 1)?)); self.ws();
                            match self.b.get(self.i) {
                                Some(&b',') => self.i += 1, Some(&b'}') => { self.i += 1; break; }
                                _ => return Err(CodecError::JsonSyntax("expected ',' or '}'".into())),
                            }
                        }
                        Ok(JsonVal::Obj(obj))
                    }
                    b'-' | b'0'..=b'9' => {
                        let start = self.i;
                        if self.b[self.i] == b'-' { self.i += 1; }
                        let mut is_float = false;
                        while let Some(&d) = self.b.get(self.i) {
                            if d.is_ascii_digit() { self.i += 1; }
                            else if matches!(d, b'.' | b'e' | b'E' | b'+' | b'-') { is_float = true; self.i += 1; }
                            else { break; }
                        }
                        let raw = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| CodecError::InvalidUtf8)?;
                        if !is_float && !raw.starts_with('-') {
                            Ok(JsonVal::UInt(raw.parse::<u64>().map_err(|_| CodecError::JsonSyntax("bad uint".into()))?))
                        } else {
                            let f = raw.parse::<f64>().map_err(|_| CodecError::JsonSyntax("bad float".into()))?;
                            if !f.is_finite() { return Err(CodecError::NonFiniteFloat); }
                            Ok(JsonVal::Num(f))
                        }
                    }
                    _ => Err(CodecError::JsonSyntax(format!("unexpected 0x{c:02x}"))),
                }
            }
            fn string(&mut self) -> Result<String, CodecError> {
                self.i += 1;
                let mut bytes = Vec::new();
                while self.i < self.b.len() {
                    let c = self.b[self.i]; self.i += 1;
                    if c == b'"' { return String::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8); }
                    if c < 0x20 { return Err(CodecError::JsonSyntax("control char".into())); }
                    if c != b'\\' { bytes.push(c); continue; }
                    let Some(&esc) = self.b.get(self.i) else { return Err(CodecError::UnexpectedEof); };
                    self.i += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => bytes.push(esc),
                        b'b' => bytes.push(0x08), b'f' => bytes.push(0x0c), b'n' => bytes.push(b'\n'), b'r' => bytes.push(b'\r'), b't' => bytes.push(b'\t'),
                        b'u' => {
                            if self.i + 4 > self.b.len() { return Err(CodecError::UnexpectedEof); }
                            let hex = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| CodecError::InvalidUtf8)?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| CodecError::JsonSyntax("bad \\u".into()))?;
                            self.i += 4;
                            let ch = char::from_u32(cp).ok_or_else(|| CodecError::JsonSyntax("surrogate".into()))?;
                            let mut tmp = [0u8; 4]; bytes.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        }
                        _ => return Err(CodecError::JsonSyntax("bad escape".into())),
                    }
                }
                Err(CodecError::UnexpectedEof)
            }
        }
        let mut p = P { b: src.as_bytes(), i: 0 };
        let v = p.val(0)?; p.ws();
        if p.i != p.b.len() { return Err(CodecError::TrailingBytes); }
        Ok(v)
    }

    pub fn obj_map(&self) -> Result<BTreeMap<&str, &JsonVal>, CodecError> {
        let Self::Obj(entries) = self else { return Err(CodecError::JsonSyntax("expected object".into())); };
        Ok(entries.iter().map(|(k, v)| (k.as_str(), v)).collect())
    }
    pub fn req<'a>(m: &BTreeMap<&'a str, &'a JsonVal>, key: &'static str) -> Result<&'a JsonVal, CodecError> {
        m.get(key).copied().ok_or(CodecError::MissingField(key))
    }
    fn as_u64(&self) -> Result<u64, CodecError> {
        match *self {
            Self::UInt(u) => Ok(u),
            Self::Num(f) if f >= 0.0 && f.fract() == 0.0 && f <= (u64::MAX as f64) => Ok(f as u64),
            _ => Err(CodecError::JsonSyntax("expected u64".into())),
        }
    }
    fn as_f32(&self) -> Result<f32, CodecError> {
        let f = match *self { Self::UInt(u) => u as f32, Self::Num(n) => n as f32, _ => return Err(CodecError::JsonSyntax("expected f32".into())) };
        if !f.is_finite() { return Err(CodecError::NonFiniteFloat); }
        Ok(if f == 0.0 { 0.0 } else { f })
    }
    fn as_bool(&self) -> Result<bool, CodecError> { if let Self::Bool(b) = *self { Ok(b) } else { Err(CodecError::JsonSyntax("expected bool".into())) } }
    fn as_str(&self) -> Result<String, CodecError> { if let Self::Str(s) = self { Ok(s.clone()) } else { Err(CodecError::JsonSyntax("expected string".into())) } }
}

macro_rules! wit_enum {
    ($name:ident, $label:literal, $( $variant:ident = $val:literal => $kebab:literal ),+ $(,)?) => {
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $( $variant = $val ),+ }
        impl $name {
            pub fn from_u8(v: u8) -> Result<Self, CodecError> { match v { $( $val => Ok(Self::$variant), )+ _ => Err(CodecError::InvalidDiscriminant($label, v)) } }
            pub fn as_str(self) -> &'static str { match self { $( Self::$variant => $kebab ),+ } }
            pub fn from_kebab(s: &str) -> Result<Self, CodecError> { match s { $( $kebab => Ok(Self::$variant), )+ _ => Err(CodecError::JsonSyntax(format!("invalid {}: {s}", $label))) } }
        }
        impl WireCodec for $name {
            fn encode_binary(&self, out: &mut Vec<u8>) { out.push(*self as u8); }
            fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> { Self::from_u8(cur.read_u8()?) }
            fn to_json_value(&self) -> JsonVal { JsonVal::Str(self.as_str().into()) }
            fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> { Self::from_kebab(&v.as_str()?) }
        }
    };
}

macro_rules! wit_record {
    ($name:ident { $( $field:ident : $ty:ty => $json_key:literal ),+ $(,)? }) => {
        #[derive(Debug, Clone, PartialEq)]
        pub struct $name { $( pub $field: $ty ),+ }
        impl WireCodec for $name {
            fn encode_binary(&self, out: &mut Vec<u8>) { $( self.$field.encode_binary(out); )+ }
            fn decode_binary(cur: &mut ByteCursor<'_>) -> Result<Self, CodecError> { Ok(Self { $( $field: <$ty as WireCodec>::decode_binary(cur)? ),+ }) }
            fn to_json_value(&self) -> JsonVal { JsonVal::Obj(vec![ $( ($json_key.into(), self.$field.to_json_value()) ),+ ]) }
            fn from_json_value(v: &JsonVal) -> Result<Self, CodecError> {
                let m = v.obj_map()?;
                Ok(Self { $( $field: <$ty as WireCodec>::from_json_value(JsonVal::req(&m, $json_key)?)? ),+ })
            }
        }
    };
}

// === 1. SemanticMembrane.wit ===
wit_enum!(TaintLabel, "taint-label",
    TrustedSystem = 0 => "trusted-system", AuthenticatedUser = 1 => "authenticated-user",
    VerifiedPartner = 2 => "verified-partner", ExternalUntrusted = 3 => "external-untrusted", QuarantinedPayload = 4 => "quarantined-payload");
wit_enum!(ActionOp, "action-op",
    Focus = 0 => "focus", Activate = 1 => "activate", SetValue = 2 => "set-value",
    SelectRange = 3 => "select-range", ScrollDelta = 4 => "scroll-delta", Dismiss = 5 => "dismiss");
wit_enum!(DispatchStatus, "dispatch-status",
    Applied = 0 => "applied", RejectedTaintEscalation = 1 => "rejected-taint-escalation",
    RejectedStaleRevision = 2 => "rejected-stale-revision", NodeNotFound = 3 => "node-not-found", HitlReceiptRequired = 4 => "hitl-receipt-required");

wit_record!(RectF32 { x: f32 => "x", y: f32 => "y", width: f32 => "width", height: f32 => "height" });
wit_record!(SemanticNode {
    node_id: u64 => "node-id", parent_id: Option<u64> => "parent-id", role: String => "role",
    label: String => "label", value_preview: Option<String> => "value-preview", bounds: RectF32 => "bounds",
    taint: TaintLabel => "taint", interactive: bool => "interactive", focused: bool => "focused", revision: u64 => "revision",
});
wit_record!(SemanticDiff {
    base_revision: u64 => "base-revision", next_revision: u64 => "next-revision",
    upserted: Vec<SemanticNode> => "upserted", removed_ids: Vec<u64> => "removed-ids",
    focus_node_id: Option<u64> => "focus-node-id", max_taint: TaintLabel => "max-taint",
});
wit_record!(ActionIntent {
    intent_id: String => "intent-id", target_node_id: u64 => "target-node-id", expected_revision: u64 => "expected-revision",
    op: ActionOp => "op", text_payload: Option<String> => "text-payload", dx: f32 => "dx", dy: f32 => "dy",
    caller_taint: TaintLabel => "caller-taint", hitl_receipt_nonce: Option<Vec<u8>> => "hitl-receipt-nonce",
});
wit_record!(ActionResult {
    status: DispatchStatus => "status", applied_revision: u64 => "applied-revision",
    resulting_taint: TaintLabel => "resulting-taint", diagnostic: String => "diagnostic",
});

pub trait SemanticMembraneHost {
    fn snapshot_diff(&self, since_revision: u64) -> SemanticDiff;
    fn dispatch_action(&mut self, intent: &ActionIntent) -> ActionResult;
}

#[derive(Debug, Clone, Default)]
pub struct SemanticMembraneState { pub revision: u64, pub nodes: BTreeMap<u64, SemanticNode>, pub focus_node_id: Option<u64> }

impl SemanticMembraneState {
    pub fn new(initial_revision: u64) -> Self { Self { revision: initial_revision, nodes: BTreeMap::new(), focus_node_id: None } }
    pub fn upsert_node(&mut self, mut node: SemanticNode) {
        self.revision += 1; node.revision = self.revision;
        if node.focused { self.focus_node_id = Some(node.node_id); }
        self.nodes.insert(node.node_id, node);
    }
}

impl SemanticMembraneHost for SemanticMembraneState {
    fn snapshot_diff(&self, since_revision: u64) -> SemanticDiff {
        let upserted = self.nodes.values().filter(|n| n.revision > since_revision).cloned().collect();
        let max_taint = self.nodes.values().map(|n| n.taint).max().unwrap_or(TaintLabel::TrustedSystem);
        SemanticDiff { base_revision: since_revision, next_revision: self.revision, upserted, removed_ids: Vec::new(), focus_node_id: self.focus_node_id, max_taint }
    }
    fn dispatch_action(&mut self, intent: &ActionIntent) -> ActionResult {
        if intent.expected_revision != self.revision {
            return ActionResult { status: DispatchStatus::RejectedStaleRevision, applied_revision: self.revision, resulting_taint: intent.caller_taint, diagnostic: "stale revision".into() };
        }
        let Some(node) = self.nodes.get_mut(&intent.target_node_id) else {
            return ActionResult { status: DispatchStatus::NodeNotFound, applied_revision: self.revision, resulting_taint: intent.caller_taint, diagnostic: "node not found".into() };
        };
        let (joined, mutating) = (intent.caller_taint.max(node.taint), matches!(intent.op, ActionOp::Activate | ActionOp::SetValue));
        if mutating && intent.caller_taint >= TaintLabel::QuarantinedPayload {
            return ActionResult { status: DispatchStatus::RejectedTaintEscalation, applied_revision: self.revision, resulting_taint: joined, diagnostic: "quarantined mutation forbidden".into() };
        }
        if mutating && joined >= TaintLabel::ExternalUntrusted && intent.hitl_receipt_nonce.is_none() {
            return ActionResult { status: DispatchStatus::HitlReceiptRequired, applied_revision: self.revision, resulting_taint: joined, diagnostic: "HITL receipt required".into() };
        }
        self.revision += 1; node.revision = self.revision; node.taint = joined;
        if matches!(intent.op, ActionOp::Focus | ActionOp::Activate) { node.focused = true; self.focus_node_id = Some(node.node_id); }
        if intent.op == ActionOp::SetValue { node.value_preview = intent.text_payload.clone(); }
        ActionResult { status: DispatchStatus::Applied, applied_revision: self.revision, resulting_taint: joined, diagnostic: "ok".into() }
    }
}

// === 2. HitlSignedReceipt.wit ===
wit_enum!(AuthenticatorKind, "authenticator-kind",
    HardwareSecurityKey = 0 => "hardware-security-key", PlatformBiometric = 1 => "platform-biometric",
    SecureEnclavePin = 2 => "secure-enclave-pin", ThresholdCosigner = 3 => "threshold-cosigner");
wit_enum!(RiskTier, "risk-tier", Low = 0 => "low", Elevated = 1 => "elevated", Critical = 2 => "critical", Irreversible = 3 => "irreversible");
wit_enum!(VerifyError, "verify-error",
    InvalidFrame = 0 => "invalid-frame", UntrustedSigner = 1 => "untrusted-signer",
    AuthenticatorInsufficient = 2 => "authenticator-insufficient", ExpiredReceipt = 3 => "expired-receipt",
    ClockSkewFuture = 4 => "clock-skew-future", NonceReplayed = 5 => "nonce-replayed",
    PayloadSha256Mismatch = 6 => "payload-sha256-mismatch", InvalidEd25519Signature = 7 => "invalid-ed25519-signature");

wit_record!(HitlProposal {
    proposal_id: String => "proposal-id", capability_scope: String => "capability-scope", action_summary: String => "action-summary",
    risk: RiskTier => "risk", payload_sha256: Vec<u8> => "payload-sha256", issued_at_ms: u64 => "issued-at-ms", expires_at_ms: u64 => "expires-at-ms",
});
wit_record!(HitlSignedReceipt {
    proposal: HitlProposal => "proposal", authenticator: AuthenticatorKind => "authenticator",
    signer_pubkey: Vec<u8> => "signer-pubkey", nonce: Vec<u8> => "nonce", signed_at_ms: u64 => "signed-at-ms", ed25519_signature: Vec<u8> => "ed25519-signature",
});

pub trait HitlSignedReceiptHost {
    fn verify_and_consume(&mut self, receipt: &HitlSignedReceipt, expected_payload_sha256: &[u8], now_unix_ms: u64) -> Result<HitlProposal, VerifyError>;
}

pub fn hitl_signing_preimage(proposal: &HitlProposal, auth: AuthenticatorKind, signer_pubkey: &[u8], nonce: &[u8], signed_at_ms: u64) -> Vec<u8> {
    let mut pre = Vec::with_capacity(256);
    pre.extend_from_slice(HITL_DOMAIN_TAG);
    proposal.encode_binary(&mut pre); auth.encode_binary(&mut pre);
    (signer_pubkey.len() as u32).encode_binary(&mut pre); pre.extend_from_slice(signer_pubkey);
    (nonce.len() as u32).encode_binary(&mut pre); pre.extend_from_slice(nonce);
    signed_at_ms.encode_binary(&mut pre);
    pre
}

pub fn sign_hitl_receipt(seed: &[u8; 32], proposal: HitlProposal, authenticator: AuthenticatorKind, nonce: Vec<u8>, signed_at_ms: u64) -> HitlSignedReceipt {
    let pubkey = ed25519_public_key(seed);
    let sig = ed25519_sign(seed, &hitl_signing_preimage(&proposal, authenticator, &pubkey, &nonce, signed_at_ms));
    HitlSignedReceipt { proposal, authenticator, signer_pubkey: pubkey.to_vec(), nonce, signed_at_ms, ed25519_signature: sig.to_vec() }
}

#[derive(Debug, Clone)]
pub struct HitlVerifier {
    trusted_signers: Vec<[u8; 32]>,
    consumed_nonces: BTreeSet<([u8; 32], Vec<u8>)>,
    consumed_proposals: BTreeSet<String>,
    pub max_clock_skew_ms: u64,
}
impl HitlVerifier {
    pub fn new(trusted_signers: Vec<[u8; 32]>) -> Self {
        Self { trusted_signers, consumed_nonces: BTreeSet::new(), consumed_proposals: BTreeSet::new(), max_clock_skew_ms: 30_000 }
    }
    pub fn consumed_nonce_count(&self) -> usize { self.consumed_nonces.len() }
}

impl HitlSignedReceiptHost for HitlVerifier {
    fn verify_and_consume(&mut self, receipt: &HitlSignedReceipt, expected_payload_sha256: &[u8], now_unix_ms: u64) -> Result<HitlProposal, VerifyError> {
        let p = &receipt.proposal;
        if p.proposal_id.is_empty() || p.capability_scope.is_empty() || p.payload_sha256.len() != 32
            || expected_payload_sha256.len() != 32 || receipt.signer_pubkey.len() != 32
            || receipt.nonce.len() < 16 || receipt.nonce.len() > 64 || receipt.ed25519_signature.len() != 64 || p.expires_at_ms <= p.issued_at_ms
        { return Err(VerifyError::InvalidFrame); }
        if !ct_eq(&p.payload_sha256, expected_payload_sha256) { return Err(VerifyError::PayloadSha256Mismatch); }
        let mut pubkey = [0u8; 32]; pubkey.copy_from_slice(&receipt.signer_pubkey);
        if !self.trusted_signers.iter().fold(false, |acc, k| acc | ct_eq(k, &pubkey)) { return Err(VerifyError::UntrustedSigner); }
        let auth_ok = match p.risk {
            RiskTier::Low | RiskTier::Elevated => true,
            RiskTier::Critical => !matches!(receipt.authenticator, AuthenticatorKind::SecureEnclavePin),
            RiskTier::Irreversible => matches!(receipt.authenticator, AuthenticatorKind::HardwareSecurityKey | AuthenticatorKind::ThresholdCosigner),
        };
        if !auth_ok { return Err(VerifyError::AuthenticatorInsufficient); }
        if now_unix_ms > p.expires_at_ms { return Err(VerifyError::ExpiredReceipt); }
        if receipt.signed_at_ms < p.issued_at_ms || receipt.signed_at_ms > now_unix_ms.saturating_add(self.max_clock_skew_ms) {
            return Err(VerifyError::ClockSkewFuture);
        }
        let mut sig = [0u8; 64]; sig.copy_from_slice(&receipt.ed25519_signature);
        if !ed25519_verify(&pubkey, &hitl_signing_preimage(p, receipt.authenticator, &pubkey, &receipt.nonce, receipt.signed_at_ms), &sig) {
            return Err(VerifyError::InvalidEd25519Signature);
        }
        let nonce_key = (pubkey, receipt.nonce.clone());
        if self.consumed_nonces.contains(&nonce_key) || self.consumed_proposals.contains(&p.proposal_id) {
            return Err(VerifyError::NonceReplayed);
        }
        self.consumed_nonces.insert(nonce_key); self.consumed_proposals.insert(p.proposal_id.clone());
        Ok(p.clone())
    }
}

// === 3. AgentCapabilityManifest.wit ===
wit_enum!(LlmRole, "llm-role",
    QuarantinedReader = 0 => "quarantined-reader", PlannerDrafter = 1 => "planner-drafter",
    VerifiedExecutor = 2 => "verified-executor", HitlSupervisor = 3 => "hitl-supervisor");
wit_enum!(ScopePermission, "scope-permission", ReadOnly = 0 => "read-only", AppendOnly = 1 => "append-only", ReadWrite = 2 => "read-write", Execute = 3 => "execute");
wit_enum!(EgressUrlPolicy, "egress-url-policy", StaticExact = 0 => "static-exact", PinnedPrefix = 1 => "pinned-prefix", DynamicTaintedUrl = 2 => "dynamic-tainted-url");
wit_enum!(ManifestError, "manifest-error",
    InvalidFrame = 0 => "invalid-frame", ExpiredManifest = 1 => "expired-manifest", UntrustedIssuer = 2 => "untrusted-issuer",
    ManifestSha256Mismatch = 3 => "manifest-sha256-mismatch", InvalidEd25519Signature = 4 => "invalid-ed25519-signature",
    QuarantinedWriteForbidden = 5 => "quarantined-write-forbidden", QuarantinedEgressForbidden = 6 => "quarantined-egress-forbidden",
    DynamicTaintedEgressForbidden = 7 => "dynamic-tainted-egress-forbidden", UnapprovedTaintedWrite = 8 => "unapproved-tainted-write", InvalidQuota = 9 => "invalid-quota");

wit_record!(ResourceScope {
    scope_ns: String => "scope-ns", path_pattern: String => "path-pattern",
    permission: ScopePermission => "permission", max_input_taint: u8 => "max-input-taint", requires_hitl: bool => "requires-hitl",
});
wit_record!(EgressRule {
    host_pattern: String => "host-pattern", port: u16 => "port", tls_required: bool => "tls-required",
    url_policy: EgressUrlPolicy => "url-policy", max_response_bytes: u64 => "max-response-bytes",
});
wit_record!(ResourceQuota {
    max_wall_ms: u64 => "max-wall-ms", max_cpu_ms: u64 => "max-cpu-ms",
    max_memory_bytes: u64 => "max-memory-bytes", max_tool_calls: u32 => "max-tool-calls", max_egress_bytes: u64 => "max-egress-bytes",
});
wit_record!(CapabilityManifest {
    manifest_id: String => "manifest-id", agent_id: String => "agent-id", role: LlmRole => "role",
    issued_at_ms: u64 => "issued-at-ms", expires_at_ms: u64 => "expires-at-ms",
    scopes: Vec<ResourceScope> => "scopes", egress_rules: Vec<EgressRule> => "egress-rules", quota: ResourceQuota => "quota",
    issuer_pubkey: Vec<u8> => "issuer-pubkey", manifest_sha256: Vec<u8> => "manifest-sha256", ed25519_signature: Vec<u8> => "ed25519-signature",
});

pub trait AgentCapabilityManifestHost {
    fn validate_manifest(&self, manifest: &CapabilityManifest, now_unix_ms: u64) -> Result<bool, ManifestError>;
}

impl CapabilityManifest {
    pub fn compute_body_sha256(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(MANIFEST_HASH_TAG);
        self.manifest_id.encode_binary(&mut pre); self.agent_id.encode_binary(&mut pre); self.role.encode_binary(&mut pre);
        self.issued_at_ms.encode_binary(&mut pre); self.expires_at_ms.encode_binary(&mut pre);
        self.scopes.encode_binary(&mut pre); self.egress_rules.encode_binary(&mut pre);
        self.quota.encode_binary(&mut pre); self.issuer_pubkey.encode_binary(&mut pre);
        sha256(&pre)
    }
}

pub fn sign_capability_manifest(seed: &[u8; 32], mut manifest: CapabilityManifest) -> CapabilityManifest {
    manifest.issuer_pubkey = ed25519_public_key(seed).to_vec();
    let digest = manifest.compute_body_sha256();
    manifest.manifest_sha256 = digest.to_vec();
    let mut sig_msg = Vec::with_capacity(MANIFEST_SIG_TAG.len() + 32);
    sig_msg.extend_from_slice(MANIFEST_SIG_TAG); sig_msg.extend_from_slice(&digest);
    manifest.ed25519_signature = ed25519_sign(seed, &sig_msg).to_vec();
    manifest
}

#[derive(Debug, Clone, Default)]
pub struct ManifestValidator { pub trusted_issuers: Vec<[u8; 32]> }
impl ManifestValidator { pub fn new(trusted_issuers: Vec<[u8; 32]>) -> Self { Self { trusted_issuers } } }
impl AgentCapabilityManifestHost for ManifestValidator {
    fn validate_manifest(&self, manifest: &CapabilityManifest, now_unix_ms: u64) -> Result<bool, ManifestError> {
        validate_capability_manifest(manifest, if self.trusted_issuers.is_empty() { None } else { Some(&self.trusted_issuers) }, now_unix_ms)
    }
}

pub fn validate_capability_manifest(manifest: &CapabilityManifest, trusted_issuers: Option<&[[u8; 32]]>, now_unix_ms: u64) -> Result<bool, ManifestError> {
    if manifest.manifest_id.is_empty() || manifest.agent_id.is_empty() || manifest.issuer_pubkey.len() != 32
        || manifest.manifest_sha256.len() != 32 || manifest.ed25519_signature.len() != 64 || manifest.expires_at_ms <= manifest.issued_at_ms
    { return Err(ManifestError::InvalidFrame); }
    let expected_sha = manifest.compute_body_sha256();
    if !ct_eq(&expected_sha, &manifest.manifest_sha256) { return Err(ManifestError::ManifestSha256Mismatch); }
    let mut pubkey = [0u8; 32]; pubkey.copy_from_slice(&manifest.issuer_pubkey);
    if let Some(allow) = trusted_issuers {
        if !allow.iter().fold(false, |acc, k| acc | ct_eq(k, &pubkey)) { return Err(ManifestError::UntrustedIssuer); }
    }
    let mut sig = [0u8; 64]; sig.copy_from_slice(&manifest.ed25519_signature);
    let mut sig_msg = Vec::with_capacity(MANIFEST_SIG_TAG.len() + 32);
    sig_msg.extend_from_slice(MANIFEST_SIG_TAG); sig_msg.extend_from_slice(&expected_sha);
    if !ed25519_verify(&pubkey, &sig_msg, &sig) { return Err(ManifestError::InvalidEd25519Signature); }
    if now_unix_ms > manifest.expires_at_ms { return Err(ManifestError::ExpiredManifest); }
    let q = &manifest.quota;
    if q.max_wall_ms == 0 || q.max_cpu_ms == 0 || q.max_memory_bytes == 0 || q.max_memory_bytes > (16u64 << 30) || q.max_tool_calls == 0 {
        return Err(ManifestError::InvalidQuota);
    }
    for scope in &manifest.scopes {
        if scope.scope_ns.is_empty() || scope.path_pattern.is_empty() { return Err(ManifestError::InvalidFrame); }
        if manifest.role == LlmRole::QuarantinedReader && scope.permission != ScopePermission::ReadOnly {
            return Err(ManifestError::QuarantinedWriteForbidden);
        }
        if manifest.role == LlmRole::PlannerDrafter && scope.permission == ScopePermission::Execute {
            return Err(ManifestError::QuarantinedWriteForbidden);
        }
        if scope.permission != ScopePermission::ReadOnly && scope.max_input_taint >= (TaintLabel::ExternalUntrusted as u8) && !scope.requires_hitl {
            return Err(ManifestError::UnapprovedTaintedWrite);
        }
    }
    for rule in &manifest.egress_rules {
        if rule.host_pattern.is_empty() || rule.port == 0 || !rule.tls_required { return Err(ManifestError::InvalidFrame); }
        if rule.url_policy == EgressUrlPolicy::DynamicTaintedUrl && manifest.role != LlmRole::HitlSupervisor {
            return Err(ManifestError::DynamicTaintedEgressForbidden);
        }
        if manifest.role == LlmRole::QuarantinedReader { return Err(ManifestError::QuarantinedEgressForbidden); }
    }
    Ok(true)
}
