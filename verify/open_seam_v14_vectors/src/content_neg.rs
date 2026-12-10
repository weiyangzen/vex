// SPDX-License-Identifier: Apache-2.0
//! HTTP Content-Negotiation, security-header, SRI `sha384-<base64>`, and anti-downgrade
//! `Strict-Vuro-Mode: sovereign` parser and evaluator frozen for Vuro open-seam `v1.4.0`.

use std::fmt;
use vuro_pkg_vrb::crypto::{format_sri_sha384, parse_sri_sha384, verify_sri_sha384, SRI_SHA384_PREFIX};

pub const MIME_VRB_BINARY: &str = "application/vnd.vuro.vrb";
pub const MIME_VURO_SOURCE: &str = "application/vuro";
pub const MIME_HTML: &str = "text/html";
pub const MIME_TEXT_JS: &str = "text/javascript";
pub const MIME_APP_JS: &str = "application/javascript";
pub const HEADER_VARY: &str = "Vary";
pub const HEADER_NOSNIFF: &str = "X-Content-Type-Options";
pub const HEADER_STRICT_VURO_MODE: &str = "Strict-Vuro-Mode";
pub const STRICT_MODE_TOKEN: &str = "sovereign";
/// RFC 4648 standard base64 length of a 48-byte SHA-384 digest (`48 / 3 * 4 = 64`).
pub const SRI_SHA384_B64_LEN: usize = 64;
/// Total canonical length of `sha384-<64 base64 chars>`.
pub const SRI_SHA384_TOTAL_LEN: usize = SRI_SHA384_PREFIX.len() + SRI_SHA384_B64_LEN;
pub const DEFAULT_OFFERED_MIMES: [&str; 4] = [MIME_VRB_BINARY, MIME_VURO_SOURCE, MIME_HTML, MIME_TEXT_JS];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentNegError {
    EmptyAccept, InvalidMediaRange(String), InvalidQValue(String), InvalidParameter(String),
    NotAcceptable, HeaderInjection(String), MissingContentType, DuplicateContentType,
    MissingVaryAccept, MissingNoSniff, InvalidStrictVuroMode(String),
    SovereignDowngradeRejected { content_type: String },
    MissingSri, InvalidSri(String), SriMismatch,
}
impl fmt::Display for ContentNegError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for ContentNegError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRange { pub ty: String, pub subtype: String, pub q_milli: u16, pub param_count: usize }
impl MediaRange {
    pub fn specificity(&self) -> u8 {
        match (self.ty.as_str(), self.subtype.as_str()) { ("*", "*") => 0, (_, "*") => 1, _ => 2 }
    }
    pub fn matches(&self, ty: &str, subtype: &str) -> bool {
        (self.ty == "*" || self.ty == ty) && (self.subtype == "*" || self.subtype == subtype)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiatedKind { VrbBinary, VuroSource, HtmlFallback, JsFallback, Other(String) }
impl NegotiatedKind {
    pub fn from_mime(mime: &str) -> Self {
        match mime {
            MIME_VRB_BINARY => Self::VrbBinary,
            MIME_VURO_SOURCE => Self::VuroSource,
            MIME_HTML => Self::HtmlFallback,
            MIME_TEXT_JS | MIME_APP_JS | "application/ecmascript" | "text/ecmascript" | "application/x-javascript" => Self::JsFallback,
            other => Self::Other(other.to_string()),
        }
    }
    pub const fn is_vuro(&self) -> bool { matches!(self, Self::VrbBinary | Self::VuroSource) }
    pub const fn is_downgrade_target(&self) -> bool { matches!(self, Self::JsFallback | Self::HtmlFallback) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictVuroPolicy { pub max_age: u64, pub include_subdomains: bool }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvalPolicy<'a> {
    pub origin_pinned_sovereign: bool, pub require_sri_for_vrb: bool, pub expected_sri: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedResponse {
    pub content_type: String, pub kind: NegotiatedKind,
    pub strict_policy: Option<StrictVuroPolicy>, pub sri_verified: bool,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}
fn is_token(s: &str) -> bool { !s.is_empty() && s.bytes().all(is_tchar) }
fn has_ctl_injection(s: &str) -> bool { s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) }

fn parse_q_milli(raw: &str) -> Result<u16, ContentNegError> {
    if raw == "1" { return Ok(1000); }
    if raw == "0" { return Ok(0); }
    if let Some(frac) = raw.strip_prefix("1.") {
        return ((1..=3).contains(&frac.len()) && frac.bytes().all(|b| b == b'0'))
            .then_some(1000).ok_or_else(|| ContentNegError::InvalidQValue(raw.into()));
    }
    if let Some(frac) = raw.strip_prefix("0.") {
        if (1..=3).contains(&frac.len()) && frac.bytes().all(|b| b.is_ascii_digit()) {
            let (mut val, mut mult) = (0u16, 100u16);
            for b in frac.bytes() { val += u16::from(b - b'0') * mult; mult /= 10; }
            return Ok(val);
        }
    }
    Err(ContentNegError::InvalidQValue(raw.into()))
}

fn split_mime(raw: &str) -> Result<(String, String), ContentNegError> {
    let (ty, sub) = raw.split_once('/').ok_or_else(|| ContentNegError::InvalidMediaRange(raw.into()))?;
    let (ty_l, sub_l) = (ty.trim().to_ascii_lowercase(), sub.trim().to_ascii_lowercase());
    if !is_token(&ty_l) || !is_token(&sub_l) || (ty_l == "*" && sub_l != "*") {
        return Err(ContentNegError::InvalidMediaRange(raw.into()));
    }
    Ok((ty_l, sub_l))
}

/// Parses an RFC 9110 `Accept` request header into validated media ranges.
pub fn parse_accept_header(raw: &str) -> Result<Vec<MediaRange>, ContentNegError> {
    if has_ctl_injection(raw) { return Err(ContentNegError::HeaderInjection("Accept".into())); }
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Err(ContentNegError::EmptyAccept); }
    let mut ranges = Vec::new();
    for item in trimmed.split(',').map(str::trim) {
        if item.is_empty() { return Err(ContentNegError::InvalidMediaRange(raw.into())); }
        let mut parts = item.split(';');
        let (ty, subtype) = split_mime(parts.next().unwrap_or("").trim())?;
        let (mut q_milli, mut saw_q, mut param_count) = (1000u16, false, 0usize);
        for param in parts {
            let (k, v) = param.trim().split_once('=').ok_or_else(|| ContentNegError::InvalidParameter(param.into()))?;
            let (k_l, v_t) = (k.trim().to_ascii_lowercase(), v.trim());
            if !is_token(&k_l) || v_t.is_empty() { return Err(ContentNegError::InvalidParameter(param.into())); }
            if k_l == "q" {
                if saw_q { return Err(ContentNegError::InvalidQValue("duplicate q".into())); }
                q_milli = parse_q_milli(v_t)?;
                saw_q = true;
            } else if is_token(v_t) {
                param_count += 1;
            } else {
                return Err(ContentNegError::InvalidParameter(param.into()));
            }
        }
        ranges.push(MediaRange { ty, subtype, q_milli, param_count });
    }
    Ok(ranges)
}

fn server_priority(mime: &str, idx: usize) -> usize {
    match mime { MIME_VRB_BINARY => 0, MIME_VURO_SOURCE => 1, MIME_HTML => 2, MIME_TEXT_JS => 3, MIME_APP_JS => 4, _ => 5 + idx }
}

/// Selects the highest-ranked offered MIME representation matching `accept`.
pub fn negotiate_representation(accept: &str, offered: &[&str]) -> Result<NegotiatedKind, ContentNegError> {
    let ranges = parse_accept_header(accept)?;
    let mut best: Option<((u16, u8, usize), usize, String)> = None;
    for (idx, &cand) in offered.iter().enumerate() {
        let (ty, sub) = split_mime(cand)?;
        if ty == "*" || sub == "*" { return Err(ContentNegError::InvalidMediaRange(cand.into())); }
        let Some(r) = ranges.iter().filter(|r| r.matches(&ty, &sub)).max_by_key(|r| (r.specificity(), r.param_count, r.q_milli)) else { continue };
        if r.q_milli == 0 { continue; }
        let mime = format!("{ty}/{sub}");
        let (key, prio) = ((r.q_milli, r.specificity(), r.param_count), server_priority(&mime, idx));
        if best.as_ref().is_none_or(|(bk, bp, _)| key > *bk || (key == *bk && prio < *bp)) {
            best = Some((key, prio, mime));
        }
    }
    best.map(|(_, _, m)| NegotiatedKind::from_mime(&m)).ok_or(ContentNegError::NotAcceptable)
}

/// Parses `Strict-Vuro-Mode: sovereign; max-age=<secs>[; includeSubDomains]`.
pub fn parse_strict_vuro_mode(raw: &str) -> Result<StrictVuroPolicy, ContentNegError> {
    if has_ctl_injection(raw) { return Err(ContentNegError::HeaderInjection(HEADER_STRICT_VURO_MODE.into())); }
    let (mut saw_sov, mut max_age, mut inc_sub) = (false, None, false);
    for token in raw.trim().split(';').map(str::trim) {
        if token.is_empty() { return Err(ContentNegError::InvalidStrictVuroMode(raw.into())); }
        if let Some((k, v)) = token.split_once('=') {
            let d = v.trim();
            if !k.trim().eq_ignore_ascii_case("max-age") || max_age.is_some() || d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ContentNegError::InvalidStrictVuroMode(raw.into()));
            }
            max_age = Some(d.parse::<u64>().map_err(|_| ContentNegError::InvalidStrictVuroMode(raw.into()))?);
        } else if token.eq_ignore_ascii_case(STRICT_MODE_TOKEN) && !saw_sov {
            saw_sov = true;
        } else if token.eq_ignore_ascii_case("includeSubDomains") && !inc_sub {
            inc_sub = true;
        } else {
            return Err(ContentNegError::InvalidStrictVuroMode(raw.into()));
        }
    }
    match (saw_sov, max_age) {
        (true, Some(max_age)) => Ok(StrictVuroPolicy { max_age, include_subdomains: inc_sub }),
        _ => Err(ContentNegError::InvalidStrictVuroMode(raw.into())),
    }
}

/// Validates a canonical `sha384-<64 RFC 4648 standard base64 chars>` integrity token.
pub fn validate_canonical_sri_sha384(sri: &str) -> Result<[u8; 48], ContentNegError> {
    if sri.len() != SRI_SHA384_TOTAL_LEN || !sri.starts_with(SRI_SHA384_PREFIX) {
        return Err(ContentNegError::InvalidSri(format!("expected {SRI_SHA384_TOTAL_LEN}-char `{SRI_SHA384_PREFIX}<base64>` token")));
    }
    let digest = parse_sri_sha384(sri).map_err(|e| ContentNegError::InvalidSri(e.message))?;
    if format_sri_sha384(&digest) != sri {
        return Err(ContentNegError::InvalidSri("non-canonical RFC 4648 base64 encoding".into()));
    }
    Ok(digest)
}

/// Validates HTTP response headers (and optional payload SRI) under Vuro open-seam `v1.4.0`.
pub fn evaluate_response(headers: &[(&str, &str)], policy: EvalPolicy<'_>, body: Option<&[u8]>) -> Result<EvaluatedResponse, ContentNegError> {
    let (mut ct, mut has_vary, mut has_nosniff, mut strict_policy) = (None, false, false, None);
    for &(name, value) in headers {
        if has_ctl_injection(name) || has_ctl_injection(value) || !is_token(name.trim()) {
            return Err(ContentNegError::HeaderInjection(name.into()));
        }
        let (key, val) = (name.trim().to_ascii_lowercase(), value.trim());
        match key.as_str() {
            "content-type" => {
                if ct.is_some() { return Err(ContentNegError::DuplicateContentType); }
                let (ty, sub) = split_mime(val.split(';').next().unwrap_or("").trim())?;
                ct = Some(format!("{ty}/{sub}"));
            }
            "vary" => has_vary |= val.split(',').map(str::trim).any(|t| t == "*" || t.eq_ignore_ascii_case("accept")),
            "x-content-type-options" => has_nosniff |= val.eq_ignore_ascii_case("nosniff"),
            "strict-vuro-mode" => {
                if strict_policy.is_some() { return Err(ContentNegError::InvalidStrictVuroMode("duplicate".into())); }
                strict_policy = Some(parse_strict_vuro_mode(val)?);
            }
            _ => {}
        }
    }
    let content_type = ct.ok_or(ContentNegError::MissingContentType)?;
    let kind = NegotiatedKind::from_mime(&content_type);
    if policy.origin_pinned_sovereign && kind.is_downgrade_target() {
        return Err(ContentNegError::SovereignDowngradeRejected { content_type });
    }
    if kind.is_vuro() {
        if !has_vary { return Err(ContentNegError::MissingVaryAccept); }
        if !has_nosniff { return Err(ContentNegError::MissingNoSniff); }
    }
    let sri_verified = match policy.expected_sri {
        Some(sri) => {
            validate_canonical_sri_sha384(sri)?;
            if let Some(payload) = body { verify_sri_sha384(payload, sri).map_err(|_| ContentNegError::SriMismatch)?; true } else { false }
        }
        None if policy.require_sri_for_vrb && kind == NegotiatedKind::VrbBinary => return Err(ContentNegError::MissingSri),
        None => false,
    };
    Ok(EvaluatedResponse { content_type, kind, strict_policy, sri_verified })
}
