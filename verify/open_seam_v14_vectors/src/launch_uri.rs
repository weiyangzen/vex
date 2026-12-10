// SPDX-License-Identifier: Apache-2.0
//! Product-agnostic configurable `host_launch_uri_template` parser, validator, RFC 3986
//! percent-encoder, and remote-launch expander frozen for Vuro open-seam `v1.4.0`.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use vuro_pkg_vrb::vrb2::TargetIsa;

use crate::content_neg::validate_canonical_sri_sha384;

pub const DEFAULT_HOST_LAUNCH_URI_TEMPLATE: &str =
    "web+vrb://open?src={https_url}&sri={sri_sha384}&isa={target_isa}";
pub const PLACEHOLDER_HTTPS_URL: &str = "{https_url}";
pub const PLACEHOLDER_SRI_SHA384: &str = "{sri_sha384}";
pub const PLACEHOLDER_TARGET_ISA: &str = "{target_isa}";
pub const REMOTE_LAUNCH_TARGET_ISA: TargetIsa = TargetIsa::Wasm32MvpSimd;

const FORBIDDEN_SCHEMES: &[&str] = &[
    "about", "blob", "brave", "chrome", "chromium", "data", "edge", "electron", "file",
    "filesystem", "firefox", "ftp", "ftps", "http", "https", "intent", "jar", "javascript",
    "mailto", "market", "opera", "safari", "sms", "ssh", "tauri", "tel", "vbscript",
    "view-source", "ws", "wss",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemePolicy { OpenSeamNeutral, CustomCaller }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchUriError {
    ControlOrWhitespace, InvalidScheme(String), ForbiddenScheme(String),
    NonNeutralProductScheme(String), MalformedTemplate(&'static str), EmbeddedCredentials,
    FragmentNotAllowed, NonHttpsSource, InvalidHost(String), PrivateIpOrLocalHost(String),
    InvalidPort, InvalidPercentEncoding, EncodedControlByte, InvalidSri(String),
    UnknownTargetIsa(String), DisallowedRemoteIsa(String), MissingQueryParam(&'static str),
    DuplicateQueryParam(String),
}
impl fmt::Display for LaunchUriError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for LaunchUriError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTemplate { pub raw: String, pub scheme: String, pub src_key: String, pub sri_key: String, pub isa_key: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLaunchRequest { pub scheme: String, pub https_url: String, pub sri_sha384: String, pub target_isa: TargetIsa }

fn check_no_ctl_or_ws(s: &str) -> Result<(), LaunchUriError> {
    (!s.is_empty() && !s.bytes().any(|b| b <= 0x20 || b >= 0x7F)).then_some(()).ok_or(LaunchUriError::ControlOrWhitespace)
}

/// Validates RFC 3986 lowercase scheme syntax plus forbidden and neutral-policy constraints.
pub fn validate_scheme(scheme: &str, policy: SchemePolicy) -> Result<(), LaunchUriError> {
    let b = scheme.as_bytes();
    let ok_syntax = !b.is_empty() && b.len() <= 32 && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.'));
    if !ok_syntax { return Err(LaunchUriError::InvalidScheme(scheme.into())); }
    if FORBIDDEN_SCHEMES.contains(&scheme) { return Err(LaunchUriError::ForbiddenScheme(scheme.into())); }
    if policy == SchemePolicy::OpenSeamNeutral {
        let Some(suf) = scheme.strip_prefix("web+") else { return Err(LaunchUriError::NonNeutralProductScheme(scheme.into())); };
        let sb = suf.as_bytes();
        if sb.is_empty() || !sb[0].is_ascii_lowercase() || !sb.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') {
            return Err(LaunchUriError::NonNeutralProductScheme(scheme.into()));
        }
    }
    Ok(())
}

/// Validates a `host_launch_uri_template` prior to persistence or argument expansion.
pub fn validate_launch_uri_template(template: &str, policy: SchemePolicy) -> Result<ValidatedTemplate, LaunchUriError> {
    check_no_ctl_or_ws(template)?;
    if template.len() > 512 || template.contains('\\') { return Err(LaunchUriError::MalformedTemplate("length or backslash")); }
    if template.contains('#') { return Err(LaunchUriError::FragmentNotAllowed); }
    let (scheme, rest) = template.split_once("://").ok_or(LaunchUriError::MalformedTemplate("missing `://`"))?;
    validate_scheme(scheme, policy)?;
    let (auth_path, query) = rest.split_once('?').ok_or(LaunchUriError::MalformedTemplate("missing query"))?;
    if auth_path.contains('@') { return Err(LaunchUriError::EmbeddedCredentials); }
    if auth_path.contains(['{', '}']) { return Err(LaunchUriError::MalformedTemplate("placeholder outside query")); }
    let authority = auth_path.split('/').next().unwrap_or("");
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) {
        return Err(LaunchUriError::MalformedTemplate("invalid authority"));
    }
    if query.is_empty() || query.contains('?') { return Err(LaunchUriError::MalformedTemplate("malformed query")); }
    let (mut keys, mut src_key, mut sri_key, mut isa_key) = (BTreeSet::new(), None, None, None);
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or(LaunchUriError::MalformedTemplate("missing `=`"))?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return Err(LaunchUriError::MalformedTemplate("invalid query key"));
        }
        if !keys.insert(k.to_string()) { return Err(LaunchUriError::DuplicateQueryParam(k.into())); }
        match v {
            PLACEHOLDER_HTTPS_URL if src_key.replace(k.to_string()).is_none() => {}
            PLACEHOLDER_SRI_SHA384 if sri_key.replace(k.to_string()).is_none() => {}
            PLACEHOLDER_TARGET_ISA if isa_key.replace(k.to_string()).is_none() => {}
            PLACEHOLDER_HTTPS_URL | PLACEHOLDER_SRI_SHA384 | PLACEHOLDER_TARGET_ISA => {
                return Err(LaunchUriError::MalformedTemplate("duplicate placeholder"));
            }
            lit if lit.is_empty() || lit.contains(['{', '}']) => {
                return Err(LaunchUriError::MalformedTemplate("invalid query literal or placeholder"));
            }
            _ => {}
        }
    }
    Ok(ValidatedTemplate {
        raw: template.into(), scheme: scheme.into(),
        src_key: src_key.ok_or(LaunchUriError::MalformedTemplate("missing {https_url}"))?,
        sri_key: sri_key.ok_or(LaunchUriError::MalformedTemplate("missing {sri_sha384}"))?,
        isa_key: isa_key.ok_or(LaunchUriError::MalformedTemplate("missing {target_isa}"))?,
    })
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 || a == 10 || (a == 100 && (64..=127).contains(&b)) || a == 127
        || (a == 169 && b == 254) || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2)) || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b)) || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113) || a >= 224)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x2001 && s[1] == 0x0db8)
    {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() { return is_public_ipv4(v4); }
    if s[..6] == [0; 6] {
        return is_public_ipv4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
    }
    true
}

fn looks_like_numeric_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    !parts.is_empty() && parts.len() <= 4 && parts.iter().all(|p| {
        p.strip_prefix("0x").or_else(|| p.strip_prefix("0X"))
            .map_or(!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()), |h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

fn check_port(port: &str) -> Result<(), LaunchUriError> {
    if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p > 0) {
        Ok(())
    } else {
        Err(LaunchUriError::InvalidPort)
    }
}

fn from_hex(b: u8) -> Result<u8, LaunchUriError> {
    match b { b'0'..=b'9' => Ok(b - b'0'), b'a'..=b'f' => Ok(b - b'a' + 10), b'A'..=b'F' => Ok(b - b'A' + 10), _ => Err(LaunchUriError::InvalidPercentEncoding) }
}

fn validate_percent_no_ctl(s: &str) -> Result<(), LaunchUriError> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() { return Err(LaunchUriError::InvalidPercentEncoding); }
            if matches!((from_hex(b[i + 1])? << 4) | from_hex(b[i + 2])?, 0x00 | 0x0A | 0x0D) {
                return Err(LaunchUriError::EncodedControlByte);
            }
            i += 3;
        } else { i += 1; }
    }
    Ok(())
}

/// Validates a remote `https://` module URL (rejects credentials, private IPs, CRLF, whitespace).
pub fn validate_https_source_url(url: &str) -> Result<(), LaunchUriError> {
    check_no_ctl_or_ws(url)?;
    if url.len() > 2048 || url.contains('\\') { return Err(LaunchUriError::InvalidHost("length or backslash".into())); }
    if url.contains('#') { return Err(LaunchUriError::FragmentNotAllowed); }
    validate_percent_no_ctl(url)?;
    let rest = url.strip_prefix("https://").ok_or(LaunchUriError::NonHttpsSource)?;
    let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    if authority.is_empty() { return Err(LaunchUriError::InvalidHost("empty authority".into())); }
    if authority.contains('@') { return Err(LaunchUriError::EmbeddedCredentials); }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (addr, tail) = after_open.split_once(']').ok_or_else(|| LaunchUriError::InvalidHost(authority.into()))?;
        if let Some(p) = tail.strip_prefix(':') { check_port(p)?; } else if !tail.is_empty() { return Err(LaunchUriError::InvalidHost(authority.into())); }
        if addr.contains('%') { return Err(LaunchUriError::PrivateIpOrLocalHost(addr.into())); }
        let ip: Ipv6Addr = addr.parse().map_err(|_| LaunchUriError::InvalidHost(addr.into()))?;
        return is_public_ipv6(ip).then_some(()).ok_or_else(|| LaunchUriError::PrivateIpOrLocalHost(addr.into()));
    }
    let host = match authority.split_once(':') { Some((h, p)) => { check_port(p)?; h } None => authority };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 || lower == "localhost"
        || [".localhost", ".local", ".internal", ".home.arpa"].iter().any(|sfx| lower.ends_with(sfx))
    {
        return Err(LaunchUriError::PrivateIpOrLocalHost(host.into()));
    }
    if let Ok(ip) = lower.parse::<Ipv4Addr>() {
        return is_public_ipv4(ip).then_some(()).ok_or_else(|| LaunchUriError::PrivateIpOrLocalHost(host.into()));
    }
    if looks_like_numeric_ipv4(&lower) { return Err(LaunchUriError::PrivateIpOrLocalHost(host.into())); }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 { return Err(LaunchUriError::PrivateIpOrLocalHost(host.into())); }
    for lb in labels.into_iter().map(str::as_bytes) {
        if lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-'
            || !lb.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return Err(LaunchUriError::InvalidHost(host.into()));
        }
    }
    Ok(())
}

/// Percent-encodes bytes outside the RFC 3986 unreserved set using uppercase hex digits.
pub fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { out.push(b as char); }
        else { out.push('%'); out.push(HEX[(b >> 4) as usize] as char); out.push(HEX[(b & 0x0F) as usize] as char); }
    }
    out
}

pub fn percent_decode_utf8(input: &str) -> Result<String, LaunchUriError> {
    let (bytes, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() { return Err(LaunchUriError::InvalidPercentEncoding); }
            out.push((from_hex(bytes[i + 1])? << 4) | from_hex(bytes[i + 2])?);
            i += 3;
        } else { out.push(bytes[i]); i += 1; }
    }
    String::from_utf8(out).map_err(|_| LaunchUriError::InvalidPercentEncoding)
}

fn validate_args(https_url: &str, sri_sha384: &str, isa_name: &str) -> Result<TargetIsa, LaunchUriError> {
    validate_https_source_url(https_url)?;
    validate_canonical_sri_sha384(sri_sha384).map_err(|e| LaunchUriError::InvalidSri(e.to_string()))?;
    let isa = TargetIsa::from_str_name(isa_name).map_err(|_| LaunchUriError::UnknownTargetIsa(isa_name.into()))?;
    (isa == REMOTE_LAUNCH_TARGET_ISA).then_some(isa).ok_or_else(|| LaunchUriError::DisallowedRemoteIsa(isa.as_str().into()))
}

/// Validates and expands a `host_launch_uri_template` for remote `wasm32_mvp_simd` launch.
pub fn expand_remote_launch_uri(
    template: &str, policy: SchemePolicy, https_url: &str, sri_sha384: &str, target_isa_name: &str,
) -> Result<String, LaunchUriError> {
    let tpl = validate_launch_uri_template(template, policy)?;
    let isa = validate_args(https_url, sri_sha384, target_isa_name)?;
    Ok(tpl.raw
        .replace(PLACEHOLDER_HTTPS_URL, &percent_encode_unreserved(https_url))
        .replace(PLACEHOLDER_SRI_SHA384, &percent_encode_unreserved(sri_sha384))
        .replace(PLACEHOLDER_TARGET_ISA, isa.as_str()))
}

/// Parses and validates an already-expanded launch URI carrying `src`, `sri`, and `isa` params.
pub fn validate_expanded_launch_uri(uri: &str, policy: SchemePolicy) -> Result<ParsedLaunchRequest, LaunchUriError> {
    check_no_ctl_or_ws(uri)?;
    if uri.contains('#') { return Err(LaunchUriError::FragmentNotAllowed); }
    let (scheme, rest) = uri.split_once("://").ok_or(LaunchUriError::MalformedTemplate("missing `://`"))?;
    validate_scheme(scheme, policy)?;
    let (auth_path, query) = rest.split_once('?').ok_or(LaunchUriError::MalformedTemplate("missing query"))?;
    if auth_path.is_empty() { return Err(LaunchUriError::MalformedTemplate("empty authority")); }
    if auth_path.contains('@') { return Err(LaunchUriError::EmbeddedCredentials); }
    let (mut src, mut sri, mut isa_raw, mut seen) = (None, None, None, BTreeSet::new());
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or(LaunchUriError::MalformedTemplate("missing `=`"))?;
        if !seen.insert(k.to_string()) { return Err(LaunchUriError::DuplicateQueryParam(k.into())); }
        let dec = percent_decode_utf8(v)?;
        match k { "src" => src = Some(dec), "sri" => sri = Some(dec), "isa" => isa_raw = Some(dec), _ => {} }
    }
    let https_url = src.ok_or(LaunchUriError::MissingQueryParam("src"))?;
    let sri_sha384 = sri.ok_or(LaunchUriError::MissingQueryParam("sri"))?;
    let isa_str = isa_raw.ok_or(LaunchUriError::MissingQueryParam("isa"))?;
    let target_isa = validate_args(&https_url, &sri_sha384, &isa_str)?;
    Ok(ParsedLaunchRequest { scheme: scheme.into(), https_url, sri_sha384, target_isa })
}
