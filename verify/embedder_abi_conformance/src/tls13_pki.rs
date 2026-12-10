// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 minimum-version config, RFC 8446 ClientHello framing, and strict
//! RFC 5280 ASN.1 DER X.509 v3 Ed25519 (`1.3.101.112`) chain verifier.

use std::ffi::c_char;
use std::mem::size_of;
use std::net::IpAddr;

use vuro_async_net_tls::crypto::sha256;
use vuro_async_net_tls::tls13_stream::{
    OsSystemTlsBridge, TLS13_CIPHER_CHACHA20_POLY1305_SHA256, TLS13_LEGACY_RECORD_VERSION,
    TLS13_VERSION,
};
use vuro_open_idls::crypto::ed25519_verify;

use crate::{
    VURO_ERR_BUFFER_TOO_SMALL, VURO_ERR_CAPACITY_EXCEEDED, VURO_ERR_INVALID_ARG, VURO_ERR_NULL_PTR,
    VURO_ERR_TLS_BAD_SIGNATURE, VURO_ERR_TLS_CA_CONSTRAINT, VURO_ERR_TLS_CERT_EXPIRED,
    VURO_ERR_TLS_CERT_NOT_YET_VALID, VURO_ERR_TLS_DECODE, VURO_ERR_TLS_HOSTNAME_MISMATCH,
    VURO_ERR_TLS_UNSUPPORTED_SIG_ALG, VURO_ERR_TLS_UNTRUSTED_ROOT, VURO_ERR_TLS_VERSION_REJECTED,
    ffi_try, read_c_str, read_c_str_array,
};

pub const VURO_TLS_VERSION_1_2: u16 = TLS13_LEGACY_RECORD_VERSION;
pub const VURO_TLS_VERSION_1_3: u16 = TLS13_VERSION;
pub const VURO_TLS_SAN_NONE: u32 = 0;
pub const VURO_TLS_SAN_DNS_EXACT: u32 = 1;
pub const VURO_TLS_SAN_DNS_WILDCARD: u32 = 2;
pub const VURO_TLS_SAN_IP: u32 = 3;

const MAX_ALPN_PROTOS: usize = 16;
const MAX_ROOT_ANCHORS: usize = 64;
const MAX_CERT_DER_BYTES: usize = 16_384;
const MAX_CHAIN_LEN: usize = 8;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroTlsVerifyReport {
    pub struct_size: u32,
    pub verified_depth: u32,
    pub matched_san_kind: u32,
    pub reserved: u32,
    pub leaf_not_before: u64,
    pub leaf_not_after: u64,
    pub leaf_spki_sha256: [u8; 32],
    pub root_spki_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
enum SanEntry { Dns(String), Ip(IpAddr) }

#[derive(Debug, Clone)]
struct ParsedCert {
    version: u8,
    tbs_der: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    spki_sha256: [u8; 32],
    ed25519_pub: [u8; 32],
    signature: [u8; 64],
    not_before: u64,
    not_after: u64,
    is_ca: bool,
    path_len: Option<usize>,
    key_cert_sign: Option<bool>,
    sans: Vec<SanEntry>,
}

impl ParsedCert {
    fn can_sign_certs(&self) -> bool { self.version == 3 && self.is_ca && self.key_cert_sign.unwrap_or(true) }
    fn check_validity(&self, now: u64) -> Result<(), i32> {
        if now < self.not_before { Err(VURO_ERR_TLS_CERT_NOT_YET_VALID) }
        else if now > self.not_after { Err(VURO_ERR_TLS_CERT_EXPIRED) }
        else { Ok(()) }
    }
}

pub struct VuroTlsConfig {
    min_version: u16,
    sni: Option<String>,
    alpn: Vec<String>,
    roots: Vec<ParsedCert>,
}

struct DerReader<'a> { buf: &'a [u8], pos: usize }

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    fn is_empty(&self) -> bool { self.pos == self.buf.len() }
    fn peek_tag(&self) -> Option<u8> { self.buf.get(self.pos).copied() }
    fn finish(self) -> Result<(), i32> { if self.is_empty() { Ok(()) } else { Err(VURO_ERR_TLS_DECODE) } }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), i32> {
        let start = self.pos;
        let tag = *self.buf.get(self.pos).ok_or(VURO_ERR_TLS_DECODE)?;
        if (tag & 0x1f) == 0x1f { return Err(VURO_ERR_TLS_DECODE); }
        let first = *self.buf.get(self.pos + 1).ok_or(VURO_ERR_TLS_DECODE)?;
        self.pos += 2;
        let len = if (first & 0x80) == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 3 { return Err(VURO_ERR_TLS_DECODE); }
            let bytes = self.buf.get(self.pos..self.pos + count).ok_or(VURO_ERR_TLS_DECODE)?;
            if bytes[0] == 0 { return Err(VURO_ERR_TLS_DECODE); }
            self.pos += count;
            let v = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
            if v < 0x80 { return Err(VURO_ERR_TLS_DECODE); }
            v
        };
        let end = self.pos.checked_add(len).ok_or(VURO_ERR_TLS_DECODE)?;
        let val = self.buf.get(self.pos..end).ok_or(VURO_ERR_TLS_DECODE)?;
        self.pos = end;
        Ok((tag, val, &self.buf[start..end]))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), i32> {
        let (tag, val, raw) = self.read_tlv()?;
        if tag != expected { return Err(VURO_ERR_TLS_DECODE); }
        Ok((val, raw))
    }
}

fn parse_bool_der(r: &mut DerReader<'_>) -> Result<bool, i32> {
    let (bv, _) = r.expect_tag(0x01)?;
    match bv { [0x00] => Ok(false), [0xff] => Ok(true), _ => Err(VURO_ERR_TLS_DECODE) }
}

fn parse_alg_oid(seq_body: &[u8]) -> Result<&[u8], i32> {
    let mut r = DerReader::new(seq_body);
    let (oid, _) = r.expect_tag(0x06)?;
    if oid.is_empty() { return Err(VURO_ERR_TLS_DECODE); }
    if !r.is_empty() {
        if oid == OID_ED25519 { return Err(VURO_ERR_TLS_DECODE); }
        let _ = r.read_tlv()?;
        r.finish()?;
    }
    Ok(oid)
}

fn parse_bit_string(raw: &[u8]) -> Result<(u8, &[u8]), i32> {
    let (&unused, bits) = raw.split_first().ok_or(VURO_ERR_TLS_DECODE)?;
    if unused > 7 || (bits.is_empty() && unused != 0) { return Err(VURO_ERR_TLS_DECODE); }
    if let Some(&last) = bits.last() {
        if (last & ((1u8 << unused).wrapping_sub(1))) != 0 { return Err(VURO_ERR_TLS_DECODE); }
    }
    Ok((unused, bits))
}

fn parse_der_nonneg_int(val: &[u8]) -> Result<u64, i32> {
    if val.is_empty() || (val[0] & 0x80) != 0
        || (val.len() > 1 && val[0] == 0 && (val[1] & 0x80) == 0)
        || val.len() > 9 || (val.len() == 9 && val[0] != 0)
    {
        return Err(VURO_ERR_TLS_DECODE);
    }
    Ok(val.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

fn parse_digits(bytes: &[u8]) -> Result<u32, i32> {
    bytes.iter().try_fold(0u32, |acc, &b| {
        if b.is_ascii_digit() { Ok(acc * 10 + u32::from(b - b'0')) } else { Err(VURO_ERR_TLS_DECODE) }
    })
}

fn parse_x509_time(r: &mut DerReader<'_>) -> Result<u64, i32> {
    let (tag, val, _) = r.read_tlv()?;
    let (year, rest) = match tag {
        0x17 if val.len() == 13 && val[12] == b'Z' => {
            let yy = i64::from(parse_digits(&val[0..2])?);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &val[2..12])
        }
        0x18 if val.len() == 15 && val[14] == b'Z' => (i64::from(parse_digits(&val[0..4])?), &val[4..14]),
        _ => return Err(VURO_ERR_TLS_DECODE),
    };
    let (mo, d, h, mi, s) = (
        parse_digits(&rest[0..2])?, parse_digits(&rest[2..4])?,
        parse_digits(&rest[4..6])?, parse_digits(&rest[6..8])?, parse_digits(&rest[8..10])?,
    );
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let dim = match mo { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 if leap => 29, 2 => 28, _ => 0 };
    if d == 0 || d > dim || h > 23 || mi > 59 || s > 59 { return Err(VURO_ERR_TLS_DECODE); }
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = u64::from(if mo > 2 { mo - 3 } else { mo + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 { return Err(VURO_ERR_TLS_DECODE); }
    Ok((days as u64) * 86_400 + u64::from(h) * 3_600 + u64::from(mi) * 60 + u64::from(s))
}

fn parse_extensions(ext_wrap: &[u8]) -> Result<(bool, Option<usize>, Option<bool>, Vec<SanEntry>), i32> {
    let mut outer = DerReader::new(ext_wrap);
    let (seq, _) = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut r = DerReader::new(seq);
    let (mut seen, mut is_ca, mut path_len, mut kcs, mut sans) = (Vec::new(), false, None, None, Vec::new());
    while !r.is_empty() {
        let mut er = DerReader::new(r.expect_tag(0x30)?.0);
        let oid = er.expect_tag(0x06)?.0;
        if seen.contains(&oid) { return Err(VURO_ERR_TLS_DECODE); }
        seen.push(oid);
        if er.peek_tag() == Some(0x01) { let _ = parse_bool_der(&mut er)?; }
        let oct = er.expect_tag(0x04)?.0;
        er.finish()?;
        if oid == OID_EXT_BASIC_CONSTRAINTS {
            let mut br = DerReader::new(oct);
            let mut ir = DerReader::new(br.expect_tag(0x30)?.0);
            br.finish()?;
            if ir.peek_tag() == Some(0x01) { is_ca = parse_bool_der(&mut ir)?; }
            if !ir.is_empty() {
                if !is_ca { return Err(VURO_ERR_TLS_CA_CONSTRAINT); }
                path_len = Some(usize::try_from(parse_der_nonneg_int(ir.expect_tag(0x02)?.0)?).unwrap_or(usize::MAX));
            }
            ir.finish()?;
        } else if oid == OID_EXT_KEY_USAGE {
            let mut kr = DerReader::new(oct);
            let (unused, bits) = parse_bit_string(kr.expect_tag(0x03)?.0)?;
            kr.finish()?;
            kcs = Some(bits.len() * 8 - usize::from(unused) > 5 && (bits[0] & 0x04) != 0);
        } else if oid == OID_EXT_SAN {
            let mut sr = DerReader::new(oct);
            let mut gr = DerReader::new(sr.expect_tag(0x30)?.0);
            sr.finish()?;
            while !gr.is_empty() {
                let (gtag, gval, _) = gr.read_tlv()?;
                if gtag == 0x82 {
                    let s = std::str::from_utf8(gval).map_err(|_| VURO_ERR_TLS_DECODE)?;
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) { return Err(VURO_ERR_TLS_DECODE); }
                    sans.push(SanEntry::Dns(s.to_owned()));
                } else if gtag == 0x87 {
                    let ip = match gval.len() {
                        4 => IpAddr::from(<[u8; 4]>::try_from(gval).unwrap()),
                        16 => IpAddr::from(<[u8; 16]>::try_from(gval).unwrap()),
                        _ => return Err(VURO_ERR_TLS_DECODE),
                    };
                    sans.push(SanEntry::Ip(ip));
                }
            }
        }
    }
    Ok((is_ca, path_len, kcs, sans))
}

fn parse_cert_der(der: &[u8]) -> Result<ParsedCert, i32> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES { return Err(VURO_ERR_TLS_DECODE); }
    let mut top = DerReader::new(der);
    let mut cr = DerReader::new(top.expect_tag(0x30)?.0);
    top.finish()?;
    let (tbs_val, tbs_raw) = cr.expect_tag(0x30)?;
    let outer_oid = parse_alg_oid(cr.expect_tag(0x30)?.0)?;
    let (sig_unused, sig_bytes) = parse_bit_string(cr.expect_tag(0x03)?.0)?;
    cr.finish()?;

    let mut tr = DerReader::new(tbs_val);
    let version = if tr.peek_tag() == Some(0xa0) {
        let mut vr = DerReader::new(tr.expect_tag(0xa0)?.0);
        let v = parse_der_nonneg_int(vr.expect_tag(0x02)?.0)?;
        vr.finish()?;
        match v { 0 => 1, 2 => 3, _ => return Err(VURO_ERR_TLS_DECODE) }
    } else { 1 };
    if tr.expect_tag(0x02)?.0.is_empty() { return Err(VURO_ERR_TLS_DECODE); }
    if parse_alg_oid(tr.expect_tag(0x30)?.0)? != outer_oid { return Err(VURO_ERR_TLS_DECODE); }
    let issuer_raw = tr.expect_tag(0x30)?.1;
    let mut val_r = DerReader::new(tr.expect_tag(0x30)?.0);
    let (not_before, not_after) = (parse_x509_time(&mut val_r)?, parse_x509_time(&mut val_r)?);
    val_r.finish()?;
    if not_before > not_after { return Err(VURO_ERR_TLS_DECODE); }
    let subject_raw = tr.expect_tag(0x30)?.1;
    let (spki_val, spki_raw) = tr.expect_tag(0x30)?;
    let mut sr = DerReader::new(spki_val);
    let spki_oid = parse_alg_oid(sr.expect_tag(0x30)?.0)?;
    let (pk_unused, pk_bytes) = parse_bit_string(sr.expect_tag(0x03)?.0)?;
    sr.finish()?;
    if tr.peek_tag() == Some(0x81) { let _ = tr.read_tlv()?; }
    if tr.peek_tag() == Some(0x82) { let _ = tr.read_tlv()?; }
    let (is_ca, path_len, key_cert_sign, sans) = if tr.peek_tag() == Some(0xa3) {
        if version != 3 { return Err(VURO_ERR_TLS_DECODE); }
        parse_extensions(tr.expect_tag(0xa3)?.0)?
    } else { (false, None, None, Vec::new()) };
    tr.finish()?;

    if outer_oid != OID_ED25519 || spki_oid != OID_ED25519 { return Err(VURO_ERR_TLS_UNSUPPORTED_SIG_ALG); }
    if sig_unused != 0 || sig_bytes.len() != 64 || pk_unused != 0 || pk_bytes.len() != 32 {
        return Err(VURO_ERR_TLS_DECODE);
    }
    Ok(ParsedCert {
        version, tbs_der: tbs_raw.to_vec(), issuer_der: issuer_raw.to_vec(), subject_der: subject_raw.to_vec(),
        spki_sha256: sha256(spki_raw), ed25519_pub: <[u8; 32]>::try_from(pk_bytes).unwrap(),
        signature: <[u8; 64]>::try_from(sig_bytes).unwrap(), not_before, not_after, is_ca, path_len,
        key_cert_sign, sans,
    })
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn validate_sni(raw: &str) -> Result<String, i32> {
    if raw.is_empty() || raw.len() > 253 { return Err(VURO_ERR_INVALID_ARG); }
    let unb = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw);
    if unb.parse::<IpAddr>().is_ok() { return Ok(unb.to_owned()); }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || !trimmed.split('.').all(is_valid_dns_label) { return Err(VURO_ERR_INVALID_ARG); }
    Ok(trimmed.to_ascii_lowercase())
}

fn match_dns_san(pattern: &str, host: &str) -> Option<u32> {
    let pat = pattern.strip_suffix('.').unwrap_or(pattern).to_ascii_lowercase();
    if pat == host { return Some(VURO_TLS_SAN_DNS_EXACT); }
    let rest = pat.strip_prefix("*.")?;
    if rest.contains('*') || !rest.split('.').all(is_valid_dns_label) || rest.split('.').count() < 2 { return None; }
    let (first, tail) = host.split_once('.')?;
    (!first.is_empty() && tail == rest).then_some(VURO_TLS_SAN_DNS_WILDCARD)
}

fn match_cert_sni(cert: &ParsedCert, sni: &str) -> Option<u32> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return cert.sans.iter().any(|e| matches!(e, SanEntry::Ip(c) if *c == ip)).then_some(VURO_TLS_SAN_IP);
    }
    cert.sans.iter().find_map(|e| match e { SanEntry::Dns(p) => match_dns_san(p, sni), _ => None })
}

fn check_issuer_edge(child: &ParsedCert, parent: &ParsedCert, inter_count: usize, now: u64, ca_err: &mut bool, sig_err: &mut bool) -> Result<bool, i32> {
    if parent.subject_der != child.issuer_der { return Ok(false); }
    if !parent.can_sign_certs() || parent.path_len.is_some_and(|m| inter_count > m) { *ca_err = true; return Ok(false); }
    if !ed25519_verify(&parent.ed25519_pub, &child.tbs_der, &child.signature) { *sig_err = true; return Ok(false); }
    parent.check_validity(now)?;
    Ok(true)
}

fn verify_chain(cfg: &VuroTlsConfig, chain: &[ParsedCert], now: u64) -> Result<(u32, u32, [u8; 32]), i32> {
    let sni = cfg.sni.as_deref().ok_or(VURO_ERR_INVALID_ARG)?;
    if cfg.min_version < VURO_TLS_VERSION_1_3 { return Err(VURO_ERR_TLS_VERSION_REJECTED); }
    if cfg.roots.is_empty() { return Err(VURO_ERR_TLS_UNTRUSTED_ROOT); }
    let (leaf, inters) = (&chain[0], &chain[1..]);
    let (mut used, mut cur, mut inter_count) = ([false; MAX_CHAIN_LEN], leaf, 0usize);
    let (mut ca_err, mut sig_err) = (false, false);
    let anchor_spki = loop {
        let mut found = None;
        for root in &cfg.roots {
            if check_issuer_edge(cur, root, inter_count, now, &mut ca_err, &mut sig_err)? {
                found = Some(root.spki_sha256);
                break;
            }
        }
        if let Some(spki) = found { break spki; }
        let mut next = None;
        for (i, cand) in inters.iter().enumerate() {
            if !used[i] && check_issuer_edge(cur, cand, inter_count, now, &mut ca_err, &mut sig_err)? {
                next = Some(i);
                break;
            }
        }
        if let Some(i) = next { used[i] = true; cur = &inters[i]; inter_count += 1; }
        else { return Err(if ca_err { VURO_ERR_TLS_CA_CONSTRAINT } else if sig_err { VURO_ERR_TLS_BAD_SIGNATURE } else { VURO_ERR_TLS_UNTRUSTED_ROOT }); }
    };
    leaf.check_validity(now)?;
    let san_kind = match_cert_sni(leaf, sni).ok_or(VURO_ERR_TLS_HOSTNAME_MISMATCH)?;
    Ok(((inter_count + 2) as u32, san_kind, anchor_spki))
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

fn build_client_hello_bytes(cfg: &VuroTlsConfig, random: &[u8; 32], x25519_pub: &[u8; 32]) -> Result<Vec<u8>, i32> {
    if cfg.min_version < VURO_TLS_VERSION_1_3 || x25519_pub.iter().all(|&b| b == 0) {
        return Err(VURO_ERR_INVALID_ARG);
    }
    let mut exts = Vec::with_capacity(128);
    if let Some(sni) = cfg.sni.as_deref().filter(|s| s.parse::<IpAddr>().is_err()) {
        let nb = sni.as_bytes();
        let mut b = Vec::with_capacity(5 + nb.len());
        b.extend_from_slice(&((3 + nb.len()) as u16).to_be_bytes());
        b.push(0x00);
        b.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        b.extend_from_slice(nb);
        push_ext(&mut exts, 0x0000, &b);
    }
    if !cfg.alpn.is_empty() {
        let mut list = Vec::new();
        for p in &cfg.alpn { list.push(p.len() as u8); list.extend_from_slice(p.as_bytes()); }
        let mut b = Vec::with_capacity(2 + list.len());
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        push_ext(&mut exts, 0x0010, &b);
    }
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]); // supported_versions: TLS 1.3 only
    push_ext(&mut exts, 0x000a, &[0x00, 0x02, 0x00, 0x1d]); // supported_groups: x25519
    let mut ks = Vec::with_capacity(38);
    ks.extend_from_slice(&[0x00, 36, 0x00, 0x1d, 0x00, 32]);
    ks.extend_from_slice(x25519_pub);
    push_ext(&mut exts, 0x0033, &ks); // key_share
    push_ext(&mut exts, 0x000d, &[0x00, 0x06, 0x08, 0x07, 0x04, 0x03, 0x08, 0x04]); // signature_algorithms

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&TLS13_LEGACY_RECORD_VERSION.to_be_bytes());
    body.extend_from_slice(random);
    body.extend_from_slice(&[0x00, 0x00, 0x06]);
    for cs in [TLS13_CIPHER_CHACHA20_POLY1305_SHA256, 0x1301, 0x1302] {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let (hs_len, rec_len) = (body.len(), 4 + body.len());
    let mut wire = Vec::with_capacity(5 + rec_len);
    wire.extend_from_slice(&[0x16, 0x03, 0x01]);
    wire.extend_from_slice(&(rec_len as u16).to_be_bytes());
    wire.extend_from_slice(&[0x01, ((hs_len >> 16) & 0xff) as u8, ((hs_len >> 8) & 0xff) as u8, (hs_len & 0xff) as u8]);
    wire.extend_from_slice(&body);
    Ok(wire)
}

#[no_mangle]
pub extern "C" fn vuro_tls_config_new() -> *mut VuroTlsConfig {
    Box::into_raw(Box::new(VuroTlsConfig { min_version: VURO_TLS_VERSION_1_3, sni: None, alpn: Vec::new(), roots: Vec::new() }))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_config_free(cfg: *mut VuroTlsConfig) {
    let _ = ffi_try(|| { if !cfg.is_null() { drop(unsafe { Box::from_raw(cfg) }); } Ok(()) });
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_config_set_sni(cfg: *mut VuroTlsConfig, sni_utf8: *const c_char) -> i32 {
    ffi_try(|| {
        if cfg.is_null() { return Err(VURO_ERR_NULL_PTR); }
        unsafe { &mut *cfg }.sni = Some(validate_sni(unsafe { read_c_str(sni_utf8) }?)?);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_config_set_alpn(cfg: *mut VuroTlsConfig, protos: *const *const c_char, proto_count: usize) -> i32 {
    ffi_try(|| {
        if cfg.is_null() { return Err(VURO_ERR_NULL_PTR); }
        let items = unsafe { read_c_str_array(protos, proto_count, MAX_ALPN_PROTOS) }?;
        if items.iter().any(|p| p.is_empty() || p.len() > 255) { return Err(VURO_ERR_INVALID_ARG); }
        unsafe { &mut *cfg }.alpn = items;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_config_add_root_ca_der(cfg: *mut VuroTlsConfig, der: *const u8, der_len: usize) -> i32 {
    ffi_try(|| {
        if cfg.is_null() || der.is_null() { return Err(VURO_ERR_NULL_PTR); }
        let cfg_ref = unsafe { &mut *cfg };
        if cfg_ref.roots.len() >= MAX_ROOT_ANCHORS { return Err(VURO_ERR_CAPACITY_EXCEEDED); }
        let parsed = parse_cert_der(unsafe { std::slice::from_raw_parts(der, der_len) })?;
        if !parsed.can_sign_certs() { return Err(VURO_ERR_TLS_CA_CONSTRAINT); }
        if parsed.issuer_der == parsed.subject_der && !ed25519_verify(&parsed.ed25519_pub, &parsed.tbs_der, &parsed.signature) {
            return Err(VURO_ERR_TLS_BAD_SIGNATURE);
        }
        cfg_ref.roots.push(parsed);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_config_set_min_version(cfg: *mut VuroTlsConfig, min_version: u16) -> i32 {
    ffi_try(|| {
        if cfg.is_null() { return Err(VURO_ERR_NULL_PTR); }
        if min_version != VURO_TLS_VERSION_1_3 { return Err(VURO_ERR_TLS_VERSION_REJECTED); }
        unsafe { &mut *cfg }.min_version = min_version;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_verify_peer_chain_der(
    cfg: *const VuroTlsConfig,
    chain_der: *const *const u8,
    chain_lens: *const usize,
    chain_count: usize,
    now_unix_secs: u64,
    out_report: *mut VuroTlsVerifyReport,
) -> i32 {
    ffi_try(|| {
        if cfg.is_null() || chain_der.is_null() || chain_lens.is_null() { return Err(VURO_ERR_NULL_PTR); }
        if chain_count == 0 { return Err(VURO_ERR_INVALID_ARG); }
        if chain_count > MAX_CHAIN_LEN { return Err(VURO_ERR_CAPACITY_EXCEEDED); }
        if !out_report.is_null() {
            let sz = unsafe { (*out_report).struct_size } as usize;
            if sz != 0 && sz != size_of::<VuroTlsVerifyReport>() { return Err(VURO_ERR_INVALID_ARG); }
        }
        let ptrs = unsafe { std::slice::from_raw_parts(chain_der, chain_count) };
        let lens = unsafe { std::slice::from_raw_parts(chain_lens, chain_count) };
        let parsed: Vec<ParsedCert> = ptrs.iter().zip(lens).map(|(&p, &n)| {
            if p.is_null() { Err(VURO_ERR_NULL_PTR) } else { parse_cert_der(unsafe { std::slice::from_raw_parts(p, n) }) }
        }).collect::<Result<_, _>>()?;
        let (depth, san_kind, root_spki) = verify_chain(unsafe { &*cfg }, &parsed, now_unix_secs)?;
        if !out_report.is_null() {
            unsafe {
                *out_report = VuroTlsVerifyReport {
                    struct_size: size_of::<VuroTlsVerifyReport>() as u32,
                    verified_depth: depth, matched_san_kind: san_kind, reserved: 0,
                    leaf_not_before: parsed[0].not_before, leaf_not_after: parsed[0].not_after,
                    leaf_spki_sha256: parsed[0].spki_sha256, root_spki_sha256: root_spki,
                };
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_client_hello_build(
    cfg: *const VuroTlsConfig,
    client_random: *const u8,
    client_x25519_pub: *const u8,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_try(|| {
        if cfg.is_null() || client_random.is_null() || client_x25519_pub.is_null() || out_len.is_null()
            || (out_cap > 0 && out_buf.is_null())
        {
            return Err(VURO_ERR_NULL_PTR);
        }
        let rnd = <[u8; 32]>::try_from(unsafe { std::slice::from_raw_parts(client_random, 32) }).unwrap();
        let pubk = <[u8; 32]>::try_from(unsafe { std::slice::from_raw_parts(client_x25519_pub, 32) }).unwrap();
        let wire = build_client_hello_bytes(unsafe { &*cfg }, &rnd, &pubk)?;
        unsafe { *out_len = wire.len(); }
        if out_cap < wire.len() { return Err(VURO_ERR_BUFFER_TOO_SMALL); }
        unsafe { std::ptr::copy_nonoverlapping(wire.as_ptr(), out_buf, wire.len()); }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls_system_root_count(out_count: *mut u32) -> i32 {
    ffi_try(|| {
        if out_count.is_null() { return Err(VURO_ERR_NULL_PTR); }
        unsafe { *out_count = u32::try_from(OsSystemTlsBridge::count_host_system_root_anchors()).unwrap_or(u32::MAX); }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509_builder::{CertSpec, mint_cert_with_oid, mint_ed25519_cert};
    use vuro_async_net_tls::crypto::x25519_public_key;

    #[test]
    fn wildcard_san_rules_follow_rfc6125() {
        assert_eq!(match_dns_san("api.example.test", "api.example.test"), Some(VURO_TLS_SAN_DNS_EXACT));
        assert_eq!(match_dns_san("*.example.test", "api.example.test"), Some(VURO_TLS_SAN_DNS_WILDCARD));
        for (p, h) in [("*.example.test", "example.test"), ("*.example.test", "a.b.example.test"), ("a*.example.test", "api.example.test"), ("*.test", "example.test"), ("a.*.example.test", "a.b.example.test")] {
            assert_eq!(match_dns_san(p, h), None, "{p} vs {h}");
        }
    }

    #[test]
    fn ed25519_chain_and_unsupported_oid_guards() {
        let (rs, is, ls, rog) = ([0x11; 32], [0x22; 32], [0x33; 32], [0x99; 32]);
        let root = mint_ed25519_cert(&CertSpec::ca("Root", 1, &rs, "Root", &rs, Some(1), b"250101000000Z", b"300101000000Z"));
        let inter = mint_ed25519_cert(&CertSpec::ca("Inter", 2, &is, "Root", &rs, Some(0), b"250101000000Z", b"300101000000Z"));
        let leaf = mint_ed25519_cert(&CertSpec::leaf("api.example.test", 3, &ls, "Inter", &is, &["api.example.test"], b"250101000000Z", b"300101000000Z"));
        let rogue = mint_ed25519_cert(&CertSpec::leaf("api.example.test", 4, &ls, "Rogue", &rog, &["api.example.test"], b"250101000000Z", b"300101000000Z"));
        let non_ca = mint_ed25519_cert(&CertSpec::leaf("NonCA", 5, &is, "Root", &rs, &["x.example.test"], b"250101000000Z", b"300101000000Z"));
        let under_non_ca = mint_ed25519_cert(&CertSpec::leaf("api.example.test", 6, &ls, "NonCA", &is, &["api.example.test"], b"250101000000Z", b"300101000000Z"));
        let rsa_oid_cert = mint_cert_with_oid(&CertSpec::leaf("api.example.test", 7, &ls, "Root", &rs, &["api.example.test"], b"250101000000Z", b"300101000000Z"), &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);

        let cfg = VuroTlsConfig { min_version: VURO_TLS_VERSION_1_3, sni: Some("api.example.test".into()), alpn: vec!["h2".into()], roots: vec![parse_cert_der(&root).unwrap()] };
        let chain = vec![parse_cert_der(&leaf).unwrap(), parse_cert_der(&inter).unwrap()];
        assert_eq!(verify_chain(&cfg, &chain, 1_780_000_000).unwrap().0, 3);
        assert_eq!(verify_chain(&cfg, &chain, 1_950_000_000), Err(VURO_ERR_TLS_CERT_EXPIRED));
        assert_eq!(verify_chain(&cfg, &chain, 1_700_000_000), Err(VURO_ERR_TLS_CERT_NOT_YET_VALID));
        let mut flipped = leaf.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert_eq!(verify_chain(&cfg, &[parse_cert_der(&flipped).unwrap(), parse_cert_der(&inter).unwrap()], 1_780_000_000), Err(VURO_ERR_TLS_BAD_SIGNATURE));
        assert_eq!(verify_chain(&cfg, &[parse_cert_der(&rogue).unwrap()], 1_780_000_000), Err(VURO_ERR_TLS_UNTRUSTED_ROOT));
        assert_eq!(verify_chain(&cfg, &[parse_cert_der(&under_non_ca).unwrap(), parse_cert_der(&non_ca).unwrap()], 1_780_000_000), Err(VURO_ERR_TLS_CA_CONSTRAINT));
        assert_eq!(parse_cert_der(&rsa_oid_cert).unwrap_err(), VURO_ERR_TLS_UNSUPPORTED_SIG_ALG);
        assert_eq!(parse_cert_der(&leaf[..leaf.len() / 2]).unwrap_err(), VURO_ERR_TLS_DECODE);

        let ch = build_client_hello_bytes(&cfg, &[0x55; 32], &x25519_public_key(&[0x42; 32])).unwrap();
        assert_eq!((&ch[0..3], ch[5]), (&[0x16, 0x03, 0x01][..], 0x01));
        assert!(ch.windows(7).any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]));
    }
}
