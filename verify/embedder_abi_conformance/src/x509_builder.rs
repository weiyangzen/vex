// SPDX-License-Identifier: Apache-2.0
//! Minimal deterministic RFC 5280 Ed25519 X.509 v3 DER encoder for tests/fixtures.

use vuro_open_idls::crypto::{ed25519_public_key, ed25519_sign};

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

pub struct CertSpec<'a> {
    pub subject_cn: &'a str,
    pub serial: u8,
    pub subject_seed: &'a [u8; 32],
    pub issuer_cn: &'a str,
    pub issuer_seed: &'a [u8; 32],
    pub is_ca: bool,
    pub path_len: Option<u8>,
    pub dns_sans: &'a [&'a str],
    pub not_before_utc: &'a [u8],
    pub not_after_utc: &'a [u8],
}

impl<'a> CertSpec<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn ca(subject_cn: &'a str, serial: u8, subject_seed: &'a [u8; 32], issuer_cn: &'a str, issuer_seed: &'a [u8; 32], path_len: Option<u8>, not_before_utc: &'a [u8], not_after_utc: &'a [u8]) -> Self {
        Self { subject_cn, serial, subject_seed, issuer_cn, issuer_seed, is_ca: true, path_len, dns_sans: &[], not_before_utc, not_after_utc }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn leaf(subject_cn: &'a str, serial: u8, subject_seed: &'a [u8; 32], issuer_cn: &'a str, issuer_seed: &'a [u8; 32], dns_sans: &'a [&'a str], not_before_utc: &'a [u8], not_after_utc: &'a [u8]) -> Self {
        Self { subject_cn, serial, subject_seed, issuer_cn, issuer_seed, is_ca: false, path_len: None, dns_sans, not_before_utc, not_after_utc }
    }
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    if val.len() < 0x80 { out.push(val.len() as u8); }
    else if val.len() <= 0xff { out.extend_from_slice(&[0x81, val.len() as u8]); }
    else { out.extend_from_slice(&[0x82, (val.len() >> 8) as u8, (val.len() & 0xff) as u8]); }
    out.extend_from_slice(val);
    out
}

fn bit_string(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(unused);
    v.extend_from_slice(bytes);
    tlv(0x03, &v)
}

fn dn_cn(cn: &str) -> Vec<u8> {
    tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(0x06, OID_CN), tlv(0x0c, cn.as_bytes())].concat())))
}

fn ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(0x06, oid);
    if critical { body.extend_from_slice(&tlv(0x01, &[0xff])); }
    body.extend_from_slice(&tlv(0x04, value));
    tlv(0x30, &body)
}

pub fn mint_ed25519_cert(spec: &CertSpec<'_>) -> Vec<u8> { mint_cert_with_oid(spec, OID_ED25519) }

pub fn mint_cert_with_oid(spec: &CertSpec<'_>, sig_oid: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &tlv(0x06, sig_oid));
    let spki = tlv(0x30, &[alg.clone(), bit_string(0, &ed25519_public_key(spec.subject_seed))].concat());
    let validity = tlv(0x30, &[tlv(0x17, spec.not_before_utc), tlv(0x17, spec.not_after_utc)].concat());
    let mut bc = Vec::new();
    if spec.is_ca {
        bc.extend_from_slice(&tlv(0x01, &[0xff]));
        if let Some(pl) = spec.path_len { bc.extend_from_slice(&tlv(0x02, &[pl])); }
    }
    let mut exts = ext(OID_BASIC_CONSTRAINTS, spec.is_ca, &tlv(0x30, &bc));
    if spec.is_ca { exts.extend_from_slice(&ext(OID_KEY_USAGE, true, &bit_string(1, &[0x06]))); }
    if !spec.dns_sans.is_empty() {
        let names: Vec<u8> = spec.dns_sans.iter().flat_map(|d| tlv(0x82, d.as_bytes())).collect();
        exts.extend_from_slice(&ext(OID_SAN, false, &tlv(0x30, &names)));
    }
    let tbs = tlv(0x30, &[
        tlv(0xa0, &tlv(0x02, &[2])), tlv(0x02, &[spec.serial]), alg.clone(),
        dn_cn(spec.issuer_cn), validity, dn_cn(spec.subject_cn), spki, tlv(0xa3, &tlv(0x30, &exts)),
    ].concat());
    let sig = ed25519_sign(spec.issuer_seed, &tbs);
    tlv(0x30, &[tbs, alg, bit_string(0, &sig)].concat())
}
