//! RFC 8446 TLS 1.3 Record Layer, `HKDF-SHA256` Key Schedule, `TLS_CHACHA20_POLY1305_SHA256`
//! Authenticated Stream Channel, Non-Blocking Handshake & System-TLS Bridge Hooks.
//! SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use vuro_pal::clock::fill_random;

use crate::crypto::{
    AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN, SHA256_LEN, Sha256, X25519_LEN,
    chacha20_poly1305_open, chacha20_poly1305_seal, constant_time_eq, hkdf_expand_label,
    hkdf_extract, hmac_sha256, sha256, x25519, x25519_public_key, zeroize_slice,
};
use crate::reactor::{NetReactor, SocketToken};
use crate::{NetTlsError, NetTlsResult};

pub const MAX_TLS13_PLAINTEXT_LEN: usize = 16_384;
pub const MAX_TLS13_CIPHERTEXT_LEN: usize = 16_640;
pub const TLS13_LEGACY_RECORD_VERSION: u16 = 0x0303;
pub const TLS13_VERSION: u16 = 0x0304;
pub const TLS13_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_FINISHED: u8 = 20;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13ContentType { ChangeCipherSpec = 20, Alert = 21, Handshake = 22, ApplicationData = 23 }

impl Tls13ContentType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v { 20 => Some(Self::ChangeCipherSpec), 21 => Some(Self::Alert), 22 => Some(Self::Handshake), 23 => Some(Self::ApplicationData), _ => None }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAlertDescription {
    CloseNotify = 0, UnexpectedMessage = 10, BadRecordMac = 20, RecordOverflow = 22,
    HandshakeFailure = 40, BadCertificate = 42, IllegalParameter = 47, DecodeError = 50,
    DecryptError = 51, ProtocolVersion = 70, InternalError = 80, MissingExtension = 109,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Role { Client, Server }

#[derive(Debug, Clone)]
pub struct SystemTlsPeerContext {
    pub sni_host: String,
    pub negotiated_alpn: Option<String>,
    pub peer_x25519_public: [u8; X25519_LEN],
    pub transcript_sha256: [u8; SHA256_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTlsDecision { Accept, Reject(&'static str) }

pub trait SystemTlsBridge: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn verify_peer(&self, ctx: &SystemTlsPeerContext) -> SystemTlsDecision;
}

pub struct OsSystemTlsBridge {
    expected_sni: Option<String>,
    pinned_peer_key_sha256: Option<[u8; SHA256_LEN]>,
    require_system_ca_bundle: bool,
}

impl OsSystemTlsBridge {
    pub fn permissive_with_sni(expected_sni: impl Into<String>) -> Self {
        Self { expected_sni: Some(expected_sni.into()), pinned_peer_key_sha256: None, require_system_ca_bundle: false }
    }
    pub fn with_pinned_key_sha256(mut self, digest: [u8; SHA256_LEN]) -> Self { self.pinned_peer_key_sha256 = Some(digest); self }
    pub fn with_system_ca_probe(mut self, required: bool) -> Self { self.require_system_ca_bundle = required; self }

    pub fn count_host_system_root_anchors() -> usize {
        for p in ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"] {
            if Path::new(p).is_file() {
                if let Ok(pem) = std::fs::read_to_string(p) {
                    let n = pem.matches("-----BEGIN CERTIFICATE-----").count();
                    if n > 0 { return n; }
                }
            }
        }
        0
    }
}

impl SystemTlsBridge for OsSystemTlsBridge {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "macos")] { "darwin-system-trust-bridge" }
        #[cfg(target_os = "linux")] { "linux-system-ca-bridge" }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))] { "portable-system-tls-bridge" }
    }

    fn verify_peer(&self, ctx: &SystemTlsPeerContext) -> SystemTlsDecision {
        if self.require_system_ca_bundle && Self::count_host_system_root_anchors() == 0 {
            return SystemTlsDecision::Reject("OS root CA bundle missing or empty");
        }
        if let Some(ref exp) = self.expected_sni {
            if !exp.is_empty() && !ctx.sni_host.eq_ignore_ascii_case(exp) {
                return SystemTlsDecision::Reject("SNI hostname mismatch");
            }
        }
        if let Some(ref pin) = self.pinned_peer_key_sha256 {
            if !constant_time_eq(pin, &sha256(&ctx.peer_x25519_public)) {
                return SystemTlsDecision::Reject("pinned peer key SHA-256 mismatch");
            }
        }
        SystemTlsDecision::Accept
    }
}

#[derive(Clone)]
pub struct Tls13TrafficKeys { pub secret: [u8; SHA256_LEN], pub key: [u8; AEAD_KEY_LEN], pub iv: [u8; AEAD_NONCE_LEN] }

impl Tls13TrafficKeys {
    pub fn from_traffic_secret(secret: [u8; SHA256_LEN]) -> NetTlsResult<Self> {
        let (mut key, mut iv) = ([0u8; AEAD_KEY_LEN], [0u8; AEAD_NONCE_LEN]);
        hkdf_expand_label(&secret, b"key", b"", &mut key)?;
        hkdf_expand_label(&secret, b"iv", b"", &mut iv)?;
        Ok(Self { secret, key, iv })
    }

    #[inline]
    pub fn derive_record_nonce(&self, seq: u64) -> [u8; AEAD_NONCE_LEN] {
        let (mut nonce, s) = (self.iv, seq.to_be_bytes());
        for i in 0..8 { nonce[4 + i] ^= s[i]; }
        nonce
    }

    pub fn next_generation(&self) -> NetTlsResult<Self> {
        let mut next = [0u8; SHA256_LEN];
        hkdf_expand_label(&self.secret, b"traffic upd", b"", &mut next)?;
        Self::from_traffic_secret(next)
    }
}

impl Drop for Tls13TrafficKeys {
    fn drop(&mut self) { zeroize_slice(&mut self.secret); zeroize_slice(&mut self.key); zeroize_slice(&mut self.iv); }
}

pub struct Tls13KeySchedule { early: [u8; SHA256_LEN], handshake: [u8; SHA256_LEN], master: [u8; SHA256_LEN] }

impl Tls13KeySchedule {
    pub fn new(psk: Option<&[u8]>, ecdhe_shared: &[u8; X25519_LEN]) -> NetTlsResult<Self> {
        let (zeros, empty_h) = ([0u8; SHA256_LEN], sha256(b""));
        let early = hkdf_extract(&zeros, psk.unwrap_or(&zeros));
        let (mut d0, mut d1) = ([0u8; SHA256_LEN], [0u8; SHA256_LEN]);
        hkdf_expand_label(&early, b"derived", &empty_h, &mut d0)?;
        let handshake = hkdf_extract(&d0, ecdhe_shared);
        hkdf_expand_label(&handshake, b"derived", &empty_h, &mut d1)?;
        let master = hkdf_extract(&d1, &zeros);
        zeroize_slice(&mut d0); zeroize_slice(&mut d1);
        Ok(Self { early, handshake, master })
    }

    pub fn handshake_traffic_keys(&self, hello_thash: &[u8; SHA256_LEN]) -> NetTlsResult<(Tls13TrafficKeys, Tls13TrafficKeys)> {
        let (mut c, mut s) = ([0u8; SHA256_LEN], [0u8; SHA256_LEN]);
        hkdf_expand_label(&self.handshake, b"c hs traffic", hello_thash, &mut c)?;
        hkdf_expand_label(&self.handshake, b"s hs traffic", hello_thash, &mut s)?;
        Ok((Tls13TrafficKeys::from_traffic_secret(c)?, Tls13TrafficKeys::from_traffic_secret(s)?))
    }

    pub fn application_traffic_keys(&self, hs_thash: &[u8; SHA256_LEN]) -> NetTlsResult<(Tls13TrafficKeys, Tls13TrafficKeys)> {
        let (mut c, mut s) = ([0u8; SHA256_LEN], [0u8; SHA256_LEN]);
        hkdf_expand_label(&self.master, b"c ap traffic", hs_thash, &mut c)?;
        hkdf_expand_label(&self.master, b"s ap traffic", hs_thash, &mut s)?;
        Ok((Tls13TrafficKeys::from_traffic_secret(c)?, Tls13TrafficKeys::from_traffic_secret(s)?))
    }

    pub fn compute_finished_verify_data(base_secret: &[u8; SHA256_LEN], thash: &[u8; SHA256_LEN]) -> NetTlsResult<[u8; SHA256_LEN]> {
        let mut fk = [0u8; SHA256_LEN];
        hkdf_expand_label(base_secret, b"finished", b"", &mut fk)?;
        let mac = hmac_sha256(&fk, thash);
        zeroize_slice(&mut fk);
        Ok(mac)
    }
}

impl Drop for Tls13KeySchedule {
    fn drop(&mut self) { zeroize_slice(&mut self.early); zeroize_slice(&mut self.handshake); zeroize_slice(&mut self.master); }
}

pub struct Tls13RecordCodec { keys: Tls13TrafficKeys, seq: u64, poisoned: bool }

impl Tls13RecordCodec {
    pub fn new(keys: Tls13TrafficKeys) -> Self { Self { keys, seq: 0, poisoned: false } }
    #[inline] pub const fn sequence_number(&self) -> u64 { self.seq }
    #[inline] pub const fn is_poisoned(&self) -> bool { self.poisoned }

    pub fn update_traffic_keys(&mut self) -> NetTlsResult<()> {
        if self.poisoned { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
        self.keys = self.keys.next_generation()?;
        self.seq = 0;
        Ok(())
    }

    pub fn seal_record(&mut self, inner_type: Tls13ContentType, content: &[u8], padding_len: usize) -> NetTlsResult<Vec<u8>> {
        if self.poisoned { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
        if content.len() > MAX_TLS13_PLAINTEXT_LEN { return Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow)); }
        let inner_len = content.len().checked_add(1).and_then(|n| n.checked_add(padding_len))
            .ok_or(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow))?;
        let ct_len = inner_len + AEAD_TAG_LEN;
        if ct_len > MAX_TLS13_CIPHERTEXT_LEN { return Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow)); }
        if self.seq == u64::MAX { self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::InternalError)); }

        let mut inner = Vec::with_capacity(inner_len);
        inner.extend_from_slice(content); inner.push(inner_type as u8);
        if padding_len > 0 { inner.resize(inner_len, 0u8); }

        let hdr = [23u8, 0x03, 0x03, (ct_len >> 8) as u8, (ct_len & 0xff) as u8];
        let nonce = self.keys.derive_record_nonce(self.seq);
        self.seq += 1;
        let enc = chacha20_poly1305_seal(&self.keys.key, &nonce, &hdr, &inner);
        zeroize_slice(&mut inner);
        let mut rec = Vec::with_capacity(5 + enc.len());
        rec.extend_from_slice(&hdr); rec.extend_from_slice(&enc);
        Ok(rec)
    }

    pub fn open_record(&mut self, wire: &[u8]) -> NetTlsResult<(Tls13ContentType, Vec<u8>)> {
        if self.poisoned { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
        if wire.len() < 5 { self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecodeError)); }
        if wire[0] != 23 { self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage)); }
        if u16::from_be_bytes([wire[1], wire[2]]) != TLS13_LEGACY_RECORD_VERSION {
            self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::ProtocolVersion));
        }
        let body_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        if body_len > MAX_TLS13_CIPHERTEXT_LEN { self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow)); }
        if body_len < 1 + AEAD_TAG_LEN || wire.len() != 5 + body_len {
            self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecodeError));
        }
        if self.seq == u64::MAX { self.poisoned = true; return Err(NetTlsError::TlsAlert(TlsAlertDescription::InternalError)); }

        let nonce = self.keys.derive_record_nonce(self.seq);
        let mut inner = chacha20_poly1305_open(&self.keys.key, &nonce, &wire[..5], &wire[5..])
            .inspect_err(|_| { self.poisoned = true; })?;
        self.seq += 1;

        let Some(pos) = inner.iter().rposition(|&b| b != 0) else {
            zeroize_slice(&mut inner); self.poisoned = true;
            return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage));
        };
        let Some(ct) = Tls13ContentType::from_u8(inner[pos]) else {
            zeroize_slice(&mut inner); self.poisoned = true;
            return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage));
        };
        if pos > MAX_TLS13_PLAINTEXT_LEN {
            zeroize_slice(&mut inner); self.poisoned = true;
            return Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow));
        }
        inner.truncate(pos);
        Ok((ct, inner))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    ClientWaitServerHello, ClientWaitServerFinished, ServerWaitClientHello,
    ServerWaitClientFinished, Established, ClosedOrFailed,
}

pub struct Tls13Stream {
    role: Tls13Role, phase: HandshakePhase, sni_host: String,
    local_sk: [u8; X25519_LEN], local_random: [u8; 32], peer_pk: [u8; X25519_LEN],
    transcript: Sha256, schedule: Option<Tls13KeySchedule>,
    hs_read: Option<Tls13RecordCodec>, hs_write: Option<Tls13RecordCodec>,
    client_hs_secret: [u8; SHA256_LEN],
    app_read: Option<Tls13RecordCodec>, app_write: Option<Tls13RecordCodec>,
    rx_wire: VecDeque<u8>, tx_wire: VecDeque<u8>,
    app_plaintext_rx: VecDeque<u8>, pending_app_tx: VecDeque<u8>,
    bridge: Option<Arc<dyn SystemTlsBridge>>, peer_closed: bool,
}

impl Tls13Stream {
    pub fn new_client(sni_host: impl Into<String>, bridge: Option<Arc<dyn SystemTlsBridge>>) -> NetTlsResult<Self> {
        let (mut sk, mut rnd) = ([0u8; X25519_LEN], [0u8; 32]);
        fill_random(&mut sk).map_err(|_| NetTlsError::TlsAlert(TlsAlertDescription::InternalError))?;
        fill_random(&mut rnd).map_err(|_| NetTlsError::TlsAlert(TlsAlertDescription::InternalError))?;
        Self::new_client_deterministic(sni_host, sk, rnd, bridge)
    }

    pub fn new_client_deterministic(sni_host: impl Into<String>, sk: [u8; X25519_LEN], rnd: [u8; 32], bridge: Option<Arc<dyn SystemTlsBridge>>) -> NetTlsResult<Self> {
        let sni = sni_host.into();
        if sni.len() > 253 { return Err(NetTlsError::InvalidArgument("SNI hostname > 253 bytes")); }
        let mut s = Self::empty(Tls13Role::Client, HandshakePhase::ClientWaitServerHello, sni, sk, rnd, bridge);
        s.emit_client_hello();
        Ok(s)
    }

    pub fn new_server(bridge: Option<Arc<dyn SystemTlsBridge>>) -> NetTlsResult<Self> {
        let (mut sk, mut rnd) = ([0u8; X25519_LEN], [0u8; 32]);
        fill_random(&mut sk).map_err(|_| NetTlsError::TlsAlert(TlsAlertDescription::InternalError))?;
        fill_random(&mut rnd).map_err(|_| NetTlsError::TlsAlert(TlsAlertDescription::InternalError))?;
        Ok(Self::new_server_deterministic(sk, rnd, bridge))
    }

    pub fn new_server_deterministic(sk: [u8; X25519_LEN], rnd: [u8; 32], bridge: Option<Arc<dyn SystemTlsBridge>>) -> Self {
        Self::empty(Tls13Role::Server, HandshakePhase::ServerWaitClientHello, String::new(), sk, rnd, bridge)
    }

    fn empty(role: Tls13Role, phase: HandshakePhase, sni_host: String, local_sk: [u8; 32], local_random: [u8; 32], bridge: Option<Arc<dyn SystemTlsBridge>>) -> Self {
        Self {
            role, phase, sni_host, local_sk, local_random, peer_pk: [0; 32], transcript: Sha256::new(),
            schedule: None, hs_read: None, hs_write: None, client_hs_secret: [0; 32],
            app_read: None, app_write: None, rx_wire: VecDeque::with_capacity(4096),
            tx_wire: VecDeque::with_capacity(4096), app_plaintext_rx: VecDeque::with_capacity(4096),
            pending_app_tx: VecDeque::new(), bridge, peer_closed: false,
        }
    }

    #[inline] pub const fn role(&self) -> Tls13Role { self.role }
    #[inline] pub fn is_established(&self) -> bool { self.phase == HandshakePhase::Established }
    #[inline] pub fn is_peer_closed(&self) -> bool { self.peer_closed }
    #[inline] pub fn negotiated_sni(&self) -> &str { &self.sni_host }
    #[inline] pub fn has_pending_tx_wire(&self) -> bool { !self.tx_wire.is_empty() }

    pub fn write_plaintext(&mut self, data: &[u8]) -> NetTlsResult<()> {
        if self.phase == HandshakePhase::ClosedOrFailed { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
        if self.phase == HandshakePhase::Established { self.seal_app_chunks(data)?; } else { self.pending_app_tx.extend(data); }
        Ok(())
    }

    pub fn read_plaintext(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.app_plaintext_rx.len());
        for slot in &mut out[..n] { *slot = self.app_plaintext_rx.pop_front().unwrap(); }
        n
    }

    pub fn drain_all_plaintext(&mut self) -> Vec<u8> { self.app_plaintext_rx.drain(..).collect() }

    pub fn feed_rx_wire(&mut self, wire: &[u8]) -> NetTlsResult<()> {
        if self.phase == HandshakePhase::ClosedOrFailed { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
        self.rx_wire.extend(wire);
        if let Err(e) = self.advance() { self.phase = HandshakePhase::ClosedOrFailed; return Err(e); }
        Ok(())
    }

    pub fn drain_tx_wire(&mut self, max_bytes: usize) -> Vec<u8> {
        self.tx_wire.drain(..max_bytes.min(self.tx_wire.len())).collect()
    }

    pub fn send_close_notify(&mut self) -> NetTlsResult<()> {
        if let Some(ref mut w) = self.app_write {
            self.tx_wire.extend(w.seal_record(Tls13ContentType::Alert, &[1, TlsAlertDescription::CloseNotify as u8], 0)?);
        }
        Ok(())
    }

    pub fn drive_on_reactor(&mut self, reactor: &mut NetReactor, token: SocketToken) -> NetTlsResult<()> {
        self.flush_tx_on_reactor(reactor, token)?;
        let mut scratch = [0u8; 16_645];
        loop {
            match reactor.tcp_recv(token, &mut scratch) {
                Ok(0) => { self.peer_closed = true; break; }
                Ok(n) => self.feed_rx_wire(&scratch[..n])?,
                Err(NetTlsError::WouldBlock) => break,
                Err(e) => { self.phase = HandshakePhase::ClosedOrFailed; return Err(e); }
            }
        }
        self.flush_tx_on_reactor(reactor, token)
    }

    fn flush_tx_on_reactor(&mut self, reactor: &mut NetReactor, token: SocketToken) -> NetTlsResult<()> {
        while !self.tx_wire.is_empty() {
            let chunk = self.tx_wire.make_contiguous();
            match reactor.tcp_send(token, chunk) {
                Ok(0) | Err(NetTlsError::WouldBlock) => break,
                Ok(n) => { self.tx_wire.drain(..n); }
                Err(e) => { self.phase = HandshakePhase::ClosedOrFailed; return Err(e); }
            }
        }
        Ok(())
    }

    fn seal_app_chunks(&mut self, data: &[u8]) -> NetTlsResult<()> {
        let w = self.app_write.as_mut().ok_or(NetTlsError::TlsAlert(TlsAlertDescription::InternalError))?;
        if data.is_empty() { self.tx_wire.extend(w.seal_record(Tls13ContentType::ApplicationData, b"", 0)?); return Ok(()); }
        for chunk in data.chunks(MAX_TLS13_PLAINTEXT_LEN) {
            self.tx_wire.extend(w.seal_record(Tls13ContentType::ApplicationData, chunk, 0)?);
        }
        Ok(())
    }

    fn emit_plain_hs(&mut self, hs_msg: &[u8]) {
        self.transcript.update(hs_msg);
        self.tx_wire.push_back(Tls13ContentType::Handshake as u8);
        self.tx_wire.extend(TLS13_LEGACY_RECORD_VERSION.to_be_bytes());
        self.tx_wire.extend((hs_msg.len() as u16).to_be_bytes());
        self.tx_wire.extend(hs_msg.iter().copied());
    }

    fn emit_client_hello(&mut self) {
        let (pk, sni) = (x25519_public_key(&self.local_sk), self.sni_host.as_bytes());
        let blen = 71 + sni.len();
        let mut m = Vec::with_capacity(4 + blen);
        m.extend_from_slice(&[HS_CLIENT_HELLO, ((blen >> 16) & 0xff) as u8, ((blen >> 8) & 0xff) as u8, (blen & 0xff) as u8]);
        m.extend_from_slice(&TLS13_LEGACY_RECORD_VERSION.to_be_bytes());
        m.extend_from_slice(&self.local_random);
        m.extend_from_slice(&TLS13_CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
        m.extend_from_slice(&TLS13_VERSION.to_be_bytes());
        m.extend_from_slice(&pk);
        m.push(sni.len() as u8); m.extend_from_slice(sni);
        self.emit_plain_hs(&m);
    }

    fn emit_server_hello_and_finished(&mut self) -> NetTlsResult<()> {
        let pk = x25519_public_key(&self.local_sk);
        let mut sh = Vec::with_capacity(74);
        sh.extend_from_slice(&[HS_SERVER_HELLO, 0, 0, 70]);
        sh.extend_from_slice(&TLS13_LEGACY_RECORD_VERSION.to_be_bytes());
        sh.extend_from_slice(&self.local_random);
        sh.extend_from_slice(&TLS13_CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
        sh.extend_from_slice(&TLS13_VERSION.to_be_bytes());
        sh.extend_from_slice(&pk);
        self.emit_plain_hs(&sh);

        let shared = x25519(&self.local_sk, &self.peer_pk);
        if constant_time_eq(&shared, &[0u8; 32]) { return Err(NetTlsError::TlsAlert(TlsAlertDescription::IllegalParameter)); }
        let sched = Tls13KeySchedule::new(None, &shared)?;
        let (c_hs, s_hs) = sched.handshake_traffic_keys(&self.transcript.clone().finalize())?;
        self.client_hs_secret = c_hs.secret;
        let s_hs_sec = s_hs.secret;
        let mut hs_w = Tls13RecordCodec::new(s_hs);
        self.hs_read = Some(Tls13RecordCodec::new(c_hs));

        let ee = [HS_ENCRYPTED_EXTENSIONS, 0, 0, 0];
        self.transcript.update(&ee);
        self.tx_wire.extend(hs_w.seal_record(Tls13ContentType::Handshake, &ee, 0)?);

        let vdata = Tls13KeySchedule::compute_finished_verify_data(&s_hs_sec, &self.transcript.clone().finalize())?;
        let mut sfin = Vec::with_capacity(36);
        sfin.extend_from_slice(&[HS_FINISHED, 0, 0, 32]); sfin.extend_from_slice(&vdata);
        self.transcript.update(&sfin);
        self.tx_wire.extend(hs_w.seal_record(Tls13ContentType::Handshake, &sfin, 0)?);

        let (c_ap, s_ap) = sched.application_traffic_keys(&self.transcript.clone().finalize())?;
        self.app_read = Some(Tls13RecordCodec::new(c_ap));
        self.app_write = Some(Tls13RecordCodec::new(s_ap));
        self.hs_write = Some(hs_w); self.schedule = Some(sched);
        self.phase = HandshakePhase::ServerWaitClientFinished;
        Ok(())
    }

    fn pop_wire_record(&mut self) -> NetTlsResult<Option<Vec<u8>>> {
        if self.rx_wire.len() < 5 { return Ok(None); }
        if u16::from_be_bytes([self.rx_wire[1], self.rx_wire[2]]) != TLS13_LEGACY_RECORD_VERSION {
            return Err(NetTlsError::TlsAlert(TlsAlertDescription::ProtocolVersion));
        }
        let blen = u16::from_be_bytes([self.rx_wire[3], self.rx_wire[4]]) as usize;
        if blen > MAX_TLS13_CIPHERTEXT_LEN { return Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow)); }
        if self.rx_wire.len() < 5 + blen { return Ok(None); }
        Ok(Some(self.rx_wire.drain(..5 + blen).collect()))
    }

    fn check_bridge(&self) -> NetTlsResult<()> {
        if let Some(ref b) = self.bridge {
            let ctx = SystemTlsPeerContext {
                sni_host: self.sni_host.clone(), negotiated_alpn: None,
                peer_x25519_public: self.peer_pk, transcript_sha256: self.transcript.clone().finalize(),
            };
            if let SystemTlsDecision::Reject(r) = b.verify_peer(&ctx) { return Err(NetTlsError::SystemTlsRejected(r)); }
        }
        Ok(())
    }

    fn advance(&mut self) -> NetTlsResult<()> {
        while let Some(rec) = self.pop_wire_record()? {
            if rec[0] == Tls13ContentType::ChangeCipherSpec as u8 && self.phase != HandshakePhase::Established {
                if rec.len() == 6 && rec[5] == 1 { continue; }
                return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage));
            }
            match self.phase {
                HandshakePhase::ServerWaitClientHello => {
                    let hs = &rec[5..];
                    if rec[0] != 22 || hs.len() < 75 || hs[0] != HS_CLIENT_HELLO {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecodeError));
                    }
                    let dlen = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
                    if dlen + 4 != hs.len() || 75 + (hs[74] as usize) != hs.len() {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecodeError));
                    }
                    if u16::from_be_bytes([hs[38], hs[39]]) != TLS13_CIPHER_CHACHA20_POLY1305_SHA256 || u16::from_be_bytes([hs[40], hs[41]]) != TLS13_VERSION {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::HandshakeFailure));
                    }
                    self.peer_pk.copy_from_slice(&hs[42..74]);
                    self.sni_host = std::str::from_utf8(&hs[75..]).map_err(|_| NetTlsError::TlsAlert(TlsAlertDescription::IllegalParameter))?.to_string();
                    self.transcript.update(hs);
                    self.check_bridge()?;
                    self.emit_server_hello_and_finished()?;
                }
                HandshakePhase::ClientWaitServerHello => {
                    let hs = &rec[5..];
                    if rec[0] != 22 || hs.len() != 74 || hs[0] != HS_SERVER_HELLO {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecodeError));
                    }
                    if u16::from_be_bytes([hs[38], hs[39]]) != TLS13_CIPHER_CHACHA20_POLY1305_SHA256 || u16::from_be_bytes([hs[40], hs[41]]) != TLS13_VERSION {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::HandshakeFailure));
                    }
                    self.peer_pk.copy_from_slice(&hs[42..74]);
                    self.transcript.update(hs);
                    let shared = x25519(&self.local_sk, &self.peer_pk);
                    if constant_time_eq(&shared, &[0u8; 32]) { return Err(NetTlsError::TlsAlert(TlsAlertDescription::IllegalParameter)); }
                    let sched = Tls13KeySchedule::new(None, &shared)?;
                    let (c_hs, s_hs) = sched.handshake_traffic_keys(&self.transcript.clone().finalize())?;
                    self.client_hs_secret = c_hs.secret;
                    self.hs_write = Some(Tls13RecordCodec::new(c_hs));
                    self.hs_read = Some(Tls13RecordCodec::new(s_hs));
                    self.schedule = Some(sched);
                    self.phase = HandshakePhase::ClientWaitServerFinished;
                }
                HandshakePhase::ClientWaitServerFinished => {
                    let reader = self.hs_read.as_mut().unwrap();
                    let (ct, msg) = reader.open_record(&rec)?;
                    if ct != Tls13ContentType::Handshake || msg.len() < 4 { return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage)); }
                    if msg[0] == HS_ENCRYPTED_EXTENSIONS { self.transcript.update(&msg); continue; }
                    if msg[0] != HS_FINISHED || msg.len() != 36 { return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage)); }
                    let exp = Tls13KeySchedule::compute_finished_verify_data(&reader.keys.secret, &self.transcript.clone().finalize())?;
                    if !constant_time_eq(&exp, &msg[4..]) { return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecryptError)); }
                    self.transcript.update(&msg);
                    self.check_bridge()?;

                    let full_h = self.transcript.clone().finalize();
                    let (c_ap, s_ap) = self.schedule.as_ref().unwrap().application_traffic_keys(&full_h)?;
                    self.app_write = Some(Tls13RecordCodec::new(c_ap));
                    self.app_read = Some(Tls13RecordCodec::new(s_ap));

                    let cv = Tls13KeySchedule::compute_finished_verify_data(&self.client_hs_secret, &full_h)?;
                    let mut cfin = Vec::with_capacity(36);
                    cfin.extend_from_slice(&[HS_FINISHED, 0, 0, 32]); cfin.extend_from_slice(&cv);
                    self.transcript.update(&cfin);
                    self.tx_wire.extend(self.hs_write.as_mut().unwrap().seal_record(Tls13ContentType::Handshake, &cfin, 0)?);
                    self.enter_established()?;
                }
                HandshakePhase::ServerWaitClientFinished => {
                    let (ct, msg) = self.hs_read.as_mut().unwrap().open_record(&rec)?;
                    if ct != Tls13ContentType::Handshake || msg.len() != 36 || msg[0] != HS_FINISHED {
                        return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage));
                    }
                    let exp = Tls13KeySchedule::compute_finished_verify_data(&self.client_hs_secret, &self.transcript.clone().finalize())?;
                    if !constant_time_eq(&exp, &msg[4..]) { return Err(NetTlsError::TlsAlert(TlsAlertDescription::DecryptError)); }
                    self.transcript.update(&msg);
                    self.enter_established()?;
                }
                HandshakePhase::Established => {
                    let (ct, pt) = self.app_read.as_mut().unwrap().open_record(&rec)?;
                    match ct {
                        Tls13ContentType::ApplicationData => self.app_plaintext_rx.extend(pt),
                        Tls13ContentType::Alert if pt.len() >= 2 && pt[1] == TlsAlertDescription::CloseNotify as u8 => self.peer_closed = true,
                        Tls13ContentType::Handshake => {}
                        _ => return Err(NetTlsError::TlsAlert(TlsAlertDescription::UnexpectedMessage)),
                    }
                }
                HandshakePhase::ClosedOrFailed => return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)),
            }
        }
        Ok(())
    }

    fn enter_established(&mut self) -> NetTlsResult<()> {
        self.phase = HandshakePhase::Established;
        if !self.pending_app_tx.is_empty() {
            let pending: Vec<u8> = self.pending_app_tx.drain(..).collect();
            self.seal_app_chunks(&pending)?;
        }
        Ok(())
    }
}

impl Drop for Tls13Stream {
    fn drop(&mut self) { zeroize_slice(&mut self.local_sk); zeroize_slice(&mut self.client_hs_secret); }
}
