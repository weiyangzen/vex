//! Strict ISO C11 ABI entry points exported in `libvuro_async_net_tls.a` (`include/vuro_async_net_tls.h`).
//! SPDX-License-Identifier: Apache-2.0

use std::ffi::CStr;
use std::net::SocketAddr;
use std::os::raw::c_char;
use std::slice;

use crate::crypto::{AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN, SHA256_LEN, chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::dst::{DstFaultProfile, DstNetworkOracle, DstSeed};
use crate::reactor::{NetReactor, ReactorCompletion, ReactorConfig};
use crate::ssrf_dialer::{EgressPolicy, SsrfDialer, validate_socket_addr_egress};
use crate::tls13_stream::{MAX_TLS13_CIPHERTEXT_LEN, MAX_TLS13_PLAINTEXT_LEN, Tls13ContentType, Tls13TrafficKeys};
use crate::NetTlsError;

pub struct VuroNetReactor { inner: NetReactor }

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_create(max_sockets: u32) -> *mut VuroNetReactor {
    let cap = if max_sockets == 0 { 1024 } else { max_sockets as usize };
    match NetReactor::with_config(ReactorConfig { max_sockets: cap, ..ReactorConfig::default() }) {
        Ok(inner) => Box::into_raw(Box::new(VuroNetReactor { inner })),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_destroy(reactor: *mut VuroNetReactor) {
    if !reactor.is_null() { drop(Box::from_raw(reactor)); }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_backend_kind(reactor: *const VuroNetReactor) -> u8 {
    if reactor.is_null() { 0 } else { (*reactor).inner.backend() as u8 }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_submit_nop(reactor: *mut VuroNetReactor, user_data: u64) -> i32 {
    if reactor.is_null() { return -22; }
    if (*reactor).inner.submit_nop(user_data).is_ok() { 0 } else { -5 }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_arm_timer_ms(reactor: *mut VuroNetReactor, timer_id: u64, duration_ms: u64, user_data: u64) -> i32 {
    if reactor.is_null() || timer_id == 0 { return -22; }
    if (*reactor).inner.arm_timer(timer_id, duration_ms.saturating_mul(1_000_000).max(1_000), false, user_data).is_ok() { 0 } else { -5 }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_reactor_poll(reactor: *mut VuroNetReactor, timeout_ms: i64, out_cq: *mut ReactorCompletion, max_cq: usize) -> i32 {
    if reactor.is_null() || (out_cq.is_null() && max_cq > 0) { return -22; }
    if max_cq == 0 { return 0; }
    let timeout = if timeout_ms < 0 { None } else { Some(timeout_ms as u64) };
    match (*reactor).inner.poll(timeout, slice::from_raw_parts_mut(out_cq, max_cq)) {
        Ok(n) => n.min(i32::MAX as usize) as i32,
        Err(_) => -5,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ssrf_check_addr_str(addr_port_utf8: *const c_char) -> i32 {
    if addr_port_utf8.is_null() { return -22; }
    let Ok(s) = CStr::from_ptr(addr_port_utf8).to_str() else { return -22; };
    let policy = EgressPolicy::default();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return match validate_socket_addr_egress(sa, &policy) {
            Ok(()) => 0,
            Err(NetTlsError::SsrfBlocked(r)) => r as i32,
            Err(_) => -22,
        };
    }
    let Some((host, ps)) = s.rsplit_once(':') else { return -22; };
    let Ok(port) = ps.parse::<u16>() else { return -22; };
    match SsrfDialer::new(policy).resolve_and_pin(host, port) {
        Ok(_) => 0,
        Err(NetTlsError::SsrfBlocked(r)) => r as i32,
        Err(_) => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls13_derive_traffic_keys(secret_ptr: *const u8, out_key: *mut u8, out_iv: *mut u8) -> i32 {
    if secret_ptr.is_null() || out_key.is_null() || out_iv.is_null() { return -22; }
    let mut sec = [0u8; SHA256_LEN];
    sec.copy_from_slice(slice::from_raw_parts(secret_ptr, SHA256_LEN));
    match Tls13TrafficKeys::from_traffic_secret(sec) {
        Ok(tk) => {
            slice::from_raw_parts_mut(out_key, AEAD_KEY_LEN).copy_from_slice(&tk.key);
            slice::from_raw_parts_mut(out_iv, AEAD_NONCE_LEN).copy_from_slice(&tk.iv);
            0
        }
        Err(_) => -22,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls13_seal_record(
    key: *const u8, iv: *const u8, seq: u64, inner_ct: u8, pt_ptr: *const u8, pt_len: usize, out_wire: *mut u8, out_cap: usize,
) -> i32 {
    if key.is_null() || iv.is_null() || out_wire.is_null() || (pt_ptr.is_null() && pt_len > 0) { return -22; }
    if pt_len > MAX_TLS13_PLAINTEXT_LEN || seq == u64::MAX || Tls13ContentType::from_u8(inner_ct).is_none() { return -22; }
    let (mut k, mut v) = ([0u8; AEAD_KEY_LEN], [0u8; AEAD_NONCE_LEN]);
    k.copy_from_slice(slice::from_raw_parts(key, AEAD_KEY_LEN));
    v.copy_from_slice(slice::from_raw_parts(iv, AEAD_NONCE_LEN));
    let pt = if pt_len == 0 { &[][..] } else { slice::from_raw_parts(pt_ptr, pt_len) };
    let mut inner = Vec::with_capacity(pt_len + 1);
    inner.extend_from_slice(pt); inner.push(inner_ct);
    let ct_len = inner.len() + AEAD_TAG_LEN;
    if 5 + ct_len > out_cap { return -28; }
    let hdr = [23u8, 0x03, 0x03, (ct_len >> 8) as u8, (ct_len & 0xff) as u8];
    let nonce = (Tls13TrafficKeys { secret: [0u8; 32], key: k, iv: v }).derive_record_nonce(seq);
    let body = chacha20_poly1305_seal(&k, &nonce, &hdr, &inner);
    let dst = slice::from_raw_parts_mut(out_wire, 5 + body.len());
    dst[..5].copy_from_slice(&hdr); dst[5..].copy_from_slice(&body);
    (5 + body.len()) as i32
}

#[no_mangle]
pub unsafe extern "C" fn vuro_tls13_open_record(
    key: *const u8, iv: *const u8, seq: u64, wire_ptr: *const u8, wire_len: usize, out_ct: *mut u8, out_pt: *mut u8, out_cap: usize,
) -> i32 {
    if key.is_null() || iv.is_null() || wire_ptr.is_null() || out_ct.is_null() { return -22; }
    let wire = slice::from_raw_parts(wire_ptr, wire_len);
    if wire.len() < 22 || wire[0] != 23 || wire[1] != 3 || wire[2] != 3 || seq == u64::MAX { return -74; }
    let blen = u16::from_be_bytes([wire[3], wire[4]]) as usize;
    if blen > MAX_TLS13_CIPHERTEXT_LEN || 5 + blen != wire.len() { return -74; }
    let (mut k, mut v) = ([0u8; AEAD_KEY_LEN], [0u8; AEAD_NONCE_LEN]);
    k.copy_from_slice(slice::from_raw_parts(key, AEAD_KEY_LEN));
    v.copy_from_slice(slice::from_raw_parts(iv, AEAD_NONCE_LEN));
    let nonce = (Tls13TrafficKeys { secret: [0u8; 32], key: k, iv: v }).derive_record_nonce(seq);
    let Ok(inner) = chacha20_poly1305_open(&k, &nonce, &wire[..5], &wire[5..]) else { return -74; };
    let Some(pos) = inner.iter().rposition(|&b| b != 0) else { return -74; };
    let Some(ct) = Tls13ContentType::from_u8(inner[pos]) else { return -74; };
    if pos > out_cap || (out_pt.is_null() && pos > 0) { return -28; }
    *out_ct = ct as u8;
    if pos > 0 { slice::from_raw_parts_mut(out_pt, pos).copy_from_slice(&inner[..pos]); }
    pos as i32
}

#[no_mangle]
pub unsafe extern "C" fn vuro_dst_run_oracle(seed: u64, peer_count: u32, messages_per_peer: u32, out_trace_sha256: *mut u8) -> i32 {
    if out_trace_sha256.is_null() { return -22; }
    let Ok(oracle) = DstNetworkOracle::new(DstSeed(seed), peer_count as usize, DstFaultProfile::default()) else { return -22; };
    match oracle.run_to_completion(messages_per_peer) {
        Ok(rep) => { slice::from_raw_parts_mut(out_trace_sha256, SHA256_LEN).copy_from_slice(&rep.trace_sha256); 0 }
        Err(_) => -5,
    }
}
