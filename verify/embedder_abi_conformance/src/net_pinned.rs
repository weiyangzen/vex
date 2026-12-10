// SPDX-License-Identifier: Apache-2.0
//! Atomic DNS-pinned TCP connect wrapper with strict all-record SSRF validation
//! delegating IP egress classification to `vuro-async-net-tls`.

use std::ffi::c_char;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use vuro_async_net_tls::{EgressDenyReason, classify_ip_egress};

use crate::{
    VURO_ERR_CONNECT_FAILED, VURO_ERR_DNS_FAILED, VURO_ERR_INVALID_ARG, VURO_ERR_IO_FAILED,
    VURO_ERR_NULL_PTR, VURO_ERR_SSRF_BLOCKED, ffi_try, read_c_str,
};

pub const VURO_NET_FLAG_ALLOW_LOOPBACK_TEST: u32 = 1 << 0;
const DEFAULT_CONNECT_TIMEOUT_MS: u32 = 5_000;

pub struct VuroPinnedConn { stream: TcpStream, peer: SocketAddr }

fn is_obfuscated_ipv4(host: &str) -> bool {
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() { return false; }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() <= 4 && parts.iter().all(|p| {
        !p.is_empty() && p.strip_prefix("0x").or_else(|| p.strip_prefix("0X"))
            .map_or_else(|| p.bytes().all(|b| b.is_ascii_digit()), |h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

pub fn check_ip_policy(ip: IpAddr, flags: u32) -> Result<(), EgressDenyReason> {
    let allow_lo = (flags & VURO_NET_FLAG_ALLOW_LOOPBACK_TEST) != 0;
    if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(EgressDenyReason::Ipv4MappedOrTunnelSmuggling);
    }
    match classify_ip_egress(ip) {
        Ok(()) => Ok(()),
        Err(EgressDenyReason::Loopback) if allow_lo && ip.is_loopback() => Ok(()),
        Err(reason) => Err(reason),
    }
}

fn parse_and_check_host(raw: &str, flags: u32) -> Result<(String, Option<IpAddr>), (i32, u32)> {
    if (flags & !VURO_NET_FLAG_ALLOW_LOOPBACK_TEST) != 0 { return Err((VURO_ERR_INVALID_ARG, 0)); }
    if raw.is_empty() || raw.len() > 253
        || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err((VURO_ERR_SSRF_BLOCKED, EgressDenyReason::ForbiddenInternalHostname as u32));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip = IpAddr::V6(inner.parse::<Ipv6Addr>().map_err(|_| (VURO_ERR_INVALID_ARG, 0))?);
        check_ip_policy(ip, flags).map_err(|r| (VURO_ERR_SSRF_BLOCKED, r as u32))?;
        return Ok((inner.to_owned(), Some(ip)));
    }
    if raw.contains(['[', ']']) { return Err((VURO_ERR_INVALID_ARG, 0)); }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() { return Err((VURO_ERR_INVALID_ARG, 0)); }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        check_ip_policy(ip, flags).map_err(|r| (VURO_ERR_SSRF_BLOCKED, r as u32))?;
        return Ok((trimmed.to_owned(), Some(ip)));
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_obfuscated_ipv4(&lower) {
        return Err((VURO_ERR_SSRF_BLOCKED, EgressDenyReason::ObfuscatedNumericIpHost as u32));
    }
    let allow_lo = (flags & VURO_NET_FLAG_ALLOW_LOOPBACK_TEST) != 0;
    if lower == "metadata" || lower == "instance-data" || lower.ends_with(".internal")
        || (!allow_lo && (lower == "localhost" || lower.ends_with(".localhost")))
    {
        return Err((VURO_ERR_SSRF_BLOCKED, EgressDenyReason::ForbiddenInternalHostname as u32));
    }
    Ok((lower, None))
}

/// Evaluates EVERY resolved socket address fail-closed before any dial attempt.
pub fn validate_resolved_addrs(addrs: &[SocketAddr], flags: u32) -> Result<Vec<SocketAddr>, (i32, u32)> {
    if (flags & !VURO_NET_FLAG_ALLOW_LOOPBACK_TEST) != 0 { return Err((VURO_ERR_INVALID_ARG, 0)); }
    if addrs.is_empty() { return Err((VURO_ERR_DNS_FAILED, 0)); }
    for addr in addrs {
        if addr.port() == 0 { return Err((VURO_ERR_INVALID_ARG, 0)); }
        check_ip_policy(addr.ip(), flags).map_err(|r| (VURO_ERR_SSRF_BLOCKED, r as u32))?;
    }
    Ok(addrs.to_vec())
}

unsafe fn write_ip_out(ip: IpAddr, out_ip: *mut u8, out_family: *mut u8) {
    let mut buf = [0u8; 16];
    let fam = match ip {
        IpAddr::V4(v4) => { buf[..4].copy_from_slice(&v4.octets()); 4u8 }
        IpAddr::V6(v6) => { buf.copy_from_slice(&v6.octets()); 6u8 }
    };
    unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), out_ip, 16); *out_family = fam; }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_ssrf_check_ip(host: *const c_char, flags: u32, out_deny_reason: *mut u32) -> i32 {
    ffi_try(|| {
        if !out_deny_reason.is_null() { unsafe { *out_deny_reason = 0; } }
        let host_str = unsafe { read_c_str(host) }?;
        parse_and_check_host(host_str, flags).map(|_| ()).map_err(|(code, reason)| {
            if !out_deny_reason.is_null() { unsafe { *out_deny_reason = reason; } }
            code
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_tcp_connect_pinned(
    host: *const c_char,
    port: u16,
    flags: u32,
    timeout_ms: u32,
    out_conn: *mut *mut VuroPinnedConn,
    out_ip: *mut u8,
    out_ip_family: *mut u8,
) -> i32 {
    ffi_try(|| {
        if !out_conn.is_null() { unsafe { *out_conn = std::ptr::null_mut(); } }
        if host.is_null() || out_conn.is_null() || out_ip.is_null() || out_ip_family.is_null() {
            return Err(VURO_ERR_NULL_PTR);
        }
        if port == 0 { return Err(VURO_ERR_INVALID_ARG); }
        let (clean, lit) = parse_and_check_host(unsafe { read_c_str(host) }?, flags).map_err(|e| e.0)?;
        let resolved: Vec<SocketAddr> = match lit {
            Some(ip) => vec![SocketAddr::new(ip, port)],
            None => (clean.as_str(), port).to_socket_addrs().map_err(|_| VURO_ERR_DNS_FAILED)?.collect(),
        };
        let validated = validate_resolved_addrs(&resolved, flags).map_err(|e| e.0)?;
        let timeout = Duration::from_millis(u64::from(if timeout_ms == 0 { DEFAULT_CONNECT_TIMEOUT_MS } else { timeout_ms }));
        for target in validated {
            if let Ok(stream) = TcpStream::connect_timeout(&target, timeout) {
                let peer = stream.peer_addr().map_err(|_| VURO_ERR_SSRF_BLOCKED)?;
                if peer.ip() != target.ip() || check_ip_policy(peer.ip(), flags).is_err() {
                    return Err(VURO_ERR_SSRF_BLOCKED);
                }
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                unsafe {
                    write_ip_out(peer.ip(), out_ip, out_ip_family);
                    *out_conn = Box::into_raw(Box::new(VuroPinnedConn { stream, peer }));
                }
                return Ok(());
            }
        }
        Err(VURO_ERR_CONNECT_FAILED)
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_conn_write(conn: *mut VuroPinnedConn, buf: *const u8, len: usize, out_written: *mut usize) -> i32 {
    ffi_try(|| {
        if conn.is_null() || out_written.is_null() || (len > 0 && buf.is_null()) { return Err(VURO_ERR_NULL_PTR); }
        unsafe { *out_written = 0; }
        if len == 0 { return Ok(()); }
        let n = unsafe { &mut *conn }.stream.write(unsafe { std::slice::from_raw_parts(buf, len) }).map_err(|_| VURO_ERR_IO_FAILED)?;
        unsafe { *out_written = n; }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_conn_read(conn: *mut VuroPinnedConn, buf: *mut u8, cap: usize, out_read: *mut usize) -> i32 {
    ffi_try(|| {
        if conn.is_null() || out_read.is_null() || (cap > 0 && buf.is_null()) { return Err(VURO_ERR_NULL_PTR); }
        unsafe { *out_read = 0; }
        if cap == 0 { return Ok(()); }
        let n = unsafe { &mut *conn }.stream.read(unsafe { std::slice::from_raw_parts_mut(buf, cap) }).map_err(|_| VURO_ERR_IO_FAILED)?;
        unsafe { *out_read = n; }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_conn_peer_ip(conn: *const VuroPinnedConn, out_ip: *mut u8, out_ip_family: *mut u8, out_port: *mut u16) -> i32 {
    ffi_try(|| {
        if conn.is_null() || out_ip.is_null() || out_ip_family.is_null() { return Err(VURO_ERR_NULL_PTR); }
        let peer = unsafe { &*conn }.peer;
        unsafe {
            write_ip_out(peer.ip(), out_ip, out_ip_family);
            if !out_port.is_null() { *out_port = peer.port(); }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_net_conn_close(conn: *mut VuroPinnedConn) {
    let _ = ffi_try(|| {
        if !conn.is_null() {
            let boxed = unsafe { Box::from_raw(conn) };
            let _ = boxed.stream.shutdown(Shutdown::Both);
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_dns_and_ssrf_matrix() {
        let pub_a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let imds: SocketAddr = "169.254.169.254:443".parse().unwrap();
        let lo: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(validate_resolved_addrs(&[pub_a], 0).is_ok());
        assert_eq!(validate_resolved_addrs(&[pub_a, imds], 0).unwrap_err().0, VURO_ERR_SSRF_BLOCKED);
        assert_eq!(validate_resolved_addrs(&[pub_a, lo], 0).unwrap_err().0, VURO_ERR_SSRF_BLOCKED);
        assert_eq!(validate_resolved_addrs(&[pub_a, imds], VURO_NET_FLAG_ALLOW_LOOPBACK_TEST).unwrap_err().0, VURO_ERR_SSRF_BLOCKED);
        assert!(validate_resolved_addrs(&[lo], VURO_NET_FLAG_ALLOW_LOOPBACK_TEST).is_ok());
        assert_eq!(validate_resolved_addrs(&[], 0).unwrap_err().0, VURO_ERR_DNS_FAILED);
        for h in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]", "[fe80::1]", "[fc00::1]", "localhost", "metadata.google.internal", "0x7f000001", "2130706433", "0177.0.0.1"] {
            assert_eq!(parse_and_check_host(h, 0).unwrap_err().0, VURO_ERR_SSRF_BLOCKED, "{h}");
        }
        for h in ["10.0.0.1", "169.254.169.254", "::ffff:169.254.169.254", "[::ffff:169.254.169.254]", "[fe80::1]", "[fc00::1]", "metadata.google.internal"] {
            assert_eq!(parse_and_check_host(h, VURO_NET_FLAG_ALLOW_LOOPBACK_TEST).unwrap_err().0, VURO_ERR_SSRF_BLOCKED, "{h}");
        }
        assert!(parse_and_check_host("127.0.0.1", VURO_NET_FLAG_ALLOW_LOOPBACK_TEST).is_ok());
        assert!(parse_and_check_host("[::1]", VURO_NET_FLAG_ALLOW_LOOPBACK_TEST).is_ok());
        assert!(parse_and_check_host("93.184.216.34", 0).is_ok());
    }
}
