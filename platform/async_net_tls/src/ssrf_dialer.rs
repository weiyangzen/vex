//! SSRF-Safe Pinned-IP Egress Dialer (`SsrfDialer`, `PinnedEndpoint`).
//! SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use vuro_os_sandbox::SandboxPolicy;
use vuro_pal::clock::{fill_random, now_ns};

use crate::crypto::{SHA256_LEN, constant_time_eq, hmac_sha256};
use crate::reactor::{NetReactor, SocketToken};
use crate::{NetTlsError, NetTlsResult};

pub const DEFAULT_PIN_TTL_NS: u64 = 60_000_000_000;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDenyReason {
    SandboxNetworkDisabled = 1,
    InvalidPortZero = 2,
    PortNotAllowlisted = 3,
    ForbiddenInternalHostname = 4,
    ObfuscatedNumericIpHost = 5,
    UnspecifiedOrBroadcast = 6,
    Loopback = 7,
    Rfc1918Private = 8,
    LinkLocal = 9,
    CloudMetadataImds = 10,
    CarrierGradeNat = 11,
    UniqueLocalIpv6 = 12,
    Multicast = 13,
    ReservedOrDocumentation = 14,
    Ipv4MappedOrTunnelSmuggling = 15,
    ForgedPinToken = 16,
}

#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub sandbox_policy: Option<SandboxPolicy>,
    pub allowed_ports: Vec<u16>,
    pub pin_ttl_ns: u64,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self { sandbox_policy: None, allowed_ports: Vec::new(), pin_ttl_ns: DEFAULT_PIN_TTL_NS }
    }
}

impl EgressPolicy {
    pub fn with_sandbox(mut self, policy: SandboxPolicy) -> Self { self.sandbox_policy = Some(policy); self }
    pub fn with_allowed_ports(mut self, ports: &[u16]) -> Self { self.allowed_ports = ports.to_vec(); self }
}

pub trait DnsResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|_| NetTlsError::DnsResolutionFailed(host.to_string()))?
            .collect();
        if addrs.is_empty() { return Err(NetTlsError::DnsResolutionFailed(host.to_string())); }
        Ok(addrs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedEndpoint {
    sni_host: String,
    pinned_addr: SocketAddr,
    pinned_at_ns: u64,
    expires_at_ns: u64,
    integrity_tag: [u8; SHA256_LEN],
}

impl PinnedEndpoint {
    #[inline] pub fn sni_host(&self) -> &str { &self.sni_host }
    #[inline] pub const fn socket_addr(&self) -> SocketAddr { self.pinned_addr }
    #[inline] pub const fn pinned_at_ns(&self) -> u64 { self.pinned_at_ns }
    #[inline] pub const fn expires_at_ns(&self) -> u64 { self.expires_at_ns }
}

pub fn classify_ipv4_egress(ip: Ipv4Addr) -> Result<(), EgressDenyReason> {
    let o = ip.octets();
    if o[0] == 0 || o == [255, 255, 255, 255] { return Err(EgressDenyReason::UnspecifiedOrBroadcast); }
    if o[0] == 127 { return Err(EgressDenyReason::Loopback); }
    if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
        return Err(EgressDenyReason::Rfc1918Private);
    }
    if o[0] == 169 && o[1] == 254 {
        if (o[2] == 169 && o[3] >= 250) || (o[2] == 170 && o[3] == 2) {
            return Err(EgressDenyReason::CloudMetadataImds);
        }
        return Err(EgressDenyReason::LinkLocal);
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Err(if o == [100, 100, 100, 200] { EgressDenyReason::CloudMetadataImds } else { EgressDenyReason::CarrierGradeNat });
    }
    if (o[0] & 0xf0) == 224 { return Err(EgressDenyReason::Multicast); }
    if (o[0] & 0xf0) == 240
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return Err(EgressDenyReason::ReservedOrDocumentation);
    }
    Ok(())
}

pub fn classify_ip_egress(ip: IpAddr) -> Result<(), EgressDenyReason> {
    match ip { IpAddr::V4(v4) => classify_ipv4_egress(v4), IpAddr::V6(v6) => classify_ipv6_egress(v6) }
}

pub fn classify_ipv6_egress(ip: Ipv6Addr) -> Result<(), EgressDenyReason> {
    let s = ip.segments();
    if ip.is_unspecified() { return Err(EgressDenyReason::UnspecifiedOrBroadcast); }
    if ip.is_loopback() { return Err(EgressDenyReason::Loopback); }
    let low_v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    if (s[0..5] == [0; 5] && s[5] == 0xffff) || (s[0..4] == [0; 4] && s[4] == 0xffff && s[5] == 0) || s[0..6] == [0; 6] {
        let _ = classify_ipv4_egress(low_v4);
        return Err(EgressDenyReason::Ipv4MappedOrTunnelSmuggling);
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6] == [0; 4] || s[2] == 1) && classify_ipv4_egress(low_v4).is_err() {
        return Err(EgressDenyReason::Ipv4MappedOrTunnelSmuggling);
    }
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        if classify_ipv4_egress(v4).is_err() { return Err(EgressDenyReason::Ipv4MappedOrTunnelSmuggling); }
    }
    if s[0] == 0x2001 && s[1] == 0 {
        let xor_c = Ipv4Addr::new(!((s[6] >> 8) as u8), !(s[6] as u8), !((s[7] >> 8) as u8), !(s[7] as u8));
        let srv = Ipv4Addr::new((s[2] >> 8) as u8, s[2] as u8, (s[3] >> 8) as u8, s[3] as u8);
        if classify_ipv4_egress(xor_c).is_err() || classify_ipv4_egress(srv).is_err() {
            return Err(EgressDenyReason::Ipv4MappedOrTunnelSmuggling);
        }
        return Err(EgressDenyReason::ReservedOrDocumentation);
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        if s[0] == 0xfd00 && s[1] == 0x0ec2 && s[7] == 0x0254 { return Err(EgressDenyReason::CloudMetadataImds); }
        return Err(EgressDenyReason::UniqueLocalIpv6);
    }
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 { return Err(EgressDenyReason::LinkLocal); }
    if (s[0] & 0xff00) == 0xff00 { return Err(EgressDenyReason::Multicast); }
    if (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] == 0x0100 && s[1..4] == [0; 3]) || (s[0] == 0x2001 && s[1] == 2 && s[2] == 0) {
        return Err(EgressDenyReason::ReservedOrDocumentation);
    }
    Ok(())
}

pub fn validate_socket_addr_egress(addr: SocketAddr, policy: &EgressPolicy) -> NetTlsResult<()> {
    if let Some(ref sbx) = policy.sandbox_policy {
        if !sbx.allow_network { return Err(NetTlsError::SsrfBlocked(EgressDenyReason::SandboxNetworkDisabled)); }
    }
    if addr.port() == 0 { return Err(NetTlsError::SsrfBlocked(EgressDenyReason::InvalidPortZero)); }
    if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&addr.port()) {
        return Err(NetTlsError::SsrfBlocked(EgressDenyReason::PortNotAllowlisted));
    }
    classify_ip_egress(addr.ip()).map_err(NetTlsError::SsrfBlocked)
}

fn detect_obfuscated_ipv4_host(host: &str) -> bool {
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() { return false; }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() <= 4 && parts.iter().all(|p| {
        !p.is_empty() && if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            p.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn validate_hostname_syntax(raw: &str) -> Result<String, EgressDenyReason> {
    let t = raw.trim_end_matches('.');
    let h = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
    if h.is_empty() || h.len() > 253 || h.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%')) {
        return Err(EgressDenyReason::ForbiddenInternalHostname);
    }
    let lo = h.to_ascii_lowercase();
    if lo == "localhost" || lo.ends_with(".localhost") || lo == "metadata" || lo == "instance-data" || lo.ends_with(".internal") {
        return Err(EgressDenyReason::ForbiddenInternalHostname);
    }
    if detect_obfuscated_ipv4_host(&lo) { return Err(EgressDenyReason::ObfuscatedNumericIpHost); }
    Ok(lo)
}

pub struct SsrfDialer<R: DnsResolver = SystemDnsResolver> {
    policy: EgressPolicy,
    resolver: R,
    pin_secret: [u8; 32],
}

impl SsrfDialer<SystemDnsResolver> {
    pub fn new(policy: EgressPolicy) -> Self { Self::with_resolver(policy, SystemDnsResolver) }
}

impl<R: DnsResolver> SsrfDialer<R> {
    pub fn with_resolver(policy: EgressPolicy, resolver: R) -> Self {
        let mut pin_secret = [0xA5u8; 32];
        let _ = fill_random(&mut pin_secret);
        Self { policy, resolver, pin_secret }
    }

    #[inline] pub fn policy(&self) -> &EgressPolicy { &self.policy }

    pub fn resolve_and_pin(&self, host: &str, port: u16) -> NetTlsResult<PinnedEndpoint> {
        if let Some(ref sbx) = self.policy.sandbox_policy {
            if !sbx.allow_network { return Err(NetTlsError::SsrfBlocked(EgressDenyReason::SandboxNetworkDisabled)); }
        }
        if port == 0 { return Err(NetTlsError::SsrfBlocked(EgressDenyReason::InvalidPortZero)); }
        if !self.policy.allowed_ports.is_empty() && !self.policy.allowed_ports.contains(&port) {
            return Err(NetTlsError::SsrfBlocked(EgressDenyReason::PortNotAllowlisted));
        }
        let norm = validate_hostname_syntax(host).map_err(NetTlsError::SsrfBlocked)?;
        let cands = if let Ok(ip) = norm.parse::<IpAddr>() { vec![SocketAddr::new(ip, port)] } else { self.resolver.resolve(&norm, port)? };
        if cands.is_empty() { return Err(NetTlsError::DnsResolutionFailed(norm)); }
        for &c in &cands { validate_socket_addr_egress(c, &self.policy)?; }
        let (chosen, now) = (cands[0], now_ns());
        let exp = now.saturating_add(self.policy.pin_ttl_ns.max(1_000_000));
        let tag = self.pin_tag(&norm, chosen, now, exp);
        Ok(PinnedEndpoint { sni_host: norm, pinned_addr: chosen, pinned_at_ns: now, expires_at_ns: exp, integrity_tag: tag })
    }

    pub fn dial_pinned(&self, reactor: &mut NetReactor, pin: &PinnedEndpoint, user_data: u64) -> NetTlsResult<SocketToken> {
        self.verify_pin(pin, now_ns())?;
        reactor.tcp_connect_addr(pin.pinned_addr, user_data)
    }

    pub fn resolve_pin_and_dial(&self, reactor: &mut NetReactor, host: &str, port: u16, user_data: u64) -> NetTlsResult<(SocketToken, PinnedEndpoint)> {
        let pin = self.resolve_and_pin(host, port)?;
        let tok = self.dial_pinned(reactor, &pin, user_data)?;
        Ok((tok, pin))
    }

    pub fn verify_pin(&self, pin: &PinnedEndpoint, at_ns: u64) -> NetTlsResult<()> {
        let exp = self.pin_tag(&pin.sni_host, pin.pinned_addr, pin.pinned_at_ns, pin.expires_at_ns);
        if !constant_time_eq(&exp, &pin.integrity_tag) {
            return Err(NetTlsError::SsrfBlocked(EgressDenyReason::ForgedPinToken));
        }
        if at_ns > pin.expires_at_ns { return Err(NetTlsError::PinExpired); }
        validate_socket_addr_egress(pin.pinned_addr, &self.policy)
    }

    fn pin_tag(&self, host: &str, addr: SocketAddr, pinned_at: u64, expires_at: u64) -> [u8; SHA256_LEN] {
        let mut msg = Vec::with_capacity(host.len() + 36);
        msg.extend_from_slice(host.as_bytes()); msg.push(0);
        match addr.ip() {
            IpAddr::V4(v4) => { msg.push(4); msg.extend_from_slice(&v4.octets()); }
            IpAddr::V6(v6) => { msg.push(6); msg.extend_from_slice(&v6.octets()); }
        }
        msg.extend_from_slice(&addr.port().to_be_bytes());
        msg.extend_from_slice(&pinned_at.to_le_bytes());
        msg.extend_from_slice(&expires_at.to_le_bytes());
        hmac_sha256(&self.pin_secret, &msg)
    }
}
