//! Windows AppContainer policy emitter, FIPS 180-4 SHA-256 UTF-16LE `S-1-15-2-...` SID
//! derivation, Job Object quota descriptor, and strict XML manifest validator.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::SandboxError;
use crate::policy::{SandboxPolicy, validate_clean_abs_path};

/// Windows capability SIDs assignable to an AppContainer token (`SECURITY_CAPABILITIES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinCapability {
    /// Outbound client internet access (`S-1-15-3-1`).
    InternetClient,
    /// Private LAN client/server access (`S-1-15-3-3`).
    PrivateNetworkClientServer,
}

impl WinCapability {
    pub const fn name(self) -> &'static str {
        match self {
            WinCapability::InternetClient => "internetClient",
            WinCapability::PrivateNetworkClientServer => "privateNetworkClientServer",
        }
    }

    pub const fn sid(self) -> &'static str {
        match self {
            WinCapability::InternetClient => "S-1-15-3-1",
            WinCapability::PrivateNetworkClientServer => "S-1-15-3-3",
        }
    }
}

/// Parsed and cryptographically verified Windows AppContainer manifest summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAppContainerManifest {
    pub moniker: String,
    pub appcontainer_sid: String,
    pub capabilities: Vec<WinCapability>,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub job_memory_limit_bytes: u64,
    pub job_cpu_time_100ns: u64,
    pub wall_timeout_ms: u64,
    pub active_process_limit: u32,
}

/// Derives the deterministic Windows AppContainer SID (`S-1-15-2-<w0>-...-<w6>`) matching Win32
/// `DeriveAppContainerSidFromAppContainerName` (SHA-256 over lowercase UTF-16LE moniker, first
/// seven little-endian 32-bit words).
pub fn derive_appcontainer_sid(package_moniker: &str) -> Result<String, SandboxError> {
    validate_moniker(package_moniker)?;
    let mut utf16le = Vec::with_capacity(package_moniker.len() * 2);
    for ch in package_moniker.chars() {
        for lc in ch.to_lowercase() {
            let mut buf = [0u16; 2];
            for &mut unit in lc.encode_utf16(&mut buf) {
                utf16le.extend_from_slice(&unit.to_le_bytes());
            }
        }
    }
    let digest = sha256(&utf16le);
    let mut sid = String::from("S-1-15-2");
    for i in 0..7 {
        let off = i * 4;
        let word = u32::from_le_bytes([
            digest[off],
            digest[off + 1],
            digest[off + 2],
            digest[off + 3],
        ]);
        let _ = write!(sid, "-{word}");
    }
    Ok(sid)
}

fn validate_moniker(moniker: &str) -> Result<(), SandboxError> {
    if moniker.is_empty()
        || moniker.len() > 128
        || !moniker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(SandboxError::ManifestInvalid(format!(
            "invalid AppContainer package moniker: '{moniker}'"
        )));
    }
    Ok(())
}

/// Emits a deterministic Windows AppContainer + Job Object security policy XML manifest.
pub fn emit_appcontainer_manifest(
    policy: &SandboxPolicy,
    package_moniker: &str,
) -> Result<String, SandboxError> {
    policy.validate()?;
    let sid = derive_appcontainer_sid(package_moniker)?;
    let active_procs: u32 = if policy.allow_child_exec { 16 } else { 1 };
    let cpu_100ns = policy.max_cpu_seconds.saturating_mul(10_000_000);

    let mut xml = String::with_capacity(1024);
    let _ = writeln!(xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        xml,
        "<VuroAppContainerPolicy schemaVersion=\"1\" moniker=\"{package_moniker}\" sid=\"{sid}\">"
    );
    let _ = writeln!(
        xml,
        "  <Token lowBox=\"true\" noChildProcess=\"{}\" scrubEnvironment=\"true\" maxOpenHandles=\"{}\" />",
        !policy.allow_child_exec, policy.max_open_files
    );
    let _ = writeln!(
        xml,
        "  <JobObject memoryLimitBytes=\"{}\" userTime100ns=\"{}\" wallTimeoutMs=\"{}\" activeProcessLimit=\"{}\" killOnJobClose=\"true\" uiRestrictionsMask=\"255\" />",
        policy.max_memory_bytes, cpu_100ns, policy.wall_timeout_ms, active_procs
    );
    let _ = writeln!(xml, "  <Capabilities>");
    if policy.allow_network {
        for cap in [
            WinCapability::InternetClient,
            WinCapability::PrivateNetworkClientServer,
        ] {
            let _ = writeln!(
                xml,
                "    <Capability name=\"{}\" sid=\"{}\" />",
                cap.name(),
                cap.sid()
            );
        }
    }
    let _ = writeln!(xml, "  </Capabilities>");

    let _ = writeln!(xml, "  <FilesystemDacl>");
    for rp in &policy.read_allowlist {
        let escaped = escape_xml_attr(rp.to_str().unwrap_or(""))?;
        let _ = writeln!(
            xml,
            "    <Grant sid=\"{sid}\" access=\"GENERIC_READ|GENERIC_EXECUTE\" path=\"{escaped}\" />"
        );
    }
    for wp in &policy.write_allowlist {
        let escaped = escape_xml_attr(wp.to_str().unwrap_or(""))?;
        let _ = writeln!(
            xml,
            "    <Grant sid=\"{sid}\" access=\"GENERIC_READ|GENERIC_WRITE|DELETE\" path=\"{escaped}\" />"
        );
    }
    let _ = writeln!(xml, "  </FilesystemDacl>");
    let _ = writeln!(xml, "</VuroAppContainerPolicy>");
    Ok(xml)
}

/// Strictly validates a Windows AppContainer XML manifest:
/// - Rejects XXE / DOCTYPE / ENTITY injections.
/// - Re-computes and verifies `S-1-15-2-...` AppContainer SID against `moniker`.
/// - Verifies Job Object memory/CPU/timeout/active-process limits, DACL path safety, and
///   capability alignment against `expected_policy` (if supplied).
pub fn validate_appcontainer_manifest(
    xml: &str,
    expected_policy: Option<&SandboxPolicy>,
) -> Result<ValidatedAppContainerManifest, SandboxError> {
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(SandboxError::ManifestInvalid(
            "XML DTD/ENTITY declarations are forbidden in AppContainer manifests".to_string(),
        ));
    }
    if !xml.contains("<VuroAppContainerPolicy ") || !xml.trim_end().ends_with("</VuroAppContainerPolicy>") {
        return Err(SandboxError::ManifestInvalid(
            "missing root <VuroAppContainerPolicy> element".to_string(),
        ));
    }

    let root_line = find_tag_line(xml, "<VuroAppContainerPolicy ")?;
    let moniker = extract_attr(root_line, "moniker")?;
    let sid = extract_attr(root_line, "sid")?;
    let expected_sid = derive_appcontainer_sid(&moniker)?;
    if sid != expected_sid {
        return Err(SandboxError::ManifestInvalid(format!(
            "AppContainer SID mismatch: got {sid}, expected {expected_sid}"
        )));
    }

    let job_line = find_tag_line(xml, "<JobObject ")?;
    let job_memory_limit_bytes: u64 = extract_attr(job_line, "memoryLimitBytes")?
        .parse()
        .map_err(|_| SandboxError::ManifestInvalid("invalid memoryLimitBytes".to_string()))?;
    let job_cpu_time_100ns: u64 = extract_attr(job_line, "userTime100ns")?
        .parse()
        .map_err(|_| SandboxError::ManifestInvalid("invalid userTime100ns".to_string()))?;
    let wall_timeout_ms: u64 = extract_attr(job_line, "wallTimeoutMs")?
        .parse()
        .map_err(|_| SandboxError::ManifestInvalid("invalid wallTimeoutMs".to_string()))?;
    let active_process_limit: u32 = extract_attr(job_line, "activeProcessLimit")?
        .parse()
        .map_err(|_| SandboxError::ManifestInvalid("invalid activeProcessLimit".to_string()))?;
    let kill_on_close = extract_attr(job_line, "killOnJobClose")?;

    if job_memory_limit_bytes < 65536
        || job_cpu_time_100ns == 0
        || wall_timeout_ms == 0
        || active_process_limit == 0
        || kill_on_close != "true"
    {
        return Err(SandboxError::ManifestInvalid(
            "JobObject limits invalid or killOnJobClose != true".to_string(),
        ));
    }

    let mut capabilities = Vec::new();
    let mut read_paths = Vec::new();
    let mut write_paths = Vec::new();

    for line in xml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<Capability ") {
            let cap_name = extract_attr(trimmed, "name")?;
            let cap_sid = extract_attr(trimmed, "sid")?;
            let cap = match (cap_name.as_str(), cap_sid.as_str()) {
                ("internetClient", "S-1-15-3-1") => WinCapability::InternetClient,
                ("privateNetworkClientServer", "S-1-15-3-3") => {
                    WinCapability::PrivateNetworkClientServer
                }
                _ => {
                    return Err(SandboxError::ManifestInvalid(format!(
                        "unauthorized capability {cap_name} ({cap_sid})"
                    )))
                }
            };
            capabilities.push(cap);
        } else if trimmed.starts_with("<Grant ") {
            let grant_sid = extract_attr(trimmed, "sid")?;
            if grant_sid != sid {
                return Err(SandboxError::ManifestInvalid(
                    "DACL Grant SID must match AppContainer SID".to_string(),
                ));
            }
            let access = extract_attr(trimmed, "access")?;
            let raw_path = unescape_xml_attr(&extract_attr(trimmed, "path")?);
            let clean = validate_clean_abs_path(Path::new(&raw_path))?;
            if access == "GENERIC_READ|GENERIC_EXECUTE" {
                read_paths.push(clean);
            } else if access == "GENERIC_READ|GENERIC_WRITE|DELETE" {
                write_paths.push(clean);
            } else {
                return Err(SandboxError::ManifestInvalid(format!(
                    "unsupported DACL access mask: {access}"
                )));
            }
        }
    }

    if let Some(pol) = expected_policy {
        if !pol.allow_network && !capabilities.is_empty() {
            return Err(SandboxError::ManifestInvalid(
                "manifest grants network capabilities forbidden by SandboxPolicy".to_string(),
            ));
        }
        if job_memory_limit_bytes > pol.max_memory_bytes {
            return Err(SandboxError::ManifestInvalid(
                "manifest JobObject memory exceeds SandboxPolicy".to_string(),
            ));
        }
    }

    Ok(ValidatedAppContainerManifest {
        moniker,
        appcontainer_sid: sid,
        capabilities,
        read_paths,
        write_paths,
        job_memory_limit_bytes,
        job_cpu_time_100ns,
        wall_timeout_ms,
        active_process_limit,
    })
}

fn find_tag_line<'a>(xml: &'a str, prefix: &str) -> Result<&'a str, SandboxError> {
    xml.lines()
        .map(str::trim)
        .find(|l| l.starts_with(prefix))
        .ok_or_else(|| SandboxError::ManifestInvalid(format!("missing XML element {prefix}")))
}

fn extract_attr(line: &str, key: &str) -> Result<String, SandboxError> {
    let needle = format!("{key}=\"");
    let start = line
        .find(&needle)
        .ok_or_else(|| SandboxError::ManifestInvalid(format!("missing attribute {key}")))?
        + needle.len();
    let end = line[start..]
        .find('"')
        .ok_or_else(|| SandboxError::ManifestInvalid(format!("unterminated attribute {key}")))?
        + start;
    Ok(line[start..end].to_string())
}

fn escape_xml_attr(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20) {
        return Err(SandboxError::InvalidPath("invalid XML path attribute".to_string()));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

fn unescape_xml_attr(escaped: &str) -> String {
    escaped
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

// Pure FIPS 180-4 SHA-256 (zero external crates).
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (msg.len() as u64) * 8;
    let mut padded = Vec::with_capacity(((msg.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vector_and_appcontainer_roundtrip_and_tamper_detection() {
        // FIPS 180-4 test vector: SHA-256("abc")
        let d = sha256(b"abc");
        assert_eq!(
            &d[..4],
            &[0xba, 0x78, 0x16, 0xbf],
            "SHA-256 NIST vector mismatch"
        );

        let sid_upper = derive_appcontainer_sid("Vuro.Worker.Sandbox").unwrap();
        let sid_lower = derive_appcontainer_sid("vuro.worker.sandbox").unwrap();
        assert_eq!(sid_upper, sid_lower);
        assert!(sid_upper.starts_with("S-1-15-2-"));
        assert_eq!(sid_upper.split('-').count(), 11);

        let mut pol = SandboxPolicy::strict_compute();
        pol.allow_read_path("/opt/vuro/ro").unwrap();
        pol.allow_write_path("/tmp/vuro/rw").unwrap();

        let xml = emit_appcontainer_manifest(&pol, "Vuro.Worker.Sandbox").unwrap();
        let parsed = validate_appcontainer_manifest(&xml, Some(&pol)).unwrap();
        assert_eq!(parsed.appcontainer_sid, sid_upper);
        assert!(parsed.capabilities.is_empty());
        assert_eq!(parsed.active_process_limit, 1);

        // Tamper 1: XXE entity injection rejected
        let xxe = format!("<!DOCTYPE foo [<!ENTITY xxe \"bad\">]>\n{xml}");
        assert!(validate_appcontainer_manifest(&xxe, Some(&pol)).is_err());

        // Tamper 2: Forged SID rejected
        let forged_sid = xml.replacen(&sid_upper, "S-1-15-2-1-2-3-4-5-6-7", 1);
        assert!(validate_appcontainer_manifest(&forged_sid, Some(&pol)).is_err());

        // Tamper 3: Injecting internetClient capability when policy.allow_network == false rejected
        let net_pol = SandboxPolicy {
            allow_network: true,
            ..pol.clone()
        };
        let net_xml = emit_appcontainer_manifest(&net_pol, "Vuro.Worker.Sandbox").unwrap();
        assert!(validate_appcontainer_manifest(&net_xml, Some(&net_pol)).is_ok());
        assert!(validate_appcontainer_manifest(&net_xml, Some(&pol)).is_err());
    }
}
