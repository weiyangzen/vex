// SPDX-License-Identifier: Apache-2.0
//! Ed25519-signed `SpeedupSavingsCard` emitter/verifier, deterministic 1-click GitHub PR
//! unified-diff bundle generator, and product-agnostic RFC 3986 `host_launch_uri_template`
//! expander aligned with `top#M-012`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};
use vuro_pkg_vrb::{format_sri_sha384, hex_decode_exact, hex_encode, parse_sri_sha384};
use vuro_v14_stdlib::json::{parse_json, JsonValue};

use crate::{
    format_json_f64, json_quote, json_req_bool, json_req_f64, json_req_str, json_req_u64,
    json_req_usize, json_string_array, showcase_catalog_ref,
};

pub const CARD_SIGNING_DOMAIN: &[u8] = b"vuro.studio.savings_card.v1\0";
pub const CARD_SCHEMA: &str = "vuro.studio.savings_card.v1";
pub const SAVINGS_FORMULA: &str = "gb_sec = monthly_invocations * (avg_duration_ms / 1000) * memory_gb; projected_gb_sec = gb_sec / speedup_ratio; savings_usd = (gb_sec - projected_gb_sec) * price_per_gb_sec_usd";
pub const DEFAULT_HOST_LAUNCH_URI_TEMPLATE: &str = "web+vrb://open?src={https_url}&sri={sri_sha384}&isa={target_isa}";
pub const REMOTE_LAUNCH_TARGET_ISA: &str = "wasm32_mvp_simd";

const FORBIDDEN_SCHEMES: &[&str] = &[
    "javascript", "data", "file", "blob", "about", "vbscript", "http", "https",
    "ws", "wss", "ftp", "mailto", "tel", "chrome", "edge", "safari", "intent", "shell",
];
const RESERVED_DNS_SUFFIXES: &[&str] = &[
    "localhost", "local", "internal", "home.arpa", "localdomain", "invalid", "test", "metadata",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchUriPolicy { OpenSeamNeutral, CustomCallerScheme }

#[derive(Debug, Clone, PartialEq)]
pub struct CostAssumptions {
    pub monthly_invocations: u64,
    pub avg_duration_ms: f64,
    pub memory_gb: f64,
    pub price_per_gb_sec_usd: f64,
    pub currency: String,
    pub source_note: String,
}

impl Default for CostAssumptions {
    fn default() -> Self {
        Self {
            monthly_invocations: 10_000_000,
            avg_duration_ms: 120.0,
            memory_gb: 0.5,
            price_per_gb_sec_usd: 0.000_016_666_7,
            currency: "USD".into(),
            source_note: "default_illustrative_assumptions_override_with_caller_billing_rates".into(),
        }
    }
}

impl CostAssumptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.monthly_invocations == 0 || self.monthly_invocations > 10_000_000_000_000 {
            return Err("monthly_invocations out of range 1..=1e13".into());
        }
        for (name, val, max) in [
            ("avg_duration_ms", self.avg_duration_ms, 3_600_000.0),
            ("memory_gb", self.memory_gb, 1024.0),
            ("price_per_gb_sec_usd", self.price_per_gb_sec_usd, 10.0),
        ] {
            if !val.is_finite() || val <= 0.0 || val > max {
                return Err(format!("{name} must be finite and in (0, {max}]"));
            }
        }
        if self.currency.is_empty() || self.currency.len() > 8 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("currency must be 1..=8 uppercase ASCII letters".into());
        }
        reject_control_chars(&self.source_note, "source_note")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpeedupSavingsCard {
    pub schema: String,
    pub card_id: String,
    pub module_name: String,
    pub vrb2_sri_sha384: String,
    pub tier_a_count: usize,
    pub tier_b_count: usize,
    pub tier_c_count: usize,
    pub speedup_ratio: f64,
    pub measurement_basis: String,
    pub baseline_gb_sec: f64,
    pub projected_gb_sec: f64,
    pub baseline_monthly_usd: f64,
    pub projected_monthly_usd: f64,
    pub estimated_monthly_savings_usd: f64,
    pub savings_pct: f64,
    pub formula: String,
    pub assumptions: CostAssumptions,
    pub estimate_only: bool,
    pub host_launch_uri: String,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl SpeedupSavingsCard {
    pub fn unsigned_canonical_json(&self) -> Result<String, String> {
        Ok(format!(
            "{{\"assumptions\":{{\"avg_duration_ms\":{},\"currency\":{},\"memory_gb\":{},\"monthly_invocations\":{},\"price_per_gb_sec_usd\":{},\"source_note\":{}}},\"baseline_gb_sec\":{},\"baseline_monthly_usd\":{},\"estimate_only\":{},\"estimated_monthly_savings_usd\":{},\"formula\":{},\"host_launch_uri\":{},\"measurement_basis\":{},\"module_name\":{},\"projected_gb_sec\":{},\"projected_monthly_usd\":{},\"savings_pct\":{},\"schema\":{},\"speedup_ratio\":{},\"tier_a_count\":{},\"tier_b_count\":{},\"tier_c_count\":{},\"vrb2_sri_sha384\":{}}}",
            format_json_f64(self.assumptions.avg_duration_ms, "avg_duration_ms")?,
            json_quote(&self.assumptions.currency),
            format_json_f64(self.assumptions.memory_gb, "memory_gb")?,
            self.assumptions.monthly_invocations,
            format_json_f64(self.assumptions.price_per_gb_sec_usd, "price_per_gb_sec_usd")?,
            json_quote(&self.assumptions.source_note),
            format_json_f64(self.baseline_gb_sec, "baseline_gb_sec")?,
            format_json_f64(self.baseline_monthly_usd, "baseline_monthly_usd")?,
            self.estimate_only,
            format_json_f64(self.estimated_monthly_savings_usd, "estimated_monthly_savings_usd")?,
            json_quote(&self.formula), json_quote(&self.host_launch_uri),
            json_quote(&self.measurement_basis), json_quote(&self.module_name),
            format_json_f64(self.projected_gb_sec, "projected_gb_sec")?,
            format_json_f64(self.projected_monthly_usd, "projected_monthly_usd")?,
            format_json_f64(self.savings_pct, "savings_pct")?,
            json_quote(&self.schema), format_json_f64(self.speedup_ratio, "speedup_ratio")?,
            self.tier_a_count, self.tier_b_count, self.tier_c_count, json_quote(&self.vrb2_sri_sha384),
        ))
    }

    pub fn signing_preimage(&self) -> Result<Vec<u8>, String> {
        let body = self.unsigned_canonical_json()?;
        let mut pre = Vec::with_capacity(CARD_SIGNING_DOMAIN.len() + body.len());
        pre.extend_from_slice(CARD_SIGNING_DOMAIN);
        pre.extend_from_slice(body.as_bytes());
        Ok(pre)
    }

    pub fn to_json(&self) -> Result<String, String> {
        let unsigned = self.unsigned_canonical_json()?;
        let prefix = unsigned.strip_suffix('}').ok_or("malformed card JSON")?;
        Ok(format!(
            "{prefix},\"card_id\":{},\"signer_pubkey_hex\":{},\"signature_hex\":{}}}",
            json_quote(&self.card_id), json_quote(&self.signer_pubkey_hex), json_quote(&self.signature_hex),
        ))
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self, String> {
        let a = v.get("assumptions").ok_or("missing `assumptions`")?;
        Ok(Self {
            schema: json_req_str(v, "schema")?, card_id: json_req_str(v, "card_id")?,
            module_name: json_req_str(v, "module_name")?, vrb2_sri_sha384: json_req_str(v, "vrb2_sri_sha384")?,
            tier_a_count: json_req_usize(v, "tier_a_count")?, tier_b_count: json_req_usize(v, "tier_b_count")?,
            tier_c_count: json_req_usize(v, "tier_c_count")?, speedup_ratio: json_req_f64(v, "speedup_ratio")?,
            measurement_basis: json_req_str(v, "measurement_basis")?,
            baseline_gb_sec: json_req_f64(v, "baseline_gb_sec")?, projected_gb_sec: json_req_f64(v, "projected_gb_sec")?,
            baseline_monthly_usd: json_req_f64(v, "baseline_monthly_usd")?,
            projected_monthly_usd: json_req_f64(v, "projected_monthly_usd")?,
            estimated_monthly_savings_usd: json_req_f64(v, "estimated_monthly_savings_usd")?,
            savings_pct: json_req_f64(v, "savings_pct")?, formula: json_req_str(v, "formula")?,
            assumptions: CostAssumptions {
                monthly_invocations: json_req_u64(a, "monthly_invocations")?,
                avg_duration_ms: json_req_f64(a, "avg_duration_ms")?,
                memory_gb: json_req_f64(a, "memory_gb")?,
                price_per_gb_sec_usd: json_req_f64(a, "price_per_gb_sec_usd")?,
                currency: json_req_str(a, "currency")?, source_note: json_req_str(a, "source_note")?,
            },
            estimate_only: json_req_bool(v, "estimate_only")?,
            host_launch_uri: json_req_str(v, "host_launch_uri")?,
            signer_pubkey_hex: json_req_str(v, "signer_pubkey_hex")?,
            signature_hex: json_req_str(v, "signature_hex")?,
        })
    }
}

fn compute_savings_math(a: &CostAssumptions, ratio: f64) -> Result<[f64; 6], String> {
    a.validate()?;
    if !ratio.is_finite() || ratio <= 0.0 || ratio > 10_000.0 {
        return Err("speedup_ratio must be finite and in (0, 10_000]".into());
    }
    let base_gb = (a.monthly_invocations as f64) * (a.avg_duration_ms / 1000.0) * a.memory_gb;
    let proj_gb = base_gb / ratio;
    let base_usd = base_gb * a.price_per_gb_sec_usd;
    let proj_usd = proj_gb * a.price_per_gb_sec_usd;
    let vals = [base_gb, proj_gb, base_usd, proj_usd, base_usd - proj_usd, ((base_usd - proj_usd) / base_usd) * 100.0];
    if vals.iter().any(|x| !x.is_finite()) { return Err("non-finite computed savings value".into()); }
    Ok(vals)
}

#[allow(clippy::too_many_arguments)]
pub fn issue_savings_card(
    module_name: &str, vrb2_sri_sha384: &str, tiers: (usize, usize, usize), speedup_ratio: f64,
    measurement_basis: &str, assumptions: CostAssumptions, host_launch_uri: &str, signing_seed: &[u8; 32],
) -> Result<SpeedupSavingsCard, String> {
    reject_control_chars(module_name, "module_name")?;
    if module_name.is_empty() || module_name.len() > 80 { return Err("module_name must be 1..=80 bytes".into()); }
    validate_canonical_sri(vrb2_sri_sha384)?;
    reject_control_chars(measurement_basis, "measurement_basis")?;
    reject_uri_unsafe_chars(host_launch_uri, "host_launch_uri")?;
    let [base_gb, proj_gb, base_usd, proj_usd, savings_usd, savings_pct] = compute_savings_math(&assumptions, speedup_ratio)?;
    let mut card = SpeedupSavingsCard {
        schema: CARD_SCHEMA.into(), card_id: String::new(), module_name: module_name.into(),
        vrb2_sri_sha384: vrb2_sri_sha384.into(), tier_a_count: tiers.0, tier_b_count: tiers.1, tier_c_count: tiers.2,
        speedup_ratio, measurement_basis: measurement_basis.into(), baseline_gb_sec: base_gb,
        projected_gb_sec: proj_gb, baseline_monthly_usd: base_usd, projected_monthly_usd: proj_usd,
        estimated_monthly_savings_usd: savings_usd, savings_pct, formula: SAVINGS_FORMULA.into(),
        assumptions, estimate_only: true, host_launch_uri: host_launch_uri.into(),
        signer_pubkey_hex: hex_encode(&ed25519_public_key(signing_seed)), signature_hex: String::new(),
    };
    let pre = card.signing_preimage()?;
    card.card_id = hex_encode(&sha256(&pre)[..8]);
    card.signature_hex = hex_encode(&ed25519_sign(signing_seed, &pre));
    Ok(card)
}

pub fn verify_savings_card(card: &SpeedupSavingsCard, expected_pk: Option<&[u8; 32]>) -> Result<(), String> {
    if card.schema != CARD_SCHEMA { return Err(format!("unexpected card schema `{}`", card.schema)); }
    if !card.estimate_only { return Err("savings card must set estimate_only = true".into()); }
    if card.formula != SAVINGS_FORMULA { return Err("unexpected savings formula".into()); }
    validate_canonical_sri(&card.vrb2_sri_sha384)?;
    let got = [
        card.baseline_gb_sec, card.projected_gb_sec, card.baseline_monthly_usd,
        card.projected_monthly_usd, card.estimated_monthly_savings_usd, card.savings_pct,
    ];
    let exp = compute_savings_math(&card.assumptions, card.speedup_ratio)?;
    if got.iter().zip(exp).any(|(a, b)| (a - b).abs() > 1e-9 * a.abs().max(b.abs()).max(1.0)) {
        return Err("savings card math diverges from declared assumptions".into());
    }
    let pk: [u8; 32] = hex_decode_exact(&card.signer_pubkey_hex).map_err(|e| format!("bad pubkey hex: {e}"))?;
    if expected_pk.is_some_and(|e| !ct_eq(&pk, e)) { return Err("signer public key mismatch".into()); }
    let sig: [u8; 64] = hex_decode_exact(&card.signature_hex).map_err(|e| format!("bad signature hex: {e}"))?;
    let pre = card.signing_preimage()?;
    if !ct_eq(card.card_id.as_bytes(), hex_encode(&sha256(&pre)[..8]).as_bytes()) {
        return Err("savings card_id mismatch".into());
    }
    if !ed25519_verify(&pk, &pre, &sig) { return Err("Ed25519 signature verification failed".into()); }
    Ok(())
}

pub fn verify_savings_card_json(raw_json: &str, expected_pk: Option<&[u8; 32]>) -> Result<SpeedupSavingsCard, String> {
    let card = SpeedupSavingsCard::from_json_value(&parse_json(raw_json).map_err(|e| format!("bad card JSON: {e}"))?)?;
    verify_savings_card(&card, expected_pk)?;
    Ok(card)
}

#[derive(Debug, Clone)]
pub struct AdaptSummaryForPr {
    pub module_name: String, pub tier_a_count: usize, pub tier_b_count: usize, pub tier_c_count: usize,
    pub pure_ratio_pct: f64, pub vrb2_sri_sha384: String, pub merkle_root_hex: String, pub signer_pubkey_hex: String,
    pub vuro_toml: String, pub tier_a_vuro: String, pub tier_b_vuro: String, pub bridge_glue_mjs: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubPrBundle {
    pub repo_slug: String, pub branch_name: String, pub title: String,
    pub body_markdown: String, pub files_added: Vec<String>, pub unified_diff: String,
}

impl GithubPrBundle {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"vuro.studio.github_pr_bundle.v1\",\"repo_slug\":{},\"branch_name\":{},\"title\":{},\"body_markdown\":{},\"files_added\":{},\"unified_diff\":{}}}",
            json_quote(&self.repo_slug), json_quote(&self.branch_name), json_quote(&self.title),
            json_quote(&self.body_markdown), json_string_array(&self.files_added), json_quote(&self.unified_diff),
        )
    }
}

fn is_slug_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') }

pub fn validate_repo_slug(slug: &str) -> Result<(), String> {
    let (owner, repo) = slug.split_once('/').ok_or("repo_slug must have form `owner/repo`")?;
    if repo.contains('/') { return Err("repo_slug must contain exactly one `/`".into()); }
    for seg in [owner, repo] {
        if seg.is_empty() || seg.len() > 100 || seg.contains("..")
            || seg.starts_with(['.', '-']) || seg.ends_with(['.', '-']) || !seg.bytes().all(is_slug_byte)
        {
            return Err(format!("invalid repo_slug segment `{seg}`"));
        }
    }
    Ok(())
}

pub fn validate_repo_rel_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > 180 || path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return Err(format!("invalid repo relative path `{path}`"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg.contains("..") || !seg.bytes().all(is_slug_byte) {
            return Err(format!("unsafe repo path segment `{seg}`"));
        }
    }
    Ok(())
}

fn append_added_file_diff(out: &mut String, rel_path: &str, raw: &str) -> Result<(), String> {
    validate_repo_rel_path(rel_path)?;
    let clean = raw.replace("\r\n", "\n");
    if clean.bytes().any(|b| (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f) {
        return Err(format!("diff file `{rel_path}` contains forbidden control bytes"));
    }
    let body = clean.strip_suffix('\n').unwrap_or(&clean);
    let _ = write!(out, "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel_path}\n");
    if !body.is_empty() {
        let lines: Vec<&str> = body.split('\n').collect();
        let _ = writeln!(out, "@@ -0,0 +1,{} @@", lines.len());
        for line in lines { let _ = writeln!(out, "+{line}"); }
        if !clean.ends_with('\n') { let _ = writeln!(out, "\\ No newline at end of file"); }
    }
    Ok(())
}

fn render_verify_workflow(module_name: &str, sri: &str) -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\nname: vuro-adapt-verify\non:\n  pull_request:\n    paths: [\"vuro.toml\", \"vuro/**\"]\npermissions:\n  contents: read\njobs:\n  verify-adapted-bundle:\n    runs-on: ubuntu-latest\n    env:\n      CARGO_NET_OFFLINE: \"true\"\n      VURO_MODULE_NAME: \"{module_name}\"\n      EXPECTED_VRB2_SRI: \"{sri}\"\n    steps:\n      # Pin actions/checkout to an organization-approved 40-char commit SHA before enabling.\n      - name: Verify adapted layout and SRI length (offline-safe)\n        shell: bash\n        run: |\n          set -euo pipefail\n          for f in vuro.toml vuro/tier_a.vuro vuro/tier_b.vuro vuro/bridge_glue.mjs; do test -f \"$f\"; done\n          test \"${{#EXPECTED_VRB2_SRI}}\" -eq 71\n"
    )
}

pub fn generate_github_pr_bundle(repo_slug: &str, adapt: &AdaptSummaryForPr, card: &SpeedupSavingsCard) -> Result<GithubPrBundle, String> {
    validate_repo_slug(repo_slug)?;
    verify_savings_card(card, None)?;
    if adapt.vrb2_sri_sha384 != card.vrb2_sri_sha384 { return Err("adapt SRI disagrees with savings card".into()); }
    let m = adapt.module_name.trim();
    if m.is_empty() || m.len() > 64 || m.contains("..") || !m.bytes().all(is_slug_byte) {
        return Err(format!("unsafe module_name `{}`", adapt.module_name));
    }
    let short = hex_encode(&sha256(format!("{repo_slug}\0{}\0{m}", adapt.vrb2_sri_sha384).as_bytes())[..6]);
    let showcase = showcase_catalog_ref();
    let fp = &adapt.signer_pubkey_hex[..adapt.signer_pubkey_hex.len().min(16)];
    let body_markdown = format!(
        "## Vuro Hybrid Adaptation Summary\n\n- **Module**: `{m}`\n- **Tiers**: A=`{}` B=`{}` C=`{}` (pure `{:.1}%`)\n- **VRB2 SRI (`wasm32_mvp_simd`)**: `{}`\n- **Merkle root**: `{}`\n- **Signer fingerprint**: `{fp}`\n- **Host launch URI**: `{}`\n\n### Compute-Bill Estimate (`estimate_only: true`)\n\n- **Card ID**: `{}` (Ed25519 verified, basis: `{}`)\n- **Speedup input**: `{:.3}x` | `{:.2}` -> `{:.2}` {}/mo (delta `{:+.2}` {}, `{:+.2}%`)\n- **Assumptions**: `{}` req/mo, `{}` ms, `{}` GB, `{}` {}/GB-sec\n\n### Showcase Parity Reference\n\nCatalog `{}` spans **{} cases across {} domains** (paired ABBA/BAAB timings and Test262 static-subset checks execute separately via `vuro-showcase-36`).\n",
        adapt.tier_a_count, adapt.tier_b_count, adapt.tier_c_count, adapt.pure_ratio_pct,
        adapt.vrb2_sri_sha384, adapt.merkle_root_hex, card.host_launch_uri, card.card_id,
        card.measurement_basis, card.speedup_ratio, card.baseline_monthly_usd, card.projected_monthly_usd,
        card.assumptions.currency, card.estimated_monthly_savings_usd, card.assumptions.currency,
        card.savings_pct, card.assumptions.monthly_invocations, card.assumptions.avg_duration_ms,
        card.assumptions.memory_gb, card.assumptions.price_per_gb_sec_usd, card.assumptions.currency,
        showcase.oracle_tag, showcase.case_count, showcase.domain_count,
    );
    let wf = render_verify_workflow(m, &adapt.vrb2_sri_sha384);
    let entries = [
        ("vuro.toml", adapt.vuro_toml.as_str()),
        ("vuro/tier_a.vuro", adapt.tier_a_vuro.as_str()),
        ("vuro/tier_b.vuro", adapt.tier_b_vuro.as_str()),
        ("vuro/bridge_glue.mjs", adapt.bridge_glue_mjs.as_str()),
        (".github/workflows/vuro-adapt-verify.yml", wf.as_str()),
    ];
    let (mut unified_diff, mut files_added) = (String::with_capacity(1024), Vec::with_capacity(5));
    for (p, c) in entries {
        append_added_file_diff(&mut unified_diff, p, c)?;
        files_added.push(p.into());
    }
    Ok(GithubPrBundle {
        repo_slug: repo_slug.into(),
        branch_name: format!("vuro/adapt-{short}"),
        title: format!("feat(vuro): adapt {m} ({} Tier A, {} Tier B, {} Tier C)", adapt.tier_a_count, adapt.tier_b_count, adapt.tier_c_count),
        body_markdown, files_added, unified_diff,
    })
}

fn reject_control_chars(s: &str, field: &str) -> Result<(), String> {
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) { Err(format!("`{field}` contains control bytes")) } else { Ok(()) }
}

fn reject_uri_unsafe_chars(s: &str, field: &str) -> Result<(), String> {
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#') {
        return Err(format!("`{field}` empty or contains whitespace/control/`#`/`\\`"));
    }
    let low = s.to_ascii_lowercase();
    if ["%0d", "%0a", "%00"].iter().any(|e| low.contains(e)) {
        return Err(format!("`{field}` contains encoded CRLF/NUL"));
    }
    Ok(())
}

fn validate_canonical_sri(sri: &str) -> Result<(), String> {
    reject_uri_unsafe_chars(sri, "sri_sha384")?;
    if sri.len() != 71 { return Err(format!("sri_sha384 must be 71 chars, got {}", sri.len())); }
    let digest = parse_sri_sha384(sri).map_err(|e| format!("invalid sri_sha384: {e}"))?;
    if format_sri_sha384(&digest) != sri { return Err("non-canonical sri_sha384 base64".into()); }
    Ok(())
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
        || ip.is_documentation() || ip.is_unspecified() || ip.is_multicast()
        || a == 0 || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let v4_embed = s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0 || s[5] == 0xffff);
    (s[0] & 0xe000) == 0x2000 && !v4_embed && !ip.is_loopback() && !ip.is_unspecified()
        && !ip.is_multicast() && (s[0] & 0xfe00) != 0xfc00
        && (s[0] & 0xffc0) != 0xfe80 && (s[0] & 0xffc0) != 0xfec0 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

fn validate_public_https_url(url: &str) -> Result<(), String> {
    reject_uri_unsafe_chars(url, "https_url")?;
    let rest = url.strip_prefix("https://").ok_or("https_url must start with lowercase `https://`")?;
    let auth = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    if auth.is_empty() || auth.contains('@') { return Err("https_url authority missing or has credentials".into()); }
    let port_opt = if let Some(after) = auth.strip_prefix('[') {
        let close = after.find(']').ok_or("unterminated IPv6 bracket")?;
        let lit = &after[..close];
        if lit.contains('%') { return Err("IPv6 zone id forbidden".into()); }
        let ip: Ipv6Addr = lit.parse().map_err(|_| "invalid IPv6 literal")?;
        if !is_public_ipv6(ip) { return Err(format!("non-public IPv6 `[{lit}]` rejected")); }
        let tail = &after[close + 1..];
        if tail.is_empty() { None } else { Some(tail.strip_prefix(':').ok_or("bad IPv6 port suffix")?) }
    } else {
        let (h, p) = match auth.split_once(':') { Some((h, p)) => (h, Some(p)), None => (auth, None) };
        let trimmed = h.trim_end_matches('.');
        if trimmed.is_empty() || trimmed.len() > 253 { return Err("invalid hostname length".into()); }
        let labels: Vec<&str> = trimmed.split('.').collect();
        let all_num = labels.iter().all(|l| {
            !l.is_empty() && (l.bytes().all(|b| b.is_ascii_digit())
                || l.strip_prefix("0x").or_else(|| l.strip_prefix("0X"))
                    .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit())))
        });
        if all_num {
            let quad = labels.len() == 4 && labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit()) && (l.len() == 1 || !l.starts_with('0')));
            if !quad { return Err(format!("obfuscated numeric IPv4 `{h}` rejected")); }
            let ip: Ipv4Addr = trimmed.parse().map_err(|_| "invalid IPv4 literal")?;
            if !is_public_ipv4(ip) { return Err(format!("non-public IPv4 `{ip}` rejected")); }
        } else {
            let low = trimmed.to_ascii_lowercase();
            if labels.len() < 2 || RESERVED_DNS_SUFFIXES.iter().any(|s| low == *s || low.ends_with(&format!(".{s}"))) {
                return Err(format!("local or single-label host `{h}` rejected"));
            }
            if labels.iter().any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                || labels.last().is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(format!("invalid DNS host `{h}`"));
            }
        }
        p
    };
    if let Some(p) = port_opt {
        let n: u16 = if p.bytes().all(|b| b.is_ascii_digit()) { p.parse().map_err(|_| "bad port")? } else { return Err("bad port".into()); };
        if n == 0 { return Err("port 0 forbidden".into()); }
    }
    Ok(())
}

fn validate_scheme(scheme: &str, policy: LaunchUriPolicy) -> Result<(), String> {
    if scheme.is_empty() || scheme.len() > 32 || FORBIDDEN_SCHEMES.contains(&scheme) {
        return Err(format!("disallowed launch URI scheme `{scheme}`"));
    }
    let ok = match policy {
        LaunchUriPolicy::OpenSeamNeutral => scheme.strip_prefix("web+").is_some_and(|s| {
            s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }),
        LaunchUriPolicy::CustomCallerScheme => scheme.as_bytes()[0].is_ascii_lowercase()
            && scheme.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')),
    };
    if ok { Ok(()) } else { Err(format!("invalid launch URI scheme `{scheme}` for policy")) }
}

fn pct_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() + 24);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.extend(['%', HEX[(b >> 4) as usize] as char, HEX[(b & 0x0f) as usize] as char]);
        }
    }
    out
}

pub fn expand_launch_uri_with_policy(
    template: &str, policy: LaunchUriPolicy, https_url: &str, sri_sha384: &str, target_isa: &str,
) -> Result<String, String> {
    reject_uri_unsafe_chars(template, "host_launch_uri_template")?;
    validate_public_https_url(https_url)?;
    validate_canonical_sri(sri_sha384)?;
    reject_uri_unsafe_chars(target_isa, "target_isa")?;
    if target_isa != REMOTE_LAUNCH_TARGET_ISA { return Err(format!("target_isa must be `{REMOTE_LAUNCH_TARGET_ISA}`")); }
    let (scheme, after) = template.split_once("://").ok_or("template missing `://`")?;
    validate_scheme(scheme, policy)?;
    let (prefix, query) = after.split_once('?').ok_or("template missing `?query`")?;
    let auth = prefix.split('/').next().unwrap_or("");
    if prefix.is_empty() || prefix.contains(['{', '}']) || auth.is_empty() || !auth.bytes().all(is_slug_byte) {
        return Err("template authority/path invalid or contains credentials/placeholders".into());
    }
    let (eu, es, ei) = (pct_encode(https_url), pct_encode(sri_sha384), pct_encode(target_isa));
    let (mut keys, mut counts, mut out_q) = (BTreeSet::new(), [0u8; 3], String::with_capacity(query.len() + eu.len() + es.len()));
    for (i, pair) in query.split('&').enumerate() {
        let (k, mut rest) = pair.split_once('=').ok_or("malformed template query pair")?;
        if k.is_empty() || !k.bytes().all(is_slug_byte) || !keys.insert(k) {
            return Err(format!("invalid or duplicate query key `{k}`"));
        }
        if i > 0 { out_q.push('&'); }
        let _ = write!(out_q, "{k}=");
        while let Some(open) = rest.find('{') {
            if rest[..open].contains('}') { return Err("unmatched `}` in template".into()); }
            out_q.push_str(&rest[..open]);
            let tail = &rest[open + 1..];
            let close = tail.find('}').ok_or("unterminated `{` in template")?;
            let (slot, val) = match &tail[..close] {
                "https_url" => (0, eu.as_str()),
                "sri_sha384" => (1, es.as_str()),
                "target_isa" => (2, ei.as_str()),
                other => return Err(format!("unknown placeholder `{{{other}}}`")),
            };
            counts[slot] += 1;
            out_q.push_str(val);
            rest = &tail[close + 1..];
        }
        if rest.contains('}') { return Err("unmatched `}` in template".into()); }
        out_q.push_str(rest);
    }
    if counts != [1, 1, 1] { return Err("template must include each required placeholder exactly once".into()); }
    Ok(format!("{scheme}://{prefix}?{out_q}"))
}

pub fn expand_launch_uri(template: Option<&str>, https_url: &str, sri_sha384: &str, target_isa: &str) -> Result<String, String> {
    match template {
        None => expand_launch_uri_with_policy(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, LaunchUriPolicy::OpenSeamNeutral, https_url, sri_sha384, target_isa),
        Some(tpl) => expand_launch_uri_with_policy(tpl, LaunchUriPolicy::CustomCallerScheme, https_url, sri_sha384, target_isa),
    }
}
