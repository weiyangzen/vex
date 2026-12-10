// SPDX-License-Identifier: Apache-2.0
//! Deterministic RFC 5280 Ed25519 DER certificate chain emitter for C11 ABI tests.

use std::path::PathBuf;
use vuro_embedder_abi_conformance::x509_builder::{CertSpec, mint_ed25519_cert};

fn main() {
    let out_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .expect("usage: vuro-embedder-fixture-gen <out_dir>");
    std::fs::create_dir_all(&out_dir).expect("create fixture dir");

    let root_s = [0x11u8; 32];
    let inter_s = [0x22u8; 32];
    let inter_deep_s = [0x23u8; 32];
    let leaf_s = [0x33u8; 32];
    let nonca_s = [0x44u8; 32];
    let rogue_s = [0x99u8; 32];

    let fixtures: [(&str, Vec<u8>); 10] = [
        ("root.der", mint_ed25519_cert(&CertSpec::ca("Vuro ABI Root CA", 1, &root_s, "Vuro ABI Root CA", &root_s, Some(1), b"250101000000Z", b"320101000000Z"))),
        ("leaf_direct.der", mint_ed25519_cert(&CertSpec::leaf("api.example.test", 2, &leaf_s, "Vuro ABI Root CA", &root_s, &["api.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("leaf_wildcard.der", mint_ed25519_cert(&CertSpec::leaf("wild.example.test", 3, &leaf_s, "Vuro ABI Root CA", &root_s, &["*.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("inter_p0.der", mint_ed25519_cert(&CertSpec::ca("Vuro ABI Inter CA", 4, &inter_s, "Vuro ABI Root CA", &root_s, Some(0), b"250101000000Z", b"320101000000Z"))),
        ("leaf_via_inter.der", mint_ed25519_cert(&CertSpec::leaf("api.example.test", 5, &leaf_s, "Vuro ABI Inter CA", &inter_s, &["api.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("inter_deep.der", mint_ed25519_cert(&CertSpec::ca("Vuro ABI SubInter CA", 6, &inter_deep_s, "Vuro ABI Inter CA", &inter_s, Some(0), b"250101000000Z", b"320101000000Z"))),
        ("leaf_too_deep.der", mint_ed25519_cert(&CertSpec::leaf("api.example.test", 7, &leaf_s, "Vuro ABI SubInter CA", &inter_deep_s, &["api.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("leaf_untrusted.der", mint_ed25519_cert(&CertSpec::leaf("api.example.test", 8, &leaf_s, "Untrusted Root CA", &rogue_s, &["api.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("non_ca.der", mint_ed25519_cert(&CertSpec::leaf("Leaf Acting As CA", 9, &nonca_s, "Vuro ABI Root CA", &root_s, &["nonca.example.test"], b"250101000000Z", b"320101000000Z"))),
        ("leaf_under_non_ca.der", mint_ed25519_cert(&CertSpec::leaf("api.example.test", 10, &leaf_s, "Leaf Acting As CA", &nonca_s, &["api.example.test"], b"250101000000Z", b"320101000000Z"))),
    ];
    for (name, bytes) in fixtures {
        std::fs::write(out_dir.join(name), bytes).expect("write der fixture");
    }
}
