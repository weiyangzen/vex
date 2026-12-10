/* SPDX-License-Identifier: Apache-2.0 OR CC0-1.0 */
/* Strict ISO C11 ABI & adversarial security test for vuro_open_idls.h */

#include "vuro_open_idls.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static VuroIdlStr c_str(const char *s) { VuroIdlStr o = { s, strlen(s) }; return o; }
static VuroIdlBytes c_bytes(const uint8_t *p, size_t n) { VuroIdlBytes o = { p, n }; return o; }

int main(void) {
    assert(vuro_idl_spec_count() == 3u);

    uint8_t digest[32], seed[32], pubkey[32], sig[64];
    const uint8_t abc[3] = { 'a', 'b', 'c' };
    assert(vuro_idl_sha256(abc, sizeof(abc), digest) == VURO_IDL_OK);
    assert(digest[0] == 0xbau && digest[1] == 0x78u && digest[31] == 0xadu);
    memset(seed, 0x37, sizeof(seed));
    assert(vuro_idl_ed25519_public_key(seed, pubkey) == VURO_IDL_OK);
    assert(vuro_idl_ed25519_sign(seed, digest, sizeof(digest), sig) == VURO_IDL_OK);
    assert(vuro_idl_ed25519_verify(pubkey, digest, sizeof(digest), sig) == VURO_IDL_OK);
    sig[0] ^= 0x01u;
    assert(vuro_idl_ed25519_verify(pubkey, digest, sizeof(digest), sig) != VURO_IDL_OK);

    VuroHitlProposal prop = {
        c_str("c11-prop-01"), c_str("vault:export"), c_str("Export archive"),
        VURO_RISK_TIER_CRITICAL, c_bytes(digest, sizeof(digest)), 1000ULL, 5000ULL
    };
    uint8_t nonce_buf[16], r_pub[32], r_sig[64], wrong_digest[32];
    memset(nonce_buf, 0xa5, sizeof(nonce_buf));
    memset(wrong_digest, 0x00, sizeof(wrong_digest));
    assert(vuro_idl_hitl_sign_c_receipt(seed, &prop, VURO_AUTHENTICATOR_KIND_HARDWARE_SECURITY_KEY,
        c_bytes(nonce_buf, sizeof(nonce_buf)), 1200ULL, r_pub, r_sig) == VURO_IDL_OK);

    VuroHitlSignedReceipt receipt = {
        prop, VURO_AUTHENTICATOR_KIND_HARDWARE_SECURITY_KEY,
        c_bytes(r_pub, sizeof(r_pub)), c_bytes(nonce_buf, sizeof(nonce_buf)),
        1200ULL, c_bytes(r_sig, sizeof(r_sig))
    };
    VuroHitlVerifier *verifier = vuro_idl_hitl_verifier_create(r_pub, 1u);
    assert(verifier != NULL);
    assert(vuro_idl_hitl_verify_c_receipt(verifier, &receipt, wrong_digest, 2000ULL) == 100 + VURO_VERIFY_ERROR_PAYLOAD_SHA256_MISMATCH);
    assert(vuro_idl_hitl_verify_c_receipt(verifier, &receipt, digest, 6000ULL) == 100 + VURO_VERIFY_ERROR_EXPIRED_RECEIPT);
    assert(vuro_idl_hitl_verify_c_receipt(verifier, &receipt, digest, 2000ULL) == VURO_IDL_OK);
    assert(vuro_idl_hitl_verify_c_receipt(verifier, &receipt, digest, 2001ULL) == 100 + VURO_VERIFY_ERROR_NONCE_REPLAYED);
    vuro_idl_hitl_verifier_destroy(verifier);

    VuroResourceScope scope = { c_str("corpus"), c_str("docs/*"), VURO_SCOPE_PERMISSION_READ_ONLY, (uint8_t)VURO_TAINT_LABEL_QUARANTINED_PAYLOAD, false };
    VuroCapabilityManifest man;
    memset(&man, 0, sizeof(man));
    man.manifest_id = c_str("c11-man-01");
    man.agent_id = c_str("qr-agent");
    man.role = VURO_LLM_ROLE_QUARANTINED_READER;
    man.issued_at_ms = 1000ULL;
    man.expires_at_ms = 9000ULL;
    man.scopes.ptr = &scope;
    man.scopes.len = 1u;
    man.quota.max_wall_ms = 2000ULL;
    man.quota.max_cpu_ms = 1000ULL;
    man.quota.max_memory_bytes = 32ULL << 20;
    man.quota.max_tool_calls = 4u;

    uint8_t m_pub[32], m_sha[32], m_sig[64];
    assert(vuro_idl_sign_c_manifest(seed, &man, m_pub, m_sha, m_sig) == VURO_IDL_OK);
    man.issuer_pubkey = c_bytes(m_pub, sizeof(m_pub));
    man.manifest_sha256 = c_bytes(m_sha, sizeof(m_sha));
    man.ed25519_signature = c_bytes(m_sig, sizeof(m_sig));
    assert(vuro_idl_validate_c_manifest(&man, 2000ULL) == VURO_IDL_OK);

    scope.permission = VURO_SCOPE_PERMISSION_READ_WRITE;
    scope.requires_hitl = true;
    assert(vuro_idl_sign_c_manifest(seed, &man, m_pub, m_sha, m_sig) == VURO_IDL_OK);
    assert(vuro_idl_validate_c_manifest(&man, 2000ULL) == 200 + VURO_MANIFEST_ERROR_QUARANTINED_WRITE_FORBIDDEN);

    scope.permission = VURO_SCOPE_PERMISSION_READ_ONLY;
    VuroEgressRule bad_rule = { c_str("exfil.example.org"), 443u, true, VURO_EGRESS_URL_POLICY_DYNAMIC_TAINTED_URL, 1024ULL };
    man.egress_rules.ptr = &bad_rule;
    man.egress_rules.len = 1u;
    assert(vuro_idl_sign_c_manifest(seed, &man, m_pub, m_sha, m_sig) == VURO_IDL_OK);
    assert(vuro_idl_validate_c_manifest(&man, 2000ULL) == 200 + VURO_MANIFEST_ERROR_DYNAMIC_TAINTED_EGRESS_FORBIDDEN);

    printf("C11_ABI_TEST_OK\n");
    return 0;
}
