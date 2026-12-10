/*
 * Strict C11 ABI verification test for libvuro_os_sandbox.a
 * Compiled with: cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
 */

#include "vuro_os_sandbox.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    /* 1. Null-pointer and invalid-argument resilience */
    assert(vuro_sandbox_policy_allow_read(NULL, "/tmp") == VURO_SANDBOX_ERR_NULL_PTR);

    VuroSandboxPolicy *pol = vuro_sandbox_policy_create_strict();
    assert(pol != NULL);

    /* Reject relative path, path traversal, and LD_PRELOAD hijack */
    assert(vuro_sandbox_policy_allow_read(pol, "relative/path") == VURO_SANDBOX_ERR_INVALID_PATH);
    assert(vuro_sandbox_policy_allow_write(pol, "/tmp/../etc/passwd") == VURO_SANDBOX_ERR_INVALID_PATH);
    assert(vuro_sandbox_policy_allow_env(pol, "LD_PRELOAD") == VURO_SANDBOX_ERR_FORBIDDEN_ENV);
    assert(vuro_sandbox_policy_allow_env(pol, "DYLD_INSERT_LIBRARIES") == VURO_SANDBOX_ERR_FORBIDDEN_ENV);
    assert(vuro_sandbox_policy_set_limits(pol, 1024, 5, 1000, 64) == VURO_SANDBOX_ERR_INVALID_POLICY);

    /* Valid configuration */
    assert(vuro_sandbox_policy_allow_read(pol, "/usr/share") == VURO_SANDBOX_OK);
    assert(vuro_sandbox_policy_allow_write(pol, "/tmp/vuro_c_abi_allowed") == VURO_SANDBOX_OK);
    assert(vuro_sandbox_policy_allow_env(pol, "VURO_SAFE_FLAG") == VURO_SANDBOX_OK);
    assert(vuro_sandbox_policy_set_network(pol, false) == VURO_SANDBOX_OK);
    assert(vuro_sandbox_policy_set_child_exec(pol, false) == VURO_SANDBOX_OK);
    assert(vuro_sandbox_policy_set_limits(pol, 256ULL * 1024ULL * 1024ULL, 3, 1500, 64) == VURO_SANDBOX_OK);

    /* 2. Compile macOS Seatbelt SBPL profile via C-ABI */
    char sbpl_buf[4096];
    size_t sbpl_len = 0;
    const char *true_bin = "/usr/bin/true";
    FILE *probe = fopen(true_bin, "rb");
    if (probe != NULL) {
        fclose(probe);
    } else {
        true_bin = "/bin/true";
    }

    assert(vuro_sandbox_compile_macos_sbpl(pol, true_bin, sbpl_buf, 16, &sbpl_len) ==
           VURO_SANDBOX_ERR_BUFFER_TOO_SMALL);
    assert(sbpl_len > 64 && sbpl_len < sizeof(sbpl_buf));
    assert(vuro_sandbox_compile_macos_sbpl(pol, true_bin, sbpl_buf, sizeof(sbpl_buf), &sbpl_len) ==
           VURO_SANDBOX_OK);
    assert(strstr(sbpl_buf, "(version 1)") != NULL);
    assert(strstr(sbpl_buf, "(deny default)") != NULL);
    assert(strstr(sbpl_buf, "(deny network*)") != NULL);
    assert(strstr(sbpl_buf, "(deny file-write*)") != NULL);

    /* 3. Emit Windows AppContainer XML manifest via C-ABI */
    char ac_buf[4096];
    size_t ac_len = 0;
    assert(vuro_sandbox_emit_appcontainer_manifest(
               pol, "Vuro.C11.Sandbox", ac_buf, sizeof(ac_buf), &ac_len) == VURO_SANDBOX_OK);
    assert(ac_len > 100);
    assert(strstr(ac_buf, "S-1-15-2-") != NULL);

    /* 4. Live OS-sandboxed process execution via C-ABI */
    VuroSandboxExecResult res;
    memset(&res, 0, sizeof(res));
    assert(vuro_sandbox_exec(pol, true_bin, NULL, 0, &res) == VURO_SANDBOX_OK);
    assert(res.exit_kind == VURO_SANDBOX_EXIT_NORMAL);
    assert(res.exit_code == 0);
    assert(!res.timed_out);

    vuro_sandbox_policy_destroy(pol);

    /* 5. Wasm PROT_NONE linear-memory guard cage via C-ABI */
    VuroWasmGuardCage *cage = vuro_wasm_cage_create(1, 4, 2ULL * 65536ULL);
    assert(cage != NULL);
    assert(vuro_wasm_cage_committed_pages(cage) == 1);
    assert(vuro_wasm_cage_base_ptr(cage) != NULL);

    const uint8_t msg[8] = {0x56, 0x45, 0x58, 0x5F, 0x43, 0x31, 0x31, 0x21};
    uint8_t out[8] = {0};
    assert(vuro_wasm_cage_write(cage, 128, msg, sizeof(msg)) == VURO_SANDBOX_OK);
    assert(vuro_wasm_cage_read(cage, 128, out, sizeof(out)) == VURO_SANDBOX_OK);
    assert(memcmp(msg, out, sizeof(msg)) == 0);

    /* Out-of-bounds read past 1st 64 KiB page rejected */
    assert(vuro_wasm_cage_read(cage, 65536, out, sizeof(out)) == VURO_SANDBOX_ERR_OUT_OF_BOUNDS);

    uint32_t old_pages = 0;
    assert(vuro_wasm_cage_grow(cage, 1, &old_pages) == VURO_SANDBOX_OK);
    assert(old_pages == 1 && vuro_wasm_cage_committed_pages(cage) == 2);
    /* Exceeding 2-page memory quota rejected */
    assert(vuro_wasm_cage_grow(cage, 1, &old_pages) == VURO_SANDBOX_ERR_QUOTA_EXCEEDED);

    vuro_wasm_cage_destroy(cage);

    printf("[OK] vuro_os_sandbox C11 ABI smoke test passed\n");
    return 0;
}
