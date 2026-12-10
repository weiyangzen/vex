/*
 * VURO OS-Level Sandbox Substrate C11 ABI Header (libvuro_os_sandbox.a)
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exports declarative OS sandbox policy configuration, macOS Seatbelt SBPL
 * compilation, Windows AppContainer XML manifest emission, OS-isolated child
 * execution (Seatbelt / Linux Landlock + seccomp-bpf + userns + POSIX rlimits +
 * wall-clock SIGKILL watchdog), and Wasm PROT_NONE linear-memory guard cages.
 */

#ifndef VURO_OS_SANDBOX_H
#define VURO_OS_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Error Codes
 * ========================================================================= */

#define VURO_SANDBOX_OK                    0
#define VURO_SANDBOX_ERR_NULL_PTR        (-1)
#define VURO_SANDBOX_ERR_INVALID_POLICY  (-2)
#define VURO_SANDBOX_ERR_INVALID_PATH    (-3)
#define VURO_SANDBOX_ERR_FORBIDDEN_ENV   (-4)
#define VURO_SANDBOX_ERR_BUFFER_TOO_SMALL (-5)
#define VURO_SANDBOX_ERR_QUOTA_EXCEEDED  (-6)
#define VURO_SANDBOX_ERR_OUT_OF_BOUNDS   (-7)
#define VURO_SANDBOX_ERR_SPAWN_FAILED    (-8)
#define VURO_SANDBOX_ERR_OS_FAILURE      (-9)
#define VURO_SANDBOX_ERR_UTF8            (-10)

typedef enum VuroSandboxBackend {
    VURO_SANDBOX_BACKEND_MACOS_SEATBELT         = 0,
    VURO_SANDBOX_BACKEND_LINUX_SECCOMP_LANDLOCK = 1,
    VURO_SANDBOX_BACKEND_WINDOWS_APPCONTAINER   = 2,
    VURO_SANDBOX_BACKEND_POSIX_RLIMIT_FALLBACK  = 3
} VuroSandboxBackend;

typedef enum VuroSandboxExitKind {
    VURO_SANDBOX_EXIT_NORMAL       = 0,
    VURO_SANDBOX_EXIT_SIGNALED     = 1,
    VURO_SANDBOX_EXIT_WALL_TIMEOUT = 2,
    VURO_SANDBOX_EXIT_CPU_LIMIT    = 3,
    VURO_SANDBOX_EXIT_MEMORY_LIMIT = 4
} VuroSandboxExitKind;

/* =========================================================================
 * Opaque Handle Types & Execution Result Descriptor
 * ========================================================================= */

typedef struct VuroSandboxPolicy VuroSandboxPolicy;
typedef struct VuroWasmGuardCage VuroWasmGuardCage;

typedef struct VuroSandboxExecResult {
    uint32_t backend;
    uint32_t exit_kind;
    int32_t  exit_code;
    int32_t  term_signal;
    bool     timed_out;
    uint8_t  _pad[7];
    uint64_t elapsed_ms;
    size_t   stdout_len;
    size_t   stderr_len;
} VuroSandboxExecResult;

/* =========================================================================
 * Declarative SandboxPolicy API
 * ========================================================================= */

VuroSandboxPolicy *vuro_sandbox_policy_create_strict(void);
void vuro_sandbox_policy_destroy(VuroSandboxPolicy *policy);

int32_t vuro_sandbox_policy_allow_read(VuroSandboxPolicy *policy, const char *abs_path);
int32_t vuro_sandbox_policy_allow_write(VuroSandboxPolicy *policy, const char *abs_path);
int32_t vuro_sandbox_policy_allow_env(VuroSandboxPolicy *policy, const char *env_key);
int32_t vuro_sandbox_policy_set_network(VuroSandboxPolicy *policy, bool allow_network);
int32_t vuro_sandbox_policy_set_child_exec(VuroSandboxPolicy *policy, bool allow_child_exec);
int32_t vuro_sandbox_policy_set_limits(
    VuroSandboxPolicy *policy,
    uint64_t max_memory_bytes,
    uint64_t max_cpu_seconds,
    uint64_t wall_timeout_ms,
    uint32_t max_open_files
);

/* =========================================================================
 * Policy Compilation & Sandboxed Process Execution API
 * ========================================================================= */

int32_t vuro_sandbox_compile_macos_sbpl(
    const VuroSandboxPolicy *policy,
    const char *program_path,
    char *out_buf,
    size_t buf_cap,
    size_t *out_len
);

int32_t vuro_sandbox_emit_appcontainer_manifest(
    const VuroSandboxPolicy *policy,
    const char *package_moniker,
    char *out_buf,
    size_t buf_cap,
    size_t *out_len
);

int32_t vuro_sandbox_exec(
    const VuroSandboxPolicy *policy,
    const char *program_path,
    const char *const *argv,
    size_t argc,
    VuroSandboxExecResult *out_result
);

/* =========================================================================
 * Wasm Linear-Memory PROT_NONE Guard Cage API
 * ========================================================================= */

VuroWasmGuardCage *vuro_wasm_cage_create(
    uint32_t initial_pages,
    uint32_t max_pages,
    uint64_t memory_quota_bytes
);
void vuro_wasm_cage_destroy(VuroWasmGuardCage *cage);

uint32_t vuro_wasm_cage_committed_pages(const VuroWasmGuardCage *cage);
const uint8_t *vuro_wasm_cage_base_ptr(const VuroWasmGuardCage *cage);
int32_t vuro_wasm_cage_grow(VuroWasmGuardCage *cage, uint32_t delta_pages, uint32_t *out_old_pages);
int32_t vuro_wasm_cage_write(VuroWasmGuardCage *cage, size_t offset, const uint8_t *src, size_t len);
int32_t vuro_wasm_cage_read(const VuroWasmGuardCage *cage, size_t offset, uint8_t *dst, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VURO_OS_SANDBOX_H */
