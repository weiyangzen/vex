/*
 * VEX OS-Level Sandbox Substrate C11 ABI Header (libvex_os_sandbox.a)
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exports declarative OS sandbox policy configuration, macOS Seatbelt SBPL
 * compilation, Windows AppContainer XML manifest emission, OS-isolated child
 * execution (Seatbelt / Linux Landlock + seccomp-bpf + userns + POSIX rlimits +
 * wall-clock SIGKILL watchdog), and Wasm PROT_NONE linear-memory guard cages.
 */

#ifndef VEX_OS_SANDBOX_H
#define VEX_OS_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Error Codes
 * ========================================================================= */

#define VEX_SANDBOX_OK                    0
#define VEX_SANDBOX_ERR_NULL_PTR        (-1)
#define VEX_SANDBOX_ERR_INVALID_POLICY  (-2)
#define VEX_SANDBOX_ERR_INVALID_PATH    (-3)
#define VEX_SANDBOX_ERR_FORBIDDEN_ENV   (-4)
#define VEX_SANDBOX_ERR_BUFFER_TOO_SMALL (-5)
#define VEX_SANDBOX_ERR_QUOTA_EXCEEDED  (-6)
#define VEX_SANDBOX_ERR_OUT_OF_BOUNDS   (-7)
#define VEX_SANDBOX_ERR_SPAWN_FAILED    (-8)
#define VEX_SANDBOX_ERR_OS_FAILURE      (-9)
#define VEX_SANDBOX_ERR_UTF8            (-10)

typedef enum VexSandboxBackend {
    VEX_SANDBOX_BACKEND_MACOS_SEATBELT         = 0,
    VEX_SANDBOX_BACKEND_LINUX_SECCOMP_LANDLOCK = 1,
    VEX_SANDBOX_BACKEND_WINDOWS_APPCONTAINER   = 2,
    VEX_SANDBOX_BACKEND_POSIX_RLIMIT_FALLBACK  = 3
} VexSandboxBackend;

typedef enum VexSandboxExitKind {
    VEX_SANDBOX_EXIT_NORMAL       = 0,
    VEX_SANDBOX_EXIT_SIGNALED     = 1,
    VEX_SANDBOX_EXIT_WALL_TIMEOUT = 2,
    VEX_SANDBOX_EXIT_CPU_LIMIT    = 3,
    VEX_SANDBOX_EXIT_MEMORY_LIMIT = 4
} VexSandboxExitKind;

/* =========================================================================
 * Opaque Handle Types & Execution Result Descriptor
 * ========================================================================= */

typedef struct VexSandboxPolicy VexSandboxPolicy;
typedef struct VexWasmGuardCage VexWasmGuardCage;

typedef struct VexSandboxExecResult {
    uint32_t backend;
    uint32_t exit_kind;
    int32_t  exit_code;
    int32_t  term_signal;
    bool     timed_out;
    uint8_t  _pad[7];
    uint64_t elapsed_ms;
    size_t   stdout_len;
    size_t   stderr_len;
} VexSandboxExecResult;

/* =========================================================================
 * Declarative SandboxPolicy API
 * ========================================================================= */

VexSandboxPolicy *vex_sandbox_policy_create_strict(void);
void vex_sandbox_policy_destroy(VexSandboxPolicy *policy);

int32_t vex_sandbox_policy_allow_read(VexSandboxPolicy *policy, const char *abs_path);
int32_t vex_sandbox_policy_allow_write(VexSandboxPolicy *policy, const char *abs_path);
int32_t vex_sandbox_policy_allow_env(VexSandboxPolicy *policy, const char *env_key);
int32_t vex_sandbox_policy_set_network(VexSandboxPolicy *policy, bool allow_network);
int32_t vex_sandbox_policy_set_child_exec(VexSandboxPolicy *policy, bool allow_child_exec);
int32_t vex_sandbox_policy_set_limits(
    VexSandboxPolicy *policy,
    uint64_t max_memory_bytes,
    uint64_t max_cpu_seconds,
    uint64_t wall_timeout_ms,
    uint32_t max_open_files
);

/* =========================================================================
 * Policy Compilation & Sandboxed Process Execution API
 * ========================================================================= */

int32_t vex_sandbox_compile_macos_sbpl(
    const VexSandboxPolicy *policy,
    const char *program_path,
    char *out_buf,
    size_t buf_cap,
    size_t *out_len
);

int32_t vex_sandbox_emit_appcontainer_manifest(
    const VexSandboxPolicy *policy,
    const char *package_moniker,
    char *out_buf,
    size_t buf_cap,
    size_t *out_len
);

int32_t vex_sandbox_exec(
    const VexSandboxPolicy *policy,
    const char *program_path,
    const char *const *argv,
    size_t argc,
    VexSandboxExecResult *out_result
);

/* =========================================================================
 * Wasm Linear-Memory PROT_NONE Guard Cage API
 * ========================================================================= */

VexWasmGuardCage *vex_wasm_cage_create(
    uint32_t initial_pages,
    uint32_t max_pages,
    uint64_t memory_quota_bytes
);
void vex_wasm_cage_destroy(VexWasmGuardCage *cage);

uint32_t vex_wasm_cage_committed_pages(const VexWasmGuardCage *cage);
const uint8_t *vex_wasm_cage_base_ptr(const VexWasmGuardCage *cage);
int32_t vex_wasm_cage_grow(VexWasmGuardCage *cage, uint32_t delta_pages, uint32_t *out_old_pages);
int32_t vex_wasm_cage_write(VexWasmGuardCage *cage, size_t offset, const uint8_t *src, size_t len);
int32_t vex_wasm_cage_read(const VexWasmGuardCage *cage, size_t offset, uint8_t *dst, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VEX_OS_SANDBOX_H */
