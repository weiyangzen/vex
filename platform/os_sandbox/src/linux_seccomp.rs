//! Linux multi-layer kernel sandbox: `prctl(PR_SET_NO_NEW_PRIVS, 1)`, classic BPF `seccomp`
//! syscall filter (`x86_64` & `aarch64`), Landlock LSM ruleset v1..v4+, unprivileged `userns`
//! isolation probe, and `RLIMIT_AS` address-space quota.

use std::path::{Path, PathBuf};

use crate::SandboxError;
use crate::policy::{SandboxPolicy, resolve_existing_ancestor, validate_clean_abs_path};

/// Linux `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Linux `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// x86_64 x32 ABI high-bit mask (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Seccomp filter return action: kill entire process immediately (`SECCOMP_RET_KILL_PROCESS`).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Seccomp filter return action: fail syscall with `errno = EPERM (1)` (`SECCOMP_RET_ERRNO | 1`).
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
/// Seccomp filter return action: allow syscall (`SECCOMP_RET_ALLOW`).
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Landlock UAPI filesystem & network access bitmasks (`linux/landlock.h`).
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

pub const LANDLOCK_FS_RO_ACCESS: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
pub const LANDLOCK_FS_RX_ACCESS: u64 = LANDLOCK_FS_RO_ACCESS | LANDLOCK_ACCESS_FS_EXECUTE;
pub const LANDLOCK_FS_RW_ACCESS: u64 = LANDLOCK_FS_RO_ACCESS
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_TRUNCATE;

/// Supported Linux seccomp-bpf target architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    #[inline]
    pub const fn audit_arch(self) -> u32 {
        match self {
            SeccompArch::X86_64 => AUDIT_ARCH_X86_64,
            SeccompArch::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    #[inline]
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(SeccompArch::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(SeccompArch::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }
}

/// Classic BPF instruction (`struct sock_filter` in `<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Classic BPF program header (`struct sock_fprog` in `<linux/filter.h>`).
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

/// Bitmask reporting which Linux kernel isolation layers were activated inside the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinuxLayerMask(pub u32);

impl LinuxLayerMask {
    pub const RLIMITS: u32 = 1 << 0;
    pub const USERNS: u32 = 1 << 1;
    pub const NO_NEW_PRIVS: u32 = 1 << 2;
    pub const LANDLOCK_FS: u32 = 1 << 3;
    pub const LANDLOCK_NET: u32 = 1 << 4;
    pub const SECCOMP_BPF: u32 = 1 << 5;

    pub fn layer_names(self) -> Vec<String> {
        let mut out = Vec::new();
        for (bit, name) in [
            (Self::RLIMITS, "rlimit-as-nofile-cpu"),
            (Self::USERNS, "userns"),
            (Self::NO_NEW_PRIVS, "no-new-privs"),
            (Self::LANDLOCK_FS, "landlock-fs"),
            (Self::LANDLOCK_NET, "landlock-net"),
            (Self::SECCOMP_BPF, "seccomp-bpf"),
        ] {
            if (self.0 & bit) != 0 {
                out.push(name.to_string());
            }
        }
        out
    }
}

// Verified Linux x86_64 syscall numbers (`asm/unistd_64.h`).
const X86_64_NET_SYSCALLS: &[u32] = &[41, 42, 43, 44, 46, 49, 50, 288, 307];
const X86_64_EXEC_SYSCALLS: &[u32] = &[59, 322];
const X86_64_DANGEROUS_SYSCALLS: &[u32] = &[
    101, 155, 161, 165, 166, 167, 168, 169, 175, 176, 246, 248, 249, 250, 272, 298, 308, 313, 320,
    321, 323,
];

// Verified Linux aarch64 syscall numbers (`asm-generic/unistd.h`).
const AARCH64_NET_SYSCALLS: &[u32] = &[198, 200, 201, 202, 203, 206, 211, 242, 269];
const AARCH64_EXEC_SYSCALLS: &[u32] = &[221, 281];
const AARCH64_DANGEROUS_SYSCALLS: &[u32] = &[
    39, 40, 41, 51, 97, 104, 105, 106, 117, 142, 217, 218, 219, 224, 225, 241, 268, 273, 280, 282,
    294,
];

#[inline]
const fn bpf_insn(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Compiles a deterministic `seccomp-bpf` filter program for `arch`.
///
/// - Kills the process immediately if `seccomp_data.arch` mismatches or uses x32 syscall numbers.
/// - Fails denied syscalls (network when `!allow_network`, `execve`/`execveat` when `block_execve`,
///   plus 21 privilege-escalation/container-escape syscalls) with `EPERM`.
pub fn build_seccomp_bpf(
    arch: SeccompArch,
    allow_network: bool,
    block_execve: bool,
) -> Vec<SockFilter> {
    let mut denied: Vec<u32> = Vec::with_capacity(36);
    let (net_sys, exec_sys, danger_sys) = match arch {
        SeccompArch::X86_64 => (
            X86_64_NET_SYSCALLS,
            X86_64_EXEC_SYSCALLS,
            X86_64_DANGEROUS_SYSCALLS,
        ),
        SeccompArch::Aarch64 => (
            AARCH64_NET_SYSCALLS,
            AARCH64_EXEC_SYSCALLS,
            AARCH64_DANGEROUS_SYSCALLS,
        ),
    };

    if !allow_network {
        denied.extend_from_slice(net_sys);
    }
    if block_execve {
        denied.extend_from_slice(exec_sys);
    }
    for &nr in danger_sys {
        if !denied.contains(&nr) {
            denied.push(nr);
        }
    }

    let mut prog = Vec::with_capacity(denied.len() + 8);
    prog.push(bpf_insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFFSET));
    prog.push(bpf_insn(BPF_JMP_JEQ_K, 1, 0, arch.audit_arch()));
    prog.push(bpf_insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    prog.push(bpf_insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFFSET));
    if arch == SeccompArch::X86_64 {
        prog.push(bpf_insn(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
        prog.push(bpf_insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    }

    let total_denied = denied.len();
    assert!(total_denied < 240, "seccomp denied list fits single-byte BPF jump");
    for (idx, &nr) in denied.iter().enumerate() {
        let jump_to_deny = ((total_denied - 1 - idx) + 1) as u8;
        prog.push(bpf_insn(BPF_JMP_JEQ_K, jump_to_deny, 0, nr));
    }
    prog.push(bpf_insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    prog.push(bpf_insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    prog
}

/// Pure classic-BPF virtual machine evaluator for testing compiled [`SockFilter`] programs
/// across all host platforms without requiring Linux kernel execution.
pub fn simulate_seccomp_bpf(prog: &[SockFilter], arch: u32, syscall_nr: u32) -> u32 {
    let mut acc = 0u32;
    let mut pc = 0usize;
    while pc < prog.len() {
        let insn = prog[pc];
        match insn.code {
            BPF_LD_W_ABS => {
                acc = match insn.k {
                    SECCOMP_DATA_NR_OFFSET => syscall_nr,
                    SECCOMP_DATA_ARCH_OFFSET => arch,
                    _ => 0,
                };
                pc += 1;
            }
            BPF_JMP_JEQ_K => {
                let step = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + step;
            }
            BPF_JMP_JGE_K => {
                let step = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + step;
            }
            BPF_RET_K => return insn.k,
            _ => return SECCOMP_RET_KILL_PROCESS,
        }
    }
    SECCOMP_RET_KILL_PROCESS
}

/// Pre-computed Landlock LSM path rule entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPathRule {
    pub path: PathBuf,
    pub access: u64,
    pub required: bool,
}

/// Declarative Landlock LSM filesystem + TCP network plan derived from [`SandboxPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPlan {
    pub rules: Vec<LandlockPathRule>,
    pub handled_fs: u64,
    pub handled_net: u64,
}

const LINUX_LOADER_PATHS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/etc/ld.so.cache",
];

/// Compiles a [`SandboxPolicy`] and target `program_path` into a [`LandlockPlan`].
pub fn build_landlock_plan(
    policy: &SandboxPolicy,
    program_path: &Path,
) -> Result<LandlockPlan, SandboxError> {
    policy.validate()?;
    let clean_prog = validate_clean_abs_path(program_path)?;
    let canon_prog = resolve_existing_ancestor(&clean_prog);

    let mut rules = Vec::new();
    let mut push_rule = |path: PathBuf, access: u64, required: bool| {
        if let Some(existing) = rules.iter_mut().find(|r: &&mut LandlockPathRule| r.path == path) {
            existing.access |= access;
            existing.required |= required;
        } else {
            rules.push(LandlockPathRule {
                path,
                access,
                required,
            });
        }
    };

    push_rule(clean_prog, LANDLOCK_FS_RX_ACCESS, true);
    push_rule(canon_prog, LANDLOCK_FS_RX_ACCESS, true);

    for sys_p in LINUX_LOADER_PATHS {
        push_rule(PathBuf::from(sys_p), LANDLOCK_FS_RX_ACCESS, false);
    }
    for dev_ro in ["/dev/urandom", "/dev/random", "/dev/zero"] {
        push_rule(PathBuf::from(dev_ro), LANDLOCK_FS_RO_ACCESS, false);
    }
    push_rule(PathBuf::from("/dev/null"), LANDLOCK_FS_RW_ACCESS, false);

    if policy.allow_child_exec {
        push_rule(PathBuf::from("/usr/bin"), LANDLOCK_FS_RX_ACCESS, false);
        push_rule(PathBuf::from("/bin"), LANDLOCK_FS_RX_ACCESS, false);
    }

    for rp in &policy.read_allowlist {
        let access = if policy.allow_child_exec {
            LANDLOCK_FS_RX_ACCESS
        } else {
            LANDLOCK_FS_RO_ACCESS
        };
        push_rule(rp.clone(), access, false);
        push_rule(resolve_existing_ancestor(rp), access, false);
    }

    for wp in &policy.write_allowlist {
        push_rule(wp.clone(), LANDLOCK_FS_RW_ACCESS, false);
        push_rule(resolve_existing_ancestor(wp), LANDLOCK_FS_RW_ACCESS, false);
    }

    let handled_fs = (1u64 << 15) - 1; // Bits 0..=14 (ABI v1..v3 masked dynamically at runtime)
    let handled_net = if policy.allow_network {
        0
    } else {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    };

    Ok(LandlockPlan {
        rules,
        handled_fs,
        handled_net,
    })
}

/// Formats deterministic Linux user-namespace `/proc/self/uid_map` and `/proc/self/gid_map` lines.
pub fn format_userns_id_maps(host_uid: u32, host_gid: u32) -> (String, String) {
    (
        format!("0 {host_uid} 1\n"),
        format!("0 {host_gid} 1\n"),
    )
}

#[cfg(target_os = "linux")]
pub mod kernel {
    use std::ffi::CString;
    use std::path::Path;

    use super::{
        LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE,
        LANDLOCK_ACCESS_FS_WRITE_FILE, LandlockPlan, LinuxLayerMask, SECCOMP_RET_ALLOW,
        SeccompArch, SockFilter, SockFprog, build_landlock_plan, build_seccomp_bpf,
        format_userns_id_maps,
    };
    use crate::SandboxError;
    use crate::policy::SandboxPolicy;

    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const PR_SET_SECCOMP: i32 = 22;
    const SECCOMP_MODE_FILTER: usize = 2;
    const SECCOMP_SET_MODE_FILTER: usize = 1;

    const CLONE_NEWUTS: i32 = 0x0400_0000;
    const CLONE_NEWIPC: i32 = 0x0800_0000;
    const CLONE_NEWUSER: i32 = 0x1000_0000;
    const CLONE_NEWNET: i32 = 0x4000_0000;

    const O_WRONLY: i32 = 1;
    const O_CLOEXEC: i32 = 0x0008_0000;
    const O_PATH: i32 = 0x0020_0000;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const SYS_LANDLOCK_CREATE_RULESET: isize = 444;
    const SYS_LANDLOCK_ADD_RULE: isize = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: isize = 446;

    #[cfg(target_arch = "x86_64")]
    const SYS_SECCOMP: isize = 317;
    #[cfg(target_arch = "aarch64")]
    const SYS_SECCOMP: isize = 277;

    const RLIMIT_CPU: i32 = 0;
    const RLIMIT_NOFILE: i32 = 7;
    const RLIMIT_AS: i32 = 9;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rlimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    extern "C" {
        fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
        fn unshare(flags: i32) -> i32;
        fn getuid() -> u32;
        fn getgid() -> u32;
        fn open(path: *const i8, flags: i32, ...) -> i32;
        fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
        fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        fn syscall(num: isize, ...) -> isize;
    }

    /// Pre-allocated C-compatible buffers prepared in parent BEFORE `fork()` so `pre_exec`
    /// executes zero heap allocations (strictly async-signal-safe).
    pub struct PreparedLinuxSandbox {
        bpf_stage1: Vec<SockFilter>,
        landlock_cpaths: Vec<(CString, u64, bool, bool)>,
        handled_fs: u64,
        handled_net: u64,
        allow_network: bool,
        max_mem: u64,
        max_cpu: u64,
        max_nofile: u64,
        uid_map: Vec<u8>,
        gid_map: Vec<u8>,
    }

    impl PreparedLinuxSandbox {
        pub fn prepare(policy: &SandboxPolicy, program_path: &Path) -> Result<Self, SandboxError> {
            let arch = SeccompArch::host().ok_or(SandboxError::OsError {
                context: "unsupported_linux_seccomp_arch",
                errno: 38,
            })?;
            let bpf_stage1 = build_seccomp_bpf(arch, policy.allow_network, false);
            debug_assert!(bpf_stage1.iter().any(|i| i.k == SECCOMP_RET_ALLOW));

            let plan: LandlockPlan = build_landlock_plan(policy, program_path)?;
            let mut landlock_cpaths = Vec::with_capacity(plan.rules.len());
            for rule in plan.rules {
                let is_dir = std::fs::metadata(&rule.path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if let Some(s) = rule.path.to_str() {
                    if let Ok(cs) = CString::new(s) {
                        landlock_cpaths.push((cs, rule.access, is_dir, rule.required));
                    }
                }
            }

            let uid = unsafe { getuid() };
            let gid = unsafe { getgid() };
            let (umap, gmap) = format_userns_id_maps(uid, gid);

            Ok(Self {
                bpf_stage1,
                landlock_cpaths,
                handled_fs: plan.handled_fs,
                handled_net: plan.handled_net,
                allow_network: policy.allow_network,
                max_mem: policy.max_memory_bytes,
                max_cpu: policy.max_cpu_seconds,
                max_nofile: policy.max_open_files as u64,
                uid_map: umap.into_bytes(),
                gid_map: gmap.into_bytes(),
            })
        }

        /// Executes inside child after `fork()` and before `execve()`. Zero heap allocations.
        pub unsafe fn apply_in_child(&self) -> Result<LinuxLayerMask, i32> {
            let mut mask = 0u32;

            // 1. Best-effort unprivileged userns (+ netns when !allow_network).
            let ns_flags = CLONE_NEWUSER
                | CLONE_NEWIPC
                | CLONE_NEWUTS
                | if self.allow_network { 0 } else { CLONE_NEWNET };
            if unshare(ns_flags) == 0
                && write_proc_file(b"/proc/self/setgroups\0", b"deny")
                && write_proc_file(b"/proc/self/uid_map\0", &self.uid_map)
                && write_proc_file(b"/proc/self/gid_map\0", &self.gid_map)
            {
                mask |= LinuxLayerMask::USERNS;
            }

            // 2. Mandatory PR_SET_NO_NEW_PRIVS = 1 (required for unprivileged Landlock & seccomp).
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(last_errno());
            }
            mask |= LinuxLayerMask::NO_NEW_PRIVS;

            // 3. Landlock LSM filesystem + TCP network ruleset (auto-negotiates ABI v1..v4+).
            //    Executed BEFORE lowering RLIMIT_NOFILE so temporary ruleset/O_PATH descriptors
            //    never collide with inherited sibling O_CLOEXEC descriptors prior to execve().
            let abi = syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            );
            if abi >= 1 {
                let fs_mask = match abi {
                    1 => self.handled_fs & ((1u64 << 13) - 1),
                    2 => self.handled_fs & ((1u64 << 14) - 1),
                    _ => self.handled_fs & ((1u64 << 15) - 1),
                };
                let net_mask = if abi >= 4 { self.handled_net } else { 0 };
                let attr = LandlockRulesetAttr {
                    handled_access_fs: fs_mask,
                    handled_access_net: net_mask,
                };
                let attr_size = if abi >= 4 { 16usize } else { 8usize };
                let ruleset_fd =
                    syscall(SYS_LANDLOCK_CREATE_RULESET, &attr, attr_size, 0u32) as i32;
                if ruleset_fd < 0 {
                    return Err(last_errno());
                }

                let file_only_bits = LANDLOCK_ACCESS_FS_EXECUTE
                    | LANDLOCK_ACCESS_FS_WRITE_FILE
                    | LANDLOCK_ACCESS_FS_READ_FILE
                    | LANDLOCK_ACCESS_FS_TRUNCATE;

                for &(ref cpath, raw_access, is_dir, required) in &self.landlock_cpaths {
                    let pfd = open(cpath.as_ptr(), O_PATH | O_CLOEXEC);
                    if pfd < 0 {
                        if required {
                            let err = last_errno();
                            close(ruleset_fd);
                            return Err(err);
                        }
                        continue;
                    }
                    let mut allowed = raw_access & fs_mask;
                    if !is_dir {
                        allowed &= file_only_bits;
                    }
                    if allowed != 0 {
                        let pb = LandlockPathBeneathAttr {
                            allowed_access: allowed,
                            parent_fd: pfd,
                        };
                        let rc = syscall(
                            SYS_LANDLOCK_ADD_RULE,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &pb,
                            0u32,
                        );
                        if rc < 0 && required {
                            let err = last_errno();
                            close(pfd);
                            close(ruleset_fd);
                            return Err(err);
                        }
                    }
                    close(pfd);
                }

                if syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) < 0 {
                    let err = last_errno();
                    close(ruleset_fd);
                    return Err(err);
                }
                close(ruleset_fd);
                mask |= LinuxLayerMask::LANDLOCK_FS;
                if net_mask != 0 {
                    mask |= LinuxLayerMask::LANDLOCK_NET;
                }
            }

            // 4. POSIX resource limits: RLIMIT_CPU, RLIMIT_NOFILE, RLIMIT_AS.
            apply_clamped_rlimit(RLIMIT_CPU, self.max_cpu)?;
            apply_clamped_rlimit(RLIMIT_NOFILE, self.max_nofile)?;
            apply_clamped_rlimit(RLIMIT_AS, self.max_mem)?;
            mask |= LinuxLayerMask::RLIMITS;

            // 5. Mandatory seccomp-bpf syscall filter.
            let fprog = SockFprog {
                len: self.bpf_stage1.len() as u16,
                filter: self.bpf_stage1.as_ptr(),
            };
            if syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0usize, &fprog) != 0
                && prctl(
                    PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    &fprog as *const SockFprog as usize,
                    0,
                    0,
                ) != 0
            {
                return Err(last_errno());
            }
            mask |= LinuxLayerMask::SECCOMP_BPF;

            Ok(LinuxLayerMask(mask))
        }
    }

    /// Installs a post-exec stacked `seccomp-bpf` filter inside an already-running worker process
    /// blocking `SYS_execve` and `SYS_execveat` in addition to network/escape syscalls.
    pub fn apply_post_exec_seccomp_lockdown(allow_network: bool) -> Result<(), SandboxError> {
        let arch = SeccompArch::host().ok_or(SandboxError::OsError {
            context: "unsupported_linux_seccomp_arch",
            errno: 38,
        })?;
        let bpf = build_seccomp_bpf(arch, allow_network, true);
        unsafe {
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(SandboxError::OsError {
                    context: "prctl(PR_SET_NO_NEW_PRIVS)",
                    errno: last_errno(),
                });
            }
            let fprog = SockFprog {
                len: bpf.len() as u16,
                filter: bpf.as_ptr(),
            };
            if syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0usize, &fprog) != 0
                && prctl(
                    PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    &fprog as *const SockFprog as usize,
                    0,
                    0,
                ) != 0
            {
                return Err(SandboxError::OsError {
                    context: "seccomp(SECCOMP_SET_MODE_FILTER)",
                    errno: last_errno(),
                });
            }
        }
        Ok(())
    }

    unsafe fn apply_clamped_rlimit(resource: i32, desired: u64) -> Result<(), i32> {
        let mut cur = Rlimit {
            rlim_cur: desired,
            rlim_max: desired,
        };
        if getrlimit(resource, &mut cur) == 0 {
            let hard = desired.min(cur.rlim_max);
            let next = Rlimit {
                rlim_cur: desired.min(hard),
                rlim_max: hard,
            };
            if setrlimit(resource, &next) != 0 {
                return Err(last_errno());
            }
        }
        Ok(())
    }

    unsafe fn write_proc_file(nul_terminated_path: &[u8], content: &[u8]) -> bool {
        let fd = open(nul_terminated_path.as_ptr() as *const i8, O_WRONLY | O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let n = write(fd, content.as_ptr() as *const std::ffi::c_void, content.len());
        close(fd);
        n == content.len() as isize
    }

    #[inline]
    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_bpf_blocks_socket_execve_x32_and_wrong_arch_across_x86_64_and_aarch64() {
        let x64 = build_seccomp_bpf(SeccompArch::X86_64, false, true);
        // Wrong arch killed immediately
        assert_eq!(
            simulate_seccomp_bpf(&x64, AUDIT_ARCH_AARCH64, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // x32 high-bit syscall killed immediately
        assert_eq!(
            simulate_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 1),
            SECCOMP_RET_KILL_PROCESS
        );
        // socket (41), connect (42), execve (59), ptrace (101), bpf (321) -> EPERM
        for &blocked in &[41u32, 42, 59, 322, 101, 165, 272, 321] {
            assert_eq!(
                simulate_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, blocked),
                SECCOMP_RET_ERRNO_EPERM,
                "x86_64 syscall {blocked} must return EPERM"
            );
        }
        // read (0), write (1), mmap (9), mprotect (10), exit_group (231) -> ALLOW
        for &allowed in &[0u32, 1, 9, 10, 231] {
            assert_eq!(
                simulate_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, allowed),
                SECCOMP_RET_ALLOW
            );
        }

        // With allow_network=true and block_execve=false, socket(198)/execve(221) on aarch64 allowed, ptrace(117) still EPERM
        let arm = build_seccomp_bpf(SeccompArch::Aarch64, true, false);
        assert_eq!(
            simulate_seccomp_bpf(&arm, AUDIT_ARCH_AARCH64, 198),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            simulate_seccomp_bpf(&arm, AUDIT_ARCH_AARCH64, 221),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            simulate_seccomp_bpf(&arm, AUDIT_ARCH_AARCH64, 117),
            SECCOMP_RET_ERRNO_EPERM
        );
    }

    #[test]
    fn landlock_plan_and_userns_maps_reflect_policy() {
        let mut p = SandboxPolicy::strict_compute();
        p.allow_write_path("/tmp/vuro_ll").unwrap();
        let plan = build_landlock_plan(&p, Path::new("/bin/true")).unwrap();
        assert_ne!(plan.handled_net, 0);
        assert!(plan.rules.iter().any(|r| r.path == Path::new("/tmp/vuro_ll")));
        let (u, g) = format_userns_id_maps(1000, 1000);
        assert_eq!((u.as_str(), g.as_str()), ("0 1000 1\n", "0 1000 1\n"));
    }
}
