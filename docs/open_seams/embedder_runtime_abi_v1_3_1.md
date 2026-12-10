<!-- SPDX-License-Identifier: Apache-2.0 -->
# VURO Embedder Runtime C11 ABI (`v1.3.1`, `top#M-011`)

- **ABI Version Constant**: `VURO_EMBEDDER_ABI_VERSION = 0x00010301u`
- **Public Header**: `verify/embedder_abi_conformance/include/vuro_embedder_abi_v1_3_1.h`
- **Exported Binaries**: `libvuro_embedder_abi.a` (`staticlib`) and `libvuro_embedder_abi.{dylib,so}` (`cdylib`), produced via `verify/embedder_abi_conformance/export_embedder_dist.sh`
- **License**: `Apache-2.0` (zero external `crates.io` or `git` dependencies; additive wrapper over `platform/os_sandbox`, `platform/async_net_tls`, and `platform/open_idls`)

## 1. Compatibility & Struct-Sizing Rules

1. Every input struct (`VuroWorkerSpawnSpec`, `VuroWinAppContainerProfileSpec`) carries a leading `uint32_t struct_size` initialized by the caller to `sizeof(T)` and explicit zeroed `reserved` padding fields. Mismatched sizes, non-zero reserved bits, or unrecognized flag bits return `VURO_ERR_INVALID_ARG`.
2. Output structs (`VuroWorkerStatus`, `VuroWinAppContainerCheckResult`, `VuroTlsVerifyReport`) validate `struct_size` when non-zero (required for `VuroWinAppContainerCheckResult`) and always populate `struct_size = sizeof(T)` on write.
3. All exported `extern "C"` functions trap Rust unwinds via `catch_unwind` and return `VURO_ERR_INTERNAL_PANIC` (`-99`) rather than unwinding across C frames.
4. On any spawn or connect error, `*out_handle` / `*out_conn` is unconditionally cleared to `NULL` before returning when the output slot pointer is non-null.

## 2. Typed Status Codes

| Symbol | Code | Meaning |
| --- | ---: | --- |
| `VURO_OK` | `0` | Operation succeeded |
| `VURO_ERR_NULL_PTR` | `-1` | Required pointer parameter was `NULL` |
| `VURO_ERR_INVALID_ARG` | `-2` | Bad `struct_size`, unknown flags, non-UTF-8 string, invalid port, or weak all-zero key |
| `VURO_ERR_BUFFER_TOO_SMALL` | `-3` | Output buffer undersized; required byte length written to `*out_len` |
| `VURO_ERR_UNSUPPORTED_PLATFORM` | `-4` | Operation not available on current OS (e.g., Windows AppContainer API on macOS/Linux) |
| `VURO_ERR_SANDBOX_UNAVAILABLE` | `-5` | Fail-closed: host kernel isolation runtime missing or rejected execution probe |
| `VURO_ERR_INVALID_POLICY` | `-6` | Sandbox policy, path allowlist, working directory, or scrubbed env failed validation |
| `VURO_ERR_INVALID_FD` | `-7` | `inherited_shm_fd` outside `{-1} U [3, max_open_files)` or not open in caller |
| `VURO_ERR_SPAWN_FAILED` | `-8` | Process fork/exec failed |
| `VURO_ERR_OS_FAILURE` | `-9` | Kernel supervision syscall returned an unexpected error |
| `VURO_ERR_SSRF_BLOCKED` | `-10` | Host syntax, literal IP, or any resolved DNS address violated SSRF egress policy |
| `VURO_ERR_DNS_FAILED` | `-11` | DNS resolution failed or returned zero socket addresses |
| `VURO_ERR_CONNECT_FAILED` | `-12` | All validated numeric socket targets failed TCP connect within timeout |
| `VURO_ERR_IO_FAILED` | `-13` | Socket read or write failed or timed out |
| `VURO_ERR_TLS_VERSION_REJECTED` | `-14` | Requested minimum TLS version differs from `0x0304` (TLS 1.3) |
| `VURO_ERR_TLS_DECODE` | `-15` | Non-canonical, truncated, trailing-byte, duplicate-extension, or malformed ASN.1 DER |
| `VURO_ERR_TLS_HOSTNAME_MISMATCH` | `-16` | Leaf `subjectAltName` does not match configured SNI (no CN fallback) |
| `VURO_ERR_TLS_CERT_EXPIRED` | `-17` | `now_unix_secs > notAfter` on a certificate in the verified chain |
| `VURO_ERR_TLS_CERT_NOT_YET_VALID` | `-18` | `now_unix_secs < notBefore` on a certificate in the verified chain |
| `VURO_ERR_TLS_CA_CONSTRAINT` | `-19` | Issuer lacks v3 `basicConstraints.cA=TRUE`, lacks `keyCertSign`, or exceeds `pathLenConstraint` |
| `VURO_ERR_TLS_UNTRUSTED_ROOT` | `-20` | Chain does not terminate at a root anchor registered on `VuroTlsConfig` |
| `VURO_ERR_TLS_BAD_SIGNATURE` | `-21` | RFC 8032 Ed25519 signature over `tbsCertificate` failed verification |
| `VURO_ERR_TLS_UNSUPPORTED_SIG_ALG` | `-22` | Certificate uses an OID other than RFC 8410 Ed25519 (`1.3.101.112`) |
| `VURO_ERR_CAPACITY_EXCEEDED` | `-23` | Caller array count exceeds hard ABI limit (spec arrays: 128, ALPN: 16, roots: 64, chain: 8) |
| `VURO_ERR_INTERNAL_PANIC` | `-99` | Rust panic intercepted at FFI boundary |

## 3. Handle Ownership, Lifetimes & Descriptor Discipline

- `VuroWorkerHandle *`: single-owner opaque heap object created by `vuro_worker_spawn_persistent`. Pass to `vuro_worker_poll` (non-blocking `waitpid(pid, &st, WNOHANG)` with cached final terminal state so PIDs are never polled after reaping) and `vuro_worker_terminate_async(handle, grace_ms)` (signals the worker's isolated process group `-pid` with `SIGTERM`, polls in `<= 5 ms` increments up to `grace_ms`, then escalates to `SIGKILL` and synchronously reaps). `vuro_worker_handle_destroy(NULL)` is a no-op; destroying an active handle terminates and reaps it cleanly.
- **POSIX fd inheritance**: pass `inherited_shm_fd = -1` when unneeded, or an open descriptor `>= 3` (such as an unlinked `shm_open` region or anonymous file descriptor). The descriptor table is modified exclusively inside the forked child prior to `exec`: `FD_CLOEXEC` is cleared **only** on `inherited_shm_fd` (leaving the parent's `FD_CLOEXEC` flag untouched) and set on every other open descriptor in `[3, upper_fd)`. When `inherited_shm_fd >= 0`, `VURO_SHM_FD=<fd>` is injected into the child's scrubbed environment (`env_clear()` + allowlist from `vuro_os_sandbox::SandboxPolicy`).
- **Windows handle parameter**: POSIX hosts require `inherited_win_handle == 0` and return `VURO_ERR_UNSUPPORTED_PLATFORM` otherwise.
- `VuroPinnedConn *`: created by `vuro_net_tcp_connect_pinned`; released with null-safe `vuro_net_conn_close` (performs bidirectional TCP shutdown before drop).
- `VuroTlsConfig *`: created by `vuro_tls_config_new` (defaults to `min_version = 0x0304`); released with null-safe `vuro_tls_config_free`. Immutable borrows passed to `vuro_tls_verify_peer_chain_der` and `vuro_tls_client_hello_build` must outlive the call.

## 4. Atomic DNS-Pinned TCP & SSRF Rebinding Defense

`vuro_net_tcp_connect_pinned` parses IP literals without invoking DNS, rejects obfuscated numeric IPv4 spellings (`0x7f000001`, `2130706433`, leading-zero dotted quads), rejects control/URI delimiter characters, and delegates IP classification to `vuro_async_net_tls::classify_ip_egress`.

1. By default (`flags = 0`), loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`), RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, `fe80::/10`), cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata`, `instance-data`, `*.internal`), CGNAT (`100.64/10`), ULA (`fc00::/7`), unspecified (`0.0.0.0/8`, `::`), multicast, reserved/documentation ranges, and IPv4-mapped / tunneled IPv6 forms (`::ffff:0:0/96`, NAT64, 6to4, Teredo) are blocked.
2. Passing `VURO_NET_FLAG_ALLOW_LOOPBACK_TEST` (`1u << 0`) permits **only** genuine loopback addresses (`127.0.0.0/8` and `::1`). RFC 1918, link-local, metadata endpoints, and `::ffff:0:0/96` remain unconditionally blocked.
3. For hostname inputs, all addresses returned by `ToSocketAddrs` are evaluated before any socket connect. If **any** resolved record is disallowed, the entire dial fails closed with `VURO_ERR_SSRF_BLOCKED`.
4. `TcpStream::connect_timeout` connects strictly to the validated numeric `SocketAddr` (never re-passing the hostname), and re-checks `stream.peer_addr()` matches the pinned target IP prior to emitting `out_ip[16]` (IPv4 placed in bytes `0..4` with zero-padded `4..16`, `out_ip_family = 4`; IPv6 in `0..16`, `out_ip_family = 6`).

## 5. TLS 1.3 PKI & Honest Cryptographic Scope

- `vuro_tls_config_set_min_version` accepts strictly `0x0304` (TLS 1.3) and rejects TLS 1.2 (`0x0303`) and earlier versions with `VURO_ERR_TLS_VERSION_REJECTED`.
- `vuro_tls_client_hello_build` rejects all-zero X25519 public shares and emits a wire-framed TLSPlaintext record (`0x16 0x03 0x01`) encapsulating an RFC 8446 `ClientHello` (`0x01`) with cipher suites starting at `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `server_name` (`0x0000`, omitted for IP literals), `alpn` (`0x0010`), `supported_versions` (`0x002b` = `{0x0304}` only), `supported_groups` (`0x000a` = `{x25519}`), `key_share` (`0x0033`), and `signature_algorithms` (`0x000d`).
- `vuro_tls_verify_peer_chain_der` performs canonical ASN.1 DER parsing (rejecting indefinite/non-minimal lengths, trailing data, outer/inner `AlgorithmIdentifier` mismatch, and duplicate extension OIDs), calendar-validated `UTCTime`/`GeneralizedTime` checks against `now_unix_secs`, v3 CA `basicConstraints` / `pathLenConstraint` / `keyUsage.keyCertSign` checks, RFC 6125 strict single-label leftmost wildcard SAN matching, and live RFC 8032 Ed25519 (`1.3.101.112`) signature verification via `platform/open_idls`.
- **Honest scope boundary**: Certificates signed with RSA or ECDSA (P-256/P-384) fail closed with `VURO_ERR_TLS_UNSUPPORTED_SIG_ALG` in this zero-dependency offline artifact. Live remote HTTPS handshakes against WebPKI RSA/ECDSA servers remain delegated to the host OS TLS stack.

## 6. Exported C11 Symbols (23)

- Versioning: `vuro_embedder_abi_version`, `vuro_embedder_strerror`
- Sandbox & Workers: `vuro_sandbox_require_kernel_isolation`, `vuro_sandbox_win_appcontainer_check`, `vuro_worker_spawn_persistent`, `vuro_worker_poll`, `vuro_worker_terminate_async`, `vuro_worker_handle_destroy`
- Atomic Pinned TCP: `vuro_net_ssrf_check_ip`, `vuro_net_tcp_connect_pinned`, `vuro_net_conn_write`, `vuro_net_conn_read`, `vuro_net_conn_peer_ip`, `vuro_net_conn_close`
- TLS 1.3 & PKI: `vuro_tls_config_new`, `vuro_tls_config_free`, `vuro_tls_config_set_sni`, `vuro_tls_config_set_alpn`, `vuro_tls_config_add_root_ca_der`, `vuro_tls_config_set_min_version`, `vuro_tls_verify_peer_chain_der`, `vuro_tls_client_hello_build`, `vuro_tls_system_root_count`

## 7. Honest Host Verification Matrix

| Target | Isolation Substrate | Status |
| --- | --- | --- |
| `darwin-arm64` | Apple Seatbelt (`/usr/bin/sandbox-exec`), `setpgid`, `setrlimit` | Live executed (`M-011.sh`) |
| `linux-x86_64` | `/proc/self/status` seccomp probe, BPF compilation, POSIX rlimits | `source_implemented_untested_on_darwin_arm64_requires_linux_runner` |
| `linux-aarch64` | `/proc/self/status` seccomp probe, BPF compilation, POSIX rlimits | `source_implemented_untested_on_darwin_arm64_requires_linux_runner` |
| `windows-x86_64` | AppContainer moniker/XML validation + deterministic `S-1-15-2-*` SID; `CreateAppContainerProfile` not executed on macOS | `untested_on_darwin_arm64_requires_windows_runner` |
