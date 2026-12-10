#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Export VURO v1.3.1 embedder runtime staticlib, cdylib, C11 header, NOTICE, and manifest JSON.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/target/embedder_dist}"
CARGO_DIST_TARGET="$SCRIPT_DIR/target/dist_cargo"
MANIFEST_TOML="$SCRIPT_DIR/Cargo.toml"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export CARGO_TERM_COLOR=never
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then PY3="$c"; break; fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) DYLIB_EXT="dylib"; LINK_FLAG="-Wl,-install_name,@rpath/libvuro_embedder_abi.dylib" ;;
  Linux)  DYLIB_EXT="so";    LINK_FLAG="-Wl,-soname,libvuro_embedder_abi.so" ;;
  *) echo "FAIL: unsupported POSIX host OS: $(uname -s)" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR" "$CARGO_DIST_TARGET"
RUSTFLAGS="-D warnings" cargo rustc --manifest-path "$MANIFEST_TOML" --release --lib \
  --target-dir "$CARGO_DIST_TARGET" --crate-type staticlib -- -C lto=off -C embed-bitcode=no
RUSTFLAGS="-D warnings" cargo rustc --manifest-path "$MANIFEST_TOML" --release --lib \
  --target-dir "$CARGO_DIST_TARGET" --crate-type cdylib -- -C "link-arg=$LINK_FLAG"

cp "$CARGO_DIST_TARGET/release/libvuro_embedder_abi_conformance.a" "$OUT_DIR/libvuro_embedder_abi.a"
cp "$CARGO_DIST_TARGET/release/libvuro_embedder_abi_conformance.${DYLIB_EXT}" "$OUT_DIR/libvuro_embedder_abi.${DYLIB_EXT}"
cp "$SCRIPT_DIR/include/vuro_embedder_abi_v1_3_1.h" "$OUT_DIR/vuro_embedder_abi_v1_3_1.h"
cp "$SCRIPT_DIR/NOTICE" "$OUT_DIR/NOTICE"

if [[ "$DYLIB_EXT" == "dylib" ]]; then
  # --no-llvm-bc inspects native Mach-O symbol tables across Rust stdlib archive objects cleanly.
  STATIC_SYMS="$(nm -gU --no-llvm-bc "$OUT_DIR/libvuro_embedder_abi.a" | awk '$2=="T" && $3 ~ /^_vuro_/{sub(/^_/, "", $3); print $3}' | sort -u)"
  SHARED_SYMS="$(nm -gU "$OUT_DIR/libvuro_embedder_abi.${DYLIB_EXT}" | awk '$2=="T" && $3 ~ /^_vuro_/{sub(/^_/, "", $3); print $3}' | sort -u)"
else
  STATIC_SYMS="$(nm -g --defined-only "$OUT_DIR/libvuro_embedder_abi.a" | awk '$2=="T" && $3 ~ /^vuro_/{print $3}' | sort -u)"
  SHARED_SYMS="$(nm -D --defined-only "$OUT_DIR/libvuro_embedder_abi.${DYLIB_EXT}" | awk '$2=="T" && $3 ~ /^vuro_/{print $3}' | sort -u)"
fi

HOST_TRIPLE="$(rustc -vV | awk '/^host: /{print $2}')"
GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"

"$PY3" - "$OUT_DIR" "$HOST_TRIPLE" "$GIT_COMMIT" "$DYLIB_EXT" "$STATIC_SYMS" "$SHARED_SYMS" <<'PY'
import hashlib, json, pathlib, sys
out_dir, host_triple, git_commit, ext = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3], sys.argv[4]
static_syms = [s for s in sys.argv[5].splitlines() if s.strip()]
shared_syms = [s for s in sys.argv[6].splitlines() if s.strip()]
v131_syms = [
    "vuro_embedder_abi_version", "vuro_embedder_strerror",
    "vuro_sandbox_require_kernel_isolation", "vuro_sandbox_win_appcontainer_check",
    "vuro_worker_spawn_persistent", "vuro_worker_poll",
    "vuro_worker_terminate_async", "vuro_worker_handle_destroy",
    "vuro_net_ssrf_check_ip", "vuro_net_tcp_connect_pinned",
    "vuro_net_conn_write", "vuro_net_conn_read", "vuro_net_conn_peer_ip", "vuro_net_conn_close",
    "vuro_tls_config_new", "vuro_tls_config_free", "vuro_tls_config_set_sni",
    "vuro_tls_config_set_alpn", "vuro_tls_config_add_root_ca_der",
    "vuro_tls_config_set_min_version", "vuro_tls_verify_peer_chain_der",
    "vuro_tls_client_hello_build", "vuro_tls_system_root_count",
]
artifacts = {}
for name in ("libvuro_embedder_abi.a", f"libvuro_embedder_abi.{ext}", "vuro_embedder_abi_v1_3_1.h", "NOTICE"):
    data = (out_dir / name).read_bytes()
    artifacts[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
doc = {
    "schema": "vuro.embedder_abi_manifest.v1_3_1",
    "target_semver": "1.3.1",
    "abi_version": "0x00010301",
    "spdx": "Apache-2.0",
    "git_commit": git_commit,
    "host_triple": host_triple,
    "shared_lib_ext": ext,
    "artifacts": artifacts,
    "v1_3_1_symbol_count": len(v131_syms),
    "v1_3_1_symbols": v131_syms,
    "exported_static_symbol_count": len(static_syms),
    "exported_static_symbols": static_syms,
    "exported_shared_symbol_count": len(shared_syms),
    "exported_shared_symbols": shared_syms,
    "tls_pki_scope": {
        "client_hello_framing": "live_rfc8446_tls13_x25519_sni_alpn",
        "x509_der_chain_verification": "live_rfc5280_v3_rfc8410_ed25519_custom_roots",
        "remote_https_rsa_ecdsa_handshake": "out_of_scope_zero_dep_offline_artifact_use_os_tls_stack",
    },
    "platform_matrix": {
        "darwin-arm64": "live_verified_seatbelt_posix_shm_pinned_tcp_tls13_ed25519" if host_triple == "aarch64-apple-darwin" else "requires_darwin_arm64_runner",
        "linux-x86_64": "source_implemented_untested_on_darwin_arm64_requires_linux_runner" if host_triple != "x86_64-unknown-linux-gnu" else "live_host",
        "linux-aarch64": "source_implemented_untested_on_darwin_arm64_requires_linux_runner" if host_triple != "aarch64-unknown-linux-gnu" else "live_host",
        "windows-x86_64": "untested_on_darwin_arm64_requires_windows_runner",
    },
}
(out_dir / "embedder_abi_manifest_v1_3_1.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print(f"[OK] exported v1.3.1 bundle to {out_dir} (v1.3.1={len(v131_syms)}, static={len(static_syms)}, shared={len(shared_syms)})")
PY
