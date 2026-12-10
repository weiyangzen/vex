#!/usr/bin/env bash
# Convenience wrapper around `vuro-edge-pack` for dead-stripped W1/W2/W4 edge builds.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/target/edge_bins}"
shift || true

export PATH="$HOME/.cargo/bin:$PATH"
if ! rustc --version >/dev/null 2>&1 || ! cargo --version >/dev/null 2>&1; then
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1 && \
     RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin cargo --version >/dev/null 2>&1; then
    export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
  fi
fi

cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" --release --quiet
PACKER="$SCRIPT_DIR/target/release/vuro-edge-pack"

"$PACKER" pack --repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" "$@"

if command -v size >/dev/null 2>&1; then
  echo "=== [pack.sh] Binary section sizes (size) ==="
  size "$OUT_DIR/W1_cold_start" "$OUT_DIR/W2_worker" "$OUT_DIR/W2_memory_density" \
    $([[ -x "$OUT_DIR/W4_ecs_soa" ]] && echo "$OUT_DIR/W4_ecs_soa") || true
fi

if [[ "$(uname -s)" == "Linux" ]] && command -v readelf >/dev/null 2>&1; then
  echo "=== [pack.sh] W1_cold_start ELF sections (readelf -S) ==="
  readelf -S -W "$OUT_DIR/W1_cold_start"
  echo "=== [pack.sh] W2_worker ELF sections (readelf -S) ==="
  readelf -S -W "$OUT_DIR/W2_worker"
fi
