#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Export VURO v1.3 open-seam staticlib (.a) + cdylib (.dylib/.so) artifacts, C11 headers,
# companion vuro:*@0.2.0 WIT specs, golden vectors, NOTICE, and dist_sha256.json.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/target/dist}"
CARGO_DIST_TARGET="$SCRIPT_DIR/target/dist_cargo"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$HOME/.nvm/versions/node/v22.14.0/bin:$PATH"
export CARGO_TERM_COLOR=never
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] && \
   RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin rustc --version >/dev/null 2>&1; then
  export RUSTUP_TOOLCHAIN=stable-aarch64-apple-darwin
fi

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
    PY3="$c"
    break
  fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

UNAME_S="$(uname -s)"
case "$UNAME_S" in
  Darwin) DYLIB_EXT="dylib" ;;
  Linux)  DYLIB_EXT="so" ;;
  *) echo "FAIL: unsupported POSIX host OS: $UNAME_S" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR/lib" "$OUT_DIR/include" "$OUT_DIR/specs_v0_2" "$CARGO_DIST_TARGET"

CRATES=(
  "host_abi_v2:vuro_host_abi_v2:vuro_host_abi_v2.h"
  "os_sandbox:vuro_os_sandbox:vuro_os_sandbox.h"
  "open_idls:vuro_open_idls:vuro_open_idls.h"
  "async_net_tls:vuro_async_net_tls:vuro_async_net_tls.h"
)

for entry in "${CRATES[@]}"; do
  IFS=":" read -r dir_name lib_name hdr_name <<<"$entry"
  manifest="$REPO_ROOT/platform/$dir_name/Cargo.toml"
  header="$REPO_ROOT/platform/$dir_name/include/$hdr_name"
  [[ -f "$manifest" ]] || { echo "FAIL: missing $manifest" >&2; exit 1; }
  [[ -f "$header" ]] || { echo "FAIL: missing $header" >&2; exit 1; }

  echo "[BUILD] $lib_name (staticlib + cdylib)"
  cargo build --manifest-path "$manifest" --release --lib --locked --target-dir "$CARGO_DIST_TARGET"
  if [[ "$DYLIB_EXT" == "dylib" ]]; then
    cargo rustc --manifest-path "$manifest" --release --lib --locked --target-dir "$CARGO_DIST_TARGET" \
      --crate-type cdylib -- -C "link-arg=-Wl,-install_name,@rpath/lib${lib_name}.dylib"
  else
    cargo rustc --manifest-path "$manifest" --release --lib --locked --target-dir "$CARGO_DIST_TARGET" \
      --crate-type cdylib -- -C "link-arg=-Wl,-soname,lib${lib_name}.so"
  fi

  static_art="$CARGO_DIST_TARGET/release/lib${lib_name}.a"
  shared_art="$CARGO_DIST_TARGET/release/lib${lib_name}.${DYLIB_EXT}"
  [[ -s "$static_art" ]] || { echo "FAIL: missing built $static_art" >&2; exit 1; }
  [[ -s "$shared_art" ]] || { echo "FAIL: missing built $shared_art" >&2; exit 1; }

  cp "$static_art" "$OUT_DIR/lib/lib${lib_name}.a"
  cp "$shared_art" "$OUT_DIR/lib/lib${lib_name}.${DYLIB_EXT}"
  cp "$header" "$OUT_DIR/include/$hdr_name"
done

for wit in AgentCapabilityManifest.wit HitlSignedReceipt.wit SemanticMembrane.wit; do
  cp "$SCRIPT_DIR/specs_v0_2/$wit" "$OUT_DIR/specs_v0_2/$wit"
done
cp "$SCRIPT_DIR/golden_vectors_v1_3.json" "$OUT_DIR/golden_vectors_v1_3.json"
cp "$SCRIPT_DIR/NOTICE" "$OUT_DIR/NOTICE"

GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
TARGET_TRIPLE="$(rustc -vV | awk '/^host: /{print $2}')"

"$PY3" - "$OUT_DIR" "$GIT_COMMIT" "$TARGET_TRIPLE" "$UNAME_S" "$(uname -m)" "$DYLIB_EXT" <<'PY'
import hashlib, json, pathlib, sys

out_dir = pathlib.Path(sys.argv[1]).resolve()
git_commit, target_triple, os_name, arch, dylib_ext = sys.argv[2:7]

artifacts = []
for p in sorted(out_dir.rglob("*")):
    if not p.is_file() or p.name == "dist_sha256.json":
        continue
    data = p.read_bytes()
    artifacts.append({
        "path": p.relative_to(out_dir).as_posix(),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    })

doc = {
    "schema": "vuro.open_seam_dist_sha256.v1",
    "target_semver": "1.3.0",
    "spdx": "Apache-2.0",
    "git_commit": git_commit,
    "target_triple": target_triple,
    "host_os": os_name,
    "host_arch": arch,
    "shared_lib_ext": dylib_ext,
    "artifact_count": len(artifacts),
    "artifacts": artifacts,
}
(out_dir / "dist_sha256.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print(f"[OK] exported {len(artifacts)} open-seam artifacts to {out_dir}")
PY
