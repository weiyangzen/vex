#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Export Vuro open-seam v1.4 manifest, golden vectors, emitted VuroWebABI v1 artifacts, and NOTICE.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <output-dir>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$1"
BIN="$SCRIPT_DIR/target/release/vuro-v14-seam"

PY3=""
for c in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.12 /usr/local/bin/python3.11 "$(command -v python3 || true)"; do
  if [[ -n "$c" && -x "$c" ]] && "$c" -c "import tomllib" 2>/dev/null; then
    PY3="$c"
    break
  fi
done
[[ -n "$PY3" ]] || { echo "FAIL: python >=3.11 required" >&2; exit 1; }

if [[ ! -x "$BIN" ]]; then
  CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings" \
    cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" --release --bin vuro-v14-seam
fi

mkdir -p "$OUT_DIR"
cp "$REPO_ROOT/docs/open_seams/vrb_webabi_vuroui_v1_4.json" "$OUT_DIR/vrb_webabi_vuroui_v1_4.json"
cp "$SCRIPT_DIR/golden_vectors_v1_4.json" "$OUT_DIR/golden_vectors_v1_4.json"
cp "$SCRIPT_DIR/NOTICE" "$OUT_DIR/NOTICE"
"$BIN" --emit-web-abi "$OUT_DIR" >/dev/null

"$PY3" - "$OUT_DIR" <<'PY'
import hashlib, json, pathlib, sys

out = pathlib.Path(sys.argv[1])
names = [
    "vrb_webabi_vuroui_v1_4.json",
    "golden_vectors_v1_4.json",
    "vuro_web_abi_v1.h",
    "web_abi_v1.vuro",
    "web_abi_v1_manifest.json",
    "NOTICE",
]
items = []
for name in names:
    data = (out / name).read_bytes()
    items.append({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
doc = {
    "schema": "vuro.open_seam_v1_4_dist_sha256.v1",
    "target_semver": "1.4.0",
    "artifact_count": len(items),
    "artifacts": items,
}
(out / "dist_sha256.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
PY
echo "[OK] Exported Vuro open-seam v1.4 bundle (6 artifacts + dist_sha256.json) to $OUT_DIR"
