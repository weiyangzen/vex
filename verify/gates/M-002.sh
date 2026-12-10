#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_RECEIPT="$REPO_ROOT/verify/waves/wave1_receipt.json"
mkdir -p "$(dirname "$OUT_RECEIPT")"

python3 - "$REPO_ROOT" "$OUT_RECEIPT" <<'PY'
import hashlib, json, math, pathlib, sys
from datetime import datetime, timezone

root = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])

edge_path = root / "targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json"
w8_path = root / "targets/migrate/cross_dist/w8_cross_receipt_sansha249.json"
base_path = root / "verify/oracle/baseline_v8_sansha249.json"
contract_path = root / "docs/oracle_contract.md"

for p in (edge_path, w8_path, base_path, contract_path):
    assert p.is_file(), f"Missing required receipt/contract: {p}"

edge = json.loads(edge_path.read_text(encoding="utf-8"))
w8 = json.loads(w8_path.read_text(encoding="utf-8"))
contract_sha = hashlib.sha256(contract_path.read_bytes()).hexdigest()

assert edge["aggregate"]["all_correctness_passed"] is True, "Wave 1 edge parity failed"
assert edge["identity"]["oracle_contract_sha256"] == contract_sha, "Oracle contract SHA mismatch"

targets = {"W1": 20.0, "W2": 15.0, "W4": 20.0}
summary = {}
gms = []
for wid, req in targets.items():
    st = edge["workloads"][wid]["stats"]
    ci_lo, ci_hi = st["speedup"]["ci95"]
    gm = st["speedup"]["geomean"]
    assert st["correctness_passed"] is True, f"{wid} correctness failed"
    assert st["n_valid_pairs"] >= 7, f"{wid} pairs < 7"
    assert ci_lo >= req, f"{wid} CI lower {ci_lo:.3f}x < {req:.1f}x"
    gms.append(gm)
    summary[wid] = {
        "v8_mean": st["baseline_stats"]["mean"],
        "vuro_mean": st["candidate_stats"]["mean"],
        "geomean_speedup": gm,
        "ci95": [ci_lo, ci_hi],
        "target_min": req,
        "verdict": st["verdict"],
        "correctness_passed": True,
    }

dev = w8["dev_stats"]
rel = w8["release_stats"]
assert dev["trials_n"] >= 7 and dev["ci95_upper_s"] < 1.5, f"W8 dev upper {dev['ci95_upper_s']} >= 1.5s"
assert rel["trials_n"] >= 7 and rel["ci95_upper_s"] < 6.0, f"W8 release upper {rel['ci95_upper_s']} >= 6.0s"
summary["W8"] = {
    "loc": w8["loc"],
    "modules": w8["modules"],
    "functions": w8["fns"],
    "threads": w8["cpu_threads"],
    "dev_mean_s": dev["mean_s"],
    "dev_ci95_upper_s": dev["ci95_upper_s"],
    "dev_budget_s": 1.5,
    "release_mean_s": rel["mean_s"],
    "release_ci95_upper_s": rel["ci95_upper_s"],
    "release_budget_s": 6.0,
    "verdict": "VALID_GAIN",
}

wave1_gm = math.exp(sum(math.log(x) for x in gms) / len(gms))
receipt = {
    "schema_version": "vuro-wave-receipt/v1",
    "wave": "Wave1_M-002",
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "oracle_contract_sha256": contract_sha,
    "host": edge["identity"]["hostname"],
    "cpu_model": edge["identity"]["cpu_model"],
    "node_v8_version": edge["identity"]["node_ver"],
    "wave1_geomean_w1_w2_w4": round(wave1_gm, 4),
    "all_gates_passed": True,
    "workloads": summary,
    "source_receipts": {
        "W1_W2_W4": {
            "path": "targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json",
            "sha256": hashlib.sha256(edge_path.read_bytes()).hexdigest(),
        },
        "W8": {
            "path": "targets/migrate/cross_dist/w8_cross_receipt_sansha249.json",
            "sha256": hashlib.sha256(w8_path.read_bytes()).hexdigest(),
        },
    },
}
tmp = out_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
tmp.replace(out_path)
print(
    f"M-002 Wave 1 PASSED: W1={summary['W1']['geomean_speedup']:.2f}x, "
    f"W2={summary['W2']['geomean_speedup']:.2f}x, W4={summary['W4']['geomean_speedup']:.2f}x "
    f"(geomean={wave1_gm:.2f}x), W8 Dev={summary['W8']['dev_mean_s']:.3f}s (<1.5s) / Release={summary['W8']['release_mean_s']:.3f}s (<6.0s)"
)
PY
