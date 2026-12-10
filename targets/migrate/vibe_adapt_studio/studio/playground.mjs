// SPDX-License-Identifier: Apache-2.0
// Pure client-side Tier 1 playground controller (zero network APIs, zero code upload).

export const EMBEDDED_WASM_BASE64 = "AGFzbQEAAAABCwJgAAF/YAJ/fwF/AwQDAAEBBzQDC2FiaV92ZXJzaW9uAAATY2xhc3NpZnlfdGllcl9mbGFncwABDGNoZWNrc3VtX21peAACCiUDBgBBhIAECw4AQQJBAUEAIAAbIAEbCw0AIAAgAXNBk4OACGwL";

export const PRESETS = Object.freeze({
  tier_a: "export function scoreBatch(a: number, b: number): number {\n  return (a ^ b) * 16777619;\n}",
  tier_b: "export function paintFrame(ctx: CanvasRenderingContext2D, w: number): void {\n  ctx.clearRect(0, 0, w, 64);\n  crypto.getRandomValues(new Uint8Array(8));\n}",
  tier_c: "export function runDynamic(expr: string): unknown {\n  return eval(expr);\n}",
});

const TIER_LABELS = Object.freeze(["Tier A (pure static Vuro)", "Tier B (VuroWebABI v1)", "Tier C (dynamic quarantine)"]);
const WEBAPI_RE = /\b(document|window|CanvasRenderingContext2D|BroadcastChannel|crypto\.subtle|crypto\.getRandomValues|localStorage|indexedDB|AudioContext|navigator\.clipboard)\b/;
const DYNAMIC_RE = /\b(eval|Function|Proxy|Reflect|with)\b/;
const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function decodeBase64(b64) {
  const clean = String(b64).trim();
  if (clean.length % 4 !== 0) {
    throw new Error("invalid base64 length");
  }
  const pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((clean.length / 4) * 3 - pad);
  let oi = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const a = B64_ALPHA.indexOf(clean[i]);
    const b = B64_ALPHA.indexOf(clean[i + 1]);
    const c = clean[i + 2] === "=" ? 0 : B64_ALPHA.indexOf(clean[i + 2]);
    const d = clean[i + 3] === "=" ? 0 : B64_ALPHA.indexOf(clean[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Error("invalid base64 character");
    }
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    out[oi++] = (triple >>> 16) & 0xff;
    if (clean[i + 2] !== "=") out[oi++] = (triple >>> 8) & 0xff;
    if (clean[i + 3] !== "=") out[oi++] = triple & 0xff;
  }
  return out;
}

export async function initPlayground(wasmBytes) {
  const bytes = wasmBytes ? new Uint8Array(wasmBytes) : decodeBase64(EMBEDDED_WASM_BASE64);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports;
  if (
    typeof exports.abi_version !== "function" ||
    typeof exports.classify_tier_flags !== "function" ||
    typeof exports.checksum_mix !== "function"
  ) {
    throw new Error("playground_core.wasm missing required exports");
  }
  return { bytes, exports };
}

export function hashSourceWithWasm(source, exports) {
  const utf8 = new TextEncoder().encode(String(source));
  let state = 0x811c9dc5 | 0;
  for (let i = 0; i < utf8.length; i += 1) {
    state = exports.checksum_mix(state, utf8[i]) | 0;
  }
  return (state >>> 0).toString(16).padStart(8, "0");
}

export function estimateMonthlySavings(params) {
  const monthlyInvocations = Number(params.monthlyInvocations);
  const avgDurationMs = Number(params.avgDurationMs);
  const memoryGb = Number(params.memoryGb);
  const pricePerGbSecUsd = Number(params.pricePerGbSecUsd);
  const speedupRatio = Number(params.speedupRatio);
  const vals = [monthlyInvocations, avgDurationMs, memoryGb, pricePerGbSecUsd, speedupRatio];
  if (vals.some((n) => !Number.isFinite(n) || n <= 0)) {
    throw new Error("all cost estimate parameters must be positive finite numbers");
  }
  const baselineGbSec = monthlyInvocations * (avgDurationMs / 1000) * memoryGb;
  const projectedGbSec = baselineGbSec / speedupRatio;
  const baselineMonthlyUsd = baselineGbSec * pricePerGbSecUsd;
  const projectedMonthlyUsd = projectedGbSec * pricePerGbSecUsd;
  const estimatedMonthlySavingsUsd = baselineMonthlyUsd - projectedMonthlyUsd;
  const savingsPct = ((baselineMonthlyUsd - projectedMonthlyUsd) / baselineMonthlyUsd) * 100;
  return {
    estimate_only: true,
    baseline_gb_sec: baselineGbSec,
    projected_gb_sec: projectedGbSec,
    baseline_monthly_usd: baselineMonthlyUsd,
    projected_monthly_usd: projectedMonthlyUsd,
    estimated_monthly_savings_usd: estimatedMonthlySavingsUsd,
    savings_pct: savingsPct,
  };
}

export function buildTier1Report(source, exports, params) {
  const text = String(source);
  const hasWebApi = WEBAPI_RE.test(text) ? 1 : 0;
  const hasDynamic = DYNAMIC_RE.test(text) ? 1 : 0;
  const tierCode = exports.classify_tier_flags(hasWebApi, hasDynamic);
  return {
    schema: "vuro.studio.tier1_report.v1",
    uploaded_bytes: 0,
    source_bytes: new TextEncoder().encode(text).length,
    abi_version: exports.abi_version(),
    has_webapi: Boolean(hasWebApi),
    has_dynamic: Boolean(hasDynamic),
    tier_code: tierCode,
    tier_label: TIER_LABELS[tierCode] ?? "unknown",
    wasm_fnv1a_hex: hashSourceWithWasm(text, exports),
    savings_preview: estimateMonthlySavings(params),
  };
}

function mountBrowserUi() {
  const select = document.getElementById("preset-select");
  const input = document.getElementById("ts-input");
  const button = document.getElementById("analyze-btn");
  const reportEl = document.getElementById("report-json");
  const outTier = document.getElementById("out-tier");
  const outAbi = document.getElementById("out-abi");
  const outHash = document.getElementById("out-hash");
  const outSavings = document.getElementById("out-savings");
  if (!select || !input || !button || !reportEl) return;

  initPlayground()
    .then(({ exports }) => {
      const render = () => {
        try {
          const report = buildTier1Report(input.value, exports, {
            monthlyInvocations: document.getElementById("invocations").value,
            avgDurationMs: document.getElementById("duration-ms").value,
            memoryGb: document.getElementById("memory-gb").value,
            pricePerGbSecUsd: document.getElementById("price-gb-sec").value,
            speedupRatio: document.getElementById("speedup-ratio").value,
          });
          outTier.textContent = report.tier_label;
          outAbi.textContent = "0x" + report.abi_version.toString(16);
          outHash.textContent = report.wasm_fnv1a_hex;
          outSavings.textContent = "$" + report.savings_preview.estimated_monthly_savings_usd.toFixed(2) + "/mo";
          reportEl.textContent = JSON.stringify(report, null, 2);
        } catch (err) {
          reportEl.textContent = "Validation error: " + err.message;
        }
      };
      select.addEventListener("change", () => {
        if (Object.prototype.hasOwnProperty.call(PRESETS, select.value)) {
          input.value = PRESETS[select.value];
          render();
        }
      });
      button.addEventListener("click", render);
      render();
    })
    .catch((err) => {
      reportEl.textContent = "Failed to initialize Wasm module: " + err.message;
    });
}

if (typeof document !== "undefined") {
  mountBrowserUi();
}
