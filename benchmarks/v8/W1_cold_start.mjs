// W1: Cold Start — CLI arg parse + minimal JSON route response.
// Single invocation executed repeatedly in fresh processes by verify/oracle/runner.py
// (fast=30 runs, full=200 runs per trial).

import { Fnv1a64, createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const t0 = nowMs();
const opts = parseArgs();

function parseRoute(routeStr) {
  const qIdx = routeStr.indexOf("?");
  const path = qIdx >= 0 ? routeStr.slice(0, qIdx) : routeStr;
  const query = qIdx >= 0 ? routeStr.slice(qIdx + 1) : "";
  const params = Object.create(null);
  if (query.length > 0) {
    for (const part of query.split("&")) {
      const eq = part.indexOf("=");
      if (eq > 0) {
        params[part.slice(0, eq)] = part.slice(eq + 1);
      }
    }
  }
  return { path, params };
}

function handleRoute(routeStr, seed, mode) {
  const { path, params } = parseRoute(routeStr);
  const segs = path.split("/").filter(Boolean);
  if (segs.length === 4 && segs[0] === "api" && segs[1] === "v1" && segs[2] === "items") {
    const itemId = Number.parseInt(segs[3], 10) || 0;
    const limit = Math.min(32, Math.max(1, Number.parseInt(params.limit || "10", 10) || 10));
    const rng = createRng((seed ^ Math.imul(itemId + 1, 2654435761)) >>> 0);
    const items = [];
    for (let i = 0; i < limit; i += 1) {
      const v = rng.nextU32();
      items.push({ id: itemId + i, code: v & 0xffff, active: (v & 1) === 1 });
    }
    return { status: 200, mode, route: path, seed, count: items.length, items };
  }
  return { status: 404, mode, route: path, seed, error: "not_found" };
}

const responseObj = handleRoute(opts.route, opts.seed, opts.mode);
const body = JSON.stringify(responseObj);
const h = new Fnv1a64();
h.updateString(body);
const elapsed = nowMs() - t0;

emitResult({
  workload: "W1",
  mode: opts.mode,
  seed: opts.seed,
  checksum: h.hex(),
  elapsed_ms: elapsed,
  rss_kb: getPeakRssKb(),
  response_bytes: body.length,
});
