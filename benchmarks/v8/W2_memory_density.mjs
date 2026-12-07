// W2: Memory Density — N concurrent isolated worker processes holding a live
// route handler + structured state table, measuring exact Linux /proc/<pid>/smaps_rollup PSS/RSS.

import { execFileSync, spawn } from "node:child_process";
import readline from "node:readline";
import {
  Fnv1a64,
  createRng,
  emitResult,
  nowMs,
  parseArgs,
  readProcSmapsRollup,
} from "./common.mjs";

const opts = parseArgs();

function runWorker(seed, workerId) {
  const rng = createRng((seed ^ Math.imul(workerId + 1, 0x9e3779b1)) >>> 0);
  const tableSize = 1024;
  const table = new Map();
  const h = new Fnv1a64();
  for (let i = 0; i < tableSize; i += 1) {
    const val = rng.nextU32();
    const rec = {
      id: i,
      tenant: workerId,
      balance: val & 0x00ffffff,
      flags: val >>> 24,
      tag: `k_${workerId}_${i}`,
    };
    table.set(rec.tag, rec);
    h.updateU32(rec.balance);
    h.updateU32(rec.flags);
  }
  // Live route dispatch table bound to the worker's table state.
  const routes = new Map([
    ["/health", () => ({ ok: true, tenant: workerId, size: table.size })],
    [
      "/lookup",
      (idx) => table.get(`k_${workerId}_${idx & (tableSize - 1)}`) || null,
    ],
  ]);
  const sample = routes.get("/lookup")(workerId);
  h.updateU32(sample ? sample.balance : 0);

  process.stdout.write(`READY ${h.hex()}\n`);
  process.stdin.resume();
  const shutdown = () => process.exit(0);
  process.stdin.on("end", shutdown);
  process.stdin.on("close", shutdown);
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

function readMacRssMap(pids) {
  const out = execFileSync("ps", ["-o", "pid=,rss=", "-p", pids.join(",")], {
    encoding: "utf8",
  });
  const map = new Map();
  for (const line of out.trim().split("\n")) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2) {
      map.set(Number.parseInt(parts[0], 10), Number.parseInt(parts[1], 10));
    }
  }
  return map;
}

async function runCoordinator() {
  const instances = opts.mode === "full" ? 100 : 20;
  const scriptPath = process.argv[1];
  const t0 = nowMs();

  const children = [];
  const digests = new Array(instances);

  const readyPromises = [];
  for (let i = 0; i < instances; i += 1) {
    const child = spawn(
      process.execPath,
      [scriptPath, "--worker", "--seed", String(opts.seed), "--worker-id", String(i)],
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    children.push(child);
    readyPromises.push(
      new Promise((resolve, reject) => {
        const rl = readline.createInterface({ input: child.stdout });
        let settled = false;
        const onLine = (line) => {
          if (line.startsWith("READY ")) {
            settled = true;
            digests[i] = line.slice(6).trim();
            rl.close();
            resolve();
          }
        };
        rl.on("line", onLine);
        child.once("exit", (code) => {
          if (!settled) {
            rl.close();
            reject(new Error(`W2 worker ${i} exited early with code ${code}`));
          }
        });
      })
    );
  }

  await Promise.all(readyPromises);

  let totalRssKb = 0;
  let totalPssKb = 0;
  let hasSmaps = true;
  const pids = children.map((c) => c.pid);
  let macRss = null;

  for (const pid of pids) {
    const smaps = readProcSmapsRollup(pid);
    if (smaps !== null) {
      totalRssKb += smaps.rss_kb;
      totalPssKb += smaps.pss_kb;
    } else {
      hasSmaps = false;
      break;
    }
  }

  if (!hasSmaps) {
    totalRssKb = 0;
    totalPssKb = 0;
    macRss = readMacRssMap(pids);
    for (const pid of pids) {
      const kb = macRss.get(pid) || 0;
      totalRssKb += kb;
      totalPssKb += kb;
    }
  }

  // Cleanly terminate all worker sandboxes and await exit.
  const exitPromises = children.map(
    (child) =>
      new Promise((resolve) => {
        if (child.exitCode !== null) {
          resolve();
          return;
        }
        child.once("exit", () => resolve());
        try {
          child.stdin.end();
        } catch {
          // ignore
        }
        setTimeout(() => {
          if (child.exitCode === null) {
            try {
              child.kill("SIGTERM");
            } catch {
              // ignore
            }
          }
        }, 500).unref();
      })
  );
  await Promise.all(exitPromises);

  const elapsed = nowMs() - t0;
  const h = new Fnv1a64();
  for (let i = 0; i < instances; i += 1) {
    h.updateString(digests[i]);
  }

  const perRss = totalRssKb / instances;
  const perPss = totalPssKb / instances;

  emitResult({
    workload: "W2",
    mode: opts.mode,
    seed: opts.seed,
    checksum: h.hex(),
    elapsed_ms: elapsed,
    rss_kb: totalPssKb,
    total_rss_kb: totalRssKb,
    total_pss_kb: totalPssKb,
    per_instance_rss_kb: Number(perRss.toFixed(2)),
    per_instance_pss_kb: Number(perPss.toFixed(2)),
    projected_1000_pss_mb: Number(((perPss * 1000) / 1024).toFixed(2)),
    smaps_source: hasSmaps ? "/proc/smaps_rollup" : "ps_rss",
    instances,
  });
}

if (opts.worker) {
  runWorker(opts.seed, opts.workerId);
} else {
  runCoordinator().catch((err) => {
    process.stderr.write(`${err.stack || err}\n`);
    process.exit(1);
  });
}
