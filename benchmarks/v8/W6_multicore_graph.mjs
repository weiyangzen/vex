// W6: Multi-Core Pure Auto-Parallel — Pull-based PageRank + Columnar Group Aggregation
// on a deterministic CSR graph (fast=1M edges, full=8M edges).
// Measures both single-threaded V8/Bun (`--threads 1`) and `worker_threads` pool (`--threads pool`),
// or both in one invocation (`--threads both`, default).

import os from "node:os";
import { fileURLToPath } from "node:url";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const ITERS = 10;
const DAMPING = 0.85;
const GROUPS = 64;

function runWorkerThread() {
  const {
    rowPtrBuf,
    colIdxBuf,
    invOutDegBuf,
    groupIdBuf,
    weightBuf,
    rankABuf,
    rankBBuf,
    startV,
    endV,
    V,
  } = workerData;

  const rowPtr = new Uint32Array(rowPtrBuf);
  const colIdx = new Uint32Array(colIdxBuf);
  const invOutDeg = new Float64Array(invOutDegBuf);
  const groupId = new Uint32Array(groupIdBuf);
  const weight = new Float64Array(weightBuf);
  const rankA = new Float64Array(rankABuf);
  const rankB = new Float64Array(rankBBuf);
  const teleport = (1.0 - DAMPING) / V;

  parentPort.on("message", (msg) => {
    if (msg.cmd === "iter") {
      const src = msg.srcIsA ? rankA : rankB;
      const dst = msg.srcIsA ? rankB : rankA;
      for (let u = startV; u < endV; u += 1) {
        const s = rowPtr[u];
        const e = rowPtr[u + 1];
        let acc = 0.0;
        for (let k = s; k < e; k += 1) {
          const v = colIdx[k];
          acc += src[v] * invOutDeg[v];
        }
        dst[u] = teleport + DAMPING * acc;
      }
      parentPort.postMessage({ type: "done" });
    } else if (msg.cmd === "agg") {
      const src = msg.srcIsA ? rankA : rankB;
      const groupSum = new Float64Array(GROUPS);
      const groupCount = new Uint32Array(GROUPS);
      for (let u = startV; u < endV; u += 1) {
        const g = groupId[u];
        groupSum[g] += src[u] * weight[u];
        groupCount[g] += 1;
      }
      parentPort.postMessage({ type: "agg", groupSum, groupCount });
    } else if (msg.cmd === "exit") {
      process.exit(0);
    }
  });
}

function buildGraph(mode, seed) {
  const V = mode === "full" ? 1_048_576 : 131_072;
  const E = mode === "full" ? 8_388_608 : 1_048_576;
  const vMask = V - 1;
  const rng = createRng(seed);

  const rowPtrBuf = new SharedArrayBuffer((V + 1) * 4);
  const colIdxBuf = new SharedArrayBuffer(E * 4);
  const invOutDegBuf = new SharedArrayBuffer(V * 8);
  const groupIdBuf = new SharedArrayBuffer(V * 4);
  const weightBuf = new SharedArrayBuffer(V * 8);
  const rankABuf = new SharedArrayBuffer(V * 8);
  const rankBBuf = new SharedArrayBuffer(V * 8);

  const rowPtr = new Uint32Array(rowPtrBuf);
  const colIdx = new Uint32Array(colIdxBuf);
  const outDeg = new Uint32Array(V);
  const invOutDeg = new Float64Array(invOutDegBuf);
  const groupId = new Uint32Array(groupIdBuf);
  const weight = new Float64Array(weightBuf);

  const avgDeg = E / V; // exactly 8
  let edgeCursor = 0;
  for (let u = 0; u < V; u += 1) {
    rowPtr[u] = edgeCursor;
    // Deterministic degree variation while preserving exact total E.
    const remV = V - u;
    const remE = E - edgeCursor;
    let deg = remV === 1 ? remE : avgDeg + ((rng.nextU32() % 5) - 2);
    const maxAllowed = remE - (remV - 1) * 2;
    const minAllowed = Math.max(1, remE - (remV - 1) * 14);
    if (deg > maxAllowed) deg = maxAllowed;
    if (deg < minAllowed) deg = minAllowed;
    for (let k = 0; k < deg; k += 1) {
      const v = rng.nextU32() & vMask;
      colIdx[edgeCursor++] = v;
      outDeg[v] += 1;
    }
    groupId[u] = rng.nextU32() & (GROUPS - 1);
    weight[u] = 0.5 + rng.nextFloat() * 3.5;
  }
  rowPtr[V] = edgeCursor;

  for (let v = 0; v < V; v += 1) {
    invOutDeg[v] = outDeg[v] > 0 ? 1.0 / outDeg[v] : 0.0;
  }

  return {
    V,
    E,
    rowPtrBuf,
    colIdxBuf,
    invOutDegBuf,
    groupIdBuf,
    weightBuf,
    rankABuf,
    rankBBuf,
    rowPtr,
    colIdx,
    invOutDeg,
    groupId,
    weight,
  };
}

function summarizeGroups(groupSum, groupCount) {
  let checksum = 0.0;
  for (let g = 0; g < GROUPS; g += 1) {
    checksum += groupSum[g] * (1.0 + g * 0.0625) + groupCount[g] * 1e-6;
  }
  return checksum;
}

function runSingleThread(graph) {
  const { V, rowPtr, colIdx, invOutDeg, groupId, weight, rankABuf, rankBBuf } = graph;
  const rankA = new Float64Array(rankABuf);
  const rankB = new Float64Array(rankBBuf);
  const initRank = 1.0 / V;
  rankA.fill(initRank);
  const teleport = (1.0 - DAMPING) / V;

  const t0 = nowMs();
  let srcIsA = true;
  for (let iter = 0; iter < ITERS; iter += 1) {
    const src = srcIsA ? rankA : rankB;
    const dst = srcIsA ? rankB : rankA;
    for (let u = 0; u < V; u += 1) {
      const s = rowPtr[u];
      const e = rowPtr[u + 1];
      let acc = 0.0;
      for (let k = s; k < e; k += 1) {
        const v = colIdx[k];
        acc += src[v] * invOutDeg[v];
      }
      dst[u] = teleport + DAMPING * acc;
    }
    srcIsA = !srcIsA;
  }

  const finalRank = srcIsA ? rankA : rankB;
  const groupSum = new Float64Array(GROUPS);
  const groupCount = new Uint32Array(GROUPS);
  for (let u = 0; u < V; u += 1) {
    const g = groupId[u];
    groupSum[g] += finalRank[u] * weight[u];
    groupCount[g] += 1;
  }
  const checksum = summarizeGroups(groupSum, groupCount);
  const elapsed = nowMs() - t0;
  return { checksum, elapsed_ms: elapsed };
}

async function runWorkerPool(graph, numThreads) {
  const { V, rankABuf } = graph;
  const rankA = new Float64Array(rankABuf);
  rankA.fill(1.0 / V);

  const workerFile = fileURLToPath(import.meta.url);
  const chunk = Math.ceil(V / numThreads);
  const workers = [];
  for (let w = 0; w < numThreads; w += 1) {
    const startV = Math.min(V, w * chunk);
    const endV = Math.min(V, startV + chunk);
    workers.push(
      new Worker(workerFile, {
        workerData: {
          rowPtrBuf: graph.rowPtrBuf,
          colIdxBuf: graph.colIdxBuf,
          invOutDegBuf: graph.invOutDegBuf,
          groupIdBuf: graph.groupIdBuf,
          weightBuf: graph.weightBuf,
          rankABuf: graph.rankABuf,
          rankBBuf: graph.rankBBuf,
          startV,
          endV,
          V,
        },
      })
    );
  }

  function broadcast(msg) {
    return Promise.all(
      workers.map(
        (worker) =>
          new Promise((resolve, reject) => {
            const onMsg = (reply) => {
              worker.off("error", onErr);
              resolve(reply);
            };
            const onErr = (err) => {
              worker.off("message", onMsg);
              reject(err);
            };
            worker.once("message", onMsg);
            worker.once("error", onErr);
            worker.postMessage(msg);
          })
      )
    );
  }

  const t0 = nowMs();
  let srcIsA = true;
  for (let iter = 0; iter < ITERS; iter += 1) {
    await broadcast({ cmd: "iter", srcIsA });
    srcIsA = !srcIsA;
  }
  const partials = await broadcast({ cmd: "agg", srcIsA });
  const groupSum = new Float64Array(GROUPS);
  const groupCount = new Uint32Array(GROUPS);
  for (const part of partials) {
    for (let g = 0; g < GROUPS; g += 1) {
      groupSum[g] += part.groupSum[g];
      groupCount[g] += part.groupCount[g];
    }
  }
  const checksum = summarizeGroups(groupSum, groupCount);
  const elapsed = nowMs() - t0;

  await Promise.all(workers.map((w) => w.terminate()));
  return { checksum, elapsed_ms: elapsed, threads: numThreads };
}

async function main() {
  const opts = parseArgs();
  const avail = typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length;
  const poolThreads = Math.max(2, Math.min(16, avail));
  const graph = buildGraph(opts.mode, opts.seed);

  if (opts.threads === "1") {
    const res1 = runSingleThread(graph);
    emitResult({
      workload: "W6",
      variant: "1T",
      mode: opts.mode,
      seed: opts.seed,
      checksum: res1.checksum,
      elapsed_ms: res1.elapsed_ms,
      rss_kb: getPeakRssKb(),
      vertices: graph.V,
      edges: graph.E,
      iterations: ITERS,
      threads: 1,
    });
  } else if (opts.threads === "pool") {
    const resPool = await runWorkerPool(graph, poolThreads);
    emitResult({
      workload: "W6_pool",
      variant: "worker_threads",
      mode: opts.mode,
      seed: opts.seed,
      checksum: resPool.checksum,
      elapsed_ms: resPool.elapsed_ms,
      rss_kb: getPeakRssKb(),
      vertices: graph.V,
      edges: graph.E,
      iterations: ITERS,
      threads: resPool.threads,
    });
  } else {
    const res1 = runSingleThread(graph);
    const resPool = await runWorkerPool(graph, poolThreads);
    const relErr = Math.abs(res1.checksum - resPool.checksum) / Math.max(Math.abs(res1.checksum), 1e-30);
    if (!Number.isFinite(relErr) || relErr > 1e-12) {
      throw new Error(`W6 1T vs pool checksum mismatch: relErr=${relErr}`);
    }
    emitResult({
      workload: "W6",
      variant: "both",
      mode: opts.mode,
      seed: opts.seed,
      checksum: res1.checksum,
      elapsed_ms: res1.elapsed_ms,
      pool_elapsed_ms: Number(resPool.elapsed_ms.toFixed(4)),
      pool_threads: resPool.threads,
      rss_kb: getPeakRssKb(),
      vertices: graph.V,
      edges: graph.E,
      iterations: ITERS,
    });
  }
}

if (isMainThread) {
  main().catch((err) => {
    process.stderr.write(`${err.stack || err}\n`);
    process.exit(1);
  });
} else {
  runWorkerThread();
}
