// W3: Backend I/O + JSON — Deterministic structured JSON decode/filter/aggregate/encode
// over loopback HTTP/1.1 keep-alive request-response throughput test.

import http from "node:http";
import net from "node:net";
import { Fnv1a64, createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const opts = parseArgs();
const TOTAL_RECORDS = opts.mode === "full" ? 100_000 : 20_000;
const BATCH_SIZE = opts.mode === "full" ? 200 : 100;
const NUM_BATCHES = Math.floor(TOTAL_RECORDS / BATCH_SIZE);
const CONCURRENCY = 8;
const REGIONS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];

// Deterministically build JSON request payloads outside the timed HTTP/JSON kernel.
function buildPayloads(seed) {
  const rng = createRng(seed);
  const payloads = new Array(NUM_BATCHES);
  let id = 0;
  for (let b = 0; b < NUM_BATCHES; b += 1) {
    const batch = new Array(BATCH_SIZE);
    for (let j = 0; j < BATCH_SIZE; j += 1) {
      const r1 = rng.nextU32();
      const r2 = rng.nextU32();
      batch[j] = {
        id: id++,
        user_id: r1 & 0x3ffff,
        region: REGIONS[r1 >>> 29],
        amount_cents: (r2 % 25000) + 100,
        active: (r2 & 3) !== 0,
        tier: r2 & 7,
      };
    }
    payloads[b] = Buffer.from(JSON.stringify(batch), "utf8");
  }
  return payloads;
}

function processRecordsJson(rawStr) {
  const records = JSON.parse(rawStr);
  const counts = new Int32Array(8);
  const sums = new Float64Array(8); // exact integers up to 2^53
  const maxs = new Int32Array(8);
  let matched = 0;

  for (let i = 0; i < records.length; i += 1) {
    const r = records[i];
    if (r.active && r.amount_cents >= 1000) {
      const idx = r.region.charCodeAt(1) - 48;
      counts[idx] += 1;
      sums[idx] += r.amount_cents;
      if (r.amount_cents > maxs[idx]) maxs[idx] = r.amount_cents;
      matched += 1;
    }
  }

  const agg = [];
  for (let k = 0; k < 8; k += 1) {
    agg.push({
      region: REGIONS[k],
      count: counts[k],
      sum_cents: sums[k],
      max_cents: maxs[k],
    });
  }
  return JSON.stringify({ matched, agg });
}

// Direct loopback HTTP/1.1 keep-alive connection (immune to ambient HTTP_PROXY env vars).
class KeepAliveClient {
  constructor(port) {
    this.port = port;
    this.socket = null;
    this.buf = Buffer.alloc(0);
    this.pendingResolve = null;
    this.pendingReject = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: "127.0.0.1", port: this.port });
      sock.setNoDelay(true);
      sock.once("connect", () => {
        this.socket = sock;
        resolve();
      });
      sock.on("data", (chunk) => {
        this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
        this.tryParse();
      });
      sock.on("error", (err) => {
        if (this.pendingReject) {
          const rej = this.pendingReject;
          this.pendingResolve = null;
          this.pendingReject = null;
          rej(err);
        } else {
          reject(err);
        }
      });
    });
  }

  tryParse() {
    if (!this.pendingResolve) return;
    const headerEnd = this.buf.indexOf("\r\n\r\n");
    if (headerEnd < 0) return;
    const headerStr = this.buf.subarray(0, headerEnd).toString("ascii");
    const firstLineEnd = headerStr.indexOf("\r\n");
    const statusLine = firstLineEnd >= 0 ? headerStr.slice(0, firstLineEnd) : headerStr;
    if (!statusLine.includes(" 200 ")) {
      const rej = this.pendingReject;
      this.pendingResolve = null;
      this.pendingReject = null;
      rej(new Error(`Unexpected HTTP status line: ${statusLine}`));
      return;
    }
    const match = /content-length:\s*(\d+)/i.exec(headerStr);
    if (!match) {
      const rej = this.pendingReject;
      this.pendingResolve = null;
      this.pendingReject = null;
      rej(new Error("Missing Content-Length in HTTP response"));
      return;
    }
    const bodyLen = Number.parseInt(match[1], 10);
    const totalLen = headerEnd + 4 + bodyLen;
    if (this.buf.length < totalLen) return;
    const body = this.buf.subarray(headerEnd + 4, totalLen).toString("utf8");
    this.buf = this.buf.subarray(totalLen);
    const res = this.pendingResolve;
    this.pendingResolve = null;
    this.pendingReject = null;
    res(body);
  }

  post(payloadBuf) {
    return new Promise((resolve, reject) => {
      const tStart = nowMs();
      this.pendingResolve = (body) => resolve({ body, latMs: nowMs() - tStart });
      this.pendingReject = reject;
      const head = Buffer.from(
        `POST /ingest HTTP/1.1\r\nHost: 127.0.0.1:${this.port}\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: ${payloadBuf.length}\r\n\r\n`,
        "ascii"
      );
      this.socket.write(Buffer.concat([head, payloadBuf]));
    });
  }

  close() {
    if (this.socket) {
      this.socket.end();
      this.socket.destroy();
    }
  }
}

async function main() {
  const payloads = buildPayloads(opts.seed);

  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/ingest") {
      res.writeHead(404);
      res.end();
      return;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const out = processRecordsJson(raw);
      const buf = Buffer.from(out, "utf8");
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": buf.length,
        Connection: "keep-alive",
      });
      res.end(buf);
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const clients = [];
  for (let w = 0; w < CONCURRENCY; w += 1) {
    const c = new KeepAliveClient(port);
    await c.connect();
    clients.push(c);
  }

  const responses = new Array(NUM_BATCHES);
  const latencies = new Float64Array(NUM_BATCHES);
  let cursor = 0;

  const t0 = nowMs();
  async function workerLoop(client) {
    while (true) {
      const idx = cursor++;
      if (idx >= NUM_BATCHES) return;
      const { body, latMs } = await client.post(payloads[idx]);
      responses[idx] = body;
      latencies[idx] = latMs;
    }
  }

  await Promise.all(clients.map((c) => workerLoop(c)));
  const elapsed = nowMs() - t0;

  for (const c of clients) c.close();
  await new Promise((resolve) => server.close(resolve));

  const h = new Fnv1a64();
  let totalMatched = 0;
  for (let i = 0; i < NUM_BATCHES; i += 1) {
    h.updateString(responses[i]);
    const parsed = JSON.parse(responses[i]);
    totalMatched += parsed.matched;
  }

  latencies.sort();
  const p99Idx = Math.min(NUM_BATCHES - 1, Math.floor(NUM_BATCHES * 0.99));

  emitResult({
    workload: "W3",
    mode: opts.mode,
    seed: opts.seed,
    checksum: h.hex(),
    elapsed_ms: elapsed,
    rss_kb: getPeakRssKb(),
    records: TOTAL_RECORDS,
    matched_records: totalMatched,
    requests: NUM_BATCHES,
    rps: Number((NUM_BATCHES / (elapsed / 1000)).toFixed(2)),
    p99_ms: Number(latencies[p99Idx].toFixed(4)),
  });
}

main().catch((err) => {
  process.stderr.write(`${err.stack || err}\n`);
  process.exit(1);
});
