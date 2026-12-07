// W5: Parsing / UTF-8 / Crypto — Multi-MB UTF-8 structured log scan + tokenization
// + spec-compliant BLAKE3 cryptographic hash pipeline (fast=16MiB, full=128MiB).

import { createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const opts = parseArgs();
const TARGET_BYTES = (opts.mode === "full" ? 128 : 16) * 1024 * 1024;

// --- Spec-compliant BLAKE3 (32-byte digest, matches official BLAKE3 test vectors) ---
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;
const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const _st = new Uint32Array(16);
const _m = new Uint32Array(16);
const _mp = new Uint32Array(16);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function g(a, b, c, d, mx, my) {
  let sa = (_st[a] + _st[b] + mx) >>> 0;
  let sd = rotr(_st[d] ^ sa, 16);
  let sc = (_st[c] + sd) >>> 0;
  let sb = rotr(_st[b] ^ sc, 12);
  sa = (sa + sb + my) >>> 0;
  sd = rotr(sd ^ sa, 8);
  sc = (sc + sd) >>> 0;
  sb = rotr(sb ^ sc, 7);
  _st[a] = sa;
  _st[b] = sb;
  _st[c] = sc;
  _st[d] = sd;
}

function compress(cv, blockWords, counterLo, counterHi, blockLen, flags, out, outWords) {
  for (let i = 0; i < 8; i += 1) _st[i] = cv[i];
  _st[8] = IV[0];
  _st[9] = IV[1];
  _st[10] = IV[2];
  _st[11] = IV[3];
  _st[12] = counterLo >>> 0;
  _st[13] = counterHi >>> 0;
  _st[14] = blockLen >>> 0;
  _st[15] = flags >>> 0;
  for (let i = 0; i < 16; i += 1) _m[i] = blockWords[i];

  for (let r = 0; r < 7; r += 1) {
    g(0, 4, 8, 12, _m[0], _m[1]);
    g(1, 5, 9, 13, _m[2], _m[3]);
    g(2, 6, 10, 14, _m[4], _m[5]);
    g(3, 7, 11, 15, _m[6], _m[7]);
    g(0, 5, 10, 15, _m[8], _m[9]);
    g(1, 6, 11, 12, _m[10], _m[11]);
    g(2, 7, 8, 13, _m[12], _m[13]);
    g(3, 4, 9, 14, _m[14], _m[15]);
    if (r < 6) {
      for (let i = 0; i < 16; i += 1) _mp[i] = _m[MSG_PERM[i]];
      for (let i = 0; i < 16; i += 1) _m[i] = _mp[i];
    }
  }
  for (let i = 0; i < 8; i += 1) {
    out[i] = (_st[i] ^ _st[i + 8]) >>> 0;
  }
  if (outWords === 16) {
    for (let i = 0; i < 8; i += 1) {
      out[i + 8] = (_st[i + 8] ^ cv[i]) >>> 0;
    }
  }
}

export function blake3Hex(data) {
  const len = data.length;
  const blockWords = new Uint32Array(16);
  const cv = new Uint32Array(8);
  const cvStack = [];
  const parentWords = new Uint32Array(16);

  function loadBlock(offset, blen) {
    blockWords.fill(0);
    const full = blen >> 2;
    let p = offset;
    for (let i = 0; i < full; i += 1) {
      blockWords[i] =
        (data[p] | (data[p + 1] << 8) | (data[p + 2] << 16) | (data[p + 3] << 24)) >>> 0;
      p += 4;
    }
    const rem = blen & 3;
    if (rem > 0) {
      let w = 0;
      for (let k = 0; k < rem; k += 1) w |= data[p + k] << (8 * k);
      blockWords[full] = w >>> 0;
    }
  }

  function mergeParent(left, right, isRoot) {
    for (let i = 0; i < 8; i += 1) {
      parentWords[i] = left[i];
      parentWords[i + 8] = right[i];
    }
    const out = new Uint32Array(8);
    compress(IV, parentWords, 0, 0, 64, PARENT | (isRoot ? ROOT : 0), out, 8);
    return out;
  }

  if (len <= 1024) {
    cv.set(IV);
    const numBlocks = len === 0 ? 1 : Math.ceil(len / 64);
    for (let b = 0; b < numBlocks; b += 1) {
      const off = b * 64;
      const blen = Math.min(64, len - off);
      loadBlock(off, blen);
      let flags = 0;
      if (b === 0) flags |= CHUNK_START;
      if (b === numBlocks - 1) flags |= CHUNK_END | ROOT;
      compress(cv, blockWords, 0, 0, blen, flags, cv, 8);
    }
  } else {
    let chunkIdx = 0;
    for (let offset = 0; offset < len; offset += 1024) {
      const chunkLen = Math.min(1024, len - offset);
      cv.set(IV);
      const numBlocks = Math.ceil(chunkLen / 64);
      for (let b = 0; b < numBlocks; b += 1) {
        const boff = offset + b * 64;
        const blen = Math.min(64, offset + chunkLen - boff);
        loadBlock(boff, blen);
        let flags = 0;
        if (b === 0) flags |= CHUNK_START;
        if (b === numBlocks - 1) flags |= CHUNK_END;
        compress(cv, blockWords, chunkIdx, 0, blen, flags, cv, 8);
      }
      let newCv = new Uint32Array(cv);
      chunkIdx += 1;
      if (offset + chunkLen < len) {
        let total = chunkIdx;
        while ((total & 1) === 0) {
          const left = cvStack.pop();
          newCv = mergeParent(left, newCv, false);
          total >>>= 1;
        }
      }
      cvStack.push(newCv);
    }
    while (cvStack.length > 1) {
      const right = cvStack.pop();
      const left = cvStack.pop();
      cvStack.push(mergeParent(left, right, cvStack.length === 0));
    }
    cv.set(cvStack[0]);
  }

  let hex = "";
  for (let i = 0; i < 8; i += 1) {
    const w = cv[i];
    hex += (w & 0xff).toString(16).padStart(2, "0");
    hex += ((w >>> 8) & 0xff).toString(16).padStart(2, "0");
    hex += ((w >>> 16) & 0xff).toString(16).padStart(2, "0");
    hex += ((w >>> 24) & 0xff).toString(16).padStart(2, "0");
  }
  return hex;
}

// Synthesize deterministic UTF-8 structured log buffer outside timed scan/hash kernel.
function buildUtf8LogBuffer(seed, targetBytes) {
  const rng = createRng(seed);
  const levels = ["INFO", "WARN", "ERROR", "DEBUG"];
  const svcs = ["api-gw", "auth", "ledger", "search", "edge", "worker"];
  const msgs = [
    "ok 请求处理完成 café",
    "cache_hit 数据命中 naïve",
    "retry 队列重试 résumé",
    "timeout 上游超时 日本語",
  ];
  const statuses = [200, 200, 200, 201, 204, 400, 404, 500, 502, 503];

  // Build 4096 unique deterministic lines (~400KB) and tile cleanly with seed-dependent header variation.
  const templates = [];
  for (let i = 0; i < 4096; i += 1) {
    const r1 = rng.nextU32();
    const r2 = rng.nextU32();
    const line =
      `2026-12-08T01:${String(r1 % 60).padStart(2, "0")}:${String((r1 >>> 6) % 60).padStart(2, "0")}.123Z ` +
      `level=${levels[r1 & 3]} svc=${svcs[(r1 >>> 2) % svcs.length]} ` +
      `latency_us=${(r2 % 9500) + 10} status=${statuses[(r2 >>> 14) % statuses.length]} ` +
      `user=u_${(r2 >>> 20) & 0xfff} msg="${msgs[(r1 >>> 12) & 3]}"\n`;
    templates.push(Buffer.from(line, "utf8"));
  }

  const buf = new Uint8Array(targetBytes);
  let pos = 0;
  let idx = 0;
  while (pos < targetBytes) {
    const lineBuf = templates[idx & 4095];
    idx += 1;
    if (pos + lineBuf.length <= targetBytes) {
      buf.set(lineBuf, pos);
      pos += lineBuf.length;
    } else {
      // Pad remaining tail bytes with ASCII spaces + final newline so UTF-8 stays strictly valid.
      for (let k = pos; k < targetBytes - 1; k += 1) buf[k] = 0x20;
      buf[targetBytes - 1] = 0x0a;
      pos = targetBytes;
    }
  }
  return buf;
}

// Timed UTF-8 validation + structural line/token/field extraction + BLAKE3 digest.
function scanUtf8Logs(buf) {
  const n = buf.length;
  let lines = 0;
  let tokens = 0;
  let codepoints = 0;
  let errCount = 0;
  let latencySum = 0;
  let inToken = false;

  for (let i = 0; i < n; ) {
    const b = buf[i];
    if (b < 0x80) {
      codepoints += 1;
      if (b === 0x0a) {
        lines += 1;
        if (inToken) {
          tokens += 1;
          inToken = false;
        }
      } else if (b === 0x20) {
        if (inToken) {
          tokens += 1;
          inToken = false;
        }
      } else {
        if (!inToken) inToken = true;
        // Fast structural check for `status=` (0x73 74 61 74 75 73 3d) and `latency_us=`
        if (b === 0x3d) {
          // '='
          if (
            i >= 6 &&
            buf[i - 1] === 0x73 &&
            buf[i - 2] === 0x75 &&
            buf[i - 3] === 0x74 &&
            buf[i - 4] === 0x61 &&
            buf[i - 5] === 0x74 &&
            buf[i - 6] === 0x73
          ) {
            let val = 0;
            let j = i + 1;
            while (j < n && buf[j] >= 0x30 && buf[j] <= 0x39) {
              val = val * 10 + (buf[j] - 0x30);
              j += 1;
            }
            if (val >= 500) errCount += 1;
          } else if (
            i >= 10 &&
            buf[i - 1] === 0x73 &&
            buf[i - 2] === 0x75 &&
            buf[i - 3] === 0x5f &&
            buf[i - 4] === 0x79 &&
            buf[i - 5] === 0x63
          ) {
            let val = 0;
            let j = i + 1;
            while (j < n && buf[j] >= 0x30 && buf[j] <= 0x39) {
              val = val * 10 + (buf[j] - 0x30);
              j += 1;
            }
            latencySum += val;
          }
        }
      }
      i += 1;
    } else if ((b & 0xe0) === 0xc0 && i + 1 < n && (buf[i + 1] & 0xc0) === 0x80) {
      codepoints += 1;
      if (!inToken) inToken = true;
      i += 2;
    } else if (
      (b & 0xf0) === 0xe0 &&
      i + 2 < n &&
      (buf[i + 1] & 0xc0) === 0x80 &&
      (buf[i + 2] & 0xc0) === 0x80
    ) {
      codepoints += 1;
      if (!inToken) inToken = true;
      i += 3;
    } else if (
      (b & 0xf8) === 0xf0 &&
      i + 3 < n &&
      (buf[i + 1] & 0xc0) === 0x80 &&
      (buf[i + 2] & 0xc0) === 0x80 &&
      (buf[i + 3] & 0xc0) === 0x80
    ) {
      codepoints += 1;
      if (!inToken) inToken = true;
      i += 4;
    } else {
      throw new Error(`Invalid UTF-8 byte 0x${b.toString(16)} at offset ${i}`);
    }
  }
  if (inToken) tokens += 1;
  return { lines, tokens, codepoints, errCount, latencySum };
}

const logBuf = buildUtf8LogBuffer(opts.seed, TARGET_BYTES);

const t0 = nowMs();
const stats = scanUtf8Logs(logBuf);
const dataHash = blake3Hex(logBuf);
const summaryBytes = Buffer.from(
  `${dataHash}:${stats.lines}:${stats.tokens}:${stats.codepoints}:${stats.errCount}:${stats.latencySum}`,
  "utf8"
);
const checksum = blake3Hex(summaryBytes);
const elapsed = nowMs() - t0;

emitResult({
  workload: "W5",
  mode: opts.mode,
  seed: opts.seed,
  checksum,
  data_blake3: dataHash,
  elapsed_ms: elapsed,
  rss_kb: getPeakRssKb(),
  bytes: TARGET_BYTES,
  throughput_mb_s: Number(((TARGET_BYTES / (1024 * 1024)) / (elapsed / 1000)).toFixed(2)),
  ...stats,
});
