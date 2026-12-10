/**
 * Idiomatic, high-performance Pure JS reference kernels & deterministic dataset
 * generators for parity verification and fair paired ABBA/BAAB benchmarking.
 */

export const PHYS_DRAG = 0.99609375;   // 255 / 256
export const PHYS_GRAVITY = -9.8125;   // -157 / 16
export const PHYS_GM = -16.0;
export const PHYS_SPRING = -0.0625;    // -1 / 16
export const PHYS_SOFTEN = 1.0;

export function createRng(seed) {
  let state = (seed >>> 0) || 0x12345678;
  return {
    nextU32() {
      state ^= (state << 13) >>> 0;
      state ^= state >>> 17;
      state ^= (state << 5) >>> 0;
      return state >>> 0;
    },
    nextFloat() {
      return this.nextU32() / 4294967296.0;
    },
  };
}

export function makeBodiesData(n, seed = 20261208) {
  const rng = createRng(seed);
  const x = new Float64Array(n);
  const y = new Float64Array(n);
  const vx = new Float64Array(n);
  const vy = new Float64Array(n);
  const mass = new Float64Array(n);
  for (let i = 0; i < n; i += 1) {
    x[i] = (rng.nextFloat() - 0.5) * 200.0;
    y[i] = (rng.nextFloat() - 0.5) * 200.0;
    vx[i] = (rng.nextFloat() - 0.5) * 20.0;
    vy[i] = (rng.nextFloat() - 0.5) * 20.0;
    mass[i] = 0.5 + rng.nextFloat() * 9.5;
  }
  return { x, y, vx, vy, mass };
}

export function cloneBodies(src) {
  return {
    x: new Float64Array(src.x),
    y: new Float64Array(src.y),
    vx: new Float64Array(src.vx),
    vy: new Float64Array(src.vy),
    mass: new Float64Array(src.mass),
  };
}

/**
 * Pure JS W4-aligned SoA physics reference (optimal Float64Array loop, precomputed dt/mass).
 */
export function jsStepBodies(x, y, vx, vy, mass, dt, steps) {
  const n = x.length;
  const drag = PHYS_DRAG;
  const gyDt = PHYS_GRAVITY * dt;
  const gm = PHYS_GM;
  const kSpring = PHYS_SPRING;
  const soften = PHYS_SOFTEN;

  if (steps > 0 && n > 0) {
    const dtInvM = new Float64Array(n);
    for (let i = 0; i < n; i += 1) {
      dtInvM[i] = dt / mass[i];
    }
    for (let s = 0; s < steps; s += 1) {
      for (let i = 0; i < n; i += 1) {
        const xi = x[i];
        const yi = y[i];
        const r2 = (xi * xi + yi * yi) + soften;
        const invR = 1.0 / Math.sqrt(r2);
        const invR3 = (invR * invR) * invR;
        const coeff = (gm * invR3 + kSpring) * dtInvM[i];
        const vxi = (vx[i] + xi * coeff) * drag;
        const vyi = (vy[i] + (yi * coeff + gyDt)) * drag;
        vx[i] = vxi;
        vy[i] = vyi;
        x[i] = xi + vxi * dt;
        y[i] = yi + vyi * dt;
      }
    }
  }

  let ke = 0.0;
  for (let i = 0; i < n; i += 1) {
    const vxi = vx[i];
    const vyi = vy[i];
    ke += 0.5 * mass[i] * (vxi * vxi + vyi * vyi);
  }
  return ke;
}

/**
 * Fast 32-bit split-word SipHash-1-3 in Pure JS (bit-exact with libvuro_hardening.a
 * `vuro_seeded_hash64`, including K_ZERO_HASH = 27n sentinel).
 */
export function jsSipHash13(buf, seedLo = 0n, seedHi = 0n) {
  const k0 = BigInt.asUintN(64, BigInt(seedLo));
  const k1 = BigInt.asUintN(64, BigInt(seedHi));
  const k0l = Number(k0 & 0xffffffffn) >>> 0;
  const k0h = Number((k0 >> 32n) & 0xffffffffn) >>> 0;
  const k1l = Number(k1 & 0xffffffffn) >>> 0;
  const k1h = Number((k1 >> 32n) & 0xffffffffn) >>> 0;

  let v0l = (0x70736575 ^ k0l) >>> 0;
  let v0h = (0x736f6d65 ^ k0h) >>> 0;
  let v1l = (0x6e646f6d ^ k1l) >>> 0;
  let v1h = (0x646f7261 ^ k1h) >>> 0;
  let v2l = (0x6e657261 ^ k0l) >>> 0;
  let v2h = (0x6c796765 ^ k0h) >>> 0;
  let v3l = (0x79746573 ^ k1l) >>> 0;
  let v3h = (0x74656462 ^ k1h) >>> 0;

  function sipRound() {
    let lo, hi, tmp;
    // v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32)
    lo = (v0l + v1l) >>> 0;
    v0h = (v0h + v1h + (lo < v0l ? 1 : 0)) >>> 0;
    v0l = lo;
    hi = ((v1h << 13) | (v1l >>> 19)) >>> 0;
    lo = ((v1l << 13) | (v1h >>> 19)) >>> 0;
    v1l = (lo ^ v0l) >>> 0;
    v1h = (hi ^ v0h) >>> 0;
    tmp = v0l; v0l = v0h; v0h = tmp;

    // v2 += v3; v3 = rotl(v3, 16); v3 ^= v2
    lo = (v2l + v3l) >>> 0;
    v2h = (v2h + v3h + (lo < v2l ? 1 : 0)) >>> 0;
    v2l = lo;
    hi = ((v3h << 16) | (v3l >>> 16)) >>> 0;
    lo = ((v3l << 16) | (v3h >>> 16)) >>> 0;
    v3l = (lo ^ v2l) >>> 0;
    v3h = (hi ^ v2h) >>> 0;

    // v0 += v3; v3 = rotl(v3, 21); v3 ^= v0
    lo = (v0l + v3l) >>> 0;
    v0h = (v0h + v3h + (lo < v0l ? 1 : 0)) >>> 0;
    v0l = lo;
    hi = ((v3h << 21) | (v3l >>> 11)) >>> 0;
    lo = ((v3l << 21) | (v3h >>> 11)) >>> 0;
    v3l = (lo ^ v0l) >>> 0;
    v3h = (hi ^ v0h) >>> 0;

    // v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32)
    lo = (v2l + v1l) >>> 0;
    v2h = (v2h + v1h + (lo < v2l ? 1 : 0)) >>> 0;
    v2l = lo;
    hi = ((v1h << 17) | (v1l >>> 15)) >>> 0;
    lo = ((v1l << 17) | (v1h >>> 15)) >>> 0;
    v1l = (lo ^ v2l) >>> 0;
    v1h = (hi ^ v2h) >>> 0;
    tmp = v2l; v2l = v2h; v2h = tmp;
  }

  const len = buf.length;
  const fullEnd = len & ~7;
  for (let i = 0; i < fullEnd; i += 8) {
    const ml = (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24)) >>> 0;
    const mh = (buf[i + 4] | (buf[i + 5] << 8) | (buf[i + 6] << 16) | (buf[i + 7] << 24)) >>> 0;
    v3l = (v3l ^ ml) >>> 0;
    v3h = (v3h ^ mh) >>> 0;
    sipRound();
    v0l = (v0l ^ ml) >>> 0;
    v0h = (v0h ^ mh) >>> 0;
  }

  let tl = 0;
  let th = ((len & 0xff) << 24) >>> 0;
  const rem = len - fullEnd;
  for (let r = 0; r < rem; r += 1) {
    if (r < 4) tl = (tl | (buf[fullEnd + r] << (r * 8))) >>> 0;
    else th = (th | (buf[fullEnd + r] << ((r - 4) * 8))) >>> 0;
  }
  v3l = (v3l ^ tl) >>> 0;
  v3h = (v3h ^ th) >>> 0;
  sipRound();
  v0l = (v0l ^ tl) >>> 0;
  v0h = (v0h ^ th) >>> 0;

  v2l = (v2l ^ 0xff) >>> 0;
  sipRound();
  sipRound();
  sipRound();

  const outLo = (v0l ^ v1l ^ v2l ^ v3l) >>> 0;
  const outHi = (v0h ^ v1h ^ v2h ^ v3h) >>> 0;
  const raw = (BigInt(outHi) << 32n) | BigInt(outLo);
  return raw === 0n ? 27n : raw;
}

/**
 * Pure JS strict RFC 3629 UTF-8 validator + line/codepoint scan + seeded SipHash-1-3.
 */
export function jsScanAndHash(buf, seedLo = 0n, seedHi = 0n) {
  const n = buf.length;
  let lines = 0;
  let codepoints = 0;
  let validUtf8 = true;
  let firstInvalidOffset = n;
  let i = 0;

  while (i < n) {
    const b0 = buf[i];
    if (b0 < 0x80) {
      if (b0 === 0x0a) lines += 1;
      codepoints += 1;
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 < n && (buf[i + 1] & 0xc0) === 0x80) {
        codepoints += 1;
        i += 2;
      } else {
        if (validUtf8) { validUtf8 = false; firstInvalidOffset = i; }
        i += 1;
      }
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 < n) {
        const b1 = buf[i + 1];
        const b2 = buf[i + 2];
        const b1Ok =
          b0 === 0xe0 ? (b1 >= 0xa0 && b1 <= 0xbf) :
          b0 === 0xed ? (b1 >= 0x80 && b1 <= 0x9f) :
                        ((b1 & 0xc0) === 0x80);
        if (b1Ok && (b2 & 0xc0) === 0x80) {
          codepoints += 1;
          i += 3;
          continue;
        }
      }
      if (validUtf8) { validUtf8 = false; firstInvalidOffset = i; }
      i += 1;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 < n) {
        const b1 = buf[i + 1];
        const b2 = buf[i + 2];
        const b3 = buf[i + 3];
        const b1Ok =
          b0 === 0xf0 ? (b1 >= 0x90 && b1 <= 0xbf) :
          b0 === 0xf4 ? (b1 >= 0x80 && b1 <= 0x8f) :
                        ((b1 & 0xc0) === 0x80);
        if (b1Ok && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
          codepoints += 1;
          i += 4;
          continue;
        }
      }
      if (validUtf8) { validUtf8 = false; firstInvalidOffset = i; }
      i += 1;
    } else {
      if (validUtf8) { validUtf8 = false; firstInvalidOffset = i; }
      i += 1;
    }
  }

  const hash = jsSipHash13(buf, seedLo, seedHi);
  return {
    validUtf8,
    lines,
    codepoints,
    bytes: n,
    hash,
    hashHex: hash.toString(16).padStart(16, "0"),
    firstInvalidOffset,
  };
}

/**
 * Pure JS iterative strict RFC 8259 JSON validator over Uint8Array (zero recursion,
 * enforces depth cap, strict UTF-8, no control chars, no lone surrogates, strict numbers, EOS).
 */
export function jsValidateJsonStrict(bytes, maxDepth = 128) {
  const n = bytes.length;
  const limit = maxDepth === 0 ? 128 : maxDepth;

  // Strict UTF-8 check first (matching vuro_json_validate_strict).
  for (let i = 0; i < n; ) {
    const b0 = bytes[i];
    if (b0 < 0x80) { i += 1; continue; }
    if (b0 >= 0xc2 && b0 <= 0xdf && i + 1 < n && (bytes[i + 1] & 0xc0) === 0x80) { i += 2; continue; }
    if (b0 >= 0xe0 && b0 <= 0xef && i + 2 < n) {
      const b1 = bytes[i + 1], b2 = bytes[i + 2];
      const ok1 = b0 === 0xe0 ? (b1 >= 0xa0 && b1 <= 0xbf) : b0 === 0xed ? (b1 >= 0x80 && b1 <= 0x9f) : ((b1 & 0xc0) === 0x80);
      if (ok1 && (b2 & 0xc0) === 0x80) { i += 3; continue; }
    }
    if (b0 >= 0xf0 && b0 <= 0xf4 && i + 3 < n) {
      const b1 = bytes[i + 1], b2 = bytes[i + 2], b3 = bytes[i + 3];
      const ok1 = b0 === 0xf0 ? (b1 >= 0x90 && b1 <= 0xbf) : b0 === 0xf4 ? (b1 >= 0x80 && b1 <= 0x8f) : ((b1 & 0xc0) === 0x80);
      if (ok1 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) { i += 4; continue; }
    }
    return { valid: false, code: -17 };
  }

  let pos = 0;
  function skipWs() {
    while (pos < n) {
      const b = bytes[pos];
      if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) pos += 1;
      else break;
    }
  }
  function hex4(p) {
    if (p + 4 > n) return -1;
    let v = 0;
    for (let k = 0; k < 4; k += 1) {
      const c = bytes[p + k];
      let d;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else return -1;
      v = (v << 4) | d;
    }
    return v;
  }
  function scanStr() {
    if (bytes[pos] !== 0x22) return -14;
    let i = pos + 1;
    while (i < n) {
      const b = bytes[i];
      if (b === 0x22) { pos = i + 1; return 0; }
      if (b < 0x20) return -14;
      if (b === 0x5c) {
        i += 1;
        if (i >= n) return -14;
        const e = bytes[i];
        if (e === 0x22 || e === 0x5c || e === 0x2f || e === 0x62 || e === 0x66 || e === 0x6e || e === 0x72 || e === 0x74) {
          i += 1;
        } else if (e === 0x75) {
          const code = hex4(i + 1);
          if (code < 0) return -14;
          i += 5;
          if (code >= 0xdc00 && code <= 0xdfff) return -16;
          if (code >= 0xd800 && code <= 0xdbff) {
            if (i + 6 > n || bytes[i] !== 0x5c || bytes[i + 1] !== 0x75) return -16;
            const lo = hex4(i + 2);
            if (lo < 0xdc00 || lo > 0xdfff) return -16;
            i += 6;
          }
        } else {
          return -14;
        }
      } else {
        i += 1;
      }
    }
    return -14;
  }
  function scanNum() {
    let i = pos;
    if (bytes[i] === 0x2d) i += 1;
    if (i >= n) return -14;
    if (bytes[i] === 0x30) {
      i += 1;
      if (i < n && bytes[i] >= 0x30 && bytes[i] <= 0x39) return -14;
    } else if (bytes[i] >= 0x31 && bytes[i] <= 0x39) {
      i += 1;
      while (i < n && bytes[i] >= 0x30 && bytes[i] <= 0x39) i += 1;
    } else {
      return -14;
    }
    if (i < n && bytes[i] === 0x2e) {
      i += 1;
      if (i >= n || bytes[i] < 0x30 || bytes[i] > 0x39) return -14;
      while (i < n && bytes[i] >= 0x30 && bytes[i] <= 0x39) i += 1;
    }
    if (i < n && (bytes[i] === 0x65 || bytes[i] === 0x45)) {
      i += 1;
      if (i < n && (bytes[i] === 0x2b || bytes[i] === 0x2d)) i += 1;
      if (i >= n || bytes[i] < 0x30 || bytes[i] > 0x39) return -14;
      while (i < n && bytes[i] >= 0x30 && bytes[i] <= 0x39) i += 1;
    }
    pos = i;
    return 0;
  }

  skipWs();
  if (pos === n) return { valid: false, code: -14 };
  const stack = []; // 1 = object, 2 = array
  let expect = 0;   // 0 = value, 1 = key, 2 = afterValue

  while (true) {
    skipWs();
    if (expect === 0) {
      if (pos >= n) return { valid: false, code: -14 };
      const b = bytes[pos];
      if (b === 0x7b) {
        if (stack.length >= limit) return { valid: false, code: -15 };
        pos += 1;
        stack.push(1);
        skipWs();
        if (pos < n && bytes[pos] === 0x7d) { pos += 1; stack.pop(); expect = 2; }
        else expect = 1;
      } else if (b === 0x5b) {
        if (stack.length >= limit) return { valid: false, code: -15 };
        pos += 1;
        stack.push(2);
        skipWs();
        if (pos < n && bytes[pos] === 0x5d) { pos += 1; stack.pop(); expect = 2; }
        else expect = 0;
      } else if (b === 0x22) {
        const rc = scanStr();
        if (rc !== 0) return { valid: false, code: rc };
        expect = 2;
      } else if (b === 0x2d || (b >= 0x30 && b <= 0x39)) {
        const rc = scanNum();
        if (rc !== 0) return { valid: false, code: rc };
        expect = 2;
      } else if (b === 0x74 && bytes[pos + 1] === 0x72 && bytes[pos + 2] === 0x75 && bytes[pos + 3] === 0x65) {
        pos += 4; expect = 2;
      } else if (b === 0x66 && bytes[pos + 1] === 0x61 && bytes[pos + 2] === 0x6c && bytes[pos + 3] === 0x73 && bytes[pos + 4] === 0x65) {
        pos += 5; expect = 2;
      } else if (b === 0x6e && bytes[pos + 1] === 0x75 && bytes[pos + 2] === 0x6c && bytes[pos + 3] === 0x6c) {
        pos += 4; expect = 2;
      } else {
        return { valid: false, code: -14 };
      }
    } else if (expect === 1) {
      if (pos >= n || bytes[pos] !== 0x22) return { valid: false, code: -14 };
      const rc = scanStr();
      if (rc !== 0) return { valid: false, code: rc };
      skipWs();
      if (pos >= n || bytes[pos] !== 0x3a) return { valid: false, code: -14 };
      pos += 1;
      expect = 0;
    } else {
      if (stack.length === 0) break;
      const top = stack[stack.length - 1];
      if (pos >= n) return { valid: false, code: -14 };
      const b = bytes[pos];
      if (top === 2) {
        if (b === 0x2c) { pos += 1; expect = 0; }
        else if (b === 0x5d) { pos += 1; stack.pop(); }
        else return { valid: false, code: -14 };
      } else {
        if (b === 0x2c) { pos += 1; expect = 1; }
        else if (b === 0x7d) { pos += 1; stack.pop(); }
        else return { valid: false, code: -14 };
      }
    }
  }
  skipWs();
  if (pos !== n) return { valid: false, code: -18 };
  return { valid: true, code: 0 };
}

export function makeUtf8LogBuffer(targetBytes, seed = 20261208) {
  const rng = createRng(seed);
  const levels = ["INFO", "WARN", "ERROR", "DEBUG"];
  const svcs = ["api-gw", "auth", "ledger", "search", "edge", "worker"];
  const msgs = [
    "ok 请求处理完成 café 🚀",
    "cache_hit 数据命中 naïve",
    "retry 队列重试 résumé",
    "timeout 上游超时 日本語",
  ];
  const statuses = [200, 200, 200, 201, 204, 400, 404, 500, 502, 503];

  const templates = [];
  for (let i = 0; i < 1024; i += 1) {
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
    const lineBuf = templates[idx & 1023];
    idx += 1;
    if (pos + lineBuf.length <= targetBytes) {
      buf.set(lineBuf, pos);
      pos += lineBuf.length;
    } else {
      for (let k = pos; k < targetBytes - 1; k += 1) buf[k] = 0x20;
      buf[targetBytes - 1] = 0x0a;
      pos = targetBytes;
    }
  }
  return buf;
}

export function makeW3JsonBatches(numBatches = 400, batchSize = 200, seed = 20261208) {
  const rng = createRng(seed);
  const regions = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];
  const payloads = new Array(numBatches);
  let id = 0;
  for (let b = 0; b < numBatches; b += 1) {
    const batch = new Array(batchSize);
    for (let j = 0; j < batchSize; j += 1) {
      const r1 = rng.nextU32();
      const r2 = rng.nextU32();
      batch[j] = {
        id: id++,
        user_id: r1 & 0x3ffff,
        region: regions[r1 >>> 29],
        amount_cents: (r2 % 25000) + 100,
        active: (r2 & 3) !== 0,
        tier: r2 & 7,
      };
    }
    payloads[b] = Buffer.from(JSON.stringify(batch), "utf8");
  }
  return payloads;
}
