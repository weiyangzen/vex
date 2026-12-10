#!/usr/bin/env node
// Node v22 V8 JavaScript + Real WebAssembly 3-way semantic differential oracle (PLT-010).
// Compiles a genuine WebAssembly binary in-process and evaluates the identical 45 VuroCoreSem vectors.

function u64ToF64(u) {
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setBigUint64(0, u, true);
  return dv.getFloat64(0, true);
}

function f64ToU64(f) {
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setFloat64(0, f, true);
  return dv.getBigUint64(0, true);
}

// Build minimal valid WebAssembly 1.0 binary exporting:
//   0: masked_shift(y: i64, w: i64) -> i64        : y & (w - 1)
//   1: div_i64(a: i64, b: i64) -> i64              : i64.div_s(a, b) (traps on /0 or INT64_MIN/-1)
//   2: step_reduce_soa(dt, m0, v0, m1, v1, m2, v2: i64) -> i64
//      computes (v0 + m0*dt) + (v2 + m2*dt) in Wasm i64 wrapping arithmetic (row 1 inactive).
function encodeUleb(n) {
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function sec(id, body) {
  return [id, ...encodeUleb(body.length), ...body];
}

function strBytes(s) {
  const bs = [...Buffer.from(s, 'utf8')];
  return [...encodeUleb(bs.length), ...bs];
}

function buildWasmInstance() {
  const I64 = 0x7e;
  // Type section:
  // type 0: (i64, i64) -> i64
  // type 1: (i64, i64, i64, i64, i64, i64, i64) -> i64
  const typeSec = sec(1, [
    2,
    0x60, 2, I64, I64, 1, I64,
    0x60, 7, I64, I64, I64, I64, I64, I64, I64, 1, I64,
  ]);
  // Function section: 3 funcs -> types [0, 0, 1]
  const funcSec = sec(3, [3, 0, 0, 1]);
  // Export section:
  const expSec = sec(7, [
    3,
    ...strBytes('masked_shift'), 0x00, 0,
    ...strBytes('div_i64'), 0x00, 1,
    ...strBytes('step_reduce_soa'), 0x00, 2,
  ]);
  // Code section bodies:
  // f0: local.get 0, local.get 1, i64.const 1, i64.sub, i64.and, end
  const b0 = [0, 0x20, 0, 0x20, 1, 0x42, 1, 0x7d, 0x83, 0x0b];
  // f1: local.get 0, local.get 1, i64.div_s, end
  const b1 = [0, 0x20, 0, 0x20, 1, 0x7f, 0x0b];
  // f2: (v0 + m0*dt) + (v2 + m2*dt)
  // params: 0=dt, 1=m0, 2=v0, 3=m1, 4=v1, 5=m2, 6=v2
  const b2 = [
    0,
    0x20, 2, 0x20, 1, 0x20, 0, 0x7e, 0x7c, // v0 + m0*dt
    0x20, 6, 0x20, 5, 0x20, 0, 0x7e, 0x7c, // v2 + m2*dt
    0x7c,                                  // add
    0x0b,
  ];
  const codeSec = sec(10, [
    3,
    ...encodeUleb(b0.length), ...b0,
    ...encodeUleb(b1.length), ...b1,
    ...encodeUleb(b2.length), ...b2,
  ]);
  const bytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...expSec, ...codeSec,
  ]);
  return new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports;
}

const wasm = buildWasmInstance();

const d2iBits = [
  0x0000000000000000n, 0x8000000000000000n, 0x7FF8000000000000n,
  0x7FF0000000000000n, 0xFFF0000000000000n, 0x3FEFF7CED916872Bn,
  0xBFEFF7CED916872Bn, 0x4045733333333333n, 0xC045733333333333n,
  0x41E0000000000000n, 0x41F0000000100000n, 0xC1F0000000100000n,
  0x4415AF1D78B58C40n, 0xC415AF1D78B58C40n,
];

const clampBits = [
  0x7FF8000000000000n, 0x8000000000000000n, 0x0000000000000000n,
  0xFFF0000000000000n, 0x7FF0000000000000n, 0x3FE0000000000000n,
  0x3FF8000000000000n, 0x4004000000000000n, 0x400C000000000000n,
  0x406FD00000000000n, 0x406FF00000000000n,
];

const I64_MIN = -(1n << 63n);
const divPairs = [
  [42n, 7n], [-10n, 3n], [I64_MIN, 2n], [123n, 0n], [I64_MIN, -1n],
];

const shiftPairs = [
  [0n, 32n], [31n, 32n], [32n, 32n], [100n, 32n], [63n, 64n], [129n, 64n],
];

const fsemBits = [
  0x0000000000000000n, 0x8000000000000000n, 0x7FF8000000000000n,
  0x3FF8000000000000n, 0xFFF0000000000000n,
];

const soaCases = [
  [3n, 3n, 10n, 5n, 20n, 7n, 30n],
  [-4n, 100n, -500n, -99n, 12n, 1000n, 777n],
  [0n, 1n, -100n, 2n, 50n, 3n, 200n],
  [17n, 99999n, -42n, -7n, 0n, 123456n, 88888n],
];

const doubleToInt32 = d2iBits.map((b) => (u64ToF64(b) | 0));

const clampBuf = new Uint8ClampedArray(1);
const toUint8Clamp = clampBits.map((b) => {
  clampBuf[0] = u64ToF64(b);
  return clampBuf[0];
});

const checkedDivI64 = divPairs.map(([a, b]) => {
  try {
    const q = wasm.div_i64(a, b);
    return { status: 'ok', q: q.toString() };
  } catch (e) {
    if (b === 0n) return { status: 'div0', q: '0' };
    if (a === I64_MIN && b === -1n) return { status: 'ovf', q: '0' };
    throw e;
  }
});

const maskedShift = shiftPairs.map(([y, w]) => wasm.masked_shift(y, w).toString());

const floatSem = fsemBits.map((b) => {
  const x = u64ToF64(b);
  const is_nan = Number.isNaN(x);
  const eq_self = (x === x);
  const p0 = x + 0.0;
  const plus0_bits = is_nan ? 0x7FF8000000000000n : f64ToU64(p0);
  return { is_nan, eq_self, plus0_bits: plus0_bits.toString() };
});

const aosSoa = soaCases.map((c) => wasm.step_reduce_soa(...c).toString());

// Emit valid JSON with exact integer literals (no 53-bit float truncation for u64/i64).
const divJson = checkedDivI64.map((d) => `{"status":"${d.status}","q":${d.q}}`).join(',');
const fsemJson = floatSem.map((f) => `{"is_nan":${f.is_nan},"eq_self":${f.eq_self},"plus0_bits":${f.plus0_bits}}`).join(',');
const out = `{"backend":"node_v22_v8_wasm","doubleToInt32":[${doubleToInt32.join(',')}],"toUint8Clamp":[${toUint8Clamp.join(',')}],"checkedDivI64":[${divJson}],"maskedShift":[${maskedShift.join(',')}],"floatSem":[${fsemJson}],"aosSoa":[${aosSoa.join(',')}]}`;
process.stdout.write(out + '\n');
