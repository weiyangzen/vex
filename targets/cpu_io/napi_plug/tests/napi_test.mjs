#!/usr/bin/env node
/**
 * Comprehensive Live Node.js v22 + Bun 1.3 Safety, Hardening & Parity Test Suite
 * for `vuro_addon.node` (CIO-005).
 */

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import vuroEsm from "../dist/index.mjs";
import {
  cloneBodies,
  jsScanAndHash,
  jsStepBodies,
  jsValidateJsonStrict,
  makeBodiesData,
  makeUtf8LogBuffer,
  makeW3JsonBatches,
} from "./js_reference.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const addon = require(path.resolve(__dirname, "..", "vuro_addon.node"));

const runtimeTag = typeof Bun !== "undefined" ? `Bun ${Bun.version}` : `Node ${process.version}`;
let passed = 0;

function test(name, fn) {
  fn();
  passed += 1;
  console.log(`  [PASS] ${name}`);
}

console.log(`=== [CIO-005] Live Node-API v8 Safety & Parity Suite (${runtimeTag}, ${process.platform}/${process.arch}) ===`);

test("1. Addon loads via both CJS require('./vuro_addon.node') and ESM dist/index.mjs", () => {
  const info = addon.addonInfo();
  const esmInfo = vuroEsm.addonInfo();
  assert.equal(info.name, "vuro_addon");
  assert.equal(info.abiVersion, 8);
  assert.equal(info.hardeningLinked, true);
  assert.equal(info.zeroHashSentinel, 27n);
  assert.deepEqual(info, esmInfo);
  console.log(`         info: abi=v${info.abiVersion} host_napi=v${info.hostNapiVersion} simd=${info.simdIsa} arch=${info.arch}`);
});

test("2. stepBodiesZeroCopy bit-exact numeric parity (50,000 bodies x 40 steps)", () => {
  const N = 50_000;
  const STEPS = 40;
  const DT = 0.015625; // 1/64 exact IEEE-754 binary fraction
  const src = makeBodiesData(N, 42);
  const jsB = cloneBodies(src);
  const vuroB = cloneBodies(src);

  const jsKe = jsStepBodies(jsB.x, jsB.y, jsB.vx, jsB.vy, jsB.mass, DT, STEPS);
  const vuroKe = addon.stepBodiesZeroCopy(vuroB.x, vuroB.y, vuroB.vx, vuroB.vy, vuroB.mass, DT, STEPS);

  assert.ok(Number.isFinite(vuroKe) && vuroKe > 0, `invalid ke=${vuroKe}`);
  assert.ok(Object.is(vuroKe, jsKe), `KE mismatch: vuro=${vuroKe} js=${jsKe} diff=${Math.abs(vuroKe - jsKe)}`);

  for (let i = 0; i < N; i += 97) {
    assert.ok(Object.is(vuroB.x[i], jsB.x[i]), `x[${i}] diverged`);
    assert.ok(Object.is(vuroB.y[i], jsB.y[i]), `y[${i}] diverged`);
    assert.ok(Object.is(vuroB.vx[i], jsB.vx[i]), `vx[${i}] diverged`);
    assert.ok(Object.is(vuroB.vy[i], jsB.vy[i]), `vy[${i}] diverged`);
  }
});

test("3. stepBodiesZeroCopy edge lengths (0, 1, 7, 513), steps=0, and non-zero byteOffset subarrays", () => {
  for (const n of [0, 1, 7, 513]) {
    const src = makeBodiesData(n, 100 + n);
    const jsB = cloneBodies(src);
    const vuroB = cloneBodies(src);
    const jsKe = jsStepBodies(jsB.x, jsB.y, jsB.vx, jsB.vy, jsB.mass, 0.015625, 11);
    const vuroKe = addon.stepBodiesZeroCopy(vuroB.x, vuroB.y, vuroB.vx, vuroB.vy, vuroB.mass, 0.015625, 11);
    assert.ok(Object.is(vuroKe, jsKe), `n=${n} mismatch: ${vuroKe} vs ${jsKe}`);
    if (n > 0) {
      // Guards against small/FastTypedArray backing-store relocation stale pointers (V8 <=64B, Bun JSC).
      assert.ok(Object.is(vuroB.x[0], jsB.x[0]), `n=${n} in-place x[0] write lost!`);
      assert.ok(Object.is(vuroB.vy[n - 1], jsB.vy[n - 1]), `n=${n} in-place vy[last] write lost!`);
    }
  }

  // Zero-copy subarray views with non-zero byteOffset into disjoint ArrayBuffers.
  const src = makeBodiesData(64, 777);
  const jsB = {
    x: src.x.subarray(8, 40),
    y: src.y.subarray(8, 40),
    vx: src.vx.subarray(8, 40),
    vy: src.vy.subarray(8, 40),
    mass: src.mass.subarray(8, 40),
  };
  const copy = cloneBodies(src);
  const vuroB = {
    x: copy.x.subarray(8, 40),
    y: copy.y.subarray(8, 40),
    vx: copy.vx.subarray(8, 40),
    vy: copy.vy.subarray(8, 40),
    mass: copy.mass.subarray(8, 40),
  };
  assert.equal(vuroB.x.byteOffset, 64);
  const jsKe = jsStepBodies(jsB.x, jsB.y, jsB.vx, jsB.vy, jsB.mass, 0.015625, 15);
  const vuroKe = addon.stepBodiesZeroCopy(vuroB.x, vuroB.y, vuroB.vx, vuroB.vy, vuroB.mass, 0.015625, 15);
  assert.ok(Object.is(vuroKe, jsKe));
  // Ensure untouched prefix/suffix outside subarray were NOT mutated.
  for (let i = 0; i < 8; i += 1) assert.equal(copy.x[i], src.x[i]);
  for (let i = 40; i < 64; i += 1) assert.equal(copy.x[i], src.x[i]);
});

test("4. scanAndHashZeroCopy exact parity on multi-MB UTF-8 + SipHash-1-3 + invalid UTF-8 detection", () => {
  const buf = makeUtf8LogBuffer(2 * 1024 * 1024, 999);
  const k0 = 0x0706050403020100n;
  const k1 = 0x0f0e0d0c0b0a0908n;

  const jsRes = jsScanAndHash(buf, k0, k1);
  const vuroRes = addon.scanAndHashZeroCopy(buf, k0, k1);
  assert.deepEqual(vuroRes, jsRes);
  assert.equal(vuroRes.validUtf8, true);
  assert.equal(vuroRes.bytes, 2 * 1024 * 1024);
  assert.notEqual(vuroRes.hash, 0n);

  // Seed isolation & zero-copy subarray slicing
  const slice = buf.subarray(13, 4096 + 13);
  const s1 = addon.scanAndHashZeroCopy(slice, 1n, 2n);
  const s2 = addon.scanAndHashZeroCopy(slice, 3n, 4n);
  assert.notEqual(s1.hash, s2.hash);
  assert.deepEqual(s1, jsScanAndHash(slice, 1n, 2n));

  // Empty buffer & small Buffer
  const empty = addon.scanAndHashZeroCopy(new Uint8Array(0), 0n, 0n);
  assert.deepEqual(empty, jsScanAndHash(new Uint8Array(0), 0n, 0n));

  // Strict RFC 3629 UTF-8 rejection cases (overlong, surrogate, out-of-range, stray continuation, truncated)
  const badSamples = [
    { name: "stray continuation", bytes: new Uint8Array([0x61, 0x80, 0x0a]) },
    { name: "overlong 2-byte", bytes: new Uint8Array([0xc0, 0xaf]) },
    { name: "overlong 3-byte", bytes: new Uint8Array([0xe0, 0x80, 0xaf]) },
    { name: "UTF-16 surrogate U+D800", bytes: new Uint8Array([0xed, 0xa0, 0x80]) },
    { name: "above U+10FFFF", bytes: new Uint8Array([0xf4, 0x90, 0x80, 0x80]) },
    { name: "truncated 4-byte", bytes: new Uint8Array([0xf0, 0x9f, 0x9a]) },
  ];
  for (const s of badSamples) {
    const r = addon.scanAndHashZeroCopy(s.bytes, k0, k1);
    const jr = jsScanAndHash(s.bytes, k0, k1);
    assert.equal(r.validUtf8, false, `${s.name} must be rejected`);
    assert.deepEqual(r, jr, `${s.name} mismatch vs JS ref`);
  }
});

test("5. validateJsonHardenedZeroCopy strict RFC 8259 & DoS defeat (10,000-deep nesting, surrogates, controls)", () => {
  const validPayloads = [
    Buffer.from('{"emoji":"\\uD83D\\uDE00","esc":"\\"\\\\\\/\\b\\f\\n\\r\\t","nums":[0,-0,123,0.5,-1e+10,true,false,null]}', "utf8"),
    ...makeW3JsonBatches(10, 50, 123),
  ];
  for (const p of validPayloads) {
    const r = addon.validateJsonHardenedZeroCopy(p, 128);
    assert.equal(r.valid, true);
    assert.equal(r.code, 0);
    assert.equal(r.errorName, "OK");
    assert.equal(jsValidateJsonStrict(p, 128).valid, true);
  }

  // 10,000-deep nesting DoS -> rejected at default maxDepth=128, accepted iteratively at maxDepth=10000
  const deepArr = Buffer.from("[".repeat(10_000) + "]".repeat(10_000), "ascii");
  const deepRej = addon.validateJsonHardenedZeroCopy(deepArr, 128);
  assert.equal(deepRej.valid, false);
  assert.equal(deepRej.code, -15);
  assert.equal(deepRej.errorName, "JSON_MAX_DEPTH");

  const deepOk = addon.validateJsonHardenedZeroCopy(deepArr, 10_000);
  assert.equal(deepOk.valid, true);
  assert.equal(deepOk.code, 0);

  // Adversarial malformed payloads
  const attacks = [
    { name: "lone high surrogate", buf: Buffer.from('"\\uD800"', "utf8"), code: -16 },
    { name: "lone low surrogate", buf: Buffer.from('"\\uDFFF"', "utf8"), code: -16 },
    { name: "broken surrogate pair", buf: Buffer.from('"\\uD83D\\u0041"', "utf8"), code: -16 },
    { name: "raw control \\x01", buf: Buffer.from([0x22, 0x01, 0x22]), code: -14 },
    { name: "raw NUL \\x00", buf: Buffer.from([0x22, 0x00, 0x22]), code: -14 },
    { name: "leading zero 007", buf: Buffer.from("007", "utf8"), code: -14 },
    { name: "leading zero -01", buf: Buffer.from("-01", "utf8"), code: -14 },
    { name: "illegal escape \\x41", buf: Buffer.from('"\\x41"', "utf8"), code: -14 },
    { name: "trailing comma", buf: Buffer.from("[1,]", "utf8"), code: -14 },
    { name: "trailing garbage", buf: Buffer.from("{} []", "utf8"), code: -18 },
    { name: "invalid UTF-8 0xFF", buf: Buffer.from([0x22, 0xff, 0x22]), code: -17 },
  ];
  for (const atk of attacks) {
    const r = addon.validateJsonHardenedZeroCopy(atk.buf, 128);
    const jr = jsValidateJsonStrict(atk.buf, 128);
    assert.equal(r.valid, false, `${atk.name} must fail`);
    assert.equal(r.code, atk.code, `${atk.name}: expected code ${atk.code}, got ${r.code}`);
    assert.equal(jr.code, atk.code, `${atk.name}: JS ref expected ${atk.code}, got ${jr.code}`);
  }

  const batchRes = addon.validateJsonBatchZeroCopy([validPayloads[0], deepArr, validPayloads[1]], 128);
  assert.equal(batchRes.total, 3);
  assert.equal(batchRes.validCount, 2);
  assert.equal(batchRes.invalidCount, 1);
  assert.equal(batchRes.firstErrorCode, -15);
});

test("6. ADVERSARIAL: Detached ArrayBuffer via structuredClone transfer rejected with ZERO segfault (G05)", () => {
  const ab1 = new ArrayBuffer(64);
  const ta1 = new Float64Array(ab1);
  const transferred1 = structuredClone(ab1, { transfer: [ab1] });
  assert.equal(transferred1.byteLength, 64);

  const okArr = new Float64Array(8);
  assert.throws(
    () => addon.stepBodiesZeroCopy(ta1, new Float64Array(8), new Float64Array(8), new Float64Array(8), okArr, 0.015625, 1),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_DETACHED_BUFFER"
  );

  const ab2 = new ArrayBuffer(32);
  const u8 = new Uint8Array(ab2);
  structuredClone(ab2, { transfer: [ab2] });
  assert.throws(
    () => addon.scanAndHashZeroCopy(u8, 0n, 0n),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_DETACHED_BUFFER"
  );
  assert.throws(
    () => addon.validateJsonHardenedZeroCopy(u8, 128),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_DETACHED_BUFFER"
  );

  const insp = addon.inspectBufferGuard(u8);
  assert.equal(insp.liveBuffer.isDetached, true);
  assert.equal(insp.liveBuffer.validationCode, -8); // VURO_ERR_DETACHED
  assert.equal(insp.liveBuffer.validationName, "DETACHED");
});

test("7. ADVERSARIAL: SharedArrayBuffer rejected on non-atomic paths; atomic-only lease proven (G05)", () => {
  const sab = new SharedArrayBuffer(64);
  const sabF64 = new Float64Array(sab);
  const sabU8 = new Uint8Array(sab);

  assert.throws(
    () => addon.stepBodiesZeroCopy(sabF64, new Float64Array(8), new Float64Array(8), new Float64Array(8), new Float64Array(8), 0.015625, 1),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_SHARED_REQUIRES_ATOMIC"
  );
  assert.throws(
    () => addon.scanAndHashZeroCopy(sabU8, 0n, 0n),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_SHARED_REQUIRES_ATOMIC"
  );
  assert.throws(
    () => addon.validateJsonHardenedZeroCopy(sabU8, 128),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_SHARED_REQUIRES_ATOMIC"
  );

  const insp = addon.inspectBufferGuard(sabF64, { sharedOffset: 6, sharedValue: 0xab });
  assert.equal(insp.liveBuffer.isShared, true);
  assert.equal(insp.liveBuffer.validationCode, -11); // VURO_ERR_SHARED_REQUIRES_ATOMIC
  assert.equal(insp.leaseProof.sharedDetachCode, -11);
  assert.equal(insp.leaseProof.sharedBadOrderCode, -2); // Acquire invalid for atomic store
  assert.equal(insp.leaseProof.sharedAtomicStoreCode, 0);
  assert.equal(insp.leaseProof.sharedAtomicLoadCode, 0);
  assert.equal(insp.leaseProof.sharedAtomicLoaded, 0xab);
});

test("8. ADVERSARIAL: Aliased buffers, mismatched lengths, bad types, non-finite dt & VuroStackGuard interrupt", () => {
  const a = new Float64Array(16);
  const b = new Float64Array(16);
  const c = new Float64Array(16);
  const d = new Float64Array(16);
  const m = new Float64Array(16).fill(1.0);

  // Same buffer passed twice -> rejected before `restrict` kernel
  assert.throws(
    () => addon.stepBodiesZeroCopy(a, a, c, d, m, 0.015625, 1),
    (err) => err instanceof RangeError && err.code === "ERR_VURO_ALIASED_BUFFERS"
  );

  // Partially overlapping subarrays of the same ArrayBuffer -> rejected!
  const sharedAb = new ArrayBuffer(256);
  const v1 = new Float64Array(sharedAb, 0, 16);
  const v2 = new Float64Array(sharedAb, 64, 16); // overlaps bytes [64..128)
  assert.throws(
    () => addon.stepBodiesZeroCopy(v1, v2, c, d, m, 0.015625, 1),
    (err) => err instanceof RangeError && err.code === "ERR_VURO_ALIASED_BUFFERS"
  );

  // Mismatched lengths
  assert.throws(
    () => addon.stepBodiesZeroCopy(a, new Float64Array(15), c, d, m, 0.015625, 1),
    (err) => err instanceof RangeError && err.code === "ERR_VURO_LENGTH_MISMATCH"
  );

  // Wrong TypedArray type
  assert.throws(
    () => addon.stepBodiesZeroCopy(new Int32Array(16), b, c, d, m, 0.015625, 1),
    (err) => err instanceof TypeError && err.code === "ERR_VURO_TYPE_MISMATCH"
  );

  // Non-finite dt and negative steps
  assert.throws(() => addon.stepBodiesZeroCopy(a, b, c, d, m, Number.NaN, 1), TypeError);
  assert.throws(() => addon.stepBodiesZeroCopy(a, b, c, d, m, Number.POSITIVE_INFINITY, 1), TypeError);
  assert.throws(() => addon.stepBodiesZeroCopy(a, b, c, d, m, 0.015625, -1), RangeError);

  // Live VuroStackGuard cooperative watchdog & terminate interrupts
  assert.throws(
    () => addon.stepBodiesZeroCopy(a, b, c, d, m, 0.015625, 10, { triggerWatchdog: true }),
    (err) => err.code === "ERR_VURO_WATCHDOG_TIMEOUT"
  );
  assert.throws(
    () => addon.stepBodiesZeroCopy(a, b, c, d, m, 0.015625, 10, { triggerTerminate: true }),
    (err) => err.code === "ERR_VURO_TERMINATED"
  );
});

test("9. inspectBufferGuard: VuroBufferLease LeaseBusy, Wasm 64KiB grow, 12-width TypedArray & G08 total numerics", () => {
  const ta = new Float64Array(4); // 32 bytes (<= 64B small on-heap threshold)
  const res = addon.inspectBufferGuard(ta);

  assert.equal(res.liveBuffer.isTypedArray, true);
  assert.equal(res.liveBuffer.onHeapSmall, true);
  assert.equal(res.liveBuffer.validatedByteLength, 32);
  assert.equal(res.liveBuffer.validationCode, 0);

  // VuroBufferLease state machine
  assert.equal(res.leaseProof.acquireCode, 0);
  assert.equal(res.leaseProof.statePinned, 1); // VURO_BUF_PINNED
  assert.equal(res.leaseProof.detachWhileLeasedCode, -7); // VURO_ERR_LEASE_BUSY
  assert.equal(res.leaseProof.releaseCode, 0);
  assert.equal(res.leaseProof.detachAfterReleaseCode, 0);
  assert.equal(res.leaseProof.detachedEpoch, 1);
  assert.equal(res.leaseProof.stateDetached, 2); // VURO_BUF_DETACHED
  assert.equal(res.leaseProof.acquireAfterDetachCode, -8); // VURO_ERR_DETACHED

  // Wasm memory 64 KiB page growth & lease exclusion (G13)
  assert.equal(res.leaseProof.wasmGrowBusyCode, -7);
  assert.equal(res.leaseProof.wasmGrowOkCode, 0);
  assert.equal(res.leaseProof.wasmOldPages, 1);
  assert.equal(res.leaseProof.wasmBytesAfterGrow, 3 * 65536);
  assert.equal(res.leaseProof.wasmEpochAfterGrow, 1);
  assert.equal(res.leaseProof.wasmGrowLimitCode, -13); // VURO_ERR_WASM_PAGE_LIMIT

  // 12-width TypedArray validation (G07)
  assert.equal(res.typedArray12.all12WidthsVerified, true);
  assert.equal(res.typedArray12.unalignedCode, -10); // VURO_ERR_UNALIGNED
  assert.equal(res.typedArray12.oobCode, -9);        // VURO_ERR_OUT_OF_BOUNDS
  assert.equal(res.typedArray12.overflowCode, -3);   // VURO_ERR_OVERFLOW

  // VuroStackGuard effect lattice (G03/G06)
  assert.equal(res.stackGuard.continueAction, 0);
  assert.equal(res.stackGuard.stackOverflowAction, 1);
  assert.equal(res.stackGuard.watchdogMaskedAtTerminateOnly, 0);
  assert.equal(res.stackGuard.watchdogHitAction, 3);
  assert.equal(res.stackGuard.terminateAction, 2);
  assert.equal(res.stackGuard.restoredLimitMatches, true);

  // Total UB-free numerics edge suite live across N-API (G08)
  const cases = [
    { doubleVal: Number.NaN, i32: 0, u32: 0, clampVal: Number.NaN, cl: 0, f16Val: -0.0, f16: 0x8000, divA: -(1n << 63n), divB: -1n, drc: -3 },
    { doubleVal: Number.POSITIVE_INFINITY, i32: 0, u32: 0, clampVal: Number.POSITIVE_INFINITY, cl: 255, f16Val: 65504.0, f16: 0x7bff, divA: 10n, divB: 0n, drc: -4 },
    { doubleVal: 2147483648.0, i32: -2147483648, u32: 2147483648, clampVal: 0.5, cl: 0, f16Val: 65520.0, f16: 0x7c00, divA: -10n, divB: 3n, drc: 0, q: -3n, r: -1n },
    { doubleVal: 4294967297.0, i32: 1, u32: 1, clampVal: 1.5, cl: 2, f16Val: 1.0 + 2 ** -11, f16: 0x3c00, divA: 42n, divB: 6n, drc: 0, q: 7n, r: 0n },
    { doubleVal: 1e20, i32: 1661992960, u32: 1661992960, clampVal: 2.5, cl: 2, f16Val: 1.0 + 3 * 2 ** -11, f16: 0x3c02, divA: -42n, divB: 5n, drc: 0, q: -8n, r: -2n },
    { doubleVal: -1.9, i32: -1, u32: 4294967295, clampVal: 3.5, cl: 4, f16Val: 1.0, f16: 0x3c00, divA: 0n, divB: 1n, drc: 0, q: 0n, r: 0n },
  ];
  for (const tc of cases) {
    const r = addon.inspectBufferGuard(ta, {
      numerics: { doubleVal: tc.doubleVal, clampVal: tc.clampVal, f16Val: tc.f16Val, divA: tc.divA, divB: tc.divB },
    }).numerics;
    assert.equal(r.doubleToI32, tc.i32);
    assert.equal(r.doubleToU32, tc.u32);
    assert.equal(r.toUint8Clamp, tc.cl);
    assert.equal(r.f64ToF16Bits, tc.f16);
    assert.equal(r.checkedDivCode, tc.drc);
    if (tc.drc === 0) {
      assert.equal(r.checkedDivQuot, tc.q);
      assert.equal(r.checkedRemVal, tc.r);
    }
  }
});

console.log(`=== [CIO-005] ALL ${passed} LIVE TESTS PASSED (${runtimeTag}) ===`);
