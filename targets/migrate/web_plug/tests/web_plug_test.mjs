#!/usr/bin/env node
// Live V8 WebAssembly Verification & Paired ABBA/BAAB Benchmark Harness for MIG-004 (`vuro-web`).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';

function parseArgs(argv) {
  const out = { mode: 'verify', trials: 7 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--verify') out.mode = 'verify';
    else if (a === '--bench') out.mode = 'bench';
    else if (a === '--dist') out.dist = argv[++i];
    else if (a === '--bindgen-dir') out.bindgenDir = argv[++i];
    else if (a === '--vuro-web-bin') out.vuroWebBin = argv[++i];
    else if (a === '--out') out.out = argv[++i];
    else if (a === '--trials') out.trials = Number(argv[++i]);
    else throw new Error(`unknown argument: ${a}`);
  }
  return out;
}

class SplitMix32 {
  constructor(seed) { this.state = seed >>> 0; }
  nextU32() {
    this.state = (this.state + 0x9e3779b9) >>> 0;
    let z = this.state;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    return (z ^ (z >>> 16)) >>> 0;
  }
  nextFloat() { return (this.nextU32() >>> 8) * (1.0 / 16777216.0); }
}

const CRC32_TABLE = Uint32Array.from({ length: 256 }, (_, i) => {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  return c >>> 0;
});

function crc32Bytes(u8) {
  let crc = 0xffffffff;
  for (let i = 0; i < u8.length; i++) crc = CRC32_TABLE[(crc ^ u8[i]) & 0xff] ^ (crc >>> 8);
  return (~crc) >>> 0;
}

function readUleb(bytes, pos) {
  let res = 0, shift = 0;
  while (true) {
    const b = bytes[pos.p++];
    res |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return res >>> 0;
    shift += 7;
  }
}

function parseNameCustomSection(buf) {
  const bytes = new Uint8Array(buf), pos = { p: 0 }, dec = new TextDecoder();
  const parsed = { moduleName: null, funcNames: new Map(), localNameCount: 0 };
  while (pos.p < bytes.length) {
    const subId = bytes[pos.p++];
    const subLen = readUleb(bytes, pos);
    const subEnd = pos.p + subLen;
    if (subId === 0) {
      const n = readUleb(bytes, pos);
      parsed.moduleName = dec.decode(bytes.subarray(pos.p, pos.p + n));
    } else if (subId === 1) {
      for (let i = 0, cnt = readUleb(bytes, pos); i < cnt; i++) {
        const fi = readUleb(bytes, pos), n = readUleb(bytes, pos);
        parsed.funcNames.set(fi, dec.decode(bytes.subarray(pos.p, pos.p + n)));
        pos.p += n;
      }
    } else if (subId === 2) {
      for (let i = 0, fc = readUleb(bytes, pos); i < fc; i++) {
        readUleb(bytes, pos);
        const lc = readUleb(bytes, pos);
        parsed.localNameCount += lc;
        for (let j = 0; j < lc; j++) { readUleb(bytes, pos); const ln = readUleb(bytes, pos); pos.p += ln; }
      }
    }
    pos.p = subEnd;
  }
  return parsed;
}

function seedBodyColumns(a, m, px, py, pz, vx, vy, vz, count, seed = 1337) {
  const rng = new SplitMix32(seed);
  for (let i = 0; i < count; i++) {
    a[i] = (rng.nextU32() & 3) !== 0 ? 1 : 0;
    m[i] = 0.5 + rng.nextFloat() * 9.5;
    px[i] = (rng.nextFloat() - 0.5) * 200.0; py[i] = (rng.nextFloat() - 0.5) * 200.0; pz[i] = (rng.nextFloat() - 0.5) * 200.0;
    vx[i] = (rng.nextFloat() - 0.5) * 20.0;  vy[i] = (rng.nextFloat() - 0.5) * 20.0;  vz[i] = (rng.nextFloat() - 0.5) * 20.0;
  }
}

function jsStepBodiesSoa(a, m, px, py, pz, vx, vy, vz, count, dt, steps) {
  const drag = 0.99609375, gyDt = -9.8125 * dt;
  for (let s = 0; s < steps; s++) {
    for (let i = 0; i < count; i++) {
      if (a[i] !== 0) {
        const nvx = vx[i] * drag, nvy = (vy[i] + gyDt) * drag, nvz = vz[i] * drag;
        vx[i] = nvx; vy[i] = nvy; vz[i] = nvz;
        px[i] += nvx * dt; py[i] += nvy * dt; pz[i] += nvz * dt;
      }
    }
  }
  let ke = 0.0, pos = 0.0;
  for (let i = 0; i < count; i++) {
    pos += (px[i] + py[i]) + pz[i];
    if (a[i] !== 0) {
      const x = vx[i], y = vy[i], z = vz[i];
      ke += (0.5 * m[i]) * ((x * x + y * y) + z * z);
    }
  }
  return ke + 0.001 * pos;
}

function makeJsBodyObjects(count, seed = 1337) {
  const rng = new SplitMix32(seed), arr = new Array(count);
  for (let i = 0; i < count; i++) {
    arr[i] = {
      active: (rng.nextU32() & 3) !== 0, mass: 0.5 + rng.nextFloat() * 9.5,
      px: (rng.nextFloat() - 0.5) * 200.0, py: (rng.nextFloat() - 0.5) * 200.0, pz: (rng.nextFloat() - 0.5) * 200.0,
      vx: (rng.nextFloat() - 0.5) * 20.0,  vy: (rng.nextFloat() - 0.5) * 20.0,  vz: (rng.nextFloat() - 0.5) * 20.0,
    };
  }
  return arr;
}

function jsStepBodiesObjects(bodies, dt, steps) {
  const drag = 0.99609375, gyDt = -9.8125 * dt, n = bodies.length;
  for (let s = 0; s < steps; s++) {
    for (let i = 0; i < n; i++) {
      const b = bodies[i];
      if (b.active) {
        b.vx *= drag; b.vy = (b.vy + gyDt) * drag; b.vz *= drag;
        b.px += b.vx * dt; b.py += b.vy * dt; b.pz += b.vz * dt;
      }
    }
  }
  let ke = 0.0, pos = 0.0;
  for (let i = 0; i < n; i++) {
    const b = bodies[i];
    pos += (b.px + b.py) + b.pz;
    if (b.active) ke += (0.5 * b.mass) * ((b.vx * b.vx + b.vy * b.vy) + b.vz * b.vz);
  }
  return ke + 0.001 * pos;
}

function seedDeterministicScene(cols, nodeCount) {
  const rng = new SplitMix32(0x5eed1004);
  for (let i = 0; i < nodeCount; i++) {
    cols.parent[i] = i === 0 ? -1 : (i <= 16 ? 0 : ((i - 1) >> 2));
    const r0 = rng.nextU32(), r1 = rng.nextU32();
    cols.x[i] = Math.fround((r0 & 0x3ff) * 0.5); cols.y[i] = Math.fround(((r0 >>> 10) & 0x3ff) * 0.5);
    cols.w[i] = Math.fround(32.0 + (r1 & 0xff)); cols.h[i] = Math.fround(16.0 + ((r1 >>> 8) & 0xff));
    cols.dirty[i] = 0; cols.styleFlags[i] = (r1 >>> 16) & 0xff;
    cols.textHash[i] = (0x811c9dc5 ^ Math.imul(i, 2654435761)) >>> 0; cols.zIndex[i] = i % 32;
  }
  for (let idx = 1; idx < Math.min(nodeCount, 17); idx += 3) cols.dirty[idx] = (idx % 2 === 0) ? 3 : 5;
}

function makeJsSceneObjects(nodeCount) {
  const rng = new SplitMix32(0x5eed1004), nodes = new Array(nodeCount);
  for (let i = 0; i < nodeCount; i++) {
    const r0 = rng.nextU32(), r1 = rng.nextU32();
    nodes[i] = {
      parent: i === 0 ? -1 : (i <= 16 ? 0 : ((i - 1) >> 2)),
      x: Math.fround((r0 & 0x3ff) * 0.5), y: Math.fround(((r0 >>> 10) & 0x3ff) * 0.5),
      w: Math.fround(32.0 + (r1 & 0xff)), h: Math.fround(16.0 + ((r1 >>> 8) & 0xff)),
      dirty: 0, styleFlags: (r1 >>> 16) & 0xff,
      textHash: (0x811c9dc5 ^ Math.imul(i, 2654435761)) >>> 0, zIndex: i % 32,
    };
  }
  for (let idx = 1; idx < Math.min(nodeCount, 17); idx += 3) nodes[idx].dirty = (idx % 2 === 0) ? 3 : 5;
  return nodes;
}

function jsReactiveSceneTickObjects(nodes, dirtyMask, dx, dy) {
  const cm = dirtyMask & 0x7fffffff, fdx = Math.fround(dx), fdy = Math.fround(dy);
  const dxq = Math.fround(fdx * 0.25), dyq = Math.fround(fdy * 0.25), patches = [];
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i];
    let d = node.dirty & 0x7fffffff;
    const p = node.parent;
    if (p >= 0 && p < i && ((nodes[p].dirty & 0x80000000) !== 0)) d |= cm;
    if ((d & cm) !== 0) {
      node.x = Math.fround(node.x + fdx); node.y = Math.fround(node.y + fdy);
      if ((d & 2) !== 0) { node.w = Math.fround(node.w + dxq); node.h = Math.fround(node.h + dyq); }
      const sf = (node.styleFlags ^ 1) >>> 0, th = (Math.imul(node.textHash, 16777619) ^ i) >>> 0;
      node.styleFlags = sf; node.textHash = th;
      patches.push({ idx: i, x: node.x, y: node.y, packed: (sf ^ th) >>> 0 });
      node.dirty = ((d & ~cm) | 0x80000000) >>> 0;
    } else node.dirty = d >>> 0;
  }
  return patches;
}

function jsReactiveSceneTickSoa(cols, nodeCount, dirtyMask, dx, dy) {
  const cm = dirtyMask & 0x7fffffff, fdx = Math.fround(dx), fdy = Math.fround(dy);
  const dxq = Math.fround(fdx * 0.25), dyq = Math.fround(fdy * 0.25);
  const f32 = new Float32Array(2), u32 = new Uint32Array(f32.buffer);
  let pcnt = 0;
  for (let i = 0; i < nodeCount; i++) {
    let d = cols.dirty[i] & 0x7fffffff;
    const p = cols.parent[i];
    if (p >= 0 && p < i && ((cols.dirty[p] & 0x80000000) !== 0)) d |= cm;
    if ((d & cm) !== 0) {
      const nx = Math.fround(cols.x[i] + fdx), ny = Math.fround(cols.y[i] + fdy);
      cols.x[i] = nx; cols.y[i] = ny;
      if ((d & 2) !== 0) { cols.w[i] = Math.fround(cols.w[i] + dxq); cols.h[i] = Math.fround(cols.h[i] + dyq); }
      const sf = (cols.styleFlags[i] ^ 1) >>> 0, th = (Math.imul(cols.textHash[i], 16777619) ^ i) >>> 0;
      cols.styleFlags[i] = sf; cols.textHash[i] = th;
      f32[0] = nx; f32[1] = ny;
      const po = pcnt * 4;
      cols.patchOut[po] = i; cols.patchOut[po + 1] = u32[0]; cols.patchOut[po + 2] = u32[1]; cols.patchOut[po + 3] = (sf ^ th) >>> 0;
      pcnt++; cols.dirty[i] = ((d & ~cm) | 0x80000000) >>> 0;
    } else cols.dirty[i] = d >>> 0;
  }
  return pcnt;
}

async function runVerify(args) {
  assert(args.dist, '--verify requires --dist <dir>');
  const bundleMod = await import(pathToFileURL(path.join(args.dist, 'bundle.mjs')).href);
  const vuro = await bundleMod.instantiateVuroWeb();

  // 1. Custom `name` section check (G13)
  assert.equal(vuro.hasNameSection, true);
  const rawSec = WebAssembly.Module.customSections(vuro.module, 'name');
  assert.equal(rawSec.length, 1);
  const parsedName = parseNameCustomSection(rawSec[0]);
  assert.equal(parsedName.moduleName, 'vuro_web_kernel');
  const expFuncs = ['step_bodies_soa', 'reactive_scene_tick', 'sum_u8_checksum', 'grow_memory', 'memory_pages'];
  expFuncs.forEach((fn, i) => assert.equal(parsedName.funcNames.get(i), fn));
  assert(parsedName.localNameCount >= 10);

  // 2. Exact parity: step_bodies_soa + sum_u8_checksum
  const bodyCount = 20_000, dt = 0.015625, steps = 20;
  const wb = vuro.bindBodySoa(64, bodyCount);
  seedBodyColumns(wb.active.view, wb.mass.view, wb.px.view, wb.py.view, wb.pz.view, wb.vx.view, wb.vy.view, wb.vz.view, bodyCount, 1337);
  const jb = [new Uint8Array(bodyCount), ...Array.from({ length: 7 }, () => new Float64Array(bodyCount))];
  seedBodyColumns(jb[0], jb[1], jb[2], jb[3], jb[4], jb[5], jb[6], jb[7], bodyCount, 1337);
  const wE = vuro.stepBodiesSoa(64, bodyCount, dt, steps);
  const jE = jsStepBodiesSoa(jb[0], jb[1], jb[2], jb[3], jb[4], jb[5], jb[6], jb[7], bodyCount, dt, steps);
  const relErr = Math.abs(wE - jE) / Math.max(1.0, Math.abs(jE));
  assert(Number.isFinite(wE) && relErr <= 1e-12, `step_bodies_soa mismatch: relErr=${relErr}`);

  const testLen = 16387, bv = vuro.guard.createEpochView('u8', 64, testLen);
  let jsSum = 0;
  for (let i = 0; i < testLen; i++) { const v = (i * 37 + 13) & 0xff; bv.view[i] = v; jsSum = (jsSum + v) >>> 0; }
  assert.equal(vuro.sumU8Checksum(64, testLen), jsSum);

  // 3. Bit-exact 10,000-node reactive_scene_tick (--target web Wasm vs --target native C-ABI)
  const nodeCount = 10_000, ws = vuro.bindSceneSoa(64, nodeCount);
  seedDeterministicScene({
    parent: ws.parent.view, x: ws.x.view, y: ws.y.view, w: ws.w.view, h: ws.h.view,
    dirty: ws.dirty.view, styleFlags: ws.styleFlags.view, textHash: ws.textHash.view, zIndex: ws.zIndex.view,
  }, nodeCount);
  const wPatches = vuro.reactiveSceneTick(64, nodeCount, 15, 1.5, -0.75);
  const memU8 = new Uint8Array(vuro.memory.buffer), lay = ws.layout, cb = nodeCount * 4;
  const webDigest = {
    patch_count: wPatches,
    patch_crc32: crc32Bytes(memU8.subarray(lay.offPatch, lay.offPatch + wPatches * 16)),
    x_crc32: crc32Bytes(memU8.subarray(lay.offX, lay.offX + cb)),
    y_crc32: crc32Bytes(memU8.subarray(lay.offY, lay.offY + cb)),
    w_crc32: crc32Bytes(memU8.subarray(lay.offW, lay.offW + cb)),
    h_crc32: crc32Bytes(memU8.subarray(lay.offH, lay.offH + cb)),
    style_crc32: crc32Bytes(memU8.subarray(lay.offStyle, lay.offStyle + cb)),
    text_crc32: crc32Bytes(memU8.subarray(lay.offText, lay.offText + cb)),
    first_patches: Array.from({ length: Math.min(16, wPatches) }, (_, p) => [
      ws.patchOut.view[p * 4], ws.patchOut.view[p * 4 + 1], ws.patchOut.view[p * 4 + 2], ws.patchOut.view[p * 4 + 3],
    ]),
  };
  let nativeChecked = false;
  if (args.vuroWebBin) {
    const nat = JSON.parse(execFileSync(args.vuroWebBin, ['native-parity', '--nodes', String(nodeCount), '--dirty-mask', '15', '--dx', '1.5', '--dy', '-0.75'], { encoding: 'utf8' }));
    for (const k of ['patch_count', 'patch_crc32', 'x_crc32', 'y_crc32', 'w_crc32', 'h_crc32', 'style_crc32', 'text_crc32']) {
      assert.equal(webDigest[k], nat[k], `web vs native mismatch on ${k}`);
    }
    assert.deepEqual(webDigest.first_patches, nat.first_patches);
    nativeChecked = true;
  }

  // 4. Real memory.grow(4) + guest grow_memory(2) + G05/G07/G13 guards
  const pin = vuro.guard.acquireLease('u32', 0, 8);
  pin.view[0] = 0xdeadbeef;
  assert.throws(() => vuro.guard.grow(4), /WasmMemoryGrowBlockedByActiveLease/);
  pin.release();

  const ev = vuro.guard.createEpochView('u32', 0, 8);
  assert.equal(ev.view[0], 0xdeadbeef);
  const ep0 = vuro.guard.epoch, pg0 = vuro.memoryPages();
  vuro.guard.grow(4);
  assert.equal(vuro.memoryPages(), pg0 + 4);
  assert.equal(vuro.guard.epoch, ep0 + 1);
  assert.throws(() => ev.view, /WasmMemoryEpochStale/);
  assert.equal(ev.reacquire()[0], 0xdeadbeef);

  assert.equal(vuro.growMemory(2), pg0 + 4);
  assert.equal(vuro.memoryPages(), pg0 + 6);
  assert.equal(vuro.guard.epoch, ep0 + 2);
  assert.throws(() => ev.view, /WasmMemoryEpochStale/);
  assert.equal(ev.reacquire()[0], 0xdeadbeef);

  assert.throws(() => vuro.guard.grow(70000), /WasmPageLimitExceeded/);
  assert.equal(vuro.growMemory(70000), -1);
  assert.throws(() => vuro.guard.acquireLease('u32', 2, 4), /WasmSliceMisaligned/);
  assert.throws(() => vuro.guard.acquireLease('u8', vuro.memory.buffer.byteLength, 1), /WasmSliceOutOfBounds/);
  for (const kind of Object.keys(bundleMod.TYPED_ARRAY_KINDS)) vuro.guard.withLease(kind, 0, 4, (v) => assert.equal(v.length, 4));

  // 5. Live execution of all 3 generated WebIDL/WIT .mjs host bridges
  let bridges = 0;
  if (args.bindgenDir) {
    const dom = await import(pathToFileURL(path.join(args.bindgenDir, 'dom_scene.mjs')).href);
    const fet = await import(pathToFileURL(path.join(args.bindgenDir, 'fetch_streams.mjs')).href);
    const gpu = await import(pathToFileURL(path.join(args.bindgenDir, 'webgpu_compute.mjs')).href);
    const db = dom.createDomSceneHostImports({ domSceneBridgeLiveNodeCount: () => 10_000 }, vuro.guard);
    const h1 = db.handleTable.alloc(dom.HANDLE_TAGS.SceneNode, { id: 7 });
    assert.equal(db.handleTable.get(h1, dom.HANDLE_TAGS.SceneNode).id, 7);
    assert.throws(() => db.handleTable.get(h1, dom.HANDLE_TAGS.DomSceneBridge), /VuroStaleOrMismatchedHandle/);
    assert.equal(db.handleTable.free(h1), true);
    const h2 = db.handleTable.alloc(dom.HANDLE_TAGS.SceneNode, { id: 8 });
    assert.equal(h2.gen, h1.gen + 1);
    assert.throws(() => db.handleTable.get(h1, dom.HANDLE_TAGS.SceneNode), /VuroStaleOrMismatchedHandle/);
    assert.equal(db.env.dom_scene_bridge_live_node_count(h2), 10_000);
    assert.equal((await fet.createFetchStreamsHostImports({}, vuro.guard).env.fetch_client_fetch_meta({}, 'https://vuro.local', {})).effect, 'async');
    assert.equal((await gpu.createWebgpuComputeHostImports({}, vuro.guard).env.compute_await_fence(1)).effect, 'async');
    bridges = 3;
  }

  console.log(JSON.stringify({
    status: 'PASS', node_version: process.version,
    wasm_name_section: { module_name: parsedName.moduleName, symbolized_funcs: expFuncs, local_names: parsedName.localNameCount, bytes: vuro.nameSectionBytes },
    step_bodies_parity: { count: bodyCount, steps, wasm: wE, js: jE, rel_err: relErr },
    reactive_scene_parity_10k: { native_parity_checked: nativeChecked, patch_count: webDigest.patch_count, patch_crc32: webDigest.patch_crc32, x_crc32: webDigest.x_crc32 },
    memory_grow_guard: { pages_before: pg0, pages_after: vuro.memoryPages(), epoch_before: ep0, epoch_after: vuro.guard.epoch, typed_array_kinds_verified: Object.keys(bundleMod.TYPED_ARRAY_KINDS).length },
    bindgen_bridges_tested: bridges,
  }, null, 2));
}

function statsForPairs(pairs, kBase, kWasm) {
  const n = pairs.length, bA = pairs.map((p) => p[kBase]), wA = pairs.map((p) => p[kWasm]);
  const mean = (a) => a.reduce((s, x) => s + x, 0) / a.length;
  const med = (a) => { const s = [...a].sort((x, y) => x - y); return s.length % 2 ? s[s.length >> 1] : 0.5 * (s[(s.length >> 1) - 1] + s[s.length >> 1]); };
  const std = (a, m) => Math.sqrt(a.reduce((s, x) => s + (x - m) ** 2, 0) / Math.max(1, a.length - 1));
  const tCrit = n === 7 ? 2.44691185 : 2.36462425;
  const bM = mean(bA), wM = mean(wA), lR = pairs.map((p) => Math.log(p[kBase] / p[kWasm])), lM = mean(lR);
  const lH = tCrit * std(lR, lM) / Math.sqrt(n);
  return {
    trials_n: n, baseline_mean_ms: +bM.toFixed(4), baseline_median_ms: +med(bA).toFixed(4),
    wasm_mean_ms: +wM.toFixed(4), wasm_median_ms: +med(wA).toFixed(4),
    speedup_geomean: +Math.exp(lM).toFixed(4), speedup_ci95_lower: +Math.exp(lM - lH).toFixed(4),
    speedup_ci95_upper: +Math.exp(lM + lH).toFixed(4), ratio_of_means: +(bM / wM).toFixed(4),
  };
}

async function runBench(args) {
  assert(args.dist && args.out, '--bench requires --dist <dir> --out <receipt_json>');
  const bundleMod = await import(pathToFileURL(path.join(args.dist, 'bundle.mjs')).href);
  const manifest = JSON.parse(fs.readFileSync(path.join(args.dist, 'bundle_manifest.json'), 'utf8'));
  const vuro = await bundleMod.instantiateVuroWeb();
  const nPairs = args.trials || 7;

  // Workload 1: step_bodies_soa (100,000 bodies x 20 steps)
  const bodyN = 100_000, bodySteps = 20, dt = 0.015625;
  const wb = vuro.bindBodySoa(64, bodyN);
  const jb = [new Uint8Array(bodyN), ...Array.from({ length: 7 }, () => new Float64Array(bodyN))];
  const tWasmB = () => {
    seedBodyColumns(wb.active.view, wb.mass.view, wb.px.view, wb.py.view, wb.pz.view, wb.vx.view, wb.vy.view, wb.vz.view, bodyN, 1337);
    const t0 = performance.now();
    const res = vuro.stepBodiesSoa(64, bodyN, dt, bodySteps);
    return { ms: performance.now() - t0, res };
  };
  const tJsAos = () => {
    const o = makeJsBodyObjects(bodyN, 1337);
    const t0 = performance.now();
    const res = jsStepBodiesObjects(o, dt, bodySteps);
    return { ms: performance.now() - t0, res };
  };
  const tJsSoa = () => {
    seedBodyColumns(jb[0], jb[1], jb[2], jb[3], jb[4], jb[5], jb[6], jb[7], bodyN, 1337);
    const t0 = performance.now();
    const res = jsStepBodiesSoa(jb[0], jb[1], jb[2], jb[3], jb[4], jb[5], jb[6], jb[7], bodyN, dt, bodySteps);
    return { ms: performance.now() - t0, res };
  };

  const warmBody = { js_aos_ms: +tJsAos().ms.toFixed(4), js_soa_ms: +tJsSoa().ms.toFixed(4), wasm_ms: +tWasmB().ms.toFixed(4) };
  const bodyPairs = [];
  for (let p = 0; p < nPairs; p++) {
    const order = (p % 2 === 0) ? 'ABBA' : 'BAAB';
    const [a1, s1, w1, w2, s2, a2] = order === 'ABBA'
      ? [tJsAos(), tJsSoa(), tWasmB(), tWasmB(), tJsSoa(), tJsAos()]
      : (() => { const x1 = tWasmB(), y1 = tJsSoa(), z1 = tJsAos(), z2 = tJsAos(), y2 = tJsSoa(), x2 = tWasmB(); return [z1, y1, x1, x2, y2, z2]; })();
    assert(Math.abs(w1.res - a1.res) / Math.max(1, Math.abs(a1.res)) <= 1e-12);
    assert(Math.abs(w1.res - s1.res) / Math.max(1, Math.abs(s1.res)) <= 1e-12);
    bodyPairs.push({ pair: p, order, js_aos_ms: +(0.5 * (a1.ms + a2.ms)).toFixed(4), js_soa_ms: +(0.5 * (s1.ms + s2.ms)).toFixed(4), wasm_ms: +(0.5 * (w1.ms + w2.ms)).toFixed(4), checksum: +w1.res.toFixed(6) });
  }

  // Workload 2: reactive_scene_tick (10,000 nodes x 200 ticks)
  const sceneN = 10_000, sceneTicks = 200, ws = vuro.bindSceneSoa(64, sceneN);
  const jsCols = {
    parent: new Int32Array(sceneN), x: new Float32Array(sceneN), y: new Float32Array(sceneN),
    w: new Float32Array(sceneN), h: new Float32Array(sceneN), dirty: new Uint32Array(sceneN),
    styleFlags: new Uint32Array(sceneN), textHash: new Uint32Array(sceneN), zIndex: new Int32Array(sceneN),
    patchOut: new Uint32Array(sceneN * 4),
  };
  const reDirtyT = (d) => { for (let i = 1; i < 17; i += 3) d[i] = (i % 2 === 0) ? 3 : 5; };
  const reDirtyO = (ns) => { for (let i = 1; i < 17; i += 3) ns[i].dirty = (i % 2 === 0) ? 3 : 5; };

  const tWasmS = () => {
    seedDeterministicScene({ parent: ws.parent.view, x: ws.x.view, y: ws.y.view, w: ws.w.view, h: ws.h.view, dirty: ws.dirty.view, styleFlags: ws.styleFlags.view, textHash: ws.textHash.view, zIndex: ws.zIndex.view }, sceneN);
    const dv = ws.dirty.view; let tot = 0; const t0 = performance.now();
    for (let t = 0; t < sceneTicks; t++) { reDirtyT(dv); tot += vuro.reactiveSceneTick(64, sceneN, 15, 1.5, -0.75); }
    return { ms: performance.now() - t0, tot };
  };
  const tJsObjS = () => {
    const ns = makeJsSceneObjects(sceneN); let tot = 0; const t0 = performance.now();
    for (let t = 0; t < sceneTicks; t++) { reDirtyO(ns); tot += jsReactiveSceneTickObjects(ns, 15, 1.5, -0.75).length; }
    return { ms: performance.now() - t0, tot };
  };
  const tJsSoaS = () => {
    seedDeterministicScene(jsCols, sceneN); let tot = 0; const t0 = performance.now();
    for (let t = 0; t < sceneTicks; t++) { reDirtyT(jsCols.dirty); tot += jsReactiveSceneTickSoa(jsCols, sceneN, 15, 1.5, -0.75); }
    return { ms: performance.now() - t0, tot };
  };

  const warmScene = { js_obj_ms: +tJsObjS().ms.toFixed(4), js_soa_ms: +tJsSoaS().ms.toFixed(4), wasm_ms: +tWasmS().ms.toFixed(4) };
  const scenePairs = [];
  for (let p = 0; p < nPairs; p++) {
    const order = (p % 2 === 0) ? 'ABBA' : 'BAAB';
    const [o1, s1, w1, w2, s2, o2] = order === 'ABBA'
      ? [tJsObjS(), tJsSoaS(), tWasmS(), tWasmS(), tJsSoaS(), tJsObjS()]
      : (() => { const x1 = tWasmS(), y1 = tJsSoaS(), z1 = tJsObjS(), z2 = tJsObjS(), y2 = tJsSoaS(), x2 = tWasmS(); return [z1, y1, x1, x2, y2, z2]; })();
    assert.equal(w1.tot, o1.tot); assert.equal(w1.tot, s1.tot);
    scenePairs.push({ pair: p, order, js_obj_ms: +(0.5 * (o1.ms + o2.ms)).toFixed(4), js_soa_ms: +(0.5 * (s1.ms + s2.ms)).toFixed(4), wasm_ms: +(0.5 * (w1.ms + w2.ms)).toFixed(4), total_patches: w1.tot });
  }

  const receipt = {
    schema_version: 'vuro-web-plug-receipt/v1', timestamp_utc: new Date().toISOString(),
    host: { hostname: os.hostname(), platform: os.platform(), arch: os.arch(), cpu_model: os.cpus()[0]?.model || 'unknown', cpu_threads: os.cpus().length, node_version: process.version },
    bundle: { wasm_bytes: manifest.wasm_bytes, wasm_sha256: manifest.wasm_sha256, name_section_bytes: manifest.name_section_bytes, dead_stripped_funcs: manifest.dead_stripped_funcs, exported_funcs: manifest.exported_funcs },
    protocol: 'paired_ABBA_BAAB', trials_n: nPairs,
    workloads: {
      step_bodies_soa: { entities: bodyN, steps: bodySteps, warmups: warmBody, pairs: bodyPairs, vs_js_aos_objects: statsForPairs(bodyPairs, 'js_aos_ms', 'wasm_ms'), vs_js_typed_soa: statsForPairs(bodyPairs, 'js_soa_ms', 'wasm_ms') },
      reactive_scene_tick: { nodes: sceneN, ticks: sceneTicks, warmups: warmScene, pairs: scenePairs, vs_js_object_vdom: statsForPairs(scenePairs, 'js_obj_ms', 'wasm_ms'), vs_js_typed_soa: statsForPairs(scenePairs, 'js_soa_ms', 'wasm_ms') },
    },
    parity_verified: true,
  };
  fs.mkdirSync(path.dirname(args.out), { recursive: true });
  fs.writeFileSync(args.out, JSON.stringify(receipt, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({ receipt_written: args.out, step_bodies_vs_js_aos: receipt.workloads.step_bodies_soa.vs_js_aos_objects, step_bodies_vs_js_soa: receipt.workloads.step_bodies_soa.vs_js_typed_soa, reactive_scene_vs_js_obj: receipt.workloads.reactive_scene_tick.vs_js_object_vdom, reactive_scene_vs_js_soa: receipt.workloads.reactive_scene_tick.vs_js_typed_soa }, null, 2));
}

const args = parseArgs(process.argv.slice(2));
if (args.mode === 'verify') await runVerify(args);
else if (args.mode === 'bench') await runBench(args);
else throw new Error(`unknown mode: ${args.mode}`);
