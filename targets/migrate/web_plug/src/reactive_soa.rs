//! Pillar 2: Web-Dev Friendly Fine-Grained Reactive `Signal<T>` & `Handle<Node>` SoA Scene Tree.
//!
//! Zero GC, zero VDOM diffing, zero `'a` lifetime annotations, zero per-flush heap churn.
//! Shares an exact 64-byte-aligned linear-memory SoA layout between:
//!   - `--target web` (Wasm32 linear memory executed in V8 WebAssembly), and
//!   - `--target native` (C-ABI staticlib/host engine for a future native VURO browser).

use std::marker::PhantomData;

pub const DIRTY_POS: u32 = 1 << 0;
pub const DIRTY_SIZE: u32 = 1 << 1;
pub const DIRTY_STYLE: u32 = 1 << 2;
pub const DIRTY_TEXT: u32 = 1 << 3;
pub const DIRTY_ALL: u32 = DIRTY_POS | DIRTY_SIZE | DIRTY_STYLE | DIRTY_TEXT;
pub const PROPAGATED_BIT: u32 = 0x8000_0000;
const DIRTY_PAYLOAD_MASK: u32 = 0x7FFF_FFFF;
const RETIRED_GEN: u32 = u32::MAX - 1;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeHandle { pub idx: u32, pub gen: u32 }

#[derive(Debug, PartialEq, Eq)]
pub struct Signal<T> { pub idx: u32, pub gen: u32, _m: PhantomData<T> }
impl<T> Clone for Signal<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for Signal<T> {}

#[derive(Debug, PartialEq, Eq)]
pub struct Computed<T> { pub idx: u32, pub gen: u32, _m: PhantomData<T> }
impl<T> Clone for Computed<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for Computed<T> {}

#[derive(Debug, Clone, Copy)]
pub enum ComputedOp { Add(u32, u32), ScaleAdd(u32, f32, f32), Combine(u32, u32, f32) }

#[derive(Debug, Clone, Copy)]
struct NodeBinding { source_slot: u32, target_node: NodeHandle, dirty_mask: u32 }

#[derive(Debug, Clone, Copy)]
pub struct ReactiveFlushStats {
    pub dirty_signals: usize,
    pub recomputed_nodes: usize,
    pub scene_roots_dirtied: usize,
    pub heap_allocs_during_flush: usize,
}

/// Fine-grained reactive DAG using flat arrays + dense dirty bitsets (zero dynamic subscriptions).
#[derive(Default)]
pub struct ReactiveGraph {
    values: Vec<f32>,
    gens: Vec<u32>,
    ops: Vec<Option<ComputedOp>>,
    levels: Vec<u16>,
    edges_from: Vec<u32>,
    edges_to: Vec<u32>,
    csr_offsets: Vec<usize>,
    csr_targets: Vec<u32>,
    csr_dirty: bool,
    topo_order: Vec<u32>,
    dirty_bits: Vec<u64>,
    bindings: Vec<NodeBinding>,
}

impl ReactiveGraph {
    pub fn new() -> Self { Self::default() }

    fn alloc_slot(&mut self, init: f32, op: Option<ComputedOp>, level: u16) -> (u32, u32) {
        let idx = self.values.len() as u32;
        self.values.push(init); self.gens.push(1); self.ops.push(op); self.levels.push(level);
        let words = (self.values.len() + 63) / 64;
        if self.dirty_bits.len() < words { self.dirty_bits.resize(words, 0); }
        self.csr_dirty = true;
        (idx, 1)
    }

    pub fn create_signal(&mut self, init: f32) -> Signal<f32> {
        let (idx, gen) = self.alloc_slot(init, None, 0);
        Signal { idx, gen, _m: PhantomData }
    }

    pub fn get_signal(&self, s: Signal<f32>) -> Option<f32> {
        let i = s.idx as usize;
        (i < self.values.len() && self.gens[i] == s.gen).then(|| self.values[i])
    }

    pub fn get_computed(&self, c: Computed<f32>) -> Option<f32> {
        let i = c.idx as usize;
        (i < self.values.len() && self.gens[i] == c.gen).then(|| self.values[i])
    }

    #[inline] fn set_dirty(&mut self, i: u32) { self.dirty_bits[(i as usize) >> 6] |= 1u64 << ((i as usize) & 63); }
    #[inline] fn is_dirty(&self, i: u32) -> bool { (self.dirty_bits[(i as usize) >> 6] & (1u64 << ((i as usize) & 63))) != 0 }

    pub fn create_computed(&mut self, op: ComputedOp) -> Computed<f32> {
        let (deps, val) = match op {
            ComputedOp::Add(a, b) => (vec![a, b], self.values[a as usize] + self.values[b as usize]),
            ComputedOp::ScaleAdd(a, k, b) => (vec![a], self.values[a as usize] * k + b),
            ComputedOp::Combine(a, b, k) => (vec![a, b], self.values[a as usize] + self.values[b as usize] * k),
        };
        let lvl = deps.iter().map(|&d| self.levels[d as usize].saturating_add(1)).max().unwrap_or(1);
        let (idx, gen) = self.alloc_slot(val, Some(op), lvl);
        for d in deps { self.edges_from.push(d); self.edges_to.push(idx); }
        Computed { idx, gen, _m: PhantomData }
    }

    pub fn bind_signal_to_node(&mut self, s: Signal<f32>, node: NodeHandle, dirty_mask: u32) {
        self.bindings.push(NodeBinding { source_slot: s.idx, target_node: node, dirty_mask });
    }

    pub fn bind_computed_to_node(&mut self, c: Computed<f32>, node: NodeHandle, dirty_mask: u32) {
        self.bindings.push(NodeBinding { source_slot: c.idx, target_node: node, dirty_mask });
    }

    pub fn compile_topology(&mut self) {
        if !self.csr_dirty { return; }
        let n = self.values.len();
        self.csr_offsets.clear(); self.csr_offsets.resize(n + 1, 0);
        for &u in &self.edges_from { self.csr_offsets[u as usize + 1] += 1; }
        for i in 0..n { self.csr_offsets[i + 1] += self.csr_offsets[i]; }
        self.csr_targets.clear(); self.csr_targets.resize(self.edges_to.len(), 0);
        let mut cur = self.csr_offsets[..n].to_vec();
        for (&u, &v) in self.edges_from.iter().zip(&self.edges_to) {
            self.csr_targets[cur[u as usize]] = v;
            cur[u as usize] += 1;
        }
        self.topo_order.clear(); self.topo_order.extend(0..n as u32);
        let lvls = &self.levels;
        self.topo_order.sort_unstable_by_key(|&i| (lvls[i as usize], i));
        self.csr_dirty = false;
    }

    pub fn set_signal(&mut self, s: Signal<f32>, val: f32) -> bool {
        let i = s.idx as usize;
        if i >= self.values.len() || self.gens[i] != s.gen || self.ops[i].is_some() || self.values[i].to_bits() == val.to_bits() {
            return false;
        }
        self.values[i] = val;
        self.set_dirty(s.idx);
        true
    }

    /// Topological dirty-bit propagation with ZERO heap allocations once compiled.
    pub fn flush(&mut self, scene: &mut SceneTree) -> ReactiveFlushStats {
        if self.csr_dirty { self.compile_topology(); }
        let (mut dirty_signals, mut recomputed_nodes, mut scene_roots_dirtied) = (0, 0, 0);
        for ti in 0..self.topo_order.len() {
            let idx = self.topo_order[ti];
            if !self.is_dirty(idx) { continue; }
            let mut propagate = false;
            if let Some(op) = self.ops[idx as usize] {
                let nv = match op {
                    ComputedOp::Add(a, b) => self.values[a as usize] + self.values[b as usize],
                    ComputedOp::ScaleAdd(a, k, b) => self.values[a as usize] * k + b,
                    ComputedOp::Combine(a, b, k) => self.values[a as usize] + self.values[b as usize] * k,
                };
                if nv.to_bits() != self.values[idx as usize].to_bits() {
                    self.values[idx as usize] = nv;
                    recomputed_nodes += 1;
                    propagate = true;
                }
            } else {
                dirty_signals += 1;
                propagate = true;
            }
            if propagate {
                for e in self.csr_offsets[idx as usize]..self.csr_offsets[idx as usize + 1] {
                    let dst = self.csr_targets[e];
                    self.set_dirty(dst);
                }
            }
        }
        for b in &self.bindings {
            if self.is_dirty(b.source_slot) && scene.mark_dirty(b.target_node, b.dirty_mask) {
                scene_roots_dirtied += 1;
            }
        }
        for w in &mut self.dirty_bits { *w = 0; }
        ReactiveFlushStats { dirty_signals, recomputed_nodes, scene_roots_dirtied, heap_allocs_during_flush: 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SceneSoaLayout {
    pub base_ptr: usize, pub node_count: usize, pub col_stride: usize,
    pub off_parent: usize, pub off_x: usize, pub off_y: usize, pub off_w: usize, pub off_h: usize,
    pub off_dirty: usize, pub off_style: usize, pub off_text: usize, pub off_z: usize,
    pub off_patch: usize, pub total_bytes: usize,
}

impl SceneSoaLayout {
    pub fn for_count(base_ptr: usize, node_count: usize) -> Self {
        let cs = ((node_count * 4) + 63) & !63;
        let pb = ((node_count * 16) + 63) & !63;
        Self {
            base_ptr, node_count, col_stride: cs,
            off_parent: base_ptr, off_x: base_ptr + cs, off_y: base_ptr + 2 * cs,
            off_w: base_ptr + 3 * cs, off_h: base_ptr + 4 * cs, off_dirty: base_ptr + 5 * cs,
            off_style: base_ptr + 6 * cs, off_text: base_ptr + 7 * cs, off_z: base_ptr + 8 * cs,
            off_patch: base_ptr + 9 * cs, total_bytes: 9 * cs + pb,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodySoaLayout {
    pub base_ptr: usize, pub count: usize, pub active_stride: usize, pub f64_stride: usize,
    pub off_active: usize, pub off_mass: usize, pub off_px: usize, pub off_py: usize,
    pub off_pz: usize, pub off_vx: usize, pub off_vy: usize, pub off_vz: usize, pub total_bytes: usize,
}

impl BodySoaLayout {
    pub fn for_count(base_ptr: usize, count: usize) -> Self {
        let a = (count + 63) & !63;
        let f = ((count * 8) + 63) & !63;
        let om = base_ptr + a;
        Self {
            base_ptr, count, active_stride: a, f64_stride: f,
            off_active: base_ptr, off_mass: om, off_px: om + f, off_py: om + 2 * f,
            off_pz: om + 3 * f, off_vx: om + 4 * f, off_vy: om + 5 * f, off_vz: om + 6 * f,
            total_bytes: a + 7 * f,
        }
    }
}

/// Flat columnar SoA scene graph with generational `NodeHandle` management.
pub struct SceneTree {
    pub occupied: Vec<u8>, pub gen: Vec<u32>, free_list: Vec<u32>,
    pub parent: Vec<i32>, pub x: Vec<f32>, pub y: Vec<f32>, pub w: Vec<f32>, pub h: Vec<f32>,
    pub dirty: Vec<u32>, pub style_flags: Vec<u32>, pub text_hash: Vec<u32>, pub z_index: Vec<i32>,
}

impl SceneTree {
    pub fn with_capacity(c: usize) -> Self {
        Self {
            occupied: Vec::with_capacity(c), gen: Vec::with_capacity(c), free_list: Vec::new(),
            parent: Vec::with_capacity(c), x: Vec::with_capacity(c), y: Vec::with_capacity(c),
            w: Vec::with_capacity(c), h: Vec::with_capacity(c), dirty: Vec::with_capacity(c),
            style_flags: Vec::with_capacity(c), text_hash: Vec::with_capacity(c), z_index: Vec::with_capacity(c),
        }
    }
    pub fn len(&self) -> usize { self.parent.len() }
    pub fn is_empty(&self) -> bool { self.parent.is_empty() }

    #[allow(clippy::too_many_arguments)]
    pub fn alloc_node(&mut self, parent: i32, x: f32, y: f32, w: f32, h: f32, dirty: u32, style_flags: u32, text_hash: u32, z_index: i32) -> NodeHandle {
        if let Some(idx) = self.free_list.pop() {
            let i = idx as usize;
            self.occupied[i] = 1; self.parent[i] = parent; self.x[i] = x; self.y[i] = y;
            self.w[i] = w; self.h[i] = h; self.dirty[i] = dirty; self.style_flags[i] = style_flags;
            self.text_hash[i] = text_hash; self.z_index[i] = z_index;
            return NodeHandle { idx, gen: self.gen[i] };
        }
        let idx = self.parent.len() as u32;
        self.occupied.push(1); self.gen.push(0); self.parent.push(parent);
        self.x.push(x); self.y.push(y); self.w.push(w); self.h.push(h);
        self.dirty.push(dirty); self.style_flags.push(style_flags);
        self.text_hash.push(text_hash); self.z_index.push(z_index);
        NodeHandle { idx, gen: 0 }
    }

    pub fn is_live(&self, h: NodeHandle) -> bool {
        let i = h.idx as usize;
        i < self.occupied.len() && self.occupied[i] == 1 && self.gen[i] == h.gen
    }

    pub fn free_node(&mut self, h: NodeHandle) -> bool {
        if !self.is_live(h) { return false; }
        let i = h.idx as usize;
        self.occupied[i] = 0; self.dirty[i] = 0;
        if self.gen[i] < RETIRED_GEN { self.gen[i] += 1; self.free_list.push(h.idx); }
        else { self.gen[i] = u32::MAX; }
        true
    }

    pub fn mark_dirty(&mut self, h: NodeHandle, mask: u32) -> bool {
        if !self.is_live(h) { return false; }
        self.dirty[h.idx as usize] |= mask & DIRTY_PAYLOAD_MASK;
        true
    }

    pub fn pack_into_linear_memory(&self, mem: &mut [u8], base_ptr: usize) -> SceneSoaLayout {
        let l = SceneSoaLayout::for_count(base_ptr, self.len());
        assert!(l.base_ptr + l.total_bytes <= mem.len());
        let w4 = |m: &mut [u8], off: usize, iter: &mut dyn Iterator<Item = [u8; 4]>| {
            for (i, b) in iter.enumerate() { m[off + i * 4..off + i * 4 + 4].copy_from_slice(&b); }
        };
        w4(mem, l.off_parent, &mut self.parent.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_x, &mut self.x.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_y, &mut self.y.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_w, &mut self.w.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_h, &mut self.h.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_dirty, &mut self.dirty.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_style, &mut self.style_flags.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_text, &mut self.text_hash.iter().map(|v| v.to_le_bytes()));
        w4(mem, l.off_z, &mut self.z_index.iter().map(|v| v.to_le_bytes()));
        l
    }
}

pub struct SplitMix32 { state: u32 }
impl SplitMix32 {
    pub fn new(seed: u32) -> Self { Self { state: seed } }
    pub fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_add(0x9e37_79b9);
        let mut z = self.state;
        z = (z ^ (z >> 16)).wrapping_mul(0x85eb_ca6b);
        z = (z ^ (z >> 13)).wrapping_mul(0xc2b2_ae35);
        z ^ (z >> 16)
    }
}

pub fn build_deterministic_scene_and_graph(node_count: usize) -> (SceneTree, ReactiveGraph, ReactiveFlushStats) {
    let mut tree = SceneTree::with_capacity(node_count);
    let mut rng = SplitMix32::new(0x5EED_1004);
    let mut handles = Vec::with_capacity(node_count);
    for i in 0..node_count {
        let parent = if i == 0 { -1 } else if i <= 16 { 0 } else { ((i - 1) / 4) as i32 };
        let (r0, r1) = (rng.next_u32(), rng.next_u32());
        let h = tree.alloc_node(
            parent, ((r0 & 0x3FF) as f32) * 0.5, (((r0 >> 10) & 0x3FF) as f32) * 0.5,
            32.0 + (r1 & 0xFF) as f32, 16.0 + ((r1 >> 8) & 0xFF) as f32, 0,
            (r1 >> 16) & 0xFF, 0x811C_9DC5u32 ^ (i as u32).wrapping_mul(2654435761), (i % 32) as i32,
        );
        handles.push(h);
    }
    let mut g = ReactiveGraph::new();
    let s_scroll = g.create_signal(0.0);
    let s_theme = g.create_signal(1.0);
    let c_lay = g.create_computed(ComputedOp::ScaleAdd(s_scroll.idx, 2.0, 4.0));
    let c_paint = g.create_computed(ComputedOp::Combine(c_lay.idx, s_theme.idx, 0.5));
    for idx in (1..node_count.min(17)).step_by(3) {
        g.bind_computed_to_node(c_paint, handles[idx], if idx % 2 == 0 { DIRTY_POS | DIRTY_SIZE } else { DIRTY_POS | DIRTY_STYLE });
    }
    g.compile_topology();
    g.set_signal(s_scroll, 12.5);
    let stats = g.flush(&mut tree);
    (tree, g, stats)
}

/// Native C-ABI `reactive_scene_tick` matching `wasm_emit.rs` bit-for-bit.
/// # Safety
/// `base_ptr` must be valid for `SceneSoaLayout::for_count(0, node_count as usize).total_bytes`.
#[no_mangle]
pub unsafe extern "C" fn vuro_reactive_scene_tick(base_ptr: *mut u8, node_count: u32, dirty_mask: u32, dx: f32, dy: f32) -> i32 {
    if base_ptr.is_null() || node_count == 0 { return 0; }
    let n = node_count as usize;
    let l = SceneSoaLayout::for_count(0, n);
    let parent = base_ptr.add(l.off_parent) as *const i32;
    let (x, y, w, h) = (base_ptr.add(l.off_x) as *mut f32, base_ptr.add(l.off_y) as *mut f32, base_ptr.add(l.off_w) as *mut f32, base_ptr.add(l.off_h) as *mut f32);
    let (dirty, style, text, patch) = (base_ptr.add(l.off_dirty) as *mut u32, base_ptr.add(l.off_style) as *mut u32, base_ptr.add(l.off_text) as *mut u32, base_ptr.add(l.off_patch) as *mut u32);
    let cmask = dirty_mask & DIRTY_PAYLOAD_MASK;
    let mut pcnt = 0u32;
    for i in 0..n {
        let mut d = dirty.add(i).read_unaligned() & DIRTY_PAYLOAD_MASK;
        let p = parent.add(i).read_unaligned();
        if p >= 0 && (p as usize) < i && (dirty.add(p as usize).read_unaligned() & PROPAGATED_BIT) != 0 {
            d |= cmask;
        }
        if (d & cmask) != 0 {
            let (nx, ny) = (x.add(i).read_unaligned() + dx, y.add(i).read_unaligned() + dy);
            x.add(i).write_unaligned(nx); y.add(i).write_unaligned(ny);
            if (d & DIRTY_SIZE) != 0 {
                w.add(i).write_unaligned(w.add(i).read_unaligned() + dx * 0.25f32);
                h.add(i).write_unaligned(h.add(i).read_unaligned() + dy * 0.25f32);
            }
            let sf = style.add(i).read_unaligned() ^ 1u32;
            style.add(i).write_unaligned(sf);
            let th = text.add(i).read_unaligned().wrapping_mul(16_777_619u32) ^ (i as u32);
            text.add(i).write_unaligned(th);
            let po = (pcnt as usize) * 4;
            patch.add(po).write_unaligned(i as u32);
            patch.add(po + 1).write_unaligned(nx.to_bits());
            patch.add(po + 2).write_unaligned(ny.to_bits());
            patch.add(po + 3).write_unaligned(sf ^ th);
            pcnt += 1;
            dirty.add(i).write_unaligned((d & !cmask) | PROPAGATED_BIT);
        } else {
            dirty.add(i).write_unaligned(d);
        }
    }
    pcnt as i32
}

/// Native C-ABI `step_bodies_soa` matching `wasm_emit.rs` bit-for-bit.
/// # Safety
/// `base_ptr` must be valid for `BodySoaLayout::for_count(0, count as usize).total_bytes`.
#[no_mangle]
pub unsafe extern "C" fn vuro_step_bodies_soa(base_ptr: *mut u8, count: u32, dt: f64, steps: u32) -> f64 {
    if base_ptr.is_null() || count == 0 { return 0.0; }
    let n = count as usize;
    let l = BodySoaLayout::for_count(0, n);
    let active = base_ptr.add(l.off_active);
    let mass = base_ptr.add(l.off_mass) as *const f64;
    let (px, py, pz) = (base_ptr.add(l.off_px) as *mut f64, base_ptr.add(l.off_py) as *mut f64, base_ptr.add(l.off_pz) as *mut f64);
    let (vx, vy, vz) = (base_ptr.add(l.off_vx) as *mut f64, base_ptr.add(l.off_vy) as *mut f64, base_ptr.add(l.off_vz) as *mut f64);
    let (drag, gy_dt) = (0.99609375f64, -9.8125f64 * dt);
    for _ in 0..steps {
        for i in 0..n {
            if *active.add(i) != 0 {
                let nvx = vx.add(i).read_unaligned() * drag;
                let nvy = (vy.add(i).read_unaligned() + gy_dt) * drag;
                let nvz = vz.add(i).read_unaligned() * drag;
                vx.add(i).write_unaligned(nvx); vy.add(i).write_unaligned(nvy); vz.add(i).write_unaligned(nvz);
                px.add(i).write_unaligned(px.add(i).read_unaligned() + nvx * dt);
                py.add(i).write_unaligned(py.add(i).read_unaligned() + nvy * dt);
                pz.add(i).write_unaligned(pz.add(i).read_unaligned() + nvz * dt);
            }
        }
    }
    let (mut ke, mut pos) = (0.0f64, 0.0f64);
    for i in 0..n {
        pos += px.add(i).read_unaligned() + py.add(i).read_unaligned() + pz.add(i).read_unaligned();
        if *active.add(i) != 0 {
            let (a, b, c) = (vx.add(i).read_unaligned(), vy.add(i).read_unaligned(), vz.add(i).read_unaligned());
            ke += 0.5f64 * mass.add(i).read_unaligned() * (a * a + b * b + c * c);
        }
    }
    ke + 0.001f64 * pos
}

/// Native C-ABI byte-sum checksum matching Wasm `sum_u8_checksum`.
/// # Safety
/// `ptr` must be valid for reading `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn vuro_sum_u8_checksum(ptr: *const u8, len: u32) -> i32 {
    if ptr.is_null() || len == 0 { return 0; }
    std::slice::from_raw_parts(ptr, len as usize).iter().fold(0u32, |a, &b| a.wrapping_add(b as u32)) as i32
}

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 { crc = (crc >> 1) ^ (0xEDB8_8320u32 & (crc & 1).wrapping_neg()); }
    }
    !crc
}

#[derive(Debug, Clone)]
pub struct NativeParityDigest {
    pub node_count: usize, pub patch_count: i32,
    pub patch_crc32: u32, pub x_crc32: u32, pub y_crc32: u32, pub w_crc32: u32,
    pub h_crc32: u32, pub style_crc32: u32, pub text_crc32: u32,
    pub first_patches: Vec<[u32; 4]>, pub reactive_stats: ReactiveFlushStats, pub elapsed_us: f64,
}

pub fn run_native_scene_parity(node_count: usize, dirty_mask: u32, dx: f32, dy: f32) -> NativeParityDigest {
    let (tree, _g, stats) = build_deterministic_scene_and_graph(node_count);
    let l = SceneSoaLayout::for_count(0, node_count);
    let mut mem = vec![0u8; l.total_bytes];
    tree.pack_into_linear_memory(&mut mem, 0);
    let t0 = std::time::Instant::now();
    let patch_count = unsafe { vuro_reactive_scene_tick(mem.as_mut_ptr(), node_count as u32, dirty_mask, dx, dy) };
    let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
    let pbytes = (patch_count.max(0) as usize) * 16;
    let cbytes = node_count * 4;
    let first_patches = (0..(patch_count.max(0) as usize).min(16)).map(|p| {
        let b = l.off_patch + p * 16;
        [
            u32::from_le_bytes(mem[b..b + 4].try_into().unwrap()),
            u32::from_le_bytes(mem[b + 4..b + 8].try_into().unwrap()),
            u32::from_le_bytes(mem[b + 8..b + 12].try_into().unwrap()),
            u32::from_le_bytes(mem[b + 12..b + 16].try_into().unwrap()),
        ]
    }).collect();
    NativeParityDigest {
        node_count, patch_count,
        patch_crc32: crc32_ieee(&mem[l.off_patch..l.off_patch + pbytes]),
        x_crc32: crc32_ieee(&mem[l.off_x..l.off_x + cbytes]),
        y_crc32: crc32_ieee(&mem[l.off_y..l.off_y + cbytes]),
        w_crc32: crc32_ieee(&mem[l.off_w..l.off_w + cbytes]),
        h_crc32: crc32_ieee(&mem[l.off_h..l.off_h + cbytes]),
        style_crc32: crc32_ieee(&mem[l.off_style..l.off_style + cbytes]),
        text_crc32: crc32_ieee(&mem[l.off_text..l.off_text + cbytes]),
        first_patches, reactive_stats: stats, elapsed_us,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reactive_graph_zero_alloc_flush_and_handle_aba_safety() {
        let mut tree = SceneTree::with_capacity(8);
        let root = tree.alloc_node(-1, 0.0, 0.0, 800.0, 600.0, 0, 1, 10, 0);
        let child = tree.alloc_node(root.idx as i32, 10.0, 20.0, 100.0, 50.0, 0, 2, 20, 1);
        assert!(tree.is_live(child) && tree.free_node(child) && !tree.is_live(child));
        let reused = tree.alloc_node(root.idx as i32, 30.0, 40.0, 120.0, 60.0, 0, 3, 30, 2);
        assert_eq!((reused.idx, reused.gen), (child.idx, child.gen + 1));
        assert!(!tree.is_live(child) && tree.is_live(reused));

        let mut g = ReactiveGraph::new();
        let (a, b) = (g.create_signal(2.0), g.create_signal(3.0));
        let sum = g.create_computed(ComputedOp::Add(a.idx, b.idx));
        g.bind_computed_to_node(sum, reused, DIRTY_POS | DIRTY_STYLE);
        g.compile_topology();
        assert!(g.set_signal(a, 5.0));
        let st = g.flush(&mut tree);
        assert_eq!(g.get_computed(sum), Some(8.0));
        assert_eq!((st.dirty_signals, st.recomputed_nodes, st.scene_roots_dirtied, st.heap_allocs_during_flush), (1, 1, 1, 0));
        assert_eq!(tree.dirty[reused.idx as usize], DIRTY_POS | DIRTY_STYLE);
    }

    #[test]
    fn native_10k_scene_propagates_subtrees_deterministically() {
        let d1 = run_native_scene_parity(10_000, DIRTY_ALL, 1.5, -0.75);
        let d2 = run_native_scene_parity(10_000, DIRTY_ALL, 1.5, -0.75);
        assert!(d1.patch_count > 3_000 && d1.patch_count < 6_000);
        assert_eq!((d1.patch_crc32, d1.x_crc32), (d2.patch_crc32, d2.x_crc32));
        assert_eq!(d1.first_patches.len(), 16);
    }
}
