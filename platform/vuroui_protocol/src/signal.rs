// SPDX-License-Identifier: Apache-2.0
//! Arena-indexed zero-GC reactive `Signal<T>` / `Derived<T>` graph with glitch-free Kahn
//! topological evaluation, early cutoff, cycle rejection with rollback, and scene bindings.

use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;

pub use crate::patch::{
    pack_dirty_patch, pack_sparse_delta_vurosoa1, DirtyBitset, DirtyPatchRecord, DirtyPatchV1,
    SceneDirtyTracker,
};
use crate::patch::{
    COL_MASK_HEIGHT, COL_MASK_KIND_FLAGS, COL_MASK_PARENT_IDX, COL_MASK_RGBA_COLOR,
    COL_MASK_STYLE_TEXT_REF, COL_MASK_WIDTH, COL_MASK_X, COL_MASK_Y,
};
use crate::soa_codec::{validate_dim_f32, validate_finite_f32, ColumnId, SoaCodecError, SoaScene};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignalId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DerivedId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKey { Signal(SignalId), Derived(DerivedId) }

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Signal<T> { id: SignalId, _m: PhantomData<fn() -> T> }
impl<T> Clone for Signal<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for Signal<T> {}
impl<T> Signal<T> {
    #[inline] pub const fn id(self) -> SignalId { self.id }
    #[inline] pub const fn key(self) -> NodeKey { NodeKey::Signal(self.id) }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Derived<T> { id: DerivedId, _m: PhantomData<fn() -> T> }
impl<T> Clone for Derived<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for Derived<T> {}
impl<T> Derived<T> {
    #[inline] pub const fn id(self) -> DerivedId { self.id }
    #[inline] pub const fn key(self) -> NodeKey { NodeKey::Derived(self.id) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalError {
    UnknownSignal(SignalId),
    UnknownDerived(DerivedId),
    SignalCycle { nodes: Vec<DerivedId> },
    TypeMismatch { expected: &'static str, row_index: u32 },
    Codec(SoaCodecError),
}
impl From<SoaCodecError> for SignalError { fn from(e: SoaCodecError) -> Self { Self::Codec(e) } }
impl fmt::Display for SignalError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for SignalError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlushStats { pub recomputations: u64, pub value_changes: u64, pub early_cutoffs: u64, pub scene_writes: u64 }

struct SignalSlot<T> { value: T, version: u64, dependents: Vec<DerivedId> }
struct DerivedSlot<T> {
    deps: Vec<NodeKey>,
    compute: Box<dyn Fn(&[T]) -> T>,
    value: T,
    version: u64,
    recompute_count: u64,
    dependents: Vec<DerivedId>,
}

/// Zero-GC arena-indexed reactive DAG guaranteeing single topological recomputation per flush.
pub struct ReactiveGraph<T: Clone + PartialEq> {
    signals: Vec<SignalSlot<T>>,
    derived: Vec<DerivedSlot<T>>,
    dirty_derived: DirtyBitset,
    changed_keys: Vec<NodeKey>,
    topo_order: Vec<DerivedId>,
    topo_stale: bool,
}

impl<T: Clone + PartialEq> Default for ReactiveGraph<T> { fn default() -> Self { Self::new() } }

impl<T: Clone + PartialEq> ReactiveGraph<T> {
    pub fn new() -> Self {
        Self { signals: Vec::new(), derived: Vec::new(), dirty_derived: DirtyBitset::default(), changed_keys: Vec::new(), topo_order: Vec::new(), topo_stale: false }
    }

    pub fn create_signal(&mut self, initial: T) -> Signal<T> {
        let id = SignalId(self.signals.len() as u32);
        self.signals.push(SignalSlot { value: initial, version: 0, dependents: Vec::new() });
        Signal { id, _m: PhantomData }
    }

    pub fn create_derived_unlinked<F: Fn(&[T]) -> T + 'static>(&mut self, initial: T, compute: F) -> Derived<T> {
        let id = DerivedId(self.derived.len() as u32);
        self.derived.push(DerivedSlot { deps: Vec::new(), compute: Box::new(compute), value: initial, version: 0, recompute_count: 0, dependents: Vec::new() });
        self.dirty_derived.resize(self.derived.len());
        self.topo_stale = true;
        Derived { id, _m: PhantomData }
    }

    pub fn create_derived<F: Fn(&[T]) -> T + 'static>(&mut self, deps: Vec<NodeKey>, compute: F) -> Result<Derived<T>, SignalError> {
        self.validate_keys(&deps)?;
        let initial = compute(&self.gather_inputs(&deps));
        let handle = self.create_derived_unlinked(initial, compute);
        self.derived[handle.id.0 as usize].recompute_count = 1;
        if let Err(err) = self.attach_deps_checked(handle.id, deps, false) {
            self.derived.pop();
            self.dirty_derived.resize(self.derived.len());
            self.topo_stale = true;
            return Err(err);
        }
        Ok(handle)
    }

    /// Replace dependencies of an existing derived node, rolling back atomically on cycle.
    pub fn set_derived_deps(&mut self, id: Derived<T>, deps: Vec<NodeKey>) -> Result<(), SignalError> {
        self.validate_keys(&deps)?;
        if (id.id.0 as usize) >= self.derived.len() { return Err(SignalError::UnknownDerived(id.id)); }
        self.attach_deps_checked(id.id, deps, true)
    }

    fn validate_keys(&self, keys: &[NodeKey]) -> Result<(), SignalError> {
        for &k in keys {
            match k {
                NodeKey::Signal(s) if (s.0 as usize) >= self.signals.len() => return Err(SignalError::UnknownSignal(s)),
                NodeKey::Derived(d) if (d.0 as usize) >= self.derived.len() => return Err(SignalError::UnknownDerived(d)),
                _ => {}
            }
        }
        Ok(())
    }

    fn attach_deps_checked(&mut self, target: DerivedId, new_deps: Vec<NodeKey>, mark_dirty: bool) -> Result<(), SignalError> {
        let old_deps = std::mem::replace(&mut self.derived[target.0 as usize].deps, new_deps);
        match self.compute_topo_order() {
            Ok(order) => {
                for &dep in &old_deps { self.dependents_mut(dep).retain(|&x| x != target); }
                let cur = self.derived[target.0 as usize].deps.clone();
                for dep in cur {
                    let list = self.dependents_mut(dep);
                    if !list.contains(&target) { list.push(target); }
                }
                self.topo_order = order;
                self.topo_stale = false;
                if mark_dirty { self.dirty_derived.set(target.0 as usize); }
                Ok(())
            }
            Err(cycle) => { self.derived[target.0 as usize].deps = old_deps; Err(cycle) }
        }
    }

    fn dependents_mut(&mut self, key: NodeKey) -> &mut Vec<DerivedId> {
        match key {
            NodeKey::Signal(s) => &mut self.signals[s.0 as usize].dependents,
            NodeKey::Derived(d) => &mut self.derived[d.0 as usize].dependents,
        }
    }

    fn compute_topo_order(&self) -> Result<Vec<DerivedId>, SignalError> {
        let n = self.derived.len();
        let (mut indeg, mut adj) = (vec![0u32; n], vec![Vec::<usize>::new(); n]);
        for (i, slot) in self.derived.iter().enumerate() {
            let mut seen = Vec::new();
            for &dep in &slot.deps {
                if let NodeKey::Derived(d) = dep {
                    let di = d.0 as usize;
                    if !seen.contains(&di) { seen.push(di); adj[di].push(i); indeg[i] += 1; }
                }
            }
        }
        let mut queue: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
        let mut order = Vec::with_capacity(n);
        while let Some(u) = queue.pop_front() {
            order.push(DerivedId(u as u32));
            for &v in &adj[u] {
                indeg[v] -= 1;
                if indeg[v] == 0 { queue.push_back(v); }
            }
        }
        if order.len() != n {
            return Err(SignalError::SignalCycle { nodes: (0..n).filter(|&i| indeg[i] > 0).map(|i| DerivedId(i as u32)).collect() });
        }
        Ok(order)
    }

    fn gather_inputs(&self, deps: &[NodeKey]) -> Vec<T> {
        deps.iter().map(|&k| self.get_key(k).expect("validated dep key").clone()).collect()
    }

    pub fn get_key(&self, key: NodeKey) -> Result<&T, SignalError> {
        match key {
            NodeKey::Signal(s) => self.signals.get(s.0 as usize).map(|x| &x.value).ok_or(SignalError::UnknownSignal(s)),
            NodeKey::Derived(d) => self.derived.get(d.0 as usize).map(|x| &x.value).ok_or(SignalError::UnknownDerived(d)),
        }
    }
    pub fn get(&self, s: Signal<T>) -> Result<&T, SignalError> { self.get_key(s.key()) }
    pub fn get_derived(&self, d: Derived<T>) -> Result<&T, SignalError> { self.get_key(d.key()) }
    pub fn recompute_count(&self, d: Derived<T>) -> Result<u64, SignalError> {
        self.derived.get(d.id.0 as usize).map(|x| x.recompute_count).ok_or(SignalError::UnknownDerived(d.id))
    }
    pub fn version(&self, key: NodeKey) -> Result<u64, SignalError> {
        match key {
            NodeKey::Signal(s) => self.signals.get(s.0 as usize).map(|x| x.version).ok_or(SignalError::UnknownSignal(s)),
            NodeKey::Derived(d) => self.derived.get(d.0 as usize).map(|x| x.version).ok_or(SignalError::UnknownDerived(d)),
        }
    }

    pub fn set(&mut self, s: Signal<T>, value: T) -> Result<bool, SignalError> {
        let slot = self.signals.get_mut(s.id.0 as usize).ok_or(SignalError::UnknownSignal(s.id))?;
        if slot.value == value { return Ok(false); }
        slot.value = value;
        slot.version = slot.version.wrapping_add(1);
        for &dep in &slot.dependents { self.dirty_derived.set(dep.0 as usize); }
        self.changed_keys.push(s.key());
        Ok(true)
    }

    pub fn flush(&mut self) -> Result<FlushStats, SignalError> {
        if self.topo_stale { self.topo_order = self.compute_topo_order()?; self.topo_stale = false; }
        let mut stats = FlushStats::default();
        if self.dirty_derived.is_empty() { return Ok(stats); }
        for i in 0..self.topo_order.len() {
            let did = self.topo_order[i];
            let idx = did.0 as usize;
            if !self.dirty_derived.contains(idx) { continue; }
            self.dirty_derived.clear(idx);
            let next_val = (self.derived[idx].compute)(&self.gather_inputs(&self.derived[idx].deps));
            let slot = &mut self.derived[idx];
            slot.recompute_count = slot.recompute_count.wrapping_add(1);
            stats.recomputations += 1;
            if next_val != slot.value {
                slot.value = next_val;
                slot.version = slot.version.wrapping_add(1);
                stats.value_changes += 1;
                for &down in &slot.dependents { self.dirty_derived.set(down.0 as usize); }
                self.changed_keys.push(NodeKey::Derived(did));
            } else {
                stats.early_cutoffs += 1;
            }
        }
        Ok(stats)
    }

    pub fn take_changed_keys(&mut self) -> Vec<NodeKey> { std::mem::take(&mut self.changed_keys) }
}

/// Bit-exact scalar carrier for binding reactive graph outputs into `SoaScene` columns.
#[derive(Debug, Clone, Copy)]
pub enum UiValue { U32(u32), F32(f32), U64(u64) }

impl PartialEq for UiValue {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::U32(a), Self::U32(b)) => a == b,
            (Self::F32(a), Self::F32(b)) => a.to_bits() == b.to_bits(),
            (Self::U64(a), Self::U64(b)) => a == b,
            _ => false,
        }
    }
}
impl Eq for UiValue {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeField { ParentIdx, KindFlags, X, Y, Width, Height, RgbaColor, StyleTextRef }

impl NodeField {
    #[inline]
    pub const fn col_mask(self) -> u16 {
        match self {
            Self::ParentIdx => COL_MASK_PARENT_IDX, Self::KindFlags => COL_MASK_KIND_FLAGS,
            Self::X => COL_MASK_X, Self::Y => COL_MASK_Y, Self::Width => COL_MASK_WIDTH,
            Self::Height => COL_MASK_HEIGHT, Self::RgbaColor => COL_MASK_RGBA_COLOR,
            Self::StyleTextRef => COL_MASK_STYLE_TEXT_REF,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SceneBinding { pub source: NodeKey, pub row_index: u32, pub field: NodeField }

#[derive(Debug, Default)]
pub struct SceneSyncDriver { bindings: Vec<SceneBinding> }

impl SceneSyncDriver {
    pub fn new() -> Self { Self::default() }
    pub fn bind(&mut self, source: NodeKey, row_index: u32, field: NodeField) {
        self.bindings.push(SceneBinding { source, row_index, field });
    }

    pub fn flush_into_scene(
        &self, graph: &mut ReactiveGraph<UiValue>, scene: &mut SoaScene, tracker: &mut SceneDirtyTracker,
    ) -> Result<FlushStats, SignalError> {
        let mut stats = graph.flush()?;
        let changed = graph.take_changed_keys();
        if changed.is_empty() { return Ok(stats); }
        for b in &self.bindings {
            if !changed.contains(&b.source) { continue; }
            let idx = b.row_index as usize;
            if idx >= scene.len() { return Err(SoaCodecError::NodeIndexOutOfBounds { index: b.row_index, len: scene.len() }.into()); }
            match (b.field, *graph.get_key(b.source)?) {
                (NodeField::ParentIdx, UiValue::U32(v)) => scene.parent_idx[idx] = v,
                (NodeField::KindFlags, UiValue::U32(v)) => scene.kind_flags[idx] = v,
                (NodeField::X, UiValue::F32(v)) => { validate_finite_f32(ColumnId::X, b.row_index, v)?; scene.x[idx] = v; }
                (NodeField::Y, UiValue::F32(v)) => { validate_finite_f32(ColumnId::Y, b.row_index, v)?; scene.y[idx] = v; }
                (NodeField::Width, UiValue::F32(v)) => { validate_dim_f32(ColumnId::Width, b.row_index, v)?; scene.width[idx] = v; }
                (NodeField::Height, UiValue::F32(v)) => { validate_dim_f32(ColumnId::Height, b.row_index, v)?; scene.height[idx] = v; }
                (NodeField::RgbaColor, UiValue::U32(v)) => scene.rgba_color[idx] = v,
                (NodeField::StyleTextRef, UiValue::U64(v)) => scene.style_text_ref[idx] = v,
                (NodeField::StyleTextRef, _) => return Err(SignalError::TypeMismatch { expected: "UiValue::U64", row_index: b.row_index }),
                (NodeField::X | NodeField::Y | NodeField::Width | NodeField::Height, _) => return Err(SignalError::TypeMismatch { expected: "UiValue::F32", row_index: b.row_index }),
                _ => return Err(SignalError::TypeMismatch { expected: "UiValue::U32", row_index: b.row_index }),
            }
            tracker.mark(b.row_index, b.field.col_mask());
            stats.scene_writes += 1;
        }
        if stats.scene_writes > 0 {
            scene.bump_generation();
            scene.dirty_count = tracker.dirty_count() as u32;
        }
        Ok(stats)
    }
}
