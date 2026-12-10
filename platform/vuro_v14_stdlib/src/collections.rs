// SPDX-License-Identifier: Apache-2.0
//! Perceus FBIP (Functional-But-In-Place) reference-counted collections (`#![forbid(unsafe_code)]`).
//!
//! Stores backing buffers in `Rc<B>` with shared [`FbipTelemetry`] counters proving zero-clone
//! in-place mutation when uniquely owned (`strong_count == 1 && weak_count == 0`) and
//! copy-on-write sibling isolation when shared (`strong_count > 1`).

use std::cell::Cell;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

const MIN_MAP_CAPACITY: usize = 8;

/// Error returned by fallible FBIP collection operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionError {
    IndexOutOfBounds { index: usize, len: usize },
    NonAsciiByte { byte: u8 },
}

impl fmt::Display for CollectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfBounds { index, len } => write!(f, "index {index} out of bounds for length {len}"),
            Self::NonAsciiByte { byte } => write!(f, "byte 0x{byte:02x} is not valid ASCII"),
        }
    }
}

impl std::error::Error for CollectionError {}

/// Snapshot of Perceus in-place reuse versus copy-on-write clone counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FbipStats {
    pub in_place_reuses: u64,
    pub cow_clones: u64,
}

/// Shared refcount-reuse telemetry handle propagated across cloned FBIP siblings.
#[derive(Debug, Clone, Default)]
pub struct FbipTelemetry {
    cell: Rc<Cell<FbipStats>>,
}

impl FbipTelemetry {
    pub fn new() -> Self { Self::default() }
    pub fn snapshot(&self) -> FbipStats { self.cell.get() }
    pub fn reset(&self) { self.cell.set(FbipStats::default()); }

    #[inline]
    fn record_reuse(&self) {
        let mut s = self.cell.get();
        s.in_place_reuses = s.in_place_reuses.saturating_add(1);
        self.cell.set(s);
    }

    #[inline]
    fn record_cow(&self) {
        let mut s = self.cell.get();
        s.cow_clones = s.cow_clones.saturating_add(1);
        self.cell.set(s);
    }
}

#[inline]
fn ensure_unique<'a, B: Clone>(slot: &'a mut Rc<B>, stats: &FbipTelemetry) -> &'a mut B {
    if Rc::strong_count(slot) == 1 && Rc::weak_count(slot) == 0 {
        stats.record_reuse();
    } else {
        *slot = Rc::new((**slot).clone());
        stats.record_cow();
    }
    Rc::get_mut(slot).expect("Rc uniquely owned immediately after uniqueness gate")
}

/// Functional-But-In-Place persistent-value vector backed by refcounted storage.
#[derive(Debug, Clone)]
pub struct FbipVec<T> {
    inner: Rc<Vec<T>>,
    stats: FbipTelemetry,
}

impl<T> Default for FbipVec<T> {
    fn default() -> Self { Self::new() }
}

impl<T> FbipVec<T> {
    pub fn new() -> Self { Self { inner: Rc::new(Vec::new()), stats: FbipTelemetry::new() } }
    pub fn with_capacity(cap: usize) -> Self { Self { inner: Rc::new(Vec::with_capacity(cap)), stats: FbipTelemetry::new() } }
    pub fn from_vec(vec: Vec<T>) -> Self { Self { inner: Rc::new(vec), stats: FbipTelemetry::new() } }
    pub fn with_telemetry(vec: Vec<T>, stats: FbipTelemetry) -> Self { Self { inner: Rc::new(vec), stats } }
    pub fn len(&self) -> usize { self.inner.len() }
    pub fn is_empty(&self) -> bool { self.inner.is_empty() }
    pub fn capacity(&self) -> usize { self.inner.capacity() }
    pub fn strong_count(&self) -> usize { Rc::strong_count(&self.inner) }
    pub fn is_unique(&self) -> bool { Rc::strong_count(&self.inner) == 1 && Rc::weak_count(&self.inner) == 0 }
    pub fn rc_ptr(&self) -> usize { Rc::as_ptr(&self.inner) as usize }
    pub fn data_ptr(&self) -> usize { self.inner.as_ptr() as usize }
    pub fn stats(&self) -> FbipStats { self.stats.snapshot() }
    pub fn telemetry(&self) -> FbipTelemetry { self.stats.clone() }
    pub fn reset_stats(&self) { self.stats.reset(); }
    pub fn as_slice(&self) -> &[T] { self.inner.as_slice() }
    pub fn get(&self, index: usize) -> Option<&T> { self.inner.get(index) }
}

impl<T: Clone> FbipVec<T> {
    pub fn push(mut self, value: T) -> Self {
        ensure_unique(&mut self.inner, &self.stats).push(value);
        self
    }

    pub fn push_mut(&mut self, value: T) {
        ensure_unique(&mut self.inner, &self.stats).push(value);
    }

    pub fn pop(mut self) -> (Self, Option<T>) {
        let popped = self.pop_mut();
        (self, popped)
    }

    pub fn pop_mut(&mut self) -> Option<T> {
        if self.inner.is_empty() { return None; }
        ensure_unique(&mut self.inner, &self.stats).pop()
    }

    pub fn set(mut self, index: usize, value: T) -> Result<Self, CollectionError> {
        self.set_mut(index, value)?;
        Ok(self)
    }

    pub fn set_mut(&mut self, index: usize, value: T) -> Result<T, CollectionError> {
        let len = self.inner.len();
        if index >= len { return Err(CollectionError::IndexOutOfBounds { index, len }); }
        Ok(std::mem::replace(&mut ensure_unique(&mut self.inner, &self.stats)[index], value))
    }

    pub fn swap_remove(mut self, index: usize) -> Result<(Self, T), CollectionError> {
        let len = self.inner.len();
        if index >= len { return Err(CollectionError::IndexOutOfBounds { index, len }); }
        let removed = ensure_unique(&mut self.inner, &self.stats).swap_remove(index);
        Ok((self, removed))
    }

    pub fn reverse(mut self) -> Self {
        ensure_unique(&mut self.inner, &self.stats).reverse();
        self
    }

    pub fn update_in_place<F: FnMut(&mut T)>(mut self, mut f: F) -> Self {
        for item in ensure_unique(&mut self.inner, &self.stats).iter_mut() { f(item); }
        self
    }

    pub fn map_in_place<F: FnMut(T) -> T>(mut self, mut f: F) -> Self {
        for item in ensure_unique(&mut self.inner, &self.stats).iter_mut() { *item = f(item.clone()); }
        self
    }

    pub fn filter_in_place<F: FnMut(&T) -> bool>(mut self, mut pred: F) -> Self {
        ensure_unique(&mut self.inner, &self.stats).retain(|item| pred(item));
        self
    }

    pub fn extend_from_slice(mut self, slice: &[T]) -> Self {
        ensure_unique(&mut self.inner, &self.stats).extend_from_slice(slice);
        self
    }

    pub fn clear(mut self) -> Self {
        if !self.inner.is_empty() { ensure_unique(&mut self.inner, &self.stats).clear(); }
        self
    }

    pub fn into_vec(self) -> Vec<T> {
        match Rc::try_unwrap(self.inner) {
            Ok(vec) => { self.stats.record_reuse(); vec }
            Err(shared) => { self.stats.record_cow(); (*shared).clone() }
        }
    }
}

impl<T: PartialEq> PartialEq for FbipVec<T> {
    fn eq(&self, other: &Self) -> bool { self.inner.as_slice() == other.inner.as_slice() }
}
impl<T: Eq> Eq for FbipVec<T> {}
impl<T> FromIterator<T> for FbipVec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self { Self::from_vec(iter.into_iter().collect()) }
}

/// Functional-But-In-Place UTF-8 string reusing its heap buffer when uniquely owned.
#[derive(Debug, Clone, Default)]
pub struct FbipString {
    inner: Rc<String>,
    stats: FbipTelemetry,
}

impl FbipString {
    pub fn new() -> Self { Self::default() }
    pub fn with_capacity(cap: usize) -> Self { Self { inner: Rc::new(String::with_capacity(cap)), stats: FbipTelemetry::new() } }
    pub fn from_str_slice(s: &str) -> Self { Self { inner: Rc::new(s.to_owned()), stats: FbipTelemetry::new() } }
    pub fn with_telemetry(s: String, stats: FbipTelemetry) -> Self { Self { inner: Rc::new(s), stats } }
    pub fn len(&self) -> usize { self.inner.len() }
    pub fn is_empty(&self) -> bool { self.inner.is_empty() }
    pub fn capacity(&self) -> usize { self.inner.capacity() }
    pub fn char_count(&self) -> usize { self.inner.chars().count() }
    pub fn as_str(&self) -> &str { self.inner.as_str() }
    pub fn strong_count(&self) -> usize { Rc::strong_count(&self.inner) }
    pub fn is_unique(&self) -> bool { Rc::strong_count(&self.inner) == 1 && Rc::weak_count(&self.inner) == 0 }
    pub fn rc_ptr(&self) -> usize { Rc::as_ptr(&self.inner) as usize }
    pub fn data_ptr(&self) -> usize { self.inner.as_ptr() as usize }
    pub fn stats(&self) -> FbipStats { self.stats.snapshot() }

    pub fn push_str(mut self, suffix: &str) -> Self {
        ensure_unique(&mut self.inner, &self.stats).push_str(suffix);
        self
    }

    pub fn push_str_mut(&mut self, suffix: &str) {
        ensure_unique(&mut self.inner, &self.stats).push_str(suffix);
    }

    pub fn push_char(mut self, ch: char) -> Self {
        ensure_unique(&mut self.inner, &self.stats).push(ch);
        self
    }

    pub fn trim_in_place(mut self) -> Self {
        let s = ensure_unique(&mut self.inner, &self.stats);
        let start = s.find(|c: char| !c.is_whitespace()).unwrap_or(s.len());
        let end = s.rfind(|c: char| !c.is_whitespace())
            .map_or(start, |i| i + s[i..].chars().next().map_or(0, char::len_utf8));
        s.truncate(end);
        if start > 0 { s.drain(..start); }
        self
    }

    pub fn to_ascii_lowercase(mut self) -> Self {
        ensure_unique(&mut self.inner, &self.stats).make_ascii_lowercase();
        self
    }

    pub fn to_ascii_uppercase(mut self) -> Self {
        ensure_unique(&mut self.inner, &self.stats).make_ascii_uppercase();
        self
    }

    pub fn replace_ascii_byte(mut self, from: u8, to: u8) -> Result<Self, CollectionError> {
        if !from.is_ascii() { return Err(CollectionError::NonAsciiByte { byte: from }); }
        if !to.is_ascii() { return Err(CollectionError::NonAsciiByte { byte: to }); }
        let target = ensure_unique(&mut self.inner, &self.stats);
        let mut bytes = std::mem::take(target).into_bytes();
        for b in &mut bytes {
            if *b == from { *b = to; }
        }
        *target = String::from_utf8(bytes).expect("ASCII replacement preserves UTF-8");
        Ok(self)
    }

    pub fn truncate_chars(mut self, max_chars: usize) -> Self {
        if let Some((byte_idx, _)) = self.inner.char_indices().nth(max_chars) {
            ensure_unique(&mut self.inner, &self.stats).truncate(byte_idx);
        }
        self
    }

    pub fn clear(mut self) -> Self {
        if !self.inner.is_empty() { ensure_unique(&mut self.inner, &self.stats).clear(); }
        self
    }
}

impl From<&str> for FbipString {
    fn from(s: &str) -> Self { Self::from_str_slice(s) }
}
impl fmt::Display for FbipString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}
impl PartialEq for FbipString {
    fn eq(&self, other: &Self) -> bool { self.as_str() == other.as_str() }
}
impl Eq for FbipString {}
impl PartialOrd for FbipString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}
impl Ord for FbipString {
    fn cmp(&self, other: &Self) -> Ordering { self.as_str().cmp(other.as_str()) }
}
impl Hash for FbipString {
    fn hash<H: Hasher>(&self, state: &mut H) { self.as_str().hash(state); }
}

/// Deterministic FNV-1a hasher with a SplitMix64 avalanche finalizer.
struct DetHasher(u64);

impl Hasher for DetHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        let mut z = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn hash_key<K: Hash + ?Sized>(key: &K) -> u64 {
    let mut h = DetHasher(0xcbf2_9ce4_8422_2325);
    key.hash(&mut h);
    h.finish()
}

#[derive(Debug, Clone)]
struct Bucket<K, V> {
    hash: u64,
    dist: u32,
    key: K,
    value: V,
}

#[derive(Debug, Clone)]
struct RobinHoodTable<K, V> {
    slots: Vec<Option<Bucket<K, V>>>,
    len: usize,
}

impl<K: Eq + Hash, V> RobinHoodTable<K, V> {
    fn with_capacity(requested: usize) -> Self {
        let cap = if requested == 0 { 0 } else { requested.next_power_of_two().max(MIN_MAP_CAPACITY) };
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, || None);
        Self { slots, len: 0 }
    }

    fn ensure_capacity_for_insert(&mut self) {
        let cap = self.slots.len();
        if cap == 0 {
            self.grow(MIN_MAP_CAPACITY);
        } else if (self.len + 1) * 4 > cap * 3 {
            self.grow(cap * 2);
        }
    }

    fn grow(&mut self, new_cap: usize) {
        let mut next = Self::with_capacity(new_cap);
        for mut bucket in self.slots.drain(..).flatten() {
            bucket.dist = 0;
            next.insert_bucket(bucket);
        }
        *self = next;
    }

    fn insert_bucket(&mut self, mut incoming: Bucket<K, V>) -> Option<V> {
        let mask = self.slots.len() - 1;
        let mut idx = (incoming.hash as usize) & mask;
        loop {
            match &mut self.slots[idx] {
                None => {
                    self.slots[idx] = Some(incoming);
                    self.len += 1;
                    return None;
                }
                Some(existing) if existing.hash == incoming.hash && existing.key == incoming.key => {
                    return Some(std::mem::replace(&mut existing.value, incoming.value));
                }
                Some(existing) if existing.dist < incoming.dist => std::mem::swap(existing, &mut incoming),
                Some(_) => {}
            }
            idx = (idx + 1) & mask;
            incoming.dist += 1;
        }
    }

    fn find_index(&self, key: &K, hash: u64) -> Option<usize> {
        let cap = self.slots.len();
        if cap == 0 { return None; }
        let mask = cap - 1;
        let (mut idx, mut dist) = ((hash as usize) & mask, 0u32);
        loop {
            match &self.slots[idx] {
                None => return None,
                Some(b) if b.dist < dist => return None,
                Some(b) if b.hash == hash && b.key == *key => return Some(idx),
                Some(_) => { idx = (idx + 1) & mask; dist += 1; }
            }
        }
    }

    fn remove_by_hash(&mut self, key: &K, hash: u64) -> Option<V> {
        let mut idx = self.find_index(key, hash)?;
        let removed = self.slots[idx].take().map(|b| b.value);
        let mask = self.slots.len() - 1;
        loop {
            let next = (idx + 1) & mask;
            if matches!(&self.slots[next], Some(b) if b.dist > 0) {
                let mut bucket = self.slots[next].take().expect("checked occupied");
                bucket.dist -= 1;
                self.slots[idx] = Some(bucket);
                idx = next;
            } else {
                break;
            }
        }
        self.len -= 1;
        removed
    }
}

/// Open-addressed Robin-Hood hash map with backward-shift deletion and FBIP RC reuse.
#[derive(Debug, Clone)]
pub struct FbipMap<K, V> {
    inner: Rc<RobinHoodTable<K, V>>,
    stats: FbipTelemetry,
}

impl<K: Eq + Hash, V> Default for FbipMap<K, V> {
    fn default() -> Self { Self::new() }
}

impl<K: Eq + Hash, V> FbipMap<K, V> {
    pub fn new() -> Self {
        Self { inner: Rc::new(RobinHoodTable::with_capacity(0)), stats: FbipTelemetry::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let slots = if capacity == 0 { 0 } else { (capacity * 4).div_ceil(3) };
        Self { inner: Rc::new(RobinHoodTable::with_capacity(slots)), stats: FbipTelemetry::new() }
    }

    pub fn len(&self) -> usize { self.inner.len }
    pub fn is_empty(&self) -> bool { self.inner.len == 0 }
    pub fn capacity(&self) -> usize { self.inner.slots.len() }
    pub fn strong_count(&self) -> usize { Rc::strong_count(&self.inner) }
    pub fn is_unique(&self) -> bool { Rc::strong_count(&self.inner) == 1 && Rc::weak_count(&self.inner) == 0 }
    pub fn rc_ptr(&self) -> usize { Rc::as_ptr(&self.inner) as usize }
    pub fn stats(&self) -> FbipStats { self.stats.snapshot() }
    pub fn max_probe_distance(&self) -> u32 { self.inner.slots.iter().flatten().map(|b| b.dist).max().unwrap_or(0) }
    pub fn contains_key(&self, key: &K) -> bool { self.get(key).is_some() }

    pub fn get(&self, key: &K) -> Option<&V> {
        let idx = self.inner.find_index(key, hash_key(key))?;
        self.inner.slots[idx].as_ref().map(|b| &b.value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.inner.slots.iter().flatten().map(|b| (&b.key, &b.value))
    }
}

impl<K: Eq + Hash + Clone, V: Clone> FbipMap<K, V> {
    pub fn insert(mut self, key: K, value: V) -> (Self, Option<V>) {
        let prev = self.insert_mut(key, value);
        (self, prev)
    }

    pub fn insert_mut(&mut self, key: K, value: V) -> Option<V> {
        let hash = hash_key(&key);
        let table = ensure_unique(&mut self.inner, &self.stats);
        table.ensure_capacity_for_insert();
        table.insert_bucket(Bucket { hash, dist: 0, key, value })
    }

    pub fn remove(mut self, key: &K) -> (Self, Option<V>) {
        let prev = self.remove_mut(key);
        (self, prev)
    }

    pub fn remove_mut(&mut self, key: &K) -> Option<V> {
        let hash = hash_key(key);
        self.inner.find_index(key, hash)?;
        ensure_unique(&mut self.inner, &self.stats).remove_by_hash(key, hash)
    }
}

impl<K: Eq + Hash, V: PartialEq> PartialEq for FbipMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}
impl<K: Eq + Hash, V: Eq> Eq for FbipMap<K, V> {}
