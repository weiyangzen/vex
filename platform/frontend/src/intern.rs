use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Compact 32-bit interned symbol handle packing `(tid << 26) | local_seq_idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SymId(pub u32);

impl SymId {
    pub const INVALID: SymId = SymId(u32::MAX);
    #[inline] pub const fn new(tid: usize, local_idx: u32) -> Self { Self(((tid as u32) << LOCAL_IDX_BITS) | (local_idx & LOCAL_IDX_MASK)) }
    #[inline] pub const fn tid(self) -> usize { (self.0 >> LOCAL_IDX_BITS) as usize }
    #[inline] pub const fn local_idx(self) -> usize { (self.0 & LOCAL_IDX_MASK) as usize }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ModuleId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct StructId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FnId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LocalId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ExprId(pub u32);

/// Compact 32-bit interned canonical type handle enabling O(1) structural equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TypeId(pub u32);

impl TypeId {
    pub const I32: TypeId = TypeId(0);
    pub const I64: TypeId = TypeId(1);
    pub const U32: TypeId = TypeId(2);
    pub const U64: TypeId = TypeId(3);
    pub const F32: TypeId = TypeId(4);
    pub const F64: TypeId = TypeId(5);
    pub const BOOL: TypeId = TypeId(6);
    pub const STR: TypeId = TypeId(7);
    pub const VOID: TypeId = TypeId(8);
    pub const ARENA: TypeId = TypeId(9);
    pub const ERROR: TypeId = TypeId(10);

    #[inline] pub const fn is_int(self) -> bool { matches!(self, Self::I32 | Self::I64 | Self::U32 | Self::U64) }
    #[inline] pub const fn is_signed_int(self) -> bool { matches!(self, Self::I32 | Self::I64) }
    #[inline] pub const fn is_float(self) -> bool { matches!(self, Self::F32 | Self::F64) }
    #[inline] pub const fn is_numeric(self) -> bool { self.is_int() || self.is_float() }
    #[inline] pub const fn is_prim(self) -> bool { self.0 <= Self::VOID.0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PrimType { I32 = 0, I64 = 1, U32 = 2, U64 = 3, F32 = 4, F64 = 5, Bool = 6, Str = 7, Void = 8 }

impl PrimType {
    #[inline] pub const fn to_type_id(self) -> TypeId { TypeId(self as u32) }
    #[inline] pub const fn size_align(self) -> (u32, u32) {
        match self {
            PrimType::I32 | PrimType::U32 | PrimType::F32 => (4, 4),
            PrimType::I64 | PrimType::U64 | PrimType::F64 => (8, 8),
            PrimType::Bool => (1, 1),
            PrimType::Str => (16, 8),
            PrimType::Void => (0, 1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeKind {
    Prim(PrimType), Arena, Error, Struct(StructId), Table(TypeId),
    TableView(TypeId), Stream(TypeId), Pool(TypeId), Handle(TypeId), Slice(TypeId), Option(TypeId),
}

const MAX_LOCAL_SLABS: usize = 64;
const LOCAL_IDX_BITS: u32 = 26;
const LOCAL_IDX_MASK: u32 = (1 << LOCAL_IDX_BITS) - 1;
const NUM_SHARDS: usize = 64;
const SHARD_MASK: usize = NUM_SHARDS - 1;
const BASE_CHUNK: usize = 1024;
const MAX_CHUNKS: usize = 20;
const BYTE_SLAB_SIZE: usize = 64 * 1024;

static EMPTY_SENTINEL: u8 = 0;
static NEXT_THREAD_SLOT: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static THREAD_SLOT: usize = NEXT_THREAD_SLOT.fetch_add(1, Ordering::Relaxed) % MAX_LOCAL_SLABS;
}

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    hash_u64(h)
}

#[inline]
fn hash_u64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^ (x >> 33)
}

#[inline]
fn geom_coord(idx: usize, base_chunk: usize) -> (usize, usize) {
    let s = (idx / base_chunk) + 1;
    let k = (usize::BITS - 1 - s.leading_zeros()) as usize;
    (k, idx - ((1usize << k) - 1) * base_chunk)
}

struct StrSlot { ptr: AtomicPtr<u8>, len: AtomicU32 }

struct LocalWriter {
    next_idx: u32,
    current_slab: *mut u8,
    current_cap: usize,
    slab_used: usize,
    all_slabs: Vec<(*mut u8, usize)>,
    chunk_lens: [usize; MAX_CHUNKS],
}

impl LocalWriter {
    fn alloc_slab(cap: usize) -> *mut u8 {
        let mut v = vec![0u8; cap].into_boxed_slice();
        let p = v.as_mut_ptr();
        let _ = Box::into_raw(v);
        p
    }
    fn new() -> Self {
        Self { next_idx: 0, current_slab: ptr::null_mut(), current_cap: 0, slab_used: 0, all_slabs: Vec::new(), chunk_lens: [0; MAX_CHUNKS] }
    }
}

/// Cache-line-isolated per-worker string arena (`locals[tid]`). Wait-free reads via Acquire loads.
#[repr(align(64))]
struct LocalSlab {
    chunks: [AtomicPtr<StrSlot>; MAX_CHUNKS],
    writer: Mutex<LocalWriter>,
}

impl LocalSlab {
    fn new() -> Self {
        Self { chunks: std::array::from_fn(|_| AtomicPtr::new(ptr::null_mut())), writer: Mutex::new(LocalWriter::new()) }
    }

    fn push_str(&self, tid: usize, s: &str) -> SymId {
        let mut w = self.writer.lock().expect("local slab lock poisoned");
        let local_idx = w.next_idx as usize;
        assert!(local_idx < (LOCAL_IDX_MASK as usize), "InternPool local index overflow");
        let bytes = s.as_bytes();
        let data_ptr = if bytes.is_empty() {
            &EMPTY_SENTINEL as *const u8 as *mut u8
        } else if bytes.len() > BYTE_SLAB_SIZE {
            let p = LocalWriter::alloc_slab(bytes.len());
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()); }
            w.all_slabs.push((p, bytes.len()));
            p
        } else {
            if w.slab_used + bytes.len() > w.current_cap {
                let p = LocalWriter::alloc_slab(BYTE_SLAB_SIZE);
                w.current_slab = p;
                w.current_cap = BYTE_SLAB_SIZE;
                w.slab_used = 0;
                w.all_slabs.push((p, BYTE_SLAB_SIZE));
            }
            let p = unsafe { w.current_slab.add(w.slab_used) };
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()); }
            w.slab_used += bytes.len();
            p
        };

        let (k, in_chunk) = geom_coord(local_idx, BASE_CHUNK);
        let mut cptr = self.chunks[k].load(Ordering::Relaxed);
        if cptr.is_null() {
            let cap = BASE_CHUNK << k;
            let v: Vec<StrSlot> = (0..cap).map(|_| StrSlot { ptr: AtomicPtr::new(ptr::null_mut()), len: AtomicU32::new(0) }).collect();
            let raw = Box::into_raw(v.into_boxed_slice()) as *mut StrSlot;
            w.chunk_lens[k] = cap;
            self.chunks[k].store(raw, Ordering::Release);
            cptr = raw;
        }
        unsafe {
            let slot = &*cptr.add(in_chunk);
            slot.len.store(bytes.len() as u32, Ordering::Relaxed);
            slot.ptr.store(data_ptr, Ordering::Release);
        }
        w.next_idx += 1;
        SymId::new(tid, local_idx as u32)
    }

    #[inline]
    fn get(&self, local_idx: usize) -> &str {
        let (k, in_chunk) = geom_coord(local_idx, BASE_CHUNK);
        let cptr = self.chunks[k].load(Ordering::Acquire);
        unsafe {
            let slot = &*cptr.add(in_chunk);
            let p = slot.ptr.load(Ordering::Acquire);
            let len = slot.len.load(Ordering::Relaxed) as usize;
            std::str::from_utf8_unchecked(slice::from_raw_parts(p as *const u8, len))
        }
    }
}

impl Drop for LocalSlab {
    fn drop(&mut self) {
        let w = self.writer.get_mut().expect("local slab drop");
        for k in 0..MAX_CHUNKS {
            let p = *self.chunks[k].get_mut();
            if !p.is_null() {
                unsafe { drop(Box::from_raw(ptr::slice_from_raw_parts_mut(p, w.chunk_lens[k]))); }
            }
        }
        for (p, cap) in w.all_slabs.drain(..) {
            unsafe { drop(Box::from_raw(ptr::slice_from_raw_parts_mut(p, cap))); }
        }
    }
}

struct HashSlot { key: AtomicU64, id_plus_one: AtomicU32 }

struct AtomicHashTable { entries: Box<[HashSlot]>, mask: usize }

impl AtomicHashTable {
    fn new(cap: usize) -> Box<Self> {
        let entries: Vec<HashSlot> = (0..cap).map(|_| HashSlot { key: AtomicU64::new(0), id_plus_one: AtomicU32::new(0) }).collect();
        Box::new(Self { entries: entries.into_boxed_slice(), mask: cap - 1 })
    }
}

struct ShardWriter { len: usize, retired: Vec<*mut AtomicHashTable> }

/// Cache-line-isolated hash shard with wait-free Acquire read probes.
#[repr(align(64))]
struct Shard {
    table: AtomicPtr<AtomicHashTable>,
    writer: Mutex<ShardWriter>,
}

impl Shard {
    fn new() -> Self {
        Self { table: AtomicPtr::new(Box::into_raw(AtomicHashTable::new(128))), writer: Mutex::new(ShardWriter { len: 0, retired: Vec::new() }) }
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        let p = *self.table.get_mut();
        if !p.is_null() { unsafe { drop(Box::from_raw(p)); } }
        for old in self.writer.get_mut().unwrap().retired.drain(..) {
            unsafe { drop(Box::from_raw(old)); }
        }
    }
}

/// 32-thread lock-free-read sharded `InternPool` (C-ZIG Rule ZIG-1).
pub struct InternPool {
    locals: Box<[LocalSlab; MAX_LOCAL_SLABS]>,
    shards: Box<[Shard; NUM_SHARDS]>,
}

unsafe impl Send for InternPool {}
unsafe impl Sync for InternPool {}

impl InternPool {
    pub fn new() -> Self {
        let locals: Vec<LocalSlab> = (0..MAX_LOCAL_SLABS).map(|_| LocalSlab::new()).collect();
        let shards: Vec<Shard> = (0..NUM_SHARDS).map(|_| Shard::new()).collect();
        Self {
            locals: locals.into_boxed_slice().try_into().ok().unwrap(),
            shards: shards.into_boxed_slice().try_into().ok().unwrap(),
        }
    }

    #[inline]
    pub fn intern(&self, s: &str) -> SymId {
        self.intern_on_tid(THREAD_SLOT.with(|&t| t), s)
    }

    pub fn intern_on_tid(&self, tid: usize, s: &str) -> SymId {
        let tid = tid % MAX_LOCAL_SLABS;
        let h = hash_bytes(s.as_bytes());
        let shard = &self.shards[((h >> 32) as usize) & SHARD_MASK];

        if let Some(found) = self.probe(shard.table.load(Ordering::Acquire), h, s) {
            return found;
        }
        let mut w = shard.writer.lock().expect("shard lock poisoned");
        let cur_ptr = shard.table.load(Ordering::Relaxed);
        if let Some(found) = self.probe(cur_ptr, h, s) {
            return found;
        }
        let cur = unsafe { &*cur_ptr };
        let table_ptr = if (w.len + 1) * 10 >= cur.entries.len() * 7 {
            let next = AtomicHashTable::new(cur.entries.len() * 2);
            for slot in cur.entries.iter() {
                let raw = slot.id_plus_one.load(Ordering::Relaxed);
                if raw != 0 {
                    let sh = slot.key.load(Ordering::Relaxed);
                    let mut idx = (sh as usize) & next.mask;
                    while next.entries[idx].id_plus_one.load(Ordering::Relaxed) != 0 {
                        idx = (idx + 1) & next.mask;
                    }
                    next.entries[idx].key.store(sh, Ordering::Relaxed);
                    next.entries[idx].id_plus_one.store(raw, Ordering::Relaxed);
                }
            }
            let next_raw = Box::into_raw(next);
            w.retired.push(cur_ptr);
            shard.table.store(next_raw, Ordering::Release);
            next_raw
        } else {
            cur_ptr
        };
        let sym = self.locals[tid].push_str(tid, s);
        let tbl = unsafe { &*table_ptr };
        let mut idx = (h as usize) & tbl.mask;
        while tbl.entries[idx].id_plus_one.load(Ordering::Relaxed) != 0 {
            idx = (idx + 1) & tbl.mask;
        }
        tbl.entries[idx].key.store(h, Ordering::Relaxed);
        tbl.entries[idx].id_plus_one.store(sym.0 + 1, Ordering::Release);
        w.len += 1;
        sym
    }

    #[inline]
    fn probe(&self, table_ptr: *const AtomicHashTable, h: u64, s: &str) -> Option<SymId> {
        let tbl = unsafe { &*table_ptr };
        let mut idx = (h as usize) & tbl.mask;
        loop {
            let slot = &tbl.entries[idx];
            let raw = slot.id_plus_one.load(Ordering::Acquire);
            if raw == 0 { return None; }
            if slot.key.load(Ordering::Relaxed) == h {
                let sym = SymId(raw - 1);
                if self.resolve(sym) == s { return Some(sym); }
            }
            idx = (idx + 1) & tbl.mask;
        }
    }

    #[inline]
    pub fn resolve(&self, sym: SymId) -> &str {
        self.locals[sym.tid()].get(sym.local_idx())
    }

    pub fn format_path(&self, path: &[SymId]) -> String {
        let mut out = String::new();
        for (i, &seg) in path.iter().enumerate() {
            if i > 0 { out.push_str("::"); }
            out.push_str(self.resolve(seg));
        }
        out
    }
}

impl Default for InternPool { fn default() -> Self { Self::new() } }
impl std::fmt::Debug for InternPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("InternPool").finish_non_exhaustive() }
}

const TYPE_BASE_CHUNK: usize = 256;
const TYPE_MAX_CHUNKS: usize = 16;

#[inline]
fn encode_type_kind(kind: TypeKind) -> u64 {
    match kind {
        TypeKind::Prim(p) => p as u64,
        TypeKind::Arena => 1u64 << 32,
        TypeKind::Error => 2u64 << 32,
        TypeKind::Struct(s) => (3u64 << 32) | s.0 as u64,
        TypeKind::Table(t) => (4u64 << 32) | t.0 as u64,
        TypeKind::TableView(t) => (5u64 << 32) | t.0 as u64,
        TypeKind::Stream(t) => (6u64 << 32) | t.0 as u64,
        TypeKind::Pool(t) => (7u64 << 32) | t.0 as u64,
        TypeKind::Handle(t) => (8u64 << 32) | t.0 as u64,
        TypeKind::Slice(t) => (9u64 << 32) | t.0 as u64,
        TypeKind::Option(t) => (10u64 << 32) | t.0 as u64,
    }
}

#[inline]
fn decode_type_kind(raw: u64) -> TypeKind {
    let payload = raw as u32;
    match (raw >> 32) as u32 {
        0 => TypeKind::Prim(match payload {
            0 => PrimType::I32, 1 => PrimType::I64, 2 => PrimType::U32, 3 => PrimType::U64,
            4 => PrimType::F32, 5 => PrimType::F64, 6 => PrimType::Bool, 7 => PrimType::Str,
            _ => PrimType::Void,
        }),
        1 => TypeKind::Arena,
        2 => TypeKind::Error,
        3 => TypeKind::Struct(StructId(payload)),
        4 => TypeKind::Table(TypeId(payload)),
        5 => TypeKind::TableView(TypeId(payload)),
        6 => TypeKind::Stream(TypeId(payload)),
        7 => TypeKind::Pool(TypeId(payload)),
        8 => TypeKind::Handle(TypeId(payload)),
        9 => TypeKind::Slice(TypeId(payload)),
        _ => TypeKind::Option(TypeId(payload)),
    }
}

struct TypePoolWriter { len: usize, chunk_lens: [usize; TYPE_MAX_CHUNKS], retired: Vec<*mut AtomicHashTable> }

/// Lock-free-read structural type interner (zero RwLock contention across 32 threads).
pub struct TypePool {
    chunks: [AtomicPtr<AtomicU64>; TYPE_MAX_CHUNKS],
    table: AtomicPtr<AtomicHashTable>,
    writer: Mutex<TypePoolWriter>,
}

unsafe impl Send for TypePool {}
unsafe impl Sync for TypePool {}

impl TypePool {
    pub fn new() -> Self {
        let pool = Self {
            chunks: std::array::from_fn(|_| AtomicPtr::new(ptr::null_mut())),
            table: AtomicPtr::new(Box::into_raw(AtomicHashTable::new(256))),
            writer: Mutex::new(TypePoolWriter { len: 0, chunk_lens: [0; TYPE_MAX_CHUNKS], retired: Vec::new() }),
        };
        for kind in [
            TypeKind::Prim(PrimType::I32), TypeKind::Prim(PrimType::I64), TypeKind::Prim(PrimType::U32),
            TypeKind::Prim(PrimType::U64), TypeKind::Prim(PrimType::F32), TypeKind::Prim(PrimType::F64),
            TypeKind::Prim(PrimType::Bool), TypeKind::Prim(PrimType::Str), TypeKind::Prim(PrimType::Void),
            TypeKind::Arena, TypeKind::Error,
        ] {
            let mut w = pool.writer.lock().unwrap();
            let idx = w.len;
            pool.store_chunk(&mut w, idx, encode_type_kind(kind));
            w.len += 1;
        }
        pool
    }

    fn store_chunk(&self, w: &mut TypePoolWriter, idx: usize, enc: u64) {
        let (k, in_chunk) = geom_coord(idx, TYPE_BASE_CHUNK);
        let mut cptr = self.chunks[k].load(Ordering::Relaxed);
        if cptr.is_null() {
            let cap = TYPE_BASE_CHUNK << k;
            let v: Vec<AtomicU64> = (0..cap).map(|_| AtomicU64::new(0)).collect();
            let raw = Box::into_raw(v.into_boxed_slice()) as *mut AtomicU64;
            w.chunk_lens[k] = cap;
            self.chunks[k].store(raw, Ordering::Release);
            cptr = raw;
        }
        unsafe { (*cptr.add(in_chunk)).store(enc, Ordering::Release); }
    }

    #[inline]
    pub fn intern(&self, kind: TypeKind) -> TypeId {
        match kind {
            TypeKind::Prim(p) => return p.to_type_id(),
            TypeKind::Arena => return TypeId::ARENA,
            TypeKind::Error => return TypeId::ERROR,
            _ => {}
        }
        let enc = encode_type_kind(kind);
        let h = hash_u64(enc);
        if let Some(id) = self.probe(self.table.load(Ordering::Acquire), h, enc) {
            return id;
        }
        let mut w = self.writer.lock().expect("type pool lock poisoned");
        let cur_ptr = self.table.load(Ordering::Relaxed);
        if let Some(id) = self.probe(cur_ptr, h, enc) {
            return id;
        }
        let cur = unsafe { &*cur_ptr };
        let table_ptr = if (w.len + 1) * 10 >= cur.entries.len() * 7 {
            let next = AtomicHashTable::new(cur.entries.len() * 2);
            for slot in cur.entries.iter() {
                let raw_id = slot.id_plus_one.load(Ordering::Relaxed);
                if raw_id != 0 {
                    let se = slot.key.load(Ordering::Relaxed);
                    let mut idx = (hash_u64(se) as usize) & next.mask;
                    while next.entries[idx].id_plus_one.load(Ordering::Relaxed) != 0 {
                        idx = (idx + 1) & next.mask;
                    }
                    next.entries[idx].key.store(se, Ordering::Relaxed);
                    next.entries[idx].id_plus_one.store(raw_id, Ordering::Relaxed);
                }
            }
            let next_raw = Box::into_raw(next);
            w.retired.push(cur_ptr);
            self.table.store(next_raw, Ordering::Release);
            next_raw
        } else {
            cur_ptr
        };
        let new_idx = w.len;
        let id = TypeId(new_idx as u32);
        self.store_chunk(&mut w, new_idx, enc);
        let tbl = unsafe { &*table_ptr };
        let mut idx = (h as usize) & tbl.mask;
        while tbl.entries[idx].id_plus_one.load(Ordering::Relaxed) != 0 {
            idx = (idx + 1) & tbl.mask;
        }
        tbl.entries[idx].key.store(enc, Ordering::Relaxed);
        tbl.entries[idx].id_plus_one.store(id.0 + 1, Ordering::Release);
        w.len += 1;
        id
    }

    #[inline]
    fn probe(&self, table_ptr: *const AtomicHashTable, h: u64, enc: u64) -> Option<TypeId> {
        let tbl = unsafe { &*table_ptr };
        let mut idx = (h as usize) & tbl.mask;
        loop {
            let slot = &tbl.entries[idx];
            let raw = slot.id_plus_one.load(Ordering::Acquire);
            if raw == 0 { return None; }
            if slot.key.load(Ordering::Relaxed) == enc { return Some(TypeId(raw - 1)); }
            idx = (idx + 1) & tbl.mask;
        }
    }

    #[inline]
    pub fn get(&self, id: TypeId) -> TypeKind {
        match id {
            TypeId::I32 => TypeKind::Prim(PrimType::I32), TypeId::I64 => TypeKind::Prim(PrimType::I64),
            TypeId::U32 => TypeKind::Prim(PrimType::U32), TypeId::U64 => TypeKind::Prim(PrimType::U64),
            TypeId::F32 => TypeKind::Prim(PrimType::F32), TypeId::F64 => TypeKind::Prim(PrimType::F64),
            TypeId::BOOL => TypeKind::Prim(PrimType::Bool), TypeId::STR => TypeKind::Prim(PrimType::Str),
            TypeId::VOID => TypeKind::Prim(PrimType::Void), TypeId::ARENA => TypeKind::Arena,
            TypeId::ERROR => TypeKind::Error,
            _ => {
                let (k, in_chunk) = geom_coord(id.0 as usize, TYPE_BASE_CHUNK);
                let cptr = self.chunks[k].load(Ordering::Acquire);
                decode_type_kind(unsafe { (*cptr.add(in_chunk)).load(Ordering::Acquire) })
            }
        }
    }

    pub fn format_type(&self, id: TypeId, struct_names: &[String]) -> String {
        match self.get(id) {
            TypeKind::Prim(PrimType::I32) => "i32".into(), TypeKind::Prim(PrimType::I64) => "i64".into(),
            TypeKind::Prim(PrimType::U32) => "u32".into(), TypeKind::Prim(PrimType::U64) => "u64".into(),
            TypeKind::Prim(PrimType::F32) => "f32".into(), TypeKind::Prim(PrimType::F64) => "f64".into(),
            TypeKind::Prim(PrimType::Bool) => "bool".into(), TypeKind::Prim(PrimType::Str) => "str".into(),
            TypeKind::Prim(PrimType::Void) => "void".into(), TypeKind::Arena => "Arena".into(),
            TypeKind::Error => "<error>".into(),
            TypeKind::Struct(sid) => struct_names.get(sid.0 as usize).cloned().unwrap_or_else(|| format!("Struct#{}", sid.0)),
            TypeKind::Table(t) => format!("Table<{}>", self.format_type(t, struct_names)),
            TypeKind::TableView(t) => format!("TableView<{}>", self.format_type(t, struct_names)),
            TypeKind::Stream(t) => format!("Stream<{}>", self.format_type(t, struct_names)),
            TypeKind::Pool(t) => format!("Pool<{}>", self.format_type(t, struct_names)),
            TypeKind::Handle(t) => format!("Handle<{}>", self.format_type(t, struct_names)),
            TypeKind::Slice(t) => format!("Slice<{}>", self.format_type(t, struct_names)),
            TypeKind::Option(t) => format!("Option<{}>", self.format_type(t, struct_names)),
        }
    }
}

impl Drop for TypePool {
    fn drop(&mut self) {
        let p = *self.table.get_mut();
        if !p.is_null() { unsafe { drop(Box::from_raw(p)); } }
        let w = self.writer.get_mut().expect("type pool drop");
        for old in w.retired.drain(..) { unsafe { drop(Box::from_raw(old)); } }
        for k in 0..TYPE_MAX_CHUNKS {
            let cp = *self.chunks[k].get_mut();
            if !cp.is_null() { unsafe { drop(Box::from_raw(ptr::slice_from_raw_parts_mut(cp, w.chunk_lens[k]))); } }
        }
    }
}

impl Default for TypePool { fn default() -> Self { Self::new() } }
impl std::fmt::Debug for TypePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("TypePool").finish_non_exhaustive() }
}
