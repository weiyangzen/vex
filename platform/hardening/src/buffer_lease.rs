//! External buffer lease state machine, `SharedArrayBuffer` atomic-only access, Wasm 64 KiB page
//! growth guards, and unconditional release-mode 12-width `TypedArray` validation (`G05`, `G07`, `G13`).

use std::sync::atomic::{AtomicU8, Ordering};

/// WebAssembly linear memory page size (64 KiB).
pub const WASM_PAGE_SIZE: usize = 65_536;
/// WebAssembly wasm32 maximum linear memory page count (`65536 * 64 KiB = 4 GiB`).
pub const MAX_WASM_PAGES: u32 = 65_536;
/// Small on-heap `TypedArray` fast-path threshold (`<= 64` bytes).
pub const SMALL_ON_HEAP_THRESHOLD: usize = 64;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferState { Attached = 0, Pinned = 1, Detached = 2, OutOfBounds = 3, Shared = 4, Immutable = 5 }

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOrder { Acquire = 0, Release = 1, AcqRel = 2, SeqCst = 3 }

impl AtomicOrder {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v { 0 => Some(Self::Acquire), 1 => Some(Self::Release), 2 => Some(Self::AcqRel), 3 => Some(Self::SeqCst), _ => None }
    }
    #[inline]
    fn to_load(self) -> Result<Ordering, LeaseError> {
        match self { Self::Acquire => Ok(Ordering::Acquire), Self::SeqCst => Ok(Ordering::SeqCst), _ => Err(LeaseError::InvalidAtomicOrdering) }
    }
    #[inline]
    fn to_store(self) -> Result<Ordering, LeaseError> {
        match self { Self::Release => Ok(Ordering::Release), Self::SeqCst => Ok(Ordering::SeqCst), _ => Err(LeaseError::InvalidAtomicOrdering) }
    }
    #[inline]
    fn to_rmw(self) -> Ordering {
        match self { Self::Acquire => Ordering::Acquire, Self::Release => Ordering::Release, Self::AcqRel => Ordering::AcqRel, Self::SeqCst => Ordering::SeqCst }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    Detached, OutOfBounds, LeaseBusy { active_leases: u32 }, LeaseOverflow, InvalidLease,
    SharedRequiresAtomic, NotShared, SharedCannotDetach, ImmutableBuffer, NotResizable,
    NotWasmMemory, WasmPageLimitExceeded, InvalidBounds,
    UnalignedOffset { byte_offset: u64, align: u64 }, ByteLengthOverflow,
    StaleViewEpoch { expected: u64, actual: u64 }, InvalidAtomicOrdering, InvalidTypedArrayKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseToken { pub epoch: u64 }

/// All 12 ECMA-262 / WebIDL `TypedArray` element kinds (`u8/u8_clamped/i8/u16/i16/u32/i32/f16/f32/f64/i64/u64`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypedArrayKind { U8 = 0, U8Clamped = 1, I8 = 2, U16 = 3, I16 = 4, U32 = 5, I32 = 6, F16 = 7, F32 = 8, F64 = 9, I64 = 10, U64 = 11 }

impl TypedArrayKind {
    pub const ALL: [Self; 12] = [
        Self::U8, Self::U8Clamped, Self::I8, Self::U16, Self::I16, Self::U32,
        Self::I32, Self::F16, Self::F32, Self::F64, Self::I64, Self::U64,
    ];
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::U8), 1 => Some(Self::U8Clamped), 2 => Some(Self::I8),
            3 => Some(Self::U16), 4 => Some(Self::I16), 5 => Some(Self::U32),
            6 => Some(Self::I32), 7 => Some(Self::F16), 8 => Some(Self::F32),
            9 => Some(Self::F64), 10 => Some(Self::I64), 11 => Some(Self::U64),
            _ => None,
        }
    }
    #[inline]
    pub const fn elem_width(self) -> usize {
        match self {
            Self::U8 | Self::U8Clamped | Self::I8 => 1,
            Self::U16 | Self::I16 | Self::F16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::F64 | Self::I64 | Self::U64 => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedTypedArrayView {
    pub kind: TypedArrayKind,
    pub byte_offset: u64,
    pub length: u64,
    pub byte_length: u64,
    pub epoch: u64,
}

/// Unconditional release-mode validator for all 12 `TypedArray` widths (`G07`).
#[inline]
pub fn validate_typed_array_view(
    kind: TypedArrayKind,
    byte_offset: u64,
    length: u64,
    buf_len: u64,
) -> Result<ValidatedTypedArrayView, LeaseError> {
    let w = kind.elem_width() as u64;
    if byte_offset % w != 0 {
        return Err(LeaseError::UnalignedOffset { byte_offset, align: w });
    }
    let byte_length = length.checked_mul(w).ok_or(LeaseError::ByteLengthOverflow)?;
    if (byte_offset as u128) + (byte_length as u128) > (buf_len as u128) {
        return Err(LeaseError::OutOfBounds);
    }
    Ok(ValidatedTypedArrayView { kind, byte_offset, length, byte_length, epoch: 0 })
}

enum BackingStore {
    EmptyDisposed,
    Owned(Vec<u8>),
    /// Strictly atomic storage for `SharedArrayBuffer`: forbids Rust `&mut [u8]` statically & dynamically.
    Shared(Box<[AtomicU8]>),
}

/// Lease-guarded external / JS / Wasm backing buffer (`G05`, `G07`, `G13`).
pub struct ExternalBufferLease {
    state: BufferState,
    active_leases: u32,
    epoch: u64,
    byte_len: usize,
    max_byte_len: usize,
    resizable: bool,
    wasm_pages: u32,
    wasm_max_pages: u32,
    is_wasm: bool,
    on_heap_small: bool,
    backing: BackingStore,
}

impl ExternalBufferLease {
    /// Attached non-resizable buffer; `len == 0` takes the immediate disposal path (zero heap alloc).
    pub fn new_attached(len: usize) -> Self {
        Self {
            state: BufferState::Attached, active_leases: 0, epoch: 0, byte_len: len, max_byte_len: len,
            resizable: false, wasm_pages: 0, wasm_max_pages: 0, is_wasm: false,
            on_heap_small: len <= SMALL_ON_HEAP_THRESHOLD,
            backing: if len == 0 { BackingStore::EmptyDisposed } else { BackingStore::Owned(vec![0u8; len]) },
        }
    }

    pub fn new_resizable(initial_len: usize, max_len: usize) -> Result<Self, LeaseError> {
        if initial_len > max_len { return Err(LeaseError::InvalidBounds); }
        Ok(Self {
            state: BufferState::Attached, active_leases: 0, epoch: 0, byte_len: initial_len, max_byte_len: max_len,
            resizable: true, wasm_pages: 0, wasm_max_pages: 0, is_wasm: false,
            on_heap_small: max_len <= SMALL_ON_HEAP_THRESHOLD,
            backing: if initial_len == 0 { BackingStore::EmptyDisposed } else { BackingStore::Owned(vec![0u8; initial_len]) },
        })
    }

    pub fn new_wasm_memory(initial_pages: u32, max_pages: u32) -> Result<Self, LeaseError> {
        if initial_pages > max_pages || max_pages > MAX_WASM_PAGES {
            return Err(LeaseError::WasmPageLimitExceeded);
        }
        let byte_len = (initial_pages as usize).checked_mul(WASM_PAGE_SIZE).ok_or(LeaseError::ByteLengthOverflow)?;
        let max_byte_len = (max_pages as usize).checked_mul(WASM_PAGE_SIZE).ok_or(LeaseError::ByteLengthOverflow)?;
        Ok(Self {
            state: BufferState::Attached, active_leases: 0, epoch: 0, byte_len, max_byte_len,
            resizable: false, wasm_pages: initial_pages, wasm_max_pages: max_pages, is_wasm: true,
            on_heap_small: false,
            backing: if byte_len == 0 { BackingStore::EmptyDisposed } else { BackingStore::Owned(vec![0u8; byte_len]) },
        })
    }

    pub fn new_shared(len: usize) -> Self {
        let backing = if len == 0 {
            BackingStore::EmptyDisposed
        } else {
            BackingStore::Shared((0..len).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice())
        };
        Self {
            state: BufferState::Shared, active_leases: 0, epoch: 0, byte_len: len, max_byte_len: len,
            resizable: false, wasm_pages: 0, wasm_max_pages: 0, is_wasm: false, on_heap_small: false, backing,
        }
    }

    #[inline] pub const fn state(&self) -> BufferState { self.state }
    #[inline] pub const fn active_leases(&self) -> u32 { self.active_leases }
    #[inline] pub const fn epoch(&self) -> u64 { self.epoch }
    #[inline] pub const fn byte_len(&self) -> usize { self.byte_len }
    #[inline] pub const fn wasm_pages(&self) -> u32 { self.wasm_pages }
    #[inline] pub const fn is_on_heap_small(&self) -> bool { self.on_heap_small }
    #[inline] pub const fn is_backing_disposed(&self) -> bool { matches!(self.backing, BackingStore::EmptyDisposed) }

    pub fn freeze_immutable(&mut self) -> Result<(), LeaseError> {
        if self.active_leases > 0 { return Err(LeaseError::LeaseBusy { active_leases: self.active_leases }); }
        match self.state {
            BufferState::Attached => { self.state = BufferState::Immutable; self.resizable = false; Ok(()) }
            BufferState::Immutable => Ok(()),
            BufferState::Detached => Err(LeaseError::Detached),
            BufferState::OutOfBounds => Err(LeaseError::OutOfBounds),
            BufferState::Shared => Err(LeaseError::SharedRequiresAtomic),
            BufferState::Pinned => Err(LeaseError::LeaseBusy { active_leases: self.active_leases }),
        }
    }

    pub fn acquire_lease(&mut self) -> Result<LeaseToken, LeaseError> {
        if self.state == BufferState::Detached { return Err(LeaseError::Detached); }
        if self.state == BufferState::OutOfBounds { return Err(LeaseError::OutOfBounds); }
        self.active_leases = self.active_leases.checked_add(1).ok_or(LeaseError::LeaseOverflow)?;
        if self.state == BufferState::Attached { self.state = BufferState::Pinned; }
        Ok(LeaseToken { epoch: self.epoch })
    }

    pub fn release_lease(&mut self, token: LeaseToken) -> Result<(), LeaseError> {
        if self.active_leases == 0 || token.epoch != self.epoch { return Err(LeaseError::InvalidLease); }
        self.active_leases -= 1;
        if self.active_leases == 0 && self.state == BufferState::Pinned { self.state = BufferState::Attached; }
        Ok(())
    }

    /// Detaches backing store and bumps `epoch`; rejects with `LeaseBusy` when `active_leases > 0`.
    pub fn detach(&mut self) -> Result<(), LeaseError> {
        if self.state == BufferState::Shared { return Err(LeaseError::SharedCannotDetach); }
        if self.state == BufferState::Immutable { return Err(LeaseError::ImmutableBuffer); }
        if self.active_leases > 0 { return Err(LeaseError::LeaseBusy { active_leases: self.active_leases }); }
        self.backing = BackingStore::EmptyDisposed;
        self.byte_len = 0;
        self.wasm_pages = 0;
        self.state = BufferState::Detached;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(())
    }

    /// Resizes a `ResizableArrayBuffer` and bumps `epoch`; rejects with `LeaseBusy` when `active_leases > 0`.
    pub fn resize(&mut self, new_len: usize) -> Result<(), LeaseError> {
        match self.state {
            BufferState::Detached => return Err(LeaseError::Detached),
            BufferState::Shared => return Err(LeaseError::SharedRequiresAtomic),
            BufferState::Immutable => return Err(LeaseError::ImmutableBuffer),
            _ => {}
        }
        if !self.resizable { return Err(LeaseError::NotResizable); }
        if self.active_leases > 0 { return Err(LeaseError::LeaseBusy { active_leases: self.active_leases }); }
        if new_len > self.max_byte_len { return Err(LeaseError::OutOfBounds); }
        if new_len == 0 {
            self.backing = BackingStore::EmptyDisposed;
        } else {
            match &mut self.backing {
                BackingStore::Owned(v) => v.resize(new_len, 0),
                BackingStore::EmptyDisposed => self.backing = BackingStore::Owned(vec![0u8; new_len]),
                BackingStore::Shared(_) => return Err(LeaseError::SharedRequiresAtomic),
            }
        }
        self.byte_len = new_len;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(())
    }

    /// Grows WebAssembly linear memory by `delta_pages` (64 KiB each), bumping `epoch`.
    pub fn wasm_grow(&mut self, delta_pages: u32) -> Result<u32, LeaseError> {
        if self.state == BufferState::Detached { return Err(LeaseError::Detached); }
        if !self.is_wasm { return Err(LeaseError::NotWasmMemory); }
        if self.active_leases > 0 { return Err(LeaseError::LeaseBusy { active_leases: self.active_leases }); }
        let new_pages = self.wasm_pages.checked_add(delta_pages).ok_or(LeaseError::WasmPageLimitExceeded)?;
        if new_pages > self.wasm_max_pages || new_pages > MAX_WASM_PAGES {
            return Err(LeaseError::WasmPageLimitExceeded);
        }
        let new_bytes = (new_pages as usize).checked_mul(WASM_PAGE_SIZE).ok_or(LeaseError::ByteLengthOverflow)?;
        let old_pages = self.wasm_pages;
        if new_bytes > 0 {
            match &mut self.backing {
                BackingStore::Owned(v) => v.resize(new_bytes, 0),
                BackingStore::EmptyDisposed => self.backing = BackingStore::Owned(vec![0u8; new_bytes]),
                BackingStore::Shared(_) => return Err(LeaseError::SharedRequiresAtomic),
            }
        }
        self.wasm_pages = new_pages;
        self.byte_len = new_bytes;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(old_pages)
    }

    pub fn mark_out_of_bounds(&mut self) -> Result<(), LeaseError> {
        if self.active_leases > 0 { return Err(LeaseError::LeaseBusy { active_leases: self.active_leases }); }
        self.state = BufferState::OutOfBounds;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(())
    }

    pub fn as_slice(&self) -> Result<&[u8], LeaseError> {
        match self.state {
            BufferState::Detached => Err(LeaseError::Detached),
            BufferState::OutOfBounds => Err(LeaseError::OutOfBounds),
            BufferState::Shared => Err(LeaseError::SharedRequiresAtomic),
            _ => match &self.backing {
                BackingStore::EmptyDisposed => Ok(&[]),
                BackingStore::Owned(v) => Ok(v.as_slice()),
                BackingStore::Shared(_) => Err(LeaseError::SharedRequiresAtomic),
            },
        }
    }

    pub fn as_mut_slice(&mut self) -> Result<&mut [u8], LeaseError> {
        match self.state {
            BufferState::Detached => Err(LeaseError::Detached),
            BufferState::OutOfBounds => Err(LeaseError::OutOfBounds),
            BufferState::Shared => Err(LeaseError::SharedRequiresAtomic),
            BufferState::Immutable => Err(LeaseError::ImmutableBuffer),
            _ => match &mut self.backing {
                BackingStore::EmptyDisposed => Ok(&mut []),
                BackingStore::Owned(v) => Ok(v.as_mut_slice()),
                BackingStore::Shared(_) => Err(LeaseError::SharedRequiresAtomic),
            },
        }
    }

    fn shared_slot(&self, offset: usize) -> Result<&AtomicU8, LeaseError> {
        if self.state != BufferState::Shared { return Err(LeaseError::NotShared); }
        match &self.backing {
            BackingStore::Shared(s) => s.get(offset).ok_or(LeaseError::OutOfBounds),
            _ => Err(LeaseError::OutOfBounds),
        }
    }

    pub fn atomic_load_u8(&self, offset: usize, order: AtomicOrder) -> Result<u8, LeaseError> {
        Ok(self.shared_slot(offset)?.load(order.to_load()?))
    }

    pub fn atomic_store_u8(&self, offset: usize, val: u8, order: AtomicOrder) -> Result<(), LeaseError> {
        self.shared_slot(offset)?.store(val, order.to_store()?);
        Ok(())
    }

    pub fn atomic_fetch_add_u8(&self, offset: usize, delta: u8, order: AtomicOrder) -> Result<u8, LeaseError> {
        Ok(self.shared_slot(offset)?.fetch_add(delta, order.to_rmw()))
    }

    pub fn atomic_cmpxchg_u8(&self, offset: usize, expected: u8, new_val: u8, order: AtomicOrder) -> Result<u8, LeaseError> {
        let slot = self.shared_slot(offset)?;
        let succ = order.to_rmw();
        let fail = match succ { Ordering::SeqCst => Ordering::SeqCst, _ => Ordering::Acquire };
        Ok(match slot.compare_exchange(expected, new_val, succ, fail) { Ok(v) | Err(v) => v })
    }

    pub fn validate_view(&self, kind: TypedArrayKind, byte_offset: u64, length: u64) -> Result<ValidatedTypedArrayView, LeaseError> {
        if self.state == BufferState::Detached { return Err(LeaseError::Detached); }
        if self.state == BufferState::OutOfBounds { return Err(LeaseError::OutOfBounds); }
        let mut view = validate_typed_array_view(kind, byte_offset, length, self.byte_len as u64)?;
        view.epoch = self.epoch;
        Ok(view)
    }

    pub fn check_view_live(&self, view: &ValidatedTypedArrayView) -> Result<(), LeaseError> {
        if self.state == BufferState::Detached { return Err(LeaseError::Detached); }
        if self.state == BufferState::OutOfBounds { return Err(LeaseError::OutOfBounds); }
        if view.epoch != self.epoch { return Err(LeaseError::StaleViewEpoch { expected: self.epoch, actual: view.epoch }); }
        validate_typed_array_view(view.kind, view.byte_offset, view.length, self.byte_len as u64)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_lease_pin_detach_resize_and_zero_len_disposal() {
        let empty = ExternalBufferLease::new_attached(0);
        assert!(empty.is_backing_disposed() && empty.is_on_heap_small());
        assert_eq!(empty.as_slice().unwrap(), &[]);

        let mut buf = ExternalBufferLease::new_resizable(32, 128).unwrap();
        buf.as_mut_slice().unwrap()[0] = 0xAB;
        let view = buf.validate_view(TypedArrayKind::U32, 0, 8).unwrap();
        let tok = buf.acquire_lease().unwrap();
        assert_eq!((buf.state(), buf.active_leases()), (BufferState::Pinned, 1));
        assert_eq!(buf.detach(), Err(LeaseError::LeaseBusy { active_leases: 1 }));
        assert_eq!(buf.resize(64), Err(LeaseError::LeaseBusy { active_leases: 1 }));

        buf.release_lease(tok).unwrap();
        buf.resize(16).unwrap();
        assert_eq!(buf.epoch(), 1);
        assert_eq!(buf.check_view_live(&view), Err(LeaseError::StaleViewEpoch { expected: 1, actual: 0 }));
        buf.resize(0).unwrap();
        assert!(buf.is_backing_disposed());
        buf.detach().unwrap();
        assert_eq!((buf.state(), buf.epoch()), (BufferState::Detached, 3));
        assert_eq!(buf.as_slice(), Err(LeaseError::Detached));
        assert_eq!(buf.acquire_lease(), Err(LeaseError::Detached));
    }

    #[test]
    fn wasm_memory_grow_page_limits_and_lease_exclusion() {
        assert_eq!(ExternalBufferLease::new_wasm_memory(1, MAX_WASM_PAGES + 1).err(), Some(LeaseError::WasmPageLimitExceeded));
        let mut mem = ExternalBufferLease::new_wasm_memory(1, 3).unwrap();
        let tok = mem.acquire_lease().unwrap();
        assert_eq!(mem.wasm_grow(1), Err(LeaseError::LeaseBusy { active_leases: 1 }));
        mem.release_lease(tok).unwrap();
        assert_eq!(mem.wasm_grow(2), Ok(1));
        assert_eq!((mem.wasm_pages(), mem.byte_len(), mem.epoch()), (3, 3 * WASM_PAGE_SIZE, 1));
        assert_eq!(mem.wasm_grow(1), Err(LeaseError::WasmPageLimitExceeded));
    }

    #[test]
    fn shared_and_immutable_buffers_enforce_access_safety() {
        let mut sab = ExternalBufferLease::new_shared(16);
        assert_eq!(sab.as_slice(), Err(LeaseError::SharedRequiresAtomic));
        assert_eq!(sab.as_mut_slice(), Err(LeaseError::SharedRequiresAtomic));
        assert_eq!(sab.detach(), Err(LeaseError::SharedCannotDetach));
        sab.atomic_store_u8(4, 10, AtomicOrder::Release).unwrap();
        assert_eq!(sab.atomic_load_u8(4, AtomicOrder::Acquire), Ok(10));
        assert_eq!(sab.atomic_fetch_add_u8(4, 5, AtomicOrder::SeqCst), Ok(10));
        assert_eq!(sab.atomic_cmpxchg_u8(4, 15, 42, AtomicOrder::AcqRel), Ok(15));
        assert_eq!(sab.atomic_load_u8(4, AtomicOrder::SeqCst), Ok(42));
        assert_eq!(sab.atomic_load_u8(4, AtomicOrder::Release), Err(LeaseError::InvalidAtomicOrdering));
        assert_eq!(sab.atomic_store_u8(4, 1, AtomicOrder::Acquire), Err(LeaseError::InvalidAtomicOrdering));

        let mut imm = ExternalBufferLease::new_attached(16);
        imm.as_mut_slice().unwrap()[0] = 77;
        imm.freeze_immutable().unwrap();
        assert_eq!(imm.as_slice().unwrap()[0], 77);
        assert_eq!(imm.as_mut_slice(), Err(LeaseError::ImmutableBuffer));
        assert_eq!(imm.detach(), Err(LeaseError::ImmutableBuffer));
    }

    #[test]
    fn typed_array_12_width_validator_alignment_and_overflow() {
        for kind in TypedArrayKind::ALL {
            let w = kind.elem_width() as u64;
            let v = validate_typed_array_view(kind, w * 2, 4, w * 6).unwrap();
            assert_eq!(v.byte_length, w * 4);
            if w > 1 {
                assert_eq!(validate_typed_array_view(kind, 1, 1, 1024), Err(LeaseError::UnalignedOffset { byte_offset: 1, align: w }));
            }
            assert_eq!(validate_typed_array_view(kind, w * 2, 5, w * 6), Err(LeaseError::OutOfBounds));
        }
        assert_eq!(validate_typed_array_view(TypedArrayKind::F64, 0, u64::MAX / 4, u64::MAX), Err(LeaseError::ByteLengthOverflow));
        assert_eq!(validate_typed_array_view(TypedArrayKind::U8, u64::MAX - 4, 8, u64::MAX), Err(LeaseError::OutOfBounds));
    }
}
