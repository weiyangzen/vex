//! Cross-process `ExternalBufferLeaseV2` over `MAP_SHARED` memory:
//! epoch- & ABA-fenced read/write leases preventing use-after-detach, resize/Wasm-grow epoch
//! invalidation, capability attenuation, and `SharedArrayBuffer` mutable-lease prohibition.

use std::hint::spin_loop;
use std::mem::size_of;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use vuro_hardening::{
    validate_typed_array_view, AtomicOrder, LeaseError, TypedArrayKind, ValidatedTypedArrayView,
    MAX_WASM_PAGES, WASM_PAGE_SIZE,
};
use vuro_runtime_mem::CACHE_LINE_ALIGN;

use crate::shm::{ShmError, ShmRegion};
use crate::{
    VuroBufferLeaseV2, VuroLeaseTokenV2, VURO_BUF_V2_ATTACHED, VURO_BUF_V2_DETACHED,
    VURO_BUF_V2_IMMUTABLE, VURO_BUF_V2_OUT_OF_BOUNDS, VURO_BUF_V2_PINNED, VURO_BUF_V2_SHARED,
    VURO_CAP_BUF_DETACH, VURO_CAP_BUF_FREEZE, VURO_CAP_BUF_READ, VURO_CAP_BUF_RESIZE,
    VURO_CAP_BUF_SAB_ATOMIC, VURO_CAP_BUF_WASM_GROW, VURO_CAP_BUF_WRITE, VURO_LEASE_FLAG_RESIZABLE,
    VURO_LEASE_FLAG_SHARED_ARRAY, VURO_LEASE_FLAG_WASM_MEM, VURO_LEASE_FLAG_ZERO_ON_GROW,
    VURO_LEASE_READERS_MASK, VURO_LEASE_TRANSITION_BIT, VURO_LEASE_V2_MAGIC, VURO_LEASE_WRITER_BIT,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseV2Error {
    Shm(ShmError),
    BadMagic { found: u32 },
    CapabilityDenied { required: u32, available: u32 },
    InvalidBounds,
    Detached,
    OutOfBounds,
    UnalignedOffset { byte_offset: u64, align: u64 },
    ByteLengthOverflow,
    LeaseBusy { active_readers: u32, writer_active: bool },
    LeaseOverflow,
    InvalidLeaseToken,
    StaleEpoch { expected: u64, actual: u64 },
    StaleAbaGeneration { expected: u64, actual: u64 },
    ImmutableBuffer,
    NotResizable,
    NotWasmMemory,
    WasmPageLimitExceeded,
    SharedMutLeaseProhibited,
    SharedRequiresAtomic,
    SharedCannotDetach,
    NotSharedArrayBuffer,
    InvalidAtomicOrdering,
}

impl From<ShmError> for LeaseV2Error { fn from(e: ShmError) -> Self { Self::Shm(e) } }
impl From<LeaseError> for LeaseV2Error {
    fn from(e: LeaseError) -> Self {
        match e {
            LeaseError::Detached => Self::Detached,
            LeaseError::OutOfBounds => Self::OutOfBounds,
            LeaseError::UnalignedOffset { byte_offset, align } => Self::UnalignedOffset { byte_offset, align },
            LeaseError::ByteLengthOverflow => Self::ByteLengthOverflow,
            LeaseError::WasmPageLimitExceeded => Self::WasmPageLimitExceeded,
            LeaseError::InvalidAtomicOrdering => Self::InvalidAtomicOrdering,
            _ => Self::InvalidBounds,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedViewV2 {
    pub inner: ValidatedTypedArrayView,
    pub aba_gen: u64,
}

#[inline]
pub const fn check_bounds_shift(byte_offset: usize, elem_count: usize, byte_len: usize, elem_shift: u32) -> Result<usize, LeaseV2Error> {
    if elem_shift > 3 { return Err(LeaseV2Error::InvalidBounds); }
    let align = 1usize << elem_shift;
    if (byte_offset & (align - 1)) != 0 {
        return Err(LeaseV2Error::UnalignedOffset { byte_offset: byte_offset as u64, align: align as u64 });
    }
    if byte_offset > byte_len || elem_count > ((byte_len - byte_offset) >> elem_shift) {
        return Err(LeaseV2Error::OutOfBounds);
    }
    Ok(elem_count << elem_shift)
}

pub struct ExternalBufferLeaseV2<'a> {
    ctrl: &'a VuroBufferLeaseV2,
    data_base: *mut u8,
    caller_caps: u32,
}

impl<'a> ExternalBufferLeaseV2<'a> {
    pub fn init_attached(shm: &'a ShmRegion, ctrl_offset: usize, data_offset: usize, byte_len: u64, capabilities: u32) -> Result<Self, LeaseV2Error> {
        Self::init_raw(shm, ctrl_offset, data_offset, byte_len, byte_len, VURO_BUF_V2_ATTACHED, 0, capabilities)
    }

    pub fn init_resizable(shm: &'a ShmRegion, ctrl_offset: usize, data_offset: usize, initial_len: u64, max_len: u64, capabilities: u32) -> Result<Self, LeaseV2Error> {
        if initial_len > max_len { return Err(LeaseV2Error::InvalidBounds); }
        Self::init_raw(shm, ctrl_offset, data_offset, initial_len, max_len, VURO_BUF_V2_ATTACHED, VURO_LEASE_FLAG_RESIZABLE | VURO_LEASE_FLAG_ZERO_ON_GROW, capabilities)
    }

    pub fn init_wasm_memory(shm: &'a ShmRegion, ctrl_offset: usize, data_offset: usize, initial_pages: u32, max_pages: u32, capabilities: u32) -> Result<Self, LeaseV2Error> {
        if initial_pages > max_pages || max_pages > MAX_WASM_PAGES { return Err(LeaseV2Error::WasmPageLimitExceeded); }
        let init_bytes = (initial_pages as u64).checked_mul(WASM_PAGE_SIZE as u64).ok_or(LeaseV2Error::ByteLengthOverflow)?;
        let max_bytes = (max_pages as u64).checked_mul(WASM_PAGE_SIZE as u64).ok_or(LeaseV2Error::ByteLengthOverflow)?;
        Self::init_raw(shm, ctrl_offset, data_offset, init_bytes, max_bytes, VURO_BUF_V2_ATTACHED, VURO_LEASE_FLAG_WASM_MEM | VURO_LEASE_FLAG_ZERO_ON_GROW, capabilities)
    }

    pub fn init_shared_array_buffer(shm: &'a ShmRegion, ctrl_offset: usize, data_offset: usize, byte_len: u64, capabilities: u32) -> Result<Self, LeaseV2Error> {
        Self::init_raw(shm, ctrl_offset, data_offset, byte_len, byte_len, VURO_BUF_V2_SHARED, VURO_LEASE_FLAG_SHARED_ARRAY, capabilities)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn init_raw(shm: &'a ShmRegion, ctrl_offset: usize, data_offset: usize, initial_len: u64, max_len: u64, initial_state: u32, flags: u32, capabilities: u32) -> Result<Self, LeaseV2Error> {
        if initial_len > max_len { return Err(LeaseV2Error::InvalidBounds); }
        let max_usize = usize::try_from(max_len).map_err(|_| LeaseV2Error::ByteLengthOverflow)?;
        let ctrl_end = ctrl_offset.checked_add(size_of::<VuroBufferLeaseV2>()).ok_or(LeaseV2Error::ByteLengthOverflow)?;
        let data_end = data_offset.checked_add(max_usize).ok_or(LeaseV2Error::ByteLengthOverflow)?;
        if max_usize > 0 && !(ctrl_end <= data_offset || data_end <= ctrl_offset) { return Err(LeaseV2Error::InvalidBounds); }

        let ctrl_ptr = shm.validate_range(ctrl_offset, size_of::<VuroBufferLeaseV2>(), CACHE_LINE_ALIGN)? as *mut VuroBufferLeaseV2;
        let data_ptr = shm.validate_range(data_offset, max_usize, CACHE_LINE_ALIGN)?;

        unsafe {
            let prev_magic = ptr::read_volatile(&(*ctrl_ptr).magic);
            let next_aba = if prev_magic == VURO_LEASE_V2_MAGIC { (*ctrl_ptr).aba_gen.load(Ordering::Acquire).wrapping_add(1).max(1) } else { 1 };
            let next_epoch = if prev_magic == VURO_LEASE_V2_MAGIC { (*ctrl_ptr).epoch.load(Ordering::Acquire).wrapping_add(1) } else { 0 };
            if max_usize > 0 { ptr::write_bytes(data_ptr, 0, max_usize); }
            ptr::write_bytes(ctrl_ptr as *mut u8, 0, size_of::<VuroBufferLeaseV2>());
            (*ctrl_ptr).state.store(initial_state, Ordering::Relaxed);
            (*ctrl_ptr).epoch.store(next_epoch, Ordering::Relaxed);
            (*ctrl_ptr).aba_gen.store(next_aba, Ordering::Relaxed);
            (*ctrl_ptr).lease_counts.store(0, Ordering::Relaxed);
            (*ctrl_ptr).byte_len.store(initial_len, Ordering::Relaxed);
            (*ctrl_ptr).max_byte_len = max_len;
            (*ctrl_ptr).data_offset = data_offset as u64;
            (*ctrl_ptr).capabilities = capabilities;
            (*ctrl_ptr).flags = flags;
            std::sync::atomic::fence(Ordering::Release);
            ptr::write_volatile(&mut (*ctrl_ptr).magic, VURO_LEASE_V2_MAGIC);
        }
        Self::attach(shm, ctrl_offset, capabilities)
    }

    pub fn attach(shm: &'a ShmRegion, ctrl_offset: usize, caller_caps: u32) -> Result<Self, LeaseV2Error> {
        let ctrl_ptr = shm.validate_range(ctrl_offset, size_of::<VuroBufferLeaseV2>(), CACHE_LINE_ALIGN)? as *const VuroBufferLeaseV2;
        let ctrl = unsafe { &*ctrl_ptr };
        std::sync::atomic::fence(Ordering::Acquire);
        let magic = unsafe { ptr::read_volatile(&ctrl.magic) };
        if magic != VURO_LEASE_V2_MAGIC { return Err(LeaseV2Error::BadMagic { found: magic }); }
        let max_usize = usize::try_from(ctrl.max_byte_len).map_err(|_| LeaseV2Error::ByteLengthOverflow)?;
        let data_off = usize::try_from(ctrl.data_offset).map_err(|_| LeaseV2Error::ByteLengthOverflow)?;
        let data_base = shm.validate_range(data_off, max_usize, CACHE_LINE_ALIGN)?;
        Ok(Self { ctrl, data_base, caller_caps: caller_caps & ctrl.capabilities })
    }

    #[inline] pub const fn control_block(&self) -> &'a VuroBufferLeaseV2 { self.ctrl }
    #[inline] pub const fn capabilities(&self) -> u32 { self.caller_caps }
    #[inline] pub fn state(&self) -> u32 { self.ctrl.state.load(Ordering::Acquire) }
    #[inline] pub fn epoch(&self) -> u64 { self.ctrl.epoch.load(Ordering::Acquire) }
    #[inline] pub fn aba_gen(&self) -> u64 { self.ctrl.aba_gen.load(Ordering::Acquire) }
    #[inline] pub fn byte_len(&self) -> usize { self.ctrl.byte_len.load(Ordering::Acquire) as usize }
    #[inline] pub fn max_byte_len(&self) -> usize { self.ctrl.max_byte_len as usize }
    #[inline] pub fn wasm_pages(&self) -> u32 { (self.byte_len() / WASM_PAGE_SIZE) as u32 }
    #[inline] pub fn active_readers(&self) -> u32 { (self.ctrl.lease_counts.load(Ordering::Acquire) & VURO_LEASE_READERS_MASK) as u32 }
    #[inline] pub fn writer_active(&self) -> bool { (self.ctrl.lease_counts.load(Ordering::Acquire) & VURO_LEASE_WRITER_BIT) != 0 }

    #[inline]
    fn require_caps(&self, req: u32) -> Result<(), LeaseV2Error> {
        if (self.caller_caps & req) != req { Err(LeaseV2Error::CapabilityDenied { required: req, available: self.caller_caps }) } else { Ok(()) }
    }
    #[inline]
    fn is_sab(&self, state: u32) -> bool { state == VURO_BUF_V2_SHARED || (self.ctrl.flags & VURO_LEASE_FLAG_SHARED_ARRAY) != 0 }
    #[inline]
    fn decode_busy(counts: u64) -> LeaseV2Error {
        LeaseV2Error::LeaseBusy { active_readers: (counts & VURO_LEASE_READERS_MASK) as u32, writer_active: (counts & VURO_LEASE_WRITER_BIT) != 0 }
    }

    fn verify_token_fence(&self, epoch: u64, aba_gen: u64) -> Result<(), LeaseV2Error> {
        if self.state() == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
        let cur_aba = self.aba_gen();
        if cur_aba != aba_gen { return Err(LeaseV2Error::StaleAbaGeneration { expected: cur_aba, actual: aba_gen }); }
        let cur_ep = self.epoch();
        if cur_ep != epoch { return Err(LeaseV2Error::StaleEpoch { expected: cur_ep, actual: epoch }); }
        Ok(())
    }

    pub fn acquire_read_token(&self) -> Result<(VuroLeaseTokenV2, *const u8, usize), LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_READ)?;
        let mut spins = 0u32;
        loop {
            let st = self.state();
            if self.is_sab(st) { return Err(LeaseV2Error::SharedRequiresAtomic); }
            if st == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
            if st == VURO_BUF_V2_OUT_OF_BOUNDS { return Err(LeaseV2Error::OutOfBounds); }

            let counts = self.ctrl.lease_counts.load(Ordering::Acquire);
            if (counts & VURO_LEASE_TRANSITION_BIT) != 0 {
                if spins < 128 { spins += 1; spin_loop(); continue; }
                return Err(Self::decode_busy(counts));
            }
            if (counts & VURO_LEASE_WRITER_BIT) != 0 { return Err(Self::decode_busy(counts)); }
            let readers = counts & VURO_LEASE_READERS_MASK;
            if readers == VURO_LEASE_READERS_MASK { return Err(LeaseV2Error::LeaseOverflow); }

            if readers == 0 {
                if self.ctrl.lease_counts.compare_exchange_weak(0, 1 | VURO_LEASE_TRANSITION_BIT, Ordering::AcqRel, Ordering::Acquire).is_err() {
                    spin_loop();
                    continue;
                }
                let st2 = self.state();
                if st2 == VURO_BUF_V2_DETACHED || st2 == VURO_BUF_V2_OUT_OF_BOUNDS || self.is_sab(st2) {
                    self.ctrl.lease_counts.store(0, Ordering::Release);
                    return Err(if self.is_sab(st2) { LeaseV2Error::SharedRequiresAtomic } else if st2 == VURO_BUF_V2_DETACHED { LeaseV2Error::Detached } else { LeaseV2Error::OutOfBounds });
                }
                if st2 == VURO_BUF_V2_ATTACHED { self.ctrl.state.store(VURO_BUF_V2_PINNED, Ordering::Release); }
                let tok = VuroLeaseTokenV2 { epoch: self.epoch(), aba_gen: self.aba_gen(), is_write: 0, reserved: 0 };
                let len = self.byte_len();
                self.ctrl.lease_counts.fetch_and(!VURO_LEASE_TRANSITION_BIT, Ordering::Release);
                return Ok((tok, self.data_base as *const u8, len));
            } else if self.ctrl.lease_counts.compare_exchange_weak(counts, counts + 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                let tok = VuroLeaseTokenV2 { epoch: self.epoch(), aba_gen: self.aba_gen(), is_write: 0, reserved: 0 };
                return Ok((tok, self.data_base as *const u8, self.byte_len()));
            }
            spin_loop();
        }
    }

    pub fn acquire_write_token(&self) -> Result<(VuroLeaseTokenV2, *mut u8, usize), LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_WRITE)?;
        let mut spins = 0u32;
        loop {
            let st = self.state();
            if self.is_sab(st) { return Err(LeaseV2Error::SharedMutLeaseProhibited); }
            match st {
                VURO_BUF_V2_DETACHED => return Err(LeaseV2Error::Detached),
                VURO_BUF_V2_OUT_OF_BOUNDS => return Err(LeaseV2Error::OutOfBounds),
                VURO_BUF_V2_IMMUTABLE => return Err(LeaseV2Error::ImmutableBuffer),
                _ => {}
            }
            let counts = self.ctrl.lease_counts.load(Ordering::Acquire);
            if counts == VURO_LEASE_TRANSITION_BIT && spins < 128 { spins += 1; spin_loop(); continue; }
            if counts != 0 { return Err(Self::decode_busy(counts)); }

            if self.ctrl.lease_counts.compare_exchange_weak(0, VURO_LEASE_WRITER_BIT | VURO_LEASE_TRANSITION_BIT, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                let st2 = self.state();
                if self.is_sab(st2) || st2 == VURO_BUF_V2_DETACHED || st2 == VURO_BUF_V2_OUT_OF_BOUNDS || st2 == VURO_BUF_V2_IMMUTABLE {
                    self.ctrl.lease_counts.store(0, Ordering::Release);
                    return Err(if self.is_sab(st2) { LeaseV2Error::SharedMutLeaseProhibited } else if st2 == VURO_BUF_V2_DETACHED { LeaseV2Error::Detached } else if st2 == VURO_BUF_V2_IMMUTABLE { LeaseV2Error::ImmutableBuffer } else { LeaseV2Error::OutOfBounds });
                }
                if st2 == VURO_BUF_V2_ATTACHED { self.ctrl.state.store(VURO_BUF_V2_PINNED, Ordering::Release); }
                let tok = VuroLeaseTokenV2 { epoch: self.epoch(), aba_gen: self.aba_gen(), is_write: 1, reserved: 0 };
                let len = self.byte_len();
                self.ctrl.lease_counts.store(VURO_LEASE_WRITER_BIT, Ordering::Release);
                return Ok((tok, self.data_base, len));
            }
            spin_loop();
        }
    }

    pub fn release_token(&self, token: VuroLeaseTokenV2) -> Result<(), LeaseV2Error> {
        let cur_aba = self.aba_gen();
        if token.aba_gen != cur_aba { return Err(LeaseV2Error::StaleAbaGeneration { expected: cur_aba, actual: token.aba_gen }); }
        let cur_epoch = self.epoch();
        if token.epoch != cur_epoch { return Err(LeaseV2Error::StaleEpoch { expected: cur_epoch, actual: token.epoch }); }

        if token.is_write != 0 {
            if self.ctrl.lease_counts.compare_exchange(VURO_LEASE_WRITER_BIT, VURO_LEASE_TRANSITION_BIT, Ordering::AcqRel, Ordering::Acquire).is_err() {
                return Err(LeaseV2Error::InvalidLeaseToken);
            }
            if self.state() == VURO_BUF_V2_PINNED { self.ctrl.state.store(VURO_BUF_V2_ATTACHED, Ordering::Release); }
            self.ctrl.lease_counts.store(0, Ordering::Release);
            Ok(())
        } else {
            loop {
                let counts = self.ctrl.lease_counts.load(Ordering::Acquire);
                if (counts & VURO_LEASE_TRANSITION_BIT) != 0 { spin_loop(); continue; }
                let readers = counts & VURO_LEASE_READERS_MASK;
                if readers == 0 || (counts & VURO_LEASE_WRITER_BIT) != 0 { return Err(LeaseV2Error::InvalidLeaseToken); }
                if readers == 1 {
                    if self.ctrl.lease_counts.compare_exchange_weak(1, VURO_LEASE_TRANSITION_BIT, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                        if self.state() == VURO_BUF_V2_PINNED { self.ctrl.state.store(VURO_BUF_V2_ATTACHED, Ordering::Release); }
                        self.ctrl.lease_counts.store(0, Ordering::Release);
                        return Ok(());
                    }
                } else if self.ctrl.lease_counts.compare_exchange_weak(counts, counts - 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return Ok(());
                }
                spin_loop();
            }
        }
    }

    pub fn acquire_read<'b>(&'b self) -> Result<ReadLeaseGuardV2<'b>, LeaseV2Error> where 'a: 'b {
        let (token, ptr, len) = self.acquire_read_token()?;
        Ok(ReadLeaseGuardV2 { lease: self, token, ptr, len })
    }

    pub fn acquire_write<'b>(&'b self) -> Result<WriteLeaseGuardV2<'b>, LeaseV2Error> where 'a: 'b {
        let (token, ptr, len) = self.acquire_write_token()?;
        Ok(WriteLeaseGuardV2 { lease: self, token, ptr, len })
    }

    fn with_exclusive_transition<T, F: FnOnce(&Self) -> Result<T, LeaseV2Error>>(&self, op: F) -> Result<T, LeaseV2Error> {
        let mut spins = 0u32;
        loop {
            let counts = self.ctrl.lease_counts.load(Ordering::Acquire);
            if (counts & (VURO_LEASE_READERS_MASK | VURO_LEASE_WRITER_BIT)) != 0 { return Err(Self::decode_busy(counts)); }
            if (counts & VURO_LEASE_TRANSITION_BIT) != 0 {
                if spins < 128 { spins += 1; spin_loop(); continue; }
                return Err(Self::decode_busy(counts));
            }
            if self.ctrl.lease_counts.compare_exchange_weak(0, VURO_LEASE_TRANSITION_BIT, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                break;
            }
            spin_loop();
        }
        let res = op(self);
        self.ctrl.lease_counts.store(0, Ordering::Release);
        res
    }

    pub fn freeze_immutable(&self) -> Result<(), LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_FREEZE)?;
        self.with_exclusive_transition(|s| {
            let st = s.state();
            if s.is_sab(st) { return Err(LeaseV2Error::SharedRequiresAtomic); }
            if st == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
            if st == VURO_BUF_V2_OUT_OF_BOUNDS { return Err(LeaseV2Error::OutOfBounds); }
            s.ctrl.state.store(VURO_BUF_V2_IMMUTABLE, Ordering::Release);
            s.ctrl.epoch.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    pub fn detach(&self) -> Result<(), LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_DETACH)?;
        let pre = self.state();
        if self.is_sab(pre) { return Err(LeaseV2Error::SharedCannotDetach); }
        if pre == VURO_BUF_V2_IMMUTABLE { return Err(LeaseV2Error::ImmutableBuffer); }
        self.with_exclusive_transition(|s| {
            let st = s.state();
            if s.is_sab(st) { return Err(LeaseV2Error::SharedCannotDetach); }
            if st == VURO_BUF_V2_IMMUTABLE { return Err(LeaseV2Error::ImmutableBuffer); }
            s.ctrl.byte_len.store(0, Ordering::Release);
            s.ctrl.state.store(VURO_BUF_V2_DETACHED, Ordering::Release);
            s.ctrl.epoch.fetch_add(1, Ordering::AcqRel);
            s.ctrl.aba_gen.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    pub fn resize(&self, new_len: usize) -> Result<(), LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_RESIZE)?;
        self.with_exclusive_transition(|s| {
            let st = s.state();
            if s.is_sab(st) { return Err(LeaseV2Error::SharedRequiresAtomic); }
            if st == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
            if st == VURO_BUF_V2_IMMUTABLE { return Err(LeaseV2Error::ImmutableBuffer); }
            if (s.ctrl.flags & VURO_LEASE_FLAG_RESIZABLE) == 0 { return Err(LeaseV2Error::NotResizable); }
            if (new_len as u64) > s.ctrl.max_byte_len { return Err(LeaseV2Error::OutOfBounds); }
            let old_len = s.byte_len();
            if new_len > old_len && (s.ctrl.flags & VURO_LEASE_FLAG_ZERO_ON_GROW) != 0 {
                unsafe { ptr::write_bytes(s.data_base.add(old_len), 0, new_len - old_len); }
            }
            s.ctrl.byte_len.store(new_len as u64, Ordering::Release);
            s.ctrl.epoch.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    pub fn wasm_grow(&self, delta_pages: u32) -> Result<u32, LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_WASM_GROW)?;
        self.with_exclusive_transition(|s| {
            if s.state() == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
            if (s.ctrl.flags & VURO_LEASE_FLAG_WASM_MEM) == 0 { return Err(LeaseV2Error::NotWasmMemory); }
            let old_bytes = s.byte_len();
            let old_pages = (old_bytes / WASM_PAGE_SIZE) as u32;
            let new_pages = old_pages.checked_add(delta_pages).ok_or(LeaseV2Error::WasmPageLimitExceeded)?;
            if new_pages > MAX_WASM_PAGES { return Err(LeaseV2Error::WasmPageLimitExceeded); }
            let new_bytes = (new_pages as u64) * (WASM_PAGE_SIZE as u64);
            if new_bytes > s.ctrl.max_byte_len { return Err(LeaseV2Error::WasmPageLimitExceeded); }
            let nb = new_bytes as usize;
            if nb > old_bytes { unsafe { ptr::write_bytes(s.data_base.add(old_bytes), 0, nb - old_bytes); } }
            s.ctrl.byte_len.store(new_bytes, Ordering::Release);
            s.ctrl.epoch.fetch_add(1, Ordering::AcqRel);
            Ok(old_pages)
        })
    }

    pub fn validate_typed_view(&self, kind: TypedArrayKind, byte_offset: u64, length: u64) -> Result<ValidatedViewV2, LeaseV2Error> {
        let st = self.state();
        if st == VURO_BUF_V2_DETACHED { return Err(LeaseV2Error::Detached); }
        if st == VURO_BUF_V2_OUT_OF_BOUNDS { return Err(LeaseV2Error::OutOfBounds); }
        let (ep, aba) = (self.epoch(), self.aba_gen());
        let mut view = validate_typed_array_view(kind, byte_offset, length, self.byte_len() as u64)?;
        view.epoch = ep;
        Ok(ValidatedViewV2 { inner: view, aba_gen: aba })
    }

    pub fn check_view_live(&self, view: &ValidatedViewV2) -> Result<(), LeaseV2Error> {
        if self.state() == VURO_BUF_V2_OUT_OF_BOUNDS { return Err(LeaseV2Error::OutOfBounds); }
        self.verify_token_fence(view.inner.epoch, view.aba_gen)?;
        validate_typed_array_view(view.inner.kind, view.inner.byte_offset, view.inner.length, self.byte_len() as u64)?;
        Ok(())
    }

    fn sab_check(&self, byte_offset: usize, elem_size: usize) -> Result<*mut u8, LeaseV2Error> {
        self.require_caps(VURO_CAP_BUF_SAB_ATOMIC)?;
        if !self.is_sab(self.state()) { return Err(LeaseV2Error::NotSharedArrayBuffer); }
        if (byte_offset & (elem_size - 1)) != 0 {
            return Err(LeaseV2Error::UnalignedOffset { byte_offset: byte_offset as u64, align: elem_size as u64 });
        }
        let end = byte_offset.checked_add(elem_size).ok_or(LeaseV2Error::ByteLengthOverflow)?;
        if end > self.byte_len() { return Err(LeaseV2Error::OutOfBounds); }
        Ok(unsafe { self.data_base.add(byte_offset) })
    }

    #[inline]
    fn to_rmw_order(order: AtomicOrder) -> Ordering {
        match order { AtomicOrder::Acquire => Ordering::Acquire, AtomicOrder::Release => Ordering::Release, AtomicOrder::AcqRel => Ordering::AcqRel, AtomicOrder::SeqCst => Ordering::SeqCst }
    }

    pub fn sab_atomic_load_u8(&self, byte_offset: usize, order: AtomicOrder) -> Result<u8, LeaseV2Error> {
        let ord = match order { AtomicOrder::Acquire => Ordering::Acquire, AtomicOrder::SeqCst => Ordering::SeqCst, _ => return Err(LeaseV2Error::InvalidAtomicOrdering) };
        Ok(unsafe { (*(self.sab_check(byte_offset, 1)? as *const AtomicU8)).load(ord) })
    }

    pub fn sab_atomic_store_u8(&self, byte_offset: usize, val: u8, order: AtomicOrder) -> Result<(), LeaseV2Error> {
        let ord = match order { AtomicOrder::Release => Ordering::Release, AtomicOrder::SeqCst => Ordering::SeqCst, _ => return Err(LeaseV2Error::InvalidAtomicOrdering) };
        unsafe { (*(self.sab_check(byte_offset, 1)? as *const AtomicU8)).store(val, ord) };
        Ok(())
    }

    pub fn sab_atomic_load_u32(&self, byte_offset: usize, order: AtomicOrder) -> Result<u32, LeaseV2Error> {
        let ord = match order { AtomicOrder::Acquire => Ordering::Acquire, AtomicOrder::SeqCst => Ordering::SeqCst, _ => return Err(LeaseV2Error::InvalidAtomicOrdering) };
        Ok(unsafe { (*(self.sab_check(byte_offset, 4)? as *const AtomicU32)).load(ord) })
    }

    pub fn sab_atomic_store_u32(&self, byte_offset: usize, val: u32, order: AtomicOrder) -> Result<(), LeaseV2Error> {
        let ord = match order { AtomicOrder::Release => Ordering::Release, AtomicOrder::SeqCst => Ordering::SeqCst, _ => return Err(LeaseV2Error::InvalidAtomicOrdering) };
        unsafe { (*(self.sab_check(byte_offset, 4)? as *const AtomicU32)).store(val, ord) };
        Ok(())
    }

    pub fn sab_atomic_fetch_add_u32(&self, byte_offset: usize, delta: u32, order: AtomicOrder) -> Result<u32, LeaseV2Error> {
        Ok(unsafe { (*(self.sab_check(byte_offset, 4)? as *const AtomicU32)).fetch_add(delta, Self::to_rmw_order(order)) })
    }

    pub fn sab_atomic_cmpxchg_u32(&self, byte_offset: usize, expected: u32, desired: u32, order: AtomicOrder) -> Result<u32, LeaseV2Error> {
        let succ = Self::to_rmw_order(order);
        let fail = if succ == Ordering::SeqCst { Ordering::SeqCst } else { Ordering::Acquire };
        let res = unsafe { (*(self.sab_check(byte_offset, 4)? as *const AtomicU32)).compare_exchange(expected, desired, succ, fail) };
        Ok(match res { Ok(v) | Err(v) => v })
    }

    pub fn sab_atomic_fetch_add_u64(&self, byte_offset: usize, delta: u64, order: AtomicOrder) -> Result<u64, LeaseV2Error> {
        Ok(unsafe { (*(self.sab_check(byte_offset, 8)? as *const AtomicU64)).fetch_add(delta, Self::to_rmw_order(order)) })
    }
}

pub struct ReadLeaseGuardV2<'a> {
    lease: &'a ExternalBufferLeaseV2<'a>,
    token: VuroLeaseTokenV2,
    ptr: *const u8,
    len: usize,
}

impl<'a> ReadLeaseGuardV2<'a> {
    #[inline] pub const fn epoch(&self) -> u64 { self.token.epoch }
    #[inline] pub const fn aba_gen(&self) -> u64 { self.token.aba_gen }
    #[inline] pub const fn len(&self) -> usize { self.len }
    #[inline] pub const fn is_empty(&self) -> bool { self.len == 0 }

    #[inline]
    pub fn as_slice(&self) -> Result<&[u8], LeaseV2Error> {
        self.lease.verify_token_fence(self.token.epoch, self.token.aba_gen)?;
        Ok(unsafe { slice::from_raw_parts(self.ptr, self.len) })
    }

    #[inline]
    pub fn subslice_shift(&self, byte_offset: usize, elem_count: usize, elem_shift: u32) -> Result<&[u8], LeaseV2Error> {
        let s = self.as_slice()?;
        let byte_count = check_bounds_shift(byte_offset, elem_count, s.len(), elem_shift)?;
        Ok(&s[byte_offset..byte_offset + byte_count])
    }
}

impl Drop for ReadLeaseGuardV2<'_> {
    fn drop(&mut self) { let _ = self.lease.release_token(self.token); }
}

pub struct WriteLeaseGuardV2<'a> {
    lease: &'a ExternalBufferLeaseV2<'a>,
    token: VuroLeaseTokenV2,
    ptr: *mut u8,
    len: usize,
}

impl<'a> WriteLeaseGuardV2<'a> {
    #[inline] pub const fn epoch(&self) -> u64 { self.token.epoch }
    #[inline] pub const fn aba_gen(&self) -> u64 { self.token.aba_gen }
    #[inline] pub const fn len(&self) -> usize { self.len }
    #[inline] pub const fn is_empty(&self) -> bool { self.len == 0 }

    #[inline]
    pub fn as_slice(&self) -> Result<&[u8], LeaseV2Error> {
        self.lease.verify_token_fence(self.token.epoch, self.token.aba_gen)?;
        Ok(unsafe { slice::from_raw_parts(self.ptr as *const u8, self.len) })
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> Result<&mut [u8], LeaseV2Error> {
        self.lease.verify_token_fence(self.token.epoch, self.token.aba_gen)?;
        Ok(unsafe { slice::from_raw_parts_mut(self.ptr, self.len) })
    }
}

impl Drop for WriteLeaseGuardV2<'_> {
    fn drop(&mut self) { let _ = self.lease.release_token(self.token); }
}
