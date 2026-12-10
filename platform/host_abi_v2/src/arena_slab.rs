//! Lock-free shared-memory zero-copy Arena slab slots with 64-byte alignment and ABA generation counters.

use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{VURO_SLAB_STATE_ALLOCATED, VURO_SLAB_STATE_FREE, VURO_SLAB_STATE_PUBLISHED};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabError {
    SlabExhausted,
    InvalidSlotIndex { slot_idx: u32, slot_count: u32 },
    PayloadExceedsSlot { len: usize, slot_size: u32 },
    StaleAbaGeneration { slot_idx: u32, expected_gen: u32, actual_word: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabTicket {
    pub slot_idx: u32,
    pub aba_gen: u32,
}

#[inline] pub const fn pack_slab_ctrl(aba_gen: u32, state: u32) -> u64 { ((aba_gen as u64) << 32) | (state as u64) }
#[inline] pub const fn unpack_slab_ctrl(word: u64) -> (u32, u32) { ((word >> 32) as u32, (word & 0xFFFF_FFFF) as u32) }

#[derive(Clone, Copy)]
pub struct SharedArenaSlab<'a> {
    ctrl: &'a [AtomicU64],
    data_base: *mut u8,
    slot_count: u32,
    slot_size: u32,
}

impl<'a> SharedArenaSlab<'a> {
    pub unsafe fn from_raw_parts(ctrl_ptr: *const AtomicU64, data_base: *mut u8, slot_count: u32, slot_size: u32) -> Self {
        let ctrl = if slot_count == 0 { &[] } else { slice::from_raw_parts(ctrl_ptr, slot_count as usize) };
        Self { ctrl, data_base, slot_count, slot_size }
    }

    pub fn reset_all(&self) {
        for slot in self.ctrl {
            slot.store(pack_slab_ctrl(0, VURO_SLAB_STATE_FREE), Ordering::Release);
        }
    }

    #[inline] pub const fn slot_count(&self) -> u32 { self.slot_count }
    #[inline] pub const fn slot_size(&self) -> u32 { self.slot_size }

    pub fn try_alloc(&self, alloc_cursor: &AtomicU64, len: usize) -> Result<SlabTicket, SlabError> {
        if self.slot_count == 0 { return Err(SlabError::SlabExhausted); }
        if len > self.slot_size as usize {
            return Err(SlabError::PayloadExceedsSlot { len, slot_size: self.slot_size });
        }
        let count = self.slot_count as usize;
        let mask = count - 1;
        let start = alloc_cursor.fetch_add(1, Ordering::Relaxed) as usize;
        for step in 0..count {
            let idx = start.wrapping_add(step) & mask;
            let cell = &self.ctrl[idx];
            let word = cell.load(Ordering::Acquire);
            let (gen, state) = unpack_slab_ctrl(word);
            if state != VURO_SLAB_STATE_FREE { continue; }
            let next_gen = if gen >= u32::MAX - 1 { 1 } else { gen + 1 };
            let desired = pack_slab_ctrl(next_gen, VURO_SLAB_STATE_ALLOCATED);
            if cell.compare_exchange(word, desired, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return Ok(SlabTicket { slot_idx: idx as u32, aba_gen: next_gen });
            }
        }
        Err(SlabError::SlabExhausted)
    }

    fn check_slot(&self, slot_idx: u32, len: usize) -> Result<usize, SlabError> {
        if slot_idx >= self.slot_count {
            return Err(SlabError::InvalidSlotIndex { slot_idx, slot_count: self.slot_count });
        }
        if len > self.slot_size as usize {
            return Err(SlabError::PayloadExceedsSlot { len, slot_size: self.slot_size });
        }
        Ok((slot_idx as usize) * (self.slot_size as usize))
    }

    pub fn write_allocated<F>(&self, ticket: SlabTicket, len: usize, writer: F) -> Result<&'a [u8], SlabError>
    where F: FnOnce(&mut [u8]) {
        let byte_off = self.check_slot(ticket.slot_idx, len)?;
        let word = self.ctrl[ticket.slot_idx as usize].load(Ordering::Acquire);
        if word != pack_slab_ctrl(ticket.aba_gen, VURO_SLAB_STATE_ALLOCATED) {
            return Err(SlabError::StaleAbaGeneration { slot_idx: ticket.slot_idx, expected_gen: ticket.aba_gen, actual_word: word });
        }
        unsafe {
            let ptr = self.data_base.add(byte_off);
            writer(slice::from_raw_parts_mut(ptr, len));
            Ok(slice::from_raw_parts(ptr as *const u8, len))
        }
    }

    pub fn publish(&self, ticket: SlabTicket) -> Result<(), SlabError> {
        let _ = self.check_slot(ticket.slot_idx, 0)?;
        let expected = pack_slab_ctrl(ticket.aba_gen, VURO_SLAB_STATE_ALLOCATED);
        let desired = pack_slab_ctrl(ticket.aba_gen, VURO_SLAB_STATE_PUBLISHED);
        self.ctrl[ticket.slot_idx as usize]
            .compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|actual| SlabError::StaleAbaGeneration { slot_idx: ticket.slot_idx, expected_gen: ticket.aba_gen, actual_word: actual })
    }

    pub fn abort_ticket(&self, ticket: SlabTicket, from_state: u32) {
        if ticket.slot_idx < self.slot_count {
            let _ = self.ctrl[ticket.slot_idx as usize].compare_exchange(
                pack_slab_ctrl(ticket.aba_gen, from_state),
                pack_slab_ctrl(ticket.aba_gen, VURO_SLAB_STATE_FREE),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    pub fn read_published(&self, slot_idx: u32, expected_gen: u32, len: usize) -> Result<&'a [u8], SlabError> {
        let byte_off = self.check_slot(slot_idx, len)?;
        let word = self.ctrl[slot_idx as usize].load(Ordering::Acquire);
        if word != pack_slab_ctrl(expected_gen, VURO_SLAB_STATE_PUBLISHED) {
            return Err(SlabError::StaleAbaGeneration { slot_idx, expected_gen, actual_word: word });
        }
        Ok(unsafe { slice::from_raw_parts(self.data_base.add(byte_off) as *const u8, len) })
    }

    pub fn release_published(&self, slot_idx: u32, expected_gen: u32) -> Result<(), SlabError> {
        let _ = self.check_slot(slot_idx, 0)?;
        self.ctrl[slot_idx as usize]
            .compare_exchange(
                pack_slab_ctrl(expected_gen, VURO_SLAB_STATE_PUBLISHED),
                pack_slab_ctrl(expected_gen, VURO_SLAB_STATE_FREE),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|actual| SlabError::StaleAbaGeneration { slot_idx, expected_gen, actual_word: actual })
    }
}
