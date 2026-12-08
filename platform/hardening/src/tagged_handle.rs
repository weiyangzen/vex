//! Finite `u32` generational tagged handle table with host out-of-band `zap()` revocation (`G02`).
//!
//! 4-state finite `u32` slot machine (`Free`, `Live`, `Zapped`, `Retired`) with inclusive
//! [`TagRange`] runtime validation and permanent [`RETIRED_GEN`] (`u32::MAX`) wraparound retirement.

/// Terminal generation sentinel (`u32::MAX`). Retired slots never wrap back to `0`.
pub const RETIRED_GEN: u32 = u32::MAX;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TagRange { pub lo: u16, pub hi: u16 }

impl TagRange {
    pub const ANY: Self = Self { lo: 0, hi: u16::MAX };
    #[inline] pub const fn exact(tag: u16) -> Self { Self { lo: tag, hi: tag } }
    #[inline] pub const fn range(lo: u16, hi: u16) -> Self { Self { lo, hi } }
    #[inline] pub const fn contains(self, tag: u16) -> bool { self.lo <= self.hi && tag >= self.lo && tag <= self.hi }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState { Free = 0, Live = 1, Zapped = 2, Retired = 3 }

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaggedHandle { pub idx: u32, pub gen: u32, pub tag: u16, pub _reserved: u16 }

impl TaggedHandle {
    pub const INVALID: Self = Self { idx: u32::MAX, gen: RETIRED_GEN, tag: 0, _reserved: 0 };
    #[inline] pub const fn new(idx: u32, gen: u32, tag: u16) -> Self { Self { idx, gen, tag, _reserved: 0 } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    IndexSpaceExhausted, OutOfBounds, NotLive, Zapped, SlotRetired,
    StaleGeneration { expected: u32, actual: u32 },
    TagMismatch { expected: TagRange, actual: u16 },
    InvalidGeneration,
}

struct Slot<T> { state: SlotState, gen: u32, tag: u16, value: Option<T> }

/// Out-of-band generational handle table with [`TagRange`] validation, host `zap()`, and `RETIRED_GEN`.
pub struct TaggedHandleTable<T> {
    slots: Vec<Slot<T>>,
    free_list: Vec<u32>,
    initial_gen: u32,
    live_count: usize,
    zapped_count: usize,
    retired_count: usize,
}

impl<T> Default for TaggedHandleTable<T> { fn default() -> Self { Self::new() } }

impl<T> TaggedHandleTable<T> {
    pub fn new() -> Self {
        Self { slots: Vec::new(), free_list: Vec::new(), initial_gen: 0, live_count: 0, zapped_count: 0, retired_count: 0 }
    }

    /// Boundary constructor starting new slots at `initial_gen` (`< RETIRED_GEN`) for wraparound testing.
    pub fn with_initial_gen(initial_gen: u32) -> Result<Self, HandleError> {
        if initial_gen >= RETIRED_GEN { return Err(HandleError::InvalidGeneration); }
        Ok(Self { slots: Vec::new(), free_list: Vec::new(), initial_gen, live_count: 0, zapped_count: 0, retired_count: 0 })
    }

    /// Sets a non-retired slot's generation counter (`< RETIRED_GEN`) to test `u32::MAX - 2` boundaries.
    pub fn set_gen_for_test(&mut self, idx: u32, gen: u32) -> Result<(), HandleError> {
        let slot = self.slots.get_mut(idx as usize).ok_or(HandleError::OutOfBounds)?;
        if slot.state == SlotState::Retired { return Err(HandleError::SlotRetired); }
        if gen >= RETIRED_GEN { return Err(HandleError::InvalidGeneration); }
        slot.gen = gen;
        Ok(())
    }

    pub fn alloc(&mut self, value: T, tag: u16) -> Result<TaggedHandle, HandleError> {
        while let Some(idx) = self.free_list.pop() {
            let slot = &mut self.slots[idx as usize];
            if slot.state == SlotState::Free && slot.gen < RETIRED_GEN {
                slot.state = SlotState::Live;
                slot.tag = tag;
                slot.value = Some(value);
                self.live_count += 1;
                return Ok(TaggedHandle::new(idx, slot.gen, tag));
            }
        }
        if self.slots.len() >= u32::MAX as usize { return Err(HandleError::IndexSpaceExhausted); }
        let idx = self.slots.len() as u32;
        let gen = self.initial_gen;
        self.slots.push(Slot { state: SlotState::Live, gen, tag, value: Some(value) });
        self.live_count += 1;
        Ok(TaggedHandle::new(idx, gen, tag))
    }

    fn validate_slot(&self, h: TaggedHandle, expected: TagRange) -> Result<&Slot<T>, HandleError> {
        let slot = self.slots.get(h.idx as usize).ok_or(HandleError::OutOfBounds)?;
        match slot.state {
            SlotState::Retired => return Err(HandleError::SlotRetired),
            SlotState::Zapped => return Err(HandleError::Zapped),
            SlotState::Free => return Err(HandleError::NotLive),
            SlotState::Live => {}
        }
        if slot.gen != h.gen { return Err(HandleError::StaleGeneration { expected: slot.gen, actual: h.gen }); }
        if slot.tag != h.tag || !expected.contains(slot.tag) {
            return Err(HandleError::TagMismatch { expected, actual: slot.tag });
        }
        Ok(slot)
    }

    pub fn get(&self, h: TaggedHandle, expected: TagRange) -> Result<&T, HandleError> {
        self.validate_slot(h, expected)?.value.as_ref().ok_or(HandleError::NotLive)
    }

    pub fn get_mut(&mut self, h: TaggedHandle, expected: TagRange) -> Result<&mut T, HandleError> {
        let _ = self.validate_slot(h, expected)?;
        self.slots[h.idx as usize].value.as_mut().ok_or(HandleError::NotLive)
    }

    pub fn free(&mut self, h: TaggedHandle, expected: TagRange) -> Result<T, HandleError> {
        let _ = self.validate_slot(h, expected)?;
        let slot = &mut self.slots[h.idx as usize];
        let val = slot.value.take().ok_or(HandleError::NotLive)?;
        slot.tag = 0;
        self.live_count -= 1;
        if slot.gen >= RETIRED_GEN - 1 {
            slot.gen = RETIRED_GEN;
            slot.state = SlotState::Retired;
            self.retired_count += 1;
        } else {
            slot.gen += 1;
            slot.state = SlotState::Free;
            self.free_list.push(h.idx);
        }
        Ok(val)
    }

    /// Host out-of-band revocation: transitions slot `idx` to `Zapped` and drops any live payload.
    pub fn zap(&mut self, idx: u32) -> Result<Option<T>, HandleError> {
        let slot = self.slots.get_mut(idx as usize).ok_or(HandleError::OutOfBounds)?;
        match slot.state {
            SlotState::Retired => Err(HandleError::SlotRetired),
            SlotState::Zapped => Ok(None),
            SlotState::Free => { slot.state = SlotState::Zapped; self.zapped_count += 1; Ok(None) }
            SlotState::Live => {
                let val = slot.value.take();
                slot.tag = 0;
                slot.state = SlotState::Zapped;
                self.live_count -= 1;
                self.zapped_count += 1;
                Ok(val)
            }
        }
    }

    /// Advances all `Zapped` slots to `Free` (gen + 1) or permanently `Retired` at `RETIRED_GEN`.
    pub fn sweep_zapped(&mut self) -> (usize, usize) {
        let (mut reclaimed, mut retired) = (0usize, 0usize);
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.state == SlotState::Zapped {
                self.zapped_count -= 1;
                if slot.gen >= RETIRED_GEN - 1 {
                    slot.gen = RETIRED_GEN;
                    slot.state = SlotState::Retired;
                    self.retired_count += 1;
                    retired += 1;
                } else {
                    slot.gen += 1;
                    slot.state = SlotState::Free;
                    self.free_list.push(idx as u32);
                    reclaimed += 1;
                }
            }
        }
        (reclaimed, retired)
    }

    #[inline] pub fn slot_state(&self, idx: u32) -> Option<SlotState> { self.slots.get(idx as usize).map(|s| s.state) }
    #[inline] pub fn slot_gen(&self, idx: u32) -> Option<u32> { self.slots.get(idx as usize).map(|s| s.gen) }
    #[inline] pub fn live_count(&self) -> usize { self.live_count }
    #[inline] pub fn zapped_count(&self) -> usize { self.zapped_count }
    #[inline] pub fn retired_count(&self) -> usize { self.retired_count }
    #[inline] pub fn slot_count(&self) -> usize { self.slots.len() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_range_zap_sweep_and_finite_u32_retirement() {
        let mut tbl = TaggedHandleTable::new();
        let h_dom = tbl.alloc("div", 10).unwrap();
        assert_eq!(tbl.get(h_dom, TagRange::range(10, 19)), Ok(&"div"));
        assert_eq!(tbl.get(h_dom, TagRange::range(20, 29)), Err(HandleError::TagMismatch { expected: TagRange::range(20, 29), actual: 10 }));
        assert_eq!(tbl.get(TaggedHandle::new(h_dom.idx, h_dom.gen, 25), TagRange::ANY), Err(HandleError::TagMismatch { expected: TagRange::ANY, actual: 10 }));

        // Host out-of-band zap + sweep lifecycle.
        assert_eq!(tbl.zap(h_dom.idx), Ok(Some("div")));
        assert_eq!((tbl.slot_state(h_dom.idx), tbl.zapped_count(), tbl.live_count()), (Some(SlotState::Zapped), 1, 0));
        assert_eq!(tbl.get(h_dom, TagRange::ANY), Err(HandleError::Zapped));
        let h_other = tbl.alloc("img", 11).unwrap();
        assert_ne!(h_other.idx, h_dom.idx);
        assert_eq!(tbl.sweep_zapped(), (1, 0));
        let h_reused = tbl.alloc("span", 10).unwrap();
        assert_eq!((h_reused.idx, h_reused.gen), (h_dom.idx, 1));
        assert_eq!(tbl.get(h_dom, TagRange::ANY), Err(HandleError::StaleGeneration { expected: 1, actual: 0 }));

        // Wraparound boundary from u32::MAX - 2 -> u32::MAX - 1 -> RETIRED_GEN (never wraps to 0!).
        let mut b = TaggedHandleTable::with_initial_gen(RETIRED_GEN - 2).unwrap();
        let ha = b.alloc(1u32, 1).unwrap();
        assert_eq!(b.free(ha, TagRange::exact(1)), Ok(1));
        let hb = b.alloc(2u32, 1).unwrap();
        assert_eq!((hb.idx, hb.gen), (0, RETIRED_GEN - 1));
        assert_eq!(b.free(hb, TagRange::exact(1)), Ok(2));
        assert_eq!((b.slot_state(0), b.slot_gen(0), b.retired_count()), (Some(SlotState::Retired), Some(RETIRED_GEN), 1));
        let hc = b.alloc(3u32, 1).unwrap();
        assert_eq!(hc.idx, 1);
        assert_eq!(b.get(ha, TagRange::ANY), Err(HandleError::SlotRetired));
        assert_eq!(b.zap(0), Err(HandleError::SlotRetired));

        // set_gen_for_test + zap + sweep retirement.
        b.set_gen_for_test(hc.idx, RETIRED_GEN - 1).unwrap();
        assert_eq!(b.zap(hc.idx), Ok(Some(3)));
        assert_eq!(b.sweep_zapped(), (0, 1));
        assert_eq!((b.slot_state(hc.idx), b.slot_gen(hc.idx), b.retired_count()), (Some(SlotState::Retired), Some(RETIRED_GEN), 2));
    }
}
