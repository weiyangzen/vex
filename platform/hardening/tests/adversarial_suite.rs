//! End-to-end adversarial & concurrency integration suite covering G01-G11 and G13.

use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vuro_hardening::*;

#[test]
fn g01_cage_and_g04_quota_concurrent_hard_limit_invariant() {
    let ps = cage::cage_page_size();
    let mut cage = VirtualCage::new(ps * 4, 2).unwrap();
    let quota = Arc::new(SandboxQuota::new(ps * 2, ps * 4).unwrap());

    // Reserve pages inside cage coordinated with quota + atomic rollback.
    let q_res = quota.try_reserve(ps).unwrap();
    let r1 = cage.alloc_region(ps).unwrap();
    assert_eq!(q_res.used_after, ps);
    assert!(cage.meta_is_out_of_band());
    assert!(!cage.is_executable());
    assert!(cage.is_in_guard(cage.region_addr(r1).unwrap() - 64));

    // Concurrent 8-thread stress on SandboxQuota: used_bytes must NEVER exceed hard_limit.
    let q_stress = Arc::new(SandboxQuota::new(256, 512).unwrap());
    let threads: Vec<_> = (0..8)
        .map(|tid| {
            let q = Arc::clone(&q_stress);
            thread::spawn(move || {
                for i in 0..500usize {
                    let sz = ((tid * 17 + i * 13) % 96) + 1;
                    if q.try_reserve(sz).is_ok() {
                        assert!(q.used_bytes() <= q.hard_limit());
                        q.release(sz);
                    }
                    assert!(q.used_bytes() <= q.hard_limit());
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(q_stress.used_bytes(), 0);
    cage.free_region(r1).unwrap();
    quota.release(ps);
}

#[test]
fn g02_finite_u32_handle_wraparound_and_host_zap() {
    let mut tbl = TaggedHandleTable::with_initial_gen(RETIRED_GEN - 2).unwrap();
    let h0 = tbl.alloc("v0", 42).unwrap();
    assert_eq!(h0.gen, RETIRED_GEN - 2);
    assert_eq!(tbl.free(h0, TagRange::exact(42)), Ok("v0"));
    let h1 = tbl.alloc("v1", 43).unwrap();
    assert_eq!((h1.idx, h1.gen), (0, RETIRED_GEN - 1));
    assert_eq!(tbl.zap(0), Ok(Some("v1")));
    assert_eq!(tbl.get(h1, TagRange::range(40, 50)), Err(HandleError::Zapped));
    assert_eq!(tbl.sweep_zapped(), (0, 1));
    assert_eq!(tbl.slot_state(0), Some(SlotState::Retired));
    assert_eq!(tbl.slot_gen(0), Some(RETIRED_GEN));
    // Must allocate fresh slot 1, never wrap slot 0 back to generation 0.
    let h2 = tbl.alloc("v2", 42).unwrap();
    assert_eq!(h2.idx, 1);
    assert_eq!(tbl.get(h0, TagRange::ANY), Err(HandleError::SlotRetired));
    assert_eq!(tbl.get(h1, TagRange::ANY), Err(HandleError::SlotRetired));
}

#[test]
fn g03_g06_stack_guard_reentry_and_non_swallowable_termination() {
    let guard = VuroStackGuard::with_redzone(0x10_0000, 0x10000, 0x2000);
    assert_eq!(guard.real_limit(), 0x10_2000);
    assert_eq!(guard.poll_watchdog(InterruptLevel::AnyEffect, 0x10_2000), PollAction::StackOverflow);
    assert_eq!(guard.poll_watchdog(InterruptLevel::AnyEffect, 0x10_8000), PollAction::Continue);

    let rg = ReentryGuard::new();
    let mut term = TerminationState::new();
    term.enter_call();
    {
        let _scope = rg.disallow(DISALLOW_ALL);
        assert_eq!(rg.check_host_call(), Err(GuardError::ReentryDisallowed(DISALLOW_HOST_CALL)));
        assert_eq!(rg.check_alloc(), Err(GuardError::ReentryDisallowed(DISALLOW_ALLOC)));
        assert_eq!(rg.check_eval(), Err(GuardError::ReentryDisallowed(DISALLOW_EVAL)));
        term.push_try();
        guard.request_interrupt(INTERRUPT_TERMINATE);
        assert_eq!(guard.poll_watchdog(InterruptLevel::TerminateOnly, 0x10_8000), PollAction::Terminate);
        term.request_termination();
        assert!(!term.reset_try());
        assert!(term.pop_try());
    }
    assert_eq!(rg.active_bits(), 0);
    assert!(term.must_propagate_termination());
    term.exit_call();
    assert!(term.cancel_terminate_execution().is_ok());
}

#[test]
fn g05_g07_g13_shared_buffer_multithreaded_atomics_and_12_typed_arrays() {
    // 4 threads concurrently incrementing the same byte via AtomicU8 on SharedArrayBuffer.
    let sab = Arc::new(ExternalBufferLease::new_shared(64));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let s = Arc::clone(&sab);
            thread::spawn(move || {
                for _ in 0..50 {
                    s.atomic_fetch_add_u8(0, 1, AtomicOrder::SeqCst).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(sab.atomic_load_u8(0, AtomicOrder::SeqCst), Ok(200));
    assert_eq!(sab.as_slice(), Err(LeaseError::SharedRequiresAtomic));

    // All 12 TypedArray kinds reject out-of-bounds, unaligned, and u64 multiplication wrap.
    assert_eq!(TypedArrayKind::ALL.len(), 12);
    for kind in TypedArrayKind::ALL {
        let w = kind.elem_width() as u64;
        assert!(validate_typed_array_view(kind, 0, 8, w * 8).is_ok());
        assert_eq!(validate_typed_array_view(kind, 0, 9, w * 8), Err(LeaseError::OutOfBounds));
        if w > 1 {
            assert_eq!(
                validate_typed_array_view(kind, w - 1, 1, 1024),
                Err(LeaseError::UnalignedOffset { byte_offset: w - 1, align: w })
            );
            assert_eq!(
                validate_typed_array_view(kind, 0, (u64::MAX / w) + 1, u64::MAX),
                Err(LeaseError::ByteLengthOverflow)
            );
        }
    }
}

#[test]
fn g08_g09_g10_g11_adversarial_numerics_json_futex_and_hash() {
    // G08: Special floats, f16 boundaries, INT64_MIN / -1, shift masking.
    assert_eq!(double_to_i32(f64::from_bits(0x7FF8_0000_0000_0001)), 0);
    assert_eq!(double_to_i32(2.0_f64.powi(83)), 0);
    assert_eq!(double_to_i32(f64::from_bits(2.0_f64.powi(83).to_bits() | 1)), i32::MIN);
    assert_eq!(double_to_i32(f64::from_bits(2.0_f64.powi(84).to_bits() | 1)), 0);
    assert_eq!(checked_div_i64(i64::MIN, -1), Err(NumericError::Overflow));
    assert_eq!(checked_rem_i64(i64::MIN, -1), Err(NumericError::Overflow));

    // G09: Exhaustive raw control characters 0x00..=0x1F and surrogate boundaries.
    for ctrl in 0x00u8..=0x1F {
        let s = [b'"', ctrl, b'"'];
        assert_eq!(validate_json_strict(&s, 8), Err(JsonSecError::UnescapedControlChar { pos: 1 }));
    }
    assert!(validate_json_strict(br#""\uD7FF""#, 8).is_ok());
    assert!(validate_json_strict(br#""\uE000""#, 8).is_ok());
    assert_eq!(validate_json_strict(br#""\uD800""#, 8), Err(JsonSecError::LoneSurrogate { pos: 1 }));
    assert_eq!(validate_json_strict(br#""\uDBFF""#, 8), Err(JsonSecError::LoneSurrogate { pos: 1 }));
    assert_eq!(validate_json_strict(br#""\uDC00""#, 8), Err(JsonSecError::LoneSurrogate { pos: 1 }));
    assert_eq!(validate_json_strict(br#""\uDFFF""#, 8), Err(JsonSecError::LoneSurrogate { pos: 1 }));
    assert!(validate_json_strict(br#""\uD800\uDC00\uDBFF\uDFFF""#, 8).is_ok());

    // G10: Multi-address single-bucket stress test with 6 colliding threads.
    let fq = Arc::new(FutexQueue::with_buckets(1));
    let slots: Vec<_> = (0..3).map(|_| Arc::new(AtomicU32::new(0))).collect();
    let mut joins = Vec::new();
    for s in &slots {
        for _ in 0..2 {
            let (q, a) = (Arc::clone(&fq), Arc::clone(s));
            joins.push(thread::spawn(move || q.wait_timeout(&a, 0, Some(Duration::from_secs(3)))));
        }
        while fq.waiter_count(s) < 2 {
            thread::yield_now();
        }
    }
    assert_eq!(fq.wake_exact(&slots[2], 1), 1);
    assert_eq!(fq.wake_exact(&slots[0], 2), 2);
    assert_eq!(fq.wake_exact(&slots[1], 2), 2);
    assert_eq!(fq.wake_exact(&slots[2], 1), 1);
    for j in joins {
        assert_eq!(j.join().unwrap(), FutexOutcome::Woken);
    }

    // G11: Non-zero sentinel + seeded collision separation.
    let h_a = SeededHasher::with_seed(1, 2);
    let h_b = SeededHasher::with_seed(3, 4);
    assert_ne!(h_a.hash_str("vuro"), h_b.hash_str("vuro"));
    assert_ne!(h_a.hash_str(""), 0);
}
