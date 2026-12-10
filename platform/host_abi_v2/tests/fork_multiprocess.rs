//! Multi-process `fork()` integration tests across `MAP_SHARED | MAP_ANON` and file-backed `mmap`.

use std::env;
use std::hint::spin_loop;
use std::sync::atomic::{AtomicU32, Ordering};

use vuro_hardening::AtomicOrder;
use vuro_host_abi_v2::{
    child_exit_now, compute_ring_layout, fork_process, wait_for_child, ExternalBufferLeaseV2,
    ForkOutcome, FrameStreamDigest, RingConfig, RingError, ShmRegion, ShmRing, SlabError,
    ZeroCopyFrame, VURO_CAP_BUF_ALL, VURO_CAP_BUF_READ, VURO_CAP_BUF_SAB_ATOMIC, VURO_CAP_RING_DEFAULT,
};

fn recv_blocking<'a>(ring: &'a ShmRing<'a>) -> Result<ZeroCopyFrame<'a>, RingError> {
    loop {
        match ring.try_recv_zero_copy() {
            Ok(f) => return Ok(f),
            Err(RingError::RingEmpty) => spin_loop(),
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn fork_spsc_lease_ref_handoff_and_post_release_detach() {
    let layout = compute_ring_layout(64, 128, 256).unwrap();
    let shm = ShmRegion::new_anonymous(1024 + layout.total_bytes).unwrap();
    let done_flag = unsafe { &*(shm.as_ptr() as *const AtomicU32) };
    let lease = ExternalBufferLeaseV2::init_resizable(&shm, 64, 128, 128, 512, VURO_CAP_BUF_ALL).unwrap();
    lease.acquire_write().unwrap().as_mut_slice().unwrap()[0..16].copy_from_slice(b"zero-copy-parent");
    let _ = ShmRing::init_in_shm(&shm, 1024, RingConfig::spsc_default(64, 256, true)).unwrap();

    match unsafe { fork_process() }.expect("fork") {
        ForkOutcome::Child => {
            let Ok(child_ring) = ShmRing::attach_in_shm(&shm, 1024, VURO_CAP_RING_DEFAULT) else { child_exit_now(2); };
            let Ok(frame) = recv_blocking(&child_ring) else { child_exit_now(3); };
            let Some((ctrl_off, epoch_lo)) = frame.lease_reference() else { child_exit_now(4); };
            let Ok(child_lease) = ExternalBufferLeaseV2::attach(&shm, ctrl_off as usize, VURO_CAP_BUF_READ) else { child_exit_now(5); };
            if (child_lease.epoch() as u32) != epoch_lo { child_exit_now(6); }
            {
                let Ok(guard) = child_lease.acquire_read() else { child_exit_now(7); };
                let Ok(slice) = guard.as_slice() else { child_exit_now(8); };
                if &slice[0..16] != b"zero-copy-parent" || frame.as_bytes() != b"meta-v2" { child_exit_now(9); }
            }
            done_flag.store(1, Ordering::Release);
            child_exit_now(0);
        }
        ForkOutcome::Parent { child_pid } => {
            let parent_ring = ShmRing::attach_in_shm(&shm, 1024, VURO_CAP_RING_DEFAULT).unwrap();
            parent_ring.try_send_lease_ref(0x7001, 64, lease.epoch() as u32, b"meta-v2").unwrap();
            while done_flag.load(Ordering::Acquire) == 0 { spin_loop(); }
            assert_eq!(wait_for_child(child_pid).unwrap(), 0);
            lease.resize(256).unwrap();
            assert_eq!(lease.epoch(), 1);
            lease.detach().unwrap();
            assert_eq!(lease.epoch(), 2);
        }
    }
}

#[test]
fn fork_four_process_mpsc_ring_and_shared_array_buffer_atomics() {
    const PRODUCERS: u32 = 4;
    const FRAMES_PER_PROD: u64 = 4_000;
    const ATOMIC_INCS: u32 = 5_000;

    let layout = compute_ring_layout(256, 512, 128).unwrap();
    let shm = ShmRegion::new_anonymous(512 + layout.total_bytes).unwrap();
    let sab = ExternalBufferLeaseV2::init_shared_array_buffer(&shm, 64, 128, 64, VURO_CAP_BUF_ALL).unwrap();
    let _ = ShmRing::init_in_shm(&shm, 512, RingConfig::mpsc_default(256, 128, true)).unwrap();

    let mut pids = Vec::new();
    for prod_id in 0..PRODUCERS {
        match unsafe { fork_process() }.expect("fork mpsc") {
            ForkOutcome::Child => {
                let Ok(ring) = ShmRing::attach_in_shm(&shm, 512, VURO_CAP_RING_DEFAULT) else { child_exit_now(10); };
                let Ok(csab) = ExternalBufferLeaseV2::attach(&shm, 64, VURO_CAP_BUF_SAB_ATOMIC) else { child_exit_now(11); };
                for _ in 0..ATOMIC_INCS {
                    if csab.sab_atomic_fetch_add_u32(0, 1, AtomicOrder::AcqRel).is_err() { child_exit_now(12); }
                    if csab.sab_atomic_fetch_add_u64(8, 3, AtomicOrder::AcqRel).is_err() { child_exit_now(13); }
                }
                for seq in 0..FRAMES_PER_PROD {
                    let len = if (seq & 3) != 3 { 16 } else { 40 };
                    loop {
                        let res = ring.try_send_zero_copy_with(0x3100 + (len as u32), len, |dst| {
                            dst[0..4].copy_from_slice(&prod_id.to_le_bytes());
                            dst[4..12].copy_from_slice(&seq.to_le_bytes());
                            dst[12..len].fill((seq as u8) ^ (prod_id as u8));
                        });
                        match res {
                            Ok(()) => break,
                            Err(RingError::RingFull) | Err(RingError::Slab(SlabError::SlabExhausted)) => spin_loop(),
                            Err(_) => child_exit_now(14),
                        }
                    }
                }
                child_exit_now(0);
            }
            ForkOutcome::Parent { child_pid } => pids.push(child_pid),
        }
    }

    let mut expected_xor = 0u64;
    for prod_id in 0..PRODUCERS {
        for seq in 0..FRAMES_PER_PROD {
            let len = if (seq & 3) != 3 { 16 } else { 40 };
            let mut buf = [0u8; 40];
            buf[0..4].copy_from_slice(&prod_id.to_le_bytes());
            buf[4..12].copy_from_slice(&seq.to_le_bytes());
            buf[12..len].fill((seq as u8) ^ (prod_id as u8));
            expected_xor ^= FrameStreamDigest::frame_token(prod_id, seq, 0x3100 + (len as u32), &buf[..len]);
        }
    }

    let consumer = ShmRing::attach_in_shm(&shm, 512, VURO_CAP_RING_DEFAULT).unwrap();
    let mut recv_xor = 0u64;
    for _ in 0..(PRODUCERS as u64 * FRAMES_PER_PROD) {
        let frame = recv_blocking(&consumer).unwrap();
        let b = frame.as_bytes();
        let pid = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let seq = u64::from_le_bytes(b[4..12].try_into().unwrap());
        recv_xor ^= FrameStreamDigest::frame_token(pid, seq, frame.msg_type(), b);
    }
    for pid in pids { assert_eq!(wait_for_child(pid).unwrap(), 0); }

    assert_eq!(recv_xor, expected_xor);
    assert_eq!(sab.sab_atomic_load_u32(0, AtomicOrder::Acquire), Ok(PRODUCERS * ATOMIC_INCS));
    assert_eq!(sab.sab_atomic_fetch_add_u64(8, 0, AtomicOrder::Acquire), Ok((PRODUCERS as u64) * (ATOMIC_INCS as u64) * 3));
}

#[test]
fn fork_independent_file_backed_mmap_ipc_channel() {
    let path = env::temp_dir().join(format!("vuro_plt015_fork_ipc_{}.shm", std::process::id()));
    let layout = compute_ring_layout(32, 64, 128).unwrap();
    let shm_parent = ShmRegion::open_file(&path, layout.total_bytes, true, true).unwrap();
    let _ = ShmRing::init_in_shm(&shm_parent, 0, RingConfig::spsc_default(32, 128, true)).unwrap();

    match unsafe { fork_process() }.expect("fork file ipc") {
        ForkOutcome::Child => {
            let Ok(shm_child) = ShmRegion::open_file(&path, layout.total_bytes, false, false) else { child_exit_now(20); };
            let Ok(ring_child) = ShmRing::attach_in_shm(&shm_child, 0, VURO_CAP_RING_DEFAULT) else { child_exit_now(21); };
            for i in 0..500u32 {
                let mut payload = [0u8; 36];
                payload[0..4].copy_from_slice(&i.to_le_bytes());
                payload[4..36].fill((i & 0xFF) as u8);
                loop {
                    match ring_child.try_send(0x5500, &payload) {
                        Ok(()) => break,
                        Err(RingError::RingFull) => spin_loop(),
                        Err(_) => child_exit_now(22),
                    }
                }
            }
            child_exit_now(0);
        }
        ForkOutcome::Parent { child_pid } => {
            let ring_parent = ShmRing::attach_in_shm(&shm_parent, 0, VURO_CAP_RING_DEFAULT).unwrap();
            for expected_i in 0..500u32 {
                let frame = recv_blocking(&ring_parent).unwrap();
                let b = frame.as_bytes();
                assert_eq!((frame.msg_type(), u32::from_le_bytes(b[0..4].try_into().unwrap())), (0x5500, expected_i));
                assert!(b[4..36].iter().all(|&x| x == (expected_i & 0xFF) as u8));
            }
            assert_eq!(wait_for_child(child_pid).unwrap(), 0);
        }
    }
    drop(shm_parent);
    assert!(!path.exists());
}
