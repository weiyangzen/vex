//! Unit and adversarial tests for `vuro-host-abi-v2`:
//! CRC-32 vectors, shared-memory bounds, SPSC/MPSC backpressure, bit-flip CRC corruption recovery,
//! ABA slab generation forgery defense, `ExternalBufferLeaseV2` epoch/detach/resize/SAB rules, and WebIDL/WIT codegen.

use std::env;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use vuro_hardening::{AtomicOrder, TypedArrayKind, WASM_PAGE_SIZE};
use vuro_host_abi_v2::{
    check_bounds_shift, compute_ring_layout, crc32_ieee, crc32_update, decode_wire_zero_copy,
    os_page_size, send_idl_call, ExternalBufferLeaseV2, FrameStreamDigest, HostInterfaceSpec,
    IdlDialect, IdlError, IdlType, IdlWireVal, LeaseV2Error, RingConfig, RingError, ShmError,
    ShmRegion, ShmRing, SlabError, VuroFrameDesc, VURO_BUF_V2_ATTACHED, VURO_BUF_V2_DETACHED,
    VURO_BUF_V2_IMMUTABLE, VURO_BUF_V2_PINNED, VURO_BUF_V2_SHARED, VURO_CAP_BUF_ALL, VURO_CAP_BUF_READ,
    VURO_CAP_BUF_SAB_ATOMIC, VURO_CAP_RING_DEFAULT, VURO_CAP_RING_RECV, VURO_CAP_RING_SEND,
};
use vuro_runtime_mem::Arena;

#[test]
fn crc32_ieee_standard_vectors_and_streaming_parity() {
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    let full = crc32_ieee(b"VuroHostABI-v2-zero-copy-ring");
    let part = crc32_update(crc32_update(crc32_update(0, b"VuroHostABI-"), b"v2-zero-"), b"copy-ring");
    assert_eq!(full, part);
}

#[test]
fn shm_anonymous_and_file_backed_dual_mapping_and_auto_unlink() {
    assert_eq!(ShmRegion::new_anonymous(0).err(), Some(ShmError::InvalidLength));
    let anon = ShmRegion::new_anonymous(100).expect("anon shm");
    assert!(anon.mapped_len() >= os_page_size());
    assert!(matches!(anon.validate_range(3, 64, 64), Err(ShmError::UnalignedAccess { offset: 3, required_align: 64 })));
    assert!(matches!(anon.validate_range(anon.mapped_len(), 64, 64), Err(ShmError::OutOfBounds { .. })));

    let tmp_path = env::temp_dir().join(format!("vuro_plt015_shm_{}.bin", std::process::id()));
    {
        let writer = ShmRegion::open_file(&tmp_path, 4096, true, true).expect("create file shm");
        let reader = ShmRegion::open_file(&tmp_path, 4096, false, false).expect("attach file shm");
        assert_ne!(writer.as_ptr(), reader.as_ptr());
        unsafe {
            std::ptr::write_volatile(writer.as_ptr() as *mut u64, 0xCAFE_BABE_1234_5678);
            assert_eq!(std::ptr::read_volatile(reader.as_ptr() as *const u64), 0xCAFE_BABE_1234_5678);
        }
        assert!(tmp_path.exists());
    }
    assert!(!tmp_path.exists());
}

#[test]
fn ring_layout_validation_and_close_semantics() {
    assert!(compute_ring_layout(0, 0, 0).is_err());
    assert!(compute_ring_layout(3, 0, 0).is_err());
    assert!(compute_ring_layout(4, 3, 64).is_err());
    assert!(compute_ring_layout(4, 0, 64).is_err());

    let layout = compute_ring_layout(4, 0, 0).unwrap();
    let shm = ShmRegion::new_anonymous(layout.total_bytes).unwrap();
    assert!(matches!(ShmRing::attach_in_shm(&shm, 0, VURO_CAP_RING_DEFAULT), Err(RingError::BadMagic { .. })));
    let ring = ShmRing::init_in_shm(&shm, 0, RingConfig {
        mode: vuro_host_abi_v2::RingMode::Spsc, ring_capacity: 4, slab_slot_count: 0,
        slab_slot_size: 0, enable_crc32: true, capabilities: VURO_CAP_RING_DEFAULT,
    }).unwrap();
    assert!(matches!(ring.try_send(1, &[0u8; 25]), Err(RingError::PayloadTooLarge { .. })));
    ring.try_send(7, b"before-close").unwrap();
    ring.close();
    assert!(ring.is_closed());
    assert_eq!(ring.try_send(8, b"after"), Err(RingError::RingClosed));
    // Buffered frame sent before close is still drainable; next recv returns RingClosed!
    assert_eq!(ring.try_recv_zero_copy().unwrap().as_bytes(), b"before-close");
    assert_eq!(ring.try_recv_zero_copy().err(), Some(RingError::RingClosed));
}

#[test]
fn ring_backpressure_zero_copy_slab_recycling_and_capability_attenuation() {
    let cfg = RingConfig {
        mode: vuro_host_abi_v2::RingMode::Spsc, ring_capacity: 4, slab_slot_count: 4,
        slab_slot_size: 128, enable_crc32: true, capabilities: VURO_CAP_RING_DEFAULT,
    };
    let layout = compute_ring_layout(4, 4, 128).unwrap();
    let shm = ShmRegion::new_anonymous(layout.total_bytes).unwrap();
    let ring = ShmRing::init_in_shm(&shm, 0, cfg).unwrap();

    let send_only = ShmRing::attach_in_shm(&shm, 0, VURO_CAP_RING_SEND).unwrap();
    let recv_only = ShmRing::attach_in_shm(&shm, 0, VURO_CAP_RING_RECV).unwrap();
    assert!(matches!(send_only.try_recv_zero_copy(), Err(RingError::CapabilityDenied { .. })));
    assert!(matches!(recv_only.try_send(1, b"hi"), Err(RingError::CapabilityDenied { .. })));
    assert!(matches!(send_only.try_send(1, &[0xAB; 40]), Err(RingError::CapabilityDenied { .. })));
    assert_eq!(ring.try_recv_zero_copy().err(), Some(RingError::RingEmpty));

    for i in 0..4u32 { ring.try_send(10 + i, &[i as u8; 64]).unwrap(); }
    assert_eq!(ring.try_send(99, b"small"), Err(RingError::RingFull));

    let g0 = ring.try_recv_zero_copy().unwrap();
    let g1 = ring.try_recv_zero_copy().unwrap();
    let g2 = ring.try_recv_zero_copy().unwrap();
    let g3 = ring.try_recv_zero_copy().unwrap();
    assert!(g0.is_zero_copy_slab() && g0.as_bytes() == [0u8; 64]);
    assert!(g3.is_zero_copy_slab() && g3.as_bytes() == [3u8; 64]);
    assert_eq!(ring.try_send(77, &[0xFF; 64]), Err(RingError::Slab(SlabError::SlabExhausted)));

    ring.try_send(78, b"inline-fits-24b").unwrap();
    let inline_f = ring.try_recv_zero_copy().unwrap();
    assert!(!inline_f.is_zero_copy_slab() && inline_f.as_bytes() == b"inline-fits-24b");

    drop((g0, g1, g2, g3));
    assert_eq!(ring.header().cons_slab_freed.load(Ordering::Acquire), 4);
    ring.try_send(88, &[0x5A; 80]).unwrap();
    assert_eq!(ring.try_recv_zero_copy().unwrap().as_bytes(), &[0x5A; 80]);
}

#[test]
fn mpsc_multithreaded_contention_exact_parity() {
    let layout = compute_ring_layout(64, 128, 128).unwrap();
    let shm = Arc::new(ShmRegion::new_anonymous(layout.total_bytes).unwrap());
    let _ = ShmRing::init_in_shm(&shm, 0, RingConfig::mpsc_default(64, 128, true)).unwrap();

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let shm_c = Arc::clone(&shm);
        handles.push(thread::spawn(move || {
            let r = ShmRing::attach_in_shm(&shm_c, 0, VURO_CAP_RING_DEFAULT).unwrap();
            let mut xor = 0u64;
            for seq in 0..2_000u64 {
                let len = if (seq & 1) == 0 { 16 } else { 48 };
                let mut tmp = [0u8; 48];
                tmp[0..4].copy_from_slice(&tid.to_le_bytes());
                tmp[4..12].copy_from_slice(&seq.to_le_bytes());
                tmp[12..len].fill((seq as u8) ^ (tid as u8));
                loop {
                    match r.try_send(0x6000 + tid, &tmp[..len]) {
                        Ok(()) => break,
                        Err(RingError::RingFull) | Err(RingError::Slab(SlabError::SlabExhausted)) => std::hint::spin_loop(),
                        Err(e) => panic!("mpsc send failed: {e:?}"),
                    }
                }
                xor ^= FrameStreamDigest::frame_token(tid, seq, 0x6000 + tid, &tmp[..len]);
            }
            xor
        }));
    }

    let cons = ShmRing::attach_in_shm(&shm, 0, VURO_CAP_RING_RECV).unwrap();
    let mut recv_xor = 0u64;
    for _ in 0..8_000 {
        let f = loop {
            match cons.try_recv_zero_copy() {
                Ok(f) => break f,
                Err(RingError::RingEmpty) => std::hint::spin_loop(),
                Err(e) => panic!("mpsc recv failed: {e:?}"),
            }
        };
        let b = f.as_bytes();
        let tid = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let seq = u64::from_le_bytes(b[4..12].try_into().unwrap());
        recv_xor ^= FrameStreamDigest::frame_token(tid, seq, f.msg_type(), b);
    }
    let sent_xor = handles.into_iter().fold(0u64, |acc, h| acc ^ h.join().unwrap());
    assert_eq!(recv_xor, sent_xor);
}

#[test]
fn adversarial_crc32_tampering_and_aba_generation_forgery_defended() {
    let layout = compute_ring_layout(4, 8, 128).unwrap();
    let shm = ShmRegion::new_anonymous(layout.total_bytes).unwrap();
    let ring = ShmRing::init_in_shm(&shm, 0, RingConfig::spsc_default(4, 128, true)).unwrap();

    ring.try_send(0xAA, b"authentic-inline").unwrap();
    unsafe { (*(shm.as_ptr().add(layout.desc_offset) as *mut VuroFrameDesc)).inline_data[0] ^= 0x01; }
    assert!(matches!(ring.try_recv_zero_copy(), Err(RingError::CrcMismatch { msg_type: 0xAA, .. })));

    ring.try_send(0xBB, &[0x33; 72]).unwrap();
    unsafe { *shm.as_ptr().add(layout.slab_data_offset) ^= 0x80; }
    assert!(matches!(ring.try_recv_zero_copy(), Err(RingError::CrcMismatch { msg_type: 0xBB, .. })));
    assert_eq!(ring.header().cons_crc_failures.load(Ordering::Acquire), 2);
    assert_eq!(ring.header().cons_slab_freed.load(Ordering::Acquire), 1);

    ring.try_send(0xCC, &[0x44; 64]).unwrap();
    unsafe {
        let d2 = (shm.as_ptr().add(layout.desc_offset) as *mut VuroFrameDesc).add(2);
        (*d2).slab_gen = (*d2).slab_gen.wrapping_add(99);
    }
    assert!(matches!(ring.try_recv_zero_copy(), Err(RingError::Slab(SlabError::StaleAbaGeneration { .. }))));

    ring.try_send(0xDD, b"healthy-recovery").unwrap();
    assert_eq!(ring.try_recv_zero_copy().unwrap().as_bytes(), b"healthy-recovery");
}

#[test]
fn lease_v2_epoch_fences_detach_resize_and_all_12_typed_array_widths() {
    let shm = ShmRegion::new_anonymous(4 * WASM_PAGE_SIZE).unwrap();
    let lease = ExternalBufferLeaseV2::init_resizable(&shm, 0, 64, 64, 256, VURO_CAP_BUF_ALL).unwrap();
    assert_eq!((lease.state(), lease.epoch(), lease.aba_gen()), (VURO_BUF_V2_ATTACHED, 0, 1));

    {
        let mut w = lease.acquire_write().unwrap();
        assert_eq!(lease.state(), VURO_BUF_V2_PINNED);
        assert!(matches!(lease.acquire_read(), Err(LeaseV2Error::LeaseBusy { writer_active: true, .. })));
        assert!(matches!(lease.detach(), Err(LeaseV2Error::LeaseBusy { writer_active: true, .. })));
        w.as_mut_slice().unwrap()[0..4].copy_from_slice(&[9, 8, 7, 6]);
    }
    assert_eq!(lease.state(), VURO_BUF_V2_ATTACHED);

    let views: Vec<_> = TypedArrayKind::ALL.iter().map(|&k| lease.validate_typed_view(k, 8, 4).unwrap()).collect();
    for v in &views { assert!(lease.check_view_live(v).is_ok()); }

    {
        let (r1, r2) = (lease.acquire_read().unwrap(), lease.acquire_read().unwrap());
        assert_eq!(lease.active_readers(), 2);
        assert_eq!(r1.subslice_shift(0, 2, 1).unwrap(), &[9, 8, 7, 6]);
        assert!(matches!(lease.resize(128), Err(LeaseV2Error::LeaseBusy { active_readers: 2, .. })));
        assert_eq!(r2.as_slice().unwrap()[0], 9);
    }

    lease.resize(128).unwrap();
    assert_eq!((lease.byte_len(), lease.epoch()), (128, 1));
    for v in &views { assert_eq!(lease.check_view_live(v), Err(LeaseV2Error::StaleEpoch { expected: 1, actual: 0 })); }

    let (tok_before, _, _) = lease.acquire_read_token().unwrap();
    lease.release_token(tok_before).unwrap();
    lease.detach().unwrap();
    assert_eq!(lease.state(), VURO_BUF_V2_DETACHED);
    assert_eq!(lease.acquire_read().err(), Some(LeaseV2Error::Detached));

    let reinit = ExternalBufferLeaseV2::init_attached(&shm, 0, 64, 64, VURO_CAP_BUF_ALL).unwrap();
    assert!(matches!(reinit.release_token(tok_before), Err(LeaseV2Error::StaleAbaGeneration { .. })));
    reinit.freeze_immutable().unwrap();
    assert_eq!(reinit.state(), VURO_BUF_V2_IMMUTABLE);
    assert_eq!(reinit.acquire_write().err(), Some(LeaseV2Error::ImmutableBuffer));
    assert!(reinit.acquire_read().is_ok());
}

#[test]
fn lease_v2_wasm_grow_bounds_shift_and_sab_mut_prohibition() {
    let shm = ShmRegion::new_anonymous(4 * WASM_PAGE_SIZE).unwrap();
    let wasm = ExternalBufferLeaseV2::init_wasm_memory(&shm, 256, WASM_PAGE_SIZE, 1, 2, VURO_CAP_BUF_ALL).unwrap();
    let wasm_view = wasm.validate_typed_view(TypedArrayKind::F64, 0, 16).unwrap();
    assert_eq!(wasm.wasm_grow(1), Ok(1));
    assert_eq!((wasm.wasm_pages(), wasm.byte_len()), (2, 2 * WASM_PAGE_SIZE));
    assert!(matches!(wasm.check_view_live(&wasm_view), Err(LeaseV2Error::StaleEpoch { .. })));
    assert_eq!(wasm.wasm_grow(1), Err(LeaseV2Error::WasmPageLimitExceeded));
    assert_eq!(check_bounds_shift(usize::MAX, 2, 64, 3), Err(LeaseV2Error::UnalignedOffset { byte_offset: usize::MAX as u64, align: 8 }));
    assert_eq!(check_bounds_shift(64, 1, 64, 0), Err(LeaseV2Error::OutOfBounds));

    let sab = ExternalBufferLeaseV2::init_shared_array_buffer(&shm, 512, 1024, 64, VURO_CAP_BUF_ALL).unwrap();
    assert_eq!(sab.state(), VURO_BUF_V2_SHARED);
    assert_eq!(sab.acquire_write().err(), Some(LeaseV2Error::SharedMutLeaseProhibited));
    assert_eq!(sab.acquire_read().err(), Some(LeaseV2Error::SharedRequiresAtomic));
    assert_eq!(sab.detach().err(), Some(LeaseV2Error::SharedCannotDetach));
    assert_eq!(sab.resize(32).err(), Some(LeaseV2Error::SharedRequiresAtomic));

    sab.sab_atomic_store_u8(3, 0x7F, AtomicOrder::Release).unwrap();
    assert_eq!(sab.sab_atomic_load_u8(3, AtomicOrder::Acquire), Ok(0x7F));
    sab.sab_atomic_store_u32(8, 100, AtomicOrder::Release).unwrap();
    assert_eq!(sab.sab_atomic_fetch_add_u32(8, 25, AtomicOrder::AcqRel), Ok(100));
    assert_eq!(sab.sab_atomic_cmpxchg_u32(8, 125, 500, AtomicOrder::SeqCst), Ok(125));
    assert_eq!(sab.sab_atomic_load_u32(8, AtomicOrder::Acquire), Ok(500));
    assert!(matches!(sab.sab_atomic_load_u32(6, AtomicOrder::Acquire), Err(LeaseV2Error::UnalignedOffset { byte_offset: 6, align: 4 })));

    let sab_no_cap = ExternalBufferLeaseV2::attach(&shm, 512, VURO_CAP_BUF_READ).unwrap();
    assert!(matches!(sab_no_cap.sab_atomic_load_u32(8, AtomicOrder::Acquire), Err(LeaseV2Error::CapabilityDenied { required: VURO_CAP_BUF_SAB_ATOMIC, .. })));
}

#[test]
fn webidl_wit_codegen_arena_wire_roundtrip_and_malformed_wire_rejection() {
    let wit = HostInterfaceSpec::parse_wit(
        "interface host-canvas { upload-rgba: func(tex-id: u32, pixels: list<u8>, label: string) -> u64; notify-sab: func(ring-sab: shared-buffer, offset: u32); }"
    ).unwrap();
    assert_eq!((wit.dialect, wit.methods.len()), (IdlDialect::Wit, 2));
    assert_eq!(wit.methods[0].params[1].ty, IdlType::BufferView(TypedArrayKind::U8));
    assert_eq!(wit.methods[1].params[0].ty, IdlType::SharedBuffer);
    let vuro_code = wit.emit_vuro_externs("host::canvas");
    assert!(vuro_code.contains("extern host fn upload_rgba(tex_id: u32, pixels: Slice<u8>, label: str) -> u64 effect(io);"));
    assert!(vuro_code.contains("extern host fn notify_sab(ring_sab: SharedSlice<u8>, offset: u32) -> void effect(io);"));

    let webidl = HostInterfaceSpec::parse_webidl(
        "interface WebGpuBridge { unsigned long dispatchKernel(Float64Array weights, Uint8ClampedArray lut, double scale); };"
    ).unwrap();
    assert_eq!(webidl.dialect, IdlDialect::WebIdl);
    assert!(webidl.emit_vuro_externs("web::gpu").contains("weights: Slice<f64>, lut: Slice<u8_clamped>, scale: f64"));
    assert!(webidl.emit_rust_bindings().contains("WEBGPUBRIDGE_DISPATCHKERNEL_OPCODE"));
    assert!(webidl.emit_c11_header().contains("#include \"vuro_host_abi_v2.h\""));

    let layout = compute_ring_layout(8, 16, 256).unwrap();
    let shm = ShmRegion::new_anonymous(layout.total_bytes).unwrap();
    let ring = ShmRing::init_in_shm(&shm, 0, RingConfig::spsc_default(8, 256, true)).unwrap();
    let mut arena = Arena::with_capacity(4096);
    let op = wit.methods[0].opcode;
    for i in 0..64u32 {
        let args = [
            IdlWireVal::Bool(i % 2 == 0), IdlWireVal::U32(i), IdlWireVal::I64(-(i as i64)),
            IdlWireVal::U64(i as u64 * 9), IdlWireVal::F64(1.5), IdlWireVal::Bytes(&[0xAA, i as u8]),
            IdlWireVal::Utf8("rgba8-unorm"), IdlWireVal::LeaseRef { ctrl_offset: 64, epoch: i as u64 },
        ];
        send_idl_call(&ring, &mut arena, op, &args).unwrap();
        let frame = ring.try_recv_zero_copy().unwrap();
        assert_eq!(decode_wire_zero_copy(frame.as_bytes()).unwrap(), args);
    }
    assert_eq!(arena.slab_count(), 1);

    // Adversarial wire truncation, unknown tag & invalid UTF-8 rejection
    assert_eq!(decode_wire_zero_copy(&[0]), Err(IdlError::WireTruncated));
    assert_eq!(decode_wire_zero_copy(&[1, 0, 99]), Err(IdlError::WireInvalidTag(99)));
    assert_eq!(decode_wire_zero_copy(&[1, 0, 6, 2, 0, 0, 0, 0xFF, 0xFE]), Err(IdlError::WireInvalidUtf8));
}
