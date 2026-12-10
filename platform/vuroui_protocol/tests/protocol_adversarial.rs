// SPDX-License-Identifier: Apache-2.0
//! Unit and adversarial conformance suite for `vuro-vuroui-protocol` (`PLT-026`).

use vuro_host_abi_v2::lease_v2::LeaseV2Error;
use vuro_host_abi_v2::shm::ShmRegion;
use vuro_host_abi_v2::{VURO_CAP_BUF_ALL, VURO_CAP_BUF_READ, VURO_LEASE_V2_MAGIC, VURO_SHM_RING_MAGIC};
use vuro_vuroui_protocol::soa_codec::{
    OFF_AUX_BYTE_LEN, OFF_AUX_OFFSET, OFF_BASE_NODE_COUNT, OFF_COL_BYTE_LENS, OFF_COL_OFFSETS,
    OFF_CRC32, OFF_FLAGS, OFF_GENERATION, OFF_HEADER_PAD, OFF_NODE_COUNT, OFF_RESERVED,
    OFF_TOTAL_BYTES, OFF_VERSION,
};
use vuro_vuroui_protocol::{
    align_up_64, compute_header_crc32, decode_scene, decode_scene_with_options, pack_dirty_patch,
    pack_kind_flags, pack_sparse_delta_vurosoa1, unpack_kind_flags, ColumnId, DecodeOptions,
    DirtyPatchRecord, DirtyPatchV1, LeaseFrameError, NodeField, ReactiveGraph, SceneDirtyTracker,
    SceneHeader, SceneLeaseChannel, SceneLeaseSlot, SceneNodeRow, SceneSyncDriver, SignalError,
    SoaCodecError, SoaScene, StyleTextRef, UiValue, Vls2SceneEnvelope, WidgetKind,
    CACHE_LINE_BYTES, COLUMN_COUNT, COL_ELEM_SIZES, COL_MASK_PARENT_IDX, COL_MASK_X,
    FLAG_ALLOW_EMPTY_SHARED, FLAG_DELTA_PATCH, FLAG_HAS_AUX_TABLE, HEADER_LEN, NODE_CLIP,
    NODE_VISIBLE, ROOT_PARENT, VUROSOA1_VERSION,
};

fn make_tree(count: u32, with_aux: bool) -> SoaScene {
    let mut s = SoaScene::with_capacity(count as usize);
    s.generation = 42;
    let span = if with_aux && count > 0 {
        s.intern_aux_bytes(b"hello-vuroui-span").unwrap().to_raw()
    } else {
        0
    };
    for i in 0..count {
        let parent = if i == 0 { ROOT_PARENT } else { (i - 1) / 3 };
        let style = if i == 0 && with_aux { span } else { StyleTextRef::token((i as u64) + 1).unwrap().to_raw() };
        let row = SceneNodeRow::new(
            100 + i,
            parent,
            WidgetKind::from_u8((i % 9) as u8),
            NODE_VISIBLE | if i % 2 == 0 { NODE_CLIP } else { 0 },
            [-10.5 + i as f32 * 1.25, 3.5 + i as f32 * 2.0, (i % 64) as f32 * 4.0, 18.0 + (i % 7) as f32],
            0x1122_3344u32.wrapping_add(i * 17),
            style,
        );
        s.push_node(row).unwrap();
    }
    s
}

fn reseal(buf: &mut [u8]) {
    let crc = compute_header_crc32(buf);
    buf[OFF_CRC32..OFF_CRC32 + 4].copy_from_slice(&crc.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) { buf[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
fn write_u32(buf: &mut [u8], off: usize, v: u32) { buf[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn tamper_err(base: &[u8], seal: bool, f: impl FnOnce(&mut [u8])) -> SoaCodecError {
    let mut b = base.to_vec();
    f(&mut b);
    if seal { reseal(&mut b); }
    decode_scene(&b).unwrap_err()
}
fn read_col_off(buf: &[u8], col: usize) -> usize {
    let p = OFF_COL_OFFSETS + col * 8;
    u64::from_le_bytes(buf[p..p + 8].try_into().unwrap()) as usize
}

#[test]
fn roundtrip_empty_scene_distinct_offsets() {
    let scene = SoaScene::new();
    let bytes = scene.encode().unwrap();
    assert_eq!(bytes.len(), HEADER_LEN + COLUMN_COUNT * CACHE_LINE_BYTES);
    let view = decode_scene(&bytes).unwrap();
    assert!(view.is_empty());
    let mut offs = view.header().col_offsets;
    offs.sort_unstable();
    assert!(offs.windows(2).all(|w| w[0] < w[1] && w[0] % 64 == 0));
    assert!(view.to_owned_scene().unwrap().bit_eq(&scene));
}

#[test]
fn roundtrip_empty_scene_compact_shared_flag() {
    let bytes = SoaScene::new().encode_compact_empty().unwrap();
    assert_eq!(bytes.len(), HEADER_LEN);
    let view = decode_scene(&bytes).unwrap();
    assert_eq!(view.node_count(), 0);
    assert_ne!(view.header().flags & FLAG_ALLOW_EMPTY_SHARED, 0);
    assert!(view.header().col_offsets.iter().all(|&o| o == HEADER_LEN as u64));
}

#[test]
fn reject_empty_scene_shared_offsets_without_flag() {
    let mut bytes = SoaScene::new().encode_compact_empty().unwrap();
    bytes[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&0u16.to_le_bytes());
    reseal(&mut bytes);
    assert!(matches!(decode_scene(&bytes), Err(SoaCodecError::OverlappingColumns { col_a: 0, col_b: 1 })));
}

#[test]
fn roundtrip_single_node_with_aux_spans() {
    let scene = make_tree(1, true);
    let bytes = scene.encode().unwrap();
    let view = decode_scene(&bytes).unwrap();
    assert_eq!(view.node_count(), 1);
    assert!(view.has_aux_table());
    assert_eq!(view.style_aux_slice(0), Some(&b"hello-vuroui-span"[..]));
    let (kind, flags) = unpack_kind_flags(view.kind_flags(0).unwrap());
    assert_eq!((kind, flags), (WidgetKind::Container, NODE_VISIBLE | NODE_CLIP));
    assert_eq!(pack_kind_flags(kind, flags), view.kind_flags(0).unwrap());
}

#[test]
fn roundtrip_64_nodes_and_zero_padding() {
    let scene = make_tree(64, true);
    let bytes = scene.encode().unwrap();
    assert_eq!(bytes.len() % CACHE_LINE_BYTES, 0);
    let view = decode_scene(&bytes).unwrap();
    let h = view.header();
    for i in 0..COLUMN_COUNT {
        let start = h.col_offsets[i] as usize + h.col_byte_lens[i] as usize;
        let padded_end = align_up_64(start).unwrap();
        assert!(bytes[start..padded_end].iter().all(|&b| b == 0));
    }
    let aux_end = h.aux_offset as usize + h.aux_byte_len as usize;
    assert!(bytes[aux_end..align_up_64(aux_end).unwrap()].iter().all(|&b| b == 0));
    assert!(view.to_owned_scene().unwrap().bit_eq(&scene));
}

#[test]
fn roundtrip_4096_nodes_full_fidelity() {
    let scene = make_tree(4096, true);
    let bytes = scene.encode().unwrap();
    assert_eq!(bytes.len() % CACHE_LINE_BYTES, 0);
    let view = decode_scene_with_options(&bytes, DecodeOptions { verify_acyclic: true, require_unique_node_ids: true }).unwrap();
    assert_eq!(view.node_count(), 4096);
    assert_eq!(view.generation(), 42);
    for i in 0..4096 {
        assert!(view.row(i).unwrap().bit_eq(&scene.row(i).unwrap()));
    }
    assert!(view.row(4096).is_none());
}

#[test]
fn reject_partial_column_overlap() {
    let mut bytes = make_tree(64, false).encode().unwrap();
    let col0 = read_col_off(&bytes, 0) as u64;
    write_u64(&mut bytes, OFF_COL_OFFSETS + 8, col0 + 192); // col0 is 256B, so [192,448) vs [384,640)
    reseal(&mut bytes);
    assert_eq!(decode_scene(&bytes).unwrap_err(), SoaCodecError::OverlappingColumns { col_a: 0, col_b: 1 });
}

#[test]
fn reject_full_column_alias() {
    let mut bytes = make_tree(16, false).encode().unwrap();
    let col2 = read_col_off(&bytes, 2) as u64;
    write_u64(&mut bytes, OFF_COL_OFFSETS + 5 * 8, col2);
    reseal(&mut bytes);
    assert_eq!(decode_scene(&bytes).unwrap_err(), SoaCodecError::OverlappingColumns { col_a: 2, col_b: 5 });
}

#[test]
fn reject_nested_reverse_order_overlap() {
    let mut bytes = make_tree(64, false).encode().unwrap();
    let col8 = read_col_off(&bytes, 8) as u64;
    write_u64(&mut bytes, OFF_COL_OFFSETS + 1 * 8, col8 + 64); // col 1 nested strictly inside col 8
    reseal(&mut bytes);
    assert_eq!(decode_scene(&bytes).unwrap_err(), SoaCodecError::OverlappingColumns { col_a: 1, col_b: 8 });
}

#[test]
fn accept_out_of_order_disjoint_columns() {
    let scene = make_tree(17, false);
    let canonical = scene.encode().unwrap();
    let src_view = decode_scene(&canonical).unwrap();
    let mut col_offsets = [0u64; COLUMN_COUNT];
    let mut col_byte_lens = [0u32; COLUMN_COUNT];
    let mut cursor = HEADER_LEN;
    for col in (0..COLUMN_COUNT).rev() {
        let len = 17 * COL_ELEM_SIZES[col];
        col_offsets[col] = cursor as u64;
        col_byte_lens[col] = len as u32;
        cursor += align_up_64(len).unwrap();
    }
    let mut reordered = vec![0u8; cursor];
    let hdr = SceneHeader {
        version: VUROSOA1_VERSION, flags: 0, node_count: 17, dirty_count: 0,
        total_bytes: cursor as u32, generation: scene.generation, crc32: 0,
        col_offsets, col_byte_lens, aux_offset: 0, aux_byte_len: 0, base_node_count: 17,
    };
    let mut hbytes = [0u8; HEADER_LEN];
    hdr.write_into(&mut hbytes);
    reordered[..HEADER_LEN].copy_from_slice(&hbytes);
    for cid in ColumnId::ALL {
        let i = cid.index();
        let dst = col_offsets[i] as usize;
        let data = src_view.column_bytes(cid);
        reordered[dst..dst + data.len()].copy_from_slice(data);
    }
    reseal(&mut reordered);
    let view = decode_scene(&reordered).unwrap();
    assert!(view.to_owned_scene().unwrap().bit_eq(&scene));
}

#[test]
fn reject_unaligned_and_in_header_offsets() {
    let b = make_tree(8, false).encode().unwrap();
    assert!(matches!(tamper_err(&b, true, |x| write_u64(x, OFF_COL_OFFSETS, (HEADER_LEN + 4) as u64)), SoaCodecError::UnalignedColumnOffset { col: 0, .. }));
    assert_eq!(tamper_err(&b, true, |x| write_u64(x, OFF_COL_OFFSETS + 16, 128)), SoaCodecError::ColumnOffsetInHeader { col: 2, offset: 128 });
}

#[test]
fn reject_u64_max_and_aligned_arithmetic_overflow() {
    let b = make_tree(16, false).encode().unwrap();
    assert!(matches!(tamper_err(&b, true, |x| write_u64(x, OFF_COL_OFFSETS, u64::MAX)), SoaCodecError::UnalignedColumnOffset { col: 0, .. }));
    assert_eq!(tamper_err(&b, true, |x| write_u64(x, OFF_COL_OFFSETS, u64::MAX & !63)), SoaCodecError::ArithmeticOverflow { col: 0 });
    assert!(matches!(tamper_err(&b, true, |x| write_u32(x, OFF_NODE_COUNT, u32::MAX)), SoaCodecError::TooManyNodes { .. }));
}

#[test]
fn reject_column_oob_and_length_mismatch() {
    let b = make_tree(8, false).encode().unwrap();
    assert_eq!(tamper_err(&b, true, |x| write_u32(x, OFF_COL_BYTE_LENS + 12, 28)), SoaCodecError::ColumnLengthMismatch { col: 3, expected: 32, actual: 28 });
    assert!(matches!(tamper_err(&b, true, |x| write_u64(x, OFF_COL_OFFSETS + 7 * 8, b.len() as u64)), SoaCodecError::ColumnOutOfBounds { col: 7, .. }));
}

#[test]
fn reject_aux_overlap_and_oob_style_span() {
    let base = make_tree(8, true).encode().unwrap();
    let mut overlap = base.clone();
    let col8 = read_col_off(&overlap, 8) as u64;
    write_u64(&mut overlap, OFF_AUX_OFFSET, col8);
    reseal(&mut overlap);
    assert_eq!(decode_scene(&overlap).unwrap_err(), SoaCodecError::OverlappingAuxTable { col: 8 });

    let mut oob_span = base.clone();
    let off8 = read_col_off(&oob_span, 8);
    write_u64(&mut oob_span, off8, StyleTextRef::aux_span(10, 50).unwrap().to_raw());
    reseal(&mut oob_span);
    assert!(matches!(decode_scene(&oob_span), Err(SoaCodecError::AuxSpanOutOfBounds { index: 0, .. })));

    let mut missing = base;
    let flags = u16::from_le_bytes([missing[OFF_FLAGS], missing[OFF_FLAGS + 1]]) & !FLAG_HAS_AUX_TABLE;
    missing[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    write_u64(&mut missing, OFF_AUX_OFFSET, 0);
    write_u32(&mut missing, OFF_AUX_BYTE_LEN, 0);
    reseal(&mut missing);
    assert_eq!(decode_scene(&missing).unwrap_err(), SoaCodecError::AuxSpanMissingTable { index: 0 });
}

#[test]
fn reject_non_finite_floats_all_axes() {
    let base = make_tree(4, false).encode().unwrap();
    let bad_bits = [f32::NAN.to_bits(), 0x7FA0_0001u32, f32::INFINITY.to_bits(), f32::NEG_INFINITY.to_bits()];
    for col in [3usize, 4, 5, 6] {
        for &bits in &bad_bits {
            let mut buf = base.clone();
            let off = read_col_off(&buf, col) + 8;
            write_u32(&mut buf, off, bits);
            reseal(&mut buf);
            assert!(matches!(decode_scene(&buf), Err(SoaCodecError::NonFiniteFloat { col: c, index: 2, .. }) if c == col as u8));
        }
    }
}

#[test]
fn reject_negative_width_and_height_allow_negative_xy() {
    let base = make_tree(4, false).encode().unwrap();
    for (col, val) in [(5usize, -0.001f32), (6usize, -42.0f32)] {
        let mut buf = base.clone();
        let off = read_col_off(&buf, col) + 4;
        write_u32(&mut buf, off, val.to_bits());
        reseal(&mut buf);
        assert!(matches!(decode_scene(&buf), Err(SoaCodecError::NegativeDimension { col: c, index: 1, .. }) if c == col as u8));
    }
    assert!(decode_scene(&base).unwrap().x(0).unwrap() < 0.0);
}

#[test]
fn reject_parent_oob_and_self_loop() {
    let b = make_tree(6, false).encode().unwrap();
    let p = read_col_off(&b, 1);
    assert_eq!(tamper_err(&b, true, |x| write_u32(x, p + 12, 6)), SoaCodecError::InvalidParentIndex { index: 3, parent_idx: 6, limit: 6 });
    assert_eq!(tamper_err(&b, true, |x| write_u32(x, p + 8, 2)), SoaCodecError::SelfParent { index: 2 });
}

#[test]
fn reject_multi_node_parent_cycle() {
    let mut buf = make_tree(5, false).encode().unwrap();
    let p_off = read_col_off(&buf, 1);
    write_u32(&mut buf, p_off + 4, 3);  // 1 -> 3
    write_u32(&mut buf, p_off + 8, 1);  // 2 -> 1
    write_u32(&mut buf, p_off + 12, 2); // 3 -> 2
    reseal(&mut buf);
    assert!(matches!(decode_scene(&buf), Err(SoaCodecError::ParentCycle { .. })));
    let unchecked = decode_scene_with_options(&buf, DecodeOptions { verify_acyclic: false, require_unique_node_ids: false }).unwrap();
    assert!(matches!(unchecked.verify_acyclic(), Err(SoaCodecError::ParentCycle { .. })));
}

#[test]
fn reject_crc32_single_bit_flips() {
    let base = make_tree(16, false).encode().unwrap();
    for pos in [OFF_GENERATION, OFF_FLAGS, OFF_CRC32, read_col_off(&base, 4) + 13] {
        let mut buf = base.clone();
        buf[pos] ^= 0x04;
        assert!(matches!(decode_scene(&buf), Err(SoaCodecError::CrcMismatch { .. })), "pos {pos}");
    }
}

#[test]
fn reject_header_structural_faults() {
    assert!(matches!(decode_scene(&[0u8; 64]), Err(SoaCodecError::BufferTooShort { .. })));
    let b = make_tree(4, false).encode().unwrap();
    assert!(matches!(tamper_err(&b, false, |x| x[7] = b'2'), SoaCodecError::InvalidMagic { .. }));
    assert_eq!(tamper_err(&b, false, |x| x[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&2u16.to_le_bytes())), SoaCodecError::UnsupportedVersion { found: 2 });
    assert!(matches!(tamper_err(&b, false, |x| x[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&(1u16 << 15).to_le_bytes())), SoaCodecError::UnsupportedFlags { .. }));
    assert_eq!(tamper_err(&b, false, |x| write_u32(x, OFF_RESERVED, 1)), SoaCodecError::NonZeroReserved { offset: OFF_RESERVED });
    assert_eq!(tamper_err(&b, false, |x| x[OFF_HEADER_PAD + 9] = 0xAA), SoaCodecError::NonZeroReserved { offset: OFF_HEADER_PAD + 9 });
    assert!(matches!(tamper_err(&b, false, |x| write_u32(x, OFF_TOTAL_BYTES, (b.len() - 4) as u32)), SoaCodecError::TotalBytesMismatch { .. }));
    assert!(matches!(tamper_err(&b, true, |x| write_u32(x, OFF_BASE_NODE_COUNT, 99)), SoaCodecError::InvalidBaseNodeCount { .. }));
}

#[test]
fn reject_duplicate_node_ids_when_requested() {
    let mut s = make_tree(4, false);
    s.node_id[3] = s.node_id[1];
    let bytes = s.encode().unwrap();
    assert!(decode_scene(&bytes).is_ok());
    let res = decode_scene_with_options(&bytes, DecodeOptions { verify_acyclic: true, require_unique_node_ids: true });
    assert_eq!(res.unwrap_err(), SoaCodecError::DuplicateNodeId { node_id: s.node_id[1] });
}

#[test]
fn vls2_lease_roundtrip_and_pinned_view() {
    let scene = make_tree(32, true);
    let payload = scene.encode().unwrap();
    let shm = ShmRegion::new_anonymous(8192).unwrap();
    let writer = SceneLeaseSlot::init_resizable(&shm, 11, 0, 64, 4096, VURO_CAP_BUF_ALL).unwrap();
    let reader = SceneLeaseSlot::attach(&shm, 11, 0, VURO_CAP_BUF_READ).unwrap();
    assert_eq!(writer.control_magic(), VURO_LEASE_V2_MAGIC);
    let env = writer.publish(&payload).unwrap();
    let copy_frame = reader.read_copy_out(&env, DecodeOptions::default()).unwrap();
    assert!(copy_frame.to_owned_scene().unwrap().bit_eq(&scene));
    let pinned_aligned = reader.with_pinned_view(&env, DecodeOptions::default(), |v| {
        assert_eq!(v.node_count(), 32);
        v.is_base_cache_line_aligned()
    }).unwrap();
    assert!(pinned_aligned);
    assert!(matches!(reader.overwrite_in_place(0, &[1]), Err(LeaseFrameError::Lease(LeaseV2Error::CapabilityDenied { .. }))));
}

#[test]
fn vls2_lease_rejects_detached_buffer() {
    let payload = make_tree(8, false).encode().unwrap();
    let shm = ShmRegion::new_anonymous(8192).unwrap();
    let writer = SceneLeaseSlot::init_resizable(&shm, 1, 0, 64, 4096, VURO_CAP_BUF_ALL).unwrap();
    let reader = SceneLeaseSlot::attach(&shm, 1, 0, VURO_CAP_BUF_READ).unwrap();
    let env = writer.publish(&payload).unwrap();
    writer.detach().unwrap();
    assert!(matches!(reader.read_copy_out(&env, DecodeOptions::default()), Err(LeaseFrameError::Lease(LeaseV2Error::Detached))));
}

#[test]
fn vls2_lease_rejects_stale_epoch_after_republish_and_resize() {
    let payload = make_tree(8, false).encode().unwrap();
    let shm = ShmRegion::new_anonymous(8192).unwrap();
    let writer = SceneLeaseSlot::init_resizable(&shm, 2, 0, 64, 4096, VURO_CAP_BUF_ALL).unwrap();
    let reader = SceneLeaseSlot::attach(&shm, 2, 0, VURO_CAP_BUF_READ).unwrap();
    let env1 = writer.publish(&payload).unwrap();
    let env2 = writer.publish(&payload).unwrap();
    assert!(env2.epoch > env1.epoch);
    assert!(matches!(reader.read_copy_out(&env1, DecodeOptions::default()), Err(LeaseFrameError::StaleEpoch { .. })));
    writer.resize(payload.len() + 64).unwrap();
    assert!(matches!(reader.read_copy_out(&env2, DecodeOptions::default()), Err(LeaseFrameError::StaleEpoch { .. })));
}

#[test]
fn vls2_lease_rejects_length_id_generation_and_crc_mutation() {
    let payload = make_tree(12, false).encode().unwrap();
    let shm = ShmRegion::new_anonymous(8192).unwrap();
    let writer = SceneLeaseSlot::init_resizable(&shm, 5, 0, 64, 4096, VURO_CAP_BUF_ALL).unwrap();
    let reader = SceneLeaseSlot::attach(&shm, 5, 0, VURO_CAP_BUF_READ).unwrap();
    let env = writer.publish(&payload).unwrap();

    let mut bad_id = env; bad_id.buffer_id = 9;
    assert!(matches!(reader.read_copy_out(&bad_id, DecodeOptions::default()), Err(LeaseFrameError::BufferIdMismatch { .. })));

    let mut bad_len = env; bad_len.byte_len -= 4;
    assert!(matches!(reader.read_copy_out(&bad_len, DecodeOptions::default()), Err(LeaseFrameError::LengthMismatch { .. })));

    let mut bad_gen = env; bad_gen.generation += 1;
    assert!(matches!(reader.read_copy_out(&bad_gen, DecodeOptions::default()), Err(LeaseFrameError::GenerationMismatch { .. })));

    writer.overwrite_in_place(HEADER_LEN + 8, &[0xDE, 0xAD]).unwrap();
    assert!(matches!(reader.read_copy_out(&env, DecodeOptions::default()), Err(LeaseFrameError::CrcMismatch { .. })));
}

#[test]
fn vls2_envelope_64b_and_vuroring_channel() {
    assert_eq!(SceneLeaseChannel::expected_ring_magic(), VURO_SHM_RING_MAGIC);
    let chan = SceneLeaseChannel::new(4, 2, 4096).unwrap();
    let snap = make_tree(16, true).encode().unwrap();
    let env = chan.publish(0, &snap).unwrap();
    let mut raw = env.to_bytes();
    assert_eq!(Vls2SceneEnvelope::from_bytes(&raw).unwrap(), env);
    raw[20] ^= 0x10;
    assert!(matches!(Vls2SceneEnvelope::from_bytes(&raw), Err(LeaseFrameError::EnvelopeCrcMismatch { .. })));

    let received = chan.try_recv(DecodeOptions::default()).unwrap();
    assert_eq!(received.header.node_count, 16);

    // Overwriting slot 1 before draining the first descriptor trips the VLS2 epoch fence.
    chan.publish(1, &snap).unwrap();
    chan.publish(1, &snap).unwrap();
    assert!(matches!(chan.try_recv(DecodeOptions::default()), Err(LeaseFrameError::StaleEpoch { .. })));
    assert!(chan.try_recv(DecodeOptions::default()).is_ok());
}

#[test]
fn reactive_diamond_glitch_free_and_early_cutoff() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let seen = Rc::new(RefCell::new(Vec::<(i64, i64)>::new()));
    let seen_cb = Rc::clone(&seen);

    let mut g = ReactiveGraph::<i64>::new();
    let a = g.create_signal(3);
    let b = g.create_derived(vec![a.key()], |v| v[0] * 10).unwrap();
    let c = g.create_derived(vec![a.key()], |v| v[0] * 100).unwrap();
    let d = g.create_derived(vec![b.key(), c.key()], move |v| {
        seen_cb.borrow_mut().push((v[0], v[1]));
        v[0] + v[1]
    }).unwrap();
    let parity = g.create_derived(vec![a.key()], |v| v[0] & 1).unwrap();
    let label = g.create_derived(vec![parity.key()], |v| v[0] * 99).unwrap();

    assert_eq!(*g.get_derived(d).unwrap(), 330);
    assert!(!g.set(a, 3).unwrap());
    assert_eq!(g.flush().unwrap().recomputations, 0);

    assert!(g.set(a, 5).unwrap()); // same odd parity -> label skipped via early cutoff
    let stats = g.flush().unwrap();
    assert_eq!(*g.get_derived(d).unwrap(), 550);
    assert_eq!(g.recompute_count(d).unwrap(), 2); // initial + single glitch-free recompute
    assert_eq!(*seen.borrow(), vec![(30, 300), (50, 500)]);
    assert_eq!(g.recompute_count(label).unwrap(), 1);
    assert_eq!(stats.early_cutoffs, 1);
}

#[test]
fn reactive_signal_cycle_rejection_rolls_back() {
    let mut g = ReactiveGraph::<i32>::new();
    let s = g.create_signal(4);
    let n1 = g.create_derived(vec![s.key()], |v| v[0] + 1).unwrap();
    let n2 = g.create_derived(vec![n1.key()], |v| v[0] * 2).unwrap();
    let n3 = g.create_derived(vec![n2.key()], |v| v[0] + 3).unwrap();

    assert!(matches!(g.set_derived_deps(n1, vec![n1.key()]), Err(SignalError::SignalCycle { .. })));
    assert!(matches!(g.set_derived_deps(n1, vec![n2.key()]), Err(SignalError::SignalCycle { .. })));
    assert!(matches!(g.set_derived_deps(n1, vec![n3.key()]), Err(SignalError::SignalCycle { .. })));

    g.set(s, 7).unwrap();
    g.flush().unwrap();
    assert_eq!(*g.get_derived(n3).unwrap(), 19); // ((7 + 1) * 2) + 3 intact after rollbacks
}

#[test]
fn dirty_patch_and_sparse_delta_equivalence_and_rollback() {
    let mut scene = make_tree(256, true);
    let mut mirror_patch = scene.clone();
    let mut mirror_delta = scene.clone();
    let base_gen = scene.generation;

    let mut g = ReactiveGraph::<UiValue>::new();
    let scroll_y = g.create_signal(UiValue::F32(0.0));
    let shifted_x = g.create_derived(vec![scroll_y.key()], |v| match v[0] {
        UiValue::F32(y) => UiValue::F32(y * 0.5 + 12.0),
        other => other,
    }).unwrap();
    let mut driver = SceneSyncDriver::new();
    for idx in [0u32, 4, 19, 128, 255] {
        driver.bind(scroll_y.key(), idx, NodeField::Y);
        driver.bind(shifted_x.key(), idx, NodeField::X);
    }
    let mut tracker = SceneDirtyTracker::new(scene.len());
    g.set(scroll_y, UiValue::F32(48.0)).unwrap();
    let stats = driver.flush_into_scene(&mut g, &mut scene, &mut tracker).unwrap();
    assert_eq!(stats.scene_writes, 10);

    let full_bytes = scene.encode().unwrap();
    let patch = pack_dirty_patch(&scene, &tracker, base_gen).unwrap();
    let diff_patch = DirtyPatchV1::from_diff(&mirror_patch, &scene).unwrap();
    assert_eq!(patch.encode_bytes().unwrap(), diff_patch.encode_bytes().unwrap());
    let wire_patch = patch.encode_bytes().unwrap();
    assert!(wire_patch.len() < full_bytes.len() / 20);
    let decoded_patch = DirtyPatchV1::decode_bytes(&wire_patch).unwrap();
    assert_eq!(mirror_patch.apply_dirty_patch(&decoded_patch).unwrap(), 5);
    assert_eq!(mirror_patch.apply_dirty_patch(&decoded_patch).unwrap(), 5); // idempotent replay
    assert!(mirror_patch.bit_eq(&scene));
    assert_eq!(mirror_patch.encode().unwrap(), full_bytes);

    let delta_bytes = pack_sparse_delta_vurosoa1(&scene, &tracker, base_gen).unwrap();
    let delta_view = decode_scene(&delta_bytes).unwrap();
    assert!(delta_view.is_delta() && delta_view.node_count() == 5);
    assert_eq!(delta_view.header().flags & FLAG_DELTA_PATCH, FLAG_DELTA_PATCH);
    assert_eq!(mirror_delta.apply_delta_vurosoa1(&delta_view).unwrap(), 5);
    assert_eq!(mirror_delta.apply_delta_vurosoa1(&delta_view).unwrap(), 5); // idempotent replay
    assert!(mirror_delta.bit_eq(&scene));

    // Reject a patch attempting to wire a 2-node parent cycle, leaving mirror unchanged.
    let before = mirror_patch.clone();
    let mut r1 = mirror_patch.row(1).unwrap(); r1.parent_idx = 2; r1.x = 999.0;
    let mut r2 = mirror_patch.row(2).unwrap(); r2.parent_idx = 1;
    let cyclic = DirtyPatchV1 {
        base_generation: mirror_patch.generation,
        target_generation: mirror_patch.generation + 1,
        base_node_count: mirror_patch.len() as u32,
        replace_aux: false,
        records: vec![
            DirtyPatchRecord { row_index: 1, field_mask: COL_MASK_PARENT_IDX | COL_MASK_X, row: r1 },
            DirtyPatchRecord { row_index: 2, field_mask: COL_MASK_PARENT_IDX, row: r2 },
        ],
        aux_bytes: Vec::new(),
    };
    assert!(matches!(mirror_patch.apply_dirty_patch(&cyclic), Err(SoaCodecError::ParentCycle { .. })));
    assert!(mirror_patch.bit_eq(&before));
}

#[test]
fn deep_acyclic_chain_iterative_no_stack_overflow() {
    let mut s = SoaScene::with_capacity(20_000);
    for i in 0..20_000u32 {
        let parent = if i == 0 { ROOT_PARENT } else { i - 1 };
        s.push_node(SceneNodeRow::new(i, parent, WidgetKind::Spacer, NODE_VISIBLE, [0.0, 0.0, 1.0, 1.0], 0, 0)).unwrap();
    }
    let bytes = s.encode().unwrap();
    assert_eq!(decode_scene(&bytes).unwrap().node_count(), 20_000);
}

#[test]
fn vls2_pinned_readers_block_writer_and_detach_until_released() {
    let payload = make_tree(8, false).encode().unwrap();
    let shm = ShmRegion::new_anonymous(8192).unwrap();
    let writer = SceneLeaseSlot::init_resizable(&shm, 3, 0, 64, 4096, VURO_CAP_BUF_ALL).unwrap();
    let reader = SceneLeaseSlot::attach(&shm, 3, 0, VURO_CAP_BUF_READ).unwrap();
    writer.publish(&payload).unwrap();
    let g1 = reader.acquire_read_guard().unwrap();
    let g2 = reader.acquire_read_guard().unwrap();
    assert!(matches!(writer.overwrite_in_place(0, &[0]), Err(LeaseFrameError::Lease(LeaseV2Error::LeaseBusy { active_readers: 2, writer_active: false }))));
    assert!(matches!(writer.detach(), Err(LeaseFrameError::Lease(LeaseV2Error::LeaseBusy { active_readers: 2, writer_active: false }))));
    drop((g1, g2));
    writer.detach().unwrap();
}
