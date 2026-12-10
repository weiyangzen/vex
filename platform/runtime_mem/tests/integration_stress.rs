//! Comprehensive integration, alignment, ABA stress, Perceus 0-alloc FBIP,
//! and SoA vs AoS memory footprint verification tests for `vuro-runtime-mem`.

use std::mem::size_of;
use std::time::Instant;

use vuro_runtime_mem::c_abi;
use vuro_runtime_mem::table::{masked_axpy_f64, masked_sum_f64};
use vuro_runtime_mem::{
    ActiveMask, Arena, ColType, ColumnSlab, Handle, PerceusList, PerceusStats, PerceusTree, Pool,
    SmallString, SoaTable, StringInterner, VuroStr, CACHE_LINE_ALIGN,
};

#[test]
fn verify_64_byte_alignment_across_all_slabs_and_columns() {
    // 1. Arena slabs across multi-slab growth and O(1) reset.
    let mut arena = Arena::with_capacity(256);
    for i in 0..128 {
        let p = arena.alloc_aligned64(64 + (i % 4) * 32).unwrap();
        assert_eq!((p.as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
    }
    assert!(arena.slab_count() >= 4);
    for addr in arena.slab_base_addrs() {
        assert_eq!(addr % CACHE_LINE_ALIGN, 0);
    }
    let slabs_before = arena.slab_count();
    arena.reset();
    for _ in 0..128 {
        let p = arena.alloc_aligned64(64).unwrap();
        assert_eq!((p.as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
    }
    assert_eq!(arena.slab_count(), slabs_before);

    // 2. Typed ColumnSlab<T> for all scalar/handle widths across multiple growths.
    let mut c_u8 = ColumnSlab::<u8>::new();
    let mut c_f32 = ColumnSlab::<f32>::new();
    let mut c_f64 = ColumnSlab::<f64>::new();
    let mut c_i64 = ColumnSlab::<i64>::new();
    let mut c_hdl = ColumnSlab::<Handle<u64>>::new();
    for i in 0..2048u32 {
        c_u8.push((i & 0xFF) as u8).unwrap();
        c_f32.push(i as f32).unwrap();
        c_f64.push(i as f64).unwrap();
        c_i64.push(i as i64).unwrap();
        c_hdl.push(Handle::new(i, 0)).unwrap();
        assert!(c_u8.is_aligned_64());
        assert!(c_f32.is_aligned_64());
        assert!(c_f64.is_aligned_64());
        assert!(c_i64.is_aligned_64());
        assert!(c_hdl.is_aligned_64());
    }

    // 3. Dynamic SoaTable + ActiveMask.
    let mut tbl = SoaTable::new(
        &[
            ColType::F32,
            ColType::F64,
            ColType::I64,
            ColType::U8,
            ColType::Handle,
        ],
        16,
    )
    .unwrap();
    tbl.resize(4096).unwrap();
    assert!(tbl.all_columns_aligned_64());

    // 4. Standalone C-ABI column allocators.
    unsafe {
        let pf32 = c_abi::vuro_soa_alloc_col_f32(1024);
        let pf64 = c_abi::vuro_soa_alloc_col_f64(1024);
        let pi64 = c_abi::vuro_soa_alloc_col_i64(1024);
        let pu8 = c_abi::vuro_soa_alloc_col_u8(1024);
        assert_eq!((pf32 as usize) % CACHE_LINE_ALIGN, 0);
        assert_eq!((pf64 as usize) % CACHE_LINE_ALIGN, 0);
        assert_eq!((pi64 as usize) % CACHE_LINE_ALIGN, 0);
        assert_eq!((pu8 as usize) % CACHE_LINE_ALIGN, 0);
        assert_eq!(c_abi::vuro_soa_col_len(pf32 as *const _), 1024);
        assert_eq!(c_abi::vuro_soa_col_len(pf64 as *const _), 1024);
        c_abi::vuro_soa_free_col(pf32 as *mut _);
        c_abi::vuro_soa_free_col(pf64 as *mut _);
        c_abi::vuro_soa_free_col(pi64 as *mut _);
        c_abi::vuro_soa_free_col(pu8 as *mut _);
    }
}

#[test]
fn pool_one_million_alloc_free_aba_stress_test() {
    const N: usize = 1_000_000;
    let t0 = Instant::now();

    let mut pool: Pool<u64> = Pool::with_capacity(N);
    let mut handles: Vec<Handle<u64>> = Vec::with_capacity(N);

    // Phase 1: Allocate 1,000,000 elements at gen = 0.
    for i in 0..N {
        let h = pool.alloc(i as u64);
        assert_eq!(h.idx, i as u32);
        assert_eq!(h.gen, 0);
        handles.push(h);
    }
    assert_eq!(pool.len(), N);
    assert_eq!(pool.slot_count(), N);

    // Phase 2: Free all 500,000 even handles; preserve them as stale ABA probes.
    let mut stale_evens = Vec::with_capacity(N / 2);
    for i in (0..N).step_by(2) {
        let h = handles[i];
        assert!(pool.free(h));
        assert!(!pool.free(h)); // Double-free must be rejected.
        stale_evens.push(h);
    }
    assert_eq!(pool.len(), N / 2);

    // Phase 3: Reallocate 500,000 elements — must reuse exact freed slots at gen == 1 with 0 growth!
    let mut new_evens = Vec::with_capacity(N / 2);
    for k in 0..(N / 2) {
        let val = 10_000_000u64 + (k as u64);
        let h = pool.alloc(val);
        assert_eq!(h.gen, 1, "reused slot must have strictly incremented gen == 1");
        new_evens.push((h, val));
    }
    assert_eq!(pool.len(), N);
    assert_eq!(
        pool.slot_count(),
        N,
        "free-list reuse must keep backing slots bounded at exactly N"
    );

    // Phase 4: Verify permanent ABA immunity on ALL 500,000 stale handles.
    for &stale in &stale_evens {
        assert_eq!(pool.get(stale), None);
        assert!(!pool.free(stale));
    }

    // Phase 5: Verify all 500,000 newly allocated gen=1 handles and all 500,000 untouched odd handles.
    for &(h, expected) in &new_evens {
        assert_eq!(pool.get(h), Some(&expected));
    }
    for i in (1..N).step_by(2) {
        assert_eq!(pool.get(handles[i]), Some(&(i as u64)));
    }

    // Phase 6: Second generation churn (gen 1 -> gen 2) on a subset.
    for &(h, _) in &new_evens[..100_000] {
        assert!(pool.free(h));
        let h2 = pool.alloc(42);
        assert_eq!(h2.idx, h.idx);
        assert_eq!(h2.gen, 2);
        assert_eq!(pool.get(h), None);
        assert_eq!(pool.get(Handle::new(h.idx, 0)), None);
        assert_eq!(pool.get(h2), Some(&42));
    }

    eprintln!(
        "[bench] Pool 1,000,000-element alloc/free/ABA stress completed in {:.2} ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

fn build_balanced_tree(depth: u32, seed: i64) -> PerceusTree<i64> {
    if depth == 0 {
        PerceusTree::leaf()
    } else {
        let left = build_balanced_tree(depth - 1, seed * 2 + 1);
        let right = build_balanced_tree(depth - 1, seed * 2 + 2);
        PerceusTree::node(seed, left, right)
    }
}

#[test]
fn perceus_fbip_zero_allocator_calls_in_tight_tree_and_list_loops() {
    // 1. Tight binary tree transform loop (depth 15 => 32,767 nodes x 10 rounds = 655,340 node reuses).
    const DEPTH: u32 = 15;
    const TREE_NODES: u64 = (1u64 << DEPTH) - 1;
    let mut tree = build_balanced_tree(DEPTH, 1);
    let initial_sum = tree.sum_i64();

    let t0 = Instant::now();
    let snap = PerceusStats::snapshot();
    for _ in 0..10 {
        tree = tree.mirror_fbip();
        tree = tree.map_fbip(&mut |v| v + 1);
    }
    let delta = PerceusStats::since(snap);
    let tree_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(delta.allocs, 0, "FBIP tree transform must perform 0 heap allocations");
    assert_eq!(delta.deallocs, 0, "FBIP tree transform must perform 0 heap deallocations");
    assert_eq!(delta.atomic_rmws, 0, "thread-local FBIP must perform 0 atomic RMWs");
    assert_eq!(delta.reuse_hits, 10 * 2 * TREE_NODES);
    assert_eq!(tree.sum_i64(), initial_sum + (10 * TREE_NODES as i64));

    // 2. Tight list transform loop (100,000 elements x 6 rounds = 600,000+ in-place reuses).
    const LIST_LEN: usize = 100_000;
    let mut list = PerceusList::nil();
    for i in (0..LIST_LEN as i64).rev() {
        list = PerceusList::cons(i, list);
    }

    let snap_l = PerceusStats::snapshot();
    for _ in 0..4 {
        list = list.reverse_fbip();
    }
    list = list.map_fbip(&mut |x| x * 2 + 1);
    let delta_l = PerceusStats::since(snap_l);

    assert_eq!(delta_l.allocs, 0, "FBIP list transform must perform 0 heap allocations");
    assert_eq!(delta_l.deallocs, 0, "FBIP list transform must perform 0 heap deallocations");
    assert_eq!(delta_l.atomic_rmws, 0, "thread-local FBIP list must perform 0 atomic RMWs");
    // 4 reverses (1x reuse each) + 1 map (2x reuse: forward + reverse) = 6 * LIST_LEN
    assert_eq!(delta_l.reuse_hits, 6 * (LIST_LEN as u64));

    // Verify correctness and non-destructive sharing when duplicated.
    let saved = list.clone();
    let transformed = list.map_fbip(&mut |x| x + 10);
    let saved_vec = saved.to_vec();
    let trans_vec = transformed.to_vec();
    assert_eq!(saved_vec.len(), LIST_LEN);
    assert_eq!(saved_vec[0], 1);
    assert_eq!(saved_vec[LIST_LEN - 1], ((LIST_LEN as i64 - 1) * 2) + 1);
    assert_eq!(trans_vec[0], 11);
    assert_eq!(trans_vec[LIST_LEN - 1], ((LIST_LEN as i64 - 1) * 2) + 11);

    eprintln!(
        "[bench] Perceus FBIP tree (10x mirror+map, {} reuses, 0 allocs, 0 atomic RMWs) in {:.2} ms",
        delta.reuse_hits, tree_ms
    );
}

/// Representative unoptimized AoS record with mixed scalar fields suffering alignment padding.
#[repr(C)]
#[derive(Clone, Copy)]
struct EntityAos {
    active: u8,
    id: u64,
    group: u8,
    x: f64,
    y: f64,
    flag: u8,
    vx: f64,
    vy: f64,
}

#[test]
fn soa_vs_aos_memory_footprint_and_masked_pipeline_check() {
    const ROWS: usize = 250_000;

    // AoS suffers 21 bytes of inter-field alignment padding per 64-byte struct.
    let aos_row_bytes = size_of::<EntityAos>();
    assert_eq!(aos_row_bytes, 64);
    let aos_total_bytes = ROWS * aos_row_bytes;

    // SoA stores the exact same 8 columns contiguously with 0 padding waste (43 bytes/row).
    let schema = [
        ColType::U8,  // active
        ColType::U64, // id
        ColType::U8,  // group
        ColType::F64, // x
        ColType::F64, // y
        ColType::U8,  // flag
        ColType::F64, // vx
        ColType::F64, // vy
    ];
    let mut soa = SoaTable::new(&schema, ROWS).unwrap();
    soa.resize(ROWS).unwrap();
    assert!(soa.all_columns_aligned_64());

    let soa_total_bytes = soa.logical_data_bytes();
    assert_eq!(soa_total_bytes, ROWS * 43);
    assert!(
        soa_total_bytes < aos_total_bytes,
        "SoA footprint ({soa_total_bytes}B) must be strictly smaller than padded AoS ({aos_total_bytes}B)"
    );
    let savings_pct = (1.0 - (soa_total_bytes as f64 / aos_total_bytes as f64)) * 100.0;
    assert!(savings_pct > 30.0);

    // Hot-column physics update (x += vx * dt) streams ONLY 16 bytes/row instead of 64 bytes/row (4x bandwidth win).
    {
        let x = soa.col_slice_mut::<f64>(3).unwrap();
        for (i, v) in x.iter_mut().enumerate() {
            *v = i as f64;
        }
    }
    {
        let vx = soa.col_slice_mut::<f64>(6).unwrap();
        for v in vx.iter_mut() {
            *v = 2.0;
        }
    }

    let mask = ActiveMask::from_predicate(soa.col_slice::<f64>(3).unwrap(), |&x| x >= 125_000.0)
        .unwrap();
    assert_eq!(mask.count_ones(), 125_000);

    let vx_copy: Vec<f64> = soa.col_slice::<f64>(6).unwrap().to_vec();
    let t0 = Instant::now();
    masked_axpy_f64(soa.col_slice_mut::<f64>(3).unwrap(), &vx_copy, 0.5, &mask);
    let total_x = masked_sum_f64(soa.col_slice::<f64>(3).unwrap(), &mask);
    let soa_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Rows 125_000..250_000 each incremented by 2.0 * 0.5 = 1.0 => sum(125_001..=250_000).
    let expected: f64 = (125_001u64..=250_000u64).sum::<u64>() as f64;
    assert_eq!(total_x, expected);

    eprintln!(
        "[bench] SoA vs AoS ({ROWS} rows): AoS={} KiB, SoA={} KiB ({:.1}% smaller), hot-col step+sum in {:.2} ms",
        aos_total_bytes / 1024,
        soa_total_bytes / 1024,
        savings_pct,
        soa_ms
    );
}

#[test]
fn utf8_interner_and_small_string_stress() {
    let mut interner = StringInterner::new();
    let mut syms = Vec::with_capacity(10_000);
    for i in 0..10_000 {
        let s = format!("mod_{i}::实体_{i}");
        let sym = interner.intern(&s);
        syms.push((sym, s));
    }
    assert_eq!(interner.len(), 10_000);
    let bytes_after_first_pass = interner.arena_bytes_used();

    // Re-interning all 10,000 strings 4x must return identical symbols with 0 extra arena bytes!
    for _ in 0..4 {
        for (expected_sym, s) in &syms {
            assert_eq!(interner.intern(s), *expected_sym);
        }
    }
    assert_eq!(interner.arena_bytes_used(), bytes_after_first_pass);

    // Verify SmallString SSO and VuroStr zero-copy views.
    for short in ["", "x", "f64", "Body", "🚀a", "vuro_v1"] {
        let ss = SmallString::try_from_str(short).expect("<= 7 UTF-8 bytes fits inline");
        assert_eq!(ss.as_str(), short);
        let vs = ss.as_vuro_str();
        unsafe {
            assert!(vs.eq_bytes(VuroStr::from_str(short)));
            assert_eq!(vs.char_count(), short.chars().count());
        }
    }

    interner.reset();
    assert!(interner.is_empty());
    assert_eq!(interner.arena_bytes_used(), 0);
}
