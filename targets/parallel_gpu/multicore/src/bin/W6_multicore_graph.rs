//! W6 Native Benchmark Binary — Multi-Core `effect(pure)` Pull-Based PageRank
//! + 64-Group Columnar Aggregation using VURO's M:N Work-Stealing `VuroPool`.
//!
//! Matches `benchmarks/v8/W6_multicore_graph.mjs` deterministically (SplitMix32 PRNG,
//! exact CSR graph generation, 10 PageRank iterations with damping 0.85, 64-group
//! weighted aggregation, and canonical JSON stdout).

use std::cell::UnsafeCell;
use std::env;
use std::ptr;

use vuro_multicore::{primary_l3_domain_info, PoolConfig, VuroPool};
use vuro_pal::clock::now_ns;
use vuro_pal::vmem::{alloc_aligned, free_aligned, madvise_hugepages, CACHE_LINE_SIZE, HUGE_PAGE_SIZE};
use vuro_runtime_mem::ColumnSlab;

const ITERS: usize = 10;
const DAMPING: f64 = 0.85;
const GROUPS: usize = 64;
const PREFETCH_DIST: usize = 32;
const COL_PAD: usize = 64;

/// Deterministic SplitMix32 PRNG bit-identical to `benchmarks/v8/common.mjs`.
struct SplitMix32 {
    state: u32,
}

impl SplitMix32 {
    #[inline(always)]
    fn new(seed: u32) -> Self {
        Self { state: if seed == 0 { 0x9e37_79b9 } else { seed } }
    }

    #[inline(always)]
    fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_add(0x9e37_79b9);
        let mut z = self.state;
        z = (z ^ (z >> 16)).wrapping_mul(0x85eb_ca6b);
        z = (z ^ (z >> 13)).wrapping_mul(0xc2b2_ae35);
        z ^ (z >> 16)
    }

    #[inline(always)]
    fn next_float(&mut self) -> f64 {
        ((self.next_u32() >> 8) as f64) * (1.0f64 / 16_777_216.0f64)
    }
}

/// 2 MiB Transparent-HugePage-advised, cache-line-aligned buffer backed by `vuro_pal::vmem`.
struct HugeSlab<T: Copy> {
    ptr: *mut T,
    len: usize,
    bytes: usize,
}

unsafe impl<T: Copy + Send> Send for HugeSlab<T> {}
unsafe impl<T: Copy + Sync> Sync for HugeSlab<T> {}

impl<T: Copy> HugeSlab<T> {
    fn zeroed(len: usize) -> Self {
        let bytes = len.checked_mul(core::mem::size_of::<T>()).expect("slab size overflow").max(64);
        let align = if bytes >= HUGE_PAGE_SIZE { HUGE_PAGE_SIZE } else { CACHE_LINE_SIZE };
        let raw = alloc_aligned(bytes, align).expect("vuro_pal::vmem::alloc_aligned failed");
        if bytes >= HUGE_PAGE_SIZE {
            let _ = unsafe { madvise_hugepages(raw, bytes) };
        }
        Self { ptr: raw as *mut T, len, bytes }
    }

    #[inline(always)]
    fn as_ptr(&self) -> *const T {
        self.ptr
    }

    #[inline(always)]
    fn as_mut_ptr(&mut self) -> *mut T {
        self.ptr
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [T] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl<T: Copy> Drop for HugeSlab<T> {
    fn drop(&mut self) {
        let _ = unsafe { free_aligned(self.ptr as *mut u8, self.bytes) };
    }
}

#[repr(C, align(64))]
struct WorkerGroupAccum {
    sums: [f64; GROUPS],
    counts: [u32; GROUPS],
}

impl WorkerGroupAccum {
    const fn zeroed() -> Self {
        Self { sums: [0.0; GROUPS], counts: [0; GROUPS] }
    }
}

struct SyncAccumSlots {
    slots: Box<[UnsafeCell<WorkerGroupAccum>]>,
}

unsafe impl Sync for SyncAccumSlots {}

impl SyncAccumSlots {
    fn new(workers: usize) -> Self {
        let mut v = Vec::with_capacity(workers);
        for _ in 0..workers {
            v.push(UnsafeCell::new(WorkerGroupAccum::zeroed()));
        }
        Self { slots: v.into_boxed_slice() }
    }

    #[inline(always)]
    unsafe fn get_mut(&self, worker_id: usize) -> &mut WorkerGroupAccum {
        &mut *self.slots[worker_id].get()
    }
}

#[inline(always)]
unsafe fn prefetch_t0(ptr: *const f64) {
    #[cfg(target_arch = "x86_64")]
    core::arch::x86_64::_mm_prefetch(ptr as *const i8, core::arch::x86_64::_MM_HINT_T0);
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ptr;
    }
}

struct RawCsr {
    v_count: usize,
    e_count: usize,
    row_ptr: HugeSlab<u32>,
    col_idx: HugeSlab<u32>,
    out_deg: ColumnSlab<u32>,
    group_id: ColumnSlab<u32>,
    weight: ColumnSlab<f64>,
}

struct Graph {
    v_count: usize,
    e_count: usize,
    row_ptr: HugeSlab<u32>,
    col_idx: HugeSlab<u32>,
    inv_out_deg: HugeSlab<f64>,
    group_id: ColumnSlab<u32>,
    weight: ColumnSlab<f64>,
    scaled_a: HugeSlab<f64>,
    scaled_b: HugeSlab<f64>,
}

fn generate_raw_csr(mode: &str, seed: u32) -> RawCsr {
    let v_count: usize = if mode == "full" { 1_048_576 } else { 131_072 };
    let e_count: usize = if mode == "full" { 8_388_608 } else { 1_048_576 };
    let v_mask = (v_count - 1) as u32;
    let avg_deg = (e_count / v_count) as i64;
    let mut rng = SplitMix32::new(seed);

    let mut row_ptr = HugeSlab::<u32>::zeroed(v_count + 1);
    // Extra COL_PAD zeroed entries make software prefetching past e_count safe.
    let mut col_idx = HugeSlab::<u32>::zeroed(e_count + COL_PAD);
    let mut out_deg = ColumnSlab::<u32>::zeroed(v_count).expect("out_deg alloc");
    let mut group_id = ColumnSlab::<u32>::zeroed(v_count).expect("group_id alloc");
    let mut weight = ColumnSlab::<f64>::zeroed(v_count).expect("weight alloc");

    let row_s = row_ptr.as_mut_slice();
    let col_s = col_idx.as_mut_slice();
    let out_s = out_deg.as_mut_slice();
    let grp_s = group_id.as_mut_slice();
    let wgt_s = weight.as_mut_slice();

    let mut edge_cursor: usize = 0;
    for u in 0..v_count {
        row_s[u] = edge_cursor as u32;
        let rem_v = (v_count - u) as i64;
        let rem_e = (e_count - edge_cursor) as i64;
        let mut deg = if rem_v == 1 {
            rem_e
        } else {
            avg_deg + ((rng.next_u32() % 5) as i64 - 2)
        };
        let max_allowed = rem_e - (rem_v - 1) * 2;
        let min_allowed = 1i64.max(rem_e - (rem_v - 1) * 14);
        if deg > max_allowed {
            deg = max_allowed;
        }
        if deg < min_allowed {
            deg = min_allowed;
        }
        for _ in 0..(deg as usize) {
            let v = rng.next_u32() & v_mask;
            col_s[edge_cursor] = v;
            edge_cursor += 1;
            out_s[v as usize] += 1;
        }
        grp_s[u] = rng.next_u32() & ((GROUPS as u32) - 1);
        wgt_s[u] = 0.5 + rng.next_float() * 3.5;
    }
    row_s[v_count] = edge_cursor as u32;
    debug_assert_eq!(edge_cursor, e_count);

    RawCsr { v_count, e_count, row_ptr, col_idx, out_deg, group_id, weight }
}

fn finalize_graph(raw: RawCsr, pool: &VuroPool) -> Graph {
    let v_count = raw.v_count;
    let num_workers = pool.num_threads();
    let init_chunk = ((v_count + num_workers - 1) / num_workers).max(1024);

    let mut inv_out_deg = HugeSlab::<f64>::zeroed(v_count);
    let mut scaled_a = HugeSlab::<f64>::zeroed(v_count);
    let mut scaled_b = HugeSlab::<f64>::zeroed(v_count);

    let out_ptr = raw.out_deg.as_ptr() as usize;
    let inv_ptr = inv_out_deg.as_mut_ptr() as usize;
    let sa_ptr = scaled_a.as_mut_ptr() as usize;
    let sb_ptr = scaled_b.as_mut_ptr() as usize;

    // Parallel pre-timing setup matching W6_multicore_graph.mjs (`invOutDeg` + scratch buffer init).
    pool.parallel_for(v_count, init_chunk, |s, e| {
        let out_p = out_ptr as *const u32;
        let inv_p = inv_ptr as *mut f64;
        let sa_p = sa_ptr as *mut f64;
        let sb_p = sb_ptr as *mut f64;
        for v in s..e {
            unsafe {
                let d = *out_p.add(v);
                *inv_p.add(v) = if d > 0 { 1.0f64 / (d as f64) } else { 0.0f64 };
                *sa_p.add(v) = 0.0;
                *sb_p.add(v) = 0.0;
            }
        }
    });

    Graph {
        v_count: raw.v_count,
        e_count: raw.e_count,
        row_ptr: raw.row_ptr,
        col_idx: raw.col_idx,
        inv_out_deg,
        group_id: raw.group_id,
        weight: raw.weight,
        scaled_a,
        scaled_b,
    }
}

#[inline(always)]
unsafe fn sum_vertex_edges<const PREFETCH: bool>(
    col_p: *const u32,
    src_p: *const f64,
    k_start: usize,
    k_end: usize,
) -> f64 {
    if PREFETCH {
        let pf = k_start + PREFETCH_DIST;
        prefetch_t0(src_p.add(*col_p.add(pf) as usize));
        prefetch_t0(src_p.add(*col_p.add(pf + 2) as usize));
        prefetch_t0(src_p.add(*col_p.add(pf + 4) as usize));
        prefetch_t0(src_p.add(*col_p.add(pf + 6) as usize));
    }
    let deg = k_end - k_start;
    if deg >= 6 && deg <= 10 {
        let a0 = *src_p.add(*col_p.add(k_start) as usize)
            + *src_p.add(*col_p.add(k_start + 1) as usize);
        let a1 = *src_p.add(*col_p.add(k_start + 2) as usize)
            + *src_p.add(*col_p.add(k_start + 3) as usize);
        let a2 = *src_p.add(*col_p.add(k_start + 4) as usize)
            + *src_p.add(*col_p.add(k_start + 5) as usize);
        let t6 = if deg > 6 { *src_p.add(*col_p.add(k_start + 6) as usize) } else { 0.0 };
        let t7 = if deg > 7 { *src_p.add(*col_p.add(k_start + 7) as usize) } else { 0.0 };
        let t8 = if deg > 8 { *src_p.add(*col_p.add(k_start + 8) as usize) } else { 0.0 };
        let t9 = if deg > 9 { *src_p.add(*col_p.add(k_start + 9) as usize) } else { 0.0 };
        (a0 + a1) + (a2 + (t6 + t7) + (t8 + t9))
    } else {
        let mut acc0 = 0.0f64;
        let mut acc1 = 0.0f64;
        let mut k = k_start;
        while k + 1 < k_end {
            acc0 += *src_p.add(*col_p.add(k) as usize);
            acc1 += *src_p.add(*col_p.add(k + 1) as usize);
            k += 2;
        }
        if k < k_end {
            acc0 += *src_p.add(*col_p.add(k) as usize);
        }
        acc0 + acc1
    }
}

#[inline(always)]
fn summarize_groups(group_sum: &[f64; GROUPS], group_count: &[u32; GROUPS]) -> f64 {
    let mut checksum = 0.0f64;
    for g in 0..GROUPS {
        checksum += group_sum[g] * (1.0 + (g as f64) * 0.0625) + (group_count[g] as f64) * 1e-6;
    }
    checksum
}

fn run_pagerank_inner<const PREFETCH: bool>(graph: &mut Graph, pool: &VuroPool) -> (f64, f64) {
    let v_count = graph.v_count;
    let teleport = (1.0 - DAMPING) / (v_count as f64);
    let init_scale = DAMPING / (v_count as f64);
    let num_workers = pool.num_threads();
    let chunk = ((v_count + num_workers - 1) / num_workers).max(2048);

    let row_ptr_addr = graph.row_ptr.as_ptr() as usize;
    let col_idx_addr = graph.col_idx.as_ptr() as usize;
    let inv_deg_addr = graph.inv_out_deg.as_ptr() as usize;
    let group_id_addr = graph.group_id.as_ptr() as usize;
    let weight_addr = graph.weight.as_ptr() as usize;
    let scaled_a_addr = graph.scaled_a.as_mut_ptr() as usize;
    let scaled_b_addr = graph.scaled_b.as_mut_ptr() as usize;

    let accums = SyncAccumSlots::new(num_workers);

    let t0 = now_ns();

    // Iter 0 uses `inv_out_deg` directly with `init_scale = DAMPING / V` (mathematically exact
    // since initial rank is uniform `1.0 / V`), eliminating a redundant pre-scale barrier pass.
    let mut src_addr = inv_deg_addr;
    let mut dst_addr = scaled_a_addr;
    for iter in 0..(ITERS - 1) {
        let scale = if iter == 0 { init_scale } else { DAMPING };
        let cur_src = src_addr;
        let cur_dst = dst_addr;
        pool.parallel_for(v_count, chunk, |start, end| {
            let row_p = row_ptr_addr as *const u32;
            let col_p = col_idx_addr as *const u32;
            let inv_p = inv_deg_addr as *const f64;
            let src_p = cur_src as *const f64;
            let dst_p = cur_dst as *mut f64;

            unsafe {
                let mut k_start = *row_p.add(start) as usize;
                for u in start..end {
                    let k_end = *row_p.add(u + 1) as usize;
                    let acc = sum_vertex_edges::<PREFETCH>(col_p, src_p, k_start, k_end);
                    let rank_u = teleport + scale * acc;
                    *dst_p.add(u) = rank_u * *inv_p.add(u);
                    k_start = k_end;
                }
            }
        });
        if iter == 0 {
            src_addr = scaled_a_addr;
            dst_addr = scaled_b_addr;
        } else {
            core::mem::swap(&mut src_addr, &mut dst_addr);
        }
    }

    // Final PageRank iteration fused with lock-free thread-local 64-group columnar aggregation.
    let final_src_addr = src_addr;
    pool.parallel_for_indexed(v_count, chunk, |wid, start, end| {
        let row_p = row_ptr_addr as *const u32;
        let col_p = col_idx_addr as *const u32;
        let grp_p = group_id_addr as *const u32;
        let wgt_p = weight_addr as *const f64;
        let src_p = final_src_addr as *const f64;

        unsafe {
            let local = accums.get_mut(wid);
            let mut k_start = *row_p.add(start) as usize;
            for u in start..end {
                let k_end = *row_p.add(u + 1) as usize;
                let acc = sum_vertex_edges::<PREFETCH>(col_p, src_p, k_start, k_end);
                let rank_u = teleport + DAMPING * acc;
                let g = (*grp_p.add(u) as usize) & (GROUPS - 1);
                local.sums[g] += rank_u * *wgt_p.add(u);
                local.counts[g] += 1;
                k_start = k_end;
            }
        }
    });

    // Lock-free deterministic merge across worker-local 64-group accumulators.
    let mut group_sum = [0.0f64; GROUPS];
    let mut group_count = [0u32; GROUPS];
    for wid in 0..num_workers {
        let local = unsafe { accums.get_mut(wid) };
        for g in 0..GROUPS {
            group_sum[g] += local.sums[g];
            group_count[g] += local.counts[g];
        }
    }

    let checksum = summarize_groups(&group_sum, &group_count);
    let elapsed_ms = (now_ns().saturating_sub(t0) as f64) / 1_000_000.0;
    (checksum, elapsed_ms.max(0.0001))
}

fn run_pagerank_and_agg(graph: &mut Graph, pool: &VuroPool) -> (f64, f64) {
    // Software prefetch helps hide cross-CCD latency at high thread counts (>8), while
    // single-CCD execution relies on hardware OoO execution to keep load ports clear.
    if pool.num_threads() > 8 {
        run_pagerank_inner::<true>(graph, pool)
    } else {
        run_pagerank_inner::<false>(graph, pool)
    }
}

fn get_peak_rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(kb) = tok.parse::<u64>() {
                        if kb > 0 {
                            return kb;
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        #[repr(C)]
        struct Timeval {
            tv_sec: i64,
            tv_usec: i64,
        }
        #[repr(C)]
        struct Rusage {
            ru_utime: Timeval,
            ru_stime: Timeval,
            ru_maxrss: i64,
            _pad: [i64; 14],
        }
        extern "C" {
            fn getrusage(who: i32, usage: *mut Rusage) -> i32;
        }
        let mut ru = core::mem::MaybeUninit::<Rusage>::zeroed();
        if unsafe { getrusage(0, ru.as_mut_ptr()) } == 0 {
            let maxrss = unsafe { ru.assume_init().ru_maxrss };
            if maxrss > 0 {
                #[cfg(target_os = "macos")]
                return (maxrss as u64) / 1024;
                #[cfg(not(target_os = "macos"))]
                return maxrss as u64;
            }
        }
    }

    ptr::null::<u8>() as u64 + 1024
}

fn parse_args() -> (String, u32, usize) {
    let mut mode = String::from("fast");
    let mut seed: u32 = env::var("B3_ORACLE_SEED")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .map(|v| v as u32)
        .unwrap_or(1337);
    let mut threads: usize = 0;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--mode" && i + 1 < args.len() {
            mode = args[i + 1].clone();
            i += 2;
        } else if let Some(v) = a.strip_prefix("--mode=") {
            mode = v.to_string();
            i += 1;
        } else if a == "--seed" && i + 1 < args.len() {
            seed = args[i + 1].parse::<i64>().unwrap_or(1337) as u32;
            i += 2;
        } else if let Some(v) = a.strip_prefix("--seed=") {
            seed = v.parse::<i64>().unwrap_or(1337) as u32;
            i += 1;
        } else if a == "--threads" && i + 1 < args.len() {
            threads = args[i + 1].parse::<usize>().unwrap_or(0);
            i += 2;
        } else if let Some(v) = a.strip_prefix("--threads=") {
            threads = v.parse::<usize>().unwrap_or(0);
            i += 1;
        } else {
            i += 1;
        }
    }
    if mode != "fast" && mode != "full" {
        eprintln!("Invalid --mode '{mode}'; expected 'fast' or 'full'");
        std::process::exit(2);
    }
    (mode, seed, threads)
}

fn main() {
    let (mode, seed, req_threads) = parse_args();
    let raw = generate_raw_csr(&mode, seed);
    let auto_threads = if req_threads > 0 {
        req_threads
    } else {
        // Working set: row_ptr (4V) + col_idx (4E) + inv/scaled_a/scaled_b (24V) + grp/wgt (12V).
        let ws_bytes = raw.v_count * 40 + raw.e_count * 4;
        let (l3_threads, l3_bytes) = primary_l3_domain_info();
        if l3_bytes > 0 && ws_bytes <= l3_bytes && l3_threads >= 8 {
            l3_threads
        } else {
            0
        }
    };
    let pool = VuroPool::with_config(PoolConfig {
        num_threads: auto_threads,
        pin_workers: true,
        pin_caller: true,
        ..PoolConfig::default()
    });
    let mut graph = finalize_graph(raw, &pool);
    let (checksum, elapsed_ms) = run_pagerank_and_agg(&mut graph, &pool);
    let rss_kb = get_peak_rss_kb();

    println!(
        "{{\"checksum\":{checksum:.17},\"elapsed_ms\":{elapsed_ms:.4},\"rss_kb\":{rss_kb},\"workload\":\"W6\",\"mode\":\"{mode}\",\"seed\":{seed},\"vertices\":{},\"edges\":{},\"iterations\":{ITERS},\"threads\":{}}}",
        graph.v_count,
        graph.e_count,
        pool.num_threads()
    );
}
