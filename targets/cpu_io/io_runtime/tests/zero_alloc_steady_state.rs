//! Zero-allocation steady-state verification using a real `#[global_allocator]`
//! TigerBeetle-style `FreezeCountingAllocator` (`.Init -> .Frozen` panic guard).
//!
//! Uses an allocation-free OS thread token (`pthread_self` / `GetCurrentThreadId`)
//! so parallel `cargo test` harness threads never interfere with exact per-thread
//! zero-allocation enforcement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use vuro_io_runtime::dst::{DstConfig, DstWorld, FaultConfig};
use vuro_io_runtime::ring::{IoReactor, ReactorConfig, SimBackend};
use vuro_io_runtime::tcp::{
    parse_http1_request, write_http1_request, write_http1_response, ParseStatus, ProtocolMode,
    TcpClient, TcpLoopbackServer,
};

#[cfg(unix)]
#[inline]
fn current_thread_token() -> usize {
    extern "C" {
        fn pthread_self() -> usize;
    }
    // SAFETY: `pthread_self` is always safe and performs zero allocations.
    unsafe { pthread_self() }
}

#[cfg(target_os = "windows")]
#[inline]
fn current_thread_token() -> usize {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    unsafe { GetCurrentThreadId() as usize }
}

#[cfg(not(any(unix, target_os = "windows")))]
#[inline]
fn current_thread_token() -> usize {
    1
}

struct FreezeCountingAllocator;

static FROZEN_THREAD: AtomicUsize = AtomicUsize::new(0);
static TRACKED_THREAD: AtomicUsize = AtomicUsize::new(0);
static TRACKED_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static TRACKED_DEALLOCS: AtomicUsize = AtomicUsize::new(0);
static TRACKED_LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

// Serialize tests in this integration binary because global allocator hooks are process-wide.
static TEST_LOCK: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for FreezeCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let tid = current_thread_token();
        if FROZEN_THREAD.load(Ordering::Acquire) == tid && tid != 0 {
            FROZEN_THREAD.store(0, Ordering::Release);
            panic!(
                "StaticAllocator freeze violation: dynamic alloc({} bytes, align {}) during steady-state tick!",
                layout.size(),
                layout.align()
            );
        }
        if TRACKED_THREAD.load(Ordering::Relaxed) == tid && tid != 0 {
            TRACKED_ALLOCS.fetch_add(1, Ordering::Relaxed);
            TRACKED_LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let tid = current_thread_token();
        if TRACKED_THREAD.load(Ordering::Relaxed) == tid && tid != 0 {
            TRACKED_DEALLOCS.fetch_add(1, Ordering::Relaxed);
            TRACKED_LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
        System.dealloc(ptr, layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let tid = current_thread_token();
        if FROZEN_THREAD.load(Ordering::Acquire) == tid && tid != 0 {
            FROZEN_THREAD.store(0, Ordering::Release);
            panic!(
                "StaticAllocator freeze violation: dynamic alloc_zeroed({} bytes, align {}) during steady-state tick!",
                layout.size(),
                layout.align()
            );
        }
        if TRACKED_THREAD.load(Ordering::Relaxed) == tid && tid != 0 {
            TRACKED_ALLOCS.fetch_add(1, Ordering::Relaxed);
            TRACKED_LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let tid = current_thread_token();
        if FROZEN_THREAD.load(Ordering::Acquire) == tid && tid != 0 {
            FROZEN_THREAD.store(0, Ordering::Release);
            panic!(
                "StaticAllocator freeze violation: dynamic realloc({} -> {} bytes) during steady-state tick!",
                layout.size(),
                new_size
            );
        }
        if TRACKED_THREAD.load(Ordering::Relaxed) == tid && tid != 0 {
            TRACKED_ALLOCS.fetch_add(1, Ordering::Relaxed);
            TRACKED_LIVE_BYTES.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        }
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: FreezeCountingAllocator = FreezeCountingAllocator;

struct TrackGuard;

impl TrackGuard {
    fn start() -> Self {
        TRACKED_ALLOCS.store(0, Ordering::SeqCst);
        TRACKED_DEALLOCS.store(0, Ordering::SeqCst);
        TRACKED_LIVE_BYTES.store(0, Ordering::SeqCst);
        TRACKED_THREAD.store(current_thread_token(), Ordering::SeqCst);
        Self
    }
}

impl Drop for TrackGuard {
    fn drop(&mut self) {
        TRACKED_THREAD.store(0, Ordering::SeqCst);
    }
}

struct FreezeGuard;

impl FreezeGuard {
    fn freeze() -> Self {
        FROZEN_THREAD.store(current_thread_token(), Ordering::Release);
        Self
    }
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        FROZEN_THREAD.store(0, Ordering::Release);
    }
}

#[test]
fn reactor_steady_state_ticks_and_http_framing_perform_zero_heap_allocations() {
    let _lock = TEST_LOCK.lock().unwrap();

    // Init phase: pre-allocate static 64B-aligned slab & SimBackend reactor.
    let mut reactor = IoReactor::with_backend(
        SimBackend::new(128, true),
        ReactorConfig {
            ring_entries: 128,
            buffer_count: 64,
            buffer_size: 4096,
            poison_on_release: false,
        },
    )
    .expect("reactor init");
    let arena_slabs_init = reactor.slab().arena_slab_count();
    let arena_bytes_init = reactor.slab().arena_bytes_used();

    let _track = TrackGuard::start();

    // Freeze this thread's heap allocator: ANY heap allocation will immediately panic!
    {
        let _frozen = FreezeGuard::freeze();
        let mut total_events = 0usize;
        for tick_idx in 0..2_000u64 {
            let rx = reactor.acquire_buffer().expect("acquire rx");
            let tx = reactor.acquire_buffer().expect("acquire tx");

            // Encode + parse HTTP/1.1 request + encode response entirely inside static slab buffers.
            {
                let (rx_buf, tx_buf) = reactor.slab_mut().pair_mut(rx, tx).expect("pair_mut");
                let req_len = write_http1_request(rx_buf, b"POST", b"/v1/tx", b"zero-alloc-payload", true)
                    .expect("encode req");
                let ParseStatus::Complete(req) = parse_http1_request(&rx_buf[..req_len]) else {
                    panic!("expected complete http request");
                };
                let resp_len = write_http1_response(tx_buf, 200, b"OK", req.body, req.keep_alive)
                    .expect("encode resp");
                assert!(resp_len > req.body.len());
            }

            // Submit batched ops and run paced tick.
            reactor.submit_nop(tick_idx * 3).expect("nop");
            reactor.submit_write(10, tx, 64, 0, tick_idx * 3 + 1).expect("write");
            reactor.submit_read(10, rx, 64, 0, tick_idx * 3 + 2).expect("read");

            let rep = reactor
                .tick(3, 0, &mut |_ev| {
                    total_events += 1;
                })
                .expect("tick");
            assert_eq!(rep.dispatched, 3);

            reactor.release_buffer(rx).expect("release rx");
            reactor.release_buffer(tx).expect("release tx");
        }
        assert_eq!(total_events, 6_000);
    }

    assert_eq!(TRACKED_ALLOCS.load(Ordering::SeqCst), 0, "expected 0 heap allocs");
    assert_eq!(TRACKED_DEALLOCS.load(Ordering::SeqCst), 0, "expected 0 heap deallocs");
    assert_eq!(reactor.slab().arena_slab_count(), arena_slabs_init);
    assert_eq!(reactor.slab().arena_bytes_used(), arena_bytes_init);
    assert_eq!(reactor.slab().leased_count(), 0);
}

#[test]
fn dst_steady_state_simulation_ticks_perform_zero_heap_allocations() {
    let _lock = TEST_LOCK.lock().unwrap();

    // Init phase: allocate DstWorld once.
    let cfg = DstConfig {
        target_messages: 32,
        max_ticks: 12_000,
        rto_ns: 2_500_000,
        faults: FaultConfig::randomized_from_seed(0x5EED_CAFE),
    };
    let mut world = DstWorld::new(0x5EED_CAFE, cfg).expect("DstWorld::new");

    let _track = TrackGuard::start();

    let report = {
        let _frozen = FreezeGuard::freeze();
        world.run_to_completion().expect("DST steady-state run")
    };

    assert_eq!(TRACKED_ALLOCS.load(Ordering::SeqCst), 0, "DST ticks allocated on heap!");
    assert_eq!(TRACKED_DEALLOCS.load(Ordering::SeqCst), 0, "DST ticks deallocated on heap!");
    assert_eq!(report.messages_committed, 32);
    assert!(report.ticks_executed > 0);
}

#[test]
fn pal_reactor_tcp_keep_alive_maintains_frozen_slab_and_zero_heap_growth() {
    let _lock = TEST_LOCK.lock().unwrap();

    let mut reactor = IoReactor::new(ReactorConfig {
        ring_entries: 128,
        buffer_count: 32,
        buffer_size: 4096,
        poison_on_release: false,
    })
    .expect("PAL reactor");
    let mut server = TcpLoopbackServer::bind("127.0.0.1:0", ProtocolMode::Http1Echo, &mut reactor)
        .expect("bind");
    let addr = server.local_addr();

    let arena_slabs_init = reactor.slab().arena_slab_count();
    let arena_bytes_init = reactor.slab().arena_bytes_used();

    let client_thread = std::thread::spawn(move || {
        let mut client = TcpClient::connect(addr, 16 * 1024).expect("connect");
        let batch: [(&[u8], &[u8], &[u8]); 8] = [
            (b"POST", b"/r0", b"msg-000"),
            (b"POST", b"/r1", b"msg-001"),
            (b"POST", b"/r2", b"msg-002"),
            (b"POST", b"/r3", b"msg-003"),
            (b"POST", b"/r4", b"msg-004"),
            (b"POST", b"/r5", b"msg-005"),
            (b"POST", b"/r6", b"msg-006"),
            (b"POST", b"/r7", b"msg-007"),
        ];
        let mut verified = 0usize;
        for round in 0..25 {
            let keep = round < 24;
            client
                .exchange_pipelined_http_batch(&batch, keep, |idx, status, body| {
                    assert_eq!(status, 200);
                    assert_eq!(body, batch[idx].2);
                    verified += 1;
                })
                .expect("exchange");
        }
        verified
    });

    // Warm up initial accept, then verify steady-state server loop has 0 net live heap growth.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.total_accepted() == 0 && std::time::Instant::now() < deadline {
        let _ = server.poll_once(&mut reactor, 0, 1_000_000).expect("poll");
        std::thread::yield_now();
    }

    let _track = TrackGuard::start();
    while server.total_requests() < 200 && std::time::Instant::now() < deadline {
        let _ = server.poll_once(&mut reactor, 0, 1_000_000).expect("poll");
        std::thread::yield_now();
    }
    let live_steady = TRACKED_LIVE_BYTES.load(Ordering::SeqCst);
    drop(_track);

    let verified = client_thread.join().expect("client join");
    assert_eq!(verified, 200);
    assert_eq!(server.total_requests(), 200);

    let close_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while server.active_connections() > 0 && std::time::Instant::now() < close_deadline {
        let _ = server.poll_once(&mut reactor, 0, 1_000_000).expect("poll close");
        std::thread::yield_now();
    }
    server.shutdown(&mut reactor).expect("shutdown");

    assert_eq!(reactor.slab().arena_slab_count(), arena_slabs_init);
    assert_eq!(reactor.slab().arena_bytes_used(), arena_bytes_init);
    assert_eq!(reactor.slab().leased_count(), 0);
    assert_eq!(
        live_steady, 0,
        "steady-state PAL server loop leaked heap bytes: {live_steady}"
    );
}
