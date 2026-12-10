//! End-to-end integration tests for:
//! 1. Real loopback TCP keep-alive HTTP/1.1 + LineEcho through `IoReactor<PalBackend>`
//!    (native Linux `io_uring` on `sansha-249`, native `kqueue` on macOS).
//! 2. Deterministic Simulation Testing (DST) 100% bit-exact replay proof.
//! 3. 500-seed randomized fault-injection DST stress suite.

use std::time::Duration;

use vuro_io_runtime::dst::{DstConfig, DstRunner, FaultConfig, Ratio};
use vuro_io_runtime::ring::{BackendKind, IoReactor, PalBackend, ReactorConfig};
use vuro_io_runtime::tcp::{ProtocolMode, TcpClient, TcpLoopbackServer};
use vuro_io_runtime::IoError;

#[test]
fn real_loopback_tcp_keep_alive_http_and_line_echo_through_os_reactor() {
    // Part A: Multi-client concurrent keep-alive pipelined HTTP/1.1 exchange.
    let mut reactor = IoReactor::new(ReactorConfig {
        ring_entries: 128,
        buffer_count: 64,
        buffer_size: 4096,
        poison_on_release: false,
    })
    .expect("IoReactor::new");

    #[cfg(target_os = "linux")]
    assert_eq!(reactor.backend_kind(), BackendKind::IoUring);
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    assert_eq!(reactor.backend_kind(), BackendKind::Kqueue);
    #[cfg(target_os = "windows")]
    assert_eq!(reactor.backend_kind(), BackendKind::Iocp);

    println!(
        "[CIO-001] OS reactor backend={:?} ({})",
        reactor.backend_kind(),
        PalBackend::platform_driver_name()
    );

    let mut http_server =
        TcpLoopbackServer::bind("127.0.0.1:0", ProtocolMode::Http1Echo, &mut reactor)
            .expect("bind http server");
    let http_addr = http_server.local_addr();

    let mut handles = Vec::new();
    for cid in 0..4usize {
        handles.push(std::thread::spawn(move || {
            let mut client = TcpClient::connect(http_addr, 16 * 1024).expect("connect http");
            let p0 = format!("client-{cid}-req-0");
            let p1 = format!("client-{cid}-req-1-longer-body-payload");
            let p2 = format!("client-{cid}-req-2");
            let p3 = format!("client-{cid}-req-3-end");
            let batch: [(&[u8], &[u8], &[u8]); 4] = [
                (b"POST", b"/a", p0.as_bytes()),
                (b"POST", b"/b", p1.as_bytes()),
                (b"POST", b"/c", p2.as_bytes()),
                (b"POST", b"/d", p3.as_bytes()),
            ];
            let mut ok = 0usize;
            for round in 0..8 {
                let keep_last = round < 7;
                client
                    .exchange_pipelined_http_batch(&batch, keep_last, |idx, status, body| {
                        assert_eq!(status, 200);
                        assert_eq!(body, batch[idx].2);
                        ok += 1;
                    })
                    .expect("pipelined batch");
            }
            ok
        }));
    }

    let target_reqs = 4 * 8 * 4; // 128 keep-alive pipelined HTTP requests across 4 clients
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while http_server.total_requests() < target_reqs && std::time::Instant::now() < deadline {
        let _ = http_server.poll_once(&mut reactor, 0, 1_000_000).expect("poll http");
        std::thread::yield_now();
    }
    for h in handles {
        assert_eq!(h.join().expect("client thread"), 32);
    }
    assert_eq!(http_server.total_requests(), target_reqs);
    assert_eq!(http_server.total_accepted(), 4);
    http_server.shutdown(&mut reactor).expect("shutdown http");
    assert_eq!(reactor.slab().leased_count(), 0);

    // Part B: LineEcho keep-alive batch through fresh OS reactor.
    let mut echo_reactor = IoReactor::new(ReactorConfig::default()).expect("echo reactor");
    let mut echo_server =
        TcpLoopbackServer::bind("127.0.0.1:0", ProtocolMode::LineEcho, &mut echo_reactor)
            .expect("bind echo server");
    let echo_addr = echo_server.local_addr();

    let echo_client = std::thread::spawn(move || {
        let mut client = TcpClient::connect(echo_addr, 8192).expect("connect echo");
        let lines: [&[u8]; 5] = [
            b"vuro-alpha\n",
            b"vuro-beta-zero-copy\n",
            b"vuro-gamma-completion-ring\n",
            b"vuro-delta-64b-aligned\n",
            b"vuro-omega\n",
        ];
        let mut count = 0usize;
        for _ in 0..4 {
            client
                .exchange_line_batch(&lines, |idx, reply| {
                    assert_eq!(reply, lines[idx]);
                    count += 1;
                })
                .expect("line batch");
        }
        count
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while echo_server.total_requests() < 20 && std::time::Instant::now() < deadline {
        let _ = echo_server.poll_once(&mut echo_reactor, 0, 1_000_000).expect("poll echo");
        std::thread::yield_now();
    }
    assert_eq!(echo_client.join().expect("echo join"), 20);
    echo_server.shutdown(&mut echo_reactor).expect("shutdown echo");
    assert_eq!(echo_reactor.slab().leased_count(), 0);
}

#[test]
fn dst_proves_bit_exact_deterministic_replay_and_500_seed_fault_stress() {
    // 1. Bit-exact deterministic replay proof across 2 independent runs for multiple seeds.
    for &seed in &[0x0000_0000_0000_002Au64, 0x1337_BEEF_2026_0001, 0xFEDC_BA98_7654_3210] {
        let cfg = DstConfig {
            target_messages: 32,
            max_ticks: 12_000,
            rto_ns: 2_500_000,
            faults: FaultConfig::randomized_from_seed(seed),
        };
        let rep_a = DstRunner::run_seed(seed, cfg).expect("run A");
        let rep_b = DstRunner::run_seed(seed, cfg).expect("run B");
        assert_eq!(rep_a, rep_b, "bit-exact replay mismatch for seed {seed:#x}");
        assert_eq!(rep_a.messages_committed, 32);
    }

    // 2. 500-seed randomized fault-injection stress suite!
    let summary = DstRunner::run_stress_suite(0x2026_C100_0001, 500, 32)
        .expect("500-seed DST stress suite must pass with zero data loss and zero corruption");

    assert_eq!(summary.seeds_run, 500);
    assert_eq!(summary.total_messages_committed, 500 * 32);
    // Confirm faults actually exercised every fault class across the 500 seeds!
    assert!(summary.total_packets_dropped > 500, "packet drops not exercised");
    assert!(summary.total_packets_reordered > 500, "packet reorder not exercised");
    assert!(summary.total_partial_chunks > 1_000, "partial I/O not exercised");
    assert!(summary.total_conn_resets > 100, "connection resets not exercised");
    assert!(summary.total_crash_restarts > 50, "crash-recovery restarts not exercised");
    assert!(summary.total_invariants_checked > 100_000, "pre/post invariants not exercised");

    // 3. Re-run 20 seeds from the 500-seed suite to confirm combined digest determinism.
    let s1 = DstRunner::run_stress_suite(0x2026_C100_0001, 20, 32).unwrap();
    let s2 = DstRunner::run_stress_suite(0x2026_C100_0001, 20, 32).unwrap();
    assert_eq!(s1, s2);

    println!(
        "[CIO-001 DST] 500-seed stress PASS: ticks={} committed={} drops={} reorders={} partial_chunks={} resets={} crashes={} invariants={} digest={:#018x}",
        summary.total_ticks,
        summary.total_messages_committed,
        summary.total_packets_dropped,
        summary.total_packets_reordered,
        summary.total_partial_chunks,
        summary.total_conn_resets,
        summary.total_crash_restarts,
        summary.total_invariants_checked,
        summary.combined_digest,
    );

    // 4. Negative-space oracle check: injected bit-flip corruption is caught immediately.
    let mut corrupt_cfg = DstConfig::default();
    corrupt_cfg.faults.bit_flip_inject = Ratio::per_mille(400);
    assert_eq!(
        DstRunner::run_seed(9999, corrupt_cfg),
        Err(IoError::SimulationInvariant)
    );
}
