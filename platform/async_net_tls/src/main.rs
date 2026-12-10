//! `vuro-net-reactor` CLI (`PLT-019`).
//! SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use vuro_pal::clock::now_ns;

use vuro_async_net_tls::dst::{DstFaultProfile, DstNetworkOracle, DstSeed};
use vuro_async_net_tls::reactor::{NetReactor, ReactorCompletion, ReactorConfig, ReactorOpKind, SocketToken};
use vuro_async_net_tls::ssrf_dialer::{DnsResolver, EgressPolicy, SsrfDialer};
use vuro_async_net_tls::tls13_stream::{OsSystemTlsBridge, Tls13Stream};
use vuro_async_net_tls::{NetTlsError, NetTlsResult};

struct RebindingMockResolver { calls: AtomicUsize }
impl DnsResolver for RebindingMockResolver {
    fn resolve(&self, _: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>> {
        let ip = if self.calls.fetch_add(1, Ordering::SeqCst) == 0 { "93.184.216.34" } else { "169.254.169.254" };
        Ok(vec![format!("{ip}:{port}").parse().unwrap()])
    }
}

struct PoisonedMultiRecordResolver;
impl DnsResolver for PoisonedMultiRecordResolver {
    fn resolve(&self, _: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>> {
        Ok(vec![format!("93.184.216.34:{port}").parse().unwrap(), format!("169.254.169.254:{port}").parse().unwrap()])
    }
}

fn run_520_socket_scale() -> NetTlsResult<usize> {
    const PAIRS: usize = 260;
    let mut r = NetReactor::with_config(ReactorConfig { max_sockets: 1024, batch_capacity: 512, ..Default::default() })?;
    let (listener, addr) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 512)?;
    r.register_interest(listener, true, false, false, 0xAA00)?;
    r.arm_timer(1, 5_000_000, false, 0xBB01)?;
    r.submit_nop(0xCC02)?;

    let (mut clients, mut servers) = (Vec::with_capacity(PAIRS), Vec::with_capacity(PAIRS));
    for i in 0..PAIRS {
        let c = r.tcp_connect_addr(addr, 10_000 + i as u64)?;
        r.register_interest(c, true, true, false, 10_000 + i as u64)?;
        clients.push(c);
        while let Ok((s, _)) = r.tcp_accept(listener) {
            r.register_interest(s, true, false, false, 20_000 + servers.len() as u64)?;
            servers.push(s);
        }
    }
    let (mut evs, mut t_ok, mut n_ok, dl) = (vec![ReactorCompletion::default(); 512], false, false, now_ns() + 5_000_000_000);
    while (servers.len() < PAIRS || !t_ok || !n_ok) && now_ns() < dl {
        let n = r.poll(Some(10), &mut evs)?;
        for ev in &evs[..n] {
            if ev.op_kind == ReactorOpKind::Timer as u8 && ev.user_data == 0xBB01 { t_ok = true; }
            if ev.op_kind == ReactorOpKind::Nop as u8 && ev.user_data == 0xCC02 { n_ok = true; }
        }
        while servers.len() < PAIRS {
            match r.tcp_accept(listener) {
                Ok((s, _)) => { r.register_interest(s, true, false, false, 20_000 + servers.len() as u64)?; servers.push(s); }
                Err(NetTlsError::WouldBlock) => break,
                Err(e) => return Err(e),
            }
        }
    }
    if servers.len() != PAIRS || !t_ok || !n_ok { return Err(NetTlsError::InvalidArgument("520-socket scale incomplete")); }
    let peak = r.live_socket_count();
    for (i, &c) in clients.iter().enumerate() { let _ = r.tcp_send(c, &[0x5Au8, i as u8]); }
    let (mut got, mut seen) = (0usize, vec![false; PAIRS]);
    while got < PAIRS && now_ns() < dl {
        let _ = r.poll(Some(10), &mut evs)?;
        for (i, &s) in servers.iter().enumerate() {
            if !seen[i] {
                let mut b = [0u8; 2];
                if let Ok(2) = r.tcp_recv(s, &mut b) { if b[0] == 0x5A { seen[i] = true; got += 1; } }
            }
        }
    }
    if got != PAIRS { return Err(NetTlsError::InvalidArgument("520-socket recv incomplete")); }
    Ok(peak)
}

fn run_tls13_reactor_bench(streams: usize, records: usize) -> NetTlsResult<(u64, u64)> {
    let mut r = NetReactor::with_config(ReactorConfig { max_sockets: (streams * 2 + 64).max(1024), batch_capacity: 512, ..Default::default() })?;
    let (listener, addr) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 256)?;
    r.register_interest(listener, true, false, false, 1)?;
    let bridge = Arc::new(OsSystemTlsBridge::permissive_with_sni("loopback.vurolang.example"));

    struct Slot { tok: SocketToken, tls: Tls13Stream, is_client: bool, rx: Vec<u8>, exp: usize }
    let unit = b"VURO-PLT019-TLS13-CHACHA20-POLY1305-AEAD-RECORD-PAYLOAD!";
    let exp_len = unit.len() * records;
    let mut conns: HashMap<u32, Slot> = HashMap::with_capacity(streams * 2);
    let t0 = now_ns();

    for i in 0..streams {
        let tok = r.tcp_connect_addr(addr, 1000 + i as u64)?;
        r.register_interest(tok, true, true, false, 1000 + i as u64)?;
        let mut tls = Tls13Stream::new_client("loopback.vurolang.example", Some(bridge.clone()))?;
        for _ in 0..records { tls.write_plaintext(unit)?; }
        tls.drive_on_reactor(&mut r, tok)?;
        conns.insert(tok.index(), Slot { tok, tls, is_client: true, rx: Vec::with_capacity(exp_len), exp: exp_len });
    }
    let (mut rem_acc, mut evs, dl) = (streams, vec![ReactorCompletion::default(); 512], now_ns() + 10_000_000_000);
    loop {
        while rem_acc > 0 {
            match r.tcp_accept(listener) {
                Ok((tok, _)) => {
                    rem_acc -= 1;
                    r.register_interest(tok, true, true, false, 5000 + rem_acc as u64)?;
                    let mut tls = Tls13Stream::new_server(Some(bridge.clone()))?;
                    tls.drive_on_reactor(&mut r, tok)?;
                    conns.insert(tok.index(), Slot { tok, tls, is_client: false, rx: Vec::with_capacity(exp_len), exp: exp_len });
                }
                Err(NetTlsError::WouldBlock) => break,
                Err(e) => return Err(e),
            }
        }
        let keys: Vec<u32> = conns.keys().copied().collect();
        let mut done_c = 0usize;
        for k in keys {
            let s = conns.get_mut(&k).unwrap();
            s.tls.drive_on_reactor(&mut r, s.tok)?;
            let pt = s.tls.drain_all_plaintext();
            if !pt.is_empty() {
                if !s.is_client { s.tls.write_plaintext(&pt)?; s.tls.drive_on_reactor(&mut r, s.tok)?; }
                s.rx.extend_from_slice(&pt);
            }
            if s.is_client && s.rx.len() == s.exp { done_c += 1; }
        }
        if rem_acc == 0 && done_c == streams { break; }
        if now_ns() >= dl { return Err(NetTlsError::QuotaOrCapacityExceeded("TLS 1.3 reactor timeout")); }
        let _ = r.poll(Some(5), &mut evs)?;
    }
    Ok((now_ns().saturating_sub(t0), (streams * exp_len * 2) as u64))
}

fn run_ssrf_suite() -> NetTlsResult<usize> {
    let blocked = [
        ("127.0.0.1", 80u16), ("127.255.255.254", 443), ("[::1]", 443), ("0.0.0.0", 80), ("[::]", 80),
        ("10.0.0.1", 80), ("172.16.0.1", 443), ("172.31.255.254", 443), ("192.168.1.1", 8080),
        ("169.254.169.254", 80), ("169.254.170.2", 80), ("100.64.0.1", 443), ("100.100.100.200", 80),
        ("[fe80::1]", 443), ("[fd00:ec2::254]", 80), ("224.0.0.1", 443), ("[ff02::1]", 443),
        ("[::ffff:127.0.0.1]", 80), ("[::ffff:169.254.169.254]", 80), ("[64:ff9b::a9fe:a9fe]", 443),
        ("[2002:7f00:0001::1]", 443), ("0177.0.0.1", 80), ("0xa9fea9fe", 80), ("metadata.google.internal", 80),
    ];
    let dialer = SsrfDialer::new(EgressPolicy::default());
    for &(h, p) in &blocked {
        if dialer.resolve_and_pin(h, p).is_ok() { return Err(NetTlsError::InvalidArgument("SSRF vector escaped")); }
    }
    if SsrfDialer::with_resolver(EgressPolicy::default(), PoisonedMultiRecordResolver).resolve_and_pin("rr.example", 443).is_ok() {
        return Err(NetTlsError::InvalidArgument("multi-record DNS poison escaped"));
    }
    let reb = SsrfDialer::with_resolver(EgressPolicy::default(), RebindingMockResolver { calls: AtomicUsize::new(0) });
    let pin = reb.resolve_and_pin("rebind.example", 443)?;
    assert_eq!(pin.socket_addr(), "93.184.216.34:443".parse().unwrap());
    if reb.resolve_and_pin("rebind.example", 443).is_ok() { return Err(NetTlsError::InvalidArgument("DNS rebinding escaped")); }
    Ok(blocked.len() + 2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("self-test");
    let json = args.iter().any(|a| a == "--json");
    let flag_u64 = |k: &str| args.windows(2).find(|w| w[0] == k).and_then(|w| w[1].parse::<u64>().ok());

    match cmd {
        "self-test" => {
            let peak = run_520_socket_scale().expect("520-socket scale");
            let (tls_ns, tls_b) = run_tls13_reactor_bench(64, 8).expect("64 TLS 1.3 streams");
            let ssrf_n = run_ssrf_suite().expect("SSRF suite");
            let r1 = DstNetworkOracle::new(DstSeed(0x5645_5830_3031_395F), 128, DstFaultProfile::default()).unwrap().run_to_completion(3).unwrap();
            let r2 = DstNetworkOracle::new(DstSeed(0x5645_5830_3031_395F), 128, DstFaultProfile::default()).unwrap().run_to_completion(3).unwrap();
            let rd = DstNetworkOracle::new(DstSeed(0xDEAD_BEEF_CAFE_0019), 128, DstFaultProfile::default()).unwrap().run_to_completion(3).unwrap();
            assert_eq!(r1.trace_sha256, r2.trace_sha256);
            assert_ne!(r1.trace_sha256, rd.trace_sha256);
            let backend = NetReactor::new().unwrap().backend();
            let roots = OsSystemTlsBridge::count_host_system_root_anchors();
            if json {
                println!(
                    "{{\"status\":\"PASS\",\"backend\":\"{:?}\",\"peak_concurrent_sockets\":{},\"tls13_concurrent_streams\":64,\"tls13_verified_bytes\":{},\"tls13_elapsed_ms\":{:.2},\"ssrf_vectors_blocked\":{},\"system_ca_roots\":{},\"dst_peers\":{},\"dst_trace_sha256\":\"{}\"}}",
                    backend, peak, tls_b, tls_ns as f64 / 1e6, ssrf_n, roots, r1.peer_count, r1.trace_sha256_hex()
                );
            } else {
                println!("VURO_ASYNC_NET_TLS_SELF_TEST_OK backend={:?} sockets={} tls13_bytes={} ssrf={} dst_trace={}", backend, peak, tls_b, ssrf_n, r1.trace_sha256_hex());
            }
        }
        "dst-replay" => {
            let (seed, peers, msgs) = (flag_u64("--seed").unwrap_or(0x5645_5830_3031_395F), flag_u64("--peers").unwrap_or(128) as usize, flag_u64("--messages").unwrap_or(4) as u32);
            let rep = DstNetworkOracle::new(DstSeed(seed), peers, DstFaultProfile::default()).unwrap().run_to_completion(msgs).unwrap();
            if json {
                println!(
                    "{{\"seed\":{},\"peer_count\":{},\"tls_sessions\":{},\"packets_sent\":{},\"packets_fragmented\":{},\"packets_reordered\":{},\"packets_dropped\":{},\"packets_retransmitted\":{},\"application_bytes\":{},\"trace_sha256\":\"{}\"}}",
                    rep.seed, rep.peer_count, rep.tls_sessions_established, rep.packets_sent, rep.packets_fragmented,
                    rep.packets_reordered, rep.packets_dropped, rep.packets_retransmitted, rep.application_bytes_verified, rep.trace_sha256_hex()
                );
            } else {
                println!("DST_REPLAY_OK seed=0x{:016x} peers={} trace={}", rep.seed, rep.peer_count, rep.trace_sha256_hex());
            }
        }
        "bench-tls-reactor" => {
            let (streams, records) = (flag_u64("--streams").unwrap_or(64) as usize, flag_u64("--records").unwrap_or(16) as usize);
            let (ns, bytes) = run_tls13_reactor_bench(streams, records).unwrap();
            if json {
                println!("{{\"streams\":{},\"records_per_stream\":{},\"verified_bytes\":{},\"elapsed_ms\":{:.2}}}", streams, records, bytes, ns as f64 / 1e6);
            } else {
                println!("BENCH_TLS13_REACTOR_OK streams={} records={} bytes={} elapsed_ms={:.2}", streams, records, bytes, ns as f64 / 1e6);
            }
        }
        "audit-ssrf" => {
            let Some((host, ps)) = args.get(1).and_then(|t| t.rsplit_once(':')) else { std::process::exit(2); };
            let Ok(port) = ps.parse::<u16>() else { std::process::exit(2); };
            match SsrfDialer::new(EgressPolicy::default()).resolve_and_pin(host, port) {
                Ok(pin) => println!("SSRF_ALLOWED host={} pinned_addr={}", pin.sni_host(), pin.socket_addr()),
                Err(NetTlsError::SsrfBlocked(r)) => { println!("SSRF_BLOCKED:{r:?}"); std::process::exit(3); }
                Err(e) => { eprintln!("SSRF_ERROR:{e}"); std::process::exit(1); }
            }
        }
        _ => std::process::exit(2),
    }
}
