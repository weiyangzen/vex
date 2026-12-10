//! Integration & Adversarial Verification Suite for `vuro-async-net-tls` (`PLT-019`).
//! SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use vuro_host_abi_v2::{RingConfig, ShmRegion, ShmRing, VURO_CAP_ALL, compute_ring_layout};
use vuro_os_sandbox::SandboxPolicy;
use vuro_pal::clock::now_ns;

use vuro_async_net_tls::crypto::sha256;
use vuro_async_net_tls::dst::{DstFaultProfile, DstNetworkOracle, DstSeed};
use vuro_async_net_tls::reactor::{
    NetReactor, ReactorBackendKind, ReactorCompletion, ReactorConfig, ReactorEventFlags,
    ReactorOpKind, SocketToken, VURO_MSG_REACTOR_COMPLETION,
};
use vuro_async_net_tls::ssrf_dialer::{DnsResolver, EgressDenyReason, EgressPolicy, SsrfDialer};
use vuro_async_net_tls::tls13_stream::{
    MAX_TLS13_PLAINTEXT_LEN, OsSystemTlsBridge, Tls13ContentType, Tls13RecordCodec, Tls13Stream,
    Tls13TrafficKeys, TlsAlertDescription,
};
use vuro_async_net_tls::{NetTlsError, NetTlsResult, x25519_public_key};

#[test]
fn reactor_520_concurrent_sockets_retiring_4_op_limit() {
    const PAIRS: usize = 260;
    let mut r = NetReactor::with_config(ReactorConfig { max_sockets: 1024, batch_capacity: 512, ..Default::default() }).unwrap();
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    assert_eq!(r.backend(), ReactorBackendKind::Kqueue);
    #[cfg(target_os = "linux")]
    assert!(matches!(r.backend(), ReactorBackendKind::IoUring | ReactorBackendKind::Epoll));

    let (listener, bind_addr) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 512).unwrap();
    r.register_interest(listener, true, false, false, 1).unwrap();

    let (mut clients, mut servers) = (Vec::with_capacity(PAIRS), Vec::with_capacity(PAIRS));
    for i in 0..PAIRS {
        let c = r.tcp_connect_addr(bind_addr, 10_000 + i as u64).unwrap();
        r.register_interest(c, true, true, false, 10_000 + i as u64).unwrap();
        clients.push(c);
        while let Ok((s, _)) = r.tcp_accept(listener) {
            r.register_interest(s, true, false, false, 20_000 + servers.len() as u64).unwrap();
            servers.push(s);
        }
    }
    let (mut events, dl) = (vec![ReactorCompletion::default(); 512], now_ns() + 5_000_000_000);
    while servers.len() < PAIRS && now_ns() < dl {
        let _ = r.poll(Some(10), &mut events).unwrap();
        while let Ok((s, _)) = r.tcp_accept(listener) {
            r.register_interest(s, true, false, false, 20_000 + servers.len() as u64).unwrap();
            servers.push(s);
        }
    }
    assert_eq!(servers.len(), PAIRS);
    assert!(r.live_socket_count() >= 521);
}

#[test]
fn reactor_timers_cancel_nop_and_managed_async_rw() {
    let mut r = NetReactor::new().unwrap();
    let (listener, addr) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 32).unwrap();
    let c = r.tcp_connect_addr(addr, 101).unwrap();
    let mut events = vec![ReactorCompletion::default(); 64];
    let dl = now_ns() + 3_000_000_000;
    let s = loop {
        if let Ok((s, _)) = r.tcp_accept(listener) { break s; }
        assert!(now_ns() < dl);
        let _ = r.poll(Some(5), &mut events).unwrap();
    };

    r.arm_timer(10, 4_000_000, false, 0x2222).unwrap();
    r.arm_timer(11, 500_000_000, false, 0x3333).unwrap();
    r.cancel_timer(11, Some(0x4444)).unwrap();
    r.submit_nop(0x5555).unwrap();
    r.submit_managed_recv(s, 64, 0x7777).unwrap();
    r.submit_managed_send(c, b"MANAGED-MULTI-OP-PING".to_vec(), 0x8888).unwrap();

    let (mut saw_t, mut saw_c, mut saw_n, mut payload) = (false, false, false, None);
    while (!saw_t || !saw_c || !saw_n || payload.is_none()) && now_ns() < dl {
        let n = r.poll(Some(10), &mut events).unwrap();
        for ev in &events[..n] {
            if ev.op_kind == ReactorOpKind::Timer as u8 && ev.user_data == 0x2222 { saw_t = true; }
            if ev.op_kind == ReactorOpKind::Cancel as u8 && ev.user_data == 0x4444 { saw_c = true; }
            if ev.op_kind == ReactorOpKind::Nop as u8 && ev.user_data == 0x5555 { saw_n = true; }
            if ev.op_kind == ReactorOpKind::Recv as u8 && ev.user_data == 0x7777 {
                payload = r.take_completed_recv(0x7777);
            }
        }
    }
    assert!(saw_t && saw_c && saw_n);
    assert_eq!(payload.as_deref(), Some(&b"MANAGED-MULTI-OP-PING"[..]));
}

#[test]
fn reactor_generational_token_aba_and_host_abi_v2_shm_ring_bridge() {
    let mut r = NetReactor::new().unwrap();
    let (tok, _) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 8).unwrap();
    r.close_socket(tok, Some(0x99)).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(r.tcp_recv(tok, &mut buf), Err(NetTlsError::StaleSocketToken));

    let rcfg = RingConfig::spsc_default(64, 64, true);
    let layout = compute_ring_layout(rcfg.ring_capacity, rcfg.slab_slot_count, rcfg.slab_slot_size).unwrap();
    let shm = ShmRegion::new_anonymous(layout.total_bytes + 128).unwrap();
    let ring = ShmRing::init_in_shm(&shm, 0, rcfg).unwrap();
    let sample = [ReactorCompletion {
        user_data: 0xABCD_EF01, result: 21, token_idx: tok.index(), token_gen: tok.generation(),
        flags: ReactorEventFlags::READABLE, op_kind: ReactorOpKind::Recv as u8, reserved: 0,
    }];
    assert_eq!(r.publish_completions_to_shm_ring(&ring, &sample).unwrap(), 1);
    let consumer = ShmRing::attach_in_shm(&shm, 0, VURO_CAP_ALL).unwrap();
    let frame = consumer.try_recv_zero_copy().unwrap();
    assert_eq!(frame.msg_type(), VURO_MSG_REACTOR_COMPLETION);
    let mut raw24 = [0u8; 24];
    raw24.copy_from_slice(frame.as_bytes());
    drop(frame);
    assert_eq!(ReactorCompletion::from_inline_bytes(&raw24), sample[0]);
}

#[test]
fn live_64_concurrent_loopback_tls13_aead_streams_over_reactor() {
    const STREAMS: usize = 64;
    let mut r = NetReactor::with_config(ReactorConfig { max_sockets: 512, batch_capacity: 512, ..Default::default() }).unwrap();
    let (listener, addr) = r.tcp_listen("127.0.0.1:0".parse().unwrap(), 256).unwrap();
    r.register_interest(listener, true, false, false, 1).unwrap();
    let bridge = Arc::new(OsSystemTlsBridge::permissive_with_sni("tls64.vurolang.example"));
    let big: Vec<u8> = (0..20_000).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();

    struct Live { tok: SocketToken, tls: Tls13Stream, is_client: bool, rx: Vec<u8> }
    let mut table: HashMap<u32, Live> = HashMap::with_capacity(STREAMS * 2);
    for i in 0..STREAMS {
        let tok = r.tcp_connect_addr(addr, 500 + i as u64).unwrap();
        r.register_interest(tok, true, true, false, 500 + i as u64).unwrap();
        let mut tls = Tls13Stream::new_client("tls64.vurolang.example", Some(bridge.clone())).unwrap();
        tls.write_plaintext(&big).unwrap();
        tls.drive_on_reactor(&mut r, tok).unwrap();
        table.insert(tok.index(), Live { tok, tls, is_client: true, rx: Vec::with_capacity(big.len()) });
    }
    let (mut acc, mut evs, dl) = (0usize, vec![ReactorCompletion::default(); 256], now_ns() + 10_000_000_000);
    loop {
        while acc < STREAMS {
            match r.tcp_accept(listener) {
                Ok((tok, _)) => {
                    r.register_interest(tok, true, true, false, 2000 + acc as u64).unwrap();
                    acc += 1;
                    let mut tls = Tls13Stream::new_server(Some(bridge.clone())).unwrap();
                    tls.drive_on_reactor(&mut r, tok).unwrap();
                    table.insert(tok.index(), Live { tok, tls, is_client: false, rx: Vec::with_capacity(big.len()) });
                }
                Err(NetTlsError::WouldBlock) => break,
                Err(e) => panic!("accept: {e}"),
            }
        }
        let ids: Vec<u32> = table.keys().copied().collect();
        let mut ok_c = 0usize;
        for id in ids {
            let st = table.get_mut(&id).unwrap();
            st.tls.drive_on_reactor(&mut r, st.tok).unwrap();
            let pt = st.tls.drain_all_plaintext();
            if !pt.is_empty() {
                if !st.is_client { st.tls.write_plaintext(&pt).unwrap(); st.tls.drive_on_reactor(&mut r, st.tok).unwrap(); }
                st.rx.extend_from_slice(&pt);
            }
            if st.is_client && st.rx.len() == big.len() { assert_eq!(st.rx, big); ok_c += 1; }
        }
        if acc == STREAMS && ok_c == STREAMS { break; }
        assert!(now_ns() < dl);
        let _ = r.poll(Some(5), &mut evs).unwrap();
    }
}

#[test]
fn tls13_1byte_drip_fragmented_handshake_and_multi_record_segmentation() {
    let mut client = Tls13Stream::new_client_deterministic("drip.vurolang.example", [0x12; 32], [0x34; 32], None).unwrap();
    let mut server = Tls13Stream::new_server_deterministic([0x56; 32], [0x78; 32], None);
    let msg: Vec<u8> = (0..35_000).map(|i| (i % 251) as u8).collect();
    client.write_plaintext(&msg).unwrap();

    for b in client.drain_tx_wire(usize::MAX) { server.feed_rx_wire(&[b]).unwrap(); }
    for b in server.drain_tx_wire(usize::MAX) { client.feed_rx_wire(&[b]).unwrap(); }
    for b in client.drain_tx_wire(usize::MAX) { server.feed_rx_wire(&[b]).unwrap(); }

    assert!(client.is_established() && server.is_established());
    assert_eq!(server.drain_all_plaintext(), msg);
    client.send_close_notify().unwrap();
    for b in client.drain_tx_wire(usize::MAX) { server.feed_rx_wire(&[b]).unwrap(); }
    assert!(server.is_peer_closed());
}

#[test]
fn tls13_tamper_aad_ciphertext_tag_and_replay_session_poisoning() {
    let mut w = Tls13RecordCodec::new(Tls13TrafficKeys::from_traffic_secret([0x42; 32]).unwrap());
    let mut r = Tls13RecordCodec::new(Tls13TrafficKeys::from_traffic_secret([0x42; 32]).unwrap());
    let rec0 = w.seal_record(Tls13ContentType::ApplicationData, b"frame-0", 0).unwrap();
    let rec1 = w.seal_record(Tls13ContentType::ApplicationData, b"frame-1", 0).unwrap();
    assert_eq!(r.open_record(&rec0).unwrap().1, b"frame-0");
    // Replay of rec0 fails due to sequence-derived AEAD nonce mismatch and permanently poisons codec
    assert_eq!(r.open_record(&rec0), Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)));
    assert!(r.is_poisoned());
    assert_eq!(r.open_record(&rec1), Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)));

    for flip_idx in [0usize, 4, 8, rec0.len() - 1] {
        let mut r_clean = Tls13RecordCodec::new(Tls13TrafficKeys::from_traffic_secret([0x42; 32]).unwrap());
        let mut bad = rec0.clone();
        bad[flip_idx] ^= 0x01;
        assert!(r_clean.open_record(&bad).is_err());
    }
}

#[test]
fn tls13_record_overflow_padding_and_key_update_rotation() {
    let mut w = Tls13RecordCodec::new(Tls13TrafficKeys::from_traffic_secret([0x99; 32]).unwrap());
    let mut r = Tls13RecordCodec::new(Tls13TrafficKeys::from_traffic_secret([0x99; 32]).unwrap());
    let padded = w.seal_record(Tls13ContentType::ApplicationData, b"padded-msg", 128).unwrap();
    assert_eq!(r.open_record(&padded).unwrap().1, b"padded-msg");

    let oversized = vec![0xAAu8; MAX_TLS13_PLAINTEXT_LEN + 1];
    assert_eq!(w.seal_record(Tls13ContentType::ApplicationData, &oversized, 0), Err(NetTlsError::TlsAlert(TlsAlertDescription::RecordOverflow)));

    w.update_traffic_keys().unwrap();
    r.update_traffic_keys().unwrap();
    let rotated = w.seal_record(Tls13ContentType::ApplicationData, b"gen-2-secret", 0).unwrap();
    assert_eq!(r.open_record(&rotated).unwrap().1, b"gen-2-secret");
}

#[test]
fn tls13_system_bridge_key_pin_sni_and_os_ca_probe() {
    let wrong_bridge = Arc::new(OsSystemTlsBridge::permissive_with_sni("pin.vurolang.example").with_pinned_key_sha256(sha256(&[0xFF; 32])));
    let mut c_bad = Tls13Stream::new_client_deterministic("pin.vurolang.example", [0x11; 32], [0x22; 32], Some(wrong_bridge)).unwrap();
    let mut s_bad = Tls13Stream::new_server_deterministic([0x33; 32], [0x44; 32], None);
    s_bad.feed_rx_wire(&c_bad.drain_tx_wire(usize::MAX)).unwrap();
    assert!(matches!(c_bad.feed_rx_wire(&s_bad.drain_tx_wire(usize::MAX)), Err(NetTlsError::SystemTlsRejected(_))));

    let right_pin = sha256(&x25519_public_key(&[0x33; 32]));
    let ok_bridge = Arc::new(OsSystemTlsBridge::permissive_with_sni("pin.vurolang.example").with_pinned_key_sha256(right_pin));
    let mut c_ok = Tls13Stream::new_client_deterministic("pin.vurolang.example", [0x11; 32], [0x22; 32], Some(ok_bridge)).unwrap();
    let mut s_ok = Tls13Stream::new_server_deterministic([0x33; 32], [0x44; 32], None);
    s_ok.feed_rx_wire(&c_ok.drain_tx_wire(usize::MAX)).unwrap();
    c_ok.feed_rx_wire(&s_ok.drain_tx_wire(usize::MAX)).unwrap();
    s_ok.feed_rx_wire(&c_ok.drain_tx_wire(usize::MAX)).unwrap();
    assert!(c_ok.is_established() && s_ok.is_established());
}

#[test]
fn ssrf_28_ipv4_ipv6_imds_cgnat_tunnel_and_obfuscation_vectors_blocked() {
    let dialer = SsrfDialer::new(EgressPolicy::default());
    let vectors: &[(&str, u16)] = &[
        ("127.0.0.1", 80), ("127.12.34.56", 443), ("[::1]", 443), ("0.0.0.0", 80),
        ("255.255.255.255", 80), ("[::]", 80), ("10.0.0.1", 80), ("172.16.0.1", 443),
        ("172.31.255.254", 443), ("192.168.1.254", 8080), ("169.254.169.254", 80),
        ("169.254.170.2", 80), ("169.254.10.20", 80), ("100.64.0.1", 443),
        ("100.100.100.200", 80), ("[fe80::1]", 443), ("[fd00:ec2::254]", 80),
        ("[fc00::1234]", 443), ("224.0.0.1", 443), ("[ff02::1]", 443),
        ("[::ffff:127.0.0.1]", 80), ("[::ffff:169.254.169.254]", 80),
        ("[64:ff9b::a9fe:a9fe]", 443), ("[2002:a9fe:a9fe::1]", 443),
        ("[2001:0000:4136:e378:8000:63bf:5601:5601]", 443),
        ("0177.0.0.1", 80), ("2852039166", 80), ("metadata.google.internal", 80),
    ];
    for &(host, port) in vectors {
        assert!(matches!(dialer.resolve_and_pin(host, port), Err(NetTlsError::SsrfBlocked(_))), "{host}:{port}");
    }
    assert!(dialer.resolve_and_pin("1.1.1.1", 443).is_ok());
    assert!(dialer.resolve_and_pin("[2606:4700:4700::1111]", 443).is_ok());
}

#[test]
fn ssrf_dns_rebinding_ttl0_flip_multi_record_poison_and_sandbox_policy() {
    struct FlipResolver(AtomicUsize);
    impl DnsResolver for FlipResolver {
        fn resolve(&self, _: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>> {
            let ip = if self.0.fetch_add(1, Ordering::SeqCst) == 0 { "93.184.216.34" } else { "127.0.0.1" };
            Ok(vec![format!("{ip}:{port}").parse().unwrap()])
        }
    }
    struct MultiPoison;
    impl DnsResolver for MultiPoison {
        fn resolve(&self, _: &str, port: u16) -> NetTlsResult<Vec<SocketAddr>> {
            Ok(vec![format!("93.184.216.34:{port}").parse().unwrap(), format!("169.254.169.254:{port}").parse().unwrap()])
        }
    }

    let flip = SsrfDialer::with_resolver(EgressPolicy::default(), FlipResolver(AtomicUsize::new(0)));
    let pin = flip.resolve_and_pin("api.partner.example", 443).unwrap();
    assert_eq!(pin.socket_addr(), "93.184.216.34:443".parse().unwrap());
    flip.verify_pin(&pin, pin.pinned_at_ns() + 1_000).unwrap();
    assert_eq!(flip.verify_pin(&pin, pin.expires_at_ns() + 1), Err(NetTlsError::PinExpired));
    assert_eq!(flip.resolve_and_pin("api.partner.example", 443), Err(NetTlsError::SsrfBlocked(EgressDenyReason::Loopback)));

    let poison = SsrfDialer::with_resolver(EgressPolicy::default(), MultiPoison);
    assert_eq!(poison.resolve_and_pin("dual.example", 443), Err(NetTlsError::SsrfBlocked(EgressDenyReason::CloudMetadataImds)));

    let locked = SsrfDialer::new(EgressPolicy::default().with_sandbox(SandboxPolicy::strict_compute()));
    assert_eq!(locked.resolve_and_pin("93.184.216.34", 443), Err(NetTlsError::SsrfBlocked(EgressDenyReason::SandboxNetworkDisabled)));
}

#[test]
fn dst_128_peers_deterministic_replay_bit_identical_trace_hash() {
    let p = DstFaultProfile {
        min_latency_ns: 80_000, max_latency_ns: 1_200_000, reorder_extra_jitter_ns: 2_500_000,
        max_fragment_bytes: 53, reorder_ppm: 200_000, drop_ppm: 75_000, retransmit_timeout_ns: 5_000_000,
    };
    let r1 = DstNetworkOracle::new(DstSeed(0xCAFE_BABE_2026_0019), 128, p).unwrap().run_to_completion(4).unwrap();
    let r2 = DstNetworkOracle::new(DstSeed(0xCAFE_BABE_2026_0019), 128, p).unwrap().run_to_completion(4).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.tls_sessions_established, 64);
    assert!(r1.packets_fragmented > 0 && r1.packets_reordered > 0 && r1.packets_dropped > 0 && r1.packets_retransmitted > 0);
}

#[test]
fn dst_distinct_seeds_and_invalid_config_rejection() {
    assert!(DstNetworkOracle::new(DstSeed(1), 3, DstFaultProfile::default()).is_err());
    let a = DstNetworkOracle::new(DstSeed(101), 100, DstFaultProfile::default()).unwrap().run_to_completion(2).unwrap();
    let b = DstNetworkOracle::new(DstSeed(202), 100, DstFaultProfile::default()).unwrap().run_to_completion(2).unwrap();
    assert_ne!(a.trace_sha256, b.trace_sha256);
}
