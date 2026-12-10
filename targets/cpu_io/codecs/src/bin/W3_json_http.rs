//! W3: Backend I/O + JSON — Native VURO zero-copy loopback HTTP/1.1 keep-alive benchmark
//! using `vuro-io-runtime` (`io_uring`/`kqueue`) + compile-time schema SIMD JSON codecs + `Arena`.
//! Bit-exact checksum parity with `benchmarks/v8/W3_json_http.mjs`.

use std::io::{ErrorKind, IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

use vuro_codecs::{
    encode_batch_summary_json, encode_records_json, parse_and_aggregate_records_json,
    parse_batch_summary_json, parse_http1_request_fast, parse_http1_response_fast, peak_rss_kb,
    write_http1_json_response, write_http1_post_header, BenchOpts, Fnv1a64, SchemaRecord,
    SplitMix32,
};
use vuro_io_runtime::{BufferLease, IoReactor, ParseStatus, ReactorConfig};
use vuro_pal::io_poll::RawFdHandle;
use vuro_runtime_mem::Arena;

const CONCURRENCY: usize = 8;
const SLAB_BUF_SIZE: usize = 32 * 1024;
const TAG_CLIENT_BIT: u64 = 1u64 << 32;

#[cfg(unix)]
#[inline] fn stream_fd(s: &TcpStream) -> RawFdHandle { use std::os::unix::io::AsRawFd; s.as_raw_fd() as RawFdHandle }
#[cfg(not(unix))]
#[inline] fn stream_fd(_: &TcpStream) -> RawFdHandle { -1 }

fn build_payloads(seed: u32, num_batches: usize, batch_size: usize) -> Vec<Vec<u8>> {
    let (mut rng, mut payloads, mut scratch, mut id) = (SplitMix32::new(seed), Vec::with_capacity(num_batches), Vec::with_capacity(batch_size), 0u64);
    for _ in 0..num_batches {
        scratch.clear();
        for _ in 0..batch_size {
            let (r1, r2) = (rng.next_u32(), rng.next_u32());
            scratch.push(SchemaRecord {
                id, user_id: r1 & 0x3ffff, region_idx: (r1 >> 29) as u8,
                amount_cents: ((r2 % 25000) + 100) as i32, active: (r2 & 3) != 0, tier: (r2 & 7) as u8, _pad: 0,
            });
            id += 1;
        }
        let mut json_buf = Vec::with_capacity(batch_size * 92 + 4);
        encode_records_json(&scratch, &mut json_buf);
        payloads.push(json_buf);
    }
    payloads
}

struct ServerConn {
    stream: TcpStream, fd: RawFdHandle, rx_lease: BufferLease, tx_lease: BufferLease,
    rx_len: usize, tx_len: usize, tx_sent: usize, poll_armed: bool,
}

struct ClientConn {
    stream: TcpStream, fd: RawFdHandle, active_idx: Option<usize>, req_start: Instant,
    head_buf: [u8; 256], head_len: usize, tx_sent: usize, rx_buf: [u8; 2048], rx_len: usize, poll_armed: bool,
}

fn main() {
    let opts = BenchOpts::parse_env_args().unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1); });
    let (total_records, batch_size) = if opts.is_full { (100_000usize, 200usize) } else { (20_000usize, 100usize) };
    let num_batches = total_records / batch_size;
    let payloads = build_payloads(opts.seed, num_batches, batch_size);

    let mut reactor = IoReactor::new(ReactorConfig { ring_entries: 64, buffer_count: 32, buffer_size: SLAB_BUF_SIZE, poison_on_release: false }).expect("IoReactor");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let port = addr.port();

    let (mut clients, mut servers) = (Vec::with_capacity(CONCURRENCY), Vec::with_capacity(CONCURRENCY));
    for _ in 0..CONCURRENCY {
        let c_stream = TcpStream::connect(addr).expect("connect");
        let _ = (c_stream.set_nodelay(true), c_stream.set_nonblocking(true));
        let (s_stream, _) = listener.accept().expect("accept");
        let _ = (s_stream.set_nodelay(true), s_stream.set_nonblocking(true));
        let (rx_lease, tx_lease) = (reactor.acquire_buffer().expect("rx"), reactor.acquire_buffer().expect("tx"));
        servers.push(ServerConn { fd: stream_fd(&s_stream), stream: s_stream, rx_lease, tx_lease, rx_len: 0, tx_len: 0, tx_sent: 0, poll_armed: false });
        clients.push(ClientConn { fd: stream_fd(&c_stream), stream: c_stream, active_idx: None, req_start: Instant::now(), head_buf: [0u8; 256], head_len: 0, tx_sent: 0, rx_buf: [0u8; 2048], rx_len: 0, poll_armed: false });
    }

    let mut responses: Vec<Vec<u8>> = (0..num_batches).map(|_| Vec::with_capacity(512)).collect();
    let mut latencies = vec![0.0f64; num_batches];
    let (mut arena, mut json_tmp) = (Arena::with_capacity(64 * 1024), [0u8; 1024]);
    let (mut cursor, mut completed) = (0usize, 0usize);

    let t0 = Instant::now();
    while completed < num_batches {
        let mut progress = false;
        for w in 0..CONCURRENCY {
            // 1. Client: dispatch & non-blocking vectored POST write
            {
                let c = &mut clients[w];
                if c.active_idx.is_none() && cursor < num_batches {
                    let idx = cursor; cursor += 1;
                    c.active_idx = Some(idx);
                    c.req_start = Instant::now();
                    c.head_len = write_http1_post_header(&mut c.head_buf, port, payloads[idx].len()).expect("post hdr");
                    c.tx_sent = 0;
                }
                if let Some(idx) = c.active_idx {
                    let body = &payloads[idx];
                    let total_tx = c.head_len + body.len();
                    while c.tx_sent < total_tx {
                        let res = if c.tx_sent < c.head_len {
                            c.stream.write_vectored(&[IoSlice::new(&c.head_buf[c.tx_sent..c.head_len]), IoSlice::new(body)])
                        } else { c.stream.write(&body[c.tx_sent - c.head_len..]) };
                        match res {
                            Ok(0) => panic!("client closed"),
                            Ok(n) => { c.tx_sent += n; progress = true; }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => panic!("client write: {e}"),
                        }
                    }
                }
            }

            // 2. Server: read into 64B-aligned IoReactor slab, parse HTTP/1.1 + schema JSON, write response
            {
                let s = &mut servers[w];
                while s.tx_sent < s.tx_len {
                    let tx = reactor.buffer_slice(s.tx_lease).expect("tx");
                    match s.stream.write(&tx[s.tx_sent..s.tx_len]) {
                        Ok(0) => panic!("server closed"),
                        Ok(n) => { s.tx_sent += n; progress = true; }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => panic!("server write: {e}"),
                    }
                }
                if s.tx_sent == s.tx_len { s.tx_sent = 0; s.tx_len = 0; }

                loop {
                    if s.rx_len > 0 && s.tx_len == 0 {
                        let (rx_buf, tx_buf) = reactor.slab_mut().pair_mut(s.rx_lease, s.tx_lease).expect("pair");
                        match parse_http1_request_fast(&rx_buf[..s.rx_len]) {
                            ParseStatus::Complete(req) => {
                                assert!(req.method == b"POST" && req.path == b"/ingest");
                                arena.reset();
                                let summary = parse_and_aggregate_records_json(req.body, &mut arena).expect("json");
                                let jlen = encode_batch_summary_json(&summary, &mut json_tmp).expect("enc");
                                let rlen = write_http1_json_response(tx_buf, &json_tmp[..jlen], req.keep_alive).expect("http");
                                let consumed = req.consumed;
                                if consumed < s.rx_len { rx_buf.copy_within(consumed..s.rx_len, 0); s.rx_len -= consumed; }
                                else { s.rx_len = 0; }
                                s.tx_len = rlen; s.tx_sent = 0; progress = true;
                                while s.tx_sent < s.tx_len {
                                    match s.stream.write(&tx_buf[s.tx_sent..s.tx_len]) {
                                        Ok(0) => panic!("server closed"),
                                        Ok(n) => s.tx_sent += n,
                                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                        Err(e) => panic!("server write: {e}"),
                                    }
                                }
                                if s.tx_sent == s.tx_len { s.tx_sent = 0; s.tx_len = 0; }
                                break;
                            }
                            ParseStatus::Incomplete => {}
                            ParseStatus::Malformed => panic!("malformed HTTP request"),
                        }
                    }
                    let rx_buf = reactor.buffer_slice_mut(s.rx_lease).expect("rx");
                    if s.rx_len >= rx_buf.len() { break; }
                    match s.stream.read(&mut rx_buf[s.rx_len..]) {
                        Ok(0) => break,
                        Ok(n) => { s.rx_len += n; progress = true; }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => panic!("server read: {e}"),
                    }
                }
            }

            // 3. Client: read HTTP/1.1 200 OK response
            {
                let c = &mut clients[w];
                if let Some(idx) = c.active_idx {
                    loop {
                        if c.rx_len > 0 {
                            match parse_http1_response_fast(&c.rx_buf[..c.rx_len]) {
                                ParseStatus::Complete(resp) => {
                                    assert_eq!(resp.status_code, 200);
                                    responses[idx].clear();
                                    responses[idx].extend_from_slice(resp.body);
                                    latencies[idx] = c.req_start.elapsed().as_secs_f64() * 1000.0;
                                    let consumed = resp.consumed;
                                    if consumed < c.rx_len { c.rx_buf.copy_within(consumed..c.rx_len, 0); c.rx_len -= consumed; }
                                    else { c.rx_len = 0; }
                                    c.active_idx = None; completed += 1; progress = true;
                                    break;
                                }
                                ParseStatus::Incomplete => {}
                                ParseStatus::Malformed => panic!("malformed HTTP response"),
                            }
                        }
                        if c.rx_len >= c.rx_buf.len() { break; }
                        match c.stream.read(&mut c.rx_buf[c.rx_len..]) {
                            Ok(0) => panic!("peer closed"),
                            Ok(n) => { c.rx_len += n; progress = true; }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => panic!("client read: {e}"),
                        }
                    }
                }
            }
        }

        if !progress && completed < num_batches {
            for w in 0..CONCURRENCY {
                if clients[w].active_idx.is_some() {
                    if !servers[w].poll_armed && servers[w].fd >= 0 && reactor.submit_poll_readable(servers[w].fd, w as u64).is_ok() { servers[w].poll_armed = true; }
                    if !clients[w].poll_armed && clients[w].fd >= 0 && reactor.submit_poll_readable(clients[w].fd, TAG_CLIENT_BIT | w as u64).is_ok() { clients[w].poll_armed = true; }
                }
            }
            if reactor.in_flight() > 0 {
                let _ = reactor.tick(1, 0, &mut |ev| {
                    let w = (ev.user_tag & 0xFFFF) as usize;
                    if w < CONCURRENCY {
                        if (ev.user_tag & TAG_CLIENT_BIT) != 0 { clients[w].poll_armed = false; } else { servers[w].poll_armed = false; }
                    }
                });
            } else { std::thread::yield_now(); }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    for s in servers.drain(..) {
        reactor.release_buffer(s.rx_lease).expect("rel rx");
        reactor.release_buffer(s.tx_lease).expect("rel tx");
    }
    drop((clients, listener));
    assert_eq!(reactor.slab().leased_count(), 0);

    let (mut h, mut total_matched) = (Fnv1a64::new(), 0i64);
    for resp in &responses {
        h.update_bytes(resp);
        total_matched += parse_batch_summary_json(resp).expect("resp json").matched as i64;
    }
    latencies.sort_by(|a, b| a.total_cmp(b));
    let p99_ms = latencies[(num_batches - 1).min(((num_batches as f64) * 0.99).floor() as usize)];
    let rps = (num_batches as f64) / (elapsed_ms / 1000.0);

    println!(
        "{{\"checksum\":\"{}\",\"elapsed_ms\":{:.4},\"rss_kb\":{},\"workload\":\"W3\",\"mode\":\"{}\",\"seed\":{},\"records\":{},\"matched_records\":{},\"requests\":{},\"rps\":{:.2},\"p99_ms\":{:.4}}}",
        h.hex(), elapsed_ms, peak_rss_kb(), opts.mode_str(), opts.seed, total_records, total_matched, num_batches, rps, p99_ms
    );
}
