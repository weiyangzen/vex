//! Non-blocking zero-copy TCP loopback server, connection pool, zero-allocation
//! HTTP/1.1 keep-alive parser/encoder, and pipelined batch client.
//!
//! Driven by [`IoReactor`] (`io_uring` on Linux, `kqueue` on macOS, `IOCP` cfg-stub
//! on Windows) using pre-allocated 64B-aligned fixed slab buffers.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use vuro_pal::io_poll::RawFdHandle;

use crate::ring::{BufferLease, CompletedEvent, CompletionBackend, IoReactor, HARVEST_BATCH};
use crate::{vuro_inv, IoError, IoResult};

/// Maximum concurrent connections tracked in a [`TcpLoopbackServer`] static pool.
pub const MAX_CONNS: usize = 64;
const TAG_LISTENER_BIT: u64 = 1u64 << 63;

#[cfg(unix)]
#[inline] fn listener_raw_handle(l: &TcpListener) -> RawFdHandle { use std::os::unix::io::AsRawFd; l.as_raw_fd() as RawFdHandle }
#[cfg(unix)]
#[inline] fn stream_raw_handle(s: &TcpStream) -> RawFdHandle { use std::os::unix::io::AsRawFd; s.as_raw_fd() as RawFdHandle }
#[cfg(target_os = "windows")]
#[inline] fn listener_raw_handle(l: &TcpListener) -> RawFdHandle { use std::os::windows::io::AsRawSocket; l.as_raw_socket() as RawFdHandle }
#[cfg(target_os = "windows")]
#[inline] fn stream_raw_handle(s: &TcpStream) -> RawFdHandle { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as RawFdHandle }
#[cfg(not(any(unix, target_os = "windows")))]
#[inline] fn listener_raw_handle(_: &TcpListener) -> RawFdHandle { -1 }
#[cfg(not(any(unix, target_os = "windows")))]
#[inline] fn stream_raw_handle(_: &TcpStream) -> RawFdHandle { -1 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRequestRef<'a> {
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub body: &'a [u8],
    pub keep_alive: bool,
    pub consumed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpResponseRef<'a> {
    pub status_code: u16,
    pub body: &'a [u8],
    pub keep_alive: bool,
    pub consumed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStatus<T> { Complete(T), Incomplete, Malformed }

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() { return None; }
    let (first, limit) = (needle[0], haystack.len() - needle.len());
    (0..=limit).find(|&i| haystack[i] == first && &haystack[i..i + needle.len()] == needle)
}

#[inline]
fn trim_ws(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\t')) { s = &s[1..]; }
    while matches!(s.last(), Some(b' ' | b'\t')) { s = &s[..s.len() - 1]; }
    s
}

#[inline]
fn parse_usize_ascii(bytes: &[u8]) -> Option<usize> {
    let s = trim_ws(bytes);
    if s.is_empty() { return None; }
    let mut acc = 0usize;
    for &b in s {
        if !b.is_ascii_digit() { return None; }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

#[inline]
fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(&x, &y)| x.eq_ignore_ascii_case(&y))
}

#[inline]
fn contains_ci(h: &[u8], n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= h.len() && (0..=h.len() - n.len()).any(|i| eq_ci(&h[i..i + n.len()], n))
}

fn scan_http_headers(head: &[u8], mut cursor: usize, default_keep_alive: bool) -> Option<(usize, bool)> {
    let (mut content_length, mut keep_alive) = (0usize, default_keep_alive);
    while cursor < head.len() {
        let rem = &head[cursor..];
        let line_len = find_subslice(rem, b"\r\n").unwrap_or(rem.len());
        let line = &rem[..line_len];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let (name, val) = (trim_ws(&line[..colon]), trim_ws(&line[colon + 1..]));
            if eq_ci(name, b"content-length") {
                content_length = parse_usize_ascii(val)?;
            } else if eq_ci(name, b"connection") {
                if contains_ci(val, b"close") { keep_alive = false; }
                else if contains_ci(val, b"keep-alive") { keep_alive = true; }
            }
        }
        cursor = if cursor + line_len + 2 <= head.len() { cursor + line_len + 2 } else { head.len() };
    }
    Some((content_length, keep_alive))
}

/// Zero-copy, zero-allocation HTTP/1.1 request parser over a pre-allocated slab slice.
pub fn parse_http1_request(buf: &[u8]) -> ParseStatus<HttpRequestRef<'_>> {
    let Some(hdr_end) = find_subslice(buf, b"\r\n\r\n") else {
        return if buf.len() > 16 * 1024 { ParseStatus::Malformed } else { ParseStatus::Incomplete };
    };
    let (head, body_start) = (&buf[..hdr_end], hdr_end + 4);
    let line_end = find_subslice(head, b"\r\n").unwrap_or(head.len());
    let req_line = &head[..line_end];
    let Some(sp1) = req_line.iter().position(|&b| b == b' ') else { return ParseStatus::Malformed; };
    let rest = &req_line[sp1 + 1..];
    let Some(sp2) = rest.iter().position(|&b| b == b' ') else { return ParseStatus::Malformed; };
    let (method, path, ver) = (&req_line[..sp1], &rest[..sp2], &rest[sp2 + 1..]);
    if method.is_empty() || path.is_empty() || !ver.starts_with(b"HTTP/1.") || ver.len() != 8 {
        return ParseStatus::Malformed;
    }
    let start_hdrs = if line_end < head.len() { line_end + 2 } else { head.len() };
    let Some((content_len, keep_alive)) = scan_http_headers(head, start_hdrs, ver[7] == b'1') else {
        return ParseStatus::Malformed;
    };
    let Some(total_len) = body_start.checked_add(content_len) else { return ParseStatus::Malformed; };
    if buf.len() < total_len { return ParseStatus::Incomplete; }
    ParseStatus::Complete(HttpRequestRef { method, path, body: &buf[body_start..total_len], keep_alive, consumed: total_len })
}

/// Zero-copy, zero-allocation HTTP/1.1 response parser.
pub fn parse_http1_response(buf: &[u8]) -> ParseStatus<HttpResponseRef<'_>> {
    let Some(hdr_end) = find_subslice(buf, b"\r\n\r\n") else {
        return if buf.len() > 16 * 1024 { ParseStatus::Malformed } else { ParseStatus::Incomplete };
    };
    let (head, body_start) = (&buf[..hdr_end], hdr_end + 4);
    let line_end = find_subslice(head, b"\r\n").unwrap_or(head.len());
    let st = &head[..line_end];
    if !st.starts_with(b"HTTP/1.") || st.len() < 12 { return ParseStatus::Malformed; }
    let Some(code) = parse_usize_ascii(&st[9..12]) else { return ParseStatus::Malformed; };
    let start_hdrs = if line_end < head.len() { line_end + 2 } else { head.len() };
    let Some((content_len, keep_alive)) = scan_http_headers(head, start_hdrs, st[7] == b'1') else {
        return ParseStatus::Malformed;
    };
    let Some(total_len) = body_start.checked_add(content_len) else { return ParseStatus::Malformed; };
    if buf.len() < total_len { return ParseStatus::Incomplete; }
    ParseStatus::Complete(HttpResponseRef { status_code: code as u16, body: &buf[body_start..total_len], keep_alive, consumed: total_len })
}

#[inline]
fn write_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) -> IoResult<()> {
    let end = pos.checked_add(src.len()).ok_or(IoError::BufferPoolExhausted)?;
    if end > dst.len() { return Err(IoError::BufferPoolExhausted); }
    dst[*pos..end].copy_from_slice(src);
    *pos = end;
    Ok(())
}

#[inline]
fn write_u64_ascii(dst: &mut [u8], pos: &mut usize, mut val: u64) -> IoResult<()> {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 { tmp[0] = b'0'; n = 1; } else {
        while val > 0 { tmp[n] = b'0' + (val % 10) as u8; val /= 10; n += 1; }
        tmp[..n].reverse();
    }
    write_bytes(dst, pos, &tmp[..n])
}

/// Zero-allocation HTTP/1.1 response encoder writing directly into a slab slice.
pub fn write_http1_response(out: &mut [u8], status_code: u16, reason: &[u8], body: &[u8], keep_alive: bool) -> IoResult<usize> {
    let mut pos = 0usize;
    write_bytes(out, &mut pos, b"HTTP/1.1 ")?;
    write_u64_ascii(out, &mut pos, status_code as u64)?;
    write_bytes(out, &mut pos, b" ")?;
    write_bytes(out, &mut pos, reason)?;
    write_bytes(out, &mut pos, b"\r\nContent-Length: ")?;
    write_u64_ascii(out, &mut pos, body.len() as u64)?;
    write_bytes(out, &mut pos, if keep_alive { b"\r\nConnection: keep-alive\r\n\r\n" } else { b"\r\nConnection: close\r\n\r\n" })?;
    write_bytes(out, &mut pos, body)?;
    Ok(pos)
}

/// Zero-allocation HTTP/1.1 request encoder writing directly into a buffer.
pub fn write_http1_request(out: &mut [u8], method: &[u8], path: &[u8], body: &[u8], keep_alive: bool) -> IoResult<usize> {
    let mut pos = 0usize;
    write_bytes(out, &mut pos, method)?;
    write_bytes(out, &mut pos, b" ")?;
    write_bytes(out, &mut pos, path)?;
    write_bytes(out, &mut pos, b" HTTP/1.1\r\nHost: localhost\r\nContent-Length: ")?;
    write_u64_ascii(out, &mut pos, body.len() as u64)?;
    write_bytes(out, &mut pos, if keep_alive { b"\r\nConnection: keep-alive\r\n\r\n" } else { b"\r\nConnection: close\r\n\r\n" })?;
    write_bytes(out, &mut pos, body)?;
    Ok(pos)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolMode { Http1Echo, LineEcho }

struct ConnSlot {
    stream: TcpStream,
    fd: RawFdHandle,
    rx_lease: BufferLease,
    tx_lease: BufferLease,
    rx_len: usize,
    tx_len: usize,
    tx_sent: usize,
    generation: u32,
    poll_armed: bool,
    closing: bool,
}

/// Non-blocking zero-copy TCP loopback server driven by [`IoReactor`] with static `MAX_CONNS` pool.
pub struct TcpLoopbackServer {
    listener: TcpListener,
    listener_fd: RawFdHandle,
    local_addr: SocketAddr,
    mode: ProtocolMode,
    conns: [Option<ConnSlot>; MAX_CONNS],
    active_conns: usize,
    next_gen: u32,
    listener_poll_armed: bool,
    total_accepted: u64,
    total_requests: u64,
    total_bytes_rx: u64,
    total_bytes_tx: u64,
}

impl TcpLoopbackServer {
    pub fn bind<B: CompletionBackend>(addr: &str, mode: ProtocolMode, reactor: &mut IoReactor<B>) -> IoResult<Self> {
        let listener = TcpListener::bind(addr).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
        listener.set_nonblocking(true).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
        let local_addr = listener.local_addr().map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
        let listener_fd = listener_raw_handle(&listener);
        let mut server = Self {
            listener, listener_fd, local_addr, mode,
            conns: core::array::from_fn(|_| None), active_conns: 0, next_gen: 1,
            listener_poll_armed: false, total_accepted: 0, total_requests: 0, total_bytes_rx: 0, total_bytes_tx: 0,
        };
        server.arm_listener(reactor)?;
        Ok(server)
    }

    #[inline] pub fn local_addr(&self) -> SocketAddr { self.local_addr }
    #[inline] pub fn active_connections(&self) -> usize { self.active_conns }
    #[inline] pub fn total_accepted(&self) -> u64 { self.total_accepted }
    #[inline] pub fn total_requests(&self) -> u64 { self.total_requests }
    #[inline] pub fn total_bytes_rx(&self) -> u64 { self.total_bytes_rx }
    #[inline] pub fn total_bytes_tx(&self) -> u64 { self.total_bytes_tx }
    #[inline] fn encode_conn_tag(idx: usize, gen_id: u32) -> u64 { ((gen_id as u64) << 16) | (idx as u64) }

    fn arm_listener<B: CompletionBackend>(&mut self, reactor: &mut IoReactor<B>) -> IoResult<()> {
        if !self.listener_poll_armed && self.listener_fd >= 0 {
            reactor.submit_poll_readable(self.listener_fd, TAG_LISTENER_BIT)?;
            self.listener_poll_armed = true;
        }
        Ok(())
    }

    fn accept_pending<B: CompletionBackend>(&mut self, reactor: &mut IoReactor<B>) -> IoResult<usize> {
        let mut accepted = 0usize;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.set_nodelay(true);
                    let Some(idx) = self.conns.iter().position(|c| c.is_none()) else { break; };
                    let Ok(rx_lease) = reactor.acquire_buffer() else { break; };
                    let Ok(tx_lease) = reactor.acquire_buffer() else { let _ = reactor.release_buffer(rx_lease); break; };
                    let fd = stream_raw_handle(&stream);
                    let generation = self.next_gen;
                    self.next_gen = self.next_gen.wrapping_add(1).max(1);
                    if reactor.submit_poll_readable(fd, Self::encode_conn_tag(idx, generation)).is_err() {
                        let _ = reactor.release_buffer(rx_lease);
                        let _ = reactor.release_buffer(tx_lease);
                        break;
                    }
                    self.conns[idx] = Some(ConnSlot {
                        stream, fd, rx_lease, tx_lease, rx_len: 0, tx_len: 0, tx_sent: 0,
                        generation, poll_armed: true, closing: false,
                    });
                    self.active_conns += 1;
                    self.total_accepted += 1;
                    accepted += 1;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(IoError::Os(e.raw_os_error().unwrap_or(5))),
            }
        }
        self.arm_listener(reactor)?;
        Ok(accepted)
    }

    fn flush_tx<B: CompletionBackend>(conn: &mut ConnSlot, reactor: &IoReactor<B>, total_tx: &mut u64) -> bool {
        while conn.tx_sent < conn.tx_len {
            let slice = reactor.buffer_slice(conn.tx_lease).expect("valid tx lease");
            match conn.stream.write(&slice[conn.tx_sent..conn.tx_len]) {
                Ok(0) => { conn.closing = true; return false; }
                Ok(n) => { conn.tx_sent += n; *total_tx += n as u64; }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => { conn.closing = true; return false; }
            }
        }
        conn.tx_sent = 0;
        conn.tx_len = 0;
        true
    }

    fn process_conn_readable<B: CompletionBackend>(&mut self, idx: usize, gen_id: u32, reactor: &mut IoReactor<B>) -> IoResult<usize> {
        let mut handled = 0usize;
        let should_close = {
            let Some(conn) = self.conns[idx].as_mut() else { return Ok(0); };
            if conn.generation != gen_id { return Ok(0); }
            conn.poll_armed = false;

            loop {
                let rx_buf = reactor.buffer_slice_mut(conn.rx_lease)?;
                if conn.rx_len >= rx_buf.len() { break; }
                match conn.stream.read(&mut rx_buf[conn.rx_len..]) {
                    Ok(0) => { conn.closing = true; break; }
                    Ok(n) => { conn.rx_len += n; self.total_bytes_rx += n as u64; }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => { conn.closing = true; break; }
                }
            }

            let mut consumed = 0usize;
            match self.mode {
                ProtocolMode::Http1Echo => loop {
                    let (rx_buf, tx_buf) = reactor.slab_mut().pair_mut(conn.rx_lease, conn.tx_lease)?;
                    match parse_http1_request(&rx_buf[consumed..conn.rx_len]) {
                        ParseStatus::Complete(req) => {
                            let body = if req.body.is_empty() { req.path } else { req.body };
                            match write_http1_response(&mut tx_buf[conn.tx_len..], 200, b"OK", body, req.keep_alive) {
                                Ok(w) => {
                                    conn.tx_len += w;
                                    consumed += req.consumed;
                                    handled += 1;
                                    self.total_requests += 1;
                                    if !req.keep_alive { conn.closing = true; break; }
                                }
                                Err(IoError::BufferPoolExhausted) if conn.tx_len > conn.tx_sent => {
                                    if !Self::flush_tx(conn, reactor, &mut self.total_bytes_tx) || conn.tx_len > conn.tx_sent { break; }
                                }
                                Err(_) => { conn.closing = true; break; }
                            }
                        }
                        ParseStatus::Incomplete => break,
                        ParseStatus::Malformed => {
                            if let Ok(w) = write_http1_response(&mut tx_buf[conn.tx_len..], 400, b"Bad Request", b"malformed", false) {
                                conn.tx_len += w;
                            }
                            conn.closing = true;
                            break;
                        }
                    }
                },
                ProtocolMode::LineEcho => loop {
                    let (rx_buf, tx_buf) = reactor.slab_mut().pair_mut(conn.rx_lease, conn.tx_lease)?;
                    let Some(nl) = rx_buf[consumed..conn.rx_len].iter().position(|&b| b == b'\n') else { break; };
                    let line_len = nl + 1;
                    if conn.tx_len + line_len > tx_buf.len() {
                        if conn.tx_len > conn.tx_sent {
                            if !Self::flush_tx(conn, reactor, &mut self.total_bytes_tx) || conn.tx_len > conn.tx_sent { break; }
                            continue;
                        }
                        conn.closing = true;
                        break;
                    }
                    tx_buf[conn.tx_len..conn.tx_len + line_len].copy_from_slice(&rx_buf[consumed..consumed + line_len]);
                    conn.tx_len += line_len;
                    consumed += line_len;
                    handled += 1;
                    self.total_requests += 1;
                },
            }

            if consumed > 0 {
                let rx_buf = reactor.buffer_slice_mut(conn.rx_lease)?;
                if consumed < conn.rx_len { rx_buf.copy_within(consumed..conn.rx_len, 0); conn.rx_len -= consumed; }
                else { conn.rx_len = 0; }
            }
            let _ = Self::flush_tx(conn, reactor, &mut self.total_bytes_tx);

            if !conn.closing && !conn.poll_armed {
                if reactor.submit_poll_readable(conn.fd, Self::encode_conn_tag(idx, conn.generation)).is_ok() {
                    conn.poll_armed = true;
                } else { conn.closing = true; }
            }
            conn.closing && conn.tx_sent >= conn.tx_len
        };
        if should_close { self.close_conn(idx, reactor)?; }
        Ok(handled)
    }

    fn close_conn<B: CompletionBackend>(&mut self, idx: usize, reactor: &mut IoReactor<B>) -> IoResult<()> {
        if let Some(conn) = self.conns[idx].take() {
            reactor.release_buffer(conn.rx_lease)?;
            reactor.release_buffer(conn.tx_lease)?;
            self.active_conns -= 1;
        }
        Ok(())
    }

    pub fn poll_once<B: CompletionBackend>(&mut self, reactor: &mut IoReactor<B>, min_complete: u32, budget_ns: u64) -> IoResult<usize> {
        let mut events = [CompletedEvent::default(); HARVEST_BATCH];
        let mut ev_count = 0usize;
        let _ = reactor.tick(min_complete, budget_ns, &mut |ev| {
            if ev_count < HARVEST_BATCH { events[ev_count] = ev; ev_count += 1; }
        })?;

        let mut reqs = 0usize;
        for ev in &events[..ev_count] {
            if (ev.user_tag & TAG_LISTENER_BIT) != 0 {
                self.listener_poll_armed = false;
                let _ = self.accept_pending(reactor)?;
            } else {
                let (idx, gen_id) = ((ev.user_tag & 0xFFFF) as usize, (ev.user_tag >> 16) as u32);
                if idx < MAX_CONNS { reqs += self.process_conn_readable(idx, gen_id, reactor)?; }
            }
        }
        for idx in 0..MAX_CONNS {
            let mut close_now = false;
            if let Some(conn) = self.conns[idx].as_mut() {
                if conn.tx_sent < conn.tx_len { let _ = Self::flush_tx(conn, reactor, &mut self.total_bytes_tx); }
                if conn.closing && conn.tx_sent >= conn.tx_len && !conn.poll_armed { close_now = true; }
            }
            if close_now { self.close_conn(idx, reactor)?; }
        }
        vuro_inv!(self.active_conns == self.conns.iter().filter(|c| c.is_some()).count(), "active_conns mismatch");
        Ok(reqs)
    }

    pub fn shutdown<B: CompletionBackend>(&mut self, reactor: &mut IoReactor<B>) -> IoResult<()> {
        for idx in 0..MAX_CONNS { if self.conns[idx].is_some() { self.close_conn(idx, reactor)?; } }
        vuro_inv!(self.active_conns == 0, "all connections must be closed");
        Ok(())
    }
}

/// Reusable keep-alive TCP client with pre-allocated buffers for pipelined batch submission.
pub struct TcpClient { stream: TcpStream, tx_buf: Vec<u8>, rx_buf: Vec<u8>, rx_len: usize }

impl TcpClient {
    pub fn connect(addr: SocketAddr, buf_capacity: usize) -> IoResult<Self> {
        let stream = TcpStream::connect(addr).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let cap = buf_capacity.max(4096);
        Ok(Self { stream, tx_buf: vec![0u8; cap], rx_buf: vec![0u8; cap], rx_len: 0 })
    }

    pub fn exchange_pipelined_http_batch<F: FnMut(usize, u16, &[u8])>(
        &mut self, requests: &[(&[u8], &[u8], &[u8])], keep_alive_last: bool, mut on_resp: F,
    ) -> IoResult<usize> {
        let mut tx_len = 0usize;
        for (i, &(m, p, b)) in requests.iter().enumerate() {
            let ka = if i + 1 == requests.len() { keep_alive_last } else { true };
            tx_len += write_http1_request(&mut self.tx_buf[tx_len..], m, p, b, ka)?;
        }
        self.stream.write_all(&self.tx_buf[..tx_len]).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;

        let mut received = 0usize;
        while received < requests.len() {
            let mut consumed = 0usize;
            while received < requests.len() {
                match parse_http1_response(&self.rx_buf[consumed..self.rx_len]) {
                    ParseStatus::Complete(r) => { on_resp(received, r.status_code, r.body); consumed += r.consumed; received += 1; }
                    ParseStatus::Incomplete => break,
                    ParseStatus::Malformed => return Err(IoError::Protocol),
                }
            }
            if consumed > 0 {
                if consumed < self.rx_len { self.rx_buf.copy_within(consumed..self.rx_len, 0); self.rx_len -= consumed; }
                else { self.rx_len = 0; }
            }
            if received < requests.len() {
                if self.rx_len >= self.rx_buf.len() { return Err(IoError::BufferPoolExhausted); }
                let n = self.stream.read(&mut self.rx_buf[self.rx_len..]).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
                if n == 0 { return Err(IoError::Protocol); }
                self.rx_len += n;
            }
        }
        Ok(received)
    }

    pub fn exchange_line_batch<F: FnMut(usize, &[u8])>(&mut self, lines: &[&[u8]], mut on_line: F) -> IoResult<usize> {
        let mut tx_len = 0usize;
        for &line in lines {
            if tx_len + line.len() > self.tx_buf.len() { return Err(IoError::BufferPoolExhausted); }
            self.tx_buf[tx_len..tx_len + line.len()].copy_from_slice(line);
            tx_len += line.len();
        }
        self.stream.write_all(&self.tx_buf[..tx_len]).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;

        let mut received = 0usize;
        while received < lines.len() {
            let mut consumed = 0usize;
            while received < lines.len() {
                let Some(nl) = self.rx_buf[consumed..self.rx_len].iter().position(|&b| b == b'\n') else { break; };
                let end = consumed + nl + 1;
                on_line(received, &self.rx_buf[consumed..end]);
                consumed = end;
                received += 1;
            }
            if consumed > 0 {
                if consumed < self.rx_len { self.rx_buf.copy_within(consumed..self.rx_len, 0); self.rx_len -= consumed; }
                else { self.rx_len = 0; }
            }
            if received < lines.len() {
                let n = self.stream.read(&mut self.rx_buf[self.rx_len..]).map_err(|e| IoError::Os(e.raw_os_error().unwrap_or(5)))?;
                if n == 0 { return Err(IoError::Protocol); }
                self.rx_len += n;
            }
        }
        Ok(received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::ReactorConfig;

    #[test]
    fn http1_zero_copy_parse_and_encode_roundtrip() {
        let mut req_buf = [0u8; 512];
        let n1 = write_http1_request(&mut req_buf, b"POST", b"/api/v1/echo", b"hello-vuro", true).unwrap();
        let n2 = write_http1_request(&mut req_buf[n1..], b"GET", b"/health", b"", false).unwrap();
        let ParseStatus::Complete(r1) = parse_http1_request(&req_buf[..n1 + n2]) else { panic!("req 1"); };
        assert_eq!((r1.method, r1.path, r1.body, r1.keep_alive, r1.consumed), (b"POST".as_slice(), b"/api/v1/echo".as_slice(), b"hello-vuro".as_slice(), true, n1));
        let ParseStatus::Complete(r2) = parse_http1_request(&req_buf[r1.consumed..n1 + n2]) else { panic!("req 2"); };
        assert_eq!((r2.method, r2.path, r2.body, r2.keep_alive, r2.consumed), (b"GET".as_slice(), b"/health".as_slice(), b"".as_slice(), false, n2));
        assert_eq!(parse_http1_request(&req_buf[..n1 - 2]), ParseStatus::Incomplete);

        let mut resp_buf = [0u8; 512];
        let rn = write_http1_response(&mut resp_buf, 200, b"OK", r1.body, true).unwrap();
        let ParseStatus::Complete(resp) = parse_http1_response(&resp_buf[..rn]) else { panic!("resp"); };
        assert_eq!((resp.status_code, resp.body, resp.keep_alive), (200, b"hello-vuro".as_slice(), true));
    }

    #[test]
    fn tcp_loopback_server_pipelined_http1_keep_alive() {
        let mut reactor = IoReactor::new(ReactorConfig { ring_entries: 128, buffer_count: 32, buffer_size: 4096, poison_on_release: false }).unwrap();
        let mut server = TcpLoopbackServer::bind("127.0.0.1:0", ProtocolMode::Http1Echo, &mut reactor).unwrap();
        let addr = server.local_addr();
        let client_handle = std::thread::spawn(move || {
            let mut client = TcpClient::connect(addr, 16 * 1024).unwrap();
            let batch: [(&[u8], &[u8], &[u8]); 4] = [
                (b"POST", b"/p0", b"payload-zero"), (b"POST", b"/p1", b"payload-one-12345"),
                (b"GET", b"/ping", b""), (b"POST", b"/p3", b"final-keepalive-frame"),
            ];
            let mut ok = 0usize;
            for round in 0..3 {
                assert_eq!(client.exchange_pipelined_http_batch(&batch, round < 2, |idx, status, body| {
                    assert_eq!(status, 200);
                    assert_eq!(body, if batch[idx].2.is_empty() { batch[idx].1 } else { batch[idx].2 });
                    ok += 1;
                }).unwrap(), 4);
            }
            ok
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while server.total_requests() < 12 && std::time::Instant::now() < deadline {
            let _ = server.poll_once(&mut reactor, 0, 1_000_000).unwrap();
            std::thread::yield_now();
        }
        assert_eq!((client_handle.join().unwrap(), server.total_requests(), server.total_accepted()), (12, 12, 1));
        server.shutdown(&mut reactor).unwrap();
        assert_eq!(reactor.slab().leased_count(), 0);
    }
}
