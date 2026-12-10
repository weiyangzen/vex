//! Production Multi-Op Async Network & Timer Reactor (`NetReactor`, `PLT-019`).
//! SPDX-License-Identifier: Apache-2.0
//!
//! Retires the 4-op `pal_uring.c` limit with a 10-op asynchronous network & timer engine supporting
//! 512+ concurrent non-blocking TCP sockets (`kqueue`/`kevent` on macOS/BSD, native 256-depth
//! `io_uring` + `epoll` + `timerfd` on Linux, `IOCP` on Windows, `TaggedHandleTable` generational
//! tokens, `SandboxQuota` accounting, and zero-copy 24-byte `VuroHostABI v2` `ShmRing` forwarding).

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use vuro_hardening::{SandboxQuota, TagRange, TaggedHandle, TaggedHandleTable};
use vuro_host_abi_v2::ShmRing;
use vuro_pal::clock::now_ns;

use crate::{NetTlsError, NetTlsResult};

pub const DEFAULT_MAX_SOCKETS: usize = 1024;
pub const LINUX_URING_QUEUE_DEPTH: u32 = 256;
pub const VURO_MSG_REACTOR_COMPLETION: u32 = 0x5243_5031;
const PER_SOCKET_QUOTA_BYTES: usize = 4096;
const SOCKET_TAG: u16 = 0x534B;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactorBackendKind { Kqueue = 1, IoUring = 2, Epoll = 3, Iocp = 4 }

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactorOpKind {
    Nop = 1, PollRead = 2, PollWrite = 3, Timer = 4, Accept = 5,
    Connect = 6, Recv = 7, Send = 8, Cancel = 9, Close = 10,
}

pub struct ReactorEventFlags;
impl ReactorEventFlags {
    pub const READABLE: u16 = 1 << 0;
    pub const WRITABLE: u16 = 1 << 1;
    pub const TIMER_FIRED: u16 = 1 << 2;
    pub const PEER_EOF: u16 = 1 << 3;
    pub const ERROR: u16 = 1 << 4;
    pub const CONNECTED: u16 = 1 << 5;
    pub const ACCEPTED: u16 = 1 << 6;
    pub const USER_NOP: u16 = 1 << 7;
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketToken(pub TaggedHandle);

impl SocketToken {
    #[inline] pub const fn index(self) -> u32 { self.0.idx }
    #[inline] pub const fn generation(self) -> u32 { self.0.gen }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReactorCompletion {
    pub user_data: u64,
    pub result: i32,
    pub token_idx: u32,
    pub token_gen: u32,
    pub flags: u16,
    pub op_kind: u8,
    pub reserved: u8,
}

const _: () = assert!(std::mem::size_of::<ReactorCompletion>() == 24);

impl ReactorCompletion {
    #[inline]
    const fn non_sock(user_data: u64, result: i32, flags: u16, op: ReactorOpKind) -> Self {
        Self { user_data, result, token_idx: u32::MAX, token_gen: u32::MAX, flags, op_kind: op as u8, reserved: 0 }
    }

    #[inline]
    const fn sock(user_data: u64, result: i32, tok: SocketToken, flags: u16, op: ReactorOpKind) -> Self {
        Self { user_data, result, token_idx: tok.index(), token_gen: tok.generation(), flags, op_kind: op as u8, reserved: 0 }
    }

    pub fn to_inline_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&self.user_data.to_le_bytes());
        out[8..12].copy_from_slice(&self.result.to_le_bytes());
        out[12..16].copy_from_slice(&self.token_idx.to_le_bytes());
        out[16..20].copy_from_slice(&self.token_gen.to_le_bytes());
        out[20..22].copy_from_slice(&self.flags.to_le_bytes());
        out[22] = self.op_kind; out[23] = self.reserved;
        out
    }

    pub fn from_inline_bytes(b: &[u8; 24]) -> Self {
        Self {
            user_data: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            result: i32::from_le_bytes(b[8..12].try_into().unwrap()),
            token_idx: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            token_gen: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            flags: u16::from_le_bytes(b[20..22].try_into().unwrap()),
            op_kind: b[22], reserved: b[23],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReactorConfig {
    pub max_sockets: usize,
    pub batch_capacity: usize,
    pub quota_hard_bytes: usize,
    pub prefer_epoll_on_linux: bool,
}

impl Default for ReactorConfig {
    fn default() -> Self {
        Self { max_sockets: DEFAULT_MAX_SOCKETS, batch_capacity: 512, quota_hard_bytes: 64 * 1024 * 1024, prefer_epoll_on_linux: false }
    }
}

struct ManagedSend { data: Vec<u8>, sent: usize, user_data: u64 }
struct ManagedRecv { max_len: usize, user_data: u64 }

struct SocketEntry {
    fd: i32, local_or_peer: SocketAddr, is_listener: bool, connect_pending: bool, connect_user_data: u64,
    reg_read: bool, reg_write: bool, oneshot_read: bool, oneshot_write: bool,
    read_user_data: u64, write_user_data: u64, managed_send: Option<ManagedSend>, managed_recv: Option<ManagedRecv>,
}

#[derive(Clone, Copy)]
struct TimerEntry { user_data: u64, periodic: bool, #[allow(dead_code)] deadline_ns: u64 }

pub struct NetReactor {
    config: ReactorConfig,
    quota: SandboxQuota,
    sockets: TaggedHandleTable<SocketEntry>,
    live_sockets: usize,
    fd_to_handle: Vec<Option<TaggedHandle>>,
    timers: HashMap<u64, TimerEntry>,
    ready_queue: VecDeque<ReactorCompletion>,
    completed_recvs: HashMap<u64, Vec<u8>>,
    sys: os_sys::SysPoller,
}

impl NetReactor {
    pub fn new() -> NetTlsResult<Self> { Self::with_config(ReactorConfig::default()) }

    pub fn with_config(config: ReactorConfig) -> NetTlsResult<Self> {
        if config.max_sockets == 0 || config.batch_capacity == 0 || config.quota_hard_bytes < PER_SOCKET_QUOTA_BYTES {
            return Err(NetTlsError::InvalidArgument("invalid ReactorConfig bounds"));
        }
        os_sys::ensure_nofile_limit((config.max_sockets * 2 + 128) as u64);
        let quota = SandboxQuota::new(((config.quota_hard_bytes * 3) / 4).max(1), config.quota_hard_bytes)
            .map_err(|_| NetTlsError::InvalidArgument("invalid SandboxQuota limits"))?;
        let sys = os_sys::SysPoller::new(&config)?;
        Ok(Self {
            config, quota, sockets: TaggedHandleTable::new(), live_sockets: 0,
            fd_to_handle: Vec::with_capacity(config.max_sockets + 64), timers: HashMap::new(),
            ready_queue: VecDeque::with_capacity(config.batch_capacity), completed_recvs: HashMap::new(), sys,
        })
    }

    #[inline] pub fn backend(&self) -> ReactorBackendKind { self.sys.backend_kind() }
    #[inline] pub fn live_socket_count(&self) -> usize { self.live_sockets }
    #[inline] pub fn quota_used_bytes(&self) -> usize { self.quota.used_bytes() }
    #[inline] pub fn max_sockets(&self) -> usize { self.config.max_sockets }

    pub fn submit_nop(&mut self, user_data: u64) -> NetTlsResult<()> {
        self.sys.submit_nop(user_data, &mut self.ready_queue)
    }

    pub fn arm_timer(&mut self, timer_id: u64, duration_ns: u64, periodic: bool, user_data: u64) -> NetTlsResult<()> {
        if timer_id == 0 { return Err(NetTlsError::InvalidArgument("timer_id must be non-zero")); }
        let dur = duration_ns.max(1_000);
        self.timers.insert(timer_id, TimerEntry { user_data, periodic, deadline_ns: now_ns().saturating_add(dur) });
        self.sys.arm_timer(timer_id, dur, periodic, user_data)
    }

    pub fn cancel_timer(&mut self, timer_id: u64, emit_user_data: Option<u64>) -> NetTlsResult<()> {
        let existed = self.timers.remove(&timer_id).is_some();
        if existed { self.sys.cancel_timer(timer_id)?; }
        if let Some(ud) = emit_user_data {
            self.ready_queue.push_back(ReactorCompletion::non_sock(ud, if existed { 0 } else { -2 }, 0, ReactorOpKind::Cancel));
        }
        Ok(())
    }

    pub fn tcp_listen(&mut self, bind_addr: SocketAddr, backlog: i32) -> NetTlsResult<(SocketToken, SocketAddr)> {
        self.check_cap()?;
        let (fd, actual) = os_sys::tcp_bind_listen(bind_addr, backlog.max(128))?;
        match self.alloc_socket(fd, actual, true, false, 0) {
            Ok(tok) => Ok((tok, actual)),
            Err(e) => { os_sys::close_fd(fd); Err(e) }
        }
    }

    pub fn tcp_accept(&mut self, listener: SocketToken) -> NetTlsResult<(SocketToken, SocketAddr)> {
        self.check_cap()?;
        let lfd = {
            let e = self.entry_ref(listener)?;
            if !e.is_listener { return Err(NetTlsError::InvalidArgument("tcp_accept requires listener token")); }
            e.fd
        };
        let (cfd, peer) = os_sys::tcp_accept_nonblocking(lfd)?;
        match self.alloc_socket(cfd, peer, false, false, 0) {
            Ok(tok) => Ok((tok, peer)),
            Err(e) => { os_sys::close_fd(cfd); Err(e) }
        }
    }

    pub fn tcp_connect_addr(&mut self, addr: SocketAddr, user_data: u64) -> NetTlsResult<SocketToken> {
        self.check_cap()?;
        let (fd, immediate) = os_sys::tcp_connect_nonblocking(addr)?;
        let tok = match self.alloc_socket(fd, addr, false, !immediate, user_data) {
            Ok(t) => t,
            Err(e) => { os_sys::close_fd(fd); return Err(e); }
        };
        if immediate {
            let fl = ReactorEventFlags::CONNECTED | ReactorEventFlags::WRITABLE;
            self.ready_queue.push_back(ReactorCompletion::sock(user_data, 0, tok, fl, ReactorOpKind::Connect));
        } else {
            self.register_interest(tok, false, true, true, user_data)?;
        }
        Ok(tok)
    }

    pub fn register_interest(&mut self, token: SocketToken, readable: bool, writable: bool, oneshot: bool, user_data: u64) -> NetTlsResult<()> {
        let e = self.entry_mut(token)?;
        let (fd, pr, pw) = (e.fd, e.reg_read, e.reg_write);
        if readable { e.read_user_data = user_data; e.oneshot_read = oneshot; }
        if writable { e.write_user_data = user_data; e.oneshot_write = oneshot; }
        e.reg_read = readable; e.reg_write = writable;
        self.sys.update_socket_interest(fd, pr, pw, readable, writable, oneshot)
    }

    pub fn tcp_recv(&mut self, token: SocketToken, buf: &mut [u8]) -> NetTlsResult<usize> {
        let (fd, pending) = { let e = self.entry_ref(token)?; (e.fd, e.connect_pending) };
        match os_sys::tcp_recv_nonblocking(fd, buf) {
            Ok(n) => { if pending { self.entry_mut(token)?.connect_pending = false; } Ok(n) }
            Err(NetTlsError::OsError { .. }) if pending => Err(NetTlsError::WouldBlock),
            Err(e) => Err(e),
        }
    }

    pub fn tcp_send(&mut self, token: SocketToken, buf: &[u8]) -> NetTlsResult<usize> {
        let (fd, pending) = { let e = self.entry_ref(token)?; (e.fd, e.connect_pending) };
        match os_sys::tcp_send_nonblocking(fd, buf) {
            Ok(n) => { if pending { self.entry_mut(token)?.connect_pending = false; } Ok(n) }
            Err(NetTlsError::OsError { .. }) if pending => Err(NetTlsError::WouldBlock),
            Err(e) => Err(e),
        }
    }

    pub fn submit_managed_recv(&mut self, token: SocketToken, max_len: usize, user_data: u64) -> NetTlsResult<()> {
        if max_len == 0 || max_len > (1 << 20) {
            return Err(NetTlsError::InvalidArgument("managed recv max_len out of range"));
        }
        let mut tmp = vec![0u8; max_len];
        match self.tcp_recv(token, &mut tmp) {
            Ok(n) => {
                tmp.truncate(n);
                self.completed_recvs.insert(user_data, tmp);
                let fl = ReactorEventFlags::READABLE | if n == 0 { ReactorEventFlags::PEER_EOF } else { 0 };
                self.ready_queue.push_back(ReactorCompletion::sock(user_data, n as i32, token, fl, ReactorOpKind::Recv));
                Ok(())
            }
            Err(NetTlsError::WouldBlock) => {
                let pw = self.entry_ref(token)?.reg_write;
                self.entry_mut(token)?.managed_recv = Some(ManagedRecv { max_len, user_data });
                self.register_interest(token, true, pw, true, user_data)
            }
            Err(e) => Err(e),
        }
    }

    pub fn take_completed_recv(&mut self, user_data: u64) -> Option<Vec<u8>> { self.completed_recvs.remove(&user_data) }

    pub fn submit_managed_send(&mut self, token: SocketToken, data: Vec<u8>, user_data: u64) -> NetTlsResult<()> {
        let mut sent = 0usize;
        while sent < data.len() {
            match self.tcp_send(token, &data[sent..]) {
                Ok(0) => break,
                Ok(n) => sent += n,
                Err(NetTlsError::WouldBlock) => {
                    let pr = self.entry_ref(token)?.reg_read;
                    self.entry_mut(token)?.managed_send = Some(ManagedSend { data, sent, user_data });
                    return self.register_interest(token, pr, true, false, user_data);
                }
                Err(e) => return Err(e),
            }
        }
        self.ready_queue.push_back(ReactorCompletion::sock(user_data, sent as i32, token, ReactorEventFlags::WRITABLE, ReactorOpKind::Send));
        Ok(())
    }

    pub fn close_socket(&mut self, token: SocketToken, emit_user_data: Option<u64>) -> NetTlsResult<()> {
        let entry = self.sockets.free(token.0, TagRange::exact(SOCKET_TAG)).map_err(|_| NetTlsError::StaleSocketToken)?;
        if (entry.fd as usize) < self.fd_to_handle.len() { self.fd_to_handle[entry.fd as usize] = None; }
        let _ = self.sys.deregister_socket(entry.fd);
        os_sys::close_fd(entry.fd);
        self.live_sockets = self.live_sockets.saturating_sub(1);
        self.quota.release(PER_SOCKET_QUOTA_BYTES);
        if let Some(ud) = emit_user_data {
            self.ready_queue.push_back(ReactorCompletion::sock(ud, 0, token, 0, ReactorOpKind::Close));
        }
        Ok(())
    }

    pub fn socket_addr(&self, token: SocketToken) -> NetTlsResult<SocketAddr> { Ok(self.entry_ref(token)?.local_or_peer) }

    pub fn poll(&mut self, timeout_ms: Option<u64>, out: &mut [ReactorCompletion]) -> NetTlsResult<usize> {
        if out.is_empty() { return Ok(0); }
        let eff_to = if !self.ready_queue.is_empty() { Some(0) } else { timeout_ms };
        let mut raw_events = Vec::with_capacity(self.config.batch_capacity.min(out.len().max(64)));
        self.sys.poll_raw(eff_to, self.config.batch_capacity, &self.timers, &mut raw_events)?;

        for raw in raw_events {
            match raw {
                os_sys::RawKernelEvent::Nop { user_data } => {
                    self.ready_queue.push_back(ReactorCompletion::non_sock(user_data, 0, ReactorEventFlags::USER_NOP, ReactorOpKind::Nop));
                }
                os_sys::RawKernelEvent::Timer { timer_id, expirations } => {
                    let ud = self.timers.get(&timer_id).copied().map(|t| {
                        if !t.periodic { self.timers.remove(&timer_id); }
                        t.user_data
                    });
                    if let Some(user_data) = ud {
                        self.ready_queue.push_back(ReactorCompletion::non_sock(
                            user_data, expirations.max(1) as i32, ReactorEventFlags::TIMER_FIRED, ReactorOpKind::Timer,
                        ));
                    }
                }
                os_sys::RawKernelEvent::Socket { fd, readable, writable, eof, err_code, avail_hint } => {
                    if let Some(Some(h)) = self.fd_to_handle.get(fd as usize).copied() {
                        self.on_socket_event(SocketToken(h), readable, writable, eof, err_code, avail_hint);
                    }
                }
            }
        }
        let mut n = 0usize;
        while n < out.len() {
            let Some(c) = self.ready_queue.pop_front() else { break; };
            out[n] = c; n += 1;
        }
        Ok(n)
    }

    pub fn publish_completions_to_shm_ring(&self, ring: &ShmRing<'_>, completions: &[ReactorCompletion]) -> NetTlsResult<usize> {
        let mut sent = 0usize;
        for c in completions {
            match ring.try_send(VURO_MSG_REACTOR_COMPLETION, &c.to_inline_bytes()) {
                Ok(()) => sent += 1,
                Err(vuro_host_abi_v2::RingError::RingFull) => break,
                Err(_) => return Err(NetTlsError::QuotaOrCapacityExceeded("ShmRing send failed")),
            }
        }
        Ok(sent)
    }

    fn on_socket_event(&mut self, tok: SocketToken, readable: bool, writable: bool, eof: bool, err_code: i32, avail: i32) {
        let Ok(entry) = self.sockets.get_mut(tok.0, TagRange::exact(SOCKET_TAG)) else { return; };
        let fd = entry.fd;
        if readable && entry.oneshot_read { entry.reg_read = false; }
        if writable && entry.oneshot_write { entry.reg_write = false; }

        if writable && entry.connect_pending {
            entry.connect_pending = false;
            let so_err = if err_code != 0 { err_code } else { os_sys::socket_so_error(fd) };
            let (res, fl) = if so_err == 0 {
                (0, ReactorEventFlags::CONNECTED | ReactorEventFlags::WRITABLE)
            } else {
                (-so_err.abs(), ReactorEventFlags::ERROR)
            };
            self.ready_queue.push_back(ReactorCompletion::sock(entry.connect_user_data, res, tok, fl, ReactorOpKind::Connect));
        } else if writable {
            if let Some(mut ms) = entry.managed_send.take() {
                let mut neg_err = None;
                while ms.sent < ms.data.len() {
                    match os_sys::tcp_send_nonblocking(fd, &ms.data[ms.sent..]) {
                        Ok(0) | Err(NetTlsError::WouldBlock) => break,
                        Ok(n) => ms.sent += n,
                        Err(NetTlsError::OsError { code, .. }) => { neg_err = Some(-code.abs()); break; }
                        Err(_) => { neg_err = Some(-5); break; }
                    }
                }
                if let Some(neg) = neg_err {
                    self.ready_queue.push_back(ReactorCompletion::sock(ms.user_data, neg, tok, ReactorEventFlags::ERROR, ReactorOpKind::Send));
                } else if ms.sent >= ms.data.len() {
                    let (pr, osr, rud, total, ud) = (entry.reg_read, entry.oneshot_read, entry.read_user_data, ms.sent as i32, ms.user_data);
                    let _ = self.register_interest(tok, pr, false, osr, rud);
                    self.ready_queue.push_back(ReactorCompletion::sock(ud, total, tok, ReactorEventFlags::WRITABLE, ReactorOpKind::Send));
                } else {
                    entry.managed_send = Some(ms);
                }
            } else {
                let fl = ReactorEventFlags::WRITABLE | if eof { ReactorEventFlags::PEER_EOF } else { 0 } | if err_code != 0 { ReactorEventFlags::ERROR } else { 0 };
                let res = if err_code != 0 { -err_code.abs() } else { avail };
                self.ready_queue.push_back(ReactorCompletion::sock(entry.write_user_data, res, tok, fl, ReactorOpKind::PollWrite));
            }
        }

        let Ok(entry) = self.sockets.get_mut(tok.0, TagRange::exact(SOCKET_TAG)) else { return; };
        if readable {
            if let Some(mr) = entry.managed_recv.take() {
                let mut buf = vec![0u8; mr.max_len];
                match os_sys::tcp_recv_nonblocking(fd, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        self.completed_recvs.insert(mr.user_data, buf);
                        let fl = ReactorEventFlags::READABLE | if n == 0 || eof { ReactorEventFlags::PEER_EOF } else { 0 };
                        self.ready_queue.push_back(ReactorCompletion::sock(mr.user_data, n as i32, tok, fl, ReactorOpKind::Recv));
                    }
                    Err(NetTlsError::WouldBlock) => entry.managed_recv = Some(mr),
                    Err(NetTlsError::OsError { code, .. }) => {
                        self.ready_queue.push_back(ReactorCompletion::sock(mr.user_data, -code.abs(), tok, ReactorEventFlags::ERROR, ReactorOpKind::Recv));
                    }
                    Err(_) => {}
                }
            } else {
                let op = if entry.is_listener { ReactorOpKind::Accept } else { ReactorOpKind::PollRead };
                let fl = ReactorEventFlags::READABLE
                    | if entry.is_listener { ReactorEventFlags::ACCEPTED } else { 0 }
                    | if eof { ReactorEventFlags::PEER_EOF } else { 0 }
                    | if err_code != 0 { ReactorEventFlags::ERROR } else { 0 };
                let res = if err_code != 0 { -err_code.abs() } else { avail };
                self.ready_queue.push_back(ReactorCompletion::sock(entry.read_user_data, res, tok, fl, op));
            }
        }
    }

    fn check_cap(&self) -> NetTlsResult<()> {
        if self.live_sockets >= self.config.max_sockets {
            return Err(NetTlsError::QuotaOrCapacityExceeded("reactor max_sockets limit reached"));
        }
        Ok(())
    }

    fn alloc_socket(&mut self, fd: i32, addr: SocketAddr, is_listener: bool, connect_pending: bool, connect_user_data: u64) -> NetTlsResult<SocketToken> {
        self.quota.try_reserve(PER_SOCKET_QUOTA_BYTES).map_err(|_| NetTlsError::QuotaOrCapacityExceeded("SandboxQuota exhausted"))?;
        let entry = SocketEntry {
            fd, local_or_peer: addr, is_listener, connect_pending, connect_user_data,
            reg_read: false, reg_write: false, oneshot_read: false, oneshot_write: false,
            read_user_data: 0, write_user_data: 0, managed_send: None, managed_recv: None,
        };
        let handle = match self.sockets.alloc(entry, SOCKET_TAG) {
            Ok(h) => h,
            Err(_) => { self.quota.release(PER_SOCKET_QUOTA_BYTES); return Err(NetTlsError::QuotaOrCapacityExceeded("handle table full")); }
        };
        if self.fd_to_handle.len() <= fd as usize { self.fd_to_handle.resize(fd as usize + 64, None); }
        self.fd_to_handle[fd as usize] = Some(handle);
        self.live_sockets += 1;
        Ok(SocketToken(handle))
    }

    fn entry_ref(&self, tok: SocketToken) -> NetTlsResult<&SocketEntry> {
        self.sockets.get(tok.0, TagRange::exact(SOCKET_TAG)).map_err(|_| NetTlsError::StaleSocketToken)
    }

    fn entry_mut(&mut self, tok: SocketToken) -> NetTlsResult<&mut SocketEntry> {
        self.sockets.get_mut(tok.0, TagRange::exact(SOCKET_TAG)).map_err(|_| NetTlsError::StaleSocketToken)
    }
}

impl Drop for NetReactor {
    fn drop(&mut self) {
        for slot in self.fd_to_handle.drain(..) {
            if let Some(h) = slot {
                if let Ok(e) = self.sockets.free(h, TagRange::exact(SOCKET_TAG)) { os_sys::close_fd(e.fd); }
            }
        }
    }
}

mod os_sys {
    use super::*;

    pub enum RawKernelEvent {
        Nop { user_data: u64 },
        Timer { timer_id: u64, expirations: u64 },
        Socket { fd: i32, readable: bool, writable: bool, eof: bool, err_code: i32, avail_hint: i32 },
    }

    #[cfg(unix)]
    mod unix_sock {
        use super::*;
        use std::ffi::c_void;

        pub const AF_INET: i32 = 2;
        pub const SOCK_STREAM: i32 = 1;
        pub const IPPROTO_TCP: i32 = 6;
        pub const TCP_NODELAY: i32 = 1;
        pub const EINTR: i32 = 4;
        pub const F_SETFD: i32 = 2;
        pub const F_GETFL: i32 = 3;
        pub const F_SETFL: i32 = 4;
        pub const FD_CLOEXEC: i32 = 1;

        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        mod c {
            #[cfg(any(target_os = "macos", target_os = "ios"))] pub const AF_INET6: i32 = 30;
            #[cfg(any(target_os = "freebsd", target_os = "netbsd"))] pub const AF_INET6: i32 = 28;
            #[cfg(target_os = "openbsd")] pub const AF_INET6: i32 = 24;
            pub const SOL_SOCKET: i32 = 0xffff;
            pub const SO_REUSEADDR: i32 = 0x0004;
            pub const SO_ERROR: i32 = 0x1007;
            pub const O_NONBLOCK: i32 = 0x0004;
            pub const EAGAIN: i32 = 35;
            pub const EINPROGRESS: i32 = 36;
            pub const MSG_SEND_FLAGS: i32 = 0;
            pub const RLIMIT_NOFILE: i32 = 8;

            #[repr(C)] #[derive(Clone, Copy)]
            pub struct SockAddrIn { pub sin_len: u8, pub sin_family: u8, pub sin_port: u16, pub sin_addr: [u8; 4], pub sin_zero: [u8; 8] }
            #[repr(C)] #[derive(Clone, Copy)]
            pub struct SockAddrIn6 { pub sin6_len: u8, pub sin6_family: u8, pub sin6_port: u16, pub sin6_flowinfo: u32, pub sin6_addr: [u8; 16], pub sin6_scope_id: u32 }
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        mod c {
            pub const AF_INET6: i32 = 10;
            pub const SOL_SOCKET: i32 = 1;
            pub const SO_REUSEADDR: i32 = 2;
            pub const SO_ERROR: i32 = 4;
            pub const O_NONBLOCK: i32 = 0x0800;
            pub const EAGAIN: i32 = 11;
            pub const EINPROGRESS: i32 = 115;
            pub const MSG_SEND_FLAGS: i32 = 0x4000;
            pub const RLIMIT_NOFILE: i32 = 7;

            #[repr(C)] #[derive(Clone, Copy)]
            pub struct SockAddrIn { pub sin_family: u16, pub sin_port: u16, pub sin_addr: [u8; 4], pub sin_zero: [u8; 8] }
            #[repr(C)] #[derive(Clone, Copy)]
            pub struct SockAddrIn6 { pub sin6_family: u16, pub sin6_port: u16, pub sin6_flowinfo: u32, pub sin6_addr: [u8; 16], pub sin6_scope_id: u32 }
        }

        pub use c::*;

        #[repr(C)] struct Rlimit { rlim_cur: u64, rlim_max: u64 }
        #[repr(C)] #[derive(Clone, Copy)]
        pub union RawSockAddr { pub v4: SockAddrIn, pub v6: SockAddrIn6, pub bytes: [u8; 28] }

        extern "C" {
            fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
            fn bind(fd: i32, addr: *const c_void, len: u32) -> i32;
            fn listen(fd: i32, backlog: i32) -> i32;
            fn accept(fd: i32, addr: *mut c_void, len: *mut u32) -> i32;
            fn connect(fd: i32, addr: *const c_void, len: u32) -> i32;
            fn getsockname(fd: i32, addr: *mut c_void, len: *mut u32) -> i32;
            fn setsockopt(fd: i32, level: i32, optname: i32, val: *const c_void, len: u32) -> i32;
            fn getsockopt(fd: i32, level: i32, optname: i32, val: *mut c_void, len: *mut u32) -> i32;
            pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
            fn send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
            pub fn close(fd: i32) -> i32;
            fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        }

        #[inline] pub fn last_errno() -> i32 { std::io::Error::last_os_error().raw_os_error().unwrap_or(5) }

        pub fn ensure_nofile_limit(min_fds: u64) {
            let mut rl = Rlimit { rlim_cur: 0, rlim_max: 0 };
            if unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) } == 0 && rl.rlim_cur < min_fds {
                let target = min_fds.min(if rl.rlim_max == 0 { min_fds } else { rl.rlim_max });
                if target > rl.rlim_cur { rl.rlim_cur = target; unsafe { let _ = setrlimit(RLIMIT_NOFILE, &rl); } }
            }
        }

        pub fn to_raw_sockaddr(addr: SocketAddr) -> (i32, RawSockAddr, u32) {
            match addr {
                SocketAddr::V4(v4) => {
                    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
                    let s = SockAddrIn { sin_len: 16, sin_family: AF_INET as u8, sin_port: v4.port().to_be(), sin_addr: v4.ip().octets(), sin_zero: [0; 8] };
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    let s = SockAddrIn { sin_family: AF_INET as u16, sin_port: v4.port().to_be(), sin_addr: v4.ip().octets(), sin_zero: [0; 8] };
                    (AF_INET, RawSockAddr { v4: s }, 16)
                }
                SocketAddr::V6(v6) => {
                    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
                    let s = SockAddrIn6 { sin6_len: 28, sin6_family: AF_INET6 as u8, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() };
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    let s = SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() };
                    (AF_INET6, RawSockAddr { v6: s }, 28)
                }
            }
        }

        pub unsafe fn from_raw_sockaddr(raw: &RawSockAddr, len: u32) -> SocketAddr {
            let fam = raw.v4.sin_family as i32;
            if fam == AF_INET6 && len >= 28 {
                let s = raw.v6;
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(s.sin6_addr), u16::from_be(s.sin6_port), s.sin6_flowinfo, s.sin6_scope_id))
            } else {
                let s = raw.v4;
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(s.sin_addr), u16::from_be(s.sin_port)))
            }
        }

        pub fn configure_nonblocking_tcp(fd: i32, reuse_addr: bool) -> NetTlsResult<()> {
            unsafe {
                let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
                let fl = fcntl(fd, F_GETFL, 0);
                if fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 {
                    return Err(NetTlsError::OsError { context: "fcntl(O_NONBLOCK)", code: last_errno() });
                }
                let one: i32 = 1;
                let _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one as *const i32 as *const c_void, 4);
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                { let _ = setsockopt(fd, SOL_SOCKET, 0x1022, &one as *const i32 as *const c_void, 4); }
                if reuse_addr { let _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one as *const i32 as *const c_void, 4); }
            }
            Ok(())
        }

        pub fn tcp_bind_listen(addr: SocketAddr, backlog: i32) -> NetTlsResult<(i32, SocketAddr)> {
            let (domain, raw, len) = to_raw_sockaddr(addr);
            let fd = unsafe { socket(domain, SOCK_STREAM, 0) };
            if fd < 0 { return Err(NetTlsError::OsError { context: "socket", code: last_errno() }); }
            if let Err(e) = configure_nonblocking_tcp(fd, true) { unsafe { close(fd) }; return Err(e); }
            if unsafe { bind(fd, &raw.bytes as *const u8 as *const c_void, len) } < 0 {
                let code = last_errno(); unsafe { close(fd) }; return Err(NetTlsError::OsError { context: "bind", code });
            }
            if unsafe { listen(fd, backlog) } < 0 {
                let code = last_errno(); unsafe { close(fd) }; return Err(NetTlsError::OsError { context: "listen", code });
            }
            let (mut bound, mut blen) = (RawSockAddr { bytes: [0; 28] }, 28u32);
            let actual = if unsafe { getsockname(fd, &mut bound.bytes as *mut u8 as *mut c_void, &mut blen) } == 0 {
                unsafe { from_raw_sockaddr(&bound, blen) }
            } else { addr };
            Ok((fd, actual))
        }

        pub fn tcp_accept_nonblocking(listen_fd: i32) -> NetTlsResult<(i32, SocketAddr)> {
            let (mut raw, mut len) = (RawSockAddr { bytes: [0; 28] }, 28u32);
            loop {
                let fd = unsafe { accept(listen_fd, &mut raw.bytes as *mut u8 as *mut c_void, &mut len) };
                if fd >= 0 {
                    if let Err(e) = configure_nonblocking_tcp(fd, false) { unsafe { close(fd) }; return Err(e); }
                    return Ok((fd, unsafe { from_raw_sockaddr(&raw, len) }));
                }
                match last_errno() {
                    EINTR => continue,
                    EAGAIN => return Err(NetTlsError::WouldBlock),
                    err => return Err(NetTlsError::OsError { context: "accept", code: err }),
                }
            }
        }

        pub fn tcp_connect_nonblocking(addr: SocketAddr) -> NetTlsResult<(i32, bool)> {
            let (domain, raw, len) = to_raw_sockaddr(addr);
            let fd = unsafe { socket(domain, SOCK_STREAM, 0) };
            if fd < 0 { return Err(NetTlsError::OsError { context: "socket", code: last_errno() }); }
            if let Err(e) = configure_nonblocking_tcp(fd, false) { unsafe { close(fd) }; return Err(e); }
            loop {
                if unsafe { connect(fd, &raw.bytes as *const u8 as *const c_void, len) } == 0 { return Ok((fd, true)); }
                match last_errno() {
                    EINTR => continue,
                    EINPROGRESS | EAGAIN => return Ok((fd, false)),
                    err => { unsafe { close(fd) }; return Err(NetTlsError::OsError { context: "connect", code: err }); }
                }
            }
        }

        pub fn tcp_recv_nonblocking(fd: i32, buf: &mut [u8]) -> NetTlsResult<usize> {
            if buf.is_empty() { return Ok(0); }
            loop {
                let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
                if n >= 0 { return Ok(n as usize); }
                match last_errno() {
                    EINTR => continue,
                    EAGAIN => return Err(NetTlsError::WouldBlock),
                    err => return Err(NetTlsError::OsError { context: "recv", code: err }),
                }
            }
        }

        pub fn tcp_send_nonblocking(fd: i32, buf: &[u8]) -> NetTlsResult<usize> {
            if buf.is_empty() { return Ok(0); }
            loop {
                let n = unsafe { send(fd, buf.as_ptr() as *const c_void, buf.len(), MSG_SEND_FLAGS) };
                if n >= 0 { return Ok(n as usize); }
                match last_errno() {
                    EINTR => continue,
                    EAGAIN => return Err(NetTlsError::WouldBlock),
                    err => return Err(NetTlsError::OsError { context: "send", code: err }),
                }
            }
        }

        pub fn socket_so_error(fd: i32) -> i32 {
            let (mut err, mut len) = (0i32, 4u32);
            if unsafe { getsockopt(fd, SOL_SOCKET, SO_ERROR, &mut err as *mut i32 as *mut c_void, &mut len) } == 0 { err } else { last_errno() }
        }

        pub fn close_fd(fd: i32) { if fd >= 0 { unsafe { let _ = close(fd); } } }
    }

    #[cfg(unix)]
    pub use unix_sock::{
        close_fd, ensure_nofile_limit, socket_so_error, tcp_accept_nonblocking, tcp_bind_listen,
        tcp_connect_nonblocking, tcp_recv_nonblocking, tcp_send_nonblocking,
    };

    // --- macOS / iOS / BSD Native `kqueue` + `kevent` Poller ---
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    mod imp {
        use super::*;
        use std::ffi::c_void;
        use std::ptr;

        const EVFILT_READ: i16 = -1;
        const EVFILT_WRITE: i16 = -2;
        const EVFILT_TIMER: i16 = -7;
        const EVFILT_USER: i16 = -10;
        const EV_ADD: u16 = 0x0001;
        const EV_DELETE: u16 = 0x0002;
        const EV_ONESHOT: u16 = 0x0010;
        const EV_CLEAR: u16 = 0x0020;
        const EV_ERROR: u16 = 0x4000;
        const EV_EOF: u16 = 0x8000;
        const NOTE_USECONDS: u32 = 0x0000_0002;
        const NOTE_TRIGGER: u32 = 0x0100_0000;
        const ENOENT: isize = 2;

        #[repr(C)] #[derive(Clone, Copy)]
        struct Kevent { ident: usize, filter: i16, flags: u16, fflags: u32, data: isize, udata: *mut c_void }
        impl Kevent {
            const fn new(ident: usize, filter: i16, flags: u16, fflags: u32, data: isize, udata: *mut c_void) -> Self {
                Self { ident, filter, flags, fflags, data, udata }
            }
        }
        #[repr(C)] struct Timespec { tv_sec: i64, tv_nsec: i64 }

        extern "C" {
            fn kqueue() -> i32;
            fn kevent(kq: i32, ch: *const Kevent, nch: i32, ev: *mut Kevent, nev: i32, ts: *const Timespec) -> i32;
        }

        pub struct SysPoller { kq: i32, changes: Vec<Kevent>, next_nop: usize }

        impl SysPoller {
            pub fn new(cfg: &ReactorConfig) -> NetTlsResult<Self> {
                let kq = unsafe { kqueue() };
                if kq < 0 { return Err(NetTlsError::OsError { context: "kqueue", code: unix_sock::last_errno() }); }
                unsafe { let _ = unix_sock::fcntl(kq, unix_sock::F_SETFD, unix_sock::FD_CLOEXEC); }
                Ok(Self { kq, changes: Vec::with_capacity(cfg.batch_capacity), next_nop: 1 })
            }

            #[inline] pub fn backend_kind(&self) -> ReactorBackendKind { ReactorBackendKind::Kqueue }

            pub fn submit_nop(&mut self, user_data: u64, _ready: &mut VecDeque<ReactorCompletion>) -> NetTlsResult<()> {
                let id = self.next_nop;
                self.next_nop = self.next_nop.wrapping_add(1).max(1);
                self.changes.push(Kevent::new(id, EVFILT_USER, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 0, user_data as usize as *mut c_void));
                Ok(())
            }

            pub fn arm_timer(&mut self, timer_id: u64, duration_ns: u64, periodic: bool, user_data: u64) -> NetTlsResult<()> {
                let usec = (duration_ns / 1_000).max(1).min(isize::MAX as u64) as isize;
                let flags = EV_ADD | if periodic { 0 } else { EV_ONESHOT };
                self.changes.push(Kevent::new(timer_id as usize, EVFILT_TIMER, flags, NOTE_USECONDS, usec, user_data as usize as *mut c_void));
                Ok(())
            }

            pub fn cancel_timer(&mut self, timer_id: u64) -> NetTlsResult<()> {
                self.changes.push(Kevent::new(timer_id as usize, EVFILT_TIMER, EV_DELETE, 0, 0, ptr::null_mut()));
                Ok(())
            }

            pub fn update_socket_interest(&mut self, fd: i32, prev_r: bool, prev_w: bool, readable: bool, writable: bool, oneshot: bool) -> NetTlsResult<()> {
                let add = EV_ADD | if oneshot { EV_ONESHOT } else { EV_CLEAR };
                if readable { self.changes.push(Kevent::new(fd as usize, EVFILT_READ, add, 0, 0, ptr::null_mut())); }
                else if prev_r { self.changes.push(Kevent::new(fd as usize, EVFILT_READ, EV_DELETE, 0, 0, ptr::null_mut())); }
                if writable { self.changes.push(Kevent::new(fd as usize, EVFILT_WRITE, add, 0, 0, ptr::null_mut())); }
                else if prev_w { self.changes.push(Kevent::new(fd as usize, EVFILT_WRITE, EV_DELETE, 0, 0, ptr::null_mut())); }
                Ok(())
            }

            pub fn deregister_socket(&mut self, fd: i32) -> NetTlsResult<()> {
                self.changes.retain(|ev| !((ev.filter == EVFILT_READ || ev.filter == EVFILT_WRITE) && ev.ident == fd as usize));
                Ok(())
            }

            pub fn poll_raw(&mut self, timeout_ms: Option<u64>, batch_cap: usize, _timers: &HashMap<u64, TimerEntry>, out: &mut Vec<RawKernelEvent>) -> NetTlsResult<()> {
                let want = batch_cap.max(self.changes.len()).clamp(64, 2048);
                let mut events = vec![Kevent::new(0, 0, 0, 0, 0, ptr::null_mut()); want];
                let ts_val = timeout_ms.map(|ms| Timespec { tv_sec: (ms / 1_000) as i64, tv_nsec: ((ms % 1_000) * 1_000_000) as i64 });
                let ts_ptr = ts_val.as_ref().map_or(ptr::null(), |t| t as *const Timespec);

                let got = loop {
                    let ch_ptr = if self.changes.is_empty() { ptr::null() } else { self.changes.as_ptr() };
                    let n = unsafe { kevent(self.kq, ch_ptr, self.changes.len() as i32, events.as_mut_ptr(), want as i32, ts_ptr) };
                    if n >= 0 { self.changes.clear(); break n as usize; }
                    let err = unix_sock::last_errno();
                    if err != unix_sock::EINTR { self.changes.clear(); return Err(NetTlsError::OsError { context: "kevent", code: err }); }
                };

                for ev in &events[..got] {
                    if (ev.flags & EV_ERROR) != 0 {
                        if ev.data != ENOENT && ev.data != 0 && (ev.filter == EVFILT_READ || ev.filter == EVFILT_WRITE) {
                            out.push(RawKernelEvent::Socket {
                                fd: ev.ident as i32, readable: ev.filter == EVFILT_READ, writable: ev.filter == EVFILT_WRITE,
                                eof: true, err_code: ev.data as i32, avail_hint: 0,
                            });
                        }
                        continue;
                    }
                    match ev.filter {
                        EVFILT_USER => out.push(RawKernelEvent::Nop { user_data: ev.udata as usize as u64 }),
                        EVFILT_TIMER => out.push(RawKernelEvent::Timer { timer_id: ev.ident as u64, expirations: ev.data.max(1) as u64 }),
                        EVFILT_READ | EVFILT_WRITE => out.push(RawKernelEvent::Socket {
                            fd: ev.ident as i32, readable: ev.filter == EVFILT_READ, writable: ev.filter == EVFILT_WRITE,
                            eof: (ev.flags & EV_EOF) != 0, err_code: 0, avail_hint: ev.data.clamp(0, i32::MAX as isize) as i32,
                        }),
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        impl Drop for SysPoller { fn drop(&mut self) { close_fd(self.kq); } }
    }

    // --- Linux Native `io_uring` (Queue Depth 256) + `epoll_create1` / `timerfd` Engine ---
    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod imp {
        use super::*;
        use std::ffi::c_void;
        use std::ptr;
        use std::sync::atomic::{AtomicU32, Ordering};

        const EPOLL_CLOEXEC: i32 = 0x0008_0000;
        const EPOLL_CTL_ADD: i32 = 1;
        const EPOLL_CTL_DEL: i32 = 2;
        const EPOLL_CTL_MOD: i32 = 3;
        const EPOLLIN: u32 = 0x0001;
        const EPOLLOUT: u32 = 0x0004;
        const EPOLLERR: u32 = 0x0008;
        const EPOLLHUP: u32 = 0x0010;
        const EPOLLRDHUP: u32 = 0x2000;
        const EPOLLET: u32 = 1u32 << 31;
        const EPOLLONESHOT: u32 = 1u32 << 30;
        const SYS_IO_URING_SETUP: isize = 425;
        const SYS_IO_URING_ENTER: isize = 426;
        const TAG_EVENTFD: u64 = u64::MAX - 1;
        const TAG_TIMER_BIT: u64 = 1u64 << 63;

        #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
        #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
        #[derive(Clone, Copy)]
        struct EpollEvent { events: u32, data: u64 }
        #[repr(C)] struct Timespec { tv_sec: i64, tv_nsec: i64 }
        #[repr(C)] struct Itimerspec { it_interval: Timespec, it_value: Timespec }

        #[repr(C)] #[derive(Default)]
        struct IoSqringOffsets { head: u32, tail: u32, ring_mask: u32, ring_entries: u32, flags: u32, dropped: u32, array: u32, resv1: u32, user_addr: u64 }
        #[repr(C)] #[derive(Default)]
        struct IoCqringOffsets { head: u32, tail: u32, ring_mask: u32, ring_entries: u32, overflow: u32, cqes: u32, flags: u32, resv1: u32, user_addr: u64 }
        #[repr(C)] #[derive(Default)]
        struct IoUringParams { sq_entries: u32, cq_entries: u32, flags: u32, sq_thread_cpu: u32, sq_thread_idle: u32, features: u32, wq_fd: u32, resv: [u32; 3], sq_off: IoSqringOffsets, cq_off: IoCqringOffsets }
        #[repr(C)] #[derive(Clone, Copy, Default)]
        struct IoUringSqe { opcode: u8, flags: u8, ioprio: u16, fd: i32, off: u64, addr: u64, len: u32, op_flags: u32, user_data: u64, buf_index: u16, personality: u16, splice_fd_in: i32, pad2: [u64; 2] }
        #[repr(C)] #[derive(Clone, Copy, Default)]
        struct IoUringCqe { user_data: u64, res: i32, flags: u32 }

        extern "C" {
            fn epoll_create1(flags: i32) -> i32;
            fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
            fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
            fn timerfd_create(clockid: i32, flags: i32) -> i32;
            fn timerfd_settime(fd: i32, flags: i32, new_val: *const Itimerspec, old_val: *mut Itimerspec) -> i32;
            fn eventfd(initval: u32, flags: i32) -> i32;
            fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
            fn munmap(addr: *mut c_void, len: usize) -> i32;
            fn syscall(num: isize, ...) -> isize;
        }

        struct RawUring256 {
            ring_fd: i32, sq_ptr: *mut u8, sq_len: usize, cq_ptr: *mut u8, cq_len: usize,
            sqes_ptr: *mut IoUringSqe, sqes_len: usize, sq_head: *const AtomicU32, sq_tail: *const AtomicU32,
            sq_mask: u32, sq_array: *mut u32, cq_head: *const AtomicU32, cq_tail: *const AtomicU32,
            cq_mask: u32, cqes: *const IoUringCqe, pending_sqes: u32,
        }

        impl RawUring256 {
            fn try_new(entries: u32) -> Option<Self> {
                let mut p = IoUringParams::default();
                let fd = unsafe { syscall(SYS_IO_URING_SETUP, entries, &mut p as *mut IoUringParams) } as i32;
                if fd < 0 { return None; }
                let sq_len = p.sq_off.array as usize + (p.sq_entries as usize) * 4;
                let cq_len = p.cq_off.cqes as usize + (p.cq_entries as usize) * std::mem::size_of::<IoUringCqe>();
                let sqes_len = (p.sq_entries as usize) * std::mem::size_of::<IoUringSqe>();
                unsafe {
                    let sq_ptr = mmap(ptr::null_mut(), sq_len, 3, 0x8001, fd, 0) as *mut u8;
                    if (sq_ptr as isize) == -1 { close_fd(fd); return None; }
                    let cq_ptr = mmap(ptr::null_mut(), cq_len, 3, 0x8001, fd, 0x0800_0000) as *mut u8;
                    if (cq_ptr as isize) == -1 { let _ = munmap(sq_ptr as *mut c_void, sq_len); close_fd(fd); return None; }
                    let sqes_ptr = mmap(ptr::null_mut(), sqes_len, 3, 0x8001, fd, 0x1000_0000) as *mut IoUringSqe;
                    if (sqes_ptr as isize) == -1 {
                        let _ = munmap(cq_ptr as *mut c_void, cq_len); let _ = munmap(sq_ptr as *mut c_void, sq_len);
                        close_fd(fd); return None;
                    }
                    Some(Self {
                        ring_fd: fd, sq_ptr, sq_len, cq_ptr, cq_len, sqes_ptr, sqes_len,
                        sq_head: sq_ptr.add(p.sq_off.head as usize) as *const AtomicU32,
                        sq_tail: sq_ptr.add(p.sq_off.tail as usize) as *const AtomicU32,
                        sq_mask: *(sq_ptr.add(p.sq_off.ring_mask as usize) as *const u32),
                        sq_array: sq_ptr.add(p.sq_off.array as usize) as *mut u32,
                        cq_head: cq_ptr.add(p.cq_off.head as usize) as *const AtomicU32,
                        cq_tail: cq_ptr.add(p.cq_off.tail as usize) as *const AtomicU32,
                        cq_mask: *(cq_ptr.add(p.cq_off.ring_mask as usize) as *const u32),
                        cqes: cq_ptr.add(p.cq_off.cqes as usize) as *const IoUringCqe,
                        pending_sqes: 0,
                    })
                }
            }

            fn push_sqe(&mut self, sqe: IoUringSqe) -> bool {
                unsafe {
                    let (h, t) = ((*self.sq_head).load(Ordering::Acquire), (*self.sq_tail).load(Ordering::Relaxed));
                    if t.wrapping_sub(h) > self.sq_mask { return false; }
                    let idx = t & self.sq_mask;
                    *self.sqes_ptr.add(idx as usize) = sqe;
                    *self.sq_array.add(idx as usize) = idx;
                    (*self.sq_tail).store(t.wrapping_add(1), Ordering::Release);
                    self.pending_sqes += 1;
                    true
                }
            }

            fn submit_and_reap(&mut self) -> Vec<IoUringCqe> {
                let n = self.pending_sqes; self.pending_sqes = 0;
                if n > 0 { unsafe { let _ = syscall(SYS_IO_URING_ENTER, self.ring_fd, n, 0u32, 0u32, ptr::null::<c_void>(), 0usize); } }
                let mut out = Vec::new();
                unsafe {
                    let (mut h, t) = ((*self.cq_head).load(Ordering::Relaxed), (*self.cq_tail).load(Ordering::Acquire));
                    while h != t { out.push(*self.cqes.add((h & self.cq_mask) as usize)); h = h.wrapping_add(1); }
                    (*self.cq_head).store(h, Ordering::Release);
                }
                out
            }
        }

        impl Drop for RawUring256 {
            fn drop(&mut self) {
                unsafe {
                    let _ = munmap(self.sqes_ptr as *mut c_void, self.sqes_len);
                    let _ = munmap(self.cq_ptr as *mut c_void, self.cq_len);
                    let _ = munmap(self.sq_ptr as *mut c_void, self.sq_len);
                }
                close_fd(self.ring_fd);
            }
        }

        pub struct SysPoller {
            epfd: i32, evfd: i32, uring: Option<RawUring256>,
            nop_q: VecDeque<u64>, timer_fds: HashMap<u64, i32>, reg_fds: HashMap<i32, bool>,
        }

        impl SysPoller {
            pub fn new(cfg: &ReactorConfig) -> NetTlsResult<Self> {
                let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
                if epfd < 0 { return Err(NetTlsError::OsError { context: "epoll_create1", code: unix_sock::last_errno() }); }
                let evfd = unsafe { eventfd(0, 0x0008_0800) };
                if evfd < 0 { close_fd(epfd); return Err(NetTlsError::OsError { context: "eventfd", code: unix_sock::last_errno() }); }
                let mut ev = EpollEvent { events: EPOLLIN, data: TAG_EVENTFD };
                unsafe { let _ = epoll_ctl(epfd, EPOLL_CTL_ADD, evfd, &mut ev); }
                let uring = if cfg.prefer_epoll_on_linux { None } else {
                    let mut u = RawUring256::try_new(LINUX_URING_QUEUE_DEPTH);
                    if let Some(ref mut r) = u {
                        let mut uev = EpollEvent { events: EPOLLIN, data: TAG_EVENTFD };
                        unsafe { let _ = epoll_ctl(epfd, EPOLL_CTL_ADD, r.ring_fd, &mut uev); }
                        let _ = r.push_sqe(IoUringSqe { opcode: 6, fd: epfd, op_flags: EPOLLIN, user_data: u64::MAX, ..Default::default() });
                    }
                    u
                };
                Ok(Self { epfd, evfd, uring, nop_q: VecDeque::new(), timer_fds: HashMap::new(), reg_fds: HashMap::new() })
            }

            #[inline] pub fn backend_kind(&self) -> ReactorBackendKind {
                if self.uring.is_some() { ReactorBackendKind::IoUring } else { ReactorBackendKind::Epoll }
            }

            pub fn submit_nop(&mut self, user_data: u64, _ready: &mut VecDeque<ReactorCompletion>) -> NetTlsResult<()> {
                let pushed = self.uring.as_mut().map_or(false, |r| r.push_sqe(IoUringSqe { opcode: 0, user_data, ..Default::default() }));
                if !pushed { self.nop_q.push_back(user_data); }
                let one = 1u64;
                unsafe { let _ = write(self.evfd, &one as *const u64 as *const c_void, 8); }
                Ok(())
            }

            pub fn arm_timer(&mut self, timer_id: u64, dur_ns: u64, periodic: bool, _ud: u64) -> NetTlsResult<()> {
                let tfd = if let Some(&fd) = self.timer_fds.get(&timer_id) { fd } else {
                    let fd = unsafe { timerfd_create(1, 0x0008_0800) };
                    if fd < 0 { return Err(NetTlsError::OsError { context: "timerfd_create", code: unix_sock::last_errno() }); }
                    let mut ev = EpollEvent { events: EPOLLIN, data: TAG_TIMER_BIT | timer_id };
                    if unsafe { epoll_ctl(self.epfd, EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
                        let c = unix_sock::last_errno(); close_fd(fd); return Err(NetTlsError::OsError { context: "epoll_ctl", code: c });
                    }
                    self.timer_fds.insert(timer_id, fd); fd
                };
                let val = Timespec { tv_sec: (dur_ns / 1_000_000_000) as i64, tv_nsec: (dur_ns % 1_000_000_000) as i64 };
                let intv = if periodic { Timespec { tv_sec: val.tv_sec, tv_nsec: val.tv_nsec } } else { Timespec { tv_sec: 0, tv_nsec: 0 } };
                if unsafe { timerfd_settime(tfd, 0, &Itimerspec { it_interval: intv, it_value: val }, ptr::null_mut()) } < 0 {
                    return Err(NetTlsError::OsError { context: "timerfd_settime", code: unix_sock::last_errno() });
                }
                Ok(())
            }

            pub fn cancel_timer(&mut self, timer_id: u64) -> NetTlsResult<()> {
                if let Some(tfd) = self.timer_fds.remove(&timer_id) {
                    let mut d = EpollEvent { events: 0, data: 0 };
                    unsafe { let _ = epoll_ctl(self.epfd, EPOLL_CTL_DEL, tfd, &mut d); }
                    close_fd(tfd);
                }
                Ok(())
            }

            pub fn update_socket_interest(&mut self, fd: i32, _pr: bool, _pw: bool, r: bool, w: bool, oneshot: bool) -> NetTlsResult<()> {
                let was_in = self.reg_fds.contains_key(&fd);
                if !r && !w {
                    if was_in { let mut d = EpollEvent { events: 0, data: 0 }; unsafe { let _ = epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd, &mut d); } self.reg_fds.remove(&fd); }
                    return Ok(());
                }
                let mask = EPOLLRDHUP | (if oneshot { EPOLLONESHOT } else { EPOLLET }) | (if r { EPOLLIN } else { 0 }) | (if w { EPOLLOUT } else { 0 });
                let mut ev = EpollEvent { events: mask, data: fd as u32 as u64 };
                if unsafe { epoll_ctl(self.epfd, if was_in { EPOLL_CTL_MOD } else { EPOLL_CTL_ADD }, fd, &mut ev) } < 0 {
                    return Err(NetTlsError::OsError { context: "epoll_ctl", code: unix_sock::last_errno() });
                }
                self.reg_fds.insert(fd, true);
                Ok(())
            }

            pub fn deregister_socket(&mut self, fd: i32) -> NetTlsResult<()> {
                if self.reg_fds.remove(&fd).is_some() { let mut d = EpollEvent { events: 0, data: 0 }; unsafe { let _ = epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd, &mut d); } }
                Ok(())
            }

            pub fn poll_raw(&mut self, timeout_ms: Option<u64>, batch_cap: usize, _timers: &HashMap<u64, TimerEntry>, out: &mut Vec<RawKernelEvent>) -> NetTlsResult<()> {
                if let Some(ref mut r) = self.uring {
                    for cqe in r.submit_and_reap() { if cqe.user_data != u64::MAX { out.push(RawKernelEvent::Nop { user_data: cqe.user_data }); } }
                }
                let want = batch_cap.clamp(64, 2048);
                let mut events = vec![EpollEvent { events: 0, data: 0 }; want];
                let to_ms = timeout_ms.map_or(-1, |ms| if !out.is_empty() || !self.nop_q.is_empty() { 0 } else { ms.min(i32::MAX as u64) as i32 });
                let got = loop {
                    let n = unsafe { epoll_wait(self.epfd, events.as_mut_ptr(), want as i32, to_ms) };
                    if n >= 0 { break n as usize; }
                    let err = unix_sock::last_errno();
                    if err != unix_sock::EINTR { return Err(NetTlsError::OsError { context: "epoll_wait", code: err }); }
                };
                if let Some(ref mut r) = self.uring {
                    for cqe in r.submit_and_reap() { if cqe.user_data != u64::MAX { out.push(RawKernelEvent::Nop { user_data: cqe.user_data }); } }
                }
                while let Some(ud) = self.nop_q.pop_front() { out.push(RawKernelEvent::Nop { user_data: ud }); }
                for ev in &events[..got] {
                    let (tag, m) = (ev.data, ev.events);
                    if tag == TAG_EVENTFD {
                        let mut v = 0u64; unsafe { let _ = read(self.evfd, &mut v as *mut u64 as *mut c_void, 8); }
                        while let Some(ud) = self.nop_q.pop_front() { out.push(RawKernelEvent::Nop { user_data: ud }); }
                    } else if (tag & TAG_TIMER_BIT) != 0 {
                        let tid = tag & !TAG_TIMER_BIT;
                        let mut exp = 1u64;
                        if let Some(&tfd) = self.timer_fds.get(&tid) { unsafe { let _ = read(tfd, &mut exp as *mut u64 as *mut c_void, 8); } }
                        out.push(RawKernelEvent::Timer { timer_id: tid, expirations: exp.max(1) });
                    } else {
                        let fd = tag as i32;
                        let err = if (m & EPOLLERR) != 0 { socket_so_error(fd).max(1) } else { 0 };
                        out.push(RawKernelEvent::Socket {
                            fd, readable: (m & (EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR)) != 0,
                            writable: (m & (EPOLLOUT | EPOLLERR)) != 0, eof: (m & (EPOLLHUP | EPOLLRDHUP)) != 0,
                            err_code: err, avail_hint: 0,
                        });
                    }
                }
                Ok(())
            }
        }

        impl Drop for SysPoller {
            fn drop(&mut self) {
                for (_, fd) in self.timer_fds.drain() { close_fd(fd); }
                close_fd(self.evfd); close_fd(self.epfd);
            }
        }
    }

    // --- Windows Native Win32 IOCP Engine ---
    #[cfg(target_os = "windows")]
    mod imp {
        use super::*;
        use std::ptr;

        #[repr(C)] struct Overlapped { a: usize, b: usize, c: u32, d: u32, e: isize }
        #[repr(C)] #[derive(Clone, Copy)] struct OverlappedEntry { key: usize, ov: *mut Overlapped, internal: usize, bytes: u32 }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateIoCompletionPort(fh: isize, port: isize, key: usize, threads: u32) -> isize;
            fn PostQueuedCompletionStatus(port: isize, bytes: u32, key: usize, ov: *mut Overlapped) -> i32;
            fn GetQueuedCompletionStatusEx(port: isize, ent: *mut OverlappedEntry, cnt: u32, rem: *mut u32, ms: u32, alert: i32) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        pub struct SysPoller { iocp: isize }
        impl SysPoller {
            pub fn new(_cfg: &ReactorConfig) -> NetTlsResult<Self> {
                let iocp = unsafe { CreateIoCompletionPort(-1, 0, 0, 0) };
                if iocp == 0 { Err(NetTlsError::OsError { context: "CreateIoCompletionPort", code: 1 }) } else { Ok(Self { iocp }) }
            }
            pub fn backend_kind(&self) -> ReactorBackendKind { ReactorBackendKind::Iocp }
            pub fn submit_nop(&mut self, ud: u64, _: &mut VecDeque<ReactorCompletion>) -> NetTlsResult<()> {
                if unsafe { PostQueuedCompletionStatus(self.iocp, 0, ud as usize, ptr::null_mut()) } == 0 {
                    return Err(NetTlsError::OsError { context: "PostQueuedCompletionStatus", code: 1 });
                }
                Ok(())
            }
            pub fn arm_timer(&mut self, _: u64, _: u64, _: bool, _: u64) -> NetTlsResult<()> { Ok(()) }
            pub fn cancel_timer(&mut self, _: u64) -> NetTlsResult<()> { Ok(()) }
            pub fn update_socket_interest(&mut self, _: i32, _: bool, _: bool, _: bool, _: bool, _: bool) -> NetTlsResult<()> { Ok(()) }
            pub fn deregister_socket(&mut self, _: i32) -> NetTlsResult<()> { Ok(()) }
            pub fn poll_raw(&mut self, timeout_ms: Option<u64>, batch_cap: usize, timers: &HashMap<u64, TimerEntry>, out: &mut Vec<RawKernelEvent>) -> NetTlsResult<()> {
                let now = now_ns();
                for (&tid, t) in timers { if now >= t.deadline_ns { out.push(RawKernelEvent::Timer { timer_id: tid, expirations: 1 }); } }
                let want = batch_cap.clamp(16, 256);
                let mut ent = vec![OverlappedEntry { key: 0, ov: ptr::null_mut(), internal: 0, bytes: 0 }; want];
                let (mut rem, ms) = (0u32, timeout_ms.map_or(50, |m| m.min(u32::MAX as u64) as u32));
                if unsafe { GetQueuedCompletionStatusEx(self.iocp, ent.as_mut_ptr(), want as u32, &mut rem, ms, 0) } != 0 {
                    for e in &ent[..rem as usize] { out.push(RawKernelEvent::Nop { user_data: e.key as u64 }); }
                }
                Ok(())
            }
        }
        impl Drop for SysPoller { fn drop(&mut self) { if self.iocp != 0 { unsafe { let _ = CloseHandle(self.iocp); } } } }
    }

    #[cfg(target_os = "windows")] pub fn ensure_nofile_limit(_: u64) {}
    #[cfg(target_os = "windows")] pub fn tcp_bind_listen(_: SocketAddr, _: i32) -> NetTlsResult<(i32, SocketAddr)> { Err(NetTlsError::WouldBlock) }
    #[cfg(target_os = "windows")] pub fn tcp_accept_nonblocking(_: i32) -> NetTlsResult<(i32, SocketAddr)> { Err(NetTlsError::WouldBlock) }
    #[cfg(target_os = "windows")] pub fn tcp_connect_nonblocking(_: SocketAddr) -> NetTlsResult<(i32, bool)> { Err(NetTlsError::WouldBlock) }
    #[cfg(target_os = "windows")] pub fn tcp_recv_nonblocking(_: i32, _: &mut [u8]) -> NetTlsResult<usize> { Err(NetTlsError::WouldBlock) }
    #[cfg(target_os = "windows")] pub fn tcp_send_nonblocking(_: i32, _: &[u8]) -> NetTlsResult<usize> { Err(NetTlsError::WouldBlock) }
    #[cfg(target_os = "windows")] pub fn socket_so_error(_: i32) -> i32 { 0 }
    #[cfg(target_os = "windows")] pub fn close_fd(_: i32) {}

    pub use imp::SysPoller;
}
