//! TigerBeetle VOPR-inspired Deterministic Simulation Testing (DST) Engine.
//!
//! Strictly integer-only PRNG (`SplitMix64`) and `Ratio` fault probabilities
//! (zero floating-point ops) guaranteeing bit-exact cross-architecture replay.

use crate::ring::{BufferLease, IoReactor, ReactorConfig, SimBackend};
use crate::{vuro_inv, vuro_post, vuro_pre, IoError, IoResult};

const MAX_SIM_PACKETS: usize = 128;
const MAX_SIM_DISK_OPS: usize = 64;
const MAX_SIM_MESSAGES: usize = 64;
const MAX_FRAME_BYTES: usize = 80;
const FRAME_HEADER_LEN: usize = 16;
const MAX_PAYLOAD_BYTES: usize = 48;
const SOCKET_STAGE_CAP: usize = 512;
const CLIENT_WINDOW: usize = 4;

const FRAME_MAGIC_0: u8 = b'V';
const FRAME_MAGIC_1: u8 = b'X';
const FRAME_KIND_DATA: u8 = 1;
const FRAME_KIND_ACK: u8 = 2;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
pub fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes { h = (h ^ b as u64).wrapping_mul(FNV_PRIME); }
    h
}

#[inline] fn fnv1a_u64(h: u64, v: u64) -> u64 { fnv1a_bytes(h, &v.to_le_bytes()) }

/// Deterministic 64-bit `SplitMix64` PRNG (integer-only, zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 { state: u64 }

impl SplitMix64 {
    #[inline] pub const fn new(seed: u64) -> Self { Self { state: seed } }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range_inclusive(&mut self, min: u64, max: u64) -> u64 {
        vuro_pre!(min <= max, "SplitMix64 range requires min <= max");
        let span = max - min;
        if span == u64::MAX { self.next_u64() } else { min + (self.next_u64() % (span + 1)) }
    }

    #[inline]
    pub fn chance(&mut self, ratio: Ratio) -> bool {
        ratio.num != 0 && (ratio.num >= ratio.den || (self.next_u64() % ratio.den) < ratio.num)
    }
}

/// Exact integer rational probability `num / den` (`den > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ratio { pub num: u64, pub den: u64 }

impl Ratio {
    pub const ZERO: Self = Self { num: 0, den: 1 };
    #[inline] pub const fn new(num: u64, den: u64) -> Self { assert!(den > 0); Self { num, den } }
    #[inline] pub const fn per_mille(pm: u64) -> Self { Self { num: pm, den: 1000 } }
}

/// Virtual monotonic nanosecond clock (`TimeSim` equivalent from Canon `C-TB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimClock { now_ns: u64, tick: u64, base_step_ns: u64, jitter_max_ns: u64 }

impl SimClock {
    pub const fn new(base_step_ns: u64, jitter_max_ns: u64) -> Self {
        Self { now_ns: 1_000_000, tick: 0, base_step_ns: if base_step_ns == 0 { 100_000 } else { base_step_ns }, jitter_max_ns }
    }
    #[inline] pub const fn now_ns(&self) -> u64 { self.now_ns }
    #[inline] pub const fn tick(&self) -> u64 { self.tick }

    #[inline]
    pub fn advance(&mut self, prng: &mut SplitMix64) -> u64 {
        let prev = self.now_ns;
        let jitter = if self.jitter_max_ns > 0 { prng.range_inclusive(0, self.jitter_max_ns) } else { 0 };
        self.now_ns = prev.saturating_add(self.base_step_ns).saturating_add(jitter);
        self.tick += 1;
        vuro_post!(self.now_ns >= prev, "SimClock regressed");
        self.now_ns
    }
}

/// Integer-only fault-injection probabilities and latency bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultConfig {
    pub packet_drop: Ratio,
    pub packet_reorder: Ratio,
    pub partial_io: Ratio,
    pub net_latency_min_ns: u64,
    pub net_latency_max_ns: u64,
    pub disk_latency_min_ns: u64,
    pub disk_latency_max_ns: u64,
    pub conn_reset: Ratio,
    pub crash_restart: Ratio,
    pub bit_flip_inject: Ratio,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            packet_drop: Ratio::per_mille(80), packet_reorder: Ratio::per_mille(180), partial_io: Ratio::per_mille(250),
            net_latency_min_ns: 100_000, net_latency_max_ns: 900_000,
            disk_latency_min_ns: 200_000, disk_latency_max_ns: 1_800_000,
            conn_reset: Ratio::per_mille(12), crash_restart: Ratio::per_mille(6), bit_flip_inject: Ratio::ZERO,
        }
    }
}

impl FaultConfig {
    pub fn randomized_from_seed(seed: u64) -> Self {
        let mut rng = SplitMix64::new(seed ^ 0xA5A5_5A5A_F00D_CAFE);
        let net_min = rng.range_inclusive(50_000, 300_000);
        let disk_min = rng.range_inclusive(100_000, 500_000);
        Self {
            packet_drop: Ratio::per_mille(rng.range_inclusive(20, 180)),
            packet_reorder: Ratio::per_mille(rng.range_inclusive(50, 320)),
            partial_io: Ratio::per_mille(rng.range_inclusive(100, 420)),
            net_latency_min_ns: net_min, net_latency_max_ns: net_min + rng.range_inclusive(150_000, 1_200_000),
            disk_latency_min_ns: disk_min, disk_latency_max_ns: disk_min + rng.range_inclusive(200_000, 2_000_000),
            conn_reset: Ratio::per_mille(rng.range_inclusive(4, 24)),
            crash_restart: Ratio::per_mille(rng.range_inclusive(2, 12)),
            bit_flip_inject: Ratio::ZERO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DstConfig {
    pub target_messages: usize,
    pub max_ticks: u64,
    pub rto_ns: u64,
    pub faults: FaultConfig,
}

impl Default for DstConfig {
    fn default() -> Self {
        Self { target_messages: 32, max_ticks: 12_000, rto_ns: 2_500_000, faults: FaultConfig::default() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketDir { ClientToServer, ServerToClient }

#[derive(Clone, Copy)]
struct SimPacket { active: bool, dir: PacketDir, conn_epoch: u16, deliver_at_ns: u64, len: usize, data: [u8; MAX_FRAME_BYTES] }
impl Default for SimPacket {
    fn default() -> Self { Self { active: false, dir: PacketDir::ClientToServer, conn_epoch: 0, deliver_at_ns: 0, len: 0, data: [0; MAX_FRAME_BYTES] } }
}

#[derive(Clone, Copy)]
struct SimDiskOp { active: bool, seq_id: u16, payload_len: u8, checksum: u64, ready_at_ns: u64, buf_lease: BufferLease }
impl Default for SimDiskOp {
    fn default() -> Self { Self { active: false, seq_id: 0, payload_len: 0, checksum: 0, ready_at_ns: 0, buf_lease: BufferLease { index: 0, generation: 0 } } }
}

#[derive(Clone, Copy)]
struct DiskSector { committed: bool, payload_len: u8, checksum: u64, payload: [u8; MAX_PAYLOAD_BYTES] }
impl Default for DiskSector {
    fn default() -> Self { Self { committed: false, payload_len: 0, checksum: 0, payload: [0; MAX_PAYLOAD_BYTES] } }
}

#[derive(Clone, Copy, Default)]
struct ClientMsgState { acked: bool, sent_at_ns: u64, ever_sent: bool }

#[derive(Clone, Copy)]
struct SimSocketBuf { data: [u8; SOCKET_STAGE_CAP], len: usize }
impl Default for SimSocketBuf { fn default() -> Self { Self { data: [0; SOCKET_STAGE_CAP], len: 0 } } }
impl SimSocketBuf {
    #[inline] fn clear(&mut self) { self.len = 0; }
    #[inline] fn push(&mut self, bytes: &[u8]) -> bool {
        if self.len + bytes.len() > SOCKET_STAGE_CAP { return false; }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        true
    }
    #[inline] fn pop_chunk(&mut self, max_bytes: usize, out: &mut [u8]) -> usize {
        let n = self.len.min(max_bytes).min(out.len());
        if n == 0 { return 0; }
        out[..n].copy_from_slice(&self.data[..n]);
        if n < self.len { self.data.copy_within(n..self.len, 0); self.len -= n; } else { self.len = 0; }
        n
    }
}

/// Bit-exact telemetry & replay digest produced by a single DST seed execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DstReport {
    pub seed: u64,
    pub ticks_executed: u64,
    pub final_clock_ns: u64,
    pub messages_committed: usize,
    pub packets_sent: u64,
    pub packets_dropped: u64,
    pub packets_reordered: u64,
    pub partial_chunks: u64,
    pub conn_resets: u64,
    pub crash_restarts: u64,
    pub disk_ops_completed: u64,
    pub retransmits: u64,
    pub invariants_checked: u64,
    pub trace_hash: u64,
    pub state_hash: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StressSummary {
    pub seeds_run: usize,
    pub total_ticks: u64,
    pub total_messages_committed: u64,
    pub total_packets_dropped: u64,
    pub total_packets_reordered: u64,
    pub total_partial_chunks: u64,
    pub total_conn_resets: u64,
    pub total_crash_restarts: u64,
    pub total_disk_ops: u64,
    pub total_invariants_checked: u64,
    pub combined_digest: u64,
}

fn expected_payload(seed: u64, seq_id: u16, out: &mut [u8; MAX_PAYLOAD_BYTES]) -> (usize, u64) {
    let mut rng = SplitMix64::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((seq_id as u64) + 1));
    let len = rng.range_inclusive(16, MAX_PAYLOAD_BYTES as u64) as usize;
    let mut i = 0;
    while i < len {
        let w = rng.next_u64().to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&w[..take]);
        i += take;
    }
    (len, fnv1a_bytes(FNV_OFFSET ^ (seq_id as u64), &out[..len]))
}

fn encode_frame(out: &mut [u8; MAX_FRAME_BYTES], kind: u8, epoch: u16, seq: u16, payload: &[u8], csum: u64) -> usize {
    vuro_pre!(payload.len() <= MAX_PAYLOAD_BYTES, "frame payload too large");
    out[0] = FRAME_MAGIC_0; out[1] = FRAME_MAGIC_1; out[2] = kind; out[3] = payload.len() as u8;
    out[4..6].copy_from_slice(&epoch.to_le_bytes());
    out[6..8].copy_from_slice(&seq.to_le_bytes());
    out[8..16].copy_from_slice(&csum.to_le_bytes());
    out[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()].copy_from_slice(payload);
    FRAME_HEADER_LEN + payload.len()
}

struct DecodedFrame<'a> { kind: u8, conn_epoch: u16, seq_id: u16, checksum: u64, payload: &'a [u8], total_len: usize }

fn try_decode_frame(buf: &[u8]) -> Option<Result<DecodedFrame<'_>, ()>> {
    if buf.len() < FRAME_HEADER_LEN { return None; }
    if buf[0] != FRAME_MAGIC_0 || buf[1] != FRAME_MAGIC_1 { return Some(Err(())); }
    let payload_len = buf[3] as usize;
    if payload_len > MAX_PAYLOAD_BYTES { return Some(Err(())); }
    let total_len = FRAME_HEADER_LEN + payload_len;
    if buf.len() < total_len { return None; }
    Some(Ok(DecodedFrame {
        kind: buf[2],
        conn_epoch: u16::from_le_bytes([buf[4], buf[5]]),
        seq_id: u16::from_le_bytes([buf[6], buf[7]]),
        checksum: u64::from_le_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]),
        payload: &buf[FRAME_HEADER_LEN..total_len],
        total_len,
    }))
}

/// Complete deterministic simulation world (allocated once at init, zero heap allocs per tick).
pub struct DstWorld {
    seed: u64,
    config: DstConfig,
    prng: SplitMix64,
    clock: SimClock,
    reactor: IoReactor<SimBackend>,
    conn_epoch: u16,
    server_rx_lease: BufferLease,
    server_rx_len: usize,
    client_rx_lease: BufferLease,
    client_rx_len: usize,
    server_sock_stage: SimSocketBuf,
    client_sock_stage: SimSocketBuf,
    packets: [SimPacket; MAX_SIM_PACKETS],
    disk_ops: [SimDiskOp; MAX_SIM_DISK_OPS],
    disk: [DiskSector; MAX_SIM_MESSAGES],
    client_msgs: [ClientMsgState; MAX_SIM_MESSAGES],
    acked_count: usize,
    last_checked_ns: u64,
    report: DstReport,
}

impl DstWorld {
    pub fn new(seed: u64, config: DstConfig) -> IoResult<Box<Self>> {
        if config.target_messages == 0 || config.target_messages > MAX_SIM_MESSAGES {
            return Err(IoError::InvalidArgument);
        }
        let mut reactor = IoReactor::with_backend(
            SimBackend::new(128, true),
            ReactorConfig { ring_entries: 128, buffer_count: 96, buffer_size: 256, poison_on_release: true },
        )?;
        let (server_rx_lease, client_rx_lease) = (reactor.acquire_buffer()?, reactor.acquire_buffer()?);
        let clock = SimClock::new(100_000, 150_000);
        let init_ns = clock.now_ns();
        let world = Box::new(Self {
            seed, config, prng: SplitMix64::new(seed), clock, reactor, conn_epoch: 1,
            server_rx_lease, server_rx_len: 0, client_rx_lease, client_rx_len: 0,
            server_sock_stage: SimSocketBuf::default(), client_sock_stage: SimSocketBuf::default(),
            packets: [SimPacket::default(); MAX_SIM_PACKETS], disk_ops: [SimDiskOp::default(); MAX_SIM_DISK_OPS],
            disk: [DiskSector::default(); MAX_SIM_MESSAGES], client_msgs: [ClientMsgState::default(); MAX_SIM_MESSAGES],
            acked_count: 0, last_checked_ns: init_ns,
            report: DstReport { seed, trace_hash: FNV_OFFSET ^ seed, ..DstReport::default() },
        });
        world.check_invariants()?;
        Ok(world)
    }

    #[inline] pub fn is_complete(&self) -> bool { self.acked_count >= self.config.target_messages }
    #[inline] pub fn report(&self) -> DstReport { self.report }

    #[inline]
    fn record_trace(&mut self, code: u64, a: u64, b: u64) {
        let mut h = fnv1a_u64(self.report.trace_hash, self.clock.tick());
        h = fnv1a_u64(fnv1a_u64(fnv1a_u64(fnv1a_u64(h, self.clock.now_ns()), code), a), b);
        self.report.trace_hash = h;
    }

    /// Always-on `pre`/`post` tick invariant verification (`C-TB` Rule 6 & Rule 8).
    pub fn check_invariants(&self) -> IoResult<()> {
        vuro_inv!(self.clock.now_ns() >= self.last_checked_ns, "virtual clock regressed");
        self.reactor.check_invariants();
        let active_disk = self.disk_ops.iter().filter(|op| op.active).count();
        vuro_inv!(self.reactor.slab().leased_count() == 2 + active_disk, "buffer leak detected");

        let (mut counted_acked, mut expected) = (0usize, [0u8; MAX_PAYLOAD_BYTES]);
        for seq in 0..self.config.target_messages {
            let (exp_len, exp_csum) = expected_payload(self.seed, seq as u16, &mut expected);
            let sec = &self.disk[seq];
            if sec.committed && (sec.payload_len as usize != exp_len || sec.checksum != exp_csum || sec.payload[..exp_len] != expected[..exp_len]) {
                return Err(IoError::SimulationInvariant);
            }
            if self.client_msgs[seq].acked {
                counted_acked += 1;
                if !sec.committed { return Err(IoError::SimulationInvariant); }
            }
        }
        vuro_inv!(counted_acked == self.acked_count, "acked_count diverged");
        Ok(())
    }

    fn enqueue_packet(&mut self, dir: PacketDir, bytes: &[u8]) {
        self.report.packets_sent += 1;
        if self.prng.chance(self.config.faults.packet_drop) {
            self.report.packets_dropped += 1;
            self.record_trace(10, dir as u64, bytes.len() as u64);
            return;
        }
        let mut copy = [0u8; MAX_FRAME_BYTES];
        copy[..bytes.len()].copy_from_slice(bytes);
        if self.prng.chance(self.config.faults.bit_flip_inject) && bytes.len() > FRAME_HEADER_LEN {
            let idx = self.prng.range_inclusive(FRAME_HEADER_LEN as u64, (bytes.len() - 1) as u64) as usize;
            copy[idx] ^= 0x01;
            self.record_trace(99, idx as u64, copy[idx] as u64);
        }
        let base_lat = self.prng.range_inclusive(self.config.faults.net_latency_min_ns, self.config.faults.net_latency_max_ns);
        let reorder_extra = if self.prng.chance(self.config.faults.packet_reorder) {
            self.report.packets_reordered += 1;
            self.prng.range_inclusive(100_000, 600_000)
        } else { 0 };
        let deliver_at = self.clock.now_ns().saturating_add(base_lat).saturating_add(reorder_extra);
        if let Some(slot) = self.packets.iter_mut().find(|p| !p.active) {
            slot.active = true; slot.dir = dir; slot.conn_epoch = self.conn_epoch;
            slot.deliver_at_ns = deliver_at; slot.len = bytes.len();
            slot.data[..bytes.len()].copy_from_slice(&copy[..bytes.len()]);
        }
    }

    fn inject_connection_reset(&mut self) {
        self.conn_epoch = self.conn_epoch.wrapping_add(1).max(1);
        self.server_rx_len = 0; self.client_rx_len = 0;
        self.server_sock_stage.clear(); self.client_sock_stage.clear();
        for pkt in &mut self.packets { pkt.active = false; }
        self.report.conn_resets += 1;
        self.record_trace(20, self.conn_epoch as u64, 0);
    }

    fn inject_crash_restart(&mut self) -> IoResult<()> {
        for op in &mut self.disk_ops {
            if op.active { self.reactor.release_buffer(op.buf_lease)?; op.active = false; }
        }
        self.inject_connection_reset();
        self.report.crash_restarts += 1;
        self.record_trace(21, self.conn_epoch as u64, self.acked_count as u64);
        Ok(())
    }

    fn deliver_disk_completions(&mut self) -> IoResult<()> {
        let now = self.clock.now_ns();
        for i in 0..MAX_SIM_DISK_OPS {
            if !self.disk_ops[i].active || self.disk_ops[i].ready_at_ns > now { continue; }
            let op = self.disk_ops[i];
            self.disk_ops[i].active = false;
            let (seq, len) = (op.seq_id as usize, op.payload_len as usize);
            let slice = self.reactor.buffer_slice(op.buf_lease)?;
            if fnv1a_bytes(FNV_OFFSET ^ (op.seq_id as u64), &slice[..len]) != op.checksum {
                self.reactor.release_buffer(op.buf_lease)?;
                return Err(IoError::SimulationInvariant);
            }
            let sec = &mut self.disk[seq];
            sec.payload[..len].copy_from_slice(&slice[..len]);
            sec.payload_len = op.payload_len; sec.checksum = op.checksum; sec.committed = true;
            self.reactor.release_buffer(op.buf_lease)?;
            self.report.disk_ops_completed += 1;
            self.record_trace(30, op.seq_id as u64, op.checksum);

            let mut ack = [0u8; MAX_FRAME_BYTES];
            let n = encode_frame(&mut ack, FRAME_KIND_ACK, self.conn_epoch, op.seq_id, &[], op.checksum);
            self.enqueue_packet(PacketDir::ServerToClient, &ack[..n]);
        }
        Ok(())
    }

    fn deliver_network_packets(&mut self) -> IoResult<()> {
        let now = self.clock.now_ns();
        for i in 0..MAX_SIM_PACKETS {
            if !self.packets[i].active || self.packets[i].deliver_at_ns > now { continue; }
            let pkt = self.packets[i];
            self.packets[i].active = false;
            if pkt.conn_epoch != self.conn_epoch { continue; }
            match pkt.dir {
                PacketDir::ClientToServer => { let _ = self.server_sock_stage.push(&pkt.data[..pkt.len]); }
                PacketDir::ServerToClient => { let _ = self.client_sock_stage.push(&pkt.data[..pkt.len]); }
            }
        }
        let mut chunk = [0u8; MAX_FRAME_BYTES];
        for (is_server, code) in [(true, 1u64), (false, 2u64)] {
            let stage_len = if is_server { self.server_sock_stage.len } else { self.client_sock_stage.len };
            if stage_len == 0 { continue; }
            let max_read = if stage_len > 2 && self.prng.chance(self.config.faults.partial_io) {
                let n = self.prng.range_inclusive(1, (stage_len - 1).min(MAX_FRAME_BYTES - 1) as u64) as usize;
                self.report.partial_chunks += 1;
                self.record_trace(11, code, n as u64);
                n
            } else { MAX_FRAME_BYTES };
            let got = if is_server { self.server_sock_stage.pop_chunk(max_read, &mut chunk) } else { self.client_sock_stage.pop_chunk(max_read, &mut chunk) };
            if got > 0 {
                if is_server { self.handle_server_rx(&chunk[..got])?; } else { self.handle_client_rx(&chunk[..got])?; }
            }
        }
        Ok(())
    }

    fn handle_server_rx(&mut self, bytes: &[u8]) -> IoResult<()> {
        let rx_buf = self.reactor.buffer_slice_mut(self.server_rx_lease)?;
        if self.server_rx_len + bytes.len() > rx_buf.len() { self.server_rx_len = 0; return Ok(()); }
        rx_buf[self.server_rx_len..self.server_rx_len + bytes.len()].copy_from_slice(bytes);
        self.server_rx_len += bytes.len();

        let (mut consumed, mut parsed_count) = (0usize, 0usize);
        let mut parsed = [(0u16, 0u8, 0u64, [0u8; MAX_PAYLOAD_BYTES]); 4];
        {
            let rx_view = self.reactor.buffer_slice(self.server_rx_lease)?;
            while parsed_count < parsed.len() {
                match try_decode_frame(&rx_view[consumed..self.server_rx_len]) {
                    None => break,
                    Some(Err(())) => { self.inject_connection_reset(); return Ok(()); }
                    Some(Ok(f)) => {
                        consumed += f.total_len;
                        if f.kind != FRAME_KIND_DATA || f.conn_epoch != self.conn_epoch { continue; }
                        if fnv1a_bytes(FNV_OFFSET ^ (f.seq_id as u64), f.payload) != f.checksum {
                            return Err(IoError::SimulationInvariant);
                        }
                        let mut pl = [0u8; MAX_PAYLOAD_BYTES];
                        pl[..f.payload.len()].copy_from_slice(f.payload);
                        parsed[parsed_count] = (f.seq_id, f.payload.len() as u8, f.checksum, pl);
                        parsed_count += 1;
                    }
                }
            }
        }
        if consumed > 0 {
            let rx_buf = self.reactor.buffer_slice_mut(self.server_rx_lease)?;
            if consumed < self.server_rx_len { rx_buf.copy_within(consumed..self.server_rx_len, 0); self.server_rx_len -= consumed; }
            else { self.server_rx_len = 0; }
        }
        for &(seq_id, plen, csum, ref pl) in &parsed[..parsed_count] {
            let seq = seq_id as usize;
            if seq >= self.config.target_messages { return Err(IoError::SimulationInvariant); }
            if self.disk[seq].committed {
                if self.disk[seq].checksum != csum || self.disk[seq].payload_len != plen { return Err(IoError::SimulationInvariant); }
                let mut ack = [0u8; MAX_FRAME_BYTES];
                let n = encode_frame(&mut ack, FRAME_KIND_ACK, self.conn_epoch, seq_id, &[], csum);
                self.enqueue_packet(PacketDir::ServerToClient, &ack[..n]);
                continue;
            }
            if self.disk_ops.iter().any(|op| op.active && op.seq_id == seq_id) { continue; }
            let Some(slot_idx) = self.disk_ops.iter().position(|op| !op.active) else { continue; };
            let Ok(disk_lease) = self.reactor.acquire_buffer() else { continue; };
            self.reactor.buffer_slice_mut(disk_lease)?[..plen as usize].copy_from_slice(&pl[..plen as usize]);
            self.reactor.submit_write(seq as isize + 10, disk_lease, plen as u32, (seq as u64) * 64, seq_id as u64)?;
            let lat = self.prng.range_inclusive(self.config.faults.disk_latency_min_ns, self.config.faults.disk_latency_max_ns);
            self.disk_ops[slot_idx] = SimDiskOp {
                active: true, seq_id, payload_len: plen, checksum: csum,
                ready_at_ns: self.clock.now_ns().saturating_add(lat), buf_lease: disk_lease,
            };
            self.record_trace(40, seq_id as u64, lat);
        }
        Ok(())
    }

    fn handle_client_rx(&mut self, bytes: &[u8]) -> IoResult<()> {
        let rx_buf = self.reactor.buffer_slice_mut(self.client_rx_lease)?;
        if self.client_rx_len + bytes.len() > rx_buf.len() { self.client_rx_len = 0; return Ok(()); }
        rx_buf[self.client_rx_len..self.client_rx_len + bytes.len()].copy_from_slice(bytes);
        self.client_rx_len += bytes.len();

        let (mut consumed, mut ack_count) = (0usize, 0usize);
        let mut acks = [(0u16, 0u64); 8];
        {
            let rx_view = self.reactor.buffer_slice(self.client_rx_lease)?;
            while ack_count < acks.len() {
                match try_decode_frame(&rx_view[consumed..self.client_rx_len]) {
                    None => break,
                    Some(Err(())) => { self.inject_connection_reset(); return Ok(()); }
                    Some(Ok(f)) => {
                        if f.kind == FRAME_KIND_ACK && f.conn_epoch == self.conn_epoch {
                            acks[ack_count] = (f.seq_id, f.checksum);
                            ack_count += 1;
                        }
                        consumed += f.total_len;
                    }
                }
            }
        }
        if consumed > 0 {
            let rx_buf = self.reactor.buffer_slice_mut(self.client_rx_lease)?;
            if consumed < self.client_rx_len { rx_buf.copy_within(consumed..self.client_rx_len, 0); self.client_rx_len -= consumed; }
            else { self.client_rx_len = 0; }
        }
        let mut expected = [0u8; MAX_PAYLOAD_BYTES];
        for &(seq_id, ack_csum) in &acks[..ack_count] {
            let seq = seq_id as usize;
            if seq >= self.config.target_messages { return Err(IoError::SimulationInvariant); }
            let (_, exp_csum) = expected_payload(self.seed, seq_id, &mut expected);
            if ack_csum != exp_csum { return Err(IoError::SimulationInvariant); }
            if !self.client_msgs[seq].acked {
                self.client_msgs[seq].acked = true;
                self.acked_count += 1;
                self.record_trace(50, seq_id as u64, ack_csum);
            }
        }
        Ok(())
    }

    fn drive_client_window(&mut self) {
        let now = self.clock.now_ns();
        let (mut in_window, mut payload, mut frame) = (0usize, [0u8; MAX_PAYLOAD_BYTES], [0u8; MAX_FRAME_BYTES]);
        for seq in 0..self.config.target_messages {
            if self.client_msgs[seq].acked { continue; }
            in_window += 1;
            let st = self.client_msgs[seq];
            if !st.ever_sent || now.saturating_sub(st.sent_at_ns) >= self.config.rto_ns {
                if st.ever_sent { self.report.retransmits += 1; }
                let (len, csum) = expected_payload(self.seed, seq as u16, &mut payload);
                let flen = encode_frame(&mut frame, FRAME_KIND_DATA, self.conn_epoch, seq as u16, &payload[..len], csum);
                self.client_msgs[seq] = ClientMsgState { acked: false, sent_at_ns: now, ever_sent: true };
                self.enqueue_packet(PacketDir::ClientToServer, &frame[..flen]);
                self.record_trace(60, seq as u64, len as u64);
            }
            if in_window >= CLIENT_WINDOW { break; }
        }
    }

    /// Executes a single deterministic simulation tick with pre/post invariant checks (0 heap allocs).
    pub fn step_tick(&mut self) -> IoResult<()> {
        self.check_invariants()?;
        self.report.invariants_checked += 1;
        self.last_checked_ns = self.clock.advance(&mut self.prng);

        if self.clock.tick() < (self.config.max_ticks * 4) / 5 {
            if self.prng.chance(self.config.faults.crash_restart) { self.inject_crash_restart()?; }
            else if self.prng.chance(self.config.faults.conn_reset) { self.inject_connection_reset(); }
        }
        self.deliver_disk_completions()?;
        self.deliver_network_packets()?;
        let _ = self.reactor.tick(0, 0, &mut |_| {})?;
        if !self.is_complete() { self.drive_client_window(); }

        self.report.ticks_executed = self.clock.tick();
        self.report.final_clock_ns = self.clock.now_ns();
        self.report.messages_committed = self.acked_count;
        self.check_invariants()?;
        self.report.invariants_checked += 1;
        Ok(())
    }

    pub fn run_to_completion(&mut self) -> IoResult<DstReport> {
        while !self.is_complete() && self.clock.tick() < self.config.max_ticks { self.step_tick()?; }
        if !self.is_complete() { return Err(IoError::SimulationInvariant); }
        for op in &mut self.disk_ops {
            if op.active { self.reactor.release_buffer(op.buf_lease)?; op.active = false; }
        }
        let mut state_h = FNV_OFFSET ^ self.seed;
        for seq in 0..self.config.target_messages {
            let sec = &self.disk[seq];
            vuro_inv!(sec.committed && self.client_msgs[seq].acked, "missing durable commit");
            state_h = fnv1a_bytes(fnv1a_u64(state_h, sec.checksum), &sec.payload[..sec.payload_len as usize]);
        }
        self.report.state_hash = fnv1a_u64(fnv1a_u64(state_h, self.report.ticks_executed), self.report.final_clock_ns);
        Ok(self.report)
    }
}

pub struct DstRunner;

impl DstRunner {
    pub fn run_seed(seed: u64, config: DstConfig) -> IoResult<DstReport> {
        DstWorld::new(seed, config)?.run_to_completion()
    }

    pub fn verify_deterministic_replay(seed: u64, config: DstConfig) -> IoResult<DstReport> {
        let (a, b) = (Self::run_seed(seed, config)?, Self::run_seed(seed, config)?);
        vuro_post!(a == b, "DST replay diverged for seed {seed}");
        Ok(a)
    }

    pub fn run_stress_suite(base_seed: u64, num_seeds: usize, target_messages: usize) -> IoResult<StressSummary> {
        let mut s = StressSummary { combined_digest: FNV_OFFSET ^ base_seed, ..StressSummary::default() };
        for i in 0..num_seeds {
            let seed = base_seed.wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let cfg = DstConfig { target_messages, max_ticks: 12_000, rto_ns: 2_500_000, faults: FaultConfig::randomized_from_seed(seed) };
            let rep = Self::run_seed(seed, cfg)?;
            vuro_post!(rep.messages_committed == target_messages, "seed {seed} lost data");
            s.seeds_run += 1;
            s.total_ticks += rep.ticks_executed;
            s.total_messages_committed += rep.messages_committed as u64;
            s.total_packets_dropped += rep.packets_dropped;
            s.total_packets_reordered += rep.packets_reordered;
            s.total_partial_chunks += rep.partial_chunks;
            s.total_conn_resets += rep.conn_resets;
            s.total_crash_restarts += rep.crash_restarts;
            s.total_disk_ops += rep.disk_ops_completed;
            s.total_invariants_checked += rep.invariants_checked;
            s.combined_digest = fnv1a_u64(s.combined_digest, rep.trace_hash ^ rep.state_hash);
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_and_sim_clock_are_deterministic_and_monotonic() {
        let (mut a, mut b) = (SplitMix64::new(0xDEAD_BEEF_1234_5678), SplitMix64::new(0xDEAD_BEEF_1234_5678));
        let (mut clk_a, mut clk_b) = (SimClock::new(100_000, 50_000), SimClock::new(100_000, 50_000));
        let mut prev = clk_a.now_ns();
        for _ in 0..1000 {
            let (ta, tb) = (clk_a.advance(&mut a), clk_b.advance(&mut b));
            assert_eq!(ta, tb);
            assert!(ta >= prev);
            prev = ta;
        }
    }

    #[test]
    fn dst_bit_exact_replay_across_independent_runs() {
        for &seed in &[1u64, 42, 2026_1208, 0xCAFE_BABE_DEAD_BEEF] {
            let cfg = DstConfig { target_messages: 32, max_ticks: 12_000, rto_ns: 2_500_000, faults: FaultConfig::randomized_from_seed(seed) };
            let rep = DstRunner::verify_deterministic_replay(seed, cfg).unwrap();
            assert_eq!(rep.messages_committed, 32);
            assert!(rep.trace_hash != 0 && rep.state_hash != 0);
        }
    }

    #[test]
    fn dst_oracle_catches_injected_bit_flip_corruption_fail_fast() {
        let mut cfg = DstConfig::default();
        cfg.faults.bit_flip_inject = Ratio::per_mille(500);
        assert_eq!(DstRunner::run_seed(777, cfg), Err(IoError::SimulationInvariant));
    }
}
