//! Deterministic Simulation Testing (DST) Virtual Network Oracle (`DstNetworkOracle`, `PLT-019`).
//! SPDX-License-Identifier: Apache-2.0

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};
use std::fmt::Write as _;
use vuro_host_abi_v2::crc32_ieee;

use crate::crypto::{SHA256_LEN, Sha256};
use crate::tls13_stream::Tls13Stream;
use crate::{NetTlsError, NetTlsResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DstSeed(pub u64);

#[derive(Clone)]
struct SplitMix64 { state: u64 }

impl SplitMix64 {
    const fn new(seed: u64) -> Self { Self { state: seed } }
    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for c in out.chunks_mut(8) { let w = self.next_u64().to_le_bytes(); c.copy_from_slice(&w[..c.len()]); }
    }
    #[inline] fn range_u64(&mut self, lo: u64, hi: u64) -> u64 { if hi <= lo { lo } else { lo + (self.next_u64() % (hi - lo + 1)) } }
    #[inline] fn hit_ppm(&mut self, ppm: u32) -> bool { ppm > 0 && (ppm >= 1_000_000 || (self.next_u64() % 1_000_000) < ppm as u64) }
}

#[derive(Debug, Clone, Copy)]
pub struct DstFaultProfile {
    pub min_latency_ns: u64,
    pub max_latency_ns: u64,
    pub reorder_extra_jitter_ns: u64,
    pub max_fragment_bytes: usize,
    pub reorder_ppm: u32,
    pub drop_ppm: u32,
    pub retransmit_timeout_ns: u64,
}

impl Default for DstFaultProfile {
    fn default() -> Self {
        Self {
            min_latency_ns: 100_000, max_latency_ns: 1_500_000, reorder_extra_jitter_ns: 3_000_000,
            max_fragment_bytes: 73, reorder_ppm: 180_000, drop_ppm: 60_000, retransmit_timeout_ns: 6_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DstRunReport {
    pub seed: u64, pub peer_count: usize, pub virtual_elapsed_ns: u64,
    pub packets_sent: u64, pub packets_fragmented: u64, pub packets_reordered: u64,
    pub packets_dropped: u64, pub packets_retransmitted: u64,
    pub tls_sessions_established: usize, pub application_bytes_verified: u64,
    pub trace_sha256: [u8; SHA256_LEN],
}

impl DstRunReport {
    pub fn trace_sha256_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in &self.trace_sha256 { let _ = write!(s, "{b:02x}"); }
        s
    }
}

pub struct DstVirtualPeer {
    pub peer_id: u16, pub partner_id: u16, tls: Tls13Stream,
    tx_unacked: Vec<u8>, snd_una: u64, snd_nxt: u64, last_tx_ns: u64, rcv_nxt: u64,
    ooo_segments: BTreeMap<u64, Vec<u8>>, app_messages_sent: u32,
    app_bytes_received: Vec<u8>, expected_rx_bytes: Vec<u8>,
}

#[derive(Clone)]
struct VirtualPacket {
    deliver_at_ns: u64, uid: u64, src: u16, dst: u16, is_ack: bool,
    stream_offset: u64, ack_up_to: u64, payload: Vec<u8>, crc32: u32,
}

impl PartialEq for VirtualPacket { fn eq(&self, o: &Self) -> bool { self.deliver_at_ns == o.deliver_at_ns && self.uid == o.uid } }
impl Eq for VirtualPacket {}
impl PartialOrd for VirtualPacket { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for VirtualPacket {
    fn cmp(&self, o: &Self) -> Ordering { o.deliver_at_ns.cmp(&self.deliver_at_ns).then_with(|| o.uid.cmp(&self.uid)) }
}

pub struct DstNetworkOracle {
    seed: DstSeed, rng: SplitMix64, profile: DstFaultProfile, virtual_now_ns: u64, next_uid: u64,
    in_flight: BinaryHeap<VirtualPacket>, peers: Vec<DstVirtualPeer>, trace: Sha256,
    packets_sent: u64, packets_fragmented: u64, packets_reordered: u64, packets_dropped: u64, packets_retransmitted: u64,
}

impl DstNetworkOracle {
    pub fn new(seed: DstSeed, peer_count: usize, profile: DstFaultProfile) -> NetTlsResult<Self> {
        if peer_count < 2 || peer_count % 2 != 0 || peer_count > 4096 || profile.max_fragment_bytes == 0 {
            return Err(NetTlsError::InvalidArgument("DST peer_count must be even in 2..=4096 and max_fragment_bytes >= 1"));
        }
        let mut rng = SplitMix64::new(seed.0);
        let mut trace = Sha256::new();
        trace.update(b"VURO-PLT019-DST-TRACE-V1");
        trace.update(&seed.0.to_le_bytes()); trace.update(&(peer_count as u32).to_le_bytes());

        let mut peers = Vec::with_capacity(peer_count);
        for pair in 0..(peer_count / 2) {
            let (cid, sid) = ((pair * 2) as u16, (pair * 2 + 1) as u16);
            let (mut c_sk, mut c_rnd, mut s_sk, mut s_rnd) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
            rng.fill_bytes(&mut c_sk); rng.fill_bytes(&mut c_rnd);
            rng.fill_bytes(&mut s_sk); rng.fill_bytes(&mut s_rnd);
            let ctls = Tls13Stream::new_client_deterministic(format!("peer-{sid}.dst.vurolang.example"), c_sk, c_rnd, None)?;
            let stls = Tls13Stream::new_server_deterministic(s_sk, s_rnd, None);
            for (id, partner, tls) in [(cid, sid, ctls), (sid, cid, stls)] {
                peers.push(DstVirtualPeer {
                    peer_id: id, partner_id: partner, tls, tx_unacked: Vec::new(), snd_una: 0, snd_nxt: 0,
                    last_tx_ns: 0, rcv_nxt: 0, ooo_segments: BTreeMap::new(), app_messages_sent: 0,
                    app_bytes_received: Vec::new(), expected_rx_bytes: Vec::new(),
                });
            }
        }
        Ok(Self {
            seed, rng, profile, virtual_now_ns: 0, next_uid: 1, in_flight: BinaryHeap::new(), peers, trace,
            packets_sent: 0, packets_fragmented: 0, packets_reordered: 0, packets_dropped: 0, packets_retransmitted: 0,
        })
    }

    pub fn run_to_completion(mut self, messages_per_peer: u32) -> NetTlsResult<DstRunReport> {
        let n = self.peers.len();
        for idx in 0..n {
            let (src, dst) = (self.peers[idx].peer_id, self.peers[idx].partner_id as usize);
            let mut exp = Vec::new();
            for m in 0..messages_per_peer { exp.extend_from_slice(format!("DST-TLS13[{src}->{dst}#msg={m}:seed={}]|", self.seed.0).as_bytes()); }
            self.peers[dst].expected_rx_bytes = exp;
        }
        for idx in 0..n { self.flush_tls(idx)?; }

        let mut steps = 0u64;
        while !self.all_done(messages_per_peer) {
            steps += 1;
            if steps > 2_000_000 { return Err(NetTlsError::QuotaOrCapacityExceeded("DST step bound exceeded")); }
            let next_rto = self.virtual_now_ns.saturating_add(self.profile.retransmit_timeout_ns);
            if let Some(top) = self.in_flight.peek() {
                if top.deliver_at_ns <= next_rto {
                    let pkt = self.in_flight.pop().unwrap();
                    self.virtual_now_ns = self.virtual_now_ns.max(pkt.deliver_at_ns);
                    self.deliver(pkt, messages_per_peer)?;
                    continue;
                }
            }
            self.virtual_now_ns = next_rto;
            let mut any = false;
            for idx in 0..n {
                if !self.peers[idx].tx_unacked.is_empty() && self.virtual_now_ns.saturating_sub(self.peers[idx].last_tx_ns) >= self.profile.retransmit_timeout_ns {
                    self.retransmit(idx); any = true;
                }
            }
            if !any && self.in_flight.is_empty() { break; }
        }

        let mut total_bytes = 0u64;
        for p in &self.peers {
            if !p.tls.is_established() || p.app_bytes_received != p.expected_rx_bytes {
                return Err(NetTlsError::InvalidArgument("DST TLS 1.3 session verification failed"));
            }
            total_bytes += p.app_bytes_received.len() as u64;
            self.trace.update(&p.peer_id.to_le_bytes()); self.trace.update(&p.app_bytes_received);
        }
        for v in [self.virtual_now_ns, self.packets_sent, self.packets_dropped, self.packets_reordered, self.packets_retransmitted] {
            self.trace.update(&v.to_le_bytes());
        }
        Ok(DstRunReport {
            seed: self.seed.0, peer_count: n, virtual_elapsed_ns: self.virtual_now_ns,
            packets_sent: self.packets_sent, packets_fragmented: self.packets_fragmented,
            packets_reordered: self.packets_reordered, packets_dropped: self.packets_dropped,
            packets_retransmitted: self.packets_retransmitted, tls_sessions_established: n / 2,
            application_bytes_verified: total_bytes, trace_sha256: self.trace.finalize(),
        })
    }

    fn all_done(&self, msgs: u32) -> bool {
        self.peers.iter().all(|p| p.tls.is_established() && p.app_messages_sent == msgs && p.app_bytes_received.len() == p.expected_rx_bytes.len())
    }

    fn flush_tls(&mut self, idx: usize) -> NetTlsResult<()> {
        let wire = self.peers[idx].tls.drain_tx_wire(usize::MAX);
        if wire.is_empty() { return Ok(()); }
        let (max_frag, mut cur, mut frags) = (self.profile.max_fragment_bytes.max(1), 0usize, 0u64);
        while cur < wire.len() {
            let take = self.rng.range_u64(1, (wire.len() - cur).min(max_frag) as u64) as usize;
            let (seg, off) = (wire[cur..cur + take].to_vec(), self.peers[idx].snd_nxt);
            self.peers[idx].tx_unacked.extend_from_slice(&seg);
            self.peers[idx].snd_nxt += take as u64;
            self.peers[idx].last_tx_ns = self.virtual_now_ns;
            let (src, dst, ack) = (self.peers[idx].peer_id, self.peers[idx].partner_id, self.peers[idx].rcv_nxt);
            self.enqueue(src, dst, false, off, ack, seg, false);
            cur += take; frags += 1;
        }
        if frags > 1 { self.packets_fragmented += frags; }
        Ok(())
    }

    fn retransmit(&mut self, idx: usize) {
        let unacked = self.peers[idx].tx_unacked.clone();
        if unacked.is_empty() { return; }
        self.peers[idx].last_tx_ns = self.virtual_now_ns;
        let (max_frag, base, src, dst, ack) = (
            self.profile.max_fragment_bytes.max(1), self.peers[idx].snd_una,
            self.peers[idx].peer_id, self.peers[idx].partner_id, self.peers[idx].rcv_nxt,
        );
        for (i, chunk) in unacked.chunks(max_frag).enumerate() {
            self.packets_retransmitted += 1;
            self.enqueue(src, dst, false, base + (i * max_frag) as u64, ack, chunk.to_vec(), true);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue(&mut self, src: u16, dst: u16, is_ack: bool, off: u64, ack: u64, payload: Vec<u8>, is_retx: bool) {
        let uid = self.next_uid; self.next_uid += 1; self.packets_sent += 1;
        if !is_ack && !is_retx && self.rng.hit_ppm(self.profile.drop_ppm) {
            self.packets_dropped += 1;
            self.trace.update(&[0xD0]); self.trace.update(&uid.to_le_bytes()); self.trace.update(&off.to_le_bytes());
            return;
        }
        let mut delay = self.rng.range_u64(self.profile.min_latency_ns, self.profile.max_latency_ns);
        if !is_ack && self.rng.hit_ppm(self.profile.reorder_ppm) {
            delay = delay.saturating_add(self.rng.range_u64(1, self.profile.reorder_extra_jitter_ns.max(1)));
            self.packets_reordered += 1;
            self.trace.update(&[0xE0]); self.trace.update(&uid.to_le_bytes());
        }
        let (at_ns, crc) = (self.virtual_now_ns.saturating_add(delay), crc32_ieee(&payload));
        self.trace.update(&[0xA0]); self.trace.update(&uid.to_le_bytes());
        self.trace.update(&at_ns.to_le_bytes()); self.trace.update(&crc.to_le_bytes());
        self.in_flight.push(VirtualPacket { deliver_at_ns: at_ns, uid, src, dst, is_ack, stream_offset: off, ack_up_to: ack, payload, crc32: crc });
    }

    fn deliver(&mut self, pkt: VirtualPacket, msgs: u32) -> NetTlsResult<()> {
        if crc32_ieee(&pkt.payload) != pkt.crc32 { return Err(NetTlsError::InvalidArgument("DST packet CRC-32 mismatch")); }
        let di = pkt.dst as usize;
        self.trace.update(&[0xB0]); self.trace.update(&pkt.uid.to_le_bytes()); self.trace.update(&self.virtual_now_ns.to_le_bytes());

        if pkt.ack_up_to > self.peers[di].snd_una {
            let drain = ((pkt.ack_up_to - self.peers[di].snd_una) as usize).min(self.peers[di].tx_unacked.len());
            self.peers[di].tx_unacked.drain(..drain);
            self.peers[di].snd_una += drain as u64;
        }
        if !pkt.is_ack && !pkt.payload.is_empty() {
            let rcv_nxt = self.peers[di].rcv_nxt;
            if pkt.stream_offset + pkt.payload.len() as u64 > rcv_nxt {
                let trim = rcv_nxt.saturating_sub(pkt.stream_offset) as usize;
                let slice = pkt.payload[trim..].to_vec();
                self.peers[di].ooo_segments.entry(pkt.stream_offset + trim as u64)
                    .and_modify(|e| { if slice.len() > e.len() { *e = slice.clone(); } })
                    .or_insert(slice);
            }
            let mut contig = Vec::new();
            while let Some((&fo, _)) = self.peers[di].ooo_segments.iter().next() {
                let cur = self.peers[di].rcv_nxt;
                if fo > cur { break; }
                let seg = self.peers[di].ooo_segments.remove(&fo).unwrap();
                let end = fo + seg.len() as u64;
                if end > cur { contig.extend_from_slice(&seg[(cur - fo) as usize..]); self.peers[di].rcv_nxt = end; }
            }
            if !contig.is_empty() {
                self.peers[di].tls.feed_rx_wire(&contig)?;
                let pt = self.peers[di].tls.drain_all_plaintext();
                if !pt.is_empty() { self.peers[di].app_bytes_received.extend_from_slice(&pt); }
            }
            let ack_val = self.peers[di].rcv_nxt;
            self.enqueue(pkt.dst, pkt.src, true, 0, ack_val, Vec::new(), false);
        }

        let peer = &mut self.peers[di];
        if peer.tls.is_established() && peer.app_messages_sent < msgs {
            let (src, dst) = (peer.peer_id, peer.partner_id);
            while peer.app_messages_sent < msgs {
                let m = peer.app_messages_sent;
                peer.tls.write_plaintext(format!("DST-TLS13[{src}->{dst}#msg={m}:seed={}]|", self.seed.0).as_bytes())?;
                peer.app_messages_sent += 1;
            }
        }
        self.flush_tls(di)
    }
}
