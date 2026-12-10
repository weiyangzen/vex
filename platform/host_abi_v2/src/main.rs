//! `vuro-shm-bench` — Multi-process `fork()` zero-syscall `MAP_SHARED` IPC benchmark & IDL emitter.

use std::{env, fs};
use std::hint::spin_loop;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use vuro_host_abi_v2::{
    child_exit_now, compute_ring_layout, fork_process, wait_for_child, ExternalBufferLeaseV2,
    ForkOutcome, FrameStreamDigest, HostInterfaceSpec, RingConfig, RingError, RingMode, ShmRegion,
    ShmRing, SlabError, VURO_CAP_BUF_ALL, VURO_CAP_BUF_READ, VURO_CAP_BUF_WRITE, VURO_CAP_RING_DEFAULT,
    VURO_CAP_RING_RECV, VURO_CAP_RING_SEND, VURO_CAP_SLAB_ALLOC,
};

const MSG_INLINE_SCALAR: u32 = 0x1001;
const MSG_SLAB_VECTOR: u32 = 0x2002;
const SYNC_OFFSET: usize = 0;
const LEASE_CTRL_OFFSET: usize = 64;
const LEASE_DATA_OFFSET: usize = 128;
const LEASE_DATA_CAP: u64 = 128;
const RING_OFFSET: usize = 256;

#[repr(C, align(64))]
struct BenchSharedSync {
    ready_workers: AtomicU32,
    start_gate: AtomicU32,
    child_ordered_digest: AtomicU64,
    child_xor_digest: AtomicU64,
    child_frames_sent: AtomicU64,
    _pad: [u64; 3],
}

const _: () = { assert!(std::mem::size_of::<BenchSharedSync>() == 64); };

struct CliArgs {
    frames: u64,
    capacity: u32,
    mode: RingMode,
    producers: u32,
    enable_crc32: bool,
    file_path: Option<String>,
    emit_c11_idl: Option<String>,
}

fn parse_cli() -> Result<CliArgs, String> {
    let mut args = CliArgs {
        frames: 100_000, capacity: 4096, mode: RingMode::Spsc, producers: 1,
        enable_crc32: false, file_path: None, emit_c11_idl: None,
    };
    let raw: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--frames" => { i += 1; args.frames = raw.get(i).ok_or("missing --frames")?.parse().map_err(|_| "bad --frames")?; }
            "--capacity" => { i += 1; args.capacity = raw.get(i).ok_or("missing --capacity")?.parse().map_err(|_| "bad --capacity")?; }
            "--mode" => {
                i += 1;
                args.mode = match raw.get(i).map(String::as_str) {
                    Some("spsc") => RingMode::Spsc, Some("mpsc") => RingMode::Mpsc,
                    _ => return Err("--mode expects spsc|mpsc".into()),
                };
            }
            "--producers" => { i += 1; args.producers = raw.get(i).ok_or("missing --producers")?.parse().map_err(|_| "bad --producers")?; }
            "--crc32" => args.enable_crc32 = true,
            "--file" => { i += 1; args.file_path = Some(raw.get(i).ok_or("missing --file")?.clone()); }
            "--emit-c11-idl" => { i += 1; args.emit_c11_idl = Some(raw.get(i).ok_or("missing --emit-c11-idl")?.clone()); }
            "--help" | "-h" => {
                println!("Usage: vuro-shm-bench [--frames N] [--capacity POW2] [--mode spsc|mpsc] [--producers K] [--crc32] [--file PATH] [--emit-c11-idl OUT.h]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if args.frames == 0 || args.producers == 0 { return Err("--frames and --producers must be >= 1".into()); }
    if args.mode == RingMode::Spsc && args.producers != 1 { return Err("SPSC requires --producers 1".into()); }
    if args.frames % (args.producers as u64) != 0 { return Err("--frames must be divisible by --producers".into()); }
    Ok(args)
}

fn emit_sample_c11_idl(out_path: &str) -> Result<(), String> {
    let wit_src = "interface telemetry-stream { push-batch: func(channel: u32, payload: list<u8>, tag: string) -> u64; sync-shared-counter: func(sab: shared-buffer, slot: u32) -> u32; }";
    let spec = HostInterfaceSpec::parse_wit(wit_src).map_err(|e| format!("IDL error: {e:?}"))?;
    fs::write(out_path, spec.emit_c11_header()).map_err(|e| format!("write {out_path}: {e}"))
}

#[inline]
fn fill_inline_payload(dst: &mut [u8], producer_id: u32, seq: u64) {
    let metric = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (producer_id as u64);
    dst[0..4].copy_from_slice(&producer_id.to_le_bytes());
    dst[4..12].copy_from_slice(&seq.to_le_bytes());
    dst[12..20].copy_from_slice(&metric.to_le_bytes());
}

#[inline]
fn fill_slab_payload(dst: &mut [u8], producer_id: u32, seq: u64) {
    fill_inline_payload(&mut dst[0..20], producer_id, seq);
    for (idx, chunk) in dst[20..48].chunks_exact_mut(4).enumerate() {
        let word = (seq as u32).wrapping_add((idx as u32).wrapping_mul(0x045D_9F3B)) ^ producer_id;
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

fn run_child_producer(shm: &ShmRegion, producer_id: u32, frames_per_producer: u64) -> ! {
    let Ok(p) = shm.validate_range(SYNC_OFFSET, 64, 64) else { child_exit_now(10); };
    let sync = unsafe { &*(p as *const BenchSharedSync) };
    let Ok(ring) = ShmRing::attach_in_shm(shm, RING_OFFSET, VURO_CAP_RING_SEND | VURO_CAP_SLAB_ALLOC) else { child_exit_now(11); };

    sync.ready_workers.fetch_add(1, Ordering::Release);
    while sync.start_gate.load(Ordering::Acquire) == 0 { spin_loop(); }

    let (mut ordered_digest, mut xor_acc) = (FrameStreamDigest::new(), 0u64);
    for seq in 0..frames_per_producer {
        if (seq & 7) != 7 {
            let mut wire = [0u8; 20];
            fill_inline_payload(&mut wire, producer_id, seq);
            loop {
                match ring.try_send(MSG_INLINE_SCALAR, &wire) {
                    Ok(()) => break,
                    Err(RingError::RingFull) => spin_loop(),
                    Err(_) => child_exit_now(12),
                }
            }
            ordered_digest.record_frame(seq, MSG_INLINE_SCALAR, &wire);
            xor_acc ^= FrameStreamDigest::frame_token(producer_id, seq, MSG_INLINE_SCALAR, &wire);
        } else {
            let mut expected = [0u8; 48];
            fill_slab_payload(&mut expected, producer_id, seq);
            loop {
                match ring.try_send_zero_copy_with(MSG_SLAB_VECTOR, 48, |dst| fill_slab_payload(dst, producer_id, seq)) {
                    Ok(()) => break,
                    Err(RingError::RingFull) | Err(RingError::Slab(SlabError::SlabExhausted)) => spin_loop(),
                    Err(_) => child_exit_now(13),
                }
            }
            ordered_digest.record_frame(seq, MSG_SLAB_VECTOR, &expected);
            xor_acc ^= FrameStreamDigest::frame_token(producer_id, seq, MSG_SLAB_VECTOR, &expected);
        }
    }

    if producer_id == 0 {
        let fin = ordered_digest.finish();
        sync.child_ordered_digest.store(fin, Ordering::Release);
        if let Ok(lease) = ExternalBufferLeaseV2::attach(shm, LEASE_CTRL_OFFSET, VURO_CAP_BUF_WRITE) {
            if let Ok(mut guard) = lease.acquire_write() {
                if let Ok(buf) = guard.as_mut_slice() {
                    buf[0..8].copy_from_slice(&frames_per_producer.to_le_bytes());
                    buf[8..16].copy_from_slice(&fin.to_le_bytes());
                }
            }
        }
    }
    sync.child_xor_digest.fetch_xor(xor_acc, Ordering::AcqRel);
    sync.child_frames_sent.fetch_add(frames_per_producer, Ordering::AcqRel);
    child_exit_now(0);
}

fn run_bench(args: &CliArgs) -> Result<(), String> {
    let slab_slots = (args.capacity * 2).max(64);
    let layout = compute_ring_layout(args.capacity, slab_slots, 128).map_err(|e| format!("layout: {e:?}"))?;
    let total_shm = RING_OFFSET + layout.total_bytes;
    let shm = match args.file_path {
        Some(ref path) => ShmRegion::open_file(path, total_shm, true, true).map_err(|e| format!("file shm: {e}"))?,
        None => ShmRegion::new_anonymous(total_shm).map_err(|e| format!("anon shm: {e}"))?,
    };

    let sync_ptr = shm.validate_range(SYNC_OFFSET, 64, 64).map_err(|e| e.to_string())? as *mut BenchSharedSync;
    let sync = unsafe { std::ptr::write_bytes(sync_ptr, 0, 1); &*sync_ptr };
    let lease = ExternalBufferLeaseV2::init_attached(&shm, LEASE_CTRL_OFFSET, LEASE_DATA_OFFSET, LEASE_DATA_CAP, VURO_CAP_BUF_ALL)
        .map_err(|e| format!("lease init: {e:?}"))?;
    let cfg = RingConfig {
        mode: args.mode, ring_capacity: args.capacity, slab_slot_count: slab_slots,
        slab_slot_size: 128, enable_crc32: args.enable_crc32, capabilities: VURO_CAP_RING_DEFAULT,
    };
    let _ = ShmRing::init_in_shm(&shm, RING_OFFSET, cfg).map_err(|e| format!("ring init: {e:?}"))?;
    let consumer = ShmRing::attach_in_shm(&shm, RING_OFFSET, VURO_CAP_RING_RECV).map_err(|e| format!("attach: {e:?}"))?;

    let frames_per_prod = args.frames / (args.producers as u64);
    let mut child_pids = Vec::with_capacity(args.producers as usize);
    for prod_id in 0..args.producers {
        match unsafe { fork_process() }.map_err(|e| e.to_string())? {
            ForkOutcome::Child => run_child_producer(&shm, prod_id, frames_per_prod),
            ForkOutcome::Parent { child_pid } => child_pids.push(child_pid),
        }
    }

    while sync.ready_workers.load(Ordering::Acquire) < args.producers { spin_loop(); }
    let t0 = Instant::now();
    sync.start_gate.store(1, Ordering::Release);

    let (mut parent_ordered, mut parent_xor, mut slab_frames) = (FrameStreamDigest::new(), 0u64, 0u64);
    for idx in 0..args.frames {
        let frame = loop {
            match consumer.try_recv_zero_copy() {
                Ok(f) => break f,
                Err(RingError::RingEmpty) => spin_loop(),
                Err(e) => return Err(format!("recv error at {idx}: {e:?}")),
            }
        };
        let b = frame.as_bytes();
        if b.len() < 20 { return Err(format!("truncated frame len {}", b.len())); }
        let prod_id = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let local_seq = u64::from_le_bytes(b[4..12].try_into().unwrap());
        if frame.is_zero_copy_slab() { slab_frames += 1; }
        parent_ordered.record_frame(idx, frame.msg_type(), b);
        parent_xor ^= FrameStreamDigest::frame_token(prod_id, local_seq, frame.msg_type(), b);
    }
    let elapsed = t0.elapsed();

    for pid in child_pids {
        let code = wait_for_child(pid).map_err(|e| e.to_string())?;
        if code != 0 { return Err(format!("child {pid} exited with {code}")); }
    }
    if sync.child_frames_sent.load(Ordering::Acquire) != args.frames { return Err("frame count mismatch".into()); }
    if parent_xor != sync.child_xor_digest.load(Ordering::Acquire) { return Err("XOR checksum parity mismatch".into()); }
    if args.mode == RingMode::Spsc {
        let p_ord = parent_ordered.finish();
        if p_ord != sync.child_ordered_digest.load(Ordering::Acquire) { return Err("ordered checksum parity mismatch".into()); }
        let rlease = ExternalBufferLeaseV2::attach(&shm, LEASE_CTRL_OFFSET, VURO_CAP_BUF_READ).map_err(|e| format!("{e:?}"))?;
        let guard = rlease.acquire_read().map_err(|e| format!("{e:?}"))?;
        let att = guard.as_slice().map_err(|e| format!("{e:?}"))?;
        if u64::from_le_bytes(att[0..8].try_into().unwrap()) != args.frames
            || u64::from_le_bytes(att[8..16].try_into().unwrap()) != p_ord
            || lease.epoch() != 0
        {
            return Err("ExternalBufferLeaseV2 attestation mismatch".into());
        }
    }

    let secs = elapsed.as_secs_f64().max(1e-9);
    let mmsgs = (args.frames as f64) / secs / 1_000_000.0;
    let backing = if args.file_path.is_some() { "MAP_SHARED(file)" } else { "MAP_SHARED|MAP_ANON" };
    let mode_s = if args.mode == RingMode::Spsc { "SPSC" } else { "MPSC" };
    println!(
        "vuro-shm-bench PASS: mode={mode_s} producers={} backing={backing} frames={} slab_frames={slab_frames} crc32={} checksum={parent_xor:#018x} elapsed_ms={:.2} throughput={mmsgs:.3} millions of msgs/sec ({mmsgs:.3}M msgs/sec)",
        args.producers, args.frames, args.enable_crc32, secs * 1000.0
    );
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_cli() { Ok(a) => a, Err(e) => { eprintln!("vuro-shm-bench error: {e}"); return ExitCode::from(2); } };
    if let Some(ref out_h) = args.emit_c11_idl {
        return match emit_sample_c11_idl(out_h) {
            Ok(()) => { println!("vuro-shm-bench emitted C11 IDL boundary header: {out_h}"); ExitCode::SUCCESS }
            Err(e) => { eprintln!("vuro-shm-bench emit error: {e}"); ExitCode::from(1) }
        };
    }
    match run_bench(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => { eprintln!("vuro-shm-bench FAIL: {e}"); ExitCode::from(1) }
    }
}
