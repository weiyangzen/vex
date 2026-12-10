//! VURO Zero-Copy Completion Async Runtime (`vuro-io-runtime`) & Deterministic
//! Simulation Testing (DST) Oracle Harness.
//!
//! Built on `vuro-pal` (`io_uring`/`kqueue`/`IOCP`) and `vuro-runtime-mem` (64B
//! cache-line aligned `Arena` slabs), following TigerBeetle `C-TB` static
//! allocation and VOPR DST principles.

pub mod c_abi;
pub mod dst;
pub mod ring;
pub mod tcp;

use std::fmt;

use vuro_pal::PalError;
use vuro_runtime_mem::MemError;

/// Cache-line alignment enforced on every pre-allocated I/O buffer (64 bytes).
pub const IO_BUFFER_ALIGN: usize = vuro_runtime_mem::CACHE_LINE_ALIGN;

/// Maximum bounded capacity for fixed buffer slabs and in-flight op pools.
pub const MAX_POOL_SLOTS: usize = 256;

/// Always-on precondition contract check (retained in release builds per TigerStyle).
#[macro_export]
macro_rules! vuro_pre {
    ($cond:expr $(, $($arg:tt)+)?) => {{
        if !($cond) { panic!("VURO precondition failed: {}", format_args!($($($arg)+)?)); }
    }};
}

/// Always-on postcondition contract check (retained in release builds per TigerStyle).
#[macro_export]
macro_rules! vuro_post {
    ($cond:expr $(, $($arg:tt)+)?) => {{
        if !($cond) { panic!("VURO postcondition failed: {}", format_args!($($($arg)+)?)); }
    }};
}

/// Always-on runtime invariant check (retained in release builds per TigerStyle).
#[macro_export]
macro_rules! vuro_inv {
    ($cond:expr $(, $($arg:tt)+)?) => {{
        if !($cond) { panic!("VURO invariant violated: {}", format_args!($($($arg)+)?)); }
    }};
}

/// Lifecycle phase of a statically frozen runtime subsystem (`C-TB` Rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticPhase { Init, Static, Deinit }

/// Unified error type for `vuro-io-runtime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    InvalidArgument,
    BufferPoolExhausted,
    OpPoolExhausted,
    CompletionQueueFull,
    InvalidBufferLease,
    FrozenAllocatorViolation,
    Pal(PalError),
    Mem(MemError),
    Os(i32),
    Protocol,
    ConnectionPoolFull,
    SimulationInvariant,
}

pub type IoResult<T> = Result<T, IoError>;

impl From<PalError> for IoError { fn from(err: PalError) -> Self { IoError::Pal(err) } }
impl From<MemError> for IoError { fn from(err: MemError) -> Self { IoError::Mem(err) } }

impl IoError {
    pub const fn to_neg_code(self) -> i32 {
        match self {
            IoError::InvalidArgument | IoError::Pal(PalError::InvalidArgument) => -22,
            IoError::BufferPoolExhausted | IoError::OpPoolExhausted | IoError::ConnectionPoolFull | IoError::Pal(PalError::QueueFull) => -11,
            IoError::CompletionQueueFull => -105,
            IoError::InvalidBufferLease => -9,
            IoError::FrozenAllocatorViolation => -1,
            IoError::Pal(PalError::OutOfMemory) | IoError::Mem(MemError::OutOfMemory) => -12,
            IoError::Pal(PalError::Unsupported) => -38,
            IoError::Pal(PalError::Os(e)) | IoError::Os(e) => if e > 0 { -e } else { -5 },
            IoError::Mem(_) => -14,
            IoError::Protocol => -71,
            IoError::SimulationInvariant => -131,
        }
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IoError::InvalidArgument => write!(f, "invalid argument"),
            IoError::BufferPoolExhausted => write!(f, "fixed I/O buffer slab exhausted"),
            IoError::OpPoolExhausted => write!(f, "bounded in-flight operation pool exhausted"),
            IoError::CompletionQueueFull => write!(f, "deferred completion queue full"),
            IoError::InvalidBufferLease => write!(f, "invalid or stale buffer lease"),
            IoError::FrozenAllocatorViolation => write!(f, "allocation attempted after static freeze"),
            IoError::Pal(e) => write!(f, "PAL error: {e}"),
            IoError::Mem(e) => write!(f, "memory substrate error: {e}"),
            IoError::Os(code) => write!(f, "OS error ({code})"),
            IoError::Protocol => write!(f, "protocol framing error"),
            IoError::ConnectionPoolFull => write!(f, "connection pool exhausted"),
            IoError::SimulationInvariant => write!(f, "DST invariant violation"),
        }
    }
}

impl std::error::Error for IoError {}

pub use dst::{DstConfig, DstReport, DstRunner, DstWorld, FaultConfig, Ratio, SimClock, SplitMix64};
pub use ring::{
    BackendKind, BufferLease, CompletedEvent, CompletionBackend, FixedBufferSlab, IoReactor,
    OpKind, PalBackend, ReactorConfig, SimBackend, TickReport,
};
pub use tcp::{
    parse_http1_request, write_http1_response, HttpRequestRef, ParseStatus, ProtocolMode,
    TcpClient, TcpLoopbackServer,
};
