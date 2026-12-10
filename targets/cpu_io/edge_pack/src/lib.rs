//! VURO Cold-Start Binary Layout Optimizer & Dead-Strip Edge Packer (`CIO-003`).
//!
//! Zero external crate dependencies (`std` only). Compiles, dead-strips, and
//! audits native VURO edge binaries (`W1_cold_start`, `W2_worker`, `W2_memory_density`,
//! and MLIR-20-compiled `W4_ecs_soa`).

pub mod builder;
pub mod elf_audit;

pub use builder::{
    pack_edge_binaries, verify_node_parity, EdgeToolchain, PackConfig, PackReport, ParityResult,
};
pub use elf_audit::{audit_binary, parse_binary_bytes, BinaryAudit, BinaryFormat, SectionSummary};
