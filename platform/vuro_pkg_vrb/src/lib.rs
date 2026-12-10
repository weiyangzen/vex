// SPDX-License-Identifier: Apache-2.0
//! Hermetic zero-`postinstall` package manager, canonical Merkle lockfile, compile-time
//! `effect(...)` supply-chain firewall, SourceMap v3 / compact line-table (`VDWF`) symbols,
//! deterministic incremental HMR repackager, and binary `VRB2` verified module codec.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod debug_hmr;
pub mod effects;
pub mod error;
pub mod lockfile;
pub mod manifest;
pub mod vrb2;

use std::collections::BTreeMap;
use std::path::Path;

pub use crypto::*;
pub use debug_hmr::*;
pub use effects::*;
pub use error::{ErrorKind, PkgError};
pub use lockfile::*;
pub use manifest::*;
pub use vrb2::*;

/// Loads a workspace rooted at `root_dir`, runs the transitive effect firewall, computes the
/// canonical Merkle lockfile, and packs a verified `VRB2` envelope for the root package.
pub fn pack_workspace_vrb2(
    root_dir: &Path,
    isa: TargetIsa,
    signing_seed: Option<[u8; 32]>,
    include_sourcemap: bool,
    include_dwarf: bool,
) -> Result<(Lockfile, FirewallReport, BuildOutput), PkgError> {
    let (graph, dirs) = load_workspace_graph(root_dir)?;
    let report = verify_effect_firewall(&graph)?;
    let mut pkg_files = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for (name, dir) in &dirs {
        pkg_files.insert(name.clone(), collect_package_files(dir)?);
        sources.insert(name.clone(), if name == &graph.root { "workspace:root".into() } else { format!("path:{name}") });
    }
    let lock = generate_lockfile(&graph, &pkg_files, &sources)?;
    let mut packer = IncrementalPacker::new(isa, signing_seed, include_sourcemap, include_dwarf);
    let build = packer.pack_map(&graph.packages[&graph.root], report.effective_effects[&graph.root], &pkg_files[&graph.root])?;
    Ok((lock, report, build))
}
