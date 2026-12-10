// SPDX-License-Identifier: Apache-2.0
//! Canonical normalized static effect set bridged with `vuro_v14_core::types::EffectRow` and
//! transitive compile-time `effect(...)` supply-chain firewall with cycle detection.

use std::collections::BTreeMap;
use std::fmt;
use vuro_v14_core::types::EffectRow;

use crate::error::{fail, ErrorKind, PkgError};
use crate::manifest::PackageManifest;

/// Normalized 64-bit capability bitmask for packages and `VRB2` envelopes.
/// Bits 0..=5 align with `EffectRow`; bits 6..=8 add `fs_write`, `clock`, and `env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct EffectSet(u64);

impl EffectSet {
    pub const PURE: Self = Self(0);
    pub const ALLOC: Self = Self(1 << 0);
    pub const IO: Self = Self(1 << 1);
    pub const NET: Self = Self(1 << 2);
    pub const FS_READ: Self = Self(1 << 3);
    pub const ASYNC_IO: Self = Self(1 << 4);
    pub const FFI: Self = Self(1 << 5);
    pub const FS_WRITE: Self = Self(1 << 6);
    pub const CLOCK: Self = Self(1 << 7);
    pub const ENV: Self = Self(1 << 8);
    pub const FS_ALL: Self = Self(Self::FS_READ.0 | Self::FS_WRITE.0);
    pub const KNOWN_MASK: u64 = (1u64 << 9) - 1;

    pub const ALL_BITS: [(Self, &'static str); 9] = [
        (Self::ALLOC, "alloc"), (Self::IO, "io"), (Self::FS_READ, "fs_read"),
        (Self::FS_WRITE, "fs_write"), (Self::NET, "net"), (Self::ASYNC_IO, "async_io"),
        (Self::CLOCK, "clock"), (Self::ENV, "env"), (Self::FFI, "ffi"),
    ];

    #[inline] pub const fn bits(self) -> u64 { self.0 }
    #[inline] pub const fn is_pure(self) -> bool { self.0 == 0 }
    #[inline] pub const fn union(self, other: Self) -> Self { Self(self.0 | other.0) }
    #[inline] pub const fn intersect(self, other: Self) -> Self { Self(self.0 & other.0) }
    #[inline] pub const fn difference(self, other: Self) -> Self { Self(self.0 & !other.0) }
    #[inline] pub const fn contains(self, req: Self) -> bool { (self.0 & req.0) == req.0 }
    #[inline] pub const fn is_subset_of(self, allowed: Self) -> bool { (self.0 & !allowed.0) == 0 }

    pub fn from_mask(mask: u64) -> Result<Self, PkgError> {
        if (mask & !Self::KNOWN_MASK) != 0 {
            return fail(ErrorKind::UnknownEffectBits { mask }, format!("reserved bits set in effect_mask 0x{mask:016x}"), 0, "clear upper bits");
        }
        Ok(Self(mask))
    }

    pub fn from_name(name: &str, line: usize) -> Result<Self, PkgError> {
        match name {
            "pure" => Ok(Self::PURE), "alloc" => Ok(Self::ALLOC), "io" => Ok(Self::IO),
            "fs_read" => Ok(Self::FS_READ), "fs_write" => Ok(Self::FS_WRITE), "fs" => Ok(Self::FS_ALL),
            "net" => Ok(Self::NET), "async_io" => Ok(Self::ASYNC_IO), "clock" => Ok(Self::CLOCK),
            "env" => Ok(Self::ENV), "ffi" | "unsafe_ffi" => Ok(Self::FFI),
            other => fail(
                ErrorKind::UnknownEffect { name: other.to_string() },
                format!("unknown capability effect `{other}`"),
                line,
                "allowed: pure, alloc, io, fs_read, fs_write, net, async_io, clock, env, ffi",
            ),
        }
    }

    pub fn from_names<S: AsRef<str>>(names: &[S], line: usize) -> Result<Self, PkgError> {
        let (mut saw_pure, mut mask) = (false, Self::PURE);
        for raw in names {
            if raw.as_ref() == "pure" { saw_pure = true; } else { mask = mask.union(Self::from_name(raw.as_ref(), line)?); }
        }
        if saw_pure && !mask.is_pure() {
            return fail(ErrorKind::UnknownEffect { name: "pure".into() }, "`pure` cannot be combined with impure effects", line, "remove `pure`");
        }
        Ok(mask)
    }

    pub fn from_v14_row(row: EffectRow) -> Self {
        let map = [
            (EffectRow::ALLOC, Self::ALLOC), (EffectRow::IO, Self::IO), (EffectRow::NET, Self::NET),
            (EffectRow::FS, Self::FS_ALL), (EffectRow::ASYNC_IO, Self::ASYNC_IO), (EffectRow::UNSAFE_FFI, Self::FFI),
        ];
        map.into_iter().fold(Self::PURE, |acc, (r, s)| if row.contains(r) { acc.union(s) } else { acc })
    }

    pub fn to_v14_row(self) -> EffectRow {
        let mut out = EffectRow::PURE;
        if self.contains(Self::ALLOC) { out = out.union(EffectRow::ALLOC); }
        if self.intersect(Self::IO.union(Self::CLOCK).union(Self::ENV)).bits() != 0 { out = out.union(EffectRow::IO); }
        if self.contains(Self::NET) { out = out.union(EffectRow::NET); }
        if self.intersect(Self::FS_ALL).bits() != 0 { out = out.union(EffectRow::FS); }
        if self.contains(Self::ASYNC_IO) { out = out.union(EffectRow::ASYNC_IO); }
        if self.contains(Self::FFI) { out = out.union(EffectRow::UNSAFE_FFI); }
        out
    }

    pub fn names(self) -> Vec<&'static str> {
        if self.is_pure() { return vec!["pure"]; }
        Self::ALL_BITS.iter().filter_map(|(b, n)| self.contains(*b).then_some(*n)).collect()
    }

    pub fn canonical_csv(self) -> String { self.names().join(", ") }
    pub fn canonical_attestation_str(self) -> String { format!("effect({})", self.canonical_csv()) }
}

impl fmt::Display for EffectSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.canonical_attestation_str()) }
}

#[derive(Debug, Clone)]
pub struct PackageGraph { pub root: String, pub packages: BTreeMap<String, PackageManifest> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallReport {
    pub root: String,
    pub topo_order: Vec<String>,
    pub effective_effects: BTreeMap<String, EffectSet>,
    pub effective_v14_rows: BTreeMap<String, EffectRow>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState { Visiting, Done }

/// Verifies acyclicity, SemVer bounds, and transitive capability containment across `graph`.
pub fn verify_effect_firewall(graph: &PackageGraph) -> Result<FirewallReport, PkgError> {
    if !graph.packages.contains_key(&graph.root) {
        return fail(ErrorKind::MissingDependency { parent: "<workspace>".into(), dependency: graph.root.clone() }, format!("root `{}` missing", graph.root), 0, "match root name");
    }
    let (mut state, mut stack, mut topo_order, mut effective_effects) = (BTreeMap::new(), Vec::new(), Vec::new(), BTreeMap::new());
    dfs_audit(graph, &graph.root, &mut state, &mut stack, &mut topo_order, &mut effective_effects)?;
    let effective_v14_rows = effective_effects.iter().map(|(k, v)| (k.clone(), v.to_v14_row())).collect();
    Ok(FirewallReport { root: graph.root.clone(), topo_order, effective_effects, effective_v14_rows })
}

fn dfs_audit(
    graph: &PackageGraph,
    name: &str,
    state: &mut BTreeMap<String, VisitState>,
    stack: &mut Vec<String>,
    topo: &mut Vec<String>,
    effective: &mut BTreeMap<String, EffectSet>,
) -> Result<EffectSet, PkgError> {
    if let Some(&eff) = effective.get(name) { return Ok(eff); }
    state.insert(name.to_string(), VisitState::Visiting);
    stack.push(name.to_string());
    let manifest = &graph.packages[name];
    let mut total = manifest.package.effects;
    for (dep_name, dep) in &manifest.dependencies {
        let Some(dep_m) = graph.packages.get(dep_name) else {
            return fail(ErrorKind::MissingDependency { parent: name.into(), dependency: dep_name.clone() }, format!("missing dependency `{dep_name}` of `{name}`"), dep.line, "add dependency");
        };
        if let Some(req) = &dep.version_req {
            if !req.matches(&dep_m.package.version) {
                return fail(ErrorKind::VersionMismatch { parent: name.into(), dependency: dep_name.clone() }, format!("`{name}` requires `{dep_name} {req}`, found {}", dep_m.package.version), dep.line, "align version");
            }
        }
        if state.get(dep_name) == Some(&VisitState::Visiting) {
            let start = stack.iter().position(|n| n == dep_name).unwrap_or(0);
            let mut cycle = stack[start..].to_vec();
            cycle.push(dep_name.clone());
            return fail(ErrorKind::DependencyCycle { cycle: cycle.clone() }, format!("dependency cycle: {}", cycle.join(" -> ")), dep.line, "break cycle");
        }
        let dep_eff = dfs_audit(graph, dep_name, state, stack, topo, effective)?;
        if !dep_eff.is_subset_of(dep.allowed_effects) {
            let denied = dep_eff.difference(dep.allowed_effects);
            let mut chain = stack.clone();
            extend_culprit_chain(graph, dep_name, denied, effective, &mut chain);
            return fail(
                ErrorKind::EffectEscalation { chain: chain.clone(), requested: dep_eff.bits(), allowed: dep.allowed_effects.bits(), denied: denied.bits() },
                format!("firewall blocked `{}`: `{dep_name}` needs {dep_eff}, `{name}` grants {} (denied: {denied})", chain.join(" -> "), dep.allowed_effects),
                dep.line,
                format!("remove dependency or grant [{}] in `{name}`", dep_eff.canonical_csv()),
            );
        }
        total = total.union(dep_eff);
    }
    stack.pop();
    state.insert(name.to_string(), VisitState::Done);
    topo.push(name.to_string());
    effective.insert(name.to_string(), total);
    Ok(total)
}

fn extend_culprit_chain(graph: &PackageGraph, cur: &str, denied: EffectSet, eff: &BTreeMap<String, EffectSet>, chain: &mut Vec<String>) {
    chain.push(cur.to_string());
    let Some(m) = graph.packages.get(cur) else { return; };
    if m.package.effects.intersect(denied).bits() != 0 { return; }
    for dep in m.dependencies.keys() {
        if eff.get(dep).is_some_and(|e| e.intersect(denied).bits() != 0) && !chain.iter().any(|n| n == dep) {
            extend_culprit_chain(graph, dep, denied, eff, chain);
            return;
        }
    }
}
