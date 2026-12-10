//! Multi-tenant density benchmark (`vuro-edge-serve density --tenants 100`).
//!
//! Instantiates `N` isolated VURO tenant sandboxes simultaneously (each owning its own
//! `VuroStackGuard`, `SandboxQuota`, `ExternalBufferLease`, and isolated arena buffer),
//! executes live concurrent invocations through the `.vuro`-compiled shared handler,
//! and reads Linux `/proc/self/smaps_rollup` `Pss:` strictly as `KiB / 1024.0` MiB.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use vuro_hardening::{ExternalBufferLease, SandboxQuota, SeededHasher, VuroStackGuard};

use crate::build_napi::{compile_faas_handler, json_str, locate_repo_paths};
use crate::dynlib::LoadedEdgeHandler;

static NEXT_DENSITY_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct DensityConfig {
    pub tenants: usize,
    pub handler_vx: Option<PathBuf>,
    pub compiler: Option<String>,
    pub quota_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct DensityReport {
    pub tenants: usize,
    pub invocations_ok: usize,
    pub pss_kib: u64,
    pub pss_mib: f64,
    pub per_tenant_kib: f64,
    pub metric: String,
    pub all_ok: bool,
}

impl DensityReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"tenants\":{},\"invocations_ok\":{},\"pss_kib\":{},\"pss_mib\":{:.4},\"per_tenant_kib\":{:.2},\"metric\":{},\"all_ok\":{}}}",
            self.tenants,
            self.invocations_ok,
            self.pss_kib,
            self.pss_mib,
            self.per_tenant_kib,
            json_str(&self.metric),
            self.all_ok
        )
    }
}

/// Per-tenant isolated sandbox context kept resident during density measurement.
#[allow(dead_code)]
struct TenantSandbox {
    tenant_id: usize,
    guard: VuroStackGuard,
    quota: SandboxQuota,
    lease: ExternalBufferLease,
    arena: Vec<u8>,
    seed_lo: u64,
    seed_hi: u64,
    last_digest: u64,
    ok: bool,
}

impl TenantSandbox {
    fn new(tenant_id: usize, quota_bytes: usize) -> Result<Self, String> {
        let quota = SandboxQuota::new(quota_bytes, quota_bytes)
            .map_err(|e| format!("invalid tenant quota: {e:?}"))?;
        let arena_bytes = 4096usize;
        quota
            .try_reserve(arena_bytes)
            .map_err(|_| "quota reserve failed for tenant arena".to_string())?;
        let mut arena = vec![0u8; arena_bytes];
        let payload = format!(
            "{{\"tenant\":\"t{tenant_id}\",\"slot\":{tenant_id},\"region\":\"edge-0\",\"active\":true}}"
        );
        arena[..payload.len()].copy_from_slice(payload.as_bytes());
        let seed_lo = 0x1000_0000_0000_0000u64 ^ ((tenant_id as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let seed_hi = 0x0f0e_0d0c_0b0a_0908u64 ^ (tenant_id as u64);
        Ok(Self {
            tenant_id,
            guard: VuroStackGuard::new(0x1000),
            quota,
            lease: ExternalBufferLease::new_attached(payload.len()),
            arena,
            seed_lo,
            seed_hi,
            last_digest: 0,
            ok: false,
        })
    }

    fn execute(&mut self, handler: &LoadedEdgeHandler) -> bool {
        let payload_len = self.lease.byte_len();
        let Ok(tok) = self.lease.acquire_lease() else { return false; };
        let payload = &self.arena[..payload_len];
        let res = handler.invoke_guarded(payload, 64, self.seed_lo, self.seed_hi, &self.guard, false);
        let released = self.lease.release_lease(tok).is_ok();
        let expected = SeededHasher::hash_bytes_with_seed(payload, self.seed_lo, self.seed_hi);
        let ok = match res {
            Ok(d) => {
                self.last_digest = d;
                released && d == expected
            }
            Err(_) => false,
        };
        // Every 10th tenant also verifies strict isolation against a depth-80 JSON bomb.
        let iso_ok = if self.tenant_id % 10 == 0 {
            let mut bomb = vec![b'['; 80];
            bomb.extend(std::iter::repeat_n(b']', 80));
            handler.invoke_guarded(&bomb, 64, self.seed_lo, self.seed_hi, &self.guard, false) == Err(-15)
        } else {
            true
        };
        self.ok = ok && iso_ok;
        self.ok
    }
}

pub fn run_density(cfg: &DensityConfig) -> Result<DensityReport, String> {
    if cfg.tenants == 0 {
        return Err("--tenants must be >= 1".into());
    }
    let handler_vx = match &cfg.handler_vx {
        Some(p) => p.clone(),
        None => locate_repo_paths()?.default_vx_dir.join("w3_json_edge.vuro"),
    };
    let tmp_dir = std::env::temp_dir().join(format!(
        "vuro_edge_density_{}_{}",
        std::process::id(),
        NEXT_DENSITY_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let compiled = compile_faas_handler(&handler_vx, &tmp_dir, cfg.compiler.as_deref(), None)?;
    let handler = Arc::new(LoadedEdgeHandler::load(&compiled.lib_path)?);

    // Instantiate all N isolated tenant sandboxes simultaneously.
    let mut sandboxes: Vec<TenantSandbox> = (0..cfg.tenants)
        .map(|id| TenantSandbox::new(id, cfg.quota_bytes))
        .collect::<Result<Vec<_>, _>>()?;

    // Execute live concurrent invocations across all N tenant sandboxes.
    let workers = cfg.tenants.min(16).max(1);
    let chunk_size = cfg.tenants.div_ceil(workers);
    thread::scope(|s| {
        for chunk in sandboxes.chunks_mut(chunk_size) {
            let h = Arc::clone(&handler);
            s.spawn(move || {
                for sb in chunk.iter_mut() {
                    sb.execute(&h);
                }
            });
        }
    });

    let invocations_ok = sandboxes.iter().filter(|sb| sb.ok).count();
    let all_ok = invocations_ok == cfg.tenants;

    // Sample resident footprint WHILE all N sandboxes + loaded handler are live in memory.
    let (pss_kib, metric) = read_process_pss_kib()?;
    let pss_mib = (pss_kib as f64) / 1024.0;
    let per_tenant_kib = (pss_kib as f64) / (cfg.tenants as f64);

    // Keep sandboxes explicitly live until after memory measurement.
    std::hint::black_box(&sandboxes);
    drop(sandboxes);
    drop(handler);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    Ok(DensityReport {
        tenants: cfg.tenants,
        invocations_ok,
        pss_kib,
        pss_mib,
        per_tenant_kib,
        metric,
        all_ok,
    })
}

/// Parses Linux `/proc/self/smaps_rollup` `Pss:` in KiB (never dividing by 1000).
pub fn parse_smaps_rollup_pss_kib(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn read_process_pss_kib() -> Result<(u64, String), String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/self/smaps_rollup")
            .map_err(|e| format!("failed to read /proc/self/smaps_rollup: {e}"))?;
        let kib = parse_smaps_rollup_pss_kib(&raw)
            .ok_or_else(|| "missing 'Pss:' field in /proc/self/smaps_rollup".to_string())?;
        Ok((kib, "linux_smaps_rollup_pss_mib".to_string()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .map_err(|e| format!("failed to query ps rss: {e}"))?;
        let kib = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        Ok((kib, "darwin_ps_rss_mib".to_string()))
    }
}
