//! Automatic delta-shrinking reducer (DDMIN) for failing MBT state-machine traces,
//! plus a synthetic mutant verification proving non-trivial failing traces shrink to minimal cores.

/// Minimizes a failing trace using delta debugging (DDMIN):
/// 1. Binary granularity-halving chunk removal (try complements, then subsets).
/// 2. 1-minimal single-element removal fixpoint pass.
/// Preserves the invariant `fails(&result) == true`.
pub fn shrink_trace<T: Clone, F: FnMut(&[T]) -> bool>(trace: &[T], mut fails: F) -> Vec<T> {
    if trace.is_empty() || !fails(trace) {
        return trace.to_vec();
    }
    let mut cur = trace.to_vec();
    let mut n = 2usize;

    while cur.len() >= 2 {
        let chunk_len = (cur.len() + n - 1) / n;
        let mut reduced = false;

        // First try keeping a single chunk (aggressive reduction).
        let mut start = 0;
        while start < cur.len() {
            let end = (start + chunk_len).min(cur.len());
            if end - start < cur.len() {
                let candidate = &cur[start..end];
                if fails(candidate) {
                    cur = candidate.to_vec();
                    n = 2;
                    reduced = true;
                    break;
                }
            }
            start = end;
        }
        if reduced {
            continue;
        }

        // Next try removing each chunk (complement).
        start = 0;
        while start < cur.len() {
            let end = (start + chunk_len).min(cur.len());
            let mut complement = Vec::with_capacity(cur.len() - (end - start));
            complement.extend_from_slice(&cur[..start]);
            complement.extend_from_slice(&cur[end..]);
            if !complement.is_empty() && fails(&complement) {
                cur = complement;
                n = n.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
            start = end;
        }
        if !reduced {
            if n >= cur.len() {
                break;
            }
            n = (n * 2).min(cur.len());
        }
    }

    // Final 1-minimal sweep guaranteeing no single operation can be removed.
    loop {
        let mut dropped_any = false;
        let mut i = 0;
        while i < cur.len() && cur.len() > 1 {
            let mut cand = Vec::with_capacity(cur.len() - 1);
            cand.extend_from_slice(&cur[..i]);
            cand.extend_from_slice(&cur[i + 1..]);
            if fails(&cand) {
                cur = cand;
                dropped_any = true;
            } else {
                i += 1;
            }
        }
        if !dropped_any {
            break;
        }
    }
    cur
}

/// Synthetic mutant operation modeled after a broken generational handle table that
/// forgets to bump `gen` on `free`, causing an ABA use-after-free when reallocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantOp {
    Nop(u32),
    Alloc(u64),
    Free(usize),
    GetStale(usize, u32),
}

fn mutant_triggers_aba_bug(ops: &[MutantOp]) -> bool {
    // Buggy slot machine: `Free` sets state=Free WITHOUT incrementing `gen`,
    // so reallocating allows a stale `gen=0` handle to read a new payload (ABA violation!).
    let mut slots: Vec<(bool, u32, u64)> = Vec::new(); // (live, gen, payload)
    let mut freed_gen0 = false;
    for &op in ops {
        match op {
            MutantOp::Nop(_) => {}
            MutantOp::Alloc(payload) => {
                if let Some(s) = slots.iter_mut().find(|s| !s.0) {
                    s.0 = true;
                    s.2 = payload;
                } else {
                    slots.push((true, 0, payload));
                }
            }
            MutantOp::Free(idx) => {
                if let Some(s) = slots.get_mut(idx) {
                    if s.0 {
                        s.0 = false;
                        // MUTANT BUG: forgot `s.1 += 1`!
                        if idx == 0 && s.1 == 0 {
                            freed_gen0 = true;
                        }
                    }
                }
            }
            MutantOp::GetStale(idx, gen) => {
                if freed_gen0 && idx == 0 && gen == 0 {
                    if let Some(&(live, g, _)) = slots.get(idx) {
                        if live && g == gen {
                            return true; // ABA UAF detected!
                        }
                    }
                }
            }
        }
    }
    false
}

/// Verifies at runtime (and in unit tests) that `shrink_trace` collapses a 64-op noisy
/// failing trace to the exact 4-op minimal ABA witness `[Alloc, Free, Alloc, GetStale]`.
pub fn verify_delta_shrinker() -> Result<(usize, usize), String> {
    let mut noisy = Vec::with_capacity(64);
    for i in 0..15 { noisy.push(MutantOp::Nop(i)); }
    noisy.push(MutantOp::Alloc(111));
    for i in 15..30 { noisy.push(MutantOp::Nop(i)); }
    noisy.push(MutantOp::Free(0));
    for i in 30..45 { noisy.push(MutantOp::Nop(i)); }
    noisy.push(MutantOp::Alloc(222));
    for i in 45..60 { noisy.push(MutantOp::Nop(i)); }
    noisy.push(MutantOp::GetStale(0, 0));
    noisy.push(MutantOp::Nop(99));

    if !mutant_triggers_aba_bug(&noisy) {
        return Err("synthetic mutant failed to trigger on initial trace".into());
    }
    let minimal = shrink_trace(&noisy, mutant_triggers_aba_bug);
    if !mutant_triggers_aba_bug(&minimal) {
        return Err("shrunk trace no longer reproduces failure".into());
    }
    if minimal.len() != 4 {
        return Err(format!("expected minimal 4-step ABA trace, got {} steps: {:?}", minimal.len(), minimal));
    }
    if !matches!(
        minimal.as_slice(),
        [MutantOp::Alloc(_), MutantOp::Free(0), MutantOp::Alloc(_), MutantOp::GetStale(0, 0)]
    ) {
        return Err(format!("unexpected shrunk trace shape: {:?}", minimal));
    }
    Ok((noisy.len(), minimal.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_shrinker_reduces_mutant_aba_trace_to_minimal_4_ops() {
        let (orig, shrunk) = verify_delta_shrinker().expect("delta shrinker must pass");
        assert!(orig >= 60);
        assert_eq!(shrunk, 4);
    }
}
