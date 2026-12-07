# `formal/Specs/` — Read-Only Lean 4 Contract Specifications

This directory holds read-only Lean 4 theorem signatures (`EffectSoundness.lean`, `HandleSafety.lean`) verified via `b3ehive` `verify_lean.py oracle` (`lake build` + external `leanchecker` + strict axiom allowlist `{propext, Classical.choice, Quot.sound}`).

Workers implementing proofs under `formal/Proofs/` never modify files in `formal/Specs/`.
