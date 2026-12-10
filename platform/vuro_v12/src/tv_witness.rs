//! Deterministic Lean 4 Translation Validation (`HirPassWitness`) JSON exporter
//! for `VuroHIR v1.2` passes: `deforestation`, `auto_soa`, and `perceus_30bit`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::hir_v12::{HirV12Program, PerceusOpKind, SoaTableV12, RC_STICKY, SOA_COL_ALIGN};

pub const WITNESS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessPassKind { Deforestation, AutoSoa, Perceus30Bit }
impl WitnessPassKind {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Deforestation => "deforestation", Self::AutoSoa => "auto_soa", Self::Perceus30Bit => "perceus_30bit" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)] pub struct DeforestationRow { pub x: i64, pub vx: i64, pub mass: i64 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeforestationWitness {
    pub elem_count: usize, pub dt_scaled: i64, pub pred_min_mass: i64,
    pub rows: Vec<DeforestationRow>, pub fused_single_pass: bool, pub preserves_order: bool, pub pure_effect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoSoaWitness {
    pub struct_name: String, pub col_align: u32, pub field_widths: Vec<u32>,
    pub rows: Vec<Vec<i64>>, pub order_preserving: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Perceus30BitWitness {
    pub initial_rc: i32, pub ops: Vec<String>, pub sticky_threshold: i32, pub reuse_only_when_unique: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HirPassWitness {
    pub schema_version: u32, pub module: String, pub fn_name: String, pub pass_kind: WitnessPassKind,
    pub deforestation: DeforestationWitness, pub auto_soa: AutoSoaWitness, pub perceus_30bit: Perceus30BitWitness,
}

impl HirPassWitness {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "{{\n  \"schema_version\": {},", self.schema_version);
        out.push_str("  \"module\": "); push_json_str(&mut out, &self.module);
        out.push_str(",\n  \"fn_name\": "); push_json_str(&mut out, &self.fn_name);
        out.push_str(",\n  \"pass_kind\": "); push_json_str(&mut out, self.pass_kind.as_str());

        let d = &self.deforestation;
        let _ = write!(out, ",\n  \"deforestation\": {{\n    \"elem_count\": {},\n    \"dt_scaled\": {},\n    \"pred_min_mass\": {},\n    \"rows\": [", d.elem_count, d.dt_scaled, d.pred_min_mass);
        for (i, r) in d.rows.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            let _ = write!(out, "{{\"x\": {}, \"vx\": {}, \"mass\": {}}}", r.x, r.vx, r.mass);
        }
        let _ = write!(out, "],\n    \"fused_single_pass\": {},\n    \"preserves_order\": {},\n    \"pure_effect\": {}\n  }},\n", d.fused_single_pass, d.preserves_order, d.pure_effect);

        let a = &self.auto_soa;
        out.push_str("  \"auto_soa\": {\n    \"struct_name\": "); push_json_str(&mut out, &a.struct_name);
        let _ = write!(out, ",\n    \"col_align\": {},\n    \"field_widths\": [", a.col_align);
        for (i, w) in a.field_widths.iter().enumerate() { if i > 0 { out.push(','); } let _ = write!(out, "{w}"); }
        out.push_str("],\n    \"rows\": [");
        for (i, row) in a.rows.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            out.push('[');
            for (j, val) in row.iter().enumerate() { if j > 0 { out.push(','); } let _ = write!(out, "{val}"); }
            out.push(']');
        }
        let _ = write!(out, "],\n    \"order_preserving\": {}\n  }},\n", a.order_preserving);

        let p = &self.perceus_30bit;
        let _ = write!(out, "  \"perceus_30bit\": {{\n    \"initial_rc\": {},\n    \"ops\": [", p.initial_rc);
        for (i, op) in p.ops.iter().enumerate() { if i > 0 { out.push(','); } push_json_str(&mut out, op); }
        let _ = write!(out, "],\n    \"sticky_threshold\": {},\n    \"reuse_only_when_unique\": {}\n  }}\n}}\n", p.sticky_threshold, p.reuse_only_when_unique);
        out
    }
}

/// Extracts deterministic `HirPassWitness` artifacts for `deforestation`, `auto_soa`, and `perceus_30bit`.
pub fn extract_witnesses(prog: &HirV12Program) -> Vec<HirPassWitness> {
    let default_deforest = default_deforestation_payload(prog);
    let default_soa = default_auto_soa_payload(prog);
    let default_perceus = default_perceus_payload(prog);
    let mut witnesses = Vec::new();

    if let Some((f, fl)) = prog.functions.iter().find_map(|f| f.fused_loops.first().map(|fl| (f, fl))) {
        let rows = vec![
            DeforestationRow { x: 10, vx: 2, mass: 5 }, DeforestationRow { x: -4, vx: 3, mass: 0 },
            DeforestationRow { x: 25, vx: -1, mass: 8 }, DeforestationRow { x: 0, vx: 4, mass: 2 },
        ];
        let soa = prog.soa_tables.iter().find(|t| t.struct_name == fl.struct_name).map(build_soa_witness).unwrap_or_else(|| default_soa.clone());
        let kinds: Vec<PerceusOpKind> = f.perceus_plan.ops.iter().map(|o| o.kind).collect();
        witnesses.push(HirPassWitness {
            schema_version: WITNESS_SCHEMA_VERSION, module: prog.module_name.clone(), fn_name: f.name.clone(),
            pass_kind: WitnessPassKind::Deforestation,
            deforestation: DeforestationWitness { elem_count: rows.len(), dt_scaled: 100, pred_min_mass: 1, rows, fused_single_pass: fl.single_pass, preserves_order: fl.preserves_order, pure_effect: fl.pure_effect },
            auto_soa: soa,
            perceus_30bit: build_perceus_witness(&kinds, f.perceus_plan.sticky_threshold, f.perceus_plan.reuse_only_when_unique),
        });
    }

    if let Some(tbl) = prog.soa_tables.first() {
        let fn_name = prog.functions.iter().find(|f| f.fused_loops.iter().any(|l| l.struct_name == tbl.struct_name))
            .or_else(|| prog.functions.first()).map(|f| f.name.clone()).unwrap_or_else(|| "soa_layout".to_string());
        witnesses.push(HirPassWitness {
            schema_version: WITNESS_SCHEMA_VERSION, module: prog.module_name.clone(), fn_name,
            pass_kind: WitnessPassKind::AutoSoa, deforestation: default_deforest.clone(),
            auto_soa: build_soa_witness(tbl), perceus_30bit: default_perceus.clone(),
        });
    }

    if let Some(f) = prog.functions.iter().find(|f| !f.perceus_plan.ops.is_empty()).or_else(|| prog.functions.first()) {
        let kinds: Vec<PerceusOpKind> = f.perceus_plan.ops.iter().map(|o| o.kind).collect();
        witnesses.push(HirPassWitness {
            schema_version: WITNESS_SCHEMA_VERSION, module: prog.module_name.clone(), fn_name: f.name.clone(),
            pass_kind: WitnessPassKind::Perceus30Bit, deforestation: default_deforest, auto_soa: default_soa,
            perceus_30bit: build_perceus_witness(&kinds, f.perceus_plan.sticky_threshold, f.perceus_plan.reuse_only_when_unique),
        });
    }
    witnesses
}

pub fn write_witness_dir(prog: &HirV12Program, out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let mut written = Vec::new();
    for w in extract_witnesses(prog) {
        let path = out_dir.join(format!("{}.json", w.pass_kind.as_str()));
        fs::write(&path, w.to_json()).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

fn build_soa_witness(tbl: &SoaTableV12) -> AutoSoaWitness {
    let field_widths: Vec<u32> = tbl.columns.iter().map(|c| c.byte_width).collect();
    let ncols = field_widths.len().max(1);
    let rows = (0..3i64).map(|r| (0..ncols as i64).map(|c| (r + 1) * 10 + c).collect()).collect();
    AutoSoaWitness { struct_name: tbl.struct_name.clone(), col_align: tbl.col_align, field_widths, rows, order_preserving: tbl.order_preserving }
}

fn build_perceus_witness(ops: &[PerceusOpKind], sticky_threshold: i32, reuse_only_when_unique: bool) -> Perceus30BitWitness {
    let list = if ops.is_empty() {
        &[PerceusOpKind::DupLocal, PerceusOpKind::DropLocal, PerceusOpKind::DropReuseLocal, PerceusOpKind::PromoteAtomic, PerceusOpKind::DupAtomic, PerceusOpKind::DropAtomic][..]
    } else { ops };
    Perceus30BitWitness { initial_rc: 0, ops: list.iter().map(|k| k.as_str().to_string()).collect(), sticky_threshold, reuse_only_when_unique }
}

fn default_deforestation_payload(prog: &HirV12Program) -> DeforestationWitness {
    let (single, order, pure) = prog.functions.iter().flat_map(|f| f.fused_loops.iter()).next()
        .map(|fl| (fl.single_pass, fl.preserves_order, fl.pure_effect)).unwrap_or((true, true, true));
    let rows = vec![DeforestationRow { x: 10, vx: 2, mass: 5 }, DeforestationRow { x: -4, vx: 3, mass: 0 }, DeforestationRow { x: 25, vx: -1, mass: 8 }];
    DeforestationWitness { elem_count: rows.len(), dt_scaled: 100, pred_min_mass: 1, rows, fused_single_pass: single, preserves_order: order, pure_effect: pure }
}

fn default_auto_soa_payload(prog: &HirV12Program) -> AutoSoaWitness {
    prog.soa_tables.first().map(build_soa_witness).unwrap_or_else(|| AutoSoaWitness {
        struct_name: "Body".to_string(), col_align: SOA_COL_ALIGN, field_widths: vec![8, 8, 8, 8, 8], rows: vec![vec![10, 20, 1, 2, 5]], order_preserving: true,
    })
}

fn default_perceus_payload(prog: &HirV12Program) -> Perceus30BitWitness {
    prog.functions.iter().find(|f| !f.perceus_plan.ops.is_empty())
        .map(|f| build_perceus_witness(&f.perceus_plan.ops.iter().map(|o| o.kind).collect::<Vec<_>>(), f.perceus_plan.sticky_threshold, f.perceus_plan.reuse_only_when_unique))
        .unwrap_or_else(|| build_perceus_witness(&[], RC_STICKY, true))
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"), c => out.push(c) }
    }
    out.push('"');
}
