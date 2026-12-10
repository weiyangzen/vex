// SPDX-License-Identifier: Apache-2.0
//! Comprehensive unit, integration, and adversarial tests for `vuro-v14-core` (`PLT-021`).

use std::collections::{BTreeMap, BTreeSet};

use vuro_async_net_tls::ReactorOpKind;
use vuro_v14_core::*;

fn sp() -> Span { Span::new(1, 1, 0) }
fn msig(name: &str, tps: Vec<TypeParam>, params: Vec<Ty>, ret: Ty, effects: EffectRow) -> MethodSig {
    MethodSig { name: name.into(), type_params: tps, params, ret, effects }
}
fn arm(idx: usize, pattern: Pattern) -> MatchArm { MatchArm { pattern, has_guard: false, arm_index: idx, span: sp() } }
fn guarded_arm(idx: usize, pattern: Pattern) -> MatchArm { MatchArm { pattern, has_guard: true, arm_index: idx, span: sp() } }

fn sample_option_result_registry() -> AdtRegistry {
    let mut reg = AdtRegistry::new();
    reg.register(AdtDef {
        name: "Option".into(),
        type_params: vec![TypeParam::unbounded("T")],
        variants: vec![
            VariantDef { name: "None".into(), kind: VariantKind::Unit, discriminant: 0 },
            VariantDef { name: "Some".into(), kind: VariantKind::Tuple(vec![Ty::tvar("T")]), discriminant: 1 },
        ],
        span: sp(),
    }).unwrap();
    reg.register(AdtDef {
        name: "Result".into(),
        type_params: vec![TypeParam::unbounded("T"), TypeParam::unbounded("E")],
        variants: vec![
            VariantDef { name: "Ok".into(), kind: VariantKind::Tuple(vec![Ty::tvar("T")]), discriminant: 0 },
            VariantDef { name: "Err".into(), kind: VariantKind::Tuple(vec![Ty::tvar("E")]), discriminant: 1 },
        ],
        span: sp(),
    }).unwrap();
    reg
}

#[test]
fn t01_twelve_scalars_and_v12_bounds_parity() {
    assert_eq!(ScalarType::ALL.len(), 12);
    for sc in ScalarType::ALL {
        let parsed = Ty::parse_primitive(sc.as_str()).expect("primitive scalar parses");
        assert_eq!(parsed, Ty::Scalar(sc));
        assert!(parsed.is_copy());
        let lay = parsed.builtin_layout().unwrap();
        assert_eq!(lay.size, sc.byte_width());
        assert_eq!(lay.align, sc.byte_width());
        assert!(Ty::verify_scalar_bounds(sc, 0, 8, 64));
        assert!(Ty::verify_scalar_bounds(sc, 64, 1, 64));
        assert!(Ty::verify_scalar_bounds(sc, 8, u64::MAX, 64));
        if sc.byte_width() > 1 {
            assert!(Ty::verify_scalar_bounds(sc, 1, 1, 64));
        }
    }
    assert_eq!(Ty::parse_primitive("bool"), Some(Ty::Bool));
    assert_eq!(Ty::parse_primitive("str"), Some(Ty::Str));
    assert_eq!(Ty::parse_primitive("unit"), Some(Ty::Unit));
    assert!(!Ty::Str.is_copy() && Ty::handle(Ty::Str).is_copy());
    assert!(Ty::future(Ty::u64()).mangle() == "fut_u64");
}

#[test]
fn t02_effect_row_algebra_and_canonical_format() {
    let pure = EffectRow::pure();
    let net_io = EffectRow::from_names(&["net", "io", "net"]).unwrap();
    let full = net_io.union(EffectRow::ASYNC_IO).union(EffectRow::ALLOC).union(EffectRow::FS).union(EffectRow::UNSAFE_FFI);
    assert!(pure.is_pure() && pure.is_subset_of(net_io) && net_io.is_subset_of(full));
    assert!(!net_io.is_subset_of(pure));
    assert_eq!(net_io.canonical_str(), "io, net");
    assert_eq!(full.difference(net_io).canonical_str(), "alloc, fs, async_io, unsafe_ffi");
    assert!(EffectRow::from_name("ambient_eval").is_none());
}

#[test]
fn t03_generic_monomorphization_and_deterministic_mangling() {
    let mut reg = TraitRegistry::new();
    reg.register_trait(TraitDef {
        name: "Hash".into(), supertraits: vec![],
        methods: vec![msig("hash", vec![], vec![Ty::tvar("Self")], Ty::u64(), EffectRow::pure())],
        span: sp(),
    }).unwrap();
    reg.register_impl(TraitImpl {
        trait_name: "Hash".into(), type_params: vec![], target: Ty::u64(),
        methods: vec![msig("hash", vec![], vec![Ty::u64()], Ty::u64(), EffectRow::pure())],
        span: sp(),
    }).unwrap();
    reg.register_fn(GenericFnDef {
        name: "combine".into(),
        type_params: vec![TypeParam::new("K", vec!["Hash".into()]), TypeParam::unbounded("V")],
        params: vec![Ty::tvar("K"), Ty::tvar("V")],
        ret: Ty::Tuple(vec![Ty::u64(), Ty::tvar("V")]),
        effects: EffectRow::pure(),
        calls: vec![],
        trait_calls: vec![TraitMethodCall { trait_name: "Hash".into(), receiver: Ty::tvar("K"), method: "hash".into(), method_type_args: vec![], span: sp() }],
        span: sp(),
    }).unwrap();
    // Self-recursive monomorphic call must terminate at depth 0 without tripping MAX_MONO_DEPTH.
    reg.register_fn(GenericFnDef {
        name: "mono_rec".into(),
        type_params: vec![TypeParam::new("T", vec!["Hash".into()])],
        params: vec![Ty::tvar("T")], ret: Ty::u64(), effects: EffectRow::pure(),
        calls: vec![
            GenericCallSite { callee: "mono_rec".into(), type_args: vec![Ty::tvar("T")], span: sp() },
            GenericCallSite { callee: "combine".into(), type_args: vec![Ty::tvar("T"), Ty::f32()], span: sp() },
        ],
        trait_calls: vec![], span: sp(),
    }).unwrap();

    let tbl = reg.monomorphize(&[("mono_rec".into(), vec![Ty::u64()], sp())]).unwrap();
    assert!(tbl.instances.contains_key("mono_rec__u64"));
    let inst = tbl.instances.get("combine__u64__f32").expect("expected deterministic mangling");
    assert_eq!(inst.dispatches[0].resolved_symbol, "impl__u64__Hash__hash");
    assert_eq!(inst.ret, Ty::Tuple(vec![Ty::u64(), Ty::f32()]));
}

#[test]
fn t04_diamond_supertraits_and_static_dispatch() {
    let mut reg = TraitRegistry::new();
    for (n, sups, m) in [
        ("Eq", vec![], "eq"),
        ("Ord", vec!["Eq"], "cmp"),
        ("Key", vec!["Eq"], "bucket"),
        ("SortedKey", vec!["Ord", "Key"], "rank"),
    ] {
        reg.register_trait(TraitDef {
            name: n.into(), supertraits: sups.into_iter().map(String::from).collect(),
            methods: vec![msig(m, vec![], vec![Ty::tvar("Self")], Ty::u64(), EffectRow::pure())],
            span: sp(),
        }).unwrap();
        reg.register_impl(TraitImpl {
            trait_name: n.into(), type_params: vec![], target: Ty::i32(),
            methods: vec![msig(m, vec![], vec![Ty::i32()], Ty::u64(), EffectRow::pure())],
            span: sp(),
        }).unwrap();
    }
    reg.validate_supertrait_hierarchy().unwrap();
    reg.verify_all_supertraits().unwrap();
    assert_eq!(reg.transitive_supertraits("SortedKey").unwrap(), vec!["Eq", "Key", "Ord"]);
    // Calling the shared diamond root method `Eq::eq` through `SortedKey` resolves uniquely with zero ambiguity.
    let d = reg.resolve_static_dispatch("SortedKey", &Ty::i32(), "eq", &[], sp()).unwrap();
    assert_eq!(d.defining_trait, "Eq");
    assert_eq!(d.resolved_symbol, "impl__i32__Eq__eq");
}

#[test]
fn t05_supertrait_cycle_and_missing_supertrait_rejected() {
    let mut cyc = TraitRegistry::new();
    cyc.register_trait(TraitDef { name: "A".into(), supertraits: vec!["B".into()], methods: vec![], span: sp() }).unwrap();
    cyc.register_trait(TraitDef { name: "B".into(), supertraits: vec!["A".into()], methods: vec![], span: sp() }).unwrap();
    let errs = cyc.validate_supertrait_hierarchy().unwrap_err();
    assert!(matches!(errs[0], GenericError::SupertraitCycle { .. }));

    let mut reg = TraitRegistry::new();
    reg.register_trait(TraitDef { name: "Eq".into(), supertraits: vec![], methods: vec![], span: sp() }).unwrap();
    reg.register_trait(TraitDef { name: "Ord".into(), supertraits: vec!["Eq".into()], methods: vec![], span: sp() }).unwrap();
    reg.register_impl(TraitImpl { trait_name: "Ord".into(), type_params: vec![], target: Ty::u8(), methods: vec![], span: sp() }).unwrap();
    let merrs = reg.verify_all_supertraits().unwrap_err();
    assert!(matches!(merrs[0], GenericError::MissingSupertrait { ref supertrait, .. } if supertrait == "Eq"));
}

#[test]
fn t06_coherence_duplicate_and_overlapping_blanket_impl_rejected() {
    let mut reg = TraitRegistry::new();
    reg.register_trait(TraitDef { name: "Show".into(), supertraits: vec![], methods: vec![], span: sp() }).unwrap();
    reg.register_impl(TraitImpl { trait_name: "Show".into(), type_params: vec![], target: Ty::u64(), methods: vec![], span: sp() }).unwrap();
    assert!(matches!(
        reg.register_impl(TraitImpl { trait_name: "Show".into(), type_params: vec![], target: Ty::u64(), methods: vec![], span: sp() }),
        Err(GenericError::DuplicateImpl { .. })
    ));
    // Blanket `impl<T> Show for T` overlaps concrete `impl Show for u64`.
    assert!(matches!(
        reg.register_impl(TraitImpl { trait_name: "Show".into(), type_params: vec![TypeParam::unbounded("T")], target: Ty::tvar("T"), methods: vec![], span: sp() }),
        Err(GenericError::DuplicateImpl { .. })
    ));
    // Distinct parameterized targets remain allowed.
    reg.register_impl(TraitImpl { trait_name: "Show".into(), type_params: vec![TypeParam::unbounded("T")], target: Ty::named("Vec", vec![Ty::tvar("T")]), methods: vec![], span: sp() }).unwrap();
    reg.register_impl(TraitImpl { trait_name: "Show".into(), type_params: vec![TypeParam::unbounded("T")], target: Ty::named("Option", vec![Ty::tvar("T")]), methods: vec![], span: sp() }).unwrap();
    assert_eq!(reg.impl_count(), 3);
}

#[test]
fn t07_trait_impl_missing_method_and_signature_mismatch_rejected() {
    let mut reg = TraitRegistry::new();
    reg.register_trait(TraitDef {
        name: "Codec".into(), supertraits: vec![],
        methods: vec![
            msig("encode", vec![], vec![Ty::tvar("Self")], Ty::u32(), EffectRow::ALLOC),
            msig("decode", vec![], vec![Ty::u32()], Ty::tvar("Self"), EffectRow::pure()),
        ],
        span: sp(),
    }).unwrap();
    assert!(matches!(
        reg.register_impl(TraitImpl {
            trait_name: "Codec".into(), type_params: vec![], target: Ty::u32(),
            methods: vec![msig("encode", vec![], vec![Ty::u32()], Ty::u32(), EffectRow::pure())],
            span: sp(),
        }),
        Err(GenericError::MissingMethod { ref method, .. }) if method == "decode"
    ));
    // Widening effect row beyond trait declaration is rejected as SignatureMismatch.
    assert!(matches!(
        reg.register_impl(TraitImpl {
            trait_name: "Codec".into(), type_params: vec![], target: Ty::u32(),
            methods: vec![
                msig("encode", vec![], vec![Ty::u32()], Ty::u32(), EffectRow::NET),
                msig("decode", vec![], vec![Ty::u32()], Ty::u32(), EffectRow::pure()),
            ],
            span: sp(),
        }),
        Err(GenericError::SignatureMismatch { ref method, .. }) if method == "encode"
    ));
    // Narrowing `ALLOC` down to `pure` is sound and accepted.
    reg.register_impl(TraitImpl {
        trait_name: "Codec".into(), type_params: vec![], target: Ty::u32(),
        methods: vec![
            msig("encode", vec![], vec![Ty::u32()], Ty::u32(), EffectRow::pure()),
            msig("decode", vec![], vec![Ty::u32()], Ty::u32(), EffectRow::pure()),
        ],
        span: sp(),
    }).unwrap();
}

#[test]
fn t08_capture_avoiding_substitution_alpha_renames_binder() {
    let sig = msig(
        "pair",
        vec![TypeParam::unbounded("U")],
        vec![Ty::tvar("Self"), Ty::tvar("U")],
        Ty::Tuple(vec![Ty::tvar("Self"), Ty::tvar("U")]),
        EffectRow::pure(),
    );
    let subst = BTreeMap::from([("Self".into(), Ty::named("Wrap", vec![Ty::tvar("U")]))]);
    let out = substitute_method_sig(&sig, &subst);
    let renamed = &out.type_params[0].name;
    assert_ne!(renamed, "U", "inner binder must alpha-rename to avoid capturing outer `U`");
    assert_eq!(out.params[0], Ty::named("Wrap", vec![Ty::tvar("U")]));
    assert_eq!(out.params[1], Ty::tvar(renamed));
}

#[test]
fn t09_polymorphic_recursion_hits_max_mono_depth_32() {
    let mut reg = TraitRegistry::new();
    reg.register_fn(GenericFnDef {
        name: "explode".into(),
        type_params: vec![TypeParam::unbounded("T")],
        params: vec![Ty::tvar("T")], ret: Ty::Unit, effects: EffectRow::pure(),
        calls: vec![GenericCallSite {
            callee: "explode".into(),
            type_args: vec![Ty::named("Wrap", vec![Ty::tvar("T")])],
            span: sp(),
        }],
        trait_calls: vec![], span: sp(),
    }).unwrap();
    let errs = reg.monomorphize(&[("explode".into(), vec![Ty::u8()], sp())]).unwrap_err();
    assert!(matches!(errs[0], GenericError::MonoDepthExceeded { depth, limit, .. } if depth == MAX_MONO_DEPTH + 1 && limit == 32));
}

#[test]
fn t10_conditional_blanket_impl_bound_solver() {
    let mut reg = TraitRegistry::new();
    reg.register_trait(TraitDef { name: "Eq".into(), supertraits: vec![], methods: vec![], span: sp() }).unwrap();
    reg.register_impl(TraitImpl { trait_name: "Eq".into(), type_params: vec![], target: Ty::u64(), methods: vec![], span: sp() }).unwrap();
    reg.register_impl(TraitImpl {
        trait_name: "Eq".into(),
        type_params: vec![TypeParam::new("T", vec!["Eq".into()])],
        target: Ty::named("Vec", vec![Ty::tvar("T")]),
        methods: vec![], span: sp(),
    }).unwrap();
    let nested_ok = Ty::named("Vec", vec![Ty::named("Vec", vec![Ty::u64()])]);
    let nested_bad = Ty::named("Vec", vec![Ty::named("Vec", vec![Ty::f64()])]);
    assert!(reg.satisfies_bounds(&nested_ok, &["Eq".into()], &[]).is_ok());
    assert_eq!(reg.satisfies_bounds(&nested_bad, &["Eq".into()], &[]), Err("Eq".into()));
    let mut env = BTreeMap::new();
    let flex = BTreeSet::from(["X".into()]);
    assert!(!unify_types(&Ty::tvar("X"), &Ty::named("Vec", vec![Ty::tvar("X")]), &flex, &mut env));
}

#[test]
fn t11_adt_layout_sizing_alignment_and_zero_tag_singleton() {
    let mut reg = sample_option_result_registry();
    reg.register(AdtDef { name: "Never".into(), type_params: vec![], variants: vec![], span: sp() }).unwrap();
    reg.register(AdtDef {
        name: "Wrap64".into(), type_params: vec![],
        variants: vec![VariantDef { name: "Only".into(), kind: VariantKind::Tuple(vec![Ty::u64()]), discriminant: 0 }],
        span: sp(),
    }).unwrap();
    reg.register(AdtDef {
        name: "Color".into(), type_params: vec![],
        variants: vec![
            VariantDef { name: "Red".into(), kind: VariantKind::Unit, discriminant: 0 },
            VariantDef { name: "Green".into(), kind: VariantKind::Unit, discriminant: 1 },
            VariantDef { name: "Blue".into(), kind: VariantKind::Unit, discriminant: 2 },
        ],
        span: sp(),
    }).unwrap();
    let never = reg.compute_layout("Never", &[], sp()).unwrap();
    assert_eq!((never.tag_bytes, never.total_size), (0, 0));
    let wrap = reg.compute_layout("Wrap64", &[], sp()).unwrap();
    assert_eq!((wrap.tag_bytes, wrap.total_size, wrap.total_align, wrap.is_copy), (0, 8, 8, true));
    let color = reg.compute_layout("Color", &[], sp()).unwrap();
    assert_eq!((color.tag_bytes, color.total_size, color.total_align, color.is_copy), (1, 1, 1, true));
    let opt_u64 = reg.compute_layout("Option", &[Ty::u64()], sp()).unwrap();
    assert_eq!((opt_u64.tag_bytes, opt_u64.total_size, opt_u64.total_align, opt_u64.is_copy), (1, 16, 8, true));
    assert_eq!(opt_u64.variants[1].payload_offset, 8);
    let res_str = reg.compute_layout("Result", &[Ty::u8(), Ty::Str], sp()).unwrap();
    assert_eq!((res_str.total_size, res_str.total_align, res_str.is_copy), (24, 8, false));
}

#[test]
fn t12_adt_recursive_indirection_requires_handle() {
    let mut reg = AdtRegistry::new();
    reg.register(AdtDef {
        name: "BadList".into(), type_params: vec![],
        variants: vec![
            VariantDef { name: "Nil".into(), kind: VariantKind::Unit, discriminant: 0 },
            VariantDef { name: "Cons".into(), kind: VariantKind::Tuple(vec![Ty::u64(), Ty::named("BadList", vec![])]), discriminant: 1 },
        ],
        span: sp(),
    }).unwrap();
    reg.register(AdtDef {
        name: "GoodList".into(), type_params: vec![],
        variants: vec![
            VariantDef { name: "Nil".into(), kind: VariantKind::Unit, discriminant: 0 },
            VariantDef { name: "Cons".into(), kind: VariantKind::Tuple(vec![Ty::u64(), Ty::handle(Ty::named("GoodList", vec![]))]), discriminant: 1 },
        ],
        span: sp(),
    }).unwrap();
    assert!(matches!(reg.check_indirection("BadList", sp()), Err(AdtError::InfiniteSizeCycle { .. })));
    let good = reg.compute_layout("GoodList", &[], sp()).unwrap();
    assert_eq!((good.tag_bytes, good.total_size, good.total_align, good.is_copy), (1, 24, 8, true));
}

#[test]
fn t13_match_non_exhaustive_emits_concrete_witness() {
    let mut reg = sample_option_result_registry();
    reg.register(AdtDef { name: "Never".into(), type_params: vec![], variants: vec![], span: sp() }).unwrap();
    let res_ty = Ty::named("Result", vec![Ty::u64(), Ty::Str]);
    let rep = reg.check_match(
        &res_ty,
        &[arm(0, Pattern::Variant { enum_name: Some("Result".into()), variant: "Ok".into(), fields: vec![Pattern::Wildcard] })],
        4, sp(),
    ).unwrap();
    assert!(!rep.exhaustive);
    assert_eq!(rep.missing_witnesses, vec!["Result::Err(_)"]);
    // Uninhabited `Err(Never)` makes matching solely `Result::Ok(_)` vacuously exhaustive.
    let infallible = Ty::named("Result", vec![Ty::u64(), Ty::named("Never", vec![])]);
    let inf_rep = reg.check_match(
        &infallible,
        &[arm(0, Pattern::Variant { enum_name: Some("Result".into()), variant: "Ok".into(), fields: vec![Pattern::Wildcard] })],
        4, sp(),
    ).unwrap();
    assert!(inf_rep.exhaustive);
}

#[test]
fn t14_match_unreachable_arm_and_guarded_arm_soundness() {
    let reg = AdtRegistry::new();
    let rep = reg.check_match(
        &Ty::Bool,
        &[guarded_arm(0, Pattern::BoolLit(true)), arm(1, Pattern::BoolLit(false))],
        4, sp(),
    ).unwrap();
    assert!(!rep.exhaustive && rep.missing_witnesses == vec!["true"]);
    let rep2 = reg.check_match(
        &Ty::Bool,
        &[arm(0, Pattern::BoolLit(true)), arm(1, Pattern::Wildcard), arm(2, Pattern::BoolLit(false))],
        4, sp(),
    ).unwrap();
    assert!(rep2.exhaustive && rep2.unreachable_arms == vec![2]);
}

#[test]
fn t15_match_nested_variant_and_tuple_coverage() {
    let reg = sample_option_result_registry();
    let ty = Ty::Tuple(vec![Ty::named("Option", vec![Ty::Bool]), Ty::Bool]);
    let some = |p| Pattern::Variant { enum_name: Some("Option".into()), variant: "Some".into(), fields: vec![p] };
    let none = || Pattern::Variant { enum_name: Some("Option".into()), variant: "None".into(), fields: vec![] };
    let partial = reg.check_match(&ty, &[
        arm(0, Pattern::Tuple(vec![none(), Pattern::Wildcard])),
        arm(1, Pattern::Tuple(vec![some(Pattern::BoolLit(true)), Pattern::Wildcard])),
        arm(2, Pattern::Tuple(vec![some(Pattern::BoolLit(false)), Pattern::BoolLit(false)])),
    ], 4, sp()).unwrap();
    assert!(!partial.exhaustive);
    assert_eq!(partial.missing_witnesses, vec!["(Option::Some(false), true)"]);

    let full = reg.check_match(&ty, &[
        arm(0, Pattern::Tuple(vec![none(), Pattern::Wildcard])),
        arm(1, Pattern::Tuple(vec![some(Pattern::BoolLit(true)), Pattern::Wildcard])),
        arm(2, Pattern::Tuple(vec![some(Pattern::BoolLit(false)), Pattern::BoolLit(false)])),
        arm(3, Pattern::Tuple(vec![some(Pattern::BoolLit(false)), Pattern::BoolLit(true)])),
    ], 4, sp()).unwrap();
    assert!(full.exhaustive && full.unreachable_arms.is_empty());
}

#[test]
fn t16_match_finite_u8_and_i8_interval_union_exhaustiveness() {
    let reg = AdtRegistry::new();
    let covered = reg.check_match(&Ty::u8(), &[
        arm(0, Pattern::IntRange { start: 0, end: 100, inclusive: true }),
        arm(1, Pattern::IntRange { start: 80, end: 200, inclusive: false }),
        arm(2, Pattern::IntRange { start: 200, end: 255, inclusive: true }),
    ], 4, sp()).unwrap();
    assert!(covered.exhaustive && covered.unreachable_arms.is_empty());

    let gap = reg.check_match(&Ty::u8(), &[
        arm(0, Pattern::IntRange { start: 0, end: 41, inclusive: true }),
        arm(1, Pattern::IntRange { start: 43, end: 255, inclusive: true }),
    ], 4, sp()).unwrap();
    assert!(!gap.exhaustive && gap.missing_witnesses == vec!["42"]);

    let i8_gap = reg.check_match(&Ty::i8(), &[
        arm(0, Pattern::IntRange { start: -128, end: -1, inclusive: true }),
        arm(1, Pattern::IntRange { start: 10, end: 127, inclusive: true }),
    ], 4, sp()).unwrap();
    assert!(!i8_gap.exhaustive && i8_gap.missing_witnesses == vec!["0..=9"]);
    // Redundant subrange inside previously covered union is flagged unreachable.
    let red = reg.check_match(&Ty::u8(), &[
        arm(0, Pattern::IntRange { start: 0, end: 255, inclusive: true }),
        arm(1, Pattern::int_lit(77)),
    ], 4, sp()).unwrap();
    assert!(red.exhaustive && red.unreachable_arms == vec![1]);
}

#[test]
fn t17_match_u64_wide_range_boundary_without_overflow() {
    let reg = AdtRegistry::new();
    let rep = reg.check_match(&Ty::u64(), &[
        arm(0, Pattern::IntRange { start: 0, end: (u64::MAX - 1) as i128, inclusive: true }),
    ], 4, sp()).unwrap();
    assert!(!rep.exhaustive && rep.missing_witnesses == vec![u64::MAX.to_string()]);
    assert!(matches!(
        reg.check_match(&Ty::u8(), &[arm(0, Pattern::IntRange { start: 0, end: 256, inclusive: true })], 4, sp()),
        Err(AdtError::InvalidPattern { .. })
    ));
}

#[test]
fn t18_closure_capture_modes_and_flat_env_lowering() {
    let mut scope = BTreeMap::from([
        ("count".into(), VarBinding::new("count", Ty::u64())),
        ("label".into(), VarBinding::new("label", Ty::Str)),
        ("buf".into(), VarBinding::new("buf", Ty::named("Buffer", vec![]))),
        ("shadow".into(), VarBinding::new("shadow", Ty::u8())),
    ]);
    let cl = ClosureExpr {
        id: 3, name_hint: "render".into(),
        params: vec![("shadow".into(), Ty::u8())],
        ret: Ty::u64(), declared_effects: EffectRow::pure(), expected_effects: Some(EffectRow::IO),
        move_owned: false,
        body: vec![
            ClosureStmt::LetLocal { name: "tmp".into(), ty: Ty::u32() },
            ClosureStmt::ReadVar("tmp".into()),
            ClosureStmt::ReadVar("shadow".into()),
            ClosureStmt::ReadVar("count".into()),
            ClosureStmt::ReadVar("label".into()),
            ClosureStmt::MoveVar("buf".into()),
        ],
        escape: EscapeSite::NonEscapingCallArg { callee: "for_each".into() },
        span: sp(),
    };
    let low = analyze_and_lower_closure(&cl, &mut scope).unwrap();
    assert_eq!(low.free_vars, vec!["buf", "count", "label"]);
    let mode_of = |n: &str| low.captures.iter().find(|c| c.name == n).unwrap().mode;
    assert_eq!(mode_of("count"), CaptureMode::ByValueCopy);
    assert_eq!(mode_of("label"), CaptureMode::BySharedRef);
    assert_eq!(mode_of("buf"), CaptureMode::ByUniqueMove);
    assert_eq!(low.env_struct.name, "__vuro_env_render_3");
    assert_eq!(low.env_struct.layout, LayoutInfo::new(40, 8)); // Buffer(24) + u64(8) + &str(8)
    assert_eq!(low.static_fn.name, "__vuro_closure_render_3");
    assert_eq!(low.static_fn.env_pass, EnvPassMode::BySharedRef);
    assert!(scope["buf"].moved && !scope["count"].moved);
}

#[test]
fn t19_closure_escaping_borrow_rejected_return_pool_spawn() {
    for site in [
        EscapeSite::ReturnFromFn,
        EscapeSite::StoreInLongLivedSlot { container: "callbacks_pool".into() },
        EscapeSite::SpawnAcrossAsync,
    ] {
        let mut scope = BTreeMap::from([("text".into(), VarBinding::new("text", Ty::Str))]);
        let cl = ClosureExpr {
            id: 1, name_hint: "esc".into(), params: vec![], ret: Ty::Unit,
            declared_effects: EffectRow::pure(), expected_effects: None, move_owned: false,
            body: vec![ClosureStmt::ReadVar("text".into())], escape: site.clone(), span: sp(),
        };
        let errs = analyze_and_lower_closure(&cl, &mut scope).unwrap_err();
        assert!(matches!(errs[0], ClosureError::EscapingCapture { mode: CaptureMode::BySharedRef, .. }), "site={site:?}");

        let mut ref_scope = BTreeMap::from([("r".into(), VarBinding::new("r", Ty::shared_ref(Ty::u64())))]);
        let cl_ref = ClosureExpr { body: vec![ClosureStmt::ReadVar("r".into())], move_owned: true, ..cl };
        let rerrs = analyze_and_lower_closure(&cl_ref, &mut ref_scope).unwrap_err();
        assert!(matches!(rerrs[0], ClosureError::EscapingBorrowedType { .. }), "ref site={site:?}");
    }
}

#[test]
fn t20_closure_copy_and_explicit_move_owned_escape_allowed() {
    let mut scope = BTreeMap::from([
        ("h".into(), VarBinding::new("h", Ty::handle(Ty::named("Node", vec![])))),
        ("buf".into(), VarBinding::new("buf", Ty::named("Buffer", vec![]))),
    ]);
    let cl = ClosureExpr {
        id: 9, name_hint: "task".into(), params: vec![], ret: Ty::u64(),
        declared_effects: EffectRow::ASYNC_IO, expected_effects: Some(EffectRow::ASYNC_IO),
        move_owned: true,
        body: vec![ClosureStmt::ReadVar("h".into()), ClosureStmt::ReadVar("buf".into())],
        escape: EscapeSite::SpawnAcrossAsync, span: sp(),
    };
    let low = analyze_and_lower_closure(&cl, &mut scope).unwrap();
    assert!(low.escapes && low.static_fn.env_pass == EnvPassMode::ByValue);
    assert_eq!(low.env_struct.layout, LayoutInfo::new(32, 8));
}

#[test]
fn t21_closure_double_move_and_use_after_move_rejected() {
    let mk = |id| FnClosureStmt::Closure(ClosureExpr {
        id, name_hint: format!("c{id}"), params: vec![], ret: Ty::Unit,
        declared_effects: EffectRow::pure(), expected_effects: None, move_owned: true,
        body: vec![ClosureStmt::MoveVar("buf".into())],
        escape: EscapeSite::LocalImmediateCall, span: sp(),
    });
    let errs = analyze_function_closures(vec![VarBinding::new("buf", Ty::named("Buffer", vec![]))], &[mk(1), mk(2)]).unwrap_err();
    assert!(matches!(errs[0], ClosureError::UseAfterMove { ref var, .. } if var == "buf"));
}

#[test]
fn t22_closure_effect_subtyping_and_mut_capture_rejected() {
    let mut scope = BTreeMap::from([("x".into(), VarBinding::new("x", Ty::u64()))]);
    let cl = ClosureExpr {
        id: 4, name_hint: "impure".into(), params: vec![], ret: Ty::Unit,
        declared_effects: EffectRow::pure(), expected_effects: Some(EffectRow::pure()),
        move_owned: false,
        body: vec![
            ClosureStmt::Call { callee: "send_pkt".into(), effects: EffectRow::NET, args: vec![] },
            ClosureStmt::MutBorrowVar("x".into()),
        ],
        escape: EscapeSite::LocalImmediateCall, span: sp(),
    };
    let errs = analyze_and_lower_closure(&cl, &mut scope).unwrap_err();
    assert!(errs.iter().any(|e| matches!(e, ClosureError::EffectViolation { excess, .. } if *excess == EffectRow::NET)));
    assert!(errs.iter().any(|e| matches!(e, ClosureError::MutatingCaptureForbidden { ref var, .. } if var == "x")));
}

#[test]
fn t23_async_multi_await_frame_size_packing_overlay() {
    let ir = AsyncFnIr {
        name: "two_phase".into(),
        params: vec![],
        locals: vec![
            AsyncLocal::sized(0, "buf_phase1", Ty::named("Blob", vec![]), 64, 8, false),
            AsyncLocal::sized(1, "buf_phase2", Ty::named("Blob", vec![]), 64, 8, false),
            AsyncLocal::new(2, "out", Ty::i64(), false),
        ],
        ret_ty: Ty::i64(), effects: EffectRow::ASYNC_IO,
        body: vec![
            AsyncStmt::AssignConst { dst: 0, value: 11 },
            AsyncStmt::Await { yield_id: 1, op: AwaitOpKind::PendingToken(10), result_dst: Some(2), live_after: vec![0] },
            AsyncStmt::AssignConst { dst: 1, value: 22 },
            AsyncStmt::Await { yield_id: 2, op: AwaitOpKind::PendingToken(20), result_dst: Some(2), live_after: vec![1] },
            AsyncStmt::AddLocal { dst: 2, lhs: 1, rhs: 2 },
            AsyncStmt::Return(Some(2)),
        ],
        span: sp(),
    };
    let sm = lower_async_fn(&ir).unwrap();
    assert_eq!(sm.suspended_count(), 2);
    assert_eq!(sm.unpacked_sum_size, 136);
    assert_eq!(sm.max_state_payload, 64);
    assert_eq!(sm.frame_size, 72); // 1B tag padded to 8B + max(64B, 64B) = 72B << 136B
    let mut wakes = DeterministicWakeQueue::new();
    let mut frame = AsyncFrame::new(&sm, &[]);
    assert!(matches!(frame.poll(&sm, &mut wakes), PollOutcome::Pending { yield_id: 1, waiting_token: 10, .. }));
    assert_eq!(frame.saved_slot_ids(), vec![0]);
    wakes.complete(10, 5);
    wakes.schedule_timer(1_000, 20, 30);
    assert!(matches!(frame.poll(&sm, &mut wakes), PollOutcome::Pending { yield_id: 2, waiting_token: 20, .. }));
    assert_eq!(frame.saved_slot_ids(), vec![1]);
    wakes.advance_ns(1_000);
    assert_eq!(frame.poll(&sm, &mut wakes), PollOutcome::Ready(52));
}

#[test]
fn t24_async_branch_loop_execution_and_borrow_across_await() {
    let ir = AsyncFnIr {
        name: "branch_loop".into(),
        params: vec![AsyncLocal::new(0, "flag", Ty::i64(), false)],
        locals: vec![
            AsyncLocal::new(1, "acc", Ty::i64(), false),
            AsyncLocal::new(2, "cnt", Ty::i64(), false),
            AsyncLocal::new(3, "tmp", Ty::i64(), false),
            AsyncLocal::new(4, "r", Ty::shared_ref(Ty::i64()), false),
        ],
        ret_ty: Ty::i64(), effects: EffectRow::ASYNC_IO,
        body: vec![
            AsyncStmt::AssignConst { dst: 1, value: 0 },
            // Scoped borrow properly ended BEFORE await is accepted.
            AsyncStmt::BorrowLocal { dst_ref: 4, src: 1, mutable: false },
            AsyncStmt::EndBorrow { dst_ref: 4 },
            AsyncStmt::IfNonZero {
                cond: 0,
                then_body: vec![
                    AsyncStmt::AssignConst { dst: 2, value: 3 },
                    AsyncStmt::Loop {
                        cond: 2, max_iters: 10, step_dec: 2,
                        body: vec![
                            AsyncStmt::Await { yield_id: 1, op: AwaitOpKind::Ready(7), result_dst: Some(3), live_after: vec![] },
                            AsyncStmt::AddLocal { dst: 1, lhs: 1, rhs: 3 },
                        ],
                    },
                ],
                else_body: vec![AsyncStmt::Await { yield_id: 2, op: AwaitOpKind::Ready(99), result_dst: Some(1), live_after: vec![] }],
            },
            AsyncStmt::Return(Some(1)),
        ],
        span: sp(),
    };
    let sm = lower_async_fn(&ir).unwrap();
    let mut q = DeterministicWakeQueue::new();
    assert_eq!(AsyncFrame::new(&sm, &[1]).poll(&sm, &mut q), PollOutcome::Ready(21));
    assert_eq!(AsyncFrame::new(&sm, &[0]).poll(&sm, &mut q), PollOutcome::Ready(99));

    let bad = AsyncFnIr {
        body: vec![
            AsyncStmt::AssignConst { dst: 1, value: 5 },
            AsyncStmt::BorrowLocal { dst_ref: 4, src: 1, mutable: true },
            AsyncStmt::Await { yield_id: 1, op: AwaitOpKind::PendingToken(1), result_dst: None, live_after: vec![] },
        ],
        ..ir
    };
    let errs = lower_async_fn(&bad).unwrap_err();
    assert!(matches!(errs[0], AsyncLowerError::BorrowAcrossAwait { yield_id: 1, .. }));
}

#[test]
fn t25_async_cancel_drop_lifo_order_and_repoll_poisoning() {
    let ir = AsyncFnIr {
        name: "with_res".into(), params: vec![],
        locals: vec![
            AsyncLocal::new(0, "r1", Ty::named("Resource", vec![]), true),
            AsyncLocal::new(1, "r2", Ty::named("Resource", vec![]), true),
            AsyncLocal::new(2, "r3", Ty::named("Resource", vec![]), true),
        ],
        ret_ty: Ty::i64(), effects: EffectRow::ASYNC_IO,
        body: vec![
            AsyncStmt::InitResource { dst: 0, tag: 101 },
            AsyncStmt::InitResource { dst: 1, tag: 202 },
            AsyncStmt::InitResource { dst: 2, tag: 303 },
            AsyncStmt::DropLocal { local: 1 }, // Released early before yield.
            AsyncStmt::Await { yield_id: 5, op: AwaitOpKind::PendingToken(555), result_dst: None, live_after: vec![] },
            AsyncStmt::Return(Some(0)),
        ],
        span: sp(),
    };
    let sm = lower_async_fn(&ir).unwrap();
    let mut q = DeterministicWakeQueue::new();
    let mut f = AsyncFrame::new(&sm, &[]);
    assert!(matches!(f.poll(&sm, &mut q), PollOutcome::Pending { yield_id: 5, .. }));
    assert_eq!(f.cancel(&sm), PollOutcome::Canceled { dropped_locals: vec![2, 0], dropped_tags: vec![303, 101] });
    assert_eq!(f.state_id(), sm.poisoned_state);
    assert_eq!(f.poll(&sm, &mut q), PollOutcome::Poisoned);
    assert_eq!(f.cancel(&sm), PollOutcome::Poisoned);
}

#[test]
fn t26_async_live_net_reactor_nop_and_timer_bridge() {
    let ir = AsyncFnIr {
        name: "live_io".into(),
        params: vec![AsyncLocal::new(0, "base", Ty::i64(), false)],
        locals: vec![
            AsyncLocal::new(1, "r_nop", Ty::i64(), false),
            AsyncLocal::new(2, "r_tmr", Ty::i64(), false),
            AsyncLocal::new(3, "res", Ty::named("Resource", vec![]), true),
        ],
        ret_ty: Ty::i64(), effects: EffectRow::ASYNC_IO,
        body: vec![
            AsyncStmt::InitResource { dst: 3, tag: 9 },
            AsyncStmt::Await { yield_id: 1, op: AwaitOpKind::ReactorNop { user_data: 0xAA01 }, result_dst: Some(1), live_after: vec![0] },
            AsyncStmt::Await { yield_id: 2, op: AwaitOpKind::ReactorTimer { timer_id: 19, duration_ns: 200_000, user_data: 0xAA02 }, result_dst: Some(2), live_after: vec![0, 1] },
            AsyncStmt::AddLocal { dst: 0, lhs: 0, rhs: 1 },
            AsyncStmt::AddLocal { dst: 0, lhs: 0, rhs: 2 },
            AsyncStmt::Return(Some(0)),
        ],
        span: sp(),
    };
    let sm = lower_async_fn(&ir).unwrap();
    let mut bridge = ReactorBridge::new().expect("create live NetReactor");
    let mut frame = AsyncFrame::new(&sm, &[40]);
    let rep = bridge.drive_to_completion(&sm, &mut frame, 100, 32).expect("drive reactor");
    assert_eq!(rep.submitted_ops, 2);
    let nop = rep.completions.iter().find(|c| c.user_data == 0xAA01 && c.op_kind == ReactorOpKind::Nop as u8).expect("nop completion");
    let tmr = rep.completions.iter().find(|c| c.user_data == 0xAA02 && c.op_kind == ReactorOpKind::Timer as u8 && c.result >= 1).expect("timer completion");
    assert_eq!(rep.outcome, PollOutcome::Ready(40 + nop.result as i64 + tmr.result as i64));

    // Also verify canceling a live armed reactor timer executes LIFO drop cleanly.
    let mut f2 = AsyncFrame::new(&sm, &[1]);
    let mut w = DeterministicWakeQueue::new();
    w.complete(0xAA01, 0);
    let p = f2.poll(&sm, &mut w);
    let PollOutcome::Pending { waiting_op, .. } = p else { panic!("expected timer pending") };
    assert!(bridge.submit_op(waiting_op).unwrap());
    assert_eq!(bridge.cancel_frame(&sm, &mut f2).unwrap(), PollOutcome::Canceled { dropped_locals: vec![3], dropped_tags: vec![9] });
}

#[test]
fn t27_parser_roundtrip_full_v14_module_and_json_summary() {
    let src = r#"
module demo::app_core;
trait Metric { fn score(self: Self) -> u64 effect(pure); }
impl Metric for u64 { fn score(self: u64) -> u64 effect(pure) {} }
enum Event { Idle, Tick(u8), Move { x: i32, y: i32 } }
fn run_pure(cb: fn(u64) -> u64 effect(pure)) -> u64 effect(pure) { return 0; }
fn eval<T: Metric>(v: T) -> u64 effect(pure) { Metric::score(v); return v; }
fn main_entry(ev: Event, seed: u64, pool: Pool<u64>) -> u64 effect(pure) {
    eval::<u64>(seed);
    run_pure(|n: u64| -> u64 effect(pure) { n; seed; });
    pool.insert(move |n: u64| -> u64 effect(pure) { n; seed; });
    match ev {
        Idle => 0,
        Event::Tick(0..=127) => 1,
        Event::Tick(128..=255) => 2,
        Event::Move { y: b, x: a } => a,
    }
    return seed;
}
async fn workflow(start: i64) -> i64 effect(async_io) {
    let a: i64 = await ready(12);
    let b: i64 = start + a;
    return b;
}
"#;
    let checked = check_module(src).expect("valid v1.4 module checks cleanly");
    assert_eq!(checked.module_name, "demo::app_core");
    assert!(checked.mono_table.instances.contains_key("eval__u64"));
    assert_eq!(checked.lowered_closures.len(), 2);
    assert_eq!(checked.adt_layouts["Event"].total_size, 12);
    let json = checked.to_json();
    assert!(json.contains("\"status\":\"ok\"") && json.contains("\"eval__u64\""));
}

#[test]
fn t28_parser_and_checker_json_diagnostics_fix_hints() {
    let src = r#"
module bad::diag_check;
enum Status { Ok(u8), Fail(str) }
fn net_op() -> u64 effect(net) { return 1; }
fn need_pure(cb: fn() -> u64 effect(pure)) -> u64 effect(pure) { return 0; }
fn broken(s: Status) {
    need_pure(|| -> u64 effect(pure) { net_op(); });
    match s {
        Status::Ok(0..=200) => 1,
    }
}
"#;
    let diags = check_module(src).unwrap_err();
    assert!(diags.iter().any(|d| d.code == "E1425" && d.message.contains("201..=255") && d.message.contains("Status::Fail(_)")));
    assert!(diags.iter().any(|d| d.code == "E1443" && d.message.contains("net")));
    let json = diags_to_json(&diags);
    assert!(json.contains("\"status\":\"error\"") && json.contains("\"fix_hint\":"));
}
