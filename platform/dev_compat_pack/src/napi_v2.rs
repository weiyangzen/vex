//! `vuro-napi` v2 Async Worker Header & Zero-Copy `ExternalBufferLeaseV2` TypedArray Bridge Generator.

use std::fmt::Write as _;
use std::mem::size_of;

use vuro_c11::{compile_vx_to_c11, C11EmitOptions, TargetKind};
use vuro_host_abi_v2::{
    crc32_ieee, ExternalBufferLeaseV2, ShmRegion, VuroBufferLeaseV2, VuroLeaseTokenV2,
    VURO_BUF_V2_ATTACHED, VURO_BUF_V2_PINNED, VURO_CAP_BUF_ALL, VURO_LEASE_V2_MAGIC,
};
use vuro_v12::{ExportTarget, HirV12Type, ScalarType};

use crate::json_fix::check_and_fix;

pub const VURO_NAPI_V2_ASYNC_HEADER: &str = include_str!("../include/vuro_napi_v2_async.h");

/// Returns the canonical ISO C11 `vuro_napi_v2_async.h` header after compile-time ABI verification
/// against `vuro-host-abi-v2` (`VuroBufferLeaseV2` == 64B, `VuroLeaseTokenV2` == 24B, `VURO_LEASE_V2_MAGIC`).
pub fn emit_napi_v2_async_header() -> &'static str {
    const _: () = {
        assert!(size_of::<VuroBufferLeaseV2>() == 64);
        assert!(size_of::<VuroLeaseTokenV2>() == 24);
        assert!(VURO_LEASE_V2_MAGIC == 0x564C_5332);
    };
    VURO_NAPI_V2_ASYNC_HEADER
}

/// Verifies `ExternalBufferLeaseV2` shared-memory read/write pin/release parity with `vuro-host-abi-v2`.
pub fn verify_host_abi_v2_lease_roundtrip(payload: &[u8]) -> Result<u32, String> {
    let cap = payload.len().max(64).next_power_of_two().max(256);
    let shm = ShmRegion::new_anonymous(4096 + cap).map_err(|e| format!("shm error: {e:?}"))?;
    let lease = ExternalBufferLeaseV2::init_attached(&shm, 0, 256, cap as u64, VURO_CAP_BUF_ALL)
        .map_err(|e| format!("lease init error: {e:?}"))?;
    assert_eq!(lease.state(), VURO_BUF_V2_ATTACHED);
    {
        let mut wg = lease.acquire_write().map_err(|e| format!("write lease: {e:?}"))?;
        assert_eq!(lease.state(), VURO_BUF_V2_PINNED);
        let dst = wg.as_mut_slice().map_err(|e| format!("mut slice: {e:?}"))?;
        dst[..payload.len()].copy_from_slice(payload);
    }
    assert_eq!(lease.state(), VURO_BUF_V2_ATTACHED);
    let rg = lease.acquire_read().map_err(|e| format!("read lease: {e:?}"))?;
    let src = rg.as_slice().map_err(|e| format!("read slice: {e:?}"))?;
    Ok(crc32_ieee(&src[..payload.len()]))
}

/// Compiles (and auto-heals if needed) a `.vuro` module containing `@export(napi)` functions
/// into a complete ISO C11 N-API v2 async Promise + zero-copy `ExternalBufferLeaseV2` bridge.
pub fn generate_napi_v2_bridge(path: &str, vuro_src: &str) -> Result<String, String> {
    let healed = check_and_fix(path, vuro_src);
    let effective = if healed.healed_valid { healed.healed_source.as_str() } else { vuro_src };
    let opts = C11EmitOptions { target: TargetKind::C11, entry_fn: None, emit_main_harness: false };
    let (hir, c11_core) = compile_vx_to_c11(path, effective, &opts)?;

    let mut out = String::with_capacity(VURO_NAPI_V2_ASYNC_HEADER.len() + c11_core.len() + 2048);
    out.push_str(emit_napi_v2_async_header());
    out.push('\n');
    out.push_str(&c11_core);
    out.push_str("\n/* === Generated VURO N-API v2 Async Worker Wrappers === */\n");

    let napi_exports: Vec<_> = hir
        .exports
        .iter()
        .filter(|e| matches!(e.target, ExportTarget::Napi { .. }))
        .collect();

    for exp in &napi_exports {
        let Some(func) = hir.find_function(&exp.fn_name) else { continue; };
        let fn_name = &func.name;
        let _ = writeln!(out, "static int32_t vuro_napi_v2_worker_{fn_name}(vuro_napi_v2_task_t *task) {{");
        let mut call_args = Vec::new();
        let mut view_idx = 0usize;
        let mut scalar_idx = 0usize;

        for (pi, param) in func.params.iter().enumerate() {
            match &param.ty {
                HirV12Type::Slice(elem) => {
                    let elem_c = scalar_elem_c_type(elem);
                    let slice_ty = format!("vuro_slice_{}_t", scalar_mangle(elem));
                    let _ = writeln!(
                        out,
                        "    {slice_ty} _arg{pi} = {{ ({elem_c} *)(void *)task->views[{view_idx}].ptr, (uint64_t)task->views[{view_idx}].elem_len }};"
                    );
                    call_args.push(if param.is_inout { format!("&_arg{pi}") } else { format!("_arg{pi}") });
                    view_idx += 1;
                }
                HirV12Type::Scalar(sc) => {
                    let cty = c_scalar(*sc);
                    let _ = writeln!(out, "    {cty} _arg{pi} = ({cty})task->scalar_args[{scalar_idx}];");
                    call_args.push(if param.is_inout { format!("&_arg{pi}") } else { format!("_arg{pi}") });
                    scalar_idx += 1;
                }
                _ => {
                    let _ = writeln!(out, "    (void)task;");
                }
            }
        }

        match &func.ret_ty {
            HirV12Type::Scalar(sc) => {
                let cty = c_scalar(*sc);
                let _ = writeln!(out, "    {cty} _ret = ({cty})0;");
                call_args.push("&_ret".into());
                let _ = writeln!(out, "    int32_t _st = vuro_export_{fn_name}({});", call_args.join(", "));
                let _ = writeln!(out, "    if (_st == 0) {{ task->result_f64 = (double)_ret; }}");
                let _ = writeln!(out, "    return _st;\n}}");
            }
            HirV12Type::Result { ok, .. } => match ok.as_ref() {
                HirV12Type::Scalar(sc) => {
                    let cty = c_scalar(*sc);
                    let _ = writeln!(out, "    {cty} _ret = ({cty})0;");
                    call_args.push("&_ret".into());
                    let _ = writeln!(out, "    int32_t _st = vuro_export_{fn_name}({});", call_args.join(", "));
                    let _ = writeln!(out, "    if (_st == 0) {{ task->result_f64 = (double)_ret; }}");
                    let _ = writeln!(out, "    return _st;\n}}");
                }
                _ => {
                    let _ = writeln!(out, "    task->result_f64 = 0.0;");
                    let _ = writeln!(out, "    return vuro_export_{fn_name}({});\n}}", call_args.join(", "));
                }
            },
            _ => {
                let _ = writeln!(out, "    task->result_f64 = 0.0;");
                let _ = writeln!(out, "    return vuro_export_{fn_name}({});\n}}", call_args.join(", "));
            }
        }

        let _ = writeln!(
            out,
            "VURO_INLINE int32_t vuro_napi_v2_enqueue_{fn_name}(napi_env env, const vuro_napi_v2_leased_view_t *views, size_t view_count, const double *scalars, size_t scalar_count, napi_value *out_promise) {{\n\
             \x20   if (view_count > VURO_NAPI_V2_MAX_VIEWS || scalar_count > 8u) {{ return VURO_NAPI_V2_ERR_OOB; }}\n\
             \x20   vuro_napi_v2_task_t *task = vuro_napi_v2_alloc_task(vuro_napi_v2_worker_{fn_name});\n\
             \x20   if (task == NULL) {{ return VURO_NAPI_V2_ERR_NULL; }}\n\
             \x20   task->view_count = view_count;\n\
             \x20   for (size_t i = 0u; i < view_count; ++i) {{ task->views[i] = views[i]; }}\n\
             \x20   for (size_t j = 0u; j < scalar_count; ++j) {{ task->scalar_args[j] = scalars[j]; }}\n\
             \x20   int32_t st = vuro_napi_v2_spawn_async(env, \"vuro::{fn_name}_async\", task, out_promise);\n\
             \x20   if (st != VURO_NAPI_V2_OK) {{ free(task); }}\n\
             \x20   return st;\n\
             }}"
        );

        let _ = writeln!(out, "#ifdef VURO_ENABLE_NAPI");
        let _ = writeln!(
            out,
            "static napi_value vuro_napi_v2_js_{fn_name}_async(napi_env env, napi_callback_info info) {{\n\
             \x20   size_t argc = {}u;\n\
             \x20   napi_value argv[{}];\n\
             \x20   if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < {}u) {{\n\
             \x20       napi_throw_error(env, \"VURO_ARITY\", \"insufficient arguments\");\n\
             \x20       return NULL;\n\
             \x20   }}\n\
             \x20   vuro_napi_v2_task_t *task = vuro_napi_v2_alloc_task(vuro_napi_v2_worker_{fn_name});\n\
             \x20   if (task == NULL) {{ napi_throw_error(env, \"VURO_OOM\", \"alloc failed\"); return NULL; }}",
            func.params.len(),
            func.params.len().max(1),
            func.params.len()
        );
        let mut js_v = 0usize;
        let mut js_s = 0usize;
        for (pi, param) in func.params.iter().enumerate() {
            match &param.ty {
                HirV12Type::Slice(_) => {
                    let is_mut_c = if param.is_inout { "true" } else { "false" };
                    let caps_c = if param.is_inout { "VURO_CAP_BUF_ALL" } else { "VURO_CAP_BUF_READ" };
                    let _ = writeln!(
                        out,
                        "    {{ napi_typedarray_type _tt = napi_uint8_array; size_t _el = 0u, _bo = 0u; void *_p = NULL; napi_value _ab = NULL; size_t _ablen = 0u; void *_abp = NULL;\n\
                         \x20     if (napi_get_typedarray_info(env, argv[{pi}], &_tt, &_el, &_p, &_ab, &_bo) != napi_ok ||\n\
                         \x20         napi_get_arraybuffer_info(env, _ab, &_abp, &_ablen) != napi_ok) {{\n\
                         \x20         for (size_t k = 0u; k < {js_v}u; ++k) {{ (void)vuro_napi_v2_unpin_view(&task->views[k]); }}\n\
                         \x20         free(task); napi_throw_error(env, \"VURO_TYPE\", \"expected TypedArray\"); return NULL;\n\
                         \x20     }}\n\
                         \x20     vuro_napi_v2_lease_init(&task->inline_leases[{js_v}], (uint64_t)_ablen, {caps_c}, 0u);\n\
                         \x20     if (vuro_napi_v2_pin_typedarray(env, argv[{pi}], &task->inline_leases[{js_v}], {is_mut_c}, &task->views[{js_v}]) != VURO_NAPI_V2_OK) {{\n\
                         \x20         for (size_t k = 0u; k < {js_v}u; ++k) {{ (void)vuro_napi_v2_unpin_view(&task->views[k]); }}\n\
                         \x20         free(task); napi_throw_error(env, \"VURO_LEASE\", \"TypedArray lease pin failed\"); return NULL;\n\
                         \x20     }} }}"
                    );
                    js_v += 1;
                }
                HirV12Type::Scalar(_) => {
                    let _ = writeln!(out, "    if (napi_get_value_double(env, argv[{pi}], &task->scalar_args[{js_s}]) != napi_ok) {{");
                    let _ = writeln!(out, "        for (size_t k = 0u; k < {js_v}u; ++k) {{ (void)vuro_napi_v2_unpin_view(&task->views[k]); }}");
                    let _ = writeln!(out, "        free(task); napi_throw_error(env, \"VURO_TYPE\", \"expected number\"); return NULL;\n    }}");
                    js_s += 1;
                }
                _ => {}
            }
        }
        let _ = writeln!(
            out,
            "    task->view_count = {js_v}u;\n\
             \x20   napi_value promise = NULL;\n\
             \x20   int32_t st = vuro_napi_v2_spawn_async(env, \"vuro::{fn_name}_async\", task, &promise);\n\
             \x20   if (st != VURO_NAPI_V2_OK) {{\n\
             \x20       free(task);\n\
             \x20       napi_throw_error(env, st == VURO_NAPI_V2_ERR_ALIAS ? \"VURO_NOALIAS\" : \"VURO_ASYNC\", \"async spawn rejected\");\n\
             \x20       return NULL;\n\
             \x20   }}\n\
             \x20   return promise;\n\
             }}\n\
             #endif"
        );
    }

    if !napi_exports.is_empty() {
        let _ = writeln!(out, "#ifdef VURO_ENABLE_NAPI");
        let _ = writeln!(out, "napi_value napi_register_module_v1(napi_env env, napi_value exports) {{");
        for exp in &napi_exports {
            let n = &exp.fn_name;
            let _ = writeln!(
                out,
                "    {{ napi_value _fn = NULL; if (napi_create_function(env, \"{n}_async\", NAPI_AUTO_LENGTH, vuro_napi_v2_js_{n}_async, NULL, &_fn) == napi_ok) {{ (void)napi_set_named_property(env, exports, \"{n}_async\", _fn); }} }}"
            );
        }
        let _ = writeln!(out, "    return exports;\n}}\n#endif");
    }

    Ok(out)
}

fn c_scalar(sc: ScalarType) -> &'static str {
    match sc {
        ScalarType::U8 | ScalarType::U8Clamped => "uint8_t",
        ScalarType::I8 => "int8_t",
        ScalarType::U16 | ScalarType::F16 => "uint16_t",
        ScalarType::I16 => "int16_t",
        ScalarType::U32 => "uint32_t",
        ScalarType::I32 => "int32_t",
        ScalarType::U64 => "uint64_t",
        ScalarType::I64 => "int64_t",
        ScalarType::F32 => "float",
        ScalarType::F64 => "double",
    }
}

fn scalar_elem_c_type(ty: &HirV12Type) -> &'static str {
    match ty {
        HirV12Type::Scalar(sc) => c_scalar(*sc),
        _ => "uint8_t",
    }
}

fn scalar_mangle(ty: &HirV12Type) -> &'static str {
    match ty {
        HirV12Type::Scalar(sc) => sc.as_str(),
        _ => "u8",
    }
}
