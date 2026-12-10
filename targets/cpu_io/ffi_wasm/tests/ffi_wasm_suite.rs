//! Integration suite for `vuro-ffi-wasm` (CIO-004):
//! C11/Rust ABI layout parity, 1M-element zero-copy column/Table/VuroStr/Handle/IO roundtrips,
//! WIT parser + `.vuro`/C11 dual codegen, Canonical ABI fuzz + safety bounds, and real `wasm32` emission.

use std::ffi::{c_char, c_int, c_void, CString};
use std::path::{Path, PathBuf};
use std::process::Command;

use vuro_ffi_wasm::c_abi_bridge::{
    vuro_ffi_abi_layout_check, vuro_ffi_handle_pack_roundtrip, vuro_ffi_io_fixed_slice_roundtrip,
    vuro_ffi_str_validate_zero_copy, VURO_FFI_ERR_INVALID_UTF8, VURO_FFI_ERR_MISALIGNED,
};
use vuro_ffi_wasm::{
    build_minimal_wasm_module, compile_c_to_wasm32, emit_c_abi_header, emit_vuro_stubs,
    find_wasm32_toolchain, flatten_value, lift_from_memory, lower_alloc, lower_to_memory,
    parse_wit, size_of_type, unflatten_value, validate_vuro_syntax, validate_wasm_binary,
    CanonValue, LinearMemory, TypeRegistry, VuroErrorC, VuroHandleC, VuroSliceF64, VuroSliceU8,
    VuroTableView, WasmExportKind, WasmValType, WitType, VURO_SLICE_FLAG_UTF8, WASM_MAGIC,
    WASM_VERSION_1,
};
use vuro_io_runtime::FixedBufferSlab;
use vuro_pal::clock;
use vuro_runtime_mem::{ColType, ColumnSlab, Pool, SoaTable, VuroStr, CACHE_LINE_ALIGN};

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

struct DynLib { handle: *mut c_void, path: PathBuf }

impl DynLib {
    fn compile_plugin(tag: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let out = std::env::temp_dir().join(format!("vuro_plugin_{}_{tag}.{ext}", std::process::id()));
        let cc = std::env::var("CC").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            if Path::new("/usr/lib/llvm-20/bin/clang-20").exists() { "/usr/lib/llvm-20/bin/clang-20".into() } else { "clang".into() }
        });
        let st = Command::new(&cc)
            .args(["-std=c11", "-O3", "-shared", "-fPIC", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I"])
            .arg(dir.join("include"))
            .arg(dir.join("tests/native_plugin.c"))
            .arg("-o").arg(&out)
            .output().expect("invoke C11 compiler");
        assert!(st.status.success(), "native_plugin.c compile failed:\n{}", String::from_utf8_lossy(&st.stderr));
        let cpath = CString::new(out.to_str().unwrap()).unwrap();
        let handle = unsafe { dlopen(cpath.as_ptr(), 2 /* RTLD_NOW */) };
        assert!(!handle.is_null(), "dlopen failed for {}", out.display());
        Self { handle, path: out }
    }

    unsafe fn sym<F>(&self, name: &str) -> F {
        let ptr = dlsym(self.handle, CString::new(name).unwrap().as_ptr());
        assert!(!ptr.is_null(), "dlsym missing '{name}'");
        std::mem::transmute_copy(&ptr)
    }
}

impl Drop for DynLib {
    fn drop(&mut self) {
        unsafe { dlclose(self.handle); }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[test]
fn abi_layout_parity_c11_and_rust() {
    let lib = DynLib::compile_plugin("abi");
    let report: unsafe extern "C" fn(*mut u64, *mut u64) -> VuroErrorC = unsafe { lib.sym("plugin_c_abi_layout_report") };
    let (mut rsz, mut ral, mut csz, mut cal) = ([0u64; 5], [0u64; 5], [0u64; 5], [0u64; 5]);
    assert!(unsafe { vuro_ffi_abi_layout_check(rsz.as_mut_ptr(), ral.as_mut_ptr()) }.is_ok());
    assert!(unsafe { report(csz.as_mut_ptr(), cal.as_mut_ptr()) }.is_ok());
    assert_eq!((rsz, ral), (csz, cal));
    assert_eq!((rsz, ral), ([32, 32, 232, 8, 24], [8, 8, 8, 8, 8]));
}

#[test]
fn zero_copy_1m_column_table_str_handle_and_ns_overhead() {
    let lib = DynLib::compile_plugin("zc1m");
    let scale_fn: unsafe extern "C" fn(*mut VuroSliceF64, f64, f64, *mut f64, *mut usize) -> VuroErrorC = unsafe { lib.sym("plugin_scale_f64_inplace") };
    let table_fn: unsafe extern "C" fn(*mut VuroTableView, u32, u32, f64, *mut f64, *mut usize, *mut usize) -> VuroErrorC = unsafe { lib.sym("plugin_table_axpy_masked") };
    let str_fn: unsafe extern "C" fn(*const VuroSliceU8, *mut u64, *mut u64, *mut usize) -> VuroErrorC = unsafe { lib.sym("plugin_utf8_scan_zero_copy") };
    let handle_fn: unsafe extern "C" fn(VuroHandleC) -> VuroHandleC = unsafe { lib.sym("plugin_handle_echo") };
    let noop_fn: unsafe extern "C" fn(u64) -> u64 = unsafe { lib.sym("plugin_noop_call") };

    // 1. 1M-element 64B-aligned ColumnSlab<f64> zero-copy C mutation (in_ptr == out_ptr)
    let mut col = ColumnSlab::<f64>::zeroed(1_000_000).unwrap();
    for (i, slot) in col.as_mut_slice().iter_mut().enumerate() { *slot = (i & 1023) as f64; }
    let in_ptr = col.as_ptr() as usize;
    assert_eq!(in_ptr % CACHE_LINE_ALIGN, 0);
    let mut view = VuroSliceF64::from_column_slab_mut(&mut col);
    let (mut c_sum, mut out_ptr) = (0.0f64, 0usize);
    let t0 = clock::now_ns();
    let err = unsafe { scale_fn(&mut view, 2.0, 1.5, &mut c_sum, &mut out_ptr) };
    let dt_1m_ns = clock::now_ns().saturating_sub(t0);
    assert!(err.is_ok() && in_ptr == out_ptr && col.as_ptr() as usize == out_ptr);
    assert!((col.get(0).unwrap() - 1.5).abs() < 1e-12 && (col.get(10).unwrap() - 21.5).abs() < 1e-12);
    let exp_sum: f64 = col.as_slice().iter().sum();
    assert!((c_sum - exp_sum).abs() / exp_sum.abs().max(1.0) < 1e-12);

    // 2. 64B-aligned SoaTable + ActiveMask zero-copy roundtrip into C
    let mut tbl = SoaTable::new(&[ColType::F64, ColType::F64], 256).unwrap();
    tbl.resize(4096).unwrap();
    for i in 0..4096 {
        tbl.col_slice_mut::<f64>(0).unwrap()[i] = 10.0;
        tbl.col_slice_mut::<f64>(1).unwrap()[i] = i as f64;
        if i % 2 == 1 { tbl.active_mask_mut().clear_bit(i); }
    }
    let (dst_in, src_in) = (tbl.col_ptr_mut(0).unwrap() as usize, tbl.col_ptr_mut(1).unwrap() as usize);
    let mut tview = VuroTableView::from_soa_table(&mut tbl).unwrap();
    let (mut tsum, mut dst_out, mut src_out) = (0.0, 0usize, 0usize);
    assert!(unsafe { table_fn(&mut tview, 0, 1, 0.5, &mut tsum, &mut dst_out, &mut src_out) }.is_ok());
    assert_eq!((dst_in, src_in), (dst_out, src_out));
    assert_eq!((tbl.col_slice::<f64>(0).unwrap()[1], tbl.col_slice::<f64>(0).unwrap()[2]), (10.0, 11.0));

    // 3. UTF-8 VuroStr zero-copy scan & negative ABI guards
    let msg = "VURO🚀ZeroCopy-C-ABI-零拷贝";
    let sview = VuroSliceU8::from_vuro_str(VuroStr::from_str(msg));
    let (mut ascii, mut fnv, mut str_out) = (0u64, 0u64, 0usize);
    assert!(unsafe { str_fn(&sview, &mut ascii, &mut fnv, &mut str_out) }.is_ok());
    assert_eq!((str_out, ascii), (msg.as_ptr() as usize, msg.bytes().filter(|&b| b < 0x80).count() as u64));
    assert_ne!(fnv, 0);

    let mut bad_col = view;
    bad_col.ptr = unsafe { (view.ptr as *mut u8).add(8) as *mut f64 };
    assert_eq!(bad_col.validate().code, VURO_FFI_ERR_MISALIGNED);
    let bad_utf8 = [0xFFu8, 0xFE, 0x80];
    let bad_s = VuroSliceU8 { ptr: bad_utf8.as_ptr() as *mut u8, len: 3, cap: 3, align_bytes: 1, flags: VURO_SLICE_FLAG_UTF8 };
    assert_eq!(unsafe { vuro_ffi_str_validate_zero_copy(&bad_s, std::ptr::null_mut(), std::ptr::null_mut()) }.code, VURO_FFI_ERR_INVALID_UTF8);

    // 4. Generational Handle + FixedBufferSlab zero-copy roundtrip
    let mut pool = Pool::<f64>::new();
    let h = pool.alloc(3.14);
    let hc = VuroHandleC::from_handle(h);
    let mut packed = 0u64;
    assert_eq!(unsafe { handle_fn(hc) }, hc);
    assert_eq!(unsafe { vuro_ffi_handle_pack_roundtrip(h.idx, h.gen, &mut packed) }, hc);
    assert_eq!(packed, h.pack_u64());

    let mut io_slab = FixedBufferSlab::new(2, 512, true).unwrap();
    let lease = io_slab.acquire().unwrap();
    let mut io_slice = VuroSliceU8::from_io_buffer_lease(&mut io_slab, lease).unwrap();
    let mut csum = 0u32;
    assert_eq!((io_slice.ptr as usize) % CACHE_LINE_ALIGN, 0);
    assert!(unsafe { vuro_ffi_io_fixed_slice_roundtrip(&mut io_slice, &mut csum) }.is_ok());
    assert!(io_slab.release(lease).is_ok());

    // 5. Nanosecond C-ABI boundary overhead check (200k calls)
    let (mut acc, c0) = (0x1234_5678u64, clock::now_ns());
    for i in 0..200_000u64 { acc = unsafe { noop_fn(std::hint::black_box(acc ^ i)) }; }
    let ns_per_call = clock::now_ns().saturating_sub(c0) as f64 / 200_000.0;
    std::hint::black_box(acc);
    println!("[METRIC] CIO-004 1M-f64 zero-copy C call: {:.3} ms | C-ABI overhead: {:.2} ns/call", dt_1m_ns as f64 / 1e6, ns_per_call);
    assert!(ns_per_call < 200.0, "FFI overhead too high: {ns_per_call:.2} ns/call");
}

#[test]
fn wit_parse_and_dual_codegen_vuro_and_c_abi() {
    let wit_src = r#"
        package vuro:analytics@1.0.0;
        interface vector-ops {
            enum err-kind { empty-input, length-mismatch, numeric-overflow }
            record sample-point { id: u64, weight: f32, value: f64, valid: bool, tag: string }
            dot-product: func(a: list<f64>, b: list<f64>) -> result<f64, err-kind>;
            find-peak: func(samples: list<sample-point>) -> option<sample-point>;
            summarize: func(count: s64, delta: s32, flags: u32) -> string;
        }
        world vuro-worker { export vector-ops; }
    "#;
    let doc = parse_wit(wit_src).unwrap();
    assert_eq!((doc.package.as_ref().unwrap().version.as_deref(), doc.interfaces.len(), doc.worlds.len()), (Some("1.0.0"), 1, 1));

    let vx = emit_vuro_stubs(&doc);
    let summary = validate_vuro_syntax(&vx).expect("emitted .vuro failed grammar check");
    assert_eq!((summary.module_path.as_str(), summary.struct_count, summary.fn_count), ("wit::vuro::analytics", 3, 6));
    assert!(vx.contains("Slice<f64>") && vx.contains("Option<SamplePoint>") && vx.contains("effect(io)"));

    let hdr = emit_c_abi_header(&doc);
    let hdr_path = std::env::temp_dir().join(format!("vuro_wit_gen_{}.h", std::process::id()));
    let tu_path = std::env::temp_dir().join(format!("vuro_wit_gen_{}.c", std::process::id()));
    std::fs::write(&hdr_path, &hdr).unwrap();
    std::fs::write(&tu_path, format!("#include \"{}\"\nint chk(void){{ vuro_analytics_sample_point s={{0}}; return (int)s.id; }}\n", hdr_path.file_name().unwrap().to_str().unwrap())).unwrap();
    let cc = if Path::new("/usr/lib/llvm-20/bin/clang-20").exists() { "/usr/lib/llvm-20/bin/clang-20" } else { "clang" };
    let out = Command::new(cc).args(["-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fsyntax-only", "-I"]).arg(std::env::temp_dir()).arg(&tu_path).output().unwrap();
    let _ = std::fs::remove_file(&hdr_path);
    let _ = std::fs::remove_file(&tu_path);
    assert!(out.status.success(), "Generated C11 header failed:\n{}", String::from_utf8_lossy(&out.stderr));
}

struct SplitMix64(u64);
impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[test]
fn canonical_abi_roundtrip_fuzz_and_bounds_safety() {
    let doc = parse_wit(r#"
        interface fuzz {
            enum severity { info, warn, error, fatal }
            record leaf { flag: bool, tag: u16, score: f64, note: string }
            record envelope { id: u64, sev: severity, items: list<leaf>, matrix: list<list<u32>>, opt-leaf: option<leaf>, outcome: result<leaf, severity> }
        }
    "#).unwrap();
    let reg = TypeRegistry::from_interface(&doc.interfaces[0]);
    let (env_ty, leaf_ty) = (WitType::Named("envelope".into()), WitType::Named("leaf".into()));
    let utf8_pool = ["", "vuro", "VURO🚀零GC", "αβγδεζηθ", "Canonical-ABI-2026-你好世界!"];

    let mut rng = SplitMix64(0xC104_2026_CAFE_BABE);
    for iter in 0..256 {
        let mut mem = LinearMemory::new(1, 16).unwrap();
        let make_leaf = |r: &mut SplitMix64| CanonValue::Record(vec![
            ("flag".into(), CanonValue::Bool((r.next() & 1) != 0)),
            ("tag".into(), CanonValue::U16(r.next() as u16)),
            ("score".into(), CanonValue::F64((r.next() as i32) as f64 * 0.125)),
            ("note".into(), CanonValue::String(utf8_pool[(r.next() as usize) % utf8_pool.len()].into())),
        ]);
        let items = (0..(rng.next() % 5)).map(|_| make_leaf(&mut rng)).collect();
        let matrix = (0..(rng.next() % 4)).map(|_| CanonValue::List((0..(rng.next() % 5)).map(|_| CanonValue::U32(rng.next() as u32)).collect())).collect();
        let opt_leaf = if (rng.next() & 1) == 0 { None } else { Some(Box::new(make_leaf(&mut rng))) };
        let outcome = if (rng.next() & 1) == 0 { Ok(Some(Box::new(make_leaf(&mut rng)))) } else { Err(Some(Box::new(CanonValue::Enum((rng.next() % 4) as u32)))) };
        let val = CanonValue::Record(vec![
            ("id".into(), CanonValue::U64(rng.next())), ("sev".into(), CanonValue::Enum((rng.next() % 4) as u32)),
            ("items".into(), CanonValue::List(items)), ("matrix".into(), CanonValue::List(matrix)),
            ("opt-leaf".into(), CanonValue::Option(opt_leaf)), ("outcome".into(), CanonValue::Result(outcome)),
        ]);
        let addr = lower_alloc(&mut mem, &reg, &env_ty, &val).unwrap();
        assert_eq!(lift_from_memory(&mem, &reg, &env_ty, addr).unwrap(), val, "fuzz iter {iter}");

        let (lv, mut flat, mut cur) = (make_leaf(&mut rng), Vec::new(), 0);
        flatten_value(&mut mem, &reg, &leaf_ty, &lv, &mut flat).unwrap();
        assert_eq!(unflatten_value(&mem, &reg, &leaf_ty, &flat, &mut cur).unwrap(), lv);
    }

    let mut mem = LinearMemory::new(1, 2).unwrap();
    // OOB pointer, overflowing (ptr+len), invalid UTF-8, invalid option/enum discriminants, misaligned lower
    for (p, l) in [(0x000F_0000u32, 16u32), (0xFFFF_FFF0u32, 64u32)] {
        mem.write_bytes(2048, &p.to_le_bytes()).unwrap();
        mem.write_bytes(2052, &l.to_le_bytes()).unwrap();
        assert!(lift_from_memory(&mem, &reg, &WitType::String, 2048).is_err());
    }
    mem.write_bytes(4096, &[0xFF, 0xFE, 0xFD]).unwrap();
    mem.write_bytes(2048, &4096u32.to_le_bytes()).unwrap();
    mem.write_bytes(2052, &3u32.to_le_bytes()).unwrap();
    assert!(lift_from_memory(&mem, &reg, &WitType::String, 2048).is_err());
    mem.write_bytes(2064, &[2u8]).unwrap();
    assert!(lift_from_memory(&mem, &reg, &WitType::Option(Box::new(WitType::U32)), 2064).is_err());
    mem.write_bytes(2080, &[99u8]).unwrap();
    assert!(lift_from_memory(&mem, &reg, &WitType::Named("severity".into()), 2080).is_err());
    assert_eq!(size_of_type(&reg, &leaf_ty).unwrap(), 24);
    let lv = CanonValue::Record(vec![("flag".into(), CanonValue::Bool(true)), ("tag".into(), CanonValue::U16(1)), ("score".into(), CanonValue::F64(1.0)), ("note".into(), CanonValue::String("a".into()))]);
    assert!(lower_to_memory(&mut mem, &reg, &leaf_ty, &lv, 2049).is_err());
}

#[test]
fn wasm32_binary_emission_and_validator() {
    let synth = build_minimal_wasm_module(&[
        ("vuro_add", vec![WasmValType::I32, WasmValType::I32], vec![WasmValType::I32], vec![0x20, 0x00, 0x20, 0x01, 0x6A]),
        ("vuro_scale", vec![WasmValType::F64, WasmValType::F64], vec![WasmValType::F64], vec![0x20, 0x00, 0x20, 0x01, 0xA2]),
    ]);
    assert_eq!((&synth[0..4], &synth[4..8]), (&WASM_MAGIC[..], &WASM_VERSION_1[..]));
    let parsed = validate_wasm_binary(&synth).unwrap();
    assert!(parsed.has_export("memory", WasmExportKind::Memory) && parsed.has_export("vuro_add", WasmExportKind::Func) && parsed.has_export("vuro_scale", WasmExportKind::Func));

    let req = std::env::var("VURO_REQUIRE_WASM32").as_deref() == Ok("1");
    let Some((cc, _)) = find_wasm32_toolchain() else {
        assert!(!req, "VURO_REQUIRE_WASM32=1 set, but wasm32 clang/wasm-ld unavailable");
        println!("[INFO] Local host lacks wasm-ld; real wasm32 emission enforced on sansha-249 (VURO_REQUIRE_WASM32=1)");
        return;
    };
    let doc = parse_wit("package vuro:wasmkernel@1.0.0; interface math { enum status { ok, invalid } dot-f64: func(a: list<f64>, b: list<f64>) -> f64; classify: func(v: f64) -> status; }").unwrap();
    let tmp = std::env::temp_dir();
    let hname = format!("vuro_w32_wit_{}.h", std::process::id());
    let (hpath, wpath) = (tmp.join(&hname), tmp.join(format!("vuro_w32_kernel_{}.wasm", std::process::id())));
    std::fs::write(&hpath, emit_c_abi_header(&doc)).unwrap();
    let wasm_c = format!(r#"
#include "{hname}"
#include "vuro_ffi.h"
static uint8_t heap_buf[65536];
static uint32_t heap_off = 64u;
void *cabi_realloc(void *old_ptr, uint32_t old_size, uint32_t align, uint32_t new_size) {{
    (void)old_ptr; (void)old_size; if (!align) align = 1u;
    uint32_t p = (heap_off + (align - 1u)) & ~(align - 1u);
    if (p + new_size > sizeof(heap_buf)) return (void *)0;
    heap_off = p + new_size; return &heap_buf[p];
}}
double vuro_wasmkernel_math_dot_f64(vuro_wasmkernel_list_f64 a, vuro_wasmkernel_list_f64 b) {{
    uint32_t n = a.len < b.len ? a.len : b.len; double s = 0.0;
    for (uint32_t i = 0u; i < n; ++i) s += a.ptr[i] * b.ptr[i];
    return s;
}}
vuro_wasmkernel_status vuro_wasmkernel_math_classify(double v) {{
    return (v >= 0.0) ? VURO_WASMKERNEL_STATUS_OK : VURO_WASMKERNEL_STATUS_INVALID;
}}
"#);
    let inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("include");
    let (bytes, m) = compile_c_to_wasm32(&wasm_c, &[tmp.as_path(), inc.as_path()], &wpath).expect("wasm32 compile failed");
    let _ = std::fs::remove_file(&hpath);
    let _ = std::fs::remove_file(&wpath);
    assert_eq!((&bytes[0..4], &bytes[4..8]), (&WASM_MAGIC[..], &WASM_VERSION_1[..]));
    assert!(m.has_export("memory", WasmExportKind::Memory) && m.has_export("cabi_realloc", WasmExportKind::Func));
    assert!(m.has_export("vuro_wasmkernel_math_dot_f64", WasmExportKind::Func) && m.has_export("vuro_wasmkernel_math_classify", WasmExportKind::Func));
    let sig = m.export_signature("vuro_wasmkernel_math_classify").unwrap();
    assert_eq!((sig.params.as_slice(), sig.results.as_slice()), (&[WasmValType::F64][..], &[WasmValType::I32][..]));
    println!("[OK] Real wasm32 binary emitted via {} ({} bytes, exports={:?})", cc.display(), bytes.len(), m.exported_functions());
}
