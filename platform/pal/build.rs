use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=c_shim/pal_uring.c");
    println!("cargo:rerun-if-changed=c_shim/pal_uring.h");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let src = manifest_dir.join("c_shim").join("pal_uring.c");
    let inc = manifest_dir.join("c_shim");
    let obj = out_dir.join("pal_uring.o");
    let lib = out_dir.join("libpal_uring.a");

    let cc = pick_compiler();
    let status = Command::new(&cc)
        .arg("-O3")
        .arg("-fPIC")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-std=c11")
        .arg("-I")
        .arg(&inc)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn C compiler '{cc}': {e}"));
    assert!(
        status.success(),
        "C compiler '{cc}' failed compiling {}",
        src.display()
    );

    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());
    let status = Command::new(&ar)
        .arg("rcs")
        .arg(&lib)
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn archiver '{ar}': {e}"));
    assert!(
        status.success(),
        "archiver '{ar}' failed building {}",
        lib.display()
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=pal_uring");
    println!("cargo:rustc-link-lib=uring");
}

fn pick_compiler() -> String {
    if let Ok(cc) = env::var("CC") {
        if !cc.trim().is_empty() {
            return cc;
        }
    }
    for candidate in ["clang-20", "clang", "cc", "gcc"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    "cc".to_string()
}
