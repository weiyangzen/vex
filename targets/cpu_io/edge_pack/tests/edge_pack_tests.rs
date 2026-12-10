//! Unit & integration tests for `vuro-edge-pack` (`CIO-003`).

use std::env;
use std::fs;
use std::path::PathBuf;

use vuro_edge_pack::{pack_edge_binaries, parse_binary_bytes, verify_node_parity, BinaryFormat, PackConfig};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf()
}

fn make_synthetic_elf64(with_interp: bool, with_symtab: bool) -> Vec<u8> {
    let shstr: &[u8] = b"\0.text\0.rodata\0.bss\0.symtab\0.shstrtab\0";
    let (ph_off, ph_num) = (64usize, if with_interp { 2usize } else { 1usize });
    let str_off = ph_off + ph_num * 56;
    let sh_off = (str_off + shstr.len() + 7) & !7;
    let sh_num = if with_symtab { 6usize } else { 5usize };
    let mut b = vec![0u8; sh_off + sh_num * 64];

    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; b[5] = 1; b[6] = 1;
    b[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
    b[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(ph_num as u16).to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&(sh_num as u16).to_le_bytes());
    b[62..64].copy_from_slice(&((sh_num - 1) as u16).to_le_bytes());

    b[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
    b[ph_off + 32..ph_off + 40].copy_from_slice(&4096u64.to_le_bytes());
    if with_interp {
        let p1 = ph_off + 56;
        b[p1..p1 + 4].copy_from_slice(&3u32.to_le_bytes());
        b[p1 + 32..p1 + 40].copy_from_slice(&28u64.to_le_bytes());
    }
    b[str_off..str_off + shstr.len()].copy_from_slice(shstr);

    let put_sh = |buf: &mut [u8], idx: usize, nm: u32, ty: u32, fo: u64, sz: u64| {
        let o = sh_off + idx * 64;
        buf[o..o + 4].copy_from_slice(&nm.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&ty.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&fo.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
    };
    put_sh(&mut b, 1, 1, 1, 0, 2048);
    put_sh(&mut b, 2, 7, 1, 0, 512);
    put_sh(&mut b, 3, 15, 8, 0, 65536);
    if with_symtab {
        put_sh(&mut b, 4, 20, 2, 0, 1024);
        put_sh(&mut b, 5, 28, 3, str_off as u64, shstr.len() as u64);
    } else {
        put_sh(&mut b, 4, 28, 3, str_off as u64, shstr.len() as u64);
    }
    b
}

#[test]
fn elf64_parser_detects_stripped_static_and_rejects_bloat() {
    let clean = parse_binary_bytes("W1_cold_start", &make_synthetic_elf64(false, false)).unwrap();
    assert_eq!(clean.format, BinaryFormat::Elf64);
    assert!(clean.is_stripped && !clean.has_interp && clean.pt_load_segments == 1);
    assert_eq!((clean.text_bytes, clean.rodata_bytes, clean.bss_bytes), (2048, 512, 65536));
    assert!(clean.meets_edge_budget(20 * 1024, true));

    let dyn_elf = parse_binary_bytes("dyn", &make_synthetic_elf64(true, false)).unwrap();
    assert!(dyn_elf.has_interp && !dyn_elf.meets_edge_budget(20 * 1024, true));

    let unstripped = parse_binary_bytes("sym", &make_synthetic_elf64(false, true)).unwrap();
    assert!(!unstripped.is_stripped && !unstripped.meets_edge_budget(20 * 1024, true));
}

#[test]
fn pack_and_verify_w1_w2_exact_parity_with_node() {
    let root = repo_root();
    let out_dir = env::temp_dir().join(format!("vuro_edge_pack_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&out_dir);

    let report = pack_edge_binaries(&PackConfig::default_for(root.clone(), out_dir.clone(), false)).unwrap();
    assert_eq!(report.audits.len(), 3);
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        for idx in [0, 1] {
            assert!(report.audits[idx].meets_edge_budget(20 * 1024, true));
        }
    }

    if let Some(node) = resolve_node() {
        let bench = root.join("benchmarks/v8");
        let w1 = verify_node_parity(&node, &bench, &out_dir.join("W1_cold_start"), "W1", "W1_cold_start.mjs", "full", 1337, &[]).unwrap();
        assert!(w1.matched && w1.vuro_checksum == "b4cb12da51b854bd", "W1 mismatch: {w1:?}");

        let w1_404 = verify_node_parity(&node, &bench, &out_dir.join("W1_cold_start"), "W1", "W1_cold_start.mjs", "fast", 777, &["--route", "/api/v2/unknown?limit=0"]).unwrap();
        assert!(w1_404.matched, "W1 404 mismatch: {w1_404:?}");

        let w2 = verify_node_parity(&node, &bench, &out_dir.join("W2_memory_density"), "W2", "W2_memory_density.mjs", "fast", 1337, &[]).unwrap();
        assert!(w2.matched, "W2 mismatch: {w2:?}");
    }
    let _ = fs::remove_dir_all(&out_dir);
}

fn resolve_node() -> Option<PathBuf> {
    if let Ok(h) = env::var("HOME") {
        let p = PathBuf::from(h).join("opt/node22/bin/node");
        if p.is_file() { return Some(p); }
    }
    env::var_os("PATH").and_then(|pv| env::split_paths(&pv).map(|d| d.join("node")).find(|p| p.is_file()))
}
