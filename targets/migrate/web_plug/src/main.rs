//! `vuro-web` CLI: WebIDL/WIT bindgen, browser hot-plug bundler, and native C-ABI parity engine.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use vuro_web::bindgen::write_generated_bundle;
use vuro_web::bundler::build_bundle;
use vuro_web::reactive_soa::{run_native_scene_parity, DIRTY_ALL};
use vuro_web::wasm_emit::WASM_MAX_PAGES;
use vuro_web::wgsl_emit::validate_wgsl;

fn usage() -> ! {
    eprintln!(
        "Usage:\n  vuro-web bindgen (--spec <file> | --all-specs <dir>) --out-dir <dir>\n  vuro-web bundle --out-dir <dir> [--initial-pages <N>] [--max-pages <N>]\n  vuro-web native-parity [--nodes <N>] [--dirty-mask <M>] [--dx <f32>] [--dy <f32>]\n  vuro-web validate-wgsl <file>"
    );
    process::exit(2);
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> String {
    *idx += 1;
    if *idx >= args.len() {
        eprintln!("missing value for {flag}");
        process::exit(2);
    }
    args[*idx].clone()
}

fn cmd_bindgen(args: &[String]) -> Result<(), String> {
    let mut spec_file: Option<PathBuf> = None;
    let mut specs_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => spec_file = Some(PathBuf::from(next_arg(args, &mut i, "--spec"))),
            "--all-specs" => specs_dir = Some(PathBuf::from(next_arg(args, &mut i, "--all-specs"))),
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out-dir"))),
            other => return Err(format!("unknown bindgen arg '{other}'")),
        }
        i += 1;
    }
    let out = out_dir.ok_or("bindgen requires --out-dir <dir>")?;
    let mut inputs = Vec::new();
    if let Some(f) = spec_file {
        inputs.push(f);
    }
    if let Some(dir) = specs_dir {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("webidl" | "idl" | "wit")
                )
            })
            .collect();
        entries.sort();
        inputs.extend(entries);
    }
    if inputs.is_empty() {
        return Err("bindgen requires --spec <file> or --all-specs <dir> with .webidl/.wit files".into());
    }

    let mut rows = Vec::new();
    for spec in inputs {
        let w = write_generated_bundle(&spec, &out)?;
        rows.push(format!(
            "    {{\"stem\":\"{}\",\"methods\":{},\"handles\":{},\"elapsed_ms\":{:.3},\"vuro\":\"{}\",\"mjs\":\"{}\",\"dts\":\"{}\",\"header\":\"{}\",\"lean\":\"{}\"}}",
            w.stem,
            w.methods,
            w.handles,
            w.elapsed_ms,
            w.vuro_path.file_name().unwrap().to_string_lossy(),
            w.mjs_path.file_name().unwrap().to_string_lossy(),
            w.dts_path.file_name().unwrap().to_string_lossy(),
            w.header_path.file_name().unwrap().to_string_lossy(),
            w.lean_path.file_name().unwrap().to_string_lossy(),
        ));
    }
    println!("{{\n  \"specs_generated\": {},\n  \"artifacts\": [\n{}\n  ]\n}}", rows.len(), rows.join(",\n"));
    Ok(())
}

fn cmd_bundle(args: &[String]) -> Result<(), String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut initial_pages = 256u32; // 16 MiB default (fits 200k bodies + 10k scene comfortably)
    let mut max_pages = WASM_MAX_PAGES;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out-dir"))),
            "--initial-pages" => {
                initial_pages = next_arg(args, &mut i, "--initial-pages")
                    .parse::<u32>()
                    .map_err(|_| "invalid --initial-pages")?;
            }
            "--max-pages" => {
                max_pages = next_arg(args, &mut i, "--max-pages")
                    .parse::<u32>()
                    .map_err(|_| "invalid --max-pages")?;
            }
            other => return Err(format!("unknown bundle arg '{other}'")),
        }
        i += 1;
    }
    let out = out_dir.ok_or("bundle requires --out-dir <dir>")?;
    let art = build_bundle(&out, initial_pages, max_pages)?;
    println!(
        "{{\"out_dir\":\"{}\",\"wasm_bytes\":{},\"name_section_bytes\":{},\"dead_stripped_funcs\":{},\"wasm_sha256\":\"{}\"}}",
        art.out_dir.display(),
        art.wasm_bytes,
        art.name_section_bytes,
        art.dead_stripped_funcs,
        art.wasm_sha256
    );
    Ok(())
}

fn cmd_native_parity(args: &[String]) -> Result<(), String> {
    let mut nodes = 10_000usize;
    let mut dirty_mask = DIRTY_ALL;
    let mut dx = 1.5f32;
    let mut dy = -0.75f32;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--nodes" => {
                nodes = next_arg(args, &mut i, "--nodes")
                    .parse::<usize>()
                    .map_err(|_| "invalid --nodes")?;
            }
            "--dirty-mask" => {
                dirty_mask = next_arg(args, &mut i, "--dirty-mask")
                    .parse::<u32>()
                    .map_err(|_| "invalid --dirty-mask")?;
            }
            "--dx" => {
                dx = next_arg(args, &mut i, "--dx")
                    .parse::<f32>()
                    .map_err(|_| "invalid --dx")?;
            }
            "--dy" => {
                dy = next_arg(args, &mut i, "--dy")
                    .parse::<f32>()
                    .map_err(|_| "invalid --dy")?;
            }
            other => return Err(format!("unknown native-parity arg '{other}'")),
        }
        i += 1;
    }
    let d = run_native_scene_parity(nodes, dirty_mask, dx, dy);
    let patches_json: Vec<String> = d
        .first_patches
        .iter()
        .map(|p| format!("[{},{},{},{}]", p[0], p[1], p[2], p[3]))
        .collect();
    println!(
        "{{\"target\":\"native\",\"node_count\":{},\"patch_count\":{},\"patch_crc32\":{},\"x_crc32\":{},\"y_crc32\":{},\"w_crc32\":{},\"h_crc32\":{},\"style_crc32\":{},\"text_crc32\":{},\"reactive_dirty_signals\":{},\"reactive_recomputed\":{},\"reactive_roots_dirtied\":{},\"reactive_heap_allocs\":{},\"elapsed_us\":{:.3},\"first_patches\":[{}]}}",
        d.node_count,
        d.patch_count,
        d.patch_crc32,
        d.x_crc32,
        d.y_crc32,
        d.w_crc32,
        d.h_crc32,
        d.style_crc32,
        d.text_crc32,
        d.reactive_stats.dirty_signals,
        d.reactive_stats.recomputed_nodes,
        d.reactive_stats.scene_roots_dirtied,
        d.reactive_stats.heap_allocs_during_flush,
        d.elapsed_us,
        patches_json.join(",")
    );
    Ok(())
}

fn cmd_validate_wgsl(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("validate-wgsl requires <file>")?;
    let src = fs::read_to_string(Path::new(path)).map_err(|e| e.to_string())?;
    let rep = validate_wgsl(&src, &[])?;
    println!(
        "{{\"valid\":true,\"entry_points\":{},\"bindings\":{},\"has_bounds_guard\":{}}}",
        rep.entry_points.len(),
        rep.bindings.len(),
        rep.has_bounds_guard
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let res = match args[1].as_str() {
        "bindgen" => cmd_bindgen(&args[2..]),
        "bundle" => cmd_bundle(&args[2..]),
        "native-parity" => cmd_native_parity(&args[2..]),
        "validate-wgsl" => cmd_validate_wgsl(&args[2..]),
        _ => usage(),
    };
    if let Err(err) = res {
        eprintln!("vuro-web error: {err}");
        process::exit(1);
    }
}
