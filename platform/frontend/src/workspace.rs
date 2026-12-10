use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::ast::ModuleAst;
use crate::checker::{build_workspace_env, check_module, FnSig, StructInfo, TypedModule, WorkspaceEnv};
use crate::diag::{
    diagnostics_to_batch_json, Confidence, Counterexample, CounterexampleBinding,
    CounterexampleKind, Diagnostic, FixHint, Severity,
};
use crate::intern::{FnId, InternPool, ModuleId, StructId, SymId, TypeId, TypeKind, TypePool};
use crate::lexer::Lexer;
use crate::parser::Parser;
use crate::span::{SourceFile, Span};

#[derive(Debug, Clone)]
pub struct CompileConfig { pub threads: usize }

impl Default for CompileConfig {
    fn default() -> Self {
        Self { threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompileStats {
    pub module_count: usize,
    pub total_lines: usize,
    pub total_bytes: usize,
    pub threads_used: usize,
    pub topo_waves: usize,
    pub parse_ms: f64,
    pub dag_ms: f64,
    pub env_ms: f64,
    pub check_ms: f64,
    pub total_ms: f64,
}

/// Complete typed, effect-checked, MVS-verified VURO program ready for `VuroHIR` lowering.
pub struct TypedProgram {
    pub interner: Arc<InternPool>,
    pub types: TypePool,
    pub sources: Vec<SourceFile>,
    pub modules: Vec<TypedModule>,
    pub topo_order: Vec<ModuleId>,
    pub topo_waves: Vec<Vec<ModuleId>>,
    pub structs: Vec<StructInfo>,
    pub functions: Vec<FnSig>,
}

impl TypedProgram {
    #[inline] pub fn resolve_sym(&self, sym: SymId) -> &str { self.interner.resolve(sym) }
    #[inline] pub fn type_kind(&self, ty: TypeId) -> TypeKind { self.types.get(ty) }
    #[inline] pub fn struct_info(&self, id: StructId) -> &StructInfo { &self.structs[id.0 as usize] }
    #[inline] pub fn fn_sig(&self, id: FnId) -> &FnSig { &self.functions[id.0 as usize] }
    pub fn pure_functions(&self) -> Vec<FnId> {
        self.functions.iter().filter(|f| f.effect == crate::ast::Effect::Pure).map(|f| f.id).collect()
    }
}

pub struct CheckOutput {
    pub program: TypedProgram,
    pub diagnostics: Vec<Diagnostic>,
    pub stats: CompileStats,
}

impl CheckOutput {
    pub fn has_errors(&self) -> bool { self.diagnostics.iter().any(|d| d.severity == Severity::Error) }
    pub fn diagnostics_json(&self) -> String { diagnostics_to_batch_json(&self.diagnostics, &self.program.sources) }
}

/// 32-thread parallel frontend driver:
/// Stage 0: parallel lex+parse -> Stage 1: DAG/Kahn waves + cycle check ->
/// Stage 2: export signatures + C-ABI layouts -> Stage 3: wave-parallel MVS/type/effect/contract check.
pub fn compile_workspace(inputs: Vec<(String, String)>, config: &CompileConfig) -> CheckOutput {
    let total_t0 = Instant::now();
    let num_files = inputs.len();
    let threads = config.threads.max(1).min(num_files.max(1));

    let (mut total_bytes, mut total_lines) = (0usize, 0usize);
    let sources: Vec<SourceFile> = inputs.into_iter().enumerate().map(|(i, (path, content))| {
        total_bytes += content.len();
        total_lines += content.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
        SourceFile::new(i as u32, path, content)
    }).collect();

    let interner = Arc::new(InternPool::new());
    let mut all_diags = Vec::new();

    // Stage 0: Parallel lex + parse across worker threads.
    let parse_t0 = Instant::now();
    let parsed_slots: Vec<Mutex<Option<(ModuleAst, Vec<Diagnostic>)>>> = (0..num_files).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for tid in 0..threads {
            let (sources_r, interner_r, slots_r, cur_r) = (&sources, &interner, &parsed_slots, &cursor);
            s.spawn(move || loop {
                let idx = cur_r.fetch_add(1, Ordering::Relaxed);
                if idx >= num_files { break; }
                let sf = &sources_r[idx];
                let (tokens, mut diags) = Lexer::new(sf.id, &sf.content).tokenize();
                let (ast, p_diags) = Parser::new(sf.id, tid, &sf.content, &tokens, interner_r).parse_module();
                diags.extend(p_diags);
                *slots_r[idx].lock().unwrap() = Some((ast, diags));
            });
        }
    });
    let mut asts = Vec::with_capacity(num_files);
    for slot in parsed_slots {
        let (ast, diags) = slot.into_inner().unwrap().unwrap();
        all_diags.extend(diags);
        asts.push(ast);
    }
    let parse_ms = parse_t0.elapsed().as_secs_f64() * 1000.0;

    // Stage 1: Module table, import DAG, Kahn topological waves & cycle detection.
    let dag_t0 = Instant::now();
    let mut module_by_path: HashMap<Vec<SymId>, ModuleId> = HashMap::with_capacity(num_files);
    for (idx, ast) in asts.iter().enumerate() {
        let key = ast.module_path.segments.clone();
        if let Some(&prev) = module_by_path.get(&key) {
            all_diags.push(
                Diagnostic::err("VURO2003", ast.module_path.span, format!("duplicate module `{}`", interner.format_path(&key)), "vuro_spec_v1#modules")
                    .with_related(asts[prev.0 as usize].module_path.span, "previous module declaration here"),
            );
        } else {
            module_by_path.insert(key, ModuleId(idx as u32));
        }
    }

    let mut module_imports: Vec<Vec<ModuleId>> = vec![Vec::new(); num_files];
    let mut import_spans: Vec<Vec<(ModuleId, Span)>> = vec![Vec::new(); num_files];
    let mut dependents: Vec<Vec<ModuleId>> = vec![Vec::new(); num_files];
    let mut in_degree: Vec<usize> = vec![0; num_files];

    for (idx, ast) in asts.iter().enumerate() {
        let mid = ModuleId(idx as u32);
        let mut seen = HashSet::new();
        for imp in &ast.imports {
            match module_by_path.get(&imp.path.segments) {
                Some(&target) if seen.insert(target) => {
                    module_imports[idx].push(target);
                    import_spans[idx].push((target, imp.span));
                    dependents[target.0 as usize].push(mid);
                    in_degree[idx] += 1;
                }
                Some(_) => {}
                None => all_diags.push(
                    Diagnostic::err("VURO2002", imp.path.span, format!("unresolved imported module `{}`", interner.format_path(&imp.path.segments)), "vuro_spec_v1#modules")
                        .with_fix(FixHint::note("Verify the module path matches a `module ...;` header in the workspace.", Confidence::Placeholders, Some("import math::vec;"))),
                ),
            }
        }
    }

    let mut topo_waves: Vec<Vec<ModuleId>> = Vec::new();
    let mut topo_order: Vec<ModuleId> = Vec::with_capacity(num_files);
    let mut ready: VecDeque<ModuleId> = (0..num_files).filter(|&i| in_degree[i] == 0).map(|i| ModuleId(i as u32)).collect();
    while !ready.is_empty() {
        let mut wave: Vec<ModuleId> = ready.drain(..).collect();
        wave.sort_unstable();
        let mut next = Vec::new();
        for &m in &wave {
            topo_order.push(m);
            for &dep in &dependents[m.0 as usize] {
                in_degree[dep.0 as usize] -= 1;
                if in_degree[dep.0 as usize] == 0 { next.push(dep); }
            }
        }
        next.sort_unstable();
        ready.extend(next);
        topo_waves.push(wave);
    }
    if topo_order.len() < num_files {
        emit_cycle_diagnostics(&asts, &import_spans, &in_degree, &interner, &mut all_diags);
    }
    let dag_ms = dag_t0.elapsed().as_secs_f64() * 1000.0;

    // Stage 2: Extract export signatures and C-ABI struct layouts.
    let env_t0 = Instant::now();
    let (env, env_diags) = build_workspace_env(Arc::clone(&interner), &asts, &module_imports, module_by_path);
    all_diags.extend(env_diags);
    let env_ms = env_t0.elapsed().as_secs_f64() * 1000.0;

    // Stage 3: Wave-parallel type, MVS, effect, contract & SoA checking.
    let check_t0 = Instant::now();
    let mut ast_opts: Vec<Option<ModuleAst>> = asts.into_iter().map(Some).collect();
    let mut imp_opts: Vec<Option<Vec<ModuleId>>> = module_imports.into_iter().map(Some).collect();
    let checked_slots: Vec<Mutex<Option<(TypedModule, Vec<Diagnostic>)>>> = (0..num_files).map(|_| Mutex::new(None)).collect();

    let mut waves = topo_waves.clone();
    if topo_order.len() < num_files {
        let mut rem: Vec<ModuleId> = (0..num_files).filter(|&i| in_degree[i] > 0).map(|i| ModuleId(i as u32)).collect();
        rem.sort_unstable();
        waves.push(rem);
    }

    for wave in &waves {
        if wave.is_empty() { continue; }
        let items: Vec<Mutex<Option<(ModuleId, Vec<ModuleId>, ModuleAst)>>> = wave.iter().map(|&mid| {
            let i = mid.0 as usize;
            Mutex::new(Some((mid, imp_opts[i].take().unwrap(), ast_opts[i].take().unwrap())))
        }).collect();
        let w_threads = threads.min(items.len()).max(1);
        let w_cur = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..w_threads {
                let (env_r, items_r, out_r, cur_r): (&WorkspaceEnv, _, _, _) = (&env, &items, &checked_slots, &w_cur);
                s.spawn(move || loop {
                    let wi = cur_r.fetch_add(1, Ordering::Relaxed);
                    if wi >= items_r.len() { break; }
                    let (mid, imps, ast) = items_r[wi].lock().unwrap().take().unwrap();
                    *out_r[mid.0 as usize].lock().unwrap() = Some(check_module(env_r, mid, imps, ast));
                });
            }
        });
    }

    let mut typed_modules = Vec::with_capacity(num_files);
    for slot in checked_slots {
        let (tm, diags) = slot.into_inner().unwrap().unwrap();
        all_diags.extend(diags);
        typed_modules.push(tm);
    }
    let check_ms = check_t0.elapsed().as_secs_f64() * 1000.0;

    all_diags.sort_by(|a, b| (a.span.file_id, a.span.start, a.span.end, a.code, &a.message).cmp(&(b.span.file_id, b.span.start, b.span.end, b.code, &b.message)));

    let stats = CompileStats {
        module_count: num_files, total_lines, total_bytes, threads_used: threads, topo_waves: topo_waves.len(),
        parse_ms, dag_ms, env_ms, check_ms, total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
    };
    let WorkspaceEnv { interner, types, structs, functions, .. } = env;
    let program = TypedProgram { interner, types, sources, modules: typed_modules, topo_order, topo_waves, structs, functions };
    CheckOutput { program, diagnostics: all_diags, stats }
}

fn emit_cycle_diagnostics(asts: &[ModuleAst], edges: &[Vec<(ModuleId, Span)>], in_deg: &[usize], interner: &InternPool, diags: &mut Vec<Diagnostic>) {
    let n = asts.len();
    let mut color = vec![0u8; n];
    let mut stack: Vec<(ModuleId, Option<Span>)> = Vec::new();
    let mut found: Option<Vec<(ModuleId, Span)>> = None;

    fn dfs(u: usize, edges: &[Vec<(ModuleId, Span)>], in_deg: &[usize], color: &mut [u8], stack: &mut Vec<(ModuleId, Option<Span>)>, found: &mut Option<Vec<(ModuleId, Span)>>) {
        if found.is_some() { return; }
        color[u] = 1;
        for &(v, sp) in &edges[u] {
            let vi = v.0 as usize;
            if in_deg[vi] == 0 { continue; }
            if color[vi] == 1 {
                if let Some(pos) = stack.iter().position(|(m, _)| *m == v) {
                    *found = Some((pos..stack.len()).map(|k| (stack[k].0, if k + 1 < stack.len() { stack[k + 1].1.unwrap() } else { sp })).collect());
                    return;
                }
            } else if color[vi] == 0 {
                stack.push((v, Some(sp)));
                dfs(vi, edges, in_deg, color, stack, found);
                stack.pop();
                if found.is_some() { return; }
            }
        }
        color[u] = 2;
    }

    for i in 0..n {
        if in_deg[i] > 0 && color[i] == 0 {
            stack.push((ModuleId(i as u32), None));
            dfs(i, edges, in_deg, &mut color, &mut stack, &mut found);
            stack.pop();
            if found.is_some() { break; }
        }
    }

    if let Some(cycle) = found {
        let mut names: Vec<String> = cycle.iter().map(|(m, _)| interner.format_path(&asts[m.0 as usize].module_path.segments)).collect();
        if let Some(first) = names.first().cloned() { names.push(first); }
        let chain = names.join(" -> ");
        let trace: Vec<String> = (0..cycle.len()).map(|i| format!("{} -> {}", names[i], names[i + 1])).collect();
        let inputs: Vec<CounterexampleBinding> = (0..cycle.len()).map(|i| CounterexampleBinding::new(format!("edge_{}", i), "ImportEdge", format!("{} imports {}", names[i], names[i + 1]))).collect();
        let mut diag = Diagnostic::err("VURO2001", cycle[0].1, format!("cyclic module import detected: {}", chain), "vuro_spec_v1#modules")
            .with_fix(FixHint::note("Break the cycle by extracting shared `struct` types into a leaf module.", Confidence::Placeholders, Some("module common::types;")))
            .with_counterexample(Counterexample { kind: CounterexampleKind::ModuleCycle, violated_contract: "module_import_graph is DAG".into(), inputs, trace, observed: format!("import cycle of length {}: {}", cycle.len(), chain) });
        for (i, &(_, sp)) in cycle.iter().enumerate() {
            diag = diag.with_related(sp, format!("cycle edge {}: {} -> {}", i + 1, names[i], names[i + 1]));
        }
        diags.push(diag);
    }
}

pub fn load_sources_from_paths(paths: &[PathBuf]) -> Result<Vec<(String, String)>, String> {
    let mut files = Vec::new();
    for p in paths { collect_path(p, &mut files)?; }
    files.sort();
    files.dedup();
    files.into_iter().map(|f| {
        let content = fs::read_to_string(&f).map_err(|e| format!("failed to read `{}`: {}", f.display(), e))?;
        Ok((f.to_string_lossy().replace('\\', "/"), content))
    }).collect()
}

fn collect_path(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() { out.push(path.to_path_buf()); return Ok(()); }
    if path.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| format!("failed to read `{}`: {}", path.display(), e))? {
            let p = entry.map_err(|e| e.to_string())?.path();
            if p.is_dir() { collect_path(&p, out)?; }
            else if matches!(p.extension().and_then(|e| e.to_str()), Some("vuro")) { out.push(p); }
        }
        return Ok(());
    }
    Err(format!("path does not exist: `{}`", path.display()))
}

/// Generate a realistic, 100%-valid 3-wave acyclic VURO workspace for W8 100k-LOC throughput testing.
pub fn generate_synthetic_workspace(num_modules: usize, target_loc: usize) -> Vec<(String, String)> {
    let n = num_modules.max(3);
    let (w0_end, w1_end) = (n / 3, (2 * n) / 3);
    let lines_per_mod = (target_loc + n - 1) / n;
    let mut result = Vec::with_capacity(n);

    for m in 0..n {
        let mut src = String::with_capacity(lines_per_mod * 48);
        src.push_str(&format!("module bench::m{:03};\n\n", m));
        if m >= w0_end && m < w1_end {
            let (d0, d1) = (m % w0_end, (m + 1) % w0_end);
            src.push_str(&format!("import bench::m{:03};\n", d0));
            if d1 != d0 { src.push_str(&format!("import bench::m{:03};\n", d1)); }
            src.push('\n');
        } else if m >= w1_end {
            src.push_str(&format!("import bench::m{:03};\nimport bench::m{:03};\n\n", m % w0_end, w0_end + (m % (w1_end - w0_end))));
        }
        src.push_str(&format!(
            "/* Module m{m:03} /* nested comment */ synthetic benchmark unit */\n\
             struct Body_{m:03} {{ x: f64, y: f64, vx: f64, vy: f64, mass: f64, tag: u32 }}\n\
             struct Node_{m:03} {{ weight: f32, code: i64, next: Handle<Node_{m:03}> }}\n\
             fn scalar_mix_{m:03}(a: inout f64, b: inout f64, dt: f64) -> f64 effect(pure) {{\n\
                 a += dt * 0.25;\n\
                 b -= dt * 0.25;\n\
                 return a + b;\n\
             }}\n\n",
            m = m
        ));
        let (mut cur_lines, mut fn_idx) = (12usize, 0usize);
        while cur_lines < lines_per_mod {
            match fn_idx % 3 {
                0 => {
                    src.push_str(&format!(
                        "fn step_{m:03}_{k}(bodies: inout Table<Body_{m:03}>, dt: f64, scale: f32) -> f64\n\
                             effect(pure) pre(dt > 0.0) post(ke -> ke >= 0.0)\n\
                         {{\n\
                             let bias: f32 = scale + 0.5f32;\n\
                             let mut acc: f64 = 0.0;\n\
                             bodies.where(b -> b.mass > 0.0 && b.tag != 0u32).update(b -> {{\n\
                                 b.x += b.vx * dt;\n\
                                 b.y += b.vy * dt;\n\
                             }});\n\
                             let ke: f64 = bodies.where(b -> b.mass > 0.0)\n\
                                 .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))\n\
                                 .sum(v -> v);\n\
                             let cnt: u64 = bodies.where(b -> b.mass > 0.0).count();\n\
                             if cnt > 0u64 && bias > 0.0f32 {{\n\
                                 acc += ke;\n\
                             }}\n\
                             return acc;\n\
                         }}\n\n",
                        m = m, k = fn_idx
                    ));
                    cur_lines += 19;
                }
                1 => {
                    src.push_str(&format!(
                        "fn pool_op_{m:03}_{k}(pool: inout Pool<Node_{m:03}>, h: Handle<Node_{m:03}>, lim: i64) -> i64\n\
                             effect(pure) pre(lim >= 0i64)\n\
                         {{\n\
                             let mut total: i64 = 0i64;\n\
                             for i in 0i64..lim {{\n\
                                 total += (i & 0xFFi64) + 1i64;\n\
                             }}\n\
                             let got: Option<Node_{m:03}> = pool.get(h);\n\
                             match got {{\n\
                                 some(node) -> {{\n\
                                     let nh: Handle<Node_{m:03}> = pool.alloc(Node_{m:03} {{ weight: node.weight, code: total, next: h }});\n\
                                     let freed: bool = pool.free(nh);\n\
                                     if freed {{ total += node.code; }}\n\
                                 }},\n\
                                 none -> {{ total += 100i64; }},\n\
                             }}\n\
                             return total;\n\
                         }}\n\n",
                        m = m, k = fn_idx
                    ));
                    cur_lines += 19;
                }
                _ => {
                    let cross = if m >= w0_end {
                        let d = m % w0_end;
                        format!(
                            "    let mut lb: Body_{d:03} = Body_{d:03} {{ x: 1.0, y: 2.0, vx: 0.5, vy: -0.5, mass: 2.0, tag: 1u32 }};\n\
                                 sum += bench::m{d:03}::scalar_mix_{d:03}(inout lb.x, inout lb.y, dt);\n",
                            d = d
                        )
                    } else {
                        "    let mut px: f64 = 1.0;\n    px += dt;\n    sum += px;\n".into()
                    };
                    src.push_str(&format!(
                        "fn driver_{m:03}_{k}(dt: f64, steps: i32) -> f64\n\
                             effect(io) pre(steps >= 0i32)\n\
                         {{\n\
                             let mut sum: f64 = 0.0;\n\
                             let mut s: i32 = 0i32;\n\
                             while s < steps {{\n\
                                 sum += dt;\n\
                                 s += 1i32;\n\
                             }}\n\
                         {cross}\
                             return sum;\n\
                         }}\n\n",
                        m = m, k = fn_idx, cross = cross
                    ));
                    cur_lines += 14;
                }
            }
            fn_idx += 1;
        }
        result.push((format!("bench/mod_{:03}.vuro", m), src));
    }
    result
}
