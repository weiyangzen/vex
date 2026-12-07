// W8: Multi-Core Self-Compilation Reference — Lex, recursive-descent parse, cross-module
// symbol/type-check, and IR digest of a synthetic multi-module typed workspace
// (fast=20k LOC / 40 modules, full=100k LOC / 200 modules).

import { Fnv1a64, createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const opts = parseArgs();
const NUM_MODULES = opts.mode === "full" ? 200 : 40;
const FUNCS_PER_MODULE = 36; // >500 LOC per module => >20k LOC (fast) / >100k LOC (full)

const KEYWORDS = new Set(["import", "from", "struct", "fn", "let", "if", "else", "while", "return", "i64", "f64", "bool"]);

// Generate deterministic acyclic multi-module typed workspace outside timed compile phase.
function generateWorkspace(seed, numModules) {
  const rng = createRng(seed);
  const modules = new Array(numModules);
  let totalLoc = 0;

  for (let m = 0; m < numModules; m += 1) {
    const lines = [];
    const deps = [];
    if (m > 0) {
      const depCount = Math.min(m, 2 + (rng.nextU32() & 1));
      const seen = new Set();
      for (let d = 0; d < depCount; d += 1) {
        const dep = rng.nextU32() % m;
        if (!seen.has(dep)) {
          seen.add(dep);
          deps.push(dep);
          lines.push(`import fn_m${dep}_0 from mod_${dep};`);
        }
      }
    }
    lines.push(`struct State_${m} { a: i64, b: i64, c: i64 }`);
    for (let f = 0; f < FUNCS_PER_MODULE; f += 1) {
      const c1 = (rng.nextU32() % 97) + 1;
      const c2 = (rng.nextU32() % 53) + 2;
      const c3 = (rng.nextU32() % 19) + 3;
      const callExpr =
        deps.length > 0
          ? `fn_m${deps[f % deps.length]}_0(x + ${c1}, y + ${c2})`
          : `x * ${c1} + y * ${c2}`;
      lines.push(`fn fn_m${m}_${f}(x: i64, y: i64) -> i64 {`);
      lines.push(`  let acc: i64 = ${callExpr};`);
      lines.push(`  let step: i64 = x + y * ${c3};`);
      lines.push(`  let i: i64 = 0;`);
      lines.push(`  while (i < ${c3}) {`);
      lines.push(`    if (acc > step) {`);
      lines.push(`      acc = acc - step + i;`);
      lines.push(`    } else {`);
      lines.push(`      acc = acc + step * 2 - i;`);
      lines.push(`    }`);
      lines.push(`    i = i + 1;`);
      lines.push(`  }`);
      lines.push(`  return acc + step;`);
      lines.push(`}`);
    }
    totalLoc += lines.length;
    modules[m] = { name: `mod_${m}`, source: lines.join("\n") };
  }
  return { modules, totalLoc };
}

// Phase 1: Deterministic lexer producing [kind, text] token stream.
// Token kinds: 0=EOF, 1=IDENT, 2=KW, 3=INT, 4=PUNCT/OP
function lex(src) {
  const kinds = [];
  const texts = [];
  const n = src.length;
  let i = 0;
  while (i < n) {
    const ch = src.charCodeAt(i);
    if (ch <= 32) {
      i += 1;
      continue;
    }
    if ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95) {
      const start = i;
      i += 1;
      while (i < n) {
        const c = src.charCodeAt(i);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) {
          i += 1;
        } else {
          break;
        }
      }
      const word = src.slice(start, i);
      kinds.push(KEYWORDS.has(word) ? 2 : 1);
      texts.push(word);
    } else if (ch >= 48 && ch <= 57) {
      const start = i;
      i += 1;
      while (i < n && src.charCodeAt(i) >= 48 && src.charCodeAt(i) <= 57) i += 1;
      kinds.push(3);
      texts.push(src.slice(start, i));
    } else if (ch === 45 && i + 1 < n && src.charCodeAt(i + 1) === 62) {
      kinds.push(4);
      texts.push("->");
      i += 2;
    } else {
      kinds.push(4);
      texts.push(src[i]);
      i += 1;
    }
  }
  kinds.push(0);
  texts.push("");
  return { kinds, texts };
}

// Phase 2: Recursive-descent parser constructing typed AST nodes.
function parseModule(name, tokens) {
  const { kinds, texts } = tokens;
  let pos = 0;
  let nodes = 0;

  function peekText() {
    return texts[pos];
  }
  function expect(t) {
    if (texts[pos] !== t) {
      throw new Error(`Parse error in ${name} at token ${pos}: expected '${t}', got '${texts[pos]}'`);
    }
    pos += 1;
  }
  function nextIdent() {
    if (kinds[pos] !== 1) {
      throw new Error(`Parse error in ${name} at token ${pos}: expected ident, got '${texts[pos]}'`);
    }
    return texts[pos++];
  }

  function parsePrimary() {
    nodes += 1;
    if (kinds[pos] === 3) {
      return { kind: "int", value: Number.parseInt(texts[pos++], 10) };
    }
    if (kinds[pos] === 1) {
      const ident = texts[pos++];
      if (peekText() === "(") {
        pos += 1;
        const args = [];
        if (peekText() !== ")") {
          args.push(parseExpr());
          while (peekText() === ",") {
            pos += 1;
            args.push(parseExpr());
          }
        }
        expect(")");
        return { kind: "call", callee: ident, args };
      }
      return { kind: "var", name: ident };
    }
    if (peekText() === "(") {
      pos += 1;
      const e = parseExpr();
      expect(")");
      return e;
    }
    throw new Error(`Unexpected token '${texts[pos]}' in ${name}`);
  }

  function parseMul() {
    let left = parsePrimary();
    while (peekText() === "*" || peekText() === "/") {
      const op = texts[pos++];
      nodes += 1;
      left = { kind: "bin", op, left, right: parsePrimary() };
    }
    return left;
  }

  function parseAdd() {
    let left = parseMul();
    while (peekText() === "+" || peekText() === "-") {
      const op = texts[pos++];
      nodes += 1;
      left = { kind: "bin", op, left, right: parseMul() };
    }
    return left;
  }

  function parseExpr() {
    let left = parseAdd();
    while (peekText() === "<" || peekText() === ">") {
      const op = texts[pos++];
      nodes += 1;
      left = { kind: "bin", op, left, right: parseAdd() };
    }
    return left;
  }

  function parseBlock() {
    expect("{");
    const stmts = [];
    while (peekText() !== "}" && kinds[pos] !== 0) {
      nodes += 1;
      const kw = peekText();
      if (kw === "let") {
        pos += 1;
        const varName = nextIdent();
        expect(":");
        const ty = texts[pos++];
        expect("=");
        const init = parseExpr();
        expect(";");
        stmts.push({ kind: "let", name: varName, ty, init });
      } else if (kw === "while") {
        pos += 1;
        expect("(");
        const cond = parseExpr();
        expect(")");
        const body = parseBlock();
        stmts.push({ kind: "while", cond, body });
      } else if (kw === "if") {
        pos += 1;
        expect("(");
        const cond = parseExpr();
        expect(")");
        const thenB = parseBlock();
        let elseB = null;
        if (peekText() === "else") {
          pos += 1;
          elseB = parseBlock();
        }
        stmts.push({ kind: "if", cond, thenB, elseB });
      } else if (kw === "return") {
        pos += 1;
        const expr = parseExpr();
        expect(";");
        stmts.push({ kind: "return", expr });
      } else {
        const varName = nextIdent();
        expect("=");
        const expr = parseExpr();
        expect(";");
        stmts.push({ kind: "assign", name: varName, expr });
      }
    }
    expect("}");
    return stmts;
  }

  const imports = [];
  const structs = [];
  const funcs = [];

  while (kinds[pos] !== 0) {
    nodes += 1;
    const kw = peekText();
    if (kw === "import") {
      pos += 1;
      const sym = nextIdent();
      expect("from");
      const fromMod = nextIdent();
      expect(";");
      imports.push({ sym, fromMod });
    } else if (kw === "struct") {
      pos += 1;
      const sname = nextIdent();
      expect("{");
      const fields = [];
      while (peekText() !== "}") {
        const fname = nextIdent();
        expect(":");
        const fty = texts[pos++];
        fields.push({ name: fname, ty: fty });
        if (peekText() === ",") pos += 1;
      }
      expect("}");
      structs.push({ name: sname, fields });
    } else if (kw === "fn") {
      pos += 1;
      const fname = nextIdent();
      expect("(");
      const params = [];
      while (peekText() !== ")") {
        const pname = nextIdent();
        expect(":");
        const pty = texts[pos++];
        params.push({ name: pname, ty: pty });
        if (peekText() === ",") pos += 1;
      }
      expect(")");
      expect("->");
      const retTy = texts[pos++];
      const body = parseBlock();
      funcs.push({ name: fname, params, retTy, body });
    } else {
      throw new Error(`Unexpected top-level token '${kw}' in ${name}`);
    }
  }
  return { name, imports, structs, funcs, nodes };
}

// Phase 3: Cross-module symbol resolution & type/arity checker + AST digest.
function checkAndHashWorkspace(modules) {
  const exportedFns = new Map();
  const h = new Fnv1a64();
  let totalTokens = 0;
  let totalAstNodes = 0;
  let resolvedCalls = 0;

  function checkExpr(expr, scope, imported) {
    if (expr.kind === "int") return "i64";
    if (expr.kind === "var") {
      const ty = scope.get(expr.name);
      if (!ty) throw new Error(`Unresolved variable '${expr.name}'`);
      return ty;
    }
    if (expr.kind === "bin") {
      checkExpr(expr.left, scope, imported);
      checkExpr(expr.right, scope, imported);
      return expr.op === "<" || expr.op === ">" ? "bool" : "i64";
    }
    if (expr.kind === "call") {
      const sig = imported.get(expr.callee);
      if (!sig) throw new Error(`Unresolved call target '${expr.callee}'`);
      if (sig.arity !== expr.args.length) {
        throw new Error(`Arity mismatch on '${expr.callee}'`);
      }
      for (const a of expr.args) checkExpr(a, scope, imported);
      resolvedCalls += 1;
      return sig.retTy;
    }
    return "i64";
  }

  function checkBlock(stmts, scope, imported) {
    for (const st of stmts) {
      if (st.kind === "let") {
        checkExpr(st.init, scope, imported);
        scope.set(st.name, st.ty);
      } else if (st.kind === "assign") {
        if (!scope.has(st.name)) throw new Error(`Assign to undeclared '${st.name}'`);
        checkExpr(st.expr, scope, imported);
      } else if (st.kind === "while") {
        checkExpr(st.cond, scope, imported);
        checkBlock(st.body, new Map(scope), imported);
      } else if (st.kind === "if") {
        checkExpr(st.cond, scope, imported);
        checkBlock(st.thenB, new Map(scope), imported);
        if (st.elseB) checkBlock(st.elseB, new Map(scope), imported);
      } else if (st.kind === "return") {
        checkExpr(st.expr, scope, imported);
      }
    }
  }

  for (const mod of modules) {
    const tokens = lex(mod.source);
    totalTokens += tokens.kinds.length - 1;
    const ast = parseModule(mod.name, tokens);
    totalAstNodes += ast.nodes;

    const imported = new Map();
    for (const imp of ast.imports) {
      const key = `${imp.fromMod}::${imp.sym}`;
      const sig = exportedFns.get(key);
      if (!sig) throw new Error(`Missing import ${key} in ${mod.name}`);
      imported.set(imp.sym, sig);
    }

    h.updateString(ast.name);
    h.updateU32(ast.nodes);
    for (const fn of ast.funcs) {
      exportedFns.set(`${mod.name}::${fn.name}`, { arity: fn.params.length, retTy: fn.retTy });
      const scope = new Map();
      for (const p of fn.params) scope.set(p.name, p.ty);
      checkBlock(fn.body, scope, imported);
      h.updateString(fn.name);
      h.updateU32(fn.params.length);
    }
  }

  h.updateU32(totalTokens);
  h.updateU32(totalAstNodes);
  h.updateU32(resolvedCalls);
  return { checksum: h.hex(), totalTokens, totalAstNodes, resolvedCalls };
}

const { modules, totalLoc } = generateWorkspace(opts.seed, NUM_MODULES);

const t0 = nowMs();
const res = checkAndHashWorkspace(modules);
const elapsed = nowMs() - t0;

emitResult({
  workload: "W8",
  mode: opts.mode,
  seed: opts.seed,
  checksum: res.checksum,
  elapsed_ms: elapsed,
  rss_kb: getPeakRssKb(),
  modules: NUM_MODULES,
  loc: totalLoc,
  tokens: res.totalTokens,
  ast_nodes: res.totalAstNodes,
  resolved_calls: res.resolvedCalls,
});
