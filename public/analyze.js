import * as babel from "./vendor/parser.js";
import { combine, componentNamer, insideNamer, reviewArchitecture } from "./architecture.js";
import { LINKED, importReader } from "./imports.js";

export const JS = /\.(jsx?|tsx?|mjs|cjs)$/i;
const SQL = /^\s*(select\s[\s\S]+\sfrom\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s)/i;
// fewer functions than this say nothing about a whole system
const MIN_FUNCTIONS = 10;
export const LIMIT = { lines: 15, complexity: 5, params: 2, fanIn: 10, dupBlock: 6 };
const DECISIONS = new Set(["IfStatement", "ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement",
  "DoWhileStatement", "CatchClause", "ConditionalExpression", "LogicalExpression"]);

const isStatic = (n) => !n || n.type === "StringLiteral" || n.type === "NumericLiteral"
  || (n.type === "TemplateLiteral" && n.expressions.every(isStatic))
  || (n.type === "BinaryExpression" && isStatic(n.left) && isStatic(n.right));
const leftmost = (n) => (n.type === "BinaryExpression" ? leftmost(n.left) : n);
const textOf = (n) => (n?.type === "StringLiteral" ? n.value : n?.type === "TemplateLiteral" ? n.quasis.map((q) => q.value.raw).join("?") : "");
const fromRequest = (n) => n?.type === "MemberExpression"
  && (/^(req|request)$/.test(n.object.object?.name) && /^(query|body|params)$/.test(n.object.property?.name) || fromRequest(n.object));

// Returns [severity, title] for a risky node, or null.
function risk(n, parent) {
  const callee = n.callee;
  const name = callee?.name ?? callee?.property?.name;
  if ((n.type === "CallExpression" && callee.name === "eval") || (n.type === "NewExpression" && callee.name === "Function"))
    return ["high", "eval / new Function executes a string as code"];
  if (n.type === "CallExpression" && name === "eval" && /^(math|mathjs)$/i.test(callee.object?.name) && !isStatic(n.arguments[0]))
    return ["high", "Expression evaluator runs user-controlled input"];
  if (n.type === "CallExpression" && name === "unserialize" && !isStatic(n.arguments[0]))
    return ["high", "Unsafe deserialization"];
  if (n.type === "ObjectProperty" && (n.key.name ?? n.key.value) === "noent" && n.value.value === true)
    return ["high", "XML external entities enabled (XXE)"];
  if (n.type === "CallExpression" && /^(md5|sha1)$/i.test(name) && n.arguments.some(fromRequest))
    return ["high", "Token derived from a hash of user input"];
  if (n.type === "CallExpression" && /^exec(Sync)?$/.test(name) && (callee.name || /child_?process|^cp$/i.test(callee.object?.name)) && !isStatic(n.arguments[0]))
    return ["high", "Shell command built from variables (command injection)"];
  if (n.type === "CallExpression" && name === "redirect" && n.arguments.some(fromRequest))
    return ["medium", "Redirect uses user input (open redirect)"];
  if (n.type === "CallExpression" && callee.object?.name === "localStorage" && name === "setItem" && /token|jwt/i.test(textOf(n.arguments[0])))
    return ["medium", "Token stored in localStorage"];
  if (n.type === "AssignmentExpression" && /^(inner|outer)HTML$/.test(n.left.property?.name) && !isStatic(n.right))
    return ["medium", "Raw HTML rendering (XSS risk)"];
  if (n.type === "JSXAttribute" && n.name.name === "dangerouslySetInnerHTML") return ["medium", "Raw HTML rendering (XSS risk)"];
  if (n.type === "ObjectProperty" && n.key.name === "rejectUnauthorized" && n.value.value === false)
    return ["high", "TLS certificate verification disabled"];
  if (n.type === "ObjectProperty" && (n.key.name ?? n.key.value) === "$where" && !isStatic(n.value))
    return ["high", "$where query built from variables (NoSQL injection)"];
  const concat = n.type === "BinaryExpression" && n.operator === "+" && parent?.type !== "BinaryExpression" && SQL.test(textOf(leftmost(n))) && !isStatic(n);
  const template = n.type === "TemplateLiteral" && parent?.type !== "TaggedTemplateExpression" && !isStatic(n) && SQL.test(textOf(n));
  if (concat || template) return ["high", "SQL query built from variables (SQL injection risk)"];
  return null;
}

function walk(node, visit, parent, fn) {
  if (Array.isArray(node)) return node.forEach((child) => walk(child, visit, parent, fn));
  if (typeof node?.type !== "string") return;
  const inner = visit(node, parent, fn) ?? fn;
  for (const key in node) if (key !== "loc" && !key.endsWith("Comments")) walk(node[key], visit, node, inner);
}

export function parseJs(path, source) {
  const ts = /\.tsx?$/i.test(path);
  let ast;
  try {
    ast = babel.parse(source, { sourceType: "unambiguous", errorRecovery: true, tokens: true,
      allowReturnOutsideFunction: path === "component.ts", // Astro pages may return a response from their top level
     
      plugins: [...(ts ? ["typescript", "decorators-legacy"] : ["decorators-legacy"]), ...(/\.ts$/i.test(path) ? [] : ["jsx"])] });
  } catch (e) {
    return { functions: [], imports: [], risks: [], errors: [{ line: e.loc?.line ?? 1, message: e.message }], codeLines: null };
  }
  const codeLines = new Set(ast.tokens.filter((t) => t.loc.start.line && t.type.label !== "eof").map((t) => t.loc.start.line));
  const count = (from, to) => { let n = 0; for (let i = from; i <= to; i++) if (codeLines.has(i)) n++; return n; };
  const functions = [], imports = [], risks = [];
  walk(ast.program, (n, parent, fn) => {
    const hit = risk(n, parent);
    if (hit) risks.push({ line: n.loc.start.line, severity: hit[0], title: hit[1] });
    const source = n.source?.value ?? ((n.callee?.name === "require" || n.callee?.type === "Import") ? n.arguments[0]?.value : undefined);
    if (typeof source === "string") imports.push({ spec: source, line: n.loc.start.line, type: n.importKind === "type" || n.exportKind === "type" });
    if (fn && (DECISIONS.has(n.type) || (n.type === "SwitchCase" && n.test))) fn.complexity++;
    if (/Function|Method/.test(n.type) && n.body && n.params) {
      const info = { name: n.id?.name ?? n.key?.name ?? parent?.id?.name ?? parent?.key?.name ?? "(anonymous)",
        line: n.loc.start.line, end: n.loc.end.line, lines: count(n.loc.start.line, n.loc.end.line), params: n.params.length, complexity: 1 };
      functions.push(info);
      return info;
    }
  }, null, null);
  return { functions, imports, risks, codeLines, errors: (ast.errors ?? []).map((e) => ({ line: e.loc?.line ?? 1, message: e.message })) };
}

// Blocks of LIMIT.dupBlock identical non-trivial lines, within or across files.
export function duplicates(files) {
  const seen = new Map();
  for (const file of files) {
    const rows = file.text.split("\n").map((t, i) => [t.trim(), i + 1])
      .filter(([t]) => t && !/^(import\s|\/\/|\/\*|\*|#|[{}()\[\];,]+$)/.test(t));
    for (let i = 0; i + LIMIT.dupBlock <= rows.length; i++) {
      const block = rows.slice(i, i + LIMIT.dupBlock);
      const key = block.map((r) => r[0]).join("\n");
      if (!seen.has(key)) seen.set(key, []);
      seen.get(key).push({ file, lines: block.map((r) => r[1]) });
    }
  }
  const marked = new Map(files.map((f) => [f.path, new Map()]));
  for (const places of seen.values()) {
    if (places.length < 2) continue;
    places.forEach((p, i) => {
      const other = places[i ? 0 : 1];
      p.lines.forEach((line, j) => marked.get(p.file.path).set(line, `${other.file.path}:${other.lines[j]}`));
    });
  }
  return marked;
}

// Joins duplicated lines into blocks: [{ a: { file, from, to }, b: { file, from, to }, lines }], longest first.
export function duplicateBlocks(marked) {
  const blocks = new Map();
  for (const [file, lines] of marked) {
    let open = null;
    const close = () => {
      if (!open) return;
      const { a, b } = open;
      // the same pair is found once from each side
      const key = [`${a.file}:${a.from}`, `${b.file}:${b.from}`].sort().join("|");
      if (!blocks.has(key)) blocks.set(key, open);
      open = null;
    };
    for (const [line, place] of [...lines].sort((x, y) => x[0] - y[0])) {
      const cut = place.lastIndexOf(":"), other = place.slice(0, cut), at = Number(place.slice(cut + 1));
      // blank lines and lone brackets are not compared, so small gaps belong to the same block
      const follows = open && open.b.file === other && line - open.a.to <= 6 && at > open.b.to && at - open.b.to <= 6;
      if (!follows) { close(); open = { a: { file, from: line, to: line }, b: { file: other, from: at, to: at }, lines: 0 }; }
      open.a.to = line; open.b.to = at; open.lines++;
    }
    close();
  }
  return [...blocks.values()].sort((x, y) => y.lines - x.lines);
}

const ASSET = /\.(json|css|s[ac]ss|less|svg|png|jpe?g|gif|webp|ico|woff2?|md|txt|html|node|wasm)$/i;
const EXTENSIONS = ["", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".svelte.ts", ".svelte.js", "/index.js", "/index.ts", "/index.jsx", "/index.tsx", "/index.mjs"];
const join = (folder, relative) => {
  const parts = folder.split("/").filter(Boolean);
  for (const p of relative.split("/")) if (p === "..") parts.pop(); else if (p && p !== ".") parts.push(p);
  return parts.join("/");
};

// import aliases such as @/ from tsconfig.json and jsconfig.json; "extends" is not followed
function readAliases(texts) {
  const found = [];
  for (const [path, text] of Object.entries(texts)) {
    if (!/(^|\/)(ts|js)config[^/]*\.json$/.test(path)) continue;
    let options;
    // these files may hold comments and trailing commas; strings are matched first, because "@/*" looks like a comment
    try { options = JSON.parse(text.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "$1").replace(/,(\s*[}\]])/g, "$1")).compilerOptions; } catch { continue; }
    const scope = path.slice(0, path.lastIndexOf("/") + 1);
    // with a baseUrl, "lib/shop" means a file in that folder; package names simply match nothing
    if (options?.baseUrl) found.push({ scope, wild: true, prefix: "", base: join(scope, options.baseUrl), target: "" });
    for (const [pattern, targets] of Object.entries(options?.paths ?? {})) {
      for (const target of Array.isArray(targets) ? targets : []) {
        found.push({ scope, wild: pattern.endsWith("*"), prefix: pattern.replace(/\*$/, ""), base: join(scope, options.baseUrl ?? "."), target: String(target).replace(/\*$/, "") });
      }
    }
  }
  return found.sort((a, b) => b.scope.length - a.scope.length || b.prefix.length - a.prefix.length);
}

function resolve(from, spec, paths, aliases) {
  const bases = spec.startsWith(".") ? [join(from.split("/").slice(0, -1).join("/"), spec)]
    : aliases.filter((a) => from.startsWith(a.scope) && (a.wild ? spec.startsWith(a.prefix) : spec === a.prefix))
      .map((a) => join(a.base, a.target + spec.slice(a.prefix.length)));
  // frameworks define these in files that are not read, so the usual folders are tried from the nearest one up
  const guess = spec.match(/^(?:@|~~?|\$lib)\/(.+)/);
  if (guess) {
    const folders = from.split("/").slice(0, -1);
    for (let i = folders.length; i >= 0; i--) for (const sub of spec.startsWith("$lib") ? ["src/lib"] : ["src", "app", "."]) bases.push(join([...folders.slice(0, i), sub].join("/"), guess[1]));
  }
  for (const base of bases) {
    // TypeScript projects write ./file.js for a file that is ./file.ts on disk
    const hit = [...EXTENSIONS.map((ext) => base + ext), base.replace(/\.([mc]?)js$/, ".$1ts"), base.replace(/\.jsx?$/, ".tsx")].find((p) => paths.has(p));
    if (hit) return hit;
  }
  return null;
}

const stars = (value) => Math.round(Math.min(5.5, Math.max(0.5, value)) * 10) / 10;
const percent = (part, whole) => (whole ? (100 * part) / whole : 0);
const sum = (list, get) => list.reduce((s, x) => s + get(x), 0);

// shortcut: fixed thresholds of our own, not SIG's benchmark; calibrate once there is data from many repos.
function rate(files, functions, dependencies, fanIn, component) {
  const loc = sum(files, (f) => f.loc);
  const fnLoc = sum(functions, (f) => f.lines);
  const inFunctions = (test) => percent(sum(functions.filter(test), (f) => f.lines), fnLoc);
  const parts = new Map();
  for (const f of files) parts.set(component(f.path), (parts.get(component(f.path)) ?? 0) + f.loc);
  const imported = new Set(dependencies.filter((d) => component(d.from) !== component(d.to)).map((d) => d.to));
  const js = files.filter((f) => LINKED.test(f.path));
  const rows = [
    ["Volume", loc, "lines of code", 5.5 - Math.log2(Math.max(loc, 10000) / 10000)],
    ["Duplication", percent(sum(files, (f) => f.duplicated.size), loc), "% duplicated lines", (v) => 5.5 - v / 4],
    ["Unit size", inFunctions((f) => f.lines > LIMIT.lines), "% in functions > 15 lines", (v) => 5.5 - v / 20, functions.length >= MIN_FUNCTIONS],
    ["Unit complexity", inFunctions((f) => f.complexity > LIMIT.complexity), "% in functions with McCabe > 5", (v) => 5.5 - v / 14, functions.length >= MIN_FUNCTIONS],
    ["Unit interfacing", inFunctions((f) => f.params > LIMIT.params), "% in functions with > 2 parameters", (v) => 5.5 - v / 10, functions.length >= MIN_FUNCTIONS],
    ["Module coupling", percent(sum(files.filter((f) => (fanIn.get(f.path) ?? 0) > LIMIT.fanIn), (f) => f.loc), loc), "% in modules imported by > 10 files", (v) => 5.5 - v / 10, js.length],
    ["Component balance", percent(Math.max(0, ...parts.values()), loc), "% of code in the largest component", (v) => 5.5 - Math.max(0, v - 25) / 15, parts.size],
    ["Component independence", 100 - percent(sum(js.filter((f) => imported.has(f.path)), (f) => f.loc), sum(js, (f) => f.loc)), "% of code not imported by other components", (v) => 0.5 + v / 20, js.length],
  ];
  return rows.map(([name, value, unit, score, applies = 1]) => ({
    name, unit, value: Math.round(value), stars: applies ? stars(typeof score === "function" ? score(value) : score) : null,
  }));
}

// files: [{ path, text, parsed }] where parsed is parseJs output or null
export function analyze(files, texts = {}) {
  const duplicated = duplicates(files);
  const paths = new Set(files.map((f) => f.path));
  const component = componentNamer([...paths]);
  const aliases = readAliases(texts);
  const dependencies = [], fanIn = new Map(), functions = [];
  const otherImports = importReader(files, texts);
  let unresolved = 0;
  const measured = files.map(({ path, text, parsed }) => {
    const loc = parsed?.codeLines?.size ?? text.split("\n").filter((l) => l.trim()).length;
    for (const fn of parsed?.functions ?? []) functions.push({ ...fn, file: path });
    const targets = new Map();
    for (const { spec, line, type } of parsed?.imports ?? []) {
      const to = resolve(path, spec, paths, aliases);
      if (!to && /^(\.|@\/|~\/|\$lib\/)/.test(spec) && !ASSET.test(spec)) unresolved++;
      if (!to || to === path) continue;
      const old = targets.get(to);
      targets.set(to, { from: path, to, line: old?.line ?? line, type: type && (old?.type ?? true) });
    }
    if (!parsed || parsed.otherImports) for (const { to, line, type = false } of otherImports(path, text)) if (!targets.has(to)) targets.set(to, { from: path, to, line, type });
    for (const d of targets.values()) {
      dependencies.push(d);
      fanIn.set(d.to, (fanIn.get(d.to) ?? 0) + 1);
    }
    return { path, loc, duplicated: duplicated.get(path) };
  });
  const candidates = functions.filter((f) => f.lines > LIMIT.lines || f.complexity > LIMIT.complexity || f.params > LIMIT.params)
    .sort((a, b) => b.complexity * b.lines - a.complexity * a.lines);
  const ratings = rate(measured, functions, dependencies, fanIn, component);
  const score = combine(ratings), overall = score?.overall ?? null;
  const blocks = duplicateBlocks(duplicated);
  // scope: the components opened so far, from the outside in
  const review = (scope = [], utilities = new Set()) => {
    let list = measured, name = component;
    for (const part of scope) {
      const outer = name;
      list = list.filter((f) => outer(f.path) === part);
      name = insideNamer(list.map((f) => f.path), part);
    }
    const inside = new Set(list.map((f) => f.path));
    return reviewArchitecture(list, dependencies.filter((d) => inside.has(d.from) && inside.has(d.to)), name, unresolved,
      blocks.filter((b) => inside.has(b.a.file) && inside.has(b.b.file)), utilities);
  };
  return { ratings, overall, score, candidates, duplicated, blocks, component, functions, dependencies, measured, review, architecture: review() };
}
