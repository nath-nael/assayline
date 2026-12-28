import * as babel from "./vendor/parser.js";

export const JS = /\.(jsx?|tsx?|mjs|cjs)$/i;
const SQL = /^\s*(select\s[\s\S]+\sfrom\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s)/i;
const LIMIT = { lines: 15, complexity: 5, params: 2, fanIn: 10, dupBlock: 6 };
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
    if (typeof source === "string") imports.push(source);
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

function resolve(from, spec, paths) {
  if (!spec.startsWith(".")) return null;
  const parts = from.split("/").slice(0, -1);
  for (const p of spec.split("/")) if (p === "..") parts.pop(); else if (p !== ".") parts.push(p);
  const base = parts.join("/");
  return ["", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts", "/index.tsx"]
    .map((ext) => base + ext).find((p) => paths.has(p)) ?? null;
}

export function component(path) {
  const parts = path.split("/");
  if (["src", "app", "packages", "apps"].includes(parts[0]) && parts.length > 2) return `${parts[0]}/${parts[1]}`;
  return parts.length > 1 ? parts[0] : "(root)";
}

const stars = (value) => Math.round(Math.min(5.5, Math.max(0.5, value)) * 10) / 10;
const percent = (part, whole) => (whole ? (100 * part) / whole : 0);
const sum = (list, get) => list.reduce((s, x) => s + get(x), 0);

// shortcut: fixed thresholds of our own, not SIG's benchmark; calibrate once there is data from many repos.
function rate(files, functions, dependencies, fanIn) {
  const loc = sum(files, (f) => f.loc);
  const fnLoc = sum(functions, (f) => f.lines);
  const inFunctions = (test) => percent(sum(functions.filter(test), (f) => f.lines), fnLoc);
  const parts = new Map();
  for (const f of files) parts.set(component(f.path), (parts.get(component(f.path)) ?? 0) + f.loc);
  const imported = new Set(dependencies.filter((d) => component(d.from) !== component(d.to)).map((d) => d.to));
  const js = files.filter((f) => JS.test(f.path));
  const rows = [
    ["Volume", loc, "lines of code", 5.5 - Math.log2(Math.max(loc, 10000) / 10000)],
    ["Duplication", percent(sum(files, (f) => f.duplicated.size), loc), "% duplicated lines", (v) => 5.5 - v / 4],
    ["Unit size", inFunctions((f) => f.lines > LIMIT.lines), "% in functions > 15 lines", (v) => 5.5 - v / 20, functions.length],
    ["Unit complexity", inFunctions((f) => f.complexity > LIMIT.complexity), "% in functions with McCabe > 5", (v) => 5.5 - v / 14, functions.length],
    ["Unit interfacing", inFunctions((f) => f.params > LIMIT.params), "% in functions with > 2 parameters", (v) => 5.5 - v / 10, functions.length],
    ["Module coupling", percent(sum(files.filter((f) => (fanIn.get(f.path) ?? 0) > LIMIT.fanIn), (f) => f.loc), loc), "% in modules imported by > 10 files", (v) => 5.5 - v / 10, js.length],
    ["Component balance", percent(Math.max(0, ...parts.values()), loc), "% of code in the largest component", (v) => 5.5 - Math.max(0, v - 25) / 15, parts.size],
    ["Component independence", 100 - percent(sum(js.filter((f) => imported.has(f.path)), (f) => f.loc), sum(js, (f) => f.loc)), "% of code not imported by other components", (v) => 0.5 + v / 20, js.length],
  ];
  return rows.map(([name, value, unit, score, applies = 1]) => ({
    name, unit, value: Math.round(value), stars: applies ? stars(typeof score === "function" ? score(value) : score) : null,
  }));
}

// files: [{ path, text, parsed }] where parsed is parseJs output or null
export function analyze(files) {
  const duplicated = duplicates(files);
  const paths = new Set(files.map((f) => f.path));
  const dependencies = [], fanIn = new Map(), functions = [];
  const measured = files.map(({ path, text, parsed }) => {
    const loc = parsed?.codeLines?.size ?? text.split("\n").filter((l) => l.trim()).length;
    for (const fn of parsed?.functions ?? []) functions.push({ ...fn, file: path });
    for (const to of new Set((parsed?.imports ?? []).map((s) => resolve(path, s, paths)).filter(Boolean))) {
      dependencies.push({ from: path, to });
      fanIn.set(to, (fanIn.get(to) ?? 0) + 1);
    }
    return { path, loc, duplicated: duplicated.get(path) };
  });
  const candidates = functions.filter((f) => f.lines > LIMIT.lines || f.complexity > LIMIT.complexity || f.params > LIMIT.params)
    .sort((a, b) => b.complexity * b.lines - a.complexity * a.lines);
  const ratings = rate(measured, functions, dependencies, fanIn);
  const rated = ratings.filter((r) => r.stars !== null);
  const overall = rated.length ? stars(sum(rated, (r) => r.stars) / rated.length) : null;
  const edges = new Map();
  for (const d of dependencies) {
    const key = `${component(d.from)}\n${component(d.to)}`;
    if (component(d.from) !== component(d.to)) edges.set(key, (edges.get(key) ?? 0) + 1);
  }
  const components = new Map();
  for (const f of measured) {
    const c = components.get(component(f.path)) ?? { name: component(f.path), files: 0, loc: 0 };
    c.files++; c.loc += f.loc;
    components.set(c.name, c);
  }
  return { ratings, overall, candidates, duplicated,
    architecture: { components: [...components.values()].sort((a, b) => b.loc - a.loc),
      edges: [...edges].map(([key, count]) => { const [from, to] = key.split("\n"); return { from, to, count }; }) } };
}
