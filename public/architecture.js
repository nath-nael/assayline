// Architecture review: components, how they depend on each other, and the structural problems that follow.
import { LINKED, isTest, language } from "./imports.js";

// thresholds of our own, not an industry benchmark
const LIMIT = { dominant: 50, dominantLines: 1000, hub: 3, unstable: 0.3, fanIn: 10, bigFile: 200, bigFanOut: 5, copied: 10, copiedFinding: 50 };

// Returns path => component name. A component is a top-level folder; container folders such as src/ are opened,
// and the largest folder is opened further while the production code in the main language shows fewer than three components,
// or sits almost entirely in one of them.
export function componentNamer(paths) {
  const open = new Set(["src", "app", "packages", "apps", "internal", "pkg", "cmd", "crates"]);
  const name = (path) => {
    const dirs = path.split("/").slice(0, -1);
    if (!dirs.length) return "(root)";
    let depth = 1;
    while (depth < dirs.length && open.has(dirs.slice(0, depth).join("/"))) depth++;
    return dirs.slice(0, depth).join("/");
  };
  const js = paths.filter((p) => LINKED.test(p));
  // build tool conventions, and folders that hold nothing but one other folder, are containers too
  for (const p of js) p.split("/").slice(0, -1).forEach((_, i, dirs) => { const d = dirs.slice(0, i + 1).join("/"); if (/(^|\/)src\/(main|test|it)(\/(java|kotlin|python|resources))?$|(^|\/)src$/.test(d) && !/(^|\/)crates\/[^/]+\/src$/.test(d)) open.add(d); });
  const inside = new Map();
  for (const p of js) p.split("/").slice(0, -1).forEach((_, i, dirs) => {
    const d = dirs.slice(0, i + 1).join("/");
    inside.set(d, (inside.get(d) ?? new Set()).add(dirs[i + 1] ?? "(file)"));
  });
  for (const [d, kids] of inside) if (kids.size === 1 && !kids.has("(file)")) open.add(d);
  const byLanguage = Map.groupBy(js.filter((p) => !isTest(p)), (p) => language(p).replace(/TypeScript|Vue|Svelte|Astro/, "JavaScript"));
  const main = [...byLanguage.values()].sort((a, b) => b.length - a.length)[0] ?? [];
  for (let i = 0; i < 8; i++) {
    const groups = Map.groupBy(main.filter((p) => p.includes("/")), name);
    const sorted = [...groups].sort((a, b) => b[1].length - a[1].length);
    // three folders say nothing when one of them holds nearly everything
    const clear = groups.size >= 3;
    if (clear && sorted[0][1].length <= 0.8 * main.length) break;
    const next = (clear ? sorted.slice(0, 1) : sorted)
      .find(([folder, list]) => !open.has(folder) && list.some((p) => p.slice(folder.length + 1).includes("/")));
    if (!next) break;
    open.add(next[0]);
  }
  return name;
}

// Names for the parts inside one component: its subfolders, and the files that lie directly in it.
export function insideNamer(paths, scope) {
  if (scope === "(root)") return (path) => path;
  let base = scope;
  for (;;) {
    const next = new Set(paths.map((p) => p.slice(base.length + 1).split("/")).map((r) => (r.length > 1 ? r[0] : null)));
    if (next.size !== 1 || next.has(null)) break;
    base += `/${[...next][0]}`;
  }
  return (path) => { const rest = path.slice(base.length + 1).split("/"); return rest.length > 1 ? `${base}/${rest[0]}` : path; };
}

// Short name for the diagram: build folders such as src/main/java/org/example/ say nothing about the design.
export function label(name) {
  const m = name.match(/(?:^|\/)src\/(main|test|it)\/(java|kotlin|python|resources)\/(.+)$/);
  const short = m ? `${m[3].split("/").pop()}${m[1] === "main" ? "" : ` (${m[1]})`}${m[2] === "resources" ? " (resources)" : ""}` : name;
  return short.length > 22 ? `…${short.slice(-21)}` : short;
}

// Groups of nodes that can all reach each other (Tarjan). Only groups of two or more are cycles.
export function cycles(nodes, edges) {
  const out = new Map(nodes.map((n) => [n, []]));
  for (const e of edges) out.get(e.from).push(e.to);
  const index = new Map(), low = new Map(), stack = [], on = new Set(), groups = [];
  const visit = (n) => {
    index.set(n, index.size);
    low.set(n, index.get(n));
    stack.push(n);
    on.add(n);
    for (const to of out.get(n)) {
      if (!index.has(to)) { visit(to); low.set(n, Math.min(low.get(n), low.get(to))); }
      else if (on.has(to)) low.set(n, Math.min(low.get(n), index.get(to)));
    }
    if (low.get(n) !== index.get(n)) return;
    const group = [];
    let member;
    do { member = stack.pop(); on.delete(member); group.push(member); } while (member !== n);
    if (group.length > 1) groups.push(group.sort());
  };
  for (const n of nodes) if (!index.has(n)) visit(n);
  return groups;
}

const stars = (value) => Math.round(Math.min(5.5, Math.max(0.5, value)) * 10) / 10;
// Halfway between the average and the weakest property, so that one serious problem is not averaged away.
// Raise RATING_RULES whenever a rating is calculated differently: older scans are then not compared with new ones.
export const RATING_RULES = 4;
export function combine(list) {
  const values = list.filter((p) => p.stars !== null);
  if (!values.length) return null;
  const average = values.reduce((s, p) => s + p.stars, 0) / values.length;
  const weakest = values.reduce((low, p) => (p.stars < low.stars ? p : low));
  return { overall: stars((average + weakest.stars) / 2), average: stars(average), weakest };
}
const percent = (part, whole) => (whole ? (100 * part) / whole : 0);

// files: [{ path, loc }], dependencies: [{ from, to, line, type }] between files, blocks: duplicated code
// utilities: names of components that are meant to be used everywhere, so they are not judged on coupling
export function reviewArchitecture(files, dependencies, component, unresolved, blocks = [], utilities = new Set()) {
  const components = new Map();
  for (const f of files) {
    const name = component(f.path);
    const c = components.get(name) ?? { name, files: 0, loc: 0, jsLoc: 0 };
    c.files++;
    c.loc += f.loc;
    if (LINKED.test(f.path)) c.jsLoc += f.loc;
    components.set(name, c);
  }
  const edgeMap = new Map();
  for (const d of dependencies) {
    const from = component(d.from), to = component(d.to);
    if (from === to) continue;
    const key = `${from}\n${to}`;
    const edge = edgeMap.get(key) ?? { from, to, imports: [] };
    edge.imports.push(d);
    edgeMap.set(key, edge);
  }
  const edges = [...edgeMap.values()].sort((a, b) => b.imports.length - a.imports.length);
  for (const c of components.values()) {
    c.usedBy = edges.filter((e) => e.to === c.name).map((e) => e.from);
    c.uses = edges.filter((e) => e.from === c.name).map((e) => e.to);
    // 0 = everything depends on it, 1 = it only depends on others (Martin's instability)
    c.instability = c.usedBy.length + c.uses.length ? c.uses.length / (c.usedBy.length + c.uses.length) : null;
  }

  const findings = [];
  const add = (area, severity, title, detail, evidence) => findings.push({
    kind: "architecture", area, severity, title, snippet: detail, evidence, file: evidence[0]?.from ?? null, line: evidence[0]?.line ?? 1 });

  // a Rust module and its submodules are compiled together and refer to each other by design
  const nested = (e) => (e.from.startsWith(`${e.to}/`) || e.to.startsWith(`${e.from}/`)) && e.imports.every((d) => /\.rs$/.test(d.from));
  const groups = cycles([...components.keys()], edges.filter((e) => !nested(e)));
  for (const group of groups) {
    const inside = edges.filter((e) => group.includes(e.from) && group.includes(e.to));
    // the thinnest link comes first: it is usually the cheapest one to cut
    inside.sort((a, b) => a.imports.length - b.imports.length);
    add("cycles", "high", `Circular dependency between components: ${group.join(", ")}`,
      `These components cannot be changed, tested or released separately. Thinnest link: ${inside[0].from} → ${inside[0].to} (${inside[0].imports.length} imports).`,
      inside.flatMap((e) => e.imports));
  }
  // type-only imports disappear when compiled, and Rust modules may refer to each other, so neither causes a load-order problem
  const runtime = dependencies.filter((d) => !d.type);
  for (const group of cycles(files.map((f) => f.path), runtime)) {
    if (new Set(group.map(component)).size > 1) continue; // already reported between components
    add("cycles", "medium", `Circular imports between files in ${component(group[0])}`, `${group.length} files import each other: ${group.slice(0, 6).join(", ")}${group.length > 6 ? ", ..." : ""}`,
      runtime.filter((d) => group.includes(d.from) && group.includes(d.to)));
  }

  let wrong = 0;
  const byName = (name) => components.get(name);
  for (const e of edges) {
    const from = byName(e.from), to = byName(e.to);
    if (from.usedBy.length < 2 || to.instability - from.instability < LIMIT.unstable || groups.some((g) => g.includes(e.from) && g.includes(e.to))) continue;
    wrong++;
    add("direction", "medium", `Dependency points the wrong way: ${e.from} → ${e.to}`,
      `${from.usedBy.length} components rely on ${e.from}, yet it relies on ${e.to}, which itself has more outgoing dependencies. Changes there spread through ${e.from}.`, e.imports);
  }
  for (const c of components.values()) {
    if (c.name === "(root)" || utilities.has(c.name) || c.usedBy.length < LIMIT.hub || c.uses.length < LIMIT.hub) continue;
    add("coupling", "medium", `Hub component: ${c.name}`, `Used by ${c.usedBy.length} components and uses ${c.uses.length} itself, so most changes pass through it.`,
      edges.filter((e) => e.from === c.name).flatMap((e) => e.imports));
  }
  const count = (key) => dependencies.reduce((m, d) => m.set(d[key], (m.get(d[key]) ?? 0) + 1), new Map());
  const fanIn = count("to"), fanOut = count("from");
  for (const f of files) {
    const used = fanIn.get(f.path) ?? 0, uses = fanOut.get(f.path) ?? 0;
    if (used <= LIMIT.fanIn || utilities.has(component(f.path)) || (f.loc <= LIMIT.bigFile && uses < LIMIT.bigFanOut)) continue;
    add("coupling", "medium", `Central file with many responsibilities: ${f.path}`, `Imported by ${used} files, ${f.loc} lines, imports ${uses} local files.`, dependencies.filter((d) => d.to === f.path));
  }
  const jsLoc = [...components.values()].reduce((s, c) => s + c.jsLoc, 0);
  const largest = [...components.values()].sort((a, b) => b.jsLoc - a.jsLoc)[0];
  const share = jsLoc ? Math.round((100 * largest.jsLoc) / jsLoc) : null;
  if (share > LIMIT.dominant && jsLoc > LIMIT.dominantLines && components.size > 2) {
    add("structure", "medium", `Dominant component: ${largest.name}`, `Holds ${share}% of the code in supported languages, so the folder structure says little about the design.`, []);
  }
  // the same code in two components is a dependency that no import shows
  const copies = new Map();
  for (const b of blocks) {
    const [x, y] = [component(b.a.file), component(b.b.file)].sort();
    if (x === y) continue;
    const pair = copies.get(`${x}\n${y}`) ?? { a: x, b: y, lines: 0, blocks: [] };
    pair.lines += b.lines;
    pair.blocks.push(b);
    copies.set(`${x}\n${y}`, pair);
  }
  const hidden = [...copies.values()].filter((p) => p.lines >= LIMIT.copied).sort((a, b) => b.lines - a.lines);
  for (const p of hidden.filter((p) => p.lines >= LIMIT.copiedFinding)) add("hidden", "medium", `Hidden dependency through copied code: ${p.a} and ${p.b}`,
    `${p.lines} lines are the same in both. A fix in one must be repeated in the other, and no import shows it. Largest copy: ${p.blocks[0].a.file}:${p.blocks[0].a.from} and ${p.blocks[0].b.file}:${p.blocks[0].b.from}.`, []);

  const all = [...components.values()], linkedParts = all.filter((c) => c.jsLoc > 0), total = files.reduce((s, f) => s + f.loc, 0);
  const judged = linkedParts.filter((c) => !utilities.has(c.name) && c.name !== "(root)");
  const looped = new Set(groups.flat()), used = dependencies.length > 0, many = linkedParts.length > 1;
  const crossing = edges.reduce((s, e) => s + e.imports.length, 0);
  const outgoing = judged.length ? judged.reduce((s, c) => s + c.uses.filter((u) => !utilities.has(u)).length, 0) / judged.length : 0;
  const copied = copies.size ? [...copies.values()].reduce((s, p) => s + 2 * p.lines, 0) : 0;
  const property = (name, key, value, unit, score, applies, about) => ({ name, key, value: Math.round(value * 10) / 10, unit, about, stars: applies ? stars(score) : null });
  const properties = [
    property("Code breakdown", "structure", share ?? 0, "% of the code in the largest component", 5.5 - Math.max(0, share - 25) / 15, many, "Is the code divided into parts of a workable size?"),
    property("Component coupling", "coupling", outgoing, "other components used on average", 5.5 - Math.max(0, outgoing - 1), used && many, "How many others does a component need?"),
    property("Component cohesion", "cohesion", 100 - percent(crossing, dependencies.length), "% of imports stay inside their component", 0.5 + (100 - percent(crossing, dependencies.length)) / 18, used && many, "Does code that belongs together live together?"),
    property("Circular dependencies", "cycles", percent(all.filter((c) => looped.has(c.name)).length, linkedParts.length), "% of components are in a cycle", groups.length ? 3 - percent(all.filter((c) => looped.has(c.name)).length, linkedParts.length) / 24 : 5.5, used && many, "Can components be changed and released one by one?"),
    property("Dependency direction", "direction", percent(wrong, edges.length), "% of dependencies point to a less stable component", 5.5 - percent(wrong, edges.length) / 8, edges.length > 0, "Do widely used components avoid relying on changeable ones?"),
    property("Hidden coupling", "hidden", percent(copied, total), "% of lines are copied between components", 5.5 - percent(copied, total) / 3, all.length > 1, "Is code copied between components?"),
  ];
  const score = used ? combine(properties) : null, overall = score?.overall ?? null;
  findings.sort((a, b) => (a.severity === "high" ? 0 : 1) - (b.severity === "high" ? 0 : 1));
  return { components: [...components.values()].sort((a, b) => b.loc - a.loc), edges, cycles: groups, findings, unresolved, hidden, properties, overall, score, share, largest: largest?.name,
    jsFiles: files.filter((f) => LINKED.test(f.path)).length, files: files.length, imports: dependencies.length };
}

// Rows for the diagram: a component sits below everything that uses it; members of one cycle share a row.
// The links to draw when there are too many: the strongest one of every component, and for every cycle
// the loop that runs through its thinnest link, so that no component and no cycle disappears.
export function mainLinks(edges, groups) {
  const keep = new Set(), sorted = [...edges].sort((a, b) => b.imports.length - a.imports.length);
  // what a component uses most; for one that uses nothing, what uses it most
  for (const n of new Set(edges.flatMap((e) => [e.from, e.to]))) keep.add(sorted.find((e) => e.from === n) ?? sorted.find((e) => e.to === n));
  for (const group of groups) {
    const inside = sorted.filter((e) => group.includes(e.from) && group.includes(e.to)), thin = inside.at(-1);
    if (!thin) continue;
    // shortest way back from its end to its start
    const via = new Map([[thin.to, null]]), queue = [thin.to];
    for (let n; (n = queue.shift()) && !via.has(thin.from); ) for (const e of inside) if (e.from === n && !via.has(e.to)) { via.set(e.to, e); queue.push(e.to); }
    keep.add(thin);
    for (let e = via.get(thin.from); e; e = via.get(e.from)) keep.add(e);
  }
  return edges.filter((e) => keep.has(e));
}

// Divides a row that is too long: components that mostly use others come first, those that are mostly used come last.
// Few links then point up, and those are the ones that close a cycle.
export function splitRow(row, edges, size) {
  if (row.length <= size) return [row];
  const left = new Set(row), order = [], tail = [];
  const weight = (n, side, other) => edges.reduce((s, e) => s + (e[side] === n && e[other] !== n && left.has(e[other]) ? e.imports.length : 0), 0);
  while (left.size) {
    const scores = [...left].map((n) => ({ n, out: weight(n, "from", "to"), into: weight(n, "to", "from") }));
    const sinks = scores.filter((s) => !s.out && s.into), next = sinks.length ? null : scores.sort((a, b) => (b.out - b.into) - (a.out - a.into) || row.indexOf(a.n) - row.indexOf(b.n))[0];
    if (next) { order.push(next.n); left.delete(next.n); } else for (const s of sinks) { tail.unshift(s.n); left.delete(s.n); }
  }
  const all = [...order, ...tail];
  return Array.from({ length: Math.ceil(all.length / size) }, (_, i) => all.slice(i * size, (i + 1) * size));
}

export function rows({ components, edges, cycles: groups }) {
  const linked = components.filter((c) => c.usedBy.length || c.uses.length).map((c) => c.name);
  const groupOf = new Map(linked.map((n) => [n, groups.find((g) => g.includes(n))?.[0] ?? n]));
  const depth = new Map();
  const depthOf = (id) => {
    if (!depth.has(id)) depth.set(id, Math.max(0, ...edges.filter((e) => groupOf.get(e.to) === id && groupOf.get(e.from) !== id).map((e) => depthOf(groupOf.get(e.from)) + 1)));
    return depth.get(id);
  };
  const out = [];
  for (const n of linked) (out[depthOf(groupOf.get(n))] ??= []).push(n);
  // place each component near the average position of its users, to reduce crossing lines
  out.forEach((row, i) => {
    if (!i) return;
    const above = out.slice(0, i).flatMap((r) => r.map((n, x) => [n, (x + 0.5) / r.length]));
    const at = (n) => { const xs = above.filter(([a]) => edges.some((e) => e.from === a && e.to === n)).map(([, x]) => x); return xs.length ? xs.reduce((s, x) => s + x, 0) / xs.length : 0.5; };
    row.sort((a, b) => at(a) - at(b));
  });
  return out;
}
