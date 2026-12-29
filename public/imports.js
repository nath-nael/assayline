// Local imports of Java, Kotlin, Python, PHP, Go and Rust files. JavaScript and TypeScript go through the parser in analyze.js.
// shortcut: line-based patterns; use in the same Java package or through reflection is not visible.
import { phpReader, PHP } from "./php.js";

export const LINKED = /\.(jsx?|tsx?|mjs|cjs|vue|svelte|astro|java|kt|py|php|phtml|inc|module|install|theme|twig|go|rs)$/i;

const LANGUAGES = { JavaScript: /\.(jsx?|mjs|cjs)$/i, TypeScript: /\.tsx?$/i, Java: /\.java$/i, Kotlin: /\.kt$/i, Python: /\.py$/i, PHP: /\.(php|phtml|inc|module|install|theme)$/i, "C#": /\.cs$/i, Go: /\.go$/i,
  Ruby: /\.rb$/i, Rust: /\.rs$/i, Swift: /\.swift$/i, "C/C++": /\.(c|cpp|h)$/i, Vue: /\.vue$/i, Svelte: /\.svelte$/i, Astro: /\.astro$/i, HTML: /\.html$/i, Templates: /\.(ejs|hbs|twig)$/i, CSS: /\.s?css$/i, SQL: /\.sql$/i, Shell: /\.sh$/i };
export const language = (path) => Object.keys(LANGUAGES).find((name) => LANGUAGES[name].test(path)) ?? "Other";
export const isTest = (path) => /(^|\/)(tests?|__tests__|specs?|e2e|cypress|it)\/|[._-](test|spec)\.[a-z]+$|(^|\/)test_[^/]+\.py$|(Test|Tests|IT)\.(java|kt|php)$/.test(path);

// Copies of other people's code: a library folder below a web folder, a version in the file name, or a well-known name.
// A top-level libs/ folder does not count, because monorepos keep their own code there.
export const isLibrary = (path) => /(^|\/)(static|public|assets|resources|js|wwwroot)\/([^/]+\/)*(libs?|plugins|third[-_]?party)\//i.test(path)
  || /[-.]v?\d+\.\d+(\.\d+)?([-.]\w+)*\.(js|css)$/i.test(path) || /(^|\/)(jquery|bootstrap|backbone|underscore|lodash|modernizr|json2|html5(shiv)?|require|moment)([-.][\w.-]+)?\.(js|css)$/i.test(path)
  // the framework itself, committed next to the application: CodeIgniter 3, WordPress, Drupal
  || /(^|\/)system\/(core|database|fonts|helpers|language|libraries)\/.*\.php$|(^|\/)(wp-admin|wp-includes)\/|(^|\/)(web|docroot)\/core\/|(^|\/)(modules|themes|profiles)\/contrib\//.test(path);

const join = (folder, relative) => {
  const parts = folder.split("/").filter(Boolean);
  for (const p of relative.split("/")) if (p === "..") parts.pop(); else if (p && p !== ".") parts.push(p);
  return parts.join("/");
};
const folderOf = (path) => path.slice(0, Math.max(0, path.lastIndexOf("/")));

const lineOf = (text, index) => text.slice(0, index).split("\n").length;
const blank = (text) => text.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));

// Go imports a folder, so the files behind it are found through the names that are used from it.
function goReader(files, manifests) {
  const modules = Object.entries(manifests).filter(([p]) => /(^|\/)go\.mod$/.test(p)).map(([p, t]) => ({ folder: folderOf(p), name: t.match(/^\s*module\s+"?([^\s"]+)/m)?.[1] })).filter((m) => m.name)
    .sort((a, b) => b.name.length - a.name.length);
  const folders = new Map();
  for (const { path, text } of files) {
    if (!/\.go$/.test(path) || /_test\.go$/.test(path)) continue;
    const pkg = folders.get(folderOf(path)) ?? { name: text.match(/^\s*package\s+(\w+)/m)?.[1], first: path, symbols: new Map() };
    for (const m of text.matchAll(/^(?:func|type|var|const)\s+([A-Z]\w*)/gm)) pkg.symbols.set(m[1], path);
    for (const block of text.matchAll(/^(?:var|const|type)\s*\(\n([\s\S]*?)^\)/gm)) for (const m of block[1].matchAll(/^\t([A-Z]\w*)/gm)) pkg.symbols.set(m[1], path);
    folders.set(folderOf(path), pkg);
  }
  return (path, text) => {
    const found = [];
    const code = text.replace(/^\s*\/\/.*$/gm, "");
    const take = (alias, spec, line) => {
      const mod = modules.find((m) => spec === m.name || spec.startsWith(`${m.name}/`));
      const pkg = mod && folders.get(join(mod.folder, spec.slice(mod.name.length)));
      if (!pkg) return;
      const uses = alias === "_" || alias === "." ? [] : [...code.matchAll(new RegExp(`\\b${alias ?? pkg.name}\\.([A-Z]\\w*)`, "g"))].map((m) => pkg.symbols.get(m[1])).filter(Boolean);
      for (const to of new Set(uses.length ? uses : [pkg.first])) found.push({ to, line });
    };
    let block = false;
    code.split("\n").some((row, i) => {
      if (/^import\s*\(/.test(row)) block = true;
      else if (block && /^\s*\)/.test(row)) block = false;
      else {
        const m = row.match(block ? /^\s*([\w.]+)?\s*"([^"]+)"/ : /^import\s+([\w.]+)?\s*"([^"]+)"/);
        if (m) take(m[1], m[2], i + 1);
      }
      return /^(func|type|var|const)\b/.test(row); // imports come first
    });
    return found;
  };
}

// Rust: paths that start with crate, super, self or the name of a crate in the same repository.
function rustReader(files, manifests) {
  const crates = Object.entries(manifests).filter(([p, t]) => /(^|\/)Cargo\.toml$/.test(p) && /^\s*\[package\]/m.test(t)).map(([p, t]) => {
    const lib = t.match(/^\s*\[lib\][^[]*/m)?.[0].match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    return { folder: folderOf(p), name: (lib ?? t.match(/^\s*\[package\][^[]*?^\s*name\s*=\s*"([^"]+)"/m)?.[1] ?? "").replaceAll("-", "_"), modules: new Map() };
  }).sort((a, b) => b.folder.length - a.folder.length);
  const crateOf = (path) => crates.find((c) => !c.folder || path.startsWith(`${c.folder}/`));
  // the source root is the folder of lib.rs or main.rs, which is not always src/
  const roots = new Map(crates.map((c) => [c, files.map((f) => f.path).filter((p) => crateOf(p) === c && /(^|\/)(lib|main)\.rs$/.test(p)).sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b))[0]]));
  const moduleOf = (path, crate) => {
    const root = roots.get(crate);
    const parts = path.slice(root ? (folderOf(root) ? folderOf(root).length + 1 : 0) : 0).replace(/\.rs$/, "").split("/");
    if (path === root || /^(mod)$/.test(parts.at(-1)) || (parts.length === 1 && /^(lib|main)$/.test(parts[0]))) parts.pop();
    return parts;
  };
  for (const { path } of files) {
    const crate = /\.rs$/.test(path) && crateOf(path), root = crate && roots.get(crate);
    if (root && (folderOf(root) === "" || path.startsWith(`${folderOf(root)}/`))) { const key = moduleOf(path, crate).join("::"); if (!crate.modules.has(key) || path === root) crate.modules.set(key, path); }
  }
  // a::{b, c::{d}} => a::b, a::c::d
  const expand = (tree) => {
    const open = tree.indexOf("{");
    if (open < 0) return [tree.replace(/\s+as\s+\w+|\s/g, "")];
    const out = [];
    let depth = 0, from = open + 1;
    for (let i = open; i < tree.length; i++) {
      if (tree[i] === "{") depth++;
      const end = tree[i] === "}" && --depth === 0;
      if (end || (tree[i] === "," && depth === 1)) { out.push(...expand(tree.slice(from, i)).filter(Boolean).map((p) => tree.slice(0, open).replace(/\s/g, "") + p)); from = i + 1; }
      if (end) break;
    }
    return out;
  };
  const target = (path, spec) => {
    let parts = spec.replace(/^::/, "").split("::"), crate = crateOf(path);
    if (!crate) return null;
    if (parts[0] === "crate") parts = parts.slice(1);
    else if (parts[0] === "self" || parts[0] === "super") {
      const base = moduleOf(path, crate);
      while (parts[0] === "self" || parts[0] === "super") if (parts.shift() === "super") base.pop();
      parts = [...base, ...parts];
    } else {
      crate = crates.find((c) => c.name === parts[0] && c !== crate);
      if (!crate) return null;
      parts = parts.slice(1);
    }
    for (let n = parts.length; n >= 0; n--) { const hit = crate.modules.get(parts.slice(0, n).join("::")); if (hit) return hit; }
    return null;
  };
  const names = ["crate", "super", ...crates.map((c) => c.name).filter(Boolean)].join("|");
  return (path, text) => {
    const code = blank(text), found = [];
    const take = (spec, index) => { const to = target(path, spec); if (to) found.push({ to, line: lineOf(code, index), type: true }); };
    // "pub use" only passes a name on, so it is not a dependency of its own
    for (const m of code.matchAll(/(^|\n)[ \t]*(pub(?:\([^)]*\))?\s+)?use\s+([^;]+);/g)) if (!m[2]) for (const spec of expand(m[3])) take(spec, m.index + m[1].length);
    for (const m of code.replace(/(^|\n)[ \t]*(pub(\([^)]*\))?\s+)?use\s+[^;]+;/g, (s) => s.replace(/[^\n]/g, " ")).matchAll(new RegExp(`(?<![\\w:])(?:${names})(?:::\\w+)+`, "g"))) take(m[0], m.index);
    return found;
  };
}

// Returns (path, text) => [{ to, line, type }]
export function importReader(files, manifests = {}) {
  const go = goReader(files, manifests), rust = rustReader(files, manifests), php = phpReader(files);
  const paths = new Set(files.map((f) => f.path));
  const classes = new Map(), packages = new Map(), modules = new Map();
  for (const { path, text } of files) {
    if (/\.(java|kt)$/i.test(path)) {
      const pkg = text.match(/^\s*package\s+([\w.]+)/m)?.[1] ?? "";
      classes.set(`${pkg}.${path.split("/").pop().replace(/\.\w+$/, "")}`, path);
      packages.set(pkg, [...(packages.get(pkg) ?? []), path]);
    } else if (/\.py$/i.test(path)) {
      // a module can be imported from any folder that is a source root, so every suffix of its path is a candidate
      const parts = path.replace(/(\/__init__)?\.py$/i, "").split("/");
      parts.forEach((_, i) => { const key = parts.slice(i).join("."); if (!modules.has(key) || i === 0) modules.set(key, path); });
    }
  }
  const java = (name, wild) => {
    if (wild && packages.has(name)) return packages.get(name);
    // nested classes and static members: drop the last part until a class matches
    for (let n = name; n.includes("."); n = n.slice(0, n.lastIndexOf("."))) if (classes.has(n)) return [classes.get(n)];
    return [];
  };
  const python = (path, dots, name, members) => {
    let base = name;
    if (dots) {
      const folder = path.split("/").slice(0, -dots.length);
      base = [...folder, ...(name ? name.split(".") : [])].join(".");
    }
    const hits = members.map((m) => modules.get(base ? `${base}.${m}` : m)).filter(Boolean);
    // a one-word name such as "utils" is only trusted next to the importing file or at the top
    const own = modules.get(base);
    const near = own && (base.includes(".") || dots || folderOf(own) === folderOf(path) || own.split("/").length <= 2 || own.endsWith("__init__.py"));
    return hits.length ? hits : near ? [own] : [];
  };
  return (path, text) => {
    const found = [];
    const isJava = /\.(java|kt)$/i.test(path), isPython = /\.py$/i.test(path);
    if (PHP.test(path) || /\.twig$/i.test(path)) return php(path, text).filter((d) => d.to !== path);
    if (/\.go$/i.test(path)) return go(path, text).filter((d) => d.to !== path);
    if (/\.rs$/i.test(path)) return rust(path, text).filter((d) => d.to !== path);
    if (!isJava && !isPython) return found;
    text.split("\n").forEach((row, i) => {
      let to = [], m;
      if (isJava && (m = row.match(/^\s*import\s+(?:static\s+)?([\w.]+?)(\.\*)?\s*(?:;|$|\sas\s)/))) to = java(m[1], m[2]);
      else if (isPython && (m = row.match(/^\s*from\s+(\.*)([\w.]*)\s+import\s+(.*)/))) to = python(path, m[1], m[2], m[3].replace(/[()#].*$|\(/g, "").split(",").map((s) => s.trim().split(/\s/)[0]).filter(Boolean));
      else if (isPython && (m = row.match(/^\s*import\s+([\w.]+)/))) to = python(path, "", m[1], []);
      for (const target of to) if (target !== path) found.push({ to: target, line: i + 1 });
    });
    return found;
  };
}
