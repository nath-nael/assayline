import { JS, parseJs, analyze } from "./analyze.js";

const CODE = /\.(jsx?|tsx?|mjs|cjs|py|php|rb|go|java|kt|cs|swift|rs|c|cpp|h|vue|svelte|ejs|hbs|html|css|scss|sql|sh)$/i;
const CONFIG = /\.(json|ya?ml|pem|key)$/i;
const SKIP = /(^|\/)(node_modules|vendor|dist|build|out|coverage|\.next|\.git|\.venv|venv|__pycache__)\/|\.min\.(js|css)$|lock\.json$|-lock\.yaml$/;
const ENV = /(^|\/)\.env(?!.*\.(example|sample|template)$)[^/]*$/;
const MAX_BYTES = 500_000;
const MAX_FILES = 400;
const MANIFEST = /(^|\/)(package\.json|package-lock\.json|requirements\.txt)$/;
const SKIP_MANIFEST = /(^|\/)(node_modules|\.venv|venv)\//;
export const ORDER = ["critical", "high", "medium"];

// shortcut: line-based regex, misses data flow and multi-line code; add an AST-based analyzer for real accuracy.
// [severity, title, pattern, isSecret]
const RULES = [
  ["critical", "Private key committed to the repository", /-----BEGIN [A-Z ]*PRIVATE KEY-----/, true],
  ["critical", "AWS access key", /\bAKIA[0-9A-Z]{16}\b/, true],
  ["critical", "Secret key (Stripe / OpenAI / Anthropic)", /\bsk[-_](live|proj|ant)[-_][A-Za-z0-9_-]{16,}/, true],
  ["critical", "Token GitHub", /\bgh[pousr]_[A-Za-z0-9]{36}/, true],
  ["high", "Hard-coded password or secret",
    /(password|passwd|secret|api_?key)\w*["']?\s*[:=]\s*["'][^"'\s${}<>]{8,}["']/i, true],
  ["high", "Hard-coded session or signing secret", /\b(secret|secretOrKey)["']?\s*:\s*["'][^"'$<>{}]{6,}["']/, true],
  ["high", "SQL query built from variables (SQL injection risk)",
    /(["'`])\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\s.*(\$\{|\1\s*(\+|%|\.format))|\bf["']\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\s.*\{/i],
  ["medium", "Raw HTML rendering (XSS risk)",
    /dangerouslySetInnerHTML|\.(inner|outer)HTML\s*\+?=(?!\s*(["'])\2)|\bv-html=|\{@html\s/],
  ["medium", "Unescaped template output (XSS risk)", /<%-(?!\s*include\b)|\{\{\{(?!\s*(body|yield)\b)/],
  ["medium", "eval / new Function", /(?<![\w.])eval\(|\bnew Function\(/],
  ["medium", "Token stored in localStorage", /localStorage\.setItem\(\s*["'`][^"'`]*(token|jwt)/i],
];

export const wanted = (path) => !SKIP.test(path) && (CODE.test(path) || CONFIG.test(path) || ENV.test(path));

// inline <script> blocks of an HTML file, with line numbers preserved
const scripts = (html) => {
  let out = "", last = 0;
  for (const m of html.matchAll(/(<script(?![^>]*\b(src|type=["'](?!module|text\/javascript)))[^>]*>)([\s\S]*?)<\/script>/gi)) {
    const start = m.index + m[1].length;
    out += html.slice(last, start).replace(/[^\n]/g, "") + m[3];
    last = start + m[3].length;
  }
  return out;
};

export function scanFile(path, text) {
  const rows = text.split("\n");
  const findings = [];
  const html = /\.html?$/i.test(path);
  const parsed = JS.test(path) ? parseJs(path, text) : null;
  const inline = html ? parseJs("inline.js", scripts(text)) : null;
  const tree = parsed ?? inline;
  const add = (line, severity, title, secret, kind = "security") => findings.push(
    // a found secret is never displayed
    { file: path, line, severity, title, kind, secret, snippet: secret ? "(redacted)" : (rows[line - 1] ?? "").trim().slice(0, 160) });
  rows.forEach((row, i) => {
    if (row.length > 2000) return;
    for (const [severity, title, pattern, secret] of RULES) {
      // JS and HTML are judged on the syntax tree; the line rules would also match comments and prose
      const template = title.startsWith("Unescaped");
      // template rules apply to template files only, code rules do not apply to them
      if (!secret && (template !== /\.(ejs|hbs)$/i.test(path) || html || (tree && !parsed?.errors.length))) continue;
      if (!pattern.test(row)) continue;
      add(i + 1, severity, title, secret);
    }
  });
  for (const r of tree?.risks ?? []) if (!findings.some((f) => f.line === r.line && f.title === r.title)) add(r.line, r.severity, r.title, false);
  for (const e of parsed?.errors ?? []) add(e.line, "medium", `Syntax error: ${e.message}`, false, "error");
  if (ENV.test(path)) add(1, "high", ".env file committed", true);
  // another rule on a secret's line must not echo it either
  const hidden = new Set(findings.filter((f) => f.secret).map((f) => f.line));
  for (const f of findings) if (hidden.has(f.line) || ENV.test(path)) f.snippet = "(redacted)";
  const lines = rows.length - (text.endsWith("\n") ? 1 : 0);
  return { file: CODE.test(path) ? { path, lines, text, parsed } : null, findings };
}

export function mask(text, findings) {
  const rows = text.split("\n");
  for (const f of findings.filter((f) => f.secret)) {
    if (f.title.startsWith(".env")) return rows.map((r) => r.replace(/=.*/, "=(redacted)")).join("\n");
    if (f.title.startsWith("Private key")) return "(private key redacted)";
    rows[f.line - 1] = "(line containing a secret, redacted)";
  }
  return rows.join("\n");
}

export function parseRepo(url) {
  const m = url.trim().match(/^https:\/\/github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(\.git)?\/?$/);
  if (!m) throw new Error("Enter a public repository URL, e.g. https://github.com/owner/repo");
  return `${m[1]}/${m[2]}`;
}

// entries: [{ path, size, read() }], where read() resolves to the text or null
async function scanEntries(name, entries, onProgress, extra = {}) {
  const all = entries.filter((e) => wanted(e.path) && !MANIFEST.test(e.path));
  const queue = all.filter((e) => e.size <= MAX_BYTES).slice(0, MAX_FILES);
  const result = { repo: name, files: [], findings: [], skipped: all.length - queue.length, texts: {}, manifests: {}, ...extra };
  for (const m of entries.filter((e) => MANIFEST.test(e.path) && !SKIP_MANIFEST.test(e.path) && e.size <= 5_000_000).slice(0, 12)) {
    result.manifests[m.path] = (await m.read()) ?? "";
  }
  const total = queue.length;
  let done = 0;
  const worker = async () => {
    for (let item; (item = queue.shift()); ) {
      const text = await item.read();
      if (text !== null) {
        const { file, findings } = scanFile(item.path, text);
        if (file) result.files.push(file);
        result.findings.push(...findings);
        // secrets are masked before the text is kept for display
        result.texts[item.path] = findings.some((f) => f.secret) ? mask(text, findings) : text;
      } else result.skipped++;
      onProgress(++done, total);
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  Object.assign(result, analyze(result.files.sort((a, b) => a.path.localeCompare(b.path))));
  result.files = result.files.map(({ path, lines }) => ({ path, lines }));
  result.findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file));
  return result;
}

export async function scanRepo(url, onProgress = () => {}) {
  const repo = parseRepo(url);
  // one API call per scan; file contents come from the raw host, which does not count against the API quota
  const res = await fetch(`https://api.github.com/repos/${repo}/git/trees/HEAD?recursive=1`);
  if (!res.ok) {
    throw new Error(res.status === 403 || res.status === 429 ? "GitHub API limit reached (60 scans per hour per IP). Try again later."
      : "Repository not found or not public.");
  }
  const { tree, truncated } = await res.json();
  const entries = tree.filter((t) => t.type === "blob" && t.mode !== "120000").map((t) => ({
    path: t.path,
    size: t.size,
    read: async () => {
      const path = t.path.split("/").map(encodeURIComponent).join("/");
      const raw = await fetch(`https://raw.githubusercontent.com/${repo}/HEAD/${path}`).catch(() => null);
      return raw?.ok ? raw.text() : null;
    },
  }));
  return scanEntries(repo, entries, onProgress, { truncated });
}

// files from <input webkitdirectory>; nothing is uploaded
export async function scanFolder(files, onProgress = () => {}) {
  if (!files.length) throw new Error("The folder is empty.");
  const entries = [...files].map((file) => ({
    path: file.webkitRelativePath.split("/").slice(1).join("/"),
    size: file.size,
    read: () => file.text().catch(() => null),
  }));
  const result = await scanEntries(files[0].webkitRelativePath.split("/")[0], entries, onProgress);
  // on disk we cannot tell whether a .env file is committed, so do not claim it
  for (const f of result.findings) {
    if (f.title === ".env file committed") Object.assign(f, { title: ".env file in folder (make sure it is not committed)", severity: "medium" });
  }
  result.findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file));
  return result;
}

// Direct children of a folder, each with total lines and worst severity inside it.
export function children(files, findings, folder) {
  const map = new Map();
  const inside = (p) => p.startsWith(folder);
  const key = (p) => p.slice(folder.length).split("/")[0];
  for (const f of files.filter((f) => inside(f.path))) {
    const name = key(f.path);
    const node = map.get(name) ?? { name, lines: 0, worst: null, count: 0, isFolder: f.path !== folder + name };
    node.lines += f.lines;
    map.set(name, node);
  }
  for (const f of findings.filter((f) => inside(f.file))) {
    const node = map.get(key(f.file));
    if (!node) continue;
    node.count++;
    if (!node.worst || ORDER.indexOf(f.severity) < ORDER.indexOf(node.worst)) node.worst = f.severity;
  }
  return [...map.values()].filter((n) => n.lines > 0).sort((a, b) => b.lines - a.lines);
}

// Treemap: split the list into two halves of similar weight, cut the longer side, recurse.
export function layout(nodes, x, y, w, h) {
  if (nodes.length < 2) return nodes.map((node) => ({ node, x, y, w, h }));
  const total = nodes.reduce((s, n) => s + n.lines, 0);
  let i = 1, sum = nodes[0].lines;
  while (i < nodes.length - 1 && sum + nodes[i].lines / 2 < total / 2) sum += nodes[i++].lines;
  const part = sum / total;
  const a = nodes.slice(0, i), b = nodes.slice(i);
  return w >= h
    ? [...layout(a, x, y, w * part, h), ...layout(b, x + w * part, y, w * (1 - part), h)]
    : [...layout(a, x, y, w, h * part), ...layout(b, x, y + h * part, w, h * (1 - part))];
}
