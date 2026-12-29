import { JS, parseJs, analyze } from "./analyze.js";
import { isTest, isLibrary } from "./imports.js";
import { supabase } from "./platform.js";
import { parseUnits } from "./units.js";
import { PHP, PHP_RULES, parsePhp } from "./php.js";

const CODE = /\.(jsx?|tsx?|mjs|cjs|py|php|phtml|inc|module|install|theme|twig|rb|go|java|kt|cs|swift|rs|c|cpp|h|vue|svelte|astro|ejs|hbs|html|css|scss|sql|sh)$/i;
const CONFIG = /\.(json|ya?ml|pem|key|rules)$/i;
const COMPONENT = /\.(vue|svelte|astro)$/i;
const SKIP = /(^|\/)(node_modules|vendor|dist|build|out|coverage|\.next|\.git|\.venv|venv|__pycache__)\/|\.min\.(js|css)$|lock\.json$|-lock\.yaml$/;
const ENV = /(^|\/)\.env(?!.*\.(example|sample|template)$)[^/]*$/;
// labels such as "LABEL_PASSWORD": "Password" are not secrets
const TRANSLATION = /(^|\/)(i18n|locales?|lang|languages?|translations?)\//i;
const MAX_BYTES = 500_000;
const MAX_FILES = 1500;
const MANIFEST = /(^|\/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|requirements\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pom\.xml|composer\.(json|lock)|go\.mod|Cargo\.(toml|lock))$/;
const SKIP_MANIFEST = /(^|\/)(node_modules|\.venv|venv)\//;
export const ORDER = ["critical", "high", "medium"];

// shortcut: line-based regex, misses data flow and multi-line code; add an AST-based analyzer for real accuracy.
// [severity, title, pattern, isSecret, files]: a rule with files applies to those only, also where a syntax tree exists
const RULES = [
  ["critical", "Private key committed to the repository", /-----BEGIN [A-Z ]*PRIVATE KEY-----(?!\\n["'])/, true],
  ["critical", "AWS access key", /\bAKIA[0-9A-Z]{16}\b/, true],
  ["critical", "Secret key (Stripe / OpenAI / Anthropic)", /\bsk[-_](live|proj|ant)[-_][A-Za-z0-9_-]{16,}/, true],
  ["critical", "Secret key (OpenRouter / Groq / Replicate / Supabase)", /\b(sk-or-v1-[a-f0-9]{32,}|gsk_[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{30,}|sb_secret_[\w-]{16,})/, true],
  ["high", "Secret in a variable that is sent to the browser",
    /\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_(?!\w*PUBLISHABLE)(\w*(SERVICE_ROLE|SECRET|PRIVATE_KEY|PASSWORD|DATABASE_URL)|(OPENAI|ANTHROPIC|OPENROUTER|GROQ|DEEPSEEK|REPLICATE|RESEND)_\w*(KEY|TOKEN))/, false, /\.(jsx?|tsx?|mjs|cjs|vue|svelte|astro|ya?ml)$|(^|\/)\.env/i],
  ["high", "Firebase rules let everyone in", /\ballow\s+[\w\s,]+(:\s*if\s+true\s*;|;)/, false, /\.rules$/i],
  ["critical", "Token GitHub", /\bgh[pousr]_[A-Za-z0-9]{36}/, true],
  ["high", "Hard-coded password or secret",
    /(?<!\?\s*["'][\w-]*)(password|passwd|secret|api_?key)\w*["']?\s*[:=]\s*["'][^"'\s${}<>]{8,}["'](?!\s*[!=]==?)/i, true],
  ["high", "Hard-coded session or signing secret", /\b(secret|secretOrKey)["']?\s*:\s*["'][^"'$<>{}]{6,}["']/, true],
  ["high", "SQL query built from variables (SQL injection risk)",
    /(["'`])\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\s.*(\$\{|\1\s*(\+|%|\.format))|\bf["']\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\s.*\{/i],
  ["high", "SQL query built from variables (SQL injection risk)", /fmt\.Sprintf\(\s*["`]\s*(select|insert\s+into|update|delete\s+from)\b[^"`]*%[svq]/i, false, /\.go$/i],
  ["high", "SQL query built from variables (SQL injection risk)", /format!\(\s*r?#*"\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"]*\{/i, false, /\.rs$/i],
  ["high", "Shell command built from variables (command injection)", /exec\.Command(Context)?\([^)]*"(ba|z)?sh",\s*"-c",\s*(?!["`][^"`]*["`]\s*\))/, false, /\.go$/i],
  ["high", "Shell command built from variables (command injection)", /Command::new\("(ba|z)?sh"\).*\.arg\((&?format!|&?[a-z_]+\))/, false, /\.rs$/i],
  ["high", "TLS certificate verification disabled", /InsecureSkipVerify:\s*true|danger_accept_invalid_certs\(\s*true/, false, /\.(go|rs)$/i],
  ["medium", "Raw HTML rendering (XSS risk)",
    /dangerouslySetInnerHTML|\.(inner|outer)HTML\s*\+?=(?!\s*(["'])\2)|\bv-html=|\{@html\s/],
  ["medium", "Unescaped template output (XSS risk)", /<%-(?!\s*include\b)|\{\{\{(?!\s*(body|yield)\b)/],
  ["medium", "eval / new Function", /(?<![\w.])eval\(|\bnew Function\(/],
  ["medium", "Token stored in localStorage", /localStorage\.setItem\(\s*["'`][^"'`]*(token|jwt)/i],
  ...PHP_RULES,
];

// PowerShell saves redirected output as UTF-16, which is how many generated type files end up in a repository
export function decode(buffer) {
  const [a, b] = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
  return new TextDecoder(a === 0xff && b === 0xfe ? "utf-16le" : a === 0xfe && b === 0xff ? "utf-16be" : "utf-8").decode(buffer);
}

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
  const component = COMPONENT.test(path);
  // the code of a Vue, Svelte or Astro file, with line numbers preserved
  const code = component ? (/\.astro$/i.test(path) ? (text.match(/^\s*---\n[\s\S]*?\n---/)?.[0].replaceAll("---", "") ?? "") : scripts(text)) : null;
  const parsed = JS.test(path) ? parseJs(path, text) : component ? parseJs("component.ts", code) : null;
  if (component) {
    parsed.codeLines = null; // the template counts as code too
    // two script blocks in one file may both import the same name
    parsed.errors = parsed.errors.filter((e) => !/already been declared/.test(e.message));
  }
  const inline = html ? parseJs("inline.js", scripts(text)) : null;
  const tree = parsed ?? inline;
  const add = (line, severity, title, secret, kind = "security") => findings.push(
    // a found secret is never displayed
    { file: path, line, severity, title, kind, secret, snippet: secret ? "(redacted)" : (rows[line - 1] ?? "").trim().slice(0, 160) });
  const php = PHP.test(path);
  rows.forEach((row, i) => {
    if (row.length > 2000) return;
    const comment = php && /^\s*(\/\/|\/?\*|#(?!\[))/.test(row);
    for (const [severity, title, pattern, secret, only] of RULES) {
      if (only && !only.test(path) || comment && !secret) continue;
      // JS and HTML are judged on the syntax tree; the line rules would also match comments and prose
      const template = title.startsWith("Unescaped");
      // template rules apply to template files only, code rules do not apply to them
      // a component is judged on its script; only its template needs the line rule for raw HTML
      if (!secret && !only && !(component && title.startsWith("Raw HTML")) && (template !== /\.(ejs|hbs)$/i.test(path) || html || (tree && !parsed?.errors.length))) continue;
      if (!pattern.test(row) || findings.some((f) => f.line === i + 1 && f.title === title)) continue;
      const guess = title.startsWith("Hard-coded");
      if (guess && TRANSLATION.test(path)) continue;
      // constants and enum cases that hold a name, such as PasswordReset = "password_reset"
      if (guess && (/\*{6}/.test(row) || php && /\b(case|const)\s[^=]*=\s*['"][a-z][a-z._:-]*['"]|^\s*case\s+\w+\s*=\s*['"][a-z][a-z0-9_]*['"]/.test(row))) continue;
      // test logins are common and rarely real, but someone should still look at them
      if (guess && isTest(path)) add(i + 1, "medium", `${title} in test code`, secret);
      else add(i + 1, severity, title, secret);
    }
  });
  for (const r of tree?.risks ?? []) if (!findings.some((f) => f.line === r.line && f.title === r.title)) add(r.line, r.severity, r.title, false);
  for (const e of parsed?.errors ?? []) add(e.line, "medium", `Syntax error: ${e.message}`, false, "error");
  for (const m of text.matchAll(/eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]+/g)) {
    let role;
    try { role = JSON.parse(atob(m[1].replace(/-/g, "+").replace(/_/g, "/"))).role; } catch { continue; }
    if (role === "service_role") add(text.slice(0, m.index).split("\n").length, "critical", "Supabase service_role key in the code", true);
  }
  if (ENV.test(path)) add(1, "high", ".env file committed", true);
  // another rule on a secret's line must not echo it either
  const hidden = new Set(findings.filter((f) => f.secret).map((f) => f.line));
  for (const f of findings) if (hidden.has(f.line) || ENV.test(path)) f.snippet = "(redacted)";
  const lines = rows.length - (text.endsWith("\n") ? 1 : 0);
  return { file: CODE.test(path) ? { path, lines, text, parsed: parsed ?? (php && !/\.blade\.php$/i.test(path) ? parsePhp(text) : parseUnits(path, text)) } : null, findings };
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

// github.com/owner/repo with or without https://, or just owner/repo
export const isRepo = (input) => /^((https?:\/\/)?(www\.)?github\.com\/|[A-Za-z0-9-]+\/[A-Za-z0-9._-]+(\/tree\/\S+|\/?)$)/i.test(input.trim());

export function parseRepo(url) {
  const m = url.trim().match(/^(?:(?:https?:\/\/)?(?:www\.)?github\.com\/)?([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?(\/tree\/[^\s?#]+?)?\/?$/i);
  if (!m) throw new Error("Enter the main address of a public repository, e.g. https://github.com/owner/repo, or of a branch, e.g. https://github.com/owner/repo/tree/develop.");
  return `${m[1]}/${m[2]}${m[3] ?? ""}`;
}

// entries: [{ path, size, read() }], where read() resolves to the text or null
async function scanEntries(name, entries, onProgress, extra = {}) {
  const all = entries.filter((e) => wanted(e.path) && !MANIFEST.test(e.path));
  const queue = all.filter((e) => e.size <= MAX_BYTES)
    // when the limit cuts the list, source code matters more than data files
    .sort((a, b) => JS.test(b.path) - JS.test(a.path) || CODE.test(b.path) - CODE.test(a.path)
      || TRANSLATION.test(a.path) - TRANSLATION.test(b.path) || isTest(a.path) - isTest(b.path)).slice(0, MAX_FILES);
  const result = { repo: name, files: [], libraries: [], findings: [], skipped: all.length - queue.length, texts: {}, manifests: {}, ...extra };
  const depth = (e) => e.path.split("/").length;
  for (const m of entries.filter((e) => MANIFEST.test(e.path) && !SKIP_MANIFEST.test(e.path) && e.size <= 5_000_000).sort((a, b) => depth(a) - depth(b)).slice(0, 60)) {
    result.manifests[m.path] = (await m.read()) ?? "";
  }
  const total = queue.length, sql = [];
  let done = 0;
  const worker = async () => {
    for (let item; (item = queue.shift()); ) {
      const text = await item.read();
      if (text !== null) {
        const { file, findings } = scanFile(item.path, text);
        // third-party copies are checked for security, but do not count in the ratings
        if (/\.sql$/i.test(item.path)) sql.push({ path: item.path, text });
        if (file) isLibrary(file.path) ? result.libraries.push(file.path) : result.files.push(file);
        result.findings.push(...findings);
        // secrets are masked before the text is kept for display
        result.texts[item.path] = findings.some((f) => f.secret) ? mask(text, findings) : text;
      } else result.skipped++;
      onProgress(++done, total);
    }
  };
  await Promise.all(Array.from({ length: 20 }, worker));
  if (entries.some((e) => /(^|\/)supabase\/config\.toml$/.test(e.path))) sql.push({ path: "supabase/config.toml", text: "" });
  result.findings.push(...supabase(sql).map((f) => ({ ...f, kind: "security", secret: false })));
  Object.assign(result, analyze(result.files.sort((a, b) => a.path.localeCompare(b.path)), { ...result.texts, ...result.manifests }));
  result.files = result.files.map(({ path, lines }) => ({ path, lines }));
  result.findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file));
  return result;
}

export async function scanRepo(url, onProgress = () => {}) {
  const name = parseRepo(url);
  const [, repo, branch = "HEAD"] = name.match(/^([^/]+\/[^/]+)(?:\/tree\/(.+))?$/);
  const ref = decodeURIComponent(branch);
  // one API call per scan; file contents come from the raw host, which does not count against the API quota
  const res = await fetch(`https://api.github.com/repos/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`);
  if (!res.ok) {
    const reset = Number(res.headers.get("x-ratelimit-reset")) * 1000;
    throw new Error(res.status === 403 || res.status === 429 ? `GitHub allows 60 scans per hour from one network, and that limit is reached. Try again ${reset ? `after ${new Date(reset + 60000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}` : "later"}, or use "Choose folder", which has no limit.`
      : `${ref === "HEAD" ? "Repository" : "Repository or branch"} not found or not public. For a private repository, download it and use "Choose folder".`);
  }
  const { tree, truncated } = await res.json();
  const entries = tree.filter((t) => t.type === "blob" && t.mode !== "120000").map((t) => ({
    path: t.path,
    size: t.size,
    read: async () => {
      const path = t.path.split("/").map(encodeURIComponent).join("/");
      const raw = await fetch(`https://raw.githubusercontent.com/${repo}/${ref.split("/").map(encodeURIComponent).join("/")}/${path}`).catch(() => null);
      return raw?.ok ? raw.arrayBuffer().then(decode, () => null) : null;
    },
  }));
  return scanEntries(name, entries, onProgress, { truncated });
}

// files from <input webkitdirectory>; nothing is uploaded
export async function scanFolder(files, onProgress = () => {}) {
  if (!files.length) throw new Error("The folder is empty.");
  const entries = [...files].map((file) => ({
    path: file.webkitRelativePath.split("/").slice(1).join("/"),
    size: file.size,
    read: () => file.arrayBuffer().then(decode, () => null),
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
