// PHP: class references through namespaces, framework conventions for views and models, and function metrics.
// shortcut: a small tokenizer instead of a parser; dynamic class names and service container aliases are not visible.
import { spaces, lineAt, brackets, parameters, measure, units } from "./units.js";

export const PHP = /\.(php|phtml|inc|module|install|theme)$/i;
export const TEMPLATE = /\.(blade\.php|twig)$/i;

// Blanks HTML and comments, and the inside of strings unless they are kept. Positions and line numbers stay the same.
export function phpCode(text, keepStrings = false) {
  const token = /\?>|\/\/[^\n]*?(?=\?>|\n|$)|#(?!\[)[^\n]*?(?=\?>|\n|$)|\/\*[\s\S]*?(?:\*\/|$)|'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|`(?:\\[\s\S]|[^`\\])*`|<<<[ \t]*(["']?)(\w+)\1\r?\n[\s\S]*?\n[ \t]*\2\b/g;
  let out = "", at = 0;
  for (;;) {
    const open = text.slice(at).search(/<\?(php\b|=)/i);
    if (open < 0) return out + spaces(text.slice(at));
    const start = at + open + (text[at + open + 2] === "=" ? 3 : 5);
    out += spaces(text.slice(at, start));
    at = start;
    token.lastIndex = at;
    for (let m; ;) {
      m = token.exec(text);
      if (!m) return out + text.slice(at);
      out += text.slice(at, m.index);
      at = token.lastIndex;
      if (m[0] === "?>") { out += "; "; break; }
      const string = /^['"`<]/.test(m[0]);
      out += !string ? spaces(m[0]) : keepStrings ? m[0] : m[0][0] + spaces(m[0].slice(1, -1)) + m[0].at(-1);
    }
  }
}

// { functions, codeLines } in the form that the JavaScript parser gives
export function parsePhp(text) {
  const code = phpCode(text), ends = brackets(code), found = [];
  for (const m of code.matchAll(/\bfunction\b\s*&?\s*(\w*)\s*\(/gi)) {
    const open = m.index + m[0].length - 1, shut = ends.get(open);
    if (shut === undefined) continue;
    // after the parameters: "use (...)" and a return type, then the body; an abstract method has none
    const body = code.slice(shut + 1, shut + 2000).match(/^\s*(use\s*\([^)]*\)\s*)?(:\s*[\w\\|&?()\s]+?)?\s*\{/i);
    const from = body && shut + body[0].length;
    if (body && ends.has(from)) found.push({ name: m[1] || "(anonymous)", at: m.index, from, to: ends.get(from), params: parameters(code.slice(open + 1, shut)).length });
  }
  return units(measure(code, found, /(?<![\w$>:])(if|elseif|for|foreach|while|case|catch|and|or)\b(?!\s*=>)|&&|\|\||\?\?|(?<!\?)\?(?![?>:]|->)/gi));
}

const kebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, "$1-$2").toLowerCase();
const pascal = (s) => s.split(/[-_]/).map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join("");

// Returns (path, text) => [{ to, line, type }]
export function phpReader(files) {
  const sources = files.filter((f) => PHP.test(f.path) || /\.twig$/i.test(f.path));
  if (!sources.length) return () => [];
  const paths = new Set(files.map((f) => f.path)), lower = new Map(files.map((f) => [f.path.toLowerCase(), f.path]));
  const classes = new Map(), clash = new Set(), parsed = new Map();
  for (const { path, text } of sources) {
    if (TEMPLATE.test(path)) continue;
    const code = phpCode(text), space = code.match(/(?:^|[;{}\s])namespace\s+([\w\\]+)\s*[;{]/i)?.[1] ?? "";
    parsed.set(path, { code, space });
    for (const m of code.matchAll(/(?:^|[;{}\n])[ \t]*(?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum)\s+(\w+)/gi)) {
      const name = `${space}\\${m[1]}`.replace(/^\\/, "").toLowerCase();
      if (classes.has(name) && classes.get(name) !== path) clash.add(name);
      classes.set(name, path);
    }
  }
  // two files with the same class name: it is not known which one is meant
  for (const name of clash) classes.delete(name);

  const folder = (path) => path.slice(0, Math.max(0, path.lastIndexOf("/")));
  // tries a relative path in the folder of the file and in every folder above it
  const upward = (from, options) => {
    for (let f = from; ; f = folder(f)) {
      for (const o of options) { const hit = lower.get(`${f}/${o}`.replace(/^\//, "").toLowerCase()); if (hit) return hit; }
      if (!f) return null;
    }
  };
  const include = (path, spec) => {
    const parts = folder(path).split("/").filter(Boolean);
    let rest = spec.replace(/^\/+/, "");
    for (; /^\.\.?\//.test(rest); rest = rest.replace(/^\.\.?\//, "")) if (rest.startsWith("../")) parts.pop();
    return upward(parts.join("/"), [rest]);
  };
  const EXT = [".blade.php", ".php", ".html.twig", ".twig", ".phtml"];
  const PAGE = [".vue", ".tsx", ".jsx", ".svelte", ".ts", ".js"];
  const view = (path, name) => {
    const plain = name.replace(/^[\w@]*::/, "").replace(/\\/g, "/").replace(/^\/+/, ""), slashed = plain.replace(/\./g, "/");
    if (/\.(php|twig|phtml)$/.test(plain)) return upward(folder(path), [`templates/${plain}`, `views/${plain}`, `app/Views/${plain}`, `resources/views/${plain}`, plain]);
    const names = [...new Set([slashed, plain])];
    // Yii: the views of PostController are in views/post
    const own = path.match(/(\w+)Controller\.php$/)?.[1];
    const options = [...(own && !plain.includes("/") ? [`views/${kebab(own)}/${plain}.php`] : []),
      ...["resources/views", "app/Views", "application/views", "views", "templates"].flatMap((d) => names.flatMap((n) => EXT.map((e) => `${d}/${n}${e}`)))];
    return upward(folder(path), options);
  };

  const template = (path, text) => {
    const found = [], line = lineAt(text), take = (to, m) => { if (to) found.push({ to, line: line(m.index), type: true }); };
    if (/\.twig$/i.test(path)) {
      for (const m of text.matchAll(/\b(?:extends|include|embed|import|from|use|form_theme\s+\w+|include\()\s*\(?\s*['"]([^'"]+\.twig)['"]/g)) take(view(path, m[1]), m);
      return found;
    }
    for (const m of text.matchAll(/@(?:extends|include|includeIf|component|each|livewire)\s*\(\s*['"]([\w./:-]+)['"]/g)) take(m[0].startsWith("@livewire") ? livewire(path, m[1]) : view(path, m[1]), m);
    for (const m of text.matchAll(/@(?:includeWhen|includeUnless)\s*\([^,\n]+,\s*['"]([\w./:-]+)['"]/g)) take(view(path, m[1]), m);
    for (const m of text.matchAll(/<(x-|livewire:)([\w.-]+)/g)) take(m[1] === "x-" ? component(path, m[2]) : livewire(path, m[2]), m);
    for (const m of text.matchAll(/(?<![\w\\])\\?([A-Z]\w*(?:\\\w+)+)/g)) take(classes.get(m[1].toLowerCase()), m);
    return found;
  };
  const component = (path, name) => {
    const parts = name.split(".");
    return upward(folder(path), [`app/View/Components/${parts.map(pascal).join("/")}.php`, `resources/views/components/${parts.join("/")}.blade.php`, `resources/views/components/${parts.join("/")}/index.blade.php`]);
  };
  const livewire = (path, name) => { const p = name.split(".").map(pascal).join("/"); return upward(folder(path), [`app/Livewire/${p}.php`, `app/Http/Livewire/${p}.php`, `resources/views/livewire/${name.replace(/\./g, "/")}.blade.php`]); };

  return (path, text) => {
    if (TEMPLATE.test(path)) return template(path, text);
    if (!PHP.test(path)) return [];
    const { code, space } = parsed.get(path), kept = phpCode(text, true), line = lineAt(code), found = [], alias = new Map();
    const take = (to, index) => { if (to) found.push({ to, line: line(index), type: true }); };
    // use A\B, C\{D, E as F}; closures write "use (" and are skipped by the pattern
    const rest = code.replace(/(^|[;{}\n])([ \t]*use\s+)(?!function\b|const\b)([\w\\][^;()]*);/gi, (all, before, word, list, offset) => {
      const group = list.match(/^([\w\\]+\\)\{([\s\S]*)\}?\s*$/);
      const names = (group ? group[2].replace("}", "").split(",").map((n) => group[1] + n.trim()) : list.replace(/\{[\s\S]*$/, "").split(",")).map((n) => n.trim()).filter(Boolean);
      const resolved = names.map((n) => { const [, full, as] = n.match(/^\\?([\w\\]+)(?:\s+as\s+(\w+))?/i) ?? []; return { full, as: as ?? full?.split("\\").pop() }; }).filter((n) => n.full);
      // a trait inside a class is resolved like any other name below
      if (/(?:^|[;{}\n])[ \t]*(?:(?:abstract|final|readonly)\s+)*(?:class|trait|enum)\s+\w/i.test(code.slice(0, offset + 1))) return all;
      for (const { full, as } of resolved) { alias.set(as.toLowerCase(), full); take(classes.get(full.toLowerCase()), offset + before.length); }
      return spaces(all);
    });
    for (const m of rest.matchAll(/(?<![\w\\$]|->|::|\bfunction\s|\bnamespace\s|\bconst\s|\b(?:class|interface|trait|enum)\s)(\\?)([A-Za-z_]\w*(?:\\\w+)*)(?!\w|\\|\s*:(?!:)\s*\w+\()/g)) {
      const [first, ...tail] = m[2].split("\\"), known = alias.get(first.toLowerCase());
      const full = m[1] ? m[2] : known ? [known, ...tail].join("\\") : space ? `${space}\\${m[2]}` : m[2];
      take(classes.get(full.toLowerCase()), m.index);
    }
    const strings = (pattern, run) => { for (const m of kept.matchAll(pattern)) take(run(m), m.index); };
    strings(/\b(?:include|require)(?:_once)?\b([^;'"]*)['"]([^'"$]+\.\w+)['"]/gi, (m) => include(path, m[2]));
    strings(/(?:(?<![\w>$])view|\bView::(?:make|first)|\brender(?:View|Partial|Ajax)?|->view|->markdown)\s*\(\s*(?:(?:view|markdown):\s*)?['"]([\w@./:\\-]+)['"]/g, (m) => view(path, m[1]));
    strings(/#\[Template\(\s*['"]([^'"]+)['"]/g, (m) => view(path, m[1]));
    strings(/(?:Inertia::render|(?<![\w>$])inertia)\s*\(\s*['"]([\w./-]+)['"]/g, (m) => upward(folder(path), ["Pages", "pages"].flatMap((d) => PAGE.map((e) => `resources/js/${d}/${m[1]}${e}`))));
    // CodeIgniter 3 loads models, libraries and helpers by name
    strings(/->load->(model|library|helper)\s*\(\s*['"]([\w./]+)['"]/g, (m) => {
      const dir = { model: "models", library: "libraries", helper: "helpers" }[m[1]], name = m[2].replace(/[^/]+$/, (n) => n.charAt(0).toUpperCase() + n.slice(1));
      return upward(folder(path), [`${dir}/${name}.php`, `${dir}/${m[2]}_helper.php`, `application/${dir}/${name}.php`]);
    });
    // WordPress: get_template_part("parts/card", "large")
    strings(/\bget_template_part\s*\(\s*['"]([\w./-]+)['"](?:\s*,\s*['"]([\w-]+)['"])?/g, (m) => upward(folder(path), [...(m[2] ? [`${m[1]}-${m[2]}.php`] : []), `${m[1]}.php`]));
    return found;
  };
}

const INPUT = String.raw`\$_(?:GET|POST|REQUEST|COOKIE)\b`;
const NAME = String.raw`\$(?!wpdb->|this->|\w*(?:table|prefix|placeholder|column|field)\w*)\w`;
const SQL = String.raw`(?:select\s.+?\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from)\s`;
const re = (source) => new RegExp(source, "i");
// the same form as RULES in scan.js
export const PHP_RULES = [
  ["high", "SQL query built from variables (SQL injection risk)", re(String.raw`^(?!.*(?:esc_sql|intval|absint|\(int\))).*(?:"\s*${SQL}[^"]*${NAME}|(["'])\s*${SQL}(?:(?!\1).)*\1\s*\.\s*(?:\w+\(\s*)?${NAME})`)],
  ["high", "SQL query built from variables (SQL injection risk)", re(String.raw`(?:\bDB::(?:raw|select|statement|unprepared)|->\w+Raw)\(\s*(?:"[^"]*${NAME}|'[^']*'\s*\.\s*${NAME}|\$request\b)`)],
  ["high", "Shell command built from variables (command injection)", re(String.raw`^(?!.*(?:escapeshell|\bfunction\s)).*(?<![\w>:$])(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\([^)]*\$\w`)],
  ["critical", "File included from user input", re(String.raw`\b(?:include|require)(?:_once)?\b[^;]*${INPUT}`)],
  ["high", "User input printed without escaping (XSS risk)", re(String.raw`^(?!.*(?:htmlspecialchars|htmlentities|esc_\w+|intval|absint|\(int\)|sanitize_|wp_kses|json_encode|isset)).*(?:\becho|\bprint|<\?=)[^;]*${INPUT}`)],
  ["high", "Object created from user input (unserialize)", re(String.raw`\bunserialize\([^)]*(?:${INPUT}|\$request\b)`)],
  ["high", "TLS certificate verification disabled", /CURLOPT_SSL_VERIFY(PEER|HOST)['"]?\s*(,|=>)\s*(false|0)\b|['"]verify['"]\s*=>\s*false|['"]sslverify['"]\s*=>\s*false|->withoutVerifying\(/i],
  ["medium", "Password hashed with md5 or sha1", /\b(md5|sha1)\(\s*\$\w*(->|\[['"])?\w*pass/i],
  ["medium", "All request fields saved at once (mass assignment)", /\$guarded\s*=\s*(\[\s*\]|array\(\s*\))|(::create|->update|->fill|::forceCreate|->forceFill)\(\s*(\$request->all\(\)|request\(\)->all\(\)|\$_POST\s*\))/i],
  ["medium", "CSRF protection turned off", /enableCsrfValidation['"]?\s*(=>?)\s*false|csrf_protection['"]\]?\s*(=>?)\s*false/i],
].map((r) => [...r, false, PHP]).concat([
  ["critical", "Laravel APP_KEY in the code", /\bbase64:[A-Za-z0-9+/]{43}=/, true, /\.(php|ya?ml)$|(^|\/)\.env/i],
  ["high", "Hard-coded password or secret", /define\(\s*['"](DB_PASSWORD|(SECURE_)?AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|\w+_SALT)['"]\s*,\s*['"](?!put your|password_here)[^'"]{6,}['"]/i, true, PHP],
  ["high", "Hard-coded password or secret", /(password|passwd|secret|api_?key)\w*['"]\s*=>\s*['"](?=[^'"]*\d)[^'"\s|${}<>:\\]{8,}['"]/i, true, PHP],
  ["medium", "Raw HTML rendering (XSS risk)", /\{!!(?!\s*(csrf|method_field|json_encode|__\(|Vite|\$slot))/, false, /\.blade\.php$/i],
  ["medium", "Raw HTML rendering (XSS risk)", /\|\s*raw\b/, false, /\.twig$/i],
]);
