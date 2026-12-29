// Function size, complexity and parameters for languages without a parser here. Works on code in which comments and strings are blanked.
export const spaces = (s) => s.replace(/[^\n]/g, " ");
const filler = (s) => s.replace(/[^\n]/g, "_"); // lines of a long text still count as lines

export const lineAt = (text) => {
  const starts = [0];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return (index) => { let lo = 0, hi = starts.length; while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (starts[mid] <= index) lo = mid; else hi = mid; } return lo + 1; };
};

// position of every opening bracket => position of its closing one
export function brackets(code) {
  const ends = new Map(), open = { ")": [], "}": [], "]": [] }, closer = { "(": ")", "{": "}", "[": "]" };
  for (const m of code.matchAll(/[(){}[\]]/g)) {
    if (closer[m[0]]) open[closer[m[0]]].push(m.index);
    else if (open[m[0]].length) ends.set(open[m[0]].pop(), m.index);
  }
  return ends;
}

export function parameters(text, generics = false) {
  const list = [""];
  let depth = 0;
  for (const c of generics ? text.replace(/[-=]>/g, "  ") : text) {
    if ("([{".includes(c) || (generics && c === "<")) depth++;
    else if (")]}".includes(c) || (generics && c === ">")) depth--;
    if (c === "," && !depth) list.push(""); else list[list.length - 1] += c;
  }
  return list.map((p) => p.trim()).filter(Boolean);
}

// found: [{ name, at, from, to, params }] in the order of the code; from and to are the brackets of the body
export function measure(code, found, decisions) {
  const line = lineAt(code), filled = new Set(code.split("\n").flatMap((r, i) => (r.trim() ? [i + 1] : [])));
  return found.map(({ name, at, from, to, params }, n) => {
    // an inner function counts for itself, not for the one around it
    let own = code.slice(from, to), lines = 0;
    for (let k = n + 1, g; (g = found[k]) && g.from < to; k++) own = own.slice(0, g.from - from) + spaces(own.slice(g.from - from, g.to - from)) + own.slice(g.to - from);
    const start = line(at), end = line(to);
    for (let i = start; i <= end; i++) if (filled.has(i)) lines++;
    return { name, line: start, end, lines, params, complexity: 1 + [...own.matchAll(decisions)].length };
  });
}
// otherImports: the imports of these files are read by imports.js
export const units = (functions) => ({ functions, codeLines: null, risks: [], errors: [], imports: [], otherImports: true });

const clean = (text, token) => text.replace(token, (m) => (/^\/[/*]/.test(m) ? spaces(m) : m[0] + filler(m.slice(1, -1)) + m.at(-1)));

// From the end of the parameters to the "{" of the body, or -1 when there is none.
function body(code, at, ends, stop) {
  for (let i = at; i < code.length; i++) {
    const c = code[i];
    if (c === "(" || c === "[") { i = ends.get(i) ?? code.length; continue; }
    if (c === "{") {
      if (!/\b(interface|struct)\s*$/.test(code.slice(Math.max(0, i - 12), i))) return i;
      i = ends.get(i) ?? code.length;
    } else if (stop.includes(c)) return -1;
  }
  return -1;
}

function parseGo(text) {
  const code = clean(text, /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\\n])*"|`[^`]*`|'(?:\\.[^'\n]*|[^'\\\n])'/g), ends = brackets(code), found = [], seen = new Set();
  // a method, a function (with type parameters), or a function literal; "[]func()" is only a type
  for (const m of code.matchAll(/(?<!\])\bfunc(?:\s+\([^()]*\)\s*(\w+)\s*\(|\s+(\w+)\s*(?:\[(?:[^[\]]|\[[^\]]*\])*\])?\s*\(|\s*\()/g)) {
    const open = m.index + m[0].length - 1, shut = ends.get(open), from = shut === undefined ? -1 : body(code, shut + 1, ends, "\n,;=)}:");
    // func() func() { ... }: the body belongs to the first one
    if (from < 0 || !ends.has(from) || seen.has(from)) continue;
    seen.add(from);
    found.push({ name: m[1] ?? m[2] ?? "(anonymous)", at: m.index, from, to: ends.get(from), params: parameters(code.slice(open + 1, shut)).length });
  }
  return units(measure(code, found, /\b(?:if|for|case)\b|&&|\|\|/g));
}

// Closures count as part of the function around them, and the ? operator is not counted as a branch.
function parseRust(text) {
  const code = clean(text, /\/\/[^\n]*|\/\*[\s\S]*?\*\/|\bb?r(#*)"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'(?:\\(?:u\{[^}]*\}|x..|.)|[^'\\\n])'/g), ends = brackets(code), found = [];
  for (const m of code.matchAll(/\bfn\s+(?:r#)?(\w+)\s*/g)) {
    let open = m.index + m[0].length;
    if (code[open] === "<") for (let depth = 0; open < code.length; open++) {
      if (code[open] === "<") depth++; else if (code[open] === ">" && code[open - 1] !== "-" && !--depth) { open = open + 1 + code.slice(open + 1).search(/\S|$/); break; }
    }
    const shut = code[open] === "(" ? ends.get(open) : undefined, from = shut === undefined ? -1 : body(code, shut + 1, ends, ";}");
    if (from < 0 || !ends.has(from)) continue;
    // self is the object the method belongs to
    const params = parameters(code.slice(open + 1, shut), true).filter((p) => !/^&?\s*('\w+\s+)?(mut\s+)?self\b/.test(p.replace(/#\[[^\]]*\]\s*/g, "")));
    found.push({ name: m[1], at: m.index, from, to: ends.get(from), params: params.length });
  }
  return units(measure(code, found, /\b(?:if|while)\b|\bfor\b(?!\s*<)|(?<!\b_\s*)=>|(?<=[\w)\]}?"'!]\s*)(?<!\bmove\s*)(?:&&|\|\|)/g));
}

const PARSERS = [[/\.go$/i, parseGo], [/\.rs$/i, parseRust]];
export const parseUnits = (path, text) => PARSERS.find(([pattern]) => pattern.test(path))?.[1](text) ?? null;
