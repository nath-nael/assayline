// Checks that need several files at once: Supabase row level security.
const TABLE = String.raw`(?:only\s+)?(?:"?public"?\.)?"?(\w+)"?`;
const lineOf = (text, index) => text.slice(0, index).split("\n").length;
// keeps positions, so that line numbers stay right
const blank = (text) => text.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));

// files: [{ path, text }], returns [{ file, line, severity, title, snippet }]
export function supabase(files) {
  const sql = files.filter((f) => /\.sql$/i.test(f.path)).map((f) => ({ ...f, text: blank(f.text) })).sort((a, b) => a.path.localeCompare(b.path));
  // a plain PostgreSQL project is not reachable from the browser, so the rule would not fit
  if (!files.some((f) => /(^|\/)supabase\//.test(f.path)) && !sql.some((f) => /\bauth\.uid\(\)/.test(f.text))) return [];
  const tables = new Map(), findings = [];
  // a loop that enables it for every table cannot be followed, so nothing is claimed then
  const dynamic = sql.some((f) => /(execute|format)[^;]*enable\s+row\s+level\s+security/i.test(f.text));
  for (const { path, text } of sql) {
    const add = (index, severity, title) => findings.push({ file: path, line: lineOf(text, index), severity, title, snippet: text.slice(index, index + 200).trim().split("\n")[0].slice(0, 160) });
    const events = [];
    const scan = (pattern, run) => { for (const m of text.matchAll(new RegExp(pattern, "gi"))) events.push([m.index, () => run(m)]); };
    scan(String.raw`\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?${TABLE}\s*\(`, (m) => { if (!tables.has(m[1])) tables.set(m[1], { path, line: lineOf(text, m.index), snippet: m[0].replace(/\s+/g, " "), safe: false }); });
    scan(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?${TABLE}`, (m) => tables.delete(m[1]));
    scan(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?${TABLE}\s+(enable|force|disable)\s+row\s+level\s+security`, (m) => {
      const on = m[2].toLowerCase() !== "disable", table = tables.get(m[1]);
      if (table) table.safe = on;
      if (!on) add(m.index, "high", "Row level security turned off");
    });
    scan(String.raw`\bcreate\s+policy\b[^;]*`, (m) => {
      const action = m[0].match(/\bfor\s+(select|insert|update|delete|all)\b/i)?.[1].toLowerCase() ?? "all";
      if (action !== "select" && /\b(using|check)\s*\(\s*true\s*\)/i.test(m[0]) && !/\bto\s+"?service_role/i.test(m[0])) add(m.index, "high", "Database policy lets everyone change data");
    });
    events.sort((a, b) => a[0] - b[0]).forEach(([, run]) => run());
  }
  if (!dynamic) for (const t of tables.values()) if (!t.safe) findings.push({ file: t.path, line: t.line, severity: "high", title: "Supabase table without row level security", snippet: t.snippet });
  // one that was turned off is reported once
  return findings.filter((f, i) => f.title !== "Supabase table without row level security" || !findings.some((o) => o !== f && o.file === f.file && o.line === f.line));
}
