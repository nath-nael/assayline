import { scanRepo, scanFolder, children, layout, ORDER } from "./scan.js";
import { checkDependencies } from "./deps.js";
import { component } from "./analyze.js";
import { advice, fixPrompt } from "./advice.js";

const $ = (id) => document.getElementById(id);
const LABEL = { critical: "Critical", high: "High", medium: "Medium" };
const TABS = { overview: "Overview", maintainability: "Maintainability", architecture: "Architecture",
  security: "Security", dependencies: "Open Source Health", explorer: "Code Explorer" };
let data, deps, previous, tab = "overview", mapFolder = "", mapMode = "security", openFile = null, focusLine = null;
const closed = new Set();

// textContent only: everything from a scanned repo is untrusted
function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) key.includes("-") ? node.setAttribute(key, value) : (node[key] = value);
  node.append(...kids.filter((k) => k !== null && k !== undefined));
  return node;
}
const button = (text, onclick, className = "") => el("button", { type: "button", textContent: text, onclick, className });
const table = (head, rows) => el("div", { className: "scroll" }, el("table", {},
  el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { textContent: h })))),
  el("tbody", {}, ...rows.map((cells) => el("tr", {}, ...cells.map((c) => el("td", {}, c)))))));
const storage = {
  get: (key, fallback) => { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } },
  set: (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage full or blocked */ } },
};

const keyOf = (f) => `${f.file}|${f.title}|${f.line}`;
const ignored = () => new Set(storage.get(`ignored:${data.repo}`, []));
const active = () => { const skip = ignored(); return data.findings.filter((f) => !skip.has(keyOf(f))); };
function toggleIgnore(f) {
  const set = ignored();
  set.has(keyOf(f)) ? set.delete(keyOf(f)) : set.add(keyOf(f));
  storage.set(`ignored:${data.repo}`, [...set]);
  const scroll = [window.scrollY, document.querySelector(".code")?.scrollTop];
  focusLine = null;
  render();
  if (scroll[1] !== undefined) document.querySelector(".code").scrollTop = scroll[1];
  window.scrollTo(0, scroll[0]);
}

function openCode(file, line = null) {
  openFile = file;
  focusLine = line;
  tab = "explorer";
  const parts = file.split("/");
  parts.slice(0, -1).forEach((_, i) => closed.delete(parts.slice(0, i + 1).join("/") + "/"));
  render();
}
const fileLink = (file, line) => button(line ? `${file}:${line}` : file, () => openCode(file, line), "link");
const stars = (value) => (value === null ? "not applicable" : `${"★".repeat(Math.min(5, Math.round(value)))}${"☆".repeat(Math.max(0, 5 - Math.round(value)))} ${value.toFixed(1)}`);
const prompt = (f) => fixPrompt(f, data.texts[f.file]);
function howToFix(title) {
  const { how, example } = advice(title);
  return el("details", {}, el("summary", { textContent: "How to fix" }), el("p", { textContent: how }), example ? el("pre", { textContent: example }) : null);
}
const vulnerable = () => deps.list.filter((p) => p.vulns.length);

function findingItem(f) {
  const off = ignored().has(keyOf(f));
  return el("li", { className: off ? "off" : "" },
    el("span", { className: `badge ${f.severity}`, textContent: LABEL[f.severity] }), " ", el("strong", { textContent: f.title }), el("br"),
    fileLink(f.file, f.line), el("code", { textContent: f.snippet }),
    howToFix(f.title),
    button(off ? "Restore" : "Ignore (false positive / accepted risk)", () => toggleIgnore(f)),
    button("Copy fix prompt", (e) => navigator.clipboard.writeText(prompt(f)).then(() => { e.target.textContent = "Copied"; }, () => { e.target.textContent = "Copy failed"; })));
}

// Treemap: tile size = lines, colour = worst security finding or maintainability risk.
function treemap(onFile) {
  const box = el("div", { className: "map" });
  const parts = mapFolder.split("/").filter(Boolean);
  const crumbs = el("nav", { "aria-label": "Folder" }, ...[data.repo, ...parts].map((name, i) =>
    button(name, () => { mapFolder = parts.slice(0, i).map((p) => p + "/").join(""); render(); }, "link")));
  const marks = mapMode === "security" ? active() : [
    ...data.candidates.map((c) => ({ file: c.file, severity: c.complexity > 10 || c.lines > 60 ? "high" : "medium" })),
    ...[...data.duplicated].filter(([, lines]) => lines.size).map(([file]) => ({ file, severity: "medium" })),
  ];
  const mode = el("select", { "aria-label": "Treemap color", onchange: (e) => { mapMode = e.target.value; render(); } },
    el("option", { value: "security", textContent: "Color: security" }), el("option", { value: "maintainability", textContent: "Color: maintainability" }));
  mode.value = mapMode;
  requestAnimationFrame(() => {
    const { width, height } = box.getBoundingClientRect();
    box.replaceChildren(...layout(children(data.files, marks, mapFolder), 0, 0, width, height).map(({ node, x, y, w, h }) => {
      const name = node.name + (node.isFolder ? "/" : "");
      const label = `${name}: ${node.lines} lines, ${node.count} findings`;
      const tile = button(w > 50 && h > 20 ? name : "", () => {
        if (node.isFolder) { mapFolder += node.name + "/"; render(); } else onFile(mapFolder + node.name);
      }, `tile ${node.worst ?? "ok"}`);
      tile.title = label;
      tile.setAttribute("aria-label", label);
      Object.assign(tile.style, { left: x + "px", top: y + "px", width: w + "px", height: h + "px" });
      return tile;
    }));
  });
  return el("section", {}, el("p", { textContent: "Tile size = lines of code. Green = no findings. Click a folder to drill down, or a file to open its code." }), mode, crumbs, box);
}

function changedFiles(old) {
  const now = new Map(data.files.map((f) => [f.path, f.lines]));
  return [...new Set([...now.keys(), ...Object.keys(old)])].filter((path) => old[path] !== now.get(path));
}

function overview() {
  const found = active();
  const delta = (value, old) => (old === undefined || old === null || value === null ? "" : value > old ? ` ↑ from ${old}` : value < old ? ` ↓ from ${old}` : " = unchanged");
  const serious = found.filter((f) => f.severity !== "medium").length;
  const objectives = [
    ["No critical or high security findings", serious === 0, `${serious} findings`],
    ["No dependencies with known vulnerabilities", deps.error || !deps.list.length ? null : vulnerable().length === 0, deps.error ?? (deps.list.length ? `${vulnerable().length} packages` : "no recognized manifest")],
    ["Maintainability of at least 3 stars", data.overall === null ? null : data.overall >= 3, stars(data.overall)],
    ["No syntax errors", !found.some((f) => f.kind === "error"), `${found.filter((f) => f.kind === "error").length} errors`],
  ];
  return [
    el("div", { className: "cards" }, ...ORDER.map((s) => el("div", { className: `card ${s}` },
      el("b", { textContent: found.filter((f) => f.severity === s).length }), LABEL[s])),
      el("div", { className: "card plain" }, el("b", { textContent: data.overall?.toFixed(1) ?? "-" }), "Maintainability (max 5.5)")),
    el("h2", { textContent: "Objectives" }),
    table(["Target", "Status", "Details"], objectives.map(([name, met, note]) =>
      [name, el("span", { className: `badge ${met === null ? "medium" : met ? "ok" : "critical"}`, textContent: met === null ? "Not assessed" : met ? "Met" : "Not met" }), note])),
    el("h2", { textContent: "Changes since the previous scan" }),
    previous
      ? table(["Measure", "Now"], [
        ["Maintainability rating", `${data.overall ?? "-"}${delta(data.overall, previous.overall)}`],
        ["Security findings", `${found.length}${delta(found.length, previous.findings)}`],
        ["Lines of code", `${data.ratings[0].value}${delta(data.ratings[0].value, previous.loc)}`],
        ["Files that changed size", changedFiles(previous.files ?? {}).slice(0, 10).join(", ") || "none"],
      ])
      : el("p", { textContent: "This is the first scan of this repository in this browser. Scan again after changes to see the delta." }),
    el("h2", { textContent: "Code map" }),
    treemap((file) => openCode(file)),
  ];
}

function maintainability() {
  return [
    el("p", { textContent: "Ratings run from 0.5 to 5.5 stars using Assayline's own fixed thresholds. They are not an industry benchmark. Unit and module metrics cover JavaScript/TypeScript only." }),
    table(["Property", "Rating", "Value"], data.ratings.map((r) => [r.name, stars(r.stars), `${r.value} ${r.unit}`])),
    el("h2", { textContent: `Refactoring candidates (${data.candidates.length})` }),
    table(["Function", "Lines", "McCabe", "Parameters", "Location"], data.candidates.slice(0, 50).map((c) => [c.name, c.lines, c.complexity, c.params, fileLink(c.file, c.line)])),
    el("h2", { textContent: "Files with duplication" }),
    table(["File", "Duplicated lines"], [...data.duplicated].filter(([, l]) => l.size).sort((a, b) => b[1].size - a[1].size).slice(0, 30)
      .map(([file, lines]) => [fileLink(file, Math.min(...lines.keys())), lines.size])),
  ];
}

function architecture() {
  const { components, edges } = data.architecture;
  const cycles = edges.filter((e) => e.from < e.to && edges.some((o) => o.from === e.to && o.to === e.from));
  return [
    el("p", { textContent: "A component is a top-level folder. Dependencies come from relative JavaScript/TypeScript imports only; aliases such as @/ are not resolved." }),
    table(["Component", "Files", "Lines", "Used by", "Uses"], components.map((c) => [c.name, c.files, c.loc,
      edges.filter((e) => e.to === c.name).map((e) => e.from).join(", ") || "-", edges.filter((e) => e.from === c.name).map((e) => e.to).join(", ") || "-"])),
    el("h2", { textContent: "Component dependencies" }),
    edges.length ? table(["From", "To", "Imports"], [...edges].sort((a, b) => b.count - a.count).map((e) => [e.from, e.to, e.count]))
      : el("p", { textContent: "No dependencies between components detected." }),
    el("h2", { textContent: "Circular dependencies" }),
    el("p", { textContent: cycles.map((e) => `${e.from} ↔ ${e.to}`).join(", ") || "No two components import each other." }),
  ];
}

function security() {
  const q = storage.get("filter", "");
  const list = el("ul", { className: "findings" });
  const fill = (text) => {
    const shown = data.findings.filter((f) => (f.file + " " + f.title + " " + component(f.file)).toLowerCase().includes(text.toLowerCase()));
    list.replaceChildren(...shown.map(findingItem));
    if (!shown.length) list.append(el("li", { textContent: "No findings from the current rules. This does not guarantee the code is secure." }));
  };
  fill(q);
  return [el("input", { type: "search", value: q, placeholder: "Filter by file or type", "aria-label": "Filter findings",
    oninput: (e) => { storage.set("filter", e.target.value); fill(e.target.value); } }), list];
}

function dependencies() {
  return [
    el("p", { textContent: "Sources: OSV (vulnerabilities) and the npm registry (latest version, license). Package names and versions are sent to both. Without a lockfile, the lowest version in the range is assumed." }),
    deps.error ? el("p", { className: "warn", textContent: deps.error }) : null,
    el("p", { textContent: `${deps.list.length} packages, ${vulnerable().length} with vulnerabilities.${deps.omitted ? ` ${deps.omitted} packages were not checked (limit 1000).` : ""}` }),
    table(["Package", "Version", "Latest", "License", "Vulnerabilities"], deps.list.filter((p) => p.direct || p.vulns.length).map((p) => [
      `${p.name}${p.direct ? "" : " (transitive)"}`, p.version, p.latest ?? "-", p.license ?? "-",
      p.vulns.length ? el("ul", {}, ...p.vulns.slice(0, 5).map((v) => el("li", {},
        el("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`, target: "_blank", rel: "noreferrer", textContent: v.id }),
        ` ${v.level ?? ""} ${v.summary ?? ""}`)), p.vulns.length > 5 ? el("li", { textContent: `+${p.vulns.length - 5} more` }) : null) : "-",
    ])),
  ];
}

function tree() {
  const root = {};
  for (const path of Object.keys(data.texts).sort()) {
    const parts = path.split("/");
    let node = root;
    for (const dir of parts.slice(0, -1)) node = node[dir + "/"] ??= {};
    node[parts.at(-1)] = path;
  }
  const bad = active().map((f) => f.file);
  const branch = (node, prefix) => el("ul", {}, ...Object.entries(node)
    .sort(([a], [b]) => b.endsWith("/") - a.endsWith("/") || a.localeCompare(b))
    .map(([name, child]) => {
      if (typeof child === "string") {
        const count = bad.filter((f) => f === child).length;
        return el("li", {}, button(count ? `${name} (${count})` : name, () => openCode(child), `link ${child === openFile ? "current" : ""} ${count ? "has" : ""}`));
      }
      const key = prefix + name;
      const details = el("details", { open: !closed.has(key) }, el("summary", { textContent: name }), branch(child, key));
      details.ontoggle = () => (details.open ? closed.delete(key) : closed.add(key));
      return el("li", {}, details);
    }));
  return el("nav", { className: "tree", "aria-label": "File" }, branch(root, ""));
}

function source(file) {
  const found = data.findings.filter((f) => f.file === file);
  const live = active().filter((f) => f.file === file);
  const dup = data.duplicated.get(file) ?? new Map();
  const units = data.candidates.filter((c) => c.file === file);
  const rows = data.texts[file].split("\n").slice(0, 5000).map((text, i) => {
    const n = i + 1;
    const hits = live.filter((f) => f.line === n);
    const unit = units.find((u) => u.line === n);
    const notes = [...hits.map((h) => `${LABEL[h.severity]}: ${h.title}`),
      unit ? `Unit "${unit.name}": ${unit.lines} lines, McCabe ${unit.complexity}, ${unit.params} parameters` : null].filter(Boolean);
    const cls = [hits[0]?.severity, dup.has(n) ? "dup" : "", n === focusLine ? "focus" : ""].filter(Boolean).join(" ");
    return el("div", { className: `row ${cls}`, id: `L${n}`, title: dup.has(n) ? `Duplicate of ${dup.get(n)}` : "" },
      el("span", { className: "no", textContent: n }), el("span", { className: "text", textContent: text }),
      ...notes.map((t) => el("span", { className: "note", textContent: t })));
  });
  return el("div", { className: "source" },
    el("h2", { textContent: file }),
    el("p", { textContent: `${live.length} active findings, ${dup.size} duplicated lines, ${units.length} units to refactor.` }),
    el("div", { className: "code", tabIndex: 0 }, ...rows),
    found.length ? el("ul", { className: "findings" }, ...found.map(findingItem)) : null);
}

function explorer() {
  return [el("div", { className: "explorer" }, tree(), openFile && data.texts[openFile] !== undefined ? source(openFile) : treemap(openCode))];
}

// every capability in one document, without the interactive treemap
function printReport() {
  const section = (name, nodes) => [el("h2", { textContent: name }), ...nodes.filter(Boolean)];
  $("view").replaceChildren(el("h2", { textContent: data.repo }),
    ...section(TABS.overview, overview().slice(0, -2)), ...section(TABS.maintainability, maintainability()),
    ...section(TABS.architecture, architecture()), ...section(TABS.security, security().slice(1)), ...section(TABS.dependencies, dependencies()));
  window.addEventListener("afterprint", render, { once: true });
  window.print();
}

function render() {
  $("tabs").replaceChildren(...Object.entries(TABS).map(([key, name]) => {
    const b = button(name, () => { tab = key; if (key === "explorer") openFile = null; render(); }, key === tab ? "current" : "");
    b.setAttribute("aria-pressed", key === tab);
    return b;
  }), button("Print report", printReport));
  const views = { overview, maintainability, architecture, security, dependencies, explorer };
  $("view").replaceChildren(...views[tab]().filter(Boolean));
  if (tab === "explorer" && focusLine) $(`L${focusLine}`)?.scrollIntoView({ block: "center" });
}

const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");

// Website mode: the check runs in a server function, because browsers may not read other sites.
async function checkSite(input) {
  $("go").disabled = $("pick").disabled = true;
  $("result").hidden = true;
  $("status").textContent = "Checking the website...";
  try {
    let host;
    try { host = new URL(/^https?:\/\//i.test(input) ? input : `https://${input}`).hostname; } catch { throw new Error("Enter a website address or a GitHub repository URL."); }
    const key = storage.get(`verify-key:${host}`, null) ?? hex(crypto.getRandomValues(new Uint8Array(24)));
    storage.set(`verify-key:${host}`, key);
    const res = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: input, key }) });
    const site = await res.json().catch(() => ({ error: "The website check service is not available on this deployment." }));
    if (!res.ok) throw new Error(site.error);
    const libs = Object.keys(site.libraries).length ? await checkDependencies({ "package.json": JSON.stringify({ dependencies: site.libraries }) }) : { list: [], error: null };
    const proof = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key)));
    data = null;
    renderSite(site, libs, proof, input);
    $("status").textContent = `Done: ${site.url}` + (site.incomplete ? " (time limit reached, results are incomplete)" : "");
    $("result").hidden = false;
  } catch (err) {
    console.error(err);
    $("status").textContent = err.message;
  }
  $("go").disabled = $("pick").disabled = false;
}

function renderSite(site, libs, proof, input) {
  const item = (f) => el("li", {},
    el("span", { className: `badge ${f.severity}`, textContent: LABEL[f.severity] }), " ", el("strong", { textContent: f.title }),
    el("code", { textContent: [f.where, f.detail].filter(Boolean).join(" · ") }),
    el("p", { textContent: f.fix }),
    button("Copy fix prompt", (e) => navigator.clipboard.writeText(`Fix "${f.title}" on ${f.where} ${f.detail}.\nRecommended approach: ${f.fix}\nFind where this is configured in the project, change only what is needed, and explain how to verify it.`)
      .then(() => { e.target.textContent = "Copied"; }, () => { e.target.textContent = "Copy failed"; })));
  const section = (name) => {
    const list = site.findings.filter((f) => f.category === name);
    return [el("h2", { textContent: `${name} (${list.length})` }), list.length ? el("ul", { className: "findings" }, ...list.map(item))
      : el("p", { textContent: "No findings from the current checks. This does not guarantee the site is secure." })];
  };
  const count = (severity) => site.findings.filter((f) => f.category === "Security" && f.severity === severity).length
    + libs.list.filter((p) => p.vulns.length && severity === "high").length;
  $("tabs").replaceChildren(button("Print report", () => window.print()));
  $("view").replaceChildren(...[
    el("h2", { textContent: site.host }),
    el("div", { className: "cards" }, ...ORDER.map((s) => el("div", { className: `card ${s}` }, el("b", { textContent: count(s) }), `${LABEL[s]} security`))),
    el("p", { textContent: site.verified
      ? `Ownership verified. Also checked: secrets in own scripts, source maps, ${site.checked.exposedFiles} sensitive paths and ${site.checked.parameters} query parameters.`
      : "Basic check only. Secrets, exposed files and input probes were NOT checked." }),
    site.verified ? null : el("div", {},
      el("h2", { textContent: "Unlock the deep check" }),
      el("p", { textContent: `Prove you own this site: publish a file at /.well-known/assayline-verify.txt containing exactly this line, then check again. The line works only with the key stored in this browser.` }),
      el("pre", { textContent: proof }),
      button("Check again", () => checkSite(input))),
    ...section("Security"),
    el("h2", { textContent: "JavaScript libraries detected" }),
    libs.error ? el("p", { className: "warn", textContent: libs.error }) : null,
    libs.list.length ? table(["Library", "Version", "Latest", "Known vulnerabilities"], libs.list.map((p) => [p.name, p.version, p.latest ?? "-",
      p.vulns.length ? p.vulns.slice(0, 5).map((v) => v.summary ?? v.id).join("; ") : "none"]))
      : el("p", { textContent: "No library versions could be identified." }),
    ...section("Quality"),
    el("h2", { textContent: "Not covered" }),
    el("p", { textContent: "Only the page you entered and its scripts are checked. Logins, access control (IDOR), business logic, other pages and server code are not tested. Scan the repository for code quality." }),
  ].filter(Boolean));
}

async function run(scan) {
  $("go").disabled = $("pick").disabled = true;
  $("status").textContent = "Reading the file list...";
  $("result").hidden = true;
  try {
    data = await scan((done, total) => { $("status").textContent = `Scanning ${done} of ${total} files...`; });
    $("status").textContent = "Checking dependencies...";
    deps = await checkDependencies(data.manifests);
    previous = storage.get(`last:${data.repo}`, null);
    storage.set(`last:${data.repo}`, { overall: data.overall, loc: data.ratings[0].value, findings: active().length,
      files: Object.fromEntries(data.files.map((f) => [f.path, f.lines])) });
    tab = "overview";
    mapFolder = ""; openFile = null; focusLine = null; closed.clear(); storage.set("filter", "");
    $("status").textContent = `Done: ${data.files.length} code files analyzed.`
      + (data.skipped ? ` ${data.skipped} files skipped (too large, over the 400-file limit, or failed to download).` : "")
      + (data.truncated ? " GitHub truncated the file list, so results are incomplete." : "");
    $("result").hidden = false;
    render();
  } catch (err) {
    console.error(err);
    $("status").textContent = err.message;
  }
  $("go").disabled = $("pick").disabled = false;
}

$("form").onsubmit = (e) => {
  e.preventDefault();
  const input = $("url").value.trim();
  if (/^https:\/\/github\.com\/[^/]+\/[^/?#]+\/?$/.test(input)) run((progress) => scanRepo(input, progress));
  else checkSite(input);
};
$("pick").onclick = () => $("folder").click();
$("folder").onchange = async (e) => {
  const files = [...e.target.files];
  e.target.value = "";
  if (files.length) await run((progress) => scanFolder(files, progress));
};
window.onresize = () => data && !$("result").hidden && document.querySelector(".map") && render();
