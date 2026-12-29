import { scanRepo, scanFolder, isRepo, children, layout, ORDER } from "./scan.js";
import { checkDependencies, risks } from "./deps.js";
import { language, isTest } from "./imports.js";
import { LIMIT } from "./analyze.js";
import { label, rows, splitRow, mainLinks, RATING_RULES } from "./architecture.js";
import { record, segments, ceiling } from "./trends.js";
import { advice, fixPrompt, cwe } from "./advice.js";

const $ = (id) => document.getElementById(id);
const LABEL = { critical: "Critical", high: "High", medium: "Medium" };
// in reading order: the conclusion, then the structure, then the details
const TABS = { overview: "Overview", trends: "Trends", architecture: "Architecture", maintainability: "Maintainability",
  security: "Security", dependencies: "Open source health", explorer: "Code explorer", report: "Report" };
let data, deps, previous, tab = "overview", mapFolder = "", mapMode = "security", openFile = null, focusLine = null, picked = null, detail = null, pickedFile = null, scope = [], query = "", allLinks = false;
const hiddenParts = new Set();
let shown = null; // the finished result on the page: { id, name, status }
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
// a reviewer's verdict per finding, kept in this browser
const STATUS = { raw: "Not reviewed", confirmed: "Confirmed", fix: "Will fix", accepted: "Risk accepted", false: "False positive" };
const statuses = () => ({ ...Object.fromEntries(storage.get(`ignored:${data.repo}`, []).map((key) => [key, "accepted"])), ...storage.get(`status:${data.repo}`, {}) });
const statusOf = (f) => statuses()[keyOf(f)] ?? "raw";
const ignored = () => new Set(Object.entries(statuses()).filter(([, s]) => s === "accepted" || s === "false").map(([key]) => key));
const active = (list = data.findings) => { const skip = ignored(); return list.filter((f) => !skip.has(keyOf(f))); };
const structural = () => active(data.architecture.findings);
const utilities = () => new Set(storage.get(`utilities:${data.repo}`, []));
function rerender() {
  const scroll = [window.scrollY, document.querySelector(".code")?.scrollTop];
  focusLine = null;
  render();
  if (scroll[1] !== undefined && document.querySelector(".code")) document.querySelector(".code").scrollTop = scroll[1];
  window.scrollTo(0, scroll[0]);
}
const choice = (label, options, value, onpick) => {
  const node = el("select", { "aria-label": label, onchange: (e) => onpick(e.target.value) }, ...Object.entries(options).map(([key, name]) => el("option", { value: key, textContent: name })));
  node.value = value;
  return node;
};
const statusPicker = (f) => choice("Status of this finding", STATUS, statusOf(f), (s) => { storage.set(`status:${data.repo}`, { ...statuses(), [keyOf(f)]: s }); rerender(); });

function openCode(file, line = null) {
  const parts = file.split("/");
  parts.slice(0, -1).forEach((_, i) => closed.delete(parts.slice(0, i + 1).join("/") + "/"));
  go("explorer", file, line);
}
// every step is a history entry, so the browser's Back button returns to the finding you came from
function go(next, file = null, line = null, rating = null) {
  history.replaceState({ ...history.state, scroll: window.scrollY }, "");
  [tab, openFile, focusLine, detail] = [next, file, line, rating];
  history.pushState({ scan: data.scan, tab, openFile, focusLine, detail }, "");
  render();
  window.scrollTo(0, 0);
}
// shows the start page or the last result; the result stays in memory, so returning needs no new scan
function showPage(start) {
  $("start").hidden = !start;
  $("result").hidden = start;
  $("return").hidden = !start || !shown;
  if (shown) $("return").firstElementChild.textContent = `Return to the results of ${shown.name} →`;
}
function showResult(state) {
  $("status").textContent = shown.status;
  showPage(false);
  // a website check has one page and no data
  if (data) {
    ({ tab, openFile, focusLine, detail = null } = state);
    render();
  }
  if (!data || !focusLine) window.scrollTo(0, state.scroll ?? 0);
}
function finish(id, name) {
  shown = { id, name, status: $("status").textContent };
  history.pushState({ scan: id, tab, openFile, focusLine }, "");
  showPage(false);
  window.scrollTo(0, 0);
}
function showStart() {
  $("status").textContent = "";
  showPage(true);
  window.scrollTo(0, 0);
}
$("home").onclick = () => {
  if ($("go").disabled || !$("start").hidden) return; // scanning, or already there
  history.replaceState({ ...history.state, scroll: window.scrollY }, "");
  history.pushState({}, "");
  showStart();
};
$("return").firstElementChild.onclick = () => {
  const state = { scan: shown.id, tab, openFile, focusLine, detail };
  history.pushState(state, "");
  showResult(state);
};
window.onpopstate = ({ state }) => {
  if ($("go").disabled) return; // a scan is running and decides the page when it ends
  if (shown && state?.scan === shown.id) showResult(state);
  else showStart();
};
const fileLink = (file, line) => button(line ? `${file}:${line}` : file, () => openCode(file, line), "link");
const stars = (value) => (value === null ? "not applicable" : `${"★".repeat(Math.min(5, Math.round(value)))}${"☆".repeat(Math.max(0, 5 - Math.round(value)))} ${value.toFixed(1)}`);
const prompt = (f) => fixPrompt(f, f.kind === "architecture" ? "" : data.texts[f.file]);
const importList = (list) => el("ul", {}, ...list.slice(0, 20).map((d) => el("li", {}, fileLink(d.from, d.line), ` imports ${d.to}`)),
  list.length > 20 ? el("li", { textContent: `+${list.length - 20} more` }) : null);
function howToFix(title) {
  const { how, example } = advice(title);
  return el("details", {}, el("summary", { textContent: "How to fix" }), el("p", { textContent: how }), example ? el("pre", { textContent: example }) : null);
}
const scoring = (score) => (score ? `Halfway between the average (${score.average}) and the weakest property (${score.weakest.name}, ${score.weakest.stars}), so that one serious problem is not averaged away.` : "");
const vulnerable = () => deps.list.filter((p) => p.vulns.length);

function findingItem(f) {
  const off = ignored().has(keyOf(f)), weakness = f.kind === "architecture" ? null : cwe(f.title);
  return el("li", { className: off ? "off" : "" },
    el("span", { className: `badge ${f.severity}`, textContent: LABEL[f.severity] }), " ", el("strong", { textContent: f.title }),
    weakness ? el("a", { className: "cwe", href: `https://cwe.mitre.org/data/definitions/${weakness}.html`, target: "_blank", rel: "noreferrer", textContent: `CWE-${weakness}` }) : null,
    previous?.keys && f.kind !== "architecture" && !previous.keys.includes(keyOf(f)) ? el("span", { className: "cwe", textContent: "New" }) : null, el("br"),
    ...(f.kind === "architecture"
      ? [el("p", { textContent: f.snippet }), f.evidence.length ? el("details", {}, el("summary", { textContent: `Where (${f.evidence.length} imports)` }), importList(f.evidence)) : null]
      : [fileLink(f.file, f.line), el("code", { textContent: f.snippet })]),
    howToFix(f.title),
    statusPicker(f),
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

// the most serious findings of every area, one row per type
function topPriorities() {
  const groups = new Map();
  const add = (severity, title, area) => { const g = groups.get(title) ?? { severity, title, tab: area, count: 0 }; g.count++; groups.set(title, g); };
  for (const f of active()) if (f.severity !== "medium") add(f.severity, f.title, "security");
  for (const f of structural()) if (f.severity === "high") add("high", f.title, "architecture");
  const level = (p) => { const r = risks(p).vulnerability; return r === "critical" || r === "high" ? r : null; };
  for (const p of deps.list) if (level(p)) add(level(p), `Vulnerable package: ${p.name} ${p.version}`, "dependencies");
  const sorted = [...groups.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  // the worst of each area first, so that one noisy area cannot hide the others
  const first = Object.keys(TABS).map((t) => sorted.find((p) => p.tab === t)).filter(Boolean);
  return [...first, ...sorted.filter((p) => !first.includes(p))].slice(0, 5).sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
}

const worst = (list) => ORDER.find((s) => list.includes(s)) ?? null;
const productionLines = () => data.measured.filter((f) => !isTest(f.path) && !/^(HTML|CSS|Templates|SQL|Other)$/.test(language(f.path))).reduce((s, f) => s + f.loc, 0);
const testLines = () => data.measured.filter((f) => isTest(f.path)).reduce((s, f) => s + f.loc, 0);

// [capability, tab, name, current value or null, how to show it, targets, default target, is it met]
function goals() {
  const starTargets = { off: "No target", 2: "at least 2 stars", 3: "at least 3 stars", 4: "at least 4 stars" };
  const riskTargets = { off: "No target", none: "no findings", medium: "at most medium", high: "at most high" };
  const level = (s) => (s ? ORDER.length - ORDER.indexOf(s) : 0);
  const within = (now, target) => level(now) <= (target === "none" ? 0 : level(target));
  const production = productionLines(), errors = active().filter((f) => f.kind === "error").length;
  const risk = (s) => (s ? LABEL[s] : "No findings");
  const libs = deps.error || !deps.list.length ? null : { worst: worst(deps.list.map((p) => risks(p).vulnerability)) };
  return [
    ["maintainability", "Maintainability rating", data.overall, stars, starTargets, "3", (v, t) => v >= t],
    ["maintainability", "Test code ratio", production ? Math.round((100 * testLines()) / production) : null, (v) => `${v}%`, { off: "No target", 25: "at least 25%", 50: "at least 50%", 80: "at least 80%" }, "off", (v, t) => v >= t],
    ["maintainability", "Syntax errors", errors, String, { off: "No target", 0: "none" }, "0", (v) => v === 0],
    ["architecture", "Architecture rating", data.architecture.overall, stars, starTargets, "3", (v, t) => v >= t],
    ["security", "Most severe finding", { worst: worst(active().filter((f) => f.kind !== "error").map((f) => f.severity)) }, (v) => risk(v.worst), riskTargets, "medium", (v, t) => within(v.worst, t)],
    ["dependencies", "Most severe vulnerability", libs, (v) => risk(v.worst), riskTargets, "medium", (v, t) => within(v.worst, t)],
  ].map(([area, name, value, show, targets, preset, met]) => {
    const target = storage.get(`target:${data.repo}:${name}`, preset);
    return { area, name, targets, target, now: value === null ? "not assessed" : show(value), met: value === null || target === "off" ? null : met(value, target) };
  });
}

const pastScans = () => storage.get(`history:${data.repo}`, []);
const COUNTS = ["Open security findings", "Critical and high findings", "Architecture findings", "Vulnerable packages", "Lines of code"];
function measures() {
  const open = active().filter((f) => f.kind !== "error");
  return {
    Maintainability: data.overall, Architecture: data.architecture.overall,
    ...Object.fromEntries([...data.ratings, ...data.architecture.properties].map((p) => [p.name, p.stars])),
    "Open security findings": open.length, "Critical and high findings": open.filter((f) => f.severity !== "medium").length,
    "Architecture findings": data.architecture.imports ? structural().length : null,
    "Vulnerable packages": deps.error || !deps.list.length ? null : vulnerable().length, "Lines of code": data.measured.reduce((s, f) => s + f.loc, 0),
  };
}

const dayOf = (at) => new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
const timeOf = (at) => `${dayOf(at)}, ${new Date(at).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;

// One measure over time. Ratings share the same axis, so their charts can be compared.
function trendChart(name) {
  const history = pastScans(), parts = segments(history, name), points = parts.flat();
  const count = COUNTS.includes(name), show = (v) => (count ? v.toLocaleString("en") : v.toFixed(1));
  if (!points.length) return el("figure", { className: "trend" }, el("figcaption", {}, el("span", { textContent: name })), el("p", { className: "intro", textContent: "Not assessed." }));
  const W = 340, H = 132, L = 40, R = 12, T = 10, B = 24;
  const [low, high] = count ? [0, ceiling(Math.max(...points.map((p) => p.value)))] : [0.5, 5.5];
  const [start, end] = [history[0].at, history.at(-1).at];
  const x = (at) => (end === start ? (L + W - R) / 2 : L + ((at - start) / (end - start)) * (W - L - R));
  const y = (v) => T + (1 - (v - low) / (high - low)) * (H - T - B);
  const grid = (count ? [0, high / 2, high] : [1, 3, 5]).flatMap((v) => [svg("line", { class: "grid", x1: L, x2: W - R, y1: y(v), y2: y(v) }), svg("text", { class: "axis", x: L - 6, y: y(v) + 4, "text-anchor": "end" }, v >= 1000 ? `${v / 1000}k` : String(v))]);
  const goal = { Maintainability: "Maintainability rating", Architecture: "Architecture rating" }[name];
  const target = goal ? Number(storage.get(`target:${data.repo}:${goal}`, "3")) : NaN;
  const lines = parts.map((p) => svg("path", { class: "line", d: p.map((q, i) => `${i ? "L" : "M"}${x(q.at)},${y(q.value)}`).join("") }));
  const last = points.at(-1);
  // a dot for every scan only while they stay apart
  const dots = points.filter((p) => points.length <= 20 || p === last || p.partial).map((p) => svg("circle", { class: `dot ${p.partial ? "partial" : ""}`, cx: x(p.at), cy: y(p.value), r: p === last ? 4.5 : 4 }));
  const cross = svg("line", { class: "cross", y1: T, y2: H - B, visibility: "hidden" }), mark = svg("circle", { class: "dot", r: 5, visibility: "hidden" });
  const tip = el("div", { className: "tip", hidden: true });
  const comparable = parts.at(-1), change = last.value - comparable[0].value;
  const plot = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", tabindex: 0, "aria-label": `${name}: ${show(points[0].value)} on ${dayOf(points[0].at)}, ${show(last.value)} on ${dayOf(last.at)}. Use the arrow keys to read each scan.` },
    ...grid, Number.isNaN(target) ? "" : svg("line", { class: "goal", x1: L, x2: W - R, y1: y(target), y2: y(target) }), cross, ...lines, ...dots, mark,
    svg("text", { class: "axis", x: L, y: H - 6 }, dayOf(start)), dayOf(start) === dayOf(end) ? "" : svg("text", { class: "axis", x: W - R, y: H - 6, "text-anchor": "end" }, dayOf(end)));
  let at = points.length - 1;
  const read = (i) => {
    at = Math.max(0, Math.min(points.length - 1, i));
    const p = points[at];
    for (const [k, v] of [["x1", x(p.at)], ["x2", x(p.at)], ["visibility", "visible"]]) cross.setAttribute(k, v);
    for (const [k, v] of [["cx", x(p.at)], ["cy", y(p.value)], ["visibility", "visible"]]) mark.setAttribute(k, v);
    tip.replaceChildren(el("strong", { textContent: show(p.value) }), ` ${timeOf(p.at)}${p.partial ? ", incomplete scan" : ""}`);
    tip.hidden = false;
    const left = (x(p.at) / W) * 100;
    tip.style.left = left > 50 ? "auto" : `${left}%`;
    tip.style.right = left > 50 ? `${100 - left}%` : "auto";
  };
  const leave = () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); mark.setAttribute("visibility", "hidden"); };
  plot.onpointermove = (e) => {
    const box = plot.getBoundingClientRect(), px = ((e.clientX - box.left) / box.width) * W;
    read(points.reduce((best, p, i) => (Math.abs(x(p.at) - px) < Math.abs(x(points[best].at) - px) ? i : best), 0));
  };
  plot.onpointerleave = plot.onblur = leave;
  plot.onfocus = () => read(at);
  plot.onkeydown = (e) => { const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (step) { e.preventDefault(); read(at + step); } };
  const amount = Math.abs(change).toFixed(count ? 0 : 1);
  return el("figure", { className: "trend" },
    el("figcaption", {}, el("span", { textContent: name }), el("strong", { textContent: show(last.value) }),
      comparable.length > 1 ? el("span", { className: "intro", textContent: Number(amount) ? `${change > 0 ? "↑" : "↓"} ${count ? Number(amount).toLocaleString("en") : amount} since ${dayOf(comparable[0].at)}` : `unchanged since ${dayOf(comparable[0].at)}` }) : null),
    el("div", { className: "plot" }, plot, tip));
}

function trends() {
  const history = pastScans();
  const group = (title, names) => [el("h2", { textContent: title }), el("div", { className: "trends" }, ...names.map(trendChart))];
  const columns = ["Maintainability", "Architecture", ...COUNTS];
  const rules = new Set(history.map((e) => e.rules)).size > 1, partial = history.some((e) => e.partial);
  return [
    el("p", { textContent: "Every scan of this system adds a point. The history is kept in this browser only and holds numbers, not code. It is lost when the browser data is cleared." }),
    ...(history.length < 2 ? [el("p", { textContent: "This is the first recorded scan. The charts appear from the second scan on." })] : [
      el("p", { className: "intro", textContent: "Ratings run from 0.5 to 5.5 stars. A dashed line is the target set on the Overview."
        + (rules ? " A gap in a line means that the way ratings are calculated changed, so the values on both sides cannot be compared." : "")
        + (partial ? " An open dot is an incomplete scan, where a change may come from missing files." : "") }),
      ...group("Overall ratings", ["Maintainability", "Architecture"]),
      ...group("Findings and size", COUNTS),
      ...group("Architecture properties", data.architecture.properties.map((p) => p.name)),
      ...group("Maintainability properties", data.ratings.map((r) => r.name)),
    ]),
    el("h2", { textContent: `Scan history (${history.length})` }),
    table(["Scan", ...columns, ""], [...history].reverse().map((e) => [`${timeOf(e.at)}${e.partial ? " (incomplete)" : ""}`, ...columns.map((c) => e.values[c]?.toLocaleString("en") ?? "-"),
      button("Remove", () => { if (!confirm(`Remove the scan of ${timeOf(e.at)} from the history? This cannot be undone.`)) return; storage.set(`history:${data.repo}`, pastScans().filter((o) => o.at !== e.at)); rerender(); }, "link remove")])),
  ];
}

function overview() {
  const found = active(), list = goals(), set = list.filter((g) => g.met !== null), reached = set.filter((g) => g.met).length;
  const delta = (value, old) => (old === undefined || old === null || value === null ? "" : value > old ? ` ↑ from ${old}` : value < old ? ` ↓ from ${old}` : " = unchanged");
  const priorities = topPriorities();
  const goal = (area, name) => list.find((g) => g.area === area && g.name === name);
  const starTone = (v) => (v === null ? "" : v >= 3.5 ? "ok" : v >= 2.5 ? "medium" : v >= 1.5 ? "high" : "critical");
  const tile = (area, value, tone, note) => el("button", { type: "button", className: `card tile-link ${tone}`, onclick: () => go(area) }, TABS[area], el("b", { textContent: value }), note);
  const secure = worst(found.filter((f) => f.kind !== "error").map((f) => f.severity)), libs = deps.list.length && !deps.error ? worst(deps.list.map((p) => risks(p).vulnerability)) : undefined;
  const total = data.measured.reduce((s, f) => s + f.loc, 0), stack = new Map();
  for (const f of data.measured) stack.set(language(f.path), (stack.get(language(f.path)) ?? 0) + f.loc);
  const ratio = goal("maintainability", "Test code ratio").now;
  return [
    el("h2", { textContent: "Quality overview" }),
    el("div", { className: "cards" },
      tile("maintainability", data.overall ? `${data.overall.toFixed(1)} ★` : "-", starTone(data.overall), "0.5 to 5.5 stars"),
      tile("architecture", data.architecture.overall ? `${data.architecture.overall.toFixed(1)} ★` : "-", starTone(data.architecture.overall), `${structural().length} findings`),
      tile("security", secure ? LABEL[secure] : "None", secure ?? "ok", `${found.filter((f) => f.kind !== "error").length} open findings`),
      tile("dependencies", libs === undefined ? "-" : libs ? LABEL[libs] : "None", libs === undefined ? "" : libs ?? "ok", deps.error ? "not checked" : `${vulnerable().length} vulnerable packages`)),
    el("div", { className: "split" },
      el("section", {}, el("h2", { textContent: "System details" }),
        el("dl", {}, ...[["Volume", `${total.toLocaleString("en")} lines of code in ${data.measured.length} files`], ["Components", data.architecture.components.length], ["Test code ratio", ratio],
          ["Libraries", deps.list.length ? `${deps.list.length + deps.omitted} (${deps.list.filter((p) => p.direct).length} direct)` : "no recognized manifest"]]
          .flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })]),
        el("dt", { textContent: "Technology" }), el("dd", {}, ...[...stack].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([name, loc]) => {
          const bar = el("span", { className: "bar" });
          bar.style.width = `${Math.max(1, (80 * loc) / total)}px`;
          return el("div", {}, bar, `${name} ${Math.round((100 * loc) / total)}%`);
        })))),
      el("section", {}, el("h2", { textContent: "Objectives" }),
        el("p", { className: "hint", textContent: set.length ? `${reached} of ${set.length} met. Choose the target that fits this system; it is kept in this browser.` : "No targets set." }),
        table(["Objective", "Current", "Target", "Status"], list.map((g) => [button(g.name, () => go(g.area), "link"), g.now,
          choice(`Target for ${g.name}`, g.targets, g.target, (v) => { storage.set(`target:${data.repo}:${g.name}`, v); rerender(); }),
          g.met === null ? "-" : el("span", { className: `badge ${g.met ? "ok" : "critical"}`, textContent: g.met ? "Met" : "Not met" })])))),
    el("h2", { textContent: "Fix first" }),
    priorities.length ? el("ol", { className: "findings" }, ...priorities.map((p) => el("li", {},
      el("span", { className: `badge ${p.severity}`, textContent: LABEL[p.severity] }), " ", el("strong", { textContent: p.title }), p.count > 1 ? ` (${p.count} places)` : "", " ",
      button(`See in ${TABS[p.tab]}`, () => go(p.tab), "link hint"))))
      : el("p", { textContent: "No critical or high findings from the current rules. This does not guarantee the code is free of problems." }),
    el("h2", { textContent: "Changes since the previous scan" }),
    previous
      ? table(["Measure", "Now"], [
        ["Maintainability rating", `${data.overall ?? "-"}${delta(data.overall, previous.overall)}`],
        ["Architecture rating", `${data.architecture.overall ?? "-"}${delta(data.architecture.overall, previous.architectureStars)}`],
        ["Open security findings", `${measures()["Open security findings"]}${delta(measures()["Open security findings"], previous.open)}`],
        ["Lines of code", `${data.ratings[0].value}${delta(data.ratings[0].value, previous.loc)}`],
        ["Files that changed size", changedFiles(previous.files ?? {}).slice(0, 10).join(", ") || "none"],
      ])
      : el("p", { textContent: "This is the first scan of this system in this browser. Scan again after changes to see the difference." }),
    el("h2", { textContent: "Code map" }),
    treemap((file) => openCode(file)),
  ];
}

const excerpt = (file, from, to, max = 40) => el("pre", { className: "excerpt", textContent:
  (data.texts[file] ?? "").split("\n").slice(from - 1, Math.min(to, from + max - 1)).map((row, i) => `${String(from + i).padStart(4)}  ${row.slice(0, 200)}`).join("\n") + (to - from >= max ? "\n      ..." : "") });
const some = (list, max, name) => (list.length > max ? el("p", { className: "intro", textContent: `Showing ${max} of ${list.length} ${name}.` }) : null);

function duplicationDetail() {
  const { blocks } = data;
  return [
    el("p", { textContent: `Blocks of at least ${LIMIT.dupBlock} identical lines, longest first. Each pair shows the same code in two places. Move it into one function or module that both use.` }),
    some(blocks, 30, "blocks"),
    ...blocks.slice(0, 30).map((b, i) => el("details", { className: "block", open: i < 3 }, el("summary", { textContent: `${b.lines} lines: ${b.a.file} and ${b.b.file}` }),
      el("div", { className: "pair" }, ...[b.a, b.b].map((s) => el("div", {}, fileLink(s.file, s.from), excerpt(s.file, s.from, s.to)))))),
    blocks.length ? null : el("p", { textContent: "No duplicated blocks found." }),
  ];
}

function unitDetail(key, limit, text) {
  const list = data.functions.filter((f) => f[key] > limit).sort((a, b) => b[key] - a[key]);
  return [
    el("p", { textContent: `${text} ${list.length} of ${data.functions.length} functions are over the limit, highest first.` }),
    some(list, 50, "functions"),
    ...list.slice(0, 50).map((f) => el("details", { className: "block" },
      el("summary", {}, el("strong", { textContent: f.name }), ` ${f.lines} lines, McCabe ${f.complexity}, ${f.params} parameters`),
      fileLink(f.file, f.line), excerpt(f.file, f.line, f.end))),
  ];
}

const usersOf = (path) => data.dependencies.filter((d) => d.to === path);

// Files on a circle, grouped by component; every line is an import.
function web() {
  const degree = new Map();
  for (const d of data.dependencies) for (const p of [d.from, d.to]) degree.set(p, (degree.get(p) ?? 0) + 1);
  const MAX = 60;
  const near = pickedFile && new Set([pickedFile, ...data.dependencies.flatMap((d) => (d.from === pickedFile ? [d.to] : d.to === pickedFile ? [d.from] : []))]);
  const ranked = [...degree.keys()].filter((p) => !near || near.has(p)).sort((a, b) => (b === pickedFile) - (a === pickedFile) || degree.get(b) - degree.get(a));
  const files = ranked.slice(0, MAX).sort((a, b) => data.component(a).localeCompare(data.component(b)) || a.localeCompare(b));
  const S = 860, C = S / 2, R = 235;
  const at = new Map(files.map((p, i) => { const t = (2 * Math.PI * i) / files.length - Math.PI / 2; return [p, { t, x: C + R * Math.cos(t), y: C + R * Math.sin(t) }]; }));
  const lines = data.dependencies.filter((d) => at.has(d.from) && at.has(d.to)).map((d) => {
    const a = at.get(d.from), b = at.get(d.to);
    return svg("path", { d: `M${a.x},${a.y} Q${C},${C} ${b.x},${b.y}`, class: `edge web ${pickedFile && (d.to === pickedFile ? "in" : d.from === pickedFile ? "out" : "faint")}` }, svg("title", {}, `${d.from} imports ${d.to}`));
  });
  const nodes = files.map((p) => {
    const { t, x, y } = at.get(p), used = usersOf(p).length, left = Math.cos(t) < 0, short = p.split("/").slice(-2).join("/");
    const pick = () => { pickedFile = pickedFile === p ? null : p; const top = window.scrollY; render(); window.scrollTo(0, top); };
    const node = svg("g", { class: `node ${p === pickedFile ? "picked" : ""} ${used > LIMIT.fanIn ? "over" : ""}`, tabindex: 0, role: "button", "aria-pressed": p === pickedFile, "aria-label": `${p}: imported by ${used} files` },
      svg("title", {}, `${p}\nimported by ${used} files`), svg("circle", { cx: x, cy: y, r: Math.min(14, 3 + Math.sqrt(used) * 1.6) }),
      svg("text", { transform: `translate(${C + (R + 20) * Math.cos(t)},${C + (R + 20) * Math.sin(t)}) rotate(${(t * 180) / Math.PI + (left ? 180 : 0)})`, "text-anchor": left ? "end" : "start", dy: 4 }, short.length > 28 ? `…${short.slice(-27)}` : short));
    node.onclick = pick;
    node.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } };
    return node;
  });
  return [ranked.length > MAX ? el("p", { className: "intro", textContent: `Showing the ${MAX} most connected of ${ranked.length} files.` }) : null,
    el("div", { className: "scroll" }, svg("svg", { class: "diagram", width: S, height: S, viewBox: `0 0 ${S} ${S}`, role: "group", "aria-label": "File import diagram" }, ...lines, ...nodes))];
}

function couplingDetail() {
  if (!data.dependencies.length) return [el("p", { textContent: "No local imports found." })];
  if (pickedFile && !data.dependencies.some((d) => d.from === pickedFile || d.to === pickedFile)) pickedFile = null;
  const users = new Map();
  for (const d of data.dependencies) users.set(d.to, (users.get(d.to) ?? 0) + 1);
  const top = [...users].sort((a, b) => b[1] - a[1]);
  const over = top.filter(([, n]) => n > LIMIT.fanIn).length;
  const uses = data.dependencies.filter((d) => d.from === pickedFile), used = pickedFile ? usersOf(pickedFile) : [];
  return [
    el("p", { textContent: `Each dot is a file and each line is an import. A larger dot is imported by more files. ${over} files are over the limit of ${LIMIT.fanIn} importers, shown in orange. Select a file to see only its connections.` }),
    ...web(),
    ...(pickedFile ? [
      el("h2", { textContent: pickedFile }),
      el("p", {}, button("Open code", () => openCode(pickedFile)), " ", button("Show all files", () => { pickedFile = null; render(); })),
      el("p", { textContent: `Imported by ${used.length} files (red lines):` }), importList(used),
      el("p", { textContent: `Imports ${uses.length} local files (blue lines):` }),
      el("ul", {}, ...uses.map((d) => el("li", {}, fileLink(d.to), ` at line ${d.line}`))),
    ] : [
      el("h2", { textContent: "Most imported files" }),
      table(["File", "Imported by"], top.slice(0, 30).map(([path, n]) => [fileLink(path), el("details", {}, el("summary", { textContent: `${n} files` }), importList(usersOf(path)))])),
    ]),
  ];
}

function balanceDetail() {
  const { components } = data.architecture, total = components.reduce((s, c) => s + c.loc, 0);
  return [
    el("p", { textContent: "Share of all code lines per component. The rating drops when the largest one holds more than 25%." }),
    table(["Component", "Share", "Lines", "Files"], components.map((c) => {
      const share = (100 * c.loc) / total, bar = el("span", { className: "bar" });
      bar.style.width = `${share * 2}px`;
      return [c.name, el("span", {}, bar, `${share.toFixed(0)}%`), c.loc, c.files];
    })),
    button("See the component diagram", () => go("architecture"), "link"),
  ];
}

function independenceDetail() {
  const crossing = Map.groupBy(data.dependencies.filter((d) => data.component(d.from) !== data.component(d.to)), (d) => d.to);
  const list = [...crossing].sort((a, b) => b[1].length - a[1].length);
  return [
    el("p", { textContent: `${list.length} files are imported from another component. A change in one of them can affect code outside its own component, so fewer and smaller entry files are better.` }),
    some(list, 50, "files"),
    table(["File", "Component", "Imported from outside by"], list.slice(0, 50).map(([path, uses]) => [fileLink(path), data.component(path), el("details", {}, el("summary", { textContent: `${uses.length} files` }), importList(uses))])),
  ];
}

const DETAILS = {
  "Volume": () => [el("p", { textContent: "Largest files by lines of code." }),
    table(["File", "Lines"], [...data.measured].sort((a, b) => b.loc - a.loc).slice(0, 50).map((f) => [fileLink(f.path), f.loc]))],
  "Duplication": duplicationDetail,
  "Unit size": () => unitDetail("lines", LIMIT.lines, `Functions longer than ${LIMIT.lines} lines are harder to test and reuse.`),
  "Unit complexity": () => unitDetail("complexity", LIMIT.complexity, `McCabe complexity counts the decision points in a function. Over ${LIMIT.complexity}, it needs many test cases.`),
  "Unit interfacing": () => unitDetail("params", LIMIT.params, `Functions with more than ${LIMIT.params} parameters are easy to call wrongly. Group related values into one object.`),
  "Module coupling": couplingDetail,
  "Component balance": balanceDetail,
  "Component independence": independenceDetail,
};

function maintainability() {
  const r = data.ratings.find((r) => r.name === detail);
  if (!r) return ratingsPage();
  return [button("← All ratings", () => go("maintainability"), "link"), el("h2", { textContent: r.name }),
    pastScans().length > 1 ? el("div", { className: "trends" }, trendChart(r.name)) : null,
    el("p", {}, el("strong", { textContent: stars(r.stars) }), ` (${r.value} ${r.unit})`), ...DETAILS[r.name]()];
}

function ratingsPage() {
  return [
    el("p", {}, el("strong", { textContent: `Maintainability: ${stars(data.overall)}` })),
    data.score ? el("p", { className: "intro", textContent: scoring(data.score) }) : null,
    el("p", { textContent: "Ratings run from 0.5 to 5.5 stars using Assayline's own fixed thresholds. They are not an industry benchmark. Unit metrics cover JavaScript, TypeScript, PHP, Go and Rust; module metrics cover every language whose imports are read. Select a property to see the code behind its rating." }),
    table(["Property", "Rating", "Value"], data.ratings.map((r) => [r.stars === null ? r.name : button(r.name, () => go("maintainability", null, null, r.name), "link"), stars(r.stars), `${r.value} ${r.unit}`])),
    el("h2", { textContent: `Refactoring candidates (${data.candidates.length})` }),
    table(["Function", "Lines", "McCabe", "Parameters", "Location"], data.candidates.slice(0, 50).map((c) => [c.name, c.lines, c.complexity, c.params, fileLink(c.file, c.line)])),
    el("h2", { textContent: "Files with duplication" }),
    table(["File", "Duplicated lines"], [...data.duplicated].filter(([, l]) => l.size).sort((a, b) => b[1].size - a[1].size).slice(0, 30)
      .map(([file, lines]) => [fileLink(file, Math.min(...lines.keys())), lines.size])),
  ];
}

const svg = (tag, attrs, ...kids) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...kids);
  return node;
};

// Components from top (uses others) to bottom (used by others). Red = part of a cycle, dashed = copied code.
function diagram(review) {
  const MAX = 30, MANY = 40, PER_ROW = 4, W = 164, H = 46, GAP = 24, STEP = 104;
  const visible = review.components.filter((c) => !hiddenParts.has(c.name) && (c.usedBy.length || c.uses.length || review.hidden.some((p) => p.a === c.name || p.b === c.name)));
  const kept = new Set([...visible].sort((a, b) => (b.name === picked) - (a.name === picked) || b.usedBy.length + b.uses.length - a.usedBy.length - a.uses.length).slice(0, MAX).map((c) => c.name));
  const edges = review.edges.filter((e) => kept.has(e.from) && kept.has(e.to)), copies = review.hidden.filter((p) => kept.has(p.a) && kept.has(p.b));
  const main = new Set(mainLinks(edges, review.cycles)), many = edges.length > MANY && main.size < edges.length;
  // the links of a selected component are always complete
  const drawn = many && !allLinks ? edges.filter((e) => main.has(e) || e.from === picked || e.to === picked) : edges;
  const loose = [...kept].filter((n) => !edges.some((e) => e.from === n || e.to === n));
  const levels = [...rows({ components: review.components.filter((c) => edges.some((e) => e.from === c.name || e.to === c.name)), edges, cycles: review.cycles }), loose]
    .flatMap((r) => splitRow(r, edges, PER_ROW));
  if (!levels.length) return el("p", { textContent: "No dependencies between these parts were detected." });
  const width = Math.max(...levels.map((r) => r.length)) * (W + GAP) + GAP;
  const at = new Map(levels.flatMap((r, y) => r.map((name, x) => [name, { x: (width * (x + 0.5)) / r.length, y: y * STEP + 12 }])));
  // each component moves towards the ones above it that it is linked with
  levels.forEach((r, y) => {
    if (!y) return;
    const pull = (n) => { const xs = edges.flatMap((e) => (e.to === n && at.get(e.from).y < y * STEP ? [[at.get(e.from).x, e.imports.length]] : [])), sum = xs.reduce((s, [, w]) => s + w, 0); return sum ? xs.reduce((s, [x, w]) => s + x * w, 0) / sum : width / 2; };
    [...r].sort((a, b) => pull(a) - pull(b)).forEach((name, x) => { at.get(name).x = (width * (x + 0.5)) / r.length; });
  });
  // where the user dragged a component to, per level of the diagram
  const place = `layout:${data.repo}`, level = scope.join(" / "), inside = (p) => ({ x: Math.min(width - W / 2 - 2, Math.max(W / 2 + 2, p.x)), y: Math.max(4, p.y) });
  for (const [name, p] of Object.entries(storage.get(place, {})[level] ?? {})) if (at.has(name)) at.set(name, inside(p));
  const bottom = () => Math.max(...[...at.values()].map((p) => p.y)) + STEP - 12;
  const looped = (e) => review.cycles.some((g) => g.includes(e.from) && g.includes(e.to));
  const curve = (from, to) => {
    const a = at.get(from), b = at.get(to), same = Math.abs(a.y - b.y) < H, up = !same && b.y < a.y;
    const y1 = up ? a.y : a.y + H, y2 = same ? b.y + H : up ? b.y + H : b.y;
    const bend = same ? 18 + 14 * Math.abs(b.x - a.x) / (W + GAP) : (y2 - y1) / 2, shift = same ? Math.sign(b.x - a.x) * 14 : up ? 20 : 0;
    return `M${a.x + shift},${y1} C${a.x + shift},${y1 + bend} ${b.x - shift},${same ? y2 + bend : y2 - bend} ${b.x - shift},${y2 + (same || up ? 5 : -5)}`;
  };
  const off = (a, b) => (picked && a !== picked && b !== picked ? "faint" : "");
  const lines = drawn.map((e) => svg("path", { d: curve(e.from, e.to), class: `edge ${looped(e) ? "loop" : ""} ${off(e.from, e.to)}`, "stroke-width": Math.min(5, 1 + Math.log2(e.imports.length)), "marker-end": `url(#${looped(e) ? "tip-loop" : "tip"})` },
    svg("title", {}, `${e.from} → ${e.to}: ${e.imports.length} imports`)));
  const dashed = copies.map((p) => svg("path", { d: curve(p.a, p.b), class: `edge copy ${off(p.a, p.b)}`, "stroke-width": 1.5 }, svg("title", {}, `${p.a} and ${p.b}: ${p.lines} copied lines`)));
  const paths = [...drawn.map((e, i) => [e.from, e.to, lines[i]]), ...copies.map((p, i) => [p.a, p.b, dashed[i]])];
  const move = (name, node, to) => {
    const p = inside(to), height = (at.set(name, p), bottom());
    node.setAttribute("transform", `translate(${p.x - W / 2},${p.y})`);
    for (const [a, b, path] of paths) if (a === name || b === name) path.setAttribute("d", curve(a, b));
    node.ownerSVGElement.setAttribute("height", height);
    node.ownerSVGElement.setAttribute("viewBox", `0 0 ${width} ${height}`);
  };
  const reset = el("p", { className: "toggle", hidden: !storage.get(place, {})[level] }, button("Reset layout", () => { const all = storage.get(place, {}); delete all[level]; storage.set(place, all); rerender(); }, "link"));
  const keep = (name) => { const all = storage.get(place, {}); storage.set(place, { ...all, [level]: { ...all[level], [name]: at.get(name) } }); reset.hidden = false; };
  const boxes = [...at].map(([name, { x, y }]) => {
    const c = review.components.find((c) => c.name === name), utility = !scope.length && utilities().has(name);
    const pick = () => { picked = picked === name ? null : name; rerender(); };
    const node = svg("g", { class: `node ${picked === name ? "picked" : ""} ${utility ? "utility" : ""}`, transform: `translate(${x - W / 2},${y})`, tabindex: 0, role: "button", "aria-pressed": picked === name, "aria-label": `${name}: ${c.files} files, ${c.loc} lines` },
      svg("title", {}, `${name}. Double-click to look inside.`), svg("rect", { width: W, height: H }),
      svg("text", { x: 10, y: 19 }, label(name)), svg("text", { x: 10, y: 36, class: "sub" }, `${utility ? "utility, " : ""}${c.files === 1 ? "1 file" : `${c.files} files`}, ${c.loc} lines`));
    // detail 2 is the second click of a double click
    let drag = null, dragged = false;
    node.onpointerdown = (e) => { dragged = false; if (e.button !== 0) return; drag = { x: e.clientX, y: e.clientY, from: at.get(name) }; node.setPointerCapture(e.pointerId); };
    node.onpointermove = (e) => {
      if (!drag) return;
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      // a click with a slightly shaky hand is still a click
      if (!dragged && Math.hypot(dx, dy) < 5) return;
      if (!dragged) { dragged = true; while (node.nextSibling) node.before(node.nextSibling); } // on top; moving the block itself would end the drag
      move(name, node, { x: drag.from.x + dx, y: drag.from.y + dy });
    };
    node.onpointerup = node.onpointercancel = () => { if (drag && dragged) keep(name); drag = null; };
    node.onclick = (e) => { if (dragged) dragged = false; else if (e.detail === 2) enter(name); else pick(); };
    node.onkeydown = (e) => {
      const step = { ArrowLeft: [-20, 0], ArrowRight: [20, 0], ArrowUp: [0, -20], ArrowDown: [0, 20] }[e.key];
      if (step) { e.preventDefault(); const p = at.get(name); move(name, node, { x: p.x + step[0], y: p.y + step[1] }); return keep(name); }
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); }
    };
    return node;
  });
  const tip = (id) => svg("marker", { id, viewBox: "0 0 8 8", refX: 5, refY: 4, markerWidth: 8, markerHeight: 8, markerUnits: "userSpaceOnUse", orient: "auto" }, svg("path", { d: "M0,0 L8,4 L0,8 Z" }));
  const height = bottom();
  return el("div", {}, visible.length > MAX ? el("p", { className: "intro", textContent: `Showing the ${MAX} most connected of ${visible.length} parts.` }) : null,
    many ? el("p", { className: "intro" }, allLinks ? `Showing all ${edges.length} dependencies. ` : `Showing ${drawn.length} of ${edges.length} dependencies: the strongest one of each component, and one loop for every cycle. `,
      allLinks ? null : el("span", { className: "toggle", textContent: "Select a component to see all of its links. " }),
      button(allLinks ? "Show main links only" : `Show all ${edges.length}`, () => { allLinks = !allLinks; rerender(); }, "link toggle")) : null,
    el("div", { className: "scroll" }, svg("svg", { class: "diagram", width, height, viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": "Component dependency diagram" },
      svg("defs", {}, tip("tip"), tip("tip-loop")), ...dashed, ...lines, ...boxes)), reset);
}

const isFile = (name) => data.texts[name] !== undefined;
function enter(name) {
  if (isFile(name)) return openCode(name);
  scope = [...scope, name];
  picked = null;
  rerender();
}

// Opens the parts around a file or component and selects it.
function locate(name) {
  if (!isFile(name)) { scope = []; picked = name; return rerender(); }
  scope = [];
  picked = data.component(name);
  rerender();
}

function architectureExplorer() {
  const review = scope.length ? data.review(scope) : data.architecture;
  if (picked && !review.components.some((c) => c.name === picked)) picked = null;
  const c = review.components.find((c) => c.name === picked);
  const shown = review.edges.filter((e) => !picked || e.from === picked || e.to === picked);
  const copies = review.hidden.filter((p) => !picked || p.a === picked || p.b === picked);
  const hidden = review.components.filter((c) => hiddenParts.has(c.name));
  const options = el("datalist", { id: "parts" }, ...[...data.architecture.components.map((c) => c.name), ...data.measured.map((f) => f.path)].map((value) => el("option", { value })));
  const search = el("input", { type: "search", placeholder: "Find a component or file", "aria-label": "Find a component or file", onchange: (e) => { if (e.target.value === "(root)" || data.architecture.components.some((c) => c.name === e.target.value) || isFile(e.target.value)) locate(e.target.value); } });
  search.setAttribute("list", "parts");
  const utility = c && !scope.length && utilities().has(picked);
  return [
    el("nav", { "aria-label": "Position in the architecture" }, ...["Whole system", ...scope].flatMap((name, i) => [i ? " / " : "", button(name, () => { scope = scope.slice(0, i); picked = null; rerender(); }, "link")])),
    search, options,
    el("p", { className: "intro", textContent: "Arrows point from a component to what it uses. Red: part of a cycle. Dashed: the same code was copied into both. Select a component for its details, or double-click it to look inside. Drag it, or use the arrow keys, to rearrange the diagram; the report uses the same arrangement." }),
    diagram(review),
    hidden.length ? el("p", {}, `Hidden: ${hidden.map((c) => c.name).join(", ")} `, button("Show all", () => { hiddenParts.clear(); rerender(); })) : null,
    c ? el("section", { className: "panel" }, el("h3", { textContent: c.name }),
      el("p", { textContent: `${c.files} files, ${c.loc} lines. Used by ${c.usedBy.length}, uses ${c.uses.length}.` }),
      button(isFile(c.name) ? "Open code" : "Look inside", () => enter(c.name)), " ", button("Hide", () => { hiddenParts.add(c.name); picked = null; rerender(); }), " ",
      scope.length ? null : button(utility ? "Remove utility label" : "Label as utility", () => {
        const set = utilities();
        utility ? set.delete(c.name) : set.add(c.name);
        storage.set(`utilities:${data.repo}`, [...set]);
        data.architecture = data.review([], set);
        rerender();
      }), " ", button("Clear selection", () => { picked = null; rerender(); }),
      scope.length ? null : el("p", { className: "intro", textContent: "A utility is meant to be used everywhere, so it does not count in the coupling rating." })) : null,
    el("h3", { textContent: picked ? "Its dependencies" : "All dependencies" }),
    shown.length ? table(["From", "To", "Imports"], shown.map((e) => [e.from, e.to, el("details", {}, el("summary", { textContent: e.imports.length }), importList(e.imports))])) : el("p", { textContent: "None detected." }),
    copies.length ? el("h3", { textContent: "Copied code between components" }) : null,
    copies.length ? table(["Between", "And", "Copied lines"], copies.slice(0, 30).map((p) => [p.a, p.b, el("details", {}, el("summary", { textContent: p.lines }),
      ...p.blocks.slice(0, 10).map((b) => el("div", {}, fileLink(b.a.file, b.a.from), " and ", fileLink(b.b.file, b.b.from))))])) : null,
  ].filter(Boolean);
}

function architecture() {
  const review = data.architecture, found = structural();
  return [
    el("p", {}, el("strong", { textContent: `Architecture quality: ${stars(review.overall)}` }), " This is the architecture as it is built, read from the code, not the one that was planned."),
    review.score ? el("p", { className: "intro", textContent: scoring(review.score) }) : null,
    table(["Property", "Rating", "Value", "Findings"], review.properties.map((p) => [el("span", { title: p.about }, p.name, el("br"), el("span", { className: "intro", textContent: p.about })), stars(p.stars),
      p.stars === null ? "-" : `${p.value} ${p.unit}`, found.filter((f) => f.area === p.key).length || "-"])),
    el("p", { className: "intro", textContent: `Based on ${review.imports} local imports in ${review.jsFiles} JavaScript, TypeScript, Vue, Svelte, Astro, Java, Kotlin, Python, PHP (with Blade and Twig), Go and Rust files, out of ${review.files} code files.`
      + (review.unresolved ? ` ${review.unresolved} JavaScript/TypeScript imports could not be followed, so some dependencies are missing.` : "")
      + " Not visible: use of a class in the same Java package, imports between workspace packages, classes chosen while the program runs, APIs and shared databases. Ratings use Assayline's own thresholds, not an industry benchmark." }),
    el("h2", { textContent: "Architecture explorer" }),
    ...architectureExplorer(),
    el("h2", { textContent: `Architecture findings (${found.length})` }),
    review.findings.length ? el("ul", { className: "findings" }, ...review.findings.map(findingItem)) : el("p", { textContent: review.imports ? "No findings from the current rules." : "Not assessed." }),
    el("h2", { textContent: "For the reviewer to assess" }),
    el("p", { textContent: "Source code alone does not show these: whether components match business capabilities, how data is owned and shared, integration with other systems, scalability and recovery, deployment, and the reasons behind past design decisions." }),
  ];
}

function security() {
  const GROUPS = { severity: "Severity", type: "Type", component: "Component", file: "File", status: "Status", activity: "Activity" };
  const known = new Set(previous?.keys ?? []);
  const groupOf = { severity: (f) => LABEL[f.severity], type: (f) => (f.kind === "error" ? "Syntax error" : f.title), component: (f) => data.component(f.file), file: (f) => f.file, status: (f) => STATUS[statusOf(f)],
    activity: (f) => (!previous?.keys ? "First scan" : known.has(keyOf(f)) ? "Known from the previous scan" : "New since the previous scan") };
  const by = GROUPS[storage.get("group", "severity")] ? storage.get("group", "severity") : "severity";
  const box = el("div", {}), open = active();
  const fill = (text) => {
    const shown = data.findings.filter((f) => (f.file + " " + f.title + " " + data.component(f.file)).toLowerCase().includes(text.toLowerCase()));
    const groups = [...Map.groupBy(shown, groupOf[by])];
    if (by !== "severity") groups.sort((a, b) => b[1].length - a[1].length);
    box.replaceChildren(...groups.map(([name, list], i) => el("details", { open: groups.length < 5 || i === 0 },
      el("summary", {}, el("strong", { textContent: name }), ` (${list.length})`, ...(by === "severity" ? [] : ORDER.map((s) => { const n = list.filter((f) => f.severity === s).length; return n ? el("span", { className: `badge count ${s}`, textContent: `${LABEL[s]} ${n}` }) : null; }).filter(Boolean))),
      el("ul", { className: "findings" }, ...list.map(findingItem)))));
    if (!shown.length) box.append(el("p", { textContent: "No findings from the current rules. This does not guarantee the code is secure." }));
  };
  fill(query);
  return [el("div", {}, el("input", { type: "search", value: query, placeholder: "Filter by file, component or type", "aria-label": "Filter findings", oninput: (e) => { query = e.target.value; fill(query); } }),
    el("p", {}, "Group by ", choice("Group findings by", GROUPS, by, (v) => { storage.set("group", v); rerender(); }))),
  el("p", { textContent: `${open.filter((f) => f.kind !== "error").length} open findings and ${open.filter((f) => f.kind === "error").length} syntax errors. ${data.findings.length - open.length} are marked as risk accepted or false positive; they stay in the list and in the report. Findings are potential weaknesses until someone confirms them.` }), box];
}

function dependencies() {
  const RISKS = { vulnerability: "Vulnerability", freshness: "Freshness", stability: "Stability", license: "License" };
  const TONE = { critical: "Critical", high: "High", medium: "Medium", ok: "No risk" };
  const list = deps.list.map((p) => ({ ...p, risks: risks(p) }));
  const rank = (p) => Math.min(...Object.values(p.risks).map((r) => (ORDER.includes(r) ? ORDER.indexOf(r) : 9)));
  const cell = (p, key, note) => el("span", {}, el("span", { className: `badge ${p.risks[key] ?? ""}`, textContent: p.risks[key] ? TONE[p.risks[key]] : "Unknown" }), note ? el("span", { className: "intro", textContent: ` ${note}` }) : null);
  return [
    deps.error ? el("p", { className: "warn", textContent: deps.error }) : null,
    el("div", { className: "cards" }, el("div", { className: "card" }, el("b", { textContent: list.length }), "Libraries"), ...Object.entries(RISKS).map(([key, name]) => {
      const hit = list.filter((p) => (p.direct || key === "vulnerability") && ORDER.includes(p.risks[key]));
      return el("div", { className: `card ${worst(hit.map((p) => p.risks[key])) ?? "ok"}` }, el("b", { textContent: deps.error && key === "vulnerability" ? "-" : hit.length }), `${name} risk`);
    })),
    el("p", { className: "intro", textContent: "Freshness: one or more major versions behind. Stability: a 0.x or pre-release version, or a PHP package that its author abandoned. License: copyleft or missing; have a legal expert check these. Freshness is read for direct npm packages only, the license also for packages in composer.lock. Release dates and community activity are not checked." }),
    deps.omitted ? el("p", { className: "warn", textContent: `${deps.omitted} packages were not checked (limit 5000).` }) : null,
    list.length ? table(["Package", "Vulnerability", "Freshness", "Stability", "License"], list.filter((p) => p.direct || p.vulns.length).sort((a, b) => rank(a) - rank(b) || b.vulns.length - a.vulns.length).map((p) => [
      el("span", {}, el("strong", { textContent: p.name }), ` ${p.version}${p.direct ? "" : " (transitive)"}`),
      p.vulns.length ? el("details", {}, el("summary", {}, cell(p, "vulnerability", `(${p.vulns.length})`)), el("ul", {}, ...p.vulns.slice(0, 10).map((v) => el("li", {},
        el("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`, target: "_blank", rel: "noreferrer", textContent: v.id }), ` ${v.level ?? ""} ${v.summary ?? ""}`)),
      p.vulns.length > 10 ? el("li", { textContent: `+${p.vulns.length - 10} more` }) : null)) : deps.error ? "Not checked" : cell(p, "vulnerability"),
      cell(p, "freshness", p.latest ? `latest ${p.latest}` : ""), cell(p, "stability"), cell(p, "license", p.license ?? ""),
    ])) : el("p", { textContent: "No library versions found. Supported: package.json with npm, pnpm, yarn or bun lockfiles; requirements.txt with pinned versions, poetry.lock and uv.lock; pom.xml with explicit versions; composer.json and composer.lock; go.mod; Cargo.toml and Cargo.lock. The binary bun.lockb is not read." }),
    el("p", { className: "intro", textContent: "Sources: OSV (vulnerabilities) and the npm registry (latest version, license). Package names and versions are sent to both. Without a lockfile, the lowest version in the range is assumed." }),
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
    button("← Back", () => history.back(), "link"),
    el("h2", { textContent: file }),
    el("p", { textContent: `${live.length} active findings, ${dup.size} duplicated lines, ${units.length} units to refactor.` }),
    el("div", { className: "code", tabIndex: 0 }, ...rows),
    found.length ? el("ul", { className: "findings" }, ...found.map(findingItem)) : null);
}

function explorer() {
  return [el("div", { className: "explorer" }, tree(), openFile && data.texts[openFile] !== undefined ? source(openFile) : treemap(openCode))];
}

const CLASSES = ["Confidential", "Internal", "Public"];
const reportFields = () => ({ version: "0.1", classification: CLASSES[0], author: "", ...storage.get(`report:${data.repo}`, {}) });

// Turns a page fragment into a plain document: no controls, everything unfolded.
function freeze(root) {
  root.querySelectorAll(".toggle, .hint, .tip, .remove, datalist, input, nav").forEach((n) => n.remove());
  root.querySelectorAll("select").forEach((n) => n.replaceWith(n.selectedOptions[0]?.textContent ?? ""));
  root.querySelectorAll("button").forEach((n) => {
    if (!n.matches(".link, .tile, .tile-link")) return n.remove();
    const plain = el(n.matches(".tile-link") ? "div" : "span", { className: n.className.replace(/\blink\b/, "") }, ...n.childNodes);
    plain.style.cssText = n.style.cssText;
    n.replaceWith(plain);
  });
  root.querySelectorAll("details").forEach((n) => { n.open = true; });
  root.querySelectorAll("[tabindex]").forEach((n) => n.removeAttribute("tabindex"));
  return root;
}

// one block per type of finding, because hundreds of separate entries cannot be read on paper
function findingTypes(list) {
  const groups = [...Map.groupBy(list, (f) => (f.kind === "error" ? "Syntax error" : f.title))]
    .sort((a, b) => ORDER.indexOf(a[1][0].severity) - ORDER.indexOf(b[1][0].severity) || b[1].length - a[1].length);
  return groups.map(([title, items]) => {
    const { how } = advice(title), weakness = cwe(title), MAX = 15;
    return el("section", { className: "type" }, el("h3", {}, el("span", { className: `badge ${items[0].severity}`, textContent: LABEL[items[0].severity] }), ` ${title} (${items.length})${weakness ? `, CWE-${weakness}` : ""}`),
      el("p", { textContent: how }),
      el("ul", { className: "places" }, ...items.slice(0, MAX).map((f) => el("li", { textContent: `${f.file}:${f.line}${statusOf(f) === "raw" ? "" : ` (${STATUS[statusOf(f)]})`}` })), items.length > MAX ? el("li", { textContent: `and ${items.length - MAX} more` }) : null));
  });
}

function staticMap() {
  const W = 1000, H = 420, box = el("div", { className: "map" });
  box.append(...layout(children(data.files, active(), ""), 0, 0, W, H).map(({ node, x, y, w, h }) => {
    const tile = el("span", { className: `tile ${node.worst ?? "ok"}`, textContent: w > 60 && h > 22 ? node.name + (node.isFolder ? "/" : "") : "" });
    Object.assign(tile.style, { left: `${(100 * x) / W}%`, top: `${(100 * y) / H}%`, width: `${(100 * w) / W}%`, height: `${(100 * h) / H}%` });
    return tile;
  }));
  return box;
}

function reportDocument() {
  const fields = reportFields(), review = data.architecture, open = active();
  const accepted = data.findings.length - open.length + review.findings.length - structural().length;
  // the document always shows the whole system, whatever is selected on the pages
  const before = [picked, scope, pickedFile, new Set(hiddenParts), allLinks];
  [picked, scope, pickedFile, allLinks] = [null, [], null, false];
  hiddenParts.clear();
  const chapter = (name, ...nodes) => el("section", { className: "chapter" }, el("h2", { className: "page", textContent: name }), ...nodes.flat().filter(Boolean));
  // each file appears once, so that eight copies of one block do not fill the chapter
  const seen = new Set();
  const copies = data.blocks.filter((b) => { const fresh = !seen.has(b.a.file) && !seen.has(b.b.file); if (fresh) seen.add(b.a.file).add(b.b.file); return fresh; }).slice(0, 6);
  const libs = deps.list.map((p) => ({ ...p, risks: risks(p) })), risky = libs.filter((p) => p.risks.vulnerability === "critical" || p.risks.vulnerability === "high");
  const share = (key) => libs.filter((p) => (p.direct || key === "vulnerability") && ORDER.includes(p.risks[key])).length;
  const action = (p) => {
    if (p.tab !== "dependencies") return advice(p.title).how;
    const found = libs.find((l) => p.title === `Vulnerable package: ${l.name} ${l.version}`);
    return found?.latest && found.latest !== found.version ? `Update to a version without known vulnerabilities (latest: ${found.latest}).` : found?.direct ? "No newer version is known. Replace the package or record why the risk is accepted." : "Update the direct package that brings it in.";
  };
  const doc = el("article", { className: "report" },
    el("header", { className: "cover" }, el("h1", { textContent: `Code architecture review: ${data.repo}` }),
      el("dl", {}, ...[["Classification", fields.classification], ["Version", fields.version], ["Date", dayOf(data.scan)], ["Prepared by", fields.author || "[to be completed]"], ["Scope", `${data.files.length} code files, scanned ${timeOf(data.scan)}`]]
        .flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })])),
      el("p", { textContent: `Draft from an automated scan. A responsible reviewer must confirm the findings before this report is shared. ${$("status").textContent.replace(/^Done: /, "Coverage: ")}` })),
    chapter("Summary", overview().slice(0, -2),
      el("h2", { textContent: "Recommended actions" }), table(["Priority", "Action", "Owner", "Deadline"], topPriorities().map((p) => [el("span", { className: `badge ${p.severity}`, textContent: LABEL[p.severity] }),
        el("span", {}, el("strong", { textContent: p.title }), el("br"), action(p)), ...[0, 1].map(() => el("span", { className: "todo", textContent: "[to be completed]" }))])), el("h2", { textContent: "Code map" }), el("p", { textContent: "Size shows lines of code; color shows the most severe security finding. Green means no findings." }), staticMap()),
    chapter("Architecture",
      el("p", {}, el("strong", { textContent: `Architecture quality: ${stars(review.overall)}. ` }), scoring(review.score)),
      table(["Property", "Rating", "Value"], review.properties.map((p) => [p.name, stars(p.stars), p.stars === null ? "-" : `${p.value} ${p.unit}`])),
      el("h2", { textContent: "Component diagram" }), el("p", { textContent: "Arrows point from a component to what it uses. Red: part of a cycle. Dashed: the same code was copied into both." }), diagram(review),
      el("h2", { textContent: "Main dependencies" }), table(["From", "To", "Imports"], review.edges.slice(0, 25).map((e) => [e.from, e.to, e.imports.length])), some(review.edges, 25, "dependencies"),
      el("h2", { textContent: `Architecture findings (${structural().length} open)` }),
      review.findings.map((f) => el("section", { className: "type" }, el("h3", {}, el("span", { className: `badge ${f.severity}`, textContent: LABEL[f.severity] }), ` ${f.title}${statusOf(f) === "raw" ? "" : ` (${STATUS[statusOf(f)]})`}`),
        el("p", { textContent: f.snippet }), el("p", { textContent: `Recommendation: ${advice(f.title).how}` }),
        f.evidence.length ? el("ul", { className: "places" }, ...f.evidence.slice(0, 8).map((d) => el("li", { textContent: `${d.from}:${d.line} imports ${d.to}` })), f.evidence.length > 8 ? el("li", { textContent: `and ${f.evidence.length - 8} more` }) : null) : null))),
    chapter("Maintainability",
      el("p", {}, el("strong", { textContent: `Maintainability: ${stars(data.overall)}. ` }), scoring(data.score)),
      table(["Property", "Rating", "Value"], data.ratings.map((r) => [r.name, stars(r.stars), `${r.value} ${r.unit}`])),
      data.dependencies.length ? [el("h2", { textContent: "Module coupling" }), el("p", { textContent: `Each dot is a file and each line is an import. A larger dot is imported by more files. Orange: imported by more than ${LIMIT.fanIn} files.` }), ...web()] : null,
      el("h2", { textContent: "Refactoring candidates" }), some(data.candidates, 20, "functions"),
      table(["Function", "Lines", "McCabe", "Parameters", "Location"], data.candidates.slice(0, 20).map((f) => [f.name, f.lines, f.complexity, f.params, `${f.file}:${f.line}`])),
      el("h2", { textContent: "Largest duplicated blocks" }), el("p", { className: "intro", textContent: `${data.blocks.length} blocks in total. The largest ones in different files are shown.` }),
      copies.map((b) => el("section", { className: "type" }, el("h3", { textContent: `${b.lines} identical lines` }),
        el("div", { className: "pair" }, ...[b.a, b.b].map((s) => el("div", {}, el("p", { textContent: `${s.file}:${s.from}` }), excerpt(s.file, s.from, s.to, 12))))))),
    chapter("Security", el("p", { textContent: "Findings are potential weaknesses until a reviewer confirms them." }), findingTypes(data.findings)),
    chapter("Open source health", deps.error ? el("p", { className: "warn", textContent: deps.error }) : null,
      libs.length ? [table(["Risk", "Packages"], [["Known vulnerability", share("vulnerability")], ["Freshness: one or more major versions behind", share("freshness")], ["Stability: 0.x or pre-release", share("stability")], ["License: copyleft or missing, needs a legal check", share("license")]]),
        el("p", { textContent: `${libs.length + deps.omitted} packages in total. Freshness, stability and license count direct packages; freshness and license are known for npm only.${deps.omitted ? ` ${deps.omitted} packages were not checked.` : ""}` }),
        el("h2", { textContent: `Critical and high vulnerabilities (${risky.length} packages)` }),
        table(["Package", "Severity", "Vulnerabilities", "Latest"], risky.sort((a, b) => ORDER.indexOf(a.risks.vulnerability) - ORDER.indexOf(b.risks.vulnerability) || b.vulns.length - a.vulns.length).map((p) => [`${p.name} ${p.version}${p.direct ? "" : " (transitive)"}`,
          el("span", { className: `badge ${p.risks.vulnerability}`, textContent: LABEL[p.risks.vulnerability] }), p.vulns.slice(0, 3).map((v) => v.id).join(", ") + (p.vulns.length > 3 ? ` and ${p.vulns.length - 3} more` : ""), p.latest ?? "-"]))]
        : el("p", { textContent: "No library versions found." })),
    pastScans().length > 1 ? chapter("Trends", el("p", { textContent: "Ratings run from 0.5 to 5.5 stars. The dashed line is the target." }), el("div", { className: "trends" }, ...["Maintainability", "Architecture", ...COUNTS].map(trendChart))) : null,
    chapter("Method and limits",
      el("p", { textContent: "The ratings use Assayline's own thresholds and are not an industry benchmark. Security findings come from pattern rules, so both missed weaknesses and false positives are possible." }),
      el("p", { textContent: `Architecture is based on ${review.imports} local imports in ${review.jsFiles} files.${review.unresolved ? ` ${review.unresolved} imports could not be followed.` : ""} Not visible: use of a class in the same Java package, imports between workspace packages, classes chosen while the program runs, APIs and shared databases. Function metrics cover JavaScript, TypeScript, PHP, Go and Rust, including the scripts in Vue, Svelte and Astro files.` }),
      el("p", { textContent: `${accepted} findings are marked as risk accepted or false positive. They are listed in this report with that status and do not count as open.` }),
      el("p", { textContent: "Not assessed: business capabilities, data ownership, integration with other systems, scalability and recovery, deployment, and the reasons behind design decisions." })));
  [picked, scope, pickedFile] = before;
  allLinks = before[4];
  before[3].forEach((n) => hiddenParts.add(n));
  return freeze(doc);
}

const footer = (classification) => `@page { @bottom-left { content: "${CLASSES.includes(classification) ? classification : CLASSES[0]}"; font: 9pt sans-serif; } @bottom-right { content: counter(page) " / " counter(pages); font: 9pt sans-serif; } }`;
function report() {
  const fields = reportFields(), doc = reportDocument();
  const change = (key) => (value) => { storage.set(`report:${data.repo}`, { ...reportFields(), [key]: value }); rerender(); };
  const text = (key, name) => el("label", {}, `${name} `, el("input", { type: "text", value: fields[key], onchange: (e) => change(key)(e.target.value) }));
  const name = `architecture-review-${data.repo.replace(/[^\w.-]+/g, "-")}-v${fields.version.replace(/[^\w.-]+/g, "-")}`;
  return [
    el("div", { className: "controls" }, el("p", { textContent: "This is the complete report as it will be saved. Fill in the details, then download it or save it as PDF from the print window." }),
      el("p", { className: "fields" }, text("version", "Version"), text("author", "Prepared by"), el("label", {}, "Classification ", choice("Classification", Object.fromEntries(CLASSES.map((k) => [k, k])), fields.classification, change("classification")))),
      button("Print or save as PDF", () => { const title = document.title; document.title = name; window.addEventListener("afterprint", () => { document.title = title; }, { once: true }); window.print(); }), " ",
      button("Download as HTML", () => {
        const page = document.implementation.createHTMLDocument(name);
        page.documentElement.lang = "en";
        const meta = page.createElement("meta");
        meta.setAttribute("charset", "utf-8");
        page.head.prepend(meta);
        for (const css of [document.querySelector("style").textContent, footer(fields.classification)]) page.head.append(Object.assign(page.createElement("style"), { textContent: css }));
        page.body.append(page.importNode(doc, true));
        const link = el("a", { href: URL.createObjectURL(new Blob([`<!doctype html>\n${page.documentElement.outerHTML}`], { type: "text/html" })), download: `${name}.html` });
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
      })),
    el("style", { textContent: footer(fields.classification) }), doc];
}

function render() {
  const SECTIONS = { overview: "System", architecture: "Quality aspects", explorer: "Code", report: "Deliverable" };
  $("result").className = "system";
  $("tabs").replaceChildren(el("strong", { textContent: data.repo }), ...Object.entries(TABS).map(([key, name]) => {
    const b = button(name, () => go(key), key === tab ? "current" : "");
    b.setAttribute("aria-pressed", key === tab);
    return SECTIONS[key] ? [el("span", { className: "menu-head", textContent: SECTIONS[key] }), b] : [b];
  }).flat());
  const views = { overview, trends, maintainability, architecture, security, dependencies, explorer, report };
  const keys = Object.keys(TABS), next = keys[keys.indexOf(tab) + 1];
  $("view").replaceChildren(el("h2", { className: "page", textContent: TABS[tab] }), ...views[tab]().filter(Boolean), next ? el("p", { className: "next" }, button(`Next: ${TABS[next]} →`, () => go(next))) : "");
  if (tab === "explorer" && focusLine) $(`L${focusLine}`)?.scrollIntoView({ block: "center" });
}

const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");

// Website mode: the check runs in a server function, because browsers may not read other sites.
async function checkSite(input) {
  $("go").disabled = $("pick").disabled = true;
  $("result").hidden = $("return").hidden = true;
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
    finish(Date.now(), site.host);
  } catch (err) {
    console.error(err);
    showPage(true);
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
  $("result").className = "";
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
  const before = [data, deps, previous];
  $("go").disabled = $("pick").disabled = true;
  $("status").textContent = "Reading the file list...";
  $("result").hidden = $("return").hidden = true;
  try {
    data = await scan((done, total) => { $("status").textContent = `Scanning ${done} of ${total} files...`; });
    $("status").textContent = "Checking dependencies...";
    deps = await checkDependencies(data.manifests);
    data.architecture = data.review([], utilities());
    data.scan = Date.now();
    data.scanned = new Date().toLocaleString();
    previous = storage.get(`last:${data.repo}`, null);
    // ratings from older rules cannot be compared with the current ones
    if (previous && previous.rules !== RATING_RULES) Object.assign(previous, { overall: null, architectureStars: null });
    // a scan that missed many files gives other ratings without any change in the code
    const partial = !!data.truncated || data.skipped > 0.05 * data.files.length;
    storage.set(`history:${data.repo}`, record(pastScans(), { at: data.scan, rules: RATING_RULES, partial, values: measures() }));
    storage.set(`last:${data.repo}`, { rules: RATING_RULES, overall: data.overall, loc: data.ratings[0].value, open: measures()["Open security findings"], architecture: structural().length, architectureStars: data.architecture.overall, keys: data.findings.map(keyOf),
      files: Object.fromEntries(data.files.map((f) => [f.path, f.lines])) });
    tab = "overview";
    mapFolder = ""; openFile = null; focusLine = null; picked = null; detail = null; pickedFile = null; allLinks = false; scope = []; query = ""; hiddenParts.clear(); closed.clear(); 
    $("status").textContent = `Done: ${data.files.length} code files analyzed.`
      + (data.skipped ? ` ${data.skipped} ${data.skipped === 1 ? "file" : "files"} skipped (too large, over the 1500-file limit, or failed to download).` : "")
      + (data.libraries.length ? ` ${data.libraries.length} third-party files are checked for security but left out of the ratings.` : "")
      + (data.truncated ? " GitHub truncated the file list, so results are incomplete." : "");
    finish(data.scan, data.repo);
    render();
  } catch (err) {
    console.error(err);
    [data, deps, previous] = before; // a failed scan keeps the earlier result
    showPage(true);
    $("status").textContent = err.message;
  }
  $("go").disabled = $("pick").disabled = false;
}

$("form").onsubmit = (e) => {
  e.preventDefault();
  if ($("go").disabled) return; // one scan at a time, also from the examples
  const input = $("url").value.trim();
  if (isRepo(input)) run((progress) => scanRepo(input, progress));
  else checkSite(input);
};
const EXAMPLES = [
  ["React", "alan2207/bulletproof-react", "TypeScript, Vite and Next.js"],
  ["Next.js", "vercel/nextjs-subscription-payments", "with Supabase and Stripe"],
  ["Vue", "gothinkster/vue-realworld-example-app", "small app"],
  ["Laravel", "laravelio/laravel.io", "PHP with Blade and Livewire"],
  ["Symfony", "symfony/demo", "PHP with Twig"],
  ["Go", "gin-gonic/gin", "web framework"],
  ["Rust", "BurntSushi/ripgrep", "command-line tool"],
  ["Vulnerable on purpose", "juice-shop/juice-shop", "TypeScript"],
  ["Vulnerable on purpose", "WebGoat/WebGoat", "Java; function metrics cover its JavaScript only"],
  ["Vulnerable on purpose", "raesene/bWAPP", "PHP"],
];
$("examples").append(...EXAMPLES.map(([stack, repo, note]) => el("li", {}, el("b", { textContent: stack }), button(repo, () => {
  $("url").value = `https://github.com/${repo}`;
  $("form").requestSubmit();
}, "link"), el("span", { textContent: note }))));
$("pick").onclick = () => $("folder").click();
$("folder").onchange = async (e) => {
  const files = [...e.target.files];
  e.target.value = "";
  if (files.length) await run((progress) => scanFolder(files, progress));
};
window.onresize = () => data && !$("result").hidden && document.querySelector(".map") && render();
