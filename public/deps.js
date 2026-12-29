// Open source health: versions from the manifests, vulnerabilities from OSV, latest version and license from npm.
import { readLocks, tomlPackages } from "./locks.js";

const MAX_PACKAGES = 5000;
const BATCH = 1000; // the most OSV accepts in one request
const MAX_LOOKUPS = 200;
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const folderOf = (path) => path.slice(0, path.lastIndexOf("/") + 1);

// [name, version] of every dependency table in a Cargo.toml
function cargoDependencies(text) {
  const out = [];
  let inside = false;
  for (const row of text.split("\n")) {
    const head = row.match(/^\s*\[+([^\]]+)\]+/);
    if (head) {
      const own = head[1].match(/dependencies\.([\w-]+)$/);
      if (own) out.push([own[1], undefined]);
      inside = /dependencies$/.test(head[1]);
      continue;
    }
    const m = inside && row.match(/^\s*([\w-]+)\s*=\s*(.*)/);
    if (m && !/\bpath\s*=/.test(m[2])) out.push([m[2].match(/package\s*=\s*"([^"]+)"/)?.[1] ?? m[1], m[2].match(/^"[\^~=]?\s*(\d[\d.]*)|version\s*=\s*"[\^~=]?\s*(\d[\d.]*)/)?.slice(1).find(Boolean)]);
  }
  return out;
}

export function packages(manifests) {
  const found = new Map();
  const add = (ecosystem, name, version, direct, source, more) => {
    if (!name || !/^\d/.test(version ?? "")) return;
    const key = `${ecosystem}:${name}@${version}`;
    const old = found.get(key);
    found.set(key, { ecosystem, name, version, direct: direct || !!old?.direct, source: old?.source ?? source, ...more });
  };
  const locks = readLocks(manifests);
  for (const lock of locks) for (const [name, version] of lock.all) add("npm", name, version, false, lock.path);
  for (const [path, text] of Object.entries(manifests)) {
    const near = (file) => { for (let f = folderOf(path); ; f = folderOf(f.slice(0, -1))) { if (manifests[f + file] !== undefined) return manifests[f + file]; if (!f) return null; } };
    if (path.endsWith("go.mod")) {
      for (const m of text.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w.-]+\/\S+|[\w-]+\.[\w.-]+)\s+v(\d\S*)([^\n]*)/gm)) if (!/=>/.test(m[0])) add("Go", m[1], m[2].replace(/\+incompatible$/, ""), !/\/\/\s*indirect/.test(m[3]), path);
    } else if (path.endsWith("Cargo.lock")) {
      const wanted = new Set(Object.entries(manifests).filter(([p]) => p.endsWith("Cargo.toml")).flatMap(([, t]) => cargoDependencies(t).map(([name]) => name)));
      for (const p of tomlPackages(text)) if (p.source.includes("registry+")) add("crates.io", p.name, p.version, wanted.has(p.name), path);
    } else if (path.endsWith("Cargo.toml")) {
      if (near("Cargo.lock") === null) for (const [name, version] of cargoDependencies(text)) add("crates.io", name, version && [...version.split("."), "0", "0"].slice(0, Math.max(3, version.split(".").length)).join("."), true, path);
    } else if (/(poetry|uv)\.lock$/.test(path)) {
      const project = manifests[folderOf(path) + "pyproject.toml"] ?? "";
      for (const p of tomlPackages(text)) if (!/virtual|editable/.test(p.source)) add("PyPI", p.name, p.version, new RegExp(`(^|["'\\s])${p.name?.replace(/[-_.]/g, "[-_.]")}(?![\\w-])`, "im").test(project), path);
    } else if (path.endsWith("composer.lock")) {
      const lock = json(text), own = json(manifests[folderOf(path) + "composer.json"] ?? ""), wanted = { ...own?.require, ...own?.["require-dev"] };
      for (const p of [...(lock?.packages ?? []), ...(lock?.["packages-dev"] ?? [])]) add("Packagist", p.name, p.version?.replace(/^v/, ""), !!wanted[p.name], path, { license: [p.license ?? []].flat().join(" OR ") || undefined, abandoned: !!p.abandoned });
    } else if (path.endsWith("composer.json")) {
      const pkg = json(text);
      // without a lockfile the lowest version allowed by the constraint is assumed; "php" and "ext-..." are not packages
      if (near("composer.lock") === null) for (const [name, range] of Object.entries({ ...pkg?.require, ...pkg?.["require-dev"] })) {
        const version = String(range).match(/^[\^~>=v ]*(\d+(?:\.\d+)*(?:-\w+)?)/)?.[1];
        if (name.includes("/") && version) add("Packagist", name, /^\d+(\.\d+)?$/.test(version) ? [...version.split("."), "0"].join(".").replace(/^(\d+\.\d+)$/, "$1.0") : version, true, path);
      }
    } else if (path.endsWith("requirements.txt")) {
      for (const m of text.matchAll(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([\w.+!-]+)/gm)) add("PyPI", m[1], m[2], true, path);
    } else if (path.endsWith("pom.xml")) {
      // versions that come from a parent or a BOM are not in this file, so those packages cannot be checked
      const value = (xml, name) => xml.match(new RegExp(`<${name}>\\s*([^<]+?)\\s*</${name}>`))?.[1];
      for (const [, xml] of text.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
        const version = value(xml, "version")?.replace(/\$\{([\w.-]+)\}/, (_, name) => value(text, name.replaceAll(".", "\\.")) ?? "");
        add("Maven", `${value(xml, "groupId")}:${value(xml, "artifactId")}`, version, true, path);
      }
    } else if (path.endsWith("package.json")) {
      const pkg = json(text);
      const lock = locks.find((l) => path.startsWith(l.folder));
      for (const [name, range] of Object.entries({ ...pkg?.dependencies, ...pkg?.devDependencies })) {
        // without a lockfile the lowest version allowed by the range is assumed
        add("npm", name, lock?.direct(name, String(range), folderOf(path).slice(lock.folder.length)) ?? String(range).match(/^[\^~>=v ]*(\d[\w.+-]*)/)?.[1], true, path);
      }
    }
  }
  return [...found.values()].sort((a, b) => b.direct - a.direct);
}

async function pool(items, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: 16 }, async () => { for (let item; (item = queue.shift()); ) await task(item).catch(() => {}); }));
}

// Risk per category: "critical" | "high" | "medium" | "ok", or null when it is not known
export function risks(p) {
  const level = (name) => p.vulns.some((v) => v.level === name);
  const major = (v) => { const [a, b] = v.split("."); return a === "0" ? [0, Number(b)] : [Number(a), 0]; };
  const [now, latest] = [major(p.version), p.latest ? major(p.latest) : null];
  const behind = latest && (latest[0] - now[0] || (latest[0] === 0 ? latest[1] - now[1] : 0));
  return {
    vulnerability: level("CRITICAL") ? "critical" : level("HIGH") ? "high" : p.vulns.length ? "medium" : "ok",
    freshness: behind === null || Number.isNaN(behind) ? null : behind >= 3 ? "high" : behind >= 1 ? "medium" : "ok",
    stability: p.abandoned ? "high" : /^0\.|-(alpha|beta|rc|next|canary|dev|snapshot|m\d)/i.test(p.version) ? "medium" : "ok",
    license: !p.latest && !p.license ? null : !p.license || /unlicensed|see license/i.test(p.license) ? "medium" : /\bA?GPL/i.test(p.license) && !/\bOR\b/i.test(p.license) ? "high" : /LGPL|MPL|EPL/i.test(p.license) ? "medium" : "ok",
  };
}

export async function checkDependencies(manifests) {
  const all = packages(manifests);
  const list = all.slice(0, MAX_PACKAGES).map((p) => ({ ...p, vulns: [] }));
  if (!list.length) return { list, omitted: 0, error: null };
  let error = null;
  for (let start = 0; start < list.length && !error; start += BATCH) {
    const part = list.slice(start, start + BATCH);
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: part.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
    }).catch(() => null);
    if (res?.ok) (await res.json()).results.forEach((r, i) => { part[i].vulns = (r.vulns ?? []).map((v) => ({ id: v.id })); });
    else error = start ? "OSV stopped answering, so dependency vulnerabilities are INCOMPLETE." : "OSV is unreachable, so dependency vulnerabilities were NOT checked.";
  }

  // sorted first, so the detail lookups go to the rows shown at the top
  list.sort((a, b) => b.vulns.length - a.vulns.length || b.direct - a.direct || a.name.localeCompare(b.name));
  await pool(list.flatMap((p) => p.vulns).slice(0, MAX_LOOKUPS), async (vuln) => {
    const info = await (await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(vuln.id)}`)).json();
    vuln.summary = info.summary;
    vuln.level = info.database_specific?.severity;
  });
  await pool(list.filter((p) => p.direct && p.ecosystem === "npm").slice(0, MAX_LOOKUPS), async (p) => {
    const res = await fetch(`https://registry.npmjs.org/${p.name.replace("/", "%2F")}/latest`);
    if (!res.ok) return;
    const info = await res.json();
    p.latest = info.version;
    p.license = typeof info.license === "string" ? info.license : info.license?.type;
  });
  return { list, omitted: all.length - list.length, error };
}
