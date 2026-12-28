// Open source health: versions from the manifests, vulnerabilities from OSV, latest version and license from npm.
const MAX_PACKAGES = 1000;
const MAX_LOOKUPS = 60;
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const folderOf = (path) => path.slice(0, path.lastIndexOf("/") + 1);

export function packages(manifests) {
  const found = new Map();
  const add = (ecosystem, name, version, direct, source) => {
    if (!name || !/^\d/.test(version ?? "")) return;
    const key = `${ecosystem}:${name}@${version}`;
    const old = found.get(key);
    found.set(key, { ecosystem, name, version, direct: direct || !!old?.direct, source: old?.source ?? source });
  };
  for (const [path, text] of Object.entries(manifests)) {
    if (path.endsWith("requirements.txt")) {
      for (const m of text.matchAll(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([\w.+!-]+)/gm)) add("PyPI", m[1], m[2], true, path);
    } else if (path.endsWith("package.json")) {
      const pkg = json(text);
      const lock = json(manifests[folderOf(path) + "package-lock.json"] ?? "");
      const locked = lock?.packages ?? {};
      for (const [name, range] of Object.entries({ ...pkg?.dependencies, ...pkg?.devDependencies })) {
        // without a lockfile the lowest version allowed by the range is assumed
        add("npm", name, locked[`node_modules/${name}`]?.version ?? lock?.dependencies?.[name]?.version ?? range.match(/^[\^~>=v ]*(\d[\w.+-]*)/)?.[1], true, path);
      }
      for (const [key, info] of Object.entries(locked)) {
        if (key.includes("node_modules/")) add("npm", key.split("node_modules/").pop(), info.version, false, path);
      }
      const walk = (deps) => Object.entries(deps ?? {}).forEach(([name, info]) => { add("npm", name, info.version, false, path); walk(info.dependencies); });
      if (!lock?.packages) walk(lock?.dependencies);
    }
  }
  return [...found.values()].sort((a, b) => b.direct - a.direct);
}

async function pool(items, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: 6 }, async () => { for (let item; (item = queue.shift()); ) await task(item).catch(() => {}); }));
}

export async function checkDependencies(manifests) {
  const all = packages(manifests);
  const list = all.slice(0, MAX_PACKAGES).map((p) => ({ ...p, vulns: [] }));
  if (!list.length) return { list, omitted: 0, error: null };
  let error = null;
  const res = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ queries: list.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
  }).catch(() => null);
  if (res?.ok) (await res.json()).results.forEach((r, i) => { list[i].vulns = (r.vulns ?? []).map((v) => ({ id: v.id })); });
  else error = "OSV is unreachable, so dependency vulnerabilities were NOT checked.";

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
