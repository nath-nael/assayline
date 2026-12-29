// Lockfiles: each reader returns { all: [[name, version]], direct(name, range, folder) => version | undefined }
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const splitSpec = (spec) => { const at = spec.lastIndexOf("@"); return at > 0 ? [spec.slice(0, at), spec.slice(at + 1)] : [spec, ""]; };
const plain = (version) => version?.replace(/\(.*$/, "").replace(/_.*$/, "");

function npm(text) {
  const lock = json(text), locked = lock?.packages ?? {}, all = [];
  for (const [key, info] of Object.entries(locked)) if (key.includes("node_modules/")) all.push([key.split("node_modules/").pop(), info.version]);
  const walk = (deps) => Object.entries(deps ?? {}).forEach(([name, info]) => { all.push([name, info.version]); walk(info.dependencies); });
  if (!lock?.packages) walk(lock?.dependencies);
  return { all, direct: (name, range, folder) => (locked[`${folder}node_modules/${name}`] ?? locked[`node_modules/${name}`] ?? lock?.dependencies?.[name])?.version };
}

function pnpm(text) {
  const all = [], direct = new Map();
  let section = "", importer = ".", name = null;
  for (const row of text.split("\n")) {
    const top = row.match(/^(\w+):/);
    if (top) { section = top[1]; importer = "."; name = null; }
    if (section === "packages" || section === "snapshots") {
      // 9: name@1.2.3:   6: /name@1.2.3(peer):   5: /name/1.2.3:
      const m = row.match(/^ {2}'?\/?((?:@[^/@']+\/)?[^/@'(:]+)[@/](\d[^:'(]*)[^:]*'?:/);
      if (m) all.push([m[1], plain(m[2])]);
      continue;
    }
    if (section === "importers") { const m = row.match(/^ {2}'?([^\s':][^':]*)'?:\s*$/); if (m) { importer = m[1]; continue; } }
    const entry = row.match(/^ +'?((?:@[^/']+\/)?[^\s':]+)'?:\s*(.*)$/);
    if (!entry) continue;
    if (entry[1] === "version" && name) { direct.set(`${importer}|${name}`, plain(entry[2].replace(/'/g, ""))); name = null; }
    else if (entry[2] === "") name = entry[1];
    else if (/^\d/.test(entry[2]) && /ependencies$/.test(section)) direct.set(`.|${entry[1]}`, plain(entry[2]));
  }
  return { all, direct: (name_, range, folder) => direct.get(`${folder.replace(/\/$/, "") || "."}|${name_}`) };
}

function yarn(text) {
  const all = [], specs = new Map();
  let names = [];
  for (const row of text.split("\n")) {
    if (/^\S.*:\s*$/.test(row) && !row.startsWith("#")) names = row.trim().replace(/:$/, "").split(",").map((s) => s.trim().replace(/^"|"$/g, "")).flatMap((s) => s.split(", "));
    const version = row.match(/^ {2}version:? "?([^"\s]+)"?/)?.[1];
    if (!version || !names.length) continue;
    for (const spec of names) specs.set(spec.replace("@npm:", "@"), version);
    if (!version.startsWith("0.0.0-use")) all.push([splitSpec(names[0])[0].replace(/@npm:.*$/, "").replace(/@$/, ""), version]);
    names = [];
  }
  return { all, direct: (name, range) => specs.get(`${name}@${range.replace(/^npm:/, "")}`) };
}

function bun(text) {
  // JSON with trailing commas
  const locked = json(text.replace(/("(?:\\.|[^"\\])*")|,(\s*[}\]])/g, (_, string, end) => string ?? end))?.packages ?? {};
  const read = (entry) => (Array.isArray(entry) ? splitSpec(entry[0]) : ["", ""]);
  return { all: Object.values(locked).map(read), direct: (name) => read(locked[name])[1] || undefined };
}

const READERS = { "package-lock.json": npm, "pnpm-lock.yaml": pnpm, "yarn.lock": yarn, "bun.lock": bun };
export const LOCKFILES = Object.keys(READERS);

// [[package]] tables of Cargo.lock, poetry.lock and uv.lock
export const tomlPackages = (text) => text.split(/^\[\[package\]\]/m).slice(1).map((block) => ({
  name: block.match(/^name = "([^"]+)"/m)?.[1], version: block.match(/^version = "([^"]+)"/m)?.[1], source: block.match(/^source = (.+)$/m)?.[1] ?? "" }));

export function readLocks(manifests) {
  const locks = [];
  for (const [path, text] of Object.entries(manifests)) {
    const file = path.split("/").pop();
    if (READERS[file]) locks.push({ path, folder: path.slice(0, -file.length), ...READERS[file](text) });
  }
  // the nearest lockfile above a package.json applies, so the deepest folder comes first
  return locks.sort((a, b) => b.folder.length - a.folder.length);
}
