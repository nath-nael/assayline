// Website check. Passive for any site; sensitive checks only after the requester proves ownership.
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import { createHash } from "node:crypto";
import zlib from "node:zlib";

const MAX_BODY = 1_500_000;
export const VERIFY_PATH = "/.well-known/assayline-verify.txt";

const private4 = new net.BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]]) private4.addSubnet(ip, bits);
const global6 = new net.BlockList();
global6.addSubnet("2000::", 3, "ipv6");
const special6 = new net.BlockList();
for (const [ip, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16]]) special6.addSubnet(ip, bits, "ipv6");

export const isPublicIp = (ip) => (net.isIPv4(ip) ? !private4.check(ip) : net.isIPv6(ip) && global6.check(ip, "ipv6") && !special6.check(ip, "ipv6"));

// runs at connect time, so a DNS answer cannot change between the check and the connection
function safeLookup(host, options, callback) {
  dns.lookup(host, { all: true }, (err, addresses) => {
    if (!err && !addresses.every((a) => isPublicIp(a.address))) err = new Error("That address points to a private network.");
    if (err) return callback(err);
    return options.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

export function parseTarget(input) {
  const url = new URL(/^https?:\/\//i.test(input) ? input : `https://${input}`);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (url.username || url.password || url.port || (net.isIP(host) && !isPublicIp(host)) || (!net.isIP(host) && !host.includes("."))) {
    throw new Error("Enter a public website address without credentials or a custom port.");
  }
  return url;
}

function once(url, { deadline, headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = (url.protocol === "https:" ? https : http).get(url, { lookup: safeLookup, agent: false,
      signal: AbortSignal.timeout(Math.max(1, Math.min(5000, deadline - Date.now()))),
      headers: { "user-agent": "Assayline-check/1.0", "accept-encoding": "gzip", ...headers } }, (res) => {
      const stream = res.headers["content-encoding"] === "gzip" ? res.pipe(zlib.createGunzip()) : res;
      const chunks = [];
      let size = 0;
      const done = () => resolve({ url: url.href, status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf-8") });
      stream.on("data", (chunk) => {
        chunks.push(chunk);
        if ((size += chunk.length) > MAX_BODY) { done(); req.destroy(); }
      });
      stream.on("end", done);
      stream.on("error", reject);
    });
    req.on("error", reject);
  });
}

export async function safeGet(input, options) {
  let url = parseTarget(String(input));
  for (let hop = 0; hop < 5; hop++) {
    const res = await once(url, options);
    if (res.status < 300 || res.status >= 400 || !res.headers.location) return res;
    const next = parseTarget(new URL(res.headers.location, url).href);
    // probes on a verified site must not wander off to another host
    if (options.sameHost && next.hostname !== url.hostname) return res;
    url = next;
  }
  throw new Error("Too many redirects.");
}

const SECRETS = [
  ["critical", "Private key exposed in a public script", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["critical", "AWS access key exposed in a public script", /\bAKIA[0-9A-Z]{16}\b/],
  ["critical", "Secret API key exposed in a public script", /\b(sk|rk)[-_](live|proj|ant)[-_][A-Za-z0-9_-]{16,}/],
  ["critical", "GitHub token exposed in a public script", /\bgh[pousr]_[A-Za-z0-9]{36}/],
];
const LIBRARIES = [
  ["jquery", /jquery[.\/@-]v?(\d+\.\d+\.\d+)|jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/i],
  ["bootstrap", /bootstrap[\/@-]v?(\d+\.\d+\.\d+)|Bootstrap v(\d+\.\d+\.\d+)/i],
  ["angular", /angular(?:js)?[\/@-](1\.\d+\.\d+)|@license AngularJS\s+\*?\s*v(1\.\d+\.\d+)/i],
  ["lodash", /lodash[.\/@-](\d+\.\d+\.\d+)/i],
  ["moment", /moment[.\/@-](\d+\.\d+\.\d+)/i],
];
const EXPOSED = [
  ["/.env", /^[A-Z][A-Z0-9_]*=/m, "critical", ".env file is publicly readable"],
  ["/.git/config", /\[core\]/, "critical", ".git folder is publicly readable"],
  ["/.git/HEAD", /^ref: refs\//, "critical", ".git folder is publicly readable"],
  ["/backup.sql", /(CREATE TABLE|INSERT INTO)/i, "critical", "Database dump is publicly readable"],
  ["/.DS_Store", /Bud1/, "medium", ".DS_Store file reveals folder contents"],
];
const SQL_ERROR = /SQL syntax.*MySQL|valid MySQL result|PostgreSQL.*ERROR|unterminated quoted string|SQLite3?::|SQLITE_ERROR|ORA-\d{5}|Unclosed quotation mark/i;

const tags = (html, name) => [...html.matchAll(new RegExp(`<${name}\\b[^>]*>`, "gi"))].map((m) => m[0]);
const attr = (tag, name) => tag.match(new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"))?.slice(1).find((v) => v !== undefined);

function passive(page, url, add) {
  const h = page.headers;
  const https_ = page.url.startsWith("https:");
  const need = (ok, severity, title, fix, detail = "") => ok || add("Security", severity, title, fix, detail);
  need(https_, "high", "Site is served without HTTPS", "Turn on TLS and redirect all HTTP traffic to HTTPS.");
  if (https_) need(h["strict-transport-security"], "medium", "Missing Strict-Transport-Security header", "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains");
  const csp = h["content-security-policy"] ?? "";
  need(csp || /http-equiv=["']content-security-policy/i.test(page.body), "medium", "No Content-Security-Policy", "Add a CSP that limits where scripts may load from. It reduces the damage of XSS.");
  need(h["x-frame-options"] || csp.includes("frame-ancestors"), "medium", "Page can be framed (clickjacking)", "Send: Content-Security-Policy: frame-ancestors 'none'");
  need(h["x-content-type-options"] === "nosniff", "medium", "Missing X-Content-Type-Options header", "Send: X-Content-Type-Options: nosniff");
  need(h["referrer-policy"] || /name=["']referrer["']/i.test(page.body), "medium", "Missing Referrer-Policy header", "Send: Referrer-Policy: strict-origin-when-cross-origin");
  need(!/\d+\.\d+/.test(`${h.server ?? ""} ${h["x-powered-by"] ?? ""}`), "medium", "Server software version is disclosed", "Remove the version from the Server and X-Powered-By headers.", `${h.server ?? ""} ${h["x-powered-by"] ?? ""}`.trim());
  if (h["access-control-allow-origin"] === "*" && h["access-control-allow-credentials"]) add("Security", "high", "CORS allows any origin with credentials", "List the allowed origins explicitly.");
  for (const cookie of h["set-cookie"] ?? []) {
    const name = cookie.split("=")[0];
    const missing = ["HttpOnly", "Secure", "SameSite"].filter((flag) => !new RegExp(`;\\s*${flag}`, "i").test(cookie));
    if (missing.length) add("Security", /sess|token|auth|jwt|sid/i.test(name) ? "high" : "medium", `Cookie without ${missing.join(", ")}`, "Set these flags on the cookie, especially for sessions.", name);
  }
  if (https_ && /<(script|img|iframe|link)\b[^>]*(src|href)=["']http:\/\//i.test(page.body.replace(/<link\b[^>]*rel=["'](canonical|alternate)[^>]*>/gi, ""))) {
    add("Security", "medium", "Mixed content: resources loaded over HTTP", "Load every resource over HTTPS.");
  }
  if (tags(page.body, "form").some((f) => /^http:\/\//i.test(attr(f, "action") ?? ""))) add("Security", "high", "Form submits over plain HTTP", "Use an HTTPS action URL.");

  const quality = (ok, title, fix, detail = "") => ok || add("Quality", "medium", title, fix, detail);
  quality(/<title>[^<]{3,}/i.test(page.body), "Missing page title", "Add a descriptive <title>.");
  quality(/<html[^>]*\slang=/i.test(page.body), "Missing language attribute", 'Add lang="en" (or your language) to <html>.');
  quality(/name=["']viewport["']/i.test(page.body), "Missing viewport meta tag", 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.');
  quality(/name=["']description["']/i.test(page.body), "Missing meta description", "Add a meta description.");
  const noAlt = tags(page.body, "img").filter((i) => !/\salt\b/i.test(i)).length;
  quality(!noAlt, "Images without alt text", "Give every image an alt attribute.", `${noAlt} images`);
  quality(h["content-encoding"], "Page is not compressed", "Enable gzip or Brotli.");
  quality(page.body.length < 500_000, "HTML is very large", "Split or trim the page.", `${Math.round(page.body.length / 1000)} kB`);
}

export async function runCheck(input, key = "", get = safeGet) {
  const deadline = Date.now() + 9000;
  const target = parseTarget(String(input).trim());
  const findings = [], seen = new Set(), libraries = new Map();
  const add = (category, severity, title, fix, detail = "", where = "") => {
    const id = `${title}|${detail}|${where}`;
    if (!seen.has(id)) findings.push({ category, severity, title, fix, detail, where: where || target.href });
    seen.add(id);
  };
  const page = await get(target.href, { deadline }).catch((e) => { throw new Error(e.message.includes("private") ? e.message : "The website could not be reached."); });
  const final = new URL(page.url);
  passive(page, final, add);

  // the file holds a hash of the requester's key, so reading it does not let anyone else run the deep checks
  const expected = key.length >= 32 ? createHash("sha256").update(key).digest("hex") : null;
  const proof = expected && await get(new URL(VERIFY_PATH, final).href, { deadline, sameHost: true }).catch(() => null);
  const verified = !!proof && proof.status === 200 && proof.body.trim() === expected;

  const sources = tags(page.body, "script").map((t) => attr(t, "src")).filter(Boolean)
    .map((src) => { try { return new URL(src, final); } catch { return null; } }).filter((u) => u && /^https?:$/.test(u.protocol)).slice(0, 12);
  const scripts = (await Promise.all(sources.map((u) => get(u.href, { deadline }).catch(() => null)))).filter((s) => s?.status === 200);
  for (const script of [{ url: final.href, body: page.body }, ...scripts]) {
    for (const [name, pattern] of LIBRARIES) {
      const m = script.url.match(pattern) ?? (script.url !== final.href && script.body.slice(0, 500).match(pattern));
      if (m) libraries.set(name, m[1] ?? m[2]);
    }
  }

  const checked = { scripts: scripts.length, exposedFiles: 0, parameters: 0 };
  if (verified) {
    for (const script of [{ url: final.href, body: page.body }, ...scripts]) {
      // only the site's own scripts and inline code
      if (new URL(script.url).hostname !== final.hostname) continue;
      for (const [severity, title, pattern] of SECRETS) if (pattern.test(script.body)) add("Security", severity, title, "Rotate the key now and keep it on the server only.", "(redacted)", script.url);
      for (const jwt of script.body.match(/eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+/g) ?? []) {
        if (/"role"\s*:\s*"service_role"/.test(Buffer.from(jwt.split(".")[1], "base64url").toString())) {
          add("Security", "critical", "Supabase service_role key exposed", "This key bypasses row level security. Rotate it and use the anon key in the browser.", "(redacted)", script.url);
        }
      }
    }
    await Promise.all(scripts.filter((s) => new URL(s.url).hostname === final.hostname).map(async (s) => {
      const map = await get(`${s.url.split("?")[0]}.map`, { deadline, sameHost: true }).catch(() => null);
      if (map?.status === 200 && /"sources"\s*:/.test(map.body)) add("Security", "medium", "Source map is public", "Do not deploy .map files, or restrict them.", "", map.url);
    }));
    await Promise.all(EXPOSED.map(async ([path, signature, severity, title]) => {
      const res = await get(new URL(path, final).href, { deadline, sameHost: true }).catch(() => null);
      if (!res) return;
      checked.exposedFiles++;
      // the content must look right: many sites answer 200 for every path
      if (res.status === 200 && signature.test(res.body) && !/^\s*</.test(res.body)) add("Security", severity, title, "Block this path on the web server and rotate anything it contained.", path, res.url);
    }));

    // harmless probes on query parameters that the page itself links to
    const probes = new Map();
    for (const t of [...tags(page.body, "a"), ...tags(page.body, "form")]) {
      let link;
      try { link = new URL((attr(t, "href") ?? attr(t, "action") ?? "").replaceAll("&amp;", "&"), final); } catch { continue; }
      if (link.hostname !== final.hostname || /logout|delete|remove|unsubscribe|signout/i.test(link.href)) continue;
      for (const name of link.searchParams.keys()) if (probes.size < 5) probes.set(`${link.pathname}?${name}`, [link, name]);
    }
    for (const name of final.searchParams.keys()) probes.set(`${final.pathname}?${name}`, [final, name]);
    await Promise.all([...probes.values()].slice(0, 5).map(async ([link, name]) => {
      const probe = new URL(link);
      probe.searchParams.set(name, `al7x'"<al7x>`);
      const res = await get(probe.href, { deadline, sameHost: true }).catch(() => null);
      if (!res) return;
      checked.parameters++;
      if (res.body.includes("<al7x>") && /html/.test(res.headers["content-type"] ?? "")) add("Security", "high", "Reflected input is not escaped (XSS risk)", "Escape user input before putting it in HTML.", `parameter "${name}"`, link.pathname);
      if (SQL_ERROR.test(res.body)) add("Security", "high", "Database error from a quote character (possible SQL injection)", "Use parameterized queries and hide database errors.", `parameter "${name}"`, link.pathname);
    }));
  }
  const order = ["critical", "high", "medium"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return { url: final.href, host: final.hostname, status: page.status, verified, checked, incomplete: Date.now() > deadline, findings,
    libraries: Object.fromEntries(libraries) };
}

export default async (request) => {
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  // a JSON content type forces a CORS preflight, so other sites cannot use a visitor to call this
  if (request.method !== "POST" || request.headers.get("content-type") !== "application/json") return reply(405, { error: "Send a JSON POST request." });
  try {
    const { url, key } = await request.json();
    return reply(200, await runCheck(url, String(key ?? "")));
  } catch (e) {
    return reply(400, { error: e.message });
  }
};

export const config = { path: "/api/check" };
