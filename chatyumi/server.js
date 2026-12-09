"use strict";
/* Chatyumi server: serves the web app + accounts + chat sync. Zero dependencies (Node 20+). */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_FILE = path.join(DATA_DIR, "chatyumi.db");
const INDEX = fs.readFileSync(path.join(__dirname, "index.html"));

/* ---------- SQLite database (built into Node 22+, no packages needed) ---------- */
const { DatabaseSync } = require("node:sqlite");
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = DELETE;
  CREATE TABLE IF NOT EXISTS users (
    key TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL,
    created INTEGER NOT NULL, data TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    hash TEXT PRIMARY KEY, user TEXT NOT NULL, exp INTEGER NOT NULL
  );
`);
const q = {
  getUser: db.prepare("SELECT key, name, salt, hash, data FROM users WHERE key = ?"),
  addUser: db.prepare("INSERT INTO users (key, name, salt, hash, created, data) VALUES (?, ?, ?, ?, ?, ?)"),
  setData: db.prepare("UPDATE users SET data = ? WHERE key = ?"),
  count: db.prepare("SELECT COUNT(*) AS n FROM users"),
  addSession: db.prepare("INSERT INTO sessions (hash, user, exp) VALUES (?, ?, ?)"),
  getSession: db.prepare("SELECT user, exp FROM sessions WHERE hash = ?"),
  delSession: db.prepare("DELETE FROM sessions WHERE hash = ?"),
  purge: db.prepare("DELETE FROM sessions WHERE exp < ?")
};
q.purge.run(Date.now());
setInterval(() => { try { q.purge.run(Date.now()); } catch (e) {} }, 6 * 3600 * 1000).unref();
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => { try { db.close(); } catch (e) {} process.exit(0); });

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const emptyData = () => ({ chats: [], deleted: {}, settings: {}, skills: {}, settingsUpdated: 0 });
function parseData(text) { try { return Object.assign(emptyData(), JSON.parse(text)); } catch (e) { return emptyData(); } }

/* ---------- helpers ---------- */
function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}
function readBody(req, limit = 6 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on("data", c => { size += c.length; if (size > limit) { reject(new Error("too_big")); req.destroy(); } else parts.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(parts).toString("utf8") || "{}")); } catch (e) { reject(new Error("bad_json")); } });
    req.on("error", reject);
  });
}
const attempts = new Map();
const clientIp = req => String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
function limited(ip) {
  const now = Date.now();
  const a = (attempts.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  attempts.set(ip, a);
  return a.length >= 20;
}
function hit(ip) { const a = attempts.get(ip) || []; a.push(Date.now()); attempts.set(ip, a); }

function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString("hex"); }
function newSession(userKey) {
  const token = crypto.randomBytes(32).toString("hex");
  q.addSession.run(sha(token), userKey, Date.now() + 90 * 24 * 3600 * 1000);
  return token;
}
function authUser(req) {
  const h = String(req.headers.authorization || "");
  if (!h.startsWith("Bearer ")) return null;
  const hash = sha(h.slice(7));
  const s = q.getSession.get(hash);
  if (!s) return null;
  if (s.exp < Date.now()) { q.delSession.run(hash); return null; }
  const u = q.getUser.get(s.user);
  return u ? { key: u.key, user: u } : null;
}

/* ---------- sanitizing & merging ---------- */
function cleanMsg(m) {
  if (!m || (m.role !== "user" && m.role !== "assistant")) return null;
  const typos = Array.isArray(m.typos) ? m.typos.filter(t => Array.isArray(t) && t.length >= 2).slice(0, 6).map(t => [String(t[0]).slice(0, 40), String(t[1]).slice(0, 40)]) : [];
  return { role: m.role, content: String(m.content || "").slice(0, 3000000), typos };
}
function cleanChat(c) {
  if (!c || typeof c.id !== "string" || !/^[a-z0-9]{4,32}$/i.test(c.id)) return null;
  const msgs = (Array.isArray(c.messages) ? c.messages : []).slice(-500).map(cleanMsg).filter(Boolean);
  if (!msgs.length) return null;
  return { id: c.id, title: String(c.title || "").slice(0, 80), created: +c.created || Date.now(), updated: +c.updated || +c.created || 0, messages: msgs };
}
function cleanSettings(s) {
  const o = {};
  if (!s || typeof s !== "object") return o;
  if (typeof s.name === "string") o.name = s.name.slice(0, 30);
  if (s.lang === "en" || s.lang === "fil") o.lang = s.lang;
  if (typeof s.temp === "number" && s.temp >= 0 && s.temp <= 1.2) o.temp = s.temp;
  if ([128, 256, 512].includes(s.max)) o.max = s.max;
  if (s.theme === "dark" || s.theme === "light") o.theme = s.theme;
  if (typeof s.typo === "boolean") o.typo = s.typo;
  if (s.mode === "auto" || s.mode === "fast" || s.mode === "think") o.mode = s.mode;
  return o;
}
function cleanSkills(s) {
  const o = {};
  if (!s || typeof s !== "object") return o;
  for (const k of Object.keys(s).slice(0, 30)) if (/^[a-z0-9_]{1,20}$/.test(k)) o[k] = !!s[k];
  return o;
}
/* Newest edit wins per chat; deleted chats stay deleted (tombstones) on every device. */
function merge(server, client) {
  const deleted = Object.assign({}, server.deleted);
  const cutoff = Date.now() - 60 * 24 * 3600 * 1000;
  for (const [id, ts] of Object.entries(client.deleted || {})) {
    if (/^[a-z0-9]{4,32}$/i.test(id) && +ts) deleted[id] = Math.max(deleted[id] || 0, +ts);
  }
  for (const id of Object.keys(deleted)) if (deleted[id] < cutoff) delete deleted[id];
  const map = new Map();
  for (const c of server.chats) map.set(c.id, c);
  for (const c of client.chats) {
    const s = map.get(c.id);
    if (!s || (c.updated || 0) >= (s.updated || 0)) map.set(c.id, c);
  }
  for (const [id, c] of map) if (deleted[id] && (c.updated || 0) <= deleted[id]) map.delete(id);
  const chats = [...map.values()].sort((a, b) => (b.updated || 0) - (a.updated || 0)).slice(0, 300);
  let { settings, skills, settingsUpdated } = server;
  if ((client.settingsUpdated || 0) > (settingsUpdated || 0)) {
    settings = client.settings; skills = client.skills; settingsUpdated = client.settingsUpdated;
  }
  return { chats, deleted, settings, skills, settingsUpdated };
}

/* ---------- web lookup: Wikipedia + DuckDuckGo instant answers (no API keys) ---------- */
const WEB_UA = "Chatyumi/1.0 (open-source chatbot; contact: chatyumi-owner)";
const webHits = new Map(), webCache = new Map();
function webLimited(ip) {
  const now = Date.now(), a = (webHits.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  a.push(now); webHits.set(ip, a);
  if (webHits.size > 5000) webHits.clear();
  return a.length > 60;
}
const enc = encodeURIComponent;
const decodeEnt = s => String(s || "").replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&");
const plain = s => decodeEnt(String(s || "").replace(/<[^>]+>/g, "")).replace(/\s+/g, " ").trim();
async function getJson(u, ms) {
  const r = await fetch(u, { headers: { "User-Agent": WEB_UA, "Accept": "application/json" }, signal: AbortSignal.timeout(ms || 7000) });
  if (!r.ok) { const e = new Error("http_" + r.status); e.status = r.status; throw e; }
  return r.json();
}
const okUrl = u => { try { const x = new URL(u); return x.protocol === "https:" || x.protocol === "http:" ? x.href : ""; } catch (e) { return ""; } };
const PERSON_RE = /^(?:Category|Kategorya):(?:Living people|Possibly living people|Mga buhay na tao|\d{1,4}s?(?: BC| AD)? (?:births|deaths)|Mga ipinanganak noong .*|Mga namatay noong .*)$/i;
/* one Wikipedia: find the page (exact title first, then search), return its intro, picture and whether it is about a person */
async function wikiFrom(host, q) {
  const base = "https://" + host;
  let title = "", hits = [];
  const [exact, found] = await Promise.allSettled([
    getJson(base + "/api/rest_v1/page/summary/" + enc(q.replace(/ /g, "_")) + "?redirect=true"),
    getJson(base + "/w/api.php?action=query&list=search&srsearch=" + enc(q) + "&srlimit=6&srprop=snippet&format=json&utf8=1")
  ]);
  if (found.status === "fulfilled") hits = ((found.value.query || {}).search || []).map(h => ({ title: h.title, snippet: plain(h.snippet), url: base + "/wiki/" + enc(h.title.replace(/ /g, "_")) }));
  if (exact.status === "fulfilled" && exact.value && (exact.value.type === "standard" || exact.value.type === "disambiguation") && exact.value.title) title = exact.value.title;
  else if (hits.length) title = hits[0].title;
  if (!title) return { page: null, hits };
  const j = await getJson(base + "/w/api.php?action=query&prop=extracts%7Cpageimages%7Ccategories%7Cpageprops%7Cinfo&titles=" + enc(title) + "&redirects=1&exintro=1&explaintext=1&exsentences=8&piprop=thumbnail&pithumbsize=480&cllimit=max&ppprop=disambiguation%7Cwikibase-shortdesc&inprop=url&format=json&utf8=1");
  const pg = Object.values((j.query || {}).pages || {})[0];
  if (!pg || pg.missing !== undefined) return { page: null, hits };
  const pp = pg.pageprops || {}, cats = pg.categories || [];
  const thumb = pg.thumbnail && pg.thumbnail.source ? okUrl(pg.thumbnail.source) : "";
  return {
    hits,
    page: {
      title: pg.title, desc: pp["wikibase-shortdesc"] || "", extract: String(pg.extract || "").slice(0, 2400), url: okUrl(pg.fullurl) || base + "/wiki/" + enc(pg.title.replace(/ /g, "_")),
      thumb: thumb, free: /^https:\/\/upload\.wikimedia\.org\/wikipedia\/commons\//.test(thumb), person: cats.some(c => PERSON_RE.test(c.title || "")),
      disambig: pp.disambiguation !== undefined, lang: host.split(".")[0]
    }
  };
}
async function ddgAnswer(q) {
  const j = await getJson("https://api.duckduckgo.com/?q=" + enc(q) + "&format=json&no_html=1&skip_disambig=1&t=chatyumi");
  const rel = [];
  const add = x => { if (x && x.Text && okUrl(x.FirstURL)) rel.push({ text: plain(x.Text).slice(0, 220), url: okUrl(x.FirstURL) }); };
  (j.RelatedTopics || []).forEach(t => { if (t && t.Topics) t.Topics.forEach(add); else add(t); });
  return {
    heading: plain(j.Heading), abstract: plain(j.AbstractText || j.Abstract).slice(0, 1200), source: plain(j.AbstractSource), url: okUrl(j.AbstractURL),
    answer: typeof j.Answer === "string" ? plain(j.Answer).slice(0, 400) : "", definition: plain(j.Definition).slice(0, 600), defUrl: okUrl(j.DefinitionURL), related: rel.slice(0, 6)
  };
}
async function webLookup(q, lang) {
  const key = lang + "|" + q.toLowerCase(), c = webCache.get(key);
  if (c && Date.now() - c.t < 15 * 60 * 1000) return c.v;
  const wikiP = (async () => {
    let r = { page: null, hits: [] };
    for (const host of lang === "fil" ? ["tl.wikipedia.org", "en.wikipedia.org"] : ["en.wikipedia.org"]) {
      try { r = await wikiFrom(host, q); } catch (e) { r = { page: null, hits: [] }; }
      if (r.page) break;
    }
    return r;
  })();
  const [w, d] = await Promise.allSettled([wikiP, ddgAnswer(q)]);
  const wk = w.status === "fulfilled" ? w.value : { page: null, hits: [] };
  const v = { ok: true, q: q, lang: lang, wiki: wk.page, hits: wk.hits.slice(0, 5), ddg: d.status === "fulfilled" ? d.value : null, ddgUrl: "https://duckduckgo.com/?q=" + enc(q) };
  if (!v.wiki && !v.hits.length && !(v.ddg && (v.ddg.abstract || v.ddg.answer || v.ddg.definition || v.ddg.related.length)) && w.status === "rejected" && d.status === "rejected") return { ok: false, error: "offline" };
  webCache.set(key, { t: Date.now(), v: v });
  if (webCache.size > 400) webCache.delete(webCache.keys().next().value);
  return v;
}
/* pictures are only fetched from Wikimedia Commons (freely licensed), through this server so the browser can read them */
async function webImage(res, target) {
  let t; try { t = new URL(target); } catch (e) { return send(res, 400, { error: "bad_url" }); }
  if (t.protocol !== "https:" || t.hostname !== "upload.wikimedia.org" || !t.pathname.startsWith("/wikipedia/commons/")) return send(res, 403, { error: "blocked" });
  const r = await fetch(t.href, { headers: { "User-Agent": WEB_UA }, redirect: "error", signal: AbortSignal.timeout(10000) });
  const ct = String(r.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (!r.ok || !/^image\/(jpeg|png|webp|gif)$/.test(ct)) return send(res, 415, { error: "not_image" });
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > 4 * 1024 * 1024) return send(res, 413, { error: "too_big" });
  res.writeHead(200, { "Content-Type": ct, "Cache-Control": "public, max-age=86400", "Cross-Origin-Resource-Policy": "same-origin", "X-Content-Type-Options": "nosniff" });
  res.end(buf);
}

/* ---------- API ---------- */
async function api(req, res, url) {
  const p = url.pathname;
  const ip = clientIp(req);

  if (p === "/api/health") return send(res, 200, { ok: true });

  if (p === "/api/web" && req.method === "GET") {
    if (webLimited(ip)) return send(res, 429, { error: "rate" });
    const qs = String(url.searchParams.get("q") || "").replace(/\s+/g, " ").trim().slice(0, 120);
    if (qs.length < 2) return send(res, 400, { error: "bad_query" });
    try { return send(res, 200, await webLookup(qs, url.searchParams.get("lang") === "fil" ? "fil" : "en")); }
    catch (e) { return send(res, 502, { ok: false, error: "offline" }); }
  }
  if (p === "/api/img" && req.method === "GET") {
    if (webLimited(ip)) return send(res, 429, { error: "rate" });
    try { return await webImage(res, String(url.searchParams.get("u") || "")); }
    catch (e) { if (!res.headersSent) return send(res, 502, { error: "offline" }); }
    return;
  }

  if ((p === "/api/register" || p === "/api/login") && req.method === "POST") {
    if (limited(ip)) return send(res, 429, { error: "rate" });
    hit(ip);
    const b = await readBody(req, 10 * 1024);
    const name = String(b.username || "").trim();
    const pw = String(b.password || "");
    if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(name)) return send(res, 400, { error: "bad_username" });
    if (pw.length < 6 || pw.length > 100) return send(res, 400, { error: "bad_password" });
    const key = name.toLowerCase();
    if (p === "/api/register") {
      if (q.getUser.get(key)) return send(res, 409, { error: "taken" });
      if (q.count.get().n >= 2000) return send(res, 503, { error: "full" });
      const salt = crypto.randomBytes(16).toString("hex");
      q.addUser.run(key, name, salt, hashPw(pw, salt), Date.now(), JSON.stringify(emptyData()));
      return send(res, 200, { token: newSession(key), name });
    }
    const u = q.getUser.get(key);
    if (!u) return send(res, 401, { error: "invalid" });
    const a = Buffer.from(hashPw(pw, u.salt), "hex"), c = Buffer.from(u.hash, "hex");
    if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return send(res, 401, { error: "invalid" });
    return send(res, 200, { token: newSession(key), name: u.name });
  }

  if (p === "/api/logout" && req.method === "POST") {
    const h = String(req.headers.authorization || "");
    if (h.startsWith("Bearer ")) q.delSession.run(sha(h.slice(7)));
    return send(res, 200, { ok: true });
  }

  if (p === "/api/sync") {
    const au = authUser(req);
    if (!au) return send(res, 401, { error: "auth" });
    const data = parseData(au.user.data);
    if (req.method === "GET") return send(res, 200, data);
    if (req.method === "PUT") {
      const b = await readBody(req);
      const client = {
        chats: (Array.isArray(b.chats) ? b.chats : []).slice(0, 300).map(cleanChat).filter(Boolean),
        deleted: b.deleted && typeof b.deleted === "object" ? b.deleted : {},
        settings: cleanSettings(b.settings),
        skills: cleanSkills(b.skills),
        settingsUpdated: +b.settingsUpdated || 0
      };
      // re-read right before saving so two devices syncing at the same moment can't overwrite each other
      const merged = merge(parseData(q.getUser.get(au.key).data), client);
      q.setData.run(JSON.stringify(merged), au.key);
      return send(res, 200, merged);
    }
  }
  return send(res, 404, { error: "not_found" });
}

/* ---------- HTTP server ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (req.method === "GET" || req.method === "HEAD") {
      if (url.pathname === "/" || url.pathname === "/index.html") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          // lets the in-browser AI engine use several CPU threads (faster replies)
          "Cross-Origin-Opener-Policy": "same-origin",
          "Cross-Origin-Embedder-Policy": "require-corp"
        });
        return res.end(req.method === "HEAD" ? undefined : INDEX);
      }
      res.writeHead(404, { "Content-Type": "text/plain" });
      return res.end("Not found");
    }
    res.writeHead(405); res.end();
  } catch (e) {
    const code = e.message === "too_big" ? 413 : e.message === "bad_json" ? 400 : 500;
    if (code === 500) console.error(e);
    if (!res.headersSent) send(res, code, { error: code === 500 ? "server" : e.message });
  }
});
server.listen(PORT, "0.0.0.0", () => console.log("Chatyumi listening on " + PORT + ", data in " + DATA_DIR));
