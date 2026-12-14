'use strict';
// Home dashboard server: serves the page, keeps settings and photos in DATA_DIR,
// protects Admin with a PIN, reads Immich, Google and calendar links for the browsers,
// and works a Google TV remote on the home network (tv-remote.js).
// No dependencies beyond Node 20+.
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const tvRemote = require('./tv-remote.js');

const PORT = +process.env.PORT || 8080;
const DATA = process.env.DATA_DIR || '/data';
const PIN = String(process.env.ADMIN_PIN || '').trim();
const PAGE = path.join(__dirname, 'home-dashboard.html');
const CFG_FILE = path.join(DATA, 'config.json');
const SECRET_FILE = path.join(DATA, 'secrets.json');
const PHOTOS = path.join(DATA, 'photos');
const MAX_JSON = 4 * 1024 * 1024;
const MAX_PHOTO = 30 * 1024 * 1024;

fs.mkdirSync(PHOTOS, { recursive: true });

function readJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
async function writeJSON(file, obj) {
  const tmp = file + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
  await fsp.writeFile(tmp, JSON.stringify(obj), { mode: 0o600 });
  await fsp.rename(tmp, file);
}

// Secrets are made at first start and never leave the server.
let secrets = readJSON(SECRET_FILE, {});
if (!secrets.signing) {
  secrets.signing = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, JSON.stringify(secrets), { mode: 0o600 });
}
let store = readJSON(CFG_FILE, { v: 0, cfg: null });
const tv = tvRemote.create(path.join(DATA, 'tv.json'), { pairPort: process.env.TV_PAIR_PORT, remotePort: process.env.TV_REMOTE_PORT });

const token = () => crypto.createHmac('sha256', secrets.signing).update('admin:' + PIN).digest('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
const authed = req => !!PIN && same(cookies(req).hd_admin || '', token());

// Browsers without the PIN get settings without private links or keys.
function redact(cfg) {
  if (!cfg) return cfg;
  const c = JSON.parse(JSON.stringify(cfg));
  if (c.google) { const on = !!c.google.url; c.google.url = ''; c.google.key = ''; c.google.srv = on; }
  for (const cal of c.cals || []) { const on = !!cal.url; cal.url = ''; cal.srv = on; }
  return c;
}
// Keep private links that a browser sent back redacted.
function keepPrivate(next, prev) {
  if (!prev) return next;
  if (next.google && next.google.srv && !next.google.url && prev.google) { next.google.url = prev.google.url; next.google.key = prev.google.key; }
  for (const cal of next.cals || []) {
    if (cal.srv && !cal.url) { const old = (prev.cals || []).find(x => x.id === cal.id); if (old) cal.url = old.url; }
  }
  if (next.google) delete next.google.srv;
  for (const cal of next.cals || []) delete cal.srv;
  return next;
}
const has = () => ({ immich: !!secrets.immich, tv: tv.paired() });

// Live updates for open screens.
const clients = new Set();
function broadcast(msg) { const line = 'data: ' + JSON.stringify(msg) + '\n\n'; for (const res of clients) res.write(line); }
setInterval(() => { for (const res of clients) res.write(': ping\n\n'); }, 25000).unref();

// PIN tries per address.
const tries = new Map();
function tooMany(ip) {
  const now = Date.now(), t = (tries.get(ip) || []).filter(x => now - x < 10 * 60000);
  tries.set(ip, t);
  return t.length >= 8;
}

function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(code, { 'Content-Type': type, 'Content-Length': buf.length, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(buf);
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const parts = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else parts.push(c); });
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', reject);
  });
}
async function readJSONBody(req) { try { return JSON.parse((await readBody(req, MAX_JSON)).toString('utf8') || '{}'); } catch (e) { if (e.code === 413) throw e; throw Object.assign(new Error('bad json'), { code: 400 }); } }

let pageCache = null;
function page(req, admin) {
  if (!pageCache) pageCache = fs.readFileSync(PAGE, 'utf8');
  const ok = authed(req);
  const boot = { app: 'home-dashboard', v: store.v, cfg: ok ? store.cfg : redact(store.cfg), auth: ok, admin, has: has() };
  const json = JSON.stringify(boot).replace(/</g, '\\u003c').split(String.fromCharCode(0x2028)).join('\\u2028').split(String.fromCharCode(0x2029)).join('\\u2029');
  return pageCache.replace('<script data-own>', '<script>window.HD=' + json + ';</script><script data-own>');
}

const IMMICH_OK = [
  ['POST', /^\/search\/(random|metadata)$/],
  ['GET', /^\/albums(\?shared=true)?$/],
  ['GET', /^\/albums\/[0-9a-f-]{36}$/],
  ['GET', /^\/assets\/[0-9a-f-]{36}\/thumbnail\?size=preview$/],
];
async function immich(req, res, sub) {
  const rule = IMMICH_OK.find(([m, re]) => m === req.method && re.test(sub));
  if (!rule) return send(res, 404, { error: 'not allowed' });
  const base = String((store.cfg && store.cfg.immich && store.cfg.immich.url) || '').trim().replace(/\/+$/, '').replace(/\/api$/i, '');
  if (!/^https?:\/\//i.test(base)) return send(res, 400, { error: 'no address' });
  if (!secrets.immich) return send(res, 428, { error: 'no key' });
  let body;
  if (req.method === 'POST') body = await readBody(req, 64 * 1024);
  let r;
  try {
    r = await fetch(base + '/api' + sub, { method: req.method, headers: { 'x-api-key': secrets.immich, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body, signal: AbortSignal.timeout(30000) });
  } catch { return send(res, 502, { error: 'unreachable' }); }
  const buf = Buffer.from(await r.arrayBuffer());
  send(res, r.status, buf, r.headers.get('content-type') || 'application/octet-stream', sub.includes('/thumbnail') ? { 'Cache-Control': 'private, max-age=86400' } : {});
}

async function fetchText(url) {
  const r = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(30000), headers: { 'User-Agent': 'home-dashboard' } });
  return { status: r.status, text: await r.text(), type: r.headers.get('content-type') || 'text/plain', url: r.url || '' };
}

const PHOTO_ID = /^[a-z0-9]{16}\.(jpg|png|webp|gif)$/;

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const ip = req.socket.remoteAddress || '';
  const isWrite = req.method !== 'GET' && req.method !== 'HEAD';
  // Changes must come from this page's own scripts.
  if (p.startsWith('/api/') && isWrite && req.headers['x-hd'] !== '1') return send(res, 403, { error: 'missing header' });

  if (req.method === 'GET' && (p === '/' || p === '/index.html' || p === '/home-dashboard.html')) return send(res, 200, page(req, false), 'text/html; charset=utf-8');
  if (req.method === 'GET' && p === '/admin') return send(res, 200, page(req, true), 'text/html; charset=utf-8');
  if (req.method === 'GET' && p === '/download') return send(res, 200, fs.readFileSync(PAGE), 'text/html; charset=utf-8', { 'Content-Disposition': 'attachment; filename="home-dashboard.html"' });
  if (req.method === 'GET' && p === '/healthz') return send(res, 200, { ok: true });

  if (p === '/api/config' && req.method === 'GET') { const ok = authed(req); return send(res, 200, { v: store.v, cfg: ok ? store.cfg : redact(store.cfg), auth: ok, has: has() }); }
  if (p === '/api/config' && req.method === 'PUT') {
    if (!authed(req)) return send(res, 401, { error: 'pin' });
    const j = await readJSONBody(req);
    if (!j.cfg || typeof j.cfg !== 'object' || !Array.isArray(j.cfg.screens)) return send(res, 400, { error: 'bad settings' });
    if ((j.v || 0) !== store.v) return send(res, 409, { v: store.v, cfg: store.cfg });
    store = { v: store.v + 1, cfg: keepPrivate(j.cfg, store.cfg) };
    await writeJSON(CFG_FILE, store);
    broadcast({ v: store.v });
    return send(res, 200, { v: store.v });
  }
  if (p === '/api/tick' && req.method === 'POST') {
    const j = await readJSONBody(req);
    const L = store.cfg && (store.cfg.todos || []).find(x => x.id === j.list);
    const it = L && L.items[j.i | 0];
    if (!it || typeof j.d !== 'boolean') return send(res, 404, { error: 'no item' });
    it.d = j.d; store.v += 1;
    await writeJSON(CFG_FILE, store);
    broadcast({ v: store.v });
    return send(res, 200, { v: store.v });
  }
  if (p === '/api/login' && req.method === 'POST') {
    if (!PIN) return send(res, 503, { error: 'no pin set' });
    if (tooMany(ip)) return send(res, 429, { error: 'wait' });
    const j = await readJSONBody(req);
    if (!same(String(j.pin || ''), PIN)) { tries.get(ip).push(Date.now()); return send(res, 401, { error: 'wrong pin' }); }
    return send(res, 200, { ok: true }, undefined, { 'Set-Cookie': `hd_admin=${token()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000` });
  }
  if (p === '/api/logout' && req.method === 'POST') return send(res, 200, { ok: true }, undefined, { 'Set-Cookie': 'hd_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
  if (p === '/api/events' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.write('data: ' + JSON.stringify({ hello: true }) + '\n\n');
    clients.add(res); req.on('close', () => clients.delete(res));
    return;
  }
  if (p === '/api/secret' && req.method === 'PUT') {
    if (!authed(req)) return send(res, 401, { error: 'pin' });
    const j = await readJSONBody(req);
    if (typeof j.immich === 'string') { if (j.immich.trim()) secrets.immich = j.immich.trim().slice(0, 200); else delete secrets.immich; }
    await writeJSON(SECRET_FILE, secrets);
    broadcast({ immich: !!secrets.immich });
    return send(res, 200, { has: has() });
  }
  // Google TV remote: only devices unlocked with the PIN can use or pair it.
  if (p === '/api/tv' || p.startsWith('/api/tv/')) {
    if (!authed(req)) return send(res, 401, { error: 'pin' });
    if (p === '/api/tv' && req.method === 'GET') return send(res, 200, tv.status());
    if (p === '/api/tv' && req.method === 'DELETE') { tv.forget(); broadcast({ tv: false }); return send(res, 200, tv.status()); }
    if (req.method === 'POST' && ['/api/tv/pair', '/api/tv/code', '/api/tv/key', '/api/tv/app'].includes(p)) {
      const j = await readJSONBody(req);
      const r = p === '/api/tv/pair' ? await tv.startPairing(j.host) : p === '/api/tv/code' ? await tv.finishPairing(j.code) : p === '/api/tv/key' ? await tv.key(j.key) : await tv.app(j.link);
      if (p === '/api/tv/code' && r.ok) broadcast({ tv: true });
      return send(res, 200, { ...r, status: tv.status() });
    }
    return send(res, 404, { error: 'not found' });
  }
  if (p.startsWith('/api/immich/')) return immich(req, res, p.slice('/api/immich'.length) + url.search);
  if (p === '/api/google' && req.method === 'GET') {
    const G = store.cfg && store.cfg.google;
    if (!G || !G.url) return send(res, 404, { error: 'no link' });
    let u; try { u = new URL(G.url); } catch { return send(res, 400, { error: 'bad link' }); }
    if (u.protocol !== 'https:' || !/^script\.google(usercontent)?\.com$/.test(u.hostname)) return send(res, 400, { error: 'not an Apps Script link' });
    u.searchParams.set('key', G.key || '');
    let r; try { r = await fetchText(u.toString()); } catch { return send(res, 502, { error: 'unreachable' }); }
    if (/^\s*\{/.test(r.text)) return send(res, 200, r.text, 'application/json; charset=utf-8');
    // Google sent a web page instead of data: say why in plain words.
    const t = r.text;
    let why = 'Google sent back a web page instead of data. Check that you copied the Web app URL that ends in /exec.';
    const signin = /^https:\/\/accounts\.google\.com\//.test(r.url);
    if (signin) why = 'Google asked for a sign-in. In Apps Script, open Deploy, Manage deployments, edit the deployment, set Who has access to Anyone, and deploy a new version.';
    else if (r.status === 404 || /not found|unable to open the file/i.test(t)) why = 'Google can’t find that script. In Apps Script, open Deploy, Manage deployments, and copy the Web app URL again.';
    else if (/(Calendar|Gmail) is not defined/i.test(t)) why = 'The script can’t use Calendar or Gmail. Replace appsscript.json with Script 2 from Admin, Google, then deploy a new version.';
    else if (/authori[sz]|permission/i.test(t)) why = 'The script needs your permission. In Apps Script, press Run once on doGet and allow access, then deploy a new version.';
    else if (/Error|Exception/.test(t)) why = 'The script stopped with an error. In Apps Script, open Executions to see why, fix it, and deploy a new version.';
    return send(res, 200, { error: why });
  }
  if (p.startsWith('/api/ics/') && req.method === 'GET') {
    const id = decodeURIComponent(p.slice('/api/ics/'.length));
    const cal = store.cfg && (store.cfg.cals || []).find(x => x.id === id);
    if (!cal || !cal.url) return send(res, 404, { error: 'no calendar' });
    const link = String(cal.url).trim().replace(/^webcal:/i, 'https:');
    if (!/^https?:\/\//i.test(link)) return send(res, 400, { error: 'bad link' });
    try { const r = await fetchText(link); return send(res, r.ok === false ? 502 : r.status >= 400 ? 502 : 200, r.text, 'text/calendar; charset=utf-8'); } catch { return send(res, 502, { error: 'unreachable' }); }
  }
  if (p === '/api/photos' && req.method === 'GET') {
    const names = (await fsp.readdir(PHOTOS)).filter(n => PHOTO_ID.test(n));
    const meta = readJSON(path.join(PHOTOS, 'names.json'), {});
    return send(res, 200, names.map(id => ({ id, name: meta[id] || id })));
  }
  if (p === '/api/photos' && req.method === 'PUT') {
    if (!authed(req)) return send(res, 401, { error: 'pin' });
    const type = String(req.headers['content-type'] || '');
    const ext = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' }[type.split(';')[0]];
    if (!ext) return send(res, 415, { error: 'images only' });
    const buf = await readBody(req, MAX_PHOTO);
    const id = crypto.randomBytes(8).toString('hex') + '.' + ext;
    await fsp.writeFile(path.join(PHOTOS, id), buf);
    const metaFile = path.join(PHOTOS, 'names.json'), meta = readJSON(metaFile, {});
    let name = ''; try { name = decodeURIComponent(String(req.headers['x-name'] || '')).slice(0, 80); } catch { /* keep blank */ }
    meta[id] = name; await writeJSON(metaFile, meta);
    broadcast({ photos: true });
    return send(res, 200, { id });
  }
  const m = p.match(/^\/api\/photos\/([^/]+)$/);
  if (m) {
    const id = decodeURIComponent(m[1]);
    if (!PHOTO_ID.test(id)) return send(res, 404, { error: 'no photo' });
    const file = path.join(PHOTOS, id);
    if (req.method === 'GET') {
      try { const buf = await fsp.readFile(file); return send(res, 200, buf, { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif' }[id.split('.').pop()], { 'Cache-Control': 'private, max-age=86400' }); } catch { return send(res, 404, { error: 'no photo' }); }
    }
    if (req.method === 'DELETE') {
      if (!authed(req)) return send(res, 401, { error: 'pin' });
      await fsp.rm(file, { force: true });
      broadcast({ photos: true });
      return send(res, 200, { ok: true });
    }
  }
  send(res, 404, { error: 'not found' });
}

http.createServer((req, res) => {
  handle(req, res).catch(e => { if (!res.headersSent) send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code === 413 ? 'too large' : 'server error' }); else res.end(); });
}).listen(PORT, () => {
  console.log('Home dashboard on port ' + PORT + (PIN ? '' : '. ADMIN_PIN is not set, so Admin is locked.'));
  if (PIN && PIN.length < 4) console.log('ADMIN_PIN is short. Use at least 6 digits.');
});
