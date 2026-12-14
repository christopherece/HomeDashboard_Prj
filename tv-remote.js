'use strict';
// Google TV and Android TV remote, using the TV's own remote protocol (version 2),
// the one the Google TV phone app uses. Nothing to install: Node's own TLS and crypto.
//
// Pairing: the server makes a certificate for this dashboard, the TV shows a 6-character
// code, and you type it in Admin. The TV then trusts that certificate. The certificate and
// its key stay in DATA_DIR/tv.json on the server and never reach a browser.
// Ports: 6467 for pairing, 6466 for the remote itself.
const tls = require('tls');
const fs = require('fs');
const crypto = require('crypto');

const NAME = 'Home dashboard';
const SERVICE = 'atvremote';
// Features we ask for: ping, keys, power, volume and app links (no keyboard, no voice).
const FEATURES = 1 | 2 | 32 | 64 | 512;

/* ---------- a very small protobuf writer and reader ---------- */
function varint(v) {
  let n = BigInt(v);
  if (n < 0n) n += 1n << 64n;
  const out = [];
  while (n > 127n) { out.push(Number(n & 127n) | 128); n >>= 7n; }
  out.push(Number(n));
  return Buffer.from(out);
}
// fields: [[number, value], ...]. A value is a number, a boolean, a string, a Buffer,
// or another list of fields for a nested message. Undefined values are left out.
function enc(fields) {
  const parts = [];
  for (const [num, val] of fields) {
    if (val === undefined || val === null) continue;
    if (typeof val === 'number' || typeof val === 'boolean' || typeof val === 'bigint') {
      parts.push(varint(num * 8), varint(typeof val === 'boolean' ? (val ? 1 : 0) : val));
    } else {
      const body = Buffer.isBuffer(val) ? val : typeof val === 'string' ? Buffer.from(val, 'utf8') : enc(val);
      parts.push(varint(num * 8 + 2), varint(body.length), body);
    }
  }
  return Buffer.concat(parts);
}
function readVarint(buf, pos) {
  let n = 0n, shift = 0n;
  for (;;) {
    if (pos >= buf.length) return null;
    const b = buf[pos++];
    n |= BigInt(b & 127) << shift;
    if (!(b & 128)) break;
    shift += 7n;
    if (shift > 63n) throw new Error('bad varint');
  }
  return [n, pos];
}
// Returns { number: [values] }, each value a Number (varints, as signed 64-bit) or a Buffer.
function dec(buf) {
  const out = {};
  let pos = 0;
  while (pos < buf.length) {
    const k = readVarint(buf, pos);
    if (!k) throw new Error('cut short');
    const num = Number(k[0] >> 3n), wire = Number(k[0] & 7n);
    pos = k[1];
    let val;
    if (wire === 0) {
      const v = readVarint(buf, pos); if (!v) throw new Error('cut short');
      let n = v[0]; if (n >= 1n << 63n) n -= 1n << 64n;
      val = Number(n); pos = v[1];
    } else if (wire === 2) {
      const l = readVarint(buf, pos); if (!l) throw new Error('cut short');
      const end = l[1] + Number(l[0]);
      if (end > buf.length) throw new Error('cut short');
      val = buf.subarray(l[1], end); pos = end;
    } else if (wire === 1) { pos += 8; continue; }
    else if (wire === 5) { pos += 4; continue; }
    else throw new Error('bad wire type');
    (out[num] = out[num] || []).push(val);
  }
  return out;
}
const sub = (m, n) => (m && m[n] && Buffer.isBuffer(m[n][0]) ? dec(m[n][0]) : null);
const num = (m, n, d = 0) => (m && m[n] && typeof m[n][0] === 'number' ? m[n][0] : d);
const has = (m, n) => !!(m && m[n]);
const frame = body => Buffer.concat([varint(body.length), body]);

// Splits a TLS stream into length-prefixed messages.
function reader(onMessage) {
  let buf = Buffer.alloc(0);
  return data => {
    buf = buf.length ? Buffer.concat([buf, data]) : data;
    for (;;) {
      const l = readVarint(buf, 0);
      if (!l) return;
      const end = l[1] + Number(l[0]);
      if (buf.length < end) return;
      const msg = buf.subarray(l[1], end);
      buf = buf.subarray(end);
      onMessage(msg);
    }
  };
}

/* ---------- a self-signed certificate, written out by hand (DER) ---------- */
function derLen(n) {
  if (n < 128) return Buffer.from([n]);
  const b = []; while (n > 0) { b.unshift(n & 255); n = Math.floor(n / 256); }
  return Buffer.from([128 | b.length, ...b]);
}
const der = (tag, ...parts) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]); };
const SEQ = (...p) => der(0x30, ...p), SET = (...p) => der(0x31, ...p);
function OID(s) {
  const a = s.split('.').map(Number), out = [40 * a[0] + a[1]];
  for (const x of a.slice(2)) { const b = [x & 127]; let v = Math.floor(x / 128); while (v > 0) { b.unshift((v & 127) | 128); v = Math.floor(v / 128); } out.push(...b); }
  return der(0x06, Buffer.from(out));
}
function INT(buf) { if (buf[0] & 128) buf = Buffer.concat([Buffer.from([0]), buf]); return der(0x02, buf); }
function TIME(d) {
  const p = n => String(n).padStart(2, '0'), y = d.getUTCFullYear();
  const s = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
  return y < 2050 ? der(0x17, Buffer.from(String(y).slice(2) + s)) : der(0x18, Buffer.from(y + s));
}
function makeCert(cn) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 65537 });
  const algo = SEQ(OID('1.2.840.113549.1.1.11'), der(0x05, Buffer.alloc(0)));
  const name = SEQ(SET(SEQ(OID('2.5.4.3'), der(0x0c, Buffer.from(cn, 'utf8')))));
  const serial = crypto.randomBytes(16); serial[0] = (serial[0] & 0x7f) | 0x01;
  const from = new Date(Date.now() - 864e5), to = new Date(from); to.setUTCFullYear(from.getUTCFullYear() + 20);
  const basic = SEQ(der(0x01, Buffer.from([0xff])), INT(Buffer.from([0])));
  const ext = der(0xa3, SEQ(SEQ(OID('2.5.29.19'), der(0x04, basic))));
  const tbs = SEQ(der(0xa0, INT(Buffer.from([2]))), INT(serial), algo, name, SEQ(TIME(from), TIME(to)), name,
    publicKey.export({ type: 'spki', format: 'der' }), ext);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const cert = SEQ(tbs, algo, der(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const pem = (label, b) => `-----BEGIN ${label}-----\n${b.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
  return { cert: pem('CERTIFICATE', cert), key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

// The pairing secret: SHA-256 of both public keys and the last 4 characters of the code.
// The TV's code starts with the first byte of that hash, so a typo is caught here.
function secretFor(certPem, peer, code) {
  const nE = k => { const j = k.export({ format: 'jwk' }); return [Buffer.from(j.n, 'base64url'), Buffer.from(j.e, 'base64url')]; };
  const [cn, ce] = nE(new crypto.X509Certificate(certPem).publicKey);
  const [sn, se] = nE(peer.publicKey);
  const h = crypto.createHash('sha256').update(cn).update(ce).update(sn).update(se).update(Buffer.from(code.slice(2), 'hex')).digest();
  return h[0] === parseInt(code.slice(0, 2), 16) ? h : null;
}

/* ---------- key names the page may send ---------- */
const KEYS = {
  up: 19, down: 20, left: 21, right: 22, ok: 23, back: 4, home: 3, menu: 82, settings: 176,
  volup: 24, voldown: 25, mute: 164, power: 26, play: 85, next: 87, prev: 88, rew: 89, ff: 90,
  input: 178, guide: 172, search: 84,
};
const APP_LINK = /^(https?:\/\/[^\s"'<>]{1,280}|market:\/\/launch\?id=[A-Za-z0-9._]{1,120})$/;

function cleanHost(h) {
  let s = String(h || '').trim().replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
  s = s.replace(/:\d+$/, '');
  return /^[A-Za-z0-9.-]{1,253}$/.test(s) && !/^[.-]|[.-]$/.test(s) ? s : '';
}

function create(file, opt = {}) {
  const PAIR_PORT = +opt.pairPort || 6467, REMOTE_PORT = +opt.remotePort || 6466;
  const log = opt.log || (m => console.log('TV remote: ' + m));
  let saved = null;
  try { saved = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { saved = null; }
  if (saved && !(saved.host && saved.cert && saved.key)) saved = null;

  const st = { state: saved ? 'connecting' : 'none', on: null, vol: null, msg: '', features: 0 };
  let sock = null, ready = false, retryT = null, retryN = 0, rejected = false, waiters = [], stopped = false, quiet = 0;
  let pairing = null;

  function persist(obj) {
    const tmp = file + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
    if (obj) { fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 }); fs.renameSync(tmp, file); }
    else fs.rmSync(file, { force: true });
  }

  /* ----- the remote connection ----- */
  function setReady(v) {
    ready = v;
    if (v) { const w = waiters; waiters = []; w.forEach(f => f(true)); }
  }
  function close() {
    clearTimeout(retryT); retryT = null;
    if (sock) { const s = sock; sock = null; s.removeAllListeners('close'); s.destroy(); }
    setReady(false);
  }
  function schedule() {
    clearTimeout(retryT);
    if (!saved || stopped || rejected) return;
    const wait = [2, 5, 10, 30, 60][Math.min(retryN, 4)] * 1000;
    retryN++;
    retryT = setTimeout(connect, wait); retryT.unref && retryT.unref();
  }
  function write(fields) { if (sock && !sock.destroyed) sock.write(frame(enc(fields))); }
  function connect() {
    clearTimeout(retryT); retryT = null;
    if (!saved || sock) return;
    rejected = false;
    if (st.state !== 'ready') st.state = 'connecting';
    let secured = false, heard = false;
    const s = tls.connect({ host: saved.host, port: REMOTE_PORT, key: saved.key, cert: saved.cert, rejectUnauthorized: false });
    sock = s;
    s.setTimeout(8000);
    s.on('timeout', () => s.destroy(new Error('The TV stopped answering.')));
    s.on('secureConnect', () => { secured = true; retryN = 0; s.setTimeout(16000); });
    s.on('data', reader(raw => {
      let m; try { m = dec(raw); } catch { return; }
      heard = true; quiet = 0;
      if (has(m, 1)) { // the TV says what it can do; we answer with what we use
        const code = num(sub(m, 1), 1, FEATURES);
        st.features = FEATURES & code;
        write([[1, [[1, st.features], [2, [[3, 1], [4, '1'], [5, SERVICE], [6, '1.0.0']]]]]]);
      } else if (has(m, 2)) write([[2, [[1, st.features || FEATURES]]]]);
      else if (has(m, 8)) write([[9, [[1, num(sub(m, 8), 1)]]]]);
      else if (has(m, 40)) { st.on = !!num(sub(m, 40), 1); st.state = 'ready'; st.msg = ''; setReady(true); }
      else if (has(m, 50)) { const v = sub(m, 50); st.vol = { level: num(v, 7), max: num(v, 6), muted: !!num(v, 8) }; }
      else if (has(m, 3)) log('the TV reported an error');
    }));
    s.on('error', e => {
      if (!secured && (e.code === 'ECONNRESET' || /alert|certificate|handshake/i.test(e.message || ''))) rejected = true;
      st.lastErr = e.code || e.message;
    });
    s.on('close', () => {
      if (sock === s) sock = null;
      setReady(false);
      // A TV that no longer trusts this dashboard may finish the handshake and then hang up
      // without a word. Twice in a row means it wants pairing again.
      if (secured && !heard && ++quiet >= 2) rejected = true;
      if (rejected || !secured) { const w = waiters; waiters = []; w.forEach(f => f(false)); }
      if (rejected) { st.state = 'error'; st.msg = 'The TV doesn’t accept this dashboard any more. Pair it again in Admin, Google TV remote.'; }
      else if (!secured) { st.state = 'off'; st.msg = 'Can’t reach the TV at ' + saved.host + '. Check that it’s plugged in and on the same network.'; }
      else { st.state = 'connecting'; }
      schedule();
    });
  }
  function whenReady(ms) {
    if (ready) return Promise.resolve(true);
    if (!sock) { retryN = 0; connect(); }
    return new Promise(res => {
      const t = setTimeout(() => { waiters = waiters.filter(f => f !== done); res(false); }, ms);
      const done = ok => { clearTimeout(t); res(ok); };
      waiters.push(done);
    });
  }
  async function send(fields) {
    if (!saved) return { ok: false, error: 'Pair your TV first in Admin, Google TV remote.' };
    if (!(await whenReady(6000))) return { ok: false, error: st.msg || 'The TV isn’t answering yet. Try again in a moment.' };
    write(fields);
    return { ok: true };
  }

  /* ----- pairing ----- */
  function endPairing(msg) {
    if (!pairing) return;
    const p = pairing; pairing = null;
    clearTimeout(p.timer);
    p.fail(msg || 'Pairing stopped.');
    if (p.sock) { p.sock.removeAllListeners('close'); p.sock.destroy(); }
  }
  function startPairing(hostIn) {
    const host = cleanHost(hostIn);
    if (!host) return Promise.resolve({ ok: false, error: 'Type the TV’s address, like 192.168.1.50. It’s in the TV’s Settings, Network and Internet.' });
    endPairing('Started again.');
    const id = saved && saved.cert && saved.key ? { cert: saved.cert, key: saved.key } : makeCert(NAME);
    return new Promise(resolve => {
      const p = { host, id, step: 'hello', waitCode: null, done: false };
      pairing = p;
      const outer = f => frame(enc([[1, 2], [2, 200], ...f]));
      const finish = r => { if (!p.done) { p.done = true; resolve(r); } };
      p.fail = msg => { finish({ ok: false, error: msg }); if (p.waitCode) { const w = p.waitCode; p.waitCode = null; w({ ok: false, error: msg }); } };
      p.timer = setTimeout(() => endPairing(p.step === 'code' ? 'The code timed out. Start pairing again.' : 'The TV didn’t answer at ' + host + '. Check the address and that the TV is on.'), 12000);
      const s = tls.connect({ host, port: PAIR_PORT, key: id.key, cert: id.cert, rejectUnauthorized: false });
      p.sock = s;
      s.on('secureConnect', () => {
        // Keep the TV's certificate now: it goes into the pairing secret later.
        try { p.peer = s.getPeerX509Certificate(); } catch { p.peer = null; }
        s.write(outer([[10, [[1, SERVICE], [2, NAME]]]]));
      });
      s.on('data', reader(raw => {
        if (pairing !== p) return;
        let m; try { m = dec(raw); } catch { return; }
        const status = num(m, 2);
        if (status !== 200) {
          endPairing(status === 402 ? 'That code didn’t match. Start pairing again and type the new code.' : 'The TV turned down pairing. Start pairing again.');
          return;
        }
        const encoding = [[1, 3], [2, 6]]; // hexadecimal, 6 characters
        if (has(m, 11)) s.write(outer([[20, [[1, encoding], [3, 1]]]]));
        else if (has(m, 20)) s.write(outer([[30, [[1, encoding], [2, 1]]]]));
        else if (has(m, 31)) { // the TV now shows the code
          p.step = 'code'; clearTimeout(p.timer);
          p.timer = setTimeout(() => endPairing('The code timed out. Start pairing again.'), 180000);
          finish({ ok: true });
        } else if (has(m, 41)) { // paired
          clearTimeout(p.timer); pairing = null; s.removeAllListeners('close'); s.end();
          close(); stopped = false;
          saved = { host, cert: id.cert, key: id.key, at: new Date().toISOString() };
          persist(saved);
          st.state = 'connecting'; st.msg = ''; st.on = null; st.vol = null; retryN = 0;
          connect();
          if (p.waitCode) { const w = p.waitCode; p.waitCode = null; w({ ok: true }); }
        }
      }));
      s.on('error', e => { p.err = e.code || e.message; });
      s.on('close', () => { if (pairing === p) endPairing(p.step === 'code' ? 'The TV closed pairing. Start pairing again.' : 'Can’t reach the TV at ' + host + '. Check the address, and that the TV is on and on the same network.'); });
    });
  }
  function finishPairing(codeIn) {
    const code = String(codeIn || '').trim().replace(/\s+/g, '').toUpperCase();
    if (!pairing || pairing.step !== 'code') return Promise.resolve({ ok: false, error: 'Start pairing first, so the TV shows a code.' });
    if (!/^[0-9A-F]{6}$/.test(code)) return Promise.resolve({ ok: false, error: 'The code is 6 letters and numbers, like 4F2A9C.' });
    const p = pairing, peer = p.peer;
    if (!peer) return Promise.resolve({ ok: false, error: 'The TV closed pairing. Start pairing again.' });
    const secret = secretFor(p.id.cert, peer, code);
    if (!secret) return Promise.resolve({ ok: false, error: 'That code doesn’t match what the TV expects. Check it and type it again.' });
    return new Promise(resolve => {
      p.waitCode = resolve;
      clearTimeout(p.timer);
      p.timer = setTimeout(() => endPairing('The TV didn’t confirm the code. Start pairing again.'), 12000);
      p.sock.write(frame(enc([[1, 2], [2, 200], [40, [[1, secret]]]])));
    });
  }

  function forget() {
    endPairing('Forgotten.'); close(); saved = null; persist(null);
    Object.assign(st, { state: 'none', on: null, vol: null, msg: '', features: 0 });
  }
  function status() {
    return { paired: !!saved, host: saved ? saved.host : '', state: saved ? st.state : 'none', on: st.on, vol: st.vol, msg: saved ? st.msg : '', pairing: !!(pairing && pairing.step === 'code') };
  }
  function key(name) {
    const k = KEYS[String(name || '')];
    if (!k) return Promise.resolve({ ok: false, error: 'Unknown button.' });
    return send([[10, [[1, k], [2, 3]]]]);
  }
  function app(link) {
    const l = String(link || '').trim();
    if (!APP_LINK.test(l)) return Promise.resolve({ ok: false, error: 'App links start with https:// or market://launch?id=' });
    return send([[90, [[1, l]]]]);
  }
  function stop() { stopped = true; endPairing(); close(); }

  if (saved) connect();
  return { status, startPairing, finishPairing, forget, key, app, stop, paired: () => !!saved };
}

module.exports = { create, makeCert, enc, dec, frame, reader, secretFor, cleanHost, KEYS };
