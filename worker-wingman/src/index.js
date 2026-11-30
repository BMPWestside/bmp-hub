// WingMan flight-alert service (Cloudflare Worker). Same API as the old Apps Script server.
// The app sends this phone's push address and upcoming flights; every 5 minutes this checks live
// flight status (AeroDataBox) and sends delay, gate, terminal, cancel, reminder and passport alerts.
const enc = new TextEncoder();
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; a.forEach(x => { o.set(x, p); p += x.length; }); return o; };
const b64u = (buf) => { let s = ''; new Uint8Array(buf).forEach(c => (s += String.fromCharCode(c))); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}

// RFC 8291 (aes128gcm) payload encryption.
export async function encryptPayload(sub, text) {
  const ua = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hkdf(auth, secret, cat(enc.encode('WebPush: info\0'), ua, asPub), 32);
  const cek = await hkdf(salt, prk, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, prk, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  const hdr = new Uint8Array(21 + 65);
  hdr.set(salt, 0); new DataView(hdr.buffer).setUint32(16, 4096); hdr[20] = 65; hdr.set(asPub, 21);
  return cat(hdr, ct);
}

// Signing keys are made once and kept in KV.
async function vapid(env) {
  let v = await env.KV.get('vapid', 'json');
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
    v = { pub: b64u(await crypto.subtle.exportKey('raw', kp.publicKey)), priv: await crypto.subtle.exportKey('jwk', kp.privateKey) };
    await env.KV.put('vapid', JSON.stringify(v));
  }
  return v;
}
async function vapidJwt(v, aud) {
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'https://imadala1234.github.io/wingman/' })));
  const key = await crypto.subtle.importKey('jwk', v.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body));
  return head + '.' + body + '.' + b64u(sig);
}
async function sendPush(env, sub, payload) {
  const v = await vapid(env);
  const jwt = await vapidJwt(v, new URL(sub.endpoint).origin);
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { Authorization: 'vapid t=' + jwt + ', k=' + v.pub, 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high' },
    body: await encryptPayload(sub, JSON.stringify(payload)),
  });
  return r.status;
}

const okSub = (s) => s && typeof s.endpoint === 'string' && /^https:\/\//.test(s.endpoint) && s.endpoint.length < 1000 && s.keys && typeof s.keys.p256dh === 'string' && typeof s.keys.auth === 'string';

const ORIGINS = ['https://imadala1234.github.io'];
const MAX_DEVICES = 5;
const getState = async (env) => (await env.KV.get('state', 'json')) || { devices: {}, adb: '' };
const putState = (env, s) => env.KV.put('state', JSON.stringify(s));

function cors(req) {
  const o = req.headers.get('Origin');
  return { 'Access-Control-Allow-Origin': ORIGINS.includes(o) ? o : ORIGINS[0], 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', Vary: 'Origin' };
}
const json = (req, obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...cors(req), 'Content-Type': 'application/json' } });

/* ---------- flight checks (ported from the Apps Script server) ---------- */
const tsOf = (t) => { if (!t) return 0; const u = t.utc || t.scheduledTimeUtc, l = t.local; const x = u ? Date.parse(u.replace(' ', 'T').replace(/Z?$/, 'Z')) : l ? Date.parse(l.replace(' ', 'T')) : 0; return isNaN(x) ? 0 : x; };
const mvT = (m) => { m = m || {}; return { s: tsOf(m.scheduledTime || { utc: m.scheduledTimeUtc, local: m.scheduledTimeLocal }), r: tsOf(m.revisedTime || m.predictedTime || { utc: m.revisedTimeUtc, local: m.revisedTimeLocal }) }; };
const hm = (ts, tz) => { try { return new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(new Date(ts)); } catch (e) { return new Date(ts).toISOString().slice(11, 16); } };
const ymd = (ts, tz) => { try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ts)); } catch (e) { return new Date(ts).toISOString().slice(0, 10); } };

export async function fetchStatus(f, key) {
  const r = await fetch('https://aerodatabox.p.rapidapi.com/flights/number/' + encodeURIComponent(f.no) + '/' + ymd(f.dep, f.tz || 'UTC') + '?withAircraftImage=false&withLocation=false', { headers: { 'X-RapidAPI-Key': key, 'X-RapidAPI-Host': 'aerodatabox.p.rapidapi.com' } });
  if (r.status !== 200) return null;
  const j = await r.json(), x = (Array.isArray(j) ? j : []).filter((q) => q.departure && q.departure.airport && String(q.departure.airport.iata).toUpperCase() === f.from)[0];
  if (!x) return null;
  const d = x.departure, dt = mvT(d), st = x.status || '';
  return { delay: dt.s && dt.r ? Math.round((dt.r - dt.s) / 60000) : 0, gate: d.gate || '', terminal: d.terminal || '', cancelled: /cancel/i.test(st) };
}
export function changes(f, old, nw) {
  const out = [], eff = f.dep + nw.delay * 60000;
  if (nw.cancelled && !old.cancelled) out.push({ k: 'x', title: f.no + ' cancelled', body: f.fromName + ' to ' + f.toName + ' has been cancelled.' });
  else if (Math.abs(nw.delay - old.delay) >= 5) out.push({ k: 'd' + nw.delay, title: nw.delay > 0 ? f.no + ' delayed ' + nw.delay + ' min' : f.no + ' is back on time', body: 'New departure ' + hm(eff, f.tz) + ' from ' + f.fromName + '.' });
  if (nw.gate && nw.gate !== old.gate) out.push({ k: 'g' + nw.gate, title: old.gate ? 'Gate change for ' + f.no : 'Gate assigned for ' + f.no, body: old.gate ? 'Gate ' + old.gate + ' is now ' + nw.gate + '.' : 'Gate ' + nw.gate + (nw.terminal ? ', Terminal ' + nw.terminal : '') + '.' });
  else if (nw.terminal && nw.terminal !== old.terminal) out.push({ k: 't' + nw.terminal, title: 'Terminal change for ' + f.no, body: 'Terminal ' + nw.terminal + '.' });
  return out;
}
export function reminders(f, st, set, now) {
  const out = [], eff = f.dep + (st.delay || 0) * 60000, M = 60000;
  if (st.cancelled || now > eff) return out;
  const due = (t) => now >= t && now < t + 30 * M;
  if (set.checkin !== false && due(f.dep - (set.checkinHrs || 24) * 3600000)) out.push({ k: 'ci' + f.dep, title: 'Check-in is open for ' + f.no, body: f.fromName + ' to ' + f.toName + '.' });
  if (set.leave !== false && due(eff - ((set.leaveMins || 150) + (f.intl ? 90 : 0)) * M)) out.push({ k: 'lv' + f.dep, title: 'Time to leave for the airport', body: f.no + ' departs ' + hm(eff, f.tz) + (f.gate ? ', gate ' + f.gate : '') + '.' });
  if (set.boarding !== false && due(eff - 40 * M)) out.push({ k: 'bd' + f.dep, title: 'Boarding soon for ' + f.no, body: 'Departs ' + hm(eff, f.tz) + (f.gate ? ' from gate ' + f.gate : '') + '.' });
  return out;
}
/* Runs one phone's checks. Returns true when the phone's push address is dead. */
export async function runDevice(env, rec, now, adb, fetchSt = fetchStatus, send = (s, p) => sendPush(env, s, p)) {
  rec.st = rec.st || {}; rec.sent = rec.sent || {}; rec.pp = rec.pp || {};
  const pushes = [];
  for (const f of rec.flights || []) {
    const st = (rec.st[f.id] = rec.st[f.id] || { delay: f.delay || 0, gate: f.gate || '', terminal: f.terminal || '', cancelled: !!f.cancelled, chk: 0 });
    const win = f.dep - now, gap = now >= f.dep - 3 * 3600000 ? 9 * 60000 : win < 48 * 3600000 ? 29 * 60000 : Infinity;
    let mine = [];
    if (adb && win < 48 * 3600000 && now < f.arr + 3 * 3600000 && now - st.chk >= gap - 30000) {
      st.chk = now;
      try { const nw = await fetchSt(f, adb); if (nw) { mine = changes(f, st, nw); st.delay = nw.delay; st.gate = nw.gate || st.gate; st.terminal = nw.terminal || st.terminal; st.cancelled = nw.cancelled; } } catch (e) {}
    }
    mine = mine.concat(reminders(f, st, rec.settings || {}, now));
    mine.forEach((c) => { c.fid = f.id; pushes.push(c); });
  }
  const live = {};
  for (const p of rec.passports || []) {
    const t = Date.parse(p.exp + 'T00:00:00Z'); if (isNaN(t)) continue;
    const d = Math.ceil((t - now) / 86400000); if (d < 0) continue;
    const mark = [30, 90, 183, 270].filter((m) => d <= m)[0]; if (!mark) continue;
    const key = 'pp:' + p.id + ':' + mark; live[key] = 1; if (rec.pp[key]) continue;
    pushes.push({ fid: 'pp', k: key, title: 'Passport expires in ' + (d >= 60 ? Math.round(d / 30) + ' months' : d + ' days'), body: p.holder + '’s ' + p.country + ' passport expires ' + p.exp + '. Many countries want 6 months left on arrival.', pp: key });
  }
  let gone = false;
  for (const c of pushes) {
    const k = c.fid + c.k;
    if (c.pp ? rec.pp[c.pp] : rec.sent[k]) continue;
    if (gone) break;
    if (c.pp) rec.pp[c.pp] = now; else rec.sent[k] = now;
    const s = await send(rec.sub, { title: c.title, body: c.body, tag: k, url: '#alerts' });
    if (s === 404 || s === 410) gone = true;
  }
  Object.keys(rec.pp).forEach((k) => { if (!live[k] && now - rec.pp[k] > 400 * 86400000) delete rec.pp[k]; });
  Object.keys(rec.sent).forEach((k) => { if (now - rec.sent[k] > 5 * 86400000) delete rec.sent[k]; });
  return gone;
}

export async function tick(env, now = Date.now(), deps = {}) {
  const s0 = await getState(env), ids = Object.keys(s0.devices);
  if (!ids.length) return;
  const results = {};
  for (const id of ids) {
    const rec = JSON.parse(JSON.stringify(s0.devices[id]));
    const gone = await runDevice(env, rec, now, s0.adb, deps.fetchSt, deps.send);
    results[id] = { gone, st: rec.st, sent: rec.sent, pp: rec.pp };
  }
  /* re-read so a phone sync that arrived meanwhile is not overwritten */
  const s1 = await getState(env);
  for (const id of ids) {
    const r = results[id], cur = s1.devices[id]; if (!cur) continue;
    if (r.gone) delete s1.devices[id];
    else { cur.st = r.st; cur.sent = r.sent; cur.pp = r.pp; }
  }
  await putState(env, s1);
}

async function handle(req, env) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(req) });
  if (req.method === 'GET') return json(req, { ok: true, name: 'wingman-push', publicKey: (await vapid(env)).pub });
  let b; try { b = JSON.parse(await req.text()); } catch (e) { return json(req, { error: 'bad json' }); }
  const id = String(b.id || ''); if (!/^[A-Za-z0-9_-]{16,64}$/.test(id)) return json(req, { error: 'bad id' });
  const st = await getState(env), rec = st.devices[id];
  if (b.action === '/off') { delete st.devices[id]; await putState(env, st); return json(req, { ok: true }); }
  if (b.action === '/sync') {
    const sub = b.sub || (rec && rec.sub);
    if (!okSub(sub)) return json(req, { error: 'no subscription' });
    if (!rec && Object.keys(st.devices).length >= MAX_DEVICES) return json(req, { error: 'too many devices' });
    if (b.adbKey) st.adb = String(b.adbKey).slice(0, 200);
    const flights = (Array.isArray(b.flights) ? b.flights : []).slice(0, 20).map((f) => ({ id: String(f.id), no: String(f.no), from: String(f.from), to: String(f.to), dep: +f.dep, arr: +f.arr, tz: String(f.tz || 'UTC'), fromName: String(f.fromName || f.from), toName: String(f.toName || f.to), intl: !!f.intl, delay: +f.delay || 0, gate: String(f.gate || ''), terminal: String(f.terminal || '') }));
    const old = (rec && rec.st) || {}, ns = {}; flights.forEach((f) => { if (old[f.id]) ns[f.id] = old[f.id]; });
    const pps = (Array.isArray(b.passports) ? b.passports : []).slice(0, 12).map((p) => ({ id: String(p.id), holder: String(p.holder || '').slice(0, 60), country: String(p.country || '').slice(0, 40), exp: String(p.exp || '').slice(0, 10) }));
    st.devices[id] = { sub, flights, passports: pps, settings: b.settings || {}, st: ns, sent: (rec && rec.sent) || {}, pp: (rec && rec.pp) || {} };
    await putState(env, st);
    return json(req, { ok: true, flights: flights.length });
  }
  if (b.action === '/test') {
    if (!rec) return json(req, { error: 'not registered' });
    const s = await sendPush(env, rec.sub, { title: 'WingMan alerts are on', body: 'You will get delay, gate and reminder alerts here.', tag: 'test', url: '#alerts' });
    return json(req, { ok: s < 300, status: s });
  }
  return json(req, { error: 'not found' });
}

export default {
  fetch: (req, env) => handle(req, env).catch((e) => json(req, { error: String(e && e.message || e) }, 500)),
  scheduled: (ev, env, ctx) => { ctx.waitUntil(tick(env)); },
};
