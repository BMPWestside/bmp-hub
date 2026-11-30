// BMP Hub notification service (Cloudflare Worker).
// Holds only short reminder texts (no amounts) and this phone's push address.
// The app tells it what is coming up; every 5 minutes it sends whatever is due.
const enc = new TextEncoder();
const ORIGINS = ['https://bmpwestside.github.io', 'https://imadala1234.github.io']; /* BMP Hub, WingMan */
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
  const body = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'https://bmpwestside.github.io/bmp-hub/' })));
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

const getState = async (env) => (await env.KV.get('state', 'json')) || { devices: {} };
const putState = (env, s) => env.KV.put('state', JSON.stringify(s));
const devId = async (endpoint) => b64u(await crypto.subtle.digest('SHA-256', enc.encode(endpoint))).slice(0, 20);
const okSub = (s) => s && typeof s.endpoint === 'string' && /^https:\/\//.test(s.endpoint) && s.endpoint.length < 1000 && s.keys && typeof s.keys.p256dh === 'string' && typeof s.keys.auth === 'string';
const same = (a, b) => { a = String(a || ''); b = String(b || ''); let d = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return d === 0; };

function cors(req) {
  const o = req.headers.get('Origin');
  return { 'Access-Control-Allow-Origin': ORIGINS.includes(o) ? o : ORIGINS[0], 'Access-Control-Allow-Headers': 'X-Key, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', Vary: 'Origin' };
}
const json = (req, obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...cors(req), 'Content-Type': 'application/json' } });

async function handle(req, env) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(req) });
  const url = new URL(req.url);
  if (url.pathname === '/') return json(req, { ok: true, service: 'bmp-push' });
  if (!env.APP_KEY || !same(req.headers.get('X-Key'), env.APP_KEY)) return json(req, { error: 'bad key' }, 403);
  if (url.pathname === '/vapid') return json(req, { key: (await vapid(env)).pub });
  const b = req.method === 'POST' ? await req.json().catch(() => ({})) : {};
  const st = await getState(env);
  if (url.pathname === '/subscribe') {
    if (!okSub(b.sub)) return json(req, { error: 'bad subscription' }, 400);
    const id = await devId(b.sub.endpoint);
    st.devices[id] = { sub: b.sub, items: (st.devices[id] && st.devices[id].items) || [] };
    await putState(env, st); return json(req, { ok: true });
  }
  const id = b.endpoint ? await devId(String(b.endpoint)) : null;
  const dev = id && st.devices[id];
  if (!dev) return json(req, { error: 'not subscribed' }, 404);
  if (url.pathname === '/schedule') {
    const now = Date.now();
    dev.items = (Array.isArray(b.items) ? b.items : []).slice(0, 80)
      .filter(i => i && typeof i.id === 'string' && Number.isFinite(i.at) && i.at > now - 36e5)
      .map(i => ({ id: i.id.slice(0, 80), at: Math.round(i.at), title: String(i.title || 'BMP Hub').slice(0, 80), body: String(i.body || '').slice(0, 160), tag: String(i.tag || i.id).slice(0, 60) }));
    await putState(env, st); return json(req, { ok: true, n: dev.items.length });
  }
  if (url.pathname === '/test') {
    const s = await sendPush(env, dev.sub, { title: 'BMP Hub', body: 'Notifications are working.', tag: 'test' });
    return json(req, { ok: s >= 200 && s < 300, status: s });
  }
  if (url.pathname === '/unsubscribe') { delete st.devices[id]; await putState(env, st); return json(req, { ok: true }); }
  return json(req, { error: 'not found' }, 404);
}

export async function tick(env) {
  const st = await getState(env), now = Date.now(); let dirty = false, sent = 0;
  for (const [id, d] of Object.entries(st.devices)) {
    const due = d.items.filter(i => i.at <= now);
    if (!due.length) continue;
    d.items = d.items.filter(i => i.at > now); dirty = true;
    for (const i of due) {
      if (now - i.at > 36e5 * 36) continue; // too old to be useful
      const s = await sendPush(env, d.sub, { title: i.title, body: i.body, tag: i.tag }).catch(() => 0);
      if (s === 404 || s === 410) { delete st.devices[id]; break; }
      if (s >= 200 && s < 300) sent++;
    }
  }
  if (dirty) await putState(env, st);
  return sent;
}

export default {
  fetch: (req, env) => handle(req, env).catch(e => json(req, { error: String(e && e.message || e) }, 500)),
  scheduled: (ev, env, ctx) => ctx.waitUntil(tick(env)),
};
