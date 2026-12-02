/* Archna Tracker – Netlify Function (login, live tracking, photo/video storage)
   Data Netlify Blobs me rehta hai. Passwords yahan (server par) hain, browser ko nahi dikhte. */
import crypto from 'node:crypto';

const BASE_USERS = [
  { code: '6099', pass: 'RJ123', name: 'Admin', admin: true },
  { code: '6001', pass: 'RJ12', name: 'Archna' },
  { code: '6002', pass: 'RJ34', name: 'Saima' },
  { code: '6003', pass: 'RJ56', name: 'Annu' },
  { code: '6004', pass: 'RJ78', name: 'Sajiya' }
];
const TOKEN_HOURS = 12;
const PHOTO_MIN = 15, VIDEO_MIN = 1; /* app ke RULES ke barabar */
const CHECK_IDS = ['expiry', 'inventory'];
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const MEDIA_KEY_RE = /^\d{4}-\d{2}-\d{2}\/\d{3,10}\/(photo|video)\/[\w-]{1,40}$/;
const REC_KEY_RE = /^\d{4}-\d{2}-\d{2}\/\d{3,10}\/(photo|video)$/;

const cleanPass = v => String(v || '').replace(/\s/g, '').toUpperCase();
const str = (v, n) => String(v == null ? '' : v).slice(0, n);
const num = v => (Number.isFinite(Number(v)) ? Number(v) : 0);
const SECRET = () => process.env.AUTH_SECRET || ('archna-fallback-' + (process.env.ADMIN_PASS || 'RJ123'));
const sign = payload => {
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return p + '.' + crypto.createHmac('sha256', SECRET()).update(p).digest('base64url');
};
function verify(tok) {
  try {
    const [p, s] = String(tok).split('.');
    const e = crypto.createHmac('sha256', SECRET()).update(p).digest('base64url');
    if (!s || s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    return d && d.e > Date.now() ? d : null;
  } catch (e) { return null; }
}
const hashPass = (code, pass) => crypto.scryptSync(cleanPass(pass), 'archna-' + code, 32).toString('hex');
const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const fail = (status, error) => json({ error }, status);
const tries = new Map(); /* login rokne ke liye (best effort) */

export function createHandler(getStore) {
  const S = name => getStore({ name, consistency: 'strong' });
  const baseUsers = () => BASE_USERS.map(u => ({ code: u.code, name: u.name, admin: !!u.admin, pass: u.admin && process.env.ADMIN_PASS ? process.env.ADMIN_PASS : u.pass }));
  const extraUsers = async () => (await S('meta').get('employees', { type: 'json' })) || [];
  const people = async () => baseUsers().filter(u => !u.admin).map(u => ({ code: u.code, name: u.name, extra: false }))
    .concat((await extraUsers()).map(u => ({ code: u.code, name: u.name, extra: true })));

  async function deleteMedia(mk) {
    const meta = await S('mediameta').get(mk, { type: 'json' });
    if (!meta) return;
    for (let i = 0; i < meta.parts; i++) await S('media').delete(mk + '.p' + i);
    await S('mediameta').delete(mk);
  }
  const cleanRecord = (rec, key) => {
    const [date, owner, task] = key.split('/');
    const items = (Array.isArray(rec.items) ? rec.items : []).slice(0, task === 'photo' ? 60 : 300)
      .filter(i => i && /^[\w-]{1,40}$/.test(String(i.id)))
      .map(i => ({
        id: String(i.id), kind: task, at: str(i.at, 40), size: num(i.size), source: str(i.source, 20), rack: str(i.rack, 40), dur: num(i.dur), type: str(i.type, 60),
        thumb: typeof i.thumb === 'string' && i.thumb.startsWith('data:image/') && i.thumb.length < 20000 ? i.thumb : '', noFile: !!i.noFile
      }));
    return { key: date + '|' + owner + '|' + task, date, owner, ownerName: str(rec.ownerName, 40), taskId: task, items, updatedAt: str(rec.updatedAt, 40) };
  };
  /* sirf wahi photo/video gine jaate hain jinki file server par hai */
  const verified = async (key, items) => { let n = 0; for (const i of items.slice(0, 60)) if (await S('mediameta').get(key + '/' + i.id, { type: 'json' })) n++; return n; };
  const teamFlag = async date => (await S('teamtask').get(date, { type: 'json' })) || null;
  const strip = r => Object.assign({}, r, { items: r.items.map(i => ({ id: i.id, kind: i.kind, at: i.at, rack: i.rack })) });

  return async function handler(req) {
    try {
      const url = new URL(req.url), q = url.searchParams;
      const route = url.pathname.replace(/^\/api/, '').replace(/\/+$/, '') || '/';
      const method = req.method;
      const body = async () => { try { return await req.json(); } catch (e) { return null; } };

      /* ---- Login ---- */
      if (route === '/login' && method === 'POST') {
        const ip = req.headers.get('x-nf-client-connection-ip') || req.headers.get('x-forwarded-for') || 'x';
        const t = tries.get(ip) || { n: 0, at: Date.now() };
        if (Date.now() - t.at > 600000) { t.n = 0; t.at = Date.now(); }
        if (t.n >= 10) return fail(429, 'Bahut zyada galat koshish. 10 minute baad try karein.');
        const b = (await body()) || {}, code = str(b.code, 12).trim(), pass = cleanPass(b.pass);
        let u = baseUsers().find(x => x.code === code && cleanPass(x.pass) === pass);
        if (!u) { const e = (await extraUsers()).find(x => x.code === code && x.hash === hashPass(code, pass)); if (e) u = { code: e.code, name: e.name, admin: false }; }
        if (!u) { t.n++; tries.set(ip, t); return fail(401, 'Employee code ya password galat hai.'); }
        tries.delete(ip);
        return json({ token: sign({ c: u.code, n: u.name, a: !!u.admin, e: Date.now() + TOKEN_HOURS * 3600000 }), user: { code: u.code, name: u.name, admin: !!u.admin } });
      }

      const me = verify((req.headers.get('authorization') || '').replace(/^Bearer\s+/i, ''));
      if (!me) return fail(401, 'Login ki zarurat hai.');
      const own = c => me.a || c === me.c;

      /* ---- Employees (Admin) ---- */
      if (route === '/roster' && method === 'GET') { if (!me.a) return fail(403, 'Sirf Admin.'); return json({ employees: await people() }); }
      if (route === '/employees' && method === 'POST') {
        if (!me.a) return fail(403, 'Sirf Admin.');
        const b = (await body()) || {}, name = str(b.name, 40).trim(), code = str(b.code, 12).trim(), pass = cleanPass(b.pass);
        if (!name || !/^\d{3,10}$/.test(code) || pass.length < 4) return fail(400, 'Naam, 3-10 digit code aur kam se kam 4 akshar ka password daalein.');
        if (baseUsers().some(u => u.code === code) || (await extraUsers()).some(u => u.code === code)) return fail(409, 'Ye employee code pehle se hai.');
        const list = await extraUsers(); list.push({ code, name, hash: hashPass(code, pass) });
        await S('meta').setJSON('employees', list);
        return json({ ok: true });
      }
      if (route === '/employees' && method === 'DELETE') {
        if (!me.a) return fail(403, 'Sirf Admin.');
        const code = str(q.get('code'), 12);
        await S('meta').setJSON('employees', (await extraUsers()).filter(u => u.code !== code));
        return json({ ok: true });
      }

      /* ---- Master product list ---- */
      if (route === '/master' && method === 'GET') return json((await S('meta').get('master', { type: 'json' })) || {});
      if (route === '/master' && method === 'PUT') {
        if (!me.a) return fail(403, 'Sirf Admin.');
        const b = await body(); if (!b || typeof b !== 'object' || Array.isArray(b)) return fail(400, 'Galat data.');
        await S('meta').setJSON('master', b); return json({ ok: true });
      }

      /* ---- Presence + activity log ---- */
      if (route === '/ping' && method === 'POST') {
        const b = (await body()) || {};
        const evs = (Array.isArray(b.events) ? b.events : []).slice(0, 40).map(e => ({ t: str(e && e.t, 40), m: str(e && e.m, 160) })).filter(e => e.m);
        const old = (await S('presence').get(me.c, { type: 'json' })) || {};
        await S('presence').setJSON(me.c, { code: me.c, name: me.n, lastSeen: Date.now(), activity: str(b.activity, 120), events: (old.events || []).concat(evs).slice(-60) });
        if (evs.length && DATE_RE.test(String(b.date))) {
          const k = b.date + '/' + me.c, log = (await S('log').get(k, { type: 'json' })) || [];
          await S('log').setJSON(k, log.concat(evs).slice(-400));
        }
        return json({ ok: true, now: Date.now(), team: DATE_RE.test(String(b.date)) ? await teamFlag(b.date) : null });
      }
      if (route === '/log' && method === 'GET') {
        const date = q.get('date'), owner = str(q.get('owner'), 12);
        if (!DATE_RE.test(String(date)) || !own(owner)) return fail(400, 'Galat request.');
        return json({ events: (await S('log').get(date + '/' + owner, { type: 'json' })) || [] });
      }

      /* ---- Live tracking (Admin) ---- */
      if (route === '/live' && method === 'GET') {
        if (!me.a) return fail(403, 'Sirf Admin.');
        const date = q.get('date'), since = str(q.get('since'), 40);
        if (!DATE_RE.test(String(date))) return fail(400, 'Galat date.');
        const out = [];
        for (const p of await people()) {
          const pr = (await S('presence').get(p.code, { type: 'json' })) || {};
          const ph = await S('records').get(date + '/' + p.code + '/photo', { type: 'json' });
          const vd = await S('records').get(date + '/' + p.code + '/video', { type: 'json' });
          const pItems = ph ? ph.items : [], racks = {};
          pItems.forEach(i => { const k = i.rack || 'Bina naam'; racks[k] = (racks[k] || 0) + 1; });
          const its = (await S('items').get(p.code, { type: 'json' })) || [];
          out.push({
            code: p.code, name: p.name, lastSeen: pr.lastSeen || 0, activity: pr.activity || '', events: (pr.events || []).slice(-12),
            photos: pItems.length, videos: vd ? vd.items.length : 0, racks, checks: (await S('checks').get(date + '/' + p.code, { type: 'json' })) || {},
            products: its.filter(i => String(i.savedAt || '') >= since).length,
            thumbs: pItems.filter(i => i.thumb).slice(-3).map(i => ({ thumb: i.thumb, rack: i.rack || '' }))
          });
        }
        return json({ now: Date.now(), team: await teamFlag(date), people: out });
      }

      /* ---- Task records (photo / video list) ---- */
      if (route === '/summary' && method === 'GET') {
        if (!me.a) return fail(403, 'Sirf Admin.');
        const date = q.get('date'); if (!DATE_RE.test(String(date))) return fail(400, 'Galat date.');
        const { blobs } = await S('records').list({ prefix: date + '/' });
        const records = [];
        for (const b of blobs) { const r = await S('records').get(b.key, { type: 'json' }); if (r) records.push(strip(r)); }
        const checks = {}, cl = await S('checks').list({ prefix: date + '/' });
        for (const b of cl.blobs) checks[b.key.split('/')[1]] = (await S('checks').get(b.key, { type: 'json' })) || {};
        return json({ records, checks, team: await teamFlag(date) });
      }
      if (route === '/records' && method === 'GET') {
        const date = q.get('date'), owner = str(q.get('owner'), 12);
        if (!DATE_RE.test(String(date)) || !own(owner)) return fail(400, 'Galat request.');
        const records = [];
        for (const t of ['photo', 'video']) { const r = await S('records').get(date + '/' + owner + '/' + t, { type: 'json' }); if (r) records.push(r); }
        return json({ records });
      }
      if (route === '/record' && method === 'PUT') {
        const key = str(q.get('key'), 80);
        if (!REC_KEY_RE.test(key) || !own(key.split('/')[1])) return fail(400, 'Galat request.');
        const b = await body(); if (!b) return fail(400, 'Galat data.');
        const rec = cleanRecord(b, key), old = await S('records').get(key, { type: 'json' });
        const keep = new Set(rec.items.map(i => i.id));
        for (const i of (old ? old.items : [])) if (!keep.has(i.id)) await deleteMedia(key + '/' + i.id);
        await S('records').setJSON(key, rec);
        /* koi ek employee photo + video pura kare to sabke liye Morning task pura */
        const [dd, oo, tt] = key.split('/');
        if (!(await teamFlag(dd)) && rec.items.length >= (tt === 'photo' ? PHOTO_MIN : VIDEO_MIN)) {
          const other = await S('records').get(dd + '/' + oo + '/' + (tt === 'photo' ? 'video' : 'photo'), { type: 'json' });
          const oKey = dd + '/' + oo + '/' + (tt === 'photo' ? 'video' : 'photo');
          const ph = tt === 'photo' ? await verified(key, rec.items) : other ? await verified(oKey, other.items) : 0;
          const vd = tt === 'video' ? await verified(key, rec.items) : other ? await verified(oKey, other.items) : 0;
          if (ph >= PHOTO_MIN && vd >= VIDEO_MIN) {
            const who = (await people()).find(x => x.code === oo);
            await S('teamtask').setJSON(dd, { by: oo, byName: who ? who.name : str(rec.ownerName, 40) || oo, at: new Date().toISOString() });
          }
        }
        return json({ ok: true });
      }

      /* ---- Photo / video file (tukdon me) ---- */
      if (route === '/media' && method === 'PUT') {
        const key = str(q.get('key'), 100), part = Number(q.get('part')), total = Number(q.get('total'));
        if (!MEDIA_KEY_RE.test(key) || !own(key.split('/')[1]) || !(part >= 0) || !(total >= 1) || total > 60 || part >= total) return fail(400, 'Galat request.');
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 4.5 * 1048576) return fail(413, 'Tukda bahut bada.');
        await S('media').set(key + '.p' + part, buf);
        if (part === total - 1) await S('mediameta').setJSON(key, { parts: total, type: str(q.get('type'), 60) });
        return json({ ok: true });
      }
      if (route === '/media' && method === 'GET') {
        const key = str(q.get('key'), 100);
        if (!MEDIA_KEY_RE.test(key) || !own(key.split('/')[1])) return fail(400, 'Galat request.');
        const meta = await S('mediameta').get(key, { type: 'json' });
        if (!meta) return fail(404, 'File server par nahi mili.');
        if (q.get('info')) return json(meta);
        const part = Number(q.get('part')), buf = await S('media').get(key + '.p' + part, { type: 'arrayBuffer' });
        if (!buf) return fail(404, 'Tukda nahi mila.');
        return new Response(buf, { headers: { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'private, max-age=3600' } });
      }

      /* ---- Roz ke checks: Expiry checking, Inventory ---- */
      if (route === '/check' && method === 'PUT') {
        const date = q.get('date'), owner = str(q.get('owner'), 12);
        if (!DATE_RE.test(String(date)) || owner !== me.c) return fail(400, 'Galat request.');
        if (Math.abs(Date.parse(date + 'T12:00:00Z') - Date.now()) > 3 * 86400000) return fail(400, 'Sirf aaj ka task badal sakte hain.');
        const b = (await body()) || {}, old = (await S('checks').get(date + '/' + owner, { type: 'json' })) || {}, out = {};
        for (const id of CHECK_IDS) if (b[id] && typeof b[id] === 'object') out[id] = { at: old[id] ? old[id].at : new Date().toISOString(), note: str(b[id].note, 200) };
        await S('checks').setJSON(date + '/' + owner, out);
        return json({ ok: true, checks: out });
      }
      if (route === '/checks' && method === 'GET') {
        const date = q.get('date'), owner = str(q.get('owner'), 12);
        if (!DATE_RE.test(String(date)) || !own(owner)) return fail(400, 'Galat request.');
        return json({ checks: (await S('checks').get(date + '/' + owner, { type: 'json' })) || {}, team: await teamFlag(date) });
      }

      /* ---- Expiry items ---- */
      if (route === '/items' && method === 'GET') {
        if (q.get('all')) { if (!me.a) return fail(403, 'Sirf Admin.'); let all = []; for (const p of await people()) all = all.concat((await S('items').get(p.code, { type: 'json' })) || []); return json({ items: all }); }
        const owner = str(q.get('owner'), 12); if (!own(owner)) return fail(403, 'Allowed nahi.');
        return json({ items: (await S('items').get(owner, { type: 'json' })) || [] });
      }
      if (route === '/items' && method === 'PUT') {
        const owner = str(q.get('owner'), 12); if (!/^\d{3,10}$/.test(owner) || !own(owner)) return fail(403, 'Allowed nahi.');
        const b = await body(); if (!b || !Array.isArray(b.items) || b.items.length > 3000) return fail(400, 'Galat data.');
        await S('items').setJSON(owner, b.items.filter(i => i && typeof i.id === 'string' && /^\d{8,14}$/.test(String(i.ean || ''))));
        return json({ ok: true });
      }

      return fail(404, 'Ye rasta nahi hai.');
    } catch (e) {
      return fail(500, 'Server error: ' + (e && e.message ? e.message : 'unknown'));
    }
  };
}

export default async (req) => {
  const { getStore } = await import('@netlify/blobs');
  return createHandler(getStore)(req);
};
export const config = { path: '/api/*' };
