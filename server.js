// เซิร์ฟเวอร์: รับสัญญาณจาก Roblox + ระบบล็อกอิน + หลังบ้านแอดมิน + เสิร์ฟหน้าเว็บ
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const API_KEY = process.env.API_KEY || 'change-me';
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TIMEOUT = 60 * 1000;
// ตั้ง DATA_DIR เป็นที่เมาท์ดิสก์ถาวร (เช่น /var/data บน Render) ข้อมูลจะไม่หายตอน deploy/restart
const DIR = process.env.DATA_DIR || __dirname;
try { fs.mkdirSync(DIR, { recursive: true }); } catch {}
const DATA = path.join(DIR, 'data.json');
const USERS = path.join(DIR, 'users.json');
const NOTICES = path.join(DIR, 'notices.json');
const SUPPORT = path.join(DIR, 'support.json');

const load = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return {}; } };
const db = load(DATA), users = load(USERS);
const timers = {};
const saveFile = (f, obj) => { clearTimeout(timers[f]); timers[f] = setTimeout(() => fs.writeFile(f, JSON.stringify(obj), () => {}), 500); };
const save = () => saveFile(DATA, db);
const saveUsers = () => saveFile(USERS, users);
const notices = (() => { const d = load(NOTICES); return Array.isArray(d) ? d : []; })();
const saveNotices = () => saveFile(NOTICES, notices);
// ลิงก์ช่วยเหลือ: Facebook หลัก / Facebook สำรอง / Discord
const support = Object.assign({ fbMain: '', fbBackup: '', discord: '' }, load(SUPPORT));
const saveSupport = () => saveFile(SUPPORT, support);
// อันดับลูกค้าเติม Souls สูงสุด (แสดงบนแท่นหน้าแรก): [{ name: ชื่อ Roblox, amount: จำนวน Souls }] สูงสุด 3 อันดับ
const TOPUPS = path.join(DIR, 'topups.json');
const topups = (() => { const d = load(TOPUPS); return Array.isArray(d) ? d : []; })();
const saveTopups = () => saveFile(TOPUPS, topups);

/* ---------- รหัสผ่าน / บัญชีแอดมินเริ่มต้น ---------- */
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) =>
  ({ salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') });
const checkPw = (pw, u) => {
  const a = crypto.scryptSync(pw, u.salt, 64), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
(function ensureAdmin() {
  const name = (process.env.ADMIN_USER || 'admin').toLowerCase();
  let pw = process.env.ADMIN_PASS;
  if (users[name] && !pw) return;
  if (!pw) { pw = crypto.randomBytes(6).toString('hex'); console.log(`[setup] ไม่ได้ตั้ง ADMIN_PASS ใช้รหัสชั่วคราว -> ${name} / ${pw}`); }
  users[name] = { username: name, ...hashPw(pw), role: 'admin', createdAt: (users[name] || {}).createdAt || Date.now() };
  saveUsers();
})();

/* ---------- เซสชัน ---------- */
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = u => { const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 7 * 864e5 })).toString('base64url'); return p + '.' + sign(p); };
function readToken(t) {
  if (!t) return null;
  const [p, sig] = t.split('.'); if (!p || !sig) return null;
  const ok = sign(p);
  if (sig.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(ok))) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url')); return d.exp > Date.now() ? d.u : null; } catch { return null; }
}
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0]));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use((req, res, next) => { const u = readToken(cookies(req).sid); req.user = u && users[u] ? users[u] : null; next(); });

const needUser = (q, s, n) => q.user ? n() : s.status(401).json({ error: 'login required' });
const needAdmin = (q, s, n) => !q.user ? s.status(401).json({ error: 'login required' })
  : q.user.role === 'admin' ? n() : s.status(403).json({ error: 'forbidden' });
const apiKey = (req, res, next) => req.get('x-api-key') === API_KEY ? next() : res.status(401).json({ error: 'unauthorized' });

const fails = new Map();
app.post('/api/login', (req, res) => {
  const ip = req.ip, f = fails.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - f.t > 600000) { f.n = 0; f.t = Date.now(); }
  if (f.n >= 10) return res.status(429).json({ error: 'พยายามบ่อยเกินไป ลองใหม่ใน 10 นาที' });
  const { username, password } = req.body || {};
  const u = users[String(username || '').toLowerCase()];
  if (!u || typeof password !== 'string' || !checkPw(password, u)) {
    f.n++; fails.set(ip, f);
    return res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }
  fails.delete(ip);
  res.setHeader('Set-Cookie', `sid=${makeToken(u.username)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${req.secure ? '; Secure' : ''}`);
  res.json({ ok: true, role: u.role });
});
app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  res.json({ ok: true });
});
app.get('/api/me', needUser, (req, res) => res.json({ username: req.user.username, role: req.user.role }));

/* ---------- ข้อมูลผู้เล่น ---------- */
const isOnline = p => !p.blocked && !p.left && Date.now() - p.lastSeen < TIMEOUT;
// @ชื่อผู้ใช้ Roblox: เห็นจริงได้เฉพาะคนที่ล็อกอินด้วยชื่อผู้ใช้เดียวกับ p.name (หรือหลังบ้านแอดมิน)
// คนอื่นจะได้ข้อความสุ่มความยาวเท่าเดิมไปแทน (เบลอที่หน้าเว็บ) เพื่อไม่ให้ชื่อจริงหลุดไปที่ฝั่งเบราว์เซอร์
const canSeeName = (p, u) => !!u && String(u.username).toLowerCase() === String(p.name || '').toLowerCase();
const maskName = p => {
  let x = (Number(p.userId) * 2654435761) >>> 0, out = '';
  for (let i = 0, n = Math.min(String(p.name || '').length || 8, 20); i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out += 'abcdefghijklmnopqrstuvwxyz'[x % 26];
  }
  return out;
};
const queuePos = p => !p.farm || p.farm.status !== 'queue' ? 0
  : 1 + Object.values(db).filter(o => !o.blocked && o.farm && o.farm.status === 'queue' && (o.farm.queuedAt || 0) < (p.farm.queuedAt || 0)).length;
const view = (p, viewer, full) => ({
  userId: p.userId, displayName: p.displayName,
  ...(full || canSeeName(p, viewer) ? { name: p.name, nameHidden: false } : { name: maskName(p), nameHidden: true }),
  online: isOnline(p), lastSeen: p.lastSeen, placeId: p.placeId, lookingFor: p.lookingFor || '',
  firstSeen: p.firstSeen || p.lastSeen, blocked: !!p.blocked,
  farm: p.farm ? { ...p.farm, status: p.farm.status || 'working', progress: p.progress || {} } : null, now: Date.now(), playMs: p.playMs || 0,
  items: p.items || [], level: p.level || null,
  units: p.units || [], stage: p.stage || '',
  history: p.history || [],
  match: p.match || null, characters: p.characters || [], bag: p.bag || [], received: p.received || []
});
// ค้นหาด้วย @ชื่อ ได้เฉพาะของตัวเอง (กันการเดาชื่อของคนอื่น)
const match = (p, q, viewer, full) => !q || ((full || canSeeName(p, viewer)) && p.name.toLowerCase().includes(q)) ||
  p.displayName.toLowerCase().includes(q) || String(p.userId) === q;
const sorted = a => a.sort((x, y) => y.online - x.online || y.lastSeen - x.lastSeen);
const addPlay = old => {
  if (!old) return 0;
  const gap = Date.now() - old.lastSeen;
  return (old.playMs || 0) + (!old.left && gap <= TIMEOUT ? gap : 0);
};

app.post('/api/heartbeat', apiKey, (req, res) => {
  const { placeId, jobId, players } = req.body || {};
  for (const x of players || []) {
    if (db[x.userId] && db[x.userId].blocked) continue;
    db[x.userId] = {
      userId: x.userId, name: x.name, displayName: x.displayName || x.name,
      placeId, jobId, lastSeen: Date.now(), left: false,
      firstSeen: (db[x.userId] || {}).firstSeen || Date.now(),
      farm: (db[x.userId] || {}).farm,
      playMs: addPlay(db[x.userId]),
      items: (db[x.userId] || {}).items, level: (db[x.userId] || {}).level,
      units: (db[x.userId] || {}).units, collection: (db[x.userId] || {}).collection,
      history: (db[x.userId] || {}).history || [],
      received: (db[x.userId] || {}).received, progress: (db[x.userId] || {}).progress, match: (db[x.userId] || {}).match, characters: (db[x.userId] || {}).characters, bag: (db[x.userId] || {}).bag
    };
  }
  save(); res.json({ ok: true });
});
app.post('/api/offline', apiKey, (req, res) => {
  const { jobId, userIds } = req.body || {};
  for (const id of userIds || []) { const p = db[id]; if (p && p.jobId === jobId) p.left = true; }
  save(); res.json({ ok: true });
});

// เลเวลผู้เล่น (จำนวนเต็มบวก) ถ้าค่าไม่ถูกต้องจะใช้ค่าเดิม
const cleanLevel = v => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n > 0 && n < 100000 ? n : undefined; };
const cleanItems = a => !Array.isArray(a) ? null : a.slice(0, 20)
  .filter(i => i && typeof i.label === 'string' && Number.isFinite(i.value))
  .map(i => ({ label: i.label.slice(0, 40), value: i.value, gain: 0 }));

// ข้อมูลแมตช์ / ตัวละคร / กระเป๋า (สคริปต์ฝั่งผู้เล่นส่งมา ถ้ายังไม่ส่งจะเป็นค่าว่าง)
const cStr = (v, n) => typeof v === 'string' ? v.trim().slice(0, n) : '';
const cleanMatch = m => {
  if (!m || typeof m !== 'object') return null;
  const w = Number(m.wave);
  return { inMatch: m.inMatch !== false, mode: cStr(m.mode, 40), map: cStr(m.map, 60), difficulty: cStr(m.difficulty, 30),
    tier: cStr(String(m.tier == null ? '' : m.tier), 10), wave: Number.isFinite(w) ? w : null, party: Math.max(0, Math.min(20, Number(m.party) || 0)) };
};
const cleanChars = a => !Array.isArray(a) ? null : a.slice(0, 12).filter(c => c && typeof c.name === 'string')
  .map(c => ({ name: c.name.slice(0, 40), level: Number.isFinite(Number(c.level)) ? Number(c.level) : null }));
// ยูนิตที่ใส่อยู่ในทีม (สูงสุด 6 ช่อง) และยูนิตทั้งหมดในหน้า Collection
const cleanUnits = a => !Array.isArray(a) ? null : a.slice(0, 6).filter(u => u && typeof u.name === 'string')
  .map(u => ({ slot: Math.max(0, Math.min(6, Math.floor(Number(u.slot)) || 0)), name: u.name.slice(0, 40), level: Number.isFinite(Number(u.level)) ? Number(u.level) : null,
    image: /^\d{5,20}$/.test(String(u.image)) ? String(u.image) : '' }));
const cleanCollection = a => !Array.isArray(a) ? null : a.slice(0, 400).filter(u => u && typeof u.name === 'string')
  .map(u => ({ name: u.name.slice(0, 40), level: Number.isFinite(Number(u.level)) ? Number(u.level) : null }));
const cleanBag = a => !Array.isArray(a) ? null : a.slice(0, 100)
  .filter(i => i && typeof i.label === 'string' && Number.isFinite(Number(i.value)))
  .map(i => ({ label: i.label.slice(0, 40), value: Number(i.value), ...(typeof i.cat === 'string' && i.cat ? { cat: i.cat.slice(0, 12) } : {}), image: /^\d{5,20}$/.test(String(i.image)) ? String(i.image) : '' }));
// % ความสำเร็จของการันตี อ่านจากเกม เช่น { misty_g: 40, megumin_g: 100 }
const cleanProgress = o => {
  if (!o || typeof o !== 'object') return null;
  const r = {};
  for (const k of GUARANTEE) if (k in o) r[k] = Math.max(0, Math.min(100, Math.round(Number(o[k]) || 0)));
  return r;
};
const keep = (body, key, clean, old) => key in body ? (clean(body[key]) || undefined) : (old && old[key]);

// กรองประวัติการเล่นแต่ละรอบ { gain: ตัวเลขที่ได้เพิ่ม, label: 'summer pearls' }
const cleanLog = l => {
  if (!l || typeof l !== 'object') return null;
  const gain = Number(l.gain);
  if (!Number.isFinite(gain) || gain <= 0) return null;
  const label = typeof l.label === 'string' && l.label.trim() ? l.label.trim().slice(0, 40) : 'summer pearls';
  const stage = cStr(l.stage, 60);
  return { label, gain, time: Date.now(), ...(stage ? { stage } : {}) };
};

// สคริปต์ฝั่งผู้เล่น
// ข้อมูลที่ส่งกลับให้สคริปต์ในเกม: บล็อกหรือไม่ / เวลาเซิร์ฟเวอร์ / เวลาจบงาน (ใช้เตะออกเมื่อหมดเวลา)
const pingReply = p => ({
  ok: true, blocked: !!(p && p.blocked), serverTime: Date.now(),
  farm: p && p.farm && (p.farm.status || 'working') === 'working' ? { endsAt: p.farm.endsAt || null } : null
});
app.post('/api/ping', (req, res) => {
  const { userId, name, displayName, placeId, jobId, lookingFor, items, log } = req.body || {};
  const body = req.body || {};
  if (!Number.isInteger(userId) || userId <= 0 || typeof name !== 'string' || name.length > 50)
    return res.status(400).json({ error: 'bad request' });
  const old = db[userId];
  if (old && old.blocked) return res.json(pingReply(old));

  const parsedLog = cleanLog(log);
  if (!parsedLog && old && !old.left && Date.now() - old.lastSeen < 5000) return res.json(pingReply(old));

  let history = (old && Array.isArray(old.history)) ? [...old.history] : [];
  if (parsedLog) {
    history.unshift(parsedLog);
    if (history.length > 50) history.length = 50; // เก็บสูงสุด 50 รอบล่าสุด
  }

  db[userId] = {
    userId, name, displayName: String(displayName || name).slice(0, 50),
    placeId, jobId, lookingFor: String(lookingFor || '').slice(0, 100),
    lastSeen: Date.now(), left: false, firstSeen: (old && old.firstSeen) || Date.now(),
    farm: old && old.farm,
    playMs: addPlay(old),
    items: cleanItems(items) || (old && old.items),
    level: cleanLevel(body.level) ?? (old && old.level),
    units: keep(body, 'units', cleanUnits, old), collection: keep(body, 'collection', cleanCollection, old),
    stage: cStr(body.stage, 60) || undefined, // ชื่อด่านที่กำลังเล่น ส่งมาเฉพาะตอนอยู่ในด่าน (กลับ Lobby แล้วจะว่าง)
    history,
    received: keep(body, 'received', cleanBag, old), progress: keep(body, 'progress', cleanProgress, old), match: keep(body, 'match', cleanMatch, old), characters: keep(body, 'characters', cleanChars, old), bag: keep(body, 'bag', cleanBag, old)
  };
  save(); res.json(pingReply(db[userId]));
});

app.get('/api/players', needUser, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  res.json(sorted(Object.values(db).filter(p => !p.blocked && match(p, q, req.user)).map(p => view(p, req.user))).slice(0, 100));
});
// collection ใหญ่ จึงส่งเฉพาะตอนเปิดโปรไฟล์ ไม่ใส่ในรายชื่อผู้เล่น
app.get('/api/player/:id', needUser, (req, res) => {
  const p = db[req.params.id];
  p && !p.blocked ? res.json({ ...view(p, req.user), queuePos: queuePos(p), collection: p.collection || [] }) : res.status(404).json({ error: 'not found' });
});
app.get('/api/stats', needUser, (req, res) => {
  const all = Object.values(db).filter(p => !p.blocked);
  res.json({ total: all.length, online: all.filter(isOnline).length });
});
// แถบ รอคิว / กำลังทำ / ยกเลิก
const jobsOf = (viewer, full) => {
  const all = Object.values(db).filter(p => (full || !p.blocked) && p.farm);
  const by = st => all.filter(p => (p.farm.status || 'working') === st);
  const put = (a, extra) => a.map((p, i) => ({ ...view(p, viewer, full), ...extra(p, i) }));
  return {
    queue: put(by('queue').sort((a, b) => (a.farm.queuedAt || 0) - (b.farm.queuedAt || 0)), (p, i) => ({ queuePos: i + 1 })),
    working: put(by('working').sort((a, b) => (a.farm.endsAt || Infinity) - (b.farm.endsAt || Infinity)), () => ({})),
    cancelled: put(by('cancelled').sort((a, b) => (b.farm.cancelledAt || 0) - (a.farm.cancelledAt || 0)), () => ({}))
  };
};
app.get('/api/jobs', needUser, (req, res) => res.json(jobsOf(req.user, false)));

// ลิงก์ Support: ทุกคนที่ล็อกอินดูได้ แอดมินเป็นคนแก้
app.get('/api/support', needUser, (req, res) => res.json(support));

// ประกาศ/แจ้งเตือน: ทุกคนที่ล็อกอินดูได้ แอดมินเป็นคนสร้าง
app.get('/api/notices', needUser, (req, res) => res.json(notices.slice(0, 30)));

const avatarCache = {};
app.get('/api/avatars', needUser, async (req, res) => {
  const ids = String(req.query.ids || '').split(',').map(Number).filter(n => Number.isInteger(n) && n > 0).slice(0, 100);
  const need = ids.filter(id => !avatarCache[id] || Date.now() - avatarCache[id].t > 3600e3);
  if (need.length) {
    try {
      const r = await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=' + need.join(',') + '&size=150x150&format=Png&isCircular=false');
      const j = await r.json();
      for (const d of j.data || []) if (d.state === 'Completed' && d.imageUrl) avatarCache[d.targetId] = { url: d.imageUrl, t: Date.now() };
    } catch {}
  }
  const out = {}; for (const id of ids) if (avatarCache[id]) out[id] = avatarCache[id].url;
  res.json(out);
});

// รูปยูนิต: สคริปต์ส่งเลข asset id มา แล้วให้ Roblox แปลงเป็นลิงก์รูป (แคชไว้ ไม่ยิงซ้ำ)
const unitImgCache = {};
const wikiImgCache = {};
app.get('/api/wiki-images', needUser, async (req, res) => {
  const names = [...new Set(String(req.query.names || '').split('|').map(x => decodeURIComponent(x).trim()).filter(Boolean))].slice(0, 50);
  const out = {};
  for (const name of names) {
    const key = name.toLowerCase();
    if (wikiImgCache[key] && Date.now() - wikiImgCache[key].t < 86400e3) { if (wikiImgCache[key].url) out[name] = wikiImgCache[key].url; continue; }
    let url = null;
    try {
      const api = 'https://animeadventures.fandom.com/api.php?action=query&generator=search&gsrnamespace=6&gsrsearch=' + encodeURIComponent(name) + '&gsrlimit=5&prop=imageinfo&iiprop=url&format=json';
      const j = await (await fetch(api, { headers: { 'User-Agent': 'PhantomShop/1.0' } })).json();
      const pages = Object.values(j.query && j.query.pages || {});
      const hit = pages.find(p => String(p.title || '').toLowerCase().includes(name.toLowerCase()));
      url = hit && hit.imageinfo && hit.imageinfo[0] && hit.imageinfo[0].url || null;
    } catch {}
    if (!url) url = 'https://animeadventures.fandom.com/wiki/Special:FilePath/' + encodeURIComponent(name) + '.png';
    wikiImgCache[key] = { url, t: Date.now() }; if (url) out[name] = url;
  }
  res.json(out);
});
app.get('/api/unit-images', needUser, async (req, res) => {
  const ids = [...new Set(String(req.query.ids || '').split(',').filter(x => /^\d{5,20}$/.test(x)))].slice(0, 30);
  const need = ids.filter(id => !unitImgCache[id] || Date.now() - unitImgCache[id].t > (unitImgCache[id].url ? 6 * 3600e3 : 600e3));
  if (need.length) {
    try {
      const r = await fetch('https://thumbnails.roblox.com/v1/assets?assetIds=' + need.join(',') + '&returnPolicy=PlaceHolder&size=150x150&format=Png&isCircular=false');
      const j = await r.json();
      const got = {};
      for (const d of j.data || []) if (d.state === 'Completed' && d.imageUrl) got[d.targetId] = d.imageUrl;
      for (const id of need) unitImgCache[id] = { url: got[id] || null, t: Date.now() };
    } catch {}
  }
  const out = {}; for (const id of ids) if (unitImgCache[id] && unitImgCache[id].url) out[id] = unitImgCache[id].url;
  res.json(out);
});


/* ---------- อันดับเติม Souls สูงสุด ---------- */
const maskTop = n => n.length <= 4 ? n[0] + '***' : n.slice(0, 2) + '***' + n.slice(-2);
const bodyCache = {}, idCache = {};
async function robloxIdOf(name) {
  const k = name.toLowerCase();
  if (idCache[k] && Date.now() - idCache[k].t < 6 * 3600e3) return idCache[k].id;
  try {
    const r = await fetch('https://users.roblox.com/v1/usernames/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ usernames: [name], excludeBannedUsers: false }) });
    const j = await r.json(); const id = j.data && j.data[0] ? j.data[0].id : null;
    idCache[k] = { id, t: Date.now() }; return id;
  } catch { return null; }
}
async function bodyOf(id) {
  if (!id) return null;
  if (bodyCache[id] && Date.now() - bodyCache[id].t < 3600e3) return bodyCache[id].url;
  try {
    const r = await fetch('https://thumbnails.roblox.com/v1/users/avatar?userIds=' + id + '&size=420x420&format=Png&isCircular=false');
    const j = await r.json(); const d = j.data && j.data[0];
    const url = d && d.state === 'Completed' ? d.imageUrl : null;
    if (url) bodyCache[id] = { url, t: Date.now() };
    return url;
  } catch { return null; }
}
app.get('/api/topups', needUser, async (req, res) => {
  const top = topups.slice().sort((a, b) => b.amount - a.amount).slice(0, 3);
  const out = await Promise.all(top.map(async (t, i) => {
    const id = await robloxIdOf(t.name);
    return { rank: i + 1, name: req.user.role === 'admin' ? t.name : maskTop(t.name), amount: t.amount, userId: id, img: await bodyOf(id) };
  }));
  res.json(out);
});
// แอดมินดูชื่อจริงที่ตั้งไว้ (ไม่ถูกปิดบัง) เพื่อใช้แก้ไข
app.get('/api/admin/topups', needAdmin, (req, res) => res.json(topups));
app.put('/api/admin/topups', needAdmin, (req, res) => {
  const a = Array.isArray((req.body || {}).list) ? req.body.list : null;
  if (!a) return bad(res, 'ข้อมูลไม่ถูกต้อง');
  const next = [];
  for (const x of a.slice(0, 3)) {
    const name = String(x && x.name || '').trim();
    const amount = Math.round(Number(x && x.amount));
    if (!name && !x.amount) continue;
    if (!/^[A-Za-z0-9_]{3,20}$/.test(name)) return bad(res, 'ชื่อ Roblox ไม่ถูกต้อง: ' + name);
    if (!Number.isFinite(amount) || amount < 0 || amount > 100000000) return bad(res, 'จำนวน Souls ไม่ถูกต้อง');
    next.push({ name, amount });
  }
  topups.length = 0; topups.push(...next); saveTopups(); res.json(topups);
});

/* ---------- หลังบ้านแอดมิน ---------- */
const pub = u => ({ username: u.username, role: u.role, createdAt: u.createdAt });
const validName = n => /^[A-Za-z0-9_.-]{3,20}$/.test(n || '');
const validPw = p => typeof p === 'string' && p.length >= 6 && p.length <= 100;
const adminCount = () => Object.values(users).filter(u => u.role === 'admin').length;
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

app.get('/api/admin/overview', needAdmin, (req, res) => {
  const all = Object.values(db);
  const st = k => all.filter(p => p.farm && (p.farm.status || 'working') === k).length;
  res.json({ players: all.length, online: all.filter(isOnline).length, blocked: all.filter(p => p.blocked).length, users: Object.keys(users).length,
    queue: st('queue'), working: st('working'), cancelled: st('cancelled') });
});
app.get('/api/admin/users', needAdmin, (req, res) => res.json(Object.values(users).map(pub)));
app.post('/api/admin/users', needAdmin, (req, res) => {
  const { username, password, role } = req.body || {};
  const n = String(username || '').toLowerCase();
  if (!validName(n)) return bad(res, 'ชื่อผู้ใช้ต้องเป็น a-z 0-9 _ . - ยาว 3-20 ตัว');
  if (!validPw(password)) return bad(res, 'รหัสผ่านต้องยาว 6 ตัวขึ้นไป');
  if (users[n]) return bad(res, 'มีชื่อผู้ใช้นี้แล้ว', 409);
  users[n] = { username: n, ...hashPw(password), role: role === 'admin' ? 'admin' : 'user', createdAt: Date.now() };
  saveUsers(); res.json(pub(users[n]));
});
app.patch('/api/admin/users/:u', needAdmin, (req, res) => {
  const u = users[req.params.u]; if (!u) return bad(res, 'ไม่พบผู้ใช้', 404);
  const { password, role } = req.body || {};
  if (password !== undefined) { if (!validPw(password)) return bad(res, 'รหัสผ่านต้องยาว 6 ตัวขึ้นไป'); Object.assign(u, hashPw(password)); }
  if (role !== undefined) {
    if (!['admin', 'user'].includes(role)) return bad(res, 'สิทธิ์ไม่ถูกต้อง');
    if (u.role === 'admin' && role !== 'admin' && adminCount() <= 1) return bad(res, 'ต้องมีแอดมินอย่างน้อย 1 คน');
    u.role = role;
  }
  saveUsers(); res.json(pub(u));
});
app.delete('/api/admin/users/:u', needAdmin, (req, res) => {
  const u = users[req.params.u]; if (!u) return bad(res, 'ไม่พบผู้ใช้', 404);
  if (u.username === req.user.username) return bad(res, 'ลบบัญชีตัวเองไม่ได้');
  if (u.role === 'admin' && adminCount() <= 1) return bad(res, 'ต้องมีแอดมินอย่างน้อย 1 คน');
  delete users[u.username]; saveUsers(); res.json({ ok: true });
});
app.get('/api/admin/jobs', needAdmin, (req, res) => res.json(jobsOf(null, true)));
app.get('/api/admin/players', needAdmin, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  res.json(sorted(Object.values(db).filter(p => match(p, q, null, true)).map(p => view(p, null, true))).slice(0, 200));
});
app.post('/api/admin/players/:id/block', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  p.blocked = !!(req.body || {}).blocked; if (p.blocked) p.left = true;
  save(); res.json(view(p, null, true));
});
const EVENTS = { summer: 'Summer Event', misty: 'Misty Village', misty_g: 'การันตี Misty', megumin_g: 'การันตี Megumin' };
const GUARANTEE = ['misty_g', 'megumin_g']; // ถ้าติ๊กอันนี้ จะตั้งเวลาไม่ได้
const STATUS = ['queue', 'working', 'cancelled']; // รอคิว / กำลังทำ / ยกเลิก
const applyStatus = (f, status, now) => {
  const mins = f.minutes != null ? f.minutes : (f.endsAt && f.startedAt ? Math.round((f.endsAt - f.startedAt) / 60000) : 0);
  const was = f.status || 'working';
  f.minutes = mins; f.status = status;
  if (status === 'working') { f.startedAt = now; f.endsAt = mins ? now + mins * 60000 : null; f.cancelledAt = null; }
  else {
    f.startedAt = null; f.endsAt = null;
    if (status === 'queue') { if (was !== 'queue' || !f.queuedAt) f.queuedAt = now; f.cancelledAt = null; }
    else f.cancelledAt = now;
  }
  return f;
};
app.post('/api/admin/players/:id/farm', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  const body = req.body || {};
  const events = [...new Set(Array.isArray(body.events) ? body.events : [])].filter(k => EVENTS[k]);
  if (!events.length) return bad(res, 'ติ๊กเลือกอย่างน้อย 1 อย่าง');
  const status = STATUS.includes(body.status) ? body.status : 'working';
  const item = events.map(k => EVENTS[k]).join(' + ');
  const mins = events.some(k => GUARANTEE.includes(k)) ? 0 : Math.floor(Number(body.minutes) || 0);
  if (mins < 0 || mins > 43200) return bad(res, 'ระยะเวลาต้องไม่เกิน 30 วัน');
  const prev = p.farm || {};
  const f = { events, item, minutes: mins, status: prev.status || 'working', queuedAt: prev.queuedAt || Date.now() };
  // ถ้าสถานะเดิมเป็นกำลังทำและไม่ได้เปลี่ยน ให้เริ่มนับเวลาใหม่ตามที่ตั้ง (เหมือนเดิม)
  p.farm = applyStatus(f, status, Date.now());
  save(); res.json(view(p, null, true));
});
app.patch('/api/admin/players/:id/farm/status', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p || !p.farm) return bad(res, 'ไม่พบงานของผู้เล่นนี้', 404);
  const status = (req.body || {}).status;
  if (!STATUS.includes(status)) return bad(res, 'สถานะไม่ถูกต้อง');
  applyStatus(p.farm, status, Date.now());
  save(); res.json(view(p, null, true));
});
app.delete('/api/admin/players/:id/farm', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  delete p.farm; save(); res.json(view(p, null, true));
});
app.delete('/api/admin/players/:id', needAdmin, (req, res) => {
  if (!db[req.params.id]) return bad(res, 'ไม่พบผู้เล่น', 404);
  delete db[req.params.id]; save(); res.json({ ok: true });
});

/* ---------- ลิงก์ Support ---------- */
const FB = ['facebook.com', 'fb.com', 'fb.me', 'm.me'];
const SUPPORT_RULES = {
  fbMain: { label: 'Facebook หลัก', hosts: FB },
  fbBackup: { label: 'Facebook สำรอง', hosts: FB },
  discord: { label: 'Discord ช่วยเหลือ', hosts: ['discord.gg', 'discord.com', 'discordapp.com'] }
};
// คืน '' ถ้าเว้นว่าง, null ถ้าลิงก์ไม่ถูกต้อง (รับเฉพาะ http/https และโดเมนที่กำหนด กันลิงก์แปลกๆ)
const cleanLink = (v, hosts) => {
  v = String(v == null ? '' : v).trim().slice(0, 300);
  if (!v) return '';
  if (!/^https?:\/\//i.test(v)) v = 'https://' + v;
  let u; try { u = new URL(v); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const h = u.hostname.toLowerCase();
  return hosts.some(d => h === d || h.endsWith('.' + d)) ? u.href : null;
};
app.put('/api/admin/support', needAdmin, (req, res) => {
  const b = req.body || {}, next = {};
  for (const k of Object.keys(SUPPORT_RULES)) {
    if (b[k] === undefined) { next[k] = support[k] || ''; continue; }
    const v = cleanLink(b[k], SUPPORT_RULES[k].hosts);
    if (v === null) return bad(res, 'ลิงก์ ' + SUPPORT_RULES[k].label + ' ไม่ถูกต้อง (ต้องเป็นลิงก์ของ ' + SUPPORT_RULES[k].hosts[0] + ')');
    next[k] = v;
  }
  Object.assign(support, next); saveSupport(); res.json(support);
});

app.post('/api/admin/notices', needAdmin, (req, res) => {
  const b = req.body || {};
  const title = String(b.title || '').trim().slice(0, 80);
  const body = String(b.body || '').trim().slice(0, 500);
  if (!title) return bad(res, 'กรุณาใส่หัวข้อประกาศ');
  const type = ['info', 'success', 'warning'].includes(b.type) ? b.type : 'info';
  const n = { id: crypto.randomBytes(6).toString('hex'), title, body, type, createdAt: Date.now(), by: req.user.username };
  notices.unshift(n); if (notices.length > 50) notices.length = 50;
  saveNotices(); res.json(n);
});
app.delete('/api/admin/notices/:id', needAdmin, (req, res) => {
  const i = notices.findIndex(n => n.id === req.params.id);
  if (i < 0) return bad(res, 'ไม่พบประกาศ', 404);
  notices.splice(i, 1); saveNotices(); res.json({ ok: true });
});

app.listen(process.env.PORT || 3000, () => console.log('running'));
