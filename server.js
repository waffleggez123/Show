// เซิร์ฟเวอร์: รับสัญญาณจาก Roblox + ระบบล็อกอิน + หลังบ้านแอดมิน + เสิร์ฟหน้าเว็บ
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const API_KEY = process.env.API_KEY || 'change-me';
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TIMEOUT = 60 * 1000;
const DATA = path.join(__dirname, 'data.json');
const USERS = path.join(__dirname, 'users.json');
const NOTICES = path.join(__dirname, 'notices.json');

const load = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return {}; } };
const db = load(DATA), users = load(USERS);
const timers = {};
const saveFile = (f, obj) => { clearTimeout(timers[f]); timers[f] = setTimeout(() => fs.writeFile(f, JSON.stringify(obj), () => {}), 500); };
const save = () => saveFile(DATA, db);
const saveUsers = () => saveFile(USERS, users);
const notices = (() => { const d = load(NOTICES); return Array.isArray(d) ? d : []; })();
const saveNotices = () => saveFile(NOTICES, notices);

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
const VALID_Q = ['queue', 'doing', 'cancel'];

// ส่งข้อมูลผู้เล่นพร้อมตรวจสอบสิทธิ์การดู @username
const view = (p, reqUser) => {
  const canSeeName = reqUser && (reqUser.role === 'admin' || reqUser.username.toLowerCase() === String(p.name || '').toLowerCase());
  return {
    userId: p.userId,
    name: canSeeName ? p.name : '••••••••',
    masked: !canSeeName,
    displayName: p.displayName,
    online: isOnline(p), lastSeen: p.lastSeen, placeId: p.placeId, lookingFor: p.lookingFor || '',
    firstSeen: p.firstSeen || p.lastSeen, blocked: !!p.blocked,
    farm: p.farm || null, now: Date.now(), playMs: p.playMs || 0,
    items: p.items || [],
    history: p.history || [],
    queueStatus: VALID_Q.includes(p.queueStatus) ? p.queueStatus : ''
  };
};

const match = (p, q, reqUser) => {
  if (!q) return true;
  if (p.displayName.toLowerCase().includes(q) || String(p.userId) === q) return true;
  const canSeeName = reqUser && (reqUser.role === 'admin' || reqUser.username.toLowerCase() === String(p.name || '').toLowerCase());
  return canSeeName && p.name.toLowerCase().includes(q);
};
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
    const old = db[x.userId] || {};
    db[x.userId] = {
      userId: x.userId, name: x.name, displayName: x.displayName || x.name,
      placeId, jobId, lastSeen: Date.now(), left: false,
      firstSeen: old.firstSeen || Date.now(),
      farm: old.farm,
      playMs: addPlay(db[x.userId]),
      items: old.items,
      history: old.history || [],
      queueStatus: old.queueStatus || ''
    };
  }
  save(); res.json({ ok: true });
});
app.post('/api/offline', apiKey, (req, res) => {
  const { jobId, userIds } = req.body || {};
  for (const id of userIds || []) { const p = db[id]; if (p && p.jobId === jobId) p.left = true; }
  save(); res.json({ ok: true });
});

const cleanItems = a => !Array.isArray(a) ? null : a.slice(0, 20)
  .filter(i => i && typeof i.label === 'string' && Number.isFinite(i.value))
  .map(i => ({ label: i.label.slice(0, 40), value: i.value, gain: 0 }));

const cleanLog = l => {
  if (!l || typeof l !== 'object') return null;
  const gain = Number(l.gain);
  if (!Number.isFinite(gain) || gain <= 0) return null;
  const label = typeof l.label === 'string' && l.label.trim() ? l.label.trim().slice(0, 40) : 'summer pearls';
  return { label, gain, time: Date.now() };
};

app.post('/api/ping', (req, res) => {
  const { userId, name, displayName, placeId, jobId, lookingFor, items, log } = req.body || {};
  if (!Number.isInteger(userId) || userId <= 0 || typeof name !== 'string' || name.length > 50)
    return res.status(400).json({ error: 'bad request' });
  const old = db[userId];
  if (old && old.blocked) return res.json({ ok: true });

  const parsedLog = cleanLog(log);
  if (!parsedLog && old && !old.left && Date.now() - old.lastSeen < 5000) return res.json({ ok: true });

  let history = (old && Array.isArray(old.history)) ? [...old.history] : [];
  if (parsedLog) {
    history.unshift(parsedLog);
    if (history.length > 50) history.length = 50;
  }

  db[userId] = {
    userId, name, displayName: String(displayName || name).slice(0, 50),
    placeId, jobId, lookingFor: String(lookingFor || '').slice(0, 100),
    lastSeen: Date.now(), left: false, firstSeen: (old && old.firstSeen) || Date.now(),
    farm: old && old.farm,
    playMs: addPlay(old),
    items: cleanItems(items) || (old && old.items),
    history,
    queueStatus: (old && old.queueStatus) || ''
  };
  save(); res.json({ ok: true });
});

app.get('/api/players', needUser, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  res.json(sorted(Object.values(db).filter(p => !p.blocked && match(p, q, req.user)).map(p => view(p, req.user))).slice(0, 100));
});
app.get('/api/player/:id', needUser, (req, res) => {
  const p = db[req.params.id];
  p && !p.blocked ? res.json(view(p, req.user)) : res.status(404).json({ error: 'not found' });
});
app.get('/api/stats', needUser, (req, res) => {
  const all = Object.values(db).filter(p => !p.blocked);
  res.json({ total: all.length, online: all.filter(isOnline).length });
});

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

/* ---------- หลังบ้านแอดมิน ---------- */
const pub = u => ({ username: u.username, role: u.role, createdAt: u.createdAt });
const validName = n => /^[A-Za-z0-9_.-]{3,20}$/.test(n || '');
const validPw = p => typeof p === 'string' && p.length >= 6 && p.length <= 100;
const adminCount = () => Object.values(users).filter(u => u.role === 'admin').length;
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

app.get('/api/admin/overview', needAdmin, (req, res) => {
  const all = Object.values(db);
  res.json({ players: all.length, online: all.filter(isOnline).length, blocked: all.filter(p => p.blocked).length, users: Object.keys(users).length });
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
app.get('/api/admin/players', needAdmin, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  res.json(sorted(Object.values(db).filter(p => match(p, q, req.user)).map(p => view(p, req.user))).slice(0, 200));
});
app.post('/api/admin/players/:id/block', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  p.blocked = !!(req.body || {}).blocked; if (p.blocked) p.left = true;
  save(); res.json(view(p, req.user));
});

// ตั้งค่าสถานะคิว (รอคิว / กำลังทำ / ยกเลิก / ล้างค่า)
app.post('/api/admin/players/:id/queue', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  const status = String((req.body || {}).status || '');
  p.queueStatus = VALID_Q.includes(status) ? status : '';
  save(); res.json(view(p, req.user));
});

const EVENTS = { summer: 'Summer Event', misty: 'Misty Village' };
app.post('/api/admin/players/:id/farm', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  const body = req.body || {};
  const events = [...new Set(Array.isArray(body.events) ? body.events : [])].filter(k => EVENTS[k]);
  if (!events.length) return bad(res, 'ติ๊กเลือกอย่างน้อย 1 อย่าง');
  const item = events.map(k => EVENTS[k]).join(' + ');
  const mins = Math.floor(Number((req.body || {}).minutes) || 0);
  if (mins < 0 || mins > 43200) return bad(res, 'ระยะเวลาต้องไม่เกิน 30 วัน');
  const now = Date.now();
  p.farm = { events, item, startedAt: now, endsAt: mins ? now + mins * 60000 : null };
  save(); res.json(view(p, req.user));
});
app.delete('/api/admin/players/:id/farm', needAdmin, (req, res) => {
  const p = db[req.params.id]; if (!p) return bad(res, 'ไม่พบผู้เล่น', 404);
  delete p.farm; save(); res.json(view(p, req.user));
});
app.delete('/api/admin/players/:id', needAdmin, (req, res) => {
  if (!db[req.params.id]) return bad(res, 'ไม่พบผู้เล่น', 404);
  delete db[req.params.id]; save(); res.json({ ok: true });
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
