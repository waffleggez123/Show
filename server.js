// เซิร์ฟเวอร์รับสัญญาณจาก Roblox + เสิร์ฟหน้าเว็บ
const express = require('express');
const fs = require('fs');
const path = require('path');

const API_KEY = process.env.API_KEY || 'change-me';   // ตั้งค่าใน Environment ของโฮสต์
const TIMEOUT = 90 * 1000;                            // ไม่มีสัญญาณเกิน 90 วิ = offline
const FILE = path.join(__dirname, 'data.json');

let db = {};
try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch {}
let timer = null;
const save = () => {
  clearTimeout(timer);
  timer = setTimeout(() => fs.writeFile(FILE, JSON.stringify(db), () => {}), 1000);
};

const isOnline = p => !p.left && Date.now() - p.lastSeen < TIMEOUT;
const view = p => ({
  userId: p.userId, name: p.name, displayName: p.displayName,
  online: isOnline(p), lastSeen: p.lastSeen, placeId: p.placeId
});

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const auth = (req, res, next) =>
  req.get('x-api-key') === API_KEY ? next() : res.status(401).json({ error: 'unauthorized' });

// Roblox ส่งมาทุก ~30 วิ ขณะผู้เล่นอยู่ในเกม
app.post('/api/heartbeat', auth, (req, res) => {
  const { placeId, jobId, players } = req.body || {};
  for (const x of players || []) {
    db[x.userId] = {
      userId: x.userId, name: x.name, displayName: x.displayName || x.name,
      placeId, jobId, lastSeen: Date.now(), left: false
    };
  }
  save();
  res.json({ ok: true });
});

// Roblox ส่งมาตอนผู้เล่นออกจากเกม
app.post('/api/offline', auth, (req, res) => {
  const { jobId, userIds } = req.body || {};
  for (const id of userIds || []) {
    const p = db[id];
    if (p && p.jobId === jobId) p.left = true;   // กันกรณีเข้าเซิร์ฟเวอร์ใหม่ไปแล้ว
  }
  save();
  res.json({ ok: true });
});

// ค้นหา: /api/players?q=ชื่อ  (ไม่ใส่ q = ทั้งหมด)
app.get('/api/players', (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const list = Object.values(db)
    .filter(p => !q || p.name.toLowerCase().includes(q) ||
      p.displayName.toLowerCase().includes(q) || String(p.userId) === q)
    .map(view)
    .sort((a, b) => b.online - a.online || b.lastSeen - a.lastSeen);
  res.json(list.slice(0, 100));
});

app.get('/api/stats', (req, res) => {
  const all = Object.values(db);
  res.json({ total: all.length, online: all.filter(isOnline).length });
});

app.listen(process.env.PORT || 3000, () => console.log('running'));
