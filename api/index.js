const express = require('express');
const crypto = require('crypto');
const axios = require('axios');

const app = express();
app.use(express.json());

const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '';
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '';
const JWT_SECRET = process.env.JWT_SECRET || 'nexusstore-secret-key';
const ADMIN_USER = String(process.env.ADMIN_USERNAME || 'admin').toLowerCase();
const ADMIN_PASS = String(process.env.ADMIN_PASSWORD || 'admin1234');
const UPSTREAM_API = process.env.UPSTREAM_API_URL || 'https://warushop.web2u.xyz/api/v1';
const UPSTREAM_KEY = process.env.UPSTREAM_API_KEY || '';
const ANGPAO_FEE_RATE = 0.03;

const memStore = new Map();

async function db(cmd, ...args) {
  if (REDIS_URL && REDIS_TOKEN) {
    const r = await fetch(REDIS_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${REDIS_TOKEN}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify([cmd, ...args])
    });
    const j = await r.json();
    return j.result;
  }
  const op = String(cmd).toUpperCase();
  const k = String(args[0] ?? '');
  if (op === 'GET') return memStore.get(k) ?? null;
  if (op === 'SET') { memStore.set(k, args[1]); return 'OK'; }
  if (op === 'DEL') { memStore.delete(k); return 1; }
  if (op === 'INCR') { const v = Number(memStore.get(k) || 0) + 1; memStore.set(k, v); return v; }
  if (op === 'INCRBY') { const v = Number(memStore.get(k) || 0) + Number(args[1] || 0); memStore.set(k, v); return v; }
  if (op === 'LPUSH') {
    const arr = memStore.get(k) || [];
    arr.unshift(args[1]);
    memStore.set(k, arr.slice(0, 200));
    return arr.length;
  }
  if (op === 'LRANGE') {
    const arr = memStore.get(k) || [];
    const start = Number(args[1] || 0);
    const stop = Number(args[2] || -1);
    return stop < 0 ? arr.slice(start) : arr.slice(start, stop + 1);
  }
  if (op === 'EXPIRE') return 1;
  return null;
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(tk) {
  if (!tk || !tk.includes('.')) return null;
  const [data, sig] = tk.split('.');
  const exp = crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
  if (sig !== exp) return null;
  return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
}

function getClientMeta(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = fwd || req.socket?.remoteAddress || 'unknown';
  const ua = String(req.headers['user-agent'] || 'unknown');
  const country = String(req.headers['x-vercel-ip-country'] || 'TH');
  const region = String(req.headers['x-vercel-ip-country-region'] || '-');
  const city = String(req.headers['x-vercel-ip-city'] || '-');
  const device = /android/i.test(ua) ? 'Android Mobile' : (/iphone|ipad/i.test(ua) ? 'iOS Mobile' : 'Desktop/Browser');
  return { ip, device, location: `${city}, ${region}, ${country}` };
}

async function appendLog(event, username, req) {
  const meta = getClientMeta(req);
  const entry = { event, username, ...meta, at: Date.now() };
  await db('LPUSH', 'sys:logs', JSON.stringify(entry));
}

async function auth(req, res, next) {
  try {
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const apiKey = String(req.headers['x-api-key'] || '').trim();
    if (bearer) {
      const p = verifyToken(bearer);
      if (!p?.username) return res.status(401).json({ success: false, message: 'กรุณาเข้าสู่ระบบ' });
      const rawUser = await db('GET', 'user:' + p.username);
      if (!rawUser) return res.status(401).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
      const uObj = typeof rawUser === 'string' ? JSON.parse(rawUser) : rawUser;
      if (uObj.suspended) return res.status(403).json({ success: false, message: 'บัญชีนี้ถูกระงับการใช้งานชั่วคราว' });
      req.user = p.username;
      req.userObj = uObj;
      return next();
    }
    if (apiKey) {
      const owner = await db('GET', 'apikey:' + apiKey);
      if (!owner) return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้อง' });
      req.user = String(owner);
      return next();
    }
    return res.status(401).json({ success: false, message: 'กรุณาเข้าสู่ระบบ' });
  } catch {
    return res.status(401).json({ success: false, message: 'การยืนยันตัวตนล้มเหลว' });
  }
}

function adminOnly(req, res, next) {
  if (!req.user || String(req.user).toLowerCase() !== ADMIN_USER) {
    return res.status(403).json({ success: false, message: 'ปฏิเสธการเข้าถึง เฉพาะผู้ดูแลระบบเท่านั้น' });
  }
  next();
}

const h = fn => (req, res) => Promise.resolve(fn(req, res)).catch(err => {
  console.error(err);
  res.status(500).json({ success: false, message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน' });
});

app.post('/api/register', h(async (req, res) => {
  const username = String(req.body.username || '').toLowerCase().trim();
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(username) || password.length < 6) {
    return res.status(400).json({ success: false, message: 'ชื่อผู้ใช้ 3-20 ตัวอักษร และรหัสผ่านอย่างน้อย 6 ตัว' });
  }
  const exists = await db('GET', 'user:' + username);
  if (exists) return res.status(409).json({ success: false, message: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });

  const hash = crypto.createHash('sha256').update(password).digest('hex');
  const uObj = { username, passwordHash: hash, suspended: false, createdAt: Date.now() };
  await db('SET', 'user:' + username, JSON.stringify(uObj));
  await db('SET', 'bal:' + username, 0);
  await db('LPUSH', 'users:all', username);
  await appendLog('REGISTER', username, req);

  const token = signToken({ username });
  res.json({ success: true, token });
}));

app.post('/api/login', h(async (req, res) => {
  const username = String(req.body.username || '').toLowerCase().trim();
  const password = String(req.body.password || '');

  if (username === ADMIN_USER && password === ADMIN_PASS) {
    await appendLog('LOGIN_ADMIN', username, req);
    return res.json({ success: true, token: signToken({ username }) });
  }

  const raw = await db('GET', 'user:' + username);
  if (!raw) return res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  const uObj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const hash = crypto.createHash('sha256').update(password).digest('hex');
  if (uObj.passwordHash !== hash) {
    return res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }
  if (uObj.suspended) {
    return res.status(403).json({ success: false, message: 'บัญชีนี้ถูกระงับการใช้งานชั่วคราว' });
  }
  await appendLog('LOGIN', username, req);
  res.json({ success: true, token: signToken({ username }) });
}));

app.get('/api/me', auth, h(async (req, res) => {
  const balance = Number(await db('GET', 'bal:' + req.user) || 0);
  res.json({
    success: true,
    username: req.user,
    balance,
    admin: String(req.user).toLowerCase() === ADMIN_USER
  });
}));

app.get('/api/products', auth, h(async (req, res) => {
  const disabledRaw = await db('GET', 'disabled:products');
  const disabledSet = new Set(disabledRaw ? JSON.parse(disabledRaw) : []);
  if (!UPSTREAM_KEY) {
    return res.json({
      success: true,
      products: [
        {
          id: 'demo-1',
          name: 'คีย์ทดลองระบบ (ตัวอย่าง)',
          category: 'KEY',
          startPrice: 20,
          stock: 5,
          description: 'แพ็กเกจมาตรฐาน',
          disabled: disabledSet.has('demo-1'),
          packages: [{ id: 'pkg-1', label: '1 วัน', price: 20, stock: 5 }]
        }
      ]
    });
  }
  const resp = await axios.get(`${UPSTREAM_API}/products`, {
    headers: { 'x-api-key': UPSTREAM_KEY },
    timeout: 12000
  });
  const list = (resp.data?.products || resp.data?.data || []).map(p => ({
    ...p,
    disabled: disabledSet.has(String(p.id))
  }));
  res.json({ success: true, products: list });
}));

app.post('/api/buy', auth, h(async (req, res) => {
  const { productId, packageId, quantity } = req.body || {};
  const qty = Math.min(50, Math.max(1, Number(quantity) || 1));

  const disabledRaw = await db('GET', 'disabled:products');
  const disabledSet = new Set(disabledRaw ? JSON.parse(disabledRaw) : []);
  if (disabledSet.has(String(productId))) {
    return res.status(400).json({ success: false, message: 'สินค้านี้ปิดการขายชั่วคราว' });
  }

  const unitPrice = Number(req.body?.unitPrice || 20);
  const totalPrice = unitPrice * qty;
  const bal = Number(await db('GET', 'bal:' + req.user) || 0);

  if (bal < totalPrice) {
    return res.status(400).json({ success: false, message: 'พ้อยคงเหลือไม่เพียงพอกรุนาเติม' });
  }

  let keys = [];
  let prodName = String(productId);
  if (UPSTREAM_KEY) {
    try {
      const r = await axios.post(`${UPSTREAM_API}/order`, {
        productId,
        packageId,
        quantity: qty
      }, {
        headers: { 'x-api-key': UPSTREAM_KEY },
        timeout: 15000
      });
      if (!r.data?.success) {
        return res.status(400).json({ success: false, message: r.data?.message || 'ซื้อสินค้าไม่เสร็จ กรุณาลองใหม่อีกครั้ง' });
      }
      keys = Array.isArray(r.data.keys) ? r.data.keys : [String(r.data.key || '')].filter(Boolean);
      prodName = r.data.name || prodName;
    } catch {
      return res.status(502).json({ success: false, message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน' });
    }
  } else {
    keys = Array.from({ length: qty }, (_, i) => `KEY-${crypto.randomBytes(4).toString('hex').toUpperCase()}-${i + 1}`);
  }

  const newBal = Number(await db('INCRBY', 'bal:' + req.user, -totalPrice));
  const order = {
    id: crypto.randomUUID(),
    user: req.user,
    name: prodName,
    qty,
    price: totalPrice,
    key: keys.join('\n'),
    keys,
    at: Date.now()
  };
  await db('SET', 'order:' + order.id, JSON.stringify(order));
  await db('LPUSH', 'ol:' + req.user, order.id);
  await db('LPUSH', 'ol:all', order.id);
  res.json({ success: true, order, balance: newBal });
}));

app.get('/api/orders', auth, h(async (req, res) => {
  const ids = await db('LRANGE', 'ol:' + req.user, 0, 99) || [];
  const orders = [];
  for (const id of ids) {
    const raw = await db('GET', 'order:' + id);
    if (raw) orders.push(typeof raw === 'string' ? JSON.parse(raw) : raw);
  }
  res.json({ success: true, orders });
}));

app.get('/api/topups', auth, h(async (req, res) => {
  const ids = await db('LRANGE', 'tl:' + req.user, 0, 99) || [];
  const topups = [];
  for (const id of ids) {
    const raw = await db('GET', 'topup:' + id);
    if (raw) topups.push(typeof raw === 'string' ? JSON.parse(raw) : raw);
  }
  res.json({ success: true, topups });
}));

app.post('/api/topup/angpao', auth, h(async (req, res) => {
  const link = String(req.body?.link || '').trim();
  const m = link.match(/[?&]v=([a-zA-Z0-9_-]+)/) || link.match(/\/([a-zA-Z0-9]{15,})/);
  const code = m ? m[1] : '';
  if (!code) {
    return res.status(400).json({ success: false, message: 'รูปแบบลิงก์ซองของขวัญไม่ถูกต้อง' });
  }
  const used = await db('GET', 'angpao:' + code);
  if (used) {
    return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
  }
  return res.status(400).json({ success: false, message: 'รับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
}));

app.get('/api/admin/panel', auth, adminOnly, h(async (req, res) => {
  const tab = String(req.query.tab || 'overview');
  const usernames = await db('LRANGE', 'users:all', 0, 199) || [];
  let totalBalance = 0;
  const users = [];
  for (const u of usernames) {
    const raw = await db('GET', 'user:' + u);
    const uObj = raw ? (typeof raw === 'string' ? JSON.parse(raw) : raw) : { username: u };
    const bal = Number(await db('GET', 'bal:' + u) || 0);
    totalBalance += bal;
    users.push({ username: u, balance: bal, suspended: Boolean(uObj.suspended) });
  }

  const orderIds = await db('LRANGE', 'ol:all', 0, 99) || [];
  const orders = [];
  for (const id of orderIds) {
    const raw = await db('GET', 'order:' + id);
    if (raw) orders.push(typeof raw === 'string' ? JSON.parse(raw) : raw);
  }

  const topupIds = await db('LRANGE', 'tl:all', 0, 99) || [];
  const topups = [];
  for (const id of topupIds) {
    const raw = await db('GET', 'topup:' + id);
    if (raw) topups.push(typeof raw === 'string' ? JSON.parse(raw) : raw);
  }

  const rawLogs = await db('LRANGE', 'sys:logs', 0, 99) || [];
  const logs = rawLogs.map(x => (typeof x === 'string' ? JSON.parse(x) : x));

  const disabledRaw = await db('GET', 'disabled:products');
  const disabledSet = new Set(disabledRaw ? JSON.parse(disabledRaw) : []);
  const products = [{ id: 'demo-1', name: 'คีย์ทดลองระบบ (ตัวอย่าง)', disabled: disabledSet.has('demo-1') }];

  res.json({ success: true, tab, totalBalance, users, orders, topups, logs, products });
}));

app.post('/api/admin/toggle-product', auth, adminOnly, h(async (req, res) => {
  const id = String(req.body?.id || '');
  const raw = await db('GET', 'disabled:products');
  const set = new Set(raw ? JSON.parse(raw) : []);
  if (set.has(id)) set.delete(id);
  else set.add(id);
  await db('SET', 'disabled:products', JSON.stringify([...set]));
  res.json({ success: true });
}));

app.post('/api/admin/toggle-suspend', auth, adminOnly, h(async (req, res) => {
  const u = String(req.body?.username || '').toLowerCase().trim();
  const raw = await db('GET', 'user:' + u);
  if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบผู้ใช้' });
  const uObj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  uObj.suspended = !Boolean(uObj.suspended);
  await db('SET', 'user:' + u, JSON.stringify(uObj));
  res.json({ success: true, suspended: uObj.suspended });
}));

module.exports = app;
