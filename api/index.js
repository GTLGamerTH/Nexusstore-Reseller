const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

const E = process.env;
const DB_URL = E.KV_REST_API_URL || E.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = E.KV_REST_API_TOKEN || E.UPSTASH_REDIS_REST_TOKEN;
const SECRET = E.SECRET || '';
const MARGIN = Number(E.PROFIT_MARGIN) || 10;
const ADMIN = (E.ADMIN_USER || '').toLowerCase();

const db = async (...cmd) => {
  const { data } = await axios.post(DB_URL, cmd, {
    headers: { Authorization: `Bearer ${DB_TOKEN}` }
  });
  if (data.error) throw new Error(data.error);
  return data.result;
};

const supplier = axios.create({
  baseURL: E.SUPPLIER_API_URL,
  headers: { Authorization: `Bearer ${E.SUPPLIER_API_TOKEN}` },
  timeout: 10000
});

const h = fn => (req, res) =>
  fn(req, res).catch(e => {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง ลองใหม่อีกครั้ง' });
  });

const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = u => {
  const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
};
const auth = (req, res, next) => {
  try {
    const [p, s] = (req.headers.authorization || '').replace('Bearer ', '').split('.');
    if (!SECRET || !p || s !== sign(p)) throw 0;
    const d = JSON.parse(Buffer.from(p, 'base64url'));
    if (d.exp < Date.now()) throw 0;
    req.user = d.u;
    next();
  } catch {
    res.status(401).json({ success: false, message: 'กรุณาเข้าสู่ระบบ' });
  }
};
const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN ? next() : res.status(403).json({ success: false, message: 'ไม่มีสิทธิ์' });

const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const cleanUser = v => String(v || '').toLowerCase().trim();

app.post('/api/register', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  if (!SECRET) return res.status(500).json({ success: false, message: 'ยังไม่ได้ตั้งค่า SECRET' });
  if (!/^[a-z0-9_]{4,20}$/.test(u) || pw.length < 6)
    return res.status(400).json({ success: false, message: 'ชื่อผู้ใช้ 4-20 ตัว (a-z 0-9 _) รหัสผ่านอย่างน้อย 6 ตัว' });
  const salt = crypto.randomBytes(16).toString('hex');
  const ok = await db('SETNX', 'user:' + u, JSON.stringify({ salt, hash: hashPw(pw, salt) }));
  if (!ok) return res.status(409).json({ success: false, message: 'ชื่อนี้ถูกใช้แล้ว' });
  res.json({ success: true, token: makeToken(u) });
}));

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const raw = await db('GET', 'user:' + u);
  const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  if (!raw) return bad();
  const { salt, hash } = JSON.parse(raw);
  const a = Buffer.from(hashPw(String(req.body.password || ''), salt));
  if (!crypto.timingSafeEqual(a, Buffer.from(hash))) return bad();
  res.json({ success: true, token: makeToken(u) });
}));

app.get('/api/me', auth, h(async (req, res) => {
  const balance = Number(await db('GET', 'bal:' + req.user)) || 0;
  res.json({ success: true, username: req.user, balance, admin: req.user === ADMIN, payInfo: E.PAY_INFO || '' });
}));

async function getProducts() {
  const r = await supplier.get('/products');
  const raw = r.data.data || r.data;
  return raw.map(i => ({
    id: i.id,
    name: i.name,
    stock: i.stock ?? 99,
    price: Math.ceil(Number(i.price) + MARGIN)
  }));
}

app.get('/api/products', h(async (req, res) => {
  try {
    res.json({ success: true, products: await getProducts() });
  } catch (e) {
    console.error('supplier error:', e.message);
    res.json({ success: false, message: 'ดึงสินค้าจากผู้ขายไม่ได้ในขณะนี้', products: [] });
  }
}));

app.post('/api/buy', auth, h(async (req, res) => {
  const u = req.user;
  const p = (await getProducts()).find(x => String(x.id) === String(req.body.productId));
  if (!p) return res.status(404).json({ success: false, message: 'ไม่พบสินค้า' });
  if (p.stock <= 0) return res.status(400).json({ success: false, message: 'สินค้าหมด' });

  const left = await db('DECRBY', 'bal:' + u, p.price);
  if (left < 0) {
    await db('INCRBY', 'bal:' + u, p.price);
    return res.status(402).json({ success: false, message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
  }
  try {
    const o = await supplier.post('/order', { product_id: p.id, quantity: 1 });
    const key = o.data.key || o.data.data?.key;
    if (!key) throw new Error('no key');
    const order = { id: crypto.randomUUID(), name: p.name, price: p.price, key, at: Date.now() };
    await db('LPUSH', 'orders:' + u, JSON.stringify(order));
    res.json({ success: true, order, balance: left });
  } catch (e) {
    await db('INCRBY', 'bal:' + u, p.price); // คืนเงิน
    console.error('order error:', e.message);
    res.status(502).json({ success: false, message: 'สั่งซื้อไม่สำเร็จ คืนเงินให้แล้ว' });
  }
}));

app.get('/api/orders', auth, h(async (req, res) => {
  const rows = await db('LRANGE', 'orders:' + req.user, 0, 29);
  res.json({ success: true, orders: rows.map(JSON.parse) });
}));

const listTopups = async key => {
  const ids = await db('LRANGE', key, 0, 29);
  if (!ids.length) return [];
  const rows = await db('MGET', ...ids.map(i => 'topup:' + i));
  return rows.filter(Boolean).map(JSON.parse);
};

app.post('/api/topup', auth, h(async (req, res) => {
  const amount = Math.floor(Number(req.body.amount));
  const ref = String(req.body.ref || '').slice(0, 100);
  if (!(amount >= 10 && amount <= 50000))
    return res.status(400).json({ success: false, message: 'ยอดเติม 10 - 50,000 บาท' });
  const t = { id: crypto.randomUUID(), u: req.user, amount, ref, status: 'pending', at: Date.now() };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + req.user, t.id);
  await db('LPUSH', 'tl:all', t.id);
  res.json({ success: true });
}));

app.get('/api/topups', auth, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:' + req.user) });
}));

app.get('/api/admin/topups', auth, admin, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:all') });
}));

app.post('/api/admin/topup/:id', auth, admin, h(async (req, res) => {
  const id = req.params.id;
  const got = await db('SETNX', 'lock:' + id, '1');
  if (!got) return res.json({ success: false, message: 'รายการนี้ดำเนินการไปแล้ว' });
  const raw = await db('GET', 'topup:' + id);
  if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบรายการ' });
  const t = JSON.parse(raw);
  const ok = req.body.action === 'approve';
  t.status = ok ? 'approved' : 'rejected';
  await db('SET', 'topup:' + id, JSON.stringify(t));
  if (ok) await db('INCRBY', 'bal:' + t.u, t.amount);
  res.json({ success: true });
}));

if (require.main === module) {
  app.listen(process.env.PORT || 3000, () => console.log('running'));
}
module.exports = app;
