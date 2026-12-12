const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, '../public')));

const E = process.env;
const DB_URL = E.KV_REST_API_URL || E.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = E.KV_REST_API_TOKEN || E.UPSTASH_REDIS_REST_TOKEN;
const SECRET = E.SECRET || '';
const MARGIN = Number(E.PROFIT_MARGIN) || 10;
const ADMIN = (E.ADMIN_USER || '').toLowerCase();
const P_PRODUCTS = E.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = E.SUPPLIER_ORDER_PATH || '/order';

const db = async (...cmd) => {
  const { data } = await axios.post(DB_URL, cmd, {
    headers: { Authorization: `Bearer ${DB_TOKEN}` }
  });
  if (data.error) throw new Error(data.error);
  return data.result;
};

const TOKEN = (E.SUPPLIER_API_TOKEN || '').trim();
const supplier = axios.create({
  baseURL: (E.SUPPLIER_API_URL || '').trim(),
  headers: {
    Authorization: `Bearer ${TOKEN}`,
    'X-API-Key': TOKEN,
    'User-Agent': 'Mozilla/5.0 (compatible; NexusStore/1.0)',
    Accept: 'application/json'
  },
  timeout: 12000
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

function normalizePackages(item, basePrice, baseStock) {
  const rawPkgs = item.packages || item.variants || item.options || item.plans;
  if (Array.isArray(rawPkgs) && rawPkgs.length) {
    return rawPkgs.map((pkg, idx) => ({
      id: pkg.id ?? pkg.code ?? `${item.id}-pkg-${idx}`,
      label: pkg.name || pkg.label || pkg.duration || `แพ็กเกจ ${idx + 1}`,
      stock: Number(pkg.stock ?? pkg.qty ?? baseStock ?? 99),
      price: Math.ceil(Number(pkg.price ?? basePrice) + MARGIN)
    }));
  }
  return [{
    id: item.id,
    label: item.package_label || item.duration || 'มาตรฐาน',
    stock: Number(baseStock ?? 99),
    price: Math.ceil(Number(basePrice) + MARGIN)
  }];
}

async function getProducts() {
  const r = await supplier.get(P_PRODUCTS);
  const raw = Array.isArray(r.data?.data) ? r.data.data : (Array.isArray(r.data) ? r.data : []);
  return raw.map((i, idx) => {
    const baseStock = i.stock ?? i.quantity ?? 99;
    const basePrice = Number(i.price ?? i.min_price ?? 0);
    const packages = normalizePackages(i, basePrice, baseStock);
    const totalStock = packages.reduce((sum, pk) => sum + Math.max(0, Number(pk.stock) || 0), 0);
    const minPrice = Math.min(...packages.map(pk => pk.price));
    return {
      id: i.id ?? idx,
      name: i.name || 'สินค้าไม่มีชื่อ',
      description: i.description || i.detail || i.subtitle || '',
      image: i.image || i.thumbnail || i.cover || i.img || '',
      badge: i.badge || i.tag || (i.popular || i.is_popular ? 'ยอดนิยม' : ''),
      category: i.category || i.platform || 'ทั่วไป',
      popular: Boolean(i.popular || i.is_popular || i.featured),
      stock: totalStock,
      startPrice: Number.isFinite(minPrice) ? minPrice : Math.ceil(basePrice + MARGIN),
      packages
    };
  });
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
  const qty = Math.floor(Number(req.body.quantity || 1));
  if (!(qty >= 1 && qty <= 50))
    return res.status(400).json({ success: false, message: 'จำนวนคีย์ต้องอยู่ระหว่าง 1 - 50' });

  const p = (await getProducts()).find(x => String(x.id) === String(req.body.productId));
  if (!p) return res.status(404).json({ success: false, message: 'ไม่พบสินค้า' });

  const pkg = p.packages.find(x => String(x.id) === String(req.body.packageId)) || p.packages[0];
  if (!pkg) return res.status(404).json({ success: false, message: 'ไม่พบแพ็กเกจ' });
  if (pkg.stock < qty) return res.status(400).json({ success: false, message: 'จำนวนคีย์ในแพ็กเกจไม่พอ' });

  const totalPrice = pkg.price * qty;
  const left = await db('DECRBY', 'bal:' + u, totalPrice);
  if (left < 0) {
    await db('INCRBY', 'bal:' + u, totalPrice);
    return res.status(402).json({ success: false, message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
  }

  try {
    const keys = [];
    for (let i = 0; i < qty; i++) {
      const payload = { product_id: p.id, package_id: pkg.id, quantity: 1 };
      const o = await supplier.post(P_ORDER, payload);
      const foundKeys = Array.isArray(o.data?.keys)
        ? o.data.keys
        : (o.data?.key || o.data?.data?.key ? [o.data.key || o.data.data.key] : []);
      if (!foundKeys.length) throw new Error('no key');
      keys.push(...foundKeys);
      if (keys.length >= qty) break;
    }

    const order = {
      id: crypto.randomUUID(),
      name: `${p.name} (${pkg.label})`,
      qty,
      price: totalPrice,
      key: keys.slice(0, qty).join('\n'),
      keys: keys.slice(0, qty),
      at: Date.now()
    };
    await db('LPUSH', 'orders:' + u, JSON.stringify(order));
    res.json({ success: true, order, balance: left });
  } catch (e) {
    await db('INCRBY', 'bal:' + u, totalPrice);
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

// ---------- เติมเงินอัตโนมัติด้วยสลิป (Slip2Go) ----------
app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const qr = String(req.body.qr || '').trim();
  if (!qr || qr.length > 600)
    return res.status(400).json({ success: false, message: 'อ่าน QR บนสลิปไม่ได้' });
  if (!E.SLIP2GO_API_URL || !E.SLIP2GO_SECRET || !E.SLIP_ACCOUNT_NUMBER)
    return res.status(500).json({ success: false, message: 'ระบบตรวจสลิปยังตั้งค่าไม่ครบ' });

  const n = await db('INCR', 'rl:' + u);
  if (n === 1) await db('EXPIRE', 'rl:' + u, 60);
  if (n > 5) return res.status(429).json({ success: false, message: 'ลองบ่อยเกินไป รอสักครู่' });

  const receiver = { accountNumber: E.SLIP_ACCOUNT_NUMBER };
  if (E.SLIP_ACCOUNT_TYPE) receiver.accountType = E.SLIP_ACCOUNT_TYPE;

  let r;
  try {
    const resp = await axios.post(
      E.SLIP2GO_API_URL.replace(/\/$/, '') + '/api/verify-slip/qr-code/info',
      { payload: { qrCode: qr, checkCondition: { checkDuplicate: true, checkReceiver: [receiver] } } },
      { headers: { Authorization: 'Bearer ' + E.SLIP2GO_SECRET }, timeout: 15000, validateStatus: () => true }
    );
    r = resp.data;
  } catch (e) {
    console.error('slip2go error:', e.message);
    return res.status(502).json({ success: false, message: 'ระบบตรวจสลิปไม่ตอบสนอง ลองใหม่หรือใช้แจ้งโอนแบบเดิม' });
  }

  console.log('slip2go:', r && r.code, r && r.message);
  const ok = r && ['200000', '200200'].includes(String(r.code)) && r.data;
  if (!ok)
    return res.status(400).json({ success: false, message: 'สลิปไม่ผ่านการตรวจสอบ' + (r && r.message ? ' (' + r.message + ')' : '') });

  const d = r.data;
  const amount = Math.floor(Number(d.amount));
  if (!(amount >= 1 && amount <= 50000))
    return res.status(400).json({ success: false, message: 'ยอดเงินในสลิปไม่ถูกต้อง' });
  if (!d.dateTime || Date.now() - new Date(d.dateTime).getTime() > 864e5)
    return res.status(400).json({ success: false, message: 'สลิปเก่าเกิน 24 ชั่วโมง' });

  const slipId = String(d.transRef || d.referenceId);
  const fresh = await db('SETNX', 'slip:' + slipId, u);
  if (!fresh) return res.status(409).json({ success: false, message: 'สลิปนี้ถูกใช้ไปแล้ว' });

  const balance = await db('INCRBY', 'bal:' + u, amount);
  const t = { id: crypto.randomUUID(), u, amount, ref: 'slip:' + slipId, status: 'approved', at: Date.now() };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);
  res.json({ success: true, amount, balance });
}));

// ---------- แจ้งโอนแบบเดิม (แอดมินอนุมัติ) ----------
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
