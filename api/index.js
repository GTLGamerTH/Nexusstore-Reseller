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
const RESELLER_MARGIN = Number(E.RESELLER_MARGIN) || 0;
const ADMIN = (E.ADMIN_USER || '').toLowerCase();
const P_PRODUCTS = E.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = E.SUPPLIER_ORDER_PATH || '/order';
const MIN_TOPUP = Number(E.MIN_TOPUP) || 100;
const ANGPAO_FEE_RATE = 0.03;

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
  timeout: 15000
});

const h = fn => (req, res) =>
  fn(req, res).catch(e => {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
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
    res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  }
};
const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN ? next() : res.status(403).json({ success: false, message: 'บัญชีนี้ไม่มีสิทธิ์เข้าถึงส่วนผู้ดูแลระบบ' });

const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const cleanUser = v => String(v || '').toLowerCase().trim();

async function getUserAccess(u) {
  const balance = Number(await db('GET', 'bal:' + u)) || 0;
  if (ADMIN && u === ADMIN) {
    return { balance, unlocked: true, needsVerify: false, minTopup: MIN_TOPUP };
  }
  const verifyState = await db('GET', 'reg_verify:' + u);
  if (verifyState === 'pending') {
    const hasTopup = Number(await db('LLEN', 'tl:' + u)) > 0;
    if (balance >= MIN_TOPUP || hasTopup) {
      await db('SET', 'reg_verify:' + u, 'verified');
      return { balance, unlocked: true, needsVerify: false, minTopup: MIN_TOPUP };
    }
    return { balance, unlocked: false, needsVerify: true, minTopup: MIN_TOPUP };
  }
  return { balance, unlocked: true, needsVerify: false, minTopup: MIN_TOPUP };
}

const requireShopAccess = async (req, res, next) => {
  try {
    const access = await getUserAccess(req.user);
    req.balance = access.balance;
    if (access.unlocked) return next();
    return res.status(403).json({
      success: false,
      needTopup: true,
      needsVerify: access.needsVerify,
      balance: access.balance,
      minTopup: MIN_TOPUP,
      message: `บัญชีสมัครใหม่ต้องเติมเงินขั้นต่ำ ${MIN_TOPUP} บาทเพื่อยืนยันการสมัครก่อนเข้าใช้งานหน้าสั่งซื้อ`
    });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  }
};

function extractVoucherCode(input) {
  const s = String(input || '').trim();
  if (!s) return '';
  const m = s.match(/[?&]v=([a-zA-Z0-9]+)/);
  if (m) return m[1];
  const pathMatch = s.match(/vouchers\/([a-zA-Z0-9]+)/);
  if (pathMatch) return pathMatch[1];
  if (/^[a-zA-Z0-9]{10,40}$/.test(s)) return s;
  return '';
}

async function redeemAngpaoForUser(u, rawLink) {
  const phone = (E.TRUEMONEY_PHONE || '').trim();
  const customGateway = (E.ANGPAO_API_URL || '').trim();
  if (!phone && !customGateway) {
    return { ok: false, status: 500, message: 'ระบบรับซองอั่งเปายังไม่ได้ตั้งค่าเบอร์รับเงิน' };
  }

  const code = extractVoucherCode(rawLink);
  if (!code) {
    return { ok: false, status: 400, message: 'รูปแบบลิงก์หรือรหัสซองอั่งเปาไม่ถูกต้อง กรุณาตรวจสอบและลองใหม่อีกครั้ง' };
  }

  const used = await db('GET', 'angpao:' + code);
  if (used) {
    return { ok: false, status: 409, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' };
  }

  let rawAmount = 0;
  try {
    if (customGateway) {
      const resp = await axios.post(
        customGateway,
        {
          phone,
          mobile: phone,
          voucher: `https://gift.truemoney.com/campaign/?v=${code}`,
          voucher_code: code
        },
        {
          headers: E.ANGPAO_API_KEY ? { Authorization: `Bearer ${E.ANGPAO_API_KEY}`, 'X-API-Key': E.ANGPAO_API_KEY } : {},
          timeout: 15000,
          validateStatus: () => true
        }
      );
      const body = resp.data || {};
      const ok = body.success === true || body.status === 'SUCCESS' || body.code === 'SUCCESS' || body.data?.voucher;
      if (!ok) {
        return {
          ok: false,
          status: 400,
          message: body.message || body.reason || 'รับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง'
        };
      }
      rawAmount = Number(
        body.amount ??
        body.data?.amount ??
        body.data?.my_ticket?.amount_baht ??
        body.data?.voucher?.redeemed_amount_baht ??
        0
      );
    } else {
      const resp = await axios.post(
        `https://gift.truemoney.com/campaign/vouchers/${code}/redeem`,
        { mobile: phone, voucher_hash: code },
        {
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            Origin: 'https://gift.truemoney.com',
            Referer: `https://gift.truemoney.com/campaign/?v=${code}`,
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36'
          },
          timeout: 15000,
          validateStatus: () => true
        }
      );
      const body = resp.data || {};
      if (body.status?.code !== 'SUCCESS') {
        const codeMsgMap = {
          VOUCHER_OUT_OF_STOCK: 'ซองอั่งเปานี้ถูกกดรับครบจำนวนแล้ว',
          VOUCHER_EXPIRED: 'ซองอั่งเปาหมดอายุแล้ว',
          VOUCHER_NOT_FOUND: 'ไม่พบข้อมูลซองอั่งเปานี้',
          CANNOT_GET_OWN_VOUCHER: 'ไม่สามารถรับซองของเบอร์ผู้รับเงินได้',
          TARGET_USER_NOT_FOUND: 'ไม่พบเบอร์ผู้รับเงินในระบบ TrueMoney'
        };
        const errCode = body.status?.code || '';
        return {
          ok: false,
          status: 400,
          message: codeMsgMap[errCode] || body.status?.message || 'รับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง'
        };
      }
      rawAmount = Number(body.data?.my_ticket?.amount_baht || body.data?.voucher?.redeemed_amount_baht || 0);
    }
  } catch (e) {
    console.error('angpao error:', e.message);
    return { ok: false, status: 502, message: 'เชื่อมต่อระบบซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' };
  }

  const grossAmount = Math.floor(rawAmount);
  await db('SET', 'angpao:' + code, JSON.stringify({ u, grossAmount, at: Date.now() }));

  if (!(grossAmount >= MIN_TOPUP && grossAmount <= 50000)) {
    return {
      ok: false,
      status: 400,
      message: `ยอดในซอง ${grossAmount} บาท น้อยกว่าเกณฑ์เติมเงินขั้นต่ำ ${MIN_TOPUP} บาท กรุณาติดต่อผู้ดูแลระบบ`
    };
  }

  const fee = Math.ceil(grossAmount * ANGPAO_FEE_RATE);
  const netAmount = Math.max(1, grossAmount - fee);

  const balance = await db('INCRBY', 'bal:' + u, netAmount);
  const unlocked = await markVerifiedIfQualified(u, grossAmount);
  const t = {
    id: crypto.randomUUID(),
    u,
    amount: netAmount,
    grossAmount,
    fee,
    ref: `angpao:${code} (${grossAmount}฿ หัก 3% = ${netAmount}฿)`,
    status: 'approved',
    at: Date.now()
  };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);

  return { ok: true, status: 200, grossAmount, fee, amount: netAmount, balance, unlocked };
}

app.post('/api/register', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const pwConfirm = req.body.passwordConfirm !== undefined ? String(req.body.passwordConfirm || '') : pw;
  const angpaoLink = String(req.body.angpaoLink || '').trim();

  if (!SECRET) return res.status(500).json({ success: false, message: 'ระบบยังไม่ได้ตั้งค่าความปลอดภัย' });
  if (!/^[a-z0-9_]{4,20}$/.test(u) || pw.length < 6)
    return res.status(400).json({ success: false, message: 'กรุณากรอกชื่อผู้ใช้ 4-20 ตัวอักษร (ภาษาอังกฤษ/ตัวเลข) และรหัสผ่านอย่างน้อย 6 ตัวอักษร' });
  if (pw !== pwConfirm)
    return res.status(400).json({ success: false, message: 'รหัสผ่านและยืนยันรหัสผ่านไม่ตรงกัน' });

  const salt = crypto.randomBytes(16).toString('hex');
  const ok = await db('SETNX', 'user:' + u, JSON.stringify({ salt, hash: hashPw(pw, salt) }));
  if (!ok) return res.status(409).json({ success: false, message: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });

  await db('SADD', 'users:all', u).catch(() => {});
  const isAdminUser = ADMIN && u === ADMIN;
  await db('SET', 'reg_verify:' + u, isAdminUser ? 'verified' : 'pending');

  let angpaoResult = null;
  let angpaoError = '';
  if (angpaoLink) {
    const r = await redeemAngpaoForUser(u, angpaoLink);
    if (r.ok) angpaoResult = r;
    else angpaoError = r.message;
  }

  const access = await getUserAccess(u);
  res.json({
    success: true,
    token: makeToken(u),
    ...access,
    angpaoResult,
    angpaoError
  });
}));

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const raw = await db('GET', 'user:' + u);
  const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  if (!raw) return bad();
  await db('SADD', 'users:all', u).catch(() => {});
  const { salt, hash } = JSON.parse(raw);
  const a = Buffer.from(hashPw(String(req.body.password || ''), salt));
  if (!crypto.timingSafeEqual(a, Buffer.from(hash))) return bad();
  const access = await getUserAccess(u);
  res.json({ success: true, token: makeToken(u), ...access });
}));

app.get('/api/me', auth, h(async (req, res) => {
  await db('SADD', 'users:all', req.user).catch(() => {});
  const access = await getUserAccess(req.user);
  res.json({
    success: true,
    username: req.user,
    ...access,
    admin: req.user === ADMIN,
    angpaoEnabled: Boolean((E.TRUEMONEY_PHONE || '').trim() || (E.ANGPAO_API_URL || '').trim()),
    payInfo: E.PAY_INFO || ''
  });
}));

function normalizePackages(item, basePrice, baseStock) {
  const rawPkgs = item.packages || item.variants || item.options || item.plans;
  if (Array.isArray(rawPkgs) && rawPkgs.length) {
    return rawPkgs.map((pkg, idx) => ({
      id: pkg.id ?? pkg.code ?? `${item.id}-pkg-${idx}`,
      rawId: pkg.id ?? null,
      rawCode: pkg.code ?? null,
      label: pkg.name || pkg.label || pkg.duration || `แพ็กเกจ ${idx + 1}`,
      stock: Number(pkg.stock ?? pkg.qty ?? baseStock ?? 99),
      price: Math.ceil(Number(pkg.price ?? basePrice) + MARGIN)
    }));
  }
  return [{
    id: item.id,
    rawId: item.id ?? null,
    rawCode: item.code ?? null,
    label: item.package_label || item.duration || 'มาตรฐาน',
    stock: Number(baseStock ?? 99),
    price: Math.ceil(Number(basePrice) + MARGIN)
  }];
}

async function getProducts() {
  const r = await supplier.get(P_PRODUCTS);
  const raw = Array.isArray(r.data?.data)
    ? r.data.data
    : Array.isArray(r.data?.products)
      ? r.data.products
      : Array.isArray(r.data?.items)
        ? r.data.items
        : Array.isArray(r.data)
          ? r.data
          : [];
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

function extractKeysFromOrderResponse(payload) {
  if (!payload) return [];
  const d = payload?.data && typeof payload.data === 'object' ? payload.data : payload;
  if (Array.isArray(d?.keys) && d.keys.length) return d.keys.map(x => typeof x === 'object' ? (x.key || x.code || x.value || JSON.stringify(x)) : String(x)).filter(Boolean);
  if (Array.isArray(payload?.keys) && payload.keys.length) return payload.keys.map(x => typeof x === 'object' ? (x.key || x.code || x.value || JSON.stringify(x)) : String(x)).filter(Boolean);
  if (Array.isArray(d?.items) && d.items.length) return d.items.map(x => typeof x === 'object' ? (x.key || x.code || x.serial || '') : String(x)).filter(Boolean);
  const single = d?.key || payload?.key || d?.code || payload?.code || d?.serial || payload?.license || d?.token || d?.account;
  return single ? [String(single)] : [];
}

async function callSupplierOrder(product, pkg, quantity) {
  const pkgIdValue = pkg.rawId ?? pkg.id;
  const payload = {
    product_id: product.id,
    package_id: pkgIdValue,
    variant_id: pkgIdValue,
    quantity
  };
  if (pkg.rawCode) payload.package_code = pkg.rawCode;

  const res = await supplier.post(P_ORDER, payload, { validateStatus: () => true });
  const body = res.data || {};
  const isHttpOk = res.status >= 200 && res.status < 300;
  const isExplicitFail = body.success === false || String(body.status || '').toLowerCase() === 'error' || String(body.status || '').toLowerCase() === 'failed';
  if (!isHttpOk || isExplicitFail) {
    const errMsg = body.message || body.error || `HTTP ${res.status}`;
    throw new Error(`supplier(${res.status}): ${errMsg}`);
  }
  return body;
}

async function executePurchase({ u, productId, packageId, quantity, sourceLabel = '' }) {
  const qty = Math.floor(Number(quantity || 1));
  if (!(qty >= 1 && qty <= 50)) {
    return { status: 400, body: { success: false, message: 'จำนวนสินค้าต้องอยู่ระหว่าง 1 ถึง 50 รายการ' } };
  }

  const lockKey = 'buylock:' + u;
  const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 10);
  if (!acquired) {
    return { status: 429, body: { success: false, message: 'กำลังดำเนินการสั่งซื้อ กรุณารอสักครู่' } };
  }

  try {
    const currentBal = Number(await db('GET', 'bal:' + u)) || 0;
    const rawProds = await getProducts();
    const p = rawProds.find(x => String(x.id) === String(productId));
    if (!p) return { status: 404, body: { success: false, message: 'ไม่พบรายการสินค้าที่เลือก' } };

    const pkg = p.packages.find(x => String(x.id) === String(packageId)) || p.packages[0];
    if (!pkg) return { status: 404, body: { success: false, message: 'ไม่พบแพ็กเกจที่เลือก' } };
    if (pkg.stock < qty) return { status: 400, body: { success: false, message: 'จำนวนสินค้าคงเหลือไม่เพียงพอ กรุณาลองใหม่อีกครั้ง' } };

    const unitPrice = sourceLabel === 'API' ? Math.ceil(Number(pkg.price || 0) + RESELLER_MARGIN) : Number(pkg.price || 0);
    const totalPrice = unitPrice * qty;
    if (currentBal < totalPrice) {
      return { status: 402, body: { success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอ กรุณาเติมเงินก่อนทำรายการ' } };
    }

    const keys = [];
    try {
      for (let i = 0; i < qty; i++) {
        const orderBody = await callSupplierOrder(p, pkg, 1);
        const foundKeys = extractKeysFromOrderResponse(orderBody);
        if (!foundKeys.length) throw new Error('missing key in supplier response');
        keys.push(...foundKeys);
        if (keys.length >= qty) break;
      }
    } catch (e) {
      console.error('supplier order failed:', e.message);
      return { status: 502, body: { success: false, message: 'สั่งซื้อไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' } };
    }

    const finalKeys = keys.slice(0, qty);
    if (finalKeys.length < qty) {
      return { status: 502, body: { success: false, message: 'สั่งซื้อไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' } };
    }

    const left = Number(await db('DECRBY', 'bal:' + u, totalPrice));
    const order = {
      id: crypto.randomUUID(),
      user: u,
      name: `${p.name} (${pkg.label})${sourceLabel ? ` [${sourceLabel}]` : ''}`,
      qty,
      price: totalPrice,
      key: finalKeys.join('\n'),
      keys: finalKeys,
      at: Date.now()
    };
    await db('LPUSH', 'orders:' + u, JSON.stringify(order));
    await db('LPUSH', 'orders:all', JSON.stringify(order));

    return {
      status: 200,
      body: {
        success: true,
        order,
        order_id: order.id,
        product: p.name,
        package: pkg.label,
        quantity: qty,
        price: totalPrice,
        balance: left,
        keys: finalKeys
      }
    };
  } finally {
    await db('DEL', lockKey).catch(() => {});
  }
}

app.get('/api/products', auth, requireShopAccess, h(async (req, res) => {
  try {
    res.json({ success: true, products: await getProducts() });
  } catch (e) {
    console.error('supplier error:', e.message);
    res.json({ success: false, message: 'ไม่สามารถโหลดรายการสินค้าได้ในขณะนี้ กรุณาลองใหม่อีกครั้ง', products: [] });
  }
}));

app.post('/api/buy', auth, requireShopAccess, h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.productId,
    packageId: req.body.packageId,
    quantity: req.body.quantity,
    sourceLabel: ''
  });
  res.status(result.status).json(result.body);
}));

app.get('/api/orders', auth, h(async (req, res) => {
  const rows = await db('LRANGE', 'orders:' + req.user, 0, 49);
  res.json({ success: true, orders: rows.map(JSON.parse) });
}));

const listTopups = async key => {
  const ids = await db('LRANGE', key, 0, 29);
  if (!ids.length) return [];
  const rows = await db('MGET', ...ids.map(i => 'topup:' + i));
  return rows.filter(Boolean).map(JSON.parse);
};

async function markVerifiedIfQualified(u, amount) {
  if (Number(amount) >= MIN_TOPUP) {
    await db('SET', 'reg_verify:' + u, 'verified');
    return true;
  }
  const st = await db('GET', 'reg_verify:' + u);
  return st !== 'pending';
}

// ---------- เติมเงินอัตโนมัติด้วยสลิป (Slip2Go) ขั้นต่ำ 100 บาท ----------
app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const qr = String(req.body.qr || '').trim();
  if (!qr || qr.length > 600)
    return res.status(400).json({ success: false, message: 'ไม่สามารถอ่านข้อมูล QR บนสลิปได้ กรุณาตรวจสอบรูปภาพและลองใหม่อีกครั้ง' });
  if (!E.SLIP2GO_API_URL || !E.SLIP2GO_SECRET || !E.SLIP_ACCOUNT_NUMBER)
    return res.status(500).json({ success: false, message: 'ระบบตรวจสอบสลิปยังตั้งค่าไม่ครบถ้วน' });

  const n = await db('INCR', 'rl:' + u);
  if (n === 1) await db('EXPIRE', 'rl:' + u, 60);
  if (n > 5) return res.status(429).json({ success: false, message: 'ทำรายการบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่อีกครั้ง' });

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
    return res.status(502).json({ success: false, message: 'ระบบตรวจสอบสลิปขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง' });
  }

  console.log('slip2go:', r && r.code, r && r.message);
  const ok = r && ['200000', '200200'].includes(String(r.code)) && r.data;
  if (!ok)
    return res.status(400).json({ success: false, message: 'ตรวจสอบสลิปไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' + (r && r.message ? ' (' + r.message + ')' : '') });

  const d = r.data;
  const amount = Math.floor(Number(d.amount));
  if (!(amount >= MIN_TOPUP && amount <= 50000))
    return res.status(400).json({ success: false, message: `ยอดเติมเงินขั้นต่ำ ${MIN_TOPUP} บาท (ยอดในสลิป ${amount} บาท)` });
  if (!d.dateTime || Date.now() - new Date(d.dateTime).getTime() > 864e5)
    return res.status(400).json({ success: false, message: 'สลิปมีอายุเกิน 24 ชั่วโมง ไม่สามารถใช้งานได้' });

  const slipId = String(d.transRef || d.referenceId);
  const fresh = await db('SETNX', 'slip:' + slipId, u);
  if (!fresh) return res.status(409).json({ success: false, message: 'สลิปนี้ถูกใช้งานในระบบแล้ว' });

  const balance = await db('INCRBY', 'bal:' + u, amount);
  const unlocked = await markVerifiedIfQualified(u, amount);
  const t = { id: crypto.randomUUID(), u, amount, ref: 'slip:' + slipId, status: 'approved', at: Date.now() };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);
  res.json({ success: true, amount, balance, unlocked });
}));

// ---------- เติมเงินผ่านซองอั่งเปา TrueMoney (หักค่าธรรมเนียม 3%, ขั้นต่ำ 100 บาท) ----------
app.post('/api/topup/angpao', auth, h(async (req, res) => {
  const u = req.user;
  if (!extractVoucherCode(req.body.link))
    return res.status(400).json({ success: false, message: 'รูปแบบลิงก์หรือรหัสซองอั่งเปาไม่ถูกต้อง กรุณาตรวจสอบและลองใหม่อีกครั้ง' });

  const n = await db('INCR', 'rl:' + u);
  if (n === 1) await db('EXPIRE', 'rl:' + u, 60);
  if (n > 5) return res.status(429).json({ success: false, message: 'ทำรายการบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่อีกครั้ง' });

  const r = await redeemAngpaoForUser(u, req.body.link);
  if (!r.ok) return res.status(r.status).json({ success: false, message: r.message });

  res.json({
    success: true,
    grossAmount: r.grossAmount,
    fee: r.fee,
    amount: r.amount,
    balance: r.balance,
    unlocked: r.unlocked
  });
}));

// ---------- แจ้งโอนแบบเดิม (แอดมินอนุมัติ) ขั้นต่ำ 100 บาท ----------
app.post('/api/topup', auth, h(async (req, res) => {
  const amount = Math.floor(Number(req.body.amount));
  const ref = String(req.body.ref || '').slice(0, 100);
  if (!(amount >= MIN_TOPUP && amount <= 50000))
    return res.status(400).json({ success: false, message: `ยอดเติมเงินต้องอยู่ระหว่าง ${MIN_TOPUP} ถึง 50,000 บาท` });
  const t = { id: crypto.randomUUID(), u: req.user, amount, ref, status: 'pending', at: Date.now() };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + req.user, t.id);
  await db('LPUSH', 'tl:all', t.id);
  res.json({ success: true });
}));

app.get('/api/topups', auth, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:' + req.user) });
}));

// ---------- Reseller / Customer API ----------
function extractApiKey(req) {
  const hKey = String(req.headers['x-api-key'] || '').trim();
  if (hKey) return hKey;
  const authHeader = String(req.headers.authorization || '').trim();
  if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
  return '';
}

const apiKeyAuth = async (req, res, next) => {
  try {
    const key = extractApiKey(req);
    if (!key) return res.status(401).json({ success: false, message: 'กรุณาระบุ API Key' });
    const u = await db('GET', 'apikey:' + key);
    if (!u) return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้องหรือถูกยกเลิกแล้ว' });
    const access = await getUserAccess(u);
    if (!access.unlocked) {
      return res.status(403).json({
        success: false,
        message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${MIN_TOPUP} บาทเพื่อยืนยันตัวตนก่อนใช้งาน API`
      });
    }
    req.user = u;
    req.apiKey = key;
    req.balance = access.balance;
    next();
  } catch (e) {
    console.error('apiKeyAuth error:', e.message);
    res.status(500).json({ success: false, message: 'ตรวจสอบ API Key ขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  }
};

function getResellerProducts(rawProducts) {
  return rawProducts.map(p => ({
    id: p.id,
    name: p.name,
    category: p.category,
    stock: p.stock,
    packages: (p.packages || []).map(pk => ({
      id: pk.id,
      label: pk.label,
      stock: pk.stock,
      price: Math.ceil(Number(pk.price || 0) + RESELLER_MARGIN)
    }))
  }));
}

app.get('/api/my-api-key', auth, h(async (req, res) => {
  const rawKeys = await db('SMEMBERS', 'apikeys:' + req.user).catch(() => []);
  const keys = Array.isArray(rawKeys) ? rawKeys.map(String).filter(Boolean) : [];
  res.json({ success: true, keys });
}));

app.post('/api/my-api-key', auth, h(async (req, res) => {
  const u = req.user;
  const access = await getUserAccess(u);
  if (!access.unlocked) {
    return res.status(403).json({
      success: false,
      message: `กรุณายืนยันการสมัครด้วยการเติมเงินขั้นต่ำ ${MIN_TOPUP} บาทก่อนสร้าง API Key`
    });
  }
  const existing = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
  const count = Array.isArray(existing) ? existing.length : 0;
  if (count >= 3) {
    return res.status(400).json({ success: false, message: 'สร้างครบ 3 คีย์แล้ว' });
  }
  const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  await db('SET', 'apikey:' + newKey, u);
  await db('SADD', 'apikeys:' + u, newKey);
  res.json({ success: true, apiKey: newKey });
}));

app.get('/api/v1/balance', apiKeyAuth, h(async (req, res) => {
  res.json({
    success: true,
    username: req.user,
    balance: Number(req.balance) || 0
  });
}));

app.get('/api/v1/products', apiKeyAuth, h(async (req, res) => {
  const list = getResellerProducts(await getProducts());
  res.json({ success: true, products: list });
}));

app.post('/api/v1/order', apiKeyAuth, h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.product_id ?? req.body.productId,
    packageId: req.body.package_id ?? req.body.packageId ?? req.body.variant_id,
    quantity: req.body.quantity,
    sourceLabel: 'API'
  });
  res.status(result.status).json(result.body);
}));

// ---------- เมนูแอดมิน ----------
app.post('/api/admin/clear-tokens', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  if (!/^[a-z0-9_]{4,20}$/.test(targetUser)) {
    return res.status(400).json({ success: false, message: 'รูปแบบชื่อผู้ใช้ไม่ถูกต้อง' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
  }

  const rawKeys = await db('SMEMBERS', 'apikeys:' + targetUser).catch(() => []);
  const keys = Array.isArray(rawKeys) ? rawKeys.map(String).filter(Boolean) : [];
  for (const k of keys) {
    await db('DEL', 'apikey:' + k).catch(() => {});
  }
  await db('DEL', 'apikeys:' + targetUser).catch(() => {});

  res.json({
    success: true,
    username: targetUser,
    clearedCount: keys.length
  });
}));

app.get('/api/admin/topups', auth, admin, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:all') });
}));

app.post('/api/admin/topup/:id', auth, admin, h(async (req, res) => {
  const id = req.params.id;
  const got = await db('SETNX', 'lock:' + id, '1');
  if (!got) return res.json({ success: false, message: 'รายการนี้ถูกดำเนินการไปแล้ว' });
  const raw = await db('GET', 'topup:' + id);
  if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบรายการแจ้งโอนนี้' });
  const t = JSON.parse(raw);
  const ok = req.body.action === 'approve';
  t.status = ok ? 'approved' : 'rejected';
  await db('SET', 'topup:' + id, JSON.stringify(t));
  if (ok) {
    await db('INCRBY', 'bal:' + t.u, t.amount);
    await markVerifiedIfQualified(t.u, t.grossAmount || t.amount);
  }
  res.json({ success: true });
}));

app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const mode = String(req.body.mode || 'adjust').toLowerCase();
  const rawAmount = Number(req.body.amount);

  if (!/^[a-z0-9_]{4,20}$/.test(targetUser)) {
    return res.status(400).json({ success: false, message: 'รูปแบบชื่อผู้ใช้ไม่ถูกต้อง' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
  }
  if (!Number.isFinite(rawAmount) || Math.trunc(rawAmount) !== rawAmount || Math.abs(rawAmount) > 1000000) {
    return res.status(400).json({ success: false, message: 'จำนวนเงินต้องเป็นจำนวนเต็ม และไม่เกิน 1,000,000 บาท' });
  }

  let newBalance = 0;
  let delta = 0;

  if (mode === 'set') {
    if (rawAmount < 0) {
      return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือต้องไม่ติดลบ' });
    }
    const current = Number(await db('GET', 'bal:' + targetUser)) || 0;
    delta = rawAmount - current;
    newBalance = rawAmount;
    await db('SET', 'bal:' + targetUser, String(newBalance));
  } else {
    if (rawAmount === 0) {
      return res.status(400).json({ success: false, message: 'กรุณาระบุจำนวนเงินที่ต้องการเพิ่มหรือลด' });
    }
    delta = rawAmount;
    newBalance = Number(await db('INCRBY', 'bal:' + targetUser, delta));
    if (newBalance < 0) {
      await db('INCRBY', 'bal:' + targetUser, -delta);
      return res.status(400).json({ success: false, message: 'ไม่สามารถหักยอดเงินเกินยอดคงเหลือของบัญชีนี้ได้' });
    }
  }

  const unlocked = await markVerifiedIfQualified(targetUser, Math.max(newBalance, delta));
  const note = String(req.body.note || '').trim().slice(0, 100);
  const logEntry = {
    id: crypto.randomUUID(),
    u: targetUser,
    by: req.user,
    mode,
    delta,
    balance: newBalance,
    note,
    at: Date.now()
  };
  await db('LPUSH', 'bal_logs:' + targetUser, JSON.stringify(logEntry));
  await db('LPUSH', 'bal_logs:all', JSON.stringify(logEntry));

  res.json({
    success: true,
    username: targetUser,
    delta,
    balance: newBalance,
    unlocked
  });
}));

app.get('/api/admin/balance-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'bal_logs:all', 0, 29);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.post('/api/admin/verify-unlock', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const action = String(req.body.action || 'unlock').toLowerCase();

  if (!/^[a-z0-9_]{4,20}$/.test(targetUser)) {
    return res.status(400).json({ success: false, message: 'รูปแบบชื่อผู้ใช้ไม่ถูกต้อง' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
  }
  if (!['unlock', 'lock'].includes(action)) {
    return res.status(400).json({ success: false, message: 'คำสั่งไม่ถูกต้อง กรุณาระบุ unlock หรือ lock' });
  }

  const nextState = action === 'lock' ? 'pending' : 'verified';
  await db('SET', 'reg_verify:' + targetUser, nextState);

  const balance = Number(await db('GET', 'bal:' + targetUser)) || 0;
  const note = String(req.body.note || '').trim().slice(0, 100);
  const logEntry = {
    id: crypto.randomUUID(),
    u: targetUser,
    by: req.user,
    action,
    state: nextState,
    balance,
    note,
    at: Date.now()
  };
  await db('LPUSH', 'verify_logs:' + targetUser, JSON.stringify(logEntry));
  await db('LPUSH', 'verify_logs:all', JSON.stringify(logEntry));

  res.json({
    success: true,
    username: targetUser,
    action,
    state: nextState,
    unlocked: nextState === 'verified',
    needsVerify: nextState !== 'verified',
    balance
  });
}));

app.get('/api/admin/verify-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'verify_logs:all', 0, 29);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
  const memberSet = await db('SMEMBERS', 'users:all').catch(() => []);
  const users = [...new Set([ADMIN, ...(Array.isArray(memberSet) ? memberSet : [])].filter(Boolean))];

  const balances = await Promise.all(
    users.map(async u => {
      const bal = Number(await db('GET', 'bal:' + u)) || 0;
      const st = await db('GET', 'reg_verify:' + u);
      const keys = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
      return {
        username: u,
        balance: bal,
        verified: ADMIN && u === ADMIN ? true : st !== 'pending',
        apiKeyCount: Array.isArray(keys) ? keys.length : 0
      };
    })
  );

  balances.sort((a, b) => b.balance - a.balance);
  const allOrderRows = await db('LRANGE', 'orders:all', 0, 99).catch(() => []);
  const allOrders = allOrderRows.map(JSON.parse);

  res.json({
    success: true,
    users: balances,
    totalBalance: balances.reduce((sum, x) => sum + x.balance, 0),
    orders: allOrders
  });
}));

if (require.main === module) {
  app.listen(process.env.PORT || 3000, () => console.log('running'));
}
module.exports = app;
