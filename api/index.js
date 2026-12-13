const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, '../public')));

const E = process.env;
const DB_URL = E.KV_REST_API_URL || E.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = E.KV_REST_API_TOKEN || E.UPSTASH_REDIS_REST_TOKEN;
const SECRET = E.SECRET || '';
const MARGIN = Number(E.PROFIT_MARGIN) || 10;
const RESELLER_MARGIN = Number(E.RESELLER_MARGIN) || 0;
const ADMIN = (E.ADMIN_USER || '').toLowerCase().trim();
const P_PRODUCTS = E.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = E.SUPPLIER_ORDER_PATH || '/order';
const DEFAULT_MIN_TOPUP = Number(E.MIN_TOPUP) || 100;
const ANGPAO_FEE_RATE = 0.03;

const db = async (...cmd) => {
  const { data } = await axios.post(DB_URL, cmd, {
    headers: { Authorization: `Bearer ${DB_TOKEN}` },
    timeout: 10000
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
    console.error('server error:', e.message);
    res.status(500).json({ success: false, message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน' });
  });

const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = u => {
  const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
};

function getClientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const realIp = String(req.headers['x-real-ip'] || '').trim();
  const raw = fwd || realIp || req.socket?.remoteAddress || '';
  return raw.replace(/^::ffff:/, '').slice(0, 64) || 'ไม่ทราบ IP';
}

function parseDeviceInfo(req) {
  const ua = String(req.headers['user-agent'] || '');
  let model = 'อุปกรณ์ทั่วไป';
  const androidMatch = ua.match(/Android[^;)]*;\s*([^;)]+)\s+Build/i);
  if (/iPhone/i.test(ua)) model = 'iPhone (iOS)';
  else if (/iPad/i.test(ua)) model = 'iPad (iPadOS)';
  else if (androidMatch && androidMatch[1]) model = androidMatch[1].trim().slice(0, 50);
  else if (/Android/i.test(ua)) model = 'Android Mobile';
  else if (/Windows/i.test(ua)) model = 'Windows PC';
  else if (/Macintosh|Mac OS X/i.test(ua)) model = 'Mac';

  const country = String(
    req.headers['x-vercel-ip-country'] ||
    req.headers['cf-ipcountry'] ||
    'TH'
  ).trim().toUpperCase();

  let region = '';
  try {
    region = decodeURIComponent(String(
      req.headers['x-vercel-ip-city'] ||
      req.headers['x-vercel-ip-country-region'] ||
      ''
    ).trim()).slice(0, 50);
  } catch {
    region = String(req.headers['x-vercel-ip-city'] || '').trim().slice(0, 50);
  }

  return {
    model,
    country: country === 'TH' ? 'ไทย' : (country || 'ไม่ทราบประเทศ'),
    region: region || 'พื้นที่คร่าวๆ ไม่ระบุ',
    ip: getClientIp(req)
  };
}

async function appendAuthLog(type, username, req, extra = {}) {
  try {
    const dev = parseDeviceInfo(req);
    const entry = {
      id: crypto.randomUUID(),
      type, // 'login' | 'register'
      username: String(username || '').toLowerCase(),
      model: dev.model,
      region: dev.region,
      country: dev.country,
      ip: dev.ip,
      note: extra.note || '',
      at: Date.now()
    };
    await db('LPUSH', 'auth_logs:all', JSON.stringify(entry));
    await db('LTRIM', 'auth_logs:all', 0, 199);
  } catch {}
}

const auth = async (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const authHeader = String(req.headers.authorization || '');
    if (!authHeader.startsWith('Bearer ')) throw 0;
    const [p, s] = authHeader.slice(7).trim().split('.');
    if (!SECRET || !p || !s) throw 0;
    const expSig = sign(p);
    const a = Buffer.from(s);
    const b = Buffer.from(expSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw 0;
    const d = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    if (!d?.u || typeof d.exp !== 'number' || d.exp < Date.now()) throw 0;
    const u = String(d.u).toLowerCase();

    const suspendedRaw = await db('GET', 'suspended:' + u).catch(() => null);
    if (suspendedRaw) {
      let reason = 'บัญชีของคุณถูกระงับการใช้งานชั่วคราว กรุณาติดต่อแอดมิน';
      try {
        const parsed = JSON.parse(suspendedRaw);
        if (parsed?.reason) reason = `บัญชีถูกระงับชั่วคราว: ${parsed.reason}`;
      } catch {}
      return res.status(403).json({ success: false, suspended: true, message: reason });
    }

    req.user = u;
    next();
  } catch {
    res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  }
};

const admin = (req, res, next) => {
  if (!ADMIN || String(req.user || '').toLowerCase() !== ADMIN) {
    return res.status(403).json({ success: false, message: 'ไม่อนุญาตให้เข้าถึงส่วนผู้ดูแลระบบ' });
  }
  next();
};

const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const verifyPw = (pw, salt, storedHash) => {
  if (!salt || !storedHash) return false;
  const computed = Buffer.from(hashPw(String(pw), salt), 'hex');
  const expected = Buffer.from(String(storedHash), 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
};
const cleanUser = v => String(v || '').toLowerCase().trim();

function extractVoucherCode(input) {
  const s = String(input || '').trim();
  if (!s) return '';
  const vParam = s.match(/[?&]v=([a-zA-Z0-9_-]+)/);
  if (vParam && vParam[1]) return vParam[1];
  const voucherPath = s.match(/vouchers\/([a-zA-Z0-9_-]+)/);
  if (voucherPath && voucherPath[1]) return voucherPath[1];
  return s.slice(0, 64);
}

async function getStoreSettings() {
  const envPhone = (E.TRUEMONEY_PHONE || '').trim();
  const envAngpaoUrl = (E.ANGPAO_API_URL || '').trim();
  const envAngpaoKey = (E.ANGPAO_API_KEY || '').trim();
  const envAdminNote = (E.PAY_INFO || '').trim();

  let saved = {};
  try {
    const raw = await db('GET', 'store:settings');
    if (raw) saved = JSON.parse(raw);
  } catch {}

  const truemoneyPhone = String(saved.truemoneyPhone ?? envPhone ?? '').trim();
  const angpaoApiUrl = String(saved.angpaoApiUrl ?? envAngpaoUrl ?? '').trim();
  const angpaoApiKey = String(saved.angpaoApiKey ?? envAngpaoKey ?? '').trim();
  const adminNote = String(saved.adminNote ?? envAdminNote ?? '').trim();
  const rawMin = Number(saved.minTopup);
  const minTopup = Number.isFinite(rawMin) && rawMin >= 1 && rawMin <= 100000 ? Math.floor(rawMin) : DEFAULT_MIN_TOPUP;

  return {
    truemoneyPhone,
    angpaoApiUrl,
    angpaoApiKey,
    adminNote,
    minTopup,
    angpaoEnabled: Boolean(truemoneyPhone || angpaoApiUrl),
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

async function getDisabledProductIds() {
  try {
    const members = await db('SMEMBERS', 'products:disabled').catch(() => []);
    return new Set((Array.isArray(members) ? members : []).map(String));
  } catch {
    return new Set();
  }
}

async function getUserAccess(u, minTopupOverride) {
  const minTopup = Number.isFinite(Number(minTopupOverride))
    ? Number(minTopupOverride)
    : (await getStoreSettings()).minTopup;
  const balance = Number(await db('GET', 'bal:' + u)) || 0;
  if (ADMIN && u === ADMIN) {
    return { balance, unlocked: true, needsVerify: false, minTopup };
  }
  const verifyState = await db('GET', 'reg_verify:' + u);
  if (verifyState === 'pending') {
    const hasTopup = Number(await db('LLEN', 'tl:' + u)) > 0;
    if (balance >= minTopup || hasTopup) {
      await db('SET', 'reg_verify:' + u, 'verified');
      return { balance, unlocked: true, needsVerify: false, minTopup };
    }
    return { balance, unlocked: false, needsVerify: true, minTopup };
  }
  return { balance, unlocked: true, needsVerify: false, minTopup };
}

const requireShopAccess = async (req, res, next) => {
  try {
    const cfg = await getStoreSettings();
    const access = await getUserAccess(req.user, cfg.minTopup);
    req.balance = access.balance;
    req.minTopup = access.minTopup;
    if (access.unlocked) return next();
    return res.status(403).json({
      success: false,
      needTopup: true,
      needsVerify: access.needsVerify,
      balance: access.balance,
      minTopup: access.minTopup,
      message: `บัญชีสมัครใหม่ต้องเติมเงินขั้นต่ำ ${access.minTopup} บาทเพื่อยืนยันการสมัครก่อนเข้าใช้งานหน้าสั่งซื้อ`
    });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน' });
  }
};

app.post('/api/register', h(async (req, res) => {
  const cfg = await getStoreSettings();
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const pwConfirm = String(req.body.passwordConfirm ?? pw);
  const rawVoucher = String(req.body.voucherLink || '').trim().slice(0, 200);
  const voucherCode = extractVoucherCode(rawVoucher);

  if (!SECRET) return res.status(500).json({ success: false, message: 'ระบบยังไม่ได้ตั้งค่าความปลอดภัย' });
  if (!/^[a-z0-9_]{4,20}$/.test(u) || pw.length < 6 || pw.length > 128)
    return res.status(400).json({ success: false, message: 'กรุณากรอกชื่อผู้ใช้ 4-20 ตัวอักษร (a-z, 0-9, _) และรหัสผ่าน 6-128 ตัวอักษร' });
  if (req.body.passwordConfirm !== undefined && pw !== pwConfirm)
    return res.status(400).json({ success: false, message: 'รหัสผ่านทั้งสองช่องไม่ตรงกัน' });

  const salt = crypto.randomBytes(16).toString('hex');
  const ok = await db('SETNX', 'user:' + u, JSON.stringify({ salt, hash: hashPw(pw, salt) }));
  if (!ok) return res.status(409).json({ success: false, message: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });

  await db('SADD', 'users:all', u).catch(() => {});
  const isAdminUser = ADMIN && u === ADMIN;
  await db('SET', 'reg_verify:' + u, isAdminUser ? 'verified' : 'pending');
  if (rawVoucher) {
    await db('SET', 'reg_voucher:' + u, JSON.stringify({ code: voucherCode, raw: rawVoucher, at: Date.now() })).catch(() => {});
  }

  await appendAuthLog('register', u, req, { note: voucherCode ? `ซอง: ${voucherCode}` : 'สมัครบัญชีใหม่' });

  res.json({
    success: true,
    token: makeToken(u),
    voucherCode,
    unlocked: isAdminUser,
    needsVerify: !isAdminUser,
    balance: 0,
    minTopup: cfg.minTopup
  });
}));

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const raw = await db('GET', 'user:' + u);
  const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  if (!raw || !pw) return bad();
  await db('SADD', 'users:all', u).catch(() => {});
  const { salt, hash } = JSON.parse(raw);
  if (!verifyPw(pw, salt, hash)) return bad();

  const suspendedRaw = await db('GET', 'suspended:' + u).catch(() => null);
  if (suspendedRaw) {
    let reason = 'บัญชีของคุณถูกระงับการใช้งานชั่วคราว กรุณาติดต่อแอดมิน';
    try {
      const parsed = JSON.parse(suspendedRaw);
      if (parsed?.reason) reason = `บัญชีถูกระงับชั่วคราว: ${parsed.reason}`;
    } catch {}
    return res.status(403).json({ success: false, suspended: true, message: reason });
  }

  await appendAuthLog('login', u, req, { note: 'เข้าสู่ระบบสำเร็จ' });
  const access = await getUserAccess(u);
  res.json({ success: true, token: makeToken(u), ...access });
}));

app.post('/api/change-password', auth, h(async (req, res) => {
  const u = req.user;
  const currentPw = String(req.body.currentPassword || '');
  const newPw = String(req.body.newPassword || '');
  const confirmPw = String(req.body.confirmPassword ?? newPw);

  const n = await db('INCR', 'rl:pw:' + u);
  if (n === 1) await db('EXPIRE', 'rl:pw:' + u, 60);
  if (n > 8) return res.status(429).json({ success: false, message: 'เปลี่ยนรหัสผ่านบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });

  if (!currentPw || newPw.length < 6 || newPw.length > 128) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านเดิม และรหัสผ่านใหม่อย่างน้อย 6 ตัวอักษร' });
  }
  if (newPw !== confirmPw) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน' });
  }
  if (currentPw === newPw) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสผ่านเดิม' });
  }

  const raw = await db('GET', 'user:' + u);
  if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

  const parsed = JSON.parse(raw);
  if (!verifyPw(currentPw, parsed.salt, parsed.hash)) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
  }

  const nextSalt = crypto.randomBytes(16).toString('hex');
  await db('SET', 'user:' + u, JSON.stringify({ salt: nextSalt, hash: hashPw(newPw, nextSalt) }));

  res.json({ success: true, message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว' });
}));

app.get('/api/me', auth, h(async (req, res) => {
  await db('SADD', 'users:all', req.user).catch(() => {});
  const cfg = await getStoreSettings();
  const access = await getUserAccess(req.user, cfg.minTopup);
  res.json({
    success: true,
    username: req.user,
    ...access,
    admin: Boolean(ADMIN && req.user === ADMIN),
    angpaoEnabled: cfg.angpaoEnabled,
    payInfo: cfg.adminNote
  });
}));

function splitDurationFromName(rawName) {
  const name = String(rawName || '').trim();
  const m = name.match(/^(.*?)\s*[-–—|:/(]\s*(\d+\s*(?:ชม\.?|ชั่วโมง|hr|hrs|hour|hours|วัน|day|days|เดือน|month|months|ปี|year|years))\s*\)?$/i);
  if (m && m[1] && m[2]) {
    return { baseName: m[1].trim(), pkgLabel: m[2].trim() };
  }
  return { baseName: name || 'สินค้าไม่มีชื่อ', pkgLabel: '' };
}

function normalizePackages(item, basePrice, baseStock, fallbackLabel = 'มาตรฐาน') {
  const rawPkgs = item.packages || item.variants || item.options || item.plans || item.durations || item.tiers || item.skus;
  if (Array.isArray(rawPkgs) && rawPkgs.length) {
    return rawPkgs.map((pkg, idx) => ({
      id: pkg.id ?? pkg.code ?? `${item.id}-pkg-${idx}`,
      rawId: pkg.id ?? null,
      rawCode: pkg.code ?? null,
      label: pkg.name || pkg.label || pkg.duration || pkg.title || `แพ็กเกจ ${idx + 1}`,
      stock: Number(pkg.stock ?? pkg.qty ?? pkg.quantity ?? baseStock ?? 99),
      price: Math.ceil(Number(pkg.price ?? pkg.cost ?? basePrice) + MARGIN)
    }));
  }
  return [{
    id: item.id,
    rawId: item.id ?? null,
    rawCode: item.code ?? null,
    label: item.package_label || item.duration || fallbackLabel,
    stock: Number(baseStock ?? 99),
    price: Math.ceil(Number(basePrice) + MARGIN)
  }];
}

function buildProductSummary(baseId, name, meta, pkgList) {
  const totalStock = pkgList.reduce((sum, pk) => sum + Math.max(0, Number(pk.stock) || 0), 0);
  const prices = pkgList.map(pk => Number(pk.price) || 0).filter(n => Number.isFinite(n));
  const minPrice = prices.length ? Math.min(...prices) : 0;
  return {
    id: baseId,
    name,
    description: meta.description || '',
    image: meta.image || '',
    badge: meta.badge || '',
    category: meta.category || 'ทั่วไป',
    popular: Boolean(meta.popular),
    active: meta.active !== false,
    stock: totalStock,
    startPrice: minPrice,
    packages: pkgList
  };
}

async function getAllRawGroupedProducts() {
  const [r, disabledSet] = await Promise.all([
    supplier.get(P_PRODUCTS),
    getDisabledProductIds()
  ]);
  const raw = Array.isArray(r.data?.data)
    ? r.data.data
    : Array.isArray(r.data?.products)
      ? r.data.products
      : Array.isArray(r.data?.items)
        ? r.data.items
        : Array.isArray(r.data)
          ? r.data
          : [];

  const groupedMap = new Map();
  const groupOrder = [];

  raw.forEach((i, idx) => {
    const rawId = i.id ?? idx;
    const rawName = String(i.name || 'สินค้าไม่มีชื่อ').trim();
    const { baseName, pkgLabel } = splitDurationFromName(rawName);
    const baseStock = i.stock ?? i.quantity ?? i.qty ?? 99;
    const basePrice = Number(i.price ?? i.min_price ?? i.cost ?? 0);
    const explicitGroup = i.group_id ?? i.parent_id ?? null;
    const groupKey = explicitGroup ? `grp:${explicitGroup}` : `name:${baseName.toLowerCase()}`;

    const pkgs = normalizePackages(i, basePrice, baseStock, pkgLabel || 'มาตรฐาน');

    if (!groupedMap.has(groupKey)) {
      const prodId = explicitGroup || rawId;
      groupedMap.set(groupKey, {
        id: prodId,
        name: baseName,
        description: i.description || i.detail || i.subtitle || '',
        image: i.image || i.thumbnail || i.cover || i.img || '',
        badge: i.badge || i.tag || (i.popular || i.is_popular ? 'ยอดนิยม' : ''),
        category: i.category || i.platform || 'ทั่วไป',
        popular: Boolean(i.popular || i.is_popular || i.featured),
        active: !disabledSet.has(String(prodId)),
        packages: []
      });
      groupOrder.push(groupKey);
    }

    const entry = groupedMap.get(groupKey);
    if (!entry.image && (i.image || i.thumbnail || i.cover || i.img)) {
      entry.image = i.image || i.thumbnail || i.cover || i.img;
    }
    for (const pk of pkgs) {
      const existsPkg = entry.packages.some(existing => String(existing.id) === String(pk.id));
      if (!existsPkg) entry.packages.push(pk);
    }
  });

  return groupOrder.map(key => {
    const g = groupedMap.get(key);
    return buildProductSummary(g.id, g.name, g, g.packages);
  });
}

async function getProducts(includeDisabled = false) {
  const all = await getAllRawGroupedProducts();
  if (includeDisabled) return all;
  return all.filter(p => p.active !== false);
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
    package_label: pkg.label,
    quantity
  };
  if (pkg.rawCode) payload.package_code = pkg.rawCode;

  const res = await supplier.post(P_ORDER, payload, { validateStatus: () => true });
  const body = res.data || {};
  const isHttpOk = res.status >= 200 && res.status < 300;
  const isExplicitFail = body.success === false || String(body.status || '').toLowerCase() === 'error' || String(body.status || '').toLowerCase() === 'failed';
  if (!isHttpOk || isExplicitFail) {
    const errMsg = body.message || body.error || `HTTP ${res.status}`;
    const err = new Error(`supplier(${res.status}): ${errMsg}`);
    err.isServerIssue = res.status >= 500 || !res.status;
    throw err;
  }
  return body;
}

async function executePurchase({ u, productId, packageId, quantity, sourceLabel = '' }) {
  const qty = Math.floor(Number(quantity ?? 1));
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
    const rawProds = await getProducts(false);
    const p = rawProds.find(x =>
      String(x.id) === String(productId) ||
      (Array.isArray(x.packages) && x.packages.some(pk => String(pk.id) === String(productId)))
    );
    if (!p) {
      return { status: 404, body: { success: false, message: 'สินค้านี้ปิดการขายชั่วคราวหรือไม่พบรายการสินค้า' } };
    }

    const pkg =
      p.packages.find(x => String(x.id) === String(packageId)) ||
      p.packages.find(x => String(x.id) === String(productId)) ||
      p.packages[0];
    if (!pkg) {
      return { status: 404, body: { success: false, message: 'ซื้อสินค้าไม่เสร็จกรุนาลองอีกครั้ง' } };
    }
    if (Number(pkg.stock ?? 0) < qty) {
      return { status: 400, body: { success: false, message: 'สินค้าในแพ็กเกจนี้หมดหรือไม่เพียงพอ' } };
    }

    const unitPrice = sourceLabel === 'API' ? Math.ceil(Number(pkg.price || 0) + RESELLER_MARGIN) : Number(pkg.price || 0);
    const totalPrice = unitPrice * qty;
    if (currentBal < totalPrice) {
      return { status: 402, body: { success: false, message: 'พ้อยคงเหลือไม่เพียงพอกรุนาเติม' } };
    }

    const keys = [];
    try {
      for (let i = 0; i < qty; i++) {
        const orderBody = await callSupplierOrder(p, pkg, 1);
        const foundKeys = extractKeysFromOrderResponse(orderBody);
        if (!foundKeys.length) {
          const noKeyErr = new Error('missing key in supplier response');
          noKeyErr.isServerIssue = true;
          throw noKeyErr;
        }
        keys.push(...foundKeys);
        if (keys.length >= qty) break;
      }
    } catch (e) {
      console.error('supplier order failed:', e.message);
      const isDown = Boolean(e?.isServerIssue || e?.code === 'ECONNABORTED' || e?.code === 'ETIMEDOUT' || e?.code === 'ENOTFOUND');
      return {
        status: isDown ? 502 : 400,
        body: {
          success: false,
          message: isDown
            ? 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน'
            : 'ซื้อสินค้าไม่เสร็จกรุนาลองอีกครั้ง'
        }
      };
    }

    const finalKeys = keys.slice(0, qty);
    if (finalKeys.length < qty) {
      return {
        status: 502,
        body: { success: false, message: 'ซื้อสินค้าไม่เสร็จกรุนาลองอีกครั้ง' }
      };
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
    res.json({ success: true, products: await getProducts(false) });
  } catch (e) {
    console.error('supplier error:', e.message);
    res.json({
      success: false,
      message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน',
      products: []
    });
  }
}));

app.post('/api/buy', auth, requireShopAccess, h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.productId ?? req.body.product_id,
    packageId: req.body.packageId ?? req.body.package_id ?? req.body.variant_id,
    quantity: req.body.quantity ?? req.body.qty,
    sourceLabel: ''
  });
  res.status(result.status).json(result.body);
}));

app.get('/api/orders', auth, h(async (req, res) => {
  const rows = await db('LRANGE', 'orders:' + req.user, 0, 49);
  res.json({ success: true, orders: rows.map(JSON.parse) });
}));

const listTopups = async key => {
  const ids = await db('LRANGE', key, 0, 49);
  if (!ids.length) return [];
  const rows = await db('MGET', ...ids.map(i => 'topup:' + i));
  return rows.filter(Boolean).map(JSON.parse);
};

async function markVerifiedIfQualified(u, amount, minTopup) {
  if (Number(amount) >= Number(minTopup)) {
    await db('SET', 'reg_verify:' + u, 'verified');
    return true;
  }
  const st = await db('GET', 'reg_verify:' + u);
  return st !== 'pending';
}

app.post('/api/topup/angpao', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;
  const phone = cfg.truemoneyPhone;
  const customGateway = cfg.angpaoApiUrl;
  const gatewayKey = cfg.angpaoApiKey;

  if (!phone && !customGateway)
    return res.status(400).json({ success: false, message: 'ยังไม่ได้ตั้งค่าเบอร์รับซอง TrueMoney ในเมนูผู้ดูแลระบบ' });

  const code = extractVoucherCode(req.body.link);
  if (!code)
    return res.status(400).json({ success: false, message: 'รูปแบบลิงก์หรือรหัสซองอั่งเปาไม่ถูกต้อง กรุณาตรวจสอบและลองใหม่อีกครั้ง' });

  const n = await db('INCR', 'rl:' + u);
  if (n === 1) await db('EXPIRE', 'rl:' + u, 60);
  if (n > 5) return res.status(429).json({ success: false, message: 'ทำรายการบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่อีกครั้ง' });

  const claimLock = await db('SET', 'angpao_lock:' + code, u, 'NX', 'EX', 30);
  if (!claimLock) return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้กำลังถูกตรวจสอบหรือถูกใช้งานไปแล้ว' });

  const used = await db('GET', 'angpao:' + code);
  if (used) {
    await db('DEL', 'angpao_lock:' + code).catch(() => {});
    return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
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
          headers: gatewayKey ? { Authorization: `Bearer ${gatewayKey}`, 'X-API-Key': gatewayKey } : {},
          timeout: 15000,
          validateStatus: () => true
        }
      );
      const body = resp.data || {};
      const ok = body.success === true || body.status === 'SUCCESS' || body.code === 'SUCCESS' || body.data?.voucher;
      if (!ok) {
        await db('DEL', 'angpao_lock:' + code).catch(() => {});
        return res.status(400).json({
          success: false,
          message: body.message || body.reason || 'รับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง'
        });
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
        await db('DEL', 'angpao_lock:' + code).catch(() => {});
        const codeMsgMap = {
          VOUCHER_OUT_OF_STOCK: 'ซองอั่งเปานี้ถูกกดรับครบจำนวนแล้ว',
          VOUCHER_EXPIRED: 'ซองอั่งเปาหมดอายุแล้ว',
          VOUCHER_NOT_FOUND: 'ไม่พบข้อมูลซองอั่งเปานี้',
          CANNOT_GET_OWN_VOUCHER: 'ไม่สามารถรับซองของเบอร์ผู้รับเงินได้',
          TARGET_USER_NOT_FOUND: 'ไม่พบเบอร์ผู้รับเงินในระบบ TrueMoney'
        };
        const errCode = body.status?.code || '';
        return res.status(400).json({
          success: false,
          message: codeMsgMap[errCode] || body.status?.message || 'รับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง'
        });
      }
      rawAmount = Number(body.data?.my_ticket?.amount_baht || body.data?.voucher?.redeemed_amount_baht || 0);
    }
  } catch (e) {
    await db('DEL', 'angpao_lock:' + code).catch(() => {});
    console.error('angpao error:', e.message);
    return res.status(502).json({ success: false, message: 'เชื่อมต่อระบบซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
  }

  const grossAmount = Math.floor(rawAmount);
  await db('SET', 'angpao:' + code, JSON.stringify({ u, grossAmount, at: Date.now() }));
  await db('DEL', 'angpao_lock:' + code).catch(() => {});

  if (!(grossAmount >= minTopup && grossAmount <= 50000)) {
    return res.status(400).json({
      success: false,
      message: `ยอดในซอง ${grossAmount} บาท น้อยกว่าเกณฑ์เติมเงินขั้นต่ำ ${minTopup} บาท กรุณาติดต่อผู้ดูแลระบบ`
    });
  }

  const fee = Math.ceil(grossAmount * ANGPAO_FEE_RATE);
  const netAmount = Math.max(1, grossAmount - fee);

  const balance = Number(await db('INCRBY', 'bal:' + u, netAmount));
  const unlocked = await markVerifiedIfQualified(u, grossAmount, minTopup);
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
  res.json({ success: true, grossAmount, fee, amount: netAmount, balance, unlocked, minTopup });
}));

app.get('/api/topups', auth, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:' + req.user) });
}));

// ---------- Reseller / Customer API ----------
function extractApiKey(req) {
  const hKey = String(req.headers['x-api-key'] || req.headers['x-api-token'] || '').trim();
  if (hKey) return hKey;
  const authHeader = String(req.headers.authorization || '').trim();
  if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
  return '';
}

const apiKeyAuth = async (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const key = extractApiKey(req);
    if (!key) return res.status(401).json({ success: false, message: 'กรุณาระบุ API Key' });
    const u = String(await db('GET', 'apikey:' + key) || '').toLowerCase();
    if (!u) return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้องหรือถูกยกเลิกแล้ว' });

    const suspendedRaw = await db('GET', 'suspended:' + u).catch(() => null);
    if (suspendedRaw) {
      return res.status(403).json({ success: false, message: 'บัญชีตัวแทนนี้ถูกระงับการใช้งานชั่วคราว' });
    }

    const cfg = await getStoreSettings();
    const access = await getUserAccess(u, cfg.minTopup);
    if (!access.unlocked) {
      return res.status(403).json({
        success: false,
        message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${access.minTopup} บาทเพื่อยืนยันตัวตนก่อนใช้งาน API`
      });
    }
    req.user = u;
    req.apiKey = key;
    req.balance = access.balance;
    next();
  } catch (e) {
    console.error('apiKeyAuth error:', e.message);
    res.status(500).json({ success: false, message: 'ซื้อสินค้าไม่สำเร็จเนื่องจาก เกิดปัญหาระหว่างเซิฟเวอร์โปรดติดต่อแอดมิน' });
  }
};

function getResellerProducts(rawProducts) {
  return rawProducts.map(p => {
    const pkgs = (p.packages || []).map(pk => {
      const pkgPrice = Math.ceil(Number(pk.price || 0) + RESELLER_MARGIN);
      return {
        id: pk.id,
        package_id: pk.id,
        variant_id: pk.id,
        product_id: p.id,
        group_id: p.id,
        parent_id: p.id,
        label: pk.label,
        duration: pk.label,
        name: `${p.name} (${pk.label})`,
        stock: pk.stock,
        price: pkgPrice,
        cost: pkgPrice
      };
    });
    return {
      id: p.id,
      product_id: p.id,
      group_id: p.id,
      name: p.name,
      title: p.name,
      description: p.description || '',
      image: p.image || '',
      category: p.category,
      stock: p.stock,
      price: p.startPrice,
      cost: p.startPrice,
      packages: pkgs,
      variants: pkgs,
      options: pkgs
    };
  });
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
      message: `กรุณายืนยันการสมัครด้วยการเติมเงินขั้นต่ำ ${access.minTopup} บาทก่อนสร้าง API Key`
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

const handleGetBalance = h(async (req, res) => {
  const bal = Number(req.balance) || 0;
  res.json({
    success: true,
    username: req.user,
    balance: bal,
    credit: bal,
    amount: bal,
    data: { balance: bal, credit: bal, amount: bal }
  });
});

const handleGetProductsV1 = h(async (req, res) => {
  const list = getResellerProducts(await getProducts(false));
  res.json({ success: true, products: list, data: list });
});

const handleCreateOrderV1 = h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.product_id ?? req.body.productId ?? req.body.group_id,
    packageId: req.body.package_id ?? req.body.packageId ?? req.body.variant_id ?? req.body.option_id,
    quantity: req.body.quantity ?? req.body.qty,
    sourceLabel: 'API'
  });
  res.status(result.status).json(result.body);
});

app.get('/api/v1/balance', apiKeyAuth, handleGetBalance);
app.get('/api/v1/products', apiKeyAuth, handleGetProductsV1);
app.post('/api/v1/order', apiKeyAuth, handleCreateOrderV1);

app.get('/apiv1/balance', apiKeyAuth, handleGetBalance);
app.get('/apiv1/products', apiKeyAuth, handleGetProductsV1);
app.post('/apiv1/order', apiKeyAuth, handleCreateOrderV1);

// ---------- Admin Endpoints (เข้มงวดเฉพาะ ADMIN) ----------
app.get('/api/admin/products', auth, admin, h(async (req, res) => {
  const all = await getAllRawGroupedProducts();
  res.json({ success: true, products: all });
}));

app.post('/api/admin/product-toggle', auth, admin, h(async (req, res) => {
  const productId = String(req.body.productId ?? '').trim();
  const enabled = Boolean(req.body.enabled);
  if (!productId) {
    return res.status(400).json({ success: false, message: 'ไม่พบรหัสสินค้า' });
  }
  if (enabled) {
    await db('SREM', 'products:disabled', productId);
  } else {
    await db('SADD', 'products:disabled', productId);
  }
  res.json({ success: true, productId, enabled });
}));

app.get('/api/admin/auth-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'auth_logs:all', 0, 99).catch(() => []);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.post('/api/admin/suspend-user', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const action = String(req.body.action || 'suspend').toLowerCase(); // 'suspend' | 'unsuspend'
  const reason = String(req.body.reason || '').trim().slice(0, 120);

  if (!/^[a-z0-9_]{4,20}$/.test(targetUser)) {
    return res.status(400).json({ success: false, message: 'รูปแบบชื่อผู้ใช้ไม่ถูกต้อง' });
  }
  if (ADMIN && targetUser === ADMIN) {
    return res.status(400).json({ success: false, message: 'ไม่สามารถระงับบัญชีผู้ดูแลระบบหลักได้' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
  }

  if (action === 'unsuspend') {
    await db('DEL', 'suspended:' + targetUser);
    return res.json({ success: true, username: targetUser, suspended: false });
  }

  await db('SET', 'suspended:' + targetUser, JSON.stringify({
    reason: reason || 'ระงับการใช้งานชั่วคราวโดยผู้ดูแลระบบ',
    by: req.user,
    at: Date.now()
  }));
  res.json({ success: true, username: targetUser, suspended: true, reason });
}));

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: {
      truemoneyPhone: cfg.truemoneyPhone,
      angpaoApiUrl: cfg.angpaoApiUrl,
      angpaoApiKey: cfg.angpaoApiKey,
      adminNote: cfg.adminNote,
      minTopup: cfg.minTopup,
      angpaoEnabled: cfg.angpaoEnabled,
      updatedAt: cfg.updatedAt,
      updatedBy: cfg.updatedBy
    }
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const rawPhone = String(req.body.truemoneyPhone ?? '').replace(/[^\d]/g, '').slice(0, 15);
  const rawAngpaoUrl = String(req.body.angpaoApiUrl ?? '').trim().slice(0, 300);
  const rawAngpaoKey = String(req.body.angpaoApiKey ?? '').trim().slice(0, 300);
  const rawAdminNote = String(req.body.adminNote ?? '').trim().slice(0, 500);
  const rawMinTopup = Number(req.body.minTopup);

  if (rawPhone && !/^0\d{8,10}$/.test(rawPhone)) {
    return res.status(400).json({ success: false, message: 'รูปแบบเบอร์รับซอง TrueMoney ไม่ถูกต้อง (ต้องขึ้นต้นด้วย 0 และมี 9-11 หลัก)' });
  }
  if (rawAngpaoUrl && !/^https?:\/\//i.test(rawAngpaoUrl)) {
    return res.status(400).json({ success: false, message: 'URL Gateway ซองอั่งเปาต้องขึ้นต้นด้วย http:// หรือ https://' });
  }
  if (!Number.isFinite(rawMinTopup) || Math.trunc(rawMinTopup) !== rawMinTopup || rawMinTopup < 1 || rawMinTopup > 100000) {
    return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำต้องเป็นจำนวนเต็มระหว่าง 1 ถึง 100,000 บาท' });
  }

  const nextCfg = {
    truemoneyPhone: rawPhone,
    angpaoApiUrl: rawAngpaoUrl,
    angpaoApiKey: rawAngpaoKey,
    adminNote: rawAdminNote,
    minTopup: rawMinTopup,
    updatedAt: Date.now(),
    updatedBy: req.user
  };

  await db('SET', 'store:settings', JSON.stringify(nextCfg));
  const current = await getStoreSettings();

  res.json({
    success: true,
    settings: {
      truemoneyPhone: current.truemoneyPhone,
      angpaoApiUrl: current.angpaoApiUrl,
      angpaoApiKey: current.angpaoApiKey,
      adminNote: current.adminNote,
      minTopup: current.minTopup,
      angpaoEnabled: current.angpaoEnabled,
      updatedAt: current.updatedAt,
      updatedBy: current.updatedBy
    }
  });
}));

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

app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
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

  const unlocked = await markVerifiedIfQualified(targetUser, Math.max(newBalance, delta), cfg.minTopup);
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
      const suspRaw = await db('GET', 'suspended:' + u).catch(() => null);
      let suspReason = '';
      if (suspRaw) {
        try { suspReason = JSON.parse(suspRaw)?.reason || 'ระงับชั่วคราว'; } catch { suspReason = 'ระงับชั่วคราว'; }
      }
      return {
        username: u,
        balance: bal,
        verified: ADMIN && u === ADMIN ? true : st !== 'pending',
        suspended: Boolean(suspRaw),
        suspendReason: suspReason,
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

// ป้องกันการเข้าถึงเส้นทาง/ไฟล์ลับโดยตรง
app.use(['/api/admin*', '/apiv1*', '/api/v1*'], (req, res) => {
  res.status(404).json({ success: false, message: 'ไม่พบเส้นทางที่ร้องขอ' });
});

if (require.main === module) {
  app.listen(process.env.PORT || 3000, () => console.log('running'));
}
module.exports = app;

