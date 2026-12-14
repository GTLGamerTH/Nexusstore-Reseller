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
const DEFAULT_NORMAL_MARGIN = Number(E.RESELLER_MARGIN ?? E.PROFIT_MARGIN) || 0;
const DEFAULT_VIP_MARGIN = Number(E.VIP_MARGIN) || 0;
const ADMIN = (E.ADMIN_USER || '').toLowerCase().trim();
const P_PRODUCTS = E.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = E.SUPPLIER_ORDER_PATH || '/order';
const DEFAULT_MIN_TOPUP = Number(E.MIN_TOPUP) || 100;
const ANGPAO_FEE_RATE = 0.03;
const PRODUCT_CACHE_TTL_MS = 20000;
const MAX_API_KEYS_PER_USER = 5;

let productCache = {
  items: null,
  expiresAt: 0
};

const db = async (...cmd) => {
  if (!DB_URL || !DB_TOKEN) {
    throw new Error('missing KV/Upstash REST configuration');
  }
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
    'User-Agent': 'Mozilla/5.0 (compatible; NexusStore/2.4)',
    Accept: 'application/json'
  },
  timeout: 15000
});

const h = fn => (req, res) =>
  fn(req, res).catch(e => {
    console.error('server error:', e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  });

const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = u => {
  const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
};

const auth = (req, res, next) => {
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
    req.user = String(d.u).toLowerCase().trim();
    next();
  } catch {
    res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  }
};

const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN
    ? next()
    : res.status(403).json({ success: false, message: 'บัญชีนี้ไม่มีสิทธิ์เข้าถึงส่วนผู้ดูแลระบบ' });

const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const verifyPw = (pw, salt, storedHash) => {
  if (!salt || !storedHash) return false;
  const computed = Buffer.from(hashPw(String(pw), salt), 'hex');
  const expected = Buffer.from(String(storedHash), 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
};
const cleanUser = v => String(v || '').toLowerCase().trim();

function getClientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const realIp = String(req.headers['x-real-ip'] || '').trim();
  const raw = xff || realIp || req.socket?.remoteAddress || '';
  return raw.replace(/^::ffff:/i, '').trim();
}

function parseIpList(raw) {
  return String(raw || '')
    .split(/[\s,;\n]+/)
    .map(s => s.trim().replace(/^::ffff:/i, ''))
    .filter(Boolean);
}

function extractVoucherCode(input) {
  const s = String(input || '').trim();
  if (!s) return '';
  const vParam = s.match(/[?&]v=([a-zA-Z0-9_-]+)/);
  if (vParam && vParam[1]) return vParam[1];
  const voucherPath = s.match(/vouchers\/([a-zA-Z0-9_-]+)/);
  if (voucherPath && voucherPath[1]) return voucherPath[1];
  return s.slice(0, 64);
}

function calcPriceWithMargin(costPrice, type = 'amount', value = 0) {
  const cost = Math.max(0, Number(costPrice) || 0);
  const val = Number(value) || 0;
  if (type === 'percent') {
    return Math.max(0, Math.ceil(cost * (1 + val / 100)));
  }
  return Math.max(0, Math.ceil(cost + val));
}

async function getUserTier(u) {
  const clean = cleanUser(u);
  if (!clean) return 'normal';
  if (ADMIN && clean === ADMIN) return 'vip';
  try {
    const t = await db('GET', 'tier:' + clean);
    return String(t || '').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
  } catch {
    return 'normal';
  }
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

  const normalMarginType = saved.resellerMarginType === 'percent'
    ? 'percent'
    : (saved.shopMarginType === 'percent' ? 'percent' : 'amount');
  const normalMargin = Number.isFinite(Number(saved.resellerMargin))
    ? Number(saved.resellerMargin)
    : (Number.isFinite(Number(saved.shopMargin)) ? Number(saved.shopMargin) : DEFAULT_NORMAL_MARGIN);

  const vipMarginType = saved.vipMarginType === 'percent' ? 'percent' : 'amount';
  const vipMargin = Number.isFinite(Number(saved.vipMargin))
    ? Number(saved.vipMargin)
    : DEFAULT_VIP_MARGIN;

  const disabledProductIds = Array.isArray(saved.disabledProductIds)
    ? saved.disabledProductIds.map(String)
    : [];

  const announcement = String(saved.announcement ?? '').trim().slice(0, 240);

  return {
    truemoneyPhone,
    angpaoApiUrl,
    angpaoApiKey,
    hasAngpaoApiKey: Boolean(angpaoApiKey),
    adminNote,
    minTopup,
    normalMarginType,
    normalMargin,
    resellerMarginType: normalMarginType,
    resellerMargin: normalMargin,
    shopMarginType: normalMarginType,
    shopMargin: normalMargin,
    vipMarginType,
    vipMargin,
    disabledProductIds,
    announcement,
    angpaoEnabled: Boolean(truemoneyPhone || angpaoApiUrl),
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

async function getUserAccess(u, minTopupOverride) {
  const clean = cleanUser(u);
  const minTopup = Number.isFinite(Number(minTopupOverride))
    ? Number(minTopupOverride)
    : (await getStoreSettings()).minTopup;
  const balance = Number(await db('GET', 'bal:' + clean)) || 0;
  const tier = await getUserTier(clean);
  if (ADMIN && clean === ADMIN) {
    return { balance, tier, unlocked: true, needsVerify: false, minTopup };
  }
  const verifyState = await db('GET', 'reg_verify:' + clean);
  if (verifyState === 'pending') {
    const hasTopup = Number(await db('LLEN', 'tl:' + clean)) > 0;
    if (balance >= minTopup || hasTopup) {
      await db('SET', 'reg_verify:' + clean, 'verified');
      return { balance, tier, unlocked: true, needsVerify: false, minTopup };
    }
    return { balance, tier, unlocked: false, needsVerify: true, minTopup };
  }
  return { balance, tier, unlocked: true, needsVerify: false, minTopup };
}

const requireShopAccess = async (req, res, next) => {
  try {
    const cfg = await getStoreSettings();
    const access = await getUserAccess(req.user, cfg.minTopup);
    req.balance = access.balance;
    req.tier = access.tier;
    req.minTopup = access.minTopup;
    if (access.unlocked) return next();
    return res.status(403).json({
      success: false,
      needTopup: true,
      needsVerify: access.needsVerify,
      balance: access.balance,
      tier: access.tier,
      minTopup: access.minTopup,
      message: `บัญชีสมัครใหม่ต้องเติมเงินขั้นต่ำ ${access.minTopup} บาทเพื่อยืนยันการสมัครก่อนเข้าใช้งานหน้าสั่งซื้อ`
    });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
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
  await db('SET', 'tier:' + u, 'normal').catch(() => {});
  const isAdminUser = ADMIN && u === ADMIN;
  await db('SET', 'reg_verify:' + u, isAdminUser ? 'verified' : 'pending');
  if (rawVoucher) {
    await db('SET', 'reg_voucher:' + u, JSON.stringify({ code: voucherCode, raw: rawVoucher, at: Date.now() })).catch(() => {});
  }

  res.json({
    success: true,
    token: makeToken(u),
    voucherCode,
    tier: 'normal',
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
    admin: req.user === ADMIN,
    angpaoEnabled: cfg.angpaoEnabled,
    payInfo: cfg.adminNote,
    announcement: cfg.announcement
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

function buildProductSummary(baseId, name, meta, pkgList, disabled = false) {
  const totalStock = disabled ? 0 : pkgList.reduce((sum, pk) => sum + Math.max(0, Number(pk.stock) || 0), 0);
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
    disabled,
    stock: totalStock,
    startPrice: minPrice,
    packages: disabled
      ? pkgList.map(pk => ({ ...pk, stock: 0 }))
      : pkgList
  };
}

async function getRawSupplierGrouped(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && Array.isArray(productCache.items) && productCache.expiresAt > now) {
    return productCache.items;
  }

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

  const groupedMap = new Map();
  const groupOrder = [];

  raw.forEach((i, idx) => {
    const rawId = i.id ?? idx;
    const rawName = String(i.name || 'สินค้าไม่มีชื่อ').trim();
    const { baseName, pkgLabel } = splitDurationFromName(rawName);
    const baseStock = i.stock ?? i.quantity ?? i.qty ?? 99;
    const rawCost = Number(i.price ?? i.min_price ?? i.cost ?? 0);
    const explicitGroup = i.group_id ?? i.parent_id ?? null;
    const groupKey = explicitGroup ? `grp:${explicitGroup}` : `name:${baseName.toLowerCase()}`;

    const rawPkgs = i.packages || i.variants || i.options || i.plans || i.durations || i.tiers || i.skus;
    const pkgs = Array.isArray(rawPkgs) && rawPkgs.length
      ? rawPkgs.map((pkg, pIdx) => ({
          id: pkg.id ?? pkg.code ?? `${rawId}-pkg-${pIdx}`,
          rawId: pkg.id ?? null,
          rawCode: pkg.code ?? null,
          label: pkg.name || pkg.label || pkg.duration || pkg.title || `แพ็กเกจ ${pIdx + 1}`,
          stock: Number(pkg.stock ?? pkg.qty ?? pkg.quantity ?? baseStock ?? 99),
          costPrice: Number(pkg.price ?? pkg.cost ?? rawCost)
        }))
      : [{
          id: rawId,
          rawId: i.id ?? null,
          rawCode: i.code ?? null,
          label: i.package_label || i.duration || pkgLabel || 'มาตรฐาน',
          stock: Number(baseStock ?? 99),
          costPrice: rawCost
        }];

    if (!groupedMap.has(groupKey)) {
      groupedMap.set(groupKey, {
        id: explicitGroup || rawId,
        name: baseName,
        description: i.description || i.detail || i.subtitle || '',
        image: i.image || i.thumbnail || i.cover || i.img || '',
        badge: i.badge || i.tag || (i.popular || i.is_popular ? 'ยอดนิยม' : ''),
        category: i.category || i.platform || 'ทั่วไป',
        popular: Boolean(i.popular || i.is_popular || i.featured),
        rawPackages: []
      });
      groupOrder.push(groupKey);
    }

    const entry = groupedMap.get(groupKey);
    if (!entry.image && (i.image || i.thumbnail || i.cover || i.img)) {
      entry.image = i.image || i.thumbnail || i.cover || i.img;
    }
    for (const pk of pkgs) {
      const existsPkg = entry.rawPackages.some(existing => String(existing.id) === String(pk.id));
      if (!existsPkg) entry.rawPackages.push(pk);
    }
  });

  const list = groupOrder.map(key => groupedMap.get(key));
  productCache = {
    items: list,
    expiresAt: now + PRODUCT_CACHE_TTL_MS
  };
  return list;
}

function resolveTierMarginConfig(cfg, tier = 'normal') {
  if (tier === 'vip') {
    return { type: cfg.vipMarginType, value: cfg.vipMargin };
  }
  return { type: cfg.normalMarginType, value: cfg.normalMargin };
}

async function getProducts(forceRefresh = false, cfgOverride = null, tier = 'normal') {
  const cfg = cfgOverride || (await getStoreSettings());
  const grouped = await getRawSupplierGrouped(forceRefresh);
  const disabledSet = new Set(cfg.disabledProductIds || []);
  const tierRule = resolveTierMarginConfig(cfg, tier);

  return grouped.map(g => {
    const isDisabled = disabledSet.has(String(g.id));
    const pkgList = g.rawPackages.map(pk => {
      const cost = Number(pk.costPrice || 0);
      const normalPrice = calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin);
      const vipPrice = calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin);
      const activePrice = calcPriceWithMargin(cost, tierRule.type, tierRule.value);
      return {
        id: pk.id,
        rawId: pk.rawId,
        rawCode: pk.rawCode,
        label: pk.label,
        stock: isDisabled ? 0 : Number(pk.stock ?? 0),
        costPrice: cost,
        normalPrice,
        vipPrice,
        tierPrice: activePrice,
        price: activePrice
      };
    });
    return buildProductSummary(g.id, g.name, g, pkgList, isDisabled);
  });
}

function extractKeysFromOrderResponse(payload) {
  if (!payload) return [];
  const d = payload?.data && typeof payload.data === 'object' ? payload.data : payload;
  if (Array.isArray(d?.keys) && d.keys.length) {
    return d.keys.map(x => typeof x === 'object' ? (x.key || x.code || x.value || JSON.stringify(x)) : String(x)).filter(Boolean);
  }
  if (Array.isArray(payload?.keys) && payload.keys.length) {
    return payload.keys.map(x => typeof x === 'object' ? (x.key || x.code || x.value || JSON.stringify(x)) : String(x)).filter(Boolean);
  }
  if (Array.isArray(d?.items) && d.items.length) {
    return d.items.map(x => typeof x === 'object' ? (x.key || x.code || x.serial || '') : String(x)).filter(Boolean);
  }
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
  const isExplicitFail =
    body.success === false ||
    String(body.status || '').toLowerCase() === 'error' ||
    String(body.status || '').toLowerCase() === 'failed';
  if (!isHttpOk || isExplicitFail) {
    const errMsg = body.message || body.error || `HTTP ${res.status}`;
    throw new Error(`supplier(${res.status}): ${errMsg}`);
  }
  return body;
}

async function executePurchase({ u, productId, packageId, quantity, sourceLabel = '', apiKeyMeta = null, userTier = null }) {
  const qty = Math.floor(Number(quantity ?? 1));
  if (!(qty >= 1 && qty <= 50)) {
    return { status: 400, body: { success: false, message: 'จำนวนสินค้าต้องอยู่ระหว่าง 1 ถึง 50 รายการ' } };
  }

  const lockKey = 'buylock:' + u;
  const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 15);
  if (!acquired) {
    return { status: 429, body: { success: false, message: 'กำลังดำเนินการสั่งซื้อ กรุณารอสักครู่' } };
  }

  try {
    const cfg = await getStoreSettings();
    const tier = userTier || (await getUserTier(u));
    const currentBal = Number(await db('GET', 'bal:' + u)) || 0;
    const rawProds = await getProducts(false, cfg, tier);
    const p = rawProds.find(x =>
      String(x.id) === String(productId) ||
      (Array.isArray(x.packages) && x.packages.some(pk => String(pk.id) === String(productId)))
    );
    if (!p) return { status: 404, body: { success: false, message: 'ไม่พบรายการสินค้าที่เลือก' } };
    if (p.disabled) return { status: 400, body: { success: false, message: 'สินค้ารายการนี้ปิดใช้งานชั่วคราว' } };

    const pkg =
      p.packages.find(x => String(x.id) === String(packageId)) ||
      p.packages.find(x => String(x.id) === String(productId)) ||
      p.packages[0];
    if (!pkg) return { status: 404, body: { success: false, message: 'ไม่พบแพ็กเกจที่เลือก' } };
    if (pkg.stock < qty) {
      return { status: 400, body: { success: false, message: 'จำนวนสินค้าคงเหลือไม่เพียงพอ กรุณาลองใหม่อีกครั้ง' } };
    }

    const unitPrice = Number(pkg.price ?? pkg.tierPrice ?? 0);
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
      if (keys.length > 0) {
        await db('LPUSH', 'partial_orders:all', JSON.stringify({
          user: u,
          product: p.name,
          pkg: pkg.label,
          requestedQty: qty,
          receivedKeys: keys,
          error: e.message,
          at: Date.now()
        })).catch(() => {});
      }
      return {
        status: 502,
        body: {
          success: false,
          message: keys.length > 0
            ? `ได้รับคีย์บางส่วน (${keys.length}/${qty}) แต่ระบบซัพพลายเออร์ขัดข้อง กรุณาติดต่อแอดมินพร้อมแจ้งเวลาทำรายการ`
            : 'ซื้อสินค้าไม่สำเร็จเนื่องจากเกิดปัญหาระหว่างเซิร์ฟเวอร์โปรดติดต่อแอดมิน'
        }
      };
    }

    const finalKeys = keys.slice(0, qty);
    if (finalKeys.length < qty) {
      return { status: 502, body: { success: false, message: 'ซื้อสินค้าไม่เสร็จกรุณาลองอีกครั้ง' } };
    }

    const left = Number(await db('DECRBY', 'bal:' + u, totalPrice));
    const tierTag = tier === 'vip' ? 'VIP' : 'ปกติ';
    const order = {
      id: crypto.randomUUID(),
      user: u,
      tier,
      source: sourceLabel === 'API' ? 'API' : 'WEB',
      name: `${p.name} (${pkg.label}) [${tierTag}${sourceLabel ? ` · ${sourceLabel}` : ''}${apiKeyMeta?.name ? `: ${apiKeyMeta.name}` : ''}]`,
      qty,
      price: totalPrice,
      key: finalKeys.join('\n'),
      keys: finalKeys,
      at: Date.now()
    };
    await db('LPUSH', 'orders:' + u, JSON.stringify(order));
    await db('LPUSH', 'orders:all', JSON.stringify(order));

    if (Array.isArray(productCache.items)) {
      productCache.items = productCache.items.map(prod => {
        if (String(prod.id) !== String(p.id)) return prod;
        const nextPkgs = (prod.rawPackages || []).map(itemPkg => {
          if (String(itemPkg.id) !== String(pkg.id)) return itemPkg;
          return { ...itemPkg, stock: Math.max(0, Number(itemPkg.stock || 0) - qty) };
        });
        return { ...prod, rawPackages: nextPkgs };
      });
    }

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
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    res.json({ success: true, tier: req.tier, products: await getProducts(forceRefresh, null, req.tier) });
  } catch (e) {
    console.error('supplier error:', e.message);
    res.json({ success: false, message: 'ไม่สามารถโหลดรายการสินค้าได้ในขณะนี้ กรุณาลองใหม่อีกครั้ง', products: [] });
  }
}));

app.post('/api/buy', auth, requireShopAccess, h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.productId ?? req.body.product_id,
    packageId: req.body.packageId ?? req.body.package_id ?? req.body.variant_id,
    quantity: req.body.quantity ?? req.body.qty,
    sourceLabel: '',
    userTier: req.tier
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
        const detailErr = codeMsgMap[errCode] || body.status?.message || body.message || `รับซองอั่งเปาไม่สำเร็จ (HTTP ${resp.status})`;
        return res.status(400).json({
          success: false,
          message: detailErr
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

function parseApiKeyRecord(rawVal, fallbackKey = '') {
  if (!rawVal) return null;
  try {
    const obj = JSON.parse(rawVal);
    if (obj && typeof obj === 'object' && obj.user) {
      return {
        key: obj.key || fallbackKey,
        user: cleanUser(obj.user),
        name: String(obj.name || 'คีย์ API'),
        allowedIps: Array.isArray(obj.allowedIps) ? obj.allowedIps : [],
        createdAt: Number(obj.createdAt) || Date.now(),
        lastUsedAt: obj.lastUsedAt ? Number(obj.lastUsedAt) : null
      };
    }
  } catch {}
  return {
    key: fallbackKey,
    user: cleanUser(rawVal),
    name: 'คีย์ API',
    allowedIps: [],
    createdAt: Date.now(),
    lastUsedAt: null
  };
}

const apiKeyAuth = async (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const key = extractApiKey(req);
    if (!key) return res.status(401).json({ success: false, message: 'กรุณาระบุ API Key' });
    const rawRec = await db('GET', 'apikey:' + key);
    const rec = parseApiKeyRecord(rawRec, key);
    if (!rec || !rec.user) return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้องหรือถูกยกเลิกแล้ว' });

    const clientIp = getClientIp(req);
    if (Array.isArray(rec.allowedIps) && rec.allowedIps.length > 0) {
      if (!clientIp || !rec.allowedIps.includes(clientIp)) {
        return res.status(403).json({
          success: false,
          message: `ไม่อนุญาตให้เรียกใช้ API จาก IP นี้ (${clientIp || 'unknown'})`
        });
      }
    }

    const cfg = await getStoreSettings();
    const access = await getUserAccess(rec.user, cfg.minTopup);
    if (!access.unlocked) {
      return res.status(403).json({
        success: false,
        message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${access.minTopup} บาทเพื่อยืนยันตัวตนก่อนใช้งาน API`
      });
    }

    rec.lastUsedAt = Date.now();
    await db('SET', 'apikey:' + key, JSON.stringify(rec)).catch(() => {});

    req.user = rec.user;
    req.tier = access.tier;
    req.apiKey = key;
    req.apiKeyMeta = rec;
    req.balance = access.balance;
    next();
  } catch (e) {
    console.error('apiKeyAuth error:', e.message);
    res.status(500).json({ success: false, message: 'ตรวจสอบ API Key ขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  }
};

function getResellerProducts(rawProducts) {
  return rawProducts.map(p => {
    const pkgs = (p.packages || []).map(pk => {
      const pkgPrice = Number(pk.tierPrice ?? pk.price ?? 0);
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
    const minPkgPrice = pkgs.length ? Math.min(...pkgs.map(x => Number(x.price) || 0)) : p.startPrice;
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
      price: minPkgPrice,
      cost: minPkgPrice,
      packages: pkgs,
      variants: pkgs,
      options: pkgs
    };
  });
}

app.get('/api/my-api-key', auth, h(async (req, res) => {
  const rawKeys = await db('SMEMBERS', 'apikeys:' + req.user).catch(() => []);
  const keyList = Array.isArray(rawKeys) ? rawKeys.map(String).filter(Boolean) : [];
  const items = [];
  for (const k of keyList) {
    const rawRec = await db('GET', 'apikey:' + k).catch(() => null);
    if (!rawRec) continue;
    const rec = parseApiKeyRecord(rawRec, k);
    items.push({
      key: k,
      name: rec.name || 'คีย์ API',
      allowedIps: rec.allowedIps || [],
      createdAt: rec.createdAt || Date.now(),
      lastUsedAt: rec.lastUsedAt || null
    });
  }
  items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  res.json({ success: true, keys: items.map(x => x.key), items, maxKeys: MAX_API_KEYS_PER_USER, clientIp: getClientIp(req) });
}));

app.post('/api/my-api-key', auth, h(async (req, res) => {
  const u = req.user;
  const password = String(req.body.password || '');
  const keyName = String(req.body.name || '').trim().slice(0, 40) || 'คีย์ API';
  const allowedIps = parseIpList(String(req.body.allowedIps || '').slice(0, 400));

  if (!password) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านปัจจุบันเพื่อยืนยันตัวตน' });
  }
  const rawUser = await db('GET', 'user:' + u);
  if (!rawUser) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
  const parsedUser = JSON.parse(rawUser);
  if (!verifyPw(password, parsedUser.salt, parsedUser.hash)) {
    return res.status(401).json({ success: false, message: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
  }

  const access = await getUserAccess(u);
  if (!access.unlocked) {
    return res.status(403).json({
      success: false,
      message: `กรุณายืนยันการสมัครด้วยการเติมเงินขั้นต่ำ ${access.minTopup} บาทก่อนสร้าง API Key`
    });
  }
  const existing = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
  const count = Array.isArray(existing) ? existing.length : 0;
  if (count >= MAX_API_KEYS_PER_USER) {
    return res.status(400).json({ success: false, message: `สร้างครบ ${MAX_API_KEYS_PER_USER} คีย์แล้ว` });
  }

  const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  const now = Date.now();
  const rec = {
    key: newKey,
    user: u,
    name: keyName,
    allowedIps,
    createdAt: now,
    lastUsedAt: null
  };
  await db('SET', 'apikey:' + newKey, JSON.stringify(rec));
  await db('SADD', 'apikeys:' + u, newKey);
  res.json({ success: true, apiKey: newKey, item: rec });
}));

app.delete('/api/my-api-key', auth, h(async (req, res) => {
  const targetKey = String(req.body?.apiKey || req.query?.apiKey || '').trim();
  if (!targetKey) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุ API Key ที่ต้องการยกเลิก' });
  }
  const rawRec = await db('GET', 'apikey:' + targetKey);
  const rec = parseApiKeyRecord(rawRec, targetKey);
  if (!rec || rec.user !== req.user) {
    return res.status(404).json({ success: false, message: 'ไม่พบ API Key นี้ในบัญชีของคุณ' });
  }
  await db('DEL', 'apikey:' + targetKey).catch(() => {});
  await db('SREM', 'apikeys:' + req.user, targetKey).catch(() => {});
  res.json({ success: true, message: 'ยกเลิก API Key เรียบร้อยแล้ว' });
}));

const handleGetBalance = h(async (req, res) => {
  const bal = Number(req.balance) || 0;
  res.json({
    success: true,
    username: req.user,
    tier: req.tier || 'normal',
    balance: bal,
    credit: bal,
    amount: bal,
    data: { balance: bal, credit: bal, amount: bal, tier: req.tier || 'normal' }
  });
});

const handleGetProductsV1 = h(async (req, res) => {
  const cfg = await getStoreSettings();
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
  const list = getResellerProducts(await getProducts(forceRefresh, cfg, req.tier || 'normal'));
  res.json({ success: true, tier: req.tier || 'normal', products: list, data: list });
});

const handleCreateOrderV1 = h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.product_id ?? req.body.productId ?? req.body.group_id,
    packageId: req.body.package_id ?? req.body.packageId ?? req.body.variant_id ?? req.body.option_id,
    quantity: req.body.quantity ?? req.body.qty,
    sourceLabel: 'API',
    apiKeyMeta: req.apiKeyMeta,
    userTier: req.tier || 'normal'
  });
  res.status(result.status).json(result.body);
});

app.get('/api/v1/balance', apiKeyAuth, handleGetBalance);
app.get('/api/v1/products', apiKeyAuth, handleGetProductsV1);
app.post('/api/v1/order', apiKeyAuth, handleCreateOrderV1);

app.get('/apiv1/balance', apiKeyAuth, handleGetBalance);
app.get('/apiv1/products', apiKeyAuth, handleGetProductsV1);
app.post('/apiv1/order', apiKeyAuth, handleCreateOrderV1);

// ---------- เมนูแอดมิน ----------
app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: {
      truemoneyPhone: cfg.truemoneyPhone,
      angpaoApiUrl: cfg.angpaoApiUrl,
      hasAngpaoApiKey: cfg.hasAngpaoApiKey,
      adminNote: cfg.adminNote,
      minTopup: cfg.minTopup,
      normalMarginType: cfg.normalMarginType,
      normalMargin: cfg.normalMargin,
      resellerMarginType: cfg.resellerMarginType,
      resellerMargin: cfg.resellerMargin,
      vipMarginType: cfg.vipMarginType,
      vipMargin: cfg.vipMargin,
      disabledProductIds: cfg.disabledProductIds,
      announcement: cfg.announcement,
      angpaoEnabled: cfg.angpaoEnabled,
      updatedAt: cfg.updatedAt,
      updatedBy: cfg.updatedBy
    }
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const currentCfg = await getStoreSettings();
  const rawPhone = req.body.truemoneyPhone !== undefined
    ? String(req.body.truemoneyPhone || '').replace(/[^\d]/g, '').slice(0, 15)
    : currentCfg.truemoneyPhone;
  const rawAngpaoUrl = req.body.angpaoApiUrl !== undefined
    ? String(req.body.angpaoApiUrl || '').trim().slice(0, 300)
    : currentCfg.angpaoApiUrl;
  const incomingKey = String(req.body.angpaoApiKey ?? '').trim().slice(0, 300);
  const rawAngpaoKey = incomingKey ? incomingKey : currentCfg.angpaoApiKey;
  const rawAdminNote = req.body.adminNote !== undefined
    ? String(req.body.adminNote || '').trim().slice(0, 500)
    : currentCfg.adminNote;
  const announcement = req.body.announcement !== undefined
    ? String(req.body.announcement || '').trim().slice(0, 240)
    : currentCfg.announcement;

  const rawMinTopup = req.body.minTopup !== undefined ? Number(req.body.minTopup) : currentCfg.minTopup;

  const rawNormalType = req.body.resellerMarginType ?? req.body.normalMarginType ?? req.body.shopMarginType;
  const normalMarginType = rawNormalType !== undefined
    ? (rawNormalType === 'percent' ? 'percent' : 'amount')
    : currentCfg.normalMarginType;

  const rawNormalVal = req.body.resellerMargin ?? req.body.normalMargin ?? req.body.shopMargin;
  const normalMargin = rawNormalVal !== undefined ? Number(rawNormalVal) : currentCfg.normalMargin;

  const vipMarginType = req.body.vipMarginType !== undefined
    ? (req.body.vipMarginType === 'percent' ? 'percent' : 'amount')
    : currentCfg.vipMarginType;
  const vipMargin = req.body.vipMargin !== undefined ? Number(req.body.vipMargin) : currentCfg.vipMargin;

  const disabledProductIds = Array.isArray(req.body.disabledProductIds)
    ? req.body.disabledProductIds.map(String).slice(0, 200)
    : currentCfg.disabledProductIds;

  if (rawPhone && !/^0\d{8,10}$/.test(rawPhone)) {
    return res.status(400).json({ success: false, message: 'รูปแบบเบอร์รับซอง TrueMoney ไม่ถูกต้อง (ต้องขึ้นต้นด้วย 0 และมี 9-11 หลัก)' });
  }
  if (rawAngpaoUrl && !/^https?:\/\//i.test(rawAngpaoUrl)) {
    return res.status(400).json({ success: false, message: 'URL Gateway ซองอั่งเปาต้องขึ้นต้นด้วย http:// หรือ https://' });
  }
  if (!Number.isFinite(rawMinTopup) || Math.trunc(rawMinTopup) !== rawMinTopup || rawMinTopup < 1 || rawMinTopup > 100000) {
    return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำต้องเป็นจำนวนเต็มระหว่าง 1 ถึง 100,000 บาท' });
  }
  const marginNums = [normalMargin, vipMargin];
  if (marginNums.some(n => !Number.isFinite(n) || n < -90 || n > 100000)) {
    return res.status(400).json({ success: false, message: 'ค่าบวกกำไรต้องอยู่ในช่วงที่เหมาะสม' });
  }

  const nextCfg = {
    truemoneyPhone: rawPhone,
    angpaoApiUrl: rawAngpaoUrl,
    angpaoApiKey: rawAngpaoKey,
    adminNote: rawAdminNote,
    announcement,
    minTopup: rawMinTopup,
    normalMarginType,
    normalMargin,
    resellerMarginType: normalMarginType,
    resellerMargin: normalMargin,
    shopMarginType: normalMarginType,
    shopMargin: normalMargin,
    vipMarginType,
    vipMargin,
    disabledProductIds,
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
      hasAngpaoApiKey: current.hasAngpaoApiKey,
      adminNote: current.adminNote,
      announcement: current.announcement,
      minTopup: current.minTopup,
      normalMarginType: current.normalMarginType,
      normalMargin: current.normalMargin,
      resellerMarginType: current.resellerMarginType,
      resellerMargin: current.resellerMargin,
      vipMarginType: current.vipMarginType,
      vipMargin: current.vipMargin,
      disabledProductIds: current.disabledProductIds,
      angpaoEnabled: current.angpaoEnabled,
      updatedAt: current.updatedAt,
      updatedBy: current.updatedBy
    }
  });
}));

app.post('/api/admin/tier', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const rawTier = String(req.body.tier || '').toLowerCase().trim();
  const tier = rawTier === 'vip' ? 'vip' : 'normal';
  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้ที่ต้องการปรับยศ' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: `ไม่พบบัญชีผู้ใช้ "${targetUser}" ในระบบ` });
  }
  await db('SADD', 'users:all', targetUser).catch(() => {});
  await db('SET', 'tier:' + targetUser, tier);
  const verifiedTier = await getUserTier(targetUser);
  res.json({ success: true, username: targetUser, tier: verifiedTier });
}));

app.get('/api/admin/products', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
  const grouped = await getRawSupplierGrouped(forceRefresh);
  const disabledSet = new Set(cfg.disabledProductIds || []);
  const items = grouped.map(g => {
    const isDisabled = disabledSet.has(String(g.id));
    const pkgs = g.rawPackages.map(pk => {
      const cost = Number(pk.costPrice || 0);
      return {
        id: pk.id,
        label: pk.label,
        stock: isDisabled ? 0 : Number(pk.stock ?? 0),
        costPrice: cost,
        normalPrice: calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin),
        vipPrice: calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin)
      };
    });
    return {
      id: String(g.id),
      name: g.name,
      category: g.category,
      image: g.image || '',
      disabled: isDisabled,
      packages: pkgs
    };
  });
  res.json({
    success: true,
    products: items,
    normalMarginType: cfg.normalMarginType,
    normalMargin: cfg.normalMargin,
    resellerMarginType: cfg.normalMarginType,
    resellerMargin: cfg.normalMargin,
    vipMarginType: cfg.vipMarginType,
    vipMargin: cfg.vipMargin
  });
}));

app.post('/api/admin/clear-tokens', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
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

  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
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

  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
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
  const cleanMembers = (Array.isArray(memberSet) ? memberSet : [])
    .map(cleanUser)
    .filter(Boolean);
  const users = [...new Set([ADMIN, ...cleanMembers].filter(Boolean))];

  const balances = await Promise.all(
    users.map(async u => {
      const bal = Number(await db('GET', 'bal:' + u)) || 0;
      const st = await db('GET', 'reg_verify:' + u);
      const tier = await getUserTier(u);
      const keys = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
      return {
        username: u,
        balance: bal,
        tier,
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
  app.listen(process.env.PORT || 3000, () => console.log('running on port', process.env.PORT || 3000));
}
module.exports = app;
