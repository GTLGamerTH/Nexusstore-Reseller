const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '6mb' }));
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
const DEFAULT_MIN_TOPUP = Number(E.MIN_TOPUP) || 1;
const DEFAULT_MAX_SLIP_AGE_MINUTES = 60;
const MAX_SLIP_AGE_MINUTES_LIMIT = 43200; // 30 days
const TMN_WORKER_URL = (E.TMN_WORKER_URL || '').trim().replace(/\/+$/, '');
const TMN_WORKER_SECRET = (E.TMN_WORKER_SECRET || '').trim();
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
    'User-Agent': 'Mozilla/5.0 (compatible; NexusStore/2.5)',
    Accept: 'application/json'
  },
  timeout: 15000
});

const h = fn => (req, res) =>
  fn(req, res).catch(e => {
    console.error('server error:', e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  });

function exactNum(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.round(n * 1e6) / 1e6;
}

function formatMoney(v) {
  const n = exactNum(v);
  if (Number.isInteger(n)) return n.toLocaleString('en-US');
  return n.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 4 });
}

function clampSlipAgeMinutes(raw) {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n < 1) return DEFAULT_MAX_SLIP_AGE_MINUTES;
  return Math.min(MAX_SLIP_AGE_MINUTES_LIMIT, n);
}

const cleanUser = v => String(v || '').toLowerCase().trim();

// Vercel-aware client IP extraction
function getClientIp(req) {
  const vercelXff = String(req.headers['x-vercel-forwarded-for'] || '').split(',')[0].trim();
  if (vercelXff) return vercelXff.replace(/^::ffff:/i, '').trim();
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (xff) return xff.replace(/^::ffff:/i, '').trim();
  const realIp = String(req.headers['x-real-ip'] || '').trim();
  if (realIp) return realIp.replace(/^::ffff:/i, '').trim();
  const raw = req.socket?.remoteAddress || '';
  return String(raw).replace(/^::ffff:/i, '').trim();
}

function parseIpList(raw) {
  return String(raw || '')
    .split(/[\s,;\n]+/)
    .map(s => s.trim().replace(/^::ffff:/i, ''))
    .filter(Boolean);
}

async function checkRateLimit(bucketKey, maxHits, windowSec = 60) {
  const n = await db('INCR', bucketKey);
  if (n === 1) await db('EXPIRE', bucketKey, windowSec);
  return { count: Number(n) || 1, limited: (Number(n) || 1) > maxHits };
}

// Atomic balance helpers using Upstash/Redis INCRBYFLOAT + precision normalization
async function atomicAddBalance(u, delta) {
  const clean = cleanUser(u);
  const d = exactNum(delta);
  if (!clean || !Number.isFinite(d)) {
    throw new Error('invalid atomicAddBalance arguments');
  }
  if (d === 0) {
    return exactNum(await db('GET', 'bal:' + clean));
  }
  const rawRes = await db('INCRBYFLOAT', 'bal:' + clean, String(d));
  const normalized = exactNum(rawRes);
  if (normalized < 0) {
    await db('SET', 'bal:' + clean, '0');
    return 0;
  }
  if (String(rawRes) !== String(normalized)) {
    await db('SET', 'bal:' + clean, String(normalized));
  }
  return normalized;
}

// Atomically deducts `amount` only if balance >= amount
async function atomicDeductIfSufficient(u, amount) {
  const clean = cleanUser(u);
  const cost = exactNum(amount);
  if (!clean || !(cost >= 0)) {
    return { ok: false, balance: exactNum(await db('GET', 'bal:' + clean)) };
  }
  if (cost === 0) {
    const bal = exactNum(await db('GET', 'bal:' + clean));
    return { ok: true, balance: bal, deducted: 0 };
  }

  const afterDeductRaw = await db('INCRBYFLOAT', 'bal:' + clean, String(-cost));
  const afterDeduct = exactNum(afterDeductRaw);
  if (afterDeduct < 0) {
    const restoredRaw = await db('INCRBYFLOAT', 'bal:' + clean, String(cost));
    const restored = exactNum(restoredRaw);
    if (String(restoredRaw) !== String(restored)) {
      await db('SET', 'bal:' + clean, String(restored));
    }
    return { ok: false, balance: restored };
  }
  if (String(afterDeductRaw) !== String(afterDeduct)) {
    await db('SET', 'bal:' + clean, String(afterDeduct));
  }
  return { ok: true, balance: afterDeduct, deducted: cost };
}

// Asynchronous password hashing (scrypt)
function hashPwAsync(pw, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(String(pw), String(salt), 32, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(derivedKey.toString('hex'));
    });
  });
}

async function verifyPwAsync(pw, salt, storedHash) {
  if (!salt || !storedHash) return false;
  const computedHex = await hashPwAsync(String(pw), salt);
  const computed = Buffer.from(computedHex, 'hex');
  const expected = Buffer.from(String(storedHash), 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
}

const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = (u, pwVersion = 0) => {
  const p = Buffer.from(JSON.stringify({ u, v: Number(pwVersion) || 0, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
};

async function getUserRecord(u) {
  const clean = cleanUser(u);
  if (!clean) return null;
  const raw = await db('GET', 'user:' + clean);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      return {
        salt: String(parsed.salt || ''),
        hash: String(parsed.hash || ''),
        pwVersion: Number(parsed.pwVersion) || 0
      };
    }
  } catch {}
  return null;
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
    const cleanU = String(d.u).toLowerCase().trim();
    const userRec = await getUserRecord(cleanU);
    if (!userRec) throw 0;
    const tokenVer = Number(d.v) || 0;
    if (tokenVer !== userRec.pwVersion) {
      return res.status(401).json({
        success: false,
        needAuth: true,
        message: 'รหัสผ่านถูกเปลี่ยนแปลงแล้ว กรุณาเข้าสู่ระบบใหม่อีกครั้ง'
      });
    }
    req.user = cleanU;
    req.userRec = userRec;
    next();
  } catch {
    res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  }
};

const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN
    ? next()
    : res.status(403).json({ success: false, message: 'บัญชีนี้ไม่มีสิทธิ์เข้าถึงส่วนผู้ดูแลระบบ' });

function calcPriceWithMargin(costPrice, type = 'amount', value = 0) {
  const cost = Math.max(0, exactNum(costPrice));
  const val = exactNum(value);
  if (type === 'percent') {
    return Math.max(0, exactNum(cost * (1 + val / 100)));
  }
  return Math.max(0, exactNum(cost + val));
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
  const envSlipUrl = (E.SLIP2GO_API_URL || 'https://connect.slip2go.com').trim();
  const envSlipSecret = (E.SLIP2GO_SECRET_KEY || '').trim();
  const envAdminNote = (E.PAY_INFO || '').trim();

  let saved = {};
  try {
    const raw = await db('GET', 'store:settings');
    if (raw) saved = JSON.parse(raw);
  } catch {}

  const slipProvider = String(saved.slipProvider || 'slip2go').trim().toLowerCase() === 'slip2go' ? 'slip2go' : 'slip2go';
  const slip2goApiUrl = String(saved.slip2goApiUrl ?? envSlipUrl ?? 'https://connect.slip2go.com').trim().replace(/\/+$/, '');
  const slip2goSecretKey = String(saved.slip2goSecretKey ?? envSlipSecret ?? '').trim();

  const bankName = String(saved.bankName ?? '').trim().slice(0, 120);
  const bankAccount = String(saved.bankAccount ?? '').trim().slice(0, 80);
  const accountName = String(saved.accountName ?? '').trim().slice(0, 140);
  const truemoneyPhone = String(saved.truemoneyPhone ?? E.TRUEMONEY_PHONE ?? '').trim().slice(0, 20);
  const adminNote = String(saved.adminNote ?? envAdminNote ?? '').trim().slice(0, 500);

  const hasBankConfig = Boolean(bankName || bankAccount || accountName);
  const bankEnabled = saved.bankEnabled !== undefined ? Boolean(saved.bankEnabled) : hasBankConfig;
  const slipAutoEnabled = saved.slipAutoEnabled !== undefined ? Boolean(saved.slipAutoEnabled) : Boolean(slip2goSecretKey);

  const rawMin = Number(saved.minTopup);
  const minTopup = Number.isFinite(rawMin) && rawMin >= 0 && rawMin <= 100000 ? exactNum(rawMin) : DEFAULT_MIN_TOPUP;

  const maxSlipAgeMinutes = saved.maxSlipAgeMinutes !== undefined
    ? clampSlipAgeMinutes(saved.maxSlipAgeMinutes)
    : DEFAULT_MAX_SLIP_AGE_MINUTES;

  const normalMarginType = saved.resellerMarginType === 'percent'
    ? 'percent'
    : (saved.shopMarginType === 'percent' ? 'percent' : 'amount');
  const normalMargin = Number.isFinite(Number(saved.resellerMargin))
    ? exactNum(saved.resellerMargin)
    : (Number.isFinite(Number(saved.shopMargin)) ? exactNum(saved.shopMargin) : DEFAULT_NORMAL_MARGIN);

  const vipMarginType = saved.vipMarginType === 'percent' ? 'percent' : 'amount';
  const vipMargin = Number.isFinite(Number(saved.vipMargin))
    ? exactNum(saved.vipMargin)
    : DEFAULT_VIP_MARGIN;

  const disabledProductIds = Array.isArray(saved.disabledProductIds)
    ? saved.disabledProductIds.map(String)
    : [];

  const announcement = String(saved.announcement ?? '').trim().slice(0, 240);
  const slipEnabled = Boolean(slipAutoEnabled && slip2goSecretKey);

  return {
    bankEnabled,
    slipAutoEnabled,
    slipProvider,
    slip2goApiUrl,
    slip2goSecretKey,
    hasSlip2goSecret: Boolean(slip2goSecretKey),
    bankName,
    bankAccount,
    accountName,
    truemoneyPhone,
    adminNote,
    minTopup,
    maxSlipAgeMinutes,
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
    slipEnabled,
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

async function getUserAccess(u, minTopupOverride) {
  const clean = cleanUser(u);
  const minTopup = Number.isFinite(Number(minTopupOverride))
    ? exactNum(minTopupOverride)
    : (await getStoreSettings()).minTopup;
  const balance = exactNum(await db('GET', 'bal:' + clean));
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
      message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนเข้าใช้งานหน้าสั่งซื้อ`
    });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  }
};

app.get('/api/public-info', h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    registrationOpen: false,
    contactMessage: 'ระบบแผงตัวแทนจำหน่าย ปิดรับสมัครอัตโนมัติ กรุณาติดต่อผู้ดูแลระบบเพื่อเปิดยูส / เปิดแผง',
    announcement: cfg.announcement,
    minTopup: cfg.minTopup,
    maxSlipAgeMinutes: cfg.maxSlipAgeMinutes
  });
}));

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const ip = getClientIp(req) || 'unknown';

  const ipRl = await checkRateLimit('rl:login:ip:' + ip, 25, 60);
  const userRl = u ? await checkRateLimit('rl:login:u:' + u, 10, 60) : { limited: false };
  if (ipRl.limited || userRl.limited) {
    return res.status(429).json({
      success: false,
      message: 'พยายามเข้าสู่ระบบบ่อยเกินกำหนด กรุณารอ 1 นาทีแล้วลองใหม่อีกครั้ง'
    });
  }

  const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  if (!u || !pw) return bad();

  const userRec = await getUserRecord(u);
  if (!userRec) return bad();

  await db('SADD', 'users:all', u).catch(() => {});
  const ok = await verifyPwAsync(pw, userRec.salt, userRec.hash);
  if (!ok) return bad();

  const access = await getUserAccess(u);
  res.json({ success: true, token: makeToken(u, userRec.pwVersion), ...access });
}));

app.post('/api/change-password', auth, h(async (req, res) => {
  const u = req.user;
  const currentPw = String(req.body.currentPassword || '');
  const newPw = String(req.body.newPassword || '');
  const confirmPw = String(req.body.confirmPassword ?? newPw);

  const rl = await checkRateLimit('rl:pw:' + u, 8, 60);
  if (rl.limited) {
    return res.status(429).json({ success: false, message: 'เปลี่ยนรหัสผ่านบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
  }

  if (!currentPw || newPw.length < 6 || newPw.length > 128) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านเดิม และรหัสผ่านใหม่อย่างน้อย 6 ตัวอักษร' });
  }
  if (newPw !== confirmPw) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน' });
  }
  if (currentPw === newPw) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสผ่านเดิม' });
  }

  const userRec = req.userRec || (await getUserRecord(u));
  if (!userRec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

  const validCurrent = await verifyPwAsync(currentPw, userRec.salt, userRec.hash);
  if (!validCurrent) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
  }

  const nextSalt = crypto.randomBytes(16).toString('hex');
  const nextHash = await hashPwAsync(newPw, nextSalt);
  const nextVersion = (Number(userRec.pwVersion) || 0) + 1;

  await db('SET', 'user:' + u, JSON.stringify({
    salt: nextSalt,
    hash: nextHash,
    pwVersion: nextVersion
  }));

  res.json({
    success: true,
    token: makeToken(u, nextVersion),
    message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว และยกเลิก Session เก่าทั้งหมดแล้ว'
  });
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
    bankEnabled: cfg.bankEnabled,
    slipAutoEnabled: cfg.slipAutoEnabled,
    slipEnabled: cfg.slipEnabled,
    bankName: cfg.bankName,
    bankAccount: cfg.bankAccount,
    accountName: cfg.accountName,
    minTopup: cfg.minTopup,
    maxSlipAgeMinutes: cfg.maxSlipAgeMinutes,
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
  const totalStock = disabled ? 0 : pkgList.reduce((sum, pk) => sum + Math.max(0, exactNum(pk.stock)), 0);
  const prices = pkgList.map(pk => exactNum(pk.price)).filter(n => Number.isFinite(n));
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
    const baseStock = exactNum(i.stock ?? i.quantity ?? i.qty ?? 99);
    const rawCost = exactNum(i.price ?? i.min_price ?? i.cost ?? 0);
    const explicitGroup = i.group_id ?? i.parent_id ?? null;
    const groupKey = explicitGroup ? `grp:${explicitGroup}` : `name:${baseName.toLowerCase()}`;

    const rawPkgs = i.packages || i.variants || i.options || i.plans || i.durations || i.tiers || i.skus;
    const pkgs = Array.isArray(rawPkgs) && rawPkgs.length
      ? rawPkgs.map((pkg, pIdx) => ({
          id: pkg.id ?? pkg.code ?? `${rawId}-pkg-${pIdx}`,
          rawId: pkg.id ?? null,
          rawCode: pkg.code ?? null,
          label: pkg.name || pkg.label || pkg.duration || pkg.title || `แพ็กเกจ ${pIdx + 1}`,
          stock: exactNum(pkg.stock ?? pkg.qty ?? pkg.quantity ?? baseStock ?? 99),
          costPrice: exactNum(pkg.price ?? pkg.cost ?? rawCost)
        }))
      : [{
          id: rawId,
          rawId: i.id ?? null,
          rawCode: i.code ?? null,
          label: i.package_label || i.duration || pkgLabel || 'มาตรฐาน',
          stock: baseStock,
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
      const cost = exactNum(pk.costPrice || 0);
      const normalPrice = calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin);
      const vipPrice = calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin);
      const activePrice = calcPriceWithMargin(cost, tierRule.type, tierRule.value);
      return {
        id: pk.id,
        rawId: pk.rawId,
        rawCode: pk.rawCode,
        label: pk.label,
        stock: isDisabled ? 0 : exactNum(pk.stock ?? 0),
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
  const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 60);
  if (!acquired) {
    return { status: 429, body: { success: false, message: 'กำลังดำเนินการสั่งซื้อ กรุณารอสักครู่' } };
  }

  let deductedAmount = 0;
  let balanceAfterDeduct = 0;

  try {
    const cfg = await getStoreSettings();
    const tier = userTier || (await getUserTier(u));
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
    if (exactNum(pkg.stock) < qty) {
      return { status: 400, body: { success: false, message: 'จำนวนสินค้าคงเหลือไม่เพียงพอ กรุณาลองใหม่อีกครั้ง' } };
    }

    const unitPrice = exactNum(pkg.price ?? pkg.tierPrice ?? 0);
    const totalPrice = exactNum(unitPrice * qty);

    const deductRes = await atomicDeductIfSufficient(u, totalPrice);
    if (!deductRes.ok) {
      return { status: 402, body: { success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอ กรุณาเติมเงินก่อนทำรายการ' } };
    }
    deductedAmount = deductRes.deducted;
    balanceAfterDeduct = deductRes.balance;

    const keys = [];
    let supplierErr = null;
    for (let i = 0; i < qty; i++) {
      try {
        const orderBody = await callSupplierOrder(p, pkg, 1);
        const foundKeys = extractKeysFromOrderResponse(orderBody);
        if (!foundKeys.length) throw new Error('missing key in supplier response');
        keys.push(...foundKeys);
        if (keys.length >= qty) break;
      } catch (e) {
        supplierErr = e;
        break;
      }
    }

    const finalKeys = keys.slice(0, qty);
    const deliveredCount = finalKeys.length;

    if (deliveredCount === 0) {
      const refundedBal = await atomicAddBalance(u, deductedAmount);
      deductedAmount = 0;
      console.error('supplier order failed (0 keys, refunded):', supplierErr?.message || 'unknown');
      return {
        status: 502,
        body: {
          success: false,
          balance: refundedBal,
          message: 'ซื้อสินค้าไม่สำเร็จเนื่องจากเกิดปัญหาระหว่างเซิร์ฟเวอร์ ระบบคืนยอดเงินให้ครบถ้วนแล้ว'
        }
      };
    }

    const actualCharge = exactNum(unitPrice * deliveredCount);
    const refundAmount = exactNum(Math.max(0, deductedAmount - actualCharge));
    let finalBalance = balanceAfterDeduct;

    if (refundAmount > 0) {
      finalBalance = await atomicAddBalance(u, refundAmount);
    }
    deductedAmount = 0;

    if (deliveredCount < qty) {
      await db('LPUSH', 'partial_orders:all', JSON.stringify({
        user: u,
        product: p.name,
        pkg: pkg.label,
        requestedQty: qty,
        deliveredCount,
        chargedPrice: actualCharge,
        refundedAmount: refundAmount,
        receivedKeys: finalKeys,
        error: supplierErr?.message || 'incomplete delivery',
        at: Date.now()
      })).catch(() => {});
    }

    const tierTag = tier === 'vip' ? 'VIP' : 'ปกติ';
    const partialTag = deliveredCount < qty ? ` · ได้คีย์ ${deliveredCount}/${qty} (คืนเงิน ฿${formatMoney(refundAmount)})` : '';
    const order = {
      id: crypto.randomUUID(),
      user: u,
      tier,
      source: sourceLabel === 'API' ? 'API' : 'WEB',
      name: `${p.name} (${pkg.label}) [${tierTag}${sourceLabel ? ` · ${sourceLabel}` : ''}${apiKeyMeta?.name ? `: ${apiKeyMeta.name}` : ''}${partialTag}]`,
      qty: deliveredCount,
      requestedQty: qty,
      price: actualCharge,
      refunded: refundAmount,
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
          return { ...itemPkg, stock: Math.max(0, exactNum(itemPkg.stock || 0) - deliveredCount) };
        });
        return { ...prod, rawPackages: nextPkgs };
      });
    }

    return {
      status: 200,
      body: {
        success: true,
        partial: deliveredCount < qty,
        order,
        order_id: order.id,
        product: p.name,
        package: pkg.label,
        quantity: deliveredCount,
        requested_quantity: qty,
        price: actualCharge,
        refunded: refundAmount,
        balance: finalBalance,
        keys: finalKeys,
        message: deliveredCount < qty
          ? `ได้รับคีย์ ${deliveredCount}/${qty} รายการ ระบบคิดเงินเฉพาะที่ได้และคืนเงินส่วนที่เหลือ ฿${formatMoney(refundAmount)} แล้ว`
          : undefined
      }
    };
  } catch (err) {
    if (deductedAmount > 0) {
      await atomicAddBalance(u, deductedAmount).catch(() => {});
    }
    throw err;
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
  if (exactNum(amount) >= exactNum(minTopup)) {
    await db('SET', 'reg_verify:' + u, 'verified');
    return true;
  }
  const st = await db('GET', 'reg_verify:' + u);
  return st !== 'pending';
}

function extractSlip2GoAmount(dataObj) {
  if (!dataObj || typeof dataObj !== 'object') return 0;
  const d = dataObj.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const raw = d.amount ?? d.transferAmount ?? 0;
  return exactNum(raw);
}

function extractSlip2GoRefId(dataObj) {
  const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const ref =
    d?.transRef ||
    d?.transactionId ||
    d?.refId ||
    d?.slipId ||
    dataObj?.transRef ||
    dataObj?.refId ||
    '';
  return String(ref || '').trim();
}

function parseSlipTimestampMs(dataObj) {
  const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const raw =
    d?.dateTime ||
    d?.transDate ||
    d?.transactionDate ||
    d?.timestamp ||
    d?.date ||
    '';
  if (!raw) return null;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw < 1e12 ? raw * 1000 : raw;
  }
  const str = String(raw).trim();
  if (/^\d{10,13}$/.test(str)) {
    const n = Number(str);
    return str.length === 10 ? n * 1000 : n;
  }
  // Handle Thai/ISO timestamps like "2026-12-17T01:15:00+07:00" or "2026-12-17 01:15:00"
  const normalized = /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(:\d{2})?$/.test(str)
    ? str.replace(' ', 'T') + '+07:00'
    : str;
  const parsed = Date.parse(normalized);
  return Number.isFinite(parsed) ? parsed : null;
}

function checkSlipAge(dataObj, maxAgeMinutes) {
  const limitMin = clampSlipAgeMinutes(maxAgeMinutes);
  const slipTs = parseSlipTimestampMs(dataObj);
  if (!slipTs) {
    return { ok: true, ageMinutes: null };
  }
  const ageMs = Date.now() - slipTs;
  if (ageMs < -5 * 60 * 1000) {
    return { ok: false, reason: 'เวลาบนสลิปไม่ถูกต้อง (เป็นเวลาในอนาคต)' };
  }
  const ageMinutes = ageMs / 60000;
  if (ageMinutes > limitMin) {
    return {
      ok: false,
      reason: `สลิปนี้โอนมานานเกินกำหนด (${Math.floor(ageMinutes)} นาที เกินขีดจำกัด ${limitMin} นาที)`
    };
  }
  return { ok: true, ageMinutes };
}

function matchReceiverConfig(dataObj, cfg) {
  const expectedAcc = String(cfg.bankAccount || '').replace(/[^\d]/g, '');
  const expectedName = String(cfg.accountName || '').trim().toLowerCase();

  if (!expectedAcc && !expectedName) {
    return {
      ok: false,
      reason: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับเงินในระบบ กรุณาติดต่อผู้ดูแลระบบก่อนทำรายการเติมเงิน'
    };
  }

  const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const recv = d?.receiver || d?.to || {};
  const recvAccRaw = String(
    recv?.account?.value ||
    recv?.accountNumber ||
    recv?.proxy?.value ||
    d?.receiverAccount ||
    ''
  ).replace(/[^\d]/g, '');

  const recvName = String(
    recv?.account?.name?.th ||
    recv?.account?.name?.en ||
    recv?.name ||
    d?.receiverName ||
    ''
  ).trim().toLowerCase();

  if (expectedAcc) {
    if (!recvAccRaw) {
      return { ok: false, reason: 'ไม่พบข้อมูลเลขที่บัญชีผู้รับบนสลิป ไม่สามารถยืนยันบัญชีปลายทางได้' };
    }
    const tailMatch =
      recvAccRaw.endsWith(expectedAcc.slice(-4)) ||
      expectedAcc.endsWith(recvAccRaw.slice(-4)) ||
      recvAccRaw === expectedAcc;
    if (!tailMatch) {
      return { ok: false, reason: 'เลขที่บัญชีผู้รับบนสลิปไม่ตรงกับบัญชีของระบบ' };
    }
  }

  if (expectedName) {
    if (!recvName) {
      return { ok: false, reason: 'ไม่พบข้อมูลชื่อบัญชีผู้รับบนสลิป ไม่สามารถยืนยันชื่อบัญชีปลายทางได้' };
    }
    if (!recvName.includes(expectedName) && !expectedName.includes(recvName)) {
      return { ok: false, reason: 'ชื่อบัญชีผู้รับบนสลิปไม่ตรงกับบัญชีที่ตั้งค่าไว้' };
    }
  }

  return { ok: true };
}

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  if (!cfg.bankEnabled) {
    return res.status(400).json({
      success: false,
      message: 'ระบบเติมเงินผ่านบัญชีธนาคารปิดใช้งานชั่วคราว'
    });
  }

  if (!cfg.slipAutoEnabled || !cfg.slip2goSecretKey) {
    return res.status(400).json({
      success: false,
      message: 'ระบบตรวจสลิปอัตโนมัติยังไม่ได้เปิดใช้งานหรือยังไม่ได้ตั้งค่า Secret Key'
    });
  }

  if (!String(cfg.bankAccount || '').trim() && !String(cfg.accountName || '').trim()) {
    return res.status(400).json({
      success: false,
      message: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับเงินในเมนูผู้ดูแลระบบ จึงยังไม่เปิดรับโอนสลิป'
    });
  }

  const rawImage = String(req.body.imageBase64 || '').trim();
  const rawQrText = String(req.body.qrText || '').trim();
  if (!rawImage && !rawQrText) {
    return res.status(400).json({ success: false, message: 'กรุณาเลือกรูปสลิป หรือกรอกข้อมูล QR ของสลิป' });
  }

  const rl = await checkRateLimit('rl:slip:' + u, 8, 60);
  if (rl.limited) {
    return res.status(429).json({ success: false, message: 'ตรวจสอบสลิปบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
  }

  const fingerprint = crypto
    .createHash('sha256')
    .update(rawQrText || rawImage.slice(0, 120000))
    .digest('hex');

  const lockKey = 'sliplock:' + fingerprint;
  const locked = await db('SET', lockKey, u, 'NX', 'EX', 30);
  if (!locked) {
    return res.status(409).json({ success: false, message: 'สลิปนี้กำลังถูกตรวจสอบอยู่ กรุณารอสักครู่' });
  }

  try {
    const alreadyUsedHash = await db('GET', 'slip_hash:' + fingerprint);
    if (alreadyUsedHash) {
      return res.status(409).json({ success: false, message: 'สลิปนี้ถูกใช้งานไปแล้ว' });
    }

    let endpoint = `${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`;
    let payload = {};

    if (rawImage) {
      const cleanBase64 = rawImage.includes(',') ? rawImage.split(',')[1] : rawImage;
      if (!cleanBase64 || cleanBase64.length > 7_500_000) {
        return res.status(400).json({ success: false, message: 'ไฟล์รูปสลิปไม่ถูกต้องหรือมีขนาดใหญ่เกินไป' });
      }
      endpoint = `${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`;
      payload = {
        payload: {
          imageBase64: cleanBase64,
          checkCondition: {
            checkDuplicate: true
          }
        }
      };
    } else {
      endpoint = `${cfg.slip2goApiUrl}/api/verify-slip/qr-code/info`;
      payload = {
        payload: {
          qrCode: rawQrText.slice(0, 1000),
          checkCondition: {
            checkDuplicate: true
          }
        }
      };
    }

    let slipRespData = null;
    try {
      const resp = await axios.post(endpoint, payload, {
        headers: {
          Authorization: `Bearer ${cfg.slip2goSecretKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        timeout: 15000,
        validateStatus: () => true
      });
      slipRespData = resp.data && typeof resp.data === 'object' ? resp.data : null;
      if (!slipRespData) {
        return res.status(502).json({ success: false, message: 'การตอบกลับจาก Slip2Go ไม่ถูกต้อง' });
      }

      const codeStr = String(slipRespData.code ?? slipRespData.status ?? '').toUpperCase();
      const hasExplicitFailure =
        slipRespData.success === false ||
        ['error', 'failed', 'fail', 'invalid', 'duplicate', 'rejected'].includes(String(slipRespData.status || '').toLowerCase());
      const hasSuccessCode =
        slipRespData.success === true ||
        codeStr === '200000' ||
        codeStr === 'SUCCESS' ||
        codeStr === 'OK';

      if (resp.status < 200 || resp.status >= 300 || hasExplicitFailure || !hasSuccessCode) {
        const msg = slipRespData.message || slipRespData.msg || 'ตรวจสอบสลิปไม่สำเร็จ กรุณาตรวจสอบรูปภาพและลองใหม่อีกครั้ง';
        return res.status(400).json({ success: false, message: msg });
      }
    } catch (e) {
      console.error('slip2go api error:', e.message);
      return res.status(502).json({ success: false, message: 'เชื่อมต่อ Slip2Go API ไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
    }

    const recvCheck = matchReceiverConfig(slipRespData, cfg);
    if (!recvCheck.ok) {
      return res.status(400).json({ success: false, message: recvCheck.reason });
    }

    const ageCheck = checkSlipAge(slipRespData, cfg.maxSlipAgeMinutes);
    if (!ageCheck.ok) {
      return res.status(400).json({ success: false, message: ageCheck.reason });
    }

    const amount = extractSlip2GoAmount(slipRespData);
    if (!(amount > 0 && amount <= 1000000)) {
      return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องบนสลิป' });
    }
    if (amount < minTopup) {
      return res.status(400).json({
        success: false,
        message: `ยอดโอน ${formatMoney(amount)} บาท น้อยกว่ายอดเติมขั้นต่ำ ${formatMoney(minTopup)} บาท`
      });
    }

    const refId = extractSlip2GoRefId(slipRespData);
    if (!refId) {
      return res.status(400).json({ success: false, message: 'ไม่พบหมายเลขอ้างอิงธุรกรรมบนสลิป' });
    }

    const claimedRef = await db(
      'SET',
      'slip_ref:' + refId,
      JSON.stringify({ u, amount, at: Date.now() }),
      'NX',
      'EX',
      86400 * 30
    );
    if (!claimedRef) {
      return res.status(409).json({ success: false, message: 'หมายเลขอ้างอิงสลิปนี้ถูกใช้งานไปแล้ว' });
    }

    const balance = await atomicAddBalance(u, amount);
    await db('SET', 'slip_hash:' + fingerprint, JSON.stringify({ u, amount, refId, at: Date.now() })).catch(() => {});

    const unlocked = await markVerifiedIfQualified(u, amount, minTopup);
    const t = {
      id: crypto.randomUUID(),
      u,
      amount,
      grossAmount: amount,
      fee: 0,
      ref: `slip2go:${refId}`,
      status: 'approved',
      at: Date.now()
    };
    await db('SET', 'topup:' + t.id, JSON.stringify(t));
    await db('LPUSH', 'tl:' + u, t.id);
    await db('LPUSH', 'tl:all', t.id);

    return res.json({
      success: true,
      amount,
      grossAmount: amount,
      fee: 0,
      refId,
      balance,
      unlocked,
      minTopup
    });
  } finally {
    await db('DEL', lockKey).catch(() => {});
  }
}));

// ---------- เติมเงินซองอั่งเปา TrueMoney Wallet ผ่าน Cloudflare Worker ----------
function parseAngpaoInput(rawInput) {
  const s = String(rawInput || '').trim();
  const vMatch = s.match(/[?&]v=([A-Za-z0-9_-]{6,120})/i);
  if (vMatch && vMatch[1]) {
    return {
      voucherCode: vMatch[1],
      voucherUrl: /^https?:\/\//i.test(s) ? s : `https://gift.truemoney.com/campaign/?v=${vMatch[1]}`
    };
  }
  const codeOnly = s.replace(/^.*\/redeem\/?/i, '').split(/[?&#]/)[0].trim();
  if (/^[A-Za-z0-9_-]{6,120}$/.test(codeOnly)) {
    return {
      voucherCode: codeOnly,
      voucherUrl: /^https?:\/\//i.test(s) ? s : `https://gift.truemoney.com/campaign/?v=${codeOnly}`
    };
  }
  return null;
}

function parseWorkerAmount(workerData) {
  if (!workerData || typeof workerData !== 'object') return 0;
  const candidates = [
    workerData.amount,
    workerData.data?.amount,
    workerData.data?.voucher?.amount_baht,
    workerData.data?.my_ticket?.amount_baht,
    workerData.voucher?.amount_baht,
    workerData.my_ticket?.amount_baht,
    workerData.amount_baht
  ];
  for (const raw of candidates) {
    if (raw === undefined || raw === null || raw === '') continue;
    const cleaned = String(raw).replace(/,/g, '').trim();
    const num = Number(cleaned);
    if (Number.isFinite(num) && num > 0) return exactNum(num);
  }
  return 0;
}

app.post('/api/topup/angpao', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  if (!TMN_WORKER_URL || !TMN_WORKER_SECRET) {
    return res.status(503).json({
      success: false,
      message: 'ระบบรับซองอั่งเปายังไม่ได้ตั้งค่า TMN_WORKER_URL หรือ TMN_WORKER_SECRET'
    });
  }

  const rawVoucher = String(req.body.voucherUrl || req.body.voucher || req.body.url || req.body.code || '').trim();
  const parsedVoucher = parseAngpaoInput(rawVoucher);
  if (!parsedVoucher) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกลิงก์หรือรหัสซองอั่งเปา TrueMoney ให้ถูกต้อง' });
  }

  const rl = await checkRateLimit('rl:angpao:' + u, 8, 60);
  if (rl.limited) {
    return res.status(429).json({ success: false, message: 'รับซองอั่งเปาบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
  }

  const voucherKey = 'angpao:' + parsedVoucher.voucherCode.toLowerCase();
  const lockKey = 'angpaolock:' + parsedVoucher.voucherCode.toLowerCase();
  const locked = await db('SET', lockKey, u, 'NX', 'EX', 30);
  if (!locked) {
    return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้กำลังถูกตรวจสอบอยู่ กรุณารอสักครู่' });
  }

  try {
    const alreadyUsed = await db('GET', voucherKey);
    if (alreadyUsed) {
      return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
    }

    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: `Bearer ${TMN_WORKER_SECRET}`,
      'X-Worker-Key': TMN_WORKER_SECRET,
      'User-Agent': 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36'
    };

    let workerData = null;
    try {
      const resp = await axios.post(
        TMN_WORKER_URL,
        {
          voucher_url: parsedVoucher.voucherUrl,
          voucher_code: parsedVoucher.voucherCode,
          voucher: parsedVoucher.voucherUrl,
          code: parsedVoucher.voucherCode,
          phone: cfg.truemoneyPhone || undefined
        },
        {
          headers,
          timeout: 20000,
          validateStatus: () => true
        }
      );
      workerData = resp.data && typeof resp.data === 'object' ? resp.data : null;
      if (!workerData) {
        return res.status(502).json({ success: false, message: 'การตอบกลับจากระบบรับซองอั่งเปาไม่ถูกต้อง' });
      }

      const codeUpper = String(workerData.code ?? workerData.statusCode ?? '').toUpperCase();
      const statusLower = String(workerData.status || '').toLowerCase();
      const isExplicitFail =
        workerData.success === false ||
        ['error', 'failed', 'fail', 'invalid', 'used', 'expired'].includes(statusLower) ||
        codeUpper === 'TARGET_ME_NOT_FOUND' ||
        codeUpper === 'VOUCHER_NOT_FOUND';
      const isExplicitSuccess =
        workerData.success === true ||
        (workerData.success === undefined && (statusLower === 'success' || statusLower === 'ok'));

      if (resp.status < 200 || resp.status >= 300 || isExplicitFail || !isExplicitSuccess) {
        const msg = workerData.message || workerData.error || 'รับซองอั่งเปาไม่สำเร็จ กรุณาตรวจสอบลิงก์และลองใหม่อีกครั้ง';
        return res.status(400).json({ success: false, message: msg });
      }
    } catch (e) {
      console.error('tmn worker error:', e.message);
      return res.status(502).json({ success: false, message: 'เชื่อมต่อระบบรับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
    }

    const amount = parseWorkerAmount(workerData);
    if (!(amount > 0 && amount <= 1000000)) {
      return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องจากซองอั่งเปา' });
    }
    if (amount < minTopup) {
      return res.status(400).json({
        success: false,
        message: `ยอดซองอั่งเปา ${formatMoney(amount)} บาท น้อยกว่ายอดเติมขั้นต่ำ ${formatMoney(minTopup)} บาท`
      });
    }

    const claimedVoucher = await db(
      'SET',
      voucherKey,
      JSON.stringify({ u, amount, at: Date.now() }),
      'NX',
      'EX',
      86400 * 30
    );
    if (!claimedVoucher) {
      return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
    }

    const balance = await atomicAddBalance(u, amount);

    const unlocked = await markVerifiedIfQualified(u, amount, minTopup);
    const t = {
      id: crypto.randomUUID(),
      u,
      amount,
      grossAmount: amount,
      fee: 0,
      ref: `angpao:${parsedVoucher.voucherCode}`,
      status: 'approved',
      at: Date.now()
    };
    await db('SET', 'topup:' + t.id, JSON.stringify(t));
    await db('LPUSH', 'tl:' + u, t.id);
    await db('LPUSH', 'tl:all', t.id);

    return res.json({
      success: true,
      amount,
      grossAmount: amount,
      fee: 0,
      refId: parsedVoucher.voucherCode,
      balance,
      unlocked,
      minTopup
    });
  } finally {
    await db('DEL', lockKey).catch(() => {});
  }
}));

app.get('/api/topups', auth, h(async (req, res) => {
  res.json({ success: true, topups: await listTopups('tl:' + req.user) });
}));

function hashApiKey(rawKey) {
  return crypto
    .createHmac('sha256', SECRET || 'nexus-api-key-pepper')
    .update(String(rawKey || '').trim())
    .digest('hex');
}

function maskApiKey(rawOrPrefix, last4 = '') {
  const s = String(rawOrPrefix || '').trim();
  if (last4) return `nxs_••••••••••••${String(last4).slice(-4)}`;
  if (s.length <= 8) return 'nxs_••••••••';
  return `${s.slice(0, 4)}••••••••••••${s.slice(-4)}`;
}

function extractApiKey(req) {
  const hKey = String(req.headers['x-api-key'] || req.headers['x-api-token'] || '').trim();
  if (hKey) return hKey;
  const authHeader = String(req.headers.authorization || '').trim();
  if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
  return '';
}

function parseApiKeyRecord(rawVal, fallbackId = '') {
  if (!rawVal) return null;
  try {
    const obj = JSON.parse(rawVal);
    if (obj && typeof obj === 'object' && obj.user) {
      const id = String(obj.id || obj.keyHash || fallbackId || '').trim();
      const last4 = String(obj.last4 || (typeof obj.key === 'string' ? obj.key.slice(-4) : '') || '').trim();
      return {
        id,
        keyHash: String(obj.keyHash || id || '').trim(),
        maskedKey: String(obj.maskedKey || maskApiKey(obj.key || '', last4)),
        last4,
        user: cleanUser(obj.user),
        name: String(obj.name || 'คีย์ API'),
        allowedIps: Array.isArray(obj.allowedIps) ? obj.allowedIps : [],
        createdAt: Number(obj.createdAt) || Date.now(),
        lastUsedAt: obj.lastUsedAt ? Number(obj.lastUsedAt) : null
      };
    }
  } catch {}
  return null;
}

const apiKeyAuth = async (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const ip = getClientIp(req) || 'unknown';
    const ipRl = await checkRateLimit('rl:apiv1:ip:' + ip, 120, 60);
    if (ipRl.limited) {
      return res.status(429).json({ success: false, message: 'เรียกใช้ API ถี่เกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
    }

    const key = extractApiKey(req);
    if (!key) return res.status(401).json({ success: false, message: 'กรุณาระบุ API Key' });

    const keyRl = await checkRateLimit('rl:apiv1:key:' + hashApiKey(key).slice(0, 24), 90, 60);
    if (keyRl.limited) {
      return res.status(429).json({ success: false, message: 'คีย์ API นี้ถูกเรียกใช้งานเกินกำหนดต่อนาที' });
    }

    // Support hashed lookup first, with legacy plain-key fallback that migrates automatically
    const hashed = hashApiKey(key);
    let storageKey = 'apikeyh:' + hashed;
    let rawRec = await db('GET', storageKey);
    let rec = parseApiKeyRecord(rawRec, hashed);

    if (!rec) {
      const legacyRaw = await db('GET', 'apikey:' + key);
      if (legacyRaw) {
        const parsedLegacy = parseApiKeyRecord(legacyRaw, hashed);
        const userName = parsedLegacy?.user || cleanUser(legacyRaw);
        if (userName) {
          rec = {
            id: hashed,
            keyHash: hashed,
            maskedKey: maskApiKey(key, key.slice(-4)),
            last4: key.slice(-4),
            user: userName,
            name: parsedLegacy?.name || 'คีย์ API',
            allowedIps: parsedLegacy?.allowedIps || [],
            createdAt: parsedLegacy?.createdAt || Date.now(),
            lastUsedAt: parsedLegacy?.lastUsedAt || null
          };
          await db('SET', storageKey, JSON.stringify(rec)).catch(() => {});
          await db('SADD', 'apikeys:' + userName, hashed).catch(() => {});
          await db('SREM', 'apikeys:' + userName, key).catch(() => {});
          await db('DEL', 'apikey:' + key).catch(() => {});
        }
      }
    }

    if (!rec || !rec.user) {
      return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้องหรือถูกยกเลิกแล้ว' });
    }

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
        message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนใช้งาน API`
      });
    }

    rec.lastUsedAt = Date.now();
    await db('SET', storageKey, JSON.stringify(rec)).catch(() => {});

    req.user = rec.user;
    req.tier = access.tier;
    req.apiKeyHash = hashed;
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
      const pkgPrice = exactNum(pk.tierPrice ?? pk.price ?? 0);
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
    const minPkgPrice = pkgs.length ? Math.min(...pkgs.map(x => exactNum(x.price))) : exactNum(p.startPrice);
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
  const rawIds = await db('SMEMBERS', 'apikeys:' + req.user).catch(() => []);
  const idList = Array.isArray(rawIds) ? rawIds.map(String).filter(Boolean) : [];
  const items = [];
  for (const entryId of idList) {
    const isPlainLegacy = !/^[a-f0-9]{64}$/i.test(entryId);
    const rawRec = isPlainLegacy
      ? await db('GET', 'apikey:' + entryId).catch(() => null)
      : await db('GET', 'apikeyh:' + entryId).catch(() => null);
    if (!rawRec) continue;
    const rec = parseApiKeyRecord(rawRec, entryId);
    if (!rec) continue;
    items.push({
      id: rec.id || entryId,
      maskedKey: rec.maskedKey || maskApiKey(entryId),
      name: rec.name || 'คีย์ API',
      allowedIps: rec.allowedIps || [],
      createdAt: rec.createdAt || Date.now(),
      lastUsedAt: rec.lastUsedAt || null
    });
  }
  items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  res.json({ success: true, items, maxKeys: MAX_API_KEYS_PER_USER, clientIp: getClientIp(req) });
}));

app.post('/api/my-api-key', auth, h(async (req, res) => {
  const u = req.user;
  const password = String(req.body.password || '');
  const keyName = String(req.body.name || '').trim().slice(0, 40) || 'คีย์ API';
  const allowedIps = parseIpList(String(req.body.allowedIps || '').slice(0, 400));

  if (!password) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านปัจจุบันเพื่อยืนยันตัวตน' });
  }
  const userRec = req.userRec || (await getUserRecord(u));
  if (!userRec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
  const validPw = await verifyPwAsync(password, userRec.salt, userRec.hash);
  if (!validPw) {
    return res.status(401).json({ success: false, message: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
  }

  const access = await getUserAccess(u);
  if (!access.unlocked) {
    return res.status(403).json({
      success: false,
      message: `กรุณาเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนสร้าง API Key`
    });
  }
  const existing = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
  const count = Array.isArray(existing) ? existing.length : 0;
  if (count >= MAX_API_KEYS_PER_USER) {
    return res.status(400).json({ success: false, message: `สร้างครบ ${MAX_API_KEYS_PER_USER} คีย์แล้ว` });
  }

  const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  const keyHash = hashApiKey(newKey);
  const last4 = newKey.slice(-4);
  const maskedKey = maskApiKey(newKey, last4);
  const now = Date.now();
  const rec = {
    id: keyHash,
    keyHash,
    maskedKey,
    last4,
    user: u,
    name: keyName,
    allowedIps,
    createdAt: now,
    lastUsedAt: null
  };
  await db('SET', 'apikeyh:' + keyHash, JSON.stringify(rec));
  await db('SADD', 'apikeys:' + u, keyHash);
  res.json({
    success: true,
    apiKey: newKey,
    item: {
      id: keyHash,
      maskedKey,
      name: keyName,
      allowedIps,
      createdAt: now,
      lastUsedAt: null
    }
  });
}));

app.delete('/api/my-api-key', auth, h(async (req, res) => {
  const targetId = String(req.body?.id || req.body?.apiKey || req.query?.id || req.query?.apiKey || '').trim();
  if (!targetId) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุคีย์ API ที่ต้องการยกเลิก' });
  }

  const candidateHash = /^[a-f0-9]{64}$/i.test(targetId) ? targetId.toLowerCase() : hashApiKey(targetId);
  const hashStorageKey = 'apikeyh:' + candidateHash;
  const rawHashRec = await db('GET', hashStorageKey).catch(() => null);
  const rec = parseApiKeyRecord(rawHashRec, candidateHash);

  if (rec && rec.user === req.user) {
    await db('DEL', hashStorageKey).catch(() => {});
    await db('SREM', 'apikeys:' + req.user, candidateHash).catch(() => {});
    return res.json({ success: true, message: 'ยกเลิก API Key เรียบร้อยแล้ว' });
  }

  // Legacy plain key removal fallback
  const legacyRaw = await db('GET', 'apikey:' + targetId).catch(() => null);
  if (legacyRaw) {
    const parsedLegacy = parseApiKeyRecord(legacyRaw, targetId);
    const owner = parsedLegacy?.user || cleanUser(legacyRaw);
    if (owner === req.user) {
      await db('DEL', 'apikey:' + targetId).catch(() => {});
      await db('SREM', 'apikeys:' + req.user, targetId).catch(() => {});
      return res.json({ success: true, message: 'ยกเลิก API Key เรียบร้อยแล้ว' });
    }
  }

  return res.status(404).json({ success: false, message: 'ไม่พบ API Key นี้ในบัญชีของคุณ' });
}));

const handleGetBalance = h(async (req, res) => {
  const bal = exactNum(req.balance);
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

app.post('/api/admin/create-user', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const tier = String(req.body.tier || 'normal').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
  const initBal = req.body.initialBalance !== undefined ? exactNum(req.body.initialBalance) : 0;
  const unlocked = req.body.unlocked !== undefined ? Boolean(req.body.unlocked) : true;

  if (!SECRET) return res.status(500).json({ success: false, message: 'ระบบยังไม่ได้ตั้งค่า SECRET' });
  if (!/^[a-z0-9_]{3,24}$/.test(u) || pw.length < 6 || pw.length > 128) {
    return res.status(400).json({
      success: false,
      message: 'กรุณากรอกชื่อผู้ใช้ 3-24 ตัวอักษร (a-z, 0-9, _) และรหัสผ่านอย่างน้อย 6 ตัวอักษร'
    });
  }
  if (!Number.isFinite(initBal) || initBal < 0 || initBal > 1000000) {
    return res.status(400).json({ success: false, message: 'ยอดเงินเริ่มต้นต้องไม่ติดลบและไม่เกิน 1,000,000 บาท' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const pwHash = await hashPwAsync(pw, salt);
  const ok = await db('SET', 'user:' + u, JSON.stringify({ salt, hash: pwHash, pwVersion: 0 }), 'NX');
  if (!ok) {
    return res.status(409).json({ success: false, message: `ชื่อผู้ใช้ "${u}" มีอยู่ในระบบแล้ว` });
  }

  await db('SADD', 'users:all', u).catch(() => {});
  await db('SET', 'tier:' + u, tier);
  await db('SET', 'bal:' + u, String(initBal));
  await db('SET', 'reg_verify:' + u, unlocked ? 'verified' : 'pending');

  res.json({
    success: true,
    username: u,
    tier,
    balance: initBal,
    unlocked
  });
}));

function serializeAdminSettings(cfg) {
  return {
    bankEnabled: cfg.bankEnabled,
    slipAutoEnabled: cfg.slipAutoEnabled,
    slipProvider: cfg.slipProvider,
    slip2goApiUrl: cfg.slip2goApiUrl,
    hasSlip2goSecret: cfg.hasSlip2goSecret,
    bankName: cfg.bankName,
    bankAccount: cfg.bankAccount,
    accountName: cfg.accountName,
    truemoneyPhone: cfg.truemoneyPhone,
    adminNote: cfg.adminNote,
    minTopup: cfg.minTopup,
    maxSlipAgeMinutes: cfg.maxSlipAgeMinutes,
    normalMarginType: cfg.normalMarginType,
    normalMargin: cfg.normalMargin,
    resellerMarginType: cfg.resellerMarginType,
    resellerMargin: cfg.resellerMargin,
    vipMarginType: cfg.vipMarginType,
    vipMargin: cfg.vipMargin,
    disabledProductIds: cfg.disabledProductIds,
    announcement: cfg.announcement,
    slipEnabled: cfg.slipEnabled,
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy
  };
}

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: serializeAdminSettings(cfg)
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const currentCfg = await getStoreSettings();

  const bankEnabled = req.body.bankEnabled !== undefined
    ? Boolean(req.body.bankEnabled)
    : currentCfg.bankEnabled;

  const slipAutoEnabled = req.body.slipAutoEnabled !== undefined
    ? Boolean(req.body.slipAutoEnabled)
    : currentCfg.slipAutoEnabled;

  const slipProvider = 'slip2go';

  const rawSlipUrl = req.body.slip2goApiUrl !== undefined
    ? String(req.body.slip2goApiUrl || '').trim().replace(/\/+$/, '').slice(0, 300)
    : currentCfg.slip2goApiUrl;

  const incomingSecret = String(req.body.slip2goSecretKey ?? '').trim().slice(0, 300);
  const rawSlipSecret = incomingSecret ? incomingSecret : currentCfg.slip2goSecretKey;

  const bankName = req.body.bankName !== undefined
    ? String(req.body.bankName || '').trim().slice(0, 120)
    : currentCfg.bankName;
  const bankAccount = req.body.bankAccount !== undefined
    ? String(req.body.bankAccount || '').trim().slice(0, 80)
    : currentCfg.bankAccount;
  const accountName = req.body.accountName !== undefined
    ? String(req.body.accountName || '').trim().slice(0, 140)
    : currentCfg.accountName;
  const truemoneyPhone = req.body.truemoneyPhone !== undefined
    ? String(req.body.truemoneyPhone || '').trim().slice(0, 20)
    : currentCfg.truemoneyPhone;

  const rawAdminNote = req.body.adminNote !== undefined
    ? String(req.body.adminNote || '').trim().slice(0, 500)
    : currentCfg.adminNote;
  const announcement = req.body.announcement !== undefined
    ? String(req.body.announcement || '').trim().slice(0, 240)
    : currentCfg.announcement;

  const rawMinTopup = req.body.minTopup !== undefined ? exactNum(req.body.minTopup) : currentCfg.minTopup;

  const rawMaxSlipAge = req.body.maxSlipAgeMinutes !== undefined
    ? Number(req.body.maxSlipAgeMinutes)
    : currentCfg.maxSlipAgeMinutes;

  const rawNormalType = req.body.resellerMarginType ?? req.body.normalMarginType ?? req.body.shopMarginType;
  const normalMarginType = rawNormalType !== undefined
    ? (rawNormalType === 'percent' ? 'percent' : 'amount')
    : currentCfg.normalMarginType;

  const rawNormalVal = req.body.resellerMargin ?? req.body.normalMargin ?? req.body.shopMargin;
  const normalMargin = rawNormalVal !== undefined ? exactNum(rawNormalVal) : currentCfg.normalMargin;

  const vipMarginType = req.body.vipMarginType !== undefined
    ? (req.body.vipMarginType === 'percent' ? 'percent' : 'amount')
    : currentCfg.vipMarginType;
  const vipMargin = req.body.vipMargin !== undefined ? exactNum(req.body.vipMargin) : currentCfg.vipMargin;

  const disabledProductIds = Array.isArray(req.body.disabledProductIds)
    ? req.body.disabledProductIds.map(String).slice(0, 200)
    : currentCfg.disabledProductIds;

  if (rawSlipUrl && !/^https?:\/\//i.test(rawSlipUrl)) {
    return res.status(400).json({ success: false, message: 'Slip2Go API URL ต้องขึ้นต้นด้วย http:// หรือ https://' });
  }
  if (!Number.isFinite(rawMinTopup) || rawMinTopup < 0 || rawMinTopup > 100000) {
    return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำต้องอยู่ระหว่าง 0 ถึง 100,000 บาท' });
  }
  if (!Number.isFinite(rawMaxSlipAge) || rawMaxSlipAge < 1 || rawMaxSlipAge > MAX_SLIP_AGE_MINUTES_LIMIT) {
    return res.status(400).json({
      success: false,
      message: `ระยะเวลารับสลิปต้องอยู่ระหว่าง 1 ถึง ${MAX_SLIP_AGE_MINUTES_LIMIT.toLocaleString('en-US')} นาที (30 วัน)`
    });
  }
  const marginNums = [normalMargin, vipMargin];
  if (marginNums.some(n => !Number.isFinite(n) || n < -90 || n > 100000)) {
    return res.status(400).json({ success: false, message: 'ค่าบวกกำไรต้องอยู่ในช่วงที่เหมาะสม' });
  }

  const nextCfg = {
    bankEnabled,
    slipAutoEnabled,
    slipProvider,
    slip2goApiUrl: rawSlipUrl || 'https://connect.slip2go.com',
    slip2goSecretKey: rawSlipSecret,
    bankName,
    bankAccount,
    accountName,
    truemoneyPhone,
    adminNote: rawAdminNote,
    announcement,
    minTopup: rawMinTopup,
    maxSlipAgeMinutes: Math.floor(rawMaxSlipAge),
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
    settings: serializeAdminSettings(current)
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
      const cost = exactNum(pk.costPrice || 0);
      return {
        id: pk.id,
        label: pk.label,
        stock: isDisabled ? 0 : exactNum(pk.stock ?? 0),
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
  const keys = await db('SMEMBERS', 'apikeys:' + targetUser).catch(() => []);
  const list = Array.isArray(keys) ? keys.map(String).filter(Boolean) : [];
  for (const k of list) {
    const isPlainLegacy = !/^[a-f0-9]{64}$/i.test(k);
    if (isPlainLegacy) {
      await db('DEL', 'apikey:' + k).catch(() => {});
    } else {
      await db('DEL', 'apikeyh:' + k).catch(() => {});
    }
  }
  await db('DEL', 'apikeys:' + targetUser).catch(() => {});
  res.json({ success: true, username: targetUser, clearedCount: list.length });
}));

app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
  const members = await db('SMEMBERS', 'users:all').catch(() => []);
  const userSet = new Set((Array.isArray(members) ? members : []).map(cleanUser).filter(Boolean));
  if (ADMIN) userSet.add(ADMIN);

  const users = [];
  let totalBalance = 0;

  for (const u of [...userSet].sort()) {
    const rawUser = await db('GET', 'user:' + u).catch(() => null);
    if (!rawUser && u !== ADMIN) continue;
    const bal = exactNum(await db('GET', 'bal:' + u).catch(() => 0));
    const verifyState = await db('GET', 'reg_verify:' + u).catch(() => null);
    const keyMembers = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
    const tier = await getUserTier(u);
    totalBalance = exactNum(totalBalance + bal);
    users.push({
      username: u,
      balance: bal,
      tier,
      verified: verifyState !== 'pending',
      apiKeyCount: Array.isArray(keyMembers) ? keyMembers.length : 0
    });
  }

  const orderRows = await db('LRANGE', 'orders:all', 0, 99).catch(() => []);
  const orders = Array.isArray(orderRows) ? orderRows.map(JSON.parse) : [];

  res.json({
    success: true,
    totalBalance,
    userCount: users.length,
    users,
    orders
  });
}));

app.post('/api/admin/verify-unlock', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const action = String(req.body.action || 'unlock').trim().toLowerCase();
  const note = String(req.body.note || '').trim().slice(0, 120);

  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้เป้าหมาย' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: `ไม่พบบัญชีผู้ใช้ "${targetUser}" ในระบบ` });
  }
  if (ADMIN && targetUser === ADMIN) {
    return res.status(400).json({ success: false, message: 'บัญชีผู้ดูแลระบบได้รับการปลดล็อกอยู่แล้ว' });
  }

  await db('SADD', 'users:all', targetUser).catch(() => {});
  const nextState = action === 'lock' ? 'pending' : 'verified';
  await db('SET', 'reg_verify:' + targetUser, nextState);

  const balance = exactNum(await db('GET', 'bal:' + targetUser));
  const entry = {
    id: crypto.randomUUID(),
    u: targetUser,
    state: nextState,
    balance,
    note,
    by: req.user,
    at: Date.now()
  };
  await db('LPUSH', 'verify_logs:all', JSON.stringify(entry));

  res.json({
    success: true,
    username: targetUser,
    unlocked: nextState === 'verified',
    needsVerify: nextState === 'pending',
    balance,
    log: entry
  });
}));

app.get('/api/admin/verify-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'verify_logs:all', 0, 29);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const mode = String(req.body.mode || 'adjust').trim().toLowerCase();
  const amount = exactNum(req.body.amount);
  const note = String(req.body.note || '').trim().slice(0, 120);

  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
  }
  if (!Number.isFinite(amount) || Math.abs(amount) > 1000000) {
    return res.status(400).json({ success: false, message: 'จำนวนเงินไม่ถูกต้อง' });
  }

  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: `ไม่พบบัญชีผู้ใช้ "${targetUser}" ในระบบ` });
  }

  await db('SADD', 'users:all', targetUser).catch(() => {});
  const currentBal = exactNum(await db('GET', 'bal:' + targetUser));
  let nextBal = currentBal;
  let delta = 0;

  if (mode === 'set') {
    if (amount < 0) return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือต้องไม่ติดลบ' });
    await db('SET', 'bal:' + targetUser, String(amount));
    nextBal = exactNum(await db('GET', 'bal:' + targetUser));
    delta = exactNum(nextBal - currentBal);
  } else {
    if (amount === 0) return res.status(400).json({ success: false, message: 'กรุณาระบุจำนวนเงินที่ไม่ใช่ 0' });
    if (amount < 0) {
      const deductRes = await atomicDeductIfSufficient(targetUser, Math.abs(amount));
      nextBal = deductRes.balance;
      delta = exactNum(nextBal - currentBal);
    } else {
      nextBal = await atomicAddBalance(targetUser, amount);
      delta = exactNum(nextBal - currentBal);
    }
  }

  const logEntry = {
    id: crypto.randomUUID(),
    u: targetUser,
    mode: mode === 'set' ? 'set' : 'adjust',
    delta,
    balance: nextBal,
    note,
    by: req.user,
    at: Date.now()
  };
  await db('LPUSH', 'bal_logs:all', JSON.stringify(logEntry));
  res.json({ success: true, username: targetUser, balance: nextBal, log: logEntry });
}));

app.get('/api/admin/balance-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'bal_logs:all', 0, 29);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.get('*', (req, res) => res.sendFile(path.join(__dirname, '../public/index.html')));
module.exports = app;
if (require.main === module) app.listen(E.PORT || 3000);