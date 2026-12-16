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

function cleanUser(v) {
  return String(v || '').toLowerCase().trim();
}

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

function calcPriceWithMargin(costPrice, type = 'amount', value = 0) {
  const cost = Math.max(0, exactNum(costPrice));
  const val = exactNum(value);
  if (type === 'percent') {
    return Math.max(0, exactNum(cost * (1 + val / 100)));
  }
  return Math.max(0, exactNum(cost + val));
}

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

async function getBalanceAtomic(u) {
  const clean = cleanUser(u);
  const raw = await db('GET', 'bal:' + clean);
  return exactNum(raw);
}

async function addBalanceAtomic(u, delta) {
  const clean = cleanUser(u);
  const d = exactNum(delta);
  if (d === 0) return getBalanceAtomic(clean);
  const res = await db('INCRBYFLOAT', 'bal:' + clean, String(d));
  return exactNum(res);
}

async function deductBalanceAtomic(u, amount) {
  const clean = cleanUser(u);
  const amt = exactNum(amount);
  if (!(amt > 0)) {
    return { ok: true, balance: await getBalanceAtomic(clean) };
  }
  const lockKey = 'ballock:' + clean;
  for (let attempt = 0; attempt < 10; attempt++) {
    const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 10);
    if (acquired) {
      try {
        const cur = await getBalanceAtomic(clean);
        if (cur < amt) {
          return { ok: false, balance: cur };
        }
        const after = exactNum(await db('INCRBYFLOAT', 'bal:' + clean, String(-amt)));
        if (after < 0) {
          await db('INCRBYFLOAT', 'bal:' + clean, String(amt)).catch(() => {});
          return { ok: false, balance: await getBalanceAtomic(clean) };
        }
        return { ok: true, balance: after };
      } finally {
        await db('DEL', lockKey).catch(() => {});
      }
    }
    await new Promise(r => setTimeout(r, 40));
  }
  throw new Error('balance lock timeout');
}

async function setBalanceAtomic(u, targetAmount) {
  const clean = cleanUser(u);
  const nextVal = Math.max(0, exactNum(targetAmount));
  const lockKey = 'ballock:' + clean;
  for (let attempt = 0; attempt < 10; attempt++) {
    const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 10);
    if (acquired) {
      try {
        const cur = await getBalanceAtomic(clean);
        const diff = exactNum(nextVal - cur);
        if (diff !== 0) {
          await db('INCRBYFLOAT', 'bal:' + clean, String(diff));
        }
        return await getBalanceAtomic(clean);
      } finally {
        await db('DEL', lockKey).catch(() => {});
      }
    }
    await new Promise(r => setTimeout(r, 40));
  }
  throw new Error('balance set lock timeout');
}

const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = (u, pwVer = 0) => {
  const p = Buffer.from(JSON.stringify({ u, v: Number(pwVer) || 0, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
};

async function getUserPwVersion(u) {
  const raw = await db('GET', 'user:' + cleanUser(u));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return Number(parsed.pwVersion || 0);
  } catch {
    return 0;
  }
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
    const clean = cleanUser(d.u);
    const currentVer = await getUserPwVersion(clean);
    if (currentVer === null || (Number(d.v) || 0) !== currentVer) throw 0;
    req.user = clean;
    next();
  } catch {
    res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  }
};

const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN
    ? next()
    : res.status(403).json({ success: false, message: 'บัญชีนี้ไม่มีสิทธิ์เข้าถึงส่วนผู้ดูแลระบบ' });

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

  const slip2goApiUrl = String(saved.slip2goApiUrl ?? envSlipUrl ?? 'https://connect.slip2go.com').trim().replace(/\/+$/, '');
  const slip2goSecretKey = String(saved.slip2goSecretKey ?? envSlipSecret ?? '').trim();
  const bankName = String(saved.bankName ?? '').trim().slice(0, 100);
  const bankAccount = String(saved.bankAccount ?? '').trim().slice(0, 80);
  const accountName = String(saved.accountName ?? '').trim().slice(0, 120);
  const truemoneyPhone = String(saved.truemoneyPhone ?? E.TRUEMONEY_PHONE ?? '').trim().slice(0, 20);
  const adminNote = String(saved.adminNote ?? envAdminNote ?? '').trim().slice(0, 500);

  const rawMin = Number(saved.minTopup);
  const minTopup = Number.isFinite(rawMin) && rawMin >= 0 && rawMin <= 100000 ? exactNum(rawMin) : DEFAULT_MIN_TOPUP;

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
  const hasReceiverConfig = Boolean(bankAccount.replace(/[^\d]/g, '') || accountName);

  return {
    slip2goApiUrl,
    slip2goSecretKey,
    hasSlip2goSecret: Boolean(slip2goSecretKey),
    hasReceiverConfig,
    bankName,
    bankAccount,
    accountName,
    truemoneyPhone,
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
    slipEnabled: Boolean(slip2goSecretKey && hasReceiverConfig),
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

async function getUserAccess(u, minTopupOverride) {
  const clean = cleanUser(u);
  const minTopup = Number.isFinite(Number(minTopupOverride))
    ? exactNum(minTopupOverride)
    : (await getStoreSettings()).minTopup;
  const balance = await getBalanceAtomic(clean);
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
    minTopup: cfg.minTopup
  });
}));

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const ip = getClientIp(req) || 'unknown';
  const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });

  if (!u || !pw) return bad();

  const rlKey = `rl:login:${ip}:${u}`;
  const attempts = Number(await db('INCR', rlKey));
  if (attempts === 1) await db('EXPIRE', rlKey, 300);
  if (attempts > 10) {
    return res.status(429).json({ success: false, message: 'พยายามเข้าสู่ระบบบ่อยเกินกำหนด กรุณารอ 5 นาทีแล้วลองใหม่' });
  }

  const raw = await db('GET', 'user:' + u);
  if (!raw) return bad();

  const parsed = JSON.parse(raw);
  const ok = await verifyPwAsync(pw, parsed.salt, parsed.hash);
  if (!ok) return bad();

  await db('DEL', rlKey).catch(() => {});
  await db('SADD', 'users:all', u).catch(() => {});
  const pwVersion = Number(parsed.pwVersion || 0);
  const access = await getUserAccess(u);
  res.json({ success: true, token: makeToken(u, pwVersion), ...access });
}));

app.post('/api/change-password', auth, h(async (req, res) => {
  const u = req.user;
  const currentPw = String(req.body.currentPassword || '');
  const newPw = String(req.body.newPassword || '');
  const confirmPw = String(req.body.confirmPassword ?? newPw);

  const n = Number(await db('INCR', 'rl:pw:' + u));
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
  const validCurrent = await verifyPwAsync(currentPw, parsed.salt, parsed.hash);
  if (!validCurrent) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
  }

  const nextSalt = crypto.randomBytes(16).toString('hex');
  const nextHash = await hashPwAsync(newPw, nextSalt);
  const nextVersion = Number(parsed.pwVersion || 0) + 1;
  await db('SET', 'user:' + u, JSON.stringify({
    salt: nextSalt,
    hash: nextHash,
    pwVersion: nextVersion
  }));

  res.json({
    success: true,
    token: makeToken(u, nextVersion),
    message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว และยกเลิกเซสชันเก่าทั้งหมดแล้ว'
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
    slipEnabled: cfg.slipEnabled,
    bankName: cfg.bankName,
    bankAccount: cfg.bankAccount,
    accountName: cfg.accountName,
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
  const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 120);
  if (!acquired) {
    return { status: 429, body: { success: false, message: 'กำลังดำเนินการสั่งซื้อ กรุณารอสักครู่' } };
  }

  let chargedAmount = 0;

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

    const chargeRes = await deductBalanceAtomic(u, totalPrice);
    if (!chargeRes.ok) {
      return { status: 402, body: { success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอ กรุณาเติมเงินก่อนทำรายการ' } };
    }
    chargedAmount = totalPrice;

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
        console.error('supplier order failed:', e.message);
        break;
      }
    }

    const deliveredCount = Math.min(qty, keys.length);

    if (deliveredCount < qty) {
      const actualCostToKeep = exactNum(unitPrice * deliveredCount);
      const refundAmount = exactNum(chargedAmount - actualCostToKeep);
      let refundedBal = await getBalanceAtomic(u);

      if (refundAmount > 0) {
        refundedBal = await addBalanceAtomic(u, refundAmount);
        chargedAmount = 0;
      }

      if (deliveredCount > 0) {
        const deliveredKeys = keys.slice(0, deliveredCount);
        const tierTag = tier === 'vip' ? 'VIP' : 'ปกติ';
        const partialOrder = {
          id: crypto.randomUUID(),
          user: u,
          tier,
          source: sourceLabel === 'API' ? 'API' : 'WEB',
          name: `${p.name} (${pkg.label}) [${tierTag}${sourceLabel ? ` · ${sourceLabel}` : ''}${apiKeyMeta?.name ? `: ${apiKeyMeta.name}` : ''}]`,
          qty: deliveredCount,
          price: actualCostToKeep,
          refunded: refundAmount,
          key: deliveredKeys.join('\n'),
          keys: deliveredKeys,
          partial: true,
          at: Date.now()
        };
        await db('LPUSH', 'orders:' + u, JSON.stringify(partialOrder)).catch(() => {});
        await db('LPUSH', 'orders:all', JSON.stringify(partialOrder)).catch(() => {});
        await db('LPUSH', 'partial_orders:all', JSON.stringify({
          user: u,
          product: p.name,
          pkg: pkg.label,
          requestedQty: qty,
          deliveredQty: deliveredCount,
          refundedAmount: refundAmount,
          receivedKeys: deliveredKeys,
          error: supplierErr?.message || 'incomplete keys',
          at: Date.now()
        })).catch(() => {});

        return {
          status: 207,
          body: {
            success: true,
            partial: true,
            order: partialOrder,
            order_id: partialOrder.id,
            product: p.name,
            package: pkg.label,
            quantity: deliveredCount,
            requested_quantity: qty,
            price: actualCostToKeep,
            refunded: refundAmount,
            balance: refundedBal,
            keys: deliveredKeys,
            message: `ได้รับคีย์ ${deliveredCount}/${qty} รายการ และคืนเงินส่วนที่ไม่ได้รับ ฿${formatMoney(refundAmount)} เข้าบัญชีแล้ว`
          }
        };
      }

      return {
        status: 502,
        body: {
          success: false,
          refunded: refundAmount,
          balance: refundedBal,
          message: 'ซื้อสินค้าไม่สำเร็จเนื่องจากระบบซัพพลายเออร์ขัดข้อง ระบบคืนเงินเต็มจำนวนให้แล้ว'
        }
      };
    }

    chargedAmount = 0;
    const finalBal = await getBalanceAtomic(u);
    const finalKeys = keys.slice(0, qty);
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
          return { ...itemPkg, stock: Math.max(0, exactNum(itemPkg.stock || 0) - qty) };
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
        balance: finalBal,
        keys: finalKeys
      }
    };
  } catch (err) {
    if (chargedAmount > 0) {
      await addBalanceAtomic(u, chargedAmount).catch(() => {});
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
  const raw =
    dataObj.amount ??
    dataObj.transferAmount ??
    dataObj.data?.amount ??
    dataObj.data?.transferAmount ??
    0;
  return exactNum(raw);
}

function extractSlip2GoRefId(dataObj, fallbackHash) {
  const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const ref =
    d?.transRef ||
    d?.transactionId ||
    d?.refId ||
    d?.slipId ||
    dataObj?.transRef ||
    dataObj?.refId ||
    '';
  if (String(ref).trim()) return String(ref).trim();
  return 'slip_' + crypto.createHash('sha256').update(String(fallbackHash)).digest('hex').slice(0, 24);
}

function matchReceiverConfig(dataObj, cfg) {
  const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
  const expectedAcc = String(cfg.bankAccount || '').replace(/[^\d]/g, '');
  const expectedName = String(cfg.accountName || '').trim().toLowerCase();

  if (!expectedAcc && !expectedName) {
    return { ok: false, reason: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับเงินในระบบ กรุณาติดต่อผู้ดูแลระบบ' };
  }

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

  if (!recvAccRaw && !recvName) {
    return { ok: false, reason: 'ไม่สามารถอ่านข้อมูลบัญชีผู้รับบนสลิปได้' };
  }

  if (expectedAcc) {
    if (!recvAccRaw) {
      return { ok: false, reason: 'ไม่พบเลขที่บัญชีผู้รับบนสลิป' };
    }
    const tailMatch =
      (expectedAcc.length >= 4 && recvAccRaw.endsWith(expectedAcc.slice(-4))) ||
      (recvAccRaw.length >= 4 && expectedAcc.endsWith(recvAccRaw.slice(-4))) ||
      recvAccRaw === expectedAcc;
    if (!tailMatch) {
      return { ok: false, reason: 'เลขที่บัญชีผู้รับบนสลิปไม่ตรงกับบัญชีของระบบ' };
    }
  }

  if (expectedName) {
    if (!recvName) {
      return { ok: false, reason: 'ไม่พบชื่อบัญชีผู้รับบนสลิป' };
    }
    if (!recvName.includes(expectedName) && !expectedName.includes(recvName)) {
      return { ok: false, reason: 'ชื่อบัญชีผู้รับบนสลิปไม่ตรงกับบัญชีที่ตั้งค่าไว้' };
    }
  }

  return { ok: true };
}

function isSlip2GoSuccessResponse(httpStatus, slipRespData) {
  if (httpStatus < 200 || httpStatus >= 300 || !slipRespData || typeof slipRespData !== 'object') {
    return false;
  }
  if (slipRespData.success === false) return false;
  const codeStr = String(slipRespData.code ?? slipRespData.status ?? '').toUpperCase();
  if (['ERROR', 'FAILED', 'FAIL', 'INVALID', '400', '401', '403', '404', '500'].includes(codeStr)) {
    return false;
  }
  return (
    slipRespData.success === true ||
    codeStr === '200000' ||
    codeStr === '200' ||
    codeStr === 'SUCCESS' ||
    codeStr === 'OK'
  );
}

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  if (!cfg.slip2goSecretKey) {
    return res.status(400).json({
      success: false,
      message: 'ยังไม่ได้ตั้งค่า Slip2Go Secret Key ในเมนูผู้ดูแลระบบ'
    });
  }
  if (!cfg.hasReceiverConfig) {
    return res.status(400).json({
      success: false,
      message: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับเงินในระบบ กรุณาติดต่อผู้ดูแลระบบ'
    });
  }

  const rawImage = String(req.body.imageBase64 || '').trim();
  const rawQrText = String(req.body.qrText || '').trim();
  if (!rawImage && !rawQrText) {
    return res.status(400).json({ success: false, message: 'กรุณาเลือกรูปสลิป หรือกรอกข้อมูล QR ของสลิป' });
  }

  const n = Number(await db('INCR', 'rl:slip:' + u));
  if (n === 1) await db('EXPIRE', 'rl:slip:' + u, 60);
  if (n > 8) {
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
      slipRespData = resp.data || {};
      if (!isSlip2GoSuccessResponse(resp.status, slipRespData)) {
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

    const refId = extractSlip2GoRefId(slipRespData, fingerprint);
    const refClaimKey = 'slip_ref:' + refId;
    const hashClaimKey = 'slip_hash:' + fingerprint;

    const claimedRef = await db('SET', refClaimKey, JSON.stringify({ u, amount, at: Date.now() }), 'NX');
    if (!claimedRef) {
      return res.status(409).json({ success: false, message: 'หมายเลขอ้างอิงสลิปนี้ถูกใช้งานไปแล้ว' });
    }

    const claimedHash = await db('SET', hashClaimKey, JSON.stringify({ u, amount, refId, at: Date.now() }), 'NX');
    if (!claimedHash) {
      await db('DEL', refClaimKey).catch(() => {});
      return res.status(409).json({ success: false, message: 'สลิปนี้ถูกใช้งานไปแล้ว' });
    }

    const balance = await addBalanceAtomic(u, amount);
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

function isWorkerSuccessResponse(httpStatus, workerData) {
  if (httpStatus < 200 || httpStatus >= 300 || !workerData || typeof workerData !== 'object') {
    return false;
  }
  if (workerData.success !== true) return false;
  const codeUpper = String(workerData.code ?? workerData.statusCode ?? '').toUpperCase();
  const statusLower = String(workerData.status || '').toLowerCase();
  if (['error', 'failed', 'fail', 'invalid'].includes(statusLower)) return false;
  if (['TARGET_ME_NOT_FOUND', 'VOUCHER_NOT_FOUND', 'ERROR', 'FAILED'].includes(codeUpper)) return false;
  return true;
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

  const n = Number(await db('INCR', 'rl:angpao:' + u));
  if (n === 1) await db('EXPIRE', 'rl:angpao:' + u, 60);
  if (n > 8) {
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
      workerData = resp.data && typeof resp.data === 'object' ? resp.data : { message: String(resp.data || '') };

      if (!isWorkerSuccessResponse(resp.status, workerData)) {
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

    const claimed = await db('SET', voucherKey, JSON.stringify({ u, amount, at: Date.now() }), 'NX');
    if (!claimed) {
      return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
    }

    const balance = await addBalanceAtomic(u, amount);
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
        message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนใช้งาน API`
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
  const okPw = await verifyPwAsync(password, parsedUser.salt, parsedUser.hash);
  if (!okPw) {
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
  const hash = await hashPwAsync(pw, salt);
  const ok = await db('SET', 'user:' + u, JSON.stringify({ salt, hash, pwVersion: 0 }), 'NX');
  if (!ok) {
    return res.status(409).json({ success: false, message: `ชื่อผู้ใช้ "${u}" มีอยู่ในระบบแล้ว` });
  }

  await db('SADD', 'users:all', u).catch(() => {});
  await db('SET', 'tier:' + u, tier);
  await setBalanceAtomic(u, initBal);
  await db('SET', 'reg_verify:' + u, unlocked ? 'verified' : 'pending');

  res.json({
    success: true,
    username: u,
    tier,
    balance: initBal,
    unlocked
  });
}));

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: {
      slip2goApiUrl: cfg.slip2goApiUrl,
      hasSlip2goSecret: cfg.hasSlip2goSecret,
      hasReceiverConfig: cfg.hasReceiverConfig,
      bankName: cfg.bankName,
      bankAccount: cfg.bankAccount,
      accountName: cfg.accountName,
      truemoneyPhone: cfg.truemoneyPhone,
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
      slipEnabled: cfg.slipEnabled,
      updatedAt: cfg.updatedAt,
      updatedBy: cfg.updatedBy
    }
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const currentCfg = await getStoreSettings();

  const rawSlipUrl = req.body.slip2goApiUrl !== undefined
    ? String(req.body.slip2goApiUrl || '').trim().replace(/\/+$/, '').slice(0, 300)
    : currentCfg.slip2goApiUrl;

  const incomingSecret = String(req.body.slip2goSecretKey ?? '').trim().slice(0, 300);
  const rawSlipSecret = incomingSecret ? incomingSecret : currentCfg.slip2goSecretKey;

  const bankName = req.body.bankName !== undefined
    ? String(req.body.bankName || '').trim().slice(0, 100)
    : currentCfg.bankName;
  const bankAccount = req.body.bankAccount !== undefined
    ? String(req.body.bankAccount || '').trim().slice(0, 80)
    : currentCfg.bankAccount;
  const accountName = req.body.accountName !== undefined
    ? String(req.body.accountName || '').trim().slice(0, 120)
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
  const marginNums = [normalMargin, vipMargin];
  if (marginNums.some(n => !Number.isFinite(n) || n < -90 || n > 100000)) {
    return res.status(400).json({ success: false, message: 'ค่าบวกกำไรต้องอยู่ในช่วงที่เหมาะสม' });
  }

  const nextCfg = {
    slip2goApiUrl: rawSlipUrl || 'https://connect.slip2go.com',
    slip2goSecretKey: rawSlipSecret,
    bankName,
    bankAccount,
    accountName,
    truemoneyPhone,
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
      slip2goApiUrl: current.slip2goApiUrl,
      hasSlip2goSecret: current.hasSlip2goSecret,
      hasReceiverConfig: current.hasReceiverConfig,
      bankName: current.bankName,
      bankAccount: current.bankAccount,
      accountName: current.accountName,
      truemoneyPhone: current.truemoneyPhone,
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
      slipEnabled: current.slipEnabled,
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
    await db('DEL', 'apikey:' + k).catch(() => {});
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
    const bal = await getBalanceAtomic(u).catch(() => 0);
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

  const balance = await getBalanceAtomic(targetUser);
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
  const currentBal = await getBalanceAtomic(targetUser);
  let nextBal = currentBal;

  if (mode === 'set') {
    if (amount < 0) return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือต้องไม่ติดลบ' });
    nextBal = await setBalanceAtomic(targetUser, amount);
  } else {
    if (amount === 0) return res.status(400).json({ success: false, message: 'กรุณาระบุจำนวนเงินที่ไม่ใช่ 0' });
    if (amount < 0) {
      const deductRes = await deductBalanceAtomic(targetUser, Math.abs(amount));
      if (!deductRes.ok) {
        return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอสำหรับการหักยอด' });
      }
      nextBal = deductRes.balance;
    } else {
      nextBal = await addBalanceAtomic(targetUser, amount);
    }
  }

  const logEntry = {
    id: crypto.randomUUID(),
    u: targetUser,
    mode: mode === 'set' ? 'set' : 'adjust',
    delta: exactNum(nextBal - currentBal),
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