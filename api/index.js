const express = require('express');
const crypto = require('crypto');
const axios = require('axios');
const path = require('path');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.static(path.join(__dirname, 'public')));

const SUPPLIER_URL = (process.env.SUPPLIER_API_URL || '').replace(/\/+$/, '');
const SUPPLIER_TOKEN = (process.env.SUPPLIER_API_TOKEN || '').trim();
const TMN_WORKER_URL = (process.env.TMN_WORKER_URL || 'https://tmn-redeem.sxnporcaex.workers.dev').replace(/\/+$/, '');

const KV_URL = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
const KV_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';

const SECRET = process.env.SECRET || '';
const ADMIN = String(process.env.ADMIN_USER || 'admin').toLowerCase().trim();
const ADMIN_INIT_PW = String(process.env.ADMIN_PASSWORD || '');
const DEFAULT_MIN_TOPUP = Number(process.env.MIN_TOPUP_AMOUNT ?? 1);
const MAX_API_KEYS_PER_USER = 5;

const P_PRODUCTS = process.env.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = process.env.SUPPLIER_ORDER_PATH || '/order';

const PRODUCT_CACHE_TTL_MS = 10000;
let productCache = { items: null, expiresAt: 0 };

const supplier = axios.create({
  baseURL: SUPPLIER_URL,
  timeout: 15000,
  headers: {
    Authorization: `Bearer ${SUPPLIER_TOKEN}`,
    'x-api-key': SUPPLIER_TOKEN,
    Accept: 'application/json',
    'Content-Type': 'application/json'
  }
});

const memStore = new Map();
const memSets = new Map();
const memLists = new Map();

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

function parseIpList(raw) {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : String(raw).split(/[\s,;]+/);
  const out = [];
  for (const x of items) {
    const ip = String(x || '').trim();
    if (!ip) continue;
    if (/^[0-9a-fA-F:.]{3,45}$/.test(ip) && !out.includes(ip)) {
      out.push(ip);
    }
  }
  return out;
}

function getClientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const xri = String(req.headers['x-real-ip'] || '').trim();
  const raw = xff || xri || String(req.socket?.remoteAddress || '');
  return raw.replace(/^::ffff:/i, '').trim();
}

function memCmd(args) {
  const cmd = String(args[0] || '').toUpperCase();
  if (cmd === 'GET') return memStore.get(args[1]) ?? null;
  if (cmd === 'SET') {
    memStore.set(args[1], String(args[2]));
    return 'OK';
  }
  if (cmd === 'SETNX') {
    if (memStore.has(args[1])) return 0;
    memStore.set(args[1], String(args[2]));
    return 1;
  }
  if (cmd === 'DEL') {
    let count = 0;
    for (const k of args.slice(1)) {
      if (memStore.delete(k)) count++;
      memSets.delete(k);
      memLists.delete(k);
    }
    return count;
  }
  if (cmd === 'INCR') {
    const next = (Number(memStore.get(args[1]) || 0) + 1);
    memStore.set(args[1], String(next));
    return next;
  }
  if (cmd === 'EXPIRE') return 1;
  if (cmd === 'MGET') return args.slice(1).map(k => memStore.get(k) ?? null);
  if (cmd === 'LPUSH') {
    const arr = memLists.get(args[1]) || [];
    for (const val of args.slice(2)) arr.unshift(String(val));
    memLists.set(args[1], arr);
    return arr.length;
  }
  if (cmd === 'LRANGE') {
    const arr = memLists.get(args[1]) || [];
    const start = Math.max(0, Number(args[2] || 0));
    const stop = Number(args[3] ?? -1);
    return stop < 0 ? arr.slice(start) : arr.slice(start, stop + 1);
  }
  if (cmd === 'SADD') {
    const set = memSets.get(args[1]) || new Set();
    for (const val of args.slice(2)) set.add(String(val));
    memSets.set(args[1], set);
    return set.size;
  }
  if (cmd === 'SREM') {
    const set = memSets.get(args[1]);
    if (!set) return 0;
    let removed = 0;
    for (const val of args.slice(2)) {
      if (set.delete(String(val))) removed++;
    }
    return removed;
  }
  if (cmd === 'SMEMBERS') {
    const set = memSets.get(args[1]);
    return set ? [...set] : [];
  }
  return null;
}

async function db(...args) {
  if (!KV_URL || !KV_TOKEN) return memCmd(args);
  const r = await fetch(KV_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${KV_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(args)
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || 'KV error');
  return j.result;
}

const cleanUser = u => String(u || '').toLowerCase().trim();
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const verifyPw = (pw, salt, hash) => {
  if (!pw || !salt || !hash) return false;
  const a = Buffer.from(hashPw(pw, salt), 'hex');
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const sign = payload => {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return data + '.' + crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
};

const verify = token => {
  if (!SECRET || !token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const exp = crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(exp);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const p = JSON.parse(Buffer.from(data, 'base64url').toString());
  return p.exp > Date.now() ? p : null;
};

const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดภายในระบบ กรุณาลองใหม่อีกครั้ง' });
});

async function getStoreSettings() {
  let raw = null;
  try {
    raw = await db('GET', 'store:settings');
  } catch {}
  let saved = {};
  if (raw) {
    try {
      saved = JSON.parse(raw);
    } catch {}
  }

  const rawMin = Number(saved.minTopup);
  const envMin = Number(DEFAULT_MIN_TOPUP);
  const minTopup = Number.isFinite(rawMin) && rawMin >= 0
    ? exactNum(rawMin)
    : (Number.isFinite(envMin) && envMin >= 0 ? exactNum(envMin) : 1);

  const normalMarginType =
    saved.resellerMarginType === 'percent' || saved.normalMarginType === 'percent' || saved.shopMarginType === 'percent'
      ? 'percent'
      : 'amount';
  const normalMargin = exactNum(saved.resellerMargin ?? saved.normalMargin ?? saved.shopMargin ?? 0);

  const vipMarginType = saved.vipMarginType === 'percent' ? 'percent' : 'amount';
  const vipMargin = exactNum(saved.vipMargin ?? 0);

  const disabledProductIds = Array.isArray(saved.disabledProductIds)
    ? saved.disabledProductIds.map(String)
    : [];

  const slip2goApiUrl = String(saved.slip2goApiUrl || process.env.SLIP2GO_API_URL || 'https://connect.slip2go.com')
    .trim()
    .replace(/\/+$/, '');
  const slip2goSecretKey = String(saved.slip2goSecretKey || process.env.SLIP2GO_SECRET_KEY || '').trim();

  const bankName = String(saved.bankName ?? process.env.BANK_NAME ?? '').trim();
  const bankAccount = String(saved.bankAccount ?? process.env.BANK_ACCOUNT ?? '').trim();
  const accountName = String(saved.accountName ?? process.env.ACCOUNT_NAME ?? '').trim();
  const truemoneyPhone = String(saved.truemoneyPhone ?? process.env.TRUEMONEY_PHONE ?? '').trim();

  const adminNote = String(saved.adminNote ?? '').trim();
  const announcement = String(saved.announcement ?? '').trim();

  return {
    slip2goApiUrl,
    slip2goSecretKey,
    hasSlip2goSecret: Boolean(slip2goSecretKey),
    slipEnabled: Boolean(slip2goSecretKey),
    bankName,
    bankAccount,
    accountName,
    truemoneyPhone,
    adminNote,
    announcement,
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
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

async function getUserTier(u) {
  if (!u) return 'normal';
  const raw = await db('GET', 'tier:' + u).catch(() => null);
  return String(raw || '').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
}

async function getUserAccess(u, minTopupOverride = null) {
  const minTopup = minTopupOverride !== null ? exactNum(minTopupOverride) : (await getStoreSettings()).minTopup;
  const bal = exactNum(await db('GET', 'bal:' + u));
  const tier = await getUserTier(u);

  if (ADMIN && u === ADMIN) {
    return { balance: bal, tier, unlocked: true, needsVerify: false, minTopup };
  }

  let st = await db('GET', 'reg_verify:' + u);
  if (st === 'pending' && bal >= minTopup) {
    await db('SET', 'reg_verify:' + u, 'verified');
    st = 'verified';
  }
  const needsVerify = st === 'pending';
  return { balance: bal, tier, unlocked: !needsVerify, needsVerify, minTopup };
}

const auth = async (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  const p = verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  if (!p) return res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
  const u = cleanUser(p.u);
  if (!u || !(await db('GET', 'user:' + u))) {
    return res.status(401).json({ success: false, needAuth: true, message: 'ไม่พบบัญชีผู้ใช้งานนี้ในระบบ' });
  }
  req.user = u;
  next();
};

const admin = (req, res, next) =>
  ADMIN && req.user === ADMIN
    ? next()
    : res.status(403).json({ success: false, message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });

const requireShopAccess = async (req, res, next) => {
  const cfg = await getStoreSettings();
  const access = await getUserAccess(req.user, cfg.minTopup);
  req.tier = access.tier;
  if (!access.unlocked) {
    return res.status(403).json({
      success: false,
      needTopup: true,
      needsVerify: access.needsVerify,
      minTopup: access.minTopup,
      balance: access.balance,
      message: `บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนเข้าใช้งานหน้าสั่งซื้อ`
    });
  }
  next();
};

app.post('/api/login', h(async (req, res) => {
  const u = cleanUser(req.body?.username);
  const pw = String(req.body?.password || '');
  if (!SECRET) return res.status(500).json({ success: false, message: 'ระบบยังไม่ได้ตั้งค่า SECRET ใน Environment Variables' });
  if (!/^[a-z0-9_]{3,24}$/.test(u) || !pw) {
    return res.status(400).json({ success: false, message: 'รูปแบบชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }

  let raw = await db('GET', 'user:' + u);
  if (!raw && ADMIN && u === ADMIN && ADMIN_INIT_PW) {
    const salt = crypto.randomBytes(16).toString('hex');
    const created = JSON.stringify({ salt, hash: hashPw(ADMIN_INIT_PW, salt) });
    await db('SETNX', 'user:' + u, created);
    await db('SADD', 'users:all', u).catch(() => {});
    raw = await db('GET', 'user:' + u);
  }

  if (!raw) return res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  const user = JSON.parse(raw);

  const matched =
    verifyPw(pw, user.salt, user.hash) ||
    verifyPw(pw.trim(), user.salt, user.hash);

  if (!matched) {
    return res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }

  await db('SADD', 'users:all', u).catch(() => {});
  res.json({ success: true, token: sign({ u, exp: Date.now() + 7 * 864e5 }) });
}));

app.post('/api/change-password', auth, h(async (req, res) => {
  const u = req.user;
  const currentPassword = String(req.body.currentPassword || '');
  const newPassword = String(req.body.newPassword || '');
  const confirmPassword = String(req.body.confirmPassword || '');

  if (!currentPassword) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านเดิม' });
  }
  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ต้องมีความยาว 6 ถึง 128 ตัวอักษร' });
  }
  if (confirmPassword && newPassword !== confirmPassword) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่และการยืนยันรหัสผ่านไม่ตรงกัน' });
  }

  const raw = await db('GET', 'user:' + u);
  if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้งานนี้ในระบบ' });
  const parsed = JSON.parse(raw);
  if (!verifyPw(currentPassword, parsed.salt, parsed.hash)) {
    return res.status(401).json({ success: false, message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  await db('SET', 'user:' + u, JSON.stringify({ salt, hash: hashPw(newPassword, salt) }));
  res.json({ success: true, message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว' });
}));

app.get('/api/me', auth, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const access = await getUserAccess(req.user, cfg.minTopup);
  res.json({
    success: true,
    username: req.user,
    balance: access.balance,
    tier: access.tier,
    admin: Boolean(ADMIN && req.user === ADMIN),
    unlocked: access.unlocked,
    needsVerify: access.needsVerify,
    minTopup: access.minTopup,
    slipEnabled: cfg.slipEnabled,
    bankName: cfg.bankName,
    bankAccount: cfg.bankAccount,
    accountName: cfg.accountName,
    truemoneyPhone: cfg.truemoneyPhone,
    announcement: cfg.announcement,
    payInfo: cfg.adminNote || 'กรุณาโอนเงินเข้าบัญชีที่ระบุไว้เท่านั้น และอัปโหลดสลิปที่มี QR Code ชัดเจน ระบบจะตรวจสอบและเติมเงินให้อัตโนมัติ'
  });
}));

function calcPriceWithMargin(baseCost, marginType, marginVal) {
  const cost = Math.max(0, exactNum(baseCost));
  const val = exactNum(marginVal);
  if (marginType === 'percent') {
    return Math.max(0, exactNum(cost * (1 + val / 100)));
  }
  return Math.max(0, exactNum(cost + val));
}

function buildProductSummary(id, name, rawItem, pkgList, isDisabled) {
  const prices = pkgList.map(pk => exactNum(pk.price));
  const minPrice = prices.length ? Math.min(...prices) : exactNum(rawItem.price || 0);
  const totalStock = isDisabled ? 0 : exactNum(pkgList.reduce((s, pk) => s + exactNum(pk.stock || 0), 0));

  return {
    id: String(id),
    name,
    description: rawItem.description || rawItem.detail || rawItem.subtitle || '',
    image: rawItem.image || rawItem.thumbnail || rawItem.cover || rawItem.img || '',
    badge: rawItem.badge || rawItem.tag || (rawItem.popular || rawItem.is_popular ? 'ยอดนิยม' : ''),
    category: rawItem.category || rawItem.platform || 'ทั่วไป',
    popular: Boolean(rawItem.popular || rawItem.is_popular || rawItem.featured),
    disabled: Boolean(isDisabled),
    startPrice: minPrice,
    stock: totalStock,
    packages: pkgList
  };
}

function normalizeSupplierList(payload) {
  if (!payload) return [];
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload.data)) return payload.data;
  if (Array.isArray(payload.products)) return payload.products;
  if (Array.isArray(payload.items)) return payload.items;
  if (Array.isArray(payload.data?.products)) return payload.data.products;
  if (Array.isArray(payload.data?.items)) return payload.data.items;
  if (payload.data && typeof payload.data === 'object') {
    const vals = Object.values(payload.data).filter(v => v && typeof v === 'object' && (v.name || v.title || v.id || v.price !== undefined));
    if (vals.length) return vals;
  }
  return [];
}

async function fetchSupplierProductsRaw() {
  const baseHasV1 = /\/api\/v\d+$/i.test(SUPPLIER_URL);
  const candidates = baseHasV1
    ? [P_PRODUCTS, '/products', '/items']
    : [P_PRODUCTS, '/products', '/api/v1/products', '/apiv1/products'];

  const tried = new Set();
  let lastErr = null;

  for (const p of candidates) {
    const cleanPath = String(p || '').trim();
    if (!cleanPath || tried.has(cleanPath)) continue;
    tried.add(cleanPath);

    try {
      const r = await supplier.get(cleanPath, { validateStatus: () => true });
      if (r.status >= 200 && r.status < 300) {
        const list = normalizeSupplierList(r.data);
        if (list.length > 0) {
          return { list, usedPath: cleanPath };
        }
      } else {
        lastErr = new Error(`supplier(${cleanPath}) status ${r.status}`);
      }
    } catch (e) {
      lastErr = e;
    }
  }

  if (lastErr) throw lastErr;
  return { list: [], usedPath: P_PRODUCTS };
}

async function getRawSupplierGrouped(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && productCache.items && productCache.expiresAt > now) {
    return productCache.items;
  }
  if (!SUPPLIER_URL || !SUPPLIER_TOKEN) {
    return [];
  }

  const { list: rawList } = await fetchSupplierProductsRaw();

  const groupedMap = new Map();
  const groupOrder = [];

  rawList.forEach((i, idx) => {
    const rawId = i.id ?? i.product_id ?? i.code ?? `prod-${idx}`;
    const rawName = String(i.name || i.title || i.product_name || `สินค้า #${idx + 1}`).trim();
    const pkgMatch = rawName.match(/^(.+?)\s*[\(\[【]([^)\]】]+)[\)\]】]\s*$/);
    const explicitGroup = i.group_id ?? i.group ?? i.parent_id ?? null;
    const baseName = explicitGroup ? rawName : (pkgMatch ? pkgMatch[1].trim() : rawName);
    const pkgLabel = pkgMatch ? pkgMatch[2].trim() : null;
    const groupKey = explicitGroup ? String(explicitGroup) : baseName.toLowerCase();

    const baseStock = exactNum(i.stock ?? i.qty ?? i.quantity ?? i.remaining ?? 99);
    const rawCost = exactNum(i.price ?? i.cost ?? i.reseller_price ?? i.amount ?? 0);

    const rawPkgs = Array.isArray(i.packages) && i.packages.length
      ? i.packages
      : (Array.isArray(i.variants) && i.variants.length ? i.variants : null);

    const pkgs = rawPkgs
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

  const baseHasV1 = /\/api\/v\d+$/i.test(SUPPLIER_URL);
  const candidates = baseHasV1
    ? [P_ORDER, '/order']
    : [P_ORDER, '/order', '/api/v1/order', '/apiv1/order'];
  const tried = new Set();
  let lastErrMsg = 'order failed';

  for (const p of candidates) {
    const cleanPath = String(p || '').trim();
    if (!cleanPath || tried.has(cleanPath)) continue;
    tried.add(cleanPath);

    const res = await supplier.post(cleanPath, payload, { validateStatus: () => true });
    const body = res.data || {};
    const isHttpOk = res.status >= 200 && res.status < 300;
    const isExplicitFail =
      body.success === false ||
      String(body.status || '').toLowerCase() === 'error' ||
      String(body.status || '').toLowerCase() === 'failed';

    if (isHttpOk && !isExplicitFail) {
      return body;
    }

    lastErrMsg = body.message || body.error || `HTTP ${res.status}`;
    if (res.status !== 404 && res.status !== 405) {
      throw new Error(`supplier(${res.status}): ${lastErrMsg}`);
    }
  }

  throw new Error(`supplier: ${lastErrMsg}`);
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
    const currentBal = exactNum(await db('GET', 'bal:' + u));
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

    const nextBal = exactNum(Math.max(0, currentBal - totalPrice));
    await db('SET', 'bal:' + u, String(nextBal));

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
        balance: nextBal,
        keys: finalKeys
      }
    };
  } finally {
    await db('DEL', lockKey).catch(() => {});
  }
}

app.get('/api/products', auth, requireShopAccess, h(async (req, res) => {
  if (!SUPPLIER_URL || !SUPPLIER_TOKEN) {
    return res.json({
      success: true,
      tier: req.tier,
      products: [],
      warning: 'ยังไม่ได้ตั้งค่า SUPPLIER_API_URL หรือ SUPPLIER_API_TOKEN ใน Environment Variables'
    });
  }
  try {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const list = await getProducts(forceRefresh, null, req.tier);
    if (!list.length) {
      return res.json({
        success: true,
        tier: req.tier,
        products: [],
        warning: 'เชื่อมต่อซัพพลายเออร์ได้ แต่ไม่พบรายการสินค้า (ตรวจสอบ path หรือ Token อีกครั้ง)'
      });
    }
    res.json({ success: true, tier: req.tier, products: list });
  } catch (e) {
    console.error('supplier error:', e.message);
    res.json({ success: true, tier: req.tier, products: [], warning: `เชื่อมต่อซัพพลายเออร์ไม่สำเร็จ: ${e.message}` });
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
  const expectedAcc = String(cfg.bankAccount || cfg.truemoneyPhone || '').replace(/[^\d]/g, '');
  const expectedName = String(cfg.accountName || '').trim().toLowerCase();
  if (!expectedAcc && !expectedName) return { ok: true };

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

  if (expectedAcc && recvAccRaw) {
    const tailMatch =
      recvAccRaw.endsWith(expectedAcc.slice(-4)) ||
      expectedAcc.endsWith(recvAccRaw.slice(-4)) ||
      recvAccRaw === expectedAcc;
    if (!tailMatch) {
      return { ok: false, reason: 'เลขที่บัญชีผู้รับบนสลิปไม่ตรงกับบัญชีของระบบ' };
    }
  }
  if (expectedName && recvName && !recvName.includes(expectedName) && !expectedName.includes(recvName)) {
    return { ok: false, reason: 'ชื่อบัญชีผู้รับบนสลิปไม่ตรงกับบัญชีที่ตั้งค่าไว้' };
  }
  return { ok: true };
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

  const rawImage = String(req.body.imageBase64 || '').trim();
  const rawQrText = String(req.body.qrText || '').trim();
  if (!rawImage && !rawQrText) {
    return res.status(400).json({ success: false, message: 'กรุณาเลือกรูปสลิป หรือกรอกข้อมูล QR ของสลิป' });
  }

  const n = await db('INCR', 'rl:slip:' + u);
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
      const codeStr = String(slipRespData.code ?? slipRespData.status ?? '').toUpperCase();
      const isSuccess =
        slipRespData.success === true ||
        codeStr === '200000' ||
        codeStr === 'SUCCESS' ||
        codeStr === 'OK' ||
        Boolean(slipRespData.data?.amount ?? slipRespData.amount);

      if (resp.status >= 400 || !isSuccess) {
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
    const usedRef = await db('GET', 'slip_ref:' + refId);
    if (usedRef) {
      return res.status(409).json({ success: false, message: 'หมายเลขอ้างอิงสลิปนี้ถูกใช้งานไปแล้ว' });
    }

    const currentBal = exactNum(await db('GET', 'bal:' + u));
    const balance = exactNum(currentBal + amount);
    await db('SET', 'bal:' + u, String(balance));
    await db('SET', 'slip_hash:' + fingerprint, JSON.stringify({ u, amount, refId, at: Date.now() }));
    await db('SET', 'slip_ref:' + refId, JSON.stringify({ u, amount, at: Date.now() }));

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

function parseAngpaoInput(rawInput) {
  const s = String(rawInput || '').trim();
  const vMatch = s.match(/[?&]v=([A-Za-z0-9_-]{4,160})/i);
  if (vMatch && vMatch[1]) {
    return { voucherCode: vMatch[1], voucherUrl: s };
  }
  const codeOnly = s.replace(/^.*\/redeem\/?/i, '').split(/[?&#]/)[0].trim();
  if (/^[A-Za-z0-9_-]{4,160}$/.test(codeOnly)) {
    return {
      voucherCode: codeOnly,
      voucherUrl: /^https?:\/\//i.test(s) ? s : `https://gift.truemoney.com/campaign/?v=${codeOnly}`
    };
  }
  return null;
}

app.post('/api/topup/angpao', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  const rawVoucher = String(req.body.voucherUrl || req.body.voucher || req.body.url || req.body.code || '').trim();
  const parsedVoucher = parseAngpaoInput(rawVoucher);
  if (!parsedVoucher) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกลิงก์หรือรหัสซองอั่งเปา TrueMoney ให้ถูกต้อง' });
  }

  const n = await db('INCR', 'rl:angpao:' + u);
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

    let workerData = null;
    try {
      const resp = await axios.post(
        TMN_WORKER_URL,
        {
          voucher_url: parsedVoucher.voucherUrl,
          voucher_code: parsedVoucher.voucherCode,
          voucher: parsedVoucher.voucherUrl,
          code: parsedVoucher.voucherCode
        },
        {
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          timeout: 15000,
          validateStatus: () => true
        }
      );
      workerData = resp.data || {};
      const isOk =
        resp.status >= 200 &&
        resp.status < 300 &&
        workerData.success !== false &&
        String(workerData.status || '').toLowerCase() !== 'error' &&
        String(workerData.status || '').toLowerCase() !== 'failed';

      if (!isOk) {
        const msg = workerData.message || workerData.error || 'รับซองอั่งเปาไม่สำเร็จ กรุณาตรวจสอบลิงก์และลองใหม่อีกครั้ง';
        return res.status(400).json({ success: false, message: msg });
      }
    } catch (e) {
      console.error('tmn worker error:', e.message);
      return res.status(502).json({ success: false, message: 'เชื่อมต่อระบบรับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
    }

    const rawAmt =
      workerData.amount ??
      workerData.data?.amount ??
      workerData.data?.my_ticket?.amount_baht ??
      workerData.amount_baht ??
      0;
    const amount = exactNum(rawAmt);
    if (!(amount > 0 && amount <= 1000000)) {
      return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องจากซองอั่งเปา' });
    }
    if (amount < minTopup) {
      return res.status(400).json({
        success: false,
        message: `ยอดซองอั่งเปา ${formatMoney(amount)} บาท น้อยกว่ายอดเติมขั้นต่ำ ${formatMoney(minTopup)} บาท`
      });
    }

    const currentBal = exactNum(await db('GET', 'bal:' + u));
    const balance = exactNum(currentBal + amount);
    await db('SET', 'bal:' + u, String(balance));
    await db('SET', voucherKey, JSON.stringify({ u, amount, at: Date.now() }));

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
  if (!verifyPw(password, parsedUser.salt, parsedUser.hash)) {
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
  const ok = await db('SETNX', 'user:' + u, JSON.stringify({ salt, hash: hashPw(pw, salt) }));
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

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: {
      slip2goApiUrl: cfg.slip2goApiUrl,
      hasSlip2goSecret: cfg.hasSlip2goSecret,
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
  let grouped = [];
  try {
    grouped = await getRawSupplierGrouped(forceRefresh);
  } catch (e) {
    console.error('admin products fetch error:', e.message);
    grouped = [];
  }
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
  const rawAmount = exactNum(req.body.amount);

  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
  }
  const exists = await db('GET', 'user:' + targetUser);
  if (!exists) {
    return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
  }
  if (!Number.isFinite(rawAmount) || Math.abs(rawAmount) > 1000000) {
    return res.status(400).json({ success: false, message: 'จำนวนเงินต้องไม่เกิน 1,000,000 บาท' });
  }

  const current = exactNum(await db('GET', 'bal:' + targetUser));
  let newBalance = 0;
  let delta = 0;

  if (mode === 'set') {
    if (rawAmount < 0) {
      return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือต้องไม่ติดลบ' });
    }
    delta = exactNum(rawAmount - current);
    newBalance = rawAmount;
    await db('SET', 'bal:' + targetUser, String(newBalance));
  } else {
    if (rawAmount === 0) {
      return res.status(400).json({ success: false, message: 'กรุณาระบุจำนวนเงินที่ต้องการเพิ่มหรือลด' });
    }
    delta = rawAmount;
    newBalance = exactNum(current + delta);
    if (newBalance < 0) {
      return res.status(400).json({ success: false, message: 'ไม่สามารถหักยอดเงินเกินยอดคงเหลือของบัญชีนี้ได้' });
    }
    await db('SET', 'bal:' + targetUser, String(newBalance));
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

  const balance = exactNum(await db('GET', 'bal:' + targetUser));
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
      const bal = exactNum(await db('GET', 'bal:' + u));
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
    totalBalance: exactNum(balances.reduce((sum, x) => sum + exactNum(x.balance), 0)),
    orders: allOrders
  });
}));

if (require.main === module) {
  app.listen(process.env.PORT || 3000, () => console.log('running on port', process.env.PORT || 3000));
}
module.exports = app;
