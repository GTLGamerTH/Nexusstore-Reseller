const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '4.5mb' }));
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
const DEFAULT_MIN_TOPUP = Number(E.MIN_TOPUP) || 10;
const SLIP_VERIFY_FEE = 0.5;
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

function buildSupplierHeaders(sup) {
  const token = String(sup?.token || '').trim();
  const mode = String(sup?.authMode || 'bearer').toLowerCase();
  const headers = {
    'User-Agent': 'Mozilla/5.0 (compatible; NexusStore/2.7)',
    Accept: 'application/json'
  };
  if (!token) return headers;
  if (mode === 'custom' && sup?.authHeader) {
    headers[String(sup.authHeader).trim()] = token;
  } else if (mode === 'x-api-key') {
    headers['X-API-Key'] = token;
  } else if (mode === 'x-api-token') {
    headers['X-API-Token'] = token;
  } else {
    headers.Authorization = `Bearer ${token}`;
    headers['X-API-Key'] = token;
  }
  return headers;
}

function createSupplierClient(sup) {
  const baseURL = String(sup?.baseUrl || '').trim().replace(/\/+$/, '');
  return axios.create({
    baseURL,
    headers: buildSupplierHeaders(sup),
    timeout: 15000
  });
}

function resolveSupplierUrl(sup, targetPathOrUrl, fallbackPath) {
  const raw = String(targetPathOrUrl || fallbackPath || '').trim();
  if (/^https?:\/\//i.test(raw)) return raw;
  const base = String(sup?.baseUrl || '').trim().replace(/\/+$/, '');
  const p = raw.startsWith('/') ? raw : '/' + raw;
  return base ? base + p : p;
}

const h = fn => (req, res) =>
  fn(req, res).catch(e => {
    console.error('server error:', e.message);
    res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
  });

function exactNum(v) {
  if (typeof v === 'string') {
    const cleaned = v.replace(/[^0-9.-]+/g, '');
    const n = Number(cleaned);
    if (!Number.isFinite(n)) return 0;
    return Math.round(n * 1e6) / 1e6;
  }
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.round(n * 1e6) / 1e6;
}

function parseOptionalPrice(v) {
  if (v === '' || v === null || v === undefined) return null;
  if (typeof v === 'string' && v.trim() === '') return null;
  const cleaned = typeof v === 'string' ? v.replace(/[^0-9.-]+/g, '') : v;
  const n = Number(cleaned);
  if (!Number.isFinite(n)) return null;
  return Math.max(0, Math.round(n * 1e6) / 1e6);
}

function pickFirstNumber(obj, keys = []) {
  if (!obj || typeof obj !== 'object') return null;
  for (const k of keys) {
    if (obj[k] === undefined || obj[k] === null || obj[k] === '') continue;
    const val = parseOptionalPrice(obj[k]);
    if (val !== null) return val;
  }
  return null;
}

function extractArrayFromPayload(payload) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') return [];
  const candidates = [
    payload.data,
    payload.products,
    payload.items,
    payload.list,
    payload.result,
    payload.data?.data,
    payload.data?.products,
    payload.data?.items,
    payload.data?.list,
    payload.result?.data,
    payload.result?.items
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
  }
  return [];
}

function extractBalanceFromPayload(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const objs = [
    payload,
    payload.data,
    payload.user,
    payload.member,
    payload.account,
    payload.wallet,
    payload.data?.data,
    payload.data?.user,
    payload.data?.member,
    payload.data?.account,
    payload.data?.wallet
  ].filter(o => o && typeof o === 'object');

  const keys = [
    'balance',
    'credit',
    'credits',
    'amount',
    'money',
    'wallet',
    'wallet_balance',
    'remain',
    'remaining',
    'balance_thb',
    'point',
    'points'
  ];

  for (const obj of objs) {
    const found = pickFirstNumber(obj, keys);
    if (found !== null) return found;
  }
  return null;
}

function formatMoney(v) {
  const n = exactNum(v);
  if (Number.isInteger(n)) return n.toLocaleString('en-US');
  return n.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 4 });
}

function cleanUser(v) {
  return String(v || '').toLowerCase().trim();
}

function normalizeIp(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const first = s.split(',')[0].trim();
  return first.replace(/^::ffff:/i, '').trim();
}

function getClientIp(req) {
  const vercelForwarded = normalizeIp(req.headers['x-vercel-forwarded-for']);
  if (vercelForwarded) return vercelForwarded;

  const vercelRealIp = normalizeIp(req.headers['x-real-ip']);
  if (vercelRealIp) return vercelRealIp;

  const xff = normalizeIp(req.headers['x-forwarded-for']);
  if (xff) return xff;

  return normalizeIp(req.socket?.remoteAddress || '');
}

function parseIpList(raw) {
  return String(raw || '')
    .split(/[\s,;\n]+/)
    .map(s => normalizeIp(s))
    .filter(Boolean);
}

function hashApiKey(rawKey) {
  if (!SECRET) {
    throw new Error('missing SECRET for API key hashing');
  }
  return crypto
    .createHmac('sha256', SECRET)
    .update(String(rawKey || '').trim())
    .digest('hex');
}

function maskApiKeyValue(k) {
  const s = String(k || '').trim();
  if (!s) return 'nxs_••••••••';
  if (s.length <= 12) return s.slice(0, 4) + '••••';
  return s.slice(0, 8) + '••••••••' + s.slice(-4);
}

async function checkRateLimit(bucketKey, maxHits, windowSec = 60) {
  const n = await db('INCR', bucketKey);
  if (n === 1) await db('EXPIRE', bucketKey, windowSec);
  return { count: Number(n) || 1, limited: (Number(n) || 1) > maxHits };
}

function calcPriceWithMargin(costPrice, type = 'amount', value = 0) {
  const cost = Math.max(0, exactNum(costPrice));
  const val = exactNum(value);
  if (type === 'percent') {
    return Math.max(0, exactNum(cost * (1 + val / 100)));
  }
  return Math.max(0, exactNum(cost + val));
}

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

const DEFAULT_BANK_NAME = 'ธนาคารเกียรตินาคินภัทร';
const DEFAULT_BANK_ACCOUNT = '2810783018';
const DEFAULT_ACCOUNT_NAME = 'กฤษณะ แก้วกันรัตน์';
const DEFAULT_PAY_INFO = 'เติมขั้นต่ำ 10 บาทเท่านั้น กรุณานำสลิปมาใส่ภายใน 60 นาทีหลังจากโอนเงิน';

function normalizeSuppliers(rawSuppliers) {
  if (!Array.isArray(rawSuppliers)) return [];
  return rawSuppliers
    .map((s, idx) => ({
      id: String(s?.id || `SUP_${idx + 1}`).trim().slice(0, 60),
      name: String(s?.name || `ซัพพลายเออร์ ${idx + 1}`).trim().slice(0, 80),
      baseUrl: String(s?.baseUrl || '').trim().replace(/\/+$/, '').slice(0, 300),
      token: String(s?.token || '').trim().slice(0, 400),
      authMode: ['bearer', 'x-api-key', 'x-api-token', 'custom'].includes(String(s?.authMode || '').toLowerCase())
        ? String(s.authMode).toLowerCase()
        : 'bearer',
      authHeader: String(s?.authHeader || 'X-API-Token').trim().slice(0, 60),
      currency: String(s?.currency || 'THB').trim().toUpperCase().slice(0, 10),
      exchangeRate: exactNum(s?.exchangeRate || 1) > 0 ? exactNum(s.exchangeRate) : 1,
      balanceDivisor: exactNum(s?.balanceDivisor || 1) > 0 ? exactNum(s.balanceDivisor) : 1,
      productsPath: String(s?.productsPath || P_PRODUCTS).trim() || P_PRODUCTS,
      balancePath: String(s?.balancePath || '/me').trim() || '/me',
      orderPath: String(s?.orderPath || P_ORDER).trim() || P_ORDER,
      enabled: s?.enabled !== false
    }))
    .filter(s => s.baseUrl)
    .slice(0, 20);
}

function normalizeProductOverrides(rawOverrides) {
  if (!rawOverrides || typeof rawOverrides !== 'object') return {};
  const out = {};
  for (const [key, val] of Object.entries(rawOverrides)) {
    const k = String(key || '').trim();
    if (!k || !val || typeof val !== 'object') continue;
    const normalPrice = parseOptionalPrice(val.normalPrice);
    const vipPrice = parseOptionalPrice(val.vipPrice);
    out[k] = {
      name: String(val.name || '').trim().slice(0, 140),
      category: String(val.category || '').trim().slice(0, 80),
      image: String(val.image || '').trim().slice(0, 500),
      normalPrice,
      vipPrice,
      packages: val.packages && typeof val.packages === 'object' ? val.packages : undefined
    };
  }
  return out;
}

async function getStoreSettings() {
  const envSlipUrl = (E.SLIP2GO_API_URL || 'https://connect.slip2go.com').trim();
  const envSlipSecret = (E.SLIP2GO_SECRET || E.SLIP2GO_SECRET_KEY || '').trim();
  const envAdminNote = (E.PAY_INFO || DEFAULT_PAY_INFO).trim();

  let saved = {};
  try {
    const raw = await db('GET', 'store:settings');
    if (raw) saved = JSON.parse(raw);
  } catch {}

  const slip2goApiUrl = String(envSlipUrl || saved.slip2goApiUrl || 'https://connect.slip2go.com').trim().replace(/\/+$/, '');
  const slip2goSecretKey = String(envSlipSecret || saved.slip2goSecretKey || '').trim();
  const bankName = String(saved.bankName || DEFAULT_BANK_NAME).trim().slice(0, 100);
  const bankAccount = String(saved.bankAccount || DEFAULT_BANK_ACCOUNT).trim().slice(0, 80);
  const accountName = String(saved.accountName || DEFAULT_ACCOUNT_NAME).trim().slice(0, 120);
  const adminNote = String(saved.adminNote || envAdminNote || DEFAULT_PAY_INFO).trim().slice(0, 500);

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
  const suppliers = normalizeSuppliers(saved.suppliers);
  const productOverrides = normalizeProductOverrides(saved.productOverrides);

  return {
    slip2goApiUrl,
    slip2goSecretKey,
    hasSlip2goSecret: Boolean(slip2goSecretKey),
    bankName,
    bankAccount,
    accountName,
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
    suppliers,
    productOverrides,
    slipEnabled: Boolean(slip2goSecretKey),
    updatedAt: saved.updatedAt || null,
    updatedBy: saved.updatedBy || null
  };
}

function getActiveSuppliers(cfg) {
  const enabled = (cfg.suppliers || []).filter(s => s.enabled !== false && s.baseUrl && s.token);
  if (enabled.length) return enabled;
  if ((E.SUPPLIER_API_URL || '').trim() && TOKEN) {
    return [{
      id: 'ENV_DEFAULT',
      name: 'ซัพพลายเออร์หลัก (ENV)',
      baseUrl: String(E.SUPPLIER_API_URL || '').trim().replace(/\/+$/, ''),
      token: TOKEN,
      authMode: 'bearer',
      authHeader: 'Authorization',
      currency: 'THB',
      exchangeRate: 1,
      balanceDivisor: 1,
      productsPath: P_PRODUCTS,
      balancePath: '/me',
      orderPath: P_ORDER,
      enabled: true
    }];
  }
  return [];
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
    minTopup: cfg.minTopup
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
    supplierId: meta.supplierId || '',
    supplierName: meta.supplierName || '',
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

function isProductListedForSale(ov, pkgList) {
  if (!ov || typeof ov !== 'object') return false;
  const hasProductPrice =
    (typeof ov.normalPrice === 'number' && Number.isFinite(ov.normalPrice)) ||
    (typeof ov.vipPrice === 'number' && Number.isFinite(ov.vipPrice));
  const hasPkgPrice = Array.isArray(pkgList) && pkgList.some(pk =>
    (typeof pk.customNormalPrice === 'number' && Number.isFinite(pk.customNormalPrice)) ||
    (typeof pk.customVipPrice === 'number' && Number.isFinite(pk.customVipPrice))
  );
  return hasProductPrice || hasPkgPrice;
}

function evaluatePriceReview(listedForSale, pkgs, minProfit = 1, minMarginPct = 0) {
  if (!listedForSale) {
    return { needsReview: false, reasons: [], belowCost: false };
  }
  const minProf = Number.isFinite(Number(minProfit)) ? Number(minProfit) : 1;
  const minPct = Number.isFinite(Number(minMarginPct)) ? Number(minMarginPct) : 0;
  const reasons = new Set();
  let belowCost = false;

  for (const pk of pkgs || []) {
    const cost = exactNum(pk.costPrice ?? 0);
    const sell = exactNum(pk.normalPrice ?? 0);
    const diff = exactNum(sell - cost);
    if (sell < cost) {
      belowCost = true;
      reasons.add('ต่ำกว่าทุน');
    }
    if (diff < minProf) {
      reasons.add(`กำไร < ${formatMoney(minProf)}฿`);
    }
    if (minPct > 0 && cost > 0 && (diff / cost) * 100 < minPct) {
      reasons.add(`กำไร < ${formatMoney(minPct)}%`);
    }
  }

  return {
    needsReview: reasons.size > 0,
    reasons: [...reasons],
    belowCost
  };
}

async function fetchSupplierProductsWithFallback(sup) {
  const client = createSupplierClient(sup);
  const primaryUrl = resolveSupplierUrl(sup, sup.productsPath, P_PRODUCTS);
  const r = await client.get(primaryUrl, {
    timeout: 6000,
    validateStatus: () => true
  });
  if (r.status < 200 || r.status >= 300) {
    throw new Error(`HTTP ${r.status} (${primaryUrl})`);
  }
  const list = extractArrayFromPayload(r.data);
  return { list, url: primaryUrl, status: r.status };
}

async function fetchSupplierBalanceWithFallback(sup) {
  const client = createSupplierClient(sup);
  const primaryUrl = resolveSupplierUrl(sup, sup.balancePath, '/me');
  const fallbackPaths = [primaryUrl, '/me', '/balance', '/user', '/profile', '/api/balance', '/api/me'];
  const tried = new Set();
  const div = exactNum(sup.balanceDivisor || 1) > 0 ? exactNum(sup.balanceDivisor) : 1;

  for (const rawPath of fallbackPaths) {
    const url = resolveSupplierUrl(sup, rawPath, '/me');
    if (!url || tried.has(url)) continue;
    tried.add(url);
    try {
      const r = await client.get(url, { timeout: 6000, validateStatus: () => true });
      if (r.status >= 200 && r.status < 300) {
        const rawBal = extractBalanceFromPayload(r.data);
        if (rawBal !== null) {
          return { balance: exactNum(rawBal / div), url, status: r.status };
        }
      }
    } catch {}
  }
  return { balance: null, url: primaryUrl, status: null };
}

async function getRawSupplierGrouped(forceRefresh = false, cfgOverride = null) {
  const now = Date.now();
  if (!forceRefresh && Array.isArray(productCache.items) && productCache.expiresAt > now) {
    return productCache.items;
  }

  const cfg = cfgOverride || (await getStoreSettings());
  const activeSuppliers = getActiveSuppliers(cfg);
  const groupedMap = new Map();
  const groupOrder = [];

  const fetchedResults = await Promise.all(
    activeSuppliers.map(async sup => {
      try {
        const res = await fetchSupplierProductsWithFallback(sup);
        return { sup, raw: res.list };
      } catch (e) {
        console.error(`supplier(${sup.id}) products error:`, e.message);
        return { sup, raw: [] };
      }
    })
  );

  for (const { sup, raw } of fetchedResults) {
    const rate = exactNum(sup.exchangeRate || 1) > 0 ? exactNum(sup.exchangeRate) : 1;

    raw.forEach((i, idx) => {
      if (!i || typeof i !== 'object') return;
      const rawId = i.id ?? i.product_id ?? i.uuid ?? idx;
      const scopedId = activeSuppliers.length > 1 ? `${sup.id}:${rawId}` : String(rawId);
      const rawName = String(i.name || i.title || i.product_name || 'สินค้าไม่มีชื่อ').trim();
      const { baseName, pkgLabel } = splitDurationFromName(rawName);
      const baseStock = exactNum(i.stock ?? i.quantity ?? i.qty ?? i.available ?? 99);
      const rawCostNum = pickFirstNumber(i, [
        'cost_price',
        'costPrice',
        'cost',
        'price',
        'min_price',
        'unit_price',
        'reseller_price',
        'agent_price',
        'base_price'
      ]);
      const rawCost = exactNum((rawCostNum ?? 0) * rate);
      const explicitGroup = i.group_id ?? i.parent_id ?? null;
      const groupKey = explicitGroup
        ? `grp:${sup.id}:${explicitGroup}`
        : `name:${sup.id}:${baseName.toLowerCase()}`;

      const rawPkgs = i.packages || i.variants || i.options || i.plans || i.durations || i.tiers || i.skus;
      const pkgs = Array.isArray(rawPkgs) && rawPkgs.length
        ? rawPkgs.map((pkg, pIdx) => {
            const pkgCostNum = pickFirstNumber(pkg, [
              'cost_price',
              'costPrice',
              'cost',
              'price',
              'unit_price',
              'reseller_price',
              'agent_price',
              'base_price'
            ]);
            return {
              id: activeSuppliers.length > 1 ? `${sup.id}:${pkg.id ?? pkg.code ?? `${rawId}-pkg-${pIdx}`}` : (pkg.id ?? pkg.code ?? `${rawId}-pkg-${pIdx}`),
              rawId: pkg.id ?? null,
              rawCode: pkg.code ?? null,
              supplierId: sup.id,
              supplierName: sup.name,
              label: pkg.name || pkg.label || pkg.duration || pkg.title || `แพ็กเกจ ${pIdx + 1}`,
              stock: exactNum(pkg.stock ?? pkg.qty ?? pkg.quantity ?? baseStock ?? 99),
              costPrice: exactNum((pkgCostNum ?? rawCostNum ?? 0) * rate)
            };
          })
        : [{
            id: scopedId,
            rawId: i.id ?? null,
            rawCode: i.code ?? null,
            supplierId: sup.id,
            supplierName: sup.name,
            label: i.package_label || i.duration || pkgLabel || 'มาตรฐาน',
            stock: baseStock,
            costPrice: rawCost
          }];

      if (!groupedMap.has(groupKey)) {
        groupedMap.set(groupKey, {
          id: explicitGroup ? (activeSuppliers.length > 1 ? `${sup.id}:${explicitGroup}` : explicitGroup) : scopedId,
          rawProductId: explicitGroup || rawId,
          supplierId: sup.id,
          supplierName: sup.name,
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
  }

  const list = groupOrder.map(key => groupedMap.get(key));
  if (list.length || !Array.isArray(productCache.items)) {
    productCache = {
      items: list,
      expiresAt: now + PRODUCT_CACHE_TTL_MS
    };
  }
  return list;
}

async function getProducts(forceRefresh = false, cfgOverride = null, tier = 'normal', includeDisabled = false) {
  const cfg = cfgOverride || (await getStoreSettings());
  const grouped = await getRawSupplierGrouped(forceRefresh, cfg);
  const disabledSet = new Set((cfg.disabledProductIds || []).map(x => String(x).trim()));
  const overrides = cfg.productOverrides || {};

  const mapped = grouped.map(g => {
    const idKey = String(g.id).trim();
    const ov = overrides[idKey] || {};
    const isDisabled = disabledSet.has(idKey);
    const displayName = ov.name || g.name;
    const displayCategory = ov.category || g.category || 'ทั่วไป';
    const displayImage = ov.image || g.image || '';
    const pkgOverrides = ov.packages && typeof ov.packages === 'object' ? ov.packages : {};

    const pkgList = g.rawPackages.map(pk => {
      const pkOv = pkgOverrides[String(pk.id)] || {};
      const customNormalPrice = parseOptionalPrice(pkOv.normalPrice);
      const customVipPrice = parseOptionalPrice(pkOv.vipPrice);
      const cost = exactNum(pk.costPrice || 0);
      const normalPrice = customNormalPrice !== null
        ? customNormalPrice
        : (typeof ov.normalPrice === 'number' && Number.isFinite(ov.normalPrice)
          ? ov.normalPrice
          : calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin));
      const vipPrice = customVipPrice !== null
        ? customVipPrice
        : (typeof ov.vipPrice === 'number' && Number.isFinite(ov.vipPrice)
          ? ov.vipPrice
          : calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin));
      const activePrice = tier === 'vip' ? vipPrice : normalPrice;
      return {
        id: pk.id,
        rawId: pk.rawId,
        rawCode: pk.rawCode,
        supplierId: pk.supplierId || g.supplierId,
        supplierName: pk.supplierName || g.supplierName,
        label: pkOv.label || pk.label,
        stock: isDisabled ? 0 : exactNum(pk.stock ?? 0),
        costPrice: cost,
        normalPrice,
        vipPrice,
        customNormalPrice,
        customVipPrice,
        tierPrice: activePrice,
        price: activePrice
      };
    });

    const isListedForSale = isProductListedForSale(ov, pkgList);
    const effectiveDisabled = isDisabled || !isListedForSale;

    return {
      ...buildProductSummary(g.id, displayName, { ...g, category: displayCategory, image: displayImage }, pkgList, effectiveDisabled),
      listedForSale: isListedForSale
    };
  });

  return includeDisabled ? mapped : mapped.filter(p => !p.disabled);
}

function extractKeysFromOrderResponse(payload) {
  if (!payload || typeof payload !== 'object') return [];
  const d = payload?.data && typeof payload.data === 'object' ? payload.data : payload;
  const ord = d?.order && typeof d.order === 'object' ? d.order : null;
  const sources = [ord, d, payload].filter(Boolean);

  for (const src of sources) {
    if (Array.isArray(src.keys) && src.keys.length) {
      return src.keys
        .map(x => (typeof x === 'object' ? (x.key || x.code || x.value || JSON.stringify(x)) : String(x)))
        .filter(Boolean);
    }
    if (Array.isArray(src.items) && src.items.length) {
      return src.items
        .map(x => (typeof x === 'object' ? (x.key || x.code || x.serial || '') : String(x)))
        .filter(Boolean);
    }
  }

  for (const src of sources) {
    const single = src.key || src.code || src.serial || src.license || src.token || src.account;
    if (single) return [String(single)];
  }
  return [];
}

function formatSupplierErrorDetail(body) {
  if (body === null || body === undefined) return 'empty response';
  if (typeof body === 'string') return body.slice(0, 300);
  if (typeof body !== 'object') return String(body);
  const parts = [];
  if (body.message !== undefined) {
    parts.push(typeof body.message === 'string' ? body.message : JSON.stringify(body.message));
  }
  if (body.error !== undefined && body.error !== body.message) {
    parts.push(typeof body.error === 'string' ? body.error : JSON.stringify(body.error));
  }
  if (body.errors !== undefined) {
    parts.push(typeof body.errors === 'string' ? body.errors : JSON.stringify(body.errors));
  }
  if (!parts.length) {
    try {
      parts.push(JSON.stringify(body).slice(0, 300));
    } catch {
      parts.push('unserializable error object');
    }
  }
  return parts.join(' | ').slice(0, 350);
}

async function callSupplierOrder(product, pkg, quantity, cfg) {
  const pkgIdValue = pkg.rawId ?? pkg.id;
  const rawProdId = String(product.id).includes(':') ? String(product.id).split(':').slice(1).join(':') : product.id;
  const makeRef = () => `nxs_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const orderRef = makeRef();

  const basePayload = {
    ref: orderRef,
    variant_id: pkgIdValue,
    package_id: pkgIdValue,
    product_id: rawProdId,
    package_label: pkg.label,
    quantity
  };
  if (pkg.rawCode) basePayload.package_code = pkg.rawCode;

  const targetSup = (cfg?.suppliers || []).find(s => s.id === (pkg.supplierId || product.supplierId) && s.enabled !== false);
  const client = targetSup ? createSupplierClient(targetSup) : supplier;
  const orderUrl = targetSup ? resolveSupplierUrl(targetSup, targetSup.orderPath, P_ORDER) : P_ORDER;

  const payloads = [
    basePayload,
    {
      ...basePayload,
      ref: makeRef(),
      id: pkgIdValue,
      item_id: pkgIdValue,
      amount: quantity
    }
  ];

  let lastErr = null;
  for (let i = 0; i < payloads.length; i++) {
    const payload = payloads[i];
    const res = await client.post(orderUrl, payload, { validateStatus: () => true });
    const body = res.data || {};
    const isHttpOk = res.status >= 200 && res.status < 300;
    const isExplicitFail =
      body.ok === false ||
      body.success === false ||
      String(body.status || '').toLowerCase() === 'error' ||
      String(body.status || '').toLowerCase() === 'failed' ||
      String(body.data?.order?.status || '').toLowerCase() === 'failed';

    if (isHttpOk && !isExplicitFail) {
      let keys = extractKeysFromOrderResponse(body);
      const ordStatus = String(body?.data?.order?.status || '').toLowerCase();
      const activeRef = body?.data?.order?.ref || payload.ref;

      if (!keys.length && (ordStatus === 'pending' || ordStatus === 'review') && activeRef) {
        const baseOrderUrl = orderUrl.replace(/\/orders\/?$/i, '/orders');
        for (let attempt = 0; attempt < 3; attempt++) {
          await new Promise(r => setTimeout(r, 1500));
          const checkRes = await client.get(`${baseOrderUrl}/${encodeURIComponent(activeRef)}`, {
            validateStatus: () => true
          }).catch(() => null);
          if (checkRes && checkRes.status >= 200 && checkRes.status < 300) {
            const checkBody = checkRes.data || {};
            keys = extractKeysFromOrderResponse(checkBody);
            const nextStatus = String(checkBody?.data?.order?.status || '').toLowerCase();
            if (keys.length || nextStatus === 'failed') {
              if (nextStatus === 'failed') {
                throw new Error(`supplier order failed: ${formatSupplierErrorDetail(checkBody?.error || checkBody)}`);
              }
              return checkBody;
            }
          }
        }
      }
      return body;
    }

    const errMsg = formatSupplierErrorDetail(body.error || body);
    lastErr = new Error(`supplier(${res.status}): ${errMsg}`);
    if (res.status !== 400 && res.status !== 422) {
      throw lastErr;
    }
  }
  throw lastErr;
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
    const rawProds = await getProducts(false, cfg, tier, true);
    const p = rawProds.find(x =>
      String(x.id) === String(productId) ||
      (Array.isArray(x.packages) && x.packages.some(pk => String(pk.id) === String(productId)))
    );
    if (!p) return { status: 404, body: { success: false, message: 'ไม่พบรายการสินค้าที่เลือก' } };
    if (p.disabled || p.listedForSale === false) {
      return { status: 400, body: { success: false, message: 'สินค้ารายการนี้ปิดขายชั่วคราว' } };
    }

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
        const orderBody = await callSupplierOrder(p, pkg, 1, cfg);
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
    res.json({ success: true, tier: req.tier, products: await getProducts(forceRefresh, null, req.tier, false) });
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

function getSlipData(payload) {
  if (!payload || typeof payload !== 'object') return {};
  return payload.data && typeof payload.data === 'object' ? payload.data : payload;
}

function getSlipAmount(payload) {
  const d = getSlipData(payload);
  const raw = d.amount ?? d.transferAmount ?? payload.amount ?? payload.transferAmount;
  const n = Number(String(raw ?? '').replace(/,/g, '').trim());
  return Number.isFinite(n) && n > 0 ? exactNum(n) : 0;
}

function getSlipRef(payload) {
  const d = getSlipData(payload);
  return String(
    d.transRef || d.transactionId || d.refId || d.slipId || d.rqUid ||
    payload.transRef || payload.refId || ''
  ).trim();
}

function parseBase64Image(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  let mime = 'image/jpeg';
  let body = s;
  const m = s.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/s);
  if (m) {
    mime = m[1].toLowerCase();
    body = m[2];
  } else if (s.includes(',')) {
    body = s.split(',')[1];
  }
  const cleaned = body.replace(/\s+/g, '');
  if (!cleaned || cleaned.length < 32 || cleaned.length > 5_500_000) return null;
  if (!/^[A-Za-z0-9+/=]+$/.test(cleaned)) return null;
  const buf = Buffer.from(cleaned, 'base64');
  if (!buf.length || buf.length > 4_000_000) return null;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) mime = 'image/png';
  else if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) mime = 'image/jpeg';
  else if (buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46) mime = 'image/webp';
  const ext = mime.includes('png') ? 'png' : (mime.includes('webp') ? 'webp' : 'jpg');
  return { buf, mime, ext, cleaned };
}

function buildMultipartFileBody(fieldName, filename, mime, buf, extraFields = {}) {
  const boundary = '----SlipBoundary' + crypto.randomBytes(12).toString('hex');
  const chunks = [];

  for (const [k, v] of Object.entries(extraFields)) {
    if (v === undefined || v === null || v === '') continue;
    chunks.push(Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${String(v)}\r\n`
    ));
  }

  chunks.push(Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="${fieldName}"; filename="${filename}"\r\nContent-Type: ${mime}\r\n\r\n`
  ));
  chunks.push(buf);
  chunks.push(Buffer.from(`\r\n--${boundary}--\r\n`));

  return {
    body: Buffer.concat(chunks),
    contentType: `multipart/form-data; boundary=${boundary}`
  };
}

function isSlip2GoPassed(resp, data) {
  if (!resp || !data || typeof data !== 'object') return false;
  const code = String(data.code ?? '').trim();
  const status = String(data.status || '').toLowerCase();
  return (
    resp.status >= 200 &&
    resp.status < 300 &&
    data.success !== false &&
    (['200000', '200001', '200200'].includes(code) || ['success', 'ok'].includes(status) || data.success === true)
  );
}

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  if (!cfg.slip2goSecretKey) {
    return res.status(400).json({ success: false, message: 'ยังไม่ได้ตั้งค่า SLIP2GO_SECRET บน Vercel' });
  }

  const imageBase64 = String(req.body.imageBase64 || '').trim();
  const qrText = String(req.body.qrText || req.body.qrCode || '').trim();
  if (!imageBase64 && !qrText) {
    return res.status(400).json({ success: false, message: 'กรุณาแนบรูปสลิปหรือ QR Code' });
  }

  const rl = await checkRateLimit('rl:slip:' + u, 8, 60);
  if (rl.limited) {
    return res.status(429).json({ success: false, message: 'ทำรายการถี่เกินไป กรุณารอสักครู่' });
  }

  const parsedImg = imageBase64 ? parseBase64Image(imageBase64) : null;
  if (imageBase64 && !parsedImg && !qrText) {
    return res.status(400).json({
      success: false,
      code: '400002',
      message: 'ไฟล์รูปสลิปไม่ถูกต้องหรือเสียหาย (File is Incorrect.)'
    });
  }

  const authHeaders = {
    Authorization: `Bearer ${cfg.slip2goSecretKey}`,
    Accept: 'application/json'
  };

  let resp = null;
  let data = null;

  if (parsedImg) {
    let mp = buildMultipartFileBody('file', `slip.${parsedImg.ext}`, parsedImg.mime, parsedImg.buf);
    resp = await axios.post(`${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`, mp.body, {
      headers: { ...authHeaders, 'Content-Type': mp.contentType },
      timeout: 15000,
      validateStatus: () => true
    });
    data = resp.data && typeof resp.data === 'object' ? resp.data : null;

    if (!isSlip2GoPassed(resp, data) && String(data?.code || '') === '400400') {
      mp = buildMultipartFileBody(
        'file',
        `slip.${parsedImg.ext}`,
        parsedImg.mime,
        parsedImg.buf,
        { payload: JSON.stringify({ checkDuplicate: true }) }
      );
      resp = await axios.post(`${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`, mp.body, {
        headers: { ...authHeaders, 'Content-Type': mp.contentType },
        timeout: 15000,
        validateStatus: () => true
      });
      data = resp.data && typeof resp.data === 'object' ? resp.data : null;
    }
  }

  if (!isSlip2GoPassed(resp, data) && parsedImg) {
    resp = await axios.post(
      `${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`,
      { payload: { imageBase64: parsedImg.cleaned, checkCondition: { checkDuplicate: true } } },
      { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
    );
    data = resp.data && typeof resp.data === 'object' ? resp.data : null;
  }

  if (!isSlip2GoPassed(resp, data) && qrText) {
    resp = await axios.post(
      `${cfg.slip2goApiUrl}/api/verify-slip/qr-code/info`,
      { payload: { qrCode: qrText.slice(0, 1000), checkCondition: { checkDuplicate: true } } },
      { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
    );
    data = resp.data && typeof resp.data === 'object' ? resp.data : null;
  }

  if (!resp || !data) {
    return res.status(502).json({ success: false, slip2goStatus: resp?.status, message: 'Slip2Go ตอบกลับไม่ถูกต้อง' });
  }

  const code = String(data.code ?? '').trim();
  if (!isSlip2GoPassed(resp, data)) {
    const rawMsg = String(data.message || data.msg || '');
    const isNameMismatch = /name|receiver|account|ชื่อ|บัญชี|ไม่ตรง/i.test(rawMsg);
    const isDuplicate = /duplicate|used|ซ้ำ|ใช้งานไปแล้ว/i.test(rawMsg) || code === '409001';
    return res.status(isDuplicate ? 409 : 400).json({
      success: false,
      slip2goStatus: resp.status,
      code: code || undefined,
      reason: isDuplicate ? 'duplicate' : (isNameMismatch ? 'name_mismatch' : 'invalid'),
      message: isDuplicate
        ? 'สลิปนี้ถูกใช้งานไปแล้ว ไม่สามารถเติมซ้ำได้'
        : (isNameMismatch
            ? 'ชื่อบัญชีผู้รับบนสลิปไม่ตรงกับบัญชีร้านค้า'
            : (code === '400002'
                ? 'ไฟล์รูปสลิปไม่ถูกต้อง (File is Incorrect.) ลองอัปโหลดรูปสลิปต้นฉบับ JPG/PNG ที่ไม่ถูกบีบอัดหรือแคปซ้อน'
                : (rawMsg || 'ตรวจสอบสลิปไม่สำเร็จ')))
    });
  }

  const amount = getSlipAmount(data);
  if (!(amount > 0 && amount <= 1000000)) {
    return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องบนสลิป' });
  }
  const netAmount = exactNum(amount - SLIP_VERIFY_FEE);
  if (!(netAmount > 0)) {
    return res.status(400).json({
      success: false,
      message: `ยอดโอน ${formatMoney(amount)} บาท น้อยกว่าค่าตรวจสอบสลิป ${formatMoney(SLIP_VERIFY_FEE)} บาท`
    });
  }
  if (amount < minTopup || netAmount < minTopup) {
    return res.status(400).json({
      success: false,
      message: `ยอดโอน ${formatMoney(amount)} บาท น้อยกว่าขั้นต่ำ ${formatMoney(minTopup)} บาท`
    });
  }

  const refId = getSlipRef(data);
  if (!refId) return res.status(400).json({ success: false, message: 'ไม่พบหมายเลขอ้างอิงสลิป' });

  const claimed = await db('SET', 'slip_ref:' + refId, JSON.stringify({ u, amount, netAmount, fee: SLIP_VERIFY_FEE, at: Date.now() }), 'NX', 'EX', 86400 * 30);
  if (!claimed) return res.status(409).json({ success: false, reason: 'duplicate', message: 'สลิปนี้ถูกใช้งานไปแล้ว ไม่สามารถเติมซ้ำได้' });

  const balance = await atomicAddBalance(u, netAmount);
  const unlocked = await markVerifiedIfQualified(u, netAmount, minTopup);

  const t = {
    id: crypto.randomUUID(),
    u,
    amount: netAmount,
    grossAmount: amount,
    fee: SLIP_VERIFY_FEE,
    ref: `slip2go:${refId}`,
    status: 'approved',
    at: Date.now()
  };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);

  return res.json({ success: true, amount: netAmount, grossAmount: amount, fee: SLIP_VERIFY_FEE, refId, balance, unlocked, minTopup });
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

function parseApiKeyRecord(rawVal, fallbackHash = '') {
  if (!rawVal) return null;
  try {
    const obj = JSON.parse(rawVal);
    if (obj && typeof obj === 'object' && obj.user) {
      return {
        keyHash: obj.keyHash || fallbackHash,
        maskedKey: obj.maskedKey || maskApiKeyValue(obj.key || ''),
        user: cleanUser(obj.user),
        name: String(obj.name || 'คีย์ API'),
        allowedIps: Array.isArray(obj.allowedIps) ? obj.allowedIps : [],
        createdAt: Number(obj.createdAt) || Date.now(),
        lastUsedAt: obj.lastUsedAt ? Number(obj.lastUsedAt) : null
      };
    }
  } catch {}
  return {
    keyHash: fallbackHash,
    maskedKey: 'nxs_••••••••',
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

    const keyHash = hashApiKey(key);
    const ip = getClientIp(req) || 'unknown';
    const rl = await checkRateLimit(`rl:apiv1:${keyHash}:${ip}`, 90, 60);
    if (rl.limited) {
      return res.status(429).json({ success: false, message: 'เรียกใช้งาน API บ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
    }

    const rawRec = await db('GET', 'apikey_h:' + keyHash);
    const rec = parseApiKeyRecord(rawRec, keyHash);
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
    await db('SET', 'apikey_h:' + keyHash, JSON.stringify(rec)).catch(() => {});

    req.user = rec.user;
    req.tier = access.tier;
    req.apiKeyHash = keyHash;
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
  const rawHashes = await db('SMEMBERS', 'apikeys_h:' + req.user).catch(() => []);
  const hashList = Array.isArray(rawHashes) ? rawHashes.map(String).filter(Boolean) : [];
  const items = [];
  for (const hKey of hashList) {
    const rawRec = await db('GET', 'apikey_h:' + hKey).catch(() => null);
    if (!rawRec) continue;
    const rec = parseApiKeyRecord(rawRec, hKey);
    items.push({
      id: hKey,
      maskedKey: rec.maskedKey || 'nxs_••••••••',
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
  const existing = await db('SMEMBERS', 'apikeys_h:' + u).catch(() => []);
  const count = Array.isArray(existing) ? existing.length : 0;
  if (count >= MAX_API_KEYS_PER_USER) {
    return res.status(400).json({ success: false, message: `สร้างครบ ${MAX_API_KEYS_PER_USER} คีย์แล้ว` });
  }

  const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  const keyHash = hashApiKey(newKey);
  const maskedKey = maskApiKeyValue(newKey);
  const now = Date.now();
  const rec = {
    keyHash,
    maskedKey,
    user: u,
    name: keyName,
    allowedIps,
    createdAt: now,
    lastUsedAt: null
  };
  await db('SET', 'apikey_h:' + keyHash, JSON.stringify(rec));
  await db('SADD', 'apikeys_h:' + u, keyHash);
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
  const rawInput = String(req.body?.apiKey || req.query?.apiKey || req.body?.id || req.query?.id || '').trim();
  if (!rawInput) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุ API Key ที่ต้องการยกเลิก' });
  }
  const candidateHashes = /^[a-f0-9]{64}$/i.test(rawInput)
    ? [rawInput.toLowerCase(), hashApiKey(rawInput)]
    : [hashApiKey(rawInput)];

  let matchedHash = '';
  for (const hKey of candidateHashes) {
    const rawRec = await db('GET', 'apikey_h:' + hKey).catch(() => null);
    const rec = parseApiKeyRecord(rawRec, hKey);
    if (rec && rec.user === req.user) {
      matchedHash = hKey;
      break;
    }
  }

  if (!matchedHash) {
    return res.status(404).json({ success: false, message: 'ไม่พบ API Key นี้ในบัญชีของคุณ' });
  }

  await db('DEL', 'apikey_h:' + matchedHash).catch(() => {});
  await db('SREM', 'apikeys_h:' + req.user, matchedHash).catch(() => {});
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
  const list = getResellerProducts(await getProducts(forceRefresh, cfg, req.tier || 'normal', false));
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

app.post('/api/admin/user-password', auth, admin, h(async (req, res) => {
  const targetUser = cleanUser(req.body.username);
  const newPw = String(req.body.newPassword || '');
  if (!targetUser) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
  }
  if (newPw.length < 6 || newPw.length > 128) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ต้องมีอย่างน้อย 6 ตัวอักษร' });
  }
  const userRec = await getUserRecord(targetUser);
  if (!userRec) {
    return res.status(404).json({ success: false, message: `ไม่พบบัญชีผู้ใช้ "${targetUser}" ในระบบ` });
  }
  const nextSalt = crypto.randomBytes(16).toString('hex');
  const nextHash = await hashPwAsync(newPw, nextSalt);
  const nextVersion = (Number(userRec.pwVersion) || 0) + 1;

  await db('SET', 'user:' + targetUser, JSON.stringify({
    salt: nextSalt,
    hash: nextHash,
    pwVersion: nextVersion
  }));

  res.json({
    success: true,
    username: targetUser,
    pwVersion: nextVersion,
    message: `เปลี่ยนรหัสผ่านของ "${targetUser}" และบังคับออกระบบเดิมแล้ว`
  });
}));

app.post('/api/admin/supplier-test', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const incoming = req.body?.supplier || {};
  const existing = (cfg.suppliers || []).find(s => s.id === String(incoming.id || '').trim());
  const sup = {
    id: String(incoming.id || 'TEST').trim(),
    name: String(incoming.name || 'ทดสอบ').trim(),
    baseUrl: String(incoming.baseUrl || existing?.baseUrl || '').trim().replace(/\/+$/, ''),
    token: String(incoming.token || existing?.token || '').trim(),
    authMode: String(incoming.authMode || existing?.authMode || 'bearer').toLowerCase(),
    authHeader: String(incoming.authHeader || existing?.authHeader || 'X-API-Token').trim(),
    productsPath: String(incoming.productsPath || existing?.productsPath || P_PRODUCTS).trim(),
    balancePath: String(incoming.balancePath || existing?.balancePath || '/me').trim(),
    balanceDivisor: exactNum(incoming.balanceDivisor || existing?.balanceDivisor || 1) > 0
      ? exactNum(incoming.balanceDivisor || existing?.balanceDivisor || 1)
      : 1
  };
  if (!sup.baseUrl) return res.status(400).json({ success: false, message: 'กรุณาระบุ Base URL' });
  if (!sup.token) return res.status(400).json({ success: false, message: 'กรุณาระบุ API Token / Key' });

  let balance = null;
  let productCount = 0;

  try {
    const bRes = await fetchSupplierBalanceWithFallback(sup);
    balance = bRes.balance;
  } catch {}

  try {
    const pRes = await fetchSupplierProductsWithFallback(sup);
    productCount = pRes.list.length;
  } catch (e) {
    return res.status(400).json({ success: false, message: `เชื่อมต่อไม่สำเร็จ: ${e.message}` });
  }

  res.json({ success: true, balance, productCount });
}));

app.get('/api/admin/supplier-balances', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const list = getActiveSuppliers(cfg);
  const out = {};
  await Promise.all(
    list.map(async sup => {
      try {
        const bRes = await fetchSupplierBalanceWithFallback(sup);
        out[sup.id] = bRes.balance;
      } catch {
        out[sup.id] = null;
      }
    })
  );
  res.json({ success: true, balances: out });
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
      suppliers: (cfg.suppliers || []).map(s => ({
        id: s.id,
        name: s.name,
        baseUrl: s.baseUrl,
        authMode: s.authMode,
        authHeader: s.authHeader,
        currency: s.currency,
        exchangeRate: s.exchangeRate,
        balanceDivisor: s.balanceDivisor,
        hasToken: Boolean(s.token),
        productsPath: s.productsPath,
        balancePath: s.balancePath,
        orderPath: s.orderPath,
        enabled: s.enabled !== false
      })),
      productOverrides: cfg.productOverrides,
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

  let nextSuppliers = currentCfg.suppliers;
  if (Array.isArray(req.body.suppliers)) {
    const existingById = new Map((currentCfg.suppliers || []).map(s => [s.id, s]));
    nextSuppliers = normalizeSuppliers(req.body.suppliers.map(s => {
      const prev = existingById.get(String(s?.id || '').trim());
      return {
        ...s,
        token: String(s?.token || '').trim() || prev?.token || ''
      };
    }));
  }

  let nextOverrides = currentCfg.productOverrides;
  if (req.body.productOverrides && typeof req.body.productOverrides === 'object') {
    nextOverrides = {
      ...currentCfg.productOverrides,
      ...normalizeProductOverrides(req.body.productOverrides)
    };
  }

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
    suppliers: nextSuppliers,
    productOverrides: nextOverrides,
    updatedAt: Date.now(),
    updatedBy: req.user
  };

  await db('SET', 'store:settings', JSON.stringify(nextCfg));
  productCache.expiresAt = 0;
  const current = await getStoreSettings();

  res.json({
    success: true,
    settings: {
      slip2goApiUrl: current.slip2goApiUrl,
      hasSlip2goSecret: current.hasSlip2goSecret,
      bankName: current.bankName,
      bankAccount: current.bankAccount,
      accountName: current.accountName,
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
      suppliers: (current.suppliers || []).map(s => ({
        id: s.id,
        name: s.name,
        baseUrl: s.baseUrl,
        authMode: s.authMode,
        authHeader: s.authHeader,
        currency: s.currency,
        exchangeRate: s.exchangeRate,
        balanceDivisor: s.balanceDivisor,
        hasToken: Boolean(s.token),
        productsPath: s.productsPath,
        balancePath: s.balancePath,
        orderPath: s.orderPath,
        enabled: s.enabled !== false
      })),
      productOverrides: current.productOverrides,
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
  const minProfit = req.query.minProfit !== undefined && req.query.minProfit !== ''
    ? exactNum(req.query.minProfit)
    : 1;
  const minMarginPct = req.query.minMarginPct !== undefined && req.query.minMarginPct !== ''
    ? exactNum(req.query.minMarginPct)
    : 0;

  const grouped = await getRawSupplierGrouped(forceRefresh, cfg);
  const disabledSet = new Set((cfg.disabledProductIds || []).map(x => String(x).trim()));
  const overrides = cfg.productOverrides || {};
  let reviewCount = 0;

  const items = grouped.map(g => {
    const idStr = String(g.id);
    const isDisabled = disabledSet.has(idStr.trim());
    const ov = overrides[idStr] || {};
    const pkgOvMap = ov.packages && typeof ov.packages === 'object' ? ov.packages : {};
    const pkgs = g.rawPackages.map(pk => {
      const pkOv = pkgOvMap[String(pk.id)] || {};
      const cost = exactNum(pk.costPrice || 0);
      const customNormalPrice = parseOptionalPrice(pkOv.normalPrice);
      const customVipPrice = parseOptionalPrice(pkOv.vipPrice);
      const normalPrice = customNormalPrice !== null
        ? customNormalPrice
        : (typeof ov.normalPrice === 'number' && Number.isFinite(ov.normalPrice)
          ? ov.normalPrice
          : calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin));
      const vipPrice = customVipPrice !== null
        ? customVipPrice
        : (typeof ov.vipPrice === 'number' && Number.isFinite(ov.vipPrice)
          ? ov.vipPrice
          : calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin));
      const profit = exactNum(normalPrice - cost);
      return {
        id: pk.id,
        label: pkOv.label || pk.label,
        stock: exactNum(pk.stock ?? 0),
        costPrice: cost,
        normalPrice,
        vipPrice,
        profit,
        belowCost: normalPrice < cost,
        customNormalPrice: pkOv.normalPrice ?? '',
        customVipPrice: pkOv.vipPrice ?? ''
      };
    });
    const listedForSale = isProductListedForSale(ov, pkgs);
    const review = evaluatePriceReview(listedForSale, pkgs, minProfit, minMarginPct);
    if (review.needsReview) reviewCount += 1;

    return {
      id: idStr,
      supplierId: g.supplierId || '',
      supplierName: g.supplierName || '',
      name: g.name,
      customName: ov.name || '',
      category: ov.category || g.category || 'ทั่วไป',
      customCategory: ov.category || '',
      image: g.image || '',
      customImage: ov.image || '',
      customNormalPrice: ov.normalPrice ?? '',
      customVipPrice: ov.vipPrice ?? '',
      disabled: isDisabled,
      listedForSale,
      needsReview: review.needsReview,
      reviewReasons: review.reasons,
      belowCost: review.belowCost,
      packages: pkgs
    };
  });

  res.json({
    success: true,
    products: items,
    reviewCount,
    reviewRules: {
      minProfit,
      minMarginPct,
      onlyImported: true
    },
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
  const hashes = await db('SMEMBERS', 'apikeys_h:' + targetUser).catch(() => []);
  const list = Array.isArray(hashes) ? hashes.map(String).filter(Boolean) : [];
  for (const hKey of list) {
    await db('DEL', 'apikey_h:' + hKey).catch(() => {});
  }
  await db('DEL', 'apikeys_h:' + targetUser).catch(() => {});
  res.json({ success: true, username: targetUser, clearedCount: list.length });
}));

app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
  const members = await db('SMEMBERS', 'users:all').catch(() => []);
  const userSet = new Set((Array.isArray(members) ? members : []).map(cleanUser).filter(Boolean));
  if (ADMIN) userSet.add(ADMIN);

  const users = [];
  let totalBalance = 0;

  for (const u of [...userSet].sort()) {
    const userRec = await getUserRecord(u).catch(() => null);
    if (!userRec && u !== ADMIN) continue;
    const bal = exactNum(await db('GET', 'bal:' + u).catch(() => 0));
    const verifyState = await db('GET', 'reg_verify:' + u).catch(() => null);
    const keyMembers = await db('SMEMBERS', 'apikeys_h:' + u).catch(() => []);
    const tier = await getUserTier(u);
    totalBalance = exactNum(totalBalance + bal);
    users.push({
      username: u,
      balance: bal,
      tier,
      verified: verifyState !== 'pending',
      apiKeyCount: Array.isArray(keyMembers) ? keyMembers.length : 0,
      pwVersion: userRec?.pwVersion ?? 0,
      hasPasswordHash: Boolean(userRec?.hash)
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
