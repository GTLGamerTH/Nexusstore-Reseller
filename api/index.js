const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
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
const DEFAULT_SLIP_VERIFY_FEE = 0.5;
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

function normalizePhone(raw) {
  return String(raw || '').replace(/[^0-9]/g, '');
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
const DEFAULT_TRUEMONEY_NUMBER = '0652212687';
const DEFAULT_TRUEMONEY_NAME = 'กฤษณะ แก้วกันรัตน์';
const DEFAULT_PAY_INFO = 'เติมขั้นต่ำ 10 บาทเท่านั้น กรุณานำสลิปมาใส่ภายใน 60 นาทีหลังจากโอนเงิน';
const DEFAULT_BANK_NOTE = 'เติมขั้นต่ำ 20 บาท และหักค่าตรวจสอบสลิป 50 สตางค์ทุกยอด';
const DEFAULT_TRUEMONEY_NOTE = 'เติมขั้นต่ำ 20 บาท และหักค่าตรวจสอบสลิป 50 สตางค์ทุกยอด (โอนผ่าน TrueMoney Wallet ด้วยกัน)';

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

function normalizeAttachedPackages(rawList) {
  if (!Array.isArray(rawList)) return [];
  return rawList
    .map((item, idx) => {
      if (!item || typeof item !== 'object') return null;
      const sourcePkgId = String(item.sourcePkgId ?? item.id ?? '').trim();
      if (!sourcePkgId) return null;
      return {
        id: String(item.id || `att_${idx}_${sourcePkgId}`).trim().slice(0, 120),
        sourceProdId: String(item.sourceProdId || '').trim().slice(0, 120),
        sourcePkgId,
        rawId: item.rawId ?? null,
        rawCode: item.rawCode ?? null,
        supplierId: String(item.supplierId || '').trim().slice(0, 60),
        supplierName: String(item.supplierName || '').trim().slice(0, 80),
        label: String(item.label || '').trim().slice(0, 120),
        costPrice: Math.max(0, exactNum(item.costPrice ?? 0)),
        stock: Math.max(0, exactNum(item.stock ?? 0)),
        normalPrice: parseOptionalPrice(item.normalPrice),
        vipPrice: parseOptionalPrice(item.vipPrice),
        enabled: item.enabled !== false
      };
    })
    .filter(Boolean)
    .slice(0, 50);
}

function normalizeProductOverrides(rawOverrides) {
  if (!rawOverrides || typeof rawOverrides !== 'object') return {};
  const out = {};
  for (const [key, val] of Object.entries(rawOverrides)) {
    const k = String(key || '').trim();
    if (!k || !val || typeof val !== 'object') continue;
    const normalPrice = parseOptionalPrice(val.normalPrice);
    const vipPrice = parseOptionalPrice(val.vipPrice);
    const pkgOut = {};
    if (val.packages && typeof val.packages === 'object') {
      for (const [pkId, pkVal] of Object.entries(val.packages)) {
        if (!pkVal || typeof pkVal !== 'object') continue;
        pkgOut[String(pkId)] = {
          label: String(pkVal.label || '').trim().slice(0, 120),
          normalPrice: parseOptionalPrice(pkVal.normalPrice),
          vipPrice: parseOptionalPrice(pkVal.vipPrice),
          enabled: pkVal.enabled !== false
        };
      }
    }
    out[k] = {
      name: String(val.name || '').trim().slice(0, 140),
      category: String(val.category || '').trim().slice(0, 80),
      image: String(val.image || '').trim().slice(0, 500),
      normalPrice,
      vipPrice,
      packages: Object.keys(pkgOut).length ? pkgOut : undefined,
      attachedPackages: Array.isArray(val.attachedPackages) ? normalizeAttachedPackages(val.attachedPackages) : undefined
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
  const trueMoneyNumber = normalizePhone(saved.trueMoneyNumber || DEFAULT_TRUEMONEY_NUMBER).slice(0, 15);
  const trueMoneyName = String(saved.trueMoneyName || saved.accountName || DEFAULT_TRUEMONEY_NAME).trim().slice(0, 120);
  const adminNote = String(saved.adminNote || envAdminNote || DEFAULT_PAY_INFO).trim().slice(0, 500);

  const rawMin = Number(saved.minTopup);
  const minTopup = Number.isFinite(rawMin) && rawMin >= 0 && rawMin <= 100000 ? exactNum(rawMin) : DEFAULT_MIN_TOPUP;

  const rawBankMin = Number(saved.bankMinTopup);
  const bankMinTopup = Number.isFinite(rawBankMin) && rawBankMin >= 0 && rawBankMin <= 100000 ? exactNum(rawBankMin) : minTopup;

  const rawBankFee = Number(saved.bankSlipFee);
  const bankSlipFee = Number.isFinite(rawBankFee) && rawBankFee >= 0 && rawBankFee <= 100000 ? exactNum(rawBankFee) : DEFAULT_SLIP_VERIFY_FEE;

  const bankNote = String(saved.bankNote || DEFAULT_BANK_NOTE).trim().slice(0, 500);

  const rawTmMin = Number(saved.trueMoneyMinTopup);
  const trueMoneyMinTopup = Number.isFinite(rawTmMin) && rawTmMin >= 0 && rawTmMin <= 100000 ? exactNum(rawTmMin) : 20;

  const trueMoneyFeeType = String(saved.trueMoneyFeeType || 'amount').toLowerCase() === 'percent' ? 'percent' : 'amount';
  const rawTmFeeVal = Number(saved.trueMoneyFeeValue);
  const trueMoneyFeeValue = Number.isFinite(rawTmFeeVal) && rawTmFeeVal >= 0 && rawTmFeeVal <= 100000 ? exactNum(rawTmFeeVal) : DEFAULT_SLIP_VERIFY_FEE;

  const trueMoneyNote = String(saved.trueMoneyNote || DEFAULT_TRUEMONEY_NOTE).trim().slice(0, 500);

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
    trueMoneyNumber,
    trueMoneyName,
    adminNote,
    minTopup,
    bankMinTopup,
    bankSlipFee,
    bankNote,
    trueMoneyMinTopup,
    trueMoneyFeeType,
    trueMoneyFeeValue,
    trueMoneyNote,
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
    trueMoneyNumber: cfg.trueMoneyNumber,
    trueMoneyName: cfg.trueMoneyName,
    bankMinTopup: cfg.bankMinTopup,
    bankSlipFee: cfg.bankSlipFee,
    bankNote: cfg.bankNote,
    trueMoneyMinTopup: cfg.trueMoneyMinTopup,
    trueMoneyFeeType: cfg.trueMoneyFeeType,
    trueMoneyFeeValue: cfg.trueMoneyFeeValue,
    trueMoneyNote: cfg.trueMoneyNote,
    payInfo: cfg.adminNote,
    announcement: cfg.announcement
  });
}));

const SUPPLIER_ID_MAP = {
  garenaupdate: {
    '12': { name: 'ABCD MODAPK', label: '12 Hours' },
    '13': { name: 'ABCD MODAPK', label: '1 Day' },
    '14': { name: 'ABCD MODAPK', label: '3 Days' },
    '15': { name: 'ABCD MODAPK', label: '7 Days' },
    '386': { name: 'Aimbot exe Pro', label: '7 Days' },
    '387': { name: 'Aimbot exe Pro', label: '30 Days' },
    '489': { name: 'Aimcore ios', label: '1 Day' },
    '490': { name: 'Aimcore ios', label: '3 Days' },
    '491': { name: 'Aimcore ios', label: '7 Days' },
    '492': { name: 'Aimcore ios', label: '15 Days' },
    '493': { name: 'Aimcore ios', label: '30 Days' },
    '30': { name: 'AlphaRegedit iOS', label: '1 Day' },
    '31': { name: 'AlphaRegedit iOS', label: '3 Days' },
    '32': { name: 'AlphaRegedit iOS', label: '7 Days' },
    '33': { name: 'AlphaRegedit iOS', label: '30 Days' },
    '34': { name: 'Angry mod root', label: '1 Day' },
    '35': { name: 'Angry mod root', label: '7 Days' },
    '36': { name: 'Angry mod root', label: '15 Days' },
    '37': { name: 'Angry mod root', label: '30 Days' },
    '52': { name: 'Br Android ApkMod', label: '1 Day' },
    '53': { name: 'Br Android ApkMod', label: '10 Days' },
    '54': { name: 'Br Android ApkMod', label: '30 Days' },
    '55': { name: 'BR MODS PC SILENT', label: '1 Day' },
    '56': { name: 'BR MODS PC SILENT', label: '10 Days' },
    '57': { name: 'BR MODS PC SILENT', label: '30 Days' },
    '58': { name: 'BR MODS ROOT', label: '1 Day' },
    '59': { name: 'BR MODS ROOT', label: '7 Days' },
    '60': { name: 'BR MODS ROOT', label: '15 Days' },
    '61': { name: 'BR MODS ROOT', label: '30 Days' },
    '403': { name: 'Cloud CODM IOS', label: '1 Day' },
    '62': { name: 'Cloud CODM IOS', label: '7 Days' },
    '63': { name: 'Cloud CODM IOS', label: '30 Days' },
    '64': { name: 'DELTA MOD ROOT', label: '1 Day' },
    '65': { name: 'DELTA MOD ROOT', label: '7 Days' },
    '66': { name: 'DELTA MOD ROOT', label: '15 Days' },
    '67': { name: 'DELTA MOD ROOT', label: '30 Days' },
    '68': { name: 'DELTA PROXY IOS', label: '1 Day' },
    '69': { name: 'DELTA PROXY IOS', label: '7 Days' },
    '70': { name: 'DELTA PROXY IOS', label: '30 Days' },
    '354': { name: 'Dolphin plus', label: '7 Days' },
    '355': { name: 'Dolphin plus', label: '15 Days' },
    '356': { name: 'Dolphin plus', label: '31 Days' },
    '359': { name: 'DOLPHIN Root', label: '7 Days' },
    '360': { name: 'DOLPHIN Root', label: '15 Days' },
    '361': { name: 'DOLPHIN Root', label: '31D' },
    '71': { name: 'DRIP 8BP EZTEAM', label: '1 Day' },
    '72': { name: 'DRIP 8BP EZTEAM', label: '7 Days' },
    '73': { name: 'DRIP 8BP EZTEAM', label: '30 Days' },
    '440': { name: 'DRIP APKMOD', label: '3 Hours' },
    '441': { name: 'DRIP APKMOD', label: '6 Hours' },
    '78': { name: 'DRIP APKMOD', label: '1 Day' },
    '79': { name: 'DRIP APKMOD', label: '3 Days' },
    '80': { name: 'DRIP APKMOD', label: '7 Days' },
    '81': { name: 'DRIP APKMOD', label: '15 Days' },
    '82': { name: 'DRIP APKMOD', label: '30 Days' },
    '87': { name: 'DRIP ROOT APK', label: '1 Day' },
    '88': { name: 'DRIP ROOT APK', label: '7 Days' },
    '89': { name: 'DRIP ROOT APK', label: '30 Days' },
    '90': { name: 'DRIP WIRE ANDROID + IOS', label: '3 Hours' },
    '91': { name: 'DRIP WIRE ANDROID + IOS', label: '6 Hours' },
    '92': { name: 'DRIP WIRE ANDROID + IOS', label: '12 Hours' },
    '93': { name: 'DRIP WIRE ANDROID + IOS', label: '24 Hours' },
    '94': { name: 'DRIP WIRE ANDROID + IOS', label: '168 Hours' },
    '95': { name: 'DRIP WIRE ANDROID + IOS', label: '720 Hours' },
    '404': { name: 'Easy Victory 8BP', label: '7 Days' },
    '405': { name: 'Easy Victory 8BP', label: '30 Days' },
    '351': { name: 'Elite HaxX Root', label: '3 Days' },
    '352': { name: 'Elite HaxX Root', label: '5 Days' },
    '353': { name: 'Elite HaxX Root', label: '7 Days' },
    '335': { name: 'FF Glory (Guild Bot)', label: '1 Day' },
    '336': { name: 'FF Glory Pro (All countries)', label: '1 Day' },
    '337': { name: 'FF Glory Pro (All countries)', label: '2 Days' },
    '338': { name: 'FF Glory Pro (All countries)', label: '3 Days' },
    '339': { name: 'FF Glory Pro (All countries)', label: '4 Days' },
    '340': { name: 'FF Glory Pro (All countries)', label: '5 Days' },
    '341': { name: 'FF Glory Pro (All countries)', label: '6 Days' },
    '342': { name: 'FF Glory Pro (All countries)', label: '7 Days' },
    '343': { name: 'FF Glory Pro (All countries)', label: '8 Days' },
    '344': { name: 'FF Glory Pro (All countries)', label: '12 Days' },
    '345': { name: 'FF Glory Pro (All countries)', label: '14 Days' },
    '346': { name: 'FF Glory Pro (All countries)', label: '15 Days' },
    '461': { name: 'FLASH IOS', label: '1 Day' },
    '462': { name: 'FLASH IOS', label: '7 Days' },
    '474': { name: 'FLASH IOS', label: '31 Days' },
    '96': { name: 'Fluorite 8BP IOS', label: '1 Day' },
    '97': { name: 'Fluorite 8BP IOS', label: '7 Days' },
    '98': { name: 'Fluorite 8BP IOS', label: '30 Days' },
    '464': { name: 'Fluorite License', label: '1 Day' },
    '465': { name: 'Fluorite License', label: '7 Days' },
    '466': { name: 'Fluorite License', label: '30 Days' },
    '485': { name: 'Fov Chest Root', label: '1 Day' },
    '486': { name: 'Fov Chest Root', label: '7 Days' },
    '487': { name: 'Fov Chest Root', label: '15 Days' },
    '488': { name: 'Fov Chest Root', label: '30 Days' },
    '105': { name: 'Gbox Esign Cert', label: '30 Days' },
    '106': { name: 'Gbox Esign Cert', label: '60 Days' },
    '107': { name: 'GPT STREAMING PANEL', label: '1 Day' },
    '108': { name: 'GPT STREAMING PANEL', label: '3 Days' },
    '109': { name: 'GPT STREAMING PANEL', label: '7 Days' },
    '110': { name: 'GPT STREAMING PANEL', label: '15 Days' },
    '111': { name: 'GPT STREAMING PANEL', label: '30 Days' },
    '380': { name: 'Guild Bot All Server', label: '1 Day' },
    '112': { name: 'GUILD GLORY BOT', label: '1 Day' },
    '113': { name: 'GUILD GLORY BOT', label: '2 Days' },
    '114': { name: 'Haxxcker Pro Root', label: '3 Days' },
    '115': { name: 'Haxxcker Pro Root', label: '5 Days' },
    '116': { name: 'Haxxcker Pro Root', label: '10 Days' },
    '117': { name: 'Haxxcker Pro Root', label: '20 Days' },
    '118': { name: 'Haxxcker Pro Root', label: '30 Days' },
    '119': { name: 'HEX BLADES ROOT', label: '1 Day' },
    '120': { name: 'HEX BLADES ROOT', label: '3 Days' },
    '121': { name: 'HEX BLADES ROOT', label: '7 Days' },
    '122': { name: 'HEX BLADES ROOT', label: '15 Days' },
    '123': { name: 'HEX BLADES ROOT', label: '30 Days' },
    '124': { name: 'HG CHEATS Apk Mod', label: '1 Day' },
    '125': { name: 'HG CHEATS Apk Mod', label: '7 Days' },
    '126': { name: 'HG CHEATS Apk Mod', label: '10 Days' },
    '127': { name: 'HG CHEATS Apk Mod', label: '30 Days' },
    '410': { name: 'HIJI DIDI ROOT APK', label: '1 Day' },
    '411': { name: 'HIJI DIDI ROOT APK', label: '7 Days' },
    '475': { name: 'HIJI DIDI ROOT APK', label: '30 Days' },
    '467': { name: 'HYDRONIX CORE ROOT', label: '1 Hour' },
    '468': { name: 'HYDRONIX CORE ROOT', label: '5 Hours' },
    '469': { name: 'HYDRONIX CORE ROOT', label: '1 Day' },
    '470': { name: 'HYDRONIX CORE ROOT', label: '3 Days' },
    '471': { name: 'HYDRONIX CORE ROOT', label: '7 Days' },
    '472': { name: 'HYDRONIX CORE ROOT', label: '14 Days' },
    '473': { name: 'HYDRONIX CORE ROOT', label: '30 Days' },
    '427': { name: 'IMMO BLOODY PRO', label: '1 Hour' },
    '428': { name: 'IMMO BLOODY PRO', label: '3 Hours' },
    '429': { name: 'IMMO BLOODY PRO', label: '6 Hours' },
    '430': { name: 'IMMO BLOODY PRO', label: '12 Hours' },
    '431': { name: 'IMMO BLOODY PRO', label: '1 Day' },
    '432': { name: 'IMMO BLOODY PRO', label: '3 Days' },
    '433': { name: 'IMMO BLOODY PRO', label: '7 Days' },
    '408': { name: 'JAAT MODS Non Root', label: '3 Days' },
    '409': { name: 'JAAT MODS Non Root', label: '7 Days' },
    '479': { name: 'KYROX ROOT', label: '5 Hours' },
    '480': { name: 'KYROX ROOT', label: '12 Hours' },
    '481': { name: 'KYROX ROOT', label: '24 Hours' },
    '482': { name: 'KYROX ROOT', label: '168 Hours' },
    '484': { name: 'KYROX ROOT', label: '336 Hours' },
    '483': { name: 'KYROX ROOT', label: '720 Hours' },
    '128': { name: 'Lk team Root+Pc', label: '1 Day' },
    '129': { name: 'Lk team Root+Pc', label: '5 Days' },
    '130': { name: 'Lk team Root+Pc', label: '10 Days' },
    '131': { name: 'Lk team Root+Pc', label: '30 Days' },
    '132': { name: 'MIGUL BASIC IOS FF', label: '1 Day' },
    '133': { name: 'MIGUL BASIC IOS FF', label: '7 Days' },
    '134': { name: 'MIGUL BASIC IOS FF', label: '30 Days' },
    '476': { name: 'MIGUL KING IOS', label: '1 Day' },
    '477': { name: 'MIGUL KING IOS', label: '7 Days' },
    '478': { name: 'MIGUL KING IOS', label: '30 Days' },
    '135': { name: 'MIGUL PRO IOS FF', label: '1 Day' },
    '136': { name: 'MIGUL PRO IOS FF', label: '7 Days' },
    '137': { name: 'MIGUL PRO IOS FF', label: '31 Days' },
    '138': { name: 'MIGUL PRO IOS FF INDIA', label: '1 Day' },
    '139': { name: 'MIGUL PRO IOS FF INDIA', label: '7 Days' },
    '140': { name: 'MIGUL PRO IOS FF INDIA', label: '30 Days' },
    '142': { name: 'Myth Android + IOS', label: '3 Hours' },
    '143': { name: 'Myth Android + IOS', label: '6 Hours' },
    '144': { name: 'Myth Android + IOS', label: '12 Hours' },
    '145': { name: 'Myth Android + IOS', label: '1 Day' },
    '146': { name: 'Myth Android + IOS', label: '3 Days' },
    '147': { name: 'Myth Android + IOS', label: '7 Days' },
    '148': { name: 'Myth Android + IOS', label: '14 Days' },
    '149': { name: 'Myth Android + IOS', label: '28 Days' },
    '388': { name: 'On fire ios', label: '1 Hour' },
    '389': { name: 'On fire ios', label: '1 Day' },
    '390': { name: 'On fire ios', label: '3 Days' },
    '391': { name: 'On fire ios', label: '7 Days' },
    '392': { name: 'On fire ios', label: '15 Days' },
    '393': { name: 'On fire ios', label: '30 Days' },
    '150': { name: 'PATO BLUE APKMOD', label: '3 Days' },
    '151': { name: 'PATO BLUE APKMOD', label: '7 Days' },
    '152': { name: 'PATO BLUE APKMOD', label: '15 Days' },
    '153': { name: 'PATO BLUE APKMOD', label: '30 Days' },
    '154': { name: 'PATO ORANGE APKMOD', label: '3 Days' },
    '155': { name: 'PATO ORANGE APKMOD', label: '7 Days' },
    '156': { name: 'PATO ORANGE APKMOD', label: '15 Days' },
    '157': { name: 'PATO ORANGE APKMOD', label: '30 Days' },
    '158': { name: 'PATO REGEDIT PROXY', label: '3 Days' },
    '159': { name: 'PATO REGEDIT PROXY', label: '7 Days' },
    '160': { name: 'PATO REGEDIT PROXY', label: '15 Days' },
    '161': { name: 'PATO REGEDIT PROXY', label: '30 Days' },
    '317': { name: 'Phanthom Android + IOS', label: '1 Hour' },
    '318': { name: 'Phanthom Android + IOS', label: '3 Hours' },
    '319': { name: 'Phanthom Android + IOS', label: '6 Hours' },
    '320': { name: 'Phanthom Android + IOS', label: '12 Hours' },
    '321': { name: 'Phanthom Android + IOS', label: '1 Day' },
    '322': { name: 'Phanthom Android + IOS', label: '3 Days' },
    '323': { name: 'Phanthom Android + IOS', label: '7 Days' },
    '324': { name: 'Phanthom Android + IOS', label: '30 Days' },
    '170': { name: 'PRIME APKMOD', label: '1 Day' },
    '171': { name: 'PRIME APKMOD', label: '3 Days' },
    '172': { name: 'PRIME APKMOD', label: '7 Days' },
    '173': { name: 'Pubg Zolo Android', label: '1 Day' },
    '174': { name: 'Pubg Zolo Android', label: '7 Days' },
    '175': { name: 'Pubg Zolo Android', label: '30 Days' },
    '176': { name: 'Rapid Core Root', label: '1 Day' },
    '177': { name: 'Rapid Core Root', label: '7 Days' },
    '178': { name: 'Rapid Core Root', label: '14 Days' },
    '179': { name: 'Rapid Core Root', label: '30 Days' },
    '180': { name: 'Reaper X Pro Root', label: '10 Days' },
    '181': { name: 'Reaper X Pro Root', label: '30 Days' },
    '182': { name: 'REZZX MOD ANDROID IOS', label: '1 Hour' },
    '183': { name: 'REZZX MOD ANDROID IOS', label: '2 Hours' },
    '184': { name: 'REZZX MOD ANDROID IOS', label: '3 Hours' },
    '185': { name: 'REZZX MOD ANDROID IOS', label: '6 Hours' },
    '186': { name: 'REZZX MOD ANDROID IOS', label: '12 Hours' },
    '187': { name: 'REZZX MOD ANDROID IOS', label: '1 Day' },
    '188': { name: 'REZZX MOD ANDROID IOS', label: '3 Days' },
    '189': { name: 'REZZX MOD ANDROID IOS', label: '7 Days' },
    '190': { name: 'REZZX MOD ANDROID IOS', label: '10 Days' },
    '460': { name: 'ROX MODS all ROOT', label: '1 Day' },
    '381': { name: 'ROX MODS all ROOT', label: '7 Days' },
    '394': { name: 'Royal x external ios', label: '1 Day' },
    '395': { name: 'Royal x external ios', label: '7 Days' },
    '396': { name: 'Royal x external ios', label: '30 Days' },
    '191': { name: 'Scorpion Mods Lite Root', label: '7 Days' },
    '192': { name: 'Scorpion Mods Lite Root', label: '15 Days' },
    '193': { name: 'Scorpion Mods Lite Root', label: '30 Days' },
    '434': { name: 'SHERU COME BACK', label: '1 Hour' },
    '435': { name: 'SHERU COME BACK', label: '5 Hours' },
    '436': { name: 'SHERU COME BACK', label: '12 Hours' },
    '437': { name: 'SHERU COME BACK', label: '1 Day' },
    '438': { name: 'SHERU COME BACK', label: '3 Days' },
    '439': { name: 'SHERU COME BACK', label: '7 Days' },
    '362': { name: 'SILENT AIM PC', label: '1 Day' },
    '363': { name: 'SILENT AIM PC', label: '7 Days' },
    '364': { name: 'SILENT AIM PC', label: '30 Days' },
    '199': { name: 'Silent Cheats ModApk', label: '1 Day' },
    '200': { name: 'Silent Cheats ModApk', label: '3 Days' },
    '201': { name: 'Silent Cheats ModApk', label: '7 Days' },
    '202': { name: 'Silent Cheats ModApk', label: '14 Days' },
    '203': { name: 'Silent Cheats ModApk', label: '28 Days' },
    '445': { name: 'Silent Cheats Rooted Brutal', label: '1 Day' },
    '446': { name: 'Silent Cheats Rooted Brutal', label: '3 Days' },
    '447': { name: 'Silent Cheats Rooted Brutal', label: '7 Days' },
    '448': { name: 'Silent Cheats Rooted Brutal', label: '14 Days' },
    '449': { name: 'Silent Cheats Rooted Brutal', label: '28 Days' },
    '450': { name: 'Silent Cheats Rooted Safe', label: '1 Day' },
    '451': { name: 'Silent Cheats Rooted Safe', label: '3 Days' },
    '452': { name: 'Silent Cheats Rooted Safe', label: '7 Days' },
    '453': { name: 'Silent Cheats Rooted Safe', label: '14 Days' },
    '454': { name: 'Silent Cheats Rooted Safe', label: '28 Days' },
    '204': { name: 'SilentX Android + IOS', label: '1 Hour' },
    '205': { name: 'SilentX Android + IOS', label: '3 Hours' },
    '206': { name: 'SLIENT CHEATS PROXY', label: '1 Hour' },
    '207': { name: 'SLIENT CHEATS PROXY', label: '3 Hours' },
    '208': { name: 'SLIENT CHEATS PROXY', label: '6 Hours' },
    '209': { name: 'SLIENT CHEATS PROXY', label: '12 Hours' },
    '210': { name: 'SLIENT CHEATS PROXY', label: '24 Hours' },
    '211': { name: 'SLIENT CHEATS PROXY', label: '72 Hours' },
    '212': { name: 'SLIENT CHEATS PROXY', label: '168 Days' },
    '382': { name: 'Spider root', label: '1 Day' },
    '383': { name: 'Spider root', label: '7 Days' },
    '384': { name: 'Spider root', label: '15 Days' },
    '385': { name: 'Spider root', label: '30 Days' },
    '214': { name: 'ST MOD ROOT', label: '3 Days' },
    '215': { name: 'ST MOD ROOT', label: '7 Days' },
    '216': { name: 'ST MOD ROOT', label: '15 Days' },
    '217': { name: 'ST MOD ROOT', label: '30 Days' },
    '218': { name: 'TITAN MOD ROOT', label: '1 Day' },
    '219': { name: 'TITAN MOD ROOT', label: '7 Days' },
    '220': { name: 'TITAN MOD ROOT', label: '15 Days' },
    '221': { name: 'TITAN MOD ROOT', label: '30 Days' },
    '222': { name: 'VEXNEX IOS IPA', label: '1 Hour' },
    '223': { name: 'VEXNEX IOS IPA', label: '30 Days' },
    '332': { name: 'VOID ABSTRAL Pc', label: '1 Day' },
    '365': { name: 'VOID ABSTRAL Pc', label: '1 Day (ID #365)' },
    '333': { name: 'VOID ABSTRAL Pc', label: '7 Days' },
    '366': { name: 'VOID ABSTRAL Pc', label: '7 Days (ID #366)' },
    '334': { name: 'VOID ABSTRAL Pc', label: '30 Days' },
    '367': { name: 'VOID ABSTRAL Pc', label: '30 Days (ID #367)' },
    '455': { name: 'VORTEX STREAMER ROOT', label: '3 Days' },
    '456': { name: 'VORTEX STREAMER ROOT', label: '7 Days' },
    '457': { name: 'VORTEX STREAMER ROOT', label: '14 Days' },
    '458': { name: 'VORTEX STREAMER ROOT', label: '30 Days' },
    '288': { name: 'Vyrtx Android + IOS', label: '1 Hour' },
    '289': { name: 'Vyrtx Android + IOS', label: '3 Hours' },
    '290': { name: 'Vyrtx Android + IOS', label: '6 Hours' },
    '291': { name: 'Vyrtx Android + IOS', label: '12 Hours' },
    '292': { name: 'Vyrtx Android + IOS', label: '1 Day' },
    '293': { name: 'Vyrtx Android + IOS', label: '3 Days' },
    '294': { name: 'Vyrtx Android + IOS', label: '7 Days' },
    '295': { name: 'Vyrtx Android + IOS', label: '30 Days' },
    '399': { name: 'X Cheats non root', label: '1 Day' },
    '400': { name: 'X Cheats non root', label: '3 Days' },
    '401': { name: 'X Cheats non root', label: '7 Days' },
    '402': { name: 'X Cheats non root', label: '15 Days' },
    '347': { name: 'X ONE MODS NON ROOT', label: '1 Day' },
    '348': { name: 'X ONE MODS NON ROOT', label: '3 Days' },
    '349': { name: 'X ONE MODS NON ROOT', label: '7 Days' },
    '350': { name: 'X ONE MODS NON ROOT', label: '30 Days' },
    '229': { name: 'Xreg Android + IOS', label: '1 Hour' },
    '230': { name: 'Xreg Android + IOS', label: '3 Hours' },
    '231': { name: 'Xreg Android + IOS', label: '6 Hours' },
    '232': { name: 'Xreg Android + IOS', label: '12 Hours' },
    '233': { name: 'Xreg Android + IOS', label: '1 Day' },
    '234': { name: 'Xreg Android + IOS', label: '3 Days' },
    '235': { name: 'ZenReg External IOS', label: '1 Day' },
    '236': { name: 'ZenReg External IOS', label: '2 Days' },
    '237': { name: 'ZenReg External IOS', label: '3 Days' },
    '238': { name: 'ZenReg External IOS', label: '7 Days' },
    '239': { name: 'ZenReg External IOS', label: '30 Days' },
    '296': { name: 'ZRAX PANEL NONROOT', label: '1 Day' },
    '297': { name: 'ZRAX PANEL NONROOT', label: '3 Days' },
    '298': { name: 'ZRAX PANEL NONROOT', label: '7 Days' },
    '299': { name: 'ZYRO PANEL', label: '1 Hour' },
    '300': { name: 'ZYRO PANEL', label: '3 Hours' },
    '301': { name: 'ZYRO PANEL', label: '6 Hours' },
    '302': { name: 'ZYRO PANEL', label: '24 Hours' },
    '303': { name: 'ZYRO PANEL', label: '168 Hours' },
    '304': { name: 'ZYTRON PRO', label: '1 Day' },
    '305': { name: 'ZYTRON PRO', label: '7 Days' },
    '306': { name: 'ZYTRON PRO', label: '15 Days' },
    '307': { name: 'ZYTRON PRO', label: '30 Days' }
  }
};

function lookupMappedProduct(sup, rawId) {
  const key = String(rawId ?? '').trim();
  if (!key) return null;
  const candidates = [
    String(sup?.id || '').toLowerCase(),
    String(sup?.name || '').toLowerCase()
  ];
  for (const k of candidates) {
    if (!k) continue;
    const table = SUPPLIER_ID_MAP[k] || Object.entries(SUPPLIER_ID_MAP).find(([alias]) => k.includes(alias))?.[1];
    if (table && table[key]) return table[key];
  }
  return SUPPLIER_ID_MAP.garenaupdate?.[key] || null;
}

function splitDurationFromName(rawName) {
  const name = String(rawName || '').trim();
  if (!name) return { baseName: 'สินค้าไม่มีชื่อ', pkgLabel: '' };

  let m = name.match(/^(.*?)\s*[-–—|:/(]\s*(\d+\s*(?:ชม\.?|ชั่วโมง|hr|hrs|hour|hours|วัน|day|days|เดือน|month|months|ปี|year|years))\s*\)?$/i);
  if (m && m[1] && m[2]) {
    return { baseName: m[1].trim(), pkgLabel: m[2].trim() };
  }

  m = name.match(/^(.*?)\s+(\d+\s*(?:ชม\.?|ชั่วโมง|hr|hrs|hour|hours|วัน|day|days|เดือน|month|months|ปี|year|years))$/i);
  if (m && m[1] && m[2]) {
    return { baseName: m[1].trim(), pkgLabel: m[2].trim() };
  }

  return { baseName: name, pkgLabel: '' };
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
      const rawId = i.id ?? i.product_id ?? i.service_id ?? i.uuid ?? idx;
      const scopedId = activeSuppliers.length > 1 ? `${sup.id}:${rawId}` : String(rawId);
      const mapped = lookupMappedProduct(sup, rawId);

      const groupField = String(i.group_name || i.parent_name || i.product_group || i.app || i.game || '').trim();
      const rawName = String(
        i.name || i.title || i.product_name || i.product_title ||
        i.service || i.service_name || i.item_name || i.package_name ||
        (groupField ? `${groupField} ${i.duration || i.time || i.period || ''}`.trim() : '') ||
        ''
      ).trim() || `สินค้า #${rawId}`;

      const split = splitDurationFromName(rawName);
      const baseName = mapped?.name || groupField || split.baseName;
      const pkgLabelFromItem = mapped?.label || String(i.duration || i.time || i.period || i.package_label || i.label || split.pkgLabel || '').trim();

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
        'base_price',
        'rate'
      ]);
      const rawCost = exactNum((rawCostNum ?? 0) * rate);

      const explicitGroup = i.group_id ?? i.parent_id ?? null;
      const isUnknownName = /^สินค้า #\d+$/i.test(baseName) || baseName === 'สินค้าไม่มีชื่อ';
      const groupKey = explicitGroup
        ? `grp:${sup.id}:${explicitGroup}`
        : (isUnknownName
            ? `id:${sup.id}:${rawId}`
            : `name:${sup.id}:${baseName.toLowerCase()}`);

      const rawPkgs = i.packages || i.variants || i.options || i.plans || i.durations || i.tiers || i.skus;
      const pkgs = Array.isArray(rawPkgs) && rawPkgs.length
        ? rawPkgs.map((pkg, pIdx) => {
            const pkgRawId = pkg.id ?? pkg.code ?? null;
            const pkgMapped = lookupMappedProduct(sup, pkgRawId);
            const pkgCostNum = pickFirstNumber(pkg, [
              'cost_price',
              'costPrice',
              'cost',
              'price',
              'unit_price',
              'reseller_price',
              'agent_price',
              'base_price',
              'rate'
            ]);
            return {
              id: activeSuppliers.length > 1 ? `${sup.id}:${pkgRawId ?? `${rawId}-pkg-${pIdx}`}` : (pkgRawId ?? `${rawId}-pkg-${pIdx}`),
              rawId: pkgRawId,
              rawCode: pkg.code ?? null,
              supplierId: sup.id,
              supplierName: sup.name,
              label: pkgMapped?.label || pkg.name || pkg.label || pkg.duration || pkg.title || '',
              stock: exactNum(pkg.stock ?? pkg.qty ?? pkg.quantity ?? baseStock ?? 99),
              costPrice: exactNum((pkgCostNum ?? rawCostNum ?? 0) * rate)
            };
          }).filter(pk => Boolean(pk.label))
        : (pkgLabelFromItem ? [{
            id: scopedId,
            rawId: i.id ?? i.product_id ?? i.service_id ?? null,
            rawCode: i.code ?? null,
            supplierId: sup.id,
            supplierName: sup.name,
            label: pkgLabelFromItem,
            stock: baseStock,
            costPrice: rawCost
          }] : []);

      if (!pkgs.length) return;

      if (!groupedMap.has(groupKey)) {
        groupedMap.set(groupKey, {
          id: explicitGroup ? (activeSuppliers.length > 1 ? `${sup.id}:${explicitGroup}` : explicitGroup) : scopedId,
          rawProductId: explicitGroup || rawId,
          supplierId: sup.id,
          supplierName: sup.name,
          name: baseName,
          description: i.description || i.detail || i.subtitle || '',
          image: i.image || i.thumbnail || i.cover || i.img || i.icon || '',
          badge: i.badge || i.tag || (i.popular || i.is_popular ? 'ยอดนิยม' : ''),
          category: i.category || i.platform || i.game || 'ทั่วไป',
          popular: Boolean(i.popular || i.is_popular || i.featured),
          rawPackages: []
        });
        groupOrder.push(groupKey);
      }

      const entry = groupedMap.get(groupKey);
      if (!entry.image && (i.image || i.thumbnail || i.cover || i.img || i.icon)) {
        entry.image = i.image || i.thumbnail || i.cover || i.img || i.icon;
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

    const basePkgList = g.rawPackages
      .map(pk => {
        const pkOv = pkgOverrides[String(pk.id)] || {};
        const enabledPkg = pkOv.enabled !== false;
        if (!includeDisabled && !enabledPkg) return null;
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
          stock: (isDisabled || !enabledPkg) ? 0 : exactNum(pk.stock ?? 0),
          costPrice: cost,
          normalPrice,
          vipPrice,
          customNormalPrice,
          customVipPrice,
          enabled: enabledPkg,
          attached: false,
          tierPrice: activePrice,
          price: activePrice
        };
      })
      .filter(Boolean);

    const attachedList = Array.isArray(ov.attachedPackages)
      ? ov.attachedPackages
          .filter(att => includeDisabled || att.enabled !== false)
          .map(att => {
            const cost = exactNum(att.costPrice ?? 0);
            const customNormalPrice = parseOptionalPrice(att.normalPrice);
            const customVipPrice = parseOptionalPrice(att.vipPrice);
            const normalPrice = customNormalPrice !== null
              ? customNormalPrice
              : calcPriceWithMargin(cost, cfg.normalMarginType, cfg.normalMargin);
            const vipPrice = customVipPrice !== null
              ? customVipPrice
              : calcPriceWithMargin(cost, cfg.vipMarginType, cfg.vipMargin);
            const activePrice = tier === 'vip' ? vipPrice : normalPrice;
            return {
              id: att.id,
              rawId: att.rawId ?? att.sourcePkgId,
              rawCode: att.rawCode ?? null,
              supplierId: att.supplierId || g.supplierId,
              supplierName: att.supplierName || g.supplierName,
              label: att.label || `แพ็กเกจแนบ #${att.sourcePkgId}`,
              stock: (isDisabled || att.enabled === false) ? 0 : exactNum(att.stock ?? 99),
              costPrice: cost,
              normalPrice,
              vipPrice,
              customNormalPrice,
              customVipPrice,
              enabled: att.enabled !== false,
              attached: true,
              sourceProdId: att.sourceProdId,
              sourcePkgId: att.sourcePkgId,
              tierPrice: activePrice,
              price: activePrice
            };
          })
      : [];

    const pkgList = [...basePkgList, ...attachedList];
    const isListedForSale = isProductListedForSale(ov, pkgList);
    const effectiveDisabled = isDisabled || !isListedForSale || pkgList.length === 0;

    return {
      ...buildProductSummary(g.id, displayName, { ...g, category: displayCategory, image: displayImage }, pkgList, effectiveDisabled),
      listedForSale: isListedForSale,
      attachedPackages: Array.isArray(ov.attachedPackages) ? ov.attachedPackages : []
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
  const pkgIdValue = pkg.attached && pkg.sourcePkgId
    ? pkg.sourcePkgId
    : (pkg.rawId ?? (String(pkg.id).includes(':') ? String(pkg.id).split(':').slice(1).join(':') : pkg.id));
  const rawProdId = String(product.id).includes(':') ? String(product.id).split(':').slice(1).join(':') : product.id;
  const makeRef = () => `nxs_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const orderRef = makeRef();

  const basePayload = {
    ref: orderRef,
    variant_id: pkgIdValue,
    package_id: pkgIdValue,
    product_id: pkgIdValue || rawProdId,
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

  const cleanProdId = typeof productId === 'string' || typeof productId === 'number' ? String(productId).trim() : '';
  const cleanPkgId = typeof packageId === 'string' || typeof packageId === 'number' ? String(packageId).trim() : '';
  if (!cleanProdId && !cleanPkgId) {
    return { status: 400, body: { success: false, message: 'กรุณาระบุรายการสินค้าและแพ็กเกจ' } };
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
      String(x.id) === cleanProdId ||
      (Array.isArray(x.packages) && x.packages.some(pk => String(pk.id) === cleanProdId))
    );
    if (!p) return { status: 404, body: { success: false, message: 'ไม่พบรายการสินค้าที่เลือก' } };
    if (p.disabled || p.listedForSale === false) {
      return { status: 400, body: { success: false, message: 'สินค้ารายการนี้ปิดขายชั่วคราว' } };
    }

    const pkg =
      p.packages.find(x => String(x.id) === cleanPkgId && x.enabled !== false) ||
      p.packages.find(x => String(x.id) === cleanProdId && x.enabled !== false) ||
      p.packages.find(x => x.enabled !== false);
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

function calcChannelFee(amount, channel, cfg) {
  const gross = exactNum(amount);
  if (channel === 'truemoney') {
    const feeType = cfg.trueMoneyFeeType === 'percent' ? 'percent' : 'amount';
    const feeVal = Math.max(0, exactNum(cfg.trueMoneyFeeValue ?? DEFAULT_SLIP_VERIFY_FEE));
    const fee = feeType === 'percent' ? exactNum((gross * feeVal) / 100) : feeVal;
    return { fee, feeType, feeValue: feeVal };
  }
  const fee = Math.max(0, exactNum(cfg.bankSlipFee ?? DEFAULT_SLIP_VERIFY_FEE));
  return { fee, feeType: 'amount', feeValue: fee };
}

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const channel = String(req.body.channel || 'bank').toLowerCase().trim() === 'truemoney' ? 'truemoney' : 'bank';
  const minTopup = channel === 'truemoney' ? cfg.trueMoneyMinTopup : cfg.bankMinTopup;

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

  const targetTmPhone = normalizePhone(cfg.trueMoneyNumber || DEFAULT_TRUEMONEY_NUMBER);
  let resp = null;
  let data = null;

  if (channel === 'truemoney') {
    const checkCondition = {
      checkDuplicate: true,
      ...(targetTmPhone ? { checkReceiver: [{ mobileNumber: targetTmPhone }] } : {})
    };

    if (parsedImg) {
      let mp = buildMultipartFileBody(
        'file',
        `slip.${parsedImg.ext}`,
        parsedImg.mime,
        parsedImg.buf,
        { payload: JSON.stringify({ checkCondition }) }
      );
      resp = await axios.post(`${cfg.slip2goApiUrl}/api/verify-slip/truemoney/image`, mp.body, {
        headers: { ...authHeaders, 'Content-Type': mp.contentType },
        timeout: 15000,
        validateStatus: () => true
      });
      data = resp.data && typeof resp.data === 'object' ? resp.data : null;

      if (!isSlip2GoPassed(resp, data)) {
        mp = buildMultipartFileBody(
          'file',
          `slip.${parsedImg.ext}`,
          parsedImg.mime,
          parsedImg.buf,
          { payload: JSON.stringify(checkCondition) }
        );
        resp = await axios.post(`${cfg.slip2goApiUrl}/api/verify-slip/truemoney/image`, mp.body, {
          headers: { ...authHeaders, 'Content-Type': mp.contentType },
          timeout: 15000,
          validateStatus: () => true
        });
        data = resp.data && typeof resp.data === 'object' ? resp.data : null;
      }

      if (!isSlip2GoPassed(resp, data)) {
        mp = buildMultipartFileBody('file', `slip.${parsedImg.ext}`, parsedImg.mime, parsedImg.buf);
        resp = await axios.post(`${cfg.slip2goApiUrl}/api/verify-slip/truemoney/image`, mp.body, {
          headers: { ...authHeaders, 'Content-Type': mp.contentType },
          timeout: 15000,
          validateStatus: () => true
        });
        data = resp.data && typeof resp.data === 'object' ? resp.data : null;
      }
    }

    if (!isSlip2GoPassed(resp, data) && parsedImg) {
      resp = await axios.post(
        `${cfg.slip2goApiUrl}/api/verify-slip/truemoney/image`,
        { payload: { imageBase64: parsedImg.cleaned, checkCondition } },
        { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
      );
      data = resp.data && typeof resp.data === 'object' ? resp.data : null;
    }

    if (!isSlip2GoPassed(resp, data) && qrText) {
      resp = await axios.post(
        `${cfg.slip2goApiUrl}/api/verify-slip/truemoney/qr-code`,
        { payload: { qrCode: qrText.slice(0, 1000), checkCondition } },
        { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
      );
      data = resp.data && typeof resp.data === 'object' ? resp.data : null;
    }
  } else {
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
  }

  if (!resp || !data) {
    return res.status(502).json({ success: false, slip2goStatus: resp?.status, message: 'Slip2Go ตอบกลับไม่ถูกต้อง' });
  }

  const code = String(data.code ?? '').trim();
  if (!isSlip2GoPassed(resp, data)) {
    const rawMsg = String(data.message || data.msg || '');
    const isNameMismatch = /name|receiver|account|mobile|phone|เบอร์|ชื่อ|บัญชี|ไม่ตรง/i.test(rawMsg);
    const isDuplicate = /duplicate|used|ซ้ำ|ใช้งานไปแล้ว/i.test(rawMsg) || code === '409001';
    return res.status(isDuplicate ? 409 : 400).json({
      success: false,
      slip2goStatus: resp.status,
      code: code || undefined,
      reason: isDuplicate ? 'duplicate' : (isNameMismatch ? 'name_mismatch' : 'invalid'),
      message: isDuplicate
        ? 'สลิปนี้ถูกใช้งานไปแล้ว ไม่สามารถเติมซ้ำได้'
        : (isNameMismatch
            ? (channel === 'truemoney' ? 'เบอร์ TrueMoney ผู้รับบนสลิปไม่ตรงกับเบอร์ร้านค้า' : 'ชื่อบัญชีผู้รับบนสลิปไม่ตรงกับบัญชีร้านค้า')
            : (code === '400002'
                ? 'ไฟล์รูปสลิปไม่ถูกต้อง (File is Incorrect.) ลองอัปโหลดรูปสลิปต้นฉบับ JPG/PNG ที่ไม่ถูกบีบอัดหรือแคปซ้อน'
                : (rawMsg || 'ตรวจสอบสลิปไม่สำเร็จ')))
    });
  }

  if (channel === 'truemoney' && targetTmPhone) {
    const sd = getSlipData(data);
    const recvMobile = normalizePhone(
      sd?.receiver?.mobileNumber ||
      sd?.receiver?.phone ||
      sd?.receiver?.account?.proxy?.account ||
      sd?.receiver?.account?.bank?.account ||
      sd?.mobileNumber ||
      ''
    );
    if (recvMobile && recvMobile.length >= 9 && !recvMobile.endsWith(targetTmPhone.slice(-4))) {
      return res.status(400).json({
        success: false,
        reason: 'name_mismatch',
        message: `เบอร์ผู้รับบนสลิปไม่ตรงกับ TrueMoney ของร้าน (${targetTmPhone})`
      });
    }
  }

  const amount = getSlipAmount(data);
  if (!(amount > 0 && amount <= 1000000)) {
    return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องบนสลิป' });
  }

  const { fee, feeType, feeValue } = calcChannelFee(amount, channel, cfg);
  const netAmount = exactNum(amount - fee);
  if (!(netAmount > 0)) {
    return res.status(400).json({
      success: false,
      message: `ยอดโอน ${formatMoney(amount)} บาท น้อยกว่าค่าธรรมเนียม/ค่าตรวจสอบสลิป ${formatMoney(fee)} บาท`
    });
  }
  if (netAmount < minTopup) {
    return res.status(400).json({
      success: false,
      message: `ยอดสุทธิหลังหักค่าตรวจสอบ ${formatMoney(netAmount)} บาท น้อยกว่าขั้นต่ำ ${formatMoney(minTopup)} บาท`
    });
  }

  const refId = getSlipRef(data);
  if (!refId) return res.status(400).json({ success: false, message: 'ไม่พบหมายเลขอ้างอิงสลิป' });

  const claimed = await db('SET', 'slip_ref:' + refId, JSON.stringify({ u, channel, amount, netAmount, fee, feeType, feeValue, at: Date.now() }), 'NX', 'EX', 86400 * 30);
  if (!claimed) return res.status(409).json({ success: false, reason: 'duplicate', message: 'สลิปนี้ถูกใช้งานไปแล้ว ไม่สามารถเติมซ้ำได้' });

  const balance = await atomicAddBalance(u, netAmount);
  const unlocked = await markVerifiedIfQualified(u, netAmount, minTopup);

  const t = {
    id: crypto.randomUUID(),
    u,
    channel,
    amount: netAmount,
    grossAmount: amount,
    fee,
    feeType,
    feeValue,
    ref: `slip2go:${channel === 'truemoney' ? 'tmn:' : ''}${refId}`,
    status: 'approved',
    at: Date.now()
  };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);

  return res.json({ success: true, channel, amount: netAmount, grossAmount: amount, fee, feeType, feeValue, refId, balance, unlocked, minTopup });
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
      message: `กรุณาเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนสร้างคีย์ API`
    });
  }

  const existingHashes = await db('SMEMBERS', 'apikeys_h:' + u).catch(() => []);
  const existingList = Array.isArray(existingHashes) ? existingHashes.map(String).filter(Boolean) : [];
  if (existingList.length >= MAX_API_KEYS_PER_USER) {
    return res.status(400).json({
      success: false,
      message: `สร้างคีย์ API ได้สูงสุด ${MAX_API_KEYS_PER_USER} คีย์ต่อบัญชี`
    });
  }

  const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  const keyHash = hashApiKey(newKey);
  const maskedKey = maskApiKeyValue(newKey);
  const rec = {
    keyHash,
    maskedKey,
    user: u,
    name: keyName,
    allowedIps,
    createdAt: Date.now(),
    lastUsedAt: null
  };

  await db('SET', 'apikey_h:' + keyHash, JSON.stringify(rec));
  await db('SADD', 'apikeys_h:' + u, keyHash);

  res.json({
    success: true,
    apiKey: newKey,
    maskedKey,
    name: keyName,
    allowedIps,
    message: 'สร้างคีย์ API เรียบร้อยแล้ว กรุณาคัดลอกเก็บไว้ทันที (ระบบจะไม่แสดงคีย์เต็มซ้ำอีก)'
  });
}));

app.delete('/api/my-api-key', auth, h(async (req, res) => {
  const u = req.user;
  const target = String(req.body?.apiKey || req.query?.apiKey || '').trim();
  if (!target) {
    return res.status(400).json({ success: false, message: 'ไม่พบคีย์ API ที่ต้องการลบ' });
  }

  let targetHash = target;
  if (target.startsWith('nxs_')) {
    targetHash = hashApiKey(target);
  }

  const rawRec = await db('GET', 'apikey_h:' + targetHash).catch(() => null);
  const rec = parseApiKeyRecord(rawRec, targetHash);
  if (!rec || rec.user !== u) {
    return res.status(404).json({ success: false, message: 'ไม่พบคีย์ API ในบัญชีนี้' });
  }

  await db('DEL', 'apikey_h:' + targetHash).catch(() => {});
  await db('SREM', 'apikeys_h:' + u, targetHash).catch(() => {});
  res.json({ success: true, message: 'ลบ API Key เรียบร้อยแล้ว' });
}));

app.get('/api/v1/balance', apiKeyAuth, h(async (req, res) => {
  res.json({ success: true, username: req.user, tier: req.tier, balance: req.balance });
}));

app.get('/api/v1/products', apiKeyAuth, h(async (req, res) => {
  try {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const raw = await getProducts(forceRefresh, null, req.tier, false);
    const list = getResellerProducts(raw);
    res.json({ success: true, tier: req.tier, products: list, data: list });
  } catch (e) {
    console.error('v1 products error:', e.message);
    res.status(502).json({ success: false, message: 'ไม่สามารถโหลดรายการสินค้าได้ในขณะนี้' });
  }
}));

app.post('/api/v1/order', apiKeyAuth, h(async (req, res) => {
  const result = await executePurchase({
    u: req.user,
    productId: req.body.product_id ?? req.body.productId ?? req.body.group_id,
    packageId: req.body.package_id ?? req.body.packageId ?? req.body.variant_id ?? req.body.option_id,
    quantity: req.body.quantity ?? req.body.qty ?? 1,
    sourceLabel: 'API',
    apiKeyMeta: req.apiKeyMeta,
    userTier: req.tier
  });
  res.status(result.status).json(result.body);
}));

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const suppliersSafe = (cfg.suppliers || []).map(s => ({
    id: s.id,
    name: s.name,
    baseUrl: s.baseUrl,
    hasToken: Boolean(s.token),
    authMode: s.authMode,
    authHeader: s.authHeader,
    currency: s.currency,
    exchangeRate: s.exchangeRate,
    balanceDivisor: s.balanceDivisor,
    productsPath: s.productsPath,
    balancePath: s.balancePath,
    orderPath: s.orderPath,
    enabled: s.enabled !== false
  }));
  res.json({
    success: true,
    settings: {
      bankName: cfg.bankName,
      bankAccount: cfg.bankAccount,
      accountName: cfg.accountName,
      trueMoneyNumber: cfg.trueMoneyNumber,
      trueMoneyName: cfg.trueMoneyName,
      adminNote: cfg.adminNote,
      minTopup: cfg.minTopup,
      bankMinTopup: cfg.bankMinTopup,
      bankSlipFee: cfg.bankSlipFee,
      bankNote: cfg.bankNote,
      trueMoneyMinTopup: cfg.trueMoneyMinTopup,
      trueMoneyFeeType: cfg.trueMoneyFeeType,
      trueMoneyFeeValue: cfg.trueMoneyFeeValue,
      trueMoneyNote: cfg.trueMoneyNote,
      normalMarginType: cfg.normalMarginType,
      normalMargin: cfg.normalMargin,
      resellerMarginType: cfg.normalMarginType,
      resellerMargin: cfg.normalMargin,
      vipMarginType: cfg.vipMarginType,
      vipMargin: cfg.vipMargin,
      disabledProductIds: cfg.disabledProductIds,
      announcement: cfg.announcement,
      suppliers: suppliersSafe,
      productOverrides: cfg.productOverrides,
      slip2goApiUrl: cfg.slip2goApiUrl,
      hasSlip2goSecret: cfg.hasSlip2goSecret,
      slipEnabled: cfg.slipEnabled,
      updatedAt: cfg.updatedAt,
      updatedBy: cfg.updatedBy
    }
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const current = await getStoreSettings();
  const b = req.body || {};

  const nextBankName = b.bankName !== undefined ? String(b.bankName).trim().slice(0, 100) : current.bankName;
  const nextBankAccount = b.bankAccount !== undefined ? String(b.bankAccount).trim().slice(0, 80) : current.bankAccount;
  const nextAccountName = b.accountName !== undefined ? String(b.accountName).trim().slice(0, 120) : current.accountName;
  const nextTrueMoneyNumber = b.trueMoneyNumber !== undefined ? normalizePhone(b.trueMoneyNumber).slice(0, 15) : current.trueMoneyNumber;
  const nextTrueMoneyName = b.trueMoneyName !== undefined ? String(b.trueMoneyName).trim().slice(0, 120) : current.trueMoneyName;
  const nextAdminNote = b.adminNote !== undefined ? String(b.adminNote).trim().slice(0, 500) : current.adminNote;

  let nextMinTopup = current.minTopup;
  if (b.minTopup !== undefined) {
    const n = Number(b.minTopup);
    if (!Number.isFinite(n) || n < 0 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำต้องอยู่ระหว่าง 0 ถึง 100,000 บาท' });
    }
    nextMinTopup = exactNum(n);
  }

  let nextBankMinTopup = current.bankMinTopup;
  if (b.bankMinTopup !== undefined) {
    const n = Number(b.bankMinTopup);
    if (!Number.isFinite(n) || n < 0 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำธนาคารต้องอยู่ระหว่าง 0 ถึง 100,000 บาท' });
    }
    nextBankMinTopup = exactNum(n);
  }

  let nextBankSlipFee = current.bankSlipFee;
  if (b.bankSlipFee !== undefined) {
    const n = Number(b.bankSlipFee);
    if (!Number.isFinite(n) || n < 0 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ค่าตรวจสอบสลิปธนาคารไม่ถูกต้อง' });
    }
    nextBankSlipFee = exactNum(n);
  }

  const nextBankNote = b.bankNote !== undefined ? String(b.bankNote).trim().slice(0, 500) : current.bankNote;

  let nextTmMinTopup = current.trueMoneyMinTopup;
  if (b.trueMoneyMinTopup !== undefined) {
    const n = Number(b.trueMoneyMinTopup);
    if (!Number.isFinite(n) || n < 0 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำ TrueMoney ต้องอยู่ระหว่าง 0 ถึง 100,000 บาท' });
    }
    nextTmMinTopup = exactNum(n);
  }

  const nextTmFeeType = b.trueMoneyFeeType !== undefined
    ? (String(b.trueMoneyFeeType).toLowerCase() === 'percent' ? 'percent' : 'amount')
    : current.trueMoneyFeeType;

  let nextTmFeeValue = current.trueMoneyFeeValue;
  if (b.trueMoneyFeeValue !== undefined) {
    const n = Number(b.trueMoneyFeeValue);
    if (!Number.isFinite(n) || n < 0 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ค่าธรรมเนียม TrueMoney ไม่ถูกต้อง' });
    }
    nextTmFeeValue = exactNum(n);
  }

  const nextTmNote = b.trueMoneyNote !== undefined ? String(b.trueMoneyNote).trim().slice(0, 500) : current.trueMoneyNote;

  const rawNormalType = b.resellerMarginType ?? b.normalMarginType ?? b.shopMarginType;
  const nextNormalType = rawNormalType !== undefined
    ? (String(rawNormalType).toLowerCase() === 'percent' ? 'percent' : 'amount')
    : current.normalMarginType;

  const rawNormalVal = b.resellerMargin ?? b.normalMargin ?? b.shopMargin;
  let nextNormalMargin = current.normalMargin;
  if (rawNormalVal !== undefined) {
    const n = Number(rawNormalVal);
    if (!Number.isFinite(n) || n < -100000 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ค่าบวกกำไรตัวแทนปกติไม่ถูกต้อง' });
    }
    nextNormalMargin = exactNum(n);
  }

  const nextVipType = b.vipMarginType !== undefined
    ? (String(b.vipMarginType).toLowerCase() === 'percent' ? 'percent' : 'amount')
    : current.vipMarginType;

  let nextVipMargin = current.vipMargin;
  if (b.vipMargin !== undefined) {
    const n = Number(b.vipMargin);
    if (!Number.isFinite(n) || n < -100000 || n > 100000) {
      return res.status(400).json({ success: false, message: 'ค่าบวกกำไรตัวแทน VIP ไม่ถูกต้อง' });
    }
    nextVipMargin = exactNum(n);
  }

  const nextDisabled = Array.isArray(b.disabledProductIds)
    ? [...new Set(b.disabledProductIds.map(x => String(x).trim()).filter(Boolean))].slice(0, 500)
    : current.disabledProductIds;

  const nextAnnouncement = b.announcement !== undefined
    ? String(b.announcement).trim().slice(0, 240)
    : current.announcement;

  let nextSuppliers = current.suppliers;
  if (Array.isArray(b.suppliers)) {
    const existingById = new Map((current.suppliers || []).map(s => [String(s.id), s]));
    nextSuppliers = normalizeSuppliers(
      b.suppliers.map(s => {
        const prev = existingById.get(String(s?.id || ''));
        return {
          ...prev,
          ...s,
          token: String(s?.token || '').trim() || prev?.token || ''
        };
      })
    );
  }

  let nextOverrides = current.productOverrides;
  if (b.productOverrides && typeof b.productOverrides === 'object') {
    const normalizedPatch = normalizeProductOverrides(b.productOverrides);
    nextOverrides = { ...current.productOverrides };
    for (const [k, v] of Object.entries(normalizedPatch)) {
      const prev = nextOverrides[k] || {};
      nextOverrides[k] = {
        ...prev,
        ...v,
        packages: v.packages !== undefined
          ? { ...(prev.packages || {}), ...v.packages }
          : prev.packages,
        attachedPackages: v.attachedPackages !== undefined
          ? v.attachedPackages
          : prev.attachedPackages
      };
    }
  }

  const nextSlipUrl = b.slip2goApiUrl !== undefined
    ? String(b.slip2goApiUrl).trim().replace(/\/+$/, '').slice(0, 300) || 'https://connect.slip2go.com'
    : current.slip2goApiUrl;

  const nextSlipSecret = b.slip2goSecretKey !== undefined && String(b.slip2goSecretKey).trim()
    ? String(b.slip2goSecretKey).trim().slice(0, 400)
    : (current.slip2goSecretKey || '');

  const payload = {
    bankName: nextBankName,
    bankAccount: nextBankAccount,
    accountName: nextAccountName,
    trueMoneyNumber: nextTrueMoneyNumber,
    trueMoneyName: nextTrueMoneyName,
    adminNote: nextAdminNote,
    minTopup: nextMinTopup,
    bankMinTopup: nextBankMinTopup,
    bankSlipFee: nextBankSlipFee,
    bankNote: nextBankNote,
    trueMoneyMinTopup: nextTmMinTopup,
    trueMoneyFeeType: nextTmFeeType,
    trueMoneyFeeValue: nextTmFeeValue,
    trueMoneyNote: nextTmNote,
    normalMarginType: nextNormalType,
    normalMargin: nextNormalMargin,
    resellerMarginType: nextNormalType,
    resellerMargin: nextNormalMargin,
    shopMarginType: nextNormalType,
    shopMargin: nextNormalMargin,
    vipMarginType: nextVipType,
    vipMargin: nextVipMargin,
    disabledProductIds: nextDisabled,
    announcement: nextAnnouncement,
    suppliers: nextSuppliers,
    productOverrides: nextOverrides,
    slip2goApiUrl: nextSlipUrl,
    slip2goSecretKey: nextSlipSecret,
    updatedAt: Date.now(),
    updatedBy: req.user
  };

  await db('SET', 'store:settings', JSON.stringify(payload));
  productCache = { items: null, expiresAt: 0 };

  res.json({
    success: true,
    settings: {
      bankName: payload.bankName,
      bankAccount: payload.bankAccount,
      accountName: payload.accountName,
      trueMoneyNumber: payload.trueMoneyNumber,
      trueMoneyName: payload.trueMoneyName,
      adminNote: payload.adminNote,
      minTopup: payload.minTopup,
      bankMinTopup: payload.bankMinTopup,
      bankSlipFee: payload.bankSlipFee,
      bankNote: payload.bankNote,
      trueMoneyMinTopup: payload.trueMoneyMinTopup,
      trueMoneyFeeType: payload.trueMoneyFeeType,
      trueMoneyFeeValue: payload.trueMoneyFeeValue,
      trueMoneyNote: payload.trueMoneyNote,
      normalMarginType: payload.normalMarginType,
      normalMargin: payload.normalMargin,
      resellerMarginType: payload.normalMarginType,
      resellerMargin: payload.normalMargin,
      shopMarginType: payload.normalMarginType,
      shopMargin: payload.normalMargin,
      vipMarginType: payload.vipMarginType,
      vipMargin: payload.vipMargin,
      disabledProductIds: payload.disabledProductIds,
      announcement: payload.announcement,
      suppliers: payload.suppliers.map(s => ({
        id: s.id,
        name: s.name,
        baseUrl: s.baseUrl,
        hasToken: Boolean(s.token),
        authMode: s.authMode,
        authHeader: s.authHeader,
        currency: s.currency,
        exchangeRate: s.exchangeRate,
        balanceDivisor: s.balanceDivisor,
        productsPath: s.productsPath,
        balancePath: s.balancePath,
        orderPath: s.orderPath,
        enabled: s.enabled !== false
      })),
      productOverrides: payload.productOverrides,
      slip2goApiUrl: payload.slip2goApiUrl,
      hasSlip2goSecret: Boolean(payload.slip2goSecretKey),
      slipEnabled: Boolean(payload.slip2goSecretKey),
      updatedAt: payload.updatedAt,
      updatedBy: payload.updatedBy
    }
  });
}));

app.post('/api/admin/supplier-test', auth, admin, h(async (req, res) => {
  const current = await getStoreSettings();
  const rawSup = req.body?.supplier || {};
  const prev = (current.suppliers || []).find(s => String(s.id) === String(rawSup.id || ''));
  const sup = normalizeSuppliers([{
    ...prev,
    ...rawSup,
    token: String(rawSup.token || '').trim() || prev?.token || ''
  }])[0];

  if (!sup || !sup.baseUrl) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุ Base URL ของค่าย API' });
  }

  try {
    const prodRes = await fetchSupplierProductsWithFallback(sup);
    let bal = null;
    try {
      const balRes = await fetchSupplierBalanceWithFallback(sup);
      bal = balRes.balance;
    } catch {}
    res.json({
      success: true,
      supplierId: sup.id,
      productCount: prodRes.list.length,
      balance: bal,
      endpoint: prodRes.url
    });
  } catch (e) {
    res.status(400).json({
      success: false,
      message: `เชื่อมต่อไม่สำเร็จ: ${e.message}`
    });
  }
}));

app.get('/api/admin/supplier-balances', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const activeSuppliers = getActiveSuppliers(cfg);
  const balances = {};

  await Promise.all(
    activeSuppliers.map(async sup => {
      try {
        const r = await fetchSupplierBalanceWithFallback(sup);
        balances[sup.id] = r.balance;
      } catch {
        balances[sup.id] = null;
      }
    })
  );

  res.json({ success: true, balances });
}));

app.get('/api/admin/products', auth, admin, h(async (req, res) => {
  try {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const cfg = await getStoreSettings();
    const list = await getProducts(forceRefresh, cfg, 'normal', true);
    const overrides = cfg.productOverrides || {};
    const enriched = list.map(p => {
      const ov = overrides[String(p.id)] || {};
      const pkgOvMap = ov.packages && typeof ov.packages === 'object' ? ov.packages : {};
      return {
        ...p,
        customName: ov.name || '',
        customCategory: ov.category || '',
        customImage: ov.image || '',
        listedForSale: Boolean(p.listedForSale),
        attachedPackages: Array.isArray(ov.attachedPackages) ? ov.attachedPackages : [],
        packages: (p.packages || []).map(pk => {
          const pkOv = pkgOvMap[String(pk.id)] || {};
          return {
            ...pk,
            enabled: pk.attached ? (pk.enabled !== false) : (pkOv.enabled !== false),
            customNormalPrice: parseOptionalPrice(pkOv.normalPrice),
            customVipPrice: parseOptionalPrice(pkOv.vipPrice)
          };
        })
      };
    });
    res.json({
      success: true,
      products: enriched,
      disabledProductIds: cfg.disabledProductIds,
      normalMarginType: cfg.normalMarginType,
      normalMargin: cfg.normalMargin,
      vipMarginType: cfg.vipMarginType,
      vipMargin: cfg.vipMargin
    });
  } catch (e) {
    console.error('admin products error:', e.message);
    res.status(502).json({ success: false, message: 'ไม่สามารถโหลดรายการสินค้าจากซัพพลายเออร์ได้', products: [] });
  }
}));

app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
  const userSet = await db('SMEMBERS', 'users:all').catch(() => []);
  const users = [...new Set([...(Array.isArray(userSet) ? userSet : []), ADMIN].filter(Boolean))];
  const userRows = [];
  let totalBalance = 0;

  for (const u of users) {
    const rec = await getUserRecord(u);
    if (!rec) continue;
    const bal = exactNum(await db('GET', 'bal:' + u));
    const tier = await getUserTier(u);
    const verifyState = await db('GET', 'reg_verify:' + u);
    totalBalance = exactNum(totalBalance + bal);
    userRows.push({
      username: u,
      balance: bal,
      tier,
      pwVersion: rec.pwVersion || 0,
      verified: verifyState !== 'pending'
    });
  }

  userRows.sort((a, b) => b.balance - a.balance);

  const rawOrders = await db('LRANGE', 'orders:all', 0, 99).catch(() => []);
  const orders = (Array.isArray(rawOrders) ? rawOrders : []).map(r => {
    try { return JSON.parse(r); } catch { return null; }
  }).filter(Boolean);

  res.json({ success: true, totalBalance, users: userRows, orders });
}));

app.post('/api/admin/create-user', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const pw = String(req.body.password || '');
  const tier = String(req.body.tier || 'normal').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
  const initialBalance = exactNum(req.body.initialBalance ?? 0);
  const unlocked = req.body.unlocked !== false;

  if (!/^[a-z0-9_]{3,24}$/.test(u)) {
    return res.status(400).json({ success: false, message: 'ชื่อผู้ใช้ต้องเป็น a-z, 0-9, _ ความยาว 3-24 ตัวอักษร' });
  }
  if (pw.length < 6 || pw.length > 128) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร' });
  }
  if (!Number.isFinite(initialBalance) || initialBalance < 0 || initialBalance > 10000000) {
    return res.status(400).json({ success: false, message: 'ยอดเงินเริ่มต้นไม่ถูกต้อง' });
  }

  const exists = await getUserRecord(u);
  if (exists) {
    return res.status(409).json({ success: false, message: 'มีชื่อผู้ใช้นี้อยู่ในระบบแล้ว' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPwAsync(pw, salt);
  await db('SET', 'user:' + u, JSON.stringify({ salt, hash, pwVersion: 0 }));
  await db('SET', 'bal:' + u, String(initialBalance));
  await db('SET', 'tier:' + u, tier);
  await db('SET', 'reg_verify:' + u, unlocked ? 'verified' : 'pending');
  await db('SADD', 'users:all', u).catch(() => {});

  res.json({ success: true, username: u, tier, balance: initialBalance, unlocked });
}));

app.post('/api/admin/tier', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const tier = String(req.body.tier || '').toLowerCase().trim();
  if (!u || !['normal', 'vip'].includes(tier)) {
    return res.status(400).json({ success: false, message: 'ระบุชื่อผู้ใช้หรือยศไม่ถูกต้อง (normal / vip)' });
  }
  const userRec = await getUserRecord(u);
  if (!userRec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

  await db('SET', 'tier:' + u, tier);
  await db('SADD', 'users:all', u).catch(() => {});
  res.json({ success: true, username: u, tier });
}));

app.post('/api/admin/user-password', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const newPw = String(req.body.newPassword || '');
  if (!u || newPw.length < 6 || newPw.length > 128) {
    return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้และรหัสผ่านใหม่อย่างน้อย 6 ตัวอักษร' });
  }
  const userRec = await getUserRecord(u);
  if (!userRec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPwAsync(newPw, salt);
  const nextVersion = (Number(userRec.pwVersion) || 0) + 1;
  await db('SET', 'user:' + u, JSON.stringify({ salt, hash, pwVersion: nextVersion }));
  await db('SADD', 'users:all', u).catch(() => {});

  res.json({ success: true, username: u, pwVersion: nextVersion, message: 'รีเซ็ตรหัสผ่านเรียบร้อยแล้ว' });
}));

app.post('/api/admin/clear-tokens', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  if (!u) return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
  const userRec = await getUserRecord(u);
  if (!userRec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

  const hashes = await db('SMEMBERS', 'apikeys_h:' + u).catch(() => []);
  const list = Array.isArray(hashes) ? hashes.map(String).filter(Boolean) : [];
  for (const hKey of list) {
    await db('DEL', 'apikey_h:' + hKey).catch(() => {});
  }
  await db('DEL', 'apikeys_h:' + u).catch(() => {});

  const nextVersion = (Number(userRec.pwVersion) || 0) + 1;
  await db('SET', 'user:' + u, JSON.stringify({
    salt: userRec.salt,
    hash: userRec.hash,
    pwVersion: nextVersion
  }));

  res.json({ success: true, username: u, clearedCount: list.length, pwVersion: nextVersion });
}));

app.get('/api/admin/balance-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'bal_logs:all', 0, 49);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.get('/api/admin/verify-logs', auth, admin, h(async (req, res) => {
  const rows = await db('LRANGE', 'verify_logs:all', 0, 49);
  res.json({ success: true, logs: rows.map(JSON.parse) });
}));

app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const amount = exactNum(req.body.amount);
  const mode = req.body.mode === 'set' ? 'set' : 'adjust';
  const note = String(req.body.note || '').trim().slice(0, 120);
  if (!u || !Number.isFinite(amount)) return res.status(400).json({ success: false, message: 'ข้อมูลไม่ถูกต้อง' });

  const currentBal = exactNum(await db('GET', 'bal:' + u));
  let newBal = currentBal;
  let delta = 0;

  if (mode === 'set') {
    if (amount < 0) return res.status(400).json({ success: false, message: 'ยอดคงเหลือต้องไม่ต่ำกว่า 0' });
    newBal = amount;
    delta = exactNum(newBal - currentBal);
    await db('SET', 'bal:' + u, String(newBal));
  } else {
    delta = amount;
    newBal = await atomicAddBalance(u, delta);
  }

  const cfg = await getStoreSettings();
  if (newBal >= cfg.minTopup) {
    await db('SET', 'reg_verify:' + u, 'verified');
  }
  await db('SADD', 'users:all', u).catch(() => {});

  const logEntry = {
    id: crypto.randomUUID(),
    admin: req.user,
    user: u,
    mode,
    amount: delta,
    balanceAfter: newBal,
    note,
    at: Date.now()
  };
  await db('LPUSH', 'bal_logs:' + u, JSON.stringify(logEntry));
  await db('LPUSH', 'bal_logs:all', JSON.stringify(logEntry));

  res.json({ success: true, username: u, balance: newBal, delta });
}));

app.post('/api/admin/verify-unlock', auth, admin, h(async (req, res) => {
  const u = cleanUser(req.body.username);
  const action = req.body.action === 'lock' ? 'lock' : 'unlock';
  const note = String(req.body.note || '').trim().slice(0, 120);
  if (!u) return res.status(400).json({ success: false, message: 'ไม่พบชื่อผู้ใช้' });

  await db('SET', 'reg_verify:' + u, action === 'lock' ? 'pending' : 'verified');
  await db('SADD', 'users:all', u).catch(() => {});
  const logEntry = { id: crypto.randomUUID(), admin: req.user, user: u, action, note, at: Date.now() };
  await db('LPUSH', 'verify_logs:all', JSON.stringify(logEntry));

  res.json({ success: true, username: u, unlocked: action !== 'lock' });
}));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

module.exports = app;
