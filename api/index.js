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

function normalizeProductOverrides(rawOverrides) {
  if (!rawOverrides || typeof rawOverrides !== 'object') return {};
  const out = {};
  for (const [key, val] of Object.entries(rawOverrides)) {
    const k = String(key || '').trim();
    if (!k || !val || typeof val !== 'object') continue;
    const normalPrice = parseOptionalPrice(val.normalPrice);
    const vipPrice = parseOptionalPrice(val.vipPrice);
    const attachedPackages = Array.isArray(val.attachedPackages)
      ? val.attachedPackages
          .filter(att => att && typeof att === 'object' && att.id)
          .map(att => ({
            id: String(att.id).trim().slice(0, 120),
            rawId: att.rawId ?? null,
            rawCode: att.rawCode ?? null,
            supplierId: String(att.supplierId || '').trim().slice(0, 60),
            supplierName: String(att.supplierName || '').trim().slice(0, 80),
            sourceProductId: String(att.sourceProductId || '').trim().slice(0, 80),
            sourceProductName: String(att.sourceProductName || '').trim().slice(0, 120),
            label: String(att.label || 'แพ็กเกจแนบ').trim().slice(0, 100),
            stock: Math.max(0, exactNum(att.stock ?? 99)),
            costPrice: Math.max(0, exactNum(att.costPrice ?? 0)),
            normalPrice: parseOptionalPrice(att.normalPrice) ?? 0,
            vipPrice: parseOptionalPrice(att.vipPrice) ?? 0,
            enabled: att.enabled !== false
          }))
      : undefined;

    out[k] = {
      name: String(val.name || '').trim().slice(0, 140),
      category: String(val.category || '').trim().slice(0, 80),
      image: String(val.image || '').trim().slice(0, 500),
      normalPrice,
      vipPrice,
      packages: val.packages && typeof val.packages === 'object' ? val.packages : undefined,
      attachedPackages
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
    '194': { name: 'SHARK APKMOD', label: '1 Day' },
    '195': { name: 'SHARK APKMOD', label: '7 Days' },
    '196': { name: 'SHARK APKMOD', label: '15 Days' },
    '197': { name: 'SHARK APKMOD', label: '30 Days' },
    '434': { name: 'SHIELD MOD APK', label: '1 Day' },
    '435': { name: 'SHIELD MOD APK', label: '3 Days' },
    '436': { name: 'SHIELD MOD APK', label: '7 Days' },
    '437': { name: 'SHIELD MOD APK', label: '15 Days' },
    '438': { name: 'SHIELD MOD APK', label: '30 Days' },
    '198': { name: 'SILENT APKMOD', label: '1 Day' },
    '199': { name: 'SILENT APKMOD', label: '7 Days' },
    '200': { name: 'SILENT APKMOD', label: '15 Days' },
    '201': { name: 'SILENT APKMOD', label: '30 Days' },
    '425': { name: 'SKYFALL PROXY IOS', label: '1 Day' },
    '426': { name: 'SKYFALL PROXY IOS', label: '7 Days' },
    '330': { name: 'SKYFALL PROXY IOS', label: '30 Days' },
    '202': { name: 'Sniper ff Root', label: '3 Days' },
    '203': { name: 'Sniper ff Root', label: '7 Days' },
    '204': { name: 'Sniper ff Root', label: '15 Days' },
    '205': { name: 'Sniper ff Root', label: '30 Days' },
    '206': { name: 'SOLO PRO IOS', label: '1 Day' },
    '207': { name: 'SOLO PRO IOS', label: '7 Days' },
    '208': { name: 'SOLO PRO IOS', label: '15 Days' },
    '209': { name: 'SOLO PRO IOS', label: '30 Days' },
    '210': { name: 'SOLO X APKMOD', label: '1 Day' },
    '211': { name: 'SOLO X APKMOD', label: '7 Days' },
    '212': { name: 'SOLO X APKMOD', label: '15 Days' },
    '213': { name: 'SOLO X APKMOD', label: '30 Days' },
    '446': { name: 'SPARKLE IOS', label: '1 Day' },
    '447': { name: 'SPARKLE IOS', label: '7 Days' },
    '448': { name: 'SPARKLE IOS', label: '30 Days' },
    '214': { name: 'TEAM LK APKMOD', label: '1 Day' },
    '215': { name: 'TEAM LK APKMOD', label: '7 Days' },
    '216': { name: 'TEAM LK APKMOD', label: '15 Days' },
    '217': { name: 'TEAM LK APKMOD', label: '30 Days' },
    '494': { name: 'TEAM LK PROXY IOS', label: '1 Day' },
    '495': { name: 'TEAM LK PROXY IOS', label: '7 Days' },
    '496': { name: 'TEAM LK PROXY IOS', label: '30 Days' },
    '218': { name: 'TEAM LK ROOT', label: '1 Day' },
    '219': { name: 'TEAM LK ROOT', label: '7 Days' },
    '220': { name: 'TEAM LK ROOT', label: '15 Days' },
    '221': { name: 'TEAM LK ROOT', label: '30 Days' },
    '222': { name: 'TEAM LK VIP IOS', label: '1 Day' },
    '223': { name: 'TEAM LK VIP IOS', label: '7 Days' },
    '224': { name: 'TEAM LK VIP IOS', label: '30 Days' },
    '412': { name: 'TERAX MODS ROOT', label: '1 Hour' },
    '413': { name: 'TERAX MODS ROOT', label: '3 Hours' },
    '414': { name: 'TERAX MODS ROOT', label: '6 Hours' },
    '415': { name: 'TERAX MODS ROOT', label: '12 Hours' },
    '416': { name: 'TERAX MODS ROOT', label: '1 Day' },
    '417': { name: 'TERAX MODS ROOT', label: '3 Days' },
    '418': { name: 'TERAX MODS ROOT', label: '7 Days' },
    '419': { name: 'TERAX MODS ROOT', label: '15 Days' },
    '420': { name: 'TERAX MODS ROOT', label: '30 Days' },
    '225': { name: 'ULTRA MOD APK', label: '1 Day' },
    '226': { name: 'ULTRA MOD APK', label: '7 Days' },
    '227': { name: 'ULTRA MOD APK', label: '15 Days' },
    '228': { name: 'ULTRA MOD APK', label: '30 Days' },
    '229': { name: 'VANGUARD APKMOD', label: '1 Day' },
    '230': { name: 'VANGUARD APKMOD', label: '7 Days' },
    '231': { name: 'VANGUARD APKMOD', label: '15 Days' },
    '232': { name: 'VANGUARD APKMOD', label: '30 Days' },
    '233': { name: 'VENOM APKMOD', label: '1 Day' },
    '234': { name: 'VENOM APKMOD', label: '7 Days' },
    '235': { name: 'VENOM APKMOD', label: '15 Days' },
    '236': { name: 'VENOM APKMOD', label: '30 Days' },
    '237': { name: 'VENOM PROXY IOS', label: '1 Day' },
    '238': { name: 'VENOM PROXY IOS', label: '7 Days' },
    '239': { name: 'VENOM PROXY IOS', label: '15 Days' },
    '240': { name: 'VENOM PROXY IOS', label: '30 Days' },
    '241': { name: 'VENOM ROOT', label: '1 Day' },
    '242': { name: 'VENOM ROOT', label: '7 Days' },
    '243': { name: 'VENOM ROOT', label: '15 Days' },
    '244': { name: 'VENOM ROOT', label: '30 Days' },
    '245': { name: 'VENOM X IOS', label: '1 Day' },
    '246': { name: 'VENOM X IOS', label: '7 Days' },
    '247': { name: 'VENOM X IOS', label: '15 Days' },
    '248': { name: 'VENOM X IOS', label: '30 Days' },
    '249': { name: 'VIPER APKMOD', label: '1 Day' },
    '250': { name: 'VIPER APKMOD', label: '7 Days' },
    '251': { name: 'VIPER APKMOD', label: '15 Days' },
    '252': { name: 'VIPER APKMOD', label: '30 Days' },
    '253': { name: 'VIPER IOS', label: '1 Day' },
    '254': { name: 'VIPER IOS', label: '7 Days' },
    '255': { name: 'VIPER IOS', label: '15 Days' },
    '256': { name: 'VIPER IOS', label: '30 Days' },
    '373': { name: 'Vortex Root', label: '1 Day' },
    '374': { name: 'Vortex Root', label: '7 Days' },
    '375': { name: 'Vortex Root', label: '15 Days' },
    '376': { name: 'Vortex Root', label: '30 Days' },
    '257': { name: 'WARU AIMBOT ROOT', label: '1 Day' },
    '258': { name: 'WARU AIMBOT ROOT', label: '7 Days' },
    '259': { name: 'WARU AIMBOT ROOT', label: '15 Days' },
    '260': { name: 'WARU AIMBOT ROOT', label: '30 Days' },
    '421': { name: 'WARU APKMOD', label: '1 Day' },
    '422': { name: 'WARU APKMOD', label: '7 Days' },
    '423': { name: 'WARU APKMOD', label: '15 Days' },
    '424': { name: 'WARU APKMOD', label: '30 Days' },
    '261': { name: 'WARU CHEATS ROOT', label: '1 Day' },
    '262': { name: 'WARU CHEATS ROOT', label: '7 Days' },
    '263': { name: 'WARU CHEATS ROOT', label: '15 Days' },
    '264': { name: 'WARU CHEATS ROOT', label: '30 Days' },
    '265': { name: 'WARU EXTERNAL', label: '1 Day' },
    '266': { name: 'WARU EXTERNAL', label: '7 Days' },
    '267': { name: 'WARU EXTERNAL', label: '15 Days' },
    '268': { name: 'WARU EXTERNAL', label: '30 Days' },
    '439': { name: 'WARU FFH4X IOS', label: '1 Day' },
    '442': { name: 'WARU FFH4X IOS', label: '7 Days' },
    '443': { name: 'WARU FFH4X IOS', label: '30 Days' },
    '269': { name: 'WARU IPHONE', label: '1 Day' },
    '270': { name: 'WARU IPHONE', label: '7 Days' },
    '271': { name: 'WARU IPHONE', label: '15 Days' },
    '272': { name: 'WARU IPHONE', label: '30 Days' },
    '273': { name: 'WARU PC', label: '1 Day' },
    '274': { name: 'WARU PC', label: '7 Days' },
    '275': { name: 'WARU PC', label: '15 Days' },
    '276': { name: 'WARU PC', label: '30 Days' },
    '277': { name: 'WARU PROXY IOS', label: '1 Day' },
    '278': { name: 'WARU PROXY IOS', label: '7 Days' },
    '279': { name: 'WARU PROXY IOS', label: '15 Days' },
    '280': { name: 'WARU PROXY IOS', label: '30 Days' },
    '281': { name: 'WARU ROOT', label: '1 Day' },
    '282': { name: 'WARU ROOT', label: '7 Days' },
    '283': { name: 'WARU ROOT', label: '15 Days' },
    '284': { name: 'WARU ROOT', label: '30 Days' },
    '285': { name: 'WOLF APKMOD', label: '1 Day' },
    '286': { name: 'WOLF APKMOD', label: '7 Days' },
    '287': { name: 'WOLF APKMOD', label: '15 Days' },
    '288': { name: 'WOLF APKMOD', label: '30 Days' },
    '289': { name: 'WOLF ROOT', label: '1 Day' },
    '290': { name: 'WOLF ROOT', label: '7 Days' },
    '291': { name: 'WOLF ROOT', label: '15 Days' },
    '292': { name: 'WOLF ROOT', label: '30 Days' },
    '293': { name: 'XMOD APKMOD', label: '1 Day' },
    '294': { name: 'XMOD APKMOD', label: '7 Days' },
    '295': { name: 'XMOD APKMOD', label: '15 Days' },
    '296': { name: 'XMOD APKMOD', label: '30 Days' },
    '297': { name: 'XMOD ROOT', label: '1 Day' },
    '298': { name: 'XMOD ROOT', label: '7 Days' },
    '299': { name: 'XMOD ROOT', label: '15 Days' },
    '300': { name: 'XMOD ROOT', label: '30 Days' },
    '301': { name: 'ZOLO APKMOD', label: '1 Day' },
    '302': { name: 'ZOLO APKMOD', label: '7 Days' },
    '303': { name: 'ZOLO APKMOD', label: '15 Days' },
    '304': { name: 'ZOLO APKMOD', label: '30 Days' }
  }
};

function resolveSupplierMeta(rawId) {
  const key = String(rawId || '').trim();
  const mapped = SUPPLIER_ID_MAP.garenaupdate[key];
  if (mapped) return mapped;
  return null;
}

function normalizeProductList(rawList, sup = null) {
  const supId = String(sup?.id || 'ENV_DEFAULT');
  const supName = String(sup?.name || 'ซัพพลายเออร์');
  const rate = exactNum(sup?.exchangeRate || 1) > 0 ? exactNum(sup.exchangeRate) : 1;
  const currency = String(sup?.currency || 'THB').toUpperCase();

  return rawList.map((p, i) => {
    const rawId = p.id ?? p.product_id ?? p.slug ?? i;
    const namespacedProdId = `${supId}:${rawId}`;
    const rawVars = Array.isArray(p.variants) ? p.variants : (Array.isArray(p.packages) ? p.packages : []);

    const mappedVars = rawVars.length
      ? rawVars.map((v, j) => {
          const vRawId = v.id ?? v.variant_id ?? v.package_id ?? v.code ?? v.slug ?? `${rawId}_${j}`;
          const rawCost = pickFirstNumber(v, ['cost_price', 'cost', 'price', 'reseller_price', 'amount', 'price_thb']) ?? 0;
          const costPrice = exactNum(rawCost * rate);
          const stock = exactNum(v.stock ?? v.available ?? v.quantity ?? v.qty ?? p.stock ?? 0);
          return {
            id: `${supId}:${vRawId}`,
            rawId: vRawId,
            rawCode: v.code ?? null,
            supplierId: supId,
            supplierName: supName,
            label: String(v.name || v.label || v.duration || v.title || `แพ็กเกจ ${j + 1}`).trim(),
            costPrice,
            stock
          };
        })
      : [{
          id: `${supId}:${rawId}`,
          rawId,
          rawCode: p.code ?? null,
          supplierId: supId,
          supplierName: supName,
          label: String(p.package_label || p.duration || 'มาตรฐาน').trim(),
          costPrice: exactNum((pickFirstNumber(p, ['cost_price', 'cost', 'price', 'reseller_price', 'amount', 'price_thb']) ?? 0) * rate),
          stock: exactNum(p.stock ?? p.available ?? p.quantity ?? 0)
        }];

    const meta = resolveSupplierMeta(rawId);
    const totalStock = mappedVars.reduce((sum, v) => sum + exactNum(v.stock), 0);
    const rawName = String(p.name || p.title || meta?.name || `สินค้า ${i + 1}`).trim();
    const rawImage = String(p.image || p.thumbnail || p.cover || p.icon || '').trim();

    return {
      id: namespacedProdId,
      rawId,
      supplierId: supId,
      supplierName: supName,
      supplierCurrency: currency,
      name: rawName,
      category: String(p.category || p.cat || p.group || '').trim(),
      description: String(p.description || p.desc || p.detail || '').trim(),
      image: rawImage,
      badge: String(p.badge || p.tag || '').trim(),
      popular: Boolean(p.popular || p.is_popular || p.featured),
      stock: totalStock,
      packages: mappedVars
    };
  });
}

async function fetchSupplierRawProducts(sup) {
  const client = createSupplierClient(sup);
  const url = resolveSupplierUrl(sup, sup.productsPath, P_PRODUCTS);
  const { data } = await client.get(url);
  const list = extractArrayFromPayload(data);
  return normalizeProductList(list, sup);
}

async function getRawProducts(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && Array.isArray(productCache.items) && productCache.expiresAt > now) {
    return productCache.items;
  }
  const cfg = await getStoreSettings();
  const activeSuppliers = getActiveSuppliers(cfg);
  if (!activeSuppliers.length) {
    productCache = { items: [], expiresAt: now + 5000 };
    return [];
  }

  const results = await Promise.allSettled(activeSuppliers.map(sup => fetchSupplierRawProducts(sup)));
  const merged = [];
  for (const r of results) {
    if (r.status === 'fulfilled' && Array.isArray(r.value)) {
      merged.push(...r.value);
    }
  }

  productCache = {
    items: merged,
    expiresAt: now + PRODUCT_CACHE_TTL_MS
  };
  return merged;
}

function getOverrideForProduct(overrides, p) {
  if (!overrides || typeof overrides !== 'object') return null;
  return overrides[String(p.id)] || overrides[String(p.rawId)] || null;
}

function buildCatalogProducts(rawList, cfg, tier = 'normal', includeUnlisted = false) {
  const overrides = cfg.productOverrides || {};
  const disabledSet = new Set((cfg.disabledProductIds || []).map(String));
  const isVip = String(tier || '').toLowerCase() === 'vip';
  const marginType = isVip ? cfg.vipMarginType : cfg.normalMarginType;
  const marginVal = isVip ? cfg.vipMargin : cfg.normalMargin;

  const out = [];
  for (const p of rawList) {
    const ov = getOverrideForProduct(overrides, p);
    const listedForSale = Boolean(ov);
    if (!includeUnlisted && !listedForSale) continue;

    const disabled = disabledSet.has(String(p.id)) || disabledSet.has(String(p.rawId));
    const pkgOverrides = ov?.packages && typeof ov.packages === 'object' ? ov.packages : {};
    const hasAnyExplicitPkgFlag = Object.values(pkgOverrides).some(
      po => po && (po.enabled === true || po.enabled === false)
    );

    const basePackages = (p.packages || []).map(pk => {
      const po = pkgOverrides[String(pk.id)] || pkgOverrides[String(pk.rawId)] || null;
      const customNormal = parseOptionalPrice(po?.normalPrice);
      const customVip = parseOptionalPrice(po?.vipPrice);
      const autoPrice = calcPriceWithMargin(pk.costPrice, marginType, marginVal);
      const normalPrice = customNormal !== null ? customNormal : calcPriceWithMargin(pk.costPrice, cfg.normalMarginType, cfg.normalMargin);
      const vipPrice = customVip !== null ? customVip : calcPriceWithMargin(pk.costPrice, cfg.vipMarginType, cfg.vipMargin);
      const price = isVip ? (customVip !== null ? customVip : autoPrice) : (customNormal !== null ? customNormal : autoPrice);
      const enabled = po && typeof po.enabled === 'boolean' ? po.enabled : (hasAnyExplicitPkgFlag ? true : true);

      return {
        ...pk,
        label: String(po?.label || pk.label).trim(),
        costPrice: pk.costPrice,
        normalPrice,
        vipPrice,
        customNormalPrice: customNormal,
        customVipPrice: customVip,
        customEnabled: po && typeof po.enabled === 'boolean' ? po.enabled : null,
        enabled,
        price
      };
    });

    const attachedList = Array.isArray(ov?.attachedPackages) ? ov.attachedPackages : [];
    const mappedAttached = attachedList.map(att => {
      const customNormal = parseOptionalPrice(att.normalPrice);
      const customVip = parseOptionalPrice(att.vipPrice);
      const autoPrice = calcPriceWithMargin(att.costPrice ?? 0, marginType, marginVal);
      const normalPrice = customNormal !== null ? customNormal : autoPrice;
      const vipPrice = customVip !== null ? customVip : normalPrice;
      const price = isVip ? (customVip !== null ? customVip : autoPrice) : (customNormal !== null ? customNormal : autoPrice);
      return {
        id: String(att.id),
        rawId: att.rawId ?? att.id,
        rawCode: att.rawCode ?? null,
        supplierId: String(att.supplierId || p.supplierId || ''),
        supplierName: String(att.supplierName || p.supplierName || ''),
        sourceProductId: String(att.sourceProductId || ''),
        sourceProductName: String(att.sourceProductName || ''),
        label: String(att.label || 'แพ็กเกจแนบ').trim(),
        costPrice: exactNum(att.costPrice ?? 0),
        stock: exactNum(att.stock ?? 99),
        normalPrice,
        vipPrice,
        customNormalPrice: customNormal,
        customVipPrice: customVip,
        customEnabled: att.enabled !== false,
        enabled: att.enabled !== false,
        isAttached: true,
        price
      };
    });

    const visiblePackages = includeUnlisted
      ? [...basePackages, ...mappedAttached]
      : [...basePackages.filter(pk => pk.enabled !== false), ...mappedAttached.filter(pk => pk.enabled !== false)];

    if (!includeUnlisted && disabled) continue;
    if (!includeUnlisted && !visiblePackages.length) continue;

    const totalStock = visiblePackages.reduce((sum, pk) => sum + exactNum(pk.stock), 0);
    const prices = visiblePackages.map(pk => exactNum(pk.price));
    const startPrice = prices.length ? Math.min(...prices) : 0;

    out.push({
      ...p,
      name: String(ov?.name || p.name).trim(),
      category: String(ov?.category || p.category).trim(),
      image: String(ov?.image || p.image).trim(),
      customName: ov?.name || '',
      customCategory: ov?.category || '',
      customImage: ov?.image || '',
      attachedPackages: mappedAttached,
      listedForSale,
      disabled,
      stock: totalStock,
      startPrice,
      packages: visiblePackages
    });
  }
  return out;
}

app.get('/api/products', auth, requireShopAccess, h(async (req, res) => {
  const forceRefresh = String(req.query.refresh || '') === '1';
  const cfg = await getStoreSettings();
  const raw = await getRawProducts(forceRefresh);
  const catalog = buildCatalogProducts(raw, cfg, req.tier, false);
  res.json({
    success: true,
    tier: req.tier,
    products: catalog
  });
}));

async function findSupplierForOrder(cfg, pkg, prod) {
  const active = getActiveSuppliers(cfg);
  const targetSupId = String(pkg?.supplierId || prod?.supplierId || '').trim();
  if (targetSupId) {
    const found = active.find(s => String(s.id) === targetSupId);
    if (found) return found;
  }
  return active[0] || null;
}

async function callSupplierOrder(cfg, prod, pkg, quantity) {
  const sup = await findSupplierForOrder(cfg, pkg, prod);
  const qty = Math.max(1, Math.min(50, Math.floor(Number(quantity) || 1)));
  const rawPackageId = pkg?.rawId ?? pkg?.id;
  const rawProductId = prod?.rawId ?? prod?.id;

  if (sup) {
    const client = createSupplierClient(sup);
    const url = resolveSupplierUrl(sup, sup.orderPath, P_ORDER);
    const payload = {
      product_id: rawProductId,
      package_id: rawPackageId,
      variant_id: rawPackageId,
      quantity: qty
    };
    const { data } = await client.post(url, payload);
    return data;
  }

  const { data } = await supplier.post(P_ORDER, {
    product_id: rawProductId,
    package_id: rawPackageId,
    quantity: qty
  });
  return data;
}

function extractKeysFromSupplierResponse(data) {
  const keys = [];
  if (!data) return keys;
  if (Array.isArray(data.keys)) keys.push(...data.keys);
  if (Array.isArray(data.data?.keys)) keys.push(...data.data.keys);
  if (data.key) keys.push(data.key);
  if (data.data?.key) keys.push(data.data.key);
  if (data.code) keys.push(data.code);
  if (data.data?.code) keys.push(data.data.code);
  return keys.map(k => String(k || '').trim()).filter(Boolean);
}

async function executePurchase({ username, tier, productId, packageId, quantity, source = 'WEB' }) {
  const qty = Math.max(1, Math.min(50, Math.floor(Number(quantity) || 1)));
  const cfg = await getStoreSettings();
  const raw = await getRawProducts(false);
  const catalog = buildCatalogProducts(raw, cfg, tier, false);

  const prod = catalog.find(p => String(p.id) === String(productId) || String(p.rawId) === String(productId));
  if (!prod) {
    return { status: 404, success: false, message: 'ไม่พบสินค้าที่ต้องการสั่งซื้อ' };
  }
  const pkg = (prod.packages || []).find(pk => String(pk.id) === String(packageId) || String(pk.rawId) === String(packageId));
  if (!pkg) {
    return { status: 404, success: false, message: 'ไม่พบแพ็กเกจที่ต้องการสั่งซื้อ' };
  }
  if (exactNum(pkg.stock ?? 0) < qty) {
    return { status: 400, success: false, message: 'สินค้าในแพ็กเกจนี้ไม่เพียงพอ' };
  }

  const unitPrice = exactNum(pkg.price ?? 0);
  const totalPrice = exactNum(unitPrice * qty);

  const deduct = await atomicDeductIfSufficient(username, totalPrice);
  if (!deduct.ok) {
    return { status: 400, success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอ กรุณาเติมเงินก่อนทำรายการ' };
  }

  let supData;
  try {
    supData = await callSupplierOrder(cfg, prod, pkg, qty);
  } catch (err) {
    await atomicAddBalance(username, totalPrice);
    const msg = err?.response?.data?.message || err?.message || 'ไม่สามารถสั่งซื้อจากค่ายต้นทางได้';
    return { status: 502, success: false, message: msg };
  }

  const okFlag = supData?.success !== false && !supData?.error;
  const keys = extractKeysFromSupplierResponse(supData);
  if (!okFlag && !keys.length) {
    await atomicAddBalance(username, totalPrice);
    return {
      status: 400,
      success: false,
      message: supData?.message || supData?.error || 'ค่ายต้นทางปฏิเสธคำสั่งซื้อ'
    };
  }

  const finalKeys = keys.length ? keys : [`ORDER#${Date.now().toString(36).toUpperCase()}`];
  const orderId = 'ORD_' + Date.now().toString(36) + '_' + crypto.randomBytes(2).toString('hex');
  const orderRecord = {
    id: orderId,
    user: username,
    name: `${prod.name} · ${pkg.label}${source === 'API' ? ' · API' : ''}`,
    productId: prod.id,
    packageId: pkg.id,
    qty,
    price: totalPrice,
    key: finalKeys.join('\n'),
    keys: finalKeys,
    source,
    at: Date.now()
  };

  await db('LPUSH', 'ol:' + username, JSON.stringify(orderRecord));
  await db('LPUSH', 'orders:all', JSON.stringify(orderRecord));
  await db('LTRIM', 'orders:all', 0, 499);
  productCache.expiresAt = 0;

  return {
    status: 200,
    success: true,
    order: orderRecord,
    balance: deduct.balance
  };
}

app.post('/api/buy', auth, requireShopAccess, h(async (req, res) => {
  const { productId, packageId, quantity } = req.body || {};
  if (!productId || !packageId) {
    return res.status(400).json({ success: false, message: 'กรุณาเลือกสินค้าและแพ็กเกจ' });
  }
  const result = await executePurchase({
    username: req.user,
    tier: req.tier,
    productId,
    packageId,
    quantity: quantity || 1,
    source: 'WEB'
  });
  res.status(result.status || 200).json(result);
}));

app.get('/api/orders', auth, h(async (req, res) => {
  const rawList = await db('LRANGE', 'ol:' + req.user, 0, 99);
  const orders = (Array.isArray(rawList) ? rawList : [])
    .map(x => { try { return JSON.parse(x); } catch { return null; } })
    .filter(Boolean);
  res.json({ success: true, orders });
}));

app.get('/api/topups', auth, h(async (req, res) => {
  const rawList = await db('LRANGE', 'tl:' + req.user, 0, 49);
  const topups = (Array.isArray(rawList) ? rawList : [])
    .map(x => { try { return JSON.parse(x); } catch { return null; } })
    .filter(Boolean);
  res.json({ success: true, topups });
}));

function extractSlipAmount(data) {
  const slip = data?.data || data;
  const raw =
    slip?.amount ??
    slip?.transferAmount ??
    slip?.price ??
    slip?.data?.amount ??
    0;
  return exactNum(raw);
}

function extractSlipRef(data) {
  const slip = data?.data || data;
  return String(
    slip?.transRef ||
    slip?.refId ||
    slip?.referenceId ||
    slip?.transactionId ||
    slip?.data?.transRef ||
    ''
  ).trim();
}

function computeTopupFeeAndNet(amount, channel, cfg) {
  const gross = exactNum(amount);
  const isTmn = channel === 'truemoney';
  if (isTmn) {
    const feeType = cfg.trueMoneyFeeType === 'percent' ? 'percent' : 'amount';
    const feeVal = exactNum(cfg.trueMoneyFeeValue ?? 0.5);
    const fee = feeType === 'percent' ? exactNum(gross * (feeVal / 100)) : feeVal;
    const net = Math.max(0, exactNum(gross - fee));
    return { gross, fee, net };
  }
  const fee = exactNum(cfg.bankSlipFee ?? 0.5);
  const net = Math.max(0, exactNum(gross - fee));
  return { gross, fee, net };
}

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const cfg = await getStoreSettings();
  if (!cfg.slip2goSecretKey) {
    return res.status(400).json({ success: false, message: 'ยังไม่ได้ตั้งค่า Slip2Go Secret Key' });
  }

  const imageBase64 = String(req.body?.imageBase64 || '').trim();
  const channel = req.body?.channel === 'truemoney' ? 'truemoney' : 'bank';
  if (!imageBase64) {
    return res.status(400).json({ success: false, message: 'กรุณาอัปโหลดรูปภาพสลิปโอนเงิน' });
  }

  const cleanedBase64 = imageBase64.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, '');
  const verifyUrl = `${cfg.slip2goApiUrl}/api/verify/qr-image-base64`;

  let slipRes;
  try {
    const { data } = await axios.post(
      verifyUrl,
      { imageBase64: cleanedBase64, checkDuplicate: true },
      {
        headers: {
          Authorization: `Bearer ${cfg.slip2goSecretKey}`,
          'Content-Type': 'application/json'
        },
        timeout: 20000
      }
    );
    slipRes = data;
  } catch (err) {
    const msg = err?.response?.data?.message || err?.message || 'ตรวจสอบสลิปไม่สำเร็จ';
    return res.status(400).json({ success: false, message: msg });
  }

  const grossAmount = extractSlipAmount(slipRes);
  const refId = extractSlipRef(slipRes);

  if (grossAmount <= 0) {
    return res.status(400).json({
      success: false,
      message: slipRes?.message || 'ไม่สามารถอ่านยอดเงินจากสลิปได้'
    });
  }

  if (refId) {
    const usedKey = 'slip:ref:' + refId;
    const exists = await db('GET', usedKey);
    if (exists) {
      return res.status(400).json({ success: false, message: 'สลิปนี้ถูกใช้งานไปแล้ว' });
    }
    await db('SET', usedKey, req.user);
  }

  // แก้บั๊กยอดขั้นต่ำ: เช็กขั้นต่ำจากยอดโอนจริงที่ >= minTopup แล้วหักค่าตรวจสอบสลิปออกเป็น netAmount
  // สมมุติขั้นต่ำ 20 และหัก 0.5 -> โอน 20.0 จะผ่านและเข้า 19.5 (ไม่เด้ง "น้อยกว่าขั้นต่ำ 20 บาท")
  const minRequired = channel === 'truemoney'
    ? exactNum(cfg.trueMoneyMinTopup ?? 20)
    : exactNum(cfg.bankMinTopup ?? cfg.minTopup ?? 20);

  if (grossAmount < minRequired) {
    return res.status(400).json({
      success: false,
      message: `ยอดโอน ${formatMoney(grossAmount)} บาท น้อยกว่าขั้นต่ำ ${formatMoney(minRequired)} บาท`
    });
  }

  const { gross, fee, net } = computeTopupFeeAndNet(grossAmount, channel, cfg);
  if (net <= 0) {
    return res.status(400).json({ success: false, message: 'ยอดเงินสุทธิหลังหักค่าตรวจสอบสลิปไม่เพียงพอ' });
  }

  const newBalance = await atomicAddBalance(req.user, net);
  await db('SET', 'reg_verify:' + req.user, 'verified');

  const topupRecord = {
    id: 'TOP_' + Date.now().toString(36),
    user: req.user,
    channel,
    grossAmount: gross,
    fee,
    amount: net,
    ref: refId || '-',
    status: 'approved',
    at: Date.now()
  };
  await db('LPUSH', 'tl:' + req.user, JSON.stringify(topupRecord));

  res.json({
    success: true,
    grossAmount: gross,
    fee,
    amount: net,
    refId,
    balance: newBalance
  });
}));

/* ================= RESELLER API KEYS ================= */
async function listUserApiKeys(username) {
  const clean = cleanUser(username);
  const rawIds = await db('SMEMBERS', 'apikeys:user:' + clean).catch(() => []);
  const ids = Array.isArray(rawIds) ? rawIds : [];
  const items = [];
  for (const id of ids) {
    const raw = await db('GET', 'apikey:meta:' + id);
    if (!raw) continue;
    try {
      const m = JSON.parse(raw);
      items.push({
        id,
        name: m.name || 'คีย์ API',
        maskedKey: m.maskedKey || 'nxs_••••••••',
        allowedIps: Array.isArray(m.allowedIps) ? m.allowedIps : [],
        createdAt: m.createdAt || null,
        lastUsedAt: m.lastUsedAt || null
      });
    } catch {}
  }
  return items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
}

app.get('/api/my-api-key', auth, h(async (req, res) => {
  const items = await listUserApiKeys(req.user);
  res.json({
    success: true,
    items,
    maxKeys: MAX_API_KEYS_PER_USER,
    clientIp: getClientIp(req)
  });
}));

app.post('/api/my-api-key', auth, h(async (req, res) => {
  const password = String(req.body?.password || '');
  const name = String(req.body?.name || '').trim().slice(0, 40) || 'คีย์ API';
  const allowedIps = parseIpList(req.body?.allowedIps || '');

  const userRec = req.userRec || (await getUserRecord(req.user));
  if (!userRec || !(await verifyPwAsync(password, userRec.salt, userRec.hash))) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
  }

  const existing = await listUserApiKeys(req.user);
  if (existing.length >= MAX_API_KEYS_PER_USER) {
    return res.status(400).json({ success: false, message: `สร้างคีย์ API ได้สูงสุด ${MAX_API_KEYS_PER_USER} คีย์` });
  }

  const rawKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
  const keyHash = hashApiKey(rawKey);
  const meta = {
    username: req.user,
    name,
    maskedKey: maskApiKeyValue(rawKey),
    allowedIps,
    createdAt: Date.now(),
    lastUsedAt: null
  };

  await db('SET', 'apikey:hash:' + keyHash, JSON.stringify({ id: keyHash, username: req.user }));
  await db('SET', 'apikey:meta:' + keyHash, JSON.stringify(meta));
  await db('SADD', 'apikeys:user:' + req.user, keyHash);

  res.json({
    success: true,
    apiKey: rawKey,
    id: keyHash,
    message: 'สร้างคีย์ API เรียบร้อยแล้ว'
  });
}));

app.delete('/api/my-api-key', auth, h(async (req, res) => {
  const targetId = String(req.body?.apiKey || req.query?.id || '').trim();
  if (!targetId) return res.status(400).json({ success: false, message: 'ไม่ระบุคีย์ที่ต้องการลบ' });

  const rawMeta = await db('GET', 'apikey:meta:' + targetId);
  if (rawMeta) {
    try {
      const m = JSON.parse(rawMeta);
      if (m.username !== req.user && req.user !== ADMIN) {
        return res.status(403).json({ success: false, message: 'ไม่มีสิทธิ์ลบคีย์นี้' });
      }
    } catch {}
  }

  await db('DEL', 'apikey:hash:' + targetId);
  await db('DEL', 'apikey:meta:' + targetId);
  await db('SREM', 'apikeys:user:' + req.user, targetId);
  res.json({ success: true, message: 'ลบ API Key เรียบร้อยแล้ว' });
}));

async function authApiKey(req, res, next) {
  try {
    const headerKey = String(req.headers['x-api-key'] || '').trim();
    const authHdr = String(req.headers.authorization || '').trim();
    const bearerKey = authHdr.toLowerCase().startsWith('bearer ') ? authHdr.slice(7).trim() : '';
    const rawKey = headerKey || bearerKey;
    if (!rawKey) return res.status(401).json({ success: false, message: 'Missing API key' });

    const keyHash = hashApiKey(rawKey);
    const rawLink = await db('GET', 'apikey:hash:' + keyHash);
    if (!rawLink) return res.status(401).json({ success: false, message: 'Invalid API key' });

    const link = JSON.parse(rawLink);
    const rawMeta = await db('GET', 'apikey:meta:' + keyHash);
    const meta = rawMeta ? JSON.parse(rawMeta) : {};

    const clientIp = getClientIp(req);
    const allowedIps = Array.isArray(meta.allowedIps) ? meta.allowedIps : [];
    if (allowedIps.length && clientIp && !allowedIps.includes(clientIp)) {
      return res.status(403).json({ success: false, message: 'IP not allowed' });
    }

    req.apiUser = cleanUser(link.username);
    req.apiKeyId = keyHash;
    meta.lastUsedAt = Date.now();
    await db('SET', 'apikey:meta:' + keyHash, JSON.stringify(meta)).catch(() => {});
    next();
  } catch {
    res.status(401).json({ success: false, message: 'Unauthorized' });
  }
}

app.get('/api/v1/balance', authApiKey, h(async (req, res) => {
  const bal = exactNum(await db('GET', 'bal:' + req.apiUser));
  const tier = await getUserTier(req.apiUser);
  res.json({ success: true, username: req.apiUser, tier, balance: bal });
}));

app.get('/api/v1/products', authApiKey, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const tier = await getUserTier(req.apiUser);
  const raw = await getRawProducts(false);
  const catalog = buildCatalogProducts(raw, cfg, tier, false);
  res.json({ success: true, tier, products: catalog });
}));

app.post('/api/v1/order', authApiKey, h(async (req, res) => {
  const productId = req.body?.product_id ?? req.body?.productId;
  const packageId = req.body?.package_id ?? req.body?.packageId;
  const quantity = req.body?.quantity ?? 1;
  if (!productId || !packageId) {
    return res.status(400).json({ success: false, message: 'product_id and package_id are required' });
  }
  const tier = await getUserTier(req.apiUser);
  const result = await executePurchase({
    username: req.apiUser,
    tier,
    productId,
    packageId,
    quantity,
    source: 'API'
  });
  res.status(result.status || 200).json(result);
}));

/* ================= ADMIN ENDPOINTS ================= */
app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
  const members = await db('SMEMBERS', 'users:all').catch(() => []);
  const users = [];
  let totalBalance = 0;
  for (const u of Array.isArray(members) ? members : []) {
    const clean = cleanUser(u);
    const bal = exactNum(await db('GET', 'bal:' + clean));
    const tier = await getUserTier(clean);
    const rec = await getUserRecord(clean);
    totalBalance = exactNum(totalBalance + bal);
    users.push({ username: clean, balance: bal, tier, pwVersion: rec?.pwVersion ?? 0 });
  }
  const rawOrders = await db('LRANGE', 'orders:all', 0, 99).catch(() => []);
  const orders = (Array.isArray(rawOrders) ? rawOrders : [])
    .map(x => { try { return JSON.parse(x); } catch { return null; } })
    .filter(Boolean);
  res.json({ success: true, totalBalance, users, orders });
}));

app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const safeSuppliers = (cfg.suppliers || []).map(s => ({
    ...s,
    hasToken: Boolean(s.token),
    token: ''
  }));
  res.json({
    success: true,
    settings: {
      ...cfg,
      slip2goSecretKey: '',
      suppliers: safeSuppliers
    }
  });
}));

app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
  const body = req.body || {};
  let current = {};
  try {
    const raw = await db('GET', 'store:settings');
    if (raw) current = JSON.parse(raw);
  } catch {}

  const next = { ...current };

  const stringFields = [
    'bankName', 'bankAccount', 'accountName',
    'trueMoneyNumber', 'trueMoneyName',
    'bankNote', 'trueMoneyNote', 'adminNote',
    'announcement', 'slip2goApiUrl',
    'resellerMarginType', 'vipMarginType'
  ];
  for (const f of stringFields) {
    if (body[f] !== undefined) next[f] = String(body[f] || '').trim();
  }

  const numFields = [
    'minTopup', 'bankMinTopup', 'bankSlipFee',
    'trueMoneyMinTopup', 'trueMoneyFeeValue',
    'resellerMargin', 'vipMargin'
  ];
  for (const f of numFields) {
    if (body[f] !== undefined && Number.isFinite(Number(body[f]))) {
      next[f] = exactNum(body[f]);
    }
  }

  if (body.trueMoneyFeeType !== undefined) {
    next.trueMoneyFeeType = String(body.trueMoneyFeeType).toLowerCase() === 'percent' ? 'percent' : 'amount';
  }

  if (body.slip2goSecretKey) {
    next.slip2goSecretKey = String(body.slip2goSecretKey).trim();
  }

  if (Array.isArray(body.disabledProductIds)) {
    next.disabledProductIds = body.disabledProductIds.map(String);
  }

  if (Array.isArray(body.suppliers)) {
    const existingById = new Map((Array.isArray(current.suppliers) ? current.suppliers : []).map(s => [String(s.id), s]));
    next.suppliers = body.suppliers.map((s, idx) => {
      const id = String(s?.id || `SUP_${idx + 1}`).trim();
      const prev = existingById.get(id);
      const token = String(s?.token || '').trim() || String(prev?.token || '').trim();
      return { ...s, id, token };
    });
  }

  if (body.productOverrides && typeof body.productOverrides === 'object') {
    const prevOv = current.productOverrides && typeof current.productOverrides === 'object' ? current.productOverrides : {};
    next.productOverrides = { ...prevOv, ...body.productOverrides };
  }

  next.updatedAt = Date.now();
  next.updatedBy = req.user;

  await db('SET', 'store:settings', JSON.stringify(next));
  productCache.expiresAt = 0;

  const cfg = await getStoreSettings();
  res.json({
    success: true,
    settings: {
      ...cfg,
      slip2goSecretKey: '',
      suppliers: (cfg.suppliers || []).map(s => ({ ...s, hasToken: Boolean(s.token), token: '' }))
    }
  });
}));

app.get('/api/admin/products', auth, admin, h(async (req, res) => {
  const forceRefresh = String(req.query.refresh || '') === '1';
  const cfg = await getStoreSettings();
  const raw = await getRawProducts(forceRefresh);
  const products = buildCatalogProducts(raw, cfg, 'normal', true);
  res.json({ success: true, products });
}));

app.post('/api/admin/supplier-test', auth, admin, h(async (req, res) => {
  const supInput = req.body?.supplier || {};
  const cfg = await getStoreSettings();
  const existing = (cfg.suppliers || []).find(s => String(s.id) === String(supInput.id));
  const sup = {
    ...supInput,
    token: String(supInput.token || '').trim() || String(existing?.token || '').trim()
  };
  if (!sup.baseUrl) return res.status(400).json({ success: false, message: 'กรุณาระบุ Base URL' });
  const products = await fetchSupplierRawProducts(sup);
  let balance = null;
  try {
    const client = createSupplierClient(sup);
    const balUrl = resolveSupplierUrl(sup, sup.balancePath, '/me');
    const { data } = await client.get(balUrl);
    const rawBal = extractBalanceFromPayload(data);
    if (rawBal !== null) {
      const div = exactNum(sup.balanceDivisor || 1) > 0 ? exactNum(sup.balanceDivisor) : 1;
      balance = exactNum(rawBal / div);
    }
  } catch {}
  res.json({ success: true, productCount: products.length, balance });
}));

app.get('/api/admin/supplier-balances', auth, admin, h(async (req, res) => {
  const cfg = await getStoreSettings();
  const active = getActiveSuppliers(cfg);
  const balances = {};
  await Promise.all(active.map(async sup => {
    try {
      const client = createSupplierClient(sup);
      const balUrl = resolveSupplierUrl(sup, sup.balancePath, '/me');
      const { data } = await client.get(balUrl);
      const rawBal = extractBalanceFromPayload(data);
      if (rawBal !== null) {
        const div = exactNum(sup.balanceDivisor || 1) > 0 ? exactNum(sup.balanceDivisor) : 1;
        balances[sup.id] = exactNum(rawBal / div);
      } else {
        balances[sup.id] = null;
      }
    } catch {
      balances[sup.id] = null;
    }
  }));
  res.json({ success: true, balances });
}));

app.post('/api/admin/create-user', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const password = String(req.body?.password || '');
  const tier = String(req.body?.tier || 'normal').toLowerCase() === 'vip' ? 'vip' : 'normal';
  const initialBalance = Math.max(0, exactNum(req.body?.initialBalance || 0));
  if (!/^[a-z0-9_]{3,32}$/.test(username)) {
    return res.status(400).json({ success: false, message: 'ชื่อผู้ใช้ต้องเป็น a-z, 0-9, _ ความยาว 3-32 ตัวอักษร' });
  }
  if (password.length < 6) {
    return res.status(400).json({ success: false, message: 'รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร' });
  }
  if (await getUserRecord(username)) {
    return res.status(400).json({ success: false, message: 'มีชื่อผู้ใช้นี้ในระบบแล้ว' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPwAsync(password, salt);
  await db('SET', 'user:' + username, JSON.stringify({ salt, hash, pwVersion: 0 }));
  await db('SET', 'bal:' + username, String(initialBalance));
  await db('SET', 'tier:' + username, tier);
  await db('SET', 'reg_verify:' + username, req.body?.unlocked === false ? 'pending' : 'verified');
  await db('SADD', 'users:all', username);
  res.json({ success: true });
}));

app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const amount = exactNum(req.body?.amount);
  const mode = req.body?.mode === 'set' ? 'set' : 'adjust';
  if (!username || !Number.isFinite(amount)) {
    return res.status(400).json({ success: false, message: 'ข้อมูลไม่ถูกต้อง' });
  }
  let balance;
  if (mode === 'set') {
    balance = Math.max(0, amount);
    await db('SET', 'bal:' + username, String(balance));
  } else {
    balance = await atomicAddBalance(username, amount);
  }
  res.json({ success: true, balance });
}));

app.post('/api/admin/tier', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const tier = String(req.body?.tier || 'normal').toLowerCase() === 'vip' ? 'vip' : 'normal';
  if (!username) return res.status(400).json({ success: false, message: 'ไม่ระบุชื่อผู้ใช้' });
  await db('SET', 'tier:' + username, tier);
  res.json({ success: true, tier });
}));

app.post('/api/admin/verify-unlock', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const action = req.body?.action === 'lock' ? 'lock' : 'unlock';
  if (!username) return res.status(400).json({ success: false, message: 'ไม่ระบุชื่อผู้ใช้' });
  await db('SET', 'reg_verify:' + username, action === 'lock' ? 'pending' : 'verified');
  res.json({ success: true });
}));

app.post('/api/admin/user-password', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const newPassword = String(req.body?.newPassword || '');
  const rec = await getUserRecord(username);
  if (!rec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
  if (newPassword.length < 6) return res.status(400).json({ success: false, message: 'รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร' });
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPwAsync(newPassword, salt);
  await db('SET', 'user:' + username, JSON.stringify({ salt, hash, pwVersion: (Number(rec.pwVersion) || 0) + 1 }));
  res.json({ success: true });
}));

app.post('/api/admin/clear-tokens', auth, admin, h(async (req, res) => {
  const username = cleanUser(req.body?.username);
  const rec = await getUserRecord(username);
  if (!rec) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
  const keys = await listUserApiKeys(username);
  for (const k of keys) {
    await db('DEL', 'apikey:hash:' + k.id);
    await db('DEL', 'apikey:meta:' + k.id);
    await db('SREM', 'apikeys:user:' + username, k.id);
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = rec.hash || (await hashPwAsync(crypto.randomBytes(16).toString('hex'), salt));
  await db('SET', 'user:' + username, JSON.stringify({ salt: rec.salt || salt, hash, pwVersion: (Number(rec.pwVersion) || 0) + 1 }));
  res.json({ success: true, clearedCount: keys.length });
}));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

if (require.main === module) {
  const port = Number(E.PORT) || 3000;
  app.listen(port, () => console.log(`Nexus Store server listening on :${port}`));
}

module.exports = app;
