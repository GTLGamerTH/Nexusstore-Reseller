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

function resolveTierMarginConfig(cfg, tier = 'normal') {
  if (tier === 'vip') {
    return { type: cfg.vipMarginType, value: cfg.vipMargin };
  }
  return { type: cfg.normalMarginType, value: cfg.normalMargin };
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

const DEFAULT_BANK_NAME = 'ธนาคารเกียรตินาคินภัทร';
const DEFAULT_BANK_ACCOUNT = '2810783018';
const DEFAULT_ACCOUNT_NAME = 'กฤษณะ แก้วกันรัตน์';
const DEFAULT_PAY_INFO = 'เติมขั้นต่ำ 10 บาทเท่านั้น กรุณานำสลิปมาใส่ภายใน 60 นาทีหลังจากโอนเงิน';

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
    slipEnabled: Boolean(slip2goSecretKey),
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

const SLIP_FEE = 0.5;

app.post('/api/topup/slip', auth, h(async (req, res) => {
  const u = req.user;
  const cfg = await getStoreSettings();
  const minTopup = cfg.minTopup;

  if (!cfg.slip2goSecretKey) {
    return res.status(400).json({ success: false, reason: 'error', message: 'ยังไม่ได้ตั้งค่า SLIP2GO_SECRET บน Vercel' });
  }

  const imageBase64 = String(req.body.imageBase64 || '').trim();
  const qrText = String(req.body.qrText || req.body.qrCode || '').trim();
  if (!imageBase64 && !qrText) {
    return res.status(400).json({ success: false, reason: 'error', message: 'กรุณาแนบรูปสลิปหรือ QR Code' });
  }

  const rl = await checkRateLimit('rl:slip:' + u, 8, 60);
  if (rl.limited) {
    return res.status(429).json({ success: false, reason: 'error', message: 'ทำรายการถี่เกินไป กรุณารอสักครู่' });
  }

  const parsedImg = imageBase64 ? parseBase64Image(imageBase64) : null;
  if (imageBase64 && !parsedImg && !qrText) {
    return res.status(400).json({
      success: false,
      reason: 'error',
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
    console.log('slip2go resp (multipart file-only):', {
      httpStatus: resp.status,
      code: data?.code,
      status: data?.status,
      message: data?.message || data?.msg,
      hasData: Boolean(data?.data)
    });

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
      console.log('slip2go resp (multipart payload):', {
        httpStatus: resp.status,
        code: data?.code,
        status: data?.status,
        message: data?.message || data?.msg,
        hasData: Boolean(data?.data)
      });
    }
  }

  if (!isSlip2GoPassed(resp, data) && parsedImg) {
    resp = await axios.post(
      `${cfg.slip2goApiUrl}/api/verify-slip/qr-image/info`,
      { payload: { imageBase64: parsedImg.cleaned, checkCondition: { checkDuplicate: true } } },
      { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
    );
    data = resp.data && typeof resp.data === 'object' ? resp.data : null;
    console.log('slip2go resp (json base64):', {
      httpStatus: resp.status,
      code: data?.code,
      status: data?.status,
      message: data?.message || data?.msg,
      hasData: Boolean(data?.data)
    });
  }

  if (!isSlip2GoPassed(resp, data) && qrText) {
    resp = await axios.post(
      `${cfg.slip2goApiUrl}/api/verify-slip/qr-code/info`,
      { payload: { qrCode: qrText.slice(0, 1000), checkCondition: { checkDuplicate: true } } },
      { headers: { ...authHeaders, 'Content-Type': 'application/json' }, timeout: 15000, validateStatus: () => true }
    );
    data = resp.data && typeof resp.data === 'object' ? resp.data : null;
    console.log('slip2go resp (qr fallback):', {
      httpStatus: resp.status,
      code: data?.code,
      status: data?.status,
      message: data?.message || data?.msg,
      hasData: Boolean(data?.data)
    });
  }

  if (!resp || !data) {
    return res.status(502).json({ success: false, reason: 'error', slip2goStatus: resp?.status, message: 'Slip2Go ตอบกลับไม่ถูกต้อง' });
  }

  const code = String(data.code ?? '').trim();
  if (!isSlip2GoPassed(resp, data)) {
    const rawMsg = String(data.message || data.msg || '');
    const isNameMismatch = /name|receiver|account|ชื่อ|บัญชี/i.test(rawMsg);
    return res.status(400).json({
      success: false,
      reason: isNameMismatch ? 'mismatch' : 'error',
      slip2goStatus: resp.status,
      code: code || undefined,
      message: code === '400002'
        ? 'ไฟล์รูปสลิปไม่ถูกต้อง (File is Incorrect.) ลองอัปโหลดรูปสลิปต้นฉบับ JPG/PNG ที่ไม่ถูกบีบอัดหรือแคปซ้อน'
        : (rawMsg || 'ตรวจสอบสลิปไม่สำเร็จ')
    });
  }

  const grossAmount = getSlipAmount(data);
  if (!(grossAmount > 0 && grossAmount <= 1000000)) {
    return res.status(400).json({ success: false, reason: 'error', message: 'ไม่พบยอดเงินที่ถูกต้องบนสลิป' });
  }
  if (grossAmount < minTopup) {
    return res.status(400).json({
      success: false,
      reason: 'error',
      message: `ยอดโอน ${formatMoney(grossAmount)} บาท น้อยกว่าขั้นต่ำ ${formatMoney(minTopup)} บาท`
    });
  }

  const refId = getSlipRef(data);
  if (!refId) return res.status(400).json({ success: false, reason: 'error', message: 'ไม่พบหมายเลขอ้างอิงสลิป' });

  const claimed = await db('SET', 'slip_ref:' + refId, JSON.stringify({ u, amount: grossAmount, at: Date.now() }), 'NX', 'EX', 86400 * 30);
  if (!claimed) return res.status(409).json({ success: false, reason: 'duplicate', message: 'สลิปนี้ถูกใช้งานไปแล้ว' });

  const fee = exactNum(Math.min(SLIP_FEE, grossAmount));
  const netAmount = exactNum(Math.max(0, grossAmount - fee));
  const balance = await atomicAddBalance(u, netAmount);
  const unlocked = await markVerifiedIfQualified(u, netAmount, minTopup);

  const t = {
    id: crypto.randomUUID(),
    u,
    amount: netAmount,
    grossAmount,
    fee,
    ref: `slip2go:${refId}`,
    status: 'approved',
    at: Date.now()
  };
  await db('SET', 'topup:' + t.id, JSON.stringify(t));
  await db('LPUSH', 'tl:' + u, t.id);
  await db('LPUSH', 'tl:all', t.id);

  return res.json({ success: true, amount: netAmount, grossAmount, fee, refId, balance, unlocked, minTopup });
}));

app.get('*', (req, res) => res.sendFile(path.join(__dirname, '../public/index.html')));
module.exports = app;
if (require.main === module) app.listen(E.PORT || 3000);
