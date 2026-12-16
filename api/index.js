const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');
​const app = express();
app.disable('x-powered-by');
app.use((req, res, next) => {
res.setHeader('X-Content-Type-Options', 'nosniff');
res.setHeader('X-Frame-Options', 'DENY');
res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
next();
});
app.use(express.json({ limit: '4mb' }));
app.use((err, req, res, next) => {
if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
return res.status(400).json({ success: false, message: 'รูปแบบข้อมูล JSON ไม่ถูกต้อง' });
}
if (err && err.type === 'entity.too.large') {
return res.status(413).json({ success: false, message: 'ขนาดข้อมูลใหญ่เกินกำหนด' });
}
next(err);
});
app.use(express.static(path.join(__dirname, '../public')));
​const E = process.env;
const DB_URL = E.KV_REST_API_URL || E.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = E.KV_REST_API_TOKEN || E.UPSTASH_REDIS_REST_TOKEN;
const SECRET = String(E.SECRET || '').trim();
if (!SECRET || SECRET.length < 16) {
console.warn('WARNING: SECRET env is missing or shorter than 16 characters');
}
​const DEFAULT_NORMAL_MARGIN = Number(E.RESELLER_MARGIN ?? E.PROFIT_MARGIN) || 0;
const DEFAULT_VIP_MARGIN = Number(E.VIP_MARGIN) || 0;
const ADMIN = (E.ADMIN_USER || '').toLowerCase().trim();
const P_PRODUCTS = E.SUPPLIER_PRODUCTS_PATH || '/products';
const P_ORDER = E.SUPPLIER_ORDER_PATH || '/order';
const DEFAULT_MIN_TOPUP = Number(E.MIN_TOPUP) || 1;
const TMN_WORKER_URL = (E.TMN_WORKER_URL || 'https://tmn-redeem.sxnporcaex.workers.dev').trim().replace(//+$/, '');
const TMN_WORKER_SECRET = (E.TMN_WORKER_SECRET || '').trim();
const PRODUCT_CACHE_TTL_MS = 20000;
const MAX_API_KEYS_PER_USER = 5;
​let productCache = {
items: null,
expiresAt: 0
};
​class DbUnavailableError extends Error {
constructor(message = 'database unavailable') {
super(message);
this.name = 'DbUnavailableError';
}
}
​const db = async (...cmd) => {
if (!DB_URL || !DB_TOKEN) {
throw new DbUnavailableError('missing KV/Upstash REST configuration');
}
try {
const { data } = await axios.post(DB_URL, cmd, {
headers: { Authorization: Bearer ${DB_TOKEN} },
timeout: 10000
});
if (data && data.error) throw new DbUnavailableError(data.error);
return data ? data.result : null;
} catch (err) {
throw new DbUnavailableError(err.message);
}
};
​const dbPipeline = async (...cmds) => {
if (!DB_URL || !DB_TOKEN) {
throw new DbUnavailableError('missing KV/Upstash REST configuration');
}
const pipeUrl = DB_URL.replace(//+$/, '') + '/pipeline';
try {
const { data } = await axios.post(pipeUrl, cmds, {
headers: { Authorization: Bearer ${DB_TOKEN} },
timeout: 10000
});
if (!Array.isArray(data)) throw new DbUnavailableError('invalid pipeline response');
return data.map(item => {
if (item && item.error) throw new DbUnavailableError(item.error);
return item ? item.result : null;
});
} catch (err) {
throw new DbUnavailableError(err.message);
}
};
​async function hitRateLimit(key, ttlSec = 60) {
const k = 'rl:' + key;
const created = await db('SET', k, '1', 'NX', 'EX', ttlSec);
if (created === 'OK' || created === true) return 1;
const count = await db('INCR', k);
const currentTtl = await db('TTL', k).catch(() => -1);
if (!currentTtl || Number(currentTtl) < 0) {
await db('EXPIRE', k, ttlSec).catch(() => {});
}
return Number(count) || 1;
}
​const TOKEN = (E.SUPPLIER_API_TOKEN || '').trim();
const supplier = axios.create({
baseURL: (E.SUPPLIER_API_URL || '').trim(),
headers: {
Authorization: Bearer ${TOKEN},
'X-API-Key': TOKEN,
'User-Agent': 'Mozilla/5.0 (compatible; NexusStore/2.7)',
Accept: 'application/json'
},
timeout: 12000
});
​const h = fn => (req, res) =>
fn(req, res).catch(e => {
if (e instanceof DbUnavailableError) {
console.error('db error:', e.message);
return res.status(503).json({ success: false, dbError: true, message: 'ฐานข้อมูลขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง' });
}
console.error('server error:', e.message);
res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
});
​function exactNum(v) {
const n = Number(v);
if (!Number.isFinite(n)) return 0;
return Math.round(n * 1e6) / 1e6;
}
​function formatMoney(v) {
const n = exactNum(v);
if (Number.isInteger(n)) return n.toLocaleString('en-US');
return n.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 4 });
}
​function cleanUser(v) {
return String(v || '').toLowerCase().trim();
}
​async function incrBalanceAtomic(u, delta) {
const cleanU = cleanUser(u);
const d = exactNum(delta);
if (!Number.isFinite(d) || d === 0) {
return exactNum(await db('GET', 'bal:' + cleanU));
}
const rawRes = await db('INCRBYFLOAT', 'bal:' + cleanU, String(d));
const nextBal = exactNum(rawRes);
if (nextBal < 0) {
const rolledBack = exactNum(await db('INCRBYFLOAT', 'bal:' + cleanU, String(-d)));
throw new Error('INSUFFICIENT_BALANCE_ATOMIC:' + rolledBack);
}
return nextBal;
}
​const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = (u, ver = 0) => {
const p = Buffer.from(JSON.stringify({ u, v: Number(ver) || 0, exp: Date.now() + 7 * 864e5 })).toString('base64url');
return p + '.' + sign(p);
};
​const auth = async (req, res, next) => {
res.setHeader('Cache-Control', 'no-store');
let cleanU = '';
let tokVer = 0;
try {
const authHeader = String(req.headers.authorization || '');
if (!authHeader.startsWith('Bearer ')) {
return res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
}
const [p, s] = authHeader.slice(7).trim().split('.');
if (!SECRET || !p || !s) {
return res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
}
const expSig = sign(p);
const a = Buffer.from(s);
const b = Buffer.from(expSig);
if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
return res.status(401).json({ success: false, needAuth: true, message: 'เซสชันไม่ถูกต้อง กรุณาเข้าสู่ระบบใหม่' });
}
const d = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
if (!d || !d.u || typeof d.exp !== 'number' || d.exp < Date.now()) {
return res.status(401).json({ success: false, needAuth: true, message: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่' });
}
cleanU = cleanUser(d.u);
tokVer = Number(d.v) || 0;
} catch {
return res.status(401).json({ success: false, needAuth: true, message: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
}
​try {
const curVer = Number(await db('GET', 'tver:' + cleanU)) || 0;
if (tokVer !== curVer) {
return res.status(401).json({ success: false, needAuth: true, message: 'เซสชันถูกยกเลิกเนื่องจากมีการเปลี่ยนรหัสผ่าน' });
}
req.user = cleanU;
next();
} catch (e) {
console.error('auth db error:', e.message);
return res.status(503).json({ success: false, dbError: true, message: 'ฐานข้อมูลขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง' });
}
};
​const admin = (req, res, next) =>
ADMIN && req.user === ADMIN
? next()
: res.status(403).json({ success: false, message: 'บัญชีนี้ไม่มีสิทธิ์เข้าถึงส่วนผู้ดูแลระบบ' });
​const hashPwAsync = (pw, salt) =>
new Promise((resolve, reject) => {
crypto.scrypt(String(pw), salt, 32, (err, derived) => {
if (err) reject(err);
else resolve(derived.toString('hex'));
});
});
​const verifyPwAsync = async (pw, salt, storedHash) => {
if (!salt || !storedHash) return false;
const computedHex = await hashPwAsync(String(pw), salt);
const computed = Buffer.from(computedHex, 'hex');
const expected = Buffer.from(String(storedHash), 'hex');
if (computed.length !== expected.length) return false;
return crypto.timingSafeEqual(computed, expected);
};
​const hashApiKey = rawKey => crypto.createHash('sha256').update(String(rawKey)).digest('hex');
​function getClientIp(req) {
const vercelIp = String(req.headers['x-vercel-forwarded-for'] || '').split(',')[0].trim();
const realIp = String(req.headers['x-real-ip'] || '').trim();
const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
const raw = vercelIp || realIp || xff || req.socket?.remoteAddress || '';
return raw.replace(/^::ffff:/i, '').trim();
}
​function parseIpList(raw) {
return String(raw || '')
.split(/[\s,;\n]+/)
.map(s => s.trim().replace(/^::ffff:/i, ''))
.filter(Boolean);
}
​function calcPriceWithMargin(costPrice, type = 'amount', value = 0) {
const cost = Math.max(0, exactNum(costPrice));
const val = Math.max(0, exactNum(value));
if (type === 'percent') {
return Math.max(0, exactNum(cost * (1 + val / 100)));
}
return Math.max(0, exactNum(cost + val));
}
​async function getUserTier(u) {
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
​function hasReceiverConfigured(cfg) {
const acc = String(cfg.bankAccount || '').replace(/[^\d]/g, '');
const name = String(cfg.accountName || '').trim();
return Boolean(acc || name);
}
​async function getStoreSettings() {
const envSlipUrl = (E.SLIP2GO_API_URL || 'https://connect.slip2go.com').trim();
const envSlipSecret = (E.SLIP2GO_SECRET_KEY || '').trim();
const envAdminNote = (E.PAY_INFO || '').trim();
​let saved = {};
try {
const raw = await db('GET', 'store:settings');
if (raw) saved = JSON.parse(raw);
} catch {}
​const slip2goApiUrl = String(saved.slip2goApiUrl ?? envSlipUrl ?? 'https://connect.slip2go.com').trim().replace(//+$/, '');
const slip2goSecretKey = String(saved.slip2goSecretKey ?? envSlipSecret ?? '').trim();
const bankName = String(saved.bankName ?? '').trim().slice(0, 100);
const bankAccount = String(saved.bankAccount ?? '').trim().slice(0, 80);
const accountName = String(saved.accountName ?? '').trim().slice(0, 120);
const truemoneyPhone = String(saved.truemoneyPhone ?? E.TRUEMONEY_PHONE ?? '').trim().slice(0, 20);
const adminNote = String(saved.adminNote ?? envAdminNote ?? '').trim().slice(0, 500);
​const rawMin = Number(saved.minTopup);
const minTopup = Number.isFinite(rawMin) && rawMin >= 0 && rawMin <= 100000 ? exactNum(rawMin) : DEFAULT_MIN_TOPUP;
​const normalMarginType = saved.resellerMarginType === 'percent'
? 'percent'
: (saved.shopMarginType === 'percent' ? 'percent' : 'amount');
const normalMargin = Number.isFinite(Number(saved.resellerMargin))
? Math.max(0, exactNum(saved.resellerMargin))
: (Number.isFinite(Number(saved.shopMargin)) ? Math.max(0, exactNum(saved.shopMargin)) : Math.max(0, DEFAULT_NORMAL_MARGIN));
​const vipMarginType = saved.vipMarginType === 'percent' ? 'percent' : 'amount';
const vipMargin = Number.isFinite(Number(saved.vipMargin))
? Math.max(0, exactNum(saved.vipMargin))
: Math.max(0, DEFAULT_VIP_MARGIN);
​const disabledProductIds = Array.isArray(saved.disabledProductIds)
? saved.disabledProductIds.map(String)
: [];
​const announcement = String(saved.announcement ?? '').trim().slice(0, 240);
const receiverReady = Boolean(bankAccount.replace(/[^\d]/g, '') || accountName);
​return {
slip2goApiUrl,
slip2goSecretKey,
hasSlip2goSecret: Boolean(slip2goSecretKey),
receiverReady,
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
slipEnabled: Boolean(slip2goSecretKey && receiverReady),
updatedAt: saved.updatedAt || null,
updatedBy: saved.updatedBy || null
};
}
​async function getUserAccess(u, minTopupOverride) {
const clean = cleanUser(u);
const minTopup = Number.isFinite(Number(minTopupOverride))
? exactNum(minTopupOverride)
: (await getStoreSettings()).minTopup;
​const [balRaw, tierRaw, verifyState, topupLen] = await dbPipeline(
['GET', 'bal:' + clean],
['GET', 'tier:' + clean],
['GET', 'reg_verify:' + clean],
['LLEN', 'tl:' + clean]
);
​const balance = exactNum(balRaw);
const tier = (ADMIN && clean === ADMIN) || String(tierRaw || '').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
​if (ADMIN && clean === ADMIN) {
return { balance, tier, unlocked: true, needsVerify: false, minTopup };
}
if (verifyState === 'pending') {
const hasTopup = Number(topupLen) > 0;
if (balance >= minTopup || hasTopup) {
await db('SET', 'reg_verify:' + clean, 'verified');
return { balance, tier, unlocked: true, needsVerify: false, minTopup };
}
return { balance, tier, unlocked: false, needsVerify: true, minTopup };
}
return { balance, tier, unlocked: true, needsVerify: false, minTopup };
}
​const requireShopAccess = async (req, res, next) => {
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
message: บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนเข้าใช้งานหน้าสั่งซื้อ
});
} catch (e) {
if (e instanceof DbUnavailableError) {
return res.status(503).json({ success: false, dbError: true, message: 'ฐานข้อมูลขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง' });
}
console.error(e.message);
res.status(500).json({ success: false, message: 'ระบบขัดข้อง กรุณาลองใหม่อีกครั้ง' });
}
};
​app.get('/api/public-info', h(async (req, res) => {
const cfg = await getStoreSettings();
res.json({
success: true,
registrationOpen: false,
contactMessage: 'ระบบแผงตัวแทนจำหน่าย ปิดรับสมัครอัตโนมัติ กรุณาติดต่อผู้ดูแลระบบเพื่อเปิดยูส / เปิดแผง',
announcement: cfg.announcement,
minTopup: cfg.minTopup
});
}));
​app.post('/api/login', h(async (req, res) => {
const u = cleanUser(req.body.username);
const pw = String(req.body.password || '');
const ip = getClientIp(req) || 'unknown';
​const [ipHits, userHits] = await Promise.all([
hitRateLimit('login:ip:' + ip, 60),
hitRateLimit('login:u:' + (u || '_'), 60)
]);
if (ipHits > 20 || userHits > 8) {
return res.status(429).json({ success: false, message: 'พยายามเข้าสู่ระบบบ่อยเกินกำหนด กรุณารอ 1 นาทีแล้วลองใหม่' });
}
​const raw = await db('GET', 'user:' + u);
const bad = () => res.status(401).json({ success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
if (!raw || !pw || pw.length > 128) return bad();
​const { salt, hash } = JSON.parse(raw);
const ok = await verifyPwAsync(pw, salt, hash);
if (!ok) return bad();
​await dbPipeline(
['DEL', 'rl:login:u:' + u],
['SADD', 'users:all', u]
).catch(() => {});
​const ver = Number(await db('GET', 'tver:' + u)) || 0;
const access = await getUserAccess(u);
res.json({ success: true, token: makeToken(u, ver), ...access });
}));
​app.post('/api/change-password', auth, h(async (req, res) => {
const u = req.user;
const currentPw = String(req.body.currentPassword || '');
const newPw = String(req.body.newPassword || '');
const confirmPw = String(req.body.confirmPassword ?? newPw);
​const n = await hitRateLimit('pw:' + u, 60);
if (n > 8) return res.status(429).json({ success: false, message: 'เปลี่ยนรหัสผ่านบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
​if (!currentPw || newPw.length < 6 || newPw.length > 128) {
return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านเดิม และรหัสผ่านใหม่อย่างน้อย 6 ตัวอักษร' });
}
if (newPw !== confirmPw) {
return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน' });
}
if (currentPw === newPw) {
return res.status(400).json({ success: false, message: 'รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสผ่านเดิม' });
}
​const raw = await db('GET', 'user:' + u);
if (!raw) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
​const parsed = JSON.parse(raw);
if (!(await verifyPwAsync(currentPw, parsed.salt, parsed.hash))) {
return res.status(400).json({ success: false, message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
}
​const curVer = Number(await db('GET', 'tver:' + u)) || 0;
const nextVer = curVer + 1;
const nextSalt = crypto.randomBytes(16).toString('hex');
const nextHash = await hashPwAsync(newPw, nextSalt);
await dbPipeline(
['SET', 'user:' + u, JSON.stringify({ salt: nextSalt, hash: nextHash })],
['SET', 'tver:' + u, String(nextVer)]
);
​res.json({
success: true,
token: makeToken(u, nextVer),
message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว (ยกเลิกเซสชันเก่าทั้งหมด)'
});
}));
​app.get('/api/me', auth, h(async (req, res) => {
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
​function splitDurationFromName(rawName) {
const name = String(rawName || '').trim();
const m = name.match(/^(.?)\s[-–—|:/(]\s*(\d+\s*(?:ชม.?|ชั่วโมง|hr|hrs|hour|hours|วัน|day|days|เดือน|month|months|ปี|year|years))\s*)?$/i);
if (m && m[1] && m[2]) {
return { baseName: m[1].trim(), pkgLabel: m[2].trim() };
}
return { baseName: name || 'สินค้าไม่มีชื่อ', pkgLabel: '' };
}
​function buildProductSummary(baseId, name, meta, pkgList, disabled = false) {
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
​async function getRawSupplierGrouped(forceRefresh = false) {
const now = Date.now();
if (!forceRefresh && Array.isArray(productCache.items) && productCache.expiresAt > now) {
return productCache.items;
}
​const r = await supplier.get(P_PRODUCTS);
const raw = Array.isArray(r.data?.data)
? r.data.data
: Array.isArray(r.data?.products)
? r.data.products
: Array.isArray(r.data?.items)
? r.data.items
: Array.isArray(r.data)
? r.data
: [];
​const groupedMap = new Map();
const groupOrder = [];
​raw.forEach((i, idx) => {
const rawId = i.id ?? idx;
const rawName = String(i.name || 'สินค้าไม่มีชื่อ').trim();
const { baseName, pkgLabel } = splitDurationFromName(rawName);
const rawStockVal = i.stock ?? i.quantity ?? i.qty;
const baseStock = rawStockVal === undefined || rawStockVal === null ? 0 : Math.max(0, exactNum(rawStockVal));
const rawCost = exactNum(i.price ?? i.min_price ?? i.cost ?? 0);
const explicitGroup = i.group_id ?? i.parent_id ?? null;
const groupKey = explicitGroup ? grp:${explicitGroup} : name:${baseName.toLowerCase()};
​const rawPkgs = i.packages || i.variants || i.options || i.plans || i.durations || i.tiers || i.skus;
const pkgs = Array.isArray(rawPkgs) && rawPkgs.length
? rawPkgs.map((pkg, pIdx) => {
const pStockVal = pkg.stock ?? pkg.qty ?? pkg.quantity ?? rawStockVal;
const pStock = pStockVal === undefined || pStockVal === null ? 0 : Math.max(0, exactNum(pStockVal));
return {
id: pkg.id ?? pkg.code ?? ${rawId}-pkg-${pIdx},
rawId: pkg.id ?? null,
rawCode: pkg.code ?? null,
label: pkg.name || pkg.label || pkg.duration || pkg.title || แพ็กเกจ ${pIdx + 1},
stock: pStock,
costPrice: exactNum(pkg.price ?? pkg.cost ?? rawCost)
};
})
: [{
id: rawId,
rawId: i.id ?? null,
rawCode: i.code ?? null,
label: i.package_label || i.duration || pkgLabel || 'มาตรฐาน',
stock: baseStock,
costPrice: rawCost
}];
​if (!groupedMap.has(groupKey)) {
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
​const entry = groupedMap.get(groupKey);
if (!entry.image && (i.image || i.thumbnail || i.cover || i.img)) {
entry.image = i.image || i.thumbnail || i.cover || i.img;
}
for (const pk of pkgs) {
const existsPkg = entry.rawPackages.some(existing => String(existing.id) === String(pk.id));
if (!existsPkg) entry.rawPackages.push(pk);
}
});
​const list = groupOrder.map(key => groupedMap.get(key));
productCache = {
items: list,
expiresAt: now + PRODUCT_CACHE_TTL_MS
};
return list;
}
​function resolveTierMarginConfig(cfg, tier = 'normal') {
if (tier === 'vip') {
return { type: cfg.vipMarginType, value: cfg.vipMargin };
}
return { type: cfg.normalMarginType, value: cfg.normalMargin };
}
​async function getProducts(forceRefresh = false, cfgOverride = null, tier = 'normal') {
const cfg = cfgOverride || (await getStoreSettings());
const grouped = await getRawSupplierGrouped(forceRefresh);
const disabledSet = new Set(cfg.disabledProductIds || []);
const tierRule = resolveTierMarginConfig(cfg, tier);
​return grouped.map(g => {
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
​function extractKeysFromOrderResponse(payload) {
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
​async function callSupplierOrder(product, pkg, quantity, timeoutMs = 12000) {
const pkgIdValue = pkg.rawId ?? pkg.id;
const payload = {
product_id: product.id,
package_id: pkgIdValue,
variant_id: pkgIdValue,
package_label: pkg.label,
quantity
};
if (pkg.rawCode) payload.package_code = pkg.rawCode;
​const res = await supplier.post(P_ORDER, payload, { timeout: timeoutMs, validateStatus: () => true });
const body = res.data || {};
const isHttpOk = res.status >= 200 && res.status < 300;
const isExplicitFail =
body.success === false ||
String(body.status || '').toLowerCase() === 'error' ||
String(body.status || '').toLowerCase() === 'failed';
if (!isHttpOk || isExplicitFail) {
const errMsg = body.message || body.error || HTTP ${res.status};
throw new Error(supplier(${res.status}): ${errMsg});
}
return body;
}
​async function executePurchase({ u, productId, packageId, quantity, sourceLabel = '', apiKeyMeta = null, userTier = null }) {
const qty = Math.floor(Number(quantity ?? 1));
if (!(qty >= 1 && qty <= 20)) {
return { status: 400, body: { success: false, message: 'จำนวนสินค้าต้องอยู่ระหว่าง 1 ถึง 20 รายการต่อครั้ง' } };
}
​const lockKey = 'buylock:' + u;
const acquired = await db('SET', lockKey, '1', 'NX', 'EX', 45);
if (!acquired) {
return { status: 429, body: { success: false, message: 'กำลังดำเนินการสั่งซื้อ กรุณารอสักครู่' } };
}
​let reservedAmount = 0;
let pendingOrderId = null;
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
​const pkg =
p.packages.find(x => String(x.id) === String(packageId)) ||
p.packages.find(x => String(x.id) === String(productId)) ||
p.packages[0];
if (!pkg) return { status: 404, body: { success: false, message: 'ไม่พบแพ็กเกจที่เลือก' } };
if (exactNum(pkg.stock) < qty) {
return { status: 400, body: { success: false, message: 'จำนวนสินค้าคงเหลือไม่เพียงพอ กรุณาลองใหม่อีกครั้ง' } };
}
​const unitPrice = exactNum(pkg.price ?? pkg.tierPrice ?? 0);
const totalHold = exactNum(unitPrice * qty);
​try {
await incrBalanceAtomic(u, -totalHold);
reservedAmount = totalHold;
} catch {
return { status: 402, body: { success: false, message: 'ยอดเงินคงเหลือไม่เพียงพอ กรุณาเติมเงินก่อนทำรายการ' } };
}
​pendingOrderId = crypto.randomUUID();
const tierTag = tier === 'vip' ? 'VIP' : 'ปกติ';
const orderTitle = ${p.name} (${pkg.label}) [${tierTag}${sourceLabel ?  · ${sourceLabel}: ''}${apiKeyMeta?.name ?: ${apiKeyMeta.name} : ''}];
await db('SET', 'pending_order:' + pendingOrderId, JSON.stringify({
id: pendingOrderId,
user: u,
name: orderTitle,
qty,
unitPrice,
reservedAmount,
at: Date.now()
}), 'EX', 300).catch(() => {});
​const keys = [];
const deadlineAt = Date.now() + 24000;
let reachedDeadline = false;
​try {
for (let i = 0; i < qty; i++) {
const remainingMs = deadlineAt - Date.now();
if (remainingMs < 1500) {
reachedDeadline = true;
break;
}
const orderBody = await callSupplierOrder(p, pkg, 1, Math.min(12000, remainingMs));
const foundKeys = extractKeysFromOrderResponse(orderBody);
if (!foundKeys.length) throw new Error('missing key in supplier response');
keys.push(...foundKeys);
if (keys.length >= qty) break;
}
} catch (e) {
console.error('supplier order failed:', e.message);
}
​const deliveredKeys = keys.slice(0, qty);
const deliveredQty = deliveredKeys.length;
await db('DEL', 'pending_order:' + pendingOrderId).catch(() => {});
pendingOrderId = null;
​if (deliveredQty === 0) {
const refundedBal = await incrBalanceAtomic(u, reservedAmount);
reservedAmount = 0;
return {
status: reachedDeadline ? 504 : 502,
body: {
success: false,
balance: refundedBal,
message: reachedDeadline
? 'ซัพพลายเออร์ตอบกลับล่าช้าเกินกำหนด ระบบคืนยอดเงินให้ครบถ้วนแล้ว'
: 'ซื้อสินค้าไม่สำเร็จเนื่องจากซัพพลายเออร์ขัดข้อง ระบบคืนยอดเงินให้ครบถ้วนแล้ว'
}
};
}
​const actualCharge = exactNum(unitPrice * deliveredQty);
const refundDiff = exactNum(reservedAmount - actualCharge);
const finalBal = refundDiff > 0
? await incrBalanceAtomic(u, refundDiff)
: exactNum(await db('GET', 'bal:' + u));
reservedAmount = 0;
​const order = {
id: crypto.randomUUID(),
user: u,
tier,
source: sourceLabel === 'API' ? 'API' : 'WEB',
name: orderTitle,
qty: deliveredQty,
price: actualCharge,
key: deliveredKeys.join('\n'),
keys: deliveredKeys,
at: Date.now()
};
​await dbPipeline(
['LPUSH', 'orders:' + u, JSON.stringify(order)],
['LTRIM', 'orders:' + u, 0, 499],
['LPUSH', 'orders:all', JSON.stringify(order)],
['LTRIM', 'orders:all', 0, 999]
);
​if (Array.isArray(productCache.items)) {
productCache.items = productCache.items.map(prod => {
if (String(prod.id) !== String(p.id)) return prod;
const nextPkgs = (prod.rawPackages || []).map(itemPkg => {
if (String(itemPkg.id) !== String(pkg.id)) return itemPkg;
return { ...itemPkg, stock: Math.max(0, exactNum(itemPkg.stock || 0) - deliveredQty) };
});
return { ...prod, rawPackages: nextPkgs };
});
}
​const isPartial = deliveredQty < qty;
return {
status: 200,
body: {
success: true,
partial: isPartial,
message: isPartial
? ได้รับคีย์ ${deliveredQty}/${qty} รายการ และคืนเงินส่วนต่าง ${formatMoney(refundDiff)} บาทเรียบร้อยแล้ว
: undefined,
order,
order_id: order.id,
product: p.name,
package: pkg.label,
quantity: deliveredQty,
price: actualCharge,
balance: finalBal,
keys: deliveredKeys
}
};
} catch (err) {
if (reservedAmount > 0) {
await incrBalanceAtomic(u, reservedAmount).catch(() => {});
}
if (pendingOrderId) {
await db('DEL', 'pending_order:' + pendingOrderId).catch(() => {});
}
throw err;
} finally {
await db('DEL', lockKey).catch(() => {});
}
}
​app.get('/api/products', auth, requireShopAccess, h(async (req, res) => {
try {
const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
res.json({ success: true, tier: req.tier, products: await getProducts(forceRefresh, null, req.tier) });
} catch (e) {
console.error('supplier error:', e.message);
res.json({ success: false, message: 'ไม่สามารถโหลดรายการสินค้าได้ในขณะนี้ กรุณาลองใหม่อีกครั้ง', products: [] });
}
}));
​app.post('/api/buy', auth, requireShopAccess, h(async (req, res) => {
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
​app.get('/api/orders', auth, h(async (req, res) => {
const rows = await db('LRANGE', 'orders:' + req.user, 0, 49);
res.json({ success: true, orders: rows.map(JSON.parse) });
}));
​const listTopups = async key => {
const ids = await db('LRANGE', key, 0, 29);
if (!ids.length) return [];
const rows = await db('MGET', ...ids.map(i => 'topup:' + i));
return rows.filter(Boolean).map(JSON.parse);
};
​async function markVerifiedIfQualified(u, amount, minTopup) {
if (exactNum(amount) >= exactNum(minTopup)) {
await db('SET', 'reg_verify:' + u, 'verified');
return true;
}
const st = await db('GET', 'reg_verify:' + u);
return st !== 'pending';
}
​function extractSlip2GoAmount(dataObj) {
if (!dataObj || typeof dataObj !== 'object') return 0;
const raw =
dataObj.amount ??
dataObj.transferAmount ??
dataObj.data?.amount ??
dataObj.data?.transferAmount ??
0;
return exactNum(raw);
}
​function extractSlip2GoRefId(dataObj, fallbackHash) {
const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
const ref =
d?.referenceId ||
d?.transRef ||
d?.transactionId ||
d?.refId ||
d?.slipId ||
dataObj?.referenceId ||
dataObj?.transRef ||
dataObj?.refId ||
'';
if (String(ref).trim()) return String(ref).trim();
return 'slip_' + crypto.createHash('sha256').update(String(fallbackHash)).digest('hex').slice(0, 24);
}
​function matchReceiverStrict(dataObj, cfg) {
if (!hasReceiverConfigured(cfg)) {
return { ok: false, reason: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับเงินในระบบ กรุณาติดต่อผู้ดูแลระบบ' };
}
const d = dataObj?.data && typeof dataObj.data === 'object' ? dataObj.data : dataObj;
const expectedAcc = String(cfg.bankAccount || '').replace(/[^\d]/g, '');
const expectedName = String(cfg.accountName || '').trim().toLowerCase();
​const recv = d?.receiver || d?.to || {};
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
​if (!recvAccRaw && !recvName) {
return { ok: false, reason: 'ไม่พบข้อมูลบัญชีผู้รับบนสลิป กรุณาใช้สลิปที่ระบุผู้รับชัดเจน' };
}
if (expectedAcc) {
if (!recvAccRaw) {
return { ok: false, reason: 'ไม่พบเลขที่บัญชีผู้รับบนสลิป' };
}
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
​app.post('/api/topup/slip', auth, h(async (req, res) => {
const u = req.user;
const cfg = await getStoreSettings();
const minTopup = cfg.minTopup;
​if (!cfg.slip2goSecretKey) {
return res.status(400).json({
success: false,
message: 'ยังไม่ได้ตั้งค่า Slip2Go Secret Key ในเมนูผู้ดูแลระบบ'
});
}
if (!hasReceiverConfigured(cfg)) {
return res.status(400).json({
success: false,
message: 'ยังไม่ได้ตั้งค่าบัญชีผู้รับโอนในระบบ จึงยังไม่เปิดรับเติมเงินผ่านสลิป'
});
}
​const rawImage = String(req.body.imageBase64 || '').trim();
const rawQrText = String(req.body.qrText || '').trim();
if (!rawImage && !rawQrText) {
return res.status(400).json({ success: false, message: 'กรุณาเลือกรูปสลิป หรือกรอกข้อมูล QR ของสลิป' });
}
​const n = await hitRateLimit('slip:' + u, 60);
if (n > 8) {
return res.status(429).json({ success: false, message: 'ตรวจสอบสลิปบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
}
​const fingerprint = crypto
.createHash('sha256')
.update(rawQrText || rawImage)
.digest('hex');
​const lockKey = 'sliplock:' + fingerprint;
const locked = await db('SET', lockKey, u, 'NX', 'EX', 30);
if (!locked) {
return res.status(409).json({ success: false, message: 'สลิปนี้กำลังถูกตรวจสอบอยู่ กรุณารอสักครู่' });
}
​try {
const alreadyUsedHash = await db('GET', 'slip_hash:' + fingerprint);
if (alreadyUsedHash) {
return res.status(409).json({ success: false, message: 'สลิปนี้ถูกใช้งานไปแล้ว' });
}
​const cleanBase64 = rawImage.includes(',') ? rawImage.split(',')[1] : rawImage;
if (cleanBase64 && cleanBase64.length > 4_200_000) {
return res.status(413).json({ success: false, message: 'ไฟล์สลิปใหญ่เกินกำหนด กรุณาลองใหม่อีกครั้ง' });
}
​const endpoint = cleanBase64
? ${cfg.slip2goApiUrl}/api/verify-slip/qr-base64/info
: ${cfg.slip2goApiUrl}/api/verify-slip/qr-code/info;
​const payload = cleanBase64
? {
payload: {
imageBase64: cleanBase64,
checkCondition: {
checkDuplicate: true
}
}
}
: {
payload: {
qrCode: rawQrText.slice(0, 1000),
checkCondition: {
checkDuplicate: true
}
}
};
​let slipRespData = null;
try {
const resp = await axios.post(endpoint, payload, {
headers: {
Authorization: Bearer ${cfg.slip2goSecretKey},
'Content-Type': 'application/json',
Accept: 'application/json'
},
timeout: 15000,
validateStatus: () => true
});
slipRespData = resp.data && typeof resp.data === 'object' ? resp.data : {};
console.error('slip2go', resp.status, slipRespData?.code, slipRespData?.message || slipRespData?.msg || '');
​const codeStr = String(slipRespData?.code ?? '');
const isCodeSuccess = codeStr === '200000' || codeStr === '200001' || codeStr === '200002';
if (resp.status >= 400 || !isCodeSuccess) {
const msg = slipRespData.message || slipRespData.msg || 'ตรวจสอบสลิปไม่สำเร็จ กรุณาตรวจสอบรูปภาพและลองใหม่อีกครั้ง';
return res.status(400).json({ success: false, message: msg });
}
} catch (e) {
console.error('slip2go api error:', e.message);
return res.status(502).json({ success: false, message: 'เชื่อมต่อ Slip2Go API ไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
}
​const recvCheck = matchReceiverStrict(slipRespData, cfg);
if (!recvCheck.ok) {
return res.status(400).json({ success: false, message: recvCheck.reason });
}
​const amount = extractSlip2GoAmount(slipRespData);
if (!(amount > 0 && amount <= 1000000)) {
return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องบนสลิป' });
}
if (amount < minTopup) {
return res.status(400).json({
success: false,
message: ยอดโอน ${formatMoney(amount)} บาท น้อยกว่ายอดเติมขั้นต่ำ ${formatMoney(minTopup)} บาท
});
}
​const refId = extractSlip2GoRefId(slipRespData, fingerprint);
const refClaimed = await db('SET', 'slip_ref:' + refId, JSON.stringify({ u, amount, at: Date.now() }), 'NX');
if (!refClaimed) {
return res.status(409).json({ success: false, message: 'หมายเลขอ้างอิงสลิปนี้ถูกใช้งานไปแล้ว' });
}
​const balance = await incrBalanceAtomic(u, amount);
await db('SET', 'slip_hash:' + fingerprint, JSON.stringify({ u, amount, refId, at: Date.now() }));
​const unlocked = await markVerifiedIfQualified(u, amount, minTopup);
const t = {
id: crypto.randomUUID(),
u,
amount,
grossAmount: amount,
fee: 0,
ref: slip2go:${refId},
status: 'approved',
at: Date.now()
};
await dbPipeline(
['SET', 'topup:' + t.id, JSON.stringify(t)],
['LPUSH', 'tl:' + u, t.id],
['LTRIM', 'tl:' + u, 0, 299],
['LPUSH', 'tl:all', t.id],
['LTRIM', 'tl:all', 0, 499]
);
​return res.json({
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
​// ---------- เติมเงินซองอั่งเปา TrueMoney Wallet ผ่าน Cloudflare Worker ----------
function parseAngpaoInput(rawInput) {
const s = String(rawInput || '').trim();
const vMatch = s.match(/[?&]v=([A-Za-z0-9_-]{6,120})/i);
if (vMatch && vMatch[1]) {
return {
voucherCode: vMatch[1],
voucherUrl: /^https?:///i.test(s) ? s : https://gift.truemoney.com/campaign/?v=${vMatch[1]}
};
}
const codeOnly = s.replace(/^.*/redeem/?/i, '').split(/[?&#]/)[0].trim();
if (/^[A-Za-z0-9_-]{6,120}$/.test(codeOnly)) {
return {
voucherCode: codeOnly,
voucherUrl: /^https?:///i.test(s) ? s : https://gift.truemoney.com/campaign/?v=${codeOnly}
};
}
return null;
}
​function parseWorkerAmount(workerData) {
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
​app.post('/api/topup/angpao', auth, h(async (req, res) => {
const u = req.user;
const cfg = await getStoreSettings();
const minTopup = cfg.minTopup;
​if (!TMN_WORKER_URL || !TMN_WORKER_SECRET) {
return res.status(503).json({
success: false,
message: 'ระบบซองอั่งเปายังไม่ได้ตั้งค่า TMN_WORKER_URL หรือ TMN_WORKER_SECRET บนเซิร์ฟเวอร์'
});
}
​const rawVoucher = String(req.body.voucherUrl || req.body.voucher || req.body.url || req.body.code || '').trim();
const parsedVoucher = parseAngpaoInput(rawVoucher);
if (!parsedVoucher) {
return res.status(400).json({ success: false, message: 'กรุณากรอกลิงก์หรือรหัสซองอั่งเปา TrueMoney ให้ถูกต้อง' });
}
​const n = await hitRateLimit('angpao:' + u, 60);
if (n > 8) {
return res.status(429).json({ success: false, message: 'รับซองอั่งเปาบ่อยเกินกำหนด กรุณารอสักครู่แล้วลองใหม่' });
}
​const codeLower = parsedVoucher.voucherCode.toLowerCase();
const voucherKey = 'angpao:' + codeLower;
const lockKey = 'angpaolock:' + codeLower;
const locked = await db('SET', lockKey, u, 'NX', 'EX', 30);
if (!locked) {
return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้กำลังถูกตรวจสอบอยู่ กรุณารอสักครู่' });
}
​try {
const alreadyUsed = await db('GET', voucherKey);
if (alreadyUsed) {
return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
}
​const headers = {
'Content-Type': 'application/json',
Accept: 'application/json',
Authorization: Bearer ${TMN_WORKER_SECRET},
'X-Worker-Key': TMN_WORKER_SECRET,
'User-Agent': 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36'
};
​let workerData = null;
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
console.error('tmn-worker', resp.status, workerData?.code || '', workerData?.message || '');
​const codeUpper = String(workerData.code ?? workerData.statusCode ?? '').toUpperCase();
const statusLower = String(workerData.status ?? '').toLowerCase();
const isExplicitSuccess =
resp.status >= 200 &&
resp.status < 300 &&
(workerData.success === true || codeUpper === 'SUCCESS' || statusLower === 'success');
​if (!isExplicitSuccess) {
const msg = workerData.message || workerData.error || 'รับซองอั่งเปาไม่สำเร็จ กรุณาตรวจสอบลิงก์และลองใหม่อีกครั้ง';
return res.status(400).json({ success: false, message: msg });
}
} catch (e) {
console.error('tmn worker error:', e.message);
return res.status(502).json({ success: false, message: 'เชื่อมต่อระบบรับซองอั่งเปาไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
}
​const amount = parseWorkerAmount(workerData);
if (!(amount > 0 && amount <= 1000000)) {
return res.status(400).json({ success: false, message: 'ไม่พบยอดเงินที่ถูกต้องจากซองอั่งเปา' });
}
​const claimed = await db('SET', voucherKey, JSON.stringify({ u, amount, at: Date.now() }), 'NX');
if (!claimed) {
return res.status(409).json({ success: false, message: 'ซองอั่งเปานี้ถูกใช้งานไปแล้ว' });
}
​const balance = await incrBalanceAtomic(u, amount);
const unlocked = await markVerifiedIfQualified(u, amount, minTopup);
const t = {
id: crypto.randomUUID(),
u,
amount,
grossAmount: amount,
fee: 0,
ref: angpao:${parsedVoucher.voucherCode},
status: 'approved',
at: Date.now()
};
await dbPipeline(
['SET', 'topup:' + t.id, JSON.stringify(t)],
['LPUSH', 'tl:' + u, t.id],
['LTRIM', 'tl:' + u, 0, 299],
['LPUSH', 'tl:all', t.id],
['LTRIM', 'tl:all', 0, 499]
);
​return res.json({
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
​app.get('/api/topups', auth, h(async (req, res) => {
res.json({ success: true, topups: await listTopups('tl:' + req.user) });
}));
​function extractApiKey(req) {
const hKey = String(req.headers['x-api-key'] || req.headers['x-api-token'] || '').trim();
if (hKey) return hKey;
const authHeader = String(req.headers.authorization || '').trim();
if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
return '';
}
​function parseApiKeyRecord(rawVal, fallbackId = '') {
if (!rawVal) return null;
try {
const obj = JSON.parse(rawVal);
if (obj && typeof obj === 'object' && obj.user) {
return {
id: obj.id || fallbackId,
prefix: obj.prefix || (obj.key ? String(obj.key).slice(0, 8) + '...' + String(obj.key).slice(-4) : 'nxs_'),
user: cleanUser(obj.user),
name: String(obj.name || 'คีย์ API'),
allowedIps: Array.isArray(obj.allowedIps) ? obj.allowedIps : [],
createdAt: Number(obj.createdAt) || Date.now(),
lastUsedAt: obj.lastUsedAt ? Number(obj.lastUsedAt) : null
};
}
} catch {}
return {
id: fallbackId,
prefix: 'nxs_',
user: cleanUser(rawVal),
name: 'คีย์ API',
allowedIps: [],
createdAt: Date.now(),
lastUsedAt: null
};
}
​async function migrateLegacyApiKeyIfNeeded(u, idOrKey, rawRec) {
const rec = parseApiKeyRecord(rawRec, idOrKey);
if (!rec || !rec.user) return null;
if (idOrKey.startsWith('nxs_')) {
const newHash = hashApiKey(idOrKey);
rec.id = newHash;
rec.prefix = idOrKey.slice(0, 8) + '...' + idOrKey.slice(-4);
await dbPipeline(
['SET', 'apikeyh:' + newHash, JSON.stringify(rec)],
['SREM', 'apikeys:' + u, idOrKey],
['SADD', 'apikeys:' + u, newHash],
['DEL', 'apikey:' + idOrKey]
).catch(() => {});
}
return rec;
}
​const apiKeyAuth = async (req, res, next) => {
res.setHeader('Cache-Control', 'no-store');
try {
const key = extractApiKey(req);
if (!key) return res.status(401).json({ success: false, message: 'กรุณาระบุ API Key' });
​const hashed = hashApiKey(key);
let storeKey = 'apikeyh:' + hashed;
let rawRec = await db('GET', storeKey);
if (!rawRec) {
storeKey = 'apikey:' + key;
rawRec = await db('GET', storeKey);
}
​const rec = parseApiKeyRecord(rawRec, hashed);
if (!rec || !rec.user) return res.status(401).json({ success: false, message: 'API Key ไม่ถูกต้องหรือถูกยกเลิกแล้ว' });
​const rlApi = await hitRateLimit('v1:' + rec.user, 60);
if (rlApi > 120) {
return res.status(429).json({ success: false, message: 'เรียกใช้ API เกินจำนวนครั้งที่กำหนดต่อนาที' });
}
​const clientIp = getClientIp(req);
if (Array.isArray(rec.allowedIps) && rec.allowedIps.length > 0) {
if (!clientIp || !rec.allowedIps.includes(clientIp)) {
return res.status(403).json({
success: false,
message: ไม่อนุญาตให้เรียกใช้ API จาก IP นี้ (${clientIp || 'unknown'})
});
}
}
​const cfg = await getStoreSettings();
const access = await getUserAccess(rec.user, cfg.minTopup);
if (!access.unlocked) {
return res.status(403).json({
success: false,
message: บัญชีนี้ต้องเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนใช้งาน API
});
}
​rec.lastUsedAt = Date.now();
await db('SET', storeKey, JSON.stringify(rec)).catch(() => {});
​req.user = rec.user;
req.tier = access.tier;
req.apiKeyMeta = rec;
req.balance = access.balance;
next();
} catch (e) {
if (e instanceof DbUnavailableError) {
return res.status(503).json({ success: false, dbError: true, message: 'ฐานข้อมูลขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง' });
}
console.error('apiKeyAuth error:', e.message);
res.status(500).json({ success: false, message: 'ตรวจสอบ API Key ขัดข้อง กรุณาลองใหม่อีกครั้ง' });
}
};
​function getResellerProducts(rawProducts) {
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
name: ${p.name} (${pk.label}),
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
​app.get('/api/my-api-key', auth, h(async (req, res) => {
const rawIds = await db('SMEMBERS', 'apikeys:' + req.user).catch(() => []);
const idList = Array.isArray(rawIds) ? rawIds.map(String).filter(Boolean) : [];
const items = [];
for (const idOrKey of idList) {
let rawRec = await db('GET', 'apikeyh:' + idOrKey).catch(() => null);
if (!rawRec) rawRec = await db('GET', 'apikey:' + idOrKey).catch(() => null);
if (!rawRec) continue;
const rec = await migrateLegacyApiKeyIfNeeded(req.user, idOrKey, rawRec);
if (!rec) continue;
items.push({
id: rec.id,
prefix: rec.prefix || 'nxs_****',
name: rec.name || 'คีย์ API',
allowedIps: rec.allowedIps || [],
createdAt: rec.createdAt || Date.now(),
lastUsedAt: rec.lastUsedAt || null
});
}
items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
res.json({ success: true, items, maxKeys: MAX_API_KEYS_PER_USER, clientIp: getClientIp(req) });
}));
​app.post('/api/my-api-key', auth, h(async (req, res) => {
const u = req.user;
const password = String(req.body.password || '');
const keyName = String(req.body.name || '').trim().slice(0, 40) || 'คีย์ API';
const allowedIps = parseIpList(String(req.body.allowedIps || '').slice(0, 400));
​if (!password) {
return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสผ่านปัจจุบันเพื่อยืนยันตัวตน' });
}
const rawUser = await db('GET', 'user:' + u);
if (!rawUser) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });
const parsedUser = JSON.parse(rawUser);
if (!(await verifyPwAsync(password, parsedUser.salt, parsedUser.hash))) {
return res.status(401).json({ success: false, message: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
}
​const access = await getUserAccess(u);
if (!access.unlocked) {
return res.status(403).json({
success: false,
message: กรุณาเติมเงินขั้นต่ำ ${formatMoney(access.minTopup)} บาทก่อนสร้าง API Key
});
}
const existing = await db('SMEMBERS', 'apikeys:' + u).catch(() => []);
const count = Array.isArray(existing) ? existing.length : 0;
if (count >= MAX_API_KEYS_PER_USER) {
return res.status(400).json({ success: false, message: สร้างครบ ${MAX_API_KEYS_PER_USER} คีย์แล้ว });
}
​const newKey = 'nxs_' + crypto.randomBytes(24).toString('hex');
const keyHash = hashApiKey(newKey);
const now = Date.now();
const rec = {
id: keyHash,
prefix: newKey.slice(0, 8) + '...' + newKey.slice(-4),
user: u,
name: keyName,
allowedIps,
createdAt: now,
lastUsedAt: null
};
await dbPipeline(
['SET', 'apikeyh:' + keyHash, JSON.stringify(rec)],
['SADD', 'apikeys:' + u, keyHash]
);
res.json({ success: true, apiKey: newKey, item: rec });
}));
​app.delete('/api/my-api-key', auth, h(async (req, res) => {
const targetId = String(req.body?.keyId || req.body?.apiKey || req.query?.keyId || '').trim();
if (!targetId) {
return res.status(400).json({ success: false, message: 'กรุณาระบุ API Key ที่ต้องการยกเลิก' });
}
const lookupId = targetId.startsWith('nxs_') ? hashApiKey(targetId) : targetId;
let storeKey = 'apikeyh:' + lookupId;
let rawRec = await db('GET', storeKey);
if (!rawRec) {
storeKey = 'apikey:' + targetId;
rawRec = await db('GET', storeKey);
}
const rec = parseApiKeyRecord(rawRec, lookupId);
if (!rec || rec.user !== req.user) {
return res.status(404).json({ success: false, message: 'ไม่พบ API Key นี้ในบัญชีของคุณ' });
}
await dbPipeline(
['DEL', 'apikeyh:' + lookupId],
['DEL', 'apikey:' + targetId],
['SREM', 'apikeys:' + req.user, lookupId],
['SREM', 'apikeys:' + req.user, targetId]
).catch(() => {});
res.json({ success: true, message: 'ยกเลิก API Key เรียบร้อยแล้ว' });
}));
​const handleGetBalance = h(async (req, res) => {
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
​const handleGetProductsV1 = h(async (req, res) => {
const cfg = await getStoreSettings();
const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
const list = getResellerProducts(await getProducts(forceRefresh, cfg, req.tier || 'normal'));
res.json({ success: true, tier: req.tier || 'normal', products: list, data: list });
});
​const handleCreateOrderV1 = h(async (req, res) => {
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
​app.get('/api/v1/balance', apiKeyAuth, handleGetBalance);
app.get('/api/v1/products', apiKeyAuth, handleGetProductsV1);
app.post('/api/v1/order', apiKeyAuth, handleCreateOrderV1);
​app.get('/apiv1/balance', apiKeyAuth, handleGetBalance);
app.get('/apiv1/products', apiKeyAuth, handleGetProductsV1);
app.post('/apiv1/order', apiKeyAuth, handleCreateOrderV1);
​app.post('/api/admin/create-user', auth, admin, h(async (req, res) => {
const u = cleanUser(req.body.username);
const pw = String(req.body.password || '');
const tier = String(req.body.tier || 'normal').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
const initBal = req.body.initialBalance !== undefined ? exactNum(req.body.initialBalance) : 0;
const unlocked = req.body.unlocked !== undefined ? Boolean(req.body.unlocked) : true;
​if (!SECRET) return res.status(500).json({ success: false, message: 'ระบบยังไม่ได้ตั้งค่า SECRET' });
if (!/^[a-z0-9_]{3,24}$/.test(u) || pw.length < 6 || pw.length > 128) {
return res.status(400).json({
success: false,
message: 'กรุณากรอกชื่อผู้ใช้ 3-24 ตัวอักษร (a-z, 0-9, _) และรหัสผ่านอย่างน้อย 6 ตัวอักษร'
});
}
if (!Number.isFinite(initBal) || initBal < 0 || initBal > 1000000) {
return res.status(400).json({ success: false, message: 'ยอดเงินเริ่มต้นต้องไม่ติดลบและไม่เกิน 1,000,000 บาท' });
}
​const salt = crypto.randomBytes(16).toString('hex');
const hash = await hashPwAsync(pw, salt);
const ok = await db('SETNX', 'user:' + u, JSON.stringify({ salt, hash }));
if (!ok) {
return res.status(409).json({ success: false, message: ชื่อผู้ใช้ "${u}" มีอยู่ในระบบแล้ว });
}
​await dbPipeline(
['SADD', 'users:all', u],
['SET', 'tier:' + u, tier],
['SET', 'bal:' + u, String(initBal)],
['SET', 'tver:' + u, '0'],
['SET', 'reg_verify:' + u, unlocked ? 'verified' : 'pending']
);
​res.json({
success: true,
username: u,
tier,
balance: initBal,
unlocked
});
}));
​app.get('/api/admin/settings', auth, admin, h(async (req, res) => {
const cfg = await getStoreSettings();
res.json({
success: true,
settings: {
slip2goApiUrl: cfg.slip2goApiUrl,
hasSlip2goSecret: cfg.hasSlip2goSecret,
receiverReady: cfg.receiverReady,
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
​app.post('/api/admin/settings', auth, admin, h(async (req, res) => {
const currentCfg = await getStoreSettings();
​const rawSlipUrl = req.body.slip2goApiUrl !== undefined
? String(req.body.slip2goApiUrl || '').trim().replace(//+$/, '').slice(0, 300)
: currentCfg.slip2goApiUrl;
​const incomingSecret = String(req.body.slip2goSecretKey ?? '').trim().slice(0, 300);
const rawSlipSecret = incomingSecret ? incomingSecret : currentCfg.slip2goSecretKey;
​const bankName = req.body.bankName !== undefined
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
​const rawAdminNote = req.body.adminNote !== undefined
? String(req.body.adminNote || '').trim().slice(0, 500)
: currentCfg.adminNote;
const announcement = req.body.announcement !== undefined
? String(req.body.announcement || '').trim().slice(0, 240)
: currentCfg.announcement;
​const rawMinTopup = req.body.minTopup !== undefined ? exactNum(req.body.minTopup) : currentCfg.minTopup;
​const rawNormalType = req.body.resellerMarginType ?? req.body.normalMarginType ?? req.body.shopMarginType;
const normalMarginType = rawNormalType !== undefined
? (rawNormalType === 'percent' ? 'percent' : 'amount')
: currentCfg.normalMarginType;
​const rawNormalVal = req.body.resellerMargin ?? req.body.normalMargin ?? req.body.shopMargin;
const normalMargin = rawNormalVal !== undefined ? exactNum(rawNormalVal) : currentCfg.normalMargin;
​const vipMarginType = req.body.vipMarginType !== undefined
? (req.body.vipMarginType === 'percent' ? 'percent' : 'amount')
: currentCfg.vipMarginType;
const vipMargin = req.body.vipMargin !== undefined ? exactNum(req.body.vipMargin) : currentCfg.vipMargin;
​const disabledProductIds = Array.isArray(req.body.disabledProductIds)
? req.body.disabledProductIds.map(String).slice(0, 200)
: currentCfg.disabledProductIds;
​if (rawSlipUrl && !/^https?:///i.test(rawSlipUrl)) {
return res.status(400).json({ success: false, message: 'Slip2Go API URL ต้องขึ้นต้นด้วย http:// หรือ https://' });
}
if (!Number.isFinite(rawMinTopup) || rawMinTopup < 0 || rawMinTopup > 100000) {
return res.status(400).json({ success: false, message: 'ยอดเติมขั้นต่ำต้องอยู่ระหว่าง 0 ถึง 100,000 บาท' });
}
const marginNums = [normalMargin, vipMargin];
if (marginNums.some(n => !Number.isFinite(n) || n < 0 || n > 100000)) {
return res.status(400).json({ success: false, message: 'ค่าบวกกำไรต้องไม่ติดลบ (ขั้นต่ำ 0) และไม่เกิน 100,000' });
}
​const nextCfg = {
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
​await db('SET', 'store:settings', JSON.stringify(nextCfg));
const current = await getStoreSettings();
​res.json({
success: true,
settings: {
slip2goApiUrl: current.slip2goApiUrl,
hasSlip2goSecret: current.hasSlip2goSecret,
receiverReady: current.receiverReady,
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
​app.post('/api/admin/tier', auth, admin, h(async (req, res) => {
const targetUser = cleanUser(req.body.username);
const rawTier = String(req.body.tier || '').toLowerCase().trim();
const tier = rawTier === 'vip' ? 'vip' : 'normal';
if (!targetUser) {
return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้ที่ต้องการปรับยศ' });
}
const exists = await db('GET', 'user:' + targetUser);
if (!exists) {
return res.status(404).json({ success: false, message: ไม่พบบัญชีผู้ใช้ "${targetUser}" ในระบบ });
}
await dbPipeline(
['SADD', 'users:all', targetUser],
['SET', 'tier:' + targetUser, tier]
);
const verifiedTier = await getUserTier(targetUser);
res.json({ success: true, username: targetUser, tier: verifiedTier });
}));
​app.get('/api/admin/products', auth, admin, h(async (req, res) => {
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
​app.post('/api/admin/clear-tokens', auth, admin, h(async (req, res) => {
const targetUser = cleanUser(req.body.username);
if (!targetUser) {
return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
}
const exists = await db('GET', 'user:' + targetUser);
if (!exists) {
return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
}
​const rawKeys = await db('SMEMBERS', 'apikeys:' + targetUser).catch(() => []);
const keys = Array.isArray(rawKeys) ? rawKeys.map(String).filter(Boolean) : [];
for (const k of keys) {
const lookupId = k.startsWith('nxs_') ? hashApiKey(k) : k;
await dbPipeline(
['DEL', 'apikeyh:' + lookupId],
['DEL', 'apikey:' + k]
).catch(() => {});
}
await db('DEL', 'apikeys:' + targetUser).catch(() => {});
​res.json({
success: true,
username: targetUser,
clearedCount: keys.length
});
}));
​app.get('/api/admin/topups', auth, admin, h(async (req, res) => {
res.json({ success: true, topups: await listTopups('tl:all') });
}));
​app.post('/api/admin/balance', auth, admin, h(async (req, res) => {
const cfg = await getStoreSettings();
const targetUser = cleanUser(req.body.username);
const mode = String(req.body.mode || 'adjust').toLowerCase();
const rawAmount = exactNum(req.body.amount);
​if (!targetUser) {
return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
}
const exists = await db('GET', 'user:' + targetUser);
if (!exists) {
return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
}
if (!Number.isFinite(rawAmount) || Math.abs(rawAmount) > 1000000) {
return res.status(400).json({ success: false, message: 'จำนวนเงินต้องไม่เกิน 1,000,000 บาท' });
}
​let newBalance = 0;
let delta = 0;
​if (mode === 'set') {
if (rawAmount < 0) {
return res.status(400).json({ success: false, message: 'ยอดเงินคงเหลือต้องไม่ติดลบ' });
}
const current = exactNum(await db('GET', 'bal:' + targetUser));
delta = exactNum(rawAmount - current);
newBalance = rawAmount;
await db('SET', 'bal:' + targetUser, String(newBalance));
} else {
if (rawAmount === 0) {
return res.status(400).json({ success: false, message: 'กรุณาระบุจำนวนเงินที่ต้องการเพิ่มหรือลด' });
}
delta = rawAmount;
try {
newBalance = await incrBalanceAtomic(targetUser, delta);
} catch {
return res.status(400).json({ success: false, message: 'ไม่สามารถหักยอดเงินเกินยอดคงเหลือของบัญชีนี้ได้' });
}
}
​const unlocked = await markVerifiedIfQualified(targetUser, Math.max(newBalance, delta), cfg.minTopup);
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
await dbPipeline(
['LPUSH', 'bal_logs:' + targetUser, JSON.stringify(logEntry)],
['LTRIM', 'bal_logs:' + targetUser, 0, 199],
['LPUSH', 'bal_logs:all', JSON.stringify(logEntry)],
['LTRIM', 'bal_logs:all', 0, 299]
);
​res.json({
success: true,
username: targetUser,
delta,
balance: newBalance,
unlocked
});
}));
​app.get('/api/admin/balance-logs', auth, admin, h(async (req, res) => {
const rows = await db('LRANGE', 'bal_logs:all', 0, 29);
res.json({ success: true, logs: rows.map(JSON.parse) });
}));
​app.post('/api/admin/verify-unlock', auth, admin, h(async (req, res) => {
const targetUser = cleanUser(req.body.username);
const action = String(req.body.action || 'unlock').toLowerCase();
​if (!targetUser) {
return res.status(400).json({ success: false, message: 'กรุณาระบุชื่อผู้ใช้' });
}
const exists = await db('GET', 'user:' + targetUser);
if (!exists) {
return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้นี้ในระบบ' });
}
if (!['unlock', 'lock'].includes(action)) {
return res.status(400).json({ success: false, message: 'คำสั่งไม่ถูกต้อง กรุณาระบุ unlock หรือ lock' });
}
​const nextState = action === 'lock' ? 'pending' : 'verified';
await db('SET', 'reg_verify:' + targetUser, nextState);
​const balance = exactNum(await db('GET', 'bal:' + targetUser));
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
await dbPipeline(
['LPUSH', 'verify_logs:' + targetUser, JSON.stringify(logEntry)],
['LTRIM', 'verify_logs:' + targetUser, 0, 199],
['LPUSH', 'verify_logs:all', JSON.stringify(logEntry)],
['LTRIM', 'verify_logs:all', 0, 299]
);
​res.json({
success: true,
username: targetUser,
action,
state: nextState,
unlocked: nextState === 'verified',
needsVerify: nextState !== 'verified',
balance
});
}));
​app.get('/api/admin/verify-logs', auth, admin, h(async (req, res) => {
const rows = await db('LRANGE', 'verify_logs:all', 0, 29);
res.json({ success: true, logs: rows.map(JSON.parse) });
}));
​app.get('/api/admin/overview', auth, admin, h(async (req, res) => {
const memberSet = await db('SMEMBERS', 'users:all').catch(() => []);
const cleanMembers = (Array.isArray(memberSet) ? memberSet : [])
.map(cleanUser)
.filter(Boolean);
const users = [...new Set([ADMIN, ...cleanMembers].filter(Boolean))];
​const balances = await Promise.all(
users.map(async u => {
const [balRaw, st, tierRaw, keys] = await dbPipeline(
['GET', 'bal:' + u],
['GET', 'reg_verify:' + u],
['GET', 'tier:' + u],
['SMEMBERS', 'apikeys:' + u]
);
const bal = exactNum(balRaw);
const tier = (ADMIN && u === ADMIN) || String(tierRaw || '').toLowerCase().trim() === 'vip' ? 'vip' : 'normal';
return {
username: u,
balance: bal,
tier,
verified: ADMIN && u === ADMIN ? true : st !== 'pending',
apiKeyCount: Array.isArray(keys) ? keys.length : 0
};
})
);
​balances.sort((a, b) => b.balance - a.balance);
const allOrderRows = await db('LRANGE', 'orders:all', 0, 99).catch(() => []);
const allOrders = allOrderRows.map(JSON.parse);
​res.json({
success: true,
users: balances,
totalBalance: exactNum(balances.reduce((sum, x) => sum + exactNum(x.balance), 0)),
orders: allOrders
});
}));
​if (require.main === module) {
app.listen(process.env.PORT || 3000, () => console.log('running on port', process.env.PORT || 3000));
}
module.exports = app;