// api/money.js : การเงินแบบ atomic (Redis Lua) + ตรวจสลิป Slip2Go
const crypto = require('crypto');

const DEBIT = `local b=tonumber(redis.call('GET',KEYS[1]) or '0')
local a=tonumber(ARGV[1])
if b+0.0000001<a then return {0,tostring(b)} end
local n=string.format('%.6f',b-a)
redis.call('SET',KEYS[1],n) return {1,n}`;

const CREDIT = `local n=string.format('%.6f',tonumber(redis.call('GET',KEYS[1]) or '0')+tonumber(ARGV[1]))
redis.call('SET',KEYS[1],n) return n`;

// กันสลิปซ้ำ + เพิ่มยอด + บันทึกประวัติ ในคำสั่งเดียว
const CLAIM = `if redis.call('EXISTS',KEYS[1])==1 then return false end
local n=string.format('%.6f',tonumber(redis.call('GET',KEYS[2]) or '0')+tonumber(ARGV[1]))
redis.call('SET',KEYS[1],ARGV[2])
redis.call('SET',KEYS[2],n)
redis.call('SET',KEYS[3],ARGV[2])
redis.call('LPUSH',KEYS[4],ARGV[3])
redis.call('LPUSH',KEYS[5],ARGV[3])
return n`;

module.exports = ({ db, axios }) => {
  async function atomicDeductIfSufficient(u, amount) {
    const a = Number(amount);
    if (!u || !Number.isFinite(a) || a < 0) throw new Error('invalid amount');
    const [ok, bal] = await db('EVAL', DEBIT, 1, 'bal:' + u, String(a));
    return { ok: Number(ok) === 1, balance: Number(bal), deducted: Number(ok) === 1 ? a : 0 };
  }

  async function atomicAddBalance(u, amount) {
    const a = Number(amount);
    if (!u || !Number.isFinite(a) || a < 0) throw new Error('invalid amount');
    return Number(await db('EVAL', CREDIT, 1, 'bal:' + u, String(a)));
  }

  async function creditSlip(u, amount, ref) {
    const t = { id: crypto.randomUUID(), u, amount, grossAmount: amount, fee: 0,
      ref: `slip2go:${ref}`, status: 'approved', at: Date.now() };
    const bal = await db('EVAL', CLAIM, 5, 'slip_ref:' + ref, 'bal:' + u,
      'topup:' + t.id, 'tl:' + u, 'tl:all', String(amount), JSON.stringify(t), t.id);
    return bal ? Number(bal) : null; // null = สลิปซ้ำ
  }

  function receiverMatches(recv, cfg) {
    const acc = String(recv?.account?.bank?.account || recv?.account?.proxy?.account || '')
      .toLowerCase().replace(/[^0-9x*]/g, '');
    const want = String(cfg.bankAccount || '').replace(/\D/g, '');
    if (!want || acc.length !== want.length) return false;
    if (acc.replace(/\D/g, '').length < 4) return false;
    if (![...acc].every((c, i) => c === 'x' || c === '*' || c === want[i])) return false;
    const clean = s => String(s || '').toLowerCase()
      .replace(/^\s*(นาย|นางสาว|นาง|น\.ส\.|mr\.?|mrs\.?|miss|ms\.?)\s*/, '').trim();
    const first = clean(cfg.accountName).split(/\s+/)[0];
    const name = clean(recv?.account?.name);
    return !first || name.startsWith(first);
  }

  async function verifySlip(imageBase64, cfg) {
    const image = String(imageBase64 || '');
    if (!/^data:image\/(png|jpe?g|webp);base64,/.test(image) || image.length > 4_000_000)
      return { error: 'กรุณาแนบรูป JPG/PNG/WEBP ขนาดไม่เกินประมาณ 3MB' };
    const base = cfg.slip2goApiUrl.replace(/\/+$/, '').replace(/\/api\/verify-slip.*$/i, '');
    let r;
    try {
      r = await axios.post(`${base}/api/verify-slip/qr-base64/info`,
        { payload: { imageBase64: image } },
        { headers: { Authorization: `Bearer ${cfg.slip2goSecretKey}` }, timeout: 15000, validateStatus: () => true });
    } catch { return { error: 'เชื่อมต่อ Slip2Go ไม่สำเร็จ กรุณาลองใหม่', status: 502 }; }
    const code = String(r.data?.code || ''), d = r.data?.data;
    if (r.status !== 200 || !['200000', '200200'].includes(code) || !d) {
      console.error('slip2go rejected', r.status, code);
      return { error: 'ตรวจสอบสลิปไม่ผ่าน' + (code ? ` (รหัส ${code})` : '') };
    }
    if (!receiverMatches(d.receiver, cfg)) return { error: 'บัญชีผู้รับไม่ตรงกับบัญชีของร้าน' };
    const age = Date.now() - Date.parse(d.dateTime);
    if (!(age >= -300000 && age <= 3600000)) return { error: 'สลิปเกิน 60 นาที หรือไม่มีเวลาโอน' };
    const amount = Number(d.amount), ref = String(d.transRef || '').trim();
    if (!(amount > 0 && amount <= 1000000) || !ref) return { error: 'ข้อมูลยอดเงินหรือเลขอ้างอิงไม่ครบ' };
    return { amount, ref };
  }

  return { atomicDeductIfSufficient, atomicAddBalance, creditSlip, verifySlip };
};
