require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const app = express();
const dbPath = process.env.DB_PATH || path.join(__dirname, 'earnpro.db');
const db = new Database(dbPath);

db.pragma('journal_mode = WAL');
db.pragma('busy_timeout = 5000');
db.pragma('foreign_keys = ON');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'earnpro_canada_change_me';
const ADMIN_PASS = process.env.ADMIN_PASS || '#Raktim121';
const DEFAULT_BINANCE_ID = process.env.ADMIN_BINANCE_ID || '1000095239';

app.set('trust proxy', true);
app.use(cors());
app.use(express.json({ limit: '6mb' }));
app.use(express.static(path.join(__dirname, 'public')));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    ref_code TEXT UNIQUE NOT NULL,
    referred_by TEXT,
    referral_count INTEGER NOT NULL DEFAULT 0,
    ip_address TEXT,
    device_name TEXT,
    device_fp TEXT,
    timezone TEXT,
    vpn_flag INTEGER NOT NULL DEFAULT 0,
    quiz_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS quiz_claims (
    user_id INTEGER NOT NULL,
    quiz_id TEXT NOT NULL,
    day TEXT NOT NULL,
    reward REAL NOT NULL DEFAULT 0.25,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, quiz_id, day)
  );

  CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    binance_id TEXT NOT NULL,
    proof_note TEXT,
    proof_image TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS withdrawals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    fee REAL NOT NULL DEFAULT 1.5,
    net_amount REAL NOT NULL,
    method TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    destination TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

function ensureColumn(table, col, defSql) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(col)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${defSql}`);
  }
}
ensureColumn('users', 'referral_count', 'INTEGER NOT NULL DEFAULT 0');

db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('telegram_link', '')`).run();
db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('binance_id', ?)`).run(DEFAULT_BINANCE_ID);
db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('quiz_reward', '0.25')`).run();
db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES ('daily_quiz_cap', '1.00')`).run();

function getSetting(key, fallback = '') {
  const row = db.prepare(`SELECT value FROM settings WHERE key = ?`).get(key);
  return row ? row.value : fallback;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, key] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  const raw = Array.isArray(fwd) ? fwd[0] : fwd || req.ip || req.socket?.remoteAddress || '';
  return String(raw).split(',')[0].replace('::ffff:', '').trim();
}

function sanitizeUser(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}

function authUser(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function authAdmin(req, res, next) {
  const pass = req.headers['x-admin-pass'];
  if (!pass || pass !== ADMIN_PASS) return res.status(403).json({ error: 'Invalid admin password' });
  next();
}

function safeProofImage(img) {
  if (typeof img !== 'string' || !img) return null;
  if (!/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(img)) return null;
  if (img.length > 2_200_000) return null;
  return img;
}

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'EarnPro-Canada API',
    adminBinanceId: getSetting('binance_id', DEFAULT_BINANCE_ID),
    quizReward: Number(getSetting('quiz_reward', '0.25')) || 0.25,
    dailyQuizCap: Number(getSetting('daily_quiz_cap', '1.00')) || 1.00
  });
});

app.post('/api/auth/register', (req, res) => {
  const { email, name, password, refCode, deviceName, deviceFp, timezone, vpnSuspect } = req.body || {};
  if (!email || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Valid email and password (min 6 chars) required' });
  }
  const ip = getClientIp(req);
  const cleanEmail = String(email).trim().toLowerCase();
  const cleanRef = refCode ? String(refCode).trim().toUpperCase() : null;
  const myRefCode = 'RM' + crypto.randomBytes(3).toString('hex').toUpperCase();

  const dupIpRefs = cleanRef
    ? db.prepare(`SELECT COUNT(*) AS cnt FROM users WHERE ip_address = ? AND referred_by IS NOT NULL`).get(ip).cnt
    : 0;
  const dupFpRefs = cleanRef && deviceFp
    ? db.prepare(`SELECT COUNT(*) AS cnt FROM users WHERE device_fp = ? AND referred_by IS NOT NULL`).get(deviceFp).cnt
    : 0;

  const vpnFlag = vpnSuspect ? 1 : 0;
  const fakeReferralBlocked = Boolean(cleanRef && (dupIpRefs >= 1 || dupFpRefs >= 1 || vpnSuspect));

  try {
    const createTx = db.transaction(() => {
      const info = db.prepare(`
        INSERT INTO users (
          email, name, password_hash, ref_code, referred_by,
          ip_address, device_name, device_fp, timezone, vpn_flag
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        cleanEmail,
        String(name || cleanEmail.split('@')[0]).trim().slice(0, 80),
        hashPassword(String(password)),
        myRefCode,
        cleanRef,
        ip,
        String(deviceName || 'Unknown Device').slice(0, 120),
        deviceFp ? String(deviceFp).slice(0, 128) : null,
        String(timezone || 'UTC').slice(0, 64),
        vpnFlag
      );

      if (cleanRef && !fakeReferralBlocked) {
        const referrer = db.prepare(`SELECT id FROM users WHERE ref_code = ?`).get(cleanRef);
        if (referrer) {
          db.prepare(`
            UPDATE users
            SET balance = ROUND(balance + 1.0, 2), referral_count = referral_count + 1
            WHERE id = ?
          `).run(referrer.id);
        }
      }
      return info.lastInsertRowid;
    });

    const userId = createTx();
    const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(userId);
    const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({
      token,
      user: sanitizeUser(user),
      fakeReferralBlocked,
      adminBinanceId: getSetting('binance_id', DEFAULT_BINANCE_ID)
    });
  } catch {
    res.status(409).json({ error: 'Account already exists' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password, deviceName, deviceFp, timezone, vpnSuspect } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const user = db.prepare(`SELECT * FROM users WHERE email = ?`).get(cleanEmail);
  if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  if (user.blocked) return res.status(403).json({ error: 'Account is blocked by admin' });

  const ip = getClientIp(req);
  const vpnFlag = vpnSuspect ? 1 : user.vpn_flag;
  db.prepare(`
    UPDATE users
    SET ip_address = ?, device_name = COALESCE(?, device_name),
        device_fp = COALESCE(?, device_fp), timezone = COALESCE(?, timezone), vpn_flag = ?
    WHERE id = ?
  `).run(ip, deviceName || null, deviceFp || null, timezone || null, vpnFlag, user.id);

  const updated = db.prepare(`SELECT * FROM users WHERE id = ?`).get(user.id);
  const token = jwt.sign({ userId: updated.id }, JWT_SECRET, { expiresIn: '7d' });
  res.json({
    token,
    user: sanitizeUser(updated),
    adminBinanceId: getSetting('binance_id', DEFAULT_BINANCE_ID)
  });
});

app.get('/api/me', authUser, (req, res) => {
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.auth.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const day = new Date().toISOString().slice(0, 10);
  const claimedToday = db.prepare(`SELECT quiz_id, reward FROM quiz_claims WHERE user_id = ? AND day = ?`).all(user.id, day);
  const verifications = db.prepare(`SELECT id, user_id, binance_id, proof_note, status, created_at FROM verifications WHERE user_id = ? ORDER BY id DESC`).all(user.id);
  const withdrawals = db.prepare(`SELECT * FROM withdrawals WHERE user_id = ? ORDER BY id DESC`).all(user.id);
  res.json({
    user: sanitizeUser(user),
    claimedToday,
    verifications,
    withdrawals,
    adminBinanceId: getSetting('binance_id', DEFAULT_BINANCE_ID),
    quizReward: Number(getSetting('quiz_reward', '0.25')) || 0.25,
    dailyQuizCap: Number(getSetting('daily_quiz_cap', '1.00')) || 1.00
  });
});

app.post('/api/quiz/claim', authUser, (req, res) => {
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.auth.userId);
  if (!user || user.blocked) return res.status(403).json({ error: 'Account blocked' });

  const quizId = String(req.body?.quizId || '').trim().slice(0, 40);
  if (!quizId) return res.status(400).json({ error: 'Invalid quizId' });

  const day = new Date().toISOString().slice(0, 10);
  const cap = Number(getSetting('daily_quiz_cap', '1.00')) || 1.00;
  const fixedReward = Number(getSetting('quiz_reward', '0.25')) || 0.25;

  const spentRow = db.prepare(`SELECT COALESCE(SUM(reward), 0) AS total FROM quiz_claims WHERE user_id = ? AND day = ?`).get(user.id, day);
  const remaining = Number((cap - Number(spentRow.total || 0)).toFixed(2));
  if (remaining <= 0) return res.status(429).json({ error: 'Daily quiz limit reached' });

  const reward = Number(Math.min(fixedReward, remaining).toFixed(2));

  try {
    const tx = db.transaction(() => {
      db.prepare(`INSERT INTO quiz_claims (user_id, quiz_id, day, reward) VALUES (?, ?, ?, ?)`).run(user.id, quizId, day, reward);
      db.prepare(`UPDATE users SET balance = ROUND(balance + ?, 2), quiz_count = quiz_count + 1 WHERE id = ?`).run(reward, user.id);
    });
    tx();
    const updated = db.prepare(`SELECT * FROM users WHERE id = ?`).get(user.id);
    res.json({ reward, user: sanitizeUser(updated) });
  } catch {
    res.status(409).json({ error: 'Already claimed today' });
  }
});

app.post('/api/verify/submit', authUser, (req, res) => {
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.auth.userId);
  if (!user || user.blocked) return res.status(403).json({ error: 'Account blocked' });
  const proofNote = String(req.body?.proofNote || '').trim().slice(0, 300);
  const proofImage = safeProofImage(req.body?.proofImage);
  if (!proofNote && !proofImage) {
    return res.status(400).json({ error: 'Payment proof screenshot or note required' });
  }
  const binanceId = getSetting('binance_id', DEFAULT_BINANCE_ID);
  db.prepare(`INSERT INTO verifications (user_id, binance_id, proof_note, proof_image) VALUES (?, ?, ?, ?)`)
    .run(user.id, binanceId, proofNote, proofImage);
  res.json({ status: 'pending', adminBinanceId: binanceId });
});

app.post('/api/withdraw', authUser, (req, res) => {
  const { amount, method, currency, destination } = req.body || {};
  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt < 20) return res.status(400).json({ error: 'Minimum withdrawal is $20.00' });
  if (!method || !destination) return res.status(400).json({ error: 'Payout method and destination required' });

  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.auth.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.blocked) return res.status(403).json({ error: 'Account blocked' });
  if (!user.verified) {
    return res.status(403).json({
      error: `Pay $1.50 (~150 BDT) costing fee to Binance Pay ID ${getSetting('binance_id', DEFAULT_BINANCE_ID)} first.`
    });
  }
  if (user.balance < amt) return res.status(400).json({ error: 'Insufficient balance' });

  const fee = 1.5;
  const netAmount = Number((amt - fee).toFixed(2));
  const tx = db.transaction(() => {
    const fresh = db.prepare(`SELECT balance FROM users WHERE id = ?`).get(user.id);
    if (!fresh || fresh.balance < amt) throw new Error('INSUFFICIENT');
    db.prepare(`UPDATE users SET balance = ROUND(balance - ?, 2) WHERE id = ?`).run(amt, user.id);
    return db.prepare(`
      INSERT INTO withdrawals (user_id, amount, fee, net_amount, method, currency, destination)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(user.id, amt, fee, netAmount, String(method).slice(0, 40), String(currency || 'USD').slice(0, 12), String(destination).slice(0, 140));
  });

  try {
    const info = tx();
    res.json({ id: info.lastInsertRowid, status: 'pending', fee, netAmount });
  } catch (e) {
    if (e.message === 'INSUFFICIENT') return res.status(400).json({ error: 'Insufficient balance' });
    res.status(500).json({ error: 'Withdrawal failed' });
  }
});

app.get('/api/telegram', (req, res) => {
  const link = getSetting('telegram_link', '');
  res.json({ active: Boolean(link), link });
});

app.get('/api/admin/overview', authAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT id, email, name, balance, verified, blocked, ref_code, referred_by, referral_count,
           ip_address, device_name, device_fp, timezone, vpn_flag, quiz_count, created_at
    FROM users ORDER BY id DESC LIMIT 500
  `).all();
  const verifications = db.prepare(`
    SELECT v.*, u.email, u.name FROM verifications v JOIN users u ON u.id = v.user_id ORDER BY v.id DESC LIMIT 200
  `).all();
  const withdrawals = db.prepare(`
    SELECT w.*, u.email, u.name FROM withdrawals w JOIN users u ON u.id = w.user_id ORDER BY w.id DESC LIMIT 200
  `).all();
  res.json({
    users,
    verifications,
    withdrawals,
    telegramLink: getSetting('telegram_link', ''),
    adminBinanceId: getSetting('binance_id', DEFAULT_BINANCE_ID),
    quizReward: Number(getSetting('quiz_reward', '0.25')) || 0.25,
    dailyQuizCap: Number(getSetting('daily_quiz_cap', '1.00')) || 1.00
  });
});

app.post('/api/admin/users/:id/moderate', authAdmin, (req, res) => {
  const { balance, verified, blocked } = req.body || {};
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const nextBal = (typeof balance === 'number' && Number.isFinite(balance) && balance >= 0)
    ? Number(balance.toFixed(2))
    : user.balance;
  const nextVer = (verified === 0 || verified === 1) ? verified : user.verified;
  const nextBlk = (blocked === 0 || blocked === 1) ? blocked : user.blocked;

  db.prepare(`
    UPDATE users SET balance = ?, verified = ?, blocked = ? WHERE id = ?
  `).run(nextBal, nextVer, nextBlk, user.id);
  res.json({ ok: true });
});

app.post('/api/admin/verifications/:id', authAdmin, (req, res) => {
  const status = req.body?.approve ? 'approved' : 'rejected';
  const ver = db.prepare(`SELECT * FROM verifications WHERE id = ?`).get(req.params.id);
  if (!ver) return res.status(404).json({ error: 'Not found' });
  const tx = db.transaction(() => {
    db.prepare(`UPDATE verifications SET status = ? WHERE id = ?`).run(status, ver.id);
    if (status === 'approved') db.prepare(`UPDATE users SET verified = 1 WHERE id = ?`).run(ver.user_id);
  });
  tx();
  res.json({ ok: true, status });
});

app.post('/api/admin/withdrawals/:id', authAdmin, (req, res) => {
  const { status, refund } = req.body || {};
  const wd = db.prepare(`SELECT * FROM withdrawals WHERE id = ?`).get(req.params.id);
  if (!wd) return res.status(404).json({ error: 'Not found' });
  const nextStatus = ['approved', 'rejected', 'paid'].includes(status) ? status : 'approved';
  const tx = db.transaction(() => {
    db.prepare(`UPDATE withdrawals SET status = ? WHERE id = ?`).run(nextStatus, wd.id);
    if (nextStatus === 'rejected' && refund && wd.status !== 'rejected') {
      db.prepare(`UPDATE users SET balance = ROUND(balance + ?, 2) WHERE id = ?`).run(wd.amount, wd.user_id);
    }
  });
  tx();
  res.json({ ok: true, status: nextStatus });
});

app.post('/api/admin/settings', authAdmin, (req, res) => {
  const link = String(req.body?.telegramLink ?? req.body?.link ?? '').trim().slice(0, 240);
  const binanceId = String(req.body?.adminBinanceId ?? DEFAULT_BINANCE_ID).trim().slice(0, 40);
  const quizReward = Number(req.body?.quizReward);
  const dailyQuizCap = Number(req.body?.dailyQuizCap);

  const tx = db.transaction(() => {
    db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('telegram_link', ?)`).run(link);
    if (binanceId) db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('binance_id', ?)`).run(binanceId);
    if (Number.isFinite(quizReward) && quizReward >= 0 && quizReward <= 20) {
      db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('quiz_reward', ?)`).run(String(quizReward));
    }
    if (Number.isFinite(dailyQuizCap) && dailyQuizCap >= 0 && dailyQuizCap <= 100) {
      db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('daily_quiz_cap', ?)`).run(String(dailyQuizCap));
    }
  });
  tx();
  res.json({ ok: true });
});

// Backward compatibility for older clients
app.post('/api/admin/telegram', authAdmin, (req, res) => {
  const link = String(req.body?.link || '').trim().slice(0, 240);
  db.prepare(`INSERT OR REPLACE INTO settings (key, value) VALUES ('telegram_link', ?)`).run(link);
  res.json({ ok: true, link });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => console.log(`EarnPro-Canada server running on port ${PORT}`));
