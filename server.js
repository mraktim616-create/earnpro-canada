require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const { createClient } = require('@libsql/client');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'earnpro_canada_change_me';
const ADMIN_PASS = process.env.ADMIN_PASS || '#raktim121';
const DEFAULT_BINANCE_ID = process.env.ADMIN_BINANCE_ID || '1000095239';

const tursoUrl = process.env.TURSO_DATABASE_URL;
const tursoToken = process.env.TURSO_AUTH_TOKEN;
if (!tursoUrl || !tursoToken) {
  console.error('Missing TURSO_DATABASE_URL or TURSO_AUTH_TOKEN');
  process.exit(1);
}

const db = createClient({ url: tursoUrl, authToken: tursoToken });

app.set('trust proxy', true);
app.use(cors());
app.use(express.json({ limit: '6mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

async function initDb() {
  const statements = [
    `CREATE TABLE IF NOT EXISTS users (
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
    )`,
    `CREATE TABLE IF NOT EXISTS quiz_claims (
      user_id INTEGER NOT NULL,
      quiz_id TEXT NOT NULL,
      day TEXT NOT NULL,
      reward REAL NOT NULL DEFAULT 0.25,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (user_id, quiz_id, day)
    )`,
    `CREATE TABLE IF NOT EXISTS verifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      binance_id TEXT NOT NULL,
      proof_note TEXT,
      proof_image TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS withdrawals (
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
    )`,
    `CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`
  ];
  for (const sql of statements) await db.execute({ sql, args: [] });

  const defaults = [
    ['telegram_link', ''],
    ['binance_id', DEFAULT_BINANCE_ID],
    ['quiz_reward', '0.25'],
    ['daily_quiz_cap', '1.00']
  ];
  for (const [k, v] of defaults) {
    await db.execute({
      sql: `INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`,
      args: [k, v]
    });
  }
}

async function getSetting(key, fallback = '') {
  const res = await db.execute({ sql: `SELECT value FROM settings WHERE key = ?`, args: [key] });
  return res.rows?.[0]?.value ?? fallback;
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
  const pass = String(req.headers['x-admin-pass'] || '').trim();
  const expected = String(ADMIN_PASS || '').trim();
  if (!pass || pass !== expected) {
    return res.status(403).json({ error: 'Invalid admin password' });
  }
  next();
}

function safeProofImage(img) {
  if (typeof img !== 'string' || !img) return null;
  if (!/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(img)) return null;
  if (img.length > 2_200_000) return null;
  return img;
}

app.get('/api/health', async (req, res) => {
  try {
    res.json({
      ok: true,
      service: 'EarnPro-Canada API',
      adminBinanceId: await getSetting('binance_id', DEFAULT_BINANCE_ID),
      quizReward: Number(await getSetting('quiz_reward', '0.25')) || 0.25,
      dailyQuizCap: Number(await getSetting('daily_quiz_cap', '1.00')) || 1.00
    });
  } catch (err) {
    console.error('HEALTH_ERR:', err);
    res.status(500).json({ error: 'Health check failed' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  const { email, name, password, refCode, deviceName, deviceFp, timezone, vpnSuspect } = req.body || {};
  if (!email || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Valid email and password (min 6 chars) required' });
  }
  const ip = getClientIp(req);
  const cleanEmail = String(email).trim().toLowerCase();
  const cleanRef = refCode ? String(refCode).trim().toUpperCase() : null;
  const myRefCode = 'RM' + crypto.randomBytes(3).toString('hex').toUpperCase();
  const vpnFlag = vpnSuspect ? 1 : 0;

  try {
    const ins = await db.execute({
      sql: `INSERT INTO users (
        email, name, password_hash, ref_code, referred_by,
        ip_address, device_name, device_fp, timezone, vpn_flag
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      args: [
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
      ]
    });

    if (cleanRef) {
      const refRes = await db.execute({
        sql: `SELECT id, ref_code FROM users WHERE ref_code = ?`,
        args: [cleanRef]
      });
      const referrer = refRes.rows?.[0];
      if (referrer && referrer.ref_code !== myRefCode) {
        await db.execute({
          sql: `UPDATE users SET balance = ROUND(balance + 1.0, 2), referral_count = referral_count + 1 WHERE id = ?`,
          args: [referrer.id]
        });
      }
    }

    const userId = Number(ins.lastInsertRowid);
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [userId] });
    const user = uRes.rows?.[0];
    const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({
      token,
      user: sanitizeUser(user),
      fakeReferralBlocked: false,
      adminBinanceId: await getSetting('binance_id', DEFAULT_BINANCE_ID)
    });
  } catch (err) {
    if (String(err?.message || '').toLowerCase().includes('unique')) {
      return res.status(409).json({ error: 'Account already exists' });
    }
    console.error('REGISTER_ERR:', err);
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password, deviceName, deviceFp, timezone, vpnSuspect } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE email = ?`, args: [cleanEmail] });
    const user = uRes.rows?.[0];
    if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    if (user.blocked) return res.status(403).json({ error: 'Account is blocked by admin' });

    const ip = getClientIp(req);
    const vpnFlag = vpnSuspect ? 1 : user.vpn_flag;
    await db.execute({
      sql: `UPDATE users
        SET ip_address = ?, device_name = COALESCE(?, device_name),
            device_fp = COALESCE(?, device_fp), timezone = COALESCE(?, timezone), vpn_flag = ?
        WHERE id = ?`,
      args: [ip, deviceName || null, deviceFp || null, timezone || null, vpnFlag, user.id]
    });

    const upRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user.id] });
    const updated = upRes.rows?.[0];
    const token = jwt.sign({ userId: updated.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({
      token,
      user: sanitizeUser(updated),
      adminBinanceId: await getSetting('binance_id', DEFAULT_BINANCE_ID)
    });
  } catch (err) {
    console.error('LOGIN_ERR:', err);
    res.status(500).json({ error: 'Login failed' });
  }
});

app.get('/api/me', authUser, async (req, res) => {
  try {
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [req.auth.userId] });
    const user = uRes.rows?.[0];
    if (!user) return res.status(404).json({ error: 'User not found' });
    const day = new Date().toISOString().slice(0, 10);
    const claimedToday = (await db.execute({
      sql: `SELECT quiz_id, reward FROM quiz_claims WHERE user_id = ? AND day = ?`,
      args: [user.id, day]
    })).rows || [];
    const verifications = (await db.execute({
      sql: `SELECT id, user_id, binance_id, proof_note, status, created_at FROM verifications WHERE user_id = ? ORDER BY id DESC`,
      args: [user.id]
    })).rows || [];
    const withdrawals = (await db.execute({
      sql: `SELECT * FROM withdrawals WHERE user_id = ? ORDER BY id DESC`,
      args: [user.id]
    })).rows || [];
    res.json({
      user: sanitizeUser(user),
      claimedToday,
      verifications,
      withdrawals,
      adminBinanceId: await getSetting('binance_id', DEFAULT_BINANCE_ID),
      quizReward: Number(await getSetting('quiz_reward', '0.25')) || 0.25,
      dailyQuizCap: Number(await getSetting('daily_quiz_cap', '1.00')) || 1.00
    });
  } catch (err) {
    console.error('ME_ERR:', err);
    res.status(500).json({ error: 'Failed to load profile' });
  }
});

app.post('/api/quiz/claim', authUser, async (req, res) => {
  try {
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [req.auth.userId] });
    const user = uRes.rows?.[0];
    if (!user || user.blocked) return res.status(403).json({ error: 'Account blocked' });

    const quizId = String(req.body?.quizId || '').trim().slice(0, 40);
    if (!quizId) return res.status(400).json({ error: 'Invalid quizId' });

    const day = new Date().toISOString().slice(0, 10);
    const cap = Number(await getSetting('daily_quiz_cap', '1.00')) || 1.00;
    const fixedReward = Number(await getSetting('quiz_reward', '0.25')) || 0.25;

    const spentRow = (await db.execute({
      sql: `SELECT COALESCE(SUM(reward), 0) AS total FROM quiz_claims WHERE user_id = ? AND day = ?`,
      args: [user.id, day]
    })).rows?.[0];
    const remaining = Number((cap - Number(spentRow?.total || 0)).toFixed(2));
    if (remaining <= 0) return res.status(429).json({ error: 'Daily quiz limit reached' });

    const reward = Number(Math.min(fixedReward, remaining).toFixed(2));
    try {
      await db.execute({
        sql: `INSERT INTO quiz_claims (user_id, quiz_id, day, reward) VALUES (?, ?, ?, ?)`,
        args: [user.id, quizId, day, reward]
      });
      await db.execute({
        sql: `UPDATE users SET balance = ROUND(balance + ?, 2), quiz_count = quiz_count + 1 WHERE id = ?`,
        args: [reward, user.id]
      });
      const upRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user.id] });
      res.json({ reward, user: sanitizeUser(upRes.rows?.[0]) });
    } catch {
      res.status(409).json({ error: 'Already claimed today' });
    }
  } catch (err) {
    console.error('QUIZ_ERR:', err);
    res.status(500).json({ error: 'Quiz claim failed' });
  }
});

app.post('/api/verify/submit', authUser, async (req, res) => {
  try {
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [req.auth.userId] });
    const user = uRes.rows?.[0];
    if (!user || user.blocked) return res.status(403).json({ error: 'Account blocked' });
    const proofNote = String(req.body?.proofNote || '').trim().slice(0, 300);
    const proofImage = safeProofImage(req.body?.proofImage);
    if (!proofNote && !proofImage) {
      return res.status(400).json({ error: 'Payment proof screenshot or note required' });
    }
    const binanceId = await getSetting('binance_id', DEFAULT_BINANCE_ID);
    await db.execute({
      sql: `INSERT INTO verifications (user_id, binance_id, proof_note, proof_image) VALUES (?, ?, ?, ?)`,
      args: [user.id, binanceId, proofNote, proofImage]
    });
    res.json({ status: 'pending', adminBinanceId: binanceId });
  } catch (err) {
    console.error('VERIFY_ERR:', err);
    res.status(500).json({ error: 'Verification submit failed' });
  }
});

app.post('/api/withdraw', authUser, async (req, res) => {
  try {
    const { amount, method, currency, destination } = req.body || {};
    const amt = Number(amount);
    if (!Number.isFinite(amt) || amt < 20) return res.status(400).json({ error: 'Minimum withdrawal is $20.00' });
    if (!method || !destination) return res.status(400).json({ error: 'Payout method and destination required' });

    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [req.auth.userId] });
    const user = uRes.rows?.[0];
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.blocked) return res.status(403).json({ error: 'Account blocked' });
    if (!user.verified) {
      return res.status(403).json({
        error: `Pay $1.50 (~150 BDT) fee to Binance Pay ID ${await getSetting('binance_id', DEFAULT_BINANCE_ID)} first.`
      });
    }
    if (Number(user.balance) < amt) return res.status(400).json({ error: 'Insufficient balance' });

    const fee = 1.5;
    const netAmount = Number((amt - fee).toFixed(2));
    const upd = await db.execute({
      sql: `UPDATE users SET balance = ROUND(balance - ?, 2) WHERE id = ? AND balance >= ?`,
      args: [amt, user.id, amt]
    });
    if (Number(upd.rowsAffected || 0) === 0) return res.status(400).json({ error: 'Insufficient balance' });

    const ins = await db.execute({
      sql: `INSERT INTO withdrawals (user_id, amount, fee, net_amount, method, currency, destination)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
      args: [user.id, amt, fee, netAmount, String(method).slice(0, 40), String(currency || 'USD').slice(0, 12), String(destination).slice(0, 140)]
    });
    res.json({ id: Number(ins.lastInsertRowid), status: 'pending', fee, netAmount });
  } catch (err) {
    console.error('WITHDRAW_ERR:', err);
    res.status(500).json({ error: 'Withdrawal failed' });
  }
});

app.get('/api/telegram', async (req, res) => {
  try {
    const link = await getSetting('telegram_link', '');
    res.json({ active: Boolean(link), link });
  } catch (err) {
    console.error('TELEGRAM_ERR:', err);
    res.status(500).json({ error: 'Failed to load telegram link' });
  }
});

app.get('/api/admin/overview', authAdmin, async (req, res) => {
  let users = [];
  let verifications = [];
  let withdrawals = [];
  const errors = {};

  try {
    users = (await db.execute({
      sql: `SELECT id, email, name, balance, verified, blocked, ref_code, referred_by, referral_count,
                   ip_address, device_name, device_fp, timezone, vpn_flag, quiz_count, created_at
            FROM users ORDER BY id DESC LIMIT 500`,
      args: []
    })).rows || [];
  } catch (e) {
    errors.users = e?.message || String(e);
  }

  try {
    verifications = (await db.execute({
      sql: `SELECT v.*, u.email, u.name FROM verifications v LEFT JOIN users u ON u.id = v.user_id ORDER BY v.id DESC LIMIT 200`,
      args: []
    })).rows || [];
  } catch (e) {
    errors.verifications = e?.message || String(e);
  }

  try {
    withdrawals = (await db.execute({
      sql: `SELECT w.*, u.email, u.name FROM withdrawals w LEFT JOIN users u ON u.id = w.user_id ORDER BY w.id DESC LIMIT 200`,
      args: []
    })).rows || [];
  } catch (e) {
    errors.withdrawals = e?.message || String(e);
  }

  if (Object.keys(errors).length) {
    console.error('ADMIN_OVERVIEW_PARTIAL_ERR:', errors);
  }

  try {
    res.json({
      users,
      verifications,
      withdrawals,
      errors,
      telegramLink: await getSetting('telegram_link', ''),
      adminBinanceId: await getSetting('binance_id', DEFAULT_BINANCE_ID),
      quizReward: Number(await getSetting('quiz_reward', '0.25')) || 0.25,
      dailyQuizCap: Number(await getSetting('daily_quiz_cap', '1.00')) || 1.00
    });
  } catch (err) {
    console.error('ADMIN_OVERVIEW_ERR:', err);
    res.status(500).json({ error: 'Admin overview failed' });
  }
});

app.post('/api/admin/users/:id/moderate', authAdmin, async (req, res) => {
  try {
    const { balance, verified, blocked } = req.body || {};
    const uRes = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [req.params.id] });
    const user = uRes.rows?.[0];
    if (!user) return res.status(404).json({ error: 'User not found' });

    const nextBal = (typeof balance === 'number' && Number.isFinite(balance) && balance >= 0)
      ? Number(balance.toFixed(2))
      : Number(user.balance);
    const nextVer = (verified === 0 || verified === 1) ? verified : user.verified;
    const nextBlk = (blocked === 0 || blocked === 1) ? blocked : user.blocked;

    await db.execute({
      sql: `UPDATE users SET balance = ?, verified = ?, blocked = ? WHERE id = ?`,
      args: [nextBal, nextVer, nextBlk, user.id]
    });
    res.json({ ok: true });
  } catch (err) {
    console.error('ADMIN_MODERATE_ERR:', err);
    res.status(500).json({ error: 'User moderation failed' });
  }
});

app.post('/api/admin/verifications/:id', authAdmin, async (req, res) => {
  try {
    const status = req.body?.approve ? 'approved' : 'rejected';
    const vRes = await db.execute({ sql: `SELECT * FROM verifications WHERE id = ?`, args: [req.params.id] });
    const ver = vRes.rows?.[0];
    if (!ver) return res.status(404).json({ error: 'Not found' });
    await db.execute({ sql: `UPDATE verifications SET status = ? WHERE id = ?`, args: [status, ver.id] });
    if (status === 'approved') {
      await db.execute({ sql: `UPDATE users SET verified = 1 WHERE id = ?`, args: [ver.user_id] });
    }
    res.json({ ok: true, status });
  } catch (err) {
    console.error('ADMIN_VERIFY_ERR:', err);
    res.status(500).json({ error: 'Verification update failed' });
  }
});

app.post('/api/admin/withdrawals/:id', authAdmin, async (req, res) => {
  try {
    const { status, refund } = req.body || {};
    const wRes = await db.execute({ sql: `SELECT * FROM withdrawals WHERE id = ?`, args: [req.params.id] });
    const wd = wRes.rows?.[0];
    if (!wd) return res.status(404).json({ error: 'Not found' });
    const nextStatus = ['approved', 'rejected', 'paid'].includes(status) ? status : 'approved';
    await db.execute({ sql: `UPDATE withdrawals SET status = ? WHERE id = ?`, args: [nextStatus, wd.id] });
    if (nextStatus === 'rejected' && refund && wd.status !== 'rejected') {
      await db.execute({
        sql: `UPDATE users SET balance = ROUND(balance + ?, 2) WHERE id = ?`,
        args: [wd.amount, wd.user_id]
      });
    }
    res.json({ ok: true, status: nextStatus });
  } catch (err) {
    console.error('ADMIN_WITHDRAWAL_ERR:', err);
    res.status(500).json({ error: 'Withdrawal update failed' });
  }
});

app.post('/api/admin/settings', authAdmin, async (req, res) => {
  try {
    const link = String(req.body?.telegramLink ?? req.body?.link ?? '').trim().slice(0, 240);
    const binanceId = String(req.body?.adminBinanceId ?? DEFAULT_BINANCE_ID).trim().slice(0, 40);
    const quizReward = Number(req.body?.quizReward);
    const dailyQuizCap = Number(req.body?.dailyQuizCap);

    await db.execute({ sql: `INSERT OR REPLACE INTO settings (key, value) VALUES ('telegram_link', ?)`, args: [link] });
    if (binanceId) {
      await db.execute({ sql: `INSERT OR REPLACE INTO settings (key, value) VALUES ('binance_id', ?)`, args: [binanceId] });
    }
    if (Number.isFinite(quizReward) && quizReward >= 0 && quizReward <= 20) {
      await db.execute({ sql: `INSERT OR REPLACE INTO settings (key, value) VALUES ('quiz_reward', ?)`, args: [String(quizReward)] });
    }
    if (Number.isFinite(dailyQuizCap) && dailyQuizCap >= 0 && dailyQuizCap <= 100) {
      await db.execute({ sql: `INSERT OR REPLACE INTO settings (key, value) VALUES ('daily_quiz_cap', ?)`, args: [String(dailyQuizCap)] });
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('ADMIN_SETTINGS_ERR:', err);
    res.status(500).json({ error: 'Settings update failed' });
  }
});

app.get('/', (req, res) => {
  try {
    const indexPath = path.join(__dirname, 'public', 'index.html');
    let html = fs.readFileSync(indexPath, 'utf8');
    const rawRef = String(req.query.ref || '').trim().toUpperCase();
    const refCode = /^[A-Z0-9_-]{3,24}$/.test(rawRef) ? rawRef : '';
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const host = req.get('host') || 'earnpro-canada.onrender.com';
    const baseUrl = `${proto}://${host}`;
    const shareUrl = refCode ? `${baseUrl}/?ref=${encodeURIComponent(refCode)}` : `${baseUrl}/`;
    const imageUrl = `${baseUrl}/referral-banner.png`;
    const title = refCode
      ? `EarnPro-Canada — Join with Referral ${refCode} & Earn $1 Bonus!`
      : 'EarnPro-Canada — Get a $1 Bonus for Every Referral!';
    const desc = refCode
      ? `Invite friends, complete daily quizzes, and earn $1.00 per referral. Use invite code ${refCode} to get started.`
      : 'Invite friends, complete daily quizzes, and earn $1.00 per referral on EarnPro-Canada.';

    html = html
      .replace(/__OG_TITLE__/g, escapeHtml(title))
      .replace(/__OG_DESC__/g, escapeHtml(desc))
      .replace(/__OG_URL__/g, escapeHtml(shareUrl))
      .replace(/__OG_IMAGE__/g, escapeHtml(imageUrl));

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    console.error('INDEX_ERR:', err);
    res.status(500).send('Failed to load page');
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error('EXPRESS_ERR:', err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Internal server error' });
});

process.on('uncaughtException', (err) => {
  console.error('UNCAUGHT_EXCEPTION:', err);
});

process.on('unhandledRejection', (err) => {
  console.error('UNHANDLED_REJECTION:', err);
});

initDb()
  .then(() => app.listen(PORT, () => console.log(`EarnPro-Canada server running on port ${PORT}`)))
  .catch(err => {
    console.error('DB init failed:', err);
    process.exit(1);
  });
