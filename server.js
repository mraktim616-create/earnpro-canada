const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 10000;
const DB_PATH = process.env.DB_PATH || './earnpro.db';
const ADMIN_PASS = process.env.ADMIN_PASS || '#Raktim121';
const DEFAULT_REF_BONUS = Number(process.env.REF_BONUS || 1.0);

app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) console.error('SQLite open error:', err.message);
  else console.log(`EarnPro-Canada server running on port ${PORT} (db: ${DB_PATH})`);
});

// SQLite helpers
const dbRun = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve({ lastID: this.lastID, changes: this.changes });
    });
  });

const dbGet = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });

const dbAll = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

function hashPassword(pw) {
  return crypto.createHash('sha256').update(String(pw)).digest('hex');
}

function makeRefCode() {
  return 'USR-' + crypto.randomBytes(3).toString('hex').toUpperCase();
}

function sanitizeUser(u) {
  if (!u) return null;
  const { password_hash, ...safe } = u;
  safe.blocked = Boolean(u.blocked);
  safe.verified = Boolean(u.verified);
  safe.balance = Number(u.balance || 0);
  safe.referral_count = Number(u.referral_count || 0);
  safe.referral_earnings = Number(u.referral_earnings || 0);
  return safe;
}

// Initialize & migrate schema safely
async function initDb() {
  await dbRun(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      balance REAL DEFAULT 0,
      referral_code TEXT UNIQUE,
      referred_by TEXT DEFAULT '',
      referral_count INTEGER DEFAULT 0,
      referral_earnings REAL DEFAULT 0,
      blocked INTEGER DEFAULT 0,
      verified INTEGER DEFAULT 0,
      verification_status TEXT DEFAULT 'unverified',
      verification_note TEXT DEFAULT '',
      ip TEXT DEFAULT '',
      device TEXT DEFAULT '',
      timezone TEXT DEFAULT '',
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Ensure missing columns exist on older earnpro.db
  const cols = await dbAll(`PRAGMA table_info(users)`);
  const colNames = new Set(cols.map((c) => c.name));
  const migrations = [
    ['name', `ALTER TABLE users ADD COLUMN name TEXT DEFAULT ''`],
    ['balance', `ALTER TABLE users ADD COLUMN balance REAL DEFAULT 0`],
    ['referral_code', `ALTER TABLE users ADD COLUMN referral_code TEXT`],
    ['referred_by', `ALTER TABLE users ADD COLUMN referred_by TEXT DEFAULT ''`],
    ['referral_count', `ALTER TABLE users ADD COLUMN referral_count INTEGER DEFAULT 0`],
    ['referral_earnings', `ALTER TABLE users ADD COLUMN referral_earnings REAL DEFAULT 0`],
    ['blocked', `ALTER TABLE users ADD COLUMN blocked INTEGER DEFAULT 0`],
    ['verified', `ALTER TABLE users ADD COLUMN verified INTEGER DEFAULT 0`],
    ['verification_status', `ALTER TABLE users ADD COLUMN verification_status TEXT DEFAULT 'unverified'`],
    ['verification_note', `ALTER TABLE users ADD COLUMN verification_note TEXT DEFAULT ''`],
    ['ip', `ALTER TABLE users ADD COLUMN ip TEXT DEFAULT ''`],
    ['device', `ALTER TABLE users ADD COLUMN device TEXT DEFAULT ''`],
    ['timezone', `ALTER TABLE users ADD COLUMN timezone TEXT DEFAULT ''`],
    ['created_at', `ALTER TABLE users ADD COLUMN created_at TEXT DEFAULT ''`]
  ];
  for (const [name, sql] of migrations) {
    if (!colNames.has(name)) {
      await dbRun(sql).catch(() => {});
    }
  }

  // Backfill referral_code for any existing users without one
  const noCodeUsers = await dbAll(`SELECT id FROM users WHERE referral_code IS NULL OR referral_code = ''`);
  for (const row of noCodeUsers) {
    await dbRun(`UPDATE users SET referral_code = ? WHERE id = ?`, [`USR-${1000 + row.id}`, row.id]);
  }

  await dbRun(`
    CREATE TABLE IF NOT EXISTS withdrawals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      user_email TEXT NOT NULL,
      method TEXT DEFAULT 'Binance Pay',
      account TEXT NOT NULL,
      amount REAL NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  await dbRun(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `);

  await dbRun(`INSERT OR IGNORE INTO settings (key, value) VALUES ('referral_bonus', ?)`, [
    String(DEFAULT_REF_BONUS)
  ]);
  await dbRun(`INSERT OR IGNORE INTO settings (key, value) VALUES ('binance_id', '')`);
  await dbRun(`INSERT OR IGNORE INTO settings (key, value) VALUES ('telegram_url', '')`);
  await dbRun(`INSERT OR IGNORE INTO settings (key, value) VALUES ('telegram_reward', '0.25')`);
}

function requireAdmin(req, res, next) {
  const pass = req.headers['x-admin-pass'] || req.body?.adminPass || req.query?.adminPass;
  if (pass !== ADMIN_PASS) {
    return res.status(401).json({ ok: false, error: 'Unauthorized admin access' });
  }
  next();
}

// Health check
app.get('/api/health', async (req, res) => {
  try {
    const bonusRow = await dbGet(`SELECT value FROM settings WHERE key = 'referral_bonus'`);
    res.json({
      ok: true,
      server: 'EarnPro-Canada',
      referralBonus: Number(bonusRow?.value || DEFAULT_REF_BONUS)
    });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Public settings
app.get('/api/settings', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT key, value FROM settings`);
    const map = {};
    rows.forEach((r) => (map[r.key] = r.value));
    res.json({ ok: true, settings: map });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Register with automatic referral count + bonus credit
app.post('/api/auth/register', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const name = String(req.body.name || email.split('@')[0] || 'Member').trim();
    const rawRef = String(req.body.referralCode || req.body.ref || '').trim().toUpperCase();
    const device = String(req.body.device || req.headers['user-agent'] || '').slice(0, 120);
    const timezone = String(req.body.timezone || 'UTC');
    const ip =
      String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
        .split(',')[0]
        .trim();

    if (!email || !email.includes('@')) {
      return res.status(400).json({ ok: false, error: 'Valid email is required' });
    }
    if (password.length < 4) {
      return res.status(400).json({ ok: false, error: 'Password must be at least 4 characters' });
    }

    const existing = await dbGet(`SELECT id FROM users WHERE email = ?`, [email]);
    if (existing) {
      return res.status(409).json({ ok: false, error: 'Email already registered' });
    }

    // Check valid referrer before creating user
    let referrer = null;
    if (rawRef) {
      referrer = await dbGet(
        `SELECT id, email, referral_code, balance, referral_count FROM users WHERE UPPER(referral_code) = ?`,
        [rawRef]
      );
      if (referrer && referrer.email === email) {
        referrer = null; // block self-referral
      }
    }

    const myCode = makeRefCode();
    const appliedRef = referrer ? referrer.referral_code : '';

    const insert = await dbRun(
      `INSERT INTO users (name, email, password_hash, balance, referral_code, referred_by, ip, device, timezone)
       VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)`,
      [name, email, hashPassword(password), myCode, appliedRef, ip, device, timezone]
    );

    const newUserId = insert.lastID;

    // Immediately increment referrer's referral_count and credit referral bonus
    let bonusAwarded = 0;
    if (referrer) {
      const bonusRow = await dbGet(`SELECT value FROM settings WHERE key = 'referral_bonus'`);
      bonusAwarded = Number(bonusRow?.value ?? DEFAULT_REF_BONUS);
      if (Number.isNaN(bonusAwarded) || bonusAwarded < 0) bonusAwarded = DEFAULT_REF_BONUS;

      await dbRun(
        `UPDATE users
         SET referral_count = COALESCE(referral_count, 0) + 1,
             referral_earnings = ROUND(COALESCE(referral_earnings, 0) + ?, 2),
             balance = ROUND(COALESCE(balance, 0) + ?, 2)
         WHERE id = ?`,
        [bonusAwarded, bonusAwarded, referrer.id]
      );
    }

    const createdUser = await dbGet(`SELECT * FROM users WHERE id = ?`, [newUserId]);
    res.json({
      ok: true,
      user: sanitizeUser(createdUser),
      referralApplied: Boolean(referrer),
      bonusAwarded
    });
  } catch (e) {
    console.error('Register error:', e);
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Login (enforces blocked status)
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const user = await dbGet(`SELECT * FROM users WHERE email = ?`, [email]);
    if (!user || user.password_hash !== hashPassword(password)) {
      return res.status(401).json({ ok: false, error: 'Invalid email or password' });
    }
    if (Number(user.blocked) === 1) {
      return res.status(403).json({ ok: false, error: 'Your account has been blocked by Admin.' });
    }

    res.json({ ok: true, user: sanitizeUser(user) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Fetch latest user profile (also enforces blocked status)
app.get('/api/users/:id', async (req, res) => {
  try {
    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
    if (Number(user.blocked) === 1) {
      return res.status(403).json({ ok: false, blocked: true, error: 'Account blocked' });
    }
    res.json({ ok: true, user: sanitizeUser(user) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// User earns task/quiz reward
app.post('/api/users/:id/earn', async (req, res) => {
  try {
    const amount = Number(req.body.amount || 0);
    if (amount <= 0 || amount > 50) {
      return res.status(400).json({ ok: false, error: 'Invalid reward amount' });
    }
    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
    if (Number(user.blocked) === 1) {
      return res.status(403).json({ ok: false, error: 'Account blocked' });
    }

    await dbRun(`UPDATE users SET balance = ROUND(COALESCE(balance, 0) + ?, 2) WHERE id = ?`, [
      amount,
      user.id
    ]);
    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [user.id]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Submit verification
app.post('/api/users/:id/verify', async (req, res) => {
  try {
    const note = String(req.body.note || 'Submitted').trim();
    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
    if (Number(user.blocked) === 1) {
      return res.status(403).json({ ok: false, error: 'Account blocked' });
    }

    await dbRun(
      `UPDATE users SET verification_status = 'pending', verification_note = ? WHERE id = ?`,
      [note, user.id]
    );
    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [user.id]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Create withdrawal
app.post('/api/withdrawals', async (req, res) => {
  try {
    const userId = Number(req.body.userId);
    const method = String(req.body.method || 'Binance Pay');
    const account = String(req.body.account || '').trim();
    const amount = Number(req.body.amount || 0);

    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
    if (Number(user.blocked) === 1) {
      return res.status(403).json({ ok: false, error: 'Account blocked' });
    }
    if (!account || amount <= 0 || Number(user.balance) < amount) {
      return res.status(400).json({ ok: false, error: 'Insufficient balance or invalid details' });
    }

    await dbRun(`UPDATE users SET balance = ROUND(balance - ?, 2) WHERE id = ?`, [amount, user.id]);
    await dbRun(
      `INSERT INTO withdrawals (user_id, user_email, method, account, amount, status)
       VALUES (?, ?, ?, ?, ?, 'pending')`,
      [user.id, user.email, method, account, amount]
    );

    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [user.id]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// ================= ADMIN ROUTES =================

app.post('/api/admin/login', (req, res) => {
  const pass = req.body?.password || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASS) {
    return res.status(401).json({ ok: false, error: 'Wrong admin password' });
  }
  res.json({ ok: true });
});

app.get('/api/admin/overview', requireAdmin, async (req, res) => {
  try {
    const users = await dbAll(`SELECT * FROM users ORDER BY id DESC`);
    const withdrawals = await dbAll(`SELECT * FROM withdrawals ORDER BY id DESC`);
    const settingsRows = await dbAll(`SELECT key, value FROM settings`);
    const settings = {};
    settingsRows.forEach((r) => (settings[r.key] = r.value));

    res.json({
      ok: true,
      users: users.map(sanitizeUser),
      withdrawals,
      settings
    });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Instant Block / Unblock user
app.post('/api/admin/users/:id/block', requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });

    const nextBlocked =
      typeof req.body?.blocked === 'boolean'
        ? req.body.blocked ? 1 : 0
        : Number(user.blocked) === 1 ? 0 : 1;

    await dbRun(`UPDATE users SET blocked = ? WHERE id = ?`, [nextBlocked, userId]);
    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Instant Balance Adjust (+$1, -$1, or custom delta/set)
app.post('/api/admin/users/:id/balance', requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    if (!user) return res.status(404).json({ ok: false, error: 'User not found' });

    let nextBalance = Number(user.balance || 0);
    if (req.body.delta !== undefined) {
      nextBalance = Math.max(0, Number((nextBalance + Number(req.body.delta)).toFixed(2)));
    } else if (req.body.balance !== undefined) {
      nextBalance = Math.max(0, Number(Number(req.body.balance).toFixed(2)));
    } else {
      return res.status(400).json({ ok: false, error: 'Provide delta or balance' });
    }

    await dbRun(`UPDATE users SET balance = ? WHERE id = ?`, [nextBalance, userId]);
    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Approve / Reject Verification
app.post('/api/admin/users/:id/verification', requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    const action = req.body.action === 'approve' ? 'verified' : 'rejected';
    const isVerified = action === 'verified' ? 1 : 0;

    await dbRun(`UPDATE users SET verified = ?, verification_status = ? WHERE id = ?`, [
      isVerified,
      action,
      userId
    ]);
    const updated = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Approve / Reject Withdrawal
app.post('/api/admin/withdrawals/:id', requireAdmin, async (req, res) => {
  try {
    const wId = Number(req.params.id);
    const status = req.body.status === 'approved' ? 'approved' : 'rejected';
    const w = await dbGet(`SELECT * FROM withdrawals WHERE id = ?`, [wId]);
    if (!w) return res.status(404).json({ ok: false, error: 'Withdrawal not found' });

    if (w.status === 'pending' && status === 'rejected') {
      await dbRun(`UPDATE users SET balance = ROUND(balance + ?, 2) WHERE id = ?`, [
        w.amount,
        w.user_id
      ]);
    }
    await dbRun(`UPDATE withdrawals SET status = ? WHERE id = ?`, [status, wId]);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Update Admin Settings (Referral Bonus, Binance ID, Telegram)
app.post('/api/admin/settings', requireAdmin, async (req, res) => {
  try {
    const allowed = ['referral_bonus', 'binance_id', 'telegram_url', 'telegram_reward'];
    for (const key of allowed) {
      if (req.body[key] !== undefined) {
        await dbRun(
          `INSERT INTO settings (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
          [key, String(req.body[key])]
        );
      }
    }
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Fallback to index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`API & Frontend ready on :${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to init DB:', err);
    process.exit(1);
  });
