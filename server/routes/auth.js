const crypto = require('node:crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { JWT_SECRET, JWT_EXPIRES_IN, COOKIE_SECURE, IS_VERCEL } = require('../config');
const { db, logAudit, seedDemoDataForUser, exportUserSnapshot, restoreUserSnapshot } = require('../db');
const { extractToken, requireAuth, sanitizeUser } = require('../middleware/auth');

const router = express.Router();
const DUMMY_HASH = bcrypt.hashSync('sentrix-dummy-timing-guard', 10);

function parseDurationMs(expiresIn) {
  const m = String(expiresIn || '7d').trim().match(/^(\d+)([smhd])$/i);
  if (!m) return 7 * 24 * 60 * 60 * 1000;
  const val = Number(m[1]);
  const unit = m[2].toLowerCase();
  const mult = unit === 's' ? 1000 : unit === 'm' ? 60000 : unit === 'h' ? 3600000 : 86400000;
  return val * mult;
}

function issueToken(req, res, userId, rememberMe = true) {
  const jti = crypto.randomUUID();
  const expiresIn = rememberMe ? JWT_EXPIRES_IN : '24h';
  const durationMs = parseDurationMs(expiresIn);
  const expiresAtIso = new Date(Date.now() + durationMs).toISOString();

  db.prepare(`
    INSERT INTO sessions (jti, user_id, user_agent, ip, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    jti,
    userId,
    String(req.headers['user-agent'] || '').slice(0, 240) || null,
    String(req.ip || req.socket?.remoteAddress || '').slice(0, 64) || null,
    expiresAtIso
  );

  const token = jwt.sign({ sub: userId, jti }, JWT_SECRET, { expiresIn });
  const cookieOpts = {
    httpOnly: true,
    sameSite: 'lax',
    secure: COOKIE_SECURE,
  };
  if (rememberMe) {
    cookieOpts.maxAge = durationMs;
  }
  res.cookie('sentrix_token', token, cookieOpts);
  return { token, jti };
}

// POST /api/auth/register
router.post('/register', (req, res) => {
  const name = String(req.body?.name || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!name || name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: 'Please provide your full name (2–80 characters).' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Please provide a valid email address.' });
  }
  if (password.length < 6 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
  }

  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) {
    return res.status(409).json({ error: 'An account with this email already exists.' });
  }

  const id = 'user-' + crypto.randomUUID();
  const passwordHash = bcrypt.hashSync(password, 10);
  db.prepare(`
    INSERT INTO users (id, name, email, password_hash, theme, two_factor_enabled)
    VALUES (?, ?, ?, ?, 'dark', 0)
  `).run(id, name, email, passwordHash);

  // Give new users clean welcome notification + baseline dashboard scan
  seedDemoDataForUser(id);
  logAudit(id, 'register', { email });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  const { token } = issueToken(req, res, id, true);
  return res.status(201).json({ token, user: sanitizeUser(user) });
});

// POST /api/auth/login
router.post('/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const rememberMe = req.body?.rememberMe !== false;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  const match = bcrypt.compareSync(password, user ? user.password_hash : DUMMY_HASH);
  if (!user || !match) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  logAudit(user.id, 'login', { email });
  const { token } = issueToken(req, res, user.id, rememberMe);
  return res.json({ token, user: sanitizeUser(user) });
});

// POST /api/auth/logout — revokes current JWT session server-side
router.post('/logout', (req, res) => {
  const token = extractToken(req);
  if (token) {
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (payload.jti) {
        if (IS_VERCEL) {
          const userExists = db.prepare('SELECT 1 FROM users WHERE id = ?').get(payload.sub);
          if (userExists) {
            const expiresAtIso = payload.exp
              ? new Date(payload.exp * 1000).toISOString()
              : new Date(Date.now() + parseDurationMs(JWT_EXPIRES_IN)).toISOString();
            db.prepare(`
              INSERT INTO sessions (jti, user_id, user_agent, ip, expires_at, revoked_at)
              VALUES (?, ?, ?, ?, ?, datetime('now'))
              ON CONFLICT(jti) DO UPDATE SET revoked_at = datetime('now')
            `).run(
              payload.jti,
              payload.sub,
              String(req.headers['user-agent'] || '').slice(0, 240) || null,
              String(req.ip || req.socket?.remoteAddress || '').slice(0, 64) || null,
              expiresAtIso
            );
            logAudit(payload.sub, 'logout', { jti: payload.jti });
          }
        } else {
          db.prepare(`
            UPDATE sessions SET revoked_at = datetime('now') WHERE jti = ? AND revoked_at IS NULL
          `).run(payload.jti);
          logAudit(payload.sub, 'logout', { jti: payload.jti });
        }
      }
    } catch {
      // Ignore expired/invalid tokens on logout
    }
  }
  res.clearCookie('sentrix_token', { httpOnly: true, sameSite: 'lax', secure: COOKIE_SECURE });
  return res.json({ ok: true });
});

// GET /api/auth/me
router.get('/me', requireAuth, (req, res) => {
  return res.json({ user: sanitizeUser(req.user) });
});

// GET /api/auth/snapshot — export full user profile, scans, findings, and notifications for client persistence
router.get('/snapshot', requireAuth, (req, res) => {
  const snapshot = exportUserSnapshot(req.user.id);
  if (!snapshot) {
    return res.status(404).json({ error: 'User not found.' });
  }
  return res.json({ snapshot });
});

// POST /api/auth/hydrate — restore client-persisted profile & scan history into a cold-started instance
router.post('/hydrate', requireAuth, (req, res) => {
  const snapshot = req.body?.snapshot;
  if (!snapshot || typeof snapshot !== 'object') {
    return res.status(400).json({ error: 'Snapshot payload is required.' });
  }
  restoreUserSnapshot(req.user.id, snapshot, { overwriteProfile: true });
  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  return res.json({ user: sanitizeUser(updated) });
});

// POST /api/auth/restore — restore an account + snapshot on login after a serverless cold start
router.post('/restore', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const rememberMe = req.body?.rememberMe !== false;
  const snapshot = req.body?.snapshot;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  if (!snapshot || typeof snapshot !== 'object' || !snapshot.user) {
    return res.status(400).json({ error: 'Account snapshot is required.' });
  }

  let user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (user) {
    const match = bcrypt.compareSync(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    if (IS_VERCEL) {
      restoreUserSnapshot(user.id, snapshot, { overwriteProfile: true });
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
    }
  } else {
    const name = String(snapshot.user.name || email.split('@')[0] || 'User').trim().slice(0, 80);
    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({ error: 'Invalid email or password.' });
    }
    const requestedId = typeof snapshot.user.id === 'string' && /^user-[a-zA-Z0-9-]+$/.test(snapshot.user.id)
      ? snapshot.user.id
      : null;
    const idTaken = requestedId ? db.prepare('SELECT 1 FROM users WHERE id = ?').get(requestedId) : null;
    const id = requestedId && !idTaken ? requestedId : 'user-' + crypto.randomUUID();
    const passwordHash = bcrypt.hashSync(password, 10);

    db.prepare(`
      INSERT INTO users (id, name, email, password_hash, theme, two_factor_enabled)
      VALUES (?, ?, ?, ?, 'dark', 0)
    `).run(id, name, email, passwordHash);

    restoreUserSnapshot(id, snapshot, { overwriteProfile: true });
    logAudit(id, 'account_restored', { email });
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  }

  const { token } = issueToken(req, res, user.id, rememberMe);
  return res.json({ token, user: sanitizeUser(user) });
});

// POST /api/auth/restore-session — restore user + snapshot when a valid signed JWT hits a cold-started instance
router.post('/restore-session', (req, res) => {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }

  const snapshot = req.body?.snapshot;
  let user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
  if (!user) {
    if (!snapshot || typeof snapshot !== 'object' || !snapshot.user || !snapshot.user.email) {
      return res.status(401).json({ error: 'Session user no longer exists.' });
    }
    const email = String(snapshot.user.email).trim().toLowerCase();
    const existingByEmail = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (existingByEmail) {
      user = existingByEmail;
    } else {
      const name = String(snapshot.user.name || email.split('@')[0] || 'User').trim().slice(0, 80);
      const randomPwHash = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 10);
      db.prepare(`
        INSERT INTO users (id, name, email, password_hash, theme, two_factor_enabled)
        VALUES (?, ?, ?, ?, 'dark', 0)
      `).run(payload.sub, name, email, randomPwHash);
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
    }
  }

  if (snapshot && typeof snapshot === 'object') {
    restoreUserSnapshot(user.id, snapshot, { overwriteProfile: true });
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  }

  return res.json({ user: sanitizeUser(user) });
});

// GET /api/auth/sessions — list active sessions for current user
router.get('/sessions', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT jti, user_agent, ip, created_at, expires_at
    FROM sessions
    WHERE user_id = ? AND revoked_at IS NULL
    ORDER BY datetime(created_at) DESC
    LIMIT 20
  `).all(req.user.id);

  return res.json({
    sessions: rows
      .filter((r) => Date.parse(r.expires_at) > Date.now())
      .map((r) => ({
        id: r.jti,
        userAgent: r.user_agent || 'Browser session',
        ip: r.ip || 'unknown',
        createdAt: r.created_at,
        expiresAt: r.expires_at,
        current: Boolean(req.tokenJti && r.jti === req.tokenJti),
      })),
  });
});

// DELETE /api/auth/sessions/:id — revoke a specific session owned by the user
router.delete('/sessions/:id', requireAuth, (req, res) => {
  const result = db.prepare(`
    UPDATE sessions
    SET revoked_at = datetime('now')
    WHERE jti = ? AND user_id = ? AND revoked_at IS NULL
  `).run(req.params.id, req.user.id);

  if (!result.changes) {
    return res.status(404).json({ error: 'Active session not found.' });
  }
  logAudit(req.user.id, 'session_revoked', { jti: req.params.id });
  return res.json({ ok: true });
});

// POST /api/auth/forgot-password — generates a single-use hashed reset token without user enumeration
router.post('/forgot-password', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Please provide a valid email address.' });
  }

  const user = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (user) {
    // Invalidate previous unused reset tokens for this user
    db.prepare(`
      UPDATE password_resets SET used_at = datetime('now') WHERE user_id = ? AND used_at IS NULL
    `).run(user.id);

    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();

    db.prepare(`
      INSERT INTO password_resets (id, user_id, token_hash, expires_at)
      VALUES (?, ?, ?, ?)
    `).run('pr-' + crypto.randomUUID(), user.id, tokenHash, expiresAt);

    logAudit(user.id, 'forgot_password_token_issued', { email, expiresAt });
  } else {
    logAudit(null, 'forgot_password_request', { email });
  }

  return res.json({
    ok: true,
    message: 'If an account matches that email, password reset instructions have been queued.',
  });
});

// POST /api/auth/reset-password — consumes a valid reset token
router.post('/reset-password', (req, res) => {
  const rawToken = String(req.body?.token || '').trim();
  const newPassword = String(req.body?.newPassword || '');

  if (!rawToken) {
    return res.status(400).json({ error: 'Reset token is required.' });
  }
  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
  }

  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const row = db.prepare(`
    SELECT id, user_id, expires_at, used_at
    FROM password_resets
    WHERE token_hash = ?
  `).get(tokenHash);

  if (!row || row.used_at || Date.parse(row.expires_at) <= Date.now()) {
    return res.status(400).json({ error: 'Invalid or expired reset token.' });
  }

  const newHash = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, row.user_id);
  db.prepare(`UPDATE password_resets SET used_at = datetime('now') WHERE id = ?`).run(row.id);
  db.prepare(`UPDATE sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(row.user_id);
  logAudit(row.user_id, 'password_reset_completed');

  return res.json({ ok: true, message: 'Password reset successfully. Please sign in.' });
});

// POST /api/auth/change-password — updates password and revokes other active sessions
router.post('/change-password', requireAuth, (req, res) => {
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');

  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
  }

  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
  if (!row || !bcrypt.compareSync(currentPassword, row.password_hash)) {
    return res.status(400).json({ error: 'Current password is incorrect.' });
  }

  const newHash = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, req.user.id);

  // Revoke other active sessions while keeping the caller's current session signed in
  if (req.tokenJti) {
    db.prepare(`
      UPDATE sessions
      SET revoked_at = datetime('now')
      WHERE user_id = ? AND jti != ? AND revoked_at IS NULL
    `).run(req.user.id, req.tokenJti);
  }

  logAudit(req.user.id, 'password_changed');
  return res.json({ ok: true, message: 'Password updated successfully.' });
});

module.exports = router;
