const jwt = require('jsonwebtoken');
const { JWT_SECRET, IS_VERCEL } = require('../config');
const { db } = require('../db');

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  cookieHeader.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    result[key] = val;
  });
  return result;
}

function extractToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies.sentrix_token || null;
}

function requireAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.jti) {
      const session = db
        .prepare('SELECT jti, revoked_at, expires_at FROM sessions WHERE jti = ? AND user_id = ?')
        .get(payload.jti, payload.sub);
      if (session) {
        if (session.revoked_at) {
          return res.status(401).json({ error: 'Session has been revoked. Please sign in again.' });
        }
        if (session.expires_at && Date.parse(session.expires_at.replace(' ', 'T') + (session.expires_at.endsWith('Z') ? '' : 'Z')) <= Date.now()) {
          return res.status(401).json({ error: 'Session has expired. Please sign in again.' });
        }
      } else if (!IS_VERCEL) {
        // Persistent DBs require an active session row; on Vercel /tmp SQLite resets
        // on cold starts, so trust valid signed JWTs unless explicitly revoked.
        return res.status(401).json({ error: 'Session has been revoked. Please sign in again.' });
      }
    }
    const user = db
      .prepare('SELECT id, name, email, avatar_data_url, theme, two_factor_enabled, notif_email_alerts, notif_scan_complete, notif_critical_findings, notif_weekly_digest, created_at FROM users WHERE id = ?')
      .get(payload.sub);
    if (!user) {
      return res.status(401).json({ error: 'Session user no longer exists.' });
    }
    req.user = user;
    req.tokenJti = payload.jti || null;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

function sanitizeUser(row) {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    avatarDataUrl: row.avatar_data_url || null,
    theme: row.theme || 'dark',
    twoFactorEnabled: Boolean(row.two_factor_enabled),
    notifications: {
      emailAlerts: Boolean(row.notif_email_alerts),
      scanComplete: Boolean(row.notif_scan_complete),
      criticalFindings: Boolean(row.notif_critical_findings),
      weeklyDigest: Boolean(row.notif_weekly_digest),
    },
    createdAt: row.created_at,
  };
}

module.exports = {
  extractToken,
  requireAuth,
  sanitizeUser,
};
