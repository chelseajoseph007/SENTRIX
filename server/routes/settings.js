const express = require('express');
const { db, logAudit } = require('../db');
const { requireAuth, sanitizeUser } = require('../middleware/auth');

const router = express.Router();

// GET /api/settings
router.get('/', requireAuth, (req, res) => {
  return res.json({ user: sanitizeUser(req.user) });
});

// PUT /api/settings
router.put('/', requireAuth, (req, res) => {
  const b = req.body || {};
  const userId = req.user.id;

  const name = typeof b.name === 'string' && b.name.trim() ? b.name.trim().slice(0, 80) : req.user.name;
  const theme = b.theme === 'light' || b.theme === 'dark' ? b.theme : req.user.theme;
  const twoFactor = b.twoFactorEnabled !== undefined ? (b.twoFactorEnabled ? 1 : 0) : req.user.two_factor_enabled;

  // Validate avatar raster image data URL safely (~1.5 MB max, blocks SVG/active content)
  let avatar = req.user.avatar_data_url;
  if (b.avatarDataUrl === null) {
    avatar = null;
  } else if (typeof b.avatarDataUrl === 'string') {
    const validRaster = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(b.avatarDataUrl);
    if (!validRaster) {
      return res.status(400).json({ error: 'Avatar must be a valid PNG, JPEG, WebP, or GIF image.' });
    }
    if (b.avatarDataUrl.length > 2_000_000) {
      return res.status(400).json({ error: 'Avatar image is too large (max ~1.5 MB).' });
    }
    avatar = b.avatarDataUrl;
  }

  const np = b.notifications || {};
  const emailAlerts = np.emailAlerts !== undefined ? (np.emailAlerts ? 1 : 0) : req.user.notif_email_alerts;
  const scanComplete = np.scanComplete !== undefined ? (np.scanComplete ? 1 : 0) : req.user.notif_scan_complete;
  const criticalFindings = np.criticalFindings !== undefined ? (np.criticalFindings ? 1 : 0) : req.user.notif_critical_findings;
  const weeklyDigest = np.weeklyDigest !== undefined ? (np.weeklyDigest ? 1 : 0) : req.user.notif_weekly_digest;

  db.prepare(`
    UPDATE users
    SET name = ?, avatar_data_url = ?, theme = ?, two_factor_enabled = ?,
        notif_email_alerts = ?, notif_scan_complete = ?, notif_critical_findings = ?, notif_weekly_digest = ?
    WHERE id = ?
  `).run(name, avatar, theme, twoFactor, emailAlerts, scanComplete, criticalFindings, weeklyDigest, userId);

  logAudit(userId, 'settings_updated', { theme, twoFactor: Boolean(twoFactor) });
  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  return res.json({ user: sanitizeUser(updated) });
});

module.exports = router;
