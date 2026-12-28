const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const { DatabaseSync } = require('node:sqlite');
const { DB_PATH } = require('./config');

const dbDir = path.dirname(DB_PATH);
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    avatar_data_url TEXT,
    theme TEXT NOT NULL DEFAULT 'dark',
    two_factor_enabled INTEGER NOT NULL DEFAULT 1,
    notif_email_alerts INTEGER NOT NULL DEFAULT 1,
    notif_scan_complete INTEGER NOT NULL DEFAULT 1,
    notif_critical_findings INTEGER NOT NULL DEFAULT 1,
    notif_weekly_digest INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    target_url TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    modules_json TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT 'Queued',
    risk_score INTEGER NOT NULL DEFAULT 100,
    is_demo INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    completed_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Other',
    severity TEXT NOT NULL,
    asset TEXT NOT NULL,
    description TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    cve TEXT NOT NULL DEFAULT 'CWE-0',
    cvss TEXT NOT NULL DEFAULT '0.0',
    details TEXT NOT NULL,
    poc TEXT NOT NULL,
    remediation TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    title TEXT NOT NULL,
    meta TEXT NOT NULL,
    unread INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    action TEXT NOT NULL,
    meta TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    jti TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    user_agent TEXT,
    ip TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS password_resets (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_findings_user_filter ON findings(user_id, asset, severity, resolved);
  CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
  CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created ON audit_logs(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
`);

function formatRelativeTime(isoDate) {
  if (!isoDate) return 'Just now';
  const ts = Date.parse(isoDate.endsWith('Z') ? isoDate : isoDate.replace(' ', 'T') + 'Z');
  if (Number.isNaN(ts)) return 'Recently';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function logAudit(userId, action, meta = null) {
  db.prepare('INSERT INTO audit_logs (user_id, action, meta) VALUES (?, ?, ?)').run(
    userId || null,
    action,
    meta ? JSON.stringify(meta) : null
  );
}

/**
 * Seeds the default demo user (chelsea@example.com / Sentrix@2026) and realistic
 * baseline scans/findings so all 7 pages populate on first run.
 */
function seedDemoDataForUser(userId) {
  const existing = db.prepare('SELECT COUNT(*) AS cnt FROM scans WHERE user_id = ?').get(userId);
  if (existing && existing.cnt > 0) return;

  const insertScan = db.prepare(`
    INSERT INTO scans (id, user_id, domain, target_url, scan_type, status, progress, stage, risk_score, is_demo, created_at, completed_at)
    VALUES (?, ?, ?, ?, ?, 'complete', 100, 'Complete', ?, 1, datetime('now', ?), datetime('now', ?))
  `);

  const scan1 = 'scan-demo-1-' + userId.slice(0, 8);
  const scan2 = 'scan-demo-2-' + userId.slice(0, 8);
  const scan3 = 'scan-demo-3-' + userId.slice(0, 8);

  insertScan.run(scan1, userId, 'example.com', 'https://example.com', 'Standard Scan', 78, '-2 hours', '-2 hours');
  insertScan.run(scan2, userId, 'testsite.com', 'https://testsite.com', 'Deep Scan', 84, '-1 days', '-1 days');
  insertScan.run(scan3, userId, 'mysite.com', 'https://mysite.com', 'Quick Scan', 91, '-2 days', '-2 days');

  const insertFinding = db.prepare(`
    INSERT INTO findings (id, scan_id, user_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now', ?))
  `);

  const seedFindings = [
    [scan1, 'SQL Injection', 'SQL Injection', 'Critical', 'example.com', 'Potential SQL injection risk.', '/api/v1/users?id=104', 'CWE-89', '9.4',
      'Demo baseline finding: Unsanitized query parameter "id" may allow manipulation of backend SQL query logic.',
      "GET /api/v1/users?id=104' OR '1'='1 HTTP/1.1\nHost: example.com",
      'Use parameterized queries (prepared statements) or an ORM with strict input validation and least-privilege DB accounts.', 0, '-2 hours'],
    [scan1, 'XSS', 'XSS', 'High', 'example.com', 'Cross-site scripting.', '/search?q=<script>', 'CWE-79', '7.8',
      'Demo baseline finding: Reflected input from the search parameter is rendered without contextual output encoding.',
      'GET /search?q=%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1\nHost: example.com',
      'Escape untrusted output contextually, prefer textContent over innerHTML, and enforce a strict Content-Security-Policy header.', 0, '-2 hours'],
    [scan1, 'Open Port', 'Open Ports', 'Medium', 'example.com', 'Port 8080 exposed.', 'tcp://example.com:8080', 'CWE-200', '5.3',
      'Demo baseline finding: A secondary HTTP service is reachable on port 8080 outside the primary reverse proxy.',
      'TCP connect check: example.com:8080 reachable',
      'Restrict port 8080 with firewall rules so it accepts traffic only from internal networks or the reverse proxy.', 0, '-2 hours'],
    [scan1, 'Broken Access Control', 'Other', 'High', 'example.com', 'Admin endpoint lacks RBAC check.', '/admin/export', 'CWE-284', '8.1',
      'Demo baseline finding: Standard users may access an administrative export path without role verification.',
      'GET /admin/export HTTP/1.1\nAuthorization: Bearer <user_token>',
      'Enforce server-side role-based access control on every privileged route.', 0, '-2 hours'],
    [scan1, 'SSRF Risk', 'Other', 'High', 'example.com', 'Webhook URL fetch unvalidated.', '/api/webhooks/test', 'CWE-918', '7.5',
      'Demo baseline finding: Outbound webhook fetch accepts arbitrary URLs without allowlisting or private IP checks.',
      'POST /api/webhooks/test\n{"url":"http://169.254.169.254/latest/meta-data/"}',
      'Allowlist outbound domains and block loopback, private, and link-local IP ranges.', 0, '-2 hours'],
    [scan1, 'Missing CSP Header', 'Other', 'Medium', 'example.com', 'Content-Security-Policy missing.', 'https://example.com/', 'CWE-693', '5.0',
      'Responses do not include a Content-Security-Policy header.',
      'HEAD https://example.com/\n# Missing Content-Security-Policy',
      "Add Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'.", 0, '-2 hours'],
    [scan1, 'Outdated TLS 1.1', 'Other', 'Medium', 'example.com', 'Legacy TLS protocol enabled.', 'tcp://example.com:443', 'CWE-326', '5.4',
      'Legacy TLS 1.1 protocol support was detected during baseline assessment.',
      'TLS handshake check: TLSv1.1 accepted',
      'Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or TLS 1.3.', 0, '-2 hours'],
    [scan1, 'Clickjacking', 'Other', 'Medium', 'example.com', 'Missing X-Frame-Options header.', '/settings/billing', 'CWE-1021', '4.7',
      'Pages may be framed inside third-party sites without X-Frame-Options or frame-ancestors.',
      'HEAD https://example.com/settings/billing\n# Missing X-Frame-Options',
      "Configure X-Frame-Options: DENY and CSP frame-ancestors 'none'.", 0, '-2 hours'],
    [scan1, 'CSRF Token Missing', 'Other', 'Medium', 'example.com', 'Profile update lacks anti-CSRF.', '/api/profile/update', 'CWE-352', '5.8',
      'State-changing cookie-authenticated POST request lacks anti-CSRF token validation.',
      'POST /api/profile/update\nCookie: session=demo...',
      'Use SameSite=Lax/Strict cookies and validate per-session CSRF tokens.', 0, '-2 hours'],
    [scan1, 'Server Banner Leak', 'Other', 'Low', 'example.com', 'Detailed server version exposed.', 'https://example.com/', 'CWE-200', '3.1',
      'HTTP Server response header reveals software version details.',
      'Server: nginx/1.18.0 (Ubuntu)',
      'Suppress version tokens via server_tokens off or reverse proxy header rewriting.', 0, '-2 hours'],
    [scan1, 'Cookie Flag Missing', 'Other', 'Low', 'example.com', 'Non-critical cookie lacks Secure.', 'Set-Cookie: prefs=1', 'CWE-614', '2.9',
      'A preference cookie was issued without the Secure flag.',
      'Set-Cookie: prefs=dark; Path=/; HttpOnly',
      'Mark all application cookies with Secure, HttpOnly, and SameSite attributes.', 0, '-2 hours'],
    [scan2, 'Command Injection', 'Other', 'Critical', 'testsite.com', 'Unfiltered hostname diagnostic input.', '/tools/ping?host=', 'CWE-78', '9.1',
      'Demo baseline finding: User-controlled host value is passed to a shell command without strict validation.',
      'GET /tools/ping?host=127.0.0.1 HTTP/1.1',
      'Avoid shell execution and strictly validate input against an allowlist.', 0, '-1 days'],
    [scan2, 'Exposed .env File', 'Other', 'High', 'testsite.com', 'Environment config readable.', '/.env', 'CWE-538', '8.2',
      'Demo baseline finding: Web server rule permits direct access to dotfiles.',
      'GET /.env HTTP/1.1\nHost: testsite.com',
      'Deny access to dotfiles and rotate exposed secrets immediately.', 0, '-1 days'],
    [scan3, 'Directory Listing', 'Open Ports', 'Medium', 'mysite.com', 'Auto-index enabled on /uploads.', '/uploads/', 'CWE-548', '4.3',
      'Demo baseline finding: Auto-index exposes filenames in /uploads/.',
      'GET /uploads/ HTTP/1.1\nHost: mysite.com',
      'Disable directory auto-indexing on public paths.', 0, '-2 days'],
  ];

  for (const row of seedFindings) {
    insertFinding.run('f-' + crypto.randomBytes(6).toString('hex'), row[0], userId, ...row.slice(1));
  }

  const insertNotif = db.prepare(`
    INSERT INTO notifications (id, user_id, title, meta, unread, created_at)
    VALUES (?, ?, ?, ?, ?, datetime('now', ?))
  `);
  insertNotif.run('n-' + crypto.randomBytes(5).toString('hex'), userId, 'Scan completed for example.com', '11 findings detected · 2h ago', 1, '-2 hours');
  insertNotif.run('n-' + crypto.randomBytes(5).toString('hex'), userId, 'Critical SQL Injection alert', 'example.com /api/v1/users · 2h ago', 1, '-2 hours');
  insertNotif.run('n-' + crypto.randomBytes(5).toString('hex'), userId, 'Weekly security report ready', 'Score improved +4% · 1d ago', 0, '-1 days');
}

function computeSecurityScore(counts, totalAll, resolved) {
  const penalty = counts.Critical * 3 + counts.High * 1.4 + counts.Medium * 0.5 + counts.Low * 0.15;
  if (totalAll === 0) return 100;
  return Math.max(25, Math.min(100, Math.round(100 - penalty + (resolved / Math.max(1, totalAll)) * 12)));
}

function getLast7DaysBuckets() {
  const dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const buckets = [];
  const now = new Date();
  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
    const dateKey = d.toISOString().slice(0, 10);
    buckets.push({ dateKey, day: dayNames[d.getUTCDay()] });
  }
  return buckets;
}

function buildSevenDaySecurityTrend(userId, currentScore) {
  const buckets = getLast7DaysBuckets();
  const scanRows = db.prepare(`
    SELECT substr(created_at, 1, 10) AS day_key, AVG(risk_score) AS avg_score
    FROM scans
    WHERE user_id = ? AND status = 'complete' AND date(created_at) >= date('now', '-6 days')
    GROUP BY day_key
  `).all(userId);
  const byDay = new Map(scanRows.map((r) => [r.day_key, Math.round(r.avg_score)]));

  // Fill days with actual scan scores, interpolating smoothly around the user's current score
  let lastKnown = Math.max(30, Math.round(currentScore * 0.62));
  return buckets.map((b, idx) => {
    if (idx === buckets.length - 1) {
      return { day: b.day, score: currentScore };
    }
    if (byDay.has(b.dateKey)) {
      lastKnown = Math.max(10, Math.min(100, byDay.get(b.dateKey)));
      return { day: b.day, score: lastKnown };
    }
    // Gentle progression toward current score when no scan ran that day
    const drift = Math.round(lastKnown + ((currentScore - lastKnown) * (idx + 1)) / (buckets.length + 4));
    return { day: b.day, score: Math.max(10, Math.min(100, drift)) };
  });
}

function buildSevenDayVulnTrend(userId, openCounts) {
  const buckets = getLast7DaysBuckets();
  const rows = db.prepare(`
    SELECT substr(created_at, 1, 10) AS day_key, severity, COUNT(*) AS cnt
    FROM findings
    WHERE user_id = ? AND date(created_at) <= date('now')
    GROUP BY day_key, severity
  `).all(userId);

  const dayMap = new Map();
  for (const r of rows) {
    if (!dayMap.has(r.day_key)) dayMap.set(r.day_key, { Critical: 0, High: 0, Medium: 0, Low: 0 });
    if (dayMap.get(r.day_key)[r.severity] !== undefined) {
      dayMap.get(r.day_key)[r.severity] += r.cnt;
    }
  }

  // Cumulative counts up through each day in the 7-day window
  const cumulative = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const startKey = buckets[0].dateKey;
  for (const [key, c] of dayMap.entries()) {
    if (key < startKey) {
      cumulative.Critical += c.Critical;
      cumulative.High += c.High;
      cumulative.Medium += c.Medium;
      cumulative.Low += c.Low;
    }
  }

  const critical = [];
  const high = [];
  const medium = [];
  const low = [];

  buckets.forEach((b, idx) => {
    const delta = dayMap.get(b.dateKey);
    if (delta) {
      cumulative.Critical += delta.Critical;
      cumulative.High += delta.High;
      cumulative.Medium += delta.Medium;
      cumulative.Low += delta.Low;
    }
    const isToday = idx === buckets.length - 1;
    const cVal = isToday ? openCounts.Critical : cumulative.Critical;
    const hVal = isToday ? openCounts.High : cumulative.High;
    const mVal = isToday ? openCounts.Medium : cumulative.Medium;
    const lVal = isToday ? openCounts.Low : cumulative.Low;
    // Scale to 0–100 index matching the Reports multi-series trend chart
    critical.push(Math.min(100, cVal * 24));
    high.push(Math.min(100, hVal * 12));
    medium.push(Math.min(100, mVal * 8));
    low.push(Math.min(100, lVal * 8));
  });

  return {
    days: buckets.map((b) => b.day),
    critical,
    high,
    medium,
    low,
  };
}

function initDatabase() {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get('chelsea@example.com');
  if (!existing) {
    const id = 'user-demo-chelsea';
    const hash = bcrypt.hashSync('Sentrix@2026', 10);
    db.prepare(`
      INSERT INTO users (id, name, email, password_hash, theme, two_factor_enabled)
      VALUES (?, ?, ?, ?, 'dark', 1)
    `).run(id, 'Chelsea Joseph', 'chelsea@example.com', hash);
    seedDemoDataForUser(id);
    logAudit(id, 'seed_initialized', { email: 'chelsea@example.com' });
  }

  // Recover any scans left running/queued if the server stopped abruptly
  const recovered = db.prepare(`
    UPDATE scans
    SET status = 'failed',
        progress = 100,
        stage = 'Interrupted by server restart',
        error_message = COALESCE(error_message, 'Server restarted while scan was in progress.'),
        completed_at = COALESCE(completed_at, datetime('now'))
    WHERE status IN ('running', 'queued')
  `).run();
  if (recovered.changes > 0) {
    console.log(`[SENTRIX DB] Marked ${recovered.changes} interrupted scan(s) as failed.`);
  }
}

initDatabase();

function exportUserSnapshot(userId) {
  const user = db.prepare(`
    SELECT id, name, email, avatar_data_url, theme, two_factor_enabled,
           notif_email_alerts, notif_scan_complete, notif_critical_findings, notif_weekly_digest, created_at
    FROM users WHERE id = ?
  `).get(userId);
  if (!user) return null;

  const scans = db.prepare(`
    SELECT id, domain, target_url, scan_type, modules_json, status, progress, stage, risk_score, is_demo, error_message, created_at, completed_at
    FROM scans WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
  `).all(userId);

  const findings = db.prepare(`
    SELECT id, scan_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo, created_at
    FROM findings WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
  `).all(userId);

  const notifications = db.prepare(`
    SELECT id, title, meta, unread, created_at
    FROM notifications WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
    LIMIT 50
  `).all(userId);

  return {
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      avatarDataUrl: user.avatar_data_url || null,
      theme: user.theme || 'dark',
      twoFactorEnabled: Boolean(user.two_factor_enabled),
      notifications: {
        emailAlerts: Boolean(user.notif_email_alerts),
        scanComplete: Boolean(user.notif_scan_complete),
        criticalFindings: Boolean(user.notif_critical_findings),
        weeklyDigest: Boolean(user.notif_weekly_digest),
      },
      createdAt: user.created_at,
    },
    scans,
    findings,
    notifications,
  };
}

function restoreUserSnapshot(userId, snapshot, { overwriteProfile = false } = {}) {
  if (!snapshot || typeof snapshot !== 'object') return;

  const u = snapshot.user;
  if (overwriteProfile && u && typeof u === 'object') {
    const existingUser = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (existingUser) {
      const name = typeof u.name === 'string' && u.name.trim() ? u.name.trim().slice(0, 80) : existingUser.name;
      const theme = u.theme === 'light' || u.theme === 'dark' ? u.theme : existingUser.theme;
      const twoFactor = u.twoFactorEnabled !== undefined ? (u.twoFactorEnabled ? 1 : 0) : existingUser.two_factor_enabled;
      let avatar = existingUser.avatar_data_url;
      if (u.avatarDataUrl === null) {
        avatar = null;
      } else if (
        typeof u.avatarDataUrl === 'string' &&
        /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(u.avatarDataUrl) &&
        u.avatarDataUrl.length <= 2_000_000
      ) {
        avatar = u.avatarDataUrl;
      }
      const np = u.notifications || {};
      const emailAlerts = np.emailAlerts !== undefined ? (np.emailAlerts ? 1 : 0) : existingUser.notif_email_alerts;
      const scanComplete = np.scanComplete !== undefined ? (np.scanComplete ? 1 : 0) : existingUser.notif_scan_complete;
      const criticalFindings = np.criticalFindings !== undefined ? (np.criticalFindings ? 1 : 0) : existingUser.notif_critical_findings;
      const weeklyDigest = np.weeklyDigest !== undefined ? (np.weeklyDigest ? 1 : 0) : existingUser.notif_weekly_digest;

      db.prepare(`
        UPDATE users
        SET name = ?, avatar_data_url = ?, theme = ?, two_factor_enabled = ?,
            notif_email_alerts = ?, notif_scan_complete = ?, notif_critical_findings = ?, notif_weekly_digest = ?
        WHERE id = ?
      `).run(name, avatar, theme, twoFactor, emailAlerts, scanComplete, criticalFindings, weeklyDigest, userId);
    }
  }

  if (Array.isArray(snapshot.scans)) {
    // If the DB only has freshly seeded demo scans and the snapshot has an explicit scan list,
    // remove demo scans that the user deleted so the restored history matches exactly.
    const nonDemoCount = db.prepare('SELECT COUNT(*) AS cnt FROM scans WHERE user_id = ? AND is_demo = 0').get(userId)?.cnt || 0;
    if (nonDemoCount === 0 && overwriteProfile) {
      const snapshotScanIds = new Set(snapshot.scans.map((s) => String(s?.id || '')));
      const demoScans = db.prepare('SELECT id FROM scans WHERE user_id = ? AND is_demo = 1').all(userId);
      const delScan = db.prepare('DELETE FROM scans WHERE id = ? AND user_id = ?');
      for (const ds of demoScans) {
        if (!snapshotScanIds.has(ds.id)) {
          delScan.run(ds.id, userId);
        }
      }
    }

    const upsertScan = db.prepare(`
      INSERT INTO scans (id, user_id, domain, target_url, scan_type, modules_json, status, progress, stage, risk_score, is_demo, error_message, created_at, completed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        progress = excluded.progress,
        stage = excluded.stage,
        risk_score = excluded.risk_score,
        error_message = excluded.error_message,
        completed_at = excluded.completed_at
      WHERE scans.user_id = excluded.user_id
    `);

    for (const s of snapshot.scans) {
      if (!s || !s.id || !s.domain || !s.target_url) continue;
      const status = s.status === 'running' || s.status === 'queued' ? 'failed' : String(s.status || 'complete');
      upsertScan.run(
        String(s.id).slice(0, 100),
        userId,
        String(s.domain).slice(0, 255),
        String(s.target_url).slice(0, 500),
        String(s.scan_type || 'Standard Scan').slice(0, 60),
        s.modules_json ? String(s.modules_json) : null,
        status,
        Number.isFinite(Number(s.progress)) ? Number(s.progress) : 100,
        String(s.stage || 'Complete').slice(0, 200),
        Number.isFinite(Number(s.risk_score)) ? Number(s.risk_score) : 100,
        s.is_demo ? 1 : 0,
        s.error_message ? String(s.error_message).slice(0, 500) : null,
        s.created_at || new Date().toISOString(),
        s.completed_at || null
      );
    }
  }

  if (Array.isArray(snapshot.findings)) {
    const validScanIds = new Set(
      db.prepare('SELECT id FROM scans WHERE user_id = ?').all(userId).map((r) => r.id)
    );
    const upsertFinding = db.prepare(`
      INSERT INTO findings (id, scan_id, user_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        resolved = excluded.resolved
      WHERE findings.user_id = excluded.user_id
    `);

    for (const f of snapshot.findings) {
      if (!f || !f.id || !f.scan_id || !validScanIds.has(String(f.scan_id))) continue;
      upsertFinding.run(
        String(f.id).slice(0, 100),
        String(f.scan_id).slice(0, 100),
        userId,
        String(f.name || 'Finding').slice(0, 200),
        String(f.category || 'Other').slice(0, 80),
        ['Critical', 'High', 'Medium', 'Low'].includes(f.severity) ? f.severity : 'Low',
        String(f.asset || '').slice(0, 255),
        String(f.description || '').slice(0, 1000),
        String(f.endpoint || '').slice(0, 500),
        String(f.cve || 'CWE-0').slice(0, 40),
        String(f.cvss || '0.0').slice(0, 10),
        String(f.details || '').slice(0, 4000),
        String(f.poc || '').slice(0, 4000),
        String(f.remediation || '').slice(0, 4000),
        f.resolved ? 1 : 0,
        f.is_demo ? 1 : 0,
        f.created_at || new Date().toISOString()
      );
    }
  }

  if (Array.isArray(snapshot.notifications)) {
    const upsertNotif = db.prepare(`
      INSERT INTO notifications (id, user_id, title, meta, unread, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        unread = excluded.unread
      WHERE notifications.user_id = excluded.user_id
    `);

    for (const n of snapshot.notifications) {
      if (!n || !n.id || !n.title) continue;
      upsertNotif.run(
        String(n.id).slice(0, 100),
        userId,
        String(n.title).slice(0, 300),
        String(n.meta || '').slice(0, 300),
        n.unread ? 1 : 0,
        n.created_at || new Date().toISOString()
      );
    }
  }
}

module.exports = {
  db,
  formatRelativeTime,
  logAudit,
  seedDemoDataForUser,
  computeSecurityScore,
  buildSevenDaySecurityTrend,
  buildSevenDayVulnTrend,
  exportUserSnapshot,
  restoreUserSnapshot,
};
