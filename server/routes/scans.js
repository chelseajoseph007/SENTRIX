const crypto = require('node:crypto');
const express = require('express');
const { IS_VERCEL, normalizeTargetUrl } = require('../config');
const { db, formatRelativeTime, logAudit } = require('../db');
const { requireAuth } = require('../middleware/auth');
const { runPassiveScan } = require('../scanner/passiveScanner');

let vercelWaitUntil = null;
if (process.env.VERCEL) {
  try {
    const vf = require('@vercel/functions');
    vercelWaitUntil = vf.waitUntil || (vf.default && vf.default.waitUntil) || null;
  } catch {
    vercelWaitUntil = null;
  }
}

const router = express.Router();

// GET /api/scans
router.get('/', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT id, domain, target_url, scan_type, status, progress, stage, risk_score, is_demo, error_message, created_at, completed_at
    FROM scans
    WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
  `).all(req.user.id);

  const scans = rows.map((s) => ({
    id: s.id,
    domain: s.domain,
    url: s.target_url,
    type: s.scan_type,
    status: s.status,
    progress: s.progress,
    stage: s.stage,
    riskScore: s.risk_score,
    isDemo: Boolean(s.is_demo),
    errorMessage: s.error_message,
    timeLabel: formatRelativeTime(s.created_at),
    createdAt: s.created_at,
    completedAt: s.completed_at,
  }));

  return res.json({ scans });
});

// GET /api/scans/:id
router.get('/:id', requireAuth, (req, res) => {
  const s = db.prepare(`
    SELECT * FROM scans WHERE id = ? AND user_id = ?
  `).get(req.params.id, req.user.id);

  if (!s) {
    return res.status(404).json({ error: 'Scan not found.' });
  }

  return res.json({
    scan: {
      id: s.id,
      domain: s.domain,
      url: s.target_url,
      type: s.scan_type,
      status: s.status,
      progress: s.progress,
      stage: s.stage,
      riskScore: s.risk_score,
      isDemo: Boolean(s.is_demo),
      errorMessage: s.error_message,
      timeLabel: formatRelativeTime(s.created_at),
      createdAt: s.created_at,
      completedAt: s.completed_at,
    },
  });
});

// GET /api/scans/:id/findings
router.get('/:id/findings', requireAuth, (req, res) => {
  const scan = db.prepare('SELECT id, domain, risk_score, status FROM scans WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!scan) {
    return res.status(404).json({ error: 'Scan not found.' });
  }
  const rows = db.prepare(`
    SELECT * FROM findings
    WHERE scan_id = ? AND user_id = ?
    ORDER BY
      CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
      datetime(created_at) DESC
  `).all(scan.id, req.user.id);

  return res.json({
    scan: { id: scan.id, domain: scan.domain, riskScore: scan.risk_score, status: scan.status },
    findings: rows.map((r) => ({
      id: r.id,
      scanId: r.scan_id,
      name: r.name,
      category: r.category,
      severity: r.severity,
      asset: r.asset,
      description: r.description,
      endpoint: r.endpoint,
      cve: r.cve,
      cvss: r.cvss,
      details: r.details,
      poc: r.poc,
      remediation: r.remediation,
      resolved: Boolean(r.resolved),
      isDemo: Boolean(r.is_demo),
      createdAt: r.created_at,
    })),
  });
});

// POST /api/scans — launch real safe passive scan asynchronously
router.post('/', requireAuth, (req, res) => {
  const rawUrl = req.body?.url;
  const authorized = Boolean(req.body?.authorized);
  const scanType = ['quick', 'standard', 'deep', 'custom'].includes(req.body?.scanType)
    ? req.body.scanType
    : 'standard';
  const modules = Array.isArray(req.body?.modules) ? req.body.modules.map((m) => String(m).trim()).filter(Boolean) : null;

  if (!authorized) {
    return res.status(400).json({ error: 'Please confirm you own or have explicit permission to assess this target.' });
  }

  if (scanType === 'custom' && (!modules || modules.length === 0)) {
    return res.status(400).json({ error: 'Please select at least one assessment module for a custom scan.' });
  }

  let target;
  try {
    target = normalizeTargetUrl(rawUrl);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  const scanId = 'scan-' + crypto.randomUUID();
  const scanTypeLabel = scanType.charAt(0).toUpperCase() + scanType.slice(1) + ' Scan';
  const userId = req.user.id;

  db.prepare(`
    INSERT INTO scans (id, user_id, domain, target_url, scan_type, modules_json, status, progress, stage, risk_score, is_demo)
    VALUES (?, ?, ?, ?, ?, ?, 'running', 5, 'Initializing safe passive assessment...', 100, 0)
  `).run(scanId, userId, target.hostname, target.url, scanTypeLabel, modules ? JSON.stringify(modules) : null);

  logAudit(userId, 'scan_started', { scanId, domain: target.hostname, scanType });

  // Run passive scan asynchronously so frontend can poll live progress;
  // use waitUntil on Vercel so the serverless invocation stays alive until completion.
  const runScanTask = async () => {
    try {
      const result = await runPassiveScan(target, scanType, modules, (progress, stage) => {
        db.prepare('UPDATE scans SET progress = ?, stage = ? WHERE id = ?').run(progress, stage, scanId);
      });

      const insertFinding = db.prepare(`
        INSERT INTO findings (id, scan_id, user_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
      `);

      for (const f of result.findings) {
        insertFinding.run(
          'f-' + crypto.randomBytes(6).toString('hex'),
          scanId,
          userId,
          f.name,
          f.category || 'Other',
          f.severity,
          f.asset,
          f.description,
          f.endpoint,
          f.cve || 'CWE-0',
          f.cvss || '0.0',
          f.details,
          f.poc,
          f.remediation
        );
      }

      db.prepare(`
        UPDATE scans
        SET status = 'complete', progress = 100, stage = 'Complete', risk_score = ?, completed_at = datetime('now')
        WHERE id = ?
      `).run(result.riskScore, scanId);

      // Respect user notification preferences from Settings
      const prefs = db.prepare('SELECT notif_scan_complete, notif_critical_findings FROM users WHERE id = ?').get(userId);
      if (!prefs || prefs.notif_scan_complete) {
        db.prepare(`
          INSERT INTO notifications (id, user_id, title, meta, unread)
          VALUES (?, ?, ?, ?, 1)
        `).run(
          'n-' + crypto.randomBytes(5).toString('hex'),
          userId,
          `Scan completed for ${target.hostname}`,
          `${result.findings.length} finding(s) · ${scanTypeLabel}`
        );
      }

      const criticalFindings = result.findings.filter((f) => f.severity === 'Critical');
      if (criticalFindings.length > 0 && (!prefs || prefs.notif_critical_findings)) {
        db.prepare(`
          INSERT INTO notifications (id, user_id, title, meta, unread)
          VALUES (?, ?, ?, ?, 1)
        `).run(
          'n-' + crypto.randomBytes(5).toString('hex'),
          userId,
          `Critical alert on ${target.hostname}`,
          `${criticalFindings.length} critical finding(s): ${criticalFindings[0].name}`
        );
      }

      logAudit(userId, 'scan_completed', {
        scanId,
        domain: target.hostname,
        findingCount: result.findings.length,
        criticalCount: criticalFindings.length,
        riskScore: result.riskScore,
      });
    } catch (err) {
      db.prepare(`
        UPDATE scans
        SET status = 'failed', progress = 100, stage = 'Scan blocked or failed', error_message = ?, completed_at = datetime('now')
        WHERE id = ?
      `).run(err.message || 'Scan failed.', scanId);

      db.prepare(`
        INSERT INTO notifications (id, user_id, title, meta, unread)
        VALUES (?, ?, ?, ?, 1)
      `).run(
        'n-' + crypto.randomBytes(5).toString('hex'),
        userId,
        `Scan stopped for ${target.hostname}`,
        err.message || 'Could not complete scan'
      );

      logAudit(userId, 'scan_failed', { scanId, domain: target.hostname, error: err.message });
    }
  };

  const scheduleScan = () =>
    new Promise((resolve) => {
      setImmediate(() => {
        runScanTask().finally(resolve);
      });
    });

  if (IS_VERCEL) {
    // On Vercel serverless, /tmp SQLite is per-instance; complete the scan in-request
    // so the caller immediately receives the real scan and findings without cross-instance 404s.
    return runScanTask().then(() => {
      const completed = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
      const findingRows = db.prepare(`
        SELECT * FROM findings
        WHERE scan_id = ? AND user_id = ?
        ORDER BY
          CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
          datetime(created_at) DESC
      `).all(scanId, userId);

      return res.status(completed && completed.status === 'failed' ? 200 : 201).json({
        scan: {
          id: completed.id,
          domain: completed.domain,
          url: completed.target_url,
          type: completed.scan_type,
          status: completed.status,
          progress: completed.progress,
          stage: completed.stage,
          riskScore: completed.risk_score,
          isDemo: Boolean(completed.is_demo),
          errorMessage: completed.error_message,
          timeLabel: formatRelativeTime(completed.created_at),
          createdAt: completed.created_at,
          completedAt: completed.completed_at,
        },
        findings: findingRows.map((r) => ({
          id: r.id,
          scanId: r.scan_id,
          name: r.name,
          category: r.category,
          severity: r.severity,
          asset: r.asset,
          description: r.description,
          endpoint: r.endpoint,
          cve: r.cve,
          cvss: r.cvss,
          details: r.details,
          poc: r.poc,
          remediation: r.remediation,
          resolved: Boolean(r.resolved),
          isDemo: Boolean(r.is_demo),
          createdAt: r.created_at,
        })),
      });
    });
  }

  scheduleScan();

  return res.status(202).json({
    scan: {
      id: scanId,
      domain: target.hostname,
      url: target.url,
      type: scanTypeLabel,
      status: 'running',
      progress: 5,
      stage: 'Initializing safe passive assessment...',
      riskScore: 100,
    },
  });
});

// DELETE /api/scans/:id
router.delete('/:id', requireAuth, (req, res) => {
  const result = db.prepare('DELETE FROM scans WHERE id = ? AND user_id = ?').run(req.params.id, req.user.id);
  if (!result.changes) {
    return res.status(404).json({ error: 'Scan not found.' });
  }
  logAudit(req.user.id, 'scan_deleted', { scanId: req.params.id });
  return res.json({ ok: true });
});

module.exports = router;
