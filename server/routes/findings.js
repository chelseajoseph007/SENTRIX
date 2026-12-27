const express = require('express');
const { db, logAudit } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

function mapFinding(row) {
  return {
    id: row.id,
    scanId: row.scan_id,
    name: row.name,
    category: row.category,
    severity: row.severity,
    asset: row.asset,
    description: row.description,
    endpoint: row.endpoint,
    cve: row.cve,
    cvss: row.cvss,
    details: row.details,
    poc: row.poc,
    remediation: row.remediation,
    resolved: Boolean(row.resolved),
    isDemo: Boolean(row.is_demo),
    createdAt: row.created_at,
  };
}

function buildFilterQuery(userId, query) {
  const clauses = ['user_id = ?'];
  const params = [userId];

  if (query.asset && query.asset !== 'all') {
    clauses.push('asset = ?');
    params.push(String(query.asset));
  }
  if (query.severity && ['Critical', 'High', 'Medium', 'Low'].includes(query.severity)) {
    clauses.push('severity = ?');
    params.push(query.severity);
  }
  if (query.search && String(query.search).trim()) {
    const q = `%${String(query.search).trim()}%`;
    clauses.push('(name LIKE ? OR asset LIKE ? OR description LIKE ? OR endpoint LIKE ?)');
    params.push(q, q, q, q);
  }
  return { where: clauses.join(' AND '), params };
}

function csvCell(val) {
  let str = String(val ?? '');
  // Prevent CSV formula injection in spreadsheet software
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

// GET /api/findings/export/csv
router.get('/export/csv', requireAuth, (req, res) => {
  const { where, params } = buildFilterQuery(req.user.id, req.query);
  const rows = db.prepare(`SELECT * FROM findings WHERE ${where} ORDER BY datetime(created_at) DESC`).all(...params);

  const header = ['Vulnerability', 'Severity', 'Status', 'Affected Asset', 'Endpoint', 'CWE', 'CVSS', 'Description', 'Source'];
  const lines = [header.join(',')];
  for (const r of rows) {
    lines.push([
      r.name,
      r.severity,
      r.resolved ? 'Resolved' : 'Open',
      r.asset,
      r.endpoint,
      r.cve,
      r.cvss,
      r.description,
      r.is_demo ? 'Demo Baseline' : 'Passive Scan',
    ].map(csvCell).join(','));
  }

  const assetLabel = req.query.asset && req.query.asset !== 'all'
    ? String(req.query.asset).replace(/[^a-zA-Z0-9.-]/g, '')
    : 'all';

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="sentrix-report-${assetLabel}.csv"`);
  return res.send(lines.join('\n'));
});

// GET /api/findings
router.get('/', requireAuth, (req, res) => {
  const userId = req.user.id;
  const { where, params } = buildFilterQuery(userId, req.query);

  const requestedPage = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 3));

  const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM findings WHERE ${where}`).get(...params);
  const total = totalRow ? totalRow.cnt : 0;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const page = Math.min(requestedPage, totalPages);
  const offset = (page - 1) * limit;

  const rows = db.prepare(`
    SELECT * FROM findings
    WHERE ${where}
    ORDER BY
      CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
      datetime(created_at) DESC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  // Asset dropdown choices (include scanned domains even when they have 0 findings)
  const assets = db.prepare(`
    SELECT DISTINCT asset FROM findings WHERE user_id = ?
    UNION
    SELECT DISTINCT domain AS asset FROM scans WHERE user_id = ?
    ORDER BY asset ASC
  `).all(userId, userId).map((r) => r.asset);

  // Unresolved summary counts for currently selected asset
  const assetClause = req.query.asset && req.query.asset !== 'all' ? 'AND asset = ?' : '';
  const summaryParams = req.query.asset && req.query.asset !== 'all' ? [userId, String(req.query.asset)] : [userId];
  const summaryRows = db.prepare(`
    SELECT severity, COUNT(*) AS cnt
    FROM findings
    WHERE user_id = ? AND resolved = 0 ${assetClause}
    GROUP BY severity
  `).all(...summaryParams);

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const r of summaryRows) {
    if (counts[r.severity] !== undefined) counts[r.severity] = r.cnt;
  }

  // Risk score for selected asset
  let riskScore = 78;
  if (req.query.asset && req.query.asset !== 'all') {
    const scanRow = db.prepare(`
      SELECT risk_score FROM scans WHERE user_id = ? AND domain = ? ORDER BY datetime(created_at) DESC LIMIT 1
    `).get(userId, String(req.query.asset));
    const resolvedCnt = db.prepare(`
      SELECT COUNT(*) AS cnt FROM findings WHERE user_id = ? AND asset = ? AND resolved = 1
    `).get(userId, String(req.query.asset))?.cnt || 0;
    riskScore = scanRow ? Math.min(100, scanRow.risk_score + resolvedCnt * 3) : Math.max(20, 100 - counts.Critical * 18 - counts.High * 9 - counts.Medium * 4 - counts.Low * 2);
  } else {
    riskScore = Math.max(20, Math.min(100, Math.round(100 - counts.Critical * 8 - counts.High * 4 - counts.Medium * 2 - counts.Low * 0.6)));
  }

  return res.json({
    findings: rows.map(mapFinding),
    pagination: {
      page,
      limit,
      total,
      totalPages,
    },
    counts,
    riskScore,
    assets,
  });
});

// GET /api/findings/:id
router.get('/:id', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM findings WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!row) {
    return res.status(404).json({ error: 'Finding not found.' });
  }
  return res.json({ finding: mapFinding(row) });
});

// PATCH /api/findings/:id — resolve / reopen finding
router.patch('/:id', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM findings WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!row) {
    return res.status(404).json({ error: 'Finding not found.' });
  }
  const nextResolved = req.body?.resolved !== undefined ? (req.body.resolved ? 1 : 0) : (row.resolved ? 0 : 1);
  db.prepare('UPDATE findings SET resolved = ? WHERE id = ? AND user_id = ?').run(nextResolved, row.id, req.user.id);
  logAudit(req.user.id, nextResolved ? 'finding_resolved' : 'finding_reopened', { findingId: row.id, name: row.name });

  const updated = db.prepare('SELECT * FROM findings WHERE id = ?').get(row.id);
  return res.json({ finding: mapFinding(updated) });
});

module.exports = router;
