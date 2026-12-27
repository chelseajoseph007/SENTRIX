const express = require('express');
const { db, computeSecurityScore, buildSevenDayVulnTrend } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// GET /api/reports
router.get('/', requireAuth, (req, res) => {
  const userId = req.user.id;
  const allRows = db.prepare('SELECT severity, category, resolved FROM findings WHERE user_id = ?').all(userId);
  const total = allRows.length;
  const resolved = allRows.filter((r) => r.resolved === 1).length;
  const openRows = allRows.filter((r) => r.resolved === 0);

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const r of openRows) {
    if (counts[r.severity] !== undefined) counts[r.severity]++;
  }

  const overallSecurity = computeSecurityScore(counts, total, resolved);

  // Top issue categories computed live from DB
  const catCounts = { 'SQL Injection': 0, XSS: 0, 'Open Ports': 0, Other: 0 };
  for (const r of allRows) {
    const key = catCounts[r.category] !== undefined ? r.category : 'Other';
    catCounts[key]++;
  }
  const catDenom = Math.max(1, total);
  const topIssues = Object.entries(catCounts).map(([label, cnt]) => ({
    label,
    count: cnt,
    pct: Math.round((cnt / catDenom) * 100),
  }));

  const remediationPct = total === 0 ? 100 : Math.round((resolved / total) * 100);
  const vulnTrend = buildSevenDayVulnTrend(userId, counts);

  return res.json({
    overallSecurity,
    statusLabel: overallSecurity >= 80 ? 'Secure' : overallSecurity >= 60 ? 'Moderate' : 'At Risk',
    topIssues,
    remediation: {
      resolved,
      total,
      pct: remediationPct,
    },
    vulnTrend,
    generatedAt: new Date().toISOString(),
  });
});

module.exports = router;
