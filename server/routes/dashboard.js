const express = require('express');
const {
  db,
  formatRelativeTime,
  computeSecurityScore,
  buildSevenDaySecurityTrend,
} = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// GET /api/dashboard
router.get('/', requireAuth, (req, res) => {
  const userId = req.user.id;
  const openRows = db.prepare(`
    SELECT severity, COUNT(*) AS cnt
    FROM findings
    WHERE user_id = ? AND resolved = 0
    GROUP BY severity
  `).all(userId);

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const r of openRows) {
    if (counts[r.severity] !== undefined) counts[r.severity] = r.cnt;
  }

  const totalOpen = counts.Critical + counts.High + counts.Medium + counts.Low;
  const totalAllRow = db.prepare('SELECT COUNT(*) AS cnt FROM findings WHERE user_id = ?').get(userId);
  const resolvedRow = db.prepare('SELECT COUNT(*) AS cnt FROM findings WHERE user_id = ? AND resolved = 1').get(userId);
  const totalAll = totalAllRow ? totalAllRow.cnt : 0;
  const resolved = resolvedRow ? resolvedRow.cnt : 0;

  const securityScore = computeSecurityScore(counts, totalAll, resolved);

  // Donut distribution percentages
  const denom = Math.max(1, totalOpen);
  const donut = [
    { label: 'Critical', count: counts.Critical, pct: Math.round((counts.Critical / denom) * 100), color: '#ef5350' },
    { label: 'High', count: counts.High, pct: Math.round((counts.High / denom) * 100), color: '#f59238' },
    { label: 'Medium', count: counts.Medium, pct: Math.round((counts.Medium / denom) * 100), color: '#f5c842' },
    { label: 'Low', count: counts.Low, pct: Math.round((counts.Low / denom) * 100), color: '#30b4f5' },
  ];

  // Weekly trend derived from completed scans in SQLite
  const securityTrend = buildSevenDaySecurityTrend(userId, securityScore);

  const recentScansRaw = db.prepare(`
    SELECT id, domain, target_url, scan_type, status, risk_score, is_demo, created_at
    FROM scans
    WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
    LIMIT 5
  `).all(userId);

  const recentScans = recentScansRaw.map((s) => ({
    id: s.id,
    domain: s.domain,
    url: s.target_url,
    type: s.scan_type,
    status: s.status,
    riskScore: s.risk_score,
    isDemo: Boolean(s.is_demo),
    timeLabel: formatRelativeTime(s.created_at),
  }));

  return res.json({
    securityScore,
    statusLabel: securityScore >= 85 ? 'Excellent' : securityScore >= 65 ? 'Good' : 'Needs Review',
    counts,
    donut,
    securityTrend,
    recentScans,
    totals: {
      totalFindings: totalAll,
      openFindings: totalOpen,
      resolvedFindings: resolved,
    },
  });
});

module.exports = router;
