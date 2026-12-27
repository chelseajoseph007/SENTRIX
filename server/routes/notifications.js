const express = require('express');
const { db } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// GET /api/notifications
router.get('/', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT id, title, meta, unread, created_at
    FROM notifications
    WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
    LIMIT 20
  `).all(req.user.id);

  const notifications = rows.map((n) => ({
    id: n.id,
    title: n.title,
    meta: n.meta,
    unread: Boolean(n.unread),
    createdAt: n.created_at,
  }));

  const unreadCount = notifications.reduce((acc, n) => acc + (n.unread ? 1 : 0), 0);
  return res.json({ notifications, unreadCount });
});

// POST /api/notifications/read-all
router.post('/read-all', requireAuth, (req, res) => {
  db.prepare('UPDATE notifications SET unread = 0 WHERE user_id = ?').run(req.user.id);
  return res.json({ ok: true });
});

// PATCH /api/notifications/:id/read
router.patch('/:id/read', requireAuth, (req, res) => {
  const result = db.prepare(`
    UPDATE notifications SET unread = 0 WHERE id = ? AND user_id = ?
  `).run(req.params.id, req.user.id);

  if (!result.changes) {
    return res.status(404).json({ error: 'Notification not found.' });
  }
  return res.json({ ok: true });
});

// DELETE /api/notifications/:id
router.delete('/:id', requireAuth, (req, res) => {
  const result = db.prepare(`
    DELETE FROM notifications WHERE id = ? AND user_id = ?
  `).run(req.params.id, req.user.id);

  if (!result.changes) {
    return res.status(404).json({ error: 'Notification not found.' });
  }
  return res.json({ ok: true });
});

module.exports = router;
