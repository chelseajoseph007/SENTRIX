const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { PORT, HOST, CORS_ORIGIN, CHAT_RATE_LIMIT_PER_MIN } = require('./config');

const { db } = require('./db');
const { requireAuth } = require('./middleware/auth');

const authRoutes = require('./routes/auth');
const dashboardRoutes = require('./routes/dashboard');
const scanRoutes = require('./routes/scans');
const findingRoutes = require('./routes/findings');
const reportRoutes = require('./routes/reports');
const notificationRoutes = require('./routes/notifications');
const settingsRoutes = require('./routes/settings');
const chatRoutes = require('./routes/chat');

const app = express();

// Trust the first reverse proxy hop in production (Vercel/Render) so req.ip and rate limiting work properly
if (process.env.TRUST_PROXY === 'true' || process.env.NODE_ENV === 'production' || process.env.VERCEL) {
  app.set('trust proxy', Math.max(1, Number(process.env.TRUST_PROXY_HOPS) || 1));
}

// Security headers (relaxed CSP only for Google Fonts + inline styles/SVGs used by existing UI)
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

const allowedOrigins = CORS_ORIGIN
  ? CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean)
  : [
      `http://127.0.0.1:${PORT}`,
      `http://localhost:${PORT}`,
      process.env.RENDER_EXTERNAL_URL,
      process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : null,
      process.env.VERCEL_PROJECT_PRODUCTION_URL
        ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
        : null,
    ].filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    // Allow non-browser requests (no Origin header) and explicitly allowed origins
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  credentials: true,
}));

app.use(express.json({ limit: '2.5mb' }));

// Rate limiting
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Scan rate limit reached. Please wait a minute before starting another scan.' },
});

// Health endpoint
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'SENTRIX Backend API',
    mode: 'Express + SQLite (node:sqlite) + Safe Passive Scanner',
    timestamp: new Date().toISOString(),
  });
});

// Rate-limit only scan creation (POST /api/scans) so live progress polling isn't throttled
function scanPostLimiter(req, res, next) {
  if (req.method === 'POST') return scanLimiter(req, res, next);
  return next();
}

// REST API routes
app.use('/api/auth', authLimiter, authRoutes);
app.use('/api/dashboard', dashboardRoutes);
app.use('/api/scans', scanPostLimiter, scanRoutes);
app.use('/api/findings', findingRoutes);
app.use('/api/reports', reportRoutes);
app.use('/api/notifications', notificationRoutes);
app.use('/api/settings', settingsRoutes);
app.use('/api/chat', rateLimit({
  windowMs: 60 * 1000,
  max: Math.max(CHAT_RATE_LIMIT_PER_MIN * 2, 30),
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many chat requests from this IP. Please wait a moment and try again.' },
}), chatRoutes);

// Audit log endpoint scoped to the authenticated user
app.get('/api/audit-logs', requireAuth, (req, res) => {
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
  const rows = db.prepare(`
    SELECT id, action, meta, created_at
    FROM audit_logs
    WHERE user_id = ?
    ORDER BY id DESC
    LIMIT ?
  `).all(req.user.id, limit);

  return res.json({
    logs: rows.map((r) => ({
      id: r.id,
      action: r.action,
      meta: r.meta ? JSON.parse(r.meta) : null,
      createdAt: r.created_at,
    })),
  });
});

// Serve existing SENTRIX frontend statically from project root
const frontendRoot = path.join(__dirname, '..');
app.use('/css', express.static(path.join(frontendRoot, 'css')));
app.use('/js', express.static(path.join(frontendRoot, 'js')));
app.get('/', (req, res) => res.sendFile(path.join(frontendRoot, 'index.html')));

// 404 for unknown API paths
app.use('/api/*', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// SPA fallback to index.html for frontend routes
app.get('*', (req, res) => {
  res.sendFile(path.join(frontendRoot, 'index.html'));
});

// Centralized error handler
app.use((err, req, res, next) => {
  console.error('[SENTRIX Error]', err.message);
  if (res.headersSent) return next(err);
  return res.status(err.status || 500).json({
    error: err.type === 'entity.parse.failed' ? 'Invalid JSON request body.' : 'Internal server error.',
  });
});

if (require.main === module) {
  const server = app.listen(PORT, HOST, () => {
    console.log(`SENTRIX server running at http://${HOST}:${PORT}`);
    console.log(`Demo account: chelsea@example.com / Sentrix@2026`);
  });

  function shutdown(signal) {
    console.log(`\n[SENTRIX] Received ${signal}, shutting down cleanly...`);
    server.close(() => {
      try {
        db.close();
      } catch {
        // ignore close errors
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5000).unref();
  }

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

module.exports = app;
