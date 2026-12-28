const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const IS_VERCEL = Boolean(process.env.VERCEL);
const DATA_DIR = IS_VERCEL
  ? path.join('/tmp', 'sentrix-data')
  : path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// Use env JWT_SECRET (required on Vercel) or persist a generated strong secret locally
function resolveJwtSecret() {
  if (process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 24) {
    return process.env.JWT_SECRET;
  }
  if (IS_VERCEL) {
    throw new Error('JWT_SECRET environment variable (at least 24 characters) is required on Vercel.');
  }
  const secretFile = path.join(DATA_DIR, '.jwt_secret');
  if (fs.existsSync(secretFile)) {
    return fs.readFileSync(secretFile, 'utf8').trim();
  }
  const generated = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(secretFile, generated, { mode: 0o600 });
  return generated;
}

function isBlockedIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/**
 * Returns true if an IPv4 or IPv6 address belongs to loopback, private,
 * link-local, multicast, documentation, or cloud-metadata ranges (SSRF guard).
 */
function isBlockedIp(ip) {
  if (!ip) return true;
  const clean = String(ip).trim().replace(/^::ffff:/i, '');
  if (net.isIPv4(clean)) {
    return isBlockedIpv4(clean);
  }
  if (net.isIPv6(clean)) {
    const lower = clean.toLowerCase();
    // Handle IPv4-mapped IPv6 in hex form (e.g. ::ffff:7f00:1)
    const hexMapped = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const hi = parseInt(hexMapped[1], 16);
      const lo = parseInt(hexMapped[2], 16);
      const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isBlockedIpv4(ipv4);
    }
    if (lower === '::1' || lower === '::' || /^0+(:0+)*:0*1?$/.test(lower)) return true;
    if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
    if (lower.startsWith('ff')) return true; // multicast
    if (lower.startsWith('2001:db8:') || lower.startsWith('2001:0db8:')) return true; // documentation
    if (lower.startsWith('2002:') || lower.startsWith('64:ff9b:')) return true; // 6to4 / NAT64
    return false;
  }
  return true;
}

function normalizeTargetUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new Error('Target URL is required.');
  }
  const trimmed = rawUrl.trim();
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const withProto = hasScheme ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withProto);
  } catch {
    throw new Error('Please enter a valid HTTP or HTTPS URL.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only HTTP and HTTPS targets are supported.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Target URLs containing embedded credentials are not allowed.');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    (net.isIP(host) && isBlockedIp(host))
  ) {
    throw new Error('Local, loopback, and private network addresses are blocked for safety.');
  }
  const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname;
  return {
    url: parsed.origin + cleanPath + (parsed.search || ''),
    origin: parsed.origin,
    hostname: host,
    protocol: parsed.protocol,
    port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
  };
}

module.exports = {
  IS_VERCEL,
  PORT: Number(process.env.PORT) || 5000,
  HOST: process.env.HOST || '127.0.0.1',
  JWT_SECRET: resolveJwtSecret(),
  JWT_EXPIRES_IN: process.env.JWT_EXPIRES_IN || '7d',
  COOKIE_SECURE: process.env.COOKIE_SECURE === 'true' || process.env.NODE_ENV === 'production',
  DB_PATH: process.env.DB_PATH
    ? (IS_VERCEL && !path.isAbsolute(process.env.DB_PATH)
        ? path.join('/tmp', path.basename(process.env.DB_PATH))
        : path.resolve(path.join(__dirname, '..'), process.env.DB_PATH))
    : (IS_VERCEL ? path.join('/tmp', 'sentrix.db') : path.join(DATA_DIR, 'sentrix.db')),
  CORS_ORIGIN: process.env.CORS_ORIGIN || null,
  GEMINI_API_KEY: process.env.GEMINI_API_KEY || '',
  GEMINI_MODEL: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
  OPENAI_API_KEY: process.env.OPENAI_API_KEY || '',
  OPENAI_MODEL: process.env.OPENAI_MODEL || 'gpt-4o-mini',
  CHAT_RATE_LIMIT_PER_MIN: Math.max(1, Number(process.env.CHAT_RATE_LIMIT_PER_MIN) || 15),
  CHAT_DAILY_LIMIT: Number.isFinite(Number(process.env.CHAT_DAILY_LIMIT)) && process.env.CHAT_DAILY_LIMIT !== ''
    ? Math.max(0, Number(process.env.CHAT_DAILY_LIMIT))
    : 200,
  DATA_DIR,
  isBlockedIp,
  normalizeTargetUrl,
};
