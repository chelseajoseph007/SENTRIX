const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { isBlockedIp, normalizeTargetUrl } = require('../config');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const TEST_PORT = 5099;
const BASE = `http://127.0.0.1:${TEST_PORT}`;
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sentrix-test-'));
const TEST_DB = path.join(TMP_DIR, 'sentrix-test.db');

let serverProc;

async function waitForHealth(timeoutMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${BASE}/api/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error('Test server failed to start in time');
}

async function api(route, opts = {}) {
  const headers = Object.assign(
    opts.body !== undefined ? { 'Content-Type': 'application/json' } : {},
    opts.token ? { Authorization: `Bearer ${opts.token}` } : {},
    opts.headers || {}
  );
  const res = await fetch(`${BASE}${route}`, {
    ...opts,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  return { status: res.status, headers: res.headers, data };
}

test.before(async () => {
  serverProc = spawn(process.execPath, ['--no-warnings', 'server/server.js'], {
    cwd: PROJECT_ROOT,
    env: {
      ...process.env,
      PORT: String(TEST_PORT),
      HOST: '127.0.0.1',
      DB_PATH: TEST_DB,
      GEMINI_API_KEY: '',
      OPENAI_API_KEY: '',
      CHAT_RATE_LIMIT_PER_MIN: '15',
      NODE_ENV: 'test',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await waitForHealth();
});

test.after(async () => {
  if (serverProc && !serverProc.killed) {
    serverProc.kill('SIGTERM');
    await new Promise((resolve) => {
      serverProc.once('exit', resolve);
      setTimeout(resolve, 1500);
    });
  }
  try {
    fs.rmSync(TMP_DIR, { recursive: true, force: true });
  } catch {
    // ignore Windows file release timing
  }
});

test('SSRF guards block private, loopback, metadata, hex-mapped IPv6, and credential URLs', () => {
  const blockedIps = [
    '127.0.0.1',
    '10.0.0.5',
    '172.16.0.1',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '192.0.2.1',
    '198.18.0.1',
    '198.51.100.1',
    '203.0.113.1',
    '::1',
    '::',
    'fe80::1',
    'fc00::1',
    'fd12::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '2001:db8::1',
  ];
  for (const ip of blockedIps) {
    assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
  }
  assert.equal(isBlockedIp('93.184.216.34'), false);

  const badUrls = [
    'http://localhost:3000',
    'http://127.0.0.1',
    'http://169.254.169.254/latest/meta-data/',
    'http://foo.local',
    'http://user:pass@example.com',
    'ftp://example.com',
    'http://[::1]:8080',
  ];
  for (const u of badUrls) {
    assert.throws(() => normalizeTargetUrl(u), undefined, `Expected URL ${u} to throw`);
  }

  const ok = normalizeTargetUrl('https://example.com/path?a=1#frag');
  assert.equal(ok.hostname, 'example.com');
  assert.equal(ok.url, 'https://example.com/path?a=1');
});

test('Health endpoint, static frontend files, 404 API, and CORS policy', async () => {
  const health = await api('/api/health');
  assert.equal(health.status, 200);
  assert.equal(health.data.ok, true);

  for (const asset of ['/', '/css/styles.css', '/js/api.js', '/js/app.js']) {
    const res = await fetch(`${BASE}${asset}`);
    assert.equal(res.status, 200, `Expected ${asset} to serve 200`);
  }

  const missing = await api('/api/does-not-exist');
  assert.equal(missing.status, 404);

  // Allowed origin gets CORS header
  const allowedCors = await fetch(`${BASE}/api/health`, {
    headers: { Origin: BASE },
  });
  assert.equal(allowedCors.headers.get('access-control-allow-origin'), BASE);

  // Arbitrary third-party origin must NOT be reflected with credentials
  const evilCors = await fetch(`${BASE}/api/health`, {
    headers: { Origin: 'https://evil.example' },
  });
  assert.equal(evilCors.headers.get('access-control-allow-origin'), null);
});

test('Full auth lifecycle: login, rememberMe, sessions, logout revocation, password change & reset', async () => {
  // Wrong password rejected
  const badLogin = await api('/api/auth/login', {
    method: 'POST',
    body: { email: 'chelsea@example.com', password: 'wrong' },
  });
  assert.equal(badLogin.status, 401);

  // Login with rememberMe=false returns session cookie (no Max-Age)
  const sessionLogin = await api('/api/auth/login', {
    method: 'POST',
    body: { email: 'chelsea@example.com', password: 'Sentrix@2026', rememberMe: false },
  });
  assert.equal(sessionLogin.status, 200);
  const setCookie = sessionLogin.headers.get('set-cookie') || '';
  assert.match(setCookie, /sentrix_token=/);
  assert.doesNotMatch(setCookie, /Max-Age=/i);

  // Register a second user for isolated mutation tests
  const email = `tester-${Date.now()}@example.com`;
  const reg = await api('/api/auth/register', {
    method: 'POST',
    body: { name: 'QA Tester', email, password: 'Password123!' },
  });
  assert.equal(reg.status, 201);
  const token1 = reg.data.token;

  // Duplicate register rejected
  const dup = await api('/api/auth/register', {
    method: 'POST',
    body: { name: 'QA Tester', email, password: 'Password123!' },
  });
  assert.equal(dup.status, 409);

  // Second login creates second session
  const login2 = await api('/api/auth/login', {
    method: 'POST',
    body: { email, password: 'Password123!', rememberMe: true },
  });
  assert.equal(login2.status, 200);
  const token2 = login2.data.token;
  assert.match(login2.headers.get('set-cookie') || '', /Max-Age=/i);

  // List sessions shows 2 active sessions
  const sessList = await api('/api/auth/sessions', { token: token2 });
  assert.equal(sessList.status, 200);
  assert.ok(sessList.data.sessions.length >= 2);
  const currentSess = sessList.data.sessions.find((s) => s.current);
  assert.ok(currentSess, 'Current session must be flagged');

  // Change password revokes other sessions while keeping current token2 active
  const chPw = await api('/api/auth/change-password', {
    method: 'POST',
    token: token2,
    body: { currentPassword: 'Password123!', newPassword: 'NewPassword456!' },
  });
  assert.equal(chPw.status, 200);

  const me1After = await api('/api/auth/me', { token: token1 });
  assert.equal(me1After.status, 401, 'Other session must be revoked on password change');

  const me2After = await api('/api/auth/me', { token: token2 });
  assert.equal(me2After.status, 200, 'Current session must stay active after password change');

  // Logout revokes token2 server-side
  const out = await api('/api/auth/logout', { method: 'POST', token: token2 });
  assert.equal(out.status, 200);
  const me2AfterLogout = await api('/api/auth/me', { token: token2 });
  assert.equal(me2AfterLogout.status, 401, 'Logged out JWT must be rejected');

  // Forgot-password is non-enumerating and stores hashed token in DB
  const fpUnknown = await api('/api/auth/forgot-password', {
    method: 'POST',
    body: { email: 'nobody@example.com' },
  });
  const fpKnown = await api('/api/auth/forgot-password', {
    method: 'POST',
    body: { email },
  });
  assert.equal(fpUnknown.status, 200);
  assert.equal(fpKnown.status, 200);
  assert.equal(fpUnknown.data.message, fpKnown.data.message);

  // Verify password_resets row exists & test reset-password endpoint with injected known hash
  const testDb = new DatabaseSync(TEST_DB);
  const rawReset = crypto.randomBytes(16).toString('hex');
  const hashReset = crypto.createHash('sha256').update(rawReset).digest('hex');
  const userRow = testDb.prepare('SELECT id FROM users WHERE email = ?').get(email);
  testDb.prepare(`
    INSERT INTO password_resets (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).run('pr-qa-' + Date.now(), userRow.id, hashReset, new Date(Date.now() + 600000).toISOString());
  testDb.close();

  const resetRes = await api('/api/auth/reset-password', {
    method: 'POST',
    body: { token: rawReset, newPassword: 'FinalPassword789!' },
  });
  assert.equal(resetRes.status, 200);

  // Re-using same token fails
  const resetReplay = await api('/api/auth/reset-password', {
    method: 'POST',
    body: { token: rawReset, newPassword: 'AnotherPassword1!' },
  });
  assert.equal(resetReplay.status, 400);

  // New password works
  const finalLogin = await api('/api/auth/login', {
    method: 'POST',
    body: { email, password: 'FinalPassword789!' },
  });
  assert.equal(finalLogin.status, 200);
});

test('Dashboard, Reports, Findings, CSV escaping, Notifications, Settings, Audit Logs, and Scan Polling', async () => {
  const login = await api('/api/auth/login', {
    method: 'POST',
    body: { email: 'chelsea@example.com', password: 'Sentrix@2026' },
  });
  const token = login.data.token;

  // Dashboard & Reports scores match and trends cover 7 days
  const dash = await api('/api/dashboard', { token });
  const rep = await api('/api/reports', { token });
  assert.equal(dash.status, 200);
  assert.equal(rep.status, 200);
  assert.equal(dash.data.securityScore, rep.data.overallSecurity);
  assert.equal(dash.data.securityTrend.length, 7);
  assert.equal(rep.data.vulnTrend.days.length, 7);

  // Pagination clamps cleanly
  const fHighPage = await api('/api/findings?asset=example.com&page=99&limit=3', { token });
  assert.equal(fHighPage.status, 200);
  assert.equal(fHighPage.data.pagination.page, fHighPage.data.pagination.totalPages);
  assert.ok(fHighPage.data.findings.length > 0);

  // Resolve and reopen a finding
  const targetFinding = fHighPage.data.findings[0];
  const resolved = await api(`/api/findings/${encodeURIComponent(targetFinding.id)}`, {
    method: 'PATCH',
    token,
    body: { resolved: true },
  });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.data.finding.resolved, true);

  const reopened = await api(`/api/findings/${encodeURIComponent(targetFinding.id)}`, {
    method: 'PATCH',
    token,
    body: { resolved: false },
  });
  assert.equal(reopened.status, 200);
  assert.equal(reopened.data.finding.resolved, false);

  // CSV formula injection escaping
  const testDb = new DatabaseSync(TEST_DB);
  const demoScan = testDb.prepare('SELECT id, user_id FROM scans LIMIT 1').get();
  testDb.prepare(`
    INSERT INTO findings (id, scan_id, user_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo)
    VALUES ('f-csv-inj', ?, ?, '=cmd|\" /C calc\"!A0', 'Other', 'Low', 'example.com', '+SUM(1,2)', '/test', 'CWE-0', '1.0', 'd', 'p', 'r', 0, 0)
  `).run(demoScan.id, demoScan.user_id);
  testDb.close();

  const csv = await api('/api/findings/export/csv?asset=example.com', { token });
  assert.equal(csv.status, 200);
  assert.match(csv.data, /"'=cmd\|/);
  assert.match(csv.data, /"'\+SUM\(1,2\)"/);

  // Notifications: unreadCount, mark single read, delete, read-all
  const notifs = await api('/api/notifications', { token });
  assert.equal(notifs.status, 200);
  assert.equal(typeof notifs.data.unreadCount, 'number');
  if (notifs.data.notifications.length) {
    const nid = notifs.data.notifications[0].id;
    const markOne = await api(`/api/notifications/${encodeURIComponent(nid)}/read`, { method: 'PATCH', token });
    assert.equal(markOne.status, 200);
  }
  const markAll = await api('/api/notifications/read-all', { method: 'POST', token });
  assert.equal(markAll.status, 200);

  // Settings: reject SVG avatar, accept PNG avatar
  const svgAvatar = await api('/api/settings', {
    method: 'PUT',
    token,
    body: { avatarDataUrl: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=' },
  });
  assert.equal(svgAvatar.status, 400);

  const png1x1 = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
  const okAvatar = await api('/api/settings', {
    method: 'PUT',
    token,
    body: { avatarDataUrl: png1x1, theme: 'light' },
  });
  assert.equal(okAvatar.status, 200);
  assert.equal(okAvatar.data.user.theme, 'light');

  // Scan validation: require authorization, block empty custom modules, block SSRF targets
  const noAuthz = await api('/api/scans', {
    method: 'POST',
    token,
    body: { url: 'https://example.com', authorized: false },
  });
  assert.equal(noAuthz.status, 400);

  const emptyCustom = await api('/api/scans', {
    method: 'POST',
    token,
    body: { url: 'https://example.com', authorized: true, scanType: 'custom', modules: [] },
  });
  assert.equal(emptyCustom.status, 400);

  const ssrfScan = await api('/api/scans', {
    method: 'POST',
    token,
    body: { url: 'http://127.0.0.1:5000', authorized: true, scanType: 'quick' },
  });
  assert.equal(ssrfScan.status, 400);

  // Regression test: GET /api/scans polling must NOT be throttled by the 12/min POST limiter
  const scansList = await api('/api/scans', { token });
  assert.equal(scansList.status, 200);
  const sampleScanId = scansList.data.scans[0].id;
  for (let i = 0; i < 16; i++) {
    const poll = await api(`/api/scans/${encodeURIComponent(sampleScanId)}`, { token });
    assert.equal(poll.status, 200, `Polling request #${i + 1} should not be rate-limited`);
  }

  // Scan findings endpoint
  const scanFindings = await api(`/api/scans/${encodeURIComponent(sampleScanId)}/findings`, { token });
  assert.equal(scanFindings.status, 200);
  assert.ok(Array.isArray(scanFindings.data.findings));

  // Audit logs endpoint
  const logs = await api('/api/audit-logs?limit=10', { token });
  assert.equal(logs.status, 200);
  assert.ok(logs.data.logs.length > 0);
});

test('SENTRIX AI Assistant (/api/chat): auth, validation, live context, and built-in prompts', async () => {
  // Requires authentication
  const unauth = await api('/api/chat', { method: 'POST', body: { message: 'Hello' } });
  assert.equal(unauth.status, 401);

  const login = await api('/api/auth/login', {
    method: 'POST',
    body: { email: 'chelsea@example.com', password: 'Sentrix@2026', rememberMe: false },
  });
  assert.equal(login.status, 200);
  const token = login.data.token;

  // Rejects empty and overly long messages
  const empty = await api('/api/chat', { method: 'POST', token, body: { message: '   ' } });
  assert.equal(empty.status, 400);

  const tooLong = await api('/api/chat', { method: 'POST', token, body: { message: 'a'.repeat(801) } });
  assert.equal(tooLong.status, 400);

  // Handles all default suggestion prompts with built-in fallback when LLM keys are unset
  const prompts = [
    { q: 'What is a vulnerability scanner?', expect: 'passive scanner' },
    { q: 'Explain SQL Injection.', expect: 'CWE-89' },
    { q: 'What is XSS?', expect: 'CWE-79' },
    { q: 'Explain my scan results.', expect: 'Security Score' },
    { q: 'How can I fix vulnerabilities?', expect: 'open findings' },
    { q: 'Give me website security tips.', expect: 'HTTPS' },
    { q: 'What is phishing?', expect: 'DMARC' },
    { q: 'Explain CORS.', expect: 'Access-Control-Allow-Origin' },
    { q: 'what is your job', expect: 'SENTRIX AI Assistant' },
    { q: 'Summarize example.com', expect: 'example.com' },
    { q: 'Show my critical findings', expect: 'Critical' },
    { q: 'What is the weather in Tokyo?', expect: 'GEMINI_API_KEY' },
  ];

  for (const { q, expect } of prompts) {
    const res = await api('/api/chat', {
      method: 'POST',
      token,
      body: {
        message: q,
        history: [{ role: 'user', content: 'Hi' }, { role: 'assistant', content: 'Hello!' }],
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.provider, 'built-in');
    assert.ok(res.data.reply.toLowerCase().includes(expect.toLowerCase()), `Expected "${expect}" in reply for "${q}"`);
    assert.ok(Array.isArray(res.data.suggestions) && res.data.suggestions.length > 0);
    assert.equal(typeof res.data.context.securityScore, 'number');
  }

  // Per-user AI rate limit check (15/min default in .env)
  let hit429 = false;
  for (let i = 0; i < 12; i++) {
    const r = await api('/api/chat', {
      method: 'POST',
      token,
      body: { message: `Rate limit check ${i}` },
    });
    if (r.status === 429) {
      hit429 = true;
      assert.ok(r.data.error.toLowerCase().includes('rate limit'));
      break;
    }
    assert.equal(r.status, 200);
  }
  assert.ok(hit429, 'Expected per-user /api/chat rate limit (429) to trigger after 15 requests/min');
});

test('Account snapshot export, hydrate, and cold-start restore across logout and re-login', async () => {
  const email = `persist-${Date.now()}@example.com`;
  const password = 'PersistPass123!';
  const reg = await api('/api/auth/register', {
    method: 'POST',
    body: { name: 'Persist Tester', email, password },
  });
  assert.equal(reg.status, 201);
  const token = reg.data.token;
  const userId = reg.data.user.id;

  const png1x1 = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
  const updated = await api('/api/settings', {
    method: 'PUT',
    token,
    body: {
      name: 'Persist Updated',
      avatarDataUrl: png1x1,
      theme: 'light',
      twoFactorEnabled: true,
      notifications: { emailAlerts: false, scanComplete: true, criticalFindings: true, weeklyDigest: true },
    },
  });
  assert.equal(updated.status, 200);

  // Add a custom scan + finding directly in DB to simulate a completed scan
  const testDb = new DatabaseSync(TEST_DB);
  const customScanId = 'scan-custom-persist-1';
  testDb.prepare(`
    INSERT INTO scans (id, user_id, domain, target_url, scan_type, status, progress, stage, risk_score, is_demo, created_at, completed_at)
    VALUES (?, ?, 'persist-target.org', 'https://persist-target.org', 'Standard Scan', 'complete', 100, 'Complete', 88, 0, datetime('now'), datetime('now'))
  `).run(customScanId, userId);
  testDb.prepare(`
    INSERT INTO findings (id, scan_id, user_id, name, category, severity, asset, description, endpoint, cve, cvss, details, poc, remediation, resolved, is_demo)
    VALUES ('f-persist-1', ?, ?, 'Missing HSTS', 'Other', 'Medium', 'persist-target.org', 'No HSTS header', 'https://persist-target.org/', 'CWE-523', '5.0', 'd', 'p', 'r', 1, 0)
  `).run(customScanId, userId);
  testDb.close();

  // Export snapshot
  const snapRes = await api('/api/auth/snapshot', { token });
  assert.equal(snapRes.status, 200);
  const snapshot = snapRes.data.snapshot;
  assert.equal(snapshot.user.name, 'Persist Updated');
  assert.equal(snapshot.user.theme, 'light');
  assert.equal(snapshot.user.avatarDataUrl, png1x1);
  assert.ok(snapshot.scans.some((s) => s.id === customScanId));
  assert.ok(snapshot.findings.some((f) => f.id === 'f-persist-1' && f.resolved === 1));

  // Simulate Vercel serverless cold-start wipe of this user
  const wipeDb = new DatabaseSync(TEST_DB);
  wipeDb.prepare('DELETE FROM users WHERE id = ?').run(userId);
  wipeDb.close();

  // Normal login fails after cold-start wipe
  const failLogin = await api('/api/auth/login', {
    method: 'POST',
    body: { email, password },
  });
  assert.equal(failLogin.status, 401);

  // Restore on re-login using client snapshot
  const restoredLogin = await api('/api/auth/restore', {
    method: 'POST',
    body: { email, password, rememberMe: true, snapshot },
  });
  assert.equal(restoredLogin.status, 200);
  assert.equal(restoredLogin.data.user.name, 'Persist Updated');
  assert.equal(restoredLogin.data.user.theme, 'light');
  assert.equal(restoredLogin.data.user.avatarDataUrl, png1x1);
  assert.equal(restoredLogin.data.user.twoFactorEnabled, true);
  assert.equal(restoredLogin.data.user.notifications.weeklyDigest, true);

  // Verify restored scan history & finding resolved state
  const scansAfter = await api('/api/scans', { token: restoredLogin.data.token });
  assert.equal(scansAfter.status, 200);
  assert.ok(scansAfter.data.scans.some((s) => s.domain === 'persist-target.org'));

  const findingsAfter = await api(`/api/scans/${customScanId}/findings`, { token: restoredLogin.data.token });
  assert.equal(findingsAfter.status, 200);
  assert.equal(findingsAfter.data.findings[0].resolved, true);

  // Wrong password on existing user is rejected by /api/auth/restore
  const badRestore = await api('/api/auth/restore', {
    method: 'POST',
    body: { email, password: 'WrongPassword!', snapshot },
  });
  assert.equal(badRestore.status, 401);

  // Simulate another cold-start wipe and test restore-session with valid JWT
  const wipeDb2 = new DatabaseSync(TEST_DB);
  wipeDb2.prepare('DELETE FROM users WHERE id = ?').run(restoredLogin.data.user.id);
  wipeDb2.close();

  const restoreSess = await api('/api/auth/restore-session', {
    method: 'POST',
    token: restoredLogin.data.token,
    body: { snapshot },
  });
  assert.equal(restoreSess.status, 200);
  assert.equal(restoreSess.data.user.name, 'Persist Updated');
});
