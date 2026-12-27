/* ==========================================================
   SENTRIX Seeded Data & Client State Store (localStorage)
   ========================================================== */
(function () {
  const STORAGE_KEY = 'sentrix_app_state_v1';

  const DEFAULT_STATE = {
    user: {
      name: 'Chelsea Joseph',
      email: 'chelsea@example.com',
      avatarDataUrl: null,
      twoFactorEnabled: true,
      notifications: {
        emailAlerts: true,
        scanComplete: true,
        criticalFindings: true,
        weeklyDigest: false,
      },
    },
    theme: 'dark',
    dashboardScore: 92,
    securityTrend: [
      { day: 'Mon', score: 22 },
      { day: 'Tue', score: 48 },
      { day: 'Wed', score: 45 },
      { day: 'Thu', score: 66 },
      { day: 'Fri', score: 56 },
      { day: 'Sat', score: 82 },
      { day: 'Sun', score: 74 },
    ],
    vulnTrend: {
      days: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
      critical: [54, 72, 68, 70, 62, 69, 76],
      high: [32, 46, 40, 52, 48, 56, 51],
      medium: [18, 28, 34, 30, 38, 42, 35],
      low: [14, 20, 26, 22, 24, 30, 28],
    },
    scans: [
      { id: 'scan-1', domain: 'example.com', url: 'https://example.com', type: 'Standard Scan', timeLabel: '2h ago', riskScore: 78, status: 'Complete' },
      { id: 'scan-2', domain: 'testsite.com', url: 'https://testsite.com', type: 'Deep Scan', timeLabel: '1d ago', riskScore: 84, status: 'Complete' },
      { id: 'scan-3', domain: 'mysite.com', url: 'https://mysite.com', type: 'Quick Scan', timeLabel: '2d ago', riskScore: 91, status: 'Complete' },
    ],
    notifications: [
      { id: 'n1', title: 'Scan completed for example.com', meta: '11 findings detected · 2h ago', unread: true },
      { id: 'n2', title: 'Critical SQL Injection alert', meta: 'example.com /api/login · 2h ago', unread: true },
      { id: 'n3', title: 'Weekly security report ready', meta: 'Score improved +4% · 1d ago', unread: false },
    ],
    // Findings tailored so example.com matches the reference counts (1 Critical, 3 High, 5 Medium, 2 Low)
    findings: [
      {
        id: 'f-1',
        name: 'SQL Injection',
        severity: 'Critical',
        asset: 'example.com',
        description: 'Potential SQL injection risk.',
        endpoint: '/api/v1/users?id=104',
        cve: 'CWE-89',
        cvss: '9.4',
        details: 'Unsanitized query parameter "id" is concatenated directly into a backend SQL query, allowing attackers to manipulate query logic or extract sensitive records.',
        poc: "GET /api/v1/users?id=104' OR '1'='1 HTTP/1.1\nHost: example.com",
        remediation: 'Use parameterized queries (prepared statements) or an ORM with strict input validation and least-privilege database accounts.',
        resolved: false,
      },
      {
        id: 'f-2',
        name: 'XSS',
        severity: 'High',
        asset: 'example.com',
        description: 'Cross-site scripting.',
        endpoint: '/search?q=<script>',
        cve: 'CWE-79',
        cvss: '7.8',
        details: 'Reflected input from the search query string is rendered into the DOM without contextual HTML output encoding.',
        poc: 'GET /search?q=%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1\nHost: example.com',
        remediation: 'Escape all untrusted output contextually, prefer textContent over innerHTML, and enforce a strict Content-Security-Policy header.',
        resolved: false,
      },
      {
        id: 'f-3',
        name: 'Open Port',
        severity: 'Medium',
        asset: 'example.com',
        description: 'Port 8080 exposed.',
        endpoint: 'tcp://example.com:8080',
        cve: 'CWE-200',
        cvss: '5.3',
        details: 'A secondary HTTP service is publicly reachable on port 8080 outside the primary reverse proxy and exposes server version headers.',
        poc: 'nmap -sV -p 8080 example.com\n8080/tcp open http-proxy',
        remediation: 'Restrict port 8080 with firewall rules so it accepts connections only from internal networks or the reverse proxy.',
        resolved: false,
      },
      {
        id: 'f-4',
        name: 'Broken Access Control',
        severity: 'High',
        asset: 'example.com',
        description: 'Admin endpoint lacks RBAC check.',
        endpoint: '/admin/export',
        cve: 'CWE-284',
        cvss: '8.1',
        details: 'Authenticated standard users can invoke an administrative export route by guessing the URL path.',
        poc: 'GET /admin/export HTTP/1.1\nAuthorization: Bearer <user_token>',
        remediation: 'Verify role-based permissions server-side on every privileged route and deny access by default.',
        resolved: false,
      },
      {
        id: 'f-5',
        name: 'SSRF Risk',
        severity: 'High',
        asset: 'example.com',
        description: 'Webhook URL fetch unvalidated.',
        endpoint: '/api/webhooks/test',
        cve: 'CWE-918',
        cvss: '7.5',
        details: 'Server-side fetch follows arbitrary user-supplied URLs, risking access to internal metadata services.',
        poc: 'POST /api/webhooks/test\n{"url":"http://169.254.169.254/latest/meta-data/"}',
        remediation: 'Allowlist approved outbound domains and block private, loopback, and link-local IP ranges.',
        resolved: false,
      },
      {
        id: 'f-6',
        name: 'Missing CSP Header',
        severity: 'Medium',
        asset: 'example.com',
        description: 'Content-Security-Policy missing.',
        endpoint: 'https://example.com/',
        cve: 'CWE-693',
        cvss: '5.0',
        details: 'Responses do not include a Content-Security-Policy header, increasing the blast radius of script injection.',
        poc: 'curl -I https://example.com/\n# Missing Content-Security-Policy',
        remediation: "Configure a strict CSP header such as default-src 'self'; script-src 'self'; object-src 'none'.",
        resolved: false,
      },
      {
        id: 'f-7',
        name: 'Outdated TLS 1.1',
        severity: 'Medium',
        asset: 'example.com',
        description: 'Legacy TLS protocol enabled.',
        endpoint: 'tcp://example.com:443',
        cve: 'CWE-326',
        cvss: '5.4',
        details: 'The TLS endpoint negotiates deprecated TLS 1.1 connections alongside TLS 1.2/1.3.',
        poc: 'openssl s_client -connect example.com:443 -tls1_1',
        remediation: 'Disable TLS 1.0 and TLS 1.1 in server configuration and enforce TLS 1.2 and TLS 1.3 only.',
        resolved: false,
      },
      {
        id: 'f-8',
        name: 'Clickjacking',
        severity: 'Medium',
        asset: 'example.com',
        description: 'Missing X-Frame-Options header.',
        endpoint: '/settings/billing',
        cve: 'CWE-1021',
        cvss: '4.7',
        details: 'Sensitive pages can be embedded inside third-party iframes due to absent frame-ancestors protections.',
        poc: '<iframe src="https://example.com/settings/billing"></iframe>',
        remediation: "Add X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
        resolved: false,
      },
      {
        id: 'f-9',
        name: 'CSRF Token Missing',
        severity: 'Medium',
        asset: 'example.com',
        description: 'Profile update lacks anti-CSRF.',
        endpoint: '/api/profile/update',
        cve: 'CWE-352',
        cvss: '5.8',
        details: 'State-changing cookie-authenticated POST request succeeds without an anti-CSRF token.',
        poc: 'POST /api/profile/update\nCookie: session=abc...',
        remediation: 'Enforce SameSite=Lax/Strict cookies and validate cryptographically random CSRF tokens.',
        resolved: false,
      },
      {
        id: 'f-10',
        name: 'Server Banner Leak',
        severity: 'Low',
        asset: 'example.com',
        description: 'Detailed server version exposed.',
        endpoint: 'https://example.com/',
        cve: 'CWE-200',
        cvss: '3.1',
        details: 'The HTTP Server response header discloses exact software versions.',
        poc: 'Server: nginx/1.18.0 (Ubuntu)',
        remediation: 'Suppress version tokens using server_tokens off; or equivalent proxy configuration.',
        resolved: false,
      },
      {
        id: 'f-11',
        name: 'Cookie Flag Missing',
        severity: 'Low',
        asset: 'example.com',
        description: 'Non-critical cookie lacks Secure.',
        endpoint: 'Set-Cookie: prefs=1',
        cve: 'CWE-614',
        cvss: '2.9',
        details: 'A preference cookie is issued without the Secure attribute.',
        poc: 'Set-Cookie: prefs=dark; Path=/; HttpOnly',
        remediation: 'Mark all application cookies with Secure, HttpOnly, and appropriate SameSite attributes.',
        resolved: false,
      },
      // Additional findings for other recent scans (shows when filtering by All Assets or clicking testsite.com / mysite.com)
      {
        id: 'f-12',
        name: 'Command Injection',
        severity: 'Critical',
        asset: 'testsite.com',
        description: 'Unfiltered hostname diagnostic input.',
        endpoint: '/tools/ping?host=',
        cve: 'CWE-78',
        cvss: '9.1',
        details: 'User-controlled host value is passed to a shell command without escaping.',
        poc: 'GET /tools/ping?host=127.0.0.1;whoami HTTP/1.1',
        remediation: 'Avoid shell execution and strictly validate input against an IP/domain allowlist.',
        resolved: false,
      },
      {
        id: 'f-13',
        name: 'Exposed .env File',
        severity: 'High',
        asset: 'testsite.com',
        description: 'Environment config readable.',
        endpoint: '/.env',
        cve: 'CWE-538',
        cvss: '8.2',
        details: 'Web server allows direct download of environment configuration metadata.',
        poc: 'GET /.env HTTP/1.1\nHost: testsite.com',
        remediation: 'Block access to dotfiles in server rules and rotate any exposed credentials immediately.',
        resolved: false,
      },
      {
        id: 'f-14',
        name: 'Directory Listing',
        severity: 'Medium',
        asset: 'mysite.com',
        description: 'Auto-index enabled on /uploads.',
        endpoint: '/uploads/',
        cve: 'CWE-548',
        cvss: '4.3',
        details: 'Directory indexing exposes uploaded filenames publicly.',
        poc: 'GET /uploads/ HTTP/1.1\nHost: mysite.com',
        remediation: 'Disable directory auto-indexing on all public web server paths.',
        resolved: false,
      },
    ],
    // Base historical counts to keep initial dashboard & reports synced with reference numbers
    baseStats: {
      resolvedBase: 24,
      totalBase: 31,
      dashboardCounts: { Critical: 2, High: 5, Medium: 8, Low: 12 },
      donut: [
        { label: 'Critical', pct: 12, color: '#ef5350', count: 3 },
        { label: 'High', pct: 20, color: '#f59238', count: 5 },
        { label: 'Medium', pct: 34, color: '#f5c842', count: 9 },
        { label: 'Low', pct: 34, color: '#30b4f5', count: 9 },
      ],
      topIssues: [
        { label: 'SQL Injection', pct: 35 },
        { label: 'XSS', pct: 28 },
        { label: 'Open Ports', pct: 22 },
        { label: 'Other', pct: 15 },
      ],
    },
  };

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return deepClone(DEFAULT_STATE);
      const parsed = JSON.parse(raw);
      return Object.assign(deepClone(DEFAULT_STATE), parsed, {
        user: Object.assign(deepClone(DEFAULT_STATE.user), parsed.user || {}),
      });
    } catch {
      return deepClone(DEFAULT_STATE);
    }
  }

  function saveState(state) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota errors
    }
  }

  window.SentrixData = {
    STORAGE_KEY,
    DEFAULT_STATE,
    loadState,
    saveState,
    deepClone,
  };
})();
