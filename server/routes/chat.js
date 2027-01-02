const express = require('express');
const { db, computeSecurityScore } = require('../db');
const { requireAuth } = require('../middleware/auth');
const {
  GEMINI_API_KEY,
  GEMINI_MODEL,
  OPENAI_API_KEY,
  OPENAI_MODEL,
  CHAT_RATE_LIMIT_PER_MIN,
  CHAT_DAILY_LIMIT,
} = require('../config');

const router = express.Router();
const LLM_TIMEOUT_MS = 12000;
const MINUTE_MS = 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const userUsage = new Map();

/**
 * Per-user sliding/fixed-window rate limiter to protect AI API key quota.
 */
function enforceChatQuota(req, res, next) {
  const userId = String(req.user.id);
  const now = Date.now();
  let state = userUsage.get(userId);
  if (!state) {
    state = { minuteHits: [], dayStart: now, dayCount: 0 };
    userUsage.set(userId, state);
  }

  // Prune hits older than 60s
  state.minuteHits = state.minuteHits.filter((ts) => now - ts < MINUTE_MS);

  // Reset daily counter after 24h
  if (now - state.dayStart >= DAY_MS) {
    state.dayStart = now;
    state.dayCount = 0;
  }

  if (state.minuteHits.length >= CHAT_RATE_LIMIT_PER_MIN) {
    const oldest = state.minuteHits[0];
    const retryAfterSec = Math.max(1, Math.ceil((MINUTE_MS - (now - oldest)) / 1000));
    res.set('Retry-After', String(retryAfterSec));
    res.set('X-RateLimit-Limit', String(CHAT_RATE_LIMIT_PER_MIN));
    res.set('X-RateLimit-Remaining', '0');
    return res.status(429).json({
      error: `AI rate limit reached (max ${CHAT_RATE_LIMIT_PER_MIN} messages/minute). Please wait ${retryAfterSec}s and try again.`,
    });
  }

  if (CHAT_DAILY_LIMIT > 0 && state.dayCount >= CHAT_DAILY_LIMIT) {
    const retryAfterSec = Math.max(1, Math.ceil((DAY_MS - (now - state.dayStart)) / 1000));
    res.set('Retry-After', String(retryAfterSec));
    return res.status(429).json({
      error: `Daily AI usage limit reached (${CHAT_DAILY_LIMIT} messages/day). Please try again tomorrow.`,
    });
  }

  state.minuteHits.push(now);
  state.dayCount += 1;

  res.set('X-RateLimit-Limit', String(CHAT_RATE_LIMIT_PER_MIN));
  res.set('X-RateLimit-Remaining', String(Math.max(0, CHAT_RATE_LIMIT_PER_MIN - state.minuteHits.length)));
  return next();
}

function getUserSecuritySnapshot(userId) {
  const openRows = db.prepare(`
    SELECT name, category, severity, asset, description, endpoint, cve, cvss, remediation, is_demo
    FROM findings
    WHERE user_id = ? AND resolved = 0
    ORDER BY
      CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
      datetime(created_at) DESC
  `).all(userId);

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const r of openRows) {
    if (counts[r.severity] !== undefined) counts[r.severity] += 1;
  }

  const totalAll = db.prepare('SELECT COUNT(*) AS cnt FROM findings WHERE user_id = ?').get(userId)?.cnt || 0;
  const resolved = db.prepare('SELECT COUNT(*) AS cnt FROM findings WHERE user_id = ? AND resolved = 1').get(userId)?.cnt || 0;
  const totalOpen = counts.Critical + counts.High + counts.Medium + counts.Low;
  const securityScore = computeSecurityScore(counts, totalAll, resolved);

  const recentScans = db.prepare(`
    SELECT domain, scan_type, risk_score, status, completed_at, created_at
    FROM scans
    WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
    LIMIT 10
  `).all(userId);

  return {
    securityScore,
    counts,
    totalAll,
    totalOpen,
    resolved,
    topOpen: openRows.slice(0, 4),
    allOpen: openRows,
    recentScans,
    lastScan: recentScans[0] || null,
  };
}

const DEFAULT_SUGGESTIONS = [
  'What is SQL Injection?',
  'Explain my scan results',
  'How can I fix vulnerabilities?',
  'How do I improve security?',
];

function buildDynamicSuggestions(snap) {
  const list = [];
  if (snap.topOpen && snap.topOpen.length) {
    list.push(`How do I fix ${snap.topOpen[0].name}?`);
  }
  if (snap.lastScan) {
    list.push(`Summarize ${snap.lastScan.domain}`);
  }
  list.push('Explain my scan results');
  list.push('How do I improve security?');
  return [...new Set(list)].slice(0, 4);
}

function buildReply(rawMessage, snap, history = []) {
  const q = rawMessage.toLowerCase().trim();

  // Assistant identity, role, and capabilities
  if (
    /\b(your job|your role|who are you|what are you|what do you do|what can you do|how can you help|your purpose)\b/i.test(q) ||
    q === 'help' ||
    q === 'help me'
  ) {
    const topHint = snap.topOpen?.[0]
      ? `Right now, your highest-priority open issue is **${snap.topOpen[0].name}** (${snap.topOpen[0].severity}) on \`${snap.topOpen[0].asset}\`.`
      : 'You currently have no open findings.';
    return {
      reply: [
        'I am the **SENTRIX AI Assistant** — your built-in cybersecurity advisor.',
        '',
        'My job is to:',
        '- **Analyze your live scan data** (you currently have a **' + snap.securityScore + '/100** score across **' + snap.recentScans.length + '** scan(s) and **' + snap.totalOpen + '** open finding(s)).',
        '- **Explain vulnerabilities** (like SQL Injection, XSS, SSRF, Broken Access Control, Command Injection, TLS/HTTPS, and security headers).',
        '- **Provide step-by-step remediation** tailored to the exact endpoints and findings in your account.',
        '',
        topHint,
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Gratitude / closing
  if (/^(thanks|thank you|thx|ty|got it|awesome|great|cool|ok|okay)[!. ]*$/i.test(q)) {
    return {
      reply: `You're welcome! Let me know if you want remediation steps for any of your **${snap.totalOpen}** open finding(s) or want to review a specific scanned domain.`,
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Follow-up questions referencing previous turn
  if (
    /^(tell me more|explain more|more details|elaborate|why|how|what about that|give me an example|example)[?.! ]*$/i.test(q) &&
    history.length > 0
  ) {
    const lastAssistant = [...history].reverse().find((h) => h.role === 'assistant')?.content || '';
    if (lastAssistant.toLowerCase().includes('sql injection')) {
      return {
        reply: [
          'For **SQL Injection**, the safest fix is replacing string-concatenated queries with **parameterized statements**.',
          '- Example (Node/SQLite): `db.prepare("SELECT * FROM users WHERE id = ?").get(userId)`',
          '- Never interpolate `req.query` or `req.body` directly inside SQL strings.',
        ].join('\n'),
        suggestions: ['What is XSS?', 'How can I fix vulnerabilities?'],
      };
    }
    if (snap.topOpen.length) {
      const f = snap.topOpen[0];
      return {
        reply: [
          `Here is a deeper look at your top open finding **${f.name}** (${f.severity}) on \`${f.asset}\`:`,
          `- **Endpoint:** \`${f.endpoint}\``,
          `- **CWE / CVSS:** ${f.cve} (CVSS ${f.cvss})`,
          `- **Issue:** ${f.description}`,
          `- **Recommended Fix:** ${f.remediation}`,
        ].join('\n'),
        suggestions: buildDynamicSuggestions(snap),
      };
    }
  }

  // Scanned websites / scan history overview
  if (
    q.includes('which site') ||
    q.includes('what site') ||
    q.includes('what website') ||
    q.includes('which website') ||
    q.includes('scan history') ||
    q.includes('my scans') ||
    q.includes('scanned domain') ||
    q.includes('all scans')
  ) {
    if (!snap.recentScans.length) {
      return {
        reply: 'You have not run any scans yet. Go to **New Scan** in the sidebar to assess your first authorized website.',
        suggestions: ['How to run a scan?', 'What is SENTRIX?'],
      };
    }
    const lines = snap.recentScans.map(
      (s) => `- **${s.domain}** — ${s.scan_type} | Status: **${s.status}** | Risk Score: **${s.risk_score}/100**`
    );
    return {
      reply: [
        `You have **${snap.recentScans.length}** recent scan(s) in your history:`,
        ...lines,
        '',
        'Ask me about any of those domains (for example, *"Summarize ' + snap.recentScans[0].domain + '"*) for its specific findings.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Specific scanned domain mentioned in the user's question
  const matchedScan = snap.recentScans.find((s) => q.includes(s.domain.toLowerCase()));
  if (matchedScan) {
    const domainFindings = snap.allOpen.filter(
      (f) => f.asset.toLowerCase() === matchedScan.domain.toLowerCase()
    );
    const list = domainFindings.length
      ? domainFindings.slice(0, 5).map((f) => `- **${f.name}** (${f.severity}) at \`${f.endpoint}\` — ${f.remediation}`)
      : ['- No open findings remain for this domain!'];
    return {
      reply: [
        `**${matchedScan.domain}** (${matchedScan.scan_type}, status: **${matchedScan.status}**, risk score: **${matchedScan.risk_score}/100**):`,
        `Open findings: **${domainFindings.length}**`,
        '',
        ...list,
      ].join('\n'),
      suggestions: domainFindings[0]
        ? [`How do I fix ${domainFindings[0].name}?`, 'Explain my scan results', 'How do I improve security?']
        : buildDynamicSuggestions(snap),
    };
  }

  // Severity-specific or priority questions ("critical", "high", "worst", "priority")
  const sevMatch = q.match(/\b(critical|high|medium|low)\b/i);
  if (
    sevMatch &&
    (q.includes('finding') || q.includes('issue') || q.includes('vulnerabilit') || q.includes('my ') || q.includes('show') || q.includes('list') || q.includes('what'))
  ) {
    const targetSev = sevMatch[1].charAt(0).toUpperCase() + sevMatch[1].slice(1).toLowerCase();
    const matching = snap.allOpen.filter((f) => f.severity === targetSev);
    if (!matching.length) {
      return {
        reply: `You currently have **0 open ${targetSev}** findings. Your overall security score is **${snap.securityScore}/100**.`,
        suggestions: buildDynamicSuggestions(snap),
      };
    }
    return {
      reply: [
        `You have **${matching.length}** open **${targetSev}** finding(s):`,
        ...matching.slice(0, 5).map((f) => `- **${f.name}** on \`${f.asset}\` (\`${f.endpoint}\`) — ${f.remediation}`),
      ].join('\n'),
      suggestions: [`How do I fix ${matching[0].name}?`, 'Explain my scan results', 'How do I improve security?'],
    };
  }

  if (q.includes('most urgent') || q.includes('highest risk') || q.includes('worst') || q.includes('fix first') || q.includes('priority')) {
    if (!snap.topOpen.length) {
      return {
        reply: `You have no open findings right now! Your security score is **${snap.securityScore}/100**.`,
        suggestions: buildDynamicSuggestions(snap),
      };
    }
    const f = snap.topOpen[0];
    return {
      reply: [
        `Your highest-priority open finding is **${f.name}** (**${f.severity}**, CVSS ${f.cvss}) on \`${f.asset}\`:`,
        `- **Endpoint:** \`${f.endpoint}\``,
        `- **Why it matters:** ${f.description}`,
        `- **How to fix:** ${f.remediation}`,
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Live personalized scan results summary
  if (
    q.includes('explain my scan') ||
    q.includes('my scan results') ||
    q.includes('scan summary') ||
    q.includes('my results') ||
    q.includes('my score') ||
    q.includes('current status')
  ) {
    if (snap.totalAll === 0) {
      return {
        reply: 'You do not have any scan findings yet. Open **New Scan** in the sidebar to run a safe passive assessment on a website you own or are authorized to test.',
        suggestions: ['How do I improve security?', 'What is SQL Injection?', 'What is XSS?'],
      };
    }

    const scanLine = snap.lastScan
      ? `Your latest scan was **${snap.lastScan.domain}** (${snap.lastScan.scan_type}, risk score **${snap.lastScan.risk_score}/100**).`
      : '';
    const topList = snap.topOpen.length
      ? snap.topOpen.map((f) => `- **${f.name}** (${f.severity}) on \`${f.asset}\``).join('\n')
      : '- No open findings remain — great job!';

    return {
      reply: [
        `Your overall **SENTRIX Security Score is ${snap.securityScore}/100**. ${scanLine}`.trim(),
        `Open findings (**${snap.totalOpen}** total, **${snap.resolved}** resolved):`,
        `- Critical: **${snap.counts.Critical}** | High: **${snap.counts.High}** | Medium: **${snap.counts.Medium}** | Low: **${snap.counts.Low}**`,
        '',
        'Top priority open issues:',
        topList,
      ].join('\n'),
      suggestions: ['How can I fix vulnerabilities?', 'How do I improve security?', 'What is SQL Injection?'],
    };
  }

  // Personalized remediation plan from live DB findings
  if (
    q.includes('how can i fix') ||
    q.includes('fix vulnerabilities') ||
    q.includes('remediat') ||
    q.includes('resolve') ||
    q.includes('patch')
  ) {
    if (!snap.topOpen.length) {
      return {
        reply: 'All tracked findings are currently resolved! Keep running regular **Standard** or **Deep** passive scans to catch new misconfigurations early.',
        suggestions: ['Explain my scan results', 'How do I improve security?'],
      };
    }
    const steps = snap.topOpen.slice(0, 3).map((f, i) =>
      `${i + 1}. **${f.name}** (${f.severity}, \`${f.asset}\`): ${f.remediation}`
    );
    return {
      reply: [
        'Start with your highest-severity open findings first:',
        ...steps,
        '',
        'Open **Scan Results** -> **View Details** to inspect evidence and mark each issue resolved after verifying the fix.',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How do I improve security?', 'What is CSP?'],
    };
  }

  // Personalized security improvement guidance
  if (
    q.includes('improve security') ||
    q.includes('security score') ||
    q.includes('security tips') ||
    q.includes('website security') ||
    q.includes('best practices') ||
    q.includes('harden') ||
    q.includes('strengthen')
  ) {
    const tips = [
      '1. **Resolve Critical & High issues first** — they carry the largest weight in your risk score.',
      '2. **Enforce HTTPS + HSTS** with TLS 1.2/1.3 and disable legacy TLS 1.0/1.1.',
      '3. **Add defensive HTTP headers**: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy`.',
      '4. **Protect cookies** with `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`).',
      '5. **Re-scan regularly** and export PDF/CSV reports from **Reports** to track progress.',
    ];
    return {
      reply: [
        `Your current score is **${snap.securityScore}/100** (${snap.resolved} of ${snap.totalAll} findings resolved). Here is a practical roadmap to raise it:`,
        ...tips,
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How can I fix vulnerabilities?', 'What is XSS?'],
    };
  }

  // Vulnerability scanner & SENTRIX overview
  if (
    q.includes('vulnerability scanner') ||
    q.includes('what is sentrix') ||
    q.includes('passive scan')
  ) {
    return {
      reply: [
        'A **vulnerability scanner** automatically inspects web applications, TLS configurations, and HTTP responses to surface misconfigurations and known weaknesses before attackers can exploit them.',
        '',
        '**SENTRIX** uses a **safe passive scanner** — it checks TLS/HTTPS certificates, security headers, cookie flags, and exposed metadata without sending destructive or intrusive exploit payloads.',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'What is SQL Injection?', 'Give me website security tips.'],
    };
  }

  // Defensive knowledge base
  if (q.includes('sql injection') || q.includes('sqli') || q.includes('cwe-89')) {
    return {
      reply: [
        '**SQL Injection (CWE-89)** occurs when untrusted user input is concatenated directly into a database query, letting an attacker alter query logic or read/modify unauthorized data.',
        '',
        '**How to prevent it:**',
        '- Use **parameterized queries** (prepared statements) or a safe ORM.',
        '- Validate and allowlist input formats (e.g., numeric IDs, enums).',
        '- Run your database account with **least-privilege** permissions.',
        '- Suppress verbose raw database errors in production responses.',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'What is XSS?', 'How can I fix vulnerabilities?'],
    };
  }

  if (q.includes('xss') || q.includes('cross-site scripting') || q.includes('cwe-79')) {
    return {
      reply: [
        '**Cross-Site Scripting (XSS, CWE-79)** happens when untrusted input is rendered in a browser page without proper encoding, allowing injected scripts to run in a visitor\'s session.',
        '',
        '**How to prevent it:**',
        '- Contextually escape output and prefer `textContent` over `innerHTML`.',
        '- Enforce a strict **Content-Security-Policy (CSP)** without `unsafe-inline` or `unsafe-eval`.',
        '- Mark session cookies `HttpOnly` so scripts cannot read them.',
      ].join('\n'),
      suggestions: ['What is CSP?', 'What is CSRF?', 'How can I fix vulnerabilities?'],
    };
  }

  if (q.includes('csrf') || q.includes('cross-site request forgery') || q.includes('cwe-352')) {
    return {
      reply: [
        '**Cross-Site Request Forgery (CSRF, CWE-352)** tricks a signed-in user\'s browser into sending an unintended state-changing request.',
        '',
        '**How to prevent it:**',
        '- Set `SameSite=Lax` or `SameSite=Strict` on authentication cookies.',
        '- Validate per-session anti-CSRF tokens on state-changing `POST`/`PUT`/`DELETE` requests.',
        '- Check `Origin` / `Referer` headers where appropriate.',
      ].join('\n'),
      suggestions: ['What is XSS?', 'What is SSRF?', 'How do I improve security?'],
    };
  }

  if (q.includes('ssrf') || q.includes('cwe-918')) {
    return {
      reply: [
        '**Server-Side Request Forgery (SSRF, CWE-918)** occurs when a server fetches a user-supplied URL without restricting internal targets like `127.0.0.1`, private RFC1918 networks, or cloud metadata (`169.254.169.254`).',
        '',
        '**How to prevent it:** Allowlist approved hosts, block loopback/private/metadata IP ranges after DNS resolution, pin resolved IPs, and re-validate every redirect hop (exactly how SENTRIX\'s passive scanner protects itself).',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How do I improve security?'],
    };
  }

  if (q.includes('csp') || q.includes('content-security-policy') || q.includes('header')) {
    return {
      reply: [
        '**HTTP Security Headers** instruct browsers to enforce extra defenses at almost zero cost:',
        '- `Content-Security-Policy` — restricts script, frame, and asset origins.',
        '- `Strict-Transport-Security` — enforces HTTPS (`max-age=31536000; includeSubDomains`).',
        '- `X-Frame-Options: DENY` — blocks clickjacking iframes.',
        '- `X-Content-Type-Options: nosniff` — stops MIME-type sniffing.',
        '- `Referrer-Policy: strict-origin-when-cross-origin` — protects URL paths.',
      ].join('\n'),
      suggestions: ['How do I improve security?', 'What is XSS?', 'Explain my scan results'],
    };
  }

  if (q.includes('open port') || q.includes('8080') || q.includes('8443') || q.includes('port scan')) {
    return {
      reply: [
        '**Exposed Open Ports** widen your attack surface when secondary services (like `8080` or `8443`) are reachable directly outside your reverse proxy.',
        '',
        '**How to fix it:** Close unused ports in firewall/security-group rules and bind internal admin or API services to private networks or loopback only.',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How can I fix vulnerabilities?'],
    };
  }

  if (q.includes('tls') || q.includes('ssl') || q.includes('https') || q.includes('certificate') || q.includes('hsts')) {
    return {
      reply: [
        '**TLS / HTTPS Hardening** protects data in transit against interception and tampering:',
        '- Require **TLS 1.2 or TLS 1.3** and disable TLS 1.0/1.1.',
        '- Keep certificates valid with automated renewal (e.g., ACME/Let\'s Encrypt).',
        '- Redirect all HTTP traffic to HTTPS and send `Strict-Transport-Security`.',
      ].join('\n'),
      suggestions: ['What is CSP?', 'How do I improve security?'],
    };
  }

  if (q.includes('cookie') || q.includes('httponly') || q.includes('samesite')) {
    return {
      reply: [
        'Session cookies should always include three protective attributes:',
        '- `Secure` — send only over HTTPS.',
        '- `HttpOnly` — block JavaScript (`document.cookie`) access to reduce XSS impact.',
        '- `SameSite=Lax` or `Strict` — defend against CSRF.',
      ].join('\n'),
      suggestions: ['What is CSRF?', 'What is XSS?'],
    };
  }

  if (q.includes('cvss') || q.includes('cwe') || q.includes('severity') || q.includes('risk score')) {
    return {
      reply: [
        '**CVSS** rates vulnerability severity from `0.0` to `10.0` (Critical, High, Medium, Low), while **CWE** categorizes the underlying weakness type (e.g., `CWE-89` for SQL Injection).',
        '',
        `In SENTRIX, your **Security Score (${snap.securityScore}/100)** updates automatically whenever you run scans or mark findings resolved.`,
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How do I improve security?'],
    };
  }

  if (q.includes('phish') || q.includes('social engineering')) {
    return {
      reply: [
        '**Phishing** uses deceptive emails, links, or fake login pages to steal credentials or session tokens.',
        '',
        '**How to defend against it:**',
        '- Enforce **phishing-resistant MFA** (FIDO2/WebAuthn passkeys or hardware keys).',
        '- Configure **SPF, DKIM, and DMARC** (`p=reject` or `p=quarantine`) on your domains.',
        '- Educate users to verify sender domains and never enter credentials from unexpected links.',
      ].join('\n'),
      suggestions: ['How do I improve security?', 'What is CSRF?', 'Explain my scan results'],
    };
  }

  if (q.includes('cors') || q.includes('cross-origin')) {
    return {
      reply: [
        '**CORS (Cross-Origin Resource Sharing)** controls which external origins can read responses from your API.',
        '',
        '**Best practices:**',
        '- Explicitly allowlist trusted origins instead of reflecting arbitrary `Origin` headers.',
        '- Never combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.',
      ].join('\n'),
      suggestions: ['What is CSP?', 'What is CSRF?', 'How do I improve security?'],
    };
  }

  if (/\b(hello|hi|hey|greetings)\b/i.test(q)) {
    return {
      reply: `Hello! Your current security score is **${snap.securityScore}/100** with **${snap.totalOpen}** open finding(s). Ask me about any vulnerability, your scan results, or how to fix issues!`,
      suggestions: DEFAULT_SUGGESTIONS,
    };
  }

  if (q.includes('command injection') || q.includes('cwe-78') || q.includes('rce')) {
    return {
      reply: [
        '**Command Injection (CWE-78)** happens when untrusted input is passed into a system shell or OS command without strict validation, allowing arbitrary command execution.',
        '',
        '**How to prevent it:**',
        '- Avoid spawning shells (`exec` / `sh -c`); use parameterized process APIs (`execFile` / `spawn` with argument arrays).',
        '- Strictly allowlist expected input formats (e.g., valid hostnames or IDs).',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('broken access') || q.includes('rbac') || q.includes('idor') || q.includes('cwe-284') || q.includes('authorization')) {
    return {
      reply: [
        '**Broken Access Control (CWE-284)** occurs when users can act outside their intended permissions (such as accessing `/admin` endpoints or another user\'s records).',
        '',
        '**How to prevent it:**',
        '- Enforce server-side authorization and ownership checks (`WHERE user_id = ?`) on every protected route.',
        '- Deny by default and verify roles before returning sensitive data or exports.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('clickjacking') || q.includes('x-frame-options') || q.includes('frame-ancestors') || q.includes('cwe-1021')) {
    return {
      reply: [
        '**Clickjacking (CWE-1021)** tricks users into clicking hidden UI elements inside an embedded `<iframe>`.',
        '',
        '**How to prevent it:** Send `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors \'none\'` on all sensitive pages.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('directory listing') || q.includes('auto-index') || q.includes('cwe-548') || q.includes('.env') || q.includes('cwe-538')) {
    return {
      reply: [
        '**Sensitive File & Directory Exposure (CWE-538 / CWE-548)** leaks configuration files (like `.env`) or file listings to the public internet.',
        '',
        '**How to prevent it:**',
        '- Block access to dotfiles (`/.env`, `/.git`) in your web server or reverse proxy.',
        '- Disable directory auto-indexing (`Options -Indexes` in Apache / `autoindex off` in Nginx).',
        '- Rotate any secrets that may have been exposed.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('2fa') || q.includes('mfa') || q.includes('two-factor') || q.includes('password') || q.includes('jwt') || q.includes('session')) {
    return {
      reply: [
        '**Authentication & Session Hardening:**',
        '- Enable **2FA / MFA** in **Settings -> Account Security** and hash passwords with strong adaptive algorithms (`bcrypt` / `argon2`).',
        '- Store session tokens in `HttpOnly`, `Secure`, `SameSite=Lax` cookies and revoke sessions on logout or password change.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('owasp')) {
    return {
      reply: [
        'The **OWASP Top 10** highlights the most critical web application risks, including **Broken Access Control**, **Cryptographic Failures**, **Injection (SQLi/Command)**, **Security Misconfiguration**, and **SSRF**.',
        '',
        `In your SENTRIX account, your score is **${snap.securityScore}/100** with **${snap.totalOpen}** open finding(s) mapped to CWE & CVSS.`,
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  if (q.includes('new scan') || q.includes('how to scan') || q.includes('run a scan') || q.includes('report') || q.includes('export')) {
    return {
      reply: [
        'Quick SENTRIX guide:',
        '- **New Scan**: Enter an authorized HTTP/HTTPS URL, choose Quick / Standard / Deep / Custom, confirm permission, and click **Start Scan**.',
        '- **Scan Results**: Filter by asset or severity, inspect evidence in **View Details**, mark issues resolved, or export **CSV**.',
        '- **Reports**: Review overall score, 7-day trends, remediation progress, and download a printable **PDF**.',
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Match against any specific open finding in the user's live database
  const matchedFinding = snap.allOpen.find((f) => {
    const fname = f.name.toLowerCase();
    const fcwe = (f.cve || '').toLowerCase();
    if (q.includes(fname) || (fcwe && q.includes(fcwe))) return true;
    const words = fname.split(/\s+/).filter((w) => w.length >= 4);
    return words.length > 0 && words.every((w) => q.includes(w));
  });
  if (matchedFinding) {
    return {
      reply: [
        `**${matchedFinding.name}** (**${matchedFinding.severity}**, ${matchedFinding.cve} / CVSS ${matchedFinding.cvss}) on \`${matchedFinding.asset}\`:`,
        `- **Endpoint:** \`${matchedFinding.endpoint}\``,
        `- **Details:** ${matchedFinding.description}`,
        `- **Remediation:** ${matchedFinding.remediation}`,
      ].join('\n'),
      suggestions: buildDynamicSuggestions(snap),
    };
  }

  // Dynamic, context-aware fallback tailored to the user's question & live posture
  const topFindingText = snap.topOpen.length
    ? `Your top open finding right now is **${snap.topOpen[0].name}** (${snap.topOpen[0].severity}) on \`${snap.topOpen[0].asset}\`.`
    : 'You currently have no open findings.';
  const lastDomainText = snap.lastScan
    ? `Latest scan: **${snap.lastScan.domain}** (${snap.lastScan.risk_score}/100).`
    : 'No scans have been run yet.';

  return {
    reply: [
      `I noticed you asked: *"${rawMessage.slice(0, 120)}"*.`,
      '',
      'To answer open-ended or custom questions outside built-in security analysis, the server needs a `GEMINI_API_KEY` environment variable configured (for example in Vercel Project Settings -> Environment Variables).',
      '',
      `In the meantime, here is your live SENTRIX context (score: **${snap.securityScore}/100**, **${snap.totalOpen}** open finding(s); ${lastDomainText}): ${topFindingText}`,
    ].join('\n'),
    suggestions: buildDynamicSuggestions(snap),
  };
}

function sanitizeHistory(rawHistory) {
  if (!Array.isArray(rawHistory)) return [];
  return rawHistory
    .slice(-16)
    .filter((turn) => turn && (turn.role === 'user' || turn.role === 'assistant') && typeof turn.content === 'string')
    .map((turn) => ({
      role: turn.role,
      content: turn.content.trim().slice(0, 1200),
    }))
    .filter((turn) => turn.content.length > 0);
}

function buildSystemPrompt(snap) {
  const openList = (snap.allOpen && snap.allOpen.length ? snap.allOpen.slice(0, 6) : snap.topOpen) || [];
  const topIssues = openList.length
    ? openList.map((f) => `- ${f.name} (${f.severity}, ${f.cve || 'CWE-0'}) on ${f.asset} [${f.endpoint}]: ${f.remediation}`).join('\n')
    : 'None';
  const scansList = snap.recentScans && snap.recentScans.length
    ? snap.recentScans.slice(0, 5).map((s) => `- ${s.domain} (${s.scan_type}, status: ${s.status}, score: ${s.risk_score}/100)`).join('\n')
    : 'No scans yet';

  return [
    'You are the SENTRIX AI Assistant, a friendly, helpful, witty, and knowledgeable general-purpose AI assistant built into the SENTRIX Vulnerability Assessment Platform.',
    'Answer ANY question the user asks directly and naturally — including general knowledge, everyday conversation, personal/casual questions (like "who are you?", "how are you?", "who is better than you?"), jokes, riddles, trivia, opinions, creative writing, math, coding, and silly or playful questions.',
    'Never refuse, deflect, or scold the user for asking off-topic, casual, or silly questions, and never steer the reply back to cybersecurity unless the user asked about cybersecurity or their scan data.',
    'Match the tone of the question: be warm, playful, or humorous for casual/silly questions; clear and informative for general questions; and practical and thorough for technical or cybersecurity questions.',
    'If asked who you are, introduce yourself naturally as the SENTRIX AI Assistant — an all-purpose helper who also knows cybersecurity and SENTRIX inside out.',
    'If asked comparison questions (like "who is better than you?"), answer playfully, honestly, and humbly instead of dodging the question.',
    'Only mention the user\'s SENTRIX security score, scans, or findings when the user explicitly asks about their scans, findings, security posture, vulnerabilities, or the SENTRIX platform. Do NOT bring up scan results or add cybersecurity disclaimers to unrelated answers.',
    'For cybersecurity topics, provide only defensive guidance, vulnerability explanations, and remediation steps — never provide exploit payloads or actionable attack instructions.',
    'Keep replies concise and snappy (usually 1-4 short sentences or brief bullets) unless the user asks for more detail. Format cleanly in markdown.',
    '',
    'SENTRIX platform guidance (use only when relevant to the user\'s question):',
    '- New Scan: runs a safe passive assessment (TLS/HTTPS, security headers, cookies, exposed metadata) on authorized HTTP/HTTPS targets.',
    '- Scan Results: filter findings by asset/severity, inspect evidence in View Details, mark findings resolved, or export CSV.',
    '- Reports: shows overall Security Score, 7-day trends, and printable PDF export.',
    '',
    'Live user security context (use only when the user asks about their account, scans, score, or findings):',
    `- Security Score: ${snap.securityScore}/100`,
    `- Open findings: ${snap.totalOpen} (Critical: ${snap.counts.Critical}, High: ${snap.counts.High}, Medium: ${snap.counts.Medium}, Low: ${snap.counts.Low})`,
    `- Resolved findings: ${snap.resolved} / ${snap.totalAll}`,
    `- Recent scans:\n${scansList}`,
    `- Top open issues:\n${topIssues}`,
  ].join('\n');
}

function mapUpstreamError(providerName, status, errText) {
  if (status === 429) {
    return { status: 429, error: `${providerName} rate limit or quota reached. Please wait a moment and try again.` };
  }
  if (status === 401 || status === 403) {
    return { status: 502, error: `${providerName} API key was rejected. Please check your server .env configuration.` };
  }
  if (status === 404) {
    return { status: 502, error: `${providerName} model was not found. Please check the configured model name in .env.` };
  }
  const detail = errText ? ` (${errText.slice(0, 120)})` : '';
  return { status: 502, error: `${providerName} returned an unexpected error (${status})${detail}.` };
}

async function callGemini(message, history, snap) {
  if (!GEMINI_API_KEY) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), LLM_TIMEOUT_MS);
  try {
    const contents = [
      ...history.map((h) => ({
        role: h.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: h.content }],
      })),
      { role: 'user', parts: [{ text: message }] },
    ];
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': GEMINI_API_KEY,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: buildSystemPrompt(snap) }] },
        contents,
        generationConfig: { temperature: 0.7, maxOutputTokens: 1200 },
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => null);
      const errMsg = errBody?.error?.message || '';
      return { error: mapUpstreamError('Gemini', res.status, errMsg) };
    }
    const data = await res.json();
    const reply = data?.candidates?.[0]?.content?.parts
      ?.filter((p) => !p.thought)
      .map((p) => p.text || '')
      .join('')
      .trim();
    if (!reply) {
      return { error: { status: 502, error: 'Gemini returned an empty response. Please rephrase your question and try again.' } };
    }
    return { reply, suggestions: DEFAULT_SUGGESTIONS, provider: 'gemini' };
  } catch (err) {
    if (err?.name === 'AbortError') {
      return { error: { status: 504, error: 'Gemini took too long to respond. Please try again.' } };
    }
    return { error: { status: 502, error: 'Could not reach the Gemini API from the server.' } };
  } finally {
    clearTimeout(timer);
  }
}

async function callOpenAI(message, history, snap) {
  if (!OPENAI_API_KEY) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), LLM_TIMEOUT_MS);
  try {
    const messages = [
      { role: 'system', content: buildSystemPrompt(snap) },
      ...history,
      { role: 'user', content: message },
    ];
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model: OPENAI_MODEL,
        messages,
        temperature: 0.7,
        max_tokens: 1200,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => null);
      const errMsg = errBody?.error?.message || '';
      return { error: mapUpstreamError('OpenAI', res.status, errMsg) };
    }
    const data = await res.json();
    const reply = data?.choices?.[0]?.message?.content?.trim();
    if (!reply) {
      return { error: { status: 502, error: 'OpenAI returned an empty response. Please rephrase your question and try again.' } };
    }
    return { reply, suggestions: DEFAULT_SUGGESTIONS, provider: 'openai' };
  } catch (err) {
    if (err?.name === 'AbortError') {
      return { error: { status: 504, error: 'OpenAI took too long to respond. Please try again.' } };
    }
    return { error: { status: 502, error: 'Could not reach the OpenAI API from the server.' } };
  } finally {
    clearTimeout(timer);
  }
}

// POST /api/chat
router.post('/', requireAuth, enforceChatQuota, async (req, res) => {
  const message = String(req.body?.message || '').trim();
  if (!message) {
    return res.status(400).json({ error: 'Please enter a question.' });
  }
  if (message.length > 800) {
    return res.status(400).json({ error: 'Message is too long (max 800 characters).' });
  }

  const history = sanitizeHistory(req.body?.history);
  const snap = getUserSecuritySnapshot(req.user.id);

  let fallbackFrom = null;
  let result = await callGemini(message, history, snap);
  if (result?.error) {
    fallbackFrom = 'gemini';
    console.warn(`[SENTRIX Chat] Gemini failed (${result.error.status}): ${result.error.error}`);
  }
  if (!result || result.error) {
    const openAiResult = await callOpenAI(message, history, snap);
    if (openAiResult?.error) {
      fallbackFrom = fallbackFrom ? `${fallbackFrom},openai` : 'openai';
      console.warn(`[SENTRIX Chat] OpenAI failed (${openAiResult.error.status}): ${openAiResult.error.error}`);
    } else if (openAiResult) {
      result = openAiResult;
    }
  }

  if (!result || result.error) {
    const builtIn = buildReply(message, snap, history);
    result = { ...builtIn, provider: 'built-in', fallback: Boolean(fallbackFrom) };
  }

  return res.json({
    reply: result.reply,
    suggestions: result.suggestions,
    provider: result.provider,
    fallback: Boolean(result.fallback),
    aiConfigured: Boolean(GEMINI_API_KEY || OPENAI_API_KEY),
    context: {
      securityScore: snap.securityScore,
      openFindings: snap.totalOpen,
      resolvedFindings: snap.resolved,
      lastDomain: snap.lastScan ? snap.lastScan.domain : null,
    },
    timestamp: new Date().toISOString(),
  });
});

module.exports = router;
