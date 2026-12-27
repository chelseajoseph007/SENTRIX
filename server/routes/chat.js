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
    SELECT name, severity, asset, endpoint, cve, remediation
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

  const lastScan = db.prepare(`
    SELECT domain, scan_type, risk_score, status, completed_at, created_at
    FROM scans
    WHERE user_id = ?
    ORDER BY datetime(created_at) DESC
    LIMIT 1
  `).get(userId);

  return {
    securityScore,
    counts,
    totalAll,
    totalOpen,
    resolved,
    topOpen: openRows.slice(0, 4),
    lastScan: lastScan || null,
  };
}

const DEFAULT_SUGGESTIONS = [
  'What is SQL Injection?',
  'Explain my scan results',
  'How can I fix vulnerabilities?',
  'How do I improve security?',
];

function buildReply(rawMessage, snap) {
  const q = rawMessage.toLowerCase();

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

  if (q.includes('new scan') || q.includes('how to scan') || q.includes('run a scan') || q.includes('report') || q.includes('export')) {
    return {
      reply: [
        'Quick SENTRIX guide:',
        '- **New Scan**: Enter an authorized HTTP/HTTPS URL, choose Quick / Standard / Deep / Custom, confirm permission, and click **Start Scan**.',
        '- **Scan Results**: Filter by asset or severity, inspect evidence in **View Details**, mark issues resolved, or export **CSV**.',
        '- **Reports**: Review overall score, 7-day trends, remediation progress, and download a printable **PDF**.',
      ].join('\n'),
      suggestions: ['Explain my scan results', 'How can I fix vulnerabilities?'],
    };
  }

  // Friendly fallback with live context
  return {
    reply: [
      `I can help with vulnerability explanations, remediation steps, and live summaries of your **${snap.totalOpen}** open finding(s) (score: **${snap.securityScore}/100**).`,
      '',
      'Try asking about **SQL Injection**, **XSS**, **CSRF**, **SSRF**, **TLS/HTTPS**, **security headers**, **cookies**, **open ports**, or click one of the prompts below.',
    ].join('\n'),
    suggestions: DEFAULT_SUGGESTIONS,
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
  const topIssues = snap.topOpen.length
    ? snap.topOpen.map((f) => `- ${f.name} (${f.severity}) on ${f.asset}: ${f.remediation}`).join('\n')
    : 'None';
  const lastScanText = snap.lastScan
    ? `${snap.lastScan.domain} (${snap.lastScan.scan_type}, risk ${snap.lastScan.risk_score}/100)`
    : 'No scans yet';

  return [
    'You are the SENTRIX AI Assistant, a concise, defensive cybersecurity advisor inside the SENTRIX Vulnerability Assessment Platform.',
    'Only provide defensive guidance, vulnerability explanations, and remediation steps. Never provide exploit payloads or attack instructions.',
    'Keep answers practical, formatted in clean markdown (short paragraphs or bullet lists).',
    '',
    'Live user security context:',
    `- Security Score: ${snap.securityScore}/100`,
    `- Open findings: ${snap.totalOpen} (Critical: ${snap.counts.Critical}, High: ${snap.counts.High}, Medium: ${snap.counts.Medium}, Low: ${snap.counts.Low})`,
    `- Resolved findings: ${snap.resolved} / ${snap.totalAll}`,
    `- Latest scan: ${lastScanText}`,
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
        generationConfig: { temperature: 0.4, maxOutputTokens: 800 },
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
        temperature: 0.4,
        max_tokens: 800,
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

  let result = await callGemini(message, history, snap);
  if (result?.error && OPENAI_API_KEY) {
    // If Gemini fails and OpenAI is also configured, try OpenAI before returning an error
    const fallbackOpenAi = await callOpenAI(message, history, snap);
    if (fallbackOpenAi && !fallbackOpenAi.error) {
      result = fallbackOpenAi;
    }
  } else if (!result) {
    result = await callOpenAI(message, history, snap);
  }

  if (result?.error) {
    return res.status(result.error.status).json({ error: result.error.error });
  }

  if (!result) {
    const builtIn = buildReply(message, snap);
    result = { ...builtIn, provider: 'built-in' };
  }

  return res.json({
    reply: result.reply,
    suggestions: result.suggestions,
    provider: result.provider,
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
