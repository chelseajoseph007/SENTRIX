const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { isBlockedIp, normalizeTargetUrl } = require('../config');

const REQUEST_TIMEOUT_MS = 6500;
const PORT_TIMEOUT_MS = 1600;
const MAX_REDIRECTS = 3;

function makePinnedLookup(ip) {
  const family = net.isIPv6(ip) ? 6 : 4;
  return (_hostname, opts, cb) => {
    if (typeof opts === 'function') {
      return opts(null, ip, family);
    }
    if (opts && opts.all) {
      return cb(null, [{ address: ip, family }]);
    }
    return cb(null, ip, family);
  };
}

async function resolvePublicIps(hostname) {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  const ips = records.map((r) => r.address);
  if (!ips.length) {
    throw new Error('Domain did not resolve to any IP address.');
  }
  const blocked = ips.find((ip) => isBlockedIp(ip));
  if (blocked) {
    throw new Error(`Target resolves to a restricted/private IP (${blocked}) and was blocked for safety.`);
  }
  return ips;
}

/**
 * Performs a safe single-hop GET/HEAD request pinned to a pre-validated public IP
 * to prevent DNS rebinding SSRF.
 */
function singleSafeHttpFetch(targetUrl, pinnedIp, method = 'GET') {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method,
        timeout: REQUEST_TIMEOUT_MS,
        lookup: pinnedIp ? makePinnedLookup(pinnedIp) : undefined,
        servername: parsed.protocol === 'https:' ? parsed.hostname : undefined,
        headers: {
          Host: parsed.host,
          'User-Agent': 'SENTRIX-Passive-Scanner/1.0 (+authorized-assessment)',
          Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.8',
        },
        rejectUnauthorized: false, // Allows inspecting expired/self-signed certs safely
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          if (body.length < 65536) body += chunk;
        });
        res.on('end', () => {
          resolve({
            url: targetUrl,
            statusCode: res.statusCode || 0,
            headers: res.headers || {},
            body,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('HTTP request timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

/**
 * Follows up to MAX_REDIRECTS public redirects safely, re-validating URL and DNS IP
 * at every hop to block redirect-based SSRF and DNS rebinding.
 */
async function safeHttpFetch(targetUrl, pinnedIp, method = 'GET', followRedirects = true) {
  let currentUrl = targetUrl;
  let currentIp = pinnedIp;
  let hops = 0;

  while (true) {
    if (!currentIp) {
      const hopTarget = normalizeTargetUrl(currentUrl);
      const hopIps = await resolvePublicIps(hopTarget.hostname);
      currentUrl = hopTarget.url;
      currentIp = hopIps[0];
    }
    const res = await singleSafeHttpFetch(currentUrl, currentIp, method);
    const location = res.headers && res.headers.location;
    const isRedirect = [301, 302, 303, 307, 308].includes(res.statusCode);
    if (!followRedirects || !isRedirect || !location || hops >= MAX_REDIRECTS) {
      res.redirects = hops;
      return res;
    }

    const nextRaw = new URL(location, currentUrl).toString();
    const nextTarget = normalizeTargetUrl(nextRaw);
    const nextIps = await resolvePublicIps(nextTarget.hostname);
    currentUrl = nextTarget.url;
    currentIp = nextIps[0];
    hops += 1;
  }
}

function inspectTls(hostname, port = 443, pinnedIp = null) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        lookup: pinnedIp ? makePinnedLookup(pinnedIp) : undefined,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: REQUEST_TIMEOUT_MS,
      },
      () => {
        try {
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          socket.end();
          resolve({
            ok: true,
            protocol,
            cipher: cipher ? cipher.name : null,
            authorized,
            authError,
            subject: cert && cert.subject ? cert.subject.CN : null,
            validTo: cert && cert.valid_to ? cert.valid_to : null,
            daysRemaining: cert && cert.valid_to
              ? Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86400000)
              : null,
          });
        } catch (err) {
          socket.destroy();
          resolve({ ok: false, error: err.message });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ ok: false, error: 'TLS inspection timed out' });
    });
    socket.on('error', (err) => {
      resolve({ ok: false, error: err.message });
    });
  });
}

function checkTcpPort(ip, port) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (open) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(PORT_TIMEOUT_MS);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, ip);
  });
}

function calculateRiskScore(findings) {
  const weights = { Critical: 22, High: 12, Medium: 6, Low: 2 };
  const penalty = findings.reduce((sum, f) => sum + (weights[f.severity] || 2), 0);
  return Math.max(12, Math.min(100, 100 - penalty));
}

/**
 * Runs a safe, passive, non-destructive vulnerability assessment against a target.
 * Blocks all loopback/private/metadata IPs via DNS lookup check.
 */
async function runPassiveScan(target, scanType = 'standard', modules = null, onProgress = () => {}) {
  const findings = [];
  const hostname = target.hostname;
  const activeModules = Array.isArray(modules) && modules.length
    ? new Set(modules.map((m) => String(m).toLowerCase()))
    : null;

  const shouldCheck = (modName) => {
    if (!activeModules) return true;
    return activeModules.has(modName.toLowerCase());
  };

  // Stage 1: DNS Resolution + SSRF Protection
  onProgress(15, 'Resolving DNS & validating target scope...');
  let resolvedIps = [];
  try {
    resolvedIps = await resolvePublicIps(hostname);
  } catch (err) {
    throw new Error(err.message || `Could not resolve DNS for ${hostname}.`);
  }
  const pinnedIp = resolvedIps[0];

  // Stage 2: TLS / HTTPS Check
  onProgress(35, 'Inspecting HTTPS & TLS certificate configuration...');
  if (target.protocol === 'http:' && shouldCheck('ssl/tls')) {
    findings.push({
      name: 'Unencrypted HTTP Target',
      category: 'Other',
      severity: 'High',
      asset: hostname,
      description: 'Site accessed over plaintext HTTP.',
      endpoint: target.url,
      cve: 'CWE-319',
      cvss: '7.4',
      details: `The requested URL (${target.url}) uses unencrypted HTTP, exposing traffic to interception and tampering.`,
      poc: `Target protocol: http://\nResolved IP: ${pinnedIp}`,
      remediation: 'Redirect all HTTP traffic to HTTPS (301) and enable HSTS.',
    });
  } else if (target.protocol === 'https:' && shouldCheck('ssl/tls')) {
    const tlsInfo = await inspectTls(hostname, target.port, pinnedIp);
    if (!tlsInfo.ok) {
      findings.push({
        name: 'TLS Inspection Issue',
        category: 'Other',
        severity: 'Medium',
        asset: hostname,
        description: 'Could not complete TLS handshake.',
        endpoint: `tls://${hostname}:${target.port}`,
        cve: 'CWE-295',
        cvss: '5.3',
        details: `TLS inspection reported: ${tlsInfo.error}.`,
        poc: `openssl s_client -connect ${hostname}:${target.port}`,
        remediation: 'Ensure the server presents a valid TLS 1.2/1.3 certificate chain.',
      });
    } else {
      if (!tlsInfo.authorized) {
        findings.push({
          name: 'Untrusted TLS Certificate',
          category: 'Other',
          severity: 'High',
          asset: hostname,
          description: `Certificate validation failed (${tlsInfo.authError || 'untrusted'}).`,
          endpoint: `tls://${hostname}:${target.port}`,
          cve: 'CWE-295',
          cvss: '7.5',
          details: `The TLS certificate presented by ${hostname} failed standard trust verification.`,
          poc: `Subject CN: ${tlsInfo.subject || 'N/A'}\nError: ${tlsInfo.authError || 'Untrusted'}`,
          remediation: 'Install a valid certificate issued by a trusted Certificate Authority including intermediate chain certs.',
        });
      }
      if (tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1') {
        findings.push({
          name: `Outdated ${tlsInfo.protocol}`,
          category: 'Other',
          severity: 'Medium',
          asset: hostname,
          description: 'Legacy TLS protocol negotiated.',
          endpoint: `tls://${hostname}:${target.port}`,
          cve: 'CWE-326',
          cvss: '5.4',
          details: `The server negotiated deprecated protocol ${tlsInfo.protocol} instead of TLS 1.2 or TLS 1.3.`,
          poc: `Protocol: ${tlsInfo.protocol}\nCipher: ${tlsInfo.cipher || 'unknown'}`,
          remediation: 'Disable TLS 1.0 and TLS 1.1 and enforce TLS 1.2+ with modern AEAD ciphers.',
        });
      }
      if (typeof tlsInfo.daysRemaining === 'number' && tlsInfo.daysRemaining < 21) {
        findings.push({
          name: tlsInfo.daysRemaining < 0 ? 'Expired TLS Certificate' : 'Expiring TLS Certificate',
          category: 'Other',
          severity: tlsInfo.daysRemaining < 0 ? 'Critical' : 'Medium',
          asset: hostname,
          description: tlsInfo.daysRemaining < 0
            ? `Certificate expired ${Math.abs(tlsInfo.daysRemaining)}d ago.`
            : `Certificate expires in ${tlsInfo.daysRemaining}d.`,
          endpoint: `tls://${hostname}:${target.port}`,
          cve: 'CWE-298',
          cvss: tlsInfo.daysRemaining < 0 ? '9.0' : '4.8',
          details: `TLS certificate valid_to date is ${tlsInfo.validTo}.`,
          poc: `valid_to: ${tlsInfo.validTo} (${tlsInfo.daysRemaining} days remaining)`,
          remediation: 'Renew the TLS certificate and configure automated certificate renewal (e.g. ACME).',
        });
      }
    }
  }

  // Stage 3: Passive HTTP Security Headers, Cookies, Banner, CORS, XSS/CSRF/SQLi Indicators
  const needsHttp =
    shouldCheck('security headers') ||
    shouldCheck('xss') ||
    shouldCheck('csrf') ||
    shouldCheck('sql injection');

  if (needsHttp) {
    onProgress(60, 'Auditing HTTP security headers & cookie flags...');
    try {
      const res = await safeHttpFetch(target.url, pinnedIp, 'GET', true);
      const h = res.headers;
      const effectiveUrl = res.url || target.url;
      const isHttpsResponse = effectiveUrl.startsWith('https://');
      const csp = String(h['content-security-policy'] || '');
      const contentType = String(h['content-type'] || '').toLowerCase();
      const bodyStr = String(res.body || '');

      if (shouldCheck('security headers')) {
        if (!csp) {
          findings.push({
            name: 'Missing CSP Header',
            category: 'XSS',
            severity: 'Medium',
            asset: hostname,
            description: 'Content-Security-Policy missing.',
            endpoint: effectiveUrl,
            cve: 'CWE-693',
            cvss: '5.0',
            details: 'No Content-Security-Policy header was returned, increasing exposure to cross-site scripting (XSS) and data injection.',
            poc: `GET ${effectiveUrl} -> HTTP ${res.statusCode}\nHeader missing: Content-Security-Policy`,
            remediation: "Set a strict CSP header such as: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'.",
          });
        }

        if (isHttpsResponse && !h['strict-transport-security']) {
          findings.push({
            name: 'Missing HSTS Header',
            category: 'Other',
            severity: 'Medium',
            asset: hostname,
            description: 'Strict-Transport-Security not set.',
            endpoint: effectiveUrl,
            cve: 'CWE-319',
            cvss: '5.3',
            details: 'Without HSTS, browsers may attempt an initial insecure HTTP connection vulnerable to downgrade attacks.',
            poc: `GET ${effectiveUrl} -> HTTP ${res.statusCode}\nHeader missing: Strict-Transport-Security`,
            remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.',
          });
        }

        if (!h['x-frame-options'] && !csp.toLowerCase().includes('frame-ancestors')) {
          findings.push({
            name: 'Clickjacking',
            category: 'Other',
            severity: 'Medium',
            asset: hostname,
            description: 'Missing X-Frame-Options header.',
            endpoint: effectiveUrl,
            cve: 'CWE-1021',
            cvss: '4.7',
            details: 'No X-Frame-Options or CSP frame-ancestors directive was detected, allowing third-party iframe embedding.',
            poc: `GET ${effectiveUrl} -> HTTP ${res.statusCode}\nHeader missing: X-Frame-Options`,
            remediation: "Send X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
          });
        }

        if ((h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
          findings.push({
            name: 'Missing X-Content-Type-Options',
            category: 'Other',
            severity: 'Low',
            asset: hostname,
            description: 'MIME sniffing protection absent.',
            endpoint: effectiveUrl,
            cve: 'CWE-16',
            cvss: '3.1',
            details: 'Responses lack X-Content-Type-Options: nosniff.',
            poc: `Header value: ${h['x-content-type-options'] || '(missing)'}`,
            remediation: 'Add the response header X-Content-Type-Options: nosniff.',
          });
        }

        if (!h['referrer-policy']) {
          findings.push({
            name: 'Missing Referrer-Policy',
            category: 'Other',
            severity: 'Low',
            asset: hostname,
            description: 'Referrer-Policy header missing.',
            endpoint: effectiveUrl,
            cve: 'CWE-200',
            cvss: '2.9',
            details: 'No Referrer-Policy header is configured, which may leak full paths to third-party origins.',
            poc: 'Header missing: Referrer-Policy',
            remediation: 'Add Referrer-Policy: strict-origin-when-cross-origin.',
          });
        }

        if (h.server || h['x-powered-by']) {
          const bannerParts = [];
          if (h.server) bannerParts.push(`Server: ${h.server}`);
          if (h['x-powered-by']) bannerParts.push(`X-Powered-By: ${h['x-powered-by']}`);
          findings.push({
            name: 'Server Banner Leak',
            category: 'Other',
            severity: 'Low',
            asset: hostname,
            description: 'Backend technology header exposed.',
            endpoint: effectiveUrl,
            cve: 'CWE-200',
            cvss: '3.1',
            details: 'Response headers disclose server software or runtime information that assists attacker fingerprinting.',
            poc: bannerParts.join('\n'),
            remediation: 'Suppress or generalize Server and X-Powered-By headers in your web server or proxy config.',
          });
        }

        if (h['access-control-allow-origin'] === '*') {
          findings.push({
            name: 'Permissive CORS Policy',
            category: 'Other',
            severity: 'Medium',
            asset: hostname,
            description: 'Wildcard Access-Control-Allow-Origin.',
            endpoint: effectiveUrl,
            cve: 'CWE-942',
            cvss: '5.3',
            details: 'The server returns Access-Control-Allow-Origin: *, allowing any origin to read non-credentialed responses.',
            poc: 'Access-Control-Allow-Origin: *',
            remediation: 'Restrict CORS allowed origins to trusted domains instead of using wildcard (*).',
          });
        }

        // Cookie flags check
        const rawCookies = Array.isArray(h['set-cookie']) ? h['set-cookie'] : h['set-cookie'] ? [h['set-cookie']] : [];
        for (const cookieStr of rawCookies.slice(0, 5)) {
          const lower = cookieStr.toLowerCase();
          const missing = [];
          if (isHttpsResponse && !lower.includes('secure')) missing.push('Secure');
          if (!lower.includes('httponly')) missing.push('HttpOnly');
          if (!lower.includes('samesite')) missing.push('SameSite');
          if (missing.length) {
            const cookieName = cookieStr.split('=')[0] || 'cookie';
            findings.push({
              name: 'Cookie Flag Missing',
              category: 'Other',
              severity: missing.includes('Secure') || missing.includes('HttpOnly') ? 'Medium' : 'Low',
              asset: hostname,
              description: `${cookieName} lacks ${missing.join(', ')}.`,
              endpoint: `Set-Cookie: ${cookieName}`,
              cve: 'CWE-614',
              cvss: '4.0',
              details: `Cookie "${cookieName}" was returned without recommended security flags: ${missing.join(', ')}.`,
              poc: `Set-Cookie: ${cookieStr.slice(0, 120)}`,
              remediation: 'Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on all session cookies.',
            });
            break; // Avoid spamming multiple duplicate cookie rows
          }
        }

        // Passive check for security.txt (deep/standard)
        if (scanType !== 'quick') {
          try {
            const secTxtUrl = `${new URL(effectiveUrl).origin}/.well-known/security.txt`;
            const secTxt = await safeHttpFetch(secTxtUrl, new URL(effectiveUrl).hostname === hostname ? pinnedIp : null, 'GET', false);
            if (secTxt.statusCode >= 400) {
              findings.push({
                name: 'Missing security.txt',
                category: 'Other',
                severity: 'Low',
                asset: hostname,
                description: 'No vulnerability disclosure policy file.',
                endpoint: secTxtUrl,
                cve: 'CWE-1059',
                cvss: '2.0',
                details: 'No /.well-known/security.txt file was found to guide responsible security researchers.',
                poc: `GET ${secTxtUrl} -> HTTP ${secTxt.statusCode}`,
                remediation: 'Publish a /.well-known/security.txt file with Contact and Expires fields per RFC 9116.',
              });
            }
          } catch {
            // Non-fatal optional passive check
          }
        }
      }

      // Passive XSS hardening indicator
      if (shouldCheck('xss') && csp) {
        const scriptDirective = csp
          .split(';')
          .map((d) => d.trim().toLowerCase())
          .find((d) => d.startsWith('script-src') || d.startsWith('default-src')) || '';
        const hasUnsafe = scriptDirective.includes("'unsafe-inline'") || scriptDirective.includes("'unsafe-eval'");
        const hasNonceOrHash = /'nonce-|'sha(256|384|512)-/.test(scriptDirective);
        if (hasUnsafe && !hasNonceOrHash) {
          findings.push({
            name: 'Weak CSP Script Policy',
            category: 'XSS',
            severity: 'Medium',
            asset: hostname,
            description: 'CSP allows unsafe inline/eval scripts.',
            endpoint: effectiveUrl,
            cve: 'CWE-79',
            cvss: '5.4',
            details: 'The Content-Security-Policy directive allows unsafe-inline or unsafe-eval without nonces or hashes, weakening XSS protection.',
            poc: `Content-Security-Policy: ${scriptDirective.slice(0, 140)}`,
            remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from script-src and migrate to nonces or strict SRI hashes.",
          });
        }
      }

      // Passive CSRF hardening indicator (only when HTML forms or cookies are observed)
      if (shouldCheck('csrf')) {
        const rawCookies = Array.isArray(h['set-cookie']) ? h['set-cookie'] : h['set-cookie'] ? [h['set-cookie']] : [];
        const cookieNoSameSite = rawCookies.find((c) => !c.toLowerCase().includes('samesite'));
        if (cookieNoSameSite && !shouldCheck('security headers')) {
          const cookieName = cookieNoSameSite.split('=')[0] || 'cookie';
          findings.push({
            name: 'CSRF Protection Missing',
            category: 'Other',
            severity: 'Medium',
            asset: hostname,
            description: `Cookie ${cookieName} lacks SameSite.`,
            endpoint: `Set-Cookie: ${cookieName}`,
            cve: 'CWE-352',
            cvss: '5.4',
            details: `Cookie "${cookieName}" does not define a SameSite attribute, increasing cross-site request forgery exposure.`,
            poc: `Set-Cookie: ${cookieNoSameSite.slice(0, 120)}`,
            remediation: 'Set SameSite=Lax or SameSite=Strict on session cookies and validate anti-CSRF tokens on state-changing requests.',
          });
        }
        if (contentType.includes('text/html')) {
          const postForms = bodyStr.match(/<form\b[^>]*method\s*=\s*["']?post["']?[^>]*>[\s\S]*?<\/form>/gi) || [];
          const unprotectedForm = postForms.find((formHtml) => !/(csrf|xsrf|_token|authenticity_token)/i.test(formHtml));
          if (unprotectedForm) {
            findings.push({
              name: 'CSRF Token Indicator Missing',
              category: 'Other',
              severity: 'Medium',
              asset: hostname,
              description: 'POST form lacks visible anti-CSRF field.',
              endpoint: effectiveUrl,
              cve: 'CWE-352',
              cvss: '5.8',
              details: 'Passive HTML inspection found a POST form without an apparent anti-CSRF hidden token field. Confirm server-side CSRF protection manually.',
              poc: unprotectedForm.slice(0, 160).replace(/\s+/g, ' '),
              remediation: 'Include cryptographically random per-session CSRF tokens on state-changing forms and enforce SameSite cookies.',
            });
          }
        }
      }

      // Passive SQL error disclosure indicator (non-intrusive, zero payloads)
      if (shouldCheck('sql injection') && bodyStr) {
        const sqlErrorPatterns = [
          /SQL syntax.*MySQL/i,
          /Warning.*mysqli?_/i,
          /PostgreSQL.*ERROR/i,
          /SQLite3?::/i,
          /SQLITE_ERROR/i,
          /ORA-\d{5}/,
          /Unclosed quotation mark after the character string/i,
        ];
        const matched = sqlErrorPatterns.find((rx) => rx.test(bodyStr));
        if (matched) {
          const hit = bodyStr.match(matched);
          findings.push({
            name: 'Database Error Disclosure',
            category: 'SQL Injection',
            severity: 'High',
            asset: hostname,
            description: 'Database error signature exposed in HTML.',
            endpoint: effectiveUrl,
            cve: 'CWE-209',
            cvss: '7.2',
            details: 'The HTTP response body contains text matching a raw database error message, which may aid SQL injection reconnaissance.',
            poc: `Matched indicator: ${hit ? hit[0].slice(0, 100) : 'DB error signature'}`,
            remediation: 'Disable verbose database error output in production, log errors server-side, and use parameterized queries.',
          });
        }
      }
    } catch (err) {
      findings.push({
        name: 'HTTP Reachability Notice',
        category: 'Other',
        severity: 'Low',
        asset: hostname,
        description: 'Target did not answer passive HTTP probe.',
        endpoint: target.url,
        cve: 'CWE-0',
        cvss: '2.0',
        details: `Passive HTTP request could not complete: ${err.message}.`,
        poc: `Target: ${target.url}\nResolved IP: ${pinnedIp}`,
        remediation: 'Confirm the target URL is publicly reachable and accepts standard HTTPS/HTTP requests.',
      });
    }
  }

  // Stage 4: Bounded Non-Intrusive Port Reachability Check
  if (shouldCheck('open ports') && scanType !== 'quick') {
    onProgress(82, 'Checking common public web port exposure...');
    const portsToCheck = scanType === 'deep' ? [80, 443, 8080, 8443] : [8080, 8443];
    const targetIp = resolvedIps[0];
    for (const port of portsToCheck) {
      if (port === 80 || port === 443) continue; // Expected standard web ports
      const open = await checkTcpPort(targetIp, port);
      if (open) {
        findings.push({
          name: 'Open Port',
          category: 'Open Ports',
          severity: 'Medium',
          asset: hostname,
          description: `Port ${port} exposed.`,
          endpoint: `tcp://${hostname}:${port}`,
          cve: 'CWE-200',
          cvss: '5.3',
          details: `Alternate web service port ${port} accepted a TCP connection on ${targetIp}.`,
          poc: `TCP connect ${targetIp}:${port} -> OPEN`,
          remediation: `Restrict port ${port} using firewall or security group rules if not intentionally public.`,
        });
      }
    }
  }

  onProgress(95, 'Calculating risk score & persisting findings...');
  const riskScore = calculateRiskScore(findings);

  return {
    resolvedIps,
    riskScore,
    findings,
  };
}

module.exports = {
  runPassiveScan,
  calculateRiskScore,
};
