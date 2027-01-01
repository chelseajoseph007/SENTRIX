/* ==========================================================
   SENTRIX Frontend REST API Client
   Connects the existing UI to the Express + SQLite backend
   ========================================================== */
(function () {
  const TOKEN_KEY = 'sentrix_jwt_token';
  const ACTIVE_EMAIL_KEY = 'sentrix_active_email';
  const VAULT_PREFIX = 'sentrix_vault_v1:';
  const AVATAR_PREFIX = 'sentrix_avatar_v1:';

  function readAvatarBackup(email) {
    const norm = normalizeEmail(email);
    if (!norm) return null;
    try {
      const val = localStorage.getItem(AVATAR_PREFIX + norm);
      return val && val.startsWith('data:image/') ? val : null;
    } catch {
      return null;
    }
  }

  function writeAvatarBackup(email, dataUrl) {
    const norm = normalizeEmail(email);
    if (!norm) return;
    try {
      if (dataUrl && typeof dataUrl === 'string' && dataUrl.startsWith('data:image/')) {
        localStorage.setItem(AVATAR_PREFIX + norm, dataUrl);
      } else if (dataUrl === null) {
        localStorage.removeItem(AVATAR_PREFIX + norm);
      }
    } catch {
      // ignore storage quota errors
    }
  }

  function normalizeEmail(email) {
    return String(email || '').trim().toLowerCase();
  }

  function getToken() {
    try {
      return localStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  }

  function setToken(token) {
    try {
      if (token) localStorage.setItem(TOKEN_KEY, token);
      else localStorage.removeItem(TOKEN_KEY);
    } catch {
      // ignore storage errors
    }
  }

  function getActiveEmail() {
    try {
      return normalizeEmail(localStorage.getItem(ACTIVE_EMAIL_KEY));
    } catch {
      return '';
    }
  }

  function setActiveEmail(email) {
    try {
      const norm = normalizeEmail(email);
      if (norm) localStorage.setItem(ACTIVE_EMAIL_KEY, norm);
      else localStorage.removeItem(ACTIVE_EMAIL_KEY);
    } catch {
      // ignore storage errors
    }
  }

  function readVault(email) {
    const norm = normalizeEmail(email);
    if (!norm) return null;
    try {
      const raw = localStorage.getItem(VAULT_PREFIX + norm);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }

  function writeVault(email, vault) {
    const norm = normalizeEmail(email);
    if (!norm || !vault) return;
    try {
      localStorage.setItem(VAULT_PREFIX + norm, JSON.stringify(vault));
    } catch {
      // If localStorage quota is tight (e.g. large avatar), retry without avatarDataUrl
      try {
        const slim = {
          ...vault,
          user: vault.user ? { ...vault.user, avatarDataUrl: null } : vault.user,
        };
        localStorage.setItem(VAULT_PREFIX + norm, JSON.stringify(slim));
      } catch {
        // ignore storage quota errors
      }
    }
  }

  function randomSalt() {
    if (window.crypto && window.crypto.getRandomValues) {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    }
    return Math.random().toString(36).slice(2) + Date.now().toString(36);
  }

  async function hashPassword(password, salt) {
    const input = `${salt}:${password}`;
    if (window.crypto && window.crypto.subtle && window.TextEncoder) {
      const data = new TextEncoder().encode(input);
      const digest = await window.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
    }
    // Fallback FNV-1a-like hash if crypto.subtle is unavailable
    let h = 2166136261;
    for (let i = 0; i < input.length; i++) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16);
  }

  async function savePasswordVerifier(email, password) {
    const norm = normalizeEmail(email);
    if (!norm || !password) return;
    const salt = randomSalt();
    const verifier = await hashPassword(password, salt);
    const existing = readVault(norm) || { version: 1, email: norm };
    writeVault(norm, {
      ...existing,
      version: 1,
      email: norm,
      passwordSalt: salt,
      passwordVerifier: verifier,
      updatedAt: new Date().toISOString(),
    });
  }

  async function verifyPasswordWithVault(vault, password) {
    if (!vault || !vault.passwordSalt || !vault.passwordVerifier || !password) return false;
    const candidate = await hashPassword(password, vault.passwordSalt);
    return candidate === vault.passwordVerifier;
  }

  let syncPromise = null;
  async function syncSnapshotToVault(emailOverride) {
    if (!getToken()) return null;
    if (syncPromise) return syncPromise;
    syncPromise = (async () => {
      try {
        const res = await request('/api/auth/snapshot');
        const snap = res && res.snapshot;
        if (!snap || !snap.user || !snap.user.email) return null;
        const norm = normalizeEmail(emailOverride || snap.user.email);
        const existing = readVault(norm) || {};
        writeVault(norm, {
          version: 1,
          email: norm,
          passwordSalt: existing.passwordSalt || null,
          passwordVerifier: existing.passwordVerifier || null,
          user: snap.user,
          scans: Array.isArray(snap.scans) ? snap.scans : [],
          findings: Array.isArray(snap.findings) ? snap.findings : [],
          notifications: Array.isArray(snap.notifications) ? snap.notifications : [],
          updatedAt: new Date().toISOString(),
        });
        setActiveEmail(norm);
        return snap;
      } catch {
        return null;
      } finally {
        syncPromise = null;
      }
    })();
    return syncPromise;
  }

  async function request(path, options = {}) {
    const token = getToken();
    const headers = Object.assign(
      { 'Content-Type': 'application/json' },
      options.headers || {}
    );
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    const res = await fetch(path, {
      credentials: 'include',
      ...options,
      headers,
    });

    const isJson = (res.headers.get('content-type') || '').includes('application/json');
    const data = isJson ? await res.json() : await res.text();

    if (!res.ok) {
      const msg = (data && data.error) || `Request failed (${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  let hydratedThisLoad = false;

  const SentrixApi = {
    getToken,
    setToken,
    syncSnapshot: syncSnapshotToVault,
    health: () => request('/api/health'),
    auth: {
      me: async () => {
        try {
          const res = await request('/api/auth/me');
          const email = normalizeEmail(res?.user?.email || getActiveEmail());
          if (email) {
            setActiveEmail(email);
            const vault = readVault(email);
            if (!hydratedThisLoad && vault && vault.user) {
              hydratedThisLoad = true;
              try {
                const hydrated = await request('/api/auth/hydrate', {
                  method: 'POST',
                  body: JSON.stringify({ snapshot: vault }),
                });
                if (hydrated && hydrated.user) {
                  res.user = hydrated.user;
                }
              } catch {
                // ignore hydrate error
              }
            }
            syncSnapshotToVault(email);
          }
          return res;
        } catch (err) {
          if (err && err.status === 401 && getToken()) {
            const activeEmail = getActiveEmail();
            const vault = activeEmail ? readVault(activeEmail) : null;
            if (vault && vault.user) {
              const restored = await request('/api/auth/restore-session', {
                method: 'POST',
                body: JSON.stringify({ snapshot: vault }),
              });
              hydratedThisLoad = true;
              syncSnapshotToVault(activeEmail);
              return restored;
            }
          }
          throw err;
        }
      },
      login: async (email, password, rememberMe = true) => {
        const normEmail = normalizeEmail(email);
        const vault = readVault(normEmail);
        let res;
        try {
          res = await request('/api/auth/login', {
            method: 'POST',
            body: JSON.stringify({ email, password, rememberMe }),
          });
        } catch (err) {
          if (err && err.status === 401 && vault && (await verifyPasswordWithVault(vault, password))) {
            res = await request('/api/auth/restore', {
              method: 'POST',
              body: JSON.stringify({ email: normEmail, password, rememberMe, snapshot: vault }),
            });
            setToken(res.token);
            setActiveEmail(res.user?.email || normEmail);
            hydratedThisLoad = true;
            await syncSnapshotToVault(res.user?.email || normEmail);
            return res;
          }
          throw err;
        }

        setToken(res.token);
        setActiveEmail(res.user?.email || normEmail);
        if (vault && vault.user) {
          const backupAvatar = readAvatarBackup(normEmail);
          const mergedVault = !vault.user.avatarDataUrl && backupAvatar
            ? { ...vault, user: { ...vault.user, avatarDataUrl: backupAvatar } }
            : vault;
          try {
            const hydrated = await request('/api/auth/hydrate', {
              method: 'POST',
              body: JSON.stringify({ snapshot: mergedVault }),
            });
            if (hydrated && hydrated.user) {
              res.user = hydrated.user;
            }
          } catch {
            // ignore hydrate error
          }
        }
        const avatarBackup = readAvatarBackup(res.user?.email || normEmail);
        if (res.user && !res.user.avatarDataUrl && avatarBackup) {
          res.user = { ...res.user, avatarDataUrl: avatarBackup };
          request('/api/settings', {
            method: 'PUT',
            body: JSON.stringify({ avatarDataUrl: avatarBackup }),
          }).catch(() => null);
        } else if (res.user && res.user.avatarDataUrl) {
          writeAvatarBackup(res.user.email || normEmail, res.user.avatarDataUrl);
        }
        hydratedThisLoad = true;
        await savePasswordVerifier(normEmail, password);
        await syncSnapshotToVault(res.user?.email || normEmail);
        return res;
      },
      register: async (name, email, password) => {
        const res = await request('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ name, email, password }),
        });
        const normEmail = normalizeEmail(res.user?.email || email);
        setToken(res.token);
        setActiveEmail(normEmail);
        hydratedThisLoad = true;
        await savePasswordVerifier(normEmail, password);
        await syncSnapshotToVault(normEmail);
        return res;
      },
      logout: async () => {
        await syncSnapshotToVault().catch(() => null);
        try {
          return await request('/api/auth/logout', { method: 'POST' });
        } finally {
          setActiveEmail(null);
          setToken(null);
          hydratedThisLoad = false;
        }
      },
      sessions: () => request('/api/auth/sessions'),
      revokeSession: (id) => request(`/api/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
      forgotPassword: (email) => request('/api/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ email }),
      }),
      resetPassword: (token, newPassword) => request('/api/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({ token, newPassword }),
      }),
      changePassword: async (currentPassword, newPassword) => {
        const res = await request('/api/auth/change-password', {
          method: 'POST',
          body: JSON.stringify({ currentPassword, newPassword }),
        });
        const activeEmail = getActiveEmail();
        if (activeEmail) {
          await savePasswordVerifier(activeEmail, newPassword);
        }
        return res;
      },
    },
    dashboard: {
      get: async () => {
        const data = await request('/api/dashboard');
        const email = getActiveEmail();
        const vault = email ? readVault(email) : null;
        if (vault && Array.isArray(vault.scans) && vault.scans.length > 0) {
          const serverDomains = new Set((data.recentScans || []).map((s) => s.domain));
          const hasMissingVaultScan = vault.scans.some((s) => !s.is_demo && !s.isDemo && !serverDomains.has(s.domain));
          if (hasMissingVaultScan) {
            await request('/api/auth/hydrate', {
              method: 'POST',
              body: JSON.stringify({ snapshot: vault }),
            }).catch(() => null);
            return request('/api/dashboard');
          }
        }
        return data;
      },
    },
    scans: {
      list: async () => {
        const data = await request('/api/scans');
        const email = getActiveEmail();
        const vault = email ? readVault(email) : null;
        if (vault && Array.isArray(vault.scans) && vault.scans.length > 0) {
          const serverIds = new Set((data.scans || []).map((s) => s.id));
          const hasMissingScan = vault.scans.some((s) => !s.is_demo && !s.isDemo && !serverIds.has(s.id));
          if (hasMissingScan) {
            await request('/api/auth/hydrate', {
              method: 'POST',
              body: JSON.stringify({ snapshot: vault }),
            }).catch(() => null);
            return request('/api/scans');
          }
        }
        return data;
      },
      get: async (id) => {
        const data = await request(`/api/scans/${encodeURIComponent(id)}`);
        if (data && data.scan && (data.scan.status === 'complete' || data.scan.status === 'failed')) {
          await syncSnapshotToVault();
        }
        return data;
      },
      findings: (id) => request(`/api/scans/${encodeURIComponent(id)}/findings`),
      start: async (payload) => {
        const data = await request('/api/scans', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (data && data.scan && (data.scan.status === 'complete' || data.scan.status === 'failed')) {
          const email = getActiveEmail();
          let vault = email ? readVault(email) : null;
          if (!vault && email) {
            await syncSnapshotToVault();
            vault = readVault(email);
          }
          if (vault) {
            const s = data.scan;
            const scanRow = {
              id: s.id,
              domain: s.domain,
              target_url: s.url,
              scan_type: s.type,
              status: s.status,
              progress: s.progress,
              stage: s.stage,
              risk_score: s.riskScore,
              is_demo: s.isDemo ? 1 : 0,
              error_message: s.errorMessage || null,
              created_at: s.createdAt || new Date().toISOString(),
              completed_at: s.completedAt || new Date().toISOString(),
            };
            const existingScans = (vault.scans || []).filter((x) => x.id !== s.id);
            const newFindings = Array.isArray(data.findings)
              ? data.findings.map((f) => ({
                  id: f.id,
                  scan_id: f.scanId || s.id,
                  name: f.name,
                  category: f.category || 'Other',
                  severity: f.severity,
                  asset: f.asset,
                  description: f.description,
                  endpoint: f.endpoint,
                  cve: f.cve || 'CWE-0',
                  cvss: f.cvss || '0.0',
                  details: f.details,
                  poc: f.poc,
                  remediation: f.remediation,
                  resolved: f.resolved ? 1 : 0,
                  is_demo: f.isDemo ? 1 : 0,
                  created_at: f.createdAt || new Date().toISOString(),
                }))
              : [];
            const existingFindings = (vault.findings || []).filter((x) => x.scan_id !== s.id);
            writeVault(email, {
              ...vault,
              scans: [scanRow, ...existingScans],
              findings: [...newFindings, ...existingFindings],
              updatedAt: new Date().toISOString(),
            });
          }
        }
        return data;
      },
      remove: async (id) => {
        const data = await request(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
        await syncSnapshotToVault();
        return data;
      },
    },
    findings: {
      list: async (params = {}) => {
        const qs = new URLSearchParams();
        Object.entries(params).forEach(([k, v]) => {
          if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
        });
        const data = await request(`/api/findings?${qs.toString()}`);
        const requestedAsset = params.asset && params.asset !== 'all' ? String(params.asset) : null;
        const email = getActiveEmail();
        const vault = email ? readVault(email) : null;
        if (vault && Array.isArray(vault.scans)) {
          const serverAssets = new Set(data.assets || []);
          const hasMissingAsset = requestedAsset
            ? (!serverAssets.has(requestedAsset) && vault.scans.some((s) => s.domain === requestedAsset))
            : vault.scans.some((s) => !s.is_demo && !s.isDemo && !serverAssets.has(s.domain));
          if (hasMissingAsset) {
            await request('/api/auth/hydrate', {
              method: 'POST',
              body: JSON.stringify({ snapshot: vault }),
            }).catch(() => null);
            return request(`/api/findings?${qs.toString()}`);
          }
        }
        return data;
      },
      get: (id) => request(`/api/findings/${encodeURIComponent(id)}`),
      setResolved: async (id, resolved) => {
        const data = await request(`/api/findings/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body: JSON.stringify({ resolved }),
        });
        await syncSnapshotToVault();
        return data;
      },
      exportCsv: async (params = {}) => {
        const qs = new URLSearchParams();
        Object.entries(params).forEach(([k, v]) => {
          if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
        });
        const token = getToken();
        const res = await fetch(`/api/findings/export/csv?${qs.toString()}`, {
          credentials: 'include',
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (!res.ok) throw new Error('Could not export CSV report.');
        return res.blob();
      },
    },
    reports: {
      get: async () => {
        const data = await request('/api/reports');
        const email = getActiveEmail();
        const vault = email ? readVault(email) : null;
        if (vault && Array.isArray(vault.findings) && vault.findings.length > (data.remediation?.total || 0)) {
          await request('/api/auth/hydrate', {
            method: 'POST',
            body: JSON.stringify({ snapshot: vault }),
          }).catch(() => null);
          return request('/api/reports');
        }
        return data;
      },
    },
    notifications: {
      list: () => request('/api/notifications'),
      markRead: async (id) => {
        const data = await request(`/api/notifications/${encodeURIComponent(id)}/read`, { method: 'PATCH' });
        syncSnapshotToVault();
        return data;
      },
      remove: async (id) => {
        const data = await request(`/api/notifications/${encodeURIComponent(id)}`, { method: 'DELETE' });
        syncSnapshotToVault();
        return data;
      },
      markAllRead: async () => {
        const data = await request('/api/notifications/read-all', { method: 'POST' });
        syncSnapshotToVault();
        return data;
      },
    },
    auditLogs: {
      list: (limit = 25) => request(`/api/audit-logs?limit=${encodeURIComponent(limit)}`),
    },
    chat: {
      send: (message, history = []) => request('/api/chat', {
        method: 'POST',
        body: JSON.stringify({ message, history }),
      }),
    },
    settings: {
      get: () => request('/api/settings'),
      update: async (payload) => {
        const res = await request('/api/settings', {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        if (res && res.user && res.user.email) {
          const norm = normalizeEmail(res.user.email);
          if (Object.prototype.hasOwnProperty.call(payload || {}, 'avatarDataUrl')) {
            writeAvatarBackup(norm, res.user.avatarDataUrl || null);
          }
          const existing = readVault(norm) || { version: 1, email: norm };
          writeVault(norm, { ...existing, user: res.user, updatedAt: new Date().toISOString() });
          await syncSnapshotToVault(norm);
        }
        return res;
      },
    },
  };

  window.SentrixApi = SentrixApi;
})();
