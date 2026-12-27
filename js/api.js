/* ==========================================================
   SENTRIX Frontend REST API Client
   Connects the existing UI to the Express + SQLite backend
   ========================================================== */
(function () {
  const TOKEN_KEY = 'sentrix_jwt_token';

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

  const SentrixApi = {
    getToken,
    setToken,
    health: () => request('/api/health'),
    auth: {
      me: () => request('/api/auth/me'),
      login: (email, password, rememberMe = true) => request('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password, rememberMe }),
      }),
      register: (name, email, password) => request('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ name, email, password }),
      }),
      logout: () => request('/api/auth/logout', { method: 'POST' }),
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
      changePassword: (currentPassword, newPassword) => request('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      }),
    },
    dashboard: {
      get: () => request('/api/dashboard'),
    },
    scans: {
      list: () => request('/api/scans'),
      get: (id) => request(`/api/scans/${encodeURIComponent(id)}`),
      findings: (id) => request(`/api/scans/${encodeURIComponent(id)}/findings`),
      start: (payload) => request('/api/scans', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
      remove: (id) => request(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    },
    findings: {
      list: (params = {}) => {
        const qs = new URLSearchParams();
        Object.entries(params).forEach(([k, v]) => {
          if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
        });
        return request(`/api/findings?${qs.toString()}`);
      },
      get: (id) => request(`/api/findings/${encodeURIComponent(id)}`),
      setResolved: (id, resolved) => request(`/api/findings/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ resolved }),
      }),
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
      get: () => request('/api/reports'),
    },
    notifications: {
      list: () => request('/api/notifications'),
      markRead: (id) => request(`/api/notifications/${encodeURIComponent(id)}/read`, { method: 'PATCH' }),
      remove: (id) => request(`/api/notifications/${encodeURIComponent(id)}`, { method: 'DELETE' }),
      markAllRead: () => request('/api/notifications/read-all', { method: 'POST' }),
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
      update: (payload) => request('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    },
  };

  window.SentrixApi = SentrixApi;
})();
