/* ==========================================================
   SENTRIX Full-Stack Frontend Application
   Wired to Express + SQLite REST API with Safe Passive Scanner
   ========================================================== */
(function () {
  const APP_ROUTES = new Set(['dashboard', 'new-scan', 'scan-results', 'reports', 'settings']);
  const ALL_ROUTES = new Set(['home', 'login', ...APP_ROUTES]);

  const api = window.SentrixApi;
  let currentUser = null;
  let backendOnline = false;
  let currentRoute = 'home';
  let selectedScanType = 'standard';
  let resultsFilterSev = null;
  let resultsAssetFilter = 'example.com';
  let resultsPage = 1;
  const RESULTS_PER_PAGE = 3;
  let scanPollTimer = null;
  let scanRedirectTimer = null;
  let scanInFlight = false;
  let notificationsCache = [];
  let cachedFindings = [];
  let cachedScans = [];

  /* ---------------- Utility Helpers ---------------- */
  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    return String(str ?? '').replace(/[&<>"']/g, (m) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[m]));
  }

  function showToast(message, type = 'success') {
    const wrap = $('toastContainer');
    const el = document.createElement('div');
    el.className = `toast ${type === 'error' ? 'toast-error' : ''}`;
    el.innerHTML = `<span class="dot" style="background:${type === 'error' ? 'var(--critical)' : 'var(--neon)'}"></span><span>${escapeHtml(message)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateX(16px)';
      el.style.transition = 'all 0.22s ease';
      setTimeout(() => el.remove(), 240);
    }, 3400);
  }

  /* ---------------- Theme ---------------- */
  const THEME_STORAGE_KEY = 'sentrix_theme';

  function getSavedTheme() {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      return saved === 'light' || saved === 'dark' ? saved : null;
    } catch {
      return null;
    }
  }

  function applyTheme(theme, persist = false) {
    const mode = theme === 'light' ? 'light' : 'dark';
    const isApp = APP_ROUTES.has(currentRoute);
    document.documentElement.setAttribute('data-theme', isApp ? mode : 'dark');
    if (persist) {
      try {
        localStorage.setItem(THEME_STORAGE_KEY, mode);
      } catch {
        // Ignore storage errors in restricted environments
      }
    }
    const toggle = $('darkModeToggle');
    const label = $('themeModeLabel');
    if (toggle) toggle.checked = mode === 'dark';
    if (label) label.textContent = mode === 'dark' ? 'Dark Mode' : 'Light Mode';
  }

  function updateStatusBadges() {
    const badgeText = $('backendStatusText');
    const authNote = $('authModeLabel');
    if (badgeText) {
      badgeText.textContent = backendOnline ? 'Live API · SQLite' : 'Offline · Start Server';
    }
    if (authNote) {
      authNote.textContent = backendOnline
        ? 'Live Backend API · Ready to sign in'
        : 'Backend offline — run npm start';
    }
  }

  /* ---------------- Routing ---------------- */
  function navigate(route, opts = {}) {
    if (!ALL_ROUTES.has(route)) route = 'home';

    // Protect app routes behind authentication when backend is active
    if (APP_ROUTES.has(route) && backendOnline && !currentUser) {
      showToast('Please sign in to access SENTRIX.', 'error');
      route = 'login';
    }

    currentRoute = route;
    if (!opts.skipHash) {
      window.location.hash = '#' + route;
    }

    closeSidebar();
    $('landingLinks')?.classList.remove('open');
    $('notifPopover')?.classList.add('hidden');
    $('searchResultsPopover')?.classList.add('hidden');

    const homeView = $('view-home');
    const loginView = $('view-login');
    const appShell = $('app-shell');

    const isAppRoute = APP_ROUTES.has(route);
    document.documentElement.classList.toggle('in-app', isAppRoute);
    const activeTheme = getSavedTheme() || 'dark';
    document.documentElement.setAttribute('data-theme', isAppRoute ? activeTheme : 'dark');

    homeView.classList.toggle('active', route === 'home');
    loginView.classList.toggle('active', route === 'login');

    if (isAppRoute) {
      appShell.classList.remove('hidden');
      document.querySelectorAll('.app-view').forEach((el) => {
        el.classList.toggle('active', el.id === `view-${route}`);
      });
      document.querySelectorAll('.sidebar-link[data-nav]').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-nav') === route);
      });

      const showTopSearch = route === 'dashboard' || route === 'new-scan';
      $('topbarSearchWrap').style.visibility = showTopSearch ? 'visible' : 'hidden';
      $('topbarActions').style.visibility = route === 'dashboard' ? 'visible' : 'hidden';

      renderRoute(route);
    } else {
      appShell.classList.add('hidden');
    }

    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  async function renderRoute(route) {
    renderUserChrome();
    refreshNotifications();
    if (route === 'dashboard') await renderDashboard();
    if (route === 'scan-results') await renderScanResults();
    if (route === 'reports') await renderReports();
    if (route === 'settings') renderSettings();

    const activeView = document.getElementById(`view-${route}`);
    if (activeView && window.SentrixEffects) {
      window.SentrixEffects.revealViewCards(activeView);
    }
  }

  function handleHashChange() {
    const hash = window.location.hash.replace('#', '').trim();
    if (!hash || hash === 'features' || hash === 'about') {
      navigate('home', { skipHash: true });
      if (hash === 'features') {
        setTimeout(() => $('features-section')?.scrollIntoView({ behavior: 'smooth' }), 60);
      } else if (hash === 'about') {
        setTimeout(() => $('about-section')?.scrollIntoView({ behavior: 'smooth' }), 60);
      }
      return;
    }
    navigate(hash, { skipHash: true });
  }

  function handleApiError(err, fallbackMsg) {
    if (err && err.status === 401) {
      api.setToken(null);
      currentUser = null;
      showToast('Session expired. Please sign in again.', 'error');
      navigate('login');
      return;
    }
    showToast((err && err.message) || fallbackMsg || 'Request failed.', 'error');
  }

  /* ---------------- Sidebar Mobile Drawer ---------------- */
  function openSidebar() {
    $('sidebar').classList.add('open');
    $('sidebarBackdrop').classList.add('open');
  }

  function closeSidebar() {
    $('sidebar').classList.remove('open');
    $('sidebarBackdrop').classList.remove('open');
  }

  /* ---------------- User Chrome & Notifications ---------------- */
  function renderUserChrome() {
    const name = currentUser?.name || 'Chelsea Joseph';
    const initial = name.trim().charAt(0).toUpperCase();
    const topAvatar = $('topbarAvatarBtn');
    if (currentUser?.avatarDataUrl) {
      topAvatar.innerHTML = `<img src="${currentUser.avatarDataUrl}" alt="${escapeHtml(name)}" />`;
    } else {
      topAvatar.innerHTML = `<span id="topbarAvatarText">${escapeHtml(initial)}</span>`;
    }

    const unreadCount = notificationsCache.filter((n) => n.unread).length;
    $('notifDot').classList.toggle('hidden', unreadCount === 0);

    $('notifList').innerHTML = notificationsCache.map((n) => `
      <div class="notif-item">
        <strong style="color:${n.unread ? 'var(--text-primary)' : 'var(--text-secondary)'}">${escapeHtml(n.title)}</strong>
        <span>${escapeHtml(n.meta)}</span>
      </div>
    `).join('') || '<div class="notif-item"><span>No notifications</span></div>';
  }

  async function refreshNotifications() {
    if (!backendOnline || !currentUser) return;
    try {
      const data = await api.notifications.list();
      notificationsCache = data.notifications || [];
      renderUserChrome();
    } catch {
      // Non-blocking
    }
  }

  /* ---------------- Dashboard ---------------- */
  async function renderDashboard() {
    if (!backendOnline || !currentUser) return;
    try {
      const data = await api.dashboard.get();
      const fx = window.SentrixEffects;
      if (fx) {
        fx.animateCount($('dashScoreValue'), data.securityScore, 700);
        fx.animateCount($('dashCriticalCount'), data.counts.Critical, 500);
        fx.animateCount($('dashHighCount'), data.counts.High, 560);
        fx.animateCount($('dashMediumCount'), data.counts.Medium, 620);
        fx.animateCount($('dashLowCount'), data.counts.Low, 680);
      } else {
        $('dashScoreValue').textContent = data.securityScore;
        $('dashCriticalCount').textContent = data.counts.Critical;
        $('dashHighCount').textContent = data.counts.High;
        $('dashMediumCount').textContent = data.counts.Medium;
        $('dashLowCount').textContent = data.counts.Low;
      }
      $('dashScoreStatus').textContent = data.statusLabel;

      window.SentrixCharts.renderDonut($('dashDonutChart'), $('dashDonutLegend'), data.donut);
      window.SentrixCharts.renderLineTrend($('dashTrendChart'), data.securityTrend);

      cachedScans = data.recentScans || [];
      const listEl = $('recentScansList');
      listEl.innerHTML = cachedScans.slice(0, 4).map((scan) => `
        <li>
          <button type="button" class="recent-scan-item" data-open-domain="${escapeHtml(scan.domain)}">
            <span class="recent-scan-left">
              <span class="status-ring" style="${scan.status === 'running' ? 'border-color:var(--neon)' : scan.status === 'failed' ? 'border-color:var(--critical)' : ''}"></span>
              <span>${escapeHtml(scan.domain)}</span>
            </span>
            <span class="recent-scan-time">${escapeHtml(scan.timeLabel)}</span>
          </button>
        </li>
      `).join('') || '<li style="padding:12px; color:var(--text-muted); font-size:0.85rem;">No scans yet.</li>';

      listEl.querySelectorAll('[data-open-domain]').forEach((btn) => {
        btn.addEventListener('click', () => {
          resultsAssetFilter = btn.getAttribute('data-open-domain');
          resultsFilterSev = null;
          resultsPage = 1;
          navigate('scan-results');
        });
      });
    } catch (err) {
      handleApiError(err, 'Could not load dashboard.');
    }
  }

  /* ---------------- Scan Results ---------------- */
  async function renderScanResults() {
    if (!backendOnline || !currentUser) return;
    try {
      const data = await api.findings.list({
        asset: resultsAssetFilter || 'all',
        severity: resultsFilterSev || '',
        page: resultsPage,
        limit: RESULTS_PER_PAGE,
      });

      const uniqueAssets = data.assets || [];
      const assetSelect = $('resultsAssetFilter');
      assetSelect.innerHTML = `<option value="all">All Assets</option>` +
        uniqueAssets.map((a) => `<option value="${escapeHtml(a)}">${escapeHtml(a)}</option>`).join('');
      if (resultsAssetFilter !== 'all' && !uniqueAssets.includes(resultsAssetFilter)) {
        resultsAssetFilter = uniqueAssets.includes('example.com') ? 'example.com' : 'all';
        if (resultsAssetFilter !== 'all') {
          return renderScanResults();
        }
      }
      assetSelect.value = resultsAssetFilter;

      if (window.SentrixEffects) {
        window.SentrixEffects.animateCount($('resCriticalCount'), data.counts.Critical, 450);
        window.SentrixEffects.animateCount($('resHighCount'), data.counts.High, 510);
        window.SentrixEffects.animateCount($('resMediumCount'), data.counts.Medium, 570);
        window.SentrixEffects.animateCount($('resLowCount'), data.counts.Low, 630);
      } else {
        $('resCriticalCount').textContent = data.counts.Critical;
        $('resHighCount').textContent = data.counts.High;
        $('resMediumCount').textContent = data.counts.Medium;
        $('resLowCount').textContent = data.counts.Low;
      }

      const riskScore = data.riskScore ?? 78;
      window.SentrixCharts.renderRiskGauge($('resultsRiskGauge'), riskScore);
      const riskBadge = $('resultsRiskBadge');
      riskBadge.classList.remove('risk-high', 'risk-low');
      if (riskScore >= 85) {
        riskBadge.textContent = 'Low Risk';
        riskBadge.classList.add('risk-low');
      } else if (riskScore >= 60) {
        riskBadge.textContent = 'Moderate Risk';
      } else {
        riskBadge.textContent = 'High Risk';
        riskBadge.classList.add('risk-high');
      }

      $('resultsSubtitle').textContent = resultsAssetFilter === 'all'
        ? 'Analysis complete. Viewing findings across all targets.'
        : `Analysis complete for ${resultsAssetFilter}. Here are your findings.`;

      const filterBar = $('activeFilterBar');
      if (resultsFilterSev) {
        filterBar.classList.remove('hidden');
        $('activeFilterLabel').textContent = resultsFilterSev;
      } else {
        filterBar.classList.add('hidden');
      }

      cachedFindings = data.findings || [];
      const tbody = $('findingsTableBody');
      if (!cachedFindings.length) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding:32px; color:var(--text-muted);">No vulnerabilities match this filter.</td></tr>`;
      } else {
        tbody.innerHTML = cachedFindings.map((item) => {
          const badgeClass = item.resolved
            ? 'badge-resolved'
            : `badge-${item.severity.toLowerCase()}`;
          const badgeText = item.resolved ? 'Resolved' : item.severity;
          return `
            <tr class="${item.resolved ? 'is-resolved' : ''}">
              <td class="vuln-name">${escapeHtml(item.name)}</td>
              <td><span class="badge ${badgeClass}">${badgeText}</span></td>
              <td class="vuln-asset">${escapeHtml(item.asset)}</td>
              <td>${escapeHtml(item.description)}</td>
              <td>
                <button type="button" class="text-link text-neon" data-view-finding="${escapeHtml(item.id)}">
                  <span>View Details</span>
                  <svg class="icon icon-xs"><use href="#icon-arrow-right" /></svg>
                </button>
              </td>
            </tr>
          `;
        }).join('');
      }

      tbody.querySelectorAll('[data-view-finding]').forEach((btn) => {
        btn.addEventListener('click', () => openFindingModal(btn.getAttribute('data-view-finding')));
      });

      const { page, totalPages } = data.pagination;
      resultsPage = page;
      const pagEl = $('resultsPagination');
      let pagHtml = '';
      for (let i = 1; i <= totalPages; i++) {
        pagHtml += `<button type="button" class="page-btn ${i === page ? 'active' : ''}" data-page="${i}">${i}</button>`;
      }
      pagHtml += `<button type="button" class="page-btn" data-page="${Math.min(totalPages, page + 1)}" ${page >= totalPages ? 'disabled' : ''} aria-label="Next page">
        <svg class="icon icon-xs"><use href="#icon-chevron-right" /></svg>
      </button>`;
      pagEl.innerHTML = pagHtml;

      pagEl.querySelectorAll('[data-page]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = Number(btn.getAttribute('data-page'));
          if (target && target !== resultsPage) {
            resultsPage = target;
            renderScanResults();
          }
        });
      });
    } catch (err) {
      handleApiError(err, 'Could not load scan results.');
    }
  }

  async function openFindingModal(id) {
    try {
      const data = await api.findings.get(id);
      const f = data.finding;
      const badgeClass = f.resolved ? 'badge-resolved' : `badge-${f.severity.toLowerCase()}`;
      const sourceLabel = f.isDemo ? 'Demo Baseline' : 'Live Passive Scan';
      const bodyHtml = `
        <div class="detail-meta-grid">
          <div class="detail-meta-box"><span>Severity</span><strong><span class="badge ${badgeClass}">${f.resolved ? 'Resolved' : f.severity}</span></strong></div>
          <div class="detail-meta-box"><span>CVSS / CWE</span><strong>${escapeHtml(f.cvss)} &middot; ${escapeHtml(f.cve)}</strong></div>
          <div class="detail-meta-box"><span>Affected Asset</span><strong>${escapeHtml(f.asset)}</strong></div>
          <div class="detail-meta-box"><span>Endpoint &middot; Source</span><strong>${escapeHtml(f.endpoint)} (${sourceLabel})</strong></div>
        </div>
        <p style="margin-bottom:14px; color:var(--text-primary); line-height:1.6;">${escapeHtml(f.details)}</p>
        <div style="margin-bottom:14px;">
          <strong style="color:var(--text-primary); font-size:0.84rem;">Evidence / Observation</strong>
          <pre class="code-snippet">${escapeHtml(f.poc)}</pre>
        </div>
        <div>
          <strong style="color:var(--neon); font-size:0.84rem;">Recommended Remediation</strong>
          <p style="margin-top:6px; line-height:1.58;">${escapeHtml(f.remediation)}</p>
        </div>
      `;

      const footerHtml = `
        <button type="button" class="btn btn-outline btn-rounded" id="modalDismissBtn">Close</button>
        <button type="button" class="btn btn-primary btn-rounded" id="toggleResolveBtn">
          ${f.resolved ? 'Reopen Issue' : 'Mark as Resolved'}
        </button>
      `;

      openModal(f.name, bodyHtml, footerHtml);

      $('modalDismissBtn').addEventListener('click', closeModal);
      $('toggleResolveBtn').addEventListener('click', async () => {
        try {
          await api.findings.setResolved(f.id, !f.resolved);
          closeModal();
          showToast(f.resolved ? `${f.name} reopened.` : `${f.name} marked as resolved.`);
          if (currentRoute === 'scan-results') await renderScanResults();
          if (currentRoute === 'dashboard') await renderDashboard();
        } catch (err) {
          handleApiError(err, 'Could not update finding status.');
        }
      });
    } catch (err) {
      handleApiError(err, 'Could not load finding details.');
    }
  }

  async function exportFindingsCsv() {
    try {
      const blob = await api.findings.exportCsv({
        asset: resultsAssetFilter || 'all',
        severity: resultsFilterSev || '',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sentrix-scan-report-${resultsAssetFilter || 'all'}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Scan report exported as CSV.');
    } catch (err) {
      handleApiError(err, 'Could not export CSV report.');
    }
  }

  /* ---------------- Reports ---------------- */
  async function renderReports() {
    if (!backendOnline || !currentUser) return;
    try {
      const data = await api.reports.get();
      window.SentrixCharts.renderOverallRing($('reportsOverallRing'), data.overallSecurity, data.statusLabel);
      window.SentrixCharts.renderMultiTrend($('reportsTrendChart'), data.vulnTrend);

      $('topIssuesList').innerHTML = (data.topIssues || []).map((item) => `
        <div class="issue-bar-row">
          <span class="issue-bar-label">${escapeHtml(item.label)}</span>
          <div class="progress-track">
            <div class="progress-fill" style="width: ${item.pct}%"></div>
          </div>
          <span class="issue-bar-pct">${item.pct}%</span>
        </div>
      `).join('');

      $('remediationFill').style.width = `${data.remediation.pct}%`;
      $('remediationPct').textContent = `${data.remediation.pct}%`;
      $('remediationSub').textContent = `${data.remediation.resolved} of ${data.remediation.total} issues resolved`;
    } catch (err) {
      handleApiError(err, 'Could not load reports.');
    }
  }

  /* ---------------- Settings ---------------- */
  function renderSettings() {
    const user = currentUser || { name: 'Chelsea Joseph', email: 'chelsea@example.com', theme: getSavedTheme() || 'dark' };
    $('settingsUserName').textContent = user.name;
    $('settingsUserEmail').textContent = user.email;
    const preview = $('settingsAvatarPreview');
    const initial = (user.name || 'U').trim().charAt(0).toUpperCase();
    if (user.avatarDataUrl) {
      preview.innerHTML = `<img src="${user.avatarDataUrl}" alt="${escapeHtml(user.name)}" />`;
    } else {
      preview.innerHTML = `<span id="settingsAvatarText">${escapeHtml(initial)}</span>`;
    }
    applyTheme(getSavedTheme() || 'dark', false);
  }

  /* ---------------- Modal Helpers ---------------- */
  function openModal(title, bodyHtml, footerHtml = '') {
    $('modalTitle').textContent = title;
    $('modalBody').innerHTML = bodyHtml;
    $('modalFooter').innerHTML = footerHtml;
    $('modalOverlay').classList.remove('hidden');
  }

  function closeModal() {
    $('modalOverlay').classList.add('hidden');
  }

  /* ---------------- Live Passive Scan Launcher + Polling ---------------- */
  function resetScanUi() {
    if (scanPollTimer) {
      clearInterval(scanPollTimer);
      scanPollTimer = null;
    }
    if (scanRedirectTimer) {
      clearTimeout(scanRedirectTimer);
      scanRedirectTimer = null;
    }
    scanInFlight = false;
    $('scanProgressBox')?.classList.add('hidden');
    $('newScanForm')?.classList.remove('is-scanning');
    const startBtn = $('startScanBtn');
    if (startBtn) {
      startBtn.classList.remove('btn-scanning');
      startBtn.disabled = false;
      startBtn.style.opacity = '';
    }
    const progressFill = $('scanProgressFill');
    if (progressFill) progressFill.style.width = '0%';
  }

  async function startNewScan(e) {
    e.preventDefault();
    if (scanInFlight || scanPollTimer || scanRedirectTimer) return;

    const rawUrl = $('scanUrlInput').value.trim();
    const authorized = $('permissionCheck').checked;
    if (!rawUrl) {
      showToast('Please enter a target website URL.', 'error');
      return;
    }
    if (!authorized) {
      showToast('Please confirm you own or have explicit permission to assess this target.', 'error');
      return;
    }

    const modules = selectedScanType === 'custom'
      ? [...document.querySelectorAll('#customOptionsPanel input[data-module]:checked')].map((el) => el.getAttribute('data-module'))
      : null;

    const progressBox = $('scanProgressBox');
    const progressFill = $('scanProgressFill');
    const progressPct = $('scanProgressPct');
    const progressStage = $('scanProgressStage');
    const startBtn = $('startScanBtn');
    const scanCard = $('newScanForm');

    scanInFlight = true;
    if (startBtn) startBtn.disabled = true;

    try {
      const startRes = await api.scans.start({
        url: rawUrl,
        scanType: selectedScanType,
        authorized,
        modules,
      });

      const scanId = startRes.scan.id;
      const domain = startRes.scan.domain;

      progressBox.classList.remove('hidden');
      scanCard.classList.add('is-scanning');
      startBtn.classList.add('btn-scanning');
      startBtn.disabled = true;
      startBtn.style.opacity = '0.88';
      progressFill.style.width = `${startRes.scan.progress}%`;
      progressPct.textContent = `${startRes.scan.progress}%`;
      progressStage.textContent = startRes.scan.stage;

      const finishScan = async (s) => {
        const targetDomain = s.domain || domain;
        if (s.status === 'complete') {
          if (scanPollTimer) {
            clearInterval(scanPollTimer);
            scanPollTimer = null;
          }
          progressFill.style.width = '100%';
          progressPct.textContent = '100%';
          progressStage.textContent = s.stage || 'Complete';
          await refreshNotifications();
          if (!currentUser) {
            resetScanUi();
            return;
          }
          scanRedirectTimer = setTimeout(() => {
            const shouldNavigate = currentRoute === 'new-scan' && Boolean(currentUser);
            resetScanUi();
            if (!currentUser) return;
            showToast(`Passive scan completed for ${targetDomain}.`);
            if (shouldNavigate) {
              resultsAssetFilter = targetDomain;
              resultsFilterSev = null;
              resultsPage = 1;
              navigate('scan-results');
            }
          }, 420);
        } else if (s.status === 'failed') {
          resetScanUi();
          showToast(s.errorMessage || `Scan failed for ${targetDomain}.`, 'error');
        }
      };

      // On serverless (Vercel), POST /api/scans completes in-request and returns complete/failed immediately
      if (startRes.scan.status === 'complete' || startRes.scan.status === 'failed') {
        await finishScan(startRes.scan);
        return;
      }

      scanPollTimer = setInterval(async () => {
        try {
          const poll = await api.scans.get(scanId);
          const s = poll.scan;
          progressFill.style.width = `${s.progress}%`;
          progressPct.textContent = `${s.progress}%`;
          progressStage.textContent = s.stage;

          if (s.status === 'complete' || s.status === 'failed') {
            await finishScan(s);
          }
        } catch (err) {
          resetScanUi();
          handleApiError(err, 'Lost connection while polling scan progress.');
        }
      }, 650);
    } catch (err) {
      resetScanUi();
      handleApiError(err, 'Could not start scan.');
    }
  }

  /* ---------------- Global Live Search ---------------- */
  let searchDebounce = null;
  function handleGlobalSearch(q) {
    const pop = $('searchResultsPopover');
    const query = q.trim();
    if (!query || !backendOnline || !currentUser) {
      pop.classList.add('hidden');
      return;
    }

    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(async () => {
      try {
        const data = await api.findings.list({ search: query, asset: 'all', page: 1, limit: 6 });
        const hits = data.findings || [];
        if (!hits.length) {
          pop.innerHTML = `<div class="search-hit"><small>No matching vulnerabilities found.</small></div>`;
          pop.classList.remove('hidden');
          return;
        }
        pop.innerHTML = hits.map((f) => `
          <button type="button" class="search-hit" data-hit-finding="${escapeHtml(f.id)}">
            <span><strong>${escapeHtml(f.name)}</strong><small>${escapeHtml(f.asset)} · ${escapeHtml(f.description)}</small></span>
            <span class="badge badge-${f.severity.toLowerCase()}" style="min-width:58px; font-size:0.7rem;">${f.severity}</span>
          </button>
        `).join('');
        pop.classList.remove('hidden');

        pop.querySelectorAll('[data-hit-finding]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const fid = btn.getAttribute('data-hit-finding');
            $('globalSearch').value = '';
            pop.classList.add('hidden');
            openFindingModal(fid);
          });
        });
      } catch {
        pop.classList.add('hidden');
      }
    }, 220);
  }

  /* ---------------- Event Binding ---------------- */
  function bindEvents() {
    document.querySelectorAll('[data-nav]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        navigate(el.getAttribute('data-nav'));
      });
    });

    $('landingMenuBtn').addEventListener('click', () => {
      $('landingLinks').classList.toggle('open');
    });

    document.querySelectorAll('[data-landing-link]').forEach((link) => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        const target = link.getAttribute('data-landing-link');
        document.querySelectorAll('[data-landing-link]').forEach((l) => l.classList.remove('active'));
        link.classList.add('active');
        $('landingLinks').classList.remove('open');
        if (target === 'home') window.scrollTo({ top: 0, behavior: 'smooth' });
        if (target === 'features') $('features-section')?.scrollIntoView({ behavior: 'smooth' });
        if (target === 'about') $('about-section')?.scrollIntoView({ behavior: 'smooth' });
      });
    });

    $('learnMoreBtn').addEventListener('click', () => {
      $('features-section')?.scrollIntoView({ behavior: 'smooth' });
    });

    // Auth UI
    $('toggleLoginPw').addEventListener('click', () => {
      const input = $('loginPassword');
      const isPw = input.type === 'password';
      input.type = isPw ? 'text' : 'password';
      $('toggleLoginPw').innerHTML = `<svg class="icon"><use href="#icon-${isPw ? 'eye-off' : 'eye'}" /></svg>`;
    });

    $('showSignupBtn').addEventListener('click', () => {
      $('loginFormWrap').classList.add('hidden');
      $('signupFormWrap').classList.remove('hidden');
    });

    $('showLoginBtn').addEventListener('click', () => {
      $('signupFormWrap').classList.add('hidden');
      $('loginFormWrap').classList.remove('hidden');
    });

    $('forgotPwBtn').addEventListener('click', () => {
      openModal(
        'Reset Password',
        `<p style="margin-bottom:14px;">Enter your registered email address to request a password reset.</p>
         <div class="modal-field"><label for="resetEmailInput">Email Address</label><input type="email" id="resetEmailInput" value="${escapeHtml($('loginEmail').value || '')}" /></div>`,
        `<button type="button" class="btn btn-outline btn-rounded" id="cancelResetBtn">Cancel</button>
         <button type="button" class="btn btn-primary btn-rounded" id="sendResetBtn">Send Reset Link</button>`
      );
      $('cancelResetBtn').addEventListener('click', closeModal);
      $('sendResetBtn').addEventListener('click', async () => {
        try {
          const email = $('resetEmailInput').value.trim();
          const res = await api.auth.forgotPassword(email);
          closeModal();
          showToast(res.message);
        } catch (err) {
          handleApiError(err, 'Could not process reset request.');
        }
      });
    });

    $('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = $('loginEmail').value.trim();
      const pw = $('loginPassword').value;
      const rememberMe = Boolean($('rememberMe')?.checked);
      if (!email || !pw) {
        showToast('Please enter your email and password.', 'error');
        return;
      }
      try {
        const res = await api.auth.login(email, pw, rememberMe);
        api.setToken(res.token);
        currentUser = res.user;
        applyTheme(getSavedTheme() || 'dark', false);
        renderUserChrome();
        showToast(`Welcome back, ${currentUser.name.split(' ')[0]}!`);
        navigate('dashboard');
      } catch (err) {
        showToast(err?.message || 'Sign in failed.', 'error');
      }
    });

    $('signupForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('signupName').value.trim();
      const email = $('signupEmail').value.trim();
      const pw = $('signupPassword').value;
      const confirm = $('signupConfirm').value;
      if (!name || !email || pw.length < 6) {
        showToast('Fill all fields (password min. 6 characters).', 'error');
        return;
      }
      if (pw !== confirm) {
        showToast('Passwords do not match.', 'error');
        return;
      }
      try {
        const res = await api.auth.register(name, email, pw);
        api.setToken(res.token);
        currentUser = res.user;
        applyTheme(getSavedTheme() || 'dark', false);
        renderUserChrome();
        showToast('Account created! Welcome to SENTRIX.');
        navigate('dashboard');
      } catch (err) {
        handleApiError(err, 'Could not create account.');
      }
    });

    // Sidebar mobile drawer
    $('mobileMenuBtn').addEventListener('click', openSidebar);
    $('sidebarCloseBtn').addEventListener('click', closeSidebar);
    $('sidebarBackdrop').addEventListener('click', closeSidebar);

    // Logout
    const handleLogout = async () => {
      try { await api.auth.logout(); } catch { /* ignore */ }
      api.setToken(null);
      currentUser = null;
      notificationsCache = [];
      resetScanUi();
      setChatbotOpen(false);
      resetChatMessages();
      if ($('loginEmail')) $('loginEmail').value = '';
      if ($('loginPassword')) $('loginPassword').value = '';
      showToast('You have been logged out.');
      navigate('login');
    };
    $('sidebarLogoutBtn').addEventListener('click', handleLogout);
    $('settingsLogoutBtn').addEventListener('click', handleLogout);

    // Search & notifications
    $('globalSearch').addEventListener('input', (e) => handleGlobalSearch(e.target.value));
    document.addEventListener('click', (e) => {
      if (!e.target.closest('#topbarSearchWrap')) $('searchResultsPopover').classList.add('hidden');
      if (!e.target.closest('.notif-wrap')) $('notifPopover').classList.add('hidden');
    });

    $('notifBtn').addEventListener('click', (e) => {
      e.stopPropagation();
      $('notifPopover').classList.toggle('hidden');
    });
    $('clearNotifsBtn').addEventListener('click', async () => {
      try {
        await api.notifications.markAllRead();
        notificationsCache.forEach((n) => { n.unread = false; });
        renderUserChrome();
        showToast('All notifications marked read.');
      } catch (err) {
        handleApiError(err, 'Could not update notifications.');
      }
    });

    // Dashboard severity cards
    document.querySelectorAll('[data-filter-sev]').forEach((card) => {
      card.addEventListener('click', () => {
        resultsFilterSev = card.getAttribute('data-filter-sev');
        resultsAssetFilter = 'all';
        resultsPage = 1;
        navigate('scan-results');
      });
    });

    // New Scan
    document.querySelectorAll('.scan-type-card').forEach((card) => {
      card.addEventListener('click', () => {
        document.querySelectorAll('.scan-type-card').forEach((c) => c.classList.remove('selected'));
        card.classList.add('selected');
        selectedScanType = card.getAttribute('data-scan-type');
        $('customOptionsPanel').classList.toggle('hidden', selectedScanType !== 'custom');
      });
    });

    $('newScanForm').addEventListener('submit', startNewScan);
    $('clearScanBtn').addEventListener('click', () => {
      $('scanUrlInput').value = '';
      $('permissionCheck').checked = false;
      document.querySelectorAll('.scan-type-card').forEach((c) => {
        c.classList.toggle('selected', c.getAttribute('data-scan-type') === 'standard');
      });
      selectedScanType = 'standard';
      $('customOptionsPanel').classList.add('hidden');
      showToast('Scan configuration cleared.');
    });

    // Scan Results
    $('resultsAssetFilter').addEventListener('change', (e) => {
      resultsAssetFilter = e.target.value;
      resultsPage = 1;
      renderScanResults();
    });

    document.querySelectorAll('[data-results-filter]').forEach((card) => {
      card.addEventListener('click', () => {
        const sev = card.getAttribute('data-results-filter');
        resultsFilterSev = resultsFilterSev === sev ? null : sev;
        resultsPage = 1;
        renderScanResults();
      });
    });

    $('clearResultsFilterBtn').addEventListener('click', () => {
      resultsFilterSev = null;
      resultsPage = 1;
      renderScanResults();
    });

    $('exportReportBtn').addEventListener('click', exportFindingsCsv);

    // Reports PDF (direct full-color PDF download)
    $('downloadPdfBtn').addEventListener('click', async () => {
      if (!backendOnline || !currentUser) return;
      const btn = $('downloadPdfBtn');
      btn.disabled = true;
      showToast('Generating full-color PDF report...');
      try {
        const [reportData, scansRes] = await Promise.all([
          api.reports.get(),
          api.scans.list().catch(() => ({ scans: cachedScans })),
        ]);
        await window.SentrixReportPdf.downloadReportPdf(reportData, currentUser, scansRes.scans || cachedScans);
        showToast('Color PDF report downloaded.');
      } catch (err) {
        handleApiError(err, 'Could not generate PDF report.');
      } finally {
        btn.disabled = false;
      }
    });

    function compressAvatarFile(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(new Error('Could not read image file.'));
        reader.onload = () => {
          const rawUrl = String(reader.result || '');
          const img = new Image();
          img.onerror = () => resolve(rawUrl);
          img.onload = () => {
            try {
              const maxSide = 256;
              const scale = Math.min(1, maxSide / Math.max(img.width || 1, img.height || 1));
              const w = Math.max(1, Math.round(img.width * scale));
              const h = Math.max(1, Math.round(img.height * scale));
              const canvas = document.createElement('canvas');
              canvas.width = w;
              canvas.height = h;
              const ctx = canvas.getContext('2d');
              if (!ctx) return resolve(rawUrl);
              ctx.drawImage(img, 0, 0, w, h);
              const compressed = canvas.toDataURL('image/jpeg', 0.85);
              resolve(compressed && compressed.length < rawUrl.length ? compressed : rawUrl);
            } catch {
              resolve(rawUrl);
            }
          };
          img.src = rawUrl;
        };
        reader.readAsDataURL(file);
      });
    }

    // Settings
    $('changeAvatarBtn').addEventListener('click', () => $('avatarFileInput').click());
    $('avatarFileInput').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const avatarDataUrl = await compressAvatarFile(file);
        const res = await api.settings.update({ avatarDataUrl });
        currentUser = res.user;
        renderSettings();
        renderUserChrome();
        showToast('Profile picture updated.');
      } catch (err) {
        handleApiError(err, 'Could not upload avatar.');
      } finally {
        e.target.value = '';
      }
    });

    $('darkModeToggle').addEventListener('change', async (e) => {
      const nextTheme = e.target.checked ? 'dark' : 'light';
      applyTheme(nextTheme, true);
      if (state.dashboard) renderDashboard();
      if (state.results) renderScanResults();
      if (state.reports) renderReports();
      if (!currentUser) {
        showToast(`Switched to ${nextTheme} mode.`);
        return;
      }
      try {
        const res = await api.settings.update({ theme: nextTheme });
        currentUser = res.user;
        showToast(`Switched to ${nextTheme} mode.`);
      } catch (err) {
        handleApiError(err, 'Could not save theme preference.');
      }
    });

    $('openChangePwBtn').addEventListener('click', () => {
      openModal(
        'Change Password',
        `<div class="modal-field"><label>Current Password</label><input type="password" id="curPw" placeholder="Enter current password" /></div>
         <div class="modal-field"><label>New Password</label><input type="password" id="newPw" placeholder="At least 6 characters" /></div>
         <div class="modal-field"><label>Confirm New Password</label><input type="password" id="cfmPw" placeholder="Repeat new password" /></div>`,
        `<button type="button" class="btn btn-outline btn-rounded" id="cancelPwBtn">Cancel</button>
         <button type="button" class="btn btn-primary btn-rounded" id="savePwBtn">Update Password</button>`
      );
      $('cancelPwBtn').addEventListener('click', closeModal);
      $('savePwBtn').addEventListener('click', async () => {
        const cur = $('curPw').value;
        const np = $('newPw').value;
        const cp = $('cfmPw').value;
        if (!cur || np.length < 6 || np !== cp) {
          showToast('Check current password and confirm matching new passwords (min 6 chars).', 'error');
          return;
        }
        try {
          const res = await api.auth.changePassword(cur, np);
          closeModal();
          showToast(res.message);
        } catch (err) {
          handleApiError(err, 'Could not update password.');
        }
      });
    });

    $('openNotifPrefsBtn').addEventListener('click', () => {
      const p = currentUser?.notifications || {};
      openModal(
        'Notification Preferences',
        `<div class="pref-row"><div><strong>Email Alerts</strong><small>Receive scan summaries via email</small></div><label class="switch"><input type="checkbox" id="prefEmail" ${p.emailAlerts ? 'checked' : ''} /><span class="switch-slider"></span></label></div>
         <div class="pref-row"><div><strong>Scan Completed</strong><small>Notify immediately when scans finish</small></div><label class="switch"><input type="checkbox" id="prefScan" ${p.scanComplete ? 'checked' : ''} /><span class="switch-slider"></span></label></div>
         <div class="pref-row"><div><strong>Critical Findings</strong><small>Instant alert for critical risk detections</small></div><label class="switch"><input type="checkbox" id="prefCrit" ${p.criticalFindings ? 'checked' : ''} /><span class="switch-slider"></span></label></div>
         <div class="pref-row"><div><strong>Weekly Digest</strong><small>Executive security trend report</small></div><label class="switch"><input type="checkbox" id="prefDigest" ${p.weeklyDigest ? 'checked' : ''} /><span class="switch-slider"></span></label></div>`,
        `<button type="button" class="btn btn-outline btn-rounded" id="cancelPrefBtn">Cancel</button>
         <button type="button" class="btn btn-primary btn-rounded" id="savePrefBtn">Save Preferences</button>`
      );
      $('cancelPrefBtn').addEventListener('click', closeModal);
      $('savePrefBtn').addEventListener('click', async () => {
        try {
          const res = await api.settings.update({
            notifications: {
              emailAlerts: $('prefEmail').checked,
              scanComplete: $('prefScan').checked,
              criticalFindings: $('prefCrit').checked,
              weeklyDigest: $('prefDigest').checked,
            },
          });
          currentUser = res.user;
          closeModal();
          showToast('Notification preferences saved.');
        } catch (err) {
          handleApiError(err, 'Could not save preferences.');
        }
      });
    });

    $('openAccountSecBtn').addEventListener('click', async () => {
      const twoFa = Boolean(currentUser?.twoFactorEnabled);
      let sessionsHtml = `
        <div class="detail-meta-box" style="margin-top:8px;">
          <span>Current Authenticated Session (JWT)</span>
          <strong>Active now</strong>
        </div>`;

      try {
        const sessRes = await api.auth.sessions();
        const sessions = sessRes.sessions || [];
        if (sessions.length) {
          sessionsHtml = sessions.map((s) => `
            <div class="detail-meta-box" style="margin-top:8px; display:flex; align-items:center; justify-content:space-between; gap:10px;">
              <div style="min-width:0;">
                <span style="display:block; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(s.userAgent)}</span>
                <strong>${escapeHtml(s.ip)} &middot; ${s.current ? 'Current session' : 'Active'}</strong>
              </div>
              ${s.current ? '' : `<button type="button" class="text-link text-neon text-xs" data-revoke-session="${escapeHtml(s.id)}">Revoke</button>`}
            </div>
          `).join('');
        }
      } catch {
        // Fallback to default current session display
      }

      openModal(
        'Account Security',
        `<div class="pref-row">
           <div><strong>Two-Factor Authentication (2FA)</strong><small>Protect your account with an authenticator app</small></div>
           <label class="switch"><input type="checkbox" id="twoFaToggle" ${twoFa ? 'checked' : ''} /><span class="switch-slider"></span></label>
         </div>
         <div style="margin-top:16px;">
           <strong style="color:var(--text-primary); font-size:0.86rem;">Active Sessions</strong>
           <div id="activeSessionsList">${sessionsHtml}</div>
         </div>`,
        `<button type="button" class="btn btn-primary btn-rounded" id="saveSecBtn">Done</button>`
      );

      document.querySelectorAll('[data-revoke-session]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const sid = btn.getAttribute('data-revoke-session');
          try {
            await api.auth.revokeSession(sid);
            btn.closest('.detail-meta-box')?.remove();
            showToast('Session revoked.');
          } catch (err) {
            handleApiError(err, 'Could not revoke session.');
          }
        });
      });

      $('saveSecBtn').addEventListener('click', async () => {
        try {
          const res = await api.settings.update({ twoFactorEnabled: $('twoFaToggle').checked });
          currentUser = res.user;
          closeModal();
          showToast(currentUser.twoFactorEnabled ? '2FA enabled.' : '2FA disabled.');
        } catch (err) {
          handleApiError(err, 'Could not update security settings.');
        }
      });
    });

    // Floating Chatbot events
    $('sidebarChatbotBtn')?.addEventListener('click', () => {
      setChatbotOpen(!chatOpen);
    });

    $('chatbotForm')?.addEventListener('submit', (e) => {
      e.preventDefault();
      sendChatMessage($('chatbotInput')?.value || '');
    });

    $('chatbotMessages')?.addEventListener('click', (e) => {
      const pill = e.target.closest('[data-chat-prompt]');
      if (!pill) return;
      sendChatMessage(pill.getAttribute('data-chat-prompt'));
    });

    $('chatbotClearBtn')?.addEventListener('click', () => {
      resetChatMessages();
      showToast('Chat cleared.');
    });

    $('chatbotCloseBtn')?.addEventListener('click', () => {
      setChatbotOpen(false);
    });

    $('modalCloseBtn').addEventListener('click', closeModal);
    $('modalOverlay').addEventListener('click', (e) => {
      if (e.target === $('modalOverlay')) closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeModal();
        if (chatOpen) setChatbotOpen(false);
      }
    });

    window.addEventListener('hashchange', handleHashChange);
  }

  /* ---------------- Floating Chatbot (SENTRIX AI Assistant) ---------------- */
  const CHAT_WELCOME = "Hey! Welcome to SENTRIX. I'm your cybersecurity assistant. How can I help you today?";
  const CHAT_DEFAULT_SUGGESTIONS = [
    'What is a vulnerability scanner?',
    'Explain SQL Injection.',
    'What is XSS?',
    'Explain my scan results.',
    'How can I fix vulnerabilities?',
    'Give me website security tips.',
  ];
  let chatBusy = false;
  let chatOpen = false;
  let chatHistory = [];
  let chatRequestId = 0;
  let chatFocusTimer = null;

  function setChatbotOpen(open) {
    chatOpen = Boolean(open);
    if (chatFocusTimer) {
      clearTimeout(chatFocusTimer);
      chatFocusTimer = null;
    }
    const widget = $('chatbotWidget');
    const btn = $('sidebarChatbotBtn');
    if (widget) {
      widget.classList.toggle('is-open', chatOpen);
      widget.classList.toggle('is-thinking', chatOpen && chatBusy);
      widget.setAttribute('aria-hidden', chatOpen ? 'false' : 'true');
    }
    if (btn) {
      btn.classList.toggle('active', chatOpen);
      btn.setAttribute('aria-expanded', chatOpen ? 'true' : 'false');
    }
    if (chatOpen) {
      closeSidebar();
      if (!$('chatbotMessages')?.children.length) {
        resetChatMessages();
      }
      chatFocusTimer = setTimeout(() => {
        chatFocusTimer = null;
        if (chatOpen) $('chatbotInput')?.focus();
      }, 180);
    }
  }

  function resetChatMessages() {
    chatRequestId += 1;
    chatBusy = false;
    chatHistory = [];
    $('chatbotWidget')?.classList.remove('is-thinking');
    const sendBtn = $('chatbotSendBtn');
    if (sendBtn) sendBtn.disabled = false;
    const wrap = $('chatbotMessages');
    if (!wrap) return;
    wrap.innerHTML = `
      <div class="chat-msg chat-msg-bot">
        <div class="chat-bot-avatar" aria-hidden="true">
          <svg viewBox="0 0 32 32"><use href="#icon-brand-shield" /></svg>
        </div>
        <div class="chat-bubble">${escapeHtml(CHAT_WELCOME)}</div>
      </div>
    `;
    renderChatSuggestions(CHAT_DEFAULT_SUGGESTIONS);
  }

  function formatChatText(raw) {
    const escaped = escapeHtml(raw);
    const lines = escaped.split('\n');
    let html = '';
    let inUl = false;
    let inOl = false;

    const closeLists = () => {
      if (inUl) { html += '</ul>'; inUl = false; }
      if (inOl) { html += '</ol>'; inOl = false; }
    };

    const inlineFormat = (s) => s
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/(^|[^a-zA-Z0-9_])_([^_]+?)_(?=$|[^a-zA-Z0-9_])/g, '$1<em>$2</em>');

    for (const line of lines) {
      const trimmed = line.trim();
      if (/^-\s+/.test(trimmed)) {
        if (inOl) { html += '</ol>'; inOl = false; }
        if (!inUl) { html += '<ul>'; inUl = true; }
        html += `<li>${inlineFormat(trimmed.replace(/^-\s+/, ''))}</li>`;
      } else if (/^\d+\.\s+/.test(trimmed)) {
        if (inUl) { html += '</ul>'; inUl = false; }
        if (!inOl) { html += '<ol>'; inOl = true; }
        html += `<li>${inlineFormat(trimmed.replace(/^\d+\.\s+/, ''))}</li>`;
      } else if (!trimmed) {
        closeLists();
        html += '<div style="height:5px"></div>';
      } else {
        closeLists();
        html += `<p>${inlineFormat(trimmed)}</p>`;
      }
    }
    closeLists();
    return html;
  }

  function scrollChatBottom() {
    const wrap = $('chatbotMessages');
    if (wrap) wrap.scrollTop = wrap.scrollHeight;
  }

  function renderChatSuggestions(list) {
    const wrap = $('chatbotMessages');
    if (!wrap || !Array.isArray(list) || !list.length) return;
    wrap.querySelectorAll('.chat-suggestions').forEach((el) => el.remove());

    const group = document.createElement('div');
    group.className = 'chat-suggestions';
    group.innerHTML = list.map((prompt) =>
      `<button type="button" class="chat-pill-btn" data-chat-prompt="${escapeHtml(prompt)}">${escapeHtml(prompt)}</button>`
    ).join('');
    wrap.appendChild(group);
    scrollChatBottom();
  }

  async function sendChatMessage(text) {
    const msg = String(text || '').trim();
    if (!msg || chatBusy) return;

    const wrap = $('chatbotMessages');
    const widget = $('chatbotWidget');
    const input = $('chatbotInput');
    const sendBtn = $('chatbotSendBtn');
    if (!wrap) return;

    const reqId = ++chatRequestId;
    chatBusy = true;
    if (input) input.value = '';
    if (sendBtn) sendBtn.disabled = true;
    wrap.querySelectorAll('.chat-suggestions').forEach((el) => el.remove());

    const userRow = document.createElement('div');
    userRow.className = 'chat-msg chat-msg-user';
    userRow.innerHTML = `<div class="chat-bubble">${escapeHtml(msg)}</div>`;
    wrap.appendChild(userRow);

    if (chatOpen) widget?.classList.add('is-thinking');
    scrollChatBottom();

    const appendBotReply = (htmlContent) => {
      const botRow = document.createElement('div');
      botRow.className = 'chat-msg chat-msg-bot';
      botRow.innerHTML = `
        <div class="chat-bot-avatar" aria-hidden="true"><svg viewBox="0 0 32 32"><use href="#icon-brand-shield" /></svg></div>
        <div class="chat-bubble">${htmlContent}</div>
      `;
      wrap.appendChild(botRow);
    };

    const CHAT_MIN_THINKING_MS = 3000;
    const thinkingStart = Date.now();

    try {
      const res = await api.chat.send(msg, chatHistory);
      if (reqId !== chatRequestId) return;
      const remaining = CHAT_MIN_THINKING_MS - (Date.now() - thinkingStart);
      if (remaining > 0) {
        await new Promise((resolve) => setTimeout(resolve, remaining));
      }
      if (reqId !== chatRequestId) return;
      appendBotReply(formatChatText(res.reply));
      chatHistory.push({ role: 'user', content: msg });
      chatHistory.push({ role: 'assistant', content: res.reply });
      if (chatHistory.length > 16) chatHistory = chatHistory.slice(-16);
      if (Array.isArray(res.suggestions) && res.suggestions.length) {
        renderChatSuggestions(res.suggestions);
      }
    } catch (err) {
      if (reqId !== chatRequestId) return;
      let errorText = 'The AI assistant is temporarily unavailable. Please verify the SENTRIX server is running and try again.';
      if (err?.status === 401) {
        errorText = 'Your session expired. Please sign in again to continue chatting.';
      } else if (err?.status && err?.message) {
        errorText = err.message;
      }
      appendBotReply(formatChatText(errorText));
      if (err?.status === 401) handleApiError(err);
    } finally {
      if (reqId === chatRequestId) {
        chatBusy = false;
        widget?.classList.remove('is-thinking');
        if (sendBtn) sendBtn.disabled = false;
        scrollChatBottom();
        if (chatOpen) input?.focus();
      }
    }
  }

  /* ---------------- Bootstrap ---------------- */
  async function init() {
    applyTheme(getSavedTheme() || 'dark', false);
    bindEvents();

    // Check backend health & restore session if JWT is valid
    try {
      await api.health();
      backendOnline = true;
      try {
        const me = await api.auth.me();
        currentUser = me.user;
        const saved = getSavedTheme();
        applyTheme(saved || 'dark', false);
      } catch {
        currentUser = null;
        api.setToken(null);
      }
    } catch {
      backendOnline = false;
      currentUser = null;
    }

    updateStatusBadges();
    resetChatMessages();
    handleHashChange();
  }

  init();
})();
