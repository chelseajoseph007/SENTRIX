/* ==========================================================
   SENTRIX Interactive Inline SVG Charts
   ========================================================== */
(function () {
  const tooltipEl = () => document.getElementById('chartTooltip');

  function showTooltip(evt, html) {
    const tip = tooltipEl();
    if (!tip) return;
    tip.innerHTML = html;
    tip.classList.remove('hidden');
    const pad = 14;
    const x = Math.min(evt.clientX + pad, window.innerWidth - tip.offsetWidth - 12);
    const y = Math.max(12, evt.clientY - tip.offsetHeight - 10);
    tip.style.left = x + 'px';
    tip.style.top = y + 'px';
  }

  function hideTooltip() {
    const tip = tooltipEl();
    if (tip) tip.classList.add('hidden');
  }

  /* 1. Risk Distribution Donut Chart */
  function renderDonut(container, legendContainer, slices) {
    if (!container) return;
    const size = 160;
    const cx = size / 2;
    const cy = size / 2;
    const r = 56;
    const strokeW = 22;
    const circ = 2 * Math.PI * r;
    const total = slices.reduce((acc, s) => acc + s.pct, 0) || 1;

    let offset = 0;
    const paths = slices.map((slice) => {
      const len = (slice.pct / total) * circ;
      const dashArray = `${Math.max(0, len - 2)} ${circ}`;
      const dashOffset = -offset;
      offset += len;
      return `<circle
        cx="${cx}" cy="${cy}" r="${r}"
        fill="none"
        stroke="${slice.color}"
        stroke-width="${strokeW}"
        stroke-dasharray="${dashArray}"
        stroke-dashoffset="${dashOffset}"
        transform="rotate(-90 ${cx} ${cy})"
        class="donut-seg"
        data-label="${slice.label}"
        data-pct="${slice.pct}"
        data-count="${slice.count ?? ''}"
        style="cursor:pointer; transition: stroke-width 0.18s ease, opacity 0.18s ease;"
      />`;
    }).join('');

    const isLight = document.documentElement.classList.contains('in-app') && document.documentElement.getAttribute('data-theme') === 'light';
    const trackStroke = isLight ? 'rgba(130, 80, 215, 0.1)' : 'rgba(255,255,255,0.06)';
    container.innerHTML = `
      <svg viewBox="0 0 ${size} ${size}" role="img" aria-label="Risk Distribution Donut Chart">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${trackStroke}" stroke-width="${strokeW}" />
        ${paths}
      </svg>
    `;

    container.querySelectorAll('.donut-seg').forEach((seg) => {
      seg.addEventListener('mousemove', (e) => {
        seg.setAttribute('stroke-width', String(strokeW + 4));
        const label = seg.getAttribute('data-label');
        const pct = seg.getAttribute('data-pct');
        const count = seg.getAttribute('data-count');
        showTooltip(e, `<strong>${label}</strong><br/>${pct}% of findings${count ? ` (${count})` : ''}`);
      });
      seg.addEventListener('mouseleave', () => {
        seg.setAttribute('stroke-width', String(strokeW));
        hideTooltip();
      });
    });

    if (legendContainer) {
      legendContainer.innerHTML = slices.map((s) => `
        <li>
          <span class="legend-name">
            <i class="dot" style="background:${s.color}"></i>
            <span>${s.label}</span>
          </span>
          <strong>${s.pct}%</strong>
        </li>
      `).join('');
    }
  }

  /* Smooth cubic path helper */
  function smoothPath(points) {
    if (!points.length) return '';
    if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
    let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
    for (let i = 0; i < points.length - 1; i++) {
      const p0 = points[i];
      const p1 = points[i + 1];
      const mx = (p0.x + p1.x) / 2;
      d += ` C ${mx.toFixed(1)} ${p0.y.toFixed(1)}, ${mx.toFixed(1)} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
    }
    return d;
  }

  /* 2. Security Trend Line + Area Chart */
  function renderLineTrend(container, data) {
    if (!container || !data.length) return;
    const w = 420;
    const h = 195;
    const padL = 32;
    const padR = 14;
    const padT = 14;
    const padB = 28;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const ticks = [0, 25, 50, 75, 100];

    const pts = data.map((d, i) => ({
      x: padL + (innerW * i) / Math.max(1, data.length - 1),
      y: padT + innerH - (d.score / 100) * innerH,
      day: d.day,
      score: d.score,
    }));

    const lineD = smoothPath(pts);
    const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + innerH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

    const isLight = document.documentElement.classList.contains('in-app') && document.documentElement.getAttribute('data-theme') === 'light';
    const gridStroke = isLight ? '#E6DDF4' : 'rgba(160,200,225,0.12)';
    const axisFill = isLight ? '#81758F' : '#7c96aa';
    const xFill = isLight ? '#81758F' : '#89a3b8';
    const accent = isLight ? '#8250D7' : '#23e99e';
    const lineAccent = isLight ? '#8250D7' : '#24ec9f';
    const dotBorder = isLight ? '#FFFFFF' : '#081825';

    const gridSvg = ticks.map((t) => {
      const y = padT + innerH - (t / 100) * innerH;
      return `
        <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="${gridStroke}" stroke-width="1" />
        <text x="${padL - 8}" y="${y + 3}" text-anchor="end" fill="${axisFill}" font-size="9.5">${t}</text>
      `;
    }).join('');

    const xLabels = pts.map((p) => `
      <text x="${p.x}" y="${h - 8}" text-anchor="middle" fill="${xFill}" font-size="9.5">${p.day}</text>
    `).join('');

    const dots = pts.map((p) => `
      <circle cx="${p.x}" cy="${p.y}" r="4.5" fill="${accent}" stroke="${dotBorder}" stroke-width="2"
              class="trend-pt" data-day="${p.day}" data-score="${p.score}" style="cursor:pointer;" />
    `).join('');

    container.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Security Trend Chart">
        ${gridSvg}
        <path d="${areaD}" fill="url(#trendAreaGrad)" class="chart-fade-in" />
        <path d="${lineD}" fill="none" stroke="${lineAccent}" stroke-width="2.6" filter="url(#softGlow)" class="chart-line-draw" />
        ${xLabels}
        ${dots}
      </svg>
    `;

    container.querySelectorAll('.trend-pt').forEach((pt) => {
      pt.addEventListener('mousemove', (e) => {
        pt.setAttribute('r', '6.5');
        showTooltip(e, `<strong>${pt.getAttribute('data-day')}</strong><br/>Security Score: <span style="color:${accent}">${pt.getAttribute('data-score')}</span>`);
      });
      pt.addEventListener('mouseleave', () => {
        pt.setAttribute('r', '4.5');
        hideTooltip();
      });
    });
  }

  /* 3. Multi-Series Vulnerability Trend Chart (Reports Page) */
  function renderMultiTrend(container, trend) {
    if (!container || !trend) return;
    const w = 520;
    const h = 195;
    const padL = 32;
    const padR = 14;
    const padT = 14;
    const padB = 28;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const ticks = [0, 25, 50, 75, 100];

    const isLight = document.documentElement.classList.contains('in-app') && document.documentElement.getAttribute('data-theme') === 'light';
    const gridStroke = isLight ? '#E6DDF4' : 'rgba(160,200,225,0.12)';
    const axisFill = isLight ? '#81758F' : '#7c96aa';
    const xFill = isLight ? '#81758F' : '#89a3b8';
    const dotBorder = isLight ? '#FFFFFF' : '#081825';
    const critColor = isLight ? '#dc2626' : '#22e99f';
    const highColor = isLight ? '#ea580c' : '#f59238';
    const medColor = isLight ? '#ca8a04' : '#f5c842';
    const lowColor = isLight ? '#2563eb' : '#30b4f5';

    const gridSvg = ticks.map((t) => {
      const y = padT + innerH - (t / 100) * innerH;
      return `
        <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="${gridStroke}" stroke-width="1" />
        <text x="${padL - 8}" y="${y + 3}" text-anchor="end" fill="${axisFill}" font-size="9.5">${t}</text>
      `;
    }).join('');

    function toPts(arr) {
      return arr.map((val, i) => ({
        x: padL + (innerW * i) / Math.max(1, arr.length - 1),
        y: padT + innerH - (val / 100) * innerH,
        val,
        day: trend.days[i],
      }));
    }

    const critPts = toPts(trend.critical);
    const highPts = toPts(trend.high);
    const medPts = toPts(trend.medium);
    const lowPts = toPts(trend.low);

    const critLine = smoothPath(critPts);
    const critArea = `${critLine} L ${critPts[critPts.length - 1].x.toFixed(1)} ${(padT + innerH).toFixed(1)} L ${critPts[0].x.toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

    const xLabels = critPts.map((p) => `
      <text x="${p.x}" y="${h - 8}" text-anchor="middle" fill="${xFill}" font-size="9.5">${p.day}</text>
    `).join('');

    function makeDots(pts, label, color) {
      return pts.map((p) => `
        <circle cx="${p.x}" cy="${p.y}" r="3.8" fill="${color}" stroke="${dotBorder}" stroke-width="1.5"
                class="mt-pt" data-day="${p.day}" data-label="${label}" data-val="${p.val}" data-color="${color}" style="cursor:pointer;" />
      `).join('');
    }

    container.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Vulnerability Trend Chart">
        ${gridSvg}
        <path d="${critArea}" fill="url(#multiAreaGrad)" class="chart-fade-in" />
        <path d="${critLine}" fill="none" stroke="${critColor}" stroke-width="2.4" filter="url(#softGlow)" class="chart-line-draw" />
        <path d="${smoothPath(highPts)}" fill="none" stroke="${highColor}" stroke-width="1.6" stroke-opacity="0.78" class="chart-line-draw" />
        <path d="${smoothPath(medPts)}" fill="none" stroke="${medColor}" stroke-width="1.4" stroke-opacity="0.7" class="chart-line-draw" />
        <path d="${smoothPath(lowPts)}" fill="none" stroke="${lowColor}" stroke-width="1.4" stroke-opacity="0.7" class="chart-line-draw" />
        ${xLabels}
        ${makeDots(critPts, isLight ? 'Critical' : 'Total Risk Index', critColor)}
        ${makeDots(highPts, 'High', highColor)}
        ${makeDots(medPts, 'Medium', medColor)}
        ${makeDots(lowPts, 'Low', lowColor)}
      </svg>
    `;

    container.querySelectorAll('.mt-pt').forEach((pt) => {
      pt.addEventListener('mousemove', (e) => {
        pt.setAttribute('r', '5.8');
        showTooltip(e, `<strong>${pt.getAttribute('data-day')}</strong><br/><span style="color:${pt.getAttribute('data-color')}">${pt.getAttribute('data-label')}</span>: ${pt.getAttribute('data-val')}`);
      });
      pt.addEventListener('mouseleave', () => {
        pt.setAttribute('r', '3.8');
        hideTooltip();
      });
    });
  }

  /* 4. Semi-Circular Risk Score Gauge (Scan Results) */
  function renderRiskGauge(container, score) {
    if (!container) return;
    const clamped = Math.max(0, Math.min(100, score));
    const r = 56;
    const cx = 75;
    const cy = 72;
    const semiCirc = Math.PI * r;
    const dashLen = (clamped / 100) * semiCirc;

    const isLight = document.documentElement.classList.contains('in-app') && document.documentElement.getAttribute('data-theme') === 'light';
    const trackStroke = isLight ? '#E9DFFF' : 'rgba(255,255,255,0.1)';
    const arcStroke = isLight ? '#8250D7' : 'url(#ringGrad)';
    const subColor = isLight ? '#81758F' : '#89a3b8';

    container.innerHTML = `
      <svg viewBox="0 0 150 86" role="img" aria-label="Risk Score ${clamped}">
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="${trackStroke}" stroke-width="12" stroke-linecap="round" />
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="${arcStroke}" stroke-width="12" stroke-linecap="round"
              stroke-dasharray="${dashLen.toFixed(1)} ${semiCirc.toFixed(1)}"
              filter="url(#softGlow)" />
        <text x="${cx}" y="${cy - 18}" text-anchor="middle" fill="var(--text-primary)" font-size="28" font-weight="700">${clamped}</text>
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="${subColor}" font-size="10">Risk Score</text>
      </svg>
    `;
  }

  /* 5. Circular Overall Security Ring (Reports Page) */
  function renderOverallRing(container, pct, label = 'Secure') {
    if (!container) return;
    const clamped = Math.max(0, Math.min(100, pct));
    const r = 64;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - clamped / 100);

    const isLight = document.documentElement.classList.contains('in-app') && document.documentElement.getAttribute('data-theme') === 'light';
    const trackStroke = isLight ? '#E9DFFF' : 'rgba(255,255,255,0.08)';
    const arcStroke = isLight ? (clamped < 60 ? '#ec4899' : '#8250D7') : 'url(#ringGrad)';
    const labelFill = isLight ? (clamped < 60 ? '#be123c' : '#8250D7') : '#23e99e';

    container.innerHTML = `
      <svg viewBox="0 0 164 164" role="img" aria-label="Overall Security ${clamped}%">
        <circle cx="82" cy="82" r="${r}" fill="none" stroke="${trackStroke}" stroke-width="15" />
        <circle cx="82" cy="82" r="${r}" fill="none" stroke="${arcStroke}" stroke-width="15"
                stroke-linecap="round"
                stroke-dasharray="${circ.toFixed(1)}"
                stroke-dashoffset="${offset.toFixed(1)}"
                transform="rotate(-90 82 82)"
                filter="url(#softGlow)" />
        <text x="82" y="79" text-anchor="middle" fill="var(--text-primary)" font-size="29" font-weight="700">${clamped}%</text>
        <text x="82" y="100" text-anchor="middle" fill="${labelFill}" font-size="12.5" font-weight="600">${label}</text>
      </svg>
    `;
  }

  window.SentrixCharts = {
    renderDonut,
    renderLineTrend,
    renderMultiTrend,
    renderRiskGauge,
    renderOverallRing,
  };
})();
