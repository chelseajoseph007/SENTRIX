/* ==========================================================
   SENTRIX Direct Color PDF Report Generator
   Renders a crisp, full-color A4 report on an offscreen canvas
   and wraps it into a valid PDF 1.4 binary for direct download.
   ========================================================== */
(function () {
  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h - r);
    ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - r);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }

  function drawCard(ctx, x, y, w, h) {
    ctx.save();
    roundRect(ctx, x, y, w, h, 24);
    ctx.fillStyle = '#0c1d2e';
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = 'rgba(34, 233, 159, 0.22)';
    ctx.stroke();
    ctx.restore();
  }

  function drawShieldLogo(ctx, x, y, size) {
    ctx.save();
    ctx.translate(x, y);
    const s = size / 32;
    ctx.scale(s, s);
    ctx.beginPath();
    ctx.moveTo(16, 2);
    ctx.lineTo(28, 7);
    ctx.lineTo(28, 16);
    ctx.bezierCurveTo(28, 23.5, 22.8, 28.5, 16, 30.5);
    ctx.bezierCurveTo(9.2, 28.5, 4, 23.5, 4, 16);
    ctx.lineTo(4, 7);
    ctx.closePath();
    const grad = ctx.createLinearGradient(4, 2, 28, 30);
    grad.addColorStop(0, '#22e99f');
    grad.addColorStop(1, '#10b981');
    ctx.fillStyle = 'rgba(34, 233, 159, 0.14)';
    ctx.fill();
    ctx.lineWidth = 2.4;
    ctx.strokeStyle = grad;
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(11, 16.5);
    ctx.lineTo(14.5, 20);
    ctx.lineTo(21.5, 12.5);
    ctx.lineWidth = 2.6;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.strokeStyle = '#22e99f';
    ctx.stroke();
    ctx.restore();
  }

  function drawSmoothCurve(ctx, pts) {
    if (!pts.length) return;
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[i];
      const p1 = pts[i + 1];
      const cx = (p0.x + p1.x) / 2;
      ctx.bezierCurveTo(cx, p0.y, cx, p1.y, p1.x, p1.y);
    }
  }

  function buildPdfFromJpeg(jpegBytes, imgW, imgH) {
    const encoder = new TextEncoder();
    const pageW = 595.28;
    const pageH = 841.89;
    const chunks = [];
    const offsets = [0];
    let byteLen = 0;

    function pushStr(str) {
      const bytes = encoder.encode(str);
      chunks.push(bytes);
      byteLen += bytes.length;
    }

    function pushBytes(bytes) {
      chunks.push(bytes);
      byteLen += bytes.length;
    }

    function startObj(id) {
      offsets[id] = byteLen;
      pushStr(`${id} 0 obj\n`);
    }

    pushStr('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n');

    startObj(1);
    pushStr('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

    startObj(2);
    pushStr('<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n');

    startObj(3);
    pushStr(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageW.toFixed(2)} ${pageH.toFixed(2)}] ` +
      '/Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n'
    );

    startObj(4);
    pushStr(
      `<< /Type /XObject /Subtype /Image /Width ${imgW} /Height ${imgH} ` +
      `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegBytes.length} >>\nstream\n`
    );
    pushBytes(jpegBytes);
    pushStr('\nendstream\nendobj\n');

    const contentStream = `q\n${pageW.toFixed(2)} 0 0 ${pageH.toFixed(2)} 0 0 cm\n/Im0 Do\nQ\n`;
    startObj(5);
    pushStr(`<< /Length ${contentStream.length} >>\nstream\n${contentStream}endstream\nendobj\n`);

    const xrefStart = byteLen;
    pushStr(`xref\n0 ${offsets.length}\n`);
    pushStr('0000000000 65535 f \n');
    for (let i = 1; i < offsets.length; i++) {
      pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
    }
    pushStr(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF`);

    return new Blob(chunks, { type: 'application/pdf' });
  }

  async function downloadReportPdf(reportData, user, scans = []) {
    const W = 1488;
    const H = 2105;
    const canvas = document.createElement('canvas');
    canvas.width = W;
    canvas.height = H;
    const ctx = canvas.getContext('2d');

    // Full-color dark navy background
    ctx.fillStyle = '#06131f';
    ctx.fillRect(0, 0, W, H);

    // Subtle top glow
    const bgGlow = ctx.createRadialGradient(W * 0.25, 140, 40, W * 0.25, 140, 760);
    bgGlow.addColorStop(0, 'rgba(34, 233, 159, 0.14)');
    bgGlow.addColorStop(1, 'rgba(6, 19, 31, 0)');
    ctx.fillStyle = bgGlow;
    ctx.fillRect(0, 0, W, 900);

    // Header
    drawShieldLogo(ctx, 72, 66, 62);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 40px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('SENTRIX', 152, 102);

    ctx.fillStyle = '#22e99f';
    ctx.font = '600 18px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('VULNERABILITY ASSESSMENT REPORT', 152, 130);

    const nowStr = new Date().toLocaleString();
    ctx.textAlign = 'right';
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '600 20px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(user?.name || 'Security Analyst', W - 72, 95);
    ctx.fillStyle = '#89a3b8';
    ctx.font = '400 17px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(`${user?.email || ''} · Generated ${nowStr}`, W - 72, 124);
    ctx.textAlign = 'left';

    // Divider line
    ctx.strokeStyle = 'rgba(34, 233, 159, 0.22)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(72, 162);
    ctx.lineTo(W - 72, 162);
    ctx.stroke();

    // Top Grid: Overall Security (Left) + Vulnerability Trend (Right)
    const cardTop = 200;
    const leftW = 460;
    const rightW = W - 144 - leftW - 36;
    const topH = 540;

    // --- Card 1: Overall Security ---
    drawCard(ctx, 72, cardTop, leftW, topH);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 26px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('Overall Security', 108, cardTop + 56);

    const score = Math.max(0, Math.min(100, Number(reportData?.overallSecurity ?? 0)));
    const statusLabel = reportData?.statusLabel || (score >= 80 ? 'Secure' : score >= 60 ? 'Moderate' : 'At Risk');
    const ringCx = 72 + leftW / 2;
    const ringCy = cardTop + 305;
    const ringR = 136;

    // Track
    ctx.beginPath();
    ctx.arc(ringCx, ringCy, ringR, 0, Math.PI * 2);
    ctx.lineWidth = 28;
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.08)';
    ctx.stroke();

    // Colored arc
    const ringGrad = ctx.createLinearGradient(ringCx - ringR, ringCy - ringR, ringCx + ringR, ringCy + ringR);
    if (score >= 80) {
      ringGrad.addColorStop(0, '#22e99f');
      ringGrad.addColorStop(1, '#10b981');
    } else if (score >= 60) {
      ringGrad.addColorStop(0, '#22e99f');
      ringGrad.addColorStop(1, '#f5c842');
    } else {
      ringGrad.addColorStop(0, '#f59238');
      ringGrad.addColorStop(1, '#ff4d6d');
    }

    ctx.beginPath();
    ctx.arc(ringCx, ringCy, ringR, -Math.PI / 2, -Math.PI / 2 + (Math.PI * 2 * score) / 100);
    ctx.lineWidth = 28;
    ctx.lineCap = 'round';
    ctx.strokeStyle = ringGrad;
    ctx.stroke();

    ctx.textAlign = 'center';
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 62px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(`${score}%`, ringCx, ringCy + 14);
    ctx.fillStyle = score >= 80 ? '#22e99f' : score >= 60 ? '#f5c842' : '#ff4d6d';
    ctx.font = '600 24px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(statusLabel, ringCx, ringCy + 56);
    ctx.textAlign = 'left';

    // --- Card 2: Vulnerability Trend ---
    const rightX = 72 + leftW + 36;
    drawCard(ctx, rightX, cardTop, rightW, topH);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 26px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('Vulnerability Trend', rightX + 36, cardTop + 56);

    const legend = [
      { label: 'Critical', color: '#22e99f' },
      { label: 'High', color: '#f59238' },
      { label: 'Medium', color: '#f5c842' },
      { label: 'Low', color: '#30b4f5' },
    ];
    let lx = rightX + rightW - 36;
    ctx.font = '600 17px "Segoe UI", system-ui, sans-serif';
    for (let i = legend.length - 1; i >= 0; i--) {
      const item = legend[i];
      const tw = ctx.measureText(item.label).width;
      lx -= tw;
      ctx.fillStyle = '#b9d0e0';
      ctx.fillText(item.label, lx, cardTop + 54);
      lx -= 18;
      ctx.beginPath();
      ctx.arc(lx, cardTop + 48, 6, 0, Math.PI * 2);
      ctx.fillStyle = item.color;
      ctx.fill();
      lx -= 24;
    }

    const trend = reportData?.vulnTrend || {
      days: ['Sat', 'Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri'],
      critical: [0, 0, 0, 0, 0, 0, 0],
      high: [0, 0, 0, 0, 0, 0, 0],
      medium: [0, 0, 0, 0, 0, 0, 0],
      low: [0, 0, 0, 0, 0, 0, 0],
    };

    const gx = rightX + 74;
    const gy = cardTop + 106;
    const gw = rightW - 114;
    const gh = 350;

    // Grid lines
    [0, 25, 50, 75, 100].forEach((tick) => {
      const y = gy + gh - (tick / 100) * gh;
      ctx.beginPath();
      ctx.moveTo(gx, y);
      ctx.lineTo(gx + gw, y);
      ctx.strokeStyle = 'rgba(160, 200, 225, 0.14)';
      ctx.lineWidth = 1.5;
      ctx.stroke();

      ctx.textAlign = 'right';
      ctx.fillStyle = '#7c96aa';
      ctx.font = '500 17px "Segoe UI", system-ui, sans-serif';
      ctx.fillText(String(tick), gx - 14, y + 6);
    });
    ctx.textAlign = 'left';

    const toPts = (arr) => (arr || []).map((val, idx) => ({
      x: gx + (gw * idx) / Math.max(1, arr.length - 1),
      y: gy + gh - (Math.max(0, Math.min(100, val)) / 100) * gh,
    }));

    const critPts = toPts(trend.critical);
    const highPts = toPts(trend.high);
    const medPts = toPts(trend.medium);
    const lowPts = toPts(trend.low);

    // Area fill under primary curve
    if (critPts.length > 1) {
      ctx.save();
      drawSmoothCurve(ctx, critPts);
      ctx.lineTo(critPts[critPts.length - 1].x, gy + gh);
      ctx.lineTo(critPts[0].x, gy + gh);
      ctx.closePath();
      const areaGrad = ctx.createLinearGradient(0, gy, 0, gy + gh);
      areaGrad.addColorStop(0, 'rgba(34, 233, 159, 0.28)');
      areaGrad.addColorStop(1, 'rgba(34, 233, 159, 0.0)');
      ctx.fillStyle = areaGrad;
      ctx.fill();
      ctx.restore();
    }

    const series = [
      { pts: lowPts, color: '#30b4f5', width: 3 },
      { pts: medPts, color: '#f5c842', width: 3 },
      { pts: highPts, color: '#f59238', width: 3.5 },
      { pts: critPts, color: '#22e99f', width: 4.5 },
    ];

    series.forEach(({ pts, color, width }) => {
      if (!pts.length) return;
      drawSmoothCurve(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.stroke();

      pts.forEach((p) => {
        ctx.beginPath();
        ctx.arc(p.x, p.y, 6, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = '#081825';
        ctx.stroke();
      });
    });

    // X-axis day labels
    ctx.textAlign = 'center';
    ctx.fillStyle = '#89a3b8';
    ctx.font = '500 18px "Segoe UI", system-ui, sans-serif';
    (trend.days || []).forEach((day, idx) => {
      const x = gx + (gw * idx) / Math.max(1, trend.days.length - 1);
      ctx.fillText(day, x, gy + gh + 36);
    });
    ctx.textAlign = 'left';

    // --- Middle Grid: Top Issues (Left) + Remediation Progress (Right) ---
    const midTop = cardTop + topH + 36;
    const midW = (W - 144 - 36) / 2;
    const midH = 440;

    // Card 3: Top Issues
    drawCard(ctx, 72, midTop, midW, midH);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 26px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('Top Issues', 108, midTop + 56);

    const issueColors = ['#ff4d6d', '#f59238', '#30b4f5', '#22e99f'];
    const issues = reportData?.topIssues || [];
    issues.slice(0, 4).forEach((item, idx) => {
      const rowY = midTop + 126 + idx * 74;
      const pct = Math.max(0, Math.min(100, Number(item.pct || 0)));
      const color = issueColors[idx % issueColors.length];

      ctx.fillStyle = '#d3e5f2';
      ctx.font = '600 20px "Segoe UI", system-ui, sans-serif';
      ctx.fillText(item.label || 'Other', 108, rowY);

      ctx.textAlign = 'right';
      ctx.fillStyle = color;
      ctx.fillText(`${pct}%`, 72 + midW - 36, rowY);
      ctx.textAlign = 'left';

      const trackX = 108;
      const trackY = rowY + 14;
      const trackW = midW - 72;
      const trackH = 16;

      roundRect(ctx, trackX, trackY, trackW, trackH, 8);
      ctx.fillStyle = 'rgba(255, 255, 255, 0.08)';
      ctx.fill();

      if (pct > 0) {
        roundRect(ctx, trackX, trackY, Math.max(16, (trackW * pct) / 100), trackH, 8);
        ctx.fillStyle = color;
        ctx.fill();
      }
    });

    // Card 4: Remediation Progress
    const remX = 72 + midW + 36;
    drawCard(ctx, remX, midTop, midW, midH);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 26px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('Remediation Progress', remX + 36, midTop + 56);

    const rem = reportData?.remediation || { resolved: 0, total: 0, pct: 100 };
    const remPct = Math.max(0, Math.min(100, Number(rem.pct ?? 0)));

    ctx.fillStyle = '#22e99f';
    ctx.font = '700 72px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(`${remPct}%`, remX + 36, midTop + 184);

    ctx.fillStyle = '#89a3b8';
    ctx.font = '500 22px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(`${rem.resolved} of ${rem.total} issues resolved`, remX + 36, midTop + 230);

    const remTrackX = remX + 36;
    const remTrackY = midTop + 276;
    const remTrackW = midW - 72;
    const remTrackH = 26;
    roundRect(ctx, remTrackX, remTrackY, remTrackW, remTrackH, 13);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.08)';
    ctx.fill();

    if (remPct > 0) {
      const remGrad = ctx.createLinearGradient(remTrackX, 0, remTrackX + remTrackW, 0);
      remGrad.addColorStop(0, '#10b981');
      remGrad.addColorStop(1, '#22e99f');
      roundRect(ctx, remTrackX, remTrackY, Math.max(26, (remTrackW * remPct) / 100), remTrackH, 13);
      ctx.fillStyle = remGrad;
      ctx.fill();
    }

    ctx.fillStyle = '#b9d0e0';
    ctx.font = '500 19px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(
      remPct >= 80
        ? 'Status: Strong remediation velocity across tracked assets.'
        : 'Status: Open findings remain — prioritize Critical & High items.',
      remX + 36,
      midTop + 364
    );

    // --- Bottom Card: Recent Assessed Targets ---
    const botTop = midTop + midH + 36;
    const botH = H - botTop - 110;
    drawCard(ctx, 72, botTop, W - 144, botH);
    ctx.fillStyle = '#e8f4fa';
    ctx.font = '700 26px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('Assessed Targets Summary', 108, botTop + 56);

    const recentScans = (scans || []).slice(0, 6);
    if (!recentScans.length) {
      ctx.fillStyle = '#89a3b8';
      ctx.font = '500 20px "Segoe UI", system-ui, sans-serif';
      ctx.fillText('No scans recorded yet.', 108, botTop + 120);
    } else {
      recentScans.forEach((s, idx) => {
        const y = botTop + 114 + idx * 82;
        roundRect(ctx, 108, y - 34, W - 216, 64, 14);
        ctx.fillStyle = 'rgba(255, 255, 255, 0.03)';
        ctx.fill();

        ctx.fillStyle = '#e8f4fa';
        ctx.font = '600 21px "Segoe UI", system-ui, sans-serif';
        ctx.fillText(s.domain || s.url || 'Target', 132, y + 5);

        ctx.fillStyle = '#89a3b8';
        ctx.font = '500 18px "Segoe UI", system-ui, sans-serif';
        ctx.fillText(`${s.type || 'Standard Scan'} · ${s.timeLabel || ''}`, 520, y + 5);

        const stColor = s.status === 'complete' ? '#22e99f' : s.status === 'failed' ? '#ff4d6d' : '#f5c842';
        ctx.fillStyle = stColor;
        ctx.font = '700 18px "Segoe UI", system-ui, sans-serif';
        ctx.fillText(String(s.status || 'complete').toUpperCase(), W - 360, y + 5);

        ctx.textAlign = 'right';
        ctx.fillStyle = '#e8f4fa';
        ctx.fillText(`Score: ${s.riskScore ?? '--'}/100`, W - 132, y + 5);
        ctx.textAlign = 'left';
      });
    }

    // Footer
    ctx.fillStyle = '#7c96aa';
    ctx.font = '500 17px "Segoe UI", system-ui, sans-serif';
    ctx.fillText('SENTRIX Vulnerability Assessment Platform · Confidential Security Report', 72, H - 52);
    ctx.textAlign = 'right';
    ctx.fillText('Page 1 of 1', W - 72, H - 52);
    ctx.textAlign = 'left';

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.94));
    const jpegBytes = new Uint8Array(await blob.arrayBuffer());
    const pdfBlob = buildPdfFromJpeg(jpegBytes, W, H);

    const url = URL.createObjectURL(pdfBlob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentrix-security-report-${new Date().toISOString().slice(0, 10)}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  window.SentrixReportPdf = { downloadReportPdf };
})();
