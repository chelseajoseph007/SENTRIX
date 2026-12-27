/* ==========================================================
   SENTRIX Futuristic Neon Green & Teal Cursor + Particle Trail
   Zero-lag rAF + GPU transform + fixed-size particle pool
   ========================================================== */
(function () {
  const isTouchDevice = window.matchMedia &&
    (window.matchMedia('(pointer: coarse)').matches || window.matchMedia('(hover: none)').matches);
  const prefersReduced = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (isTouchDevice || prefersReduced) return;

  const MAX_PARTICLES = 28;
  const PARTICLE_LIFE_MS = 380;
  const PULSE_LIFE_MS = 320;

  const INTERACTIVE_SELECTOR = [
    'a',
    'button',
    '.btn',
    '[role="button"]',
    'label.checkbox-label',
    'label.switch',
    '.stat-card-sev',
    '.scan-type-card',
    '.settings-row-card:not(.settings-row-static)',
    '.recent-scan-item',
    '.page-btn',
    '.search-hit',
  ].join(',');

  const NATIVE_INPUT_SELECTOR = 'input, textarea, select, [contenteditable="true"]';

  function initCursor() {
    const layer = document.getElementById('sentrixCursorLayer');
    const dot = document.getElementById('sentrixCursorDot');
    const pulseEl = document.getElementById('sentrixCursorPulse');
    if (!layer || !dot || !pulseEl) return;

    document.documentElement.classList.add('has-custom-cursor');

    // Pre-allocate fixed particle pool (zero DOM churn during mouse move)
    const pool = [];
    for (let i = 0; i < MAX_PARTICLES; i++) {
      const el = document.createElement('span');
      el.className = i % 3 === 1 ? 'sentrix-cursor-particle is-teal' : 'sentrix-cursor-particle';
      layer.appendChild(el);
      pool.push({ el, active: false, x: 0, y: 0, vx: 0, vy: 0, born: 0, size: 1 });
    }
    let poolIndex = 0;

    let pointerX = -100;
    let pointerY = -100;
    let lastEmitX = -100;
    let lastEmitY = -100;
    let visible = false;
    let isHovering = false;
    let isNativeInput = false;
    let dotScale = 1;
    let targetDotScale = 1;
    let rafId = null;

    let pulseActive = false;
    let pulseBorn = 0;
    let pulseX = 0;
    let pulseY = 0;

    function setVisible(show) {
      if (visible === show) return;
      visible = show;
      layer.classList.toggle('is-visible', show);
    }

    function spawnParticle(x, y, speed) {
      const p = pool[poolIndex];
      poolIndex = (poolIndex + 1) % MAX_PARTICLES;

      const jitterAngle = Math.random() * Math.PI * 2;
      const drift = 0.25 + Math.min(0.9, speed * 0.015);
      p.active = true;
      p.x = x + (Math.random() - 0.5) * 3;
      p.y = y + (Math.random() - 0.5) * 3;
      p.vx = Math.cos(jitterAngle) * drift;
      p.vy = Math.sin(jitterAngle) * drift;
      p.born = performance.now();
      p.size = 0.75 + Math.random() * 0.5;
    }

    function updateDotImmediate() {
      dot.style.transform =
        `translate3d(${pointerX.toFixed(1)}px, ${pointerY.toFixed(1)}px, 0) scale(${dotScale.toFixed(3)})`;
    }

    function tick(now) {
      let keepRunning = false;

      // Smoothly settle dot scale on hover/press while position stays instant
      const scaleDiff = targetDotScale - dotScale;
      if (Math.abs(scaleDiff) > 0.005) {
        dotScale += scaleDiff * 0.28;
        keepRunning = true;
      } else {
        dotScale = targetDotScale;
      }
      updateDotImmediate();

      // Update click neon pulse
      if (pulseActive) {
        const age = now - pulseBorn;
        if (age >= PULSE_LIFE_MS) {
          pulseActive = false;
          pulseEl.style.opacity = '0';
        } else {
          const t = age / PULSE_LIFE_MS;
          const easeOut = 1 - Math.pow(1 - t, 3);
          const scale = 0.45 + easeOut * 1.15;
          const opacity = (1 - t) * 0.85;
          pulseEl.style.transform =
            `translate3d(${pulseX.toFixed(1)}px, ${pulseY.toFixed(1)}px, 0) scale(${scale.toFixed(3)})`;
          pulseEl.style.opacity = opacity.toFixed(3);
          keepRunning = true;
        }
      }

      // Update pooled digital particles
      for (let i = 0; i < MAX_PARTICLES; i++) {
        const p = pool[i];
        if (!p.active) continue;
        const age = now - p.born;
        if (age >= PARTICLE_LIFE_MS) {
          p.active = false;
          p.el.style.opacity = '0';
          continue;
        }
        const t = age / PARTICLE_LIFE_MS;
        p.x += p.vx;
        p.y += p.vy;
        const scale = p.size * (1 - t * 0.8);
        const opacity = (1 - t) * 0.9;
        p.el.style.transform =
          `translate3d(${p.x.toFixed(1)}px, ${p.y.toFixed(1)}px, 0) scale(${scale.toFixed(3)})`;
        p.el.style.opacity = opacity.toFixed(3);
        keepRunning = true;
      }

      if (keepRunning) {
        rafId = requestAnimationFrame(tick);
      } else {
        rafId = null;
      }
    }

    function startLoop() {
      if (!rafId) rafId = requestAnimationFrame(tick);
    }

    function updateTargetState(target) {
      const hasClosest = target && typeof target.closest === 'function';
      isNativeInput = Boolean(hasClosest && target.closest(NATIVE_INPUT_SELECTOR));
      isHovering = !isNativeInput && Boolean(hasClosest && target.closest(INTERACTIVE_SELECTOR));
      layer.classList.toggle('is-native-input', isNativeInput);
      layer.classList.toggle('is-hover', isHovering);
      targetDotScale = isHovering ? 1.38 : 1;
      startLoop();
    }

    function onPointerMove(e) {
      if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
      pointerX = e.clientX;
      pointerY = e.clientY;

      if (!visible) {
        lastEmitX = pointerX;
        lastEmitY = pointerY;
        setVisible(true);
      }

      // Instant position update (no lag)
      updateDotImmediate();
      updateTargetState(e.target);

      // Emit particles proportional to speed when not on a native text input
      if (!isNativeInput) {
        const dx = pointerX - lastEmitX;
        const dy = pointerY - lastEmitY;
        const dist = Math.hypot(dx, dy);
        if (dist >= 6) {
          const count = dist > 36 ? 3 : dist > 18 ? 2 : 1;
          for (let i = 0; i < count; i++) {
            const frac = (i + 1) / count;
            spawnParticle(lastEmitX + dx * frac, lastEmitY + dy * frac, dist);
          }
          lastEmitX = pointerX;
          lastEmitY = pointerY;
          startLoop();
        }
      }
    }

    function onPointerOver(e) {
      updateTargetState(e.target);
    }

    function onPointerDown(e) {
      if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
      pointerX = e.clientX;
      pointerY = e.clientY;
      pulseX = pointerX;
      pulseY = pointerY;
      pulseBorn = performance.now();
      pulseActive = true;
      targetDotScale = 0.85;
      startLoop();
    }

    function onPointerUp() {
      targetDotScale = isHovering ? 1.38 : 1;
      startLoop();
    }

    function onHide() {
      setVisible(false);
    }

    function cleanup() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      document.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('pointerover', onPointerOver);
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('pointerup', onPointerUp);
      document.removeEventListener('mouseleave', onHide);
      window.removeEventListener('blur', onHide);
      window.removeEventListener('pagehide', cleanup);
    }

    document.addEventListener('pointermove', onPointerMove, { passive: true });
    document.addEventListener('pointerover', onPointerOver, { passive: true });
    document.addEventListener('pointerdown', onPointerDown, { passive: true });
    document.addEventListener('pointerup', onPointerUp, { passive: true });
    document.addEventListener('mouseleave', onHide);
    window.addEventListener('blur', onHide);
    window.addEventListener('pagehide', cleanup);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initCursor);
  } else {
    initCursor();
  }
})();
