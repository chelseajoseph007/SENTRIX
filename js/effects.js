/* ==========================================================
   SENTRIX Living UI Effects: Particles, Counters & Glow Hover
   Zero external dependencies · Respects prefers-reduced-motion
   ========================================================== */
(function () {
  const prefersReduced = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* 1. Subtle Moving Cybersecurity Particles Background */
  function initParticles() {
    if (prefersReduced) return;
    const canvas = document.getElementById('bgParticles');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let width = 0;
    let height = 0;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let particles = [];
    let rafId = null;

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const targetCount = Math.min(48, Math.max(18, Math.floor((width * height) / 34000)));
      if (particles.length !== targetCount) {
        particles = Array.from({ length: targetCount }, () => ({
          x: Math.random() * width,
          y: Math.random() * height,
          r: Math.random() * 1.9 + 0.7,
          vx: (Math.random() - 0.5) * 0.28,
          vy: (Math.random() - 0.5) * 0.26,
          alpha: Math.random() * 0.55 + 0.22,
          color: Math.random() > 0.35 ? '35, 233, 158' : '34, 211, 238',
        }));
      }
    }

    function step() {
      ctx.clearRect(0, 0, width, height);
      const isLight =
        document.documentElement.classList.contains('in-app') &&
        document.documentElement.getAttribute('data-theme') === 'light';

      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.x += p.vx;
        p.y += p.vy;

        if (p.x < -10) p.x = width + 10;
        if (p.x > width + 10) p.x = -10;
        if (p.y < -10) p.y = height + 10;
        if (p.y > height + 10) p.y = -10;

        const dotColor = isLight
          ? (p.color === '35, 233, 158' ? '124, 58, 237' : '167, 139, 250')
          : p.color;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${dotColor}, ${isLight ? p.alpha * 0.65 : p.alpha})`;
        ctx.fill();

        // Subtle connecting mesh line between nearby particles
        for (let j = i + 1; j < particles.length; j++) {
          const q = particles[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 130) {
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.strokeStyle = isLight
              ? `rgba(124, 58, 237, ${(1 - dist / 130) * 0.08})`
              : `rgba(35, 233, 158, ${(1 - dist / 130) * 0.1})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }

      rafId = requestAnimationFrame(step);
    }

    resize();
    step();

    window.addEventListener('resize', resize, { passive: true });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && rafId) {
        cancelAnimationFrame(rafId);
        rafId = null;
      } else if (!document.hidden && !rafId) {
        step();
      }
    });
  }

  /* 2. Mouse-Reactive Luminous Spotlight Border on Cards */
  function initCardSpotlight() {
    if (prefersReduced) return;
    document.addEventListener('pointermove', (e) => {
      const card = e.target.closest('.panel-card, .stat-card, .strip-item, .feature-card');
      if (!card) return;
      const rect = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${(e.clientX - rect.left).toFixed(1)}px`);
      card.style.setProperty('--my', `${(e.clientY - rect.top).toFixed(1)}px`);
    }, { passive: true });
  }

  /* 3. Smooth Count-Up Animation for KPI Numbers */
  function animateCount(el, target, duration = 680) {
    if (!el) return;
    const end = Number(target);
    if (prefersReduced || Number.isNaN(end)) {
      el.textContent = target;
      return;
    }

    const startVal = 0;
    const startTime = performance.now();

    function frame(now) {
      const progress = Math.min(1, (now - startTime) / duration);
      // easeOutCubic
      const eased = 1 - Math.pow(1 - progress, 3);
      el.textContent = Math.round(startVal + (end - startVal) * eased);
      if (progress < 1) {
        requestAnimationFrame(frame);
      } else {
        el.textContent = end;
      }
    }

    requestAnimationFrame(frame);
  }

  /* 4. Staggered Card Entrance Reveal per View */
  function revealViewCards(container) {
    if (!container) return;
    const cards = container.querySelectorAll('.stat-card, .panel-card, .settings-row-card, .settings-logout-btn, .strip-item, .feature-card');
    cards.forEach((card, idx) => {
      if (prefersReduced) {
        card.classList.add('is-visible');
        return;
      }
      card.classList.remove('reveal-card', 'is-visible');
      card.style.setProperty('--reveal-delay', `${Math.min(idx * 38, 190)}ms`);
      card.classList.add('reveal-card');
      // Force reflow so switching back re-triggers cleanly
      void card.offsetWidth;
      card.classList.add('is-visible');
    });
  }

  function init() {
    initParticles();
    initCardSpotlight();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  window.SentrixEffects = {
    animateCount,
    revealViewCards,
  };
})();
