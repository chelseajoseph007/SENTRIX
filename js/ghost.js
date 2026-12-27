/* ==========================================================
   SENTRIX Roaming Ghost Mascot Flight Controller
   Smooth curved flight paths, corner entry, button avoidance,
   gentle tilting, waving, and periodic welcome speech bubble.
   ========================================================== */
(function () {
  const prefersReduced = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function initGhost() {
    const mascot = document.getElementById('ghostMascot');
    const bodyStage = document.getElementById('ghostBodyStage');
    const flipWrap = document.getElementById('ghostFlipWrap');
    const homeView = document.getElementById('view-home');
    if (!mascot || !bodyStage || !flipWrap || !homeView) return;

    if (prefersReduced) {
      mascot.classList.add('show-bubble');
      return;
    }

    const PAD = 20;
    let rafId = null;
    let mode = 'flying'; // 'flying' | 'paused'
    let segmentStart = 0;
    let segmentDuration = 2800;
    let pauseUntil = 0;
    let flightsSinceGreet = 0;
    let nextGreetAfter = 3;
    let bubbleTimer = null;

    let p0 = { x: 0, y: 0 };
    let pc = { x: 0, y: 0 };
    let p1 = { x: 0, y: 0 };
    let current = { x: 0, y: 0 };
    let facingRight = true;
    let currentTilt = 0;
    let waypointIndex = 0;

    function getSize() {
      const rect = mascot.getBoundingClientRect();
      return {
        w: rect.width || 120,
        h: rect.height || 145,
      };
    }

    function getProtectedRects() {
      const selectors = [
        '#view-home .hero-actions',
        '#view-home .landing-nav .btn',
        '#view-home .landing-nav .brand',
      ];
      const rects = [];
      for (const sel of selectors) {
        document.querySelectorAll(sel).forEach((el) => {
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {
            rects.push({
              left: r.left - 18,
              top: r.top - 18,
              right: r.right + 18,
              bottom: r.bottom + 18,
            });
          }
        });
      }
      return rects;
    }

    function overlapsAny(x, y, size, rects) {
      const r = { left: x, top: y, right: x + size.w, bottom: y + size.h };
      return rects.some((b) =>
        r.left < b.right && r.right > b.left && r.top < b.bottom && r.bottom > b.top
      );
    }

    function clampPoint(x, y, size) {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      return {
        x: Math.max(PAD, Math.min(vw - size.w - PAD, x)),
        y: Math.max(PAD + 56, Math.min(vh - size.h - PAD, y)),
      };
    }

    // Playful normalized waypoints spanning the entire homepage while staying airy
    function buildWaypoints(size) {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const isNarrow = vw < 760;

      const raw = isNarrow
        ? [
            { x: vw * 0.62, y: vh * 0.14 },
            { x: vw * 0.06, y: vh * 0.44 },
            { x: vw * 0.64, y: vh * 0.50 },
            { x: vw * 0.08, y: vh * 0.72 },
            { x: vw * 0.58, y: vh * 0.74 },
          ]
        : [
            { x: vw * 0.51, y: vh * 0.34 }, // Greeting perch beside shield
            { x: vw * 0.36, y: vh * 0.14 }, // Sweeping upper center
            { x: vw * 0.05, y: vh * 0.16 }, // Upper left edge
            { x: vw * 0.08, y: vh * 0.73 }, // Lower left gliding past buttons
            { x: vw * 0.43, y: vh * 0.69 }, // Lower center near wave glow
            { x: vw * 0.85, y: vh * 0.68 }, // Lower right corner
            { x: vw * 0.84, y: vh * 0.18 }, // Upper right edge
          ];

      const protectedRects = getProtectedRects();
      return raw.map((pt) => {
        const clamped = clampPoint(pt.x, pt.y, size);
        if (!overlapsAny(clamped.x, clamped.y, size, protectedRects)) {
          return clamped;
        }
        // Shift smoothly downward or rightward if a viewport resize causes overlap
        const candidates = [
          clampPoint(clamped.x, clamped.y - size.h * 0.9, size),
          clampPoint(clamped.x, clamped.y + size.h * 0.9, size),
          clampPoint(vw * 0.52, vh * 0.34, size),
          clampPoint(vw * 0.82, vh * 0.2, size),
        ];
        return candidates.find((c) => !overlapsAny(c.x, c.y, size, protectedRects)) || clamped;
      });
    }

    function showGreeting(durationMs = 3600) {
      if (bubbleTimer) clearTimeout(bubbleTimer);
      mascot.classList.add('show-bubble', 'is-waving');
      bubbleTimer = setTimeout(() => {
        mascot.classList.remove('show-bubble', 'is-waving');
        bubbleTimer = null;
      }, durationMs);
    }

    function easeInOutCubic(t) {
      return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
    }

    function quadBezier(a, c, b, t) {
      const inv = 1 - t;
      return {
        x: inv * inv * a.x + 2 * inv * t * c.x + t * t * b.x,
        y: inv * inv * a.y + 2 * inv * t * c.y + t * t * b.y,
      };
    }

    function pickNextSegment(now) {
      const size = getSize();
      const waypoints = buildWaypoints(size);
      waypointIndex = (waypointIndex + 1) % waypoints.length;

      p0 = { x: current.x, y: current.y };
      p1 = waypoints[waypointIndex];

      // Create a generous, curved arc perpendicular to travel direction
      const dx = p1.x - p0.x;
      const dy = p1.y - p0.y;
      const dist = Math.hypot(dx, dy) || 1;
      const curveSign = waypointIndex % 2 === 0 ? 1 : -1;
      const arcOffset = Math.min(130, dist * 0.34) * curveSign;
      const nx = -dy / dist;
      const ny = dx / dist;

      pc = {
        x: (p0.x + p1.x) / 2 + nx * arcOffset,
        y: (p0.y + p1.y) / 2 + ny * arcOffset,
      };

      segmentStart = now;
      // Smooth, relaxed cruising speed (~180-240 px/s)
      segmentDuration = Math.max(2600, Math.min(5400, (dist / 170) * 1000));
      mode = 'flying';
    }

    function renderTransform(x, y, tiltDeg) {
      mascot.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0)`;
      bodyStage.style.transform = `rotate(${tiltDeg.toFixed(2)}deg)`;
      flipWrap.style.transform = facingRight ? 'scaleX(1)' : 'scaleX(-1)';
    }

    function startEntryFlight() {
      const size = getSize();
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const waypoints = buildWaypoints(size);

      // Spawn just outside the lower-right corner
      p0 = { x: vw + size.w * 0.6, y: vh - size.h * 0.8 };
      p1 = waypoints[0]; // Welcoming perch near the hero shield
      pc = { x: vw * 0.78, y: vh * 0.22 };
      current = { x: p0.x, y: p0.y };
      waypointIndex = 0;
      segmentStart = null; // Sync cleanly to first rAF timestamp
      segmentDuration = 2200;
      mode = 'entry';
      facingRight = false;
      renderTransform(current.x, current.y, -10);
    }

    function tick(now) {
      const isHomeActive = homeView.classList.contains('active');
      if (!isHomeActive || document.hidden) {
        rafId = null;
        return;
      }

      if (mode === 'paused') {
        // Gentle leveling tilt while pausing & waving
        currentTilt += (0 - currentTilt) * 0.08;
        renderTransform(current.x, current.y, currentTilt);
        if (now >= pauseUntil) {
          flightsSinceGreet = 0;
          nextGreetAfter = 2 + Math.floor(Math.random() * 2); // Greet every 2–3 legs
          pickNextSegment(now);
        }
        rafId = requestAnimationFrame(tick);
        return;
      }

      if (segmentStart === null) segmentStart = now;
      const rawT = Math.max(0, Math.min(1, (now - segmentStart) / segmentDuration));
      const t = easeInOutCubic(rawT);
      const nextPos = quadBezier(p0, pc, p1, t);

      // Add soft organic vertical wave while gliding
      const waveY = Math.sin(rawT * Math.PI * 2) * 10;
      const vx = nextPos.x - current.x;
      current = { x: nextPos.x, y: nextPos.y };

      if (Math.abs(vx) > 0.35) {
        facingRight = vx > 0;
      }
      const targetTilt = Math.max(-13, Math.min(13, vx * 1.45));
      currentTilt += (targetTilt - currentTilt) * 0.1;

      renderTransform(current.x, current.y + waveY, currentTilt);

      if (rawT >= 1) {
        if (mode === 'entry') {
          facingRight = true;
          mode = 'paused';
          pauseUntil = now + 3800;
          showGreeting(3500);
        } else {
          flightsSinceGreet += 1;
          if (flightsSinceGreet >= nextGreetAfter) {
            mode = 'paused';
            pauseUntil = now + 3600;
            showGreeting(3200);
          } else {
            // Brief natural float before curving onto the next leg
            pickNextSegment(now);
          }
        }
      }

      rafId = requestAnimationFrame(tick);
    }

    function ensureRunning() {
      if (!homeView.classList.contains('active') || document.hidden) return;
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
    }

    // Watch homepage view visibility so the roaming loop sleeps on Login/Dashboard
    const observer = new MutationObserver(() => {
      if (homeView.classList.contains('active')) {
        ensureRunning();
      } else {
        mascot.classList.remove('show-bubble', 'is-waving');
      }
    });
    observer.observe(homeView, { attributes: true, attributeFilter: ['class'] });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && homeView.classList.contains('active')) {
        segmentStart = null;
        p0 = { x: current.x, y: current.y };
        ensureRunning();
      }
    });

    window.addEventListener('resize', () => {
      const size = getSize();
      const clamped = clampPoint(current.x, current.y, size);
      current = clamped;
    }, { passive: true });

    // Start corner fly-in shortly after load so initial paint is crisp
    setTimeout(() => {
      startEntryFlight();
      ensureRunning();
    }, 250);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initGhost);
  } else {
    initGhost();
  }
})();
