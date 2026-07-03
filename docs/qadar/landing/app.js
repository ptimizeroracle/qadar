/* ============================================================
   Qadar landing — app.js
   1. Animated provenance-graph background (canvas, GPU-friendly)
   2. Hero live demo: 5-hop taint propagation → CONFIRMED (loops)
   3. Scroll-reveal (IntersectionObserver)
   4. Mobile nav toggle
   All motion honors prefers-reduced-motion (freezes to static state).
   ============================================================ */
(function () {
  'use strict';

  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ----------------------------------------------------------
     1. Provenance-graph background
     Faint nodes + edges drifting slowly. GPU-friendly:
     only transform/opacity via canvas redraw at ~30fps, throttled
     when the tab is hidden. No work at all under reduced-motion.
     ---------------------------------------------------------- */
  (function bgGraph() {
    var canvas = document.getElementById('bg-graph');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;

    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w = 0, h = 0;
    var nodes = [];
    var edges = [];
    var NODE_COUNT = 0;          // set on resize (density-capped)
    var MAX_NODES = 64;
    var MAX_DIST = 160;
    var SPEED = 0.12;            // px/frame baseline drift
    var rafId = null;
    var visible = true;

    function resize() {
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = Math.floor(w * dpr);
      canvas.height = Math.floor(h * dpr);
      canvas.style.width = w + 'px';
      canvas.style.height = h + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // density: ~1 node per 26000px², capped
      NODE_COUNT = Math.min(MAX_NODES, Math.max(24, Math.floor((w * h) / 26000)));
      buildGraph();
    }

    function buildGraph() {
      nodes = [];
      edges = [];
      for (var i = 0; i < NODE_COUNT; i++) {
        nodes.push({
          x: Math.random() * w,
          y: Math.random() * h,
          vx: (Math.random() - 0.5) * SPEED,
          vy: (Math.random() - 0.5) * SPEED,
          r: Math.random() * 1.4 + 0.6,
          phase: Math.random() * Math.PI * 2
        });
      }
    }

    function step(t) {
      if (!visible) { rafId = null; return; }
      ctx.clearRect(0, 0, w, h);

      // update + draw nodes
      for (var i = 0; i < nodes.length; i++) {
        var n = nodes[i];
        n.x += n.vx;
        n.y += n.vy;
        // wrap softly
        if (n.x < -20) n.x = w + 20;
        if (n.x > w + 20) n.x = -20;
        if (n.y < -20) n.y = h + 20;
        if (n.y > h + 20) n.y = -20;

        var tw = 0.5 + 0.5 * Math.sin(t * 0.0008 + n.phase);
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(140, 180, 220, ' + (0.10 + tw * 0.10) + ')';
        ctx.fill();
      }

      // draw edges (O(n²) but n≤64 → fine)
      for (var a = 0; a < nodes.length; a++) {
        for (var b = a + 1; b < nodes.length; b++) {
          var dx = nodes[a].x - nodes[b].x;
          var dy = nodes[a].y - nodes[b].y;
          var d2 = dx * dx + dy * dy;
          if (d2 < MAX_DIST * MAX_DIST) {
            var d = Math.sqrt(d2);
            var alpha = (1 - d / MAX_DIST) * 0.12;
            ctx.beginPath();
            ctx.moveTo(nodes[a].x, nodes[a].y);
            ctx.lineTo(nodes[b].x, nodes[b].y);
            ctx.strokeStyle = 'rgba(120, 170, 210, ' + alpha + ')';
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }

      rafId = window.requestAnimationFrame(step);
    }

    function start() { if (!rafId) rafId = window.requestAnimationFrame(step); }
    function stop() { if (rafId) { window.cancelAnimationFrame(rafId); rafId = null; } }

    window.addEventListener('resize', resize);
    document.addEventListener('visibilitychange', function () {
      visible = !document.hidden;
      if (visible && !reduceMotion) start(); else stop();
    });

    resize();
    if (!reduceMotion) {
      start();
    } else {
      // static single frame
      step(0);
    }
  })();

  /* ----------------------------------------------------------
     2. Hero live demo — 5-hop taint trace → CONFIRMED
     Sequentially lights nodes e1..e5, edges between them, then
     reveals the CONFIRMED verdict + proof. Loops with a pause.
     Under reduced-motion: jumps to the final CONFIRMED state.
     ---------------------------------------------------------- */
  (function heroDemo() {
    var nodes = Array.prototype.slice.call(document.querySelectorAll('#trace-nodes .node'));
    var conns = Array.prototype.slice.call(document.querySelectorAll('#trace-nodes .conn'));
    var verdict = document.getElementById('hero-verdict');
    var status = document.getElementById('demo-status');
    if (!nodes.length || !verdict) return;

    var HOP_MS = 720;          // per-hop light-up
    var HOLD_MS = 2600;        // hold CONFIRMED
    var RESET_MS = 900;        // fade-back gap
    var timer = null;

    function setActive(i, on) {
      if (nodes[i]) nodes[i].classList.toggle('is-active', on);
      if (conns[i]) conns[i].classList.toggle('is-active', on);
    }

    function clearAll() {
      for (var i = 0; i < nodes.length; i++) setActive(i, false);
      verdict.classList.remove('is-shown');
      if (status) {
        status.textContent = 'watching…';
        status.classList.remove('is-confirm');
      }
    }

    function playSequence() {
      clearAll();
      var step = 0;
      // light each hop in sequence
      function nextHop() {
        if (step >= nodes.length) {
          // all hops lit → show verdict
          showVerdict();
          return;
        }
        setActive(step, true);
        step++;
        timer = window.setTimeout(nextHop, HOP_MS);
      }
      nextHop();
    }

    function showVerdict() {
      verdict.classList.add('is-shown');
      if (status) {
        status.textContent = 'CONFIRMED · proof emitted';
        status.classList.add('is-confirm');
      }
      timer = window.setTimeout(function () {
        // loop
        playSequence();
      }, HOLD_MS + RESET_MS);
    }

    // only auto-run when the hero demo is on screen (saves cycles)
    if (!reduceMotion) {
      var started = false;
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting && !started) {
            started = true;
            playSequence();
          } else if (!e.isIntersecting && started) {
            // pause when scrolled away
            if (timer) { window.clearTimeout(timer); timer = null; }
            clearAll();
            started = false;
          }
        });
      }, { threshold: 0.2 });
      io.observe(document.querySelector('.hero-demo'));
    } else {
      // reduced-motion: show the resolved CONFIRMED state immediately
      for (var i = 0; i < nodes.length; i++) setActive(i, true);
      verdict.classList.add('is-shown');
      if (status) {
        status.textContent = 'CONFIRMED · proof emitted';
        status.classList.add('is-confirm');
      }
    }

    // pause on tab hidden
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        if (timer) { window.clearTimeout(timer); timer = null; }
      } else if (!reduceMotion) {
        // restart sequence if still in view
        var demo = document.querySelector('.hero-demo');
        if (demo && demo.getBoundingClientRect().top < window.innerHeight) {
          clearAll();
          playSequence();
        }
      }
    });
  })();

  /* ----------------------------------------------------------
     3. Scroll-reveal
     ---------------------------------------------------------- */
  (function reveal() {
    var els = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
    if (!els.length) return;
    if (reduceMotion || !('IntersectionObserver' in window)) {
      els.forEach(function (el) { el.classList.add('is-visible'); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) {
          var delay = e.target.getAttribute('data-reveal-delay');
          if (delay) e.target.style.transitionDelay = delay + 'ms';
          e.target.classList.add('is-visible');
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    els.forEach(function (el) { io.observe(el); });
  })();

  /* ----------------------------------------------------------
     4. Mobile nav toggle
     ---------------------------------------------------------- */
  (function nav() {
    var btn = document.querySelector('.nav-toggle');
    var links = document.getElementById('nav-links');
    if (!btn || !links) return;
    btn.addEventListener('click', function () {
      var open = links.classList.toggle('open');
      btn.setAttribute('aria-expanded', String(open));
    });
    // close on link click
    links.addEventListener('click', function (e) {
      if (e.target.tagName === 'A') {
        links.classList.remove('open');
        btn.setAttribute('aria-expanded', 'false');
      }
    });
    // close on Escape
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && links.classList.contains('open')) {
        links.classList.remove('open');
        btn.setAttribute('aria-expanded', 'false');
        btn.focus();
      }
    });
  })();
})();
